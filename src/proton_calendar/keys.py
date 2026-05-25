"""
Key unlocking chain for Proton Calendar.

Implements the full hierarchy:
  user password + salt -> salted passphrase
    -> unlock user PGP private keys
      -> unlock address PGP private keys
        -> decrypt calendar passphrase (encrypted PGP message)
          -> unlock calendar PGP private keys

pgpy re-locks keys when exiting `with key.unlock()` context managers,
so we store passphrases alongside keys and unlock on-demand.

References:
  - go-proton-api/keyring.go (Key.Unlock, Keys.Unlock)
  - go-proton-api/salt_types.go (Salts.SaltForKey)
  - go-proton-api/calendar_types.go (CalendarKey.Unlock, MemberPassphrase.decrypt)
  - go-srp/hash.go (MailboxPassword)
"""

from __future__ import annotations

import base64
import logging
from dataclasses import dataclass, field

import bcrypt
from pgpy import PGPKey, PGPMessage

logger = logging.getLogger(__name__)


def _bcrypt_b64_encode(data: bytes) -> str:
    """Encode bytes using bcrypt's custom base64 alphabet: ./A-Za-z0-9 (no padding).

    Proton/Go uses: ./ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789
    Standard b64:   ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/
    """
    std = base64.b64encode(data).decode("ascii").rstrip("=")
    std_alpha = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    bcrypt_alpha = "./ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
    table = str.maketrans(std_alpha, bcrypt_alpha)
    return std.translate(table)


def mailbox_password(password: bytes, salt: bytes) -> bytes:
    """Derive the salted key passphrase from password and key salt.

    Matches go-srp MailboxPassword:
      1. Base64-encode the salt using bcrypt's ./A-Za-z0-9 alphabet (no padding)
      2. bcrypt($2y$10$<encoded_salt>) the password
      3. Return last 31 bytes of the bcrypt hash
    """
    encoded_salt = _bcrypt_b64_encode(salt)[:22]
    salt_str = f"$2y$10${encoded_salt}"
    hashed = bcrypt.hashpw(password, salt_str.encode("ascii"))
    return hashed[-31:]


@dataclass
class UnlockedKeys:
    """Holds all unlocked keys and their passphrases for a session.

    pgpy re-locks keys when exiting `with key.unlock()`, so we store
    passphrases to unlock on-demand during crypto operations.
    """
    user_key: PGPKey | None = None
    salted_passphrase: str = ""  # derived from password + salt, unlocks user & address keys
    address_keys: dict[str, PGPKey] = field(default_factory=dict)
    address_passphrases: dict[str, str] = field(default_factory=dict)  # addr_id -> passphrase
    calendar_keys: dict[str, PGPKey] = field(default_factory=dict)
    calendar_passphrases: dict[str, bytes] = field(default_factory=dict)  # cal_id -> raw passphrase
    calendar_key_passphrases: dict[str, str] = field(default_factory=dict)  # cal_id -> str passphrase for unlock
    member_ids: dict[str, str] = field(default_factory=dict)
    member_address_ids: dict[str, str] = field(default_factory=dict)  # cal_id -> address_id of our member
    address_id: str | None = None

    @property
    def primary_address_key(self) -> PGPKey:
        return next(iter(self.address_keys.values()))

    @property
    def primary_address_passphrase(self) -> str:
        return next(iter(self.address_passphrases.values()))


class KeyUnlocker:
    """Implements the full Proton key unlocking chain."""

    def __init__(self, session):
        self.session = session
        self.unlocked = UnlockedKeys()
        self._salts_cache = None
        self._user_cache = None

    def _get_salted_passphrase(self, password: str) -> str:
        """Derive and cache the salted passphrase."""
        if self.unlocked.salted_passphrase:
            return self.unlocked.salted_passphrase

        user_resp = self._get_user()
        salts = self._get_salts()

        primary_key_id = None
        for uk in user_resp["User"]["Keys"]:
            if uk.get("Primary") == 1:
                primary_key_id = uk["ID"]
                break
        if not primary_key_id:
            primary_key_id = user_resp["User"]["Keys"][0]["ID"]

        salt_entry = next((s for s in salts if s["ID"] == primary_key_id), None)
        if not salt_entry:
            raise RuntimeError(f"No salt found for primary key {primary_key_id}")

        key_salt = base64.b64decode(salt_entry["KeySalt"])
        raw = mailbox_password(password.encode("utf-8"), key_salt)
        self.unlocked.salted_passphrase = raw.decode("utf-8", errors="surrogateescape")
        return self.unlocked.salted_passphrase

    def _get_user(self) -> dict:
        if not self._user_cache:
            self._user_cache = self.session.api_request("/core/v4/users")
        return self._user_cache

    def _get_salts(self) -> list:
        if not self._salts_cache:
            resp = self.session.api_request("/core/v4/keys/salts")
            self._salts_cache = resp["KeySalts"]
        return self._salts_cache

    def unlock_all(self, password: str) -> UnlockedKeys:
        """Run the full key unlock chain: user keys -> address keys."""
        salted_pass = self._get_salted_passphrase(password)
        user_resp = self._get_user()
        user_keys = user_resp["User"]["Keys"]

        # Unlock user private key (just verify it works)
        for uk in user_keys:
            if not uk.get("Active"):
                continue
            try:
                pgp_key, _ = PGPKey.from_blob(uk["PrivateKey"])
                with pgp_key.unlock(salted_pass):
                    pass  # Verify unlock works
                self.unlocked.user_key = pgp_key
                logger.info("Unlocked user key %s", uk["ID"])
                break
            except Exception as e:
                logger.warning("Failed to unlock user key %s: %s", uk["ID"], e)

        if self.unlocked.user_key is None:
            raise RuntimeError("Failed to unlock any user keys")

        # Unlock address keys
        addr_resp = self.session.api_request("/core/v4/addresses")

        for addr in addr_resp["Addresses"]:
            addr_id = addr["ID"]
            for ak in addr.get("Keys", []):
                if not ak.get("Active"):
                    continue
                try:
                    passphrase = salted_pass

                    # Token-based key: decrypt token with user key first
                    if ak.get("Token") and ak.get("Signature"):
                        token_msg = PGPMessage.from_blob(ak["Token"])
                        with self.unlocked.user_key.unlock(salted_pass):
                            dec = self.unlocked.user_key.decrypt(token_msg)
                            token_val = dec.message
                            passphrase = token_val if isinstance(token_val, str) else token_val.decode("utf-8")

                    pgp_key, _ = PGPKey.from_blob(ak["PrivateKey"])
                    with pgp_key.unlock(passphrase):
                        pass  # Verify
                    self.unlocked.address_keys[addr_id] = pgp_key
                    self.unlocked.address_passphrases[addr_id] = passphrase
                    if self.unlocked.address_id is None:
                        self.unlocked.address_id = addr_id
                    logger.info("Unlocked address key for %s", addr.get("Email", addr_id))
                    break
                except Exception as e:
                    logger.warning("Failed to unlock address key %s: %s", ak["ID"], e)

        if not self.unlocked.address_keys:
            raise RuntimeError("Failed to unlock any address keys")

        return self.unlocked

    def unlock_calendar(self, calendar_id: str) -> PGPKey:
        """Unlock keys for a specific calendar."""
        if calendar_id in self.unlocked.calendar_keys:
            return self.unlocked.calendar_keys[calendar_id]

        # Find our member ID
        members_resp = self.session.api_request(f"/calendar/v1/{calendar_id}/members")
        members = members_resp.get("Members", [])

        addr_resp = self.session.api_request("/core/v4/addresses")
        our_emails = {a["Email"].lower() for a in addr_resp["Addresses"]}

        member_id = None
        member_address_id = None
        for m in members:
            if m.get("Email", "").lower() in our_emails:
                member_id = m["ID"]
                member_address_id = m.get("AddressID")
                break
        if not member_id and members:
            member_id = members[0]["ID"]
            member_address_id = members[0].get("AddressID")
        if member_id:
            self.unlocked.member_ids[calendar_id] = member_id
        if member_address_id:
            self.unlocked.member_address_ids[calendar_id] = member_address_id

        # Decrypt calendar passphrase with address key
        pass_resp = self.session.api_request(f"/calendar/v1/{calendar_id}/passphrase")
        member_passphrases = pass_resp["Passphrase"].get("MemberPassphrases", [])

        mp = None
        for p in member_passphrases:
            if p["MemberID"] == member_id:
                mp = p
                break
        if not mp and member_passphrases:
            mp = member_passphrases[0]
        if not mp:
            raise RuntimeError(f"No member passphrase found for calendar {calendar_id}")

        passphrase_msg = PGPMessage.from_blob(mp["Passphrase"])

        # Try all address keys — the passphrase may be encrypted to any of them
        cal_passphrase = None
        for addr_id, addr_key in self.unlocked.address_keys.items():
            addr_pass = self.unlocked.address_passphrases[addr_id]
            try:
                with addr_key.unlock(addr_pass):
                    dec = addr_key.decrypt(passphrase_msg)
                    cal_passphrase = dec.message
                    if isinstance(cal_passphrase, str):
                        cal_passphrase = cal_passphrase.encode("utf-8")
                    logger.info("Decrypted calendar passphrase with address key %s", addr_id[:20])
                    break
            except Exception:
                continue

        if cal_passphrase is None:
            raise RuntimeError("No address key could decrypt the calendar passphrase")

        self.unlocked.calendar_passphrases[calendar_id] = cal_passphrase
        cal_pass_str = cal_passphrase.decode("utf-8", errors="surrogateescape")
        self.unlocked.calendar_key_passphrases[calendar_id] = cal_pass_str

        # Unlock calendar keys
        keys_resp = self.session.api_request(f"/calendar/v1/{calendar_id}/keys")

        for ck in keys_resp.get("Keys", []):
            try:
                cal_pgp_key, _ = PGPKey.from_blob(ck["PrivateKey"])
                with cal_pgp_key.unlock(cal_pass_str):
                    pass  # Verify
                self.unlocked.calendar_keys[calendar_id] = cal_pgp_key
                logger.info("Unlocked calendar key %s", ck["ID"])
                return cal_pgp_key
            except Exception as e:
                logger.warning("Failed to unlock calendar key %s: %s", ck["ID"], e)

        raise RuntimeError(f"Failed to unlock any calendar keys for {calendar_id}")
