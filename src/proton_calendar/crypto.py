"""
Event encryption and decryption for Proton Calendar.

Handles:
  - PGP detached signatures (armored) over plaintext
  - AES-256 encryption of event data via PGP public key
  - Splitting PGP messages into key packets and data packets
  - Decryption of existing events

Event parts use CALENDAR_CARD_TYPE:
  0 = CLEAR_TEXT
  1 = ENCRYPTED (no signature)
  2 = SIGNED (plaintext + detached signature)
  3 = ENCRYPTED_AND_SIGNED (encrypted data + signature over plaintext)
"""

from __future__ import annotations

import base64
import logging
import os

from pgpy import PGPKey, PGPMessage
from pgpy.constants import SymmetricKeyAlgorithm

logger = logging.getLogger(__name__)

CARD_CLEAR = 0
CARD_ENCRYPTED = 1
CARD_SIGNED = 2
CARD_ENCRYPTED_AND_SIGNED = 3


def _split_pgp_packets(data: bytes) -> tuple[bytes, bytes]:
    """Split a PGP encrypted message into key packet(s) and data packet.

    OpenPGP encrypted messages consist of:
      - One or more PKESK packets (tag 1) or SKESK packets (tag 3)
      - One SEIPD packet (tag 18) or SED packet (tag 9)

    Returns (key_packets, data_packet).
    """
    pos = 0
    key_end = 0

    while pos < len(data):
        start = pos
        tag_byte = data[pos]

        if tag_byte & 0x80 == 0:
            break

        if tag_byte & 0x40:  # New format
            tag = tag_byte & 0x3F
            pos += 1
            if data[pos] < 192:
                length = data[pos]
                pos += 1
            elif data[pos] < 224:
                length = ((data[pos] - 192) << 8) + data[pos + 1] + 192
                pos += 2
            elif data[pos] == 255:
                length = int.from_bytes(data[pos + 1 : pos + 5], "big")
                pos += 5
            else:
                # Partial body length
                length = 1 << (data[pos] & 0x1F)
                pos += 1
        else:  # Old format
            tag = (tag_byte & 0x3C) >> 2
            length_type = tag_byte & 0x03
            pos += 1
            if length_type == 0:
                length = data[pos]
                pos += 1
            elif length_type == 1:
                length = int.from_bytes(data[pos : pos + 2], "big")
                pos += 2
            elif length_type == 2:
                length = int.from_bytes(data[pos : pos + 4], "big")
                pos += 4
            else:
                # Indeterminate length - rest of data
                length = len(data) - pos

        packet_end = pos + length

        # Tags 1 (PKESK) and 3 (SKESK) are key packets
        # Tags 9 (SED), 18 (SEIPD), 20 (AEAD) are data packets
        if tag in (1, 3):
            key_end = packet_end
        else:
            # This is the data packet - everything from here on
            return data[:key_end], data[key_end:]

        pos = packet_end

    # Fallback: couldn't identify split point
    raise ValueError("Could not split PGP message into key and data packets")


def sign_detached(plaintext: str, signing_key: PGPKey, passphrase: str) -> str:
    """Create a detached PGP signature over plaintext. Returns armored signature.

    Uses a binary message (bytes, not string) so the literal data packet
    is binary mode (tag 'b') and the signature type is 0x00 — matching
    gopenpgp's crypto.NewPlainMessage(data) behavior.
    """
    with signing_key.unlock(passphrase):
        msg = PGPMessage.new(plaintext.encode("utf-8"))
        sig = signing_key.sign(msg)
        return str(sig)


def encrypt_to_key(
    plaintext: str,
    recipient_key: PGPKey,
) -> tuple[bytes, bytes]:
    """Encrypt plaintext to a PGP public key.

    Returns (key_packet_bytes, data_packet_bytes) as raw binary.
    The key packet encrypts the session key to the recipient.
    The data packet contains the symmetrically encrypted data.
    """
    msg = PGPMessage.new(plaintext)
    encrypted = recipient_key.encrypt(msg, cipher=SymmetricKeyAlgorithm.AES256)
    raw = bytes(encrypted)
    return _split_pgp_packets(raw)


def encrypt_and_sign(
    plaintext: str,
    recipient_key: PGPKey,
    signing_key: PGPKey,
    passphrase: str,
) -> tuple[str, str, str]:
    """Encrypt plaintext to recipient and sign the plaintext.

    Returns (base64_key_packet, base64_data_packet, armored_signature).
    Signature is over the PLAINTEXT, not the ciphertext.
    """
    # Sign the plaintext
    signature = sign_detached(plaintext, signing_key, passphrase)

    # Encrypt to the calendar public key
    key_packet, data_packet = encrypt_to_key(plaintext, recipient_key)

    return (
        base64.b64encode(key_packet).decode("ascii"),
        base64.b64encode(data_packet).decode("ascii"),
        signature,
    )


def decrypt_event_part(
    part: dict,
    key_packet: bytes | None,
    decryption_key: PGPKey,
    passphrase: str,
) -> str | None:
    """Decrypt an event content part.

    part: {"Type": int, "Data": str, "Signature": str}
    key_packet: raw bytes of the PKESK key packet (from SharedKeyPacket or CalendarKeyPacket)
    decryption_key: the PGP private key that can decrypt the key packet
    passphrase: passphrase to unlock the decryption key

    Returns decrypted plaintext or the plaintext data for signed-only parts.
    """
    card_type = part.get("Type", 0)

    if card_type == CARD_CLEAR:
        return part.get("Data", "")

    elif card_type == CARD_SIGNED:
        return part.get("Data", "")

    elif card_type in (CARD_ENCRYPTED, CARD_ENCRYPTED_AND_SIGNED):
        encrypted_data = part.get("Data", "")
        if not encrypted_data:
            return None

        try:
            # Data is base64-encoded SEIPD packet
            data_bytes = base64.b64decode(encrypted_data)

            # Reconstruct the full PGP message: key_packet + data_packet
            if key_packet:
                full_message = key_packet + data_bytes
            else:
                full_message = data_bytes

            msg = PGPMessage.from_blob(full_message)
            with decryption_key.unlock(passphrase):
                decrypted = decryption_key.decrypt(msg)
                result = decrypted.message
                if isinstance(result, str):
                    return result
                elif isinstance(result, (bytes, bytearray)):
                    return result.decode("utf-8")
                return str(result)
        except Exception as e:
            logger.warning("Failed to decrypt event part: %s", e)
            return None

    return None


def extract_session_key(
    key_packet_b64: str,
    data_packet_b64: str,
    decryption_key: PGPKey,
    passphrase: str,
) -> tuple:
    """Extract the session key from an existing encrypted event part.

    Returns (cipher_algo, session_key_bytes) for re-encryption.
    """
    key_bytes = base64.b64decode(key_packet_b64)
    data_bytes = base64.b64decode(data_packet_b64)

    msg = PGPMessage.from_blob(key_bytes + data_bytes)

    with decryption_key.unlock(passphrase):
        # Find the matching PKESK and decrypt the session key
        # Try subkeys first (ECDH encryption subkeys)
        target_key = decryption_key
        for skid, sk in decryption_key.subkeys.items():
            if skid in msg.encrypters:
                target_key = sk
                break

        pkesk = next(
            pk for pk in msg._sessionkeys
            if pk.encrypter == target_key.fingerprint.keyid
        )
        alg, key = pkesk.decrypt_sk(target_key._key)
        return alg, key


def encrypt_with_session_key(
    plaintext: str,
    recipient_key: PGPKey,
    cipher_algo,
    session_key: bytes,
) -> str:
    """Encrypt plaintext using an existing session key.

    Returns base64-encoded data packet only (no key packet).
    The recipient_key is used to create the PKESK but we only
    keep the data packet — the server already has the key packet.
    """
    msg = PGPMessage.new(plaintext)
    encrypted = recipient_key.encrypt(
        msg,
        cipher=cipher_algo,
        sessionkey=session_key,
    )
    raw = bytes(encrypted)
    _, data_packet = _split_pgp_packets(raw)
    return base64.b64encode(data_packet).decode("ascii")


def encrypt_and_sign_rekey(
    plaintext: str,
    recipient_key: PGPKey,
    signing_key: PGPKey,
    passphrase: str,
    cipher_algo,
    session_key: bytes,
) -> tuple[str, str]:
    """Encrypt plaintext with an existing session key and sign.

    Returns (base64_data_packet, armored_signature).
    No key packet is produced — the server has the original.
    """
    signature = sign_detached(plaintext, signing_key, passphrase)
    data_packet_b64 = encrypt_with_session_key(
        plaintext, recipient_key, cipher_algo, session_key
    )
    return data_packet_b64, signature


def generate_session_key() -> bytes:
    """Generate a random 32-byte AES-256 session key."""
    return os.urandom(32)
