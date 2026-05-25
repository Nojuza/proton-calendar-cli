"""
Session management and credential storage for Proton Calendar CLI.

Uses proton-core (proton.session.Session) for SRP authentication.
Falls back to manual SRP if proton-core is not available.
"""

import os
import sys
import json
import getpass
from pathlib import Path

import toml

CONFIG_DIR = Path.home() / ".config" / "proton-calendar-cli"
CONFIG_FILE = CONFIG_DIR / "config.toml"
SESSION_FILE = CONFIG_DIR / "session.json"

APP_VERSION = "Other"
USER_AGENT = "proton-calendar-cli/0.1 (Linux)"


def load_config() -> dict:
    """Load config from ~/.config/proton-calendar-cli/config.toml"""
    if not CONFIG_FILE.exists():
        return {}
    return toml.load(CONFIG_FILE)


def save_config(config: dict):
    """Save config to disk."""
    CONFIG_DIR.mkdir(parents=True, exist_ok=True)
    with open(CONFIG_FILE, "w") as f:
        toml.dump(config, f)


def save_session(session_data: dict):
    """Persist session tokens to disk."""
    CONFIG_DIR.mkdir(parents=True, exist_ok=True)
    with open(SESSION_FILE, "w") as f:
        json.dump(session_data, f)
    os.chmod(SESSION_FILE, 0o600)


def load_session() -> dict | None:
    """Load persisted session tokens."""
    if not SESSION_FILE.exists():
        return None
    with open(SESSION_FILE) as f:
        return json.load(f)


def clear_session():
    """Remove persisted session."""
    if SESSION_FILE.exists():
        SESSION_FILE.unlink()


def _make_mail_environment():
    """Create a mail API environment by subclassing the real ProdEnvironment."""
    from proton.session.environments import ProdEnvironment

    class MailProdEnvironment(ProdEnvironment):
        @property
        def http_base_url(self):
            return "https://mail-api.proton.me"

    return MailProdEnvironment()


class ProtonSession:
    """Wrapper around proton-core Session with credential management."""

    def __init__(self):
        from proton.session import Session
        self._session = Session(
            appversion=APP_VERSION,
            user_agent=USER_AGENT,
        )
        self._session.environment = _make_mail_environment()
        self._password = None

    @property
    def password(self) -> str | None:
        return self._password

    def authenticate(self, username: str, password: str, additional_headers=None) -> bool:
        """Authenticate with username and password. Returns True on success."""
        self._password = password
        try:
            result = self._session.authenticate(username, password, additional_headers=additional_headers)
        except Exception as e:
            print(f"DEBUG auth error: {e}")
            if hasattr(e, 'json_data'):
                import json
                print(f"DEBUG response: {json.dumps(e.json_data, indent=2)}")
            self._password = None
            raise
        if not result:
            self._password = None
            return False
        return True

    def request_verification_code(self, address: str) -> bool:
        """Request email verification code for human verification."""
        return self._session.human_verif_request_code(address=address)

    def provide_2fa(self, code: str) -> bool:
        """Submit TOTP 2FA code."""
        return self._session.provide_2fa(code)

    def unlock(self, password: str) -> bool:
        """Unlock the session to get access to key material.

        After login + 2FA, Proton sessions lack the 'locked' scope needed
        to access /keys/salts. The unlock endpoint requires a full SRP proof.
        """
        import base64
        import requests as req

        state = self._session.__getstate__()
        uid = state.get("UID", "")
        token = state.get("AccessToken", "")
        base_url = "https://mail-api.proton.me"
        headers = {
            "x-pm-uid": uid,
            "Authorization": f"Bearer {token}",
            "x-pm-appversion": APP_VERSION,
            "User-Agent": USER_AGENT,
            "Content-Type": "application/json",
        }

        # Step 1: Get auth info for SRP
        r = req.post(f"{base_url}/core/v4/auth/info", json={"Username": state.get("AccountName", "")}, headers=headers, timeout=10)
        info = r.json()

        # Step 2: Run SRP using proton-core's SRP implementation
        from proton.session.srp import User as PmsrpUser

        # Verify modulus
        modulus = self._session._verify_modulus(info["Modulus"])
        server_challenge = base64.b64decode(info["ServerEphemeral"])
        salt = base64.b64decode(info["Salt"])
        version = info["Version"]

        usr = PmsrpUser(password, modulus)
        client_challenge = usr.get_challenge()
        client_proof = usr.process_challenge(salt, server_challenge, version)

        if client_proof is None:
            raise RuntimeError("SRP: Invalid challenge for unlock")

        # Step 3: PUT /core/v4/users/unlock with SRP proof
        payload = {
            "ClientEphemeral": base64.b64encode(client_challenge).decode("utf-8"),
            "ClientProof": base64.b64encode(client_proof).decode("utf-8"),
            "SRPSession": info["SRPSession"],
        }
        r = req.put(f"{base_url}/core/v4/users/unlock", json=payload, headers=headers, timeout=10)

        if r.status_code != 200:
            raise RuntimeError(f"Unlock failed: {r.status_code} {r.text[:200]}")

        resp = r.json()
        if resp.get("Code") != 1000:
            raise RuntimeError(f"Unlock failed: {resp}")

        # Verify server proof
        usr.verify_session(base64.b64decode(resp["ServerProof"]))

        # Update scopes
        r = req.get(f"{base_url}/core/v4/auth/scopes", headers=headers, timeout=10)
        if r.status_code == 200:
            scopes = r.json().get("Scopes", [])
            state["Scopes"] = scopes
            # Re-save session with updated scopes
            self._session.__setstate__(state)

        return True

    @property
    def needs_2fa(self) -> bool:
        return self._session.needs_twofa

    @property
    def authenticated(self) -> bool:
        return self._session.authenticated

    def api_request(self, endpoint: str, jsondata=None, method=None, params=None) -> dict:
        """Make an authenticated API request using requests directly.

        Bypasses proton-core's transport layer which has issues routing
        to the calendar API endpoints.
        """
        import requests

        state = self._session.__getstate__()
        uid = state.get("UID", "")
        token = state.get("AccessToken", "")

        base_url = "https://mail-api.proton.me"
        url = f"{base_url}{endpoint}"

        headers = {
            "x-pm-uid": uid,
            "Authorization": f"Bearer {token}",
            "x-pm-appversion": APP_VERSION,
            "User-Agent": USER_AGENT,
        }

        if method is None:
            method = "POST" if jsondata else "GET"

        method = method.upper()

        if method == "GET":
            r = requests.get(url, headers=headers, params=params, timeout=30)
        elif method == "PUT":
            r = requests.put(url, headers=headers, json=jsondata, params=params, timeout=30)
        elif method == "DELETE":
            r = requests.delete(url, headers=headers, params=params, timeout=30)
        else:
            r = requests.post(url, headers=headers, json=jsondata, params=params, timeout=30)

        r.raise_for_status()
        return r.json()

    def save(self):
        """Persist session state."""
        state = self._session.__getstate__()
        save_session(state)

    def restore(self) -> bool:
        """Try to restore a saved session. Returns True if successful."""
        data = load_session()
        if not data or "UID" not in data:
            return False
        # Remove Environment from saved state so __setstate__ doesn't
        # try to load it via Proton's loader (our custom class isn't registered).
        # We set the environment ourselves in __init__.
        data.pop("Environment", None)
        self._session.__setstate__(data)
        return self._session.authenticated

    def logout(self):
        """Logout and clear saved session."""
        try:
            self._session.logout()
        except Exception:
            pass
        clear_session()


def interactive_login() -> ProtonSession:
    """Interactive login flow with human verification and 2FA support."""
    from proton.session.exceptions import ProtonAPIHumanVerificationNeeded

    config = load_config()
    username = config.get("username")

    if not username:
        username = input("Proton username/email: ")

    password = getpass.getpass("Password: ")

    session = ProtonSession()

    try:
        if not session.authenticate(username, password):
            raise SystemExit("Authentication failed. Check username/password.")
    except (ProtonAPIHumanVerificationNeeded, Exception) as e:
        # proton-core raises raw ProtonAPIError (not the subclass) from authenticate()
        # because it uses __async_api_request_internal directly
        if hasattr(e, 'body_code') and e.body_code == 9001:
            details = e.json_data.get('Details', {})
            methods = details.get('HumanVerificationMethods', [])
        else:
            raise

        # Get the token from the error for passing with verification requests
        hv_token = e.json_data.get('Details', {}).get('HumanVerificationToken', '')

        print(f"Human verification required. Available methods: {', '.join(methods)}")

        if "email" in methods:
            email = input(f"Email for verification code [{username}]: ").strip() or username
            print(f"Requesting verification code to {email}...")
            # Pass the HV token when requesting the code
            hv_headers = {
                "x-pm-human-verification-token-type": "email",
                "x-pm-human-verification-token": hv_token,
            }
            try:
                session._session.api_request(
                    "/users/code",
                    jsondata={'Type': 'email', 'Destination': {'Address': email}},
                    additional_headers=hv_headers,
                )
            except Exception:
                # If that fails too, try without headers
                pass
            code = input("Enter verification code from email: ").strip()
            headers = {
                "x-pm-human-verification-token-type": "email",
                "x-pm-human-verification-token": f"{email}:{code}",
            }
            if not session.authenticate(username, password, additional_headers=headers):
                raise SystemExit("Authentication failed after verification.")
        elif "captcha" in methods:
            web_url = e.json_data.get('Details', {}).get('WebUrl', '')
            print(f"\nCAPTCHA verification required.")

            from .captcha_server import serve_captcha
            captcha_token = serve_captcha(web_url)

            if not captcha_token:
                raise SystemExit("CAPTCHA timed out or failed. Try again.")

            print(f"CAPTCHA token captured!")
            headers = {
                "x-pm-human-verification-token-type": "captcha",
                "x-pm-human-verification-token": captcha_token,
            }
            if not session.authenticate(username, password, additional_headers=headers):
                raise SystemExit("Authentication failed after verification.")
        else:
            raise SystemExit(
                f"No supported verification method available. Methods: {methods}\n"
                "Try logging in at https://account.proton.me first, then retry."
            )

    if session.needs_2fa:
        code = input("2FA code: ")
        if not session.provide_2fa(code):
            raise SystemExit("2FA verification failed.")

    # Unlock session to get access to key material
    try:
        session.unlock(password)
    except Exception as e:
        print(f"Warning: session unlock failed: {e}")
        print("Key decryption may not work.")

    # Save username to config for next time
    config["username"] = username
    save_config(config)

    # Save session
    session.save()

    return session


def get_session() -> ProtonSession:
    """Get an authenticated session, restoring from disk or prompting login."""
    session = ProtonSession()

    if session.restore():
        # Test if session is still valid
        try:
            session.api_request("/core/v4/users")
            return session
        except Exception:
            clear_session()

    return interactive_login()
