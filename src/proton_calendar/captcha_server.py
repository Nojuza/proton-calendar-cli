"""
CAPTCHA token capture for Proton human verification.

Opens the verify URL directly and intercepts the token by monkey-patching
postMessage via a console script the user pastes, OR by using the network
tab to find the token.
"""

import subprocess


def serve_captcha(verify_url: str, port: int = 18816) -> str | None:
    """Open CAPTCHA in browser, guide user to capture token. Returns token or None."""

    print(f"\nCAPTCHA verification required. Here's what to do:\n")
    print(f"1. A browser window will open with the CAPTCHA.")
    print(f"2. BEFORE solving it, open the browser console (F12 > Console)")
    print(f"3. Paste this one-liner and press Enter:\n")
    print(f'   window.addEventListener("message", e => {{ let d = typeof e.data === "string" ? JSON.parse(e.data) : e.data; if (d.type === "HUMAN_VERIFICATION_SUCCESS") {{ document.title = "TOKEN:" + d.payload.token; console.log("TOKEN:", d.payload.token); }} }})')
    print(f"\n4. Now solve the CAPTCHA.")
    print(f"5. The token will appear in the console and page title.\n")

    try:
        subprocess.Popen(["xdg-open", verify_url], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except Exception:
        print(f"Open this URL: {verify_url}")

    token = input("Paste the token here: ").strip()
    return token if token else None
