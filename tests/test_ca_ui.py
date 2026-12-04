"""The /ca page (static/ca.html and static/js/ca-page.js): what a member sees before downloading the portal's root.

The script runs under Node against a fake document (tests/ca_page_harness.js); the page source is checked for the
script and style tags. No browser: how the page looks is not proven here.

Run: venv/bin/python -B tests/test_ca_ui.py
"""

import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
STATIC = ROOT / "static"
sys.path.insert(0, str(ROOT))
failures = []


def check(name, passed, detail=""):
    print(("ok:   " if passed else "FAIL: ") + name + (f"  ({detail})" if detail and not passed else ""), flush=True)
    if not passed:
        failures.append(name)


import exit_guard  # noqa: E402
exit_guard.install(failures, "test_ca_ui")

js = (STATIC / "js" / "ca-page.js").read_text()
html = (STATIC / "ca.html").read_text()
r = subprocess.run(["node", str(Path(__file__).resolve().parent / "ca_page_harness.js"), str(STATIC / "js" / "ca-page.js")],
                   capture_output=True, text=True, timeout=30, env={"PATH": "/usr/bin:/bin"})
got = json.loads(r.stdout) if r.returncode == 0 and r.stdout.strip() else {}
check("node ran the page script", bool(got), r.stderr[-300:])
text = got.get("text", "")
check("the page asks GET /api/certs/ca/info with the session (it parses no certificate)", got.get("fetched") == [["/api/certs/ca/info", "same-origin"]] and "x509" not in js and "BEGIN" not in js)
check("it says what the root is", "This is the root." in text and "Browsers and devices do not know that root" in text)
check("it shows the SHA-256 fingerprint in its own box, with the name, key type and validity",
      got.get("fingerprintNode") == ["AA:BB:CC"] and "Open Relay Portal CA 1234" in text and "ECDSA P-256" in text and "2026-12-01" in text and "2036-12-01" in text)
check("it says to compare the fingerprint outside the portal", "Compare it with what the administrator tells you outside the portal" in text)
check("the warning from the server is shown (names in code nodes) as text, never as markup",
      "WARN with data/ca/ca.key inside <img src=x onerror=1>" in text and got.get("codes") == ["data/ca/ca.key"] and got.get("htmlUsed") is False)
check("there are install steps (compare the fingerprint before accepting) and remove steps", "How to install it" in text and "Do not install it if they differ" in text
      and "How to remove it again" in text and "when you leave the community" in text)
check("the sections come in the order: fingerprint, warning, install, remove", got.get("order") == sorted(got.get("order", [])) and -1 not in got.get("order", [-1]), str(got.get("order")))
check("the download button points at GET /api/certs/ca with a file name, and there is a way back", got.get("links") == [["/api/certs/ca", "open-relay-portal-ca.pem"], ["/dashboard", None]])
check("no certificate authority: the 404 text says there is nothing to install", "no private certificate authority, so there is nothing to install" in got.get("none", ""))
check("signed out, an error and an unreachable portal each show a plain sentence", "You are signed out" in got.get("signedOut", "") and "it answered 500" in got.get("error", "")
      and "Could not reach the portal" in got.get("down", ""))
check("the script has no innerHTML, eval or inline handlers and no claim of quantum safety", "innerHTML" not in js and "eval(" not in js and "onclick" not in js
      and not re.search(r"quantum[- ](safe|proof|resistant)", js, re.I))
check("ca.html is in the portal's style (portal.css, theme.js), loads ca-page.js at version 1, has no inline script and is noindex",
      "/static/css/portal.css?v=" in html and "/static/js/theme.js?v=" in html and re.search(r'src="/static/js/ca-page\.js\?v=1"', html) is not None
      and not re.search(r"<script(?![^>]*\bsrc=)", html) and "noindex" in html)

if failures:
    print(f"\ntest_ca_ui: {len(failures)} FAILED: " + "; ".join(failures))
    sys.exit(1)
print("\ntest_ca_ui: all checks passed")
