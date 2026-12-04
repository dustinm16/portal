"""The Certificate Management card: what it does with the server's answers (static/js/cert-admin.js, run under Node
against a fake document) and the source checks on admin.html. No browser: how the card looks is not proven here.

Run: venv/bin/python -B tests/test_cert_ui.py
"""

import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
STATIC = ROOT / "static"
admin_html = (STATIC / "admin.html").read_text()
js = (STATIC / "js" / "cert-admin.js").read_text()
failures = []
import exit_guard  # noqa: E402
exit_guard.install(failures, "test_cert_ui")


def check(name, passed, detail=""):
    print(("ok:   " if passed else "FAIL: ") + name + (f"  ({detail})" if detail and not passed else ""), flush=True)
    if not passed:
        failures.append(name)


r = subprocess.run(["node", str(Path(__file__).resolve().parent / "cert_admin_harness.js"), str(STATIC / "js" / "cert-admin.js")],
                   capture_output=True, text=True, timeout=30, env={"PATH": "/usr/bin:/bin"})
got = json.loads(r.stdout) if r.returncode == 0 and r.stdout.strip() else {}
check("node ran the card script", bool(got), r.stderr[-300:])
ref = got.get("refused", {})
check("Apply: a 400 'Not restarting: <reason>' shows the reason as an error, does not say the server is restarting, does not schedule a reload",
      ref.get("toasts") == [["Not restarting: This server's TLS library (OpenSSL 3.0.22) cannot use this kind of key (ML-DSA-65)", "error"]]
      and ref.get("later") == [] and ref["res"]["restarting"] is False, str(ref))
fb = got.get("forbidden", {})
check("Apply: a 403 for an administrator who is not a superadmin shows the server's reason and nothing restarts", fb.get("toasts") == [["Superadmin required", "error"]] and fb.get("later") == [], str(fb))
check("Apply: the generic 403 text is replaced by the superadmin sentence", got.get("forbiddenGeneric", {}).get("toasts") == [["Only a superadmin can change the certificate.", "error"]])
check("Apply: a 200 says the server is restarting and reloads the page after 5 seconds", got.get("ok", {}).get("later") == [5000]
      and got["ok"]["toasts"][0][1] == "success" and got["ok"]["res"]["restarting"] is True)
check("Apply: a dropped connection is the restart itself (reload scheduled)", got.get("dropped", {}).get("res", {}).get("dropped") is True and got["dropped"]["later"] == [5000])
for key in ("signedOut", "unauthorized"):
    check(f"Apply: a 401 ({key}: Portal.fetch throws 'Session expired' and goes to the login page, or the answer is 401) says you are signed out; it is not a restart and no reload is scheduled",
          got.get(key, {}).get("toasts") == [["You are signed out. Sign in again.", "error"]] and got[key]["later"] == [] and got[key]["res"]["restarting"] is False, str(got.get(key)))
check("Apply: an answer without JSON shows the status as an error", got.get("noJson", {}).get("toasts") == [["The server answered 500", "error"]])
check("Apply: declining the confirmation sends nothing", got.get("declined", {}).get("res") == {"sent": False} and got["declined"]["fetched"] == [])
check("the self-signed body carries the key type; an unknown or missing one (ed25519, ml-dsa) falls back to ECDSA P-256",
      [b["key_type"] for b in got.get("body", [])] == ["rsa-4096", "ecdsa-p256", "ecdsa-p256"])
rows = got.get("rows", [])
check("the info rows: key type, signature, loadable with the reason, chain count, library", rows == [
    ["Key type", "ML-DSA-65 (post-quantum signature)"], ["Signature", "ML-DSA-65"],
    ["This server can load it", "No: <img src=x onerror=1>"], ["Certificates in the file", "2"], ["TLS library", "OpenSSL 3.0.22"]], str(rows))
check("the rows are rebuilt, not stacked, on every load, and the text goes in as text",
      got.get("rendered") == [["Key type", "RSA 4096"], ["This server can load it", "Yes"], ["Certificates in the file", "1"]] and got.get("renderedHtmlUsed") is False)
check("the write buttons are disabled with the superadmin sentence and the note shown, then enabled again",
      got.get("off") == {"disabled": [True, True], "title": "Only a superadmin can change the certificate.", "note": ""}
      and got.get("on") == {"disabled": [False, False], "note": "none"}, str({k: got.get(k) for k in ("off", "on")}))

check("the script has no innerHTML, eval or inline handlers", "innerHTML" not in js and "eval(" not in js and "onclick" not in js)
check("admin.html loads cert-admin.js at version 1", re.search(r'src="/static/js/cert-admin\.js\?v=1"', admin_html) is not None)
card = admin_html[admin_html.index("<!-- Certificate Management Card -->"):admin_html.index("<!-- Server Settings Card -->")]
check("the card has four write buttons marked for the role switch (upload, self-signed, Let's Encrypt, Apply) and the note", card.count("data-cert-write") == 4 and 'id="cert-role-note"' in card)
check("the self-signed panel offers ECDSA P-256 (selected) and RSA 4096 and nothing else",
      re.findall(r'<option value="([^"]+)"( selected)?', card[card.index('id="selfsigned-keytype"'):]) [:2] == [("ecdsa-p256", " selected"), ("rsa-4096", "")]
      and card.count("<option") == 2)
check("admin.html no longer says 'Server restarting' itself (the script does, after the status)", "Server restarting" not in admin_html)
check("loadCertInfo hands the info to the card script", "CertAdmin.renderExtra(el, info)" in admin_html and "CertAdmin.setWriteAccess(document, info.can_change !== false)" in admin_html)

if failures:
    print(f"\ntest_cert_ui: {len(failures)} FAILED: " + "; ".join(failures))
    sys.exit(1)
print("\ntest_cert_ui: all checks passed")
