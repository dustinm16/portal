"""The Transport security card: what static/js/transport-admin.js does with the server's answers (run under Node against a
fake document) and the source checks on admin.html. No browser: how the card looks is not proven here.

Run: venv/bin/python -B tests/test_transport_ui.py
"""

import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
STATIC = ROOT / "static"
js = (STATIC / "js" / "transport-admin.js").read_text()
admin_html = (STATIC / "admin.html").read_text()
failures = []
import exit_guard  # noqa: E402
exit_guard.install(failures, "test_transport_ui")


def check(name, passed, detail=""):
    print(("ok:   " if passed else "FAIL: ") + name + (f"  ({detail})" if detail and not passed else ""), flush=True)
    if not passed:
        failures.append(name)


r = subprocess.run(["node", str(Path(__file__).resolve().parent / "transport_admin_harness.js"), str(STATIC / "js" / "transport-admin.js")],
                   capture_output=True, text=True, timeout=30, env={"PATH": "/usr/bin:/bin"})
got = json.loads(r.stdout) if r.returncode == 0 and r.stdout.strip() else {}
check("node ran the card script", bool(got), r.stderr[-300:])
rows = dict(map(tuple, got.get("rows", [])))
check("rows: the hybrid key exchange row says the answer and how it was decided",
      rows.get("Hybrid post-quantum key exchange (X25519MLKEM768)") == "not available (from the library version, not measured by a handshake)", str(rows))
check("rows: the additional chain row says skipped and why; the restart row appears when a restart is pending",
      rows.get("Additional post-quantum signature (ML-DSA) chain") == "skipped: <b>why</b>" and "Restart" in rows)
check("rows: main certificate, CA, outbound SSH (the far end decides) and media are shown",
      rows.get("Main certificate", "").startswith("ECDSA P-256, issued by:") and rows.get("Private certificate authority") == "present, SHA-256 AA:BB"
      and rows.get("Outbound SSH") == "offers first: mlkem768x25519-sha256. The far end decides." and "own classical certificate" in rows.get("Live video (MediaMTX)", ""))
check("rows: old server certificate folders show the count and the command, and no delete button exists",
      "3 folders" in rows.get("Old server certificate folders", "") and "make-cert --prune" in rows.get("Old server certificate folders", "")
      and "nothing is deleted without --yes" in rows.get("Old server certificate folders", "") and "'DELETE'" not in js and '"DELETE"' not in js and "Delete" not in js)
check("the card is rebuilt on every render, not stacked, and text from the server goes in as text (no innerHTML anywhere)",
      got.get("renderedRows") == 10 and got.get("renderedHtml") is False and "<img src=x onerror=1>" in got.get("renderedText", ""))
check("the card lists what this release does not change", "AES-128 (Fernet)" in got.get("renderedText", "") and "This release does not change" in got.get("renderedText", ""))
txt = got.get("issueText", "")
for needle in ("This replaces the server's certificate.", "If visitors reach this server directly, their browsers will warn until they install the portal's root",
               "Full (strict)", "Do not do this behind Cloudflare", "not accepted unless you configure that at Cloudflare", "That was not measured here",
               "If the current certificate is a public one", "not kept in the audit log", "To go back:", "previous certificate and key files", "type the word replace", "TRUST WARNING TEXT"):
    check(f"the action states before the button: {needle}", needle in txt, txt[:200])
o = got.get("order", {})
check("the warning and the root download link come before the button", 0 <= o.get("warn", -1) < o.get("link", -1) < o.get("btn", -1), str(o))
check("the root download link is GET /api/certs/ca, and the page to send to members is /ca", got.get("link") == ["/api/certs/ca", "/ca"])
check("the warning is the server's text with its names in code nodes", got.get("warnText") == ["TRUST WARNING TEXT with data/ca/ca.key inside"] and got.get("warnCodes") == ["data/ca/ca.key"], str(got.get("warnText")))
check("a superadmin with a CA sees an enabled button", got.get("btn", {}).get("disabled") is False)
check("another administrator sees a disabled button, with the superadmin sentence", got.get("nonSuper", {}).get("disabled") is True and got["nonSuper"]["title"] == "Only a superadmin can use the portal's own certificate authority for this server." and got["nonSuper"]["text"])
check("with no CA the button is off", got.get("noCa", {}).get("disabled") is True)
check("a runtime that cannot load ML-DSA is told so plainly, with what is needed (a newer OpenSSL under the portal's Python, per the OpenSSL change log), and the classical leaf is still offered",
      "cannot load a post-quantum signature (ML-DSA) certificate" in txt and "according to the OpenSSL change log" in txt and "not on 3.5" in txt and got.get("btn", {}).get("disabled") is False)
check("a runtime that can load ML-DSA says it also makes the ML-DSA certificate", got.get("mldsaYes") is True)
un = got.get("unticked", {})
check("without the typed word nothing is sent", un.get("res") == {"sent": False} and un.get("fetched") == [] and un["toasts"][0][1] == "error")
tk = got.get("ticked", {})
check("with the typed word (any case, spaces ignored) it sends POST /api/certs/ca/issue-server with {\"confirm\": true} and says a restart is needed",
      tk.get("fetched") == [["/api/certs/ca/issue-server", "{\"confirm\":true}", "POST"]] and tk["res"]["ok"] is True and "Restart the portal" in tk["toasts"][0][0])
check("the result names the previous pair (to go back), the new pair and why no ML-DSA certificate was made",
      any("Previous certificate: /old/c.pem" in l for l in got.get("resultLines", [])) and any("needs OpenSSL 3.5" in l or "needs a newer OpenSSL" in l or "newer OpenSSL" in l for l in got.get("resultLines", [])) and got["resultLines"][0].startswith("A restart is needed"))
check("a 403 shows the superadmin sentence; a refusal shows the server's reason; a dropped connection shows a plain error",
      got.get("forbidden", {}).get("toasts") == [["Only a superadmin can use the portal's own certificate authority for this server.", "error"]]
      and got.get("refused", {}).get("toasts") == [["This server has refused: reason", "error"]] and got.get("dropped", {}).get("toasts", [[""]])[0][1] == "error")
check("load() fetches /api/admin/transport and builds the card; a 403 shows the reason as text and no action",
      got.get("loaded", {}).get("fetched") == ["/api/admin/transport"] and got["loaded"]["has"] and got.get("loadForbidden", {}).get("facts") is None
      and "Could not read the transport status" in got["loadForbidden"]["text"] and got["loadForbidden"]["issueEmpty"] == 0)

fe, fo, ww = got.get("flightError", {}), got.get("flightOk", {}), got.get("wrongWord", {})
check("the confirmation is a typed word in a text box, not a checkbox", fe.get("boxType") == "text" and "checkbox" not in js)
check("in flight: two clicks send ONE request, the button and the box are off before the answer comes",
      fe.get("calls") == 1 and fe["during"] == {"disabled": True, "boxDisabled": True} and fo.get("calls") == 1, str((fe, fo)))
check("after a refusal the button and the box come back; after a success the button stays off",
      fe["after"] == {"disabled": False, "boxDisabled": False} and fo["after"]["disabled"] is True, str((fe, fo)))
check("a wrong word or none sends nothing and leaves the button usable", ww.get("calls") == 0 and ww.get("buttonBack") is True, str(ww))
check("the script has no innerHTML, eval or inline handlers and never says quantum-safe/proof/resistant",
      "innerHTML" not in js and "eval(" not in js and "onclick=" not in js and not re.search(r"quantum[- ](safe|proof|resistant)", js, re.I))
check("admin.html loads transport-admin.js at version 2 and calls loadTransport with the other settings", re.search(r'src="/static/js/transport-admin\.js\?v=2"', admin_html) is not None
      and "loadTransport()" in admin_html)
card = admin_html[admin_html.index("<!-- Transport Security Card"):admin_html.index("<!-- Server Settings Card -->")]
cert_card = admin_html.index("<!-- Certificate Management Card -->")
check("the Transport security card sits after the certificate card and before the server settings card", cert_card < admin_html.index("<!-- Transport Security Card") and 'id="transport-info"' in card and 'id="transport-issue"' in card)
check("the card has no inline script and no onclick", "onclick" not in card and "<script" not in card)

if failures:
    print(f"\ntest_transport_ui: {len(failures)} FAILED: " + "; ".join(failures))
    sys.exit(1)
print("\ntest_transport_ui: all checks passed")
