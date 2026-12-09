"""The Updates tab script (static/js/updates-admin.js) and the admin notice (static/js/update-notice.js): release text
shown as text only, the combined Breaking changes box, the choice, the no-git notice, dismissal per version and the
seven-day return of a security notice, and the wiring (portal.js loads the notice, admin.html loads the tab script).

The code runs under Node (tests/updates_admin_harness.js) against a small fake document that throws if innerHTML is
assigned. No browser: how it looks is not proven here.

Run: venv/bin/python tests/test_update_client.py
"""

import json
import re
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
STATIC = ROOT / "static"
TAB = (STATIC / "js" / "updates-admin.js").read_text()
NOTICE = (STATIC / "js" / "update-notice.js").read_text()
PORTAL = (STATIC / "js" / "portal.js").read_text()
ADMIN = (STATIC / "admin.html").read_text()
failed = []


def check(name, ok, detail=""):
    print(("ok   " if ok else "FAIL ") + name + ("" if ok else f"  {detail}"))
    if not ok:
        failed.append(name)


for label, src in (("updates-admin.js", TAB), ("update-notice.js", NOTICE)):
    check(f"{label} never assigns innerHTML, outerHTML or insertAdjacentHTML, and never evals",
          not re.search(r"\.(innerHTML|outerHTML)\s*=|insertAdjacentHTML|document\.write|eval\(|new Function", src))
    check(f"{label} sets no inline handler attributes", not re.search(r"setAttribute\(\s*'on", src))
check("portal.js loads the notice with a version and never inside a frame",
      "/static/js/update-notice.js?v=1" in PORTAL and "window.self !== window.top" in PORTAL)
check("admin.html loads the tab script with a version", '/static/js/updates-admin.js?v=1"' in ADMIN)
check("admin.html renders release text only through updates-admin.js (no release field goes through escapeHtml into markup)",
      "UpdatesAdmin.renderNotes(" in ADMIN and "release_notes" not in ADMIN.split("function renderUpdateCard")[1].split("async function loadUpdates")[0])
check("the Updates tab opens from the notice link (#updates)", "hashTab === 'updates'" in ADMIN)
pages = sorted(p.name for p in STATIC.glob("*.html") if "portal.js?v=" in p.read_text())
check("every page loads the same portal.js version",
      len({re.search(r"portal\.js\?v=(\d+)", (STATIC / n).read_text()).group(1) for n in pages}) == 1, pages)

FIELDS = ("the distribution name and version, the kernel release, the CPU type, and the Python, OpenSSL, glibc, pip and "
          "setuptools versions")
NOTES = " ".join((ROOT / "docs" / "upgrade-notes" / "v1.27.0.md").read_text().split())
check("the page sentence and the upgrade notes list the same fields of pip's User-Agent", FIELDS in " ".join(TAB.split()) and FIELDS in NOTES)
try:
    import json as _json
    from pip._internal.network.session import user_agent as _ua
    _info = _json.loads(_ua().split(" ", 1)[1])
    # pip names setuptools only where the environment has it: a venv made by Python 3.12 or later does not (Debian 13)
    import importlib.metadata as _md
    try:
        _md.version("setuptools")
        _has_setuptools = True
    except _md.PackageNotFoundError:
        _has_setuptools = False
    check("every field named is in the User-Agent pip really builds (distribution name and version, kernel, CPU, Python, OpenSSL, glibc, pip, setuptools)",
          all((_info.get("distro", {}).get("name"), _info.get("distro", {}).get("version"), _info.get("system", {}).get("release"),
               _info.get("cpu"), _info.get("python"), _info.get("openssl_version"), _info.get("distro", {}).get("libc", {}).get("version"),
               _info.get("installer", {}).get("version"), _info.get("setuptools_version") or not _has_setuptools)), _info)
except Exception as e:      # pip not importable here: the wording check above still ran
    print("skip: could not read pip's User-Agent:", type(e).__name__)

node = shutil.which("node")
if not node:
    check("node is available", False, "install node to run the client checks")
else:
    out = subprocess.run([node, str(ROOT / "tests" / "updates_admin_harness.js"),
                          str(STATIC / "js" / "updates-admin.js"), str(STATIC / "js" / "update-notice.js")],
                         capture_output=True, text=True, timeout=60)
    lines = [l for l in out.stdout.splitlines() if l.startswith("RESULT ")]
    check("the harness ran", bool(lines) and out.returncode == 0, out.stderr[-800:])
    for line in lines:
        r = json.loads(line[7:])
        check("client: " + r["name"], r["ok"], r["detail"])

if failed:
    print(f"\ntest_update_client: {len(failed)} FAILED")
    sys.exit(1)
print("\ntest_update_client: all checks passed")
