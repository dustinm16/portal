"""issue-server and a rollback by the OLD release's code.

The pair that "Use the portal's own certificate authority for this server" makes is written under data/certs (through
`server._cert_pairs_dir()`, which is Config.DATA_CERTS_DIR): a rollback run by 1.27.0's update code (read with
`git show v1.27.0:update_manager.py` into a scratch module, like tests/test_cert_rollback.py) replaces certs/ with the
snapshot's copy and deletes what is not in it, but keeps data/. After issue-server and that rollback the configured pair
must still be loadable. A control run puts the pair in certs/ and shows the old code does delete it (so the test would
catch a pair written there).

Skips with a SKIP line when the v1.27.0 tag is not in this clone. Run: venv/bin/python -B tests/test_tls_rollback.py
"""

import asyncio
import importlib.util
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
os.environ.setdefault("JWT_SECRET", "x" * 64)

failures = []
import exit_guard  # noqa: E402
exit_guard.install(failures, "test_tls_rollback")

import cert_manager as cm  # noqa: E402
import tls_context as tc  # noqa: E402
import update_manager as um_new  # noqa: E402
import vod_staging  # noqa: E402
import server  # noqa: E402

vod_staging.TEMP_ROOTS = ()


def check(name, passed, detail=""):
    print(("ok:   " if passed else "FAIL: ") + name + (f"  ({detail})" if detail and not passed else ""), flush=True)
    if not passed:
        failures.append(name)


def load_old():
    r = subprocess.run(["git", "show", "v1.27.0:update_manager.py"], cwd=str(ROOT), capture_output=True, text=True)
    if r.returncode != 0 or "def _apply_rollback" not in r.stdout:
        return None
    scratch = Path(tempfile.mkdtemp(prefix="um127-")) / "update_manager_v127.py"
    scratch.write_text(r.stdout)
    spec = importlib.util.spec_from_file_location("update_manager_v127", str(scratch))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def scenario(label, snapshot_by, restore_by, pairs_in_certs=False):
    tmp = tempfile.mkdtemp(prefix="tlsroll-")
    root = Path(tmp) / "proj"
    root.mkdir()
    saved_mod, saved_cfg = {}, (server.Config.CA_DIR, server.Config.DATA_CERTS_DIR, server.Config.CERTS_DIR)
    try:
        for mod in {id(snapshot_by): snapshot_by, id(restore_by): restore_by}.values():
            saved_mod[mod] = {n: getattr(mod, n) for n in ("PORTAL_DIR", "BACKUPS_DIR", "SNAPSHOTS_DIR", "HISTORY_FILE", "_run_cmd", "_get_portal_version")}
            mod.PORTAL_DIR = root
            mod.BACKUPS_DIR = root / "backups"
            mod.SNAPSHOTS_DIR = root / "backups" / "snapshots"
            mod.HISTORY_FILE = root / "backups" / "update_history.jsonl"

            async def fake_run(cmd, *a, **kw):
                return 0, "", ""

            async def fake_version():
                return "0.0-test"
            mod._run_cmd, mod._get_portal_version = fake_run, fake_version
        server.Config.CA_DIR = str(root / "data" / "ca")
        server.Config.CERTS_DIR = str(root / "certs")
        server.Config.DATA_CERTS_DIR = str(root / "certs") if pairs_in_certs else str(root / "data" / "certs")
        (root / "server.py").write_text("print('x')\n")
        (root / "requirements.txt").write_text("")
        old_c, old_k = cm.generate_self_signed_cert("old.example.org", str(root / "certs"))
        (root / ".env").write_text(f"JWT_SECRET={'x' * 40}\nSSL_CERT={old_c}\nSSL_KEY={old_k}\nCERT_METHOD=selfsigned\n")
        cm.create_ca(str(server._cert_ca_dir()))
        snap = asyncio.run(snapshot_by.create_snapshot("test", db_path=str(root / "none.db")))
        # the snapshot is older than the action: issue-server runs afterwards, as an operator would
        res = tc.issue_server_certificates(server._cert_ca_dir(), server._cert_pairs_dir(), str(root / ".env"),
                                           "portal.example.org", "stream.example.org", {"cert": old_c, "key": old_k})
        check(f"{label}: issue-server wrote the pair {'in certs/' if pairs_in_certs else 'under data/certs'}",
              res["cert"].startswith(str(root / ("certs" if pairs_in_certs else "data/certs")) + "/"), res["cert"])
        (root / "server.py").write_text("changed\n")

        async def go():
            await restore_by._apply_rollback({"id": "j", "log": []}, snap["id"])
            await asyncio.sleep(2.2)
        asyncio.run(go())
        check(f"{label}: the code was rolled back", (root / "server.py").read_text() == "print('x')\n")
        env = dict(line.split("=", 1) for line in (root / ".env").read_text().splitlines() if "=" in line)
        survives = Path(env["SSL_CERT"]).exists() and Path(env["SSL_KEY"]).exists() and cm.can_load(env["SSL_CERT"], env["SSL_KEY"])[0]
        return survives, root
    finally:
        for mod, vals in saved_mod.items():
            for n, v in vals.items():
                setattr(mod, n, v)
        server.Config.CA_DIR, server.Config.DATA_CERTS_DIR, server.Config.CERTS_DIR = saved_cfg
        shutil.rmtree(tmp, ignore_errors=True)


old = load_old()
if old is None:
    print("SKIP: rollback by the v1.27.0 code (the v1.27.0 tag is not in this clone)", flush=True)
else:
    ok, _root = scenario("rollback by the v1.27.0 code", um_new, old)
    check("after issue-server and a rollback by the v1.27.0 code the configured pair is still there and loadable", ok)
    ok, _root = scenario("CONTROL (pair put in certs/)", um_new, old, pairs_in_certs=True)
    check("control: a pair written under certs/ IS deleted by the old code (so this test would catch it)", not ok)
ok, _root = scenario("rollback by this branch's code", um_new, um_new)
check("after issue-server and a rollback by this branch's code the configured pair is still there and loadable", ok)

if failures:
    print(f"\ntest_tls_rollback: {len(failures)} FAILED: " + "; ".join(failures))
    sys.exit(1)
print("\ntest_tls_rollback: all checks passed")
