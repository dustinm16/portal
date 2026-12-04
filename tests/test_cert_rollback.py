"""Rollback and the certificates: a snapshot made by this branch, restored by the OLD release's rollback code (v1.27.0,
read with `git show v1.27.0:update_manager.py` into a scratch module) and by this branch's, leaves everything in place.

What 1.28.0 creates (the private CA in data/ca, pairs in data/certs) lives under data/, which every release's rollback keeps
and no new snapshot copies. A pair already in certs/ is restored by the old code from the snapshot's copy (snapshots copy
certs/ as they always did) and left alone by this branch's rollback. After either, the SSL_CERT in .env must still be loadable.

Skips with a SKIP line when the v1.27.0 tag is not in this clone (a shallow checkout).

Run: venv/bin/python -B tests/test_cert_rollback.py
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

import cert_manager as cm  # noqa: E402
import update_manager as um_new  # noqa: E402
import vod_staging  # noqa: E402

vod_staging.TEMP_ROOTS = ()
failures = []
import exit_guard  # noqa: E402
exit_guard.install(failures, "test_cert_rollback")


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


def tree(d):
    return {str(p.relative_to(d)): (p.read_bytes() if p.is_file() else b"<dir>") for p in sorted(Path(d).rglob("*"))}


def scenario(label, snapshot_by, restore_by, later_file=False):
    tmp = tempfile.mkdtemp(prefix="certroll-")
    root = Path(tmp) / "proj"
    root.mkdir()
    saved = {}
    try:
        for mod in {id(snapshot_by): snapshot_by, id(restore_by): restore_by}.values():
            saved[mod] = {n: getattr(mod, n) for n in ("PORTAL_DIR", "BACKUPS_DIR", "SNAPSHOTS_DIR", "HISTORY_FILE", "_run_cmd", "_get_portal_version")}
            mod.PORTAL_DIR = root
            mod.BACKUPS_DIR = root / "backups"
            mod.SNAPSHOTS_DIR = root / "backups" / "snapshots"
            mod.HISTORY_FILE = root / "backups" / "update_history.jsonl"

            async def fake_run(cmd, *a, **kw):
                return 0, "", ""

            async def fake_version():
                return "0.0-test"
            mod._run_cmd, mod._get_portal_version = fake_run, fake_version
        (root / "server.py").write_text("print('x')\n")
        (root / "requirements.txt").write_text("")
        # an old pair in certs/, the new CA and a pair under data/, .env pointing at the data/ pair
        old_c, old_k = cm.generate_self_signed_cert("old.example.org", str(root / "certs"))
        ca_cert, ca_key = cm.create_ca(str(root / "data" / "ca"))
        new_c, new_k = cm.generate_self_signed_cert("new.example.org", str(root / "data" / "certs"))
        (root / ".env").write_text(f"SSL_CERT={new_c}\nSSL_KEY={new_k}\n")
        snap = asyncio.run(snapshot_by.create_snapshot("test", db_path=str(root / "none.db")))
        (root / "server.py").write_text("changed\n")
        if later_file:      # this branch's rollback keeps the live certs/, also what was added after the snapshot
            (root / "certs" / "later.pem").write_text("added after the snapshot\n")
        before = {n: tree(root / n) for n in ("certs", "data/ca", "data/certs")}

        async def go():
            await restore_by._apply_rollback({"id": "j", "log": []}, snap["id"])
            await asyncio.sleep(2.2)
        asyncio.run(go())
        check(f"{label}: the code was rolled back", (root / "server.py").read_text() == "print('x')\n")
        check(f"{label}: the CA (ca.key, ca.pem) is still there, byte-identical", tree(root / "data" / "ca") == before["data/ca"] and (root / "data/ca/ca.key").exists())
        check(f"{label}: the pair under data/certs is still there, byte-identical", tree(root / "data" / "certs") == before["data/certs"])
        check(f"{label}: the old pair in certs/ is still there and loads", tree(root / "certs") == before["certs"] and cm.can_load(old_c, old_k)[0])
        env = dict(line.split("=", 1) for line in (root / ".env").read_text().splitlines())
        check(f"{label}: the configured SSL_CERT exists and is loadable", Path(env["SSL_CERT"]).exists() and cm.can_load(env["SSL_CERT"], env["SSL_KEY"])[0])
        return snap
    finally:
        for mod, vals in saved.items():
            for n, v in vals.items():
                setattr(mod, n, v)
        shutil.rmtree(tmp, ignore_errors=True)


old = load_old()
snap_check = None
if old is None:
    print("SKIP: restoring with the v1.27.0 rollback code (the v1.27.0 tag is not in this clone)", flush=True)
else:
    scenario("v1.27.0 rollback code", um_new, old)
scenario("this branch's rollback code", um_new, um_new, later_file=True)

if failures:
    print(f"\ntest_cert_rollback: {len(failures)} FAILED: " + "; ".join(failures))
    sys.exit(1)
print("\ntest_cert_rollback: all checks passed")
