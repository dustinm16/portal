"""Restored files are private: what a restore creates is 0700 (folders) and 0600 (files) from the moment it exists.

The archive is 0600 in a 0700 folder; the member uploads in it are private chat and DM attachments. A restore into a
folder with the default umask used to leave 0755 folders and 0644 files that every local account could read.

Checked: restore_uploads (new target, existing target, overwrite), restore_archive with and without uploads (the
database, .env, salt and invite code too), with umask 022 and with umask 0, that no chmod is used after a write, that a
group- or world-writable target is refused with a message that says what to do, and that an operator's existing
folder is not changed.

Run: venv/bin/python -B tests/test_restore_modes.py   (exit code 0 means pass)
"""
import os
import sqlite3
import stat
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))
os.environ.setdefault("JWT_SECRET", "x" * 64)

import outbound_guard  # noqa: E402

outbound_guard.install()
import exit_guard  # noqa: E402

failures = []
exit_guard.install(failures, "test_restore_modes")

import backup_manager as bm  # noqa: E402
import update_manager as um  # noqa: E402


def check(name, cond, detail=""):
    print(("PASS  " if cond else "FAIL  ") + name + (f"  ({detail})" if detail and not cond else ""), flush=True)
    if not cond:
        failures.append(name)


def mode(p):
    return stat.S_IMODE(os.lstat(p).st_mode)


def wide(root, below_only=True):
    """Every file and folder under root (root itself excluded) with a mode other than 0600 / 0700."""
    bad = []
    for dp, dirs, files in os.walk(root):
        for d in dirs:
            if mode(os.path.join(dp, d)) != 0o700:
                bad.append((os.path.join(dp, d), oct(mode(os.path.join(dp, d)))))
        for f in files:
            if mode(os.path.join(dp, f)) != 0o600:
                bad.append((os.path.join(dp, f), oct(mode(os.path.join(dp, f)))))
    return bad


class Sandbox:
    def __init__(self):
        self._tmp = tempfile.TemporaryDirectory(prefix="rmodes_")
        self.base = Path(self._tmp.name)
        self.root = self.base / "proj"
        self.root.mkdir(mode=0o755)
        self._saved = {}

    def __enter__(self):
        for name in ("PORTAL_DIR", "BACKUPS_DIR"):
            self._saved[name] = getattr(um, name)
        um.PORTAL_DIR = self.root
        um.BACKUPS_DIR = self.root / "backups"
        self.db = str(self.root / "portal.db")
        conn = sqlite3.connect(self.db)
        conn.execute("CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT, updated_at TEXT)")
        conn.execute("INSERT INTO settings (key, value) VALUES ('encryption_key_version', '2')")
        conn.commit()
        conn.close()
        (self.root / ".env").write_text("JWT_SECRET=abc\nPORT=8461\n")
        (self.root / ".encryption_salt").write_bytes(b"\x01\x02salt")
        (self.root / ".invite_code").write_text("2026-01-01\nCODE\n")
        up = self.root / "static" / "uploads"
        for rel, data in (("chat/a.png", b"PNG" * 40), ("chat/sub/deep/b.bin", os.urandom(500)),
                          ("dm/x.txt", b"private"), ("empty.txt", b"")):
            p = up / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes(data)
            os.chmod(p, 0o644)
        self.archive = bm.create_archive(self.db, "v0.test", include_uploads=True)["path"]
        return self

    def __exit__(self, *exc):
        for name, val in self._saved.items():
            setattr(um, name, val)
        self._tmp.cleanup()


class NoChmod:
    """Records every chmod/fchmod made while active."""

    def __enter__(self):
        self.calls = []
        self._c, self._f = os.chmod, os.fchmod
        os.chmod = lambda *a, **k: (self.calls.append(a), self._c(*a, **k))[1]
        os.fchmod = lambda *a, **k: (self.calls.append(a), self._f(*a, **k))[1]
        return self

    def __exit__(self, *exc):
        os.chmod, os.fchmod = self._c, self._f


def with_umask(mask, fn):
    old = os.umask(mask)
    try:
        fn()
    finally:
        os.umask(old)


def restore_uploads_new_target(mask):
    with Sandbox() as sb:
        dest = sb.base / "restored"
        with NoChmod() as spy:
            res = bm.restore_uploads(sb.archive, str(dest))
        tag = f"umask {mask:03o}: "
        check(tag + "uploads restored", res["restored"] == 4 and res["refused"] == 0, str(res))
        check(tag + "the target this restore created is 0700", mode(dest) == 0o700, oct(mode(dest)))
        check(tag + "every folder is 0700 and every file 0600 (the archive's own were 0644)", not wide(dest), str(wide(dest)))
        check(tag + "a nested folder exists and is private", mode(dest / "chat" / "sub" / "deep") == 0o700)
        check(tag + "no temporary file is left", not [p for p in dest.rglob(".restore-*")])
        check(tag + "modes come from creation: restore_uploads calls no chmod", not spy.calls, str(spy.calls))


def restore_uploads_existing_target():
    with Sandbox() as sb:
        dest = sb.base / "mine"
        dest.mkdir()
        os.chmod(dest, 0o755)
        bm.restore_uploads(sb.archive, str(dest))
        check("an existing 0755 target of the operator is not changed", mode(dest) == 0o755, oct(mode(dest)))
        check("below it everything is private", not wide(dest), str(wide(dest)))
        # a second run with overwrite replaces a wide file with a private one
        victim = dest / "chat" / "a.png"
        os.chmod(victim, 0o644)
        res = bm.restore_uploads(sb.archive, str(dest), overwrite=True)
        check("overwrite: the replaced file is 0600", res["restored"] == 4 and mode(victim) == 0o600, oct(mode(victim)))
        check("overwrite: nothing wide is left", not wide(dest), str(wide(dest)))
        for bad in (0o775, 0o757, 0o777):
            d2 = sb.base / f"open{bad:o}"
            d2.mkdir()
            os.chmod(d2, bad)
            try:
                bm.restore_uploads(sb.archive, str(d2))
                check(f"a {bad:o} target is refused", False)
            except bm.BackupError as e:
                msg = str(e)
                check(f"a {bad:o} target is refused and the message says what to do",
                      "chmod go-w" in msg and "writable by group or other" in msg, msg)
            check(f"a refused {bad:o} target is left as it was and empty", mode(d2) == bad and not os.listdir(d2))


def restore_archive_modes(mask, into_existing):
    with Sandbox() as sb:
        dest = sb.base / "full"
        if into_existing:
            dest.mkdir()
            os.chmod(dest, 0o755)
        res = bm.restore_archive(sb.archive, str(dest), uploads=True)
        tag = f"restore-archive umask {mask:03o}{' existing target' if into_existing else ''}: "
        check(tag + "uploads restored", res["uploads"]["restored"] == 4, str(res.get("uploads")))
        check(tag + "target", mode(dest) == (0o755 if into_existing else 0o700), oct(mode(dest)))
        check(tag + "database, .env, salt and invite code are 0600",
              all(mode(dest / n) == 0o600 for n in ("portal.db", ".env", ".encryption_salt", ".invite_code")),
              str({n: oct(mode(dest / n)) for n in ("portal.db", ".env", ".encryption_salt", ".invite_code")}))
        check(tag + "static, static/uploads and below are 0700 / 0600", not wide(dest), str(wide(dest)))
        # database-only restore
        plain = sb.base / "plain"
        bm.restore_archive(sb.archive, str(plain))
        check(tag + "database-only restore: everything private", mode(plain) == 0o700 and not wide(plain), str(wide(plain)))
    with Sandbox() as sb:
        d3 = sb.base / "open"
        d3.mkdir()
        os.chmod(d3, 0o777)
        try:
            bm.restore_archive(sb.archive, str(d3), uploads=True)
            check(tag + "a world-writable empty target is refused", False)
        except bm.BackupError as e:
            check(tag + "a world-writable empty target is refused with advice", "chmod go-w" in str(e), str(e))


for m in (0o022, 0o000):
    with_umask(m, lambda m=m: restore_uploads_new_target(m))
    with_umask(m, lambda m=m: restore_archive_modes(m, False))
with_umask(0o022, restore_uploads_existing_target)
with_umask(0o000, lambda: restore_archive_modes(0o000, True))
with_umask(0o022, lambda: restore_archive_modes(0o022, True))

if failures:
    print(f"\ntest_restore_modes: {len(failures)} FAILED: " + "; ".join(failures))
    sys.exit(1)
print("\ntest_restore_modes: all checks passed")
