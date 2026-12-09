"""A TEXT cell that is not valid UTF-8 raises a SQLite error that carries the cell ("Could not decode to UTF-8 column
'k' with text '<the cell>'"). The encryption migrations read member data, so what they log, at any level and debug
included, goes through database.migration_error_text, which cuts the cell out.

Every site that logs the error of a read in those migrations is run against a database with such a cell (the secret
below is the start of the cell); the log, all levels, must name the column and never the secret. The test also scans
database.py: no log call inside a migration or encryption function formats a bare exception.

Run: venv/bin/python -B tests/test_migration_log_text.py   (exit code 0 means pass)
"""
import ast
import asyncio
import logging
import os
import shutil
import signal
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))
os.environ.setdefault("JWT_SECRET", "x" * 64)
import exit_guard  # noqa: E402

failures = []
exit_guard.install(failures, "test_migration_log_text")
import grant_harness  # noqa: E402,F401  (the outbound guard and the test environment)
from database import Database  # noqa: E402

SECRET = "secret-cell-9f3a"
BAD_HEX = (SECRET.encode() + b"\xff\xfe").hex()


def check(name, cond, detail=""):
    print(("ok:   " if cond else "FAIL: ") + name + (f"  ({detail})" if detail and not cond else ""), flush=True)
    if not cond:
        failures.append(name)


class Capture(logging.Handler):
    def __init__(self):
        super().__init__(level=logging.DEBUG)
        self.records = []

    def emit(self, record):
        self.records.append(record)

    def text(self):
        return "\n".join(r.getMessage() for r in self.records)


async def with_db(tmp, name, prepare, call):
    db = Database(os.path.join(tmp, name + ".db"))
    await db.connect()
    cap = Capture()
    lg = logging.getLogger("portal.database")
    lg.setLevel(logging.DEBUG)
    lg.addHandler(cap)
    try:
        await db._connection.execute("PRAGMA foreign_keys = OFF")
        for sql in prepare:
            await db._connection.execute(sql)
        await db._connection.commit()
        cap.records.clear()
        await call(db)
        return cap.text()
    finally:
        lg.removeHandler(cap)
        await db.close()


B = "CAST(X'%s' AS TEXT)" % BAD_HEX      # invalid UTF-8 text that starts with the secret
CASES = [
    ("config encryption (user_connections)", "Config encryption migration skipped",
     [f"INSERT INTO user_connections (user_id, name, type, host, config) VALUES (1, 'n', 't', 'h', {B})"],
     lambda db: db._migrate_encrypt_configs()),
    ("stream keys", "Stream key migration skipped",
     [f"INSERT INTO user_streams (user_id, name, stream_key) VALUES (1, 'n', {B})"],
     lambda db: db._migrate_encrypt_stream_keys()),
]


async def run_machine_key(tmp):
    """The machine-key re-encryption: every one of its reads fails on a bad cell."""
    prep = [
        "DELETE FROM settings WHERE key = 'encryption_key_version'",
        f"INSERT INTO user_connections (user_id, name, type, host, config) VALUES (1, 'n', 't', 'h', 'enc:' || {B})",
        f"INSERT INTO user_streams (user_id, name, stream_key) VALUES (1, 'n', 'enc:' || {B})",
        f"INSERT INTO chat_messages (channel_id, user_id, username, message) VALUES (1, 1, 'u', {B})",
        f"INSERT INTO dm_messages (conversation_id, user_id, username, message) VALUES (1, 1, 'u', {B})",
    ]
    return await with_db(tmp, "machine", prep, lambda db: db._migrate_encryption_to_machine_key())


async def run_chat(tmp):
    prep = [
        "DELETE FROM settings WHERE key = 'plaintext_chat_migrated'",
        f"INSERT INTO chat_messages (channel_id, user_id, username, message, reply_preview_text) VALUES (1, 1, 'u', 'm', {B})",
        f"INSERT INTO chat_polls (channel_id, user_id, question, options) VALUES (1, 1, {B}, 'o')",
        f"INSERT INTO automod_actions (rule_id, user_id, action_taken, message_text) VALUES (1, 1, 'a', {B})",
    ]
    return await with_db(tmp, "chat", prep, lambda db: db._migrate_encrypt_plaintext_chat_data())


async def run_extended(tmp):
    prep = [
        "DELETE FROM settings WHERE key = 'extended_encryption_migrated'",
        f"INSERT INTO notifications (user_id, type, title, message) VALUES (1, 't', {B}, 'm')",
        f"INSERT INTO automod_rules (type, name, created_by, config) VALUES ('t', 'n', 1, {B})",
        f"INSERT INTO audit_log (action, actor_id, actor_username, details) VALUES ('a', 1, 'u', {B})",
    ]
    return await with_db(tmp, "extended", prep, lambda db: db._migrate_encrypt_extended_data())


async def run_uploads_cleanup(tmp):
    """The cleanup of upload files after a message delete reads every message: a bad cell fails it, and the reason is
    logged and kept in stats (which the retention report shows)."""
    db = Database(os.path.join(tmp, "up.db"))
    await db.connect()
    cap = Capture()
    lg = logging.getLogger("portal.database")
    lg.setLevel(logging.DEBUG)
    lg.addHandler(cap)
    stats = {"files": 0, "bytes": 0}
    try:
        await db._connection.execute("PRAGMA foreign_keys = OFF")
        await db._connection.execute(
            f"INSERT INTO chat_messages (channel_id, user_id, username, message) VALUES (1, 1, 'u', {B})")
        await db._connection.commit()
        await db._remove_unreferenced_uploads(["aaaa.png"], stats)
        return cap.text(), stats
    finally:
        lg.removeHandler(cap)
        await db.close()


async def main(tmp):
    for label, expect, prep, call in CASES:
        text = await with_db(tmp, label.split()[0], prep, call)
        check(f"{label}: the read really failed on the bad cell and was logged ({expect!r}), with the column name",
              expect in text and "Could not decode" in text, text[:300])
        check(f"{label}: the log never holds the cell", SECRET not in text and "with text" not in text, text[:300])
    text, stats = await run_uploads_cleanup(tmp)
    check("chat upload cleanup: the bad cell failed the read (logged with the column), and neither the log nor the report holds the cell",
          "Chat upload cleanup skipped" in text and "Could not decode" in text and SECRET not in text and "with text" not in text
          and SECRET not in str(stats) and "skipped" in stats, text[:300] + str(stats))
    text = await run_machine_key(tmp)
    for expect in ("Re-encryption skipped for user_connections", "Stream key re-encryption skipped",
                   "Chat message re-encryption skipped", "DM re-encryption skipped"):
        check(f"machine-key migration: {expect!r} was logged for the bad cell", expect in text, text[:400])
    check("machine-key migration: the log never holds the cell", SECRET not in text and "with text" not in text, text[:400])
    text = await run_chat(tmp)
    for expect in ("Reply preview encryption skipped", "Poll encryption skipped", "Automod encryption skipped"):
        check(f"chat data migration: {expect!r} was logged for the bad cell", expect in text, text[:400])
    check("chat data migration: the log never holds the cell", SECRET not in text and "with text" not in text, text[:400])
    text = await run_extended(tmp)
    for expect in ("Notification encryption skipped", "Automod rules encryption skipped", "Audit log encryption skipped"):
        check(f"extended data migration: {expect!r} was logged for the bad cell", expect in text, text[:400])
    check("extended data migration: the log never holds the cell", SECRET not in text and "with text" not in text, text[:400])


def scan_source():
    """No log call inside an except block anywhere in database.py formats a bare exception variable."""
    tree = ast.parse((ROOT / "database.py").read_text(encoding="utf-8"))
    bad_sites = []
    for fn in ast.walk(tree):
        if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        for h in ast.walk(fn):
            if not isinstance(h, ast.ExceptHandler) or not h.name:
                continue
            for call in ast.walk(h):
                if not (isinstance(call, ast.Call) and isinstance(call.func, ast.Attribute)
                        and call.func.attr in ("debug", "info", "warning", "error", "exception", "critical")):
                    continue
                safe = set()
                for sub in ast.walk(call):
                    if isinstance(sub, ast.Call) and getattr(sub.func, "id", "") in ("migration_error_text", "type"):
                        safe |= {id(n) for n in ast.walk(sub)}
                if any(isinstance(n, ast.Name) and n.id == h.name and id(n) not in safe for n in ast.walk(call)):
                    bad_sites.append((fn.name, call.lineno))
    return bad_sites


sites = scan_source()
check("no log call in an except block of database.py formats a bare exception (type name or migration_error_text only)",
      not sites, str(sites))


def _alarm(signum, frame):
    raise TimeoutError("the test did not finish in 240 s")


signal.signal(signal.SIGALRM, _alarm)
signal.alarm(240)
tmpdir = tempfile.mkdtemp(prefix="miglog_")
try:
    asyncio.run(main(tmpdir))
finally:
    shutil.rmtree(tmpdir, ignore_errors=True)

if failures:
    print(f"\ntest_migration_log_text: {len(failures)} FAILED: " + "; ".join(failures))
    sys.exit(1)
print("\ntest_migration_log_text: all checks passed")
