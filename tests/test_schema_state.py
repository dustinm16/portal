"""Schema version record, older-code-on-newer-database state and failed schema changes (v1.27.0).

Run: venv/bin/python tests/test_schema_state.py
Everything happens on temporary databases; nothing outside the temporary directory is touched.
"""
import asyncio
import inspect
import json
import logging
import os
import shutil
import signal
import sqlite3
import sys
import tempfile
import traceback
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
TMP = tempfile.mkdtemp(prefix="schema_state_")
os.environ["JWT_SECRET"] = "x" * 64
os.environ["DATABASE_PATH"] = os.path.join(TMP, "server-import.db")
TEST_DEADLINE = 150


def _on_alarm(signum, frame):
    # A hung test must end as a failure that leaves nothing behind: an open aiosqlite
    # connection would otherwise keep the process alive.
    print("FAIL: deadline of %d s passed" % TEST_DEADLINE, flush=True)
    shutil.rmtree(TMP, ignore_errors=True)
    os._exit(1)


signal.signal(signal.SIGALRM, _on_alarm)
signal.alarm(TEST_DEADLINE)

import database  # noqa: E402
import schema_state as ss  # noqa: E402
import server  # noqa: E402
from database import Database, migration_error_tolerated, MIGRATIONS  # noqa: E402

failures = []


def check(name, passed, detail=""):
    print(("ok:   " if passed else "FAIL: ") + name + (f"  ({detail})" if detail and not passed else ""), flush=True)
    if not passed:
        failures.append(name)


class Capture(logging.Handler):
    def __init__(self):
        super().__init__(level=logging.DEBUG)
        self.records = []

    def emit(self, record):
        self.records.append(record)

    def at(self, level):
        return [r for r in self.records if r.levelno == level]


def capture(logger_name):
    h = Capture()
    logging.getLogger(logger_name).addHandler(h)
    return h


def release(h):
    for name in ("portal.database",):
        logging.getLogger(name).removeHandler(h)


OPEN = []


async def connect(path, running_version=None):
    d = Database(path)
    d.running_version = running_version
    await d.connect()
    OPEN.append(d)
    return d


async def close(d):
    if d in OPEN:
        OPEN.remove(d)
    await d.close()


async def settings(d):
    return {k: await d.get_setting(k) for k in (ss.LAST_SETTING, ss.HIGHEST_SETTING, ss.HISTORY_SETTING,
                                                  database.MIGRATION_FAILURES_SETTING)}


async def main(tmp):
    try:
        await body(tmp)
    finally:
        for d in list(OPEN):
            try:
                await close(d)
            except Exception:
                pass


async def body(tmp):
    path = os.path.join(tmp, "a.db")
    logging.getLogger("portal.database").setLevel(logging.DEBUG)
    logging.getLogger("portal.database").propagate = False
    logging.getLogger("portal.database").handlers = [h for h in logging.getLogger("portal.database").handlers if isinstance(h, Capture)]
    logging.getLogger("portal.database").addHandler(logging.NullHandler())

    # ---- first start, same, upgrade, older -------------------------------------------------
    d = await connect(path)
    cap = capture("portal.database")
    info = await ss.record_start(d, "v1.26.3")
    st = await settings(d)
    check("first start: kind first, versions stored",
          info["kind"] == "first" and st[ss.LAST_SETTING] == "v1.26.3" and st[ss.HIGHEST_SETTING] == "v1.26.3", str(info))
    check("first start: no warning, no newer-release state",
          not cap.at(logging.WARNING) and ss.public_status(d)["newer_release"] is None)
    hist = json.loads(st[ss.HISTORY_SETTING])
    check("history entry has version, UTC time and kind",
          len(hist) == 1 and hist[0]["kind"] == "first" and hist[0]["version"] == "v1.26.3"
          and hist[0]["at"].endswith("Z") and len(hist[0]["at"]) == 20, str(hist))

    info = await ss.record_start(d, "v1.26.3")
    check("same version: kind same", info["kind"] == "same" and not info["older"])
    info = await ss.record_start(d, "v1.27.0")
    st = await settings(d)
    check("newer version: kind upgrade, highest raised",
          info["kind"] == "upgrade" and st[ss.HIGHEST_SETTING] == "v1.27.0" and st[ss.LAST_SETTING] == "v1.27.0")

    cap.records.clear()
    info = await ss.record_start(d, "v1.26.3")
    st = await settings(d)
    warns = cap.at(logging.WARNING)
    check("older code on newer database: kind older, highest unchanged, last updated",
          info["kind"] == "older" and info["older"] and st[ss.HIGHEST_SETTING] == "v1.27.0"
          and st[ss.LAST_SETTING] == "v1.26.3", str(info))
    check("older code: exactly one WARNING naming both versions",
          len(warns) == 1 and "v1.27.0" in warns[0].getMessage() and "v1.26.3" in warns[0].getMessage(),
          str([w.getMessage() for w in warns]))
    status = ss.public_status(d)
    check("older code: admin state names both versions",
          status["newer_release"] == {"running": "v1.26.3", "highest": "v1.27.0"}, str(status))

    cap.records.clear()
    info = await ss.record_start(d, "v1.26.3")
    check("a second start on the old code still warns and is not 'same'",
          info["kind"] == "older" and len(cap.at(logging.WARNING)) == 1)
    info = await ss.record_start(d, "v1.27.0")
    check("back on the newest release: state cleared",
          info["kind"] in ("upgrade", "same") and ss.public_status(d)["newer_release"] is None, str(info))

    # ---- dev builds ------------------------------------------------------------------------
    cap.records.clear()
    info = await ss.record_start(d, "v1.27.0-4-gabc1234")
    st = await settings(d)
    check("dev build of the highest tag: same, no warning, highest unchanged",
          info["kind"] == "same" and not cap.at(logging.WARNING) and st[ss.HIGHEST_SETTING] == "v1.27.0"
          and st[ss.LAST_SETTING] == "v1.27.0-4-gabc1234", str(info))
    info = await ss.record_start(d, "v1.26.3-9-gdeadbee")
    check("dev build of an older base tag counts as older",
          info["kind"] == "older" and info["older"] and len(cap.at(logging.WARNING)) == 1, str(info))
    info = await ss.record_start(d, "v1.28.0-2-g0123abc")
    st = await settings(d)
    check("dev build of a newer base tag: upgrade, but does not raise the highest release",
          info["kind"] == "upgrade" and st[ss.HIGHEST_SETTING] == "v1.27.0", str(info))

    # ---- versions that do not count --------------------------------------------------------
    before = await settings(d)
    ok = True
    for bad in ("unknown", "", None, "abc1234", "master", "v1.2", "v1.27.0-rc1", "v9.9.9\nx", "1" * 100, 5):
        ok = ok and (await ss.record_start(d, bad)) is None
    check("unknown or unparseable versions return None", ok)
    check("unknown or unparseable versions write nothing", await settings(d) == before)

    # ---- bounded history -------------------------------------------------------------------
    for i in range(30):
        await ss.record_start(d, "v1.28.%d" % i)
    hist = json.loads((await settings(d))[ss.HISTORY_SETTING])
    check("history is bounded to 20 and keeps the newest", len(hist) == 20 and hist[-1]["version"] == "v1.28.29", str(len(hist)))
    await d.set_setting(ss.HISTORY_SETTING, "not json")
    await ss.record_start(d, "v1.28.29")
    check("a damaged history is replaced, not fatal", len(json.loads((await settings(d))[ss.HISTORY_SETTING])) == 1)
    release(cap)
    await close(d)

    # ---- production-shaped database with no marker -----------------------------------------
    p2 = os.path.join(tmp, "prod.db")
    d = await connect(p2)
    await close(d)
    c = sqlite3.connect(p2)
    c.execute("DELETE FROM settings WHERE key LIKE 'schema_%'")
    c.execute("INSERT OR REPLACE INTO settings (key, value) VALUES ('encryption_key_version', '2')")
    c.commit()
    c.close()
    d = await connect(p2)
    cap = capture("portal.database")
    info = await ss.record_start(d, "v1.26.3")
    check("existing database without a marker: first, no warning",
          info["kind"] == "first" and not cap.at(logging.WARNING) and ss.public_status(d)["newer_release"] is None, str(info))
    release(cap)
    await close(d)

    # ---- failed schema changes -------------------------------------------------------------
    p3 = os.path.join(tmp, "fail.db")
    d = await connect(p3)
    check("clean database: no failures kept", d.migration_failures == [] and d.migration_failure_total == 0
          and (await d.get_setting(database.MIGRATION_FAILURES_SETTING)) is None, str(d.migration_failures))
    await close(d)
    d = await connect(p3)
    check("second start of a clean database: still no failures", d.migration_failure_total == 0, str(d.migration_failures))
    await close(d)

    bad = ["ALTER TABLE no_such_table_zz ADD COLUMN q TEXT SECRETROW",
           "CREATE INDEX idx_zz_bad ON no_such_table_zz(col)"]
    saved = list(database.MIGRATIONS)
    database.MIGRATIONS.extend(bad)
    cap = capture("portal.database")
    try:
        d = await connect(p3)
        stored = json.loads(await d.get_setting(database.MIGRATION_FAILURES_SETTING) or "{}")
        errs = cap.at(logging.ERROR)
        check("a failing statement is recorded in memory and in the setting",
              d.migration_failure_total == 2 and len(d.migration_failures) == 2 and stored.get("total") == 2
              and len(stored.get("items", [])) == 2, str(stored))
        first = d.migration_failures[0]
        check("entry has index, statement start, error class and message",
              first["index"] == len(saved) and first["statement"].startswith("ALTER TABLE no_such_table_zz")
              and first["error"].startswith("OperationalError: ") and "no_such_table_zz" in first["error"], str(first))
        check("failures are logged at ERROR", len(errs) >= 2, str(len(errs)))
        pub = ss.public_status(d)["migration_failures"]
        check("admin state carries the count and the list", pub["count"] == 2 and len(pub["items"]) == 2)
        await close(d)
    finally:
        del database.MIGRATIONS[len(saved):]
        release(cap)
    d = await connect(p3)
    check("next clean start clears the setting and the state",
          (await d.get_setting(database.MIGRATION_FAILURES_SETTING)) is None and d.migration_failure_total == 0
          and ss.public_status(d)["migration_failures"]["count"] == 0)
    await close(d)

    # bounds on failures and statement text
    database.MIGRATIONS.extend(["ALTER TABLE no_such_table_zz ADD COLUMN c%d TEXT -- %s" % (i, "x" * 300) for i in range(30)])
    try:
        d = await connect(p3)
        stored = json.loads(await d.get_setting(database.MIGRATION_FAILURES_SETTING))
        check("failures are bounded to 20 but counted in full",
              len(d.migration_failures) == 20 and d.migration_failure_total == 30
              and len(stored["items"]) == 20 and stored["total"] == 30, str((len(d.migration_failures), d.migration_failure_total)))
        check("statement text is cut to 120 characters", all(len(i["statement"]) <= 120 for i in stored["items"]))
        pub = ss.public_status(d)["migration_failures"]
        check("the admin state reports the full count past the bound", pub["count"] == 30 and len(pub["items"]) == 20,
              str((pub["count"], len(pub["items"]))))
        kept = [i["index"] for i in d.migration_failures]
        check("the FIRST 20 failures are the ones kept (the first is usually the cause)",
              kept == list(range(len(saved), len(saved) + 20)) and [i["index"] for i in stored["items"]] == kept, str(kept))
        await close(d)
    finally:
        del database.MIGRATIONS[len(saved):]

    # a step-level failure
    d = await connect(p3)
    d.migration_failures, d.migration_failure_total = [], 0
    d._note_migration_failure(ValueError("secret row value 12345"), step="_migrate_demo")
    e = d.migration_failures[0]
    check("a non-SQLite error is kept by class only (no row data)",
          e["step"] == "_migrate_demo" and e["index"] is None and e["error"] == "ValueError" and "12345" not in json.dumps(e), str(e))
    await close(d)

    # a cell that is not valid UTF-8: SQLite's decode error carries the cell text, which must not be kept
    d = await connect(os.path.join(tmp, "utf8.db"))
    d.migration_failures, d.migration_failure_total = [], 0
    secret = "secret-ip-9f3a"
    await d._connection.execute(
        "INSERT INTO blocked_ips (ip_address) VALUES (CAST(X'" + (secret.encode() + b"\xff\xfe").hex() + "' AS TEXT))")
    await d._connection.commit()
    cap = capture("portal.database")
    await d._migrate_blocked_ips_canonical()
    e = d.migration_failures[0] if d.migration_failures else {}
    records = " ".join(r.getMessage() for r in cap.records)
    release(cap)
    await d._store_migration_failures()
    stored = await d.get_setting(database.MIGRATION_FAILURES_SETTING) or ""
    check("a cell that is not UTF-8 gives the real decode error (the test makes the case it claims)",
          "Could not decode" in e.get("error", "") and "ip_address" in e.get("error", ""), str(e))
    check("the decode error keeps the column name and not the cell text, in the entry, the setting and the log",
          secret not in json.dumps(e) and secret not in stored and secret not in records and "with text" not in json.dumps(e)
          and "with text" not in records and "ip_address" in records and len(cap.records) >= 1, (str(e), records))
    check("migration_error_text cuts at ' with text ' and leaves other messages alone",
          database.migration_error_text(Exception("Could not decode to UTF-8 column 'k' with text 'abc  def'"))
          == "Could not decode to UTF-8 column 'k'" and database.migration_error_text(Exception("no such table: x")) == "no such table: x")
    await close(d)

    # ---- dev builds: one definition of "older" ---------------------------------------------
    p4 = os.path.join(tmp, "dev.db")
    d = await connect(p4)
    cap = capture("portal.database")
    await ss.record_start(d, "v1.27.0-3-gabc1234")
    cap.records.clear()
    info = await ss.record_start(d, "v1.26.3")
    st = await settings(d)
    warns = cap.at(logging.WARNING)
    check("rollback from a dev build to the release before its base: kind older, warning, admin state",
          info["kind"] == "older" and info["older"] and len(warns) == 1 and "v1.27.0" in warns[0].getMessage()
          and ss.public_status(d)["newer_release"] == {"running": "v1.26.3", "highest": "v1.27.0"}, str(info))
    check("the highest base seen is not lowered by the older start",
          (await d.get_setting(ss.SEEN_SETTING)) == "v1.27.0", str(await d.get_setting(ss.SEEN_SETTING)))
    cap.records.clear()
    await ss.record_start(d, "v1.27.0-3-gabc1234")
    info = await ss.record_start(d, "v1.27.0")
    check("dev build, then its own base tag: kind same, no warning, no state",
          info["kind"] == "same" and not info["older"] and not cap.at(logging.WARNING)
          and ss.public_status(d)["newer_release"] is None, str(info))
    release(cap)
    await close(d)

    # ---- a failed settings write -----------------------------------------------------------
    p5 = os.path.join(tmp, "write.db")
    d = await connect(p5)
    await ss.record_start(d, "v1.27.0")
    cap = capture("portal.database")

    async def broken_write(values):
        raise sqlite3.OperationalError("database is locked")

    real_write = d.set_settings
    d.set_settings = broken_write
    try:
        info = await ss.record_start(d, "v1.26.3")
    except Exception as e:
        info = repr(e)
    d.set_settings = real_write
    msgs = [r.getMessage() for r in cap.at(logging.WARNING)]
    check("a failed settings write does not raise and the downgrade is still reported",
          isinstance(info, dict) and info["older"] and ss.public_status(d)["newer_release"] is not None, str(info))
    check("a failed settings write is logged exactly once",
          len([m for m in msgs if "Could not record" in m]) == 1 and len(msgs) == 2, str(msgs))
    release(cap)
    await close(d)

    # ---- a real failing step records itself ------------------------------------------------
    steps = {"_migrate_orphaned_stream_channels": "chat_channels", "_migrate_member_recording_flags": "user_connections",
             "_migrate_blocked_ips_canonical": "blocked_ips", "_migrate_stream_bans_anonymous": "stream_bans",
             "_relabel_private_stream_activity_at_start": "user_streams"}
    for step, table in steps.items():
        d = await connect(os.path.join(tmp, "step.db"))
        d.migration_failures, d.migration_failure_total = [], 0
        await d._connection.execute("PRAGMA foreign_keys = OFF")
        await d._connection.execute(f"DROP TABLE {table}")
        await d._connection.commit()
        await getattr(d, step)()
        check(f"step {step} records its failure when its table is gone",
              [f["step"] for f in d.migration_failures] == [step] and d.migration_failures[0]["index"] is None
              and d.migration_failure_total == 1, str(d.migration_failures))
        await close(d)
        os.remove(os.path.join(tmp, "step.db"))

    # ---- failures while older code runs on a newer database --------------------------------
    p6 = os.path.join(tmp, "noise.db")
    d = await connect(p6)
    await ss.record_start(d, "v1.27.0")
    await close(d)
    database.MIGRATIONS.append("CREATE INDEX idx_noise_zz ON no_such_table_zz(col)")
    cap = capture("portal.database")
    try:
        d = await connect(p6, running_version="v1.26.3")
        older_logs = [(r.levelno, r.getMessage()) for r in cap.records if "Schema change failed" in r.getMessage()
                      or "schema change(s) failed" in r.getMessage()]
        check("failed changes on an older release over a newer database are WARNING, not ERROR, and say expected",
              older_logs and all(lv == logging.WARNING for lv, _ in older_logs)
              and any("expected" in m for _, m in older_logs) and not cap.at(logging.ERROR), str(older_logs))
        check("failures are still recorded in that state", d.migration_failure_total == 1
              and (await d.get_setting(database.MIGRATION_FAILURES_SETTING)) is not None)
        await ss.record_start(d, "v1.26.3")
        check("the admin state marks them expected", ss.public_status(d)["failures_expected"] is True)
        await close(d)
        cap.records.clear()
        d = await connect(p6, running_version="v1.27.0")
        check("the same failure on the newest release is an ERROR",
              any(r.levelno == logging.ERROR for r in cap.records) and not cap.at(logging.WARNING), str(cap.records))
        await ss.record_start(d, "v1.27.0")
        check("and is not marked expected", ss.public_status(d)["failures_expected"] is False)
        await close(d)
    finally:
        database.MIGRATIONS.pop()
        release(cap)

    # ---- wiring: the server calls it, in order, and the admin payload carries it -----------
    start_src = inspect.getsource(server.PortalServer.start)
    i_ver = start_src.find("db.running_version")
    i_conn = start_src.find("await db.connect()")
    i_rec = start_src.find("schema_state.record_start(db")
    check("PortalServer.start sets the version, connects (migrations), then records the start",
          0 <= i_ver < i_conn < i_rec, str((i_ver, i_conn, i_rec)))

    class FakeToken:
        def __init__(self, admin):
            self.admin = admin
            self.user_id = 1

        def has_scope(self, scope):
            return self.admin

    cached = {"portal": {"current": "v1.27.0"}, "pip": {}, "mediamtx": {}, "system": {}}
    saved = (server.authenticate_request, server.update_manager.check_all, server.db.get_user_by_id,
             server.db.migration_failures, server.db.migration_failure_total)
    who = {"admin": False, "role": "user"}

    async def fake_auth(request):
        return FakeToken(who["admin"])

    async def fake_check(force=False):
        return cached

    async def fake_user(user_id):
        return {"role": who["role"]}

    server.authenticate_request, server.update_manager.check_all, server.db.get_user_by_id = fake_auth, fake_check, fake_user
    server.db.migration_failures = [{"index": 1, "step": None, "statement": "s", "error": "e"}]
    server.db.migration_failure_total = 25
    try:
        who.update(admin=True, role="admin")
        resp = await server.http_admin_updates_status(object())
        body_ = json.loads(resp.text)
        check("admin status payload carries the schema state with the full count",
              resp.status == 200 and body_["schema"]["migration_failures"]["count"] == 25
              and "newer_release" in body_["schema"], str(body_.get("schema")))
        check("the cached update data is not changed by the added key", "schema" not in cached)
        who.update(admin=False, role="user")
        resp = await server.http_admin_updates_status(object())
        check("a non-admin gets 403 and no schema state", resp.status == 403 and "schema" not in resp.text, resp.text[:80])
        who.update(admin=False, role="admin")
        resp = await server.http_admin_updates_status(object())
        check("an admin role whose credential lacks admin power is refused, with no schema state (1.27.0 fix pass)",
              resp.status == 403 and "schema" not in resp.text, resp.text[:80])
    finally:
        (server.authenticate_request, server.update_manager.check_all, server.db.get_user_by_id,
         server.db.migration_failures, server.db.migration_failure_total) = saved

    # ---- tolerated errors with REAL SQLite exceptions --------------------------------------
    def real_error(stmt, setup="CREATE TABLE t (a)", times=2):
        c = sqlite3.connect(":memory:")
        try:
            c.execute(setup)
            err = None
            for _ in range(times):
                try:
                    c.execute(stmt)
                except sqlite3.OperationalError as e:
                    err = e
            return err
        finally:
            c.close()

    forms = [
        "ALTER TABLE t ADD COLUMN c TEXT", "ALTER TABLE t ADD c TEXT", 'ALTER TABLE t ADD COLUMN "c" TEXT',
        "ALTER TABLE t ADD COLUMN `c` TEXT", "ALTER TABLE t ADD COLUMN [c] TEXT", "ALTER TABLE t ADD COLUMN 'c' TEXT",
        'ALTER TABLE t ADD COLUMN "b c" TEXT', "ALTER TABLE main.t ADD COLUMN C TEXT", 'ALTER TABLE "T" ADD COLUMN c TEXT',
        "alter table T add column Cc text", "/* x */ ALTER TABLE t ADD COLUMN c TEXT",
        "-- x\nALTER TABLE t ADD COLUMN c TEXT", "ALTER TABLE t /* x */ ADD COLUMN c TEXT",
        "CREATE TABLE zz (a)", 'CREATE TABLE "ZZ" (a)', "CREATE TABLE `zz` (a)", "CREATE TABLE [zz] (a)",
        "CREATE TABLE main.zz (a)", 'CREATE TABLE main."Zz" (a)', "CREATE TABLE Zz(a)", "-- c\nCREATE TABLE zz (a)",
        "CREATE INDEX ix ON t(a)", 'CREATE UNIQUE INDEX "Ix" ON t(a)', "CREATE INDEX main.ix ON t(a)",
        "CREATE INDEX IX ON t (a)", "CREATE TRIGGER tr AFTER INSERT ON t BEGIN SELECT 1; END",
        "CREATE TRIGGER main.Tr AFTER INSERT ON t BEGIN SELECT 1; END", "CREATE VIEW vv AS SELECT 1",
        'CREATE VIEW "VV" AS SELECT 1', "CREATE VIRTUAL TABLE v USING fts5(x)", "CREATE VIRTUAL TABLE V USING fts5(x)",
    ]
    wrong = []
    for stmt in forms:
        err = real_error(stmt)
        if err is None:
            wrong.append((stmt, "no error on the second run"))
        elif not migration_error_tolerated(stmt, err):
            wrong.append((stmt, str(err)))
    check("a genuine 'already there' error is tolerated in every spelling of the statement", not wrong, str(wrong))

    other_table = real_error("CREATE TABLE other (a)")
    dup_col = real_error("ALTER TABLE t ADD COLUMN c TEXT")
    no_table = real_error("ALTER TABLE nope ADD COLUMN c TEXT", times=1)
    other_index = real_error("CREATE INDEX other_ix ON t(a)")
    neg = [("CREATE TABLE zz (a)", other_table), ("CREATE TABLE zz (a)", no_table),
           ("ALTER TABLE t ADD COLUMN d TEXT", dup_col), ("ALTER TABLE t ADD COLUMN c TEXT", other_table),
           ("CREATE INDEX ix ON t(a)", other_index), ("CREATE INDEX other_ix ON t(a)", other_table),
           ('CREATE TABLE "ZZ" (a)', other_table), ("CREATE TRIGGER tr AFTER INSERT ON t BEGIN SELECT 1; END", other_index)]
    check("the same words for another object, or another error, are not tolerated",
          all(e is not None and not migration_error_tolerated(s_, e) for s_, e in neg),
          str([(s_[:30], str(e)) for s_, e in neg if e is None or migration_error_tolerated(s_, e)]))

    # ---- tolerated errors ------------------------------------------------------------------
    O = sqlite3.OperationalError
    cases = [
        ("ALTER TABLE services ADD COLUMN plugin TEXT", O("duplicate column name: plugin"), True),
        ("ALTER TABLE services ADD COLUMN plugin TEXT", O("duplicate column name: other"), False),
        ("alter table services add plugin text", O("duplicate column name: plugin"), True),
        ("CREATE INDEX idx_a ON t(c)", O("index idx_a already exists"), True),
        ("CREATE INDEX idx_a ON t(c)", O("index idx_b already exists"), False),
        ("CREATE INDEX idx_a ON t(c)", O("table idx_a already exists"), False),
        ("CREATE UNIQUE INDEX IF NOT EXISTS idx_a ON t(c)", O("index idx_a already exists"), True),
        ("CREATE TABLE zz (a INTEGER)", O("table other already exists"), False),
        ("CREATE TABLE zz (a INTEGER)", O("table zz already exists"), True),
        ("CREATE VIRTUAL TABLE v USING fts5(x)", O("table v already exists"), True),
        ("CREATE TABLE zz (a INTEGER, a TEXT)", O("duplicate column name: a"), False),
        ("ALTER TABLE t ADD COLUMN c TEXT", O("no such table: t"), False),
        ("ALTER TABLE t ADD COLUMN c TEXT", O("table t already exists"), False),
        ("INSERT OR IGNORE INTO x VALUES (1)", O("index i already exists"), False),
        ("CREATE INDEX idx_a ON t(c)", RuntimeError("index idx_a already exists"), False),
    ]
    bad_cases = [(s[:40], str(e), want) for s, e, want in cases if migration_error_tolerated(s, e) != want]
    check("tolerated-error matching names the very object", not bad_cases, str(bad_cases))

    # every shipped statement is accepted on a second run (nothing would show red on a clean install)
    pend = []
    c = sqlite3.connect(os.path.join(tmp, "fail.db"))
    for i, stmt in enumerate(MIGRATIONS):
        try:
            c.execute(stmt)
        except Exception as e:
            if not migration_error_tolerated(stmt, e):
                pend.append((i, stmt[:50], str(e)))
    c.close()
    check("every shipped MIGRATIONS statement re-runs without a counted failure", not pend, str(pend[:3]))


try:
    asyncio.run(main(TMP))
except Exception:
    traceback.print_exc()
    check("the run ended without an exception", False, "see the traceback above")
finally:
    signal.alarm(0)
    shutil.rmtree(TMP, ignore_errors=True)

if failures:
    print(f"\ntest_schema_state: {len(failures)} FAILED: " + "; ".join(failures))
    sys.exit(1)
print("\ntest_schema_state: all checks passed")
