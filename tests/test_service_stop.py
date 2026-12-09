"""Stopping a managed service is bounded: SIGTERM first, then SIGKILL to the whole process group
after the wait, a log line when it came to that, and nothing left behind. Portal shutdown stops
every service side by side and finishes inside a ceiling even when all of them ignore SIGTERM.

The children are small Python scripts: one that ignores SIGTERM and forks a grandchild that does
the same (the uWSGI worker that hangs on exit), one that exits on SIGTERM but leaves such a
grandchild behind holding the output pipes, one that behaves.

Run: venv/bin/python tests/test_service_stop.py
"""

import asyncio
import logging
import os
import shutil
import signal
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
os.environ.setdefault("JWT_SECRET", "x" * 64)

from services import ServiceManager  # noqa: E402
from services.base import ManagedService, ServiceInfo  # noqa: E402

failures = []


def check(name, passed, detail=""):
    print(("ok:   " if passed else "FAIL: ") + name + (f"  ({detail})" if detail and not passed else ""), flush=True)
    if not passed:
        failures.append(name)


GRANDCHILD = "import signal,time;signal.signal(signal.SIGTERM,signal.SIG_IGN);time.sleep(300)"

# Ignores SIGTERM, forks a grandchild that ignores it too, writes "<own pid> <grandchild pid>" to the
# file named by its first argument.
STUBBORN = f"""
import os, signal, subprocess, sys, time
signal.signal(signal.SIGTERM, signal.SIG_IGN)
g = subprocess.Popen([sys.executable, "-c", {GRANDCHILD!r}])
open(sys.argv[1] + ".tmp", "w").write(f"{{os.getpid()}} {{g.pid}}"); os.rename(sys.argv[1] + ".tmp", sys.argv[1])
time.sleep(300)
"""

# Exits on SIGTERM but leaves a SIGTERM-proof grandchild in the group, holding the pipes.
LEAVER = f"""
import os, signal, subprocess, sys, time
g = subprocess.Popen([sys.executable, "-c", {GRANDCHILD!r}])
open(sys.argv[1] + ".tmp", "w").write(f"{{os.getpid()}} {{g.pid}}"); os.rename(sys.argv[1] + ".tmp", sys.argv[1])
signal.signal(signal.SIGTERM, lambda *a: os._exit(0))
time.sleep(300)
"""

POLITE = """
import os, signal, sys, time
signal.signal(signal.SIGTERM, lambda *a: os._exit(0))
open(sys.argv[1] + ".tmp", "w").write(f"{os.getpid()} 0"); os.rename(sys.argv[1] + ".tmp", sys.argv[1])
time.sleep(300)
"""


# Dies by itself (exit 3) after a moment, leaving a SIGTERM-proof grandchild that holds the pipes.
CRASHER = f"""
import os, subprocess, sys, time
g = subprocess.Popen([sys.executable, "-c", {GRANDCHILD!r}])
open(sys.argv[1] + ".tmp", "w").write(f"{{os.getpid()}} {{g.pid}}"); os.rename(sys.argv[1] + ".tmp", sys.argv[1])
time.sleep(0.3)
os._exit(3)
"""

# Exits by itself at once, nothing left behind.
QUICK = """
import os, sys
open(sys.argv[1] + ".tmp", "w").write(f"{os.getpid()} 0"); os.rename(sys.argv[1] + ".tmp", sys.argv[1])
"""


class Capture(logging.Handler):
    def __init__(self):
        super().__init__(logging.DEBUG)
        self.lines = []

    def emit(self, record):
        self.lines.append((record.levelname, record.getMessage()))


class FakeDb:
    def __init__(self):
        self.logs = []
        self.status = {}

    async def add_service_log(self, sid, message, level="info"):
        self.logs.append((level, message))

    async def update_service_process_status(self, sid, status, pid=None, error_message=None):
        self.status[sid] = status


class Script(ManagedService):
    """A service whose process is a Python script."""

    SCRIPT = POLITE
    STOP_WAIT = 1.0

    @classmethod
    def get_info(cls):
        return ServiceInfo(name="script", display_name="Script", description="", version="1")

    @property
    def binary_name(self):
        return "python"

    async def generate_config_file(self):
        return ""

    async def health_check(self):
        return True

    def get_command(self):
        return [sys.executable, "-c", self.SCRIPT, self.pid_file()]

    def pid_file(self):
        return str(Path(self.config_path).with_suffix(".pids"))

    async def stop(self, timeout=None):
        return await super().stop(self.STOP_WAIT if timeout is None else timeout)


class Stubborn(Script):
    SCRIPT = STUBBORN


class Leaver(Script):
    SCRIPT = LEAVER


class Crasher(Script):
    SCRIPT = CRASHER


class Quick(Script):
    SCRIPT = QUICK


class Hangs(Stubborn):
    """A stop that never returns (the manager's ceiling has to cope)."""

    async def stop(self, timeout=None):
        await asyncio.sleep(3600)


def make(cls, sid, tmp, db):
    svc = cls({"id": sid, "name": f"s{sid}", "config": {}, "config_path": str(Path(tmp) / f"c{sid}.conf")})
    svc._db = db
    return svc


def alive(pid):
    if pid <= 0:
        return False
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    try:  # a zombie is dead for our purposes
        return Path(f"/proc/{pid}/stat").read_text().rsplit(") ", 1)[1][0] != "Z"
    except (OSError, IndexError):
        return False


async def pids_of(svc):
    path = Path(svc.pid_file())
    for _ in range(200):
        if path.exists():
            own, grand = (int(x) for x in path.read_text().split())
            return own, grand
        await asyncio.sleep(0.05)
    raise AssertionError("the script did not report its pids")


async def gone(*pids, within=2.0):
    end = time.monotonic() + within
    while time.monotonic() < end:
        if not any(alive(p) for p in pids):
            return True
        await asyncio.sleep(0.05)
    return not any(alive(p) for p in pids)


async def body(tmp, leftovers):
    my_group = os.getpgrp()

    cap = Capture()
    logging.getLogger("portal.services").addHandler(cap)

    # 1. Child and grandchild both ignore SIGTERM
    db = FakeDb()
    svc = make(Stubborn, 1, tmp, db)
    ok, err = await svc.start()
    check("stubborn service starts", ok, err)
    own, grand = await pids_of(svc)
    leftovers += [own, grand]
    check("the service runs in its own process group, not the portal's",
          os.getpgid(own) == own and os.getpgid(own) != my_group and os.getpgid(grand) == own,
          f"{os.getpgid(own)} / {my_group}")
    t0 = time.monotonic()
    ok, err = await asyncio.wait_for(svc.stop(), 20)
    took = time.monotonic() - t0
    check("stop returns ok when the child ignores SIGTERM", ok, err)
    check("stop is bounded by the wait plus a little", took < svc.STOP_WAIT + 3.0, f"{took:.1f} s")
    check("the child and its grandchild are gone", await gone(own, grand), f"{alive(own)} {alive(grand)}")
    check("the portal's own group is untouched", os.getpgrp() == my_group)
    check("the escalation is logged as a warning naming SIGKILL",
          any(lvl == "warn" and "SIGKILL" in m for lvl, m in db.logs), db.logs)
    check("... and in the portal's own log (the journal)",
          any(lvl == "WARNING" and "SIGKILL" in m and "s1" in m for lvl, m in cap.lines), cap.lines)
    check("the service ends stopped, without a process", svc.status == "stopped" and svc.process is None)
    check("the database sees it stopped", db.status.get(1) == "stopped", db.status)
    check("nothing marked it as a crash", not any("exited with code" in m for _, m in db.logs), db.logs)

    # 2. The child exits on SIGTERM, a grandchild stays behind holding the pipes
    db = FakeDb()
    svc = make(Leaver, 2, tmp, db)
    ok, err = await svc.start()
    own, grand = await pids_of(svc)
    leftovers += [own, grand]
    t0 = time.monotonic()
    ok, err = await asyncio.wait_for(svc.stop(), 20)
    took = time.monotonic() - t0
    check("stop returns ok when a grandchild outlives the child", ok, err)
    check("... and well before the wait is over", took < svc.STOP_WAIT, f"{took:.1f} s")
    check("the grandchild left behind is killed", await gone(own, grand), f"{alive(grand)}")
    check("the leftover is logged", any("left processes" in m for _, m in db.logs), db.logs)

    # 3. A well-behaved child: no escalation, no kill line
    db = FakeDb()
    svc = make(Script, 3, tmp, db)
    await svc.start()
    own, _ = await pids_of(svc)
    leftovers.append(own)
    t0 = time.monotonic()
    ok, err = await asyncio.wait_for(svc.stop(), 20)
    check("a polite child stops at once", ok and time.monotonic() - t0 < 1.0, f"{time.monotonic() - t0:.1f} s")
    check("... without a kill line", not any("SIGKILL" in m or "killed" in m for _, m in db.logs), db.logs)
    check("... and is gone", await gone(own))

    # 4. Portal shutdown: three services that ignore SIGTERM stop side by side
    db = FakeDb()
    mgr = ServiceManager(db=None)
    mgr.SHUTDOWN_STOP_CEILING = 20.0
    services = [make(Stubborn, 10 + i, tmp, db) for i in range(3)]
    all_pids = []
    for svc in services:
        mgr._services[svc.id] = svc
        await svc.start()
        all_pids += list(await pids_of(svc))
    leftovers += all_pids
    t0 = time.monotonic()
    await asyncio.wait_for(mgr.shutdown(), 40)
    took = time.monotonic() - t0
    check("shutdown with three stubborn services takes one wait, not three", took < 1.0 * 2 + 3.0, f"{took:.1f} s")
    check("shutdown leaves no process of theirs", await gone(*all_pids))

    # 5. A stop that hangs for good is cut off by the ceiling and its group killed
    db = FakeDb()
    mgr = ServiceManager(db=None)
    mgr.SHUTDOWN_STOP_CEILING = 1.0
    svc = make(Hangs, 20, tmp, db)
    mgr._services[svc.id] = svc
    await svc.start()
    own, grand = await pids_of(svc)
    leftovers += [own, grand]
    t0 = time.monotonic()
    await asyncio.wait_for(mgr.shutdown(), 20)
    took = time.monotonic() - t0
    check("a hanging stop is cut off at the ceiling", took < 4.0, f"{took:.1f} s")
    check("... and its process group is killed", await gone(own, grand))



    # 6. A child that crashed long ago: stop() must not signal its group id (it may belong to someone else now)
    calls = []
    real_killpg = os.killpg

    def spy_killpg(pgid, sig):
        calls.append((pgid, sig))
        return real_killpg(pgid, sig)
    os.killpg = spy_killpg
    stranger = None
    try:
        db = FakeDb()
        svc = make(Quick, 30, tmp, db)
        await svc.start()
        own, _ = await pids_of(svc)
        leftovers.append(own)
        end = time.monotonic() + 5
        while svc.process.returncode is None and time.monotonic() < end:
            await asyncio.sleep(0.05)
        await asyncio.sleep(1.2)                     # the exit has been seen and handled
        stranger = await asyncio.create_subprocess_exec(
            sys.executable, "-c", "import time;time.sleep(300)", start_new_session=True)
        leftovers.append(stranger.pid)
        svc._pgid = stranger.pid                     # as if the number had been handed to an unrelated group
        calls.clear()
        ok, err = await asyncio.wait_for(svc.stop(), 20)
        check("stop after the child exited by itself succeeds", ok, err)
        check("... and sends no signal to any process group", not calls, calls)
        check("... the unrelated group leader is untouched", alive(stranger.pid))
        check("... and the group is forgotten", svc._pgid is None)
    finally:
        os.killpg = real_killpg
        if stranger is not None and stranger.returncode is None:
            stranger.kill()
            await stranger.wait()

    # 7. A crash seen outside stop(): leftovers of the group die at once, and the group is forgotten
    db = FakeDb()
    svc = make(Crasher, 31, tmp, db)
    await svc.start()
    own, grand = await pids_of(svc)
    leftovers += [own, grand]
    end = time.monotonic() + 6
    while svc._pgid is not None and time.monotonic() < end:
        await asyncio.sleep(0.1)
    check("after a crash the group id is forgotten", svc._pgid is None, svc._pgid)
    check("... and what the child left in its group is killed", await gone(grand), f"{alive(grand)}")
    ok, err = await asyncio.wait_for(svc.stop(), 20)
    check("a stop after the crash still succeeds", ok, err)

    # 8. A stop that fails leaves the service able to report a later exit
    db = FakeDb()
    svc = make(Script, 32, tmp, db)
    await svc.start()
    own, _ = await pids_of(svc)
    leftovers.append(own)
    svc.KILL_WAIT_SECONDS = 0.3
    real_kill_group, real_kill = svc._kill_group, None
    svc._kill_group = lambda sig: True               # SIGKILL "goes out" but never lands: a process stuck in D state
    svc.process.kill = lambda: None
    svc.process.terminate = lambda: None
    ok, err = await asyncio.wait_for(svc.stop(timeout=0.3), 20)
    svc._kill_group = real_kill_group
    check("a stop that cannot end the process reports failure", not ok and bool(err))
    check("... and does not leave the service marked as stopping", svc._stopping is False)


async def main():
    tmp = tempfile.mkdtemp()
    leftovers = []
    try:
        await body(tmp, leftovers)
    except BaseException as e:       # a stop that hangs shows as a failed check, not a crashed test
        check("the test ran to the end", False, f"{type(e).__name__}: {e}")
    finally:
        # whatever a failed check left running
        for pid in leftovers:
            if pid > 1 and alive(pid):
                try:
                    os.kill(pid, signal.SIGKILL)
                except OSError:
                    pass
        shutil.rmtree(tmp, ignore_errors=True)
    print()
    print("FAILED" if failures else "all passed", flush=True)
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
