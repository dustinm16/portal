"""A shared exit guard for the certificate and TLS tests. Not a test.

Every such test calls `exit_guard.install(failures, name)` right after it makes its `failures` list. From then on the
process exits non-zero when ANY of these happens, whatever the test's own ending does:

* an uncaught exception in the main thread (the traceback is printed and the exit status is 1);
* an uncaught exception in another thread (Python prints it and carries on with exit status 0 unless something stops
  that: the guard records it and forces 1 at exit);
* a failed check left in `failures` when the interpreter exits, even if the code path ended with sys.exit(0).

tests/test_exit_guard.py runs every guarded test file with PORTAL_TEST_INJECT set to prove each path:
  crash   an uncaught exception in the main thread
  thread  an uncaught exception in a thread, then a clean-looking end
  fail    a failed check, then sys.exit(0)
"""
import atexit
import os
import sys
import threading
import traceback

_state = {"failures": None, "name": "", "crashed": False}


def _flush():
    try:
        sys.stdout.flush()
        sys.stderr.flush()
    except Exception:
        pass


def _main_hook(exc_type, exc, tb):
    traceback.print_exception(exc_type, exc, tb)
    print("\nFAIL: %s crashed: %s: %s" % (_state["name"], exc_type.__name__, exc), flush=True)
    _flush()
    os._exit(1)


def _thread_hook(args):
    _state["crashed"] = True
    print("\nFAIL: %s: an uncaught exception in thread %s" % (_state["name"], getattr(args.thread, "name", "?")), flush=True)
    traceback.print_exception(args.exc_type, args.exc_value, args.exc_traceback)
    _flush()


def _at_exit():
    if _state["crashed"] or _state["failures"]:
        what = "a thread crashed" if _state["crashed"] else "%d check(s) failed" % len(_state["failures"])
        print("\n%s: exiting 1 because %s" % (_state["name"], what), flush=True)
        _flush()
        os._exit(1)


def install(failures, name):
    _state.update(failures=failures, name=name, crashed=False)
    sys.excepthook = _main_hook
    threading.excepthook = _thread_hook
    atexit.register(_at_exit)
    mode = os.environ.get("PORTAL_TEST_INJECT", "")
    if mode == "crash":
        raise RuntimeError("injected crash")
    if mode == "thread":
        t = threading.Thread(target=lambda: 1 / 0, name="injected")
        t.start()
        t.join()
        sys.exit(0)
    if mode == "fail":
        failures.append("injected failure")
        sys.exit(0)
