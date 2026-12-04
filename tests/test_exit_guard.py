"""Every certificate and TLS test exits non-zero on a crash and on a failed check, whatever its own ending does.

tests/exit_guard.py is installed by each of these test files. This test (like tests/test_harness_failure_exit.py for the
harness) runs each file with PORTAL_TEST_INJECT set and proves the exit status:
  crash   an uncaught exception in the main thread           -> non-zero
  thread  an uncaught exception in a thread, a calm sys.exit(0) -> non-zero (Python alone would exit 0)
  fail    a failed check, then sys.exit(0)                    -> non-zero
and that a file with nothing injected does not need the guard to fail (a control script). It also checks that no file in
the set was left without the guard, so a new test file of the family cannot silently skip it.

Run: venv/bin/python -B tests/test_exit_guard.py
"""

import os
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
failures = []


def check(name, passed, detail=""):
    print(("ok:   " if passed else "FAIL: ") + name + (f"  ({detail})" if detail and not passed else ""), flush=True)
    if not passed:
        failures.append(name)


sys.path.insert(0, str(HERE))
import exit_guard  # noqa: E402

exit_guard.install(failures, "test_exit_guard")

FAMILY = sorted(set(HERE.glob("test_cert_*.py")) | set(HERE.glob("test_tls_*.py")) | {HERE / "test_transport_ui.py", HERE / "test_ca_ui.py"})
check("the family has the certificate, TLS and transport tests", len(FAMILY) >= 15, str(len(FAMILY)))

for path in FAMILY:
    src = path.read_text(encoding="utf-8")
    check(f"{path.name} installs the exit guard", "exit_guard.install(" in src)

# the controls: the guard does not fail a clean process, and it does fail each bad ending
with tempfile.TemporaryDirectory(prefix="exit-guard-") as d:
    script = Path(d) / "probe.py"
    script.write_text(
        "import sys\nsys.path.insert(0, %r)\nimport exit_guard\nfailures = []\nexit_guard.install(failures, 'probe')\n"
        "print('body ran')\n" % str(HERE))
    for mode, want_zero in (("", True), ("crash", False), ("thread", False), ("fail", False)):
        r = subprocess.run([sys.executable, "-B", str(script)], capture_output=True, text=True, timeout=60,
                           env=dict(os.environ, PORTAL_TEST_INJECT=mode))
        check(f"control probe with inject={mode or 'nothing'}: exit status {'0' if want_zero else 'non-zero'}",
              (r.returncode == 0) == want_zero, f"rc={r.returncode} {r.stdout[-200:]} {r.stderr[-200:]}")
    # without the guard a thread crash really would exit 0 (why the guard exists)
    bare = Path(d) / "bare.py"
    bare.write_text("import threading\nt = threading.Thread(target=lambda: 1/0)\nt.start()\nt.join()\n")
    r = subprocess.run([sys.executable, "-B", str(bare)], capture_output=True, text=True, timeout=60)
    check("without the guard a crashed thread exits 0 (the case it closes)", r.returncode == 0 and "ZeroDivisionError" in r.stderr, f"rc={r.returncode}")

for path in FAMILY:
    for mode in ("crash", "thread", "fail"):
        r = subprocess.run([sys.executable, "-B", str(path)], capture_output=True, text=True, timeout=300, cwd=str(ROOT),
                           env=dict(os.environ, PORTAL_TEST_INJECT=mode))
        check(f"{path.name} with an injected {mode}: exits non-zero", r.returncode != 0, f"rc={r.returncode} {(r.stdout + r.stderr)[-200:]}")

if failures:
    print(f"\ntest_exit_guard: {len(failures)} FAILED: " + "; ".join(failures))
    sys.exit(1)
print("\ntest_exit_guard: all checks passed")
