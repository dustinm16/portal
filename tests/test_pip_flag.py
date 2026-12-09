"""Every pip command the portal starts carries --disable-pip-version-check.

Without it pip makes an extra request to PyPI of its own after the command (its self-update check), which the text
"what a check sends" (README, Staying up to date) does not describe. Checked three ways: a scan of the source for every
list that starts a pip command (update_manager.py, setup.py, any other Python file at the top level and the
installer script), the argument lists the Apply code really runs (the commands are recorded, not run), and the README
sentence.

Run: venv/bin/python -B tests/test_pip_flag.py   (exit code 0 means pass)
"""
import ast
import asyncio
import os
import re
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))
os.environ.setdefault("JWT_SECRET", "x" * 64)
import exit_guard  # noqa: E402

failures = []
exit_guard.install(failures, "test_pip_flag")

FLAG = "--disable-pip-version-check"


def check(name, cond, detail=""):
    print(("PASS  " if cond else "FAIL  ") + name + (f"  ({detail})" if detail and not cond else ""), flush=True)
    if not cond:
        failures.append(name)


def pip_lists(path):
    """(line, items) of every list literal that starts a pip command: `-m pip`, "pip"/"pip3" first, or the name pip_cmd first."""
    tree = ast.parse(path.read_text(encoding="utf-8"))
    out = []
    for node in ast.walk(tree):
        if isinstance(node, ast.List):
            consts = [e.value for e in node.elts if isinstance(e, ast.Constant) and isinstance(e.value, str)]
            first_pip_cmd = bool(node.elts) and isinstance(node.elts[0], ast.Name) and node.elts[0].id == "pip_cmd"
            first_pip = bool(node.elts) and isinstance(node.elts[0], ast.Constant) and node.elts[0].value in ("pip", "pip3")
            if ("pip" in consts and "-m" in consts) or first_pip or first_pip_cmd:
                out.append((node.lineno, consts))
    return out


total = 0
for py in sorted(ROOT.glob("*.py")):
    for line, items in pip_lists(py):
        total += 1
        check(f"{py.name}:{line} pip command has {FLAG}", FLAG in items, str(items))
check("the scan found the pip commands of update_manager.py and setup.py (a scan that finds nothing proves nothing)",
      len(pip_lists(ROOT / "update_manager.py")) >= 6 and len(pip_lists(ROOT / "setup.py")) >= 4,
      f"{len(pip_lists(ROOT / 'update_manager.py'))} / {len(pip_lists(ROOT / 'setup.py'))}")

for sh in sorted(ROOT.glob("*.sh")):
    for n, line in enumerate(sh.read_text(encoding="utf-8").splitlines(), 1):
        if re.match(r"\s*(?:sudo\b.*\s)?pip3?\s+(install|download|list|wheel)\b", line):
            check(f"{sh.name}:{n} pip command has {FLAG}", FLAG in line, line)

# what the Apply code runs
import update_manager as um  # noqa: E402

ran = []


async def fake_run(args, *a, **k):
    ran.append(list(args))
    if "freeze" in args:
        return 0, "requests==1.0\n", ""
    if "list" in args:
        return 0, '[{"name": "requests"}]', ""
    return 0, "Successfully installed requests-2\n", ""


async def fake_hist(entry):
    pass


tmp = Path(tempfile.mkdtemp(prefix="pipflag_"))
saved = (um._run_cmd, um._record_history, um.PORTAL_DIR)
um._run_cmd, um._record_history, um.PORTAL_DIR = fake_run, fake_hist, tmp
try:
    asyncio.run(um._apply_pip_update({"id": "j", "log": []}, None))
    asyncio.run(um._apply_pip_update({"id": "j", "log": []}, "requests,idna"))
finally:
    um._run_cmd, um._record_history, um.PORTAL_DIR = saved
    for f in tmp.iterdir():
        f.unlink()
    tmp.rmdir()
check("Apply ran the list, the upgrade and the freeze (and nothing else)",
      sorted({a[a.index("pip") + 1] for a in ran}) == ["freeze", "install", "list"], str(ran))
check("every pip command Apply really ran has the flag", ran and all(FLAG in a for a in ran), str(ran))
check("the flag comes before the -- that ends the options of the upgrade",
      all(a.index(FLAG) < a.index("--") for a in ran if "install" in a), str(ran))

readme = (ROOT / "README.md").read_text(encoding="utf-8")
check("the README text 'what a check sends' names the flag", FLAG in readme and "no request of its own to look for a newer pip" in readme)

if failures:
    print(f"\ntest_pip_flag: {len(failures)} FAILED: " + "; ".join(failures))
    sys.exit(1)
print("\ntest_pip_flag: all checks passed")
