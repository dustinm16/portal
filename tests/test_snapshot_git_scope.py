"""A snapshot never touches a git repository that is not the installation itself (1.27.0).

create_snapshot used to run `git stash push` in the installation directory whatever it was: an install unpacked inside
somebody's repository (no .git of its own) made git walk up and stash the parent's uncommitted work. Now every git use
(version, Apply, snapshot) needs has_git_checkout(): the installation directory has a .git that git accepts as a
repository (or a worktree's .git file naming an existing folder).

Real git on throwaway repositories under a temporary directory; nothing outside it is touched.
Run: venv/bin/python tests/test_snapshot_git_scope.py
"""
import asyncio
import os
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import update_manager as um  # noqa: E402
import vod_staging  # noqa: E402

vod_staging.TEMP_ROOTS = ()
failures = []


def check(name, ok, detail=""):
    print(("ok:   " if ok else "FAIL: ") + name + (f"  ({detail})" if detail and not ok else ""), flush=True)
    if not ok:
        failures.append(name)


def git(cwd, *args):
    env = {**os.environ, "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_SYSTEM": "/dev/null"}
    return subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid", *args], cwd=cwd, env=env,
                          capture_output=True, text=True, check=True).stdout


def point(app: Path):
    um.PORTAL_DIR = app
    um.BACKUPS_DIR = app / "backups"
    um.SNAPSHOTS_DIR = um.BACKUPS_DIR / "snapshots"
    um.HISTORY_FILE = um.BACKUPS_DIR / "update_history.jsonl"


saved = {n: getattr(um, n) for n in ("PORTAL_DIR", "BACKUPS_DIR", "SNAPSHOTS_DIR", "HISTORY_FILE")}


async def snapshot(app: Path):
    await asyncio.sleep(1.1)      # the snapshot id is the second
    point(app)
    return await um.create_snapshot("test", db_path=str(app / "missing.db"))


with tempfile.TemporaryDirectory(prefix="gitscope_") as tmp:
    tmp = Path(tmp)
    outer = tmp / "outer"
    outer.mkdir()
    git(outer, "init", "-q")
    (outer / "work.txt").write_text("v1\n")
    git(outer, "add", "work.txt")
    git(outer, "commit", "-q", "-m", "first")
    git(outer, "tag", "v9.9.9")
    (outer / "work.txt").write_text("v2 uncommitted work of somebody else\n")

    def outer_state():
        return (git(outer, "status", "--porcelain"), git(outer, "stash", "list"), (outer / "work.txt").read_text())

    before = outer_state()
    check("setup: the outer repository has an uncommitted change", before[0].strip().startswith("M work.txt"), before)

    # an install inside the outer repository, no .git of its own
    inner = outer / "portal"
    inner.mkdir()
    (inner / "server.py").write_text("print('x')\n")
    (inner / "VERSION").write_text("1.26.3\n")
    before = outer_state()          # with the install's own (untracked) files
    point(inner)
    check("an install inside someone's repository has no git checkout", um.has_git_checkout() is False)
    meta = asyncio.run(snapshot(inner))
    check("snapshot there: nothing is stashed and the outer work is untouched",
          outer_state() == before and meta["git_stash_ref"] is None, (outer_state(), meta["git_stash_ref"]))
    check("the version there comes from VERSION, not from the outer repository's tag",
          asyncio.run(um._get_portal_version()) == "v1.26.3")
    try:
        asyncio.run(um.start_apply("portal", "v1.27.0"))
        refused = False
    except um.NoGitCheckout:
        refused = True
    check("Apply there is refused", refused)

    # a stray, empty .git folder is not a repository either: git would still walk up
    (inner / ".git").mkdir()
    check("an empty .git folder is not a git checkout", um.has_git_checkout() is False)
    meta = asyncio.run(snapshot(inner))
    check("snapshot with an empty .git: still nothing stashed in the outer repository",
          outer_state() == before and meta["git_stash_ref"] is None, (outer_state(), meta["git_stash_ref"]))
    (inner / ".git").rmdir()

    # worktree style .git file
    (inner / ".git").write_text(f"gitdir: {tmp / 'nowhere'}\n")
    check("a .git file naming a missing folder is not a git checkout", um.has_git_checkout() is False)
    (inner / ".git").write_text(f"gitdir: {outer / '.git'}\n")
    check("a .git file naming an existing git folder is one", um.has_git_checkout() is True)
    (inner / ".git").unlink()

    # control: a real checkout of its own does get its dirty changes stashed (the snapshot's long-standing behaviour)
    own = tmp / "own"
    own.mkdir()
    git(own, "init", "-q")
    (own / "server.py").write_text("print(1)\n")
    git(own, "add", "server.py")
    git(own, "commit", "-q", "-m", "first")
    (own / "server.py").write_text("print(2)\n")
    point(own)
    check("a real checkout counts", um.has_git_checkout() is True)
    meta = asyncio.run(snapshot(own))
    check("control: in a real checkout the snapshot still stashes its own dirty change",
          meta["git_stash_ref"] is not None and "portal-snapshot" in git(own, "stash", "list"), meta["git_stash_ref"])
    check("and the outer repository was never involved", outer_state() == before)

for n, v in saved.items():
    setattr(um, n, v)
if failures:
    print(f"\n{len(failures)} failed")
    sys.exit(1)
print("\nall passed")
