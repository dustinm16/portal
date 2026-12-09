"""Member uploads are private files: what the portal writes under static/uploads is 0700 (folders) and 0600 (files)
from the moment it exists, and a bounded pass at start tightens what older releases wrote with the process umask
(0755 folders and 0644 files, readable by every local account).

Everything that reads the tree is the portal process itself (the signed-in uploads route, the public emotes route,
the thumbnail check, the backup archiver); no web server or MediaMTX is given a path under it.

Standard library only. The pass never follows a link (the uploads folder itself, and the folder `static` it sits in, are
opened with O_NOFOLLOW: when either is a link the whole pass is skipped), leaves a regular file that has more than one
name (a hard link may be a file outside the tree) as it is, never adds a permission bit, never changes an owner, and only
looks below the uploads root it is given. Run as root it tightens every folder and regular file whatever its owner (the
usual installation: the portal runs as root and the folder belongs to the account that installed it); run as any other
user it tightens what that user owns and counts the rest as not owned.
"""
import errno
import os
import stat
from pathlib import Path

DIR_MODE = 0o700
FILE_MODE = 0o600
DEFAULT_CAP = 500_000          # entries looked at in one pass
MAX_DEPTH = 32                 # folders below the root that are entered
MARKER_SETTING = "uploads_private_pass_done"

_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_CLOEXEC = getattr(os, "O_CLOEXEC", 0)


def make_dir(path) -> None:
    """Create `path` and any missing parents, every one 0700 whatever the umask (umask only removes bits; an existing
    folder is not changed here)."""
    path = os.fspath(path)
    missing = []
    p = path
    while p and not os.path.lexists(p):
        parent = os.path.dirname(p)
        if parent == p:
            break
        missing.append(p)
        p = parent
    for q in reversed(missing):
        try:
            os.mkdir(q, DIR_MODE)
        except FileExistsError:
            pass


def open_new(path):
    """Open a NEW file for writing, 0600 from creation (never an existing file, never through a link). Returns a
    binary file object."""
    fd = os.open(os.fspath(path), os.O_WRONLY | os.O_CREAT | os.O_EXCL | _NOFOLLOW | _CLOEXEC, FILE_MODE)
    return os.fdopen(fd, "wb")


def _wide(mode: int) -> bool:
    return bool(mode & 0o077)


def root_is_link(root, below=None) -> bool:
    """True when `root`, or a folder between `below` and `root`, is a symbolic link (the folders above `below` are the
    installation's own and may be reached through links). Without `below` only `root` itself is looked at. A path that
    is not under `below` counts as a link: nothing is guessed about it."""
    root = Path(os.fspath(root))
    paths = [root]
    if below is not None:
        try:
            rel = root.relative_to(Path(os.fspath(below)))
        except ValueError:
            return True
        paths = [Path(os.fspath(below)).joinpath(*rel.parts[:i + 1]) for i in range(len(rel.parts))]
    for p in paths:
        try:
            if stat.S_ISLNK(os.lstat(p).st_mode):
                return True
        except OSError:
            return False
    return False


def _open_root(root, below=None) -> int:
    """Open the uploads folder as a directory descriptor without following a link in its last component, nor in any
    component between `below` and it (each is opened relative to the one before). Raises OSError when one is a link
    or not a folder."""
    flags = os.O_RDONLY | os.O_DIRECTORY | _NOFOLLOW | _CLOEXEC
    root = Path(os.fspath(root))
    if below is None:
        return os.open(root, flags)
    try:
        rel = root.relative_to(Path(os.fspath(below)))
    except ValueError:
        raise OSError(errno.ENOTDIR, "not under the installation folder")
    fd = os.open(os.fspath(below), os.O_RDONLY | os.O_DIRECTORY | _CLOEXEC)
    try:
        for part in rel.parts:
            nxt = os.open(part, flags, dir_fd=fd)
            os.close(fd)
            fd = nxt
        return fd
    except BaseException:
        os.close(fd)
        raise


def cheap_check(root, uid=None, any_owner=None, below=None) -> bool:
    """True when the root folder and its direct sub folders (chat, emotes, thumbnails) are already private (or not
    ours to change): the check later starts make once the full pass has run. A root that is a link (or not a folder)
    is not looked into: nothing there is ours to change."""
    uid = os.geteuid() if uid is None else uid
    if any_owner is None:
        any_owner = os.geteuid() == 0
    try:
        root_fd = _open_root(root, below)
    except OSError:
        return True
    try:
        sts = [os.fstat(root_fd)]
        for name in os.listdir(root_fd):
            try:
                st = os.lstat(name, dir_fd=root_fd)
            except OSError:
                continue
            if stat.S_ISDIR(st.st_mode):
                sts.append(st)
        for st in sts:
            if stat.S_ISDIR(st.st_mode) and (any_owner or st.st_uid == uid) and _wide(st.st_mode):
                return False
    except OSError:
        return True
    finally:
        os.close(root_fd)
    return True


def tighten_tree(root, uid=None, cap: int = DEFAULT_CAP, any_owner=None, below=None) -> dict:
    """Remove the group and other bits of every folder and regular file below (and including) `root`. With `any_owner`
    (default: the effective user is root) the owner does not matter; otherwise only entries owned by `uid` (default:
    the effective user) are changed and the others are counted in "not_owned". Links are skipped, nothing is followed,
    no bit is ever added, no owner is ever changed.

    Every entry is opened with O_NOFOLLOW relative to the descriptor of its folder and changed through its own
    descriptor (fchmod), never by path, so a folder swapped for a link during the pass cannot send the change out of the
    root. A regular file with more than one name is left as it is and counted in "multi_name". `root` is opened with
    O_NOFOLLOW (and every folder between `below` and it, when `below` is given): when it is a link, or not a folder,
    nothing is done and "linked" is True. Returns {"changed", "seen", "skipped", "not_owned", "multi_name", "capped",
    "any_owner", "linked"}; `capped` is True when `cap` entries were looked at and the rest was left alone."""
    if any_owner is None:
        any_owner = os.geteuid() == 0
    uid = os.geteuid() if uid is None else uid
    out = {"changed": 0, "seen": 0, "skipped": 0, "not_owned": 0, "multi_name": 0, "capped": False,
           "any_owner": bool(any_owner), "linked": False}
    try:
        root_fd = _open_root(root, below)
    except OSError:
        out["linked"] = os.path.lexists(root)
        return out
    try:
        _fix_fd(root_fd, uid, any_owner, out)
        _walk(root_fd, uid, any_owner, cap, out, 0)
    finally:
        os.close(root_fd)
    return out


def _fix_fd(fd: int, uid: int, any_owner: bool, out: dict) -> None:
    st = os.fstat(fd)
    if not (stat.S_ISDIR(st.st_mode) or stat.S_ISREG(st.st_mode)):
        out["skipped"] += 1
        return
    if stat.S_ISREG(st.st_mode) and st.st_nlink > 1:
        out["multi_name"] += 1
        return
    if not any_owner and st.st_uid != uid:
        out["not_owned"] += 1
        return
    mode = stat.S_IMODE(st.st_mode)
    new = mode & ~0o077
    if new != mode:
        os.fchmod(fd, new)
        out["changed"] += 1


def _walk(dir_fd: int, uid: int, any_owner: bool, cap: int, out: dict, depth: int) -> None:
    try:
        names = os.listdir(dir_fd)
    except OSError:
        return
    for name in names:
        if out["seen"] >= cap:
            out["capped"] = True
            return
        out["seen"] += 1
        try:
            st = os.lstat(name, dir_fd=dir_fd)
        except OSError:
            continue
        if stat.S_ISLNK(st.st_mode) or not (stat.S_ISDIR(st.st_mode) or stat.S_ISREG(st.st_mode)):
            out["skipped"] += 1
            continue
        flags = os.O_RDONLY | _NOFOLLOW | _CLOEXEC | getattr(os, "O_NONBLOCK", 0)
        if stat.S_ISDIR(st.st_mode):
            flags |= os.O_DIRECTORY
        try:
            fd = os.open(name, flags, dir_fd=dir_fd)
        except OSError:
            out["skipped"] += 1
            continue
        try:
            try:
                _fix_fd(fd, uid, any_owner, out)
            except OSError:
                out["skipped"] += 1
            if stat.S_ISDIR(st.st_mode) and depth < MAX_DEPTH:
                _walk(fd, uid, any_owner, cap, out, depth + 1)
                if out["capped"]:
                    return
        finally:
            os.close(fd)
