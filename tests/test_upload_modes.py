"""Member uploads are private (1.28.1): written 0700 / 0600 from creation, and one bounded pass at start tightens what
older releases wrote 0755 / 0644.

Checked: the helpers under umask 022 and 0 with a chmod spy; the three real upload routes (chat, emote, thumbnail) under
umask 0; the pass on a temp tree (wide modes tightened, a link to an outside file and an outside folder left alone, an
entry of another owner left alone through a patched fstat, an already tight tree untouched, no bit ever added, the cap
respected); the start function (marker, cheap check, re-run on a wide folder, cap logged and no marker); and that the
signed-in route still serves a file after the pass.

Run: venv/bin/python -B tests/test_upload_modes.py   (exit code 0 means pass)
"""
import asyncio
import logging
import os
import shutil
import signal
import stat
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import grant_harness as h  # noqa: E402
from grant_harness import check  # noqa: E402
import exit_guard  # noqa: E402
exit_guard.install(h.failures, "test_upload_modes")

import aiohttp  # noqa: E402
import server  # noqa: E402
import upload_modes as um  # noqa: E402


def mode(p):
    return stat.S_IMODE(os.lstat(p).st_mode)


class Spy:
    def __enter__(self):
        self.calls = []
        self._c, self._f = os.chmod, os.fchmod
        os.chmod = lambda *a, **k: (self.calls.append(a), self._c(*a, **k))[1]
        os.fchmod = lambda *a, **k: (self.calls.append(a), self._f(*a, **k))[1]
        return self

    def __exit__(self, *e):
        os.chmod, os.fchmod = self._c, self._f


def helpers(tmp):
    for mask in (0o022, 0o000):
        old = os.umask(mask)
        try:
            d = Path(tmp) / f"h{mask:03o}" / "uploads" / "chat"
            with Spy() as spy:
                um.make_dir(d)
                with um.open_new(d / "a.bin") as f:
                    f.write(b"x")
            check(f"umask {mask:03o}: every folder made is 0700 and the file 0600, with no chmod call",
                  mode(d) == 0o700 and mode(d.parent) == 0o700 and mode(d / "a.bin") == 0o600 and not spy.calls, (oct(mode(d)), spy.calls))
            try:
                um.open_new(d / "a.bin")
                check("a new file is never opened over an existing one", False)
            except FileExistsError:
                check("a new file is never opened over an existing one", True)
            os.symlink(d / "a.bin", d / "link")
            try:
                um.open_new(d / "link")
                check("a new file is never opened through a link", False)
            except OSError:
                check("a new file is never opened through a link", True)
        finally:
            os.umask(old)


def make_tree(base):
    base = Path(base)
    root = base / "uploads"
    for rel in ("chat/a.png", "chat/sub/deep/b.bin", "emotes/e.gif", "thumbnails/t.jpg", "top.txt"):
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(b"data")
        os.chmod(p, 0o644)
    for d in [root] + [p for p in root.rglob("*") if p.is_dir()]:
        os.chmod(d, 0o755)
    return root


def tree_modes(root):
    return {str(p.relative_to(root)): mode(p) for p in [root, *root.rglob("*")] if not p.is_symlink()}


def pass_checks(tmp):
    root = make_tree(Path(tmp) / "p1")
    outside = Path(tmp) / "p1-outside"
    outside.mkdir()
    (outside / "f.txt").write_text("o")
    os.chmod(outside, 0o755)
    os.chmod(outside / "f.txt", 0o644)
    os.symlink(outside / "f.txt", root / "chat" / "link-file")
    os.symlink(outside, root / "link-dir")
    res = um.tighten_tree(root)
    m = tree_modes(root)
    check("wide folders become 0700 and wide files 0600", all(v == (0o700 if (root / k).is_dir() else 0o600) for k, v in m.items()), str(m))
    check("every entry that was wide is counted as changed", res["changed"] == len(m) and not res["capped"], str(res))
    check("a link to an outside file and a link to an outside folder are left alone and their targets untouched",
          mode(outside) == 0o755 and mode(outside / "f.txt") == 0o644 and os.path.islink(root / "link-dir") and res["skipped"] >= 2, str(res))
    before = tree_modes(root)
    with Spy() as spy:
        res2 = um.tighten_tree(root)
    check("an already tight tree is untouched: no change, no chmod call", res2["changed"] == 0 and tree_modes(root) == before and not spy.calls, str(res2))

    # never adds a bit: a file that is 0400 or 0640 stays or loses, never gains
    root2 = make_tree(Path(tmp) / "p2")
    os.chmod(root2 / "top.txt", 0o400)
    os.chmod(root2 / "chat" / "a.png", 0o640)
    um.tighten_tree(root2)
    check("no permission bit is ever added (0400 stays 0400, 0640 becomes 0600)", mode(root2 / "top.txt") == 0o400 and mode(root2 / "chat" / "a.png") == 0o600)

    # another owner, simulated: a patched fstat reports one file as owned by someone else
    root3 = make_tree(Path(tmp) / "p3")
    other = root3 / "chat" / "a.png"
    ino = os.stat(other).st_ino
    real_fstat = os.fstat

    def fake_fstat(fd):
        st = real_fstat(fd)
        if st.st_ino == ino:
            lst = list(st)
            lst[4] = st.st_uid + 1
            return os.stat_result(lst)
        return st
    os.fstat = fake_fstat
    try:
        um.tighten_tree(root3)
    finally:
        os.fstat = real_fstat
    check("an entry another user owns is left as it is, the rest is tightened",
          mode(other) == 0o644 and mode(root3 / "chat" / "sub" / "deep" / "b.bin") == 0o600)
    root3b = make_tree(Path(tmp) / "p3b")
    res3 = um.tighten_tree(root3b, uid=os.geteuid() + 1)
    check("with a different user nothing is changed", res3["changed"] == 0 and mode(root3b / "top.txt") == 0o644, str(res3))

    # root: every owner. euid 0 and a foreign-owned file are both simulated by patching
    def foreign_fstat(target_ino):
        real = os.fstat

        def fake(fd):
            st = real(fd)
            if st.st_ino == target_ino:
                lst = list(st)
                lst[4] = st.st_uid + 1
                return os.stat_result(lst)
            return st
        return fake
    for as_root in (True, False):
        r5 = make_tree(Path(tmp) / f"p5{as_root}")
        foreign = r5 / "chat" / "a.png"
        real_fstat, real_geteuid = os.fstat, os.geteuid
        os.fstat = foreign_fstat(os.stat(foreign).st_ino)
        if as_root:
            os.geteuid = lambda: 0
        try:
            with Spy() as spy:
                res5 = um.tighten_tree(r5, uid=real_geteuid())
        finally:
            os.fstat, os.geteuid = real_fstat, real_geteuid
        if as_root:
            check("as root a foreign-owned file and folder are tightened too, nothing is counted as not owned",
                  mode(foreign) == 0o600 and res5["any_owner"] is True and res5["not_owned"] == 0 and res5["changed"] == len(tree_modes(r5)), str(res5))
        else:
            check("not as root a foreign-owned file is left as it is and counted as not owned",
                  mode(foreign) == 0o644 and res5["any_owner"] is False and res5["not_owned"] == 1, str(res5))
        fch = [c for c in spy.calls if True]
        check("every change is made through an open descriptor (fchmod on an int), never by path",
              fch and all(isinstance(c[0], int) for c in fch), str(fch[:3]))
    r6 = make_tree(Path(tmp) / "p6")
    real_geteuid = os.geteuid
    os.geteuid = lambda: 0
    try:
        check("the default owner rule follows the effective user: root means any owner", um.tighten_tree(r6, cap=1)["any_owner"] is True and um.cheap_check(r6) is False)
    finally:
        os.geteuid = real_geteuid

    # a folder swapped for a link between the listing and the open is not followed
    r7 = make_tree(Path(tmp) / "p7")
    (r7 / "swap").mkdir()
    (r7 / "swap" / "inner.txt").write_text("i")
    os.chmod(r7 / "swap" / "inner.txt", 0o644)
    os.chmod(r7 / "swap", 0o755)
    outside7 = Path(tmp) / "p7-outside"
    outside7.mkdir()
    (outside7 / "secret.txt").write_text("s")
    os.chmod(outside7, 0o755)
    os.chmod(outside7 / "secret.txt", 0o644)
    real_lstat = os.lstat
    swapped = []

    def swapping_lstat(path, *a, **k):
        st = real_lstat(path, *a, **k)
        if path == "swap" and not swapped:
            swapped.append(1)
            shutil.rmtree(r7 / "swap")
            os.symlink(outside7, r7 / "swap")
        return st
    os.lstat = swapping_lstat
    try:
        with Spy() as spy7:
            res7 = um.tighten_tree(r7, any_owner=True)
    finally:
        os.lstat = real_lstat
    check("a folder swapped for a link right after it was looked at is not followed: the folder it points to is untouched",
          swapped and os.path.islink(r7 / "swap") and mode(outside7) == 0o755 and mode(outside7 / "secret.txt") == 0o644 and res7["skipped"] >= 1, str(res7))
    check("and no change was made by path in that run", all(isinstance(c[0], int) for c in spy7.calls), str(spy7.calls[:3]))

    # cap
    root4 = make_tree(Path(tmp) / "p4")
    res4 = um.tighten_tree(root4, cap=3)
    check("the cap is respected and reported", res4["capped"] is True and res4["seen"] == 3, str(res4))
    check("cheap_check sees a wide root folder, then a tight one",
          um.cheap_check(root4) is False and (um.tighten_tree(root4) and um.cheap_check(root4)) is True)


def link_checks(tmp):
    """The uploads folder as a link, files with more than one name, and a FIFO (1.28.1 review)."""
    base = Path(tmp) / "lk"
    base.mkdir()
    outside = base / "outside"
    (outside / "chat").mkdir(parents=True)
    os.chmod(outside, 0o755)
    os.chmod(outside / "chat", 0o755)
    (outside / "chat" / "f.png").write_bytes(b"x")
    os.chmod(outside / "chat" / "f.png", 0o644)

    # static/uploads is a link: the target keeps its modes, the pass reports "linked"
    inst = base / "inst1"
    (inst / "static").mkdir(parents=True)
    os.symlink(outside, inst / "static" / "uploads")
    res = um.tighten_tree(inst / "static" / "uploads", any_owner=True, below=inst)
    check("a linked uploads folder: nothing is changed, the pass says it is linked",
          res["linked"] is True and res["changed"] == 0 and mode(outside) == 0o755 and mode(outside / "chat") == 0o755
          and mode(outside / "chat" / "f.png") == 0o644, str(res))
    res = um.tighten_tree(inst / "static" / "uploads", any_owner=True)
    check("a linked uploads folder without the `below` argument is not followed either (O_NOFOLLOW on the root)",
          res["linked"] is True and mode(outside) == 0o755 and mode(outside / "chat" / "f.png") == 0o644, str(res))
    check("cheap_check does not look into a linked uploads folder", um.cheap_check(inst / "static" / "uploads", any_owner=True, below=inst) is True
          and um.cheap_check(inst / "static" / "uploads", any_owner=True) is True)
    check("root_is_link sees the link", um.root_is_link(inst / "static" / "uploads", inst) is True)

    # static itself is a link
    inst2 = base / "inst2"
    inst2.mkdir()
    (outside / "uploads").mkdir()
    os.chmod(outside / "uploads", 0o755)
    os.symlink(outside, inst2 / "static")
    res = um.tighten_tree(inst2 / "static" / "uploads", any_owner=True, below=inst2)
    check("a linked static folder: nothing below it is changed",
          res["linked"] is True and res["changed"] == 0 and mode(outside / "uploads") == 0o755 and mode(outside / "chat" / "f.png") == 0o644, str(res))
    check("root_is_link sees a linked static folder; a real folder is not a link",
          um.root_is_link(inst2 / "static" / "uploads", inst2) is True and um.root_is_link(make_tree(base / "real"), base / "real") is False)

    # a hard link to a file outside the tree is left alone, the tree's own files are tightened
    root = make_tree(base / "hl")
    out_file = base / "hl-outside.txt"
    out_file.write_text("o")
    os.chmod(out_file, 0o644)
    os.link(out_file, root / "chat" / "hard.png")
    res = um.tighten_tree(root, any_owner=True)
    check("a file with more than one name is left as it is, the outside name keeps its mode, and it is counted",
          mode(out_file) == 0o644 and mode(root / "chat" / "hard.png") == 0o644 and res["multi_name"] == 1
          and mode(root / "chat" / "a.png") == 0o600, str(res))

    # a FIFO inside the tree: not opened blocking, not changed. The second form makes the entry look like a regular
    # file to the first look, so the open really happens (the case O_NONBLOCK is for)
    root = make_tree(base / "ff")
    fifo = root / "chat" / "pipe"
    os.mkfifo(fifo, 0o666)
    os.chmod(fifo, 0o666)

    class Hung(BaseException):         # not an OSError: the pass's own `except OSError` must not swallow the alarm
        pass

    def alarm(*a):
        raise Hung("the pass blocked on a FIFO")
    old = signal.signal(signal.SIGALRM, alarm)
    real_lstat = os.lstat
    try:
        signal.alarm(8)
        res = um.tighten_tree(root, any_owner=True)
        check("a FIFO in the tree does not block the pass and keeps its mode", mode(fifo) == 0o666 and res["skipped"] >= 1
              and mode(root / "chat" / "a.png") == 0o600, str(res))

        def fake_lstat(path, *a, **k):
            st = real_lstat(path, *a, **k)
            if path == "pipe":
                lst = list(st)
                lst[0] = stat.S_IFREG | stat.S_IMODE(st.st_mode)
                return os.stat_result(lst)
            return st
        os.lstat = fake_lstat
        res = um.tighten_tree(root, any_owner=True)
        check("a FIFO swapped in for a regular file after the first look is opened without blocking and not changed",
              mode(fifo) == 0o666 and res["skipped"] >= 1, str(res))
    except Hung as e:
        check("a FIFO does not block the pass", False, str(e))
    finally:
        os.lstat = real_lstat
        signal.alarm(0)
        signal.signal(signal.SIGALRM, old)


async def start_link_checks(env, tmp):
    """tighten_uploads_at_start with static/uploads a link: warning once, target untouched, no marker."""
    base = Path(tmp) / "slk"
    inst = base / "inst"
    (inst / "static").mkdir(parents=True)
    outside = base / "disk"
    (outside / "chat").mkdir(parents=True)
    os.chmod(outside, 0o755)
    os.chmod(outside / "chat", 0o755)
    (outside / "chat" / "f.png").write_bytes(b"x")
    os.chmod(outside / "chat" / "f.png", 0o644)
    os.symlink(outside, inst / "static" / "uploads")
    logs = []

    class Cap(logging.Handler):
        def emit(self, r):
            logs.append((r.levelno, r.getMessage()))
    cap = Cap()
    real_static = server.STATIC_DIR
    server.STATIC_DIR = inst / "static"
    logging.getLogger("portal").addHandler(cap)
    try:
        await env.db.set_setting(um.MARKER_SETTING, "")
        res = await server.tighten_uploads_at_start()
        warns = [m for lv, m in logs if lv == logging.WARNING and "is a link" in m and "left as it is" in m]
        check("start pass with a linked uploads folder: nothing ran, one warning, the target keeps its modes, no marker",
              res is None and len(warns) == 1 and mode(outside) == 0o755 and mode(outside / "chat") == 0o755
              and mode(outside / "chat" / "f.png") == 0o644 and not await env.db.get_setting(um.MARKER_SETTING), (res, logs))
        # the marker set earlier does not make a later start follow the link either
        await env.db.set_setting(um.MARKER_SETTING, "2026-01-01T00:00:00Z")
        res = await server.tighten_uploads_at_start()
        check("a linked uploads folder under an old marker is still left as it is", res is None and mode(outside) == 0o755, str(res))
        # static itself a link
        os.unlink(inst / "static" / "uploads")
        (outside / "uploads").mkdir()
        os.chmod(outside / "uploads", 0o755)
        shutil.rmtree(inst / "static")
        os.symlink(outside, inst / "static")
        await env.db.set_setting(um.MARKER_SETTING, "")
        res = await server.tighten_uploads_at_start()
        check("start pass with a linked static folder: nothing ran, the target keeps its modes",
              res is None and mode(outside / "uploads") == 0o755 and not await env.db.get_setting(um.MARKER_SETTING), str(res))
        # a real tree with a hard link: the log line says how many files were left
        os.unlink(inst / "static")
        (inst / "static").mkdir()
        root = make_tree(inst / "static")
        out_file = base / "outside.txt"
        out_file.write_text("o")
        os.chmod(out_file, 0o644)
        os.link(out_file, root / "chat" / "hard.png")
        logs.clear()
        res = await server.tighten_uploads_at_start()
        info = [m for lv, m in logs if "removed group and other access" in m]
        check("the log line says how many files with more than one name were left as they are",
              res and res["multi_name"] == 1 and mode(out_file) == 0o644 and info and "1 with more than one name left as they are" in info[0], (res, info))
    finally:
        server.STATIC_DIR = real_static
        logging.getLogger("portal").removeHandler(cap)


async def start_checks(env, tmp):
    uploads = server._uploads_root()
    shutil.rmtree(uploads, ignore_errors=True)
    root = make_tree(uploads.parent)
    assert root == uploads, (root, uploads)
    logs = []

    class Cap(logging.Handler):
        def emit(self, r):
            logs.append((r.levelno, r.getMessage()))
    cap = Cap()
    logging.getLogger("portal").addHandler(cap)
    try:
        await env.db.set_setting(um.MARKER_SETTING, "")
        server.UPLOADS_PASS_CAP = 3
        res = await server.tighten_uploads_at_start()
        check("start pass with a small cap: capped, a warning is logged, no marker is set",
              res and res["capped"] and not await env.db.get_setting(um.MARKER_SETTING)
              and any(lv == logging.WARNING and "stopped after" in m for lv, m in logs), (res, logs[-2:]))
        server.UPLOADS_PASS_CAP = um.DEFAULT_CAP
        logs.clear()
        res = await server.tighten_uploads_at_start()
        check("start pass: tightens the tree, logs one INFO line with the number changed, sets the marker",
              res and not res["capped"] and not [p for p, v in tree_modes(root).items() if v not in (0o700, 0o600)]
              and bool(await env.db.get_setting(um.MARKER_SETTING))
              and sum(1 for lv, m in logs if lv == logging.INFO and "removed group and other access" in m) == 1, (res, logs))
        info = [m for lv, m in logs if "removed group and other access" in m]
        check("the log line says how many entries were changed, how many skipped and that owners are not checked as root, or how many are not owned",
              info and "of 10 entries" in info[0] and "skipped as links or special files" in info[0]
              and ("owners not checked: the portal runs as root" in info[0] if os.geteuid() == 0 else "not owned by the portal's account" in info[0]), info)
        check("a later start with the marker and a private root does nothing", await server.tighten_uploads_at_start() is None)
        os.chmod(root / "chat", 0o755)
        os.chmod(root / "chat" / "a.png", 0o644)
        res = await server.tighten_uploads_at_start()
        check("a wide direct folder under the marker runs the pass again", res is not None and mode(root / "chat") == 0o700 and mode(root / "chat" / "a.png") == 0o600, str(res))
    finally:
        logging.getLogger("portal").removeHandler(cap)
    # the counts in the log line, for a non-root and a root portal, with one foreign-owned file (simulated)
    for fake_euid in (1000, 0):
        victim = root / "chat" / f"foreign{fake_euid}.png"
        victim.write_bytes(b"x")
        os.chmod(victim, 0o644)
        await env.db.set_setting(um.MARKER_SETTING, "")
        real_fstat, real_geteuid = os.fstat, os.geteuid
        ino = os.stat(victim).st_ino

        def fake(fd, real_fstat=real_fstat, ino=ino):
            st = real_fstat(fd)
            if st.st_ino == ino:
                lst = list(st)
                lst[4] = st.st_uid + 1
                return os.stat_result(lst)
            return st
        os.fstat, os.geteuid = fake, (lambda v=fake_euid: v)
        logs.clear()
        logging.getLogger("portal").addHandler(cap)
        try:
            await server.tighten_uploads_at_start()
        finally:
            os.fstat, os.geteuid = real_fstat, real_geteuid
            logging.getLogger("portal").removeHandler(cap)
        line = [m for lv, m in logs if "removed group and other access" in m]
        if fake_euid:
            check("log line, not root: one entry not owned and left as it is", line and "1 not owned by the portal's account, left as they are" in line[0] and mode(victim) == 0o644, line)
        else:
            check("log line, root: owners not checked, the foreign-owned file is tightened", line and "owners not checked: the portal runs as root" in line[0] and mode(victim) == 0o600, line)
    # the route still serves a file after the pass
    f = root / "chat" / "served.png"
    f.write_bytes(b"\x89PNG")
    os.chmod(f, 0o644)
    um.tighten_tree(root)
    async with env.sessions["bob"].get(env.base + "/static/uploads/chat/served.png") as r:
        check("the signed-in uploads route serves a file after the pass", r.status == 200 and mode(f) == 0o600, str(r.status))


async def route_checks(env):
    uploads = server._uploads_root()
    shutil.rmtree(uploads, ignore_errors=True)
    old = os.umask(0)
    try:
        form = aiohttp.FormData()
        form.add_field("file", b"\x89PNG", filename="x.png", content_type="image/png")
        async with env.sessions["bob"].post(env.base + "/api/chat/upload", data=form) as r:
            body = await r.json()
        chat_file = Path(server.STATIC_DIR) / body["url"].removeprefix("/static/")
        check("a chat upload under umask 0 is 0600 in 0700 folders (the uploads folder too)",
              r.status == 200 and mode(chat_file) == 0o600 and mode(chat_file.parent) == 0o700 and mode(uploads) == 0o700, (r.status, oct(mode(chat_file))))
        form = aiohttp.FormData()
        form.add_field("name", "modeemote")
        form.add_field("file", b"\x89PNG", filename="e.png", content_type="image/png")
        async with env.sessions["adm"].post(env.base + "/api/emotes", data=form) as r:
            eb = await r.json()
        emote_file = Path(server.STATIC_DIR) / eb.get("url", "/x").removeprefix("/static/")
        check("an emote upload under umask 0 is 0600 in a 0700 folder", r.status == 201 and mode(emote_file) == 0o600 and mode(emote_file.parent) == 0o700, (r.status, eb))
        sid = await env.db.create_user_stream((await env.db.get_user_by_username("bob"))["id"], "modes", "live_" + "m" * 12, public_key="pub_" + "m" * 12, is_public=True)
        form = aiohttp.FormData()
        form.add_field("thumbnail", b"\xff\xd8\xff\xd9", filename="t.jpg", content_type="image/jpeg")
        async with env.sessions["bob"].post(env.base + f"/api/streams/{sid}/thumbnail", data=form) as r:
            tb = await r.json()
        th = Path(server.STATIC_DIR) / tb.get("thumbnail_url", "/x").removeprefix("/static/")
        check("a thumbnail upload under umask 0 is 0600 in a 0700 folder", r.status == 200 and mode(th) == 0o600 and mode(th.parent) == 0o700, (r.status, tb))
    finally:
        os.umask(old)
    src = (Path(server.__file__)).read_text(encoding="utf-8")
    check("no upload writer in server.py makes its folder or opens its file the old way",
          src.count("upload_modes.make_dir(upload_dir)") == 3 and src.count("upload_modes.open_new(filepath)") == 3
          and 'upload_dir.mkdir(' not in src)


async def main():
    tmp = tempfile.mkdtemp(prefix="upmodes_")
    try:
        helpers(tmp)
        pass_checks(tmp)
        link_checks(tmp)
        env = await h.boot(names=("bob", "adm"), superadmin=("adm",))
        try:
            await route_checks(env)
            await start_checks(env, tmp)
            await start_link_checks(env, tmp)
        finally:
            await h.shutdown(env)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    h.finish("test_upload_modes")


asyncio.run(main())
