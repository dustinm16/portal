"""Update checks (1.27.0): when the portal asks GitHub, the notes of skipped releases, the admin notice, the version
without git, and the MediaMTX checksum.

GitHub is a fake on 127.0.0.1 (update_manager.GITHUB_API and GITHUB_DOWNLOAD point at it); it counts every request
and keeps the headers it saw. The outbound guard is installed, so a request to a real host would be refused. The pip
and apt checks and the MediaMTX version probe are stubbed (pip would ask PyPI from a subprocess).

Run: venv/bin/python tests/test_update_modes.py
"""

import asyncio
import hashlib
import json
import os
import shutil
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import grant_harness as H  # noqa: E402  (installs the outbound guard, boots the real app)

import aiohttp  # noqa: E402
from aiohttp import web  # noqa: E402
from aiohttp.test_utils import TestServer  # noqa: E402

import mediamtx_integrity  # noqa: E402
import server  # noqa: E402
import update_manager as um  # noqa: E402

check = H.check

hits = {}
headers_seen = []
CURRENT = "v1.24.0"
LATEST = "v1.27.0"


def rel(tag, body="", **kw):
    r = {"tag_name": tag, "name": f"Release {tag}", "published_at": "2026-11-%02dT10:00:00Z" % (int(tag.split(".")[1]) % 28 + 1),
         "html_url": f"https://github.com/dustinm16/portal/releases/tag/{tag}", "body": body,
         "draft": False, "prerelease": False}
    r.update(kw)
    return r


RELEASES = [
    rel("v1.27.0", "## Security\nFixed a thing.\n\n## Breaking changes\nThe setting `x` is gone.\n\n## Other\nmore"),
    rel("v1.26.3", "plain"),
    rel("v1.26.0", "# Highlights\nnew\n### BREAKING CHANGES:\nUse `y` instead.\n```\n# not a heading\n```\nstill the section\n## Next\nz"),
    rel("v1.25.0", "<script>alert(1)</script> <img src=x onerror=alert(1)> [x](javascript:alert(1))\n"
                   "## Breaking changes\n<script>alert(2)</script> [x](javascript:alert(2))\n"),
    rel("v1.25.0-rc1", "pre", prerelease=True),
    rel("v1.26.5", "a draft that is not published", draft=True),
    rel("v1.26.4", "a pre-release", prerelease=True),
    rel("v1.24.0", "the running one"),
    rel("v1.23.0", "older"),
]

CHECKSUM_ARCHIVE = b"fake archive bytes " * 100
CHECKSUM_GOOD = hashlib.sha256(CHECKSUM_ARCHIVE).hexdigest()
mm = {"archive": CHECKSUM_ARCHIVE, "sums": None, "huge": False}


def good_sums(name):
    return f"{CHECKSUM_GOOD} *{name}\n{'0' * 64} *other.tar.gz\n"


async def fake_github(request):
    hits[request.path_qs] = hits.get(request.path_qs, 0) + 1
    headers_seen.append(dict(request.headers))
    p = request.path
    if p == "/cookie/set":
        resp = web.json_response({"ok": True})
        resp.set_cookie("trk", "abc123")
        return resp
    if p == "/cookie/echo":
        return web.json_response({"cookie": request.headers.get("Cookie"), "auth": request.headers.get("Authorization")})
    if p == "/redir/same":
        raise web.HTTPFound("/repos/dustinm16/portal/releases/latest")
    if p == "/redir/loop":
        raise web.HTTPFound("/redir/loop")
    if p == "/redir/other":
        raise web.HTTPFound(redirect_target["url"])
    if p.startswith("/redir/asset/"):
        raise web.HTTPFound(redirect_target["url"] if redirect_target["url"] else "/x")
    if fake_state.get("fail") and p in ("/repos/dustinm16/portal/releases/latest", "/repos/bluenviron/mediamtx/releases/latest"):
        return web.Response(status=500, text="boom")
    if p == "/repos/dustinm16/portal/releases/latest":
        return web.json_response(fake_state["latest"])
    if p == "/repos/dustinm16/portal/releases":
        if fake_state.get("list_raw") is not None:
            return web.Response(body=fake_state["list_raw"], content_type="application/json")
        return web.json_response(fake_state["list"])
    if p == "/repos/bluenviron/mediamtx/releases/latest":
        return web.json_response({"tag_name": "v1.22.1", "html_url": "https://github.com/bluenviron/mediamtx/releases/tag/v1.22.1"})
    if p.endswith("/checksums.sha256"):
        if mm["sums"] is None:
            return web.Response(status=404)
        return web.Response(text=mm["sums"])
    if p.endswith(".tar.gz"):
        if mm["huge"]:
            return web.Response(body=b"x" * (mediamtx_integrity.MAX_ARCHIVE_BYTES + 10))
        return web.Response(body=mm["archive"])
    return web.Response(status=404)


fake_state = {"latest": RELEASES[0], "list": RELEASES}
redirect_target = {"url": ""}


def total():
    return sum(hits.values())


def reset_hits():
    hits.clear()
    headers_seen.clear()


async def call(env, who, method, path, **kw):
    async with env.sessions[who].request(method, env.base + path, **kw) as r:
        try:
            body = await r.json()
        except Exception:
            body = None
        return r.status, body


async def main():
    env = await H.boot(names=("sup", "adm", "bob"), superadmin=("sup",))
    await env.db.set_user_role(env.uid["adm"], "admin")
    await env.sessions["adm"].close()
    env.sessions["adm"] = await H.login(env.base, "adm")      # signed in after the promotion: the session holds scope "*"
    tmp = Path(tempfile.mkdtemp(prefix="portal-test-upd-"))
    gh = TestServer(web.Application(), host="127.0.0.1")
    gh.app.router.add_route("*", "/{tail:.*}", fake_github)
    await gh.start_server()
    base = f"http://127.0.0.1:{gh.port}"
    um.GITHUB_API = base
    um.GITHUB_DOWNLOAD = base

    pip_calls = []

    async def pip_stub():
        pip_calls.append(1)
        return {"packages": [{"name": "somepkg", "current": "1.0", "latest": "2.0"}], "count": 1, "checked_at": um._ts()}

    async def sys_stub():
        return {"packages": [], "count": 0}

    async def mm_ver():
        return "1.21.3"

    async def portal_ver():
        return CURRENT

    real_get_version = um._get_portal_version
    real_pip_check_orig = um._check_pip_updates
    real_dir = um.PORTAL_DIR
    real_note = server.alerts.note_updates
    real_announce = um.announce_updates
    um._check_pip_updates = pip_stub
    um._check_system_updates = sys_stub
    um._get_mediamtx_version = mm_ver
    um._get_portal_version = portal_ver
    announced = []
    um.announce_updates = lambda data: announced.append(data)
    um.MEDIAMTX_DEST = tmp / "mediamtx-dest"

    async def set_mode(mode):
        await env.db.set_setting(um.CHECK_MODE_SETTING, mode)
        um._check_cache.clear()
        um._last_good = None

    # ---------------------------------------------------------------- the range of skipped releases
    notes = um.build_skipped_releases(RELEASES, CURRENT, LATEST)
    check("range: newest first, greater than the running one, not greater than the target, no pre-release",
          [r["tag"] for r in notes] == ["v1.27.0", "v1.26.3", "v1.26.0", "v1.25.0"], [r["tag"] for r in notes])
    check("range: a target below the newest release leaves the newer ones out",
          [r["tag"] for r in um.build_skipped_releases(RELEASES, CURRENT, "v1.26.3")] == ["v1.26.3", "v1.26.0", "v1.25.0"])
    check("range: a draft and a pre-release inside the range are left out",
          "v1.26.5" not in [r["tag"] for r in notes] and "v1.26.4" not in [r["tag"] for r in notes]
          and "v1.26.5" not in [r["tag"] for r in um.build_skipped_releases(RELEASES, CURRENT, "v1.26.5")])
    check("range: each entry has tag, name, published date, body",
          all(set(("tag", "name", "published_at", "body")) <= set(r) for r in notes) and notes[0]["body"].startswith("## Security"))
    check("range: a checkout ahead of a tag (v1.24.0-3-gabc) counts as that tag",
          [r["tag"] for r in um.build_skipped_releases(RELEASES, "v1.24.0-3-gabc1234", "v1.25.0")] == ["v1.25.0"])
    check("range: an unknown running version names only the target",
          [r["tag"] for r in um.build_skipped_releases(RELEASES, "unknown", LATEST)] == ["v1.27.0"])
    big = [rel(f"v2.{i}.0", "x" * 70000) for i in range(1, 121)]
    capped = um.build_skipped_releases(big, "v1.0.0", "v2.120.0")
    check("caps: at most 100 releases", len(capped) == 100, len(capped))
    check("caps: 64 KB per body, cut marked", all(len(r["body"].encode()) <= 65536 for r in capped)
          and capped[0]["body"].endswith("(cut)"))
    sizes = sum(len(r["body"].encode()) + len(r["breaking"].encode()) for r in capped)
    check("caps: 512 KB in total, bodies and Breaking changes text together", sizes <= 512 * 1024, sizes)
    check("caps: once the budget is spent a body is empty, with no (cut) marker when nothing was kept",
          capped[-1]["body"] == "" and not any(r["body"] == um.CUT_MARK for r in capped), repr(capped[-1]["body"][:20]))
    wide = [rel(f"v3.{i}.0", "y" * 60000 + "\n## Breaking changes\n" + "z" * 20000) for i in range(1, 101)]
    wide_out = um.build_skipped_releases(wide, "v1.0.0", "v3.100.0")
    wsum = sum(len(r["body"].encode()) + len(r["breaking"].encode()) for r in wide_out)
    check("caps: 100 releases of 78 KB stay under 512 KB in total, in the JSON too",
          len(wide_out) == 100 and wsum <= 512 * 1024 and len(json.dumps(wide_out)) < 640 * 1024, (wsum, len(json.dumps(wide_out))))
    check("caps: Breaking changes text never comes from beyond the cut (it is not in the shown body)",
          all(r["breaking"] == "" or r["breaking"] in r["body"] for r in wide_out) and len(wide_out[0]["breaking"]) < 20000,
          [len(r["breaking"]) for r in wide_out[:3]])
    check("caps: a security heading beyond the cut is not seen", not any(r["security"] for r in um.build_skipped_releases(
        [rel("v4.0.0", "x" * 70000 + "\n## Security\n")], "v1.0.0", "v4.0.0")))
    import time as _time
    t0 = _time.monotonic()
    adversarial = [
        "# a" + " " * 60000 + "b" + "c" * 65000,          # the poison is inside the kept 64 KB
        "# a" + " " * 125000 + "b",                       # and beyond it
        "x" * 70000 + "\n# a" + " " * 50000 + "b",
        "## Breaking changes\n" + "# a " + "# " * 30000 + " x",
        "\n".join("#" * 5 + " " * 20 + "q" for _ in range(5000)),
        "### " + "#" * 120000 + " z",
        "# " + "\t " * 60000 + "k",
    ]
    def parse_all():
        for body in adversarial:
            um.build_skipped_releases([rel("v5.0.0", body)], "v1.0.0", "v5.0.0")
    try:
        await asyncio.wait_for(asyncio.to_thread(parse_all), 20)
    except asyncio.TimeoutError:
        pass
    took = _time.monotonic() - t0
    check("parse time: 125 KB adversarial bodies are handled in well under a second each (linear heading match)", took < 2.0, f"{took:.1f}s")
    check("heading parsing: closing hashes, tabs, 4 leading spaces, '#tag'",
          um._heading_text("## Breaking changes ##") == "Breaking changes" and um._heading_text("#\tTitle") == "Title"
          and um._heading_text("    # code") is None and um._heading_text("#tag") is None and um._heading_text("####### seven") is None
          and um._heading_text("#") == "" and um._heading_text("# C#") == "C#" and um._heading_text("# a #b") == "a #b")
    sizes_small = um.build_skipped_releases([rel("v2.1.0", "é" * 40000)], "v1.0.0", "v2.1.0")[0]["body"]
    check("caps: a multi-byte body is cut on a character boundary", len(sizes_small.encode()) <= 65536 and sizes_small.endswith("(cut)"))

    # ---------------------------------------------------------------- breaking / security extraction
    check("breaking: heading of any level, any case, up to the next heading, fenced '#' is not a heading",
          notes[2]["breaking"] == "Use `y` instead.\n```\n# not a heading\n```\nstill the section", repr(notes[2]["breaking"]))
    check("breaking: plain section", notes[0]["breaking"] == "The setting `x` is gone.", repr(notes[0]["breaking"]))
    check("breaking: none when the body has none", notes[1]["breaking"] == "")
    check("security: heading starting with Security", notes[0]["security"] is True and notes[1]["security"] is False)
    check("security: only a heading counts (the word in prose or in a fence does not)",
          not um.mentions_security("We take security seriously\n```\n## Security\n```\n"))
    check("security: any level and case", um.mentions_security("#### SECURITY fixes") and um.mentions_security("# security"))
    check("security: a heading that merely contains the word does not count", not um.mentions_security("## Not security"))
    hostile = notes[3]
    check("hostile: the body and the section come back unchanged as plain text (the page shows text only)",
          hostile["body"].startswith("<script>alert(1)</script> <img src=x onerror=alert(1)>")
          and hostile["breaking"] == "<script>alert(2)</script> [x](javascript:alert(2))", repr(hostile))
    check("hostile: the link field is a github.com address or empty",
          all(r["url"] == "" or r["url"].startswith("https://github.com/") for r in
              um.build_skipped_releases([rel("v1.25.0", "", html_url="javascript:alert(1)")], CURRENT, "v1.25.0")))

    # ---------------------------------------------------------------- what is sent
    await set_mode("on_view")
    reset_hits()
    data = await um.check_all(force=True)
    check("on_view: a check asks for latest, the list (update available) and MediaMTX",
          hits.get("/repos/dustinm16/portal/releases/latest") == 1
          and hits.get("/repos/dustinm16/portal/releases?per_page=100") == 1
          and hits.get("/repos/bluenviron/mediamtx/releases/latest") == 1 and total() == 3, hits)
    check("the portal answer carries the skipped releases, the security mark and the git flag",
          [r["tag"] for r in data["portal"]["releases"]] == ["v1.27.0", "v1.26.3", "v1.26.0", "v1.25.0"]
          and data["portal"]["security"] is True and data["portal"]["update_available"] is True, data["portal"])
    ua = {h.get("User-Agent") for h in headers_seen}
    check("the User-Agent is the fixed text and no version, host or account is sent",
          ua == {um.GITHUB_USER_AGENT} and um.GITHUB_USER_AGENT == "open-relay-portal-update-check"
          and not any(k.lower() in ("cookie", "authorization", "referer", "x-forwarded-for") for h in headers_seen for k in h),
          (ua, headers_seen[:1]))
    reset_hits()
    await um.check_all(force=False)
    check("on_view: a second view within the hour asks nothing (cache)", total() == 0, hits)

    fake_state["latest"] = rel("v1.24.0", "same")
    reset_hits()
    await set_mode("on_view")
    d2 = await um.check_all(force=True)
    check("no newer release: no list request, no releases", "/repos/dustinm16/portal/releases?per_page=100" not in hits
          and d2["portal"]["releases"] == [] and d2["portal"]["update_available"] is False, hits)
    check("no newer release: the notice is not available (a later check without an update replaces an earlier one with it)",
          await um.update_notice() == {"available": False}, await um.update_notice())
    fake_state["latest"] = RELEASES[0]

    # off
    await set_mode("off")
    pip_calls.clear()
    reset_hits()
    d = await um.check_all(force=False)
    check("off: no first answer yet: pip is not run and is marked not checked",
          not pip_calls and d["pip"].get("checks_off") and not d["pip"].get("checked_at"), (pip_calls, d["pip"]))
    check("off: opening the status makes no request", total() == 0 and d["check_mode"] == "off", hits)
    d = await um.check_all(force=True)
    check("off: even a forced refresh that nobody asked for makes no request", total() == 0, hits)
    check("off: the answer says so", d["portal"].get("checks_off") and d["mediamtx"].get("checks_off")
          and d["portal"]["update_available"] is False, d["portal"])
    st, body = await call(env, "sup", "GET", "/api/admin/updates/status")
    check("off: the status route makes no request either", st == 200 and total() == 0 and body["check_mode"] == "off", (st, hits))
    n = await server._update_check_tick()
    check("off: the daily tick makes no request", n == "off" and total() == 0, (n, hits))
    check("off: no pip run on a view, a forced refresh, the status route or the tick", not pip_calls, pip_calls)
    wh = await env.db.create_webhook(env.uid["sup"], "sys", "outgoing", url="http://127.0.0.1:9/x", events=["update.available"],
                                     fmt="generic", allow_private=True, kind="system")
    noted = []

    async def note(data):
        noted.append(data)
        return 0
    server.alerts.note_updates = note
    n = await server._update_check_tick()
    check("off: the alert loop makes no request even with a hook that listens", n == "off" and total() == 0 and not noted, (n, hits))
    reset_hits()
    st, body = await call(env, "adm", "POST", "/api/admin/updates/check")
    check("off: an administrator's Check now is refused by the off-mode rule (its own message) and asks nothing",
          st == 403 and total() == 0 and "switched off" in (body or {}).get("error", ""), (st, body, hits))
    st, body = await call(env, "bob", "POST", "/api/admin/updates/check")
    check("a member cannot run a check at all", st == 403 and total() == 0, (st, hits))
    announced.clear()
    st, body = await call(env, "sup", "POST", "/api/admin/updates/check")
    check("off: a superadmin's Check now makes exactly one check (latest, list, MediaMTX)",
          st == 200 and total() == 3 and body["portal"]["update_available"] and not body["portal"].get("checks_off"), (st, hits))
    check("off: not even a Check now sends the update alert", not announced, len(announced))
    check("off: Check now by a superadmin runs pip once and shows the answer", len(pip_calls) == 1 and body["pip"]["count"] == 1, pip_calls)
    um._check_cache["check_all"]["ts"] -= um.CACHE_TTL + 1
    d = await um.check_all(force=False)
    check("off: an hour later the view keeps the previous pip answer without running pip",
          len(pip_calls) == 1 and d["pip"]["count"] == 1 and d["pip"].get("checks_off"), (pip_calls, d["pip"]))
    reset_hits()
    d = await um.check_all(force=False)
    check("off: after Check now the view shows that answer, still without asking",
          total() == 0 and d["portal"]["latest"] == LATEST and d["check_mode"] == "off", (hits, d["portal"]))
    um._check_cache["check_all"]["ts"] -= um.CACHE_TTL + 1
    d = await um.check_all(force=False)
    check("off: an hour later the view still shows the last real answer, marked, without asking",
          total() == 0 and d["portal"]["latest"] == LATEST and d["portal"].get("checks_off")
          and d["portal"]["update_available"], (hits, d["portal"]))
    notice = (await um.update_notice())
    check("the notice reads the cache: available, version, security", notice["available"] and notice["version"] == "1.27.0"
          and notice["security"] is True and total() == 0, notice)
    check("the notice answer is exactly available, version, security and checked_at (the running version is not in it)",
          set(notice) == {"available", "version", "security", "checked_at"}, notice)
    reset_hits()
    await um.check_all(force=True, explicit=True)
    check("the command-line check (explicit) asks in every mode", total() == 3, hits)

    # daily
    await set_mode("daily")
    reset_hits()
    noted.clear()
    pip_calls.clear()
    n = await server._update_check_tick()
    check("daily: the tick asks GitHub (latest, list, MediaMTX) without any webhook and hands the answer to the alert events",
          n == "daily" and total() == 3 and len(noted) == 1 and noted[0]["portal"]["latest"] == LATEST, (n, hits))
    check("daily: the scheduled check does not run pip (no scheduled request to PyPI)", not pip_calls, pip_calls)
    check("daily: the notice knows the new release after the tick, with no view having happened",
          (await um.update_notice())["available"] and (await um.update_notice())["version"] == "1.27.0")
    reset_hits()
    await um.check_all(force=False)
    um._check_cache["check_all"]["ts"] -= um.CACHE_TTL + 1
    reset_hits()
    await um.check_all(force=False)
    check("daily: the on-view refresh keeps working after an hour", total() == 3, hits)
    n2 = await server._update_check_tick()
    check("daily: every tick hands its answer on (the alert events keep once per version)", len(noted) == 2, len(noted))

    # on_view with a hook / without
    await set_mode("on_view")
    reset_hits()
    noted.clear()
    n = await server._update_check_tick()
    check("on_view: with a system hook listening, the tick asks and hands the answer to the alert events",
          n == "alert" and total() == 3 and len(noted) == 1 and noted[0]["portal"]["latest"] == LATEST, (n, hits))
    check("on_view: that daily look also feeds the notice", (await um.update_notice())["available"])
    await env.db.disable_webhook(wh["id"])
    reset_hits()
    n = await server._update_check_tick()
    check("on_view: without a hook the tick asks nothing", n == "idle" and total() == 0, (n, hits))

    # ---------------------------------------------------------------- the real pip check, with a fake runner
    ran_cmds = []

    async def fake_run(args, *a, **k):
        ran_cmds.append(list(args))
        return 0, "[]", ""
    real_run_pip = um._run_cmd
    real_pip_check = um._check_pip_updates
    um._run_cmd = fake_run
    um._check_pip_updates = real_pip_check_orig
    await set_mode("off")
    await um.check_all(force=False)
    await um.check_all(force=True)
    pip_runs_off = [c for c in ran_cmds if "pip" in c]
    check("off: with the real pip check and a fake runner no pip subprocess runs on view or forced refresh", not pip_runs_off, pip_runs_off)
    await um.check_all(force=True, explicit=True)
    pip_runs = [c for c in ran_cmds if "pip" in c]
    check("an explicit check runs pip once, with pip's own version check switched off",
          len(pip_runs) == 1 and "--disable-pip-version-check" in pip_runs[0], pip_runs)
    um._run_cmd = real_run_pip
    um._check_pip_updates = pip_stub
    await set_mode("on_view")

    # ---------------------------------------------------------------- the settings route
    st, body = await call(env, "bob", "GET", "/api/admin/updates/settings")
    check("settings: a member is refused", st == 403, st)
    st, body = await call(env, "adm", "GET", "/api/admin/updates/settings")
    check("settings: an administrator may read", st == 200 and body["check_mode"] == "on_view", (st, body))
    st, body = await call(env, "adm", "PUT", "/api/admin/updates/settings", json={"check_mode": "off"})
    check("settings: an administrator may not change it", st == 403 and await um.get_check_mode() == "on_view", (st, body))
    st, body = await call(env, "sup", "PUT", "/api/admin/updates/settings", json={"check_mode": "weekly"})
    check("settings: an unknown value is refused", st == 400, (st, body))
    st, body = await call(env, "sup", "PUT", "/api/admin/updates/settings", json=["off"])
    check("settings: a body that is not an object is refused", st == 400, (st, body))
    st, body = await call(env, "sup", "PUT", "/api/admin/updates/settings", json={"check_mode": "daily"})
    rows = await env.db.get_audit_log(action="updates.check_mode")
    check("settings: a superadmin changes it, saved and audited with from and to",
          st == 200 and await um.get_check_mode() == "daily" and len(rows) == 1
          and json.loads(rows[0]["details"]) == {"from": "on_view", "to": "daily"}, (st, body, rows))
    st, body = await call(env, "sup", "PUT", "/api/admin/updates/settings", json={"check_mode": "daily"})
    rows = await env.db.get_audit_log(action="updates.check_mode")
    check("settings: saving the same value writes no second audit row", st == 200 and len(rows) == 1, len(rows))
    await env.db.set_setting(um.CHECK_MODE_SETTING, "garbage")
    check("a garbage saved value is the default", await um.get_check_mode() == "on_view")

    # ---------------------------------------------------------------- the notice route
    await set_mode("on_view")
    await um.check_all(force=True)
    reset_hits()
    st, body = await call(env, "bob", "GET", "/api/admin/updates/notice")
    check("notice: a member is refused", st == 403 and "version" not in (body or {}), (st, body))
    anon = aiohttp.ClientSession()
    async with anon.get(env.base + "/api/admin/updates/notice") as r:
        check("notice: without a session it is refused", r.status in (401, 403), r.status)
    await anon.close()
    for who in ("adm", "sup"):
        st, body = await call(env, who, "GET", "/api/admin/updates/notice")
        check(f"notice: {who} gets it", st == 200 and body["available"] and body["version"] == "1.27.0" and body["security"] is True, (st, body))
    check("notice: reading it asked GitHub nothing", total() == 0, hits)
    um._check_cache.clear()
    um._last_good = None
    st, body = await call(env, "adm", "GET", "/api/admin/updates/notice")
    check("notice: with no check made yet it says nothing is available and still asks nothing",
          st == 200 and body == {"available": False} and total() == 0, (st, body, hits))
    st, body = await call(env, "bob", "GET", "/api/admin/updates/status")
    check("status: a member is refused (and learns nothing)", st == 403 and total() == 0, (st, hits))

    # ---------------------------------------------------------------- the notice state: saved, strict, equal or newer
    await set_mode("on_view")
    fake_state["fail"] = False
    await um.check_all(force=True, explicit=True)
    saved = json.loads(await env.db.get_setting(um.UPDATE_LAST_SETTING))
    check("notice state: the last good check is saved with the version, the security flag and the time, nothing else",
          set(saved) == {"latest", "security", "checked_at"} and saved["latest"] == "1.27.0" and saved["security"] is True, saved)
    um._last_good = None
    um._check_cache.clear()
    reset_hits()
    await um.load_last_check()
    n = await um.update_notice()
    check("notice state: after a restart (memory empty, saved state loaded) the notice is known with no request",
          n["available"] and n["version"] == "1.27.0" and n["security"] is True and total() == 0, (n, hits))
    async with env.sessions["adm"].get(env.base + "/api/admin/updates/notice") as r:
        check("notice route: Cache-Control no-store and the saved state is served", r.status == 200
              and r.headers.get("Cache-Control") == "no-store" and (await r.json())["version"] == "1.27.0", dict(r.headers))
    good = json.dumps(saved)
    for junk in ('{"latest": "1.27.0-evil", "security": true, "checked_at": "x"}', '{"latest": "<img src=x onerror=alert(1)>", "security": true, "checked_at": "x"}',
                 '{"latest": "__proto__", "security": true, "checked_at": "x"}', '{"latest": "1.27.0", "security": "yes", "checked_at": "x"}',
                 '{"latest": "1.27.0", "security": true}', "not json", "[]", '{"latest": "' + "9" * 60 + '.1.1", "security": true, "checked_at": "x"}'):
        await env.db.set_setting(um.UPDATE_LAST_SETTING, junk)
        await um.load_last_check()
        check(f"notice state: a saved value that is not three clean fields gives no notice ({junk[:40]})",
              (await um.update_notice()) == {"available": False})
    await env.db.set_setting(um.UPDATE_LAST_SETTING, good)
    await um.load_last_check()
    for running, expect in (("v1.26.9", True), ("v1.27.0", False), ("v1.27.0-3-gabc1234", False), ("v1.28.0", False), ("unknown", True)):
        async def running_ver(r=running):
            return r
        um._get_portal_version = running_ver
        um.forget_running_version()
        got = (await um.update_notice())["available"]
        check(f"notice: with 1.27.0 known and {running} running it is {'shown' if expect else 'gone'}", got is expect, got)
    um._get_portal_version = portal_ver
    for bad_tag in ("__proto__", "v1.27.0-rc1", "v1.27.0 <b>", "v1.27"):
        fake_state["latest"] = dict(RELEASES[0], tag_name=bad_tag)
        um._last_good = None
        await um.check_all(force=True, explicit=True)
        check(f"notice: a latest tag of {bad_tag!r} gives no notice", (await um.update_notice()) == {"available": False}, await um.update_notice())
    fake_state["latest"] = RELEASES[0]

    # ---------------------------------------------------------------- a failed check keeps what was known
    um._last_good = None
    await set_mode("on_view")
    await um.check_all(force=True, explicit=True)
    fake_state["fail"] = True
    reset_hits()
    d = await um.check_all(force=True, explicit=True)
    check("failure: the Updates tab keeps the last good portal and MediaMTX answers, with last_error beside them",
          d["portal"]["latest"] == "v1.27.0" and d["portal"]["update_available"] and "500" in d["portal"]["last_error"]["reason"]
          and d["portal"]["last_error"]["at"] and "error" not in d["portal"] and d["portal"]["releases"]
          and d["mediamtx"]["latest"] == "1.22.1" and "last_error" in d["mediamtx"], d["portal"])
    check("failure: the notice still shows the known version", (await um.update_notice())["available"])
    reset_hits()
    await um.check_all(force=False)
    check("failure: a view within the hour does not retry (no hammering)", total() == 0, hits)
    um._check_cache["check_all"]["ts"] -= um.CACHE_TTL + 1
    st, body = await call(env, "sup", "GET", "/api/admin/updates/status")
    check("failure: the status route after the hour asks again and still shows the kept answer",
          st == 200 and body["portal"]["latest"] == "v1.27.0" and "last_error" in body["portal"] and total() >= 1, (st, hits))
    um._check_cache["check_all"]["ts"] -= um.CACHE_TTL + 1
    reset_hits()
    r_tick = await um.refresh_github()
    cur = (await um.check_all(force=False))
    check("failure: a failed scheduled refresh also leaves the tab answer in place and is not retried by a view",
          r_tick["portal"].get("error") and cur["portal"]["latest"] == "v1.27.0" and "last_error" in cur["portal"] and total() == 2, (hits, cur["portal"]))
    um._check_cache.clear()
    um._last_good = None
    reset_hits()
    d = await um.check_all(force=False)
    first = total()
    await um.check_all(force=False)
    check("failure: with nothing known, the error is shown and a second view within the hour does not ask again",
          d["portal"].get("error") and first >= 1 and total() == first, (first, hits))
    fake_state["fail"] = False
    d = await um.check_all(force=True, explicit=True)
    check("failure: the next good check clears last_error", "last_error" not in d["portal"] and d["portal"]["latest"] == "v1.27.0")

    # ---------------------------------------------------------------- off, then on again through the route
    await set_mode("off")
    await um.check_all(force=False)
    reset_hits()

    async def mode_events():
        return len(await (await env.db.conn.execute("SELECT 1 FROM security_events WHERE event = 'update_check_mode_changed'")).fetchall())
    events_before = await mode_events()
    st, body = await call(env, "sup", "PUT", "/api/admin/updates/settings", json={"check_mode": "on_view"})
    d = await um.check_all(force=False)
    check("an answer cached while off is not reused after switching on: the next view asks GitHub (cache not cleared by hand)",
          st == 200 and total() == 3 and d["portal"]["update_available"] and not d["portal"].get("checks_off"), (st, hits))
    for _ in range(20):
        if await mode_events() > events_before:
            break
        await asyncio.sleep(0.1)
    await call(env, "sup", "PUT", "/api/admin/updates/settings", json={"check_mode": "on_view"})
    await asyncio.sleep(0.3)
    check("a mode change also records the security event (and the same value again records none)",
          await mode_events() == events_before + 1, (events_before, await mode_events()))

    # ---------------------------------------------------------------- an unreadable setting means off
    async def unreadable(key):
        raise RuntimeError("database gone")
    um.bind_settings(unreadable, None)
    reset_hits()
    check("the setting cannot be read: the mode is off", await um.get_check_mode() == "off")
    await um.check_all(force=False)
    await um.check_all(force=True)
    check("the setting cannot be read: no request to GitHub", total() == 0, hits)
    um.bind_settings(env.db.get_setting, env.db.set_setting)

    # ---------------------------------------------------------------- one alert per version, the real alerts module
    um.announce_updates = real_announce
    server.alerts.note_updates = real_note
    fired = []
    alert_store = {}

    async def fire(name, payload):
        fired.append((name, payload["summary"]))
        return 1

    async def a_get(k):
        return alert_store.get(k)

    async def a_set(k, v):
        alert_store[k] = v
    server.alerts.reset_state()
    server.alerts.bind(fire=fire, notify=None, get_setting=a_get, set_setting=a_set)

    async def settle_alerts():
        while server.alerts._tasks:
            await asyncio.gather(*list(server.alerts._tasks), return_exceptions=True)
    await set_mode("daily")
    await asyncio.gather(um.check_all(force=True), server._update_check_tick())
    await settle_alerts()
    portal_alerts = [f for f in fired if f[0] == "update.available" and f[1].startswith("Portal")]
    check("alerts: the daily tick and a status check at the same moment announce the portal version once (real alerts module)",
          len(portal_alerts) == 1 and "v1.27.0" in portal_alerts[0][1], fired)
    await asyncio.gather(um.check_all(force=True), server._update_check_tick())
    await server._update_check_tick()
    await settle_alerts()
    check("alerts: later checks of the same version announce nothing more",
          len([f for f in fired if f[1].startswith("Portal")]) == 1 and "v1.27.0" in alert_store.get(server.alerts.UPDATE_STATE_KEY, ""), fired)
    server.alerts.reset_state()
    server.alerts.unbind()
    announced.clear()
    um.announce_updates = lambda data: announced.append(data)

    # ---------------------------------------------------------------- a staged instance asks nobody
    from config import Config
    await set_mode("on_view")
    Config.STAGE_MODE = True
    reset_hits()
    pip_calls.clear()
    for kw in ({}, {"force": True}, {"force": True, "explicit": True}):
        await um.check_all(**kw)
    st1, _b = await call(env, "sup", "POST", "/api/admin/updates/check")
    st2, _b = await call(env, "sup", "GET", "/api/admin/updates/status")
    n_stage = await server._update_check_tick()
    await set_mode("daily")
    n_stage2 = await server._update_check_tick()
    rg = await um.refresh_github()
    cp = await um._check_portal_updates()
    try:
        um._github_session()
        sess_refused = False
    except um.GitHubError:
        sess_refused = True
    Config.STAGE_MODE = False
    check("stage mode: no update request from a view, a forced or explicit check, the routes, the tick or the refresh",
          total() == 0 and not pip_calls and st1 == 200 and st2 == 200 and n_stage == "off" and n_stage2 == "off" and rg == {}, (hits, pip_calls, n_stage, n_stage2, rg))
    check("stage mode: the check function and the session refuse on their own", "staged" in cp.get("error", "") and sess_refused, (cp, sess_refused))

    # ---------------------------------------------------------------- the running version is read once
    version_calls = []

    async def counting_version():
        version_calls.append(1)
        return CURRENT
    um._get_portal_version = counting_version
    um._last_good = {"latest": "1.27.0", "security": False, "checked_at": "2026-12-03T10:00:00+00:00"}
    um.forget_running_version()
    for _ in range(3):
        await um.update_notice()
    st, body = await call(env, "adm", "GET", "/api/admin/updates/notice")
    check("notice: the running version is read once per process, not on every page load (route included)",
          len(version_calls) == 1 and st == 200 and body["available"], (len(version_calls), st))
    um.forget_running_version()
    await um.update_notice()
    check("notice: forgetting the cached version reads it again", len(version_calls) == 2)
    # Apply forgets it: run the portal apply job on a stub checkout
    fake_repo = tmp / "applyrepo"
    (fake_repo / ".git" / "objects").mkdir(parents=True)
    (fake_repo / ".git" / "refs").mkdir()
    (fake_repo / ".git" / "HEAD").write_text("ref: refs/heads/master\n")
    (fake_repo / "requirements.txt").write_text("")
    old_dir, old_run, old_snap, old_hist, old_sleep = um.PORTAL_DIR, um._run_cmd, um.create_snapshot, um._record_history, asyncio.sleep

    async def ok_run(args, *a, **k):
        return 1 if "--is-ancestor" in args else 0, "", ""

    async def fake_snap(reason="x", db_path=None):
        return {"id": "s"}

    async def fake_hist(entry):
        return None

    async def quick_sleep(_s):
        await old_sleep(0)
    um.PORTAL_DIR, um._run_cmd, um.create_snapshot, um._record_history = fake_repo, ok_run, fake_snap, fake_hist
    um.asyncio.sleep = quick_sleep
    um._running_version = "v1.24.0"
    try:
        await um._apply_portal_update({"id": "j", "log": []}, "v1.27.0")
        await old_sleep(0.05)
    finally:
        um.asyncio.sleep = old_sleep
        um.PORTAL_DIR, um._run_cmd, um.create_snapshot, um._record_history = old_dir, old_run, old_snap, old_hist
    check("Apply forgets the cached running version", um._running_version is None, um._running_version)
    um._get_portal_version = portal_ver
    um.forget_running_version()
    um._last_good = None

    # ---------------------------------------------------------------- a lone surrogate or bad bytes in a release do not fail the check
    bad_list = [dict(r, body="## Breaking changes\nuse \ud800 now\n", name="n\udfff") if r["tag_name"] == "v1.26.0" else r for r in RELEASES]
    raw = json.dumps(bad_list).encode().replace(b"plain", b"pl\xffain")
    fake_state["list_raw"] = raw
    await set_mode("on_view")
    d = await um.check_all(force=True, explicit=True)
    p1 = d["portal"]
    by_tag = {r["tag"]: r for r in p1.get("releases", [])}
    check("a lone surrogate in a body or name, and invalid bytes in another release, do not fail the check",
          "error" not in p1 and "releases_error" not in p1 and "v1.26.0" in by_tag
          and "\ufffd" in by_tag["v1.26.0"]["body"] and by_tag["v1.26.0"]["breaking"].startswith("use \ufffd") and "\ufffd" in by_tag["v1.26.0"]["name"]
          and "\ufffd" in by_tag["v1.26.3"]["body"], (p1.get("releases_error") or p1.get("error"), by_tag.get("v1.26.0")))
    st, body = await call(env, "sup", "GET", "/api/admin/updates/status")
    check("and the status route can send it", st == 200 and body["portal"]["releases"], st)
    fake_state["list_raw"] = None
    notes_sur = um.build_skipped_releases([rel("v1.25.0", "a\ud800b")], CURRENT, "v1.25.0")
    check("build_skipped_releases alone: a surrogate becomes U+FFFD", notes_sur and notes_sur[0]["body"] == "a\ufffdb", notes_sur)

    # ---------------------------------------------------------------- the version without git
    um._get_portal_version = real_get_version
    nogit = tmp / "nogit"
    nogit.mkdir()
    um.PORTAL_DIR = nogit
    check("no .git and no VERSION: unknown", await um._get_portal_version() == "unknown")
    (nogit / "VERSION").write_text("1.26.3\n")
    check("no .git: the VERSION file gives the version", await um._get_portal_version() == "v1.26.3", await um._get_portal_version())
    (nogit / "VERSION").write_text("junk; rm -rf /\n")
    check("a VERSION file that is not semver is ignored", await um._get_portal_version() == "unknown")
    (nogit / "VERSION").write_text("1.26.3\n")
    import subprocess as _sp
    repo = tmp / "taggedrepo"
    repo.mkdir()

    def g(*a):
        return _sp.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid", *a], cwd=repo, check=True, capture_output=True,
                       text=True, env={**os.environ, "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_SYSTEM": "/dev/null"}).stdout
    g("init", "-q")
    (repo / "VERSION").write_text("1.0.0\n")
    (repo / "f.txt").write_text("x\n")
    g("add", "-A")
    g("commit", "-q", "-m", "one")
    g("tag", "v7.7.7")
    um.PORTAL_DIR = repo
    check("with .git, git describe stays authoritative: the tag wins over a different VERSION file",
          await um._get_portal_version() == "v7.7.7", await um._get_portal_version())
    (repo / "f.txt").write_text("y\n")
    g("commit", "-q", "-am", "two")
    check("with .git, a commit past the tag is described by git, not by VERSION",
          (await um._get_portal_version()).startswith("v7.7.7-1-g"), await um._get_portal_version())
    # a git that hangs: the start-time read has a short budget and falls back to the VERSION file
    fakebin = tmp / "fakebin"
    fakebin.mkdir()
    (fakebin / "git").write_text("#!/bin/sh\nexec sleep 30\n")
    (fakebin / "git").chmod(0o755)
    old_path = os.environ["PATH"]
    os.environ["PATH"] = f"{fakebin}{os.pathsep}{old_path}"
    um.PORTAL_DIR = repo
    t0 = asyncio.get_event_loop().time()
    try:
        slow = await um._get_portal_version(timeout=2)
    finally:
        os.environ["PATH"] = old_path
    took = asyncio.get_event_loop().time() - t0
    check("a hanging git: the start-time version read gives up in its budget and answers with the VERSION file value",
          slow == "v1.0.0" and took < 6, (slow, took))
    (repo / "VERSION").unlink()
    os.environ["PATH"] = f"{fakebin}{os.pathsep}{old_path}"
    try:
        slow = await um._get_portal_version(timeout=1)
    finally:
        os.environ["PATH"] = old_path
    check("a hanging git and no VERSION file: unknown", slow == "unknown", slow)
    (repo / "VERSION").write_text("1.0.0\n")
    import inspect
    check("PortalServer.start reads the version with a 10 s budget",
          "_get_portal_version(timeout=10)" in inspect.getsource(server.PortalServer.start))
    # only one git read at start: _load_rbrowser_state takes the value start read, it does not run git again
    reads = []

    async def counting_read(*a, **k):
        reads.append(1)
        return "v-fresh"
    saved_get, saved_cached = um._get_portal_version, um._running_version
    um._get_portal_version, um._running_version = counting_read, "v-from-start"
    try:
        await server._load_rbrowser_state()
        seeded_version = server._rbrowser_cfg.get("portal_version")
    finally:
        um._get_portal_version, um._running_version = saved_get, saved_cached
    check("_load_rbrowser_state reuses the version start read: no second git read, same value",
          not reads and seeded_version == "v-from-start", (reads, seeded_version))
    check("PortalServer.start seeds the shared version from its one budgeted read",
          "update_manager._running_version = _running_version" in inspect.getsource(server.PortalServer.start)
          and inspect.getsource(server.PortalServer.start).count("_get_portal_version(") == 1
          and "_get_portal_version(" not in inspect.getsource(server._load_rbrowser_state))
    um.PORTAL_DIR = nogit
    um._get_portal_version = portal_ver
    try:
        await um.start_apply("portal", "v1.27.0")
        refused = None
    except um.NoGitCheckout as e:
        refused = str(e)
    check("Apply is refused without .git, with a clear error and no job",
          refused and "git clone" in refused and not um._jobs, refused)
    try:
        await um._apply_portal_update({"id": "x", "log": []}, "v1.27.0")
        refused2 = None
    except um.NoGitCheckout as e:
        refused2 = str(e)
    check("the portal apply job itself refuses too (nothing is run)", bool(refused2))
    calls = []
    real_run = um._run_cmd

    async def spy(args, *a, **k):
        calls.append(args)
        return -1, "", "no"
    um._run_cmd = spy
    st, body = await call(env, "sup", "POST", "/api/admin/updates/apply", json={"component": "portal", "version": "v1.27.0"})
    um._run_cmd = real_run
    check("the apply route answers 409 with the message and runs no git command",
          st == 409 and body.get("no_git") and "git clone" in body["error"] and not calls, (st, body, calls))
    um.PORTAL_DIR = real_dir

    # ---------------------------------------------------------------- MediaMTX checksum
    name = mediamtx_integrity.archive_name("1.22.1")
    job = {"id": "t", "log": []}
    dest = tmp / "dl.tar.gz"
    url, curl = mediamtx_integrity.release_urls(base, "1.22.1")

    async def fetch_url(u, cu):
        try:
            await um._download_verified_mediamtx(job, u, cu, name, dest)
            return None
        except mediamtx_integrity.IntegrityError as e:
            return str(e)

    async def fetch():
        return await fetch_url(url, curl)

    mm["sums"] = good_sums(name)
    err = await fetch()
    check("checksum: a matching archive is accepted and kept", err is None and dest.read_bytes() == CHECKSUM_ARCHIVE, err)
    dest.unlink()
    mm["sums"] = f"{'1' * 64} *{name}\n"
    err = await fetch()
    check("checksum: a mismatch is refused, says so, and the archive file is removed",
          err and "mismatch" in err and not dest.exists(), err)
    mm["sums"] = None
    err = await fetch()
    check("checksum: a missing checksum file is refused with the reason", err and "checksums.sha256" in err and "404" in err and not dest.exists(), err)
    mm["sums"] = f"{CHECKSUM_GOOD} *some_other_file.tar.gz\n"
    reset_hits()
    err = await fetch()
    check("checksum: a checksum file with no line for the archive is refused before the big download",
          err and "no entry" in err and not any(k.endswith(".tar.gz") for k in hits), (err, hits))
    mm["sums"] = good_sums(name)
    mm["huge"] = True
    old_cap = mediamtx_integrity.MAX_ARCHIVE_BYTES
    mediamtx_integrity.MAX_ARCHIVE_BYTES = 4096
    mm["huge"] = False
    mm["archive"] = b"z" * 10000
    err = await fetch()
    check("size cap: an archive over the cap is refused", err and "larger" in err and not dest.exists(), err)
    mediamtx_integrity.MAX_ARCHIVE_BYTES = old_cap
    mm["archive"] = CHECKSUM_ARCHIVE
    old_cap2 = mediamtx_integrity.MAX_CHECKSUM_BYTES
    mediamtx_integrity.MAX_CHECKSUM_BYTES = 50
    err = await fetch()
    check("size cap: a checksum file over the cap is refused", err and "larger" in err, err)
    mediamtx_integrity.MAX_CHECKSUM_BYTES = old_cap2

    # the whole job: old binary kept, no process stopped, on a mismatch
    um.MEDIAMTX_DEST.write_bytes(b"OLD BINARY")
    ran = []

    async def spy2(args, *a, **k):
        ran.append(args)
        return 0, "", ""
    um._run_cmd = spy2
    mm["sums"] = f"{'2' * 64} *{name}\n"
    job2 = {"id": "j", "log": []}
    try:
        await um._apply_mediamtx_update(job2, "1.22.1")
        failed = None
    except RuntimeError as e:
        failed = str(e)
    um._run_cmd = real_run
    check("job: a mismatch fails the job with the reason, keeps the old binary, stops and unpacks nothing",
          failed and "mismatch" in failed and um.MEDIAMTX_DEST.read_bytes() == b"OLD BINARY" and not ran
          and any("REFUSED" in l for l in job2["log"]), (failed, ran, job2["log"]))
    mm["sums"] = None
    try:
        await um._apply_mediamtx_update({"id": "k", "log": []}, "1.22.1")
        failed = None
    except RuntimeError as e:
        failed = str(e)
    check("job: a missing checksum file fails the job and keeps the old binary",
          failed and "checksums.sha256" in failed and um.MEDIAMTX_DEST.read_bytes() == b"OLD BINARY", failed)

    # ---------------------------------------------------------------- session hygiene: headers, cookies, redirects
    mm["sums"] = good_sums(name)
    mm["archive"] = CHECKSUM_ARCHIVE
    reset_hits()
    await fetch()
    dl_headers = [h for h in headers_seen]
    check("downloads: the checksum file and the archive are asked with the fixed User-Agent and no cookie, authorization or referer",
          len(dl_headers) == 2 and all(h.get("User-Agent") == um.GITHUB_USER_AGENT for h in dl_headers)
          and not any(k.lower() in ("cookie", "authorization", "referer", "proxy-authorization") for h in dl_headers for k in h), dl_headers)
    if dest.exists():
        dest.unlink()

    # a cookie the server sets is not sent back (the default jar would, for a host name)
    port = gh.port
    um.GITHUB_API = f"http://localhost:{port}"
    um.GITHUB_DOWNLOAD = um.GITHUB_API

    async def two_calls():
        async with um._github_session() as sess:
            await um._github_get_json(sess, f"http://localhost:{port}/cookie/set", 1 << 16)
            return await um._github_get_json(sess, f"http://localhost:{port}/cookie/echo", 1 << 16)
    echoed = await two_calls()
    check("session: a cookie set by the server is not sent back on the next request", echoed["cookie"] is None and echoed["auth"] is None, echoed)
    um.GITHUB_API = base
    um.GITHUB_DOWNLOAD = base

    async def get_json(path):
        try:
            async with um._github_session() as sess:
                return await um._github_get_json(sess, base + path, 1 << 20), None
        except um.GitHubError as e:
            return None, str(e)
    d, err = await get_json("/redir/same")
    check("redirects: one inside the configured origin is followed", err is None and d["tag_name"] == "v1.27.0", err)
    other = TestServer(web.Application(), host="127.0.0.1")
    other_hits = []

    async def other_handler(request):
        other_hits.append(request.path)
        return web.json_response({"tag_name": "v9.9.9"})
    other.app.router.add_route("*", "/{tail:.*}", other_handler)
    await other.start_server()
    redirect_target["url"] = f"http://127.0.0.1:{other.port}/steal"
    d, err = await get_json("/redir/other")
    check("redirects: another host or port is refused and never contacted", d is None and err and "does not follow" in err and not other_hits, (err, other_hits))
    for target in (f"http://u:p@127.0.0.1:{gh.port}/cookie/echo", f"http://user@127.0.0.1:{gh.port}/cookie/echo"):
        redirect_target["url"] = target
        reset_hits()
        d, err = await get_json("/redir/other")
        check(f"redirects: an address with a user name or password is refused even on the configured origin ({target[:22]})",
              d is None and err and "does not follow" in err and "/cookie/echo" not in hits, (err, hits))
    check("redirects: credentials in an address are refused before the origin check",
          not mediamtx_integrity.redirect_allowed("https://u:p@github.com/x") and not mediamtx_integrity.redirect_allowed(
              f"http://u:p@127.0.0.1:{gh.port}/x", (base,)) and mediamtx_integrity.redirect_allowed(f"http://127.0.0.1:{gh.port}/x", (base,)))
    for target in ("http://example.org/x", "https://evil.example/x", "//evil.example/x", "https://api.github.com.evil.example/x",
                   "https://user:pw@github.com/x", "file:///etc/passwd", "ftp://github.com/x"):
        redirect_target["url"] = target
        d, err = await get_json("/redir/other")
        check(f"redirects: {target} is refused", d is None and err and "does not follow" in err, err)
    d, err = await get_json("/redir/loop")
    check("redirects: a loop stops after 5 hops with a clear error", d is None and err and "more than 5 redirects" in err, err)
    check("redirects: the allowed hosts are exactly GitHub's https hosts",
          all(mediamtx_integrity.redirect_allowed(f"https://{h}/x") for h in
              ("api.github.com", "github.com", "objects.githubusercontent.com", "release-assets.githubusercontent.com", "codeload.github.com"))
          and not mediamtx_integrity.redirect_allowed("http://github.com/x") and not mediamtx_integrity.redirect_allowed("https://github.com:8443/x")
          and not mediamtx_integrity.redirect_allowed("https://raw.githubusercontent.com/x"))
    redirect_target["url"] = f"http://127.0.0.1:{other.port}/steal"
    mm["sums"] = good_sums(name)
    err = await fetch_url(f"{base}/redir/asset/checksums.sha256", f"{base}/redir/asset/archive")
    check("downloads: a redirect to another host is a job error that names the refusal, and nothing is fetched there",
          err and "does not follow" in err and not other_hits and not dest.exists(), (err, other_hits))
    await other.close()
    # setup.py (urllib) applies the same rule
    import setup as portal_setup0
    portal_setup0._MEDIAMTX_DOWNLOAD_BASE = base
    other2 = TestServer(web.Application(), host="127.0.0.1")
    other2_hits = []

    async def other2_handler(request):
        other2_hits.append(request.path)
        return web.Response(text="x")
    other2.app.router.add_route("*", "/{tail:.*}", other2_handler)
    await other2.start_server()
    redirect_target["url"] = f"http://127.0.0.1:{other2.port}/steal"
    import urllib.request as _ur

    def setup_fetch(path):
        try:
            portal_setup0._download_capped(_ur.Request(base + path, headers=portal_setup0._MEDIAMTX_HEADERS), None, 1 << 16)
            return None
        except Exception as e:
            return f"{type(e).__name__}: {e}"
    err = await asyncio.to_thread(setup_fetch, "/redir/other")
    check("setup.py: a redirect to another host is refused and never contacted", err and "does not follow" in err and not other2_hits, (err, other2_hits))
    err = await asyncio.to_thread(setup_fetch, "/redir/loop")
    check("setup.py: a redirect loop stops (at most 5 hops)", err and "HTTPError" in err, err)
    await other2.close()
    redirect_target["url"] = ""

    # the whole job on a match: the archive is unpacked and the binary replaced (processes and tar are stubbed)
    import io
    import tarfile
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        info = tarfile.TarInfo("mediamtx")
        payload = b"NEW BINARY"
        info.size = len(payload)
        tf.addfile(info, io.BytesIO(payload))
    mm["archive"] = buf.getvalue()
    mm["sums"] = f"{hashlib.sha256(mm['archive']).hexdigest()} *{name}\n"
    ran2 = []

    async def spy3(args, *a, **k):
        ran2.append(args[0])
        if args[0] == "tar":
            with tarfile.open(args[2]) as tf:
                tf.extractall(args[4])
        return 0, "", ""
    um._run_cmd = spy3
    real_sleep = asyncio.sleep

    async def no_sleep(_s):
        await real_sleep(0)
    um.asyncio.sleep = no_sleep
    job3 = {"id": "m", "log": []}
    await um._apply_mediamtx_update(job3, "1.22.1")
    um.asyncio.sleep = real_sleep
    um._run_cmd = real_run
    check("job: a match unpacks, stops mediamtx and replaces the binary",
          um.MEDIAMTX_DEST.read_bytes() == b"NEW BINARY" and ran2 == ["tar", "pkill"], (ran2, job3["log"][-3:]))

    # setup.py (install-mediamtx) follows the same rules
    import setup as portal_setup
    portal_setup._MEDIAMTX_DOWNLOAD_BASE = base
    outdir = tmp / "bin"
    outdir.mkdir()
    mm["sums"] = f"{'3' * 64} *{name}\n"
    ok = await asyncio.to_thread(portal_setup.install_mediamtx, str(outdir), "1.22.1")
    check("setup.py: a mismatch installs nothing and reports failure", ok is False and not (outdir / "mediamtx").exists(), ok)
    mm["sums"] = None
    ok = await asyncio.to_thread(portal_setup.install_mediamtx, str(outdir), "1.22.1")
    check("setup.py: a missing checksum file installs nothing and reports failure", ok is False and not (outdir / "mediamtx").exists(), ok)

    # the default install: no version given, the pinned one, a fake release with checksums
    check("setup.py pins a MediaMTX release that publishes checksums.sha256 (1.21.3, what production runs)",
          portal_setup.MEDIAMTX_VERSION == "1.21.3")
    script = b"#!/bin/sh\necho mediamtx v1.21.3\n"
    buf2 = io.BytesIO()
    with tarfile.open(fileobj=buf2, mode="w:gz") as tf:
        info = tarfile.TarInfo("mediamtx")
        info.size = len(script)
        info.mode = 0o755
        tf.addfile(info, io.BytesIO(script))
    mm["archive"] = buf2.getvalue()
    pinned_name = mediamtx_integrity.archive_name(portal_setup.MEDIAMTX_VERSION)
    mm["sums"] = f"{hashlib.sha256(mm['archive']).hexdigest()} *{pinned_name}\n"
    reset_hits()
    ok = await asyncio.to_thread(portal_setup.install_mediamtx, str(outdir))
    check("setup.py: install_mediamtx() with no version installs the pinned release against the fake, checksum verified",
          ok is True and (outdir / "mediamtx").read_bytes() == script and f"/v1.21.3/{pinned_name}" in " ".join(hits), (ok, hits))
    (outdir / "mediamtx").unlink()
    reset_hits()
    ok = await asyncio.to_thread(portal_setup.install_mediamtx, str(outdir), "latest")
    check("setup.py: a version that is not X.Y.Z is refused before any request",
          ok is False and not (outdir / "mediamtx").exists() and total() == 0, hits)
    src_server = Path(server.__file__).read_text()
    check("server.py install-mediamtx takes --version and passes it on",
          'mtx_p.add_argument("--version"' in src_server and "install_mediamtx(version=args.version)" in src_server)

    # ---------------------------------------------------------------- the command line without git
    driver = tmp / "cli_driver.py"
    driver.write_text("import os, sys\nsys.path.insert(0, os.environ['UPD_ROOT'])\nfrom pathlib import Path\n"
                      "import update_manager as um\num.PORTAL_DIR = Path(os.environ['UPD_DIR'])\n"
                      "um.GITHUB_API = um.GITHUB_DOWNLOAD = os.environ['UPD_BASE']\n"
                      "async def _none():\n    return {'packages': [], 'count': 0}\n"
                      "async def _mv():\n    return '1.21.3'\n"
                      "um._check_pip_updates = um._check_system_updates = _none\num._get_mediamtx_version = _mv\n"
                      "import server\nsys.argv = ['server.py'] + sys.argv[1:]\nserver.main()\n")
    cli_dir = tmp / "cli_install"
    cli_dir.mkdir()
    (cli_dir / "VERSION").write_text("1.26.3\n")
    cli_env = {**os.environ, "UPD_ROOT": str(real_dir), "UPD_DIR": str(cli_dir),
               "UPD_BASE": base, "JWT_SECRET": "x" * 64}

    async def cli(*args):
        proc = await asyncio.create_subprocess_exec(sys.executable, str(driver), *args, cwd=str(tmp), env=cli_env,
                                                    stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT)
        out, _ = await asyncio.wait_for(proc.communicate(), 60)
        return proc.returncode, out.decode()
    um._get_portal_version = real_get_version
    mm["sums"] = good_sums(name)
    rc, out = await cli("check-updates")
    check("CLI: check-updates on an install without git prints one clear line, no traceback",
          rc == 0 and "Traceback" not in out and out.count("Not a git checkout") == 1 and "v1.26.3" in out, (rc, out[-600:]))
    rc, out = await cli("update", "--component", "portal")
    err_lines = [l for l in out.splitlines() if l.startswith("Error:")]
    check("CLI: update portal on an install without git prints one clear line and exits 1, no traceback",
          rc == 1 and "Traceback" not in out and len(err_lines) == 1 and "git clone" in err_lines[0], (rc, out[-600:]))

    await gh.close()
    shutil.rmtree(tmp, ignore_errors=True)
    await H.shutdown(env)


H.run(main, 180)
H.finish("test_update_modes")
