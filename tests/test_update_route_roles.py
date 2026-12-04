"""Who may call the update routes (1.27.0 fix pass), through the real app on a loopback server.

Apply, rollback, snapshot create and snapshot delete change the installation: they need a superadmin AND a
credential with admin power, exactly like the backups. An administrator's browser session (scope "*") and a
superadmin's narrowly scoped key are both refused, and the stubbed functions are not called. The read-only routes
(status, check, job, history, snapshot list) need the admin or superadmin role and a credential with admin power
as well; a scoped key without it gets 403. No git, pip or network is touched: update_manager's workers are stubs.

Run: venv/bin/python tests/test_update_route_roles.py
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import grant_harness as H  # noqa: E402  (installs the outbound guard, boots the real app)

import aiohttp  # noqa: E402

import auth  # noqa: E402
import update_manager as um  # noqa: E402

check = H.check
calls = []


def stub(name, result):
    async def fn(*a, **kw):
        calls.append(name)
        return result
    setattr(um, name, fn)


def install_stubs():
    stub("start_apply", "job-apply")
    stub("start_rollback", "job-rollback")
    stub("create_snapshot", {"id": "snap-1"})
    stub("delete_snapshot", True)
    stub("check_all", {"portal": {}})
    stub("list_snapshots", [])
    stub("get_history", [])
    um.get_job = lambda job_id: calls.append("get_job") or {"id": job_id, "status": "done"}


MUTATING = [
    ("apply", "POST", "/api/admin/updates/apply", {"component": "pip"}, ["start_apply"]),
    ("rollback", "POST", "/api/admin/updates/rollback", {"snapshot_id": "snap-1"}, ["start_rollback"]),
    ("snapshot create", "POST", "/api/admin/updates/snapshots", {"reason": "t"}, ["create_snapshot"]),
    ("snapshot delete", "DELETE", "/api/admin/updates/snapshots/snap-1", None, ["delete_snapshot"]),
]
READ_ONLY = [
    ("status", "GET", "/api/admin/updates/status", None, ["check_all"]),
    ("check", "POST", "/api/admin/updates/check", None, ["check_all"]),
    ("job", "GET", "/api/admin/updates/jobs/j1", None, ["get_job"]),
    ("snapshot list", "GET", "/api/admin/updates/snapshots", None, ["list_snapshots"]),
    ("history", "GET", "/api/admin/updates/history", None, ["get_history"]),
]


async def bearer(uid, scopes):
    jwt_token, _ = await auth.create_access_token(uid, scopes, name="test-key")
    return {"Authorization": f"Bearer {jwt_token}"}


async def fire(env, who, method, path, body):
    """(status, names of the stubbed workers that ran) for one request by `who`."""
    del calls[:]
    kw = {"json": body} if body is not None else {}
    if who == "anon":
        async with aiohttp.ClientSession() as s:
            async with s.request(method, env.base + path, **kw) as r:
                return r.status, list(calls)
    if isinstance(who, dict):
        async with aiohttp.ClientSession() as s:
            async with s.request(method, env.base + path, headers=who, **kw) as r:
                return r.status, list(calls)
    async with env.sessions[who].request(method, env.base + path, **kw) as r:
        return r.status, list(calls)


async def main():
    env = await H.boot(names=("sup", "adm", "bob"), superadmin=("sup",))
    await env.db.set_user_role(env.uid["adm"], "admin")
    await env.sessions["adm"].close()
    env.sessions["adm"] = await H.login(env.base, "adm")      # a login after the role change carries scope "*"
    install_stubs()
    keys = {
        "admin session": "adm",
        "superadmin session": "sup",
        "member session": "bob",
        "anonymous": "anon",
        "admin key services:read": await bearer(env.uid["adm"], ["services:read"]),
        "superadmin key services:read": await bearer(env.uid["sup"], ["services:read"]),
        "member key admin (a token that outlived a demotion)": await bearer(env.uid["bob"], ["admin"]),
        "admin key admin": await bearer(env.uid["adm"], ["admin"]),
        "superadmin key admin": await bearer(env.uid["sup"], ["admin"]),
        "superadmin key *": await bearer(env.uid["sup"], ["*"]),
    }

    for label, method, path, body, workers in MUTATING:
        allowed = {"superadmin session", "superadmin key admin", "superadmin key *"}
        for who, cred in keys.items():
            st, ran = await fire(env, cred, method, path, body)
            if who in allowed:
                check(f"{label}: {who} passes", st in (200, 201) and ran == workers, (st, ran))
            else:
                check(f"{label}: {who} is refused (401/403) and nothing ran", st in (401, 403) and ran == [], (st, ran))
        # the two cases the old rule let through
        st, ran = await fire(env, keys["admin session"], method, path, body)
        check(f"{label}: an administrator's browser session is 403, not past the check", st == 403 and ran == [], (st, ran))
        st, ran = await fire(env, keys["superadmin key services:read"], method, path, body)
        check(f"{label}: a superadmin's narrowly scoped key is 403", st == 403 and ran == [], (st, ran))

    for label, method, path, body, workers in READ_ONLY:
        allowed = {"admin session", "superadmin session", "admin key admin", "superadmin key admin", "superadmin key *"}
        for who, cred in keys.items():
            st, ran = await fire(env, cred, method, path, body)
            if who in allowed:
                check(f"{label}: {who} passes", st == 200 and ran == workers, (st, ran))
            else:
                check(f"{label}: {who} is refused (401/403) and nothing ran", st in (401, 403) and ran == [], (st, ran))

    # The two answers that are left to the role alone keep working for a scoped key (notice never asks GitHub)
    st, _ = await fire(env, keys["admin key services:read"], "GET", "/api/admin/updates/notice", None)
    check("notice: unchanged by this fix (a scoped administrator's key still reads it)", st == 200, st)
    st, _ = await fire(env, keys["admin session"], "PUT", "/api/admin/updates/settings", {"check_mode": "off"})
    check("settings PUT: an administrator is still refused", st == 403, st)

    await H.shutdown(env)


H.run(main, 90)
H.finish("update route roles")
