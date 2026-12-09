"""CONNECTION_LAN_ALLOW through the HTTP proxy (/proxy/{id}/): a web connection of an administrator to a listed
address is served, to a member who was given it too; a redirect of the answer to a private address that is not
listed is refused by the connector (not dialled); a member's own connection to a listed address is refused.
The "private" addresses are stand-ins: the dial point of aiohttp is rewired to a loopback server.

Run: venv/bin/python tests/test_connection_lan_proxy.py
"""

import ipaddress
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import grant_harness as h  # noqa: E402
from grant_harness import check, server  # noqa: E402

import aiohappyeyeballs  # noqa: E402
from aiohttp import web  # noqa: E402
from aiohttp.test_utils import TestServer  # noqa: E402

import host_check  # noqa: E402

NAMES = {"lan.example": ["10.0.0.220"], "other.example": ["10.0.1.7"], "own.example": ["10.0.0.5"]}
dialled = []
loop_dials = []       # (address, port) of every dial of 127.0.0.1 (the portal's own port excluded by the test)


async def fake_resolve(host, port):
    if host not in NAMES:
        raise OSError("no such host")
    return list(NAMES[host])


async def conn_resolve(self, host, port=0, family=0):
    if host not in NAMES:
        raise OSError("no such host")
    return [{"hostname": host, "host": a, "port": port, "family": 2, "proto": 0, "flags": 0} for a in NAMES[host]]


host_check._resolve = fake_resolve
host_check.aiohttp.resolver.DefaultResolver.resolve = conn_resolve
host_check._connection_lan = host_check.parse_connection_lan("10.0.0.0/24")
host_check._own_addresses = lambda: frozenset({ipaddress.ip_address("10.0.0.5")})


async def main():
    async def page(request):
        return web.Response(text="the listed device", content_type="text/plain")

    async def go(request):
        raise web.HTTPFound(f"http://other.example:{request.url.port}/secret")

    async def secret(request):
        return web.Response(text="SECRET of the unlisted device")

    async def echo(request):
        ws = web.WebSocketResponse()
        await ws.prepare(request)
        async for msg in ws:
            await ws.send_str("echo:" + msg.data)
        return ws

    async def go_loop(request):
        raise web.HTTPFound(f"http://127.0.0.1:{request.url.port}/secret")

    async def go_own(request):
        raise web.HTTPFound(f"http://own.example:{request.url.port}/secret")

    up = web.Application()
    up.router.add_get("/", page)
    up.router.add_get("/go", go)
    up.router.add_get("/secret", secret)
    up.router.add_get("/echo", echo)
    up.router.add_get("/goloop", go_loop)
    up.router.add_get("/goown", go_own)
    srv = TestServer(up, host="127.0.0.1")
    await srv.start_server()
    port = srv.port
    real = aiohappyeyeballs.start_connection

    async def rewire(addr_infos, *a, **kw):
        if all(ai[4][0] == "127.0.0.1" for ai in addr_infos):
            loop_dials.extend(ai[4][:2] for ai in addr_infos)
            return await h.outbound_guard._real_start_connection(addr_infos, *a, **kw)      # the test's own client
        dialled.extend(ai[4][0] for ai in addr_infos)
        if all(ai[4][0] in ("10.0.0.220", "10.0.1.7") for ai in addr_infos):
            patched = [(ai[0], ai[1], ai[2], ai[3], ("127.0.0.1", ai[4][1])) if ai[0] == 2 else ai for ai in addr_infos]
            return await h.outbound_guard._real_start_connection(patched, *a, **kw)
        raise OSError("test guard")

    aiohappyeyeballs.start_connection = rewire
    env = await h.boot(names=("mem", "bob", "mod"), superadmin=())
    try:
        db = env.db
        await db.set_user_role(env.uid["mod"], "admin")
        await env.sessions["mod"].close()
        env.sessions["mod"] = await h.login(env.base, "mod")
        mod, bob, mem = env.sessions["mod"], env.sessions["bob"], env.sessions["mem"]
        cfg = json.dumps({})
        lan = await db.create_user_connection(env.uid["mod"], "dev", "http", "lan.example", port, cfg)
        await db.set_connection_lan_approval(lan, host_check.lan_target_fingerprint("lan.example", port, {}, "http", server.CONNECTION_TYPES))     # what an approving save stores
        async with mod.post(f"{env.base}/api/connections/{lan}/shares", json={"usernames": ["bob"]}) as r:
            check("shared with a member", r.status == 200, str(r.status))
        async with bob.post(f"{env.base}/api/connections/{lan}/notice") as r:       # the first-open notice of a share
            assert r.status == 200, r.status
        mine = await db.create_user_connection(env.uid["mem"], "memdev", "http", "lan.example", port, cfg)
        other = await db.create_user_connection(env.uid["mod"], "unlisted", "http", "other.example", port, cfg)
        await db.set_connection_lan_approval(other, host_check.lan_target_fingerprint("other.example", port, {}, "http", server.CONNECTION_TYPES))
        unapproved = await db.create_user_connection(env.uid["mod"], "unapproved", "http", "lan.example", port, cfg)

        async def get(sess, uuid, path=""):
            async with sess.get(f"{env.base}/proxy/{uuid}/{path}", allow_redirects=False) as r:
                return r.status, await r.text()

        st, body = await get(mod, lan)
        check("the owner (an administrator) gets the page of the listed device", st == 200 and "listed device" in body, f"{st} {body[:80]}")
        st, body = await get(bob, lan)
        check("a member the connection was given to gets it too", st == 200 and "listed device" in body, f"{st} {body[:80]}")
        n = len(dialled)
        st, body = await get(mod, lan, "go")
        check("a redirect to a private address that is not listed is not followed", "SECRET" not in body and st != 200, f"{st} {body[:80]}")
        check("... and that address was never dialled", "10.0.1.7" not in dialled[n:], str(dialled[n:]))
        st, body = await get(bob, lan, "go")
        check("... also for the member", "SECRET" not in body and st != 200, f"{st} {body[:80]}")
        st, body = await get(mem, mine)
        check("a member's own connection to a listed address is refused", st == 403 and "Host not allowed" in body, f"{st} {body[:80]}")
        for path, label in (("goloop", "loopback"), ("goown", "the portal's own address")):
            n = len(dialled)
            st, body = await get(mod, lan, path)
            check(f"a redirect to {label} is refused", "SECRET" not in body and st != 200, f"{st} {body[:80]}")
            check(f"... and {label} was never dialled", "10.0.0.5" not in dialled[n:] and not [d for d in loop_dials if d[1] == port],
                  f"{dialled[n:]} {[d for d in loop_dials if d[1] == port]}")
        st, body = await get(mod, unapproved)
        check("a connection no approving save stored the mark for is refused", st == 403 and "Host not allowed" in body, f"{st} {body[:80]}")

        # WebSocket upgrades through the proxy
        async def ws_echo(sess, uuid):
            ws = await sess.ws_connect(f"{env.base.replace('http', 'ws')}/proxy/{uuid}/echo")
            await ws.send_str("hi")
            msg = await ws.receive(timeout=5)
            await ws.close()
            return msg.data
        try:
            got = await ws_echo(mod, lan)
        except Exception as e:
            got = repr(e)
        check("a WebSocket upgrade through the connection reaches its own listed target", got == "echo:hi", str(got))
        n = len(dialled)
        try:
            got = await ws_echo(mod, other)
        except Exception as e:
            got = repr(e)
        check("a WebSocket upgrade to an unlisted private address is refused", got != "echo:hi" and "10.0.1.7" not in dialled[n:], f"{got} {dialled[n:]}")

        host_check._connection_lan = host_check.parse_connection_lan("")
        st, body = await get(mod, lan)
        check("with an empty list the owner's page is refused too", st == 403 and "Host not allowed" in body, f"{st} {body[:80]}")
    finally:
        aiohappyeyeballs.start_connection = real
        await h.shutdown(env)
        await srv.close()


h.run(main, 120)
h.finish("test_connection_lan_proxy")
