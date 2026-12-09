"""The marker a dial leaves for the plugins (`_lan_ok`) only means something together with the markers of a
checked user dial (`_pinned_hosts`, `_ssrf_safe`), and a stored config can never supply any of them. Also that
the SFTP browser and the plugins that dial again apply the list only when told to.

Run: venv/bin/python tests/test_connection_lan_markers.py
"""

import asyncio
import ipaddress
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import grant_harness as h  # noqa: E402
from grant_harness import check, server  # noqa: E402

import host_check  # noqa: E402
import sftp_browser  # noqa: E402
from plugins import http_proxy as hp  # noqa: E402
from plugins import mediamtx as mm  # noqa: E402
from plugins import proxmox as px  # noqa: E402

host_check._connection_lan = host_check.parse_connection_lan("10.0.0.0/24")
host_check._own_addresses = lambda: frozenset({ipaddress.ip_address("10.0.0.5")})
NAMES = {}


async def fake_resolve(host, port):
    if host not in NAMES:
        raise OSError("no such host")
    return list(NAMES[host])


host_check._resolve = fake_resolve
seen = []


class Capture:
    async def handle_websocket(self, ws, target, user_id):
        seen.append(dict(target.config))
        await ws.send_json({"type": "ready"})
        async for _ in ws:
            pass


async def main():
    env = await h.boot(names=("mem", "mod"), superadmin=())
    db = env.db
    await db.set_user_role(env.uid["mod"], "admin")
    await env.sessions["mod"].close()
    env.sessions["mod"] = await h.login(env.base, "mod")
    mod, mem = env.sessions["mod"], env.sessions["mem"]
    server.get_plugin = lambda name: Capture()
    NAMES["lan.example"] = ["10.0.0.220"]

    async def dial(sess, uuid):
        ws = await sess.ws_connect(env.base.replace("http", "ws") + f"/ws/user-connection/{uuid}")
        msg = await asyncio.wait_for(ws.receive(), 5)
        await ws.close()
        return msg.json() if msg.type.name == "TEXT" else {}

    async def create(sess, body):
        async with sess.post(env.base + "/api/connections", json=body) as r:
            return r.status, await r.json()

    # a stored config that carries the markers, on a connection nobody approved
    evil = {"_lan_ok": True, "_pinned_hosts": ["10.0.0.220"], "_ssrf_safe": True, "_server_hostname": "x"}
    u = await db.create_user_connection(env.uid["mem"], "evil", "ssh", "93.184.216.34", 22, json.dumps(evil))
    seen.clear()
    d = await dial(mem, u)
    cfg = seen[0] if seen else {}
    check("a stored config with _lan_ok and _pinned_hosts gains nothing: the markers are reset", d.get("type") == "ready"
          and "_lan_ok" not in cfg and cfg.get("_pinned_hosts") == ["93.184.216.34"], str(cfg))
    u = await db.create_user_connection(env.uid["mod"], "evil2", "http_proxy", "93.184.216.34", 80, json.dumps(evil))
    seen.clear()
    await dial(mod, u)
    cfg = seen[0] if seen else {}
    check("... also for an administrator's unapproved connection (http_proxy)", "_lan_ok" not in cfg and cfg.get("_ssrf_safe") is True, str(cfg))

    # an approved one carries _lan_ok together with the pinned addresses
    st, body = await create(mod, {"name": "lan", "type": "ssh", "host": "10.0.0.220", "port": 22})
    seen.clear()
    await dial(mod, body["id"])
    cfg = seen[0] if seen else {}
    check("an approved connection carries _lan_ok with the checked pinned addresses", cfg.get("_lan_ok") is True
          and cfg.get("_pinned_hosts") == ["10.0.0.220"], str(cfg))
    st, body = await create(mod, {"name": "lanweb", "type": "http_proxy", "host": "93.184.216.34", "port": 80,
                                  "config": {"target_url": "http://10.0.0.220:8123/"}})
    seen.clear()
    await dial(mod, body["id"])
    cfg = seen[0] if seen else {}
    check("an approved web connection carries _lan_ok with _ssrf_safe", cfg.get("_lan_ok") is True and cfg.get("_ssrf_safe") is True, str(cfg))
    st, body = await create(mod, {"name": "lanvpn", "type": "vpn_tunnel", "host": "10.0.0.220", "port": 1080})
    seen.clear()
    await dial(mod, body["id"])
    cfg = seen[0] if seen else {}
    check("the vpn tunnel dials no address of its own: it gets no pinned address",
          "_pinned_hosts" not in cfg, str(cfg))

    # the plugins on their own
    plain = hp._new_connector({"_lan_ok": True}, False)
    check("http_proxy: _lan_ok without _ssrf_safe changes nothing (a service keeps its plain connector)",
          not isinstance(plain, host_check._CheckedConnector))
    await plain.close()
    both = hp._new_connector({"_lan_ok": True, "_ssrf_safe": True}, False)
    check("http_proxy: with _ssrf_safe the checked connector carries the list", isinstance(both, host_check._CheckedConnector) and both._connection_lan is True)
    await both.close()
    only = hp._new_connector({"_ssrf_safe": True}, False)
    check("http_proxy: with _ssrf_safe alone it does not", only._connection_lan is False)
    await only.close()
    pl = px.ProxmoxPlugin()
    c1 = pl._get_client({"host": "h", "_lan_ok": True})
    c2 = pl._get_client({"host": "h", "_lan_ok": True, "_pinned_hosts": ["10.0.0.220"]})
    c3 = pl._get_client({"host": "h", "_pinned_hosts": ["10.0.0.220"]})
    check("proxmox: _lan_ok alone changes nothing; with the pinned addresses it applies; the pinned addresses alone do not",
          (c1.restrict_hosts, c1.connection_lan) == (False, False) and (c2.restrict_hosts, c2.connection_lan) == (True, True)
          and (c3.restrict_hosts, c3.connection_lan) == (True, False), f"{c1.connection_lan} {c2.connection_lan} {c3.connection_lan}")

    made = []
    real_conn = mm._SSRFSafeConnector

    def spy(**kw):
        made.append(kw)
        return real_conn(**kw)

    async def loop_stub(self, *a, **k):
        return None
    mm._SSRFSafeConnector = spy
    saved_loop = mm.MediaMTXPlugin._session_loop
    mm.MediaMTXPlugin._session_loop = loop_stub
    try:
        plug = mm.MediaMTXPlugin()
        for cfg, label in (({"_lan_ok": True}, "_lan_ok alone"), ({"_ssrf_safe": True}, "_ssrf_safe alone"),
                           ({"_ssrf_safe": True, "_lan_ok": True}, "both")):
            made.clear()
            await plug.handle_websocket(None, type("T", (), {"config": cfg})(), 1)
            made_lan = [kw.get("connection_lan") for kw in made]
            expect = [] if label == "_lan_ok alone" else ([True] if label == "both" else [None])
            check(f"mediamtx: {label}: connector made = {expect}", made_lan == expect, str(made_lan))
    finally:
        mm._SSRFSafeConnector = real_conn
        mm.MediaMTXPlugin._session_loop = saved_loop

    # the SFTP browser
    got = []
    real_r = sftp_browser.resolve_checked_host

    async def r(host, port, **kw):
        got.append(kw)
        raise host_check.HostBlockedError()
    sftp_browser.resolve_checked_host = r
    try:
        conn = {"host": "10.0.0.220", "port": 22, "config": {}}
        await sftp_browser.connect_sftp(conn)
        await sftp_browser.connect_sftp(conn, connection_lan=True)
    finally:
        sftp_browser.resolve_checked_host = real_r
    check("sftp_browser: the list is asked for only when told", got == [{}, {"connection_lan": True}], str(got))
    st, body = await create(mod, {"name": "sf", "type": "sftp", "host": "10.0.0.221", "port": 22})
    sf = await db.get_user_connection_by_uuid(body["id"], env.uid["mod"])
    check("server: an approved connection is judged able to dial the list, one with the mark removed is not",
          await server._owner_may_dial_lan(sf) and not await server._owner_may_dial_lan({**sf, "lan_approved_fp": None})
          and not await server._owner_may_dial_lan({**sf, "host": "10.0.0.222"}))
    await db.set_user_role(env.uid["mod"], "user")
    check("... nor when the owner is no longer an administrator", not await server._owner_may_dial_lan(sf))
    check("the two URL key lists are the same", tuple(server._USER_CONFIG_URL_KEYS) == tuple(host_check.LAN_URL_KEYS))
    # ---- the health monitor asks for the same mark -------------------------------------------------------
    import connection_health as ch
    await db.set_user_role(env.uid["mod"], "admin")
    await db.set_setting(ch.SETTING_ENABLED, "1")
    st, body = await create(mod, {"name": "hmarked", "type": "ssh", "host": "10.0.0.231", "port": 22})
    marked_uuid = body["id"]
    plain_uuid = await db.create_user_connection(env.uid["mod"], "hplain", "ssh", "10.0.0.232", 22, "{}")
    for uuid in (marked_uuid, plain_uuid):
        row = await db.get_user_connection_by_uuid(uuid, env.uid["mod"])
        await db.set_connection_prefs(env.uid["mod"], row["id"], {"pinned": True}, owner=True)
    probed = {}

    async def probe(target, *, lan=False):
        probed[target.host] = target.connection_lan
        return ch.Result("ok", 5)

    mon = ch.Monitor(db, server.CONNECTION_TYPES, emit=lambda *a, **k: None, probe=probe)
    await mon.run_round()
    check("health monitor: a connection with a valid mark is probed under the list, one without is not",
          probed.get("10.0.0.231") is True and probed.get("10.0.0.232") is False, str(probed))
    # and what the real probe makes of those two targets
    class W:
        def close(self):
            pass

        async def wait_closed(self):
            pass

    async def fake_try(addrs, attempt, timeout):
        return object(), W()
    real_try = ch.try_each_address
    ch.try_each_address = fake_try
    try:
        res = {}
        for host, flag in probed.items():
            if host not in ("10.0.0.231", "10.0.0.232"):
                continue
            res[host] = (await ch.probe_target(ch.Target("tcp", host, 22, connection_lan=flag))).kind
    finally:
        ch.try_each_address = real_try
    check("health monitor: the probe of the one without a mark is refused, the other is made",
          res == {"10.0.0.231": "ok", "10.0.0.232": "refused"}, str(res))

    await h.shutdown(env)


h.run(main, 120)
h.finish("test_connection_lan_markers")
