"""CONNECTION_LAN_ALLOW at the routes: who may save a connection to a listed private address, and what is
decided when it is opened (the dial), with the real app on a loopback test server and a temporary database
(tests/grant_harness.py; the plugin is a stand-in, so nothing is dialled).

Run: venv/bin/python tests/test_connection_lan_routes.py
"""

import asyncio
import ipaddress
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import grant_harness as h  # noqa: E402
from grant_harness import check, server  # noqa: E402

import aiohttp  # noqa: E402
import host_check  # noqa: E402

OWN = frozenset(ipaddress.ip_address(a) for a in ("10.0.0.5",))
NAMES = {}


def policy(text):
    host_check._connection_lan = host_check.parse_connection_lan(text)
    host_check._own_addresses = lambda: OWN


async def fake_resolve(host, port):
    if host not in NAMES:
        raise OSError("no such host")
    v = NAMES[host]
    return list(v() if callable(v) else v)


host_check._resolve = fake_resolve
HINT = "CONNECTION_LAN_ALLOW"


async def main():
    env = await h.boot(names=("mem", "bob", "adm", "mod"), superadmin=("adm",))
    db = env.db
    await db.set_user_role(env.uid["mod"], "admin")
    await env.sessions["mod"].close()
    env.sessions["mod"] = await h.login(env.base, "mod")
    mem, bob, adm, mod = (env.sessions[n] for n in ("mem", "bob", "adm", "mod"))
    base = env.base

    async def post(sess, body, headers=None):
        async with sess.post(base + "/api/connections", json=body, headers=headers) as r:
            return r.status, await r.json()

    async def put(sess, uuid, body):
        async with sess.put(f"{base}/api/connections/{uuid}", json=body) as r:
            return r.status, await r.json()

    def conn(host, ctype="ssh", port=22, name=None, **extra):
        return {"name": name or f"c-{host}-{port}-{len(extra)}", "type": ctype, "host": host, "port": port, **extra}

    # ---- the setting is empty: nothing changes ------------------------------------------------------------
    policy("")
    st, body = await post(mem, conn("10.0.0.220", name="e1"))
    check("empty setting: a member is refused with the plain message", st == 403 and body == {"error": "Host not allowed"}, f"{st} {body}")
    for who, sess in (("admin", mod), ("superadmin", adm)):
        st, body = await post(sess, conn("10.0.0.220", name=f"e-{who}"))
        check(f"empty setting: an {who} is refused too (403) and told where the setting is",
              st == 403 and body["error"].startswith("Host not allowed") and HINT in body["error"], f"{st} {body}")
    st, body = await post(mod, conn("93.184.216.34", name="pub"))
    check("empty setting: a public host is saved as ever", st == 201, f"{st} {body}")
    st, body = await post(mem, conn("93.184.216.34", name="mpub"))
    check("empty setting: a member saves a public host as ever", st == 201, f"{st} {body}")

    # ---- with a list --------------------------------------------------------------------------------------
    policy("10.0.0.0/24 10.1.0.7:7000")
    st, body = await post(mem, conn("10.0.0.220", name="m1"))
    check("member: a listed address is refused with the plain message, no hint of a list",
          st == 403 and body == {"error": "Host not allowed"}, f"{st} {body}")
    st, body = await post(mem, conn("93.184.216.34", "http_proxy", 80, name="m2", config={"target_url": "http://10.0.0.220:8123/"}))
    check("member: a listed address in target_url is refused", st == 403 and body == {"error": "Host not allowed"}, f"{st} {body}")
    NAMES["lan.example"] = ["10.0.0.220"]
    st, body = await post(mem, conn("lan.example", name="m3"))
    check("member: a name that resolves to a listed address is refused", st == 403 and body == {"error": "Host not allowed"}, f"{st} {body}")

    st, body = await post(mod, conn("10.0.0.220", name="a1"))
    check("admin: a listed address is saved", st == 201 and "id" in body, f"{st} {body}")
    lan_uuid = body.get("id")
    st, body = await post(adm, conn("10.0.0.221", "https", 8006, name="s1"))
    check("superadmin: a listed address is saved", st == 201, f"{st} {body}")
    st, body = await post(mod, conn("lan.example", name="a2"))
    check("admin: a name that resolves to a listed address is saved", st == 201, f"{st} {body}")
    name_uuid = body.get("id")
    st, body = await post(mod, conn("93.184.216.34", "http_proxy", 80, name="a3", config={"target_url": "http://10.0.0.220:8123/x"}))
    check("admin: a listed address in target_url is saved", st == 201, f"{st} {body}")
    st, body = await post(mod, conn("10.1.0.7", "https", 7000, name="a4"))
    check("admin: an entry with a port is saved for that port", st == 201, f"{st} {body}")
    st, body = await post(mod, conn("10.1.0.7", "ssh", 22, name="a5"))
    check("admin: the same address on another port is refused (with the hint)", st == 403 and HINT in body["error"], f"{st} {body}")
    for label, host in (("an unlisted private address", "10.0.1.5"), ("loopback", "127.0.0.1"), ("link-local", "169.254.1.1"),
                        ("the metadata address", "169.254.169.254"), ("an own address of this host", "10.0.0.5"),
                        ("an IPv4-mapped own address", "::ffff:10.0.0.5"), ("localhost", "localhost")):
        st, body = await post(mod, conn(host, name=f"x-{host}"))
        check(f"admin: {label} is refused although 10.0.0.0/24 is listed", st == 403 and body["error"].startswith("Host not allowed"), f"{st} {body}")
    st, body = await post(mod, conn("::ffff:10.0.0.222", name="mapped"))
    check("admin: the IPv4-mapped form of a listed address is saved", st == 201, f"{st} {body}")
    st, body = await post(mod, conn("0x0a0000de", name="hex"))
    check("admin: a hexadecimal spelling of a listed address is saved", st == 201, f"{st} {body}")
    st, body = await post(mod, conn("0x0a000005", name="hexown"))
    check("admin: a hexadecimal spelling of the own address is refused", st == 403, f"{st} {body}")

    # credentials: an administrator's key that is not a full-access one
    async with mod.post(base + "/api/api-keys", json={"name": "ro", "scopes": ["services:read"]}) as r:
        made = await r.json() if r.status in (200, 201) else {}
    raw = made.get("key") or made.get("api_key")
    check("an administrator can make a scoped key", bool(raw), str(made)[:120])
    async with aiohttp.ClientSession() as anon:
        async with anon.post(base + "/api/connections", json=conn("10.0.0.220", name="k1"), headers={"X-API-Key": raw}) as r:
            st, body = r.status, await r.json()
    check("an administrator's scoped API key cannot save it (403, full access needed)",
          st == 403 and "full-access" in body.get("error", ""), f"{st} {body}")
    async with mod.post(base + "/api/api-keys", json={"name": "all", "scopes": ["*"]}) as r:
        made = await r.json() if r.status in (200, 201) else {}
    raw_all = made.get("key") or made.get("api_key")
    if raw_all:
        async with aiohttp.ClientSession() as anon:
            async with anon.post(base + "/api/connections", json=conn("10.0.0.230", name="k2"), headers={"X-API-Key": raw_all}) as r:
                st, body = r.status, await r.json()
        check("an administrator's all-scope key can", st == 201, f"{st} {body}")
    # the same credential for a member
    async with mem.post(base + "/api/api-keys", json={"name": "mem-all", "scopes": ["*"]}) as r:
        made = await r.json() if r.status in (200, 201) else {}
    raw_m = made.get("key") or made.get("api_key")
    if raw_m:
        async with aiohttp.ClientSession() as anon:
            async with anon.post(base + "/api/connections", json=conn("10.0.0.231", name="k3"), headers={"X-API-Key": raw_m}) as r:
                st, body = r.status, await r.json()
        check("a member's key is refused whatever its scope", st == 403 and body.get("error") == "Host not allowed", f"{st} {body}")

    # ---- audit ---------------------------------------------------------------------------------------------
    rows = await db.get_audit_log(limit=50, action="connection.lan_target")
    text = json.dumps(rows, default=str)
    check("a connection saved with a listed target leaves audit entries naming actor and connection, created",
          len(rows) >= 4 and any(r["actor_username"] == "mod" and lan_uuid in text for r in rows) and "created" in text, text[:300])
    check("the audit entries name no address", "10.0.0" not in text and "10.1.0.7" not in text and "CONNECTION_LAN" not in text, text[:300])
    before = len(rows)
    await post(mod, conn("93.184.216.34", name="plain"))
    check("a connection that needed no list leaves none", len(await db.get_audit_log(limit=50, action="connection.lan_target")) == before)

    # ---- edits ---------------------------------------------------------------------------------------------
    st, body = await put(mod, lan_uuid, {"host": "10.0.0.223"})
    check("admin: the host of a LAN connection is moved to another listed address", st == 200, f"{st} {body}")
    rows = await db.get_audit_log(limit=50, action="connection.lan_target")
    check("... and the edit is audited", len(rows) == before + 1 and "retargeted" in json.dumps(rows, default=str))
    st, body = await put(mod, lan_uuid, {"name": "renamed"})
    check("admin: a rename needs nothing and adds no audit entry",
          st == 200 and len(await db.get_audit_log(limit=50, action="connection.lan_target")) == before + 1, f"{st} {body}")
    st, body = await put(mod, lan_uuid, {"host": "10.0.1.5"})
    check("admin: moving it to an unlisted private address is refused with the hint", st == 403 and HINT in body["error"], f"{st} {body}")
    st, body = await put(mod, lan_uuid, {"host": "127.0.0.1"})
    check("admin: moving it to loopback is refused", st == 403, f"{st} {body}")
    row = await db.get_user_connection_by_uuid(lan_uuid, env.uid["mod"])
    check("... and the stored host is untouched", row["host"] == "10.0.0.223", row["host"])

    own_uuid = (await post(mem, conn("93.184.216.34", name="memown")))[1]["id"]
    st, body = await put(mem, own_uuid, {"host": "10.0.0.220"})
    check("member: editing their own connection to a listed address is refused (plain)", st == 403 and body == {"error": "Host not allowed"}, f"{st} {body}")
    st, body = await put(mem, own_uuid, {"config": {"target_url": "http://10.0.0.220/"}})
    check("member: ... or its target_url", st == 403 and body == {"error": "Host not allowed"}, f"{st} {body}")

    # a member who was granted an administrator's connection cannot edit it
    async with mod.post(f"{base}/api/connections/{lan_uuid}/shares", json={"usernames": ["bob"]}) as r:
        check("the administrator shares the LAN connection with a member", r.status == 200, str(r.status))
    st, body = await put(bob, lan_uuid, {"host": "93.184.216.34"})
    row = await db.get_user_connection_by_uuid(lan_uuid, env.uid["mod"])
    check("a grantee cannot edit the host (404, owner only) and nothing changed", st == 404 and row["host"] == "10.0.0.223", f"{st} {body}")
    st, body = await put(bob, lan_uuid, {"host": "10.0.0.224"})
    check("... not even to another listed address", st == 404, f"{st} {body}")

    # a session that still carries the all-scope token of an account that is no longer an administrator
    await db.set_user_role(env.uid["mod"], "user")
    st, body = await post(mod, conn("10.0.0.226", name="demoted"))
    check("a demoted account's old all-scope session is refused (role is read from the database, plain message)",
          st == 403 and body == {"error": "Host not allowed"}, f"{st} {body}")
    st, body = await put(mod, lan_uuid, {"host": "10.0.0.227"})
    check("... for an edit too", st == 403 and body == {"error": "Host not allowed"}, f"{st} {body}")
    await db.set_user_role(env.uid["mod"], "admin")

    # ---- the settings line ---------------------------------------------------------------------------------
    async def perms(sess):
        async with sess.get(base + "/api/settings/permissions") as r:
            return r.status, (await r.json() if r.status == 200 else None)

    st, d = await perms(mod)
    check("admin: the setting is shown as a count, without the entries", st == 200 and d["connection_lan"] == {"enabled": True, "count": 2}, str(d))
    st, d = await perms(adm)
    check("superadmin: the entries are shown", st == 200 and d["connection_lan"]["entries"] == ["10.0.0.0/24", "10.1.0.7/32:7000"], str(d))
    st, d = await perms(mem)
    check("member: no access to the page", st == 403)
    policy("")
    st, d = await perms(mod)
    check("empty setting: shown as off", d["connection_lan"] == {"enabled": False, "count": 0}, str(d))
    policy("10.0.0.0/24 10.1.0.7:7000")

    # ---- the dial ------------------------------------------------------------------------------------------
    async def dial(sess, uuid):
        ws = await sess.ws_connect(base.replace("http", "ws") + f"/ws/user-connection/{uuid}")
        msg = await asyncio.wait_for(ws.receive(), 5)
        data = msg.json() if msg.type == aiohttp.WSMsgType.TEXT else {}
        await ws.close()
        return data

    d = await dial(bob, lan_uuid)
    check("a grantee opens an administrator's LAN connection", d.get("type") == "ready", str(d))
    d = await dial(mod, lan_uuid)
    check("the owner opens it", d.get("type") == "ready", str(d))
    d = await dial(mod, name_uuid)
    check("a name that resolves to a listed address opens", d.get("type") == "ready", str(d))
    NAMES["lan.example"] = ["10.0.1.50"]
    d = await dial(mod, name_uuid)
    check("rebinding after save: the name now resolves to an unlisted private address, the dial is refused",
          d.get("type") == "error" and d.get("message") == "Host not allowed", str(d))
    NAMES["lan.example"] = ["10.0.0.220", "10.0.1.50"]
    d = await dial(mod, name_uuid)
    check("a name with a listed and an unlisted private address is refused at dial", d.get("message") == "Host not allowed", str(d))
    NAMES["lan.example"] = ["127.0.0.1"]
    d = await dial(mod, name_uuid)
    check("rebinding to loopback is refused at dial", d.get("message") == "Host not allowed", str(d))
    NAMES["lan.example"] = ["10.0.0.5"]
    d = await dial(mod, name_uuid)
    check("rebinding to an address of this host is refused at dial", d.get("message") == "Host not allowed", str(d))
    NAMES["lan.example"] = ["93.184.216.34"]
    d = await dial(mod, name_uuid)
    check("rebinding to a public address is allowed as without a list", d.get("type") == "ready", str(d))
    NAMES["lan.example"] = ["10.0.0.220"]

    # a connection that is on the list but whose owner is not an administrator
    mem_lan = await db.create_user_connection(env.uid["mem"], "memlan", "ssh", "10.0.0.220", 22, "{}")
    d = await dial(mem, mem_lan)
    check("a member's own connection to a listed address (made by another route) is refused at dial", d.get("message") == "Host not allowed", str(d))
    NAMES["memname.example"] = ["93.184.216.34"]
    mem_name = await db.create_user_connection(env.uid["mem"], "memname", "ssh", "memname.example", 22, "{}")
    NAMES["memname.example"] = ["10.0.0.220"]
    d = await dial(mem, mem_name)
    check("a member's name that moved to a listed address is refused at dial", d.get("message") == "Host not allowed", str(d))

    await db.set_user_role(env.uid["mod"], "user")
    d = await dial(bob, lan_uuid)
    check("the owner lost the administrator role: the grantee's dial is refused", d.get("message") == "Host not allowed", str(d))
    await db.set_user_role(env.uid["mod"], "admin")
    d = await dial(bob, lan_uuid)
    check("... and works again with the role back", d.get("type") == "ready", str(d))
    d = await dial(bob, lan_uuid)
    policy("")
    d = await dial(bob, lan_uuid)
    check("the setting emptied (restart without it): the dial is refused", d.get("message") == "Host not allowed", str(d))

    # an http connection resolved at dial: target_url on a listed address
    policy("10.0.0.0/24")
    tu_cfg = {"target_url": "http://10.0.0.220:8123/"}
    tu = await db.create_user_connection(env.uid["mod"], "web", "http_proxy", "93.184.216.34", 80, json.dumps(tu_cfg))
    d = await dial(mod, tu)
    check("target_url on a listed address, saved by no approving save, is refused at dial", d.get("message") == "Host not allowed", str(d))
    await db.set_connection_lan_approval(tu, host_check.lan_target_fingerprint("93.184.216.34", 80, tu_cfg, "http_proxy", server.CONNECTION_TYPES))
    d = await dial(mod, tu)
    check("target_url on a listed address opens", d.get("type") == "ready", str(d))
    tu2_cfg = {"target_url": "http://10.0.1.220:8123/"}
    tu2 = await db.create_user_connection(env.uid["mod"], "web2", "http_proxy", "93.184.216.34", 80, json.dumps(tu2_cfg))
    await db.set_connection_lan_approval(tu2, host_check.lan_target_fingerprint("93.184.216.34", 80, tu2_cfg, "http_proxy", server.CONNECTION_TYPES))
    d = await dial(mod, tu2)
    check("target_url on an unlisted private address is refused at dial", d.get("message") == "Host not allowed", str(d))


    # ---- port-only and config-only edits are judged like a host edit (an entry with a port) ------------------
    policy("10.9.8.7:22")
    legacy = await db.create_user_connection(env.uid["mod"], "legacy", "ssh", "10.9.8.7", 2222, "{}")
    n_audit = len(await db.get_audit_log(limit=100, action="connection.lan_target"))
    st, body = await put(mod, legacy, {"port": 23})
    check("entry 10.9.8.7:22: an administrator's port-only edit to 23 is refused (403, with the hint)",
          st == 403 and HINT in body["error"], f"{st} {body}")
    st, body = await put(mod, legacy, {"port": 22})
    row = await db.get_user_connection_by_uuid(legacy, env.uid["mod"])
    check("... and to 22 it is accepted", st == 200 and row["port"] == 22, f"{st} {body}")
    check("... audited", len(await db.get_audit_log(limit=100, action="connection.lan_target")) == n_audit + 1)
    check("... and it earned the approval, so it can be opened", bool(row.get("lan_approved_fp")))
    d = await dial(mod, legacy)
    check("... the dial works", d.get("type") == "ready", str(d))
    st, body = await put(mod, legacy, {"port": 24})
    check("moving it away again is refused and changes nothing", st == 403 and (await db.get_user_connection_by_uuid(legacy, env.uid["mod"]))["port"] == 22)
    mem_legacy = await db.create_user_connection(env.uid["mem"], "memlegacy", "ssh", "93.184.216.34", 22, "{}")
    NAMES["memlegacy.example"] = ["93.184.216.34"]
    st, body = await put(mem, mem_legacy, {"port": 23})
    check("a member's port-only edit of an ordinary connection is still fine", st == 200, f"{st} {body}")
    policy("10.0.0.0/24 10.1.0.7:7000")

    # ---- the type decides the port that is dialled: it is part of what was approved ----------------------
    policy("10.0.0.77:22")
    typ = await db.create_user_connection(env.uid["mod"], "typed", "ssh", "10.0.0.77", None, "{}")
    st, body = await put(mod, typ, {"name": "typed"})
    check("entry 10.0.0.77:22: an ssh connection with no stored port (default 22) is approved by an administrator's save",
          st == 200 and bool(await db.get_user_connection_by_uuid(typ, env.uid["mod"]) and (await db.get_user_connection_by_uuid(typ, env.uid["mod"])).get("lan_approved_fp")), f"{st} {body}")
    d = await dial(mod, typ)
    check("... and opens", d.get("type") == "ready", str(d))
    st, body = await put(mod, typ, {"type": "vnc"})
    check("... the same connection changed to vnc (default port 5900) is refused by the administrator's own save",
          st == 403 and HINT in body["error"], f"{st} {body}")
    await db.conn.execute("UPDATE user_connections SET type = 'vnc' WHERE uuid = ?", (typ,))
    await db.conn.commit()
    d = await dial(mod, typ)
    check("... and a type changed behind the mark is refused at dial", d.get("message") == "Host not allowed", str(d))
    await db.conn.execute("UPDATE user_connections SET type = 'ssh' WHERE uuid = ?", (typ,))
    await db.conn.commit()

    policy("10.0.0.77")
    st, body = await put(mod, typ, {"type": "vnc"})
    row = await db.get_user_connection_by_uuid(typ, env.uid["mod"])
    old_fp = row.get("lan_approved_fp")
    check("entry 10.0.0.77 (any port): an administrator's type-only edit to vnc is accepted and earns the mark again",
          st == 200 and row["type"] == "vnc" and bool(old_fp), f"{st} {body}")
    d = await dial(mod, typ)
    check("... and opens", d.get("type") == "ready", str(d))
    await db.conn.execute("UPDATE user_connections SET type = 'ssh' WHERE uuid = ?", (typ,))
    await db.conn.commit()
    d = await dial(mod, typ)
    check("entry without a port: a type changed behind the mark (another default port) does not dial although the entry allows it",
          d.get("message") == "Host not allowed", str(d))
    await db.conn.execute("UPDATE user_connections SET type = 'vnc' WHERE uuid = ?", (typ,))
    await db.conn.commit()
    await db.set_user_role(env.uid["mod"], "user")
    st, body = await put(mod, typ, {"type": "ssh"})
    row = await db.get_user_connection_by_uuid(typ, env.uid["mod"])
    check("the owner, no longer an administrator, changing only the type of a LAN connection is refused (the check runs for a type edit)",
          st == 403 and row["type"] == "vnc", f"{st} {body}")
    await db.set_user_role(env.uid["mod"], "admin")
    st, body = await put(mod, typ, {"type": "ssh"})
    policy("10.0.0.0/24 10.1.0.7:7000")

    # ---- the approval mark ---------------------------------------------------------------------------------
    async def mark(uuid, owner):
        return (await db.get_user_connection_by_uuid(uuid, env.uid[owner])).get("lan_approved_fp")

    check("a save of an administrator with a full-scope credential that needed the list stored the mark",
          bool(await mark(lan_uuid, "mod")) and bool(await mark(name_uuid, "mod")))
    # no request field sets it
    st, body = await post(mod, conn("93.184.216.34", name="inj", lan_approved_fp="deadbeef"))
    check("create: a lan_approved_fp in the body is ignored", st == 201 and not await mark(body["id"], "mod"), f"{st} {body}")
    inj_uuid = body["id"]
    st, body = await put(mod, inj_uuid, {"lan_approved_fp": "deadbeef", "name": "inj2"})
    check("update: a lan_approved_fp in the body is ignored", st == 200 and not await mark(inj_uuid, "mod"), f"{st} {body}")
    st, body = await put(mod, inj_uuid, {"config": {"lan_approved_fp": "deadbeef"}})
    check("update: neither does one inside the config", not await mark(inj_uuid, "mod"))
    async with mod.get(f"{base}/api/connections") as r:
        listing = (await r.json())["connections"]
    async with bob.get(f"{base}/api/connections") as r:
        listing_bob = (await r.json())["connections"]
    async with mod.get(f"{base}/api/connections/{lan_uuid}") as r:
        detail = await r.json()
    async with bob.get(f"{base}/api/connections/{lan_uuid}/connect") as r:
        connect_bob = await r.json()
    keys = {k for c in listing + listing_bob for k in c} | set(detail) | set(connect_bob["connection"])
    check("the mark is a key of no answer (list, detail, a grantee's list and connect)", not any("lan_approved" in k for k in keys), str(sorted(keys)))
    # a public name or one that does not resolve does not earn it
    NAMES["pubname.example"] = ["93.184.216.34"]
    st, body = await post(mod, conn("pubname.example", name="pubname"))
    pub_uuid = body["id"]
    check("an administrator's save of a public name stores no mark", st == 201 and not await mark(pub_uuid, "mod"))
    st, body = await post(mod, conn("gone.example", name="gone"))
    gone_uuid = body["id"]
    check("a name that does not resolve at save stores no mark", st == 201 and not await mark(gone_uuid, "mod"))
    st, body = await post(mod, conn("93.184.216.34", "http_proxy", 80, name="halfgone",
                                    config={"target_url": "http://10.0.0.220:80/", "api_url": "http://gone.example/"}))
    check("one target that does not resolve keeps the mark from the others", st == 201 and not await mark(body["id"], "mod"), f"{st} {body}")
    # rebinding of those to a listed address
    NAMES["pubname.example"] = ["10.0.0.220"]
    NAMES["gone.example"] = ["10.0.0.220"]
    d = await dial(mod, pub_uuid)
    check("a public name later pointed at a listed address is refused at dial (nobody approved a LAN target)", d.get("message") == "Host not allowed", str(d))
    d = await dial(mod, gone_uuid)
    check("so is a name that did not resolve when it was saved", d.get("message") == "Host not allowed", str(d))
    # a member's connection, the member promoted later
    NAMES["early.example"] = ["93.184.216.34"]
    early = await db.create_user_connection(env.uid["mem"], "early", "ssh", "early.example", 22, "{}")
    NAMES["early.example"] = ["10.0.0.220"]
    await db.set_user_role(env.uid["mem"], "admin")
    d = await dial(mem, early)
    check("a member's connection whose name moved to a listed address, the member promoted: refused at dial",
          d.get("message") == "Host not allowed", str(d))
    await db.set_user_role(env.uid["mem"], "user")
    # a change of the target by a narrower credential clears the mark
    await db.set_user_role(env.uid["mod"], "user")
    before_fp = await mark(lan_uuid, "mod")
    st, body = await put(mod, lan_uuid, {"name": "renamed again"})
    check("an edit by the owner who is no longer an administrator, not touching the target, keeps the mark",
          st in (200, 403) and (await mark(lan_uuid, "mod")) == before_fp)
    st, body = await put(mod, lan_uuid, {"host": "93.184.216.35"})
    check("an edit of the host by the demoted owner is accepted for a public host", st == 200, f"{st} {body}")
    check("... and clears the mark", not await mark(lan_uuid, "mod"))
    await db.set_user_role(env.uid["mod"], "admin")
    st, body = await put(mod, lan_uuid, {"host": "10.0.0.223"})
    check("the administrator moves it back to a listed address", st == 200 and bool(await mark(lan_uuid, "mod")))
    # a host edited straight in the database (not by a save) stops matching
    await db.conn.execute("UPDATE user_connections SET host = '10.0.0.224' WHERE uuid = ?", (lan_uuid,))
    await db.conn.commit()
    d = await dial(mod, lan_uuid)
    check("a host that no longer matches the mark is refused at dial", d.get("message") == "Host not allowed", str(d))
    await db.conn.execute("UPDATE user_connections SET host = '10.0.0.223' WHERE uuid = ?", (lan_uuid,))
    await db.conn.commit()
    d = await dial(mod, lan_uuid)
    check("... and works again when it matches", d.get("type") == "ready", str(d))
    st, body = await put(mod, lan_uuid, {"config": {"target_url": "http://10.0.0.230:80/"}})
    check("an administrator adding a listed target_url earns the mark for the whole", st == 200 and bool(await mark(lan_uuid, "mod")))
    await db.conn.execute("UPDATE user_connections SET config = ? WHERE uuid = ?",
                          (server.encrypt_config(json.dumps({"target_url": "http://10.0.0.231:80/"})), lan_uuid))
    await db.conn.commit()
    d = await dial(mod, lan_uuid)
    check("a target_url changed behind the mark is refused at dial", d.get("message") == "Host not allowed", str(d))

    # ---- a restored backup keeps the mark ----------------------------------------------------------------
    import sqlite3
    import tempfile
    import backup_manager as bm
    import update_manager as um
    keep_mark = await mark(name_uuid, "mod")
    with tempfile.TemporaryDirectory(prefix="lanbk_") as tmp:
        root = Path(tmp) / "proj"
        root.mkdir(mode=0o755)
        (root / ".env").write_text("JWT_SECRET=abc\n")
        (root / ".encryption_salt").write_bytes(b"\x01salt")
        (root / ".invite_code").write_text("2026-01-01\nCODE\n")
        saved = (um.PORTAL_DIR, um.BACKUPS_DIR)
        um.PORTAL_DIR, um.BACKUPS_DIR = root, root / "backups"
        try:
            archive = await asyncio.to_thread(bm.create_archive, db.db_path, "v0.test")
            dest = Path(tmp) / "restored"
            await asyncio.to_thread(bm.restore_archive, archive["path"], str(dest))
        finally:
            um.PORTAL_DIR, um.BACKUPS_DIR = saved
        dbs = [p for p in dest.rglob("*.db")]
        got = None
        for p in dbs:
            c = sqlite3.connect(p)
            try:
                got = c.execute("SELECT lan_approved_fp FROM user_connections WHERE uuid = ?", (name_uuid,)).fetchone()
            finally:
                c.close()
        check("a restored backup keeps the approval mark", bool(keep_mark) and got is not None and got[0] == keep_mark, f"{dbs} {got} {keep_mark}")

    await h.shutdown(env)


h.run(main, 180)
h.finish("test_connection_lan_routes")
