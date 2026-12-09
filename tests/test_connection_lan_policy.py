"""CONNECTION_LAN_ALLOW: the parser, the per-address policy and the dial-time checks in host_check.

No network: names are answered by a stub and the one HTTP exchange runs against a loopback server, with
the dial point of aiohttp rewritten so that a "private" address reaches that server.

Run: venv/bin/python tests/test_connection_lan_policy.py
"""

import asyncio
import logging
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

import exit_guard  # noqa: E402
import outbound_guard  # noqa: E402

outbound_guard.install()

import aiohappyeyeballs  # noqa: E402
import aiohttp  # noqa: E402
from aiohttp import web  # noqa: E402
from aiohttp.test_utils import TestServer  # noqa: E402

import host_check  # noqa: E402
from host_check import (  # noqa: E402
    HostBlockedError, HostResolveError, connection_lan_allowed, parse_connection_lan, resolve_checked_host,
)

failures = []
exit_guard.install(failures, "test_connection_lan_policy")

PUBLIC = "93.184.216.34"


def check(name, passed, detail=""):
    print(("ok:   " if passed else "FAIL: ") + name + (f"  ({detail})" if detail and not passed else ""), flush=True)
    if not passed:
        failures.append(name)


def run(coro):
    return asyncio.run(coro)


def use(text, own=()):
    """Make `text` the policy and `own` the addresses of this host."""
    import ipaddress
    host_check._connection_lan = parse_connection_lan(text)
    addrs = frozenset(ipaddress.ip_address(a) for a in own)
    host_check._own_addresses = lambda: addrs


def stub(table):
    async def _fake(host, port):
        if host not in table:
            raise OSError("no such host")
        v = table[host]
        return list(v() if callable(v) else v)
    host_check._resolve = _fake


def refused(host, port=80, **kw):
    try:
        run(resolve_checked_host(host, port, connection_lan=True, **kw))
    except HostBlockedError:
        return True
    except HostResolveError:
        return False
    return False


def allowed(host, port=80):
    try:
        run(resolve_checked_host(host, port, connection_lan=True))
        return True
    except (HostBlockedError, HostResolveError):
        return False


# --- parser -----------------------------------------------------------------------------------------------------
p = parse_connection_lan("10.0.0.0/24, 192.168.1.5 172.16.0.0/12:8080\n[fd12:3456:789a::/48]:22 fd12:3456:789a:1::5 100.64.1.0/24")
texts = [e.text for e in p.entries]
check("accepted: CIDR, address, CIDR with port, bracketed IPv6 with port, bare IPv6, CGNAT",
      texts == ["10.0.0.0/24", "192.168.1.5/32", "172.16.0.0/12:8080", "[fd12:3456:789a::/48]:22",
                "fd12:3456:789a:1::5/128", "100.64.1.0/24"] and not p.ignored, str(texts) + str(p.ignored))
check("ports are kept per entry", [e.port for e in p.entries] == [None, None, 8080, 22, None, None])
check("empty text is an empty policy", not parse_connection_lan("") and not parse_connection_lan(None) and not parse_connection_lan(" , "))
check("::ffff:10.0.0.5 is the IPv4 address", [e.text for e in parse_connection_lan("::ffff:10.0.0.5").entries] == ["10.0.0.5/32"])

bad = {
    "127.0.0.1": "loopback", "127.0.0.0/8": "loopback", "::1": "loopback",
    "169.254.169.254": "metadata", "169.254.0.0/16": "link-local", "fe80::/64": "link-local",
    "224.0.0.0/24": "multicast", "0.0.0.0": "unspecified", "100.100.100.200": "metadata", "fd00:ec2::254": "metadata",
    "8.8.8.8": "public", "93.184.216.0/24": "public", "172.0.0.0/8": "public", "11.0.0.0/8": "public",
    "0.0.0.0/0": "broader", "10.0.0.0/7": "broader", "fc00::/7": "broader", "fd00::/8": "broader", "fd12:3456::/32": "broader",
    "::/0": "broader", "not-an-address": "syntax", "10.0.0.1:99999": "port", "10.0.0.1:0": "port", "10.0.0.1:x": "port",
    "[fd12::1": "brackets", "10.0.0.256": "syntax",
}
p = parse_connection_lan(" ".join(bad))
check("every unusable entry is ignored, none is kept", not p.entries, str([e.text for e in p.entries]))
check("every ignored entry is named once", sorted(t for t, _r in p.ignored) == sorted(bad), str(p.ignored))
check("10.0.0.0/8 and 192.168.0.0/16 are the widest accepted IPv4 forms",
      len(parse_connection_lan("10.0.0.0/8 192.168.0.0/16 172.16.0.0/12 100.64.0.0/10").entries) == 4)


class Grab(logging.Handler):
    def __init__(self):
        super().__init__()
        self.lines = []

    def emit(self, record):
        self.lines.append(record.getMessage())


grab = Grab()
logging.getLogger("portal").addHandler(grab)
host_check.configure_connection_lan("10.0.0.0/24 127.0.0.1 8.8.8.8")
warn = [m for m in grab.lines if "CONNECTION_LAN_ALLOW" in m]
check("start-up logs one warning per ignored entry, naming it",
      len(warn) == 2 and "'127.0.0.1'" in warn[0] and "'8.8.8.8'" in warn[1] and "ignored" in warn[0], str(warn))
check("the valid entry is in force", host_check.connection_lan_active() and len(host_check.connection_lan_policy().entries) == 1)
host_check.configure_connection_lan("")
check("an empty setting is off", not host_check.connection_lan_active())

# zone ids and the port look-alike
p = parse_connection_lan("fe80::1%eth0 fd00::1%2 10.0.0.1%eth0")
check("an entry with an IPv6 zone id is ignored with its reason", not p.entries and len(p.ignored) == 3 and "zone id" in p.ignored[0][1], str(p.ignored))
p = parse_connection_lan("fd00::1:22 fd12:3456:789a::5 fd00::1 [fd00::1]:22 10.0.0.1:22 fd00::/48 fd00:0:0:1::22")
notes = {t: r for t, r in p.notes}
check("an IPv6 entry whose last group could be a port is kept as the whole address, with a warning that says how to write a port",
      [e.text for e in p.entries][:1] == ["fd00::1:22/128"] and "fd00::1:22" in notes and "[fd00::1]:22" in notes["fd00::1:22"]
      and "no port" in notes["fd00::1:22"], str(notes))
check("no remark for addresses that cannot be address-plus-port, bracketed ones, IPv4 or networks",
      set(notes) <= {"fd00::1:22", "fd00:0:0:1::22", "fd12:3456:789a::5"} and "[fd00::1]:22" not in notes and "10.0.0.1:22" not in notes and "fd00::/48" not in notes, str(notes))
grab.lines.clear()
host_check.configure_connection_lan("fd00::1:22 10.0.0.0/24")
warn = [m for m in grab.lines if "CONNECTION_LAN_ALLOW" in m]
check("start-up logs one warning for it, naming the entry and the bracket form",
      len(warn) == 1 and "'fd00::1:22'" in warn[0] and "[fd00::1]:22" in warn[0], str(warn))
host_check.configure_connection_lan("")

# the own-address set itself (the real function, with psutil patched)
from collections import namedtuple  # noqa: E402
import socket as _socket  # noqa: E402
import psutil  # noqa: E402

Snic = namedtuple("snic", "family address netmask broadcast ptp")


def nic(*addrs):
    return {"eth0": [Snic(_socket.AF_INET6 if ":" in a else _socket.AF_INET, a, None, None, None) for a in addrs]}


import importlib  # noqa: E402

fresh = importlib.reload(host_check)       # the real _own_addresses (the earlier tests replaced it with a stub)
host_check = fresh
parsed = host_check.parse_connection_lan("10.0.0.0/24")
real_net_if_addrs = psutil.net_if_addrs


def own_with(fn):
    host_check._own_cache = (0.0, None)
    psutil.net_if_addrs = fn
    try:
        return host_check._own_addresses(), host_check.connection_lan_allowed("10.0.0.220", 22, parsed)
    finally:
        psutil.net_if_addrs = real_net_if_addrs
        host_check._own_cache = (0.0, None)


def boom():
    raise OSError("no netlink")


got, ok = own_with(lambda: nic("10.0.0.5", "127.0.0.1"))
check("the real own-address function: addresses read, a listed address of someone else is allowed", ok and len(got) == 2, str(got))
got, ok = own_with(lambda: {})
check("psutil answers nothing: the own addresses are unknown and nothing is allowed", got is None and not ok, f"{got} {ok}")
got, ok = own_with(lambda: nic("127.0.0.1", "::1"))
check("psutil shows loopback only: unknown, nothing is allowed", got is None and not ok, f"{got} {ok}")
got, ok = own_with(lambda: {"eth0": []})
check("an interface without addresses: unknown, nothing is allowed", got is None and not ok, f"{got} {ok}")
got, ok = own_with(boom)
check("psutil raises: nothing is allowed", got is None and not ok, f"{got} {ok}")
host_check._own_cache = (0.0, None)
psutil.net_if_addrs = lambda: nic("10.0.0.5", "10.0.0.6")
try:
    check("the own address of the real function is refused although listed",
          not host_check.connection_lan_allowed("10.0.0.5", 22, parsed) and host_check.connection_lan_allowed("10.0.0.220", 22, parsed))
finally:
    psutil.net_if_addrs = real_net_if_addrs
    host_check._own_cache = (0.0, None)
# the later tests use the stubbed set again
from host_check import (  # noqa: E402,F811
    HostBlockedError, HostResolveError, connection_lan_allowed, parse_connection_lan, resolve_checked_host,
)

# --- policy: connection_lan_allowed -----------------------------------------------------------------------------
OWN = ("10.0.0.5", "fd12:3456:789a::5")
use("10.0.0.0/24 10.1.0.7:7000 fd12:3456:789a::/48 192.168.0.0/16", own=OWN)
check("a listed address is allowed", connection_lan_allowed("10.0.0.220", 22) and connection_lan_allowed("10.0.0.220", 0))
check("an unlisted private address is not", not connection_lan_allowed("10.0.1.220", 22) and not connection_lan_allowed("172.16.0.9", 22))
check("with a port on the entry only that port", connection_lan_allowed("10.1.0.7", 7000) and not connection_lan_allowed("10.1.0.7", 7001)
      and not connection_lan_allowed("10.1.0.7", 0) and not connection_lan_allowed("10.1.0.7", 22))
check("IPv6 ULA listed", connection_lan_allowed("fd12:3456:789a::77", 22) and not connection_lan_allowed("fd12:3456:789b::77", 22))
for label, addr in (("loopback", "127.0.0.1"), ("loopback v6", "::1"), ("link-local", "169.254.1.1"), ("metadata", "169.254.169.254"),
                    ("multicast", "224.0.0.1"), ("unspecified", "0.0.0.0"), ("own address", "10.0.0.5"), ("own v6 address", "fd12:3456:789a::5"),
                    ("public", PUBLIC), ("link-local v6", "fe80::1")):
    check(f"{label} is not allowed", not connection_lan_allowed(addr, 22))
use("10.0.0.0/8 100.64.0.0/10 fd00::/48 fd00:ec2::/64", own=OWN)
check("a listed network that contains an own address or a metadata address (fd00:ec2::/64 holds fd00:ec2::254) does not allow that address",
      not connection_lan_allowed("10.0.0.5", 22) and not connection_lan_allowed("100.100.100.200", 80)
      and not connection_lan_allowed("fd00:ec2::254", 80) and connection_lan_allowed("fd00:ec2::255", 80)
      and connection_lan_allowed("100.100.100.201", 80)
      and connection_lan_allowed("10.99.1.1", 22))
use("10.0.0.0/24 10.1.0.7:7000", own=OWN)
check("IPv4-mapped forms are judged as the IPv4 address",
      connection_lan_allowed("::ffff:10.0.0.220", 22) and connection_lan_allowed("::ffff:a00:dc", 22)
      and not connection_lan_allowed("::ffff:10.0.0.5", 22) and not connection_lan_allowed("::ffff:127.0.0.1", 22)
      and not connection_lan_allowed("::ffff:10.0.1.1", 22) and connection_lan_allowed("::ffff:10.1.0.7", 7000)
      and not connection_lan_allowed("::ffff:10.1.0.7", 7001))
check("brackets and a zone id are tolerated", connection_lan_allowed("[10.0.0.220]", 22))
check("text that is no address is not allowed", not connection_lan_allowed("lan.example", 22) and not connection_lan_allowed("", 22))
use("", own=OWN)
check("an empty policy allows nothing", not connection_lan_allowed("10.0.0.220", 22))
use("10.0.0.0/24", own=OWN)
host_check._own_addresses = lambda: None
check("addresses of this host that cannot be read: nothing is allowed", not connection_lan_allowed("10.0.0.220", 22))

# --- resolve_checked_host: literals, numeric spellings, names ---------------------------------------------------
use("10.0.0.0/24 10.1.0.7:7000", own=OWN)
stub({"lan.example": ["10.0.0.220"], "mixed.example": ["10.0.0.220", "10.9.9.9"], "mixedpub.example": ["10.0.0.220", PUBLIC],
      "pub.example": [PUBLIC], "own.example": ["10.0.0.5"], "loop.example": ["127.0.0.1"], "meta.example": ["169.254.169.254"],
      "other.example": ["10.0.1.7"], "portname.example": ["10.1.0.7"]})
check("a listed literal is allowed", allowed("10.0.0.220", 22) and run(resolve_checked_host("10.0.0.220", 22, connection_lan=True)) == ["10.0.0.220"])
try:
    run(resolve_checked_host("10.0.0.220", 22))
    check("the default policy (no connection_lan) still refuses a listed literal", False)
except HostBlockedError:
    check("the default policy (no connection_lan) still refuses a listed literal", True)
check("an unlisted private literal is refused", refused("10.0.1.7", 22))
check("numeric spellings are normalised before the policy: decimal, hex, octal",
      allowed("167772380", 22) and allowed("0x0a0000dc", 22) and allowed("012.0.0.220", 22)
      and refused("167772417") and refused("0x0a000105") and refused("2130706433") and refused("0x7f000001"))
check("a numeric spelling of the own address is refused", refused("167772165") and refused("0x0a000005"))
check("IPv4-mapped literals", allowed("::ffff:10.0.0.220", 22) and refused("::ffff:10.0.1.7", 22) and refused("::ffff:127.0.0.1", 22)
      and refused("::ffff:10.0.0.5", 22))
check("names stay refused: localhost, metadata, host.docker.internal",
      refused("localhost") and refused("LOCALHOST.") and refused("metadata.google.internal") and refused("host.docker.internal"))
check("loopback, link-local, metadata and own literals are refused", refused("127.0.0.1") and refused("169.254.169.254")
      and refused("0.0.0.0") and refused("10.0.0.5") and refused("::1"))
check("a name that resolves to a listed address is allowed", allowed("lan.example", 22))
check("a name with one listed and one unlisted private address is refused", refused("mixed.example", 22))
check("a name with a listed private and a public address is allowed", allowed("mixedpub.example", 22))
check("a public name is allowed as before", allowed("pub.example", 443))
check("a name that resolves to this host's own address is refused although it is listed", refused("own.example", 22))
check("names that resolve to loopback, metadata or an unlisted private address are refused",
      refused("loop.example") and refused("meta.example") and refused("other.example"))
check("the entry's port is enforced for a name", allowed("portname.example", 7000) and refused("portname.example", 7001)
      and refused("portname.example", 0))
check("a name that cannot be resolved still fails closed", not allowed("gone.example") and not refused("gone.example"))

# --- dial time: a name that moved after it was saved ------------------------------------------------------------
answer = {"v": ["10.0.0.220"]}
stub({"moving.example": lambda: answer["v"]})
check("saved while it resolves to a listed address", allowed("moving.example", 22))
answer["v"] = ["10.0.1.50"]
check("rebinding to an unlisted private address is refused at the next check", refused("moving.example", 22))
answer["v"] = ["127.0.0.1"]
check("rebinding to loopback is refused", refused("moving.example", 22))
answer["v"] = ["10.0.0.220", "10.0.0.221"]
check("two listed addresses are allowed and both returned", run(resolve_checked_host("moving.example", 22, connection_lan=True)) == ["10.0.0.220", "10.0.0.221"])
answer["v"] = [PUBLIC]
check("rebinding to a public address is allowed (as without the list)", allowed("moving.example", 22))

# --- the cache keeps the port and the list apart ----------------------------------------------------------------
host_check._check_cache.clear()
stub({"c.example": ["10.1.0.7"]})


async def cached():
    ok = await host_check.resolve_checked_host_cached("c.example", 7000, connection_lan=True)
    try:
        await host_check.resolve_checked_host_cached("c.example", 7001, connection_lan=True)
        other_port = "accepted"
    except HostBlockedError:
        other_port = "refused"
    try:
        await host_check.resolve_checked_host_cached("c.example", 7000)
        plain = "accepted"
    except HostBlockedError:
        plain = "refused"
    return ok, other_port, plain


ok, other_port, plain = run(cached())
check("cached verdicts do not leak between ports or between the list and the default policy",
      ok == ["10.1.0.7"] and other_port == "refused" and plain == "refused", f"{ok} {other_port} {plain}")

# --- the connector: redirects and sub-requests -----------------------------------------------------------------
dialled = []


async def http_checks():
    async def start(request):
        return web.Response(text="listed")

    async def redirect_same(request):
        raise web.HTTPFound("http://lan.example:%d/ok" % request.url.port)

    async def redirect_other(request):
        raise web.HTTPFound("http://other.example:%d/secret" % request.url.port)

    async def redirect_literal(request):
        raise web.HTTPFound("http://10.0.1.9:%d/secret" % request.url.port)

    async def redirect_loop(request):
        raise web.HTTPFound("http://127.0.0.1:%d/secret" % request.url.port)

    app = web.Application()
    app.router.add_get("/", start)
    app.router.add_get("/ok", start)
    app.router.add_get("/same", redirect_same)
    app.router.add_get("/other", redirect_other)
    app.router.add_get("/literal", redirect_literal)
    app.router.add_get("/loop", redirect_loop)
    srv = TestServer(app, host="127.0.0.1")
    await srv.start_server()
    port = srv.port
    real = aiohappyeyeballs.start_connection

    async def rewire(addr_infos, *a, **kw):
        # the "private" address is this loopback server; everything else is recorded and refused
        dialled.extend(ai[4][0] for ai in addr_infos)
        if all(ai[4][0] in ("10.0.0.220", "10.0.1.7", "10.0.1.9") for ai in addr_infos):
            patched = [(ai[0], ai[1], ai[2], ai[3], ("127.0.0.1", ai[4][1])) if ai[0] == 2 else ai for ai in addr_infos]
            return await outbound_guard._real_start_connection(patched, *a, **kw)
        raise OSError("test guard")

    aiohappyeyeballs.start_connection = rewire
    try:
        async def resolve(self, host, port=0, family=0):
            table = {"lan.example": "10.0.0.220", "other.example": "10.0.1.7"}
            if host not in table:
                raise OSError("no such host")
            return [{"hostname": host, "host": table[host], "port": port, "family": 2, "proto": 0, "flags": 0}]

        host_check.aiohttp.resolver.DefaultResolver.resolve = resolve
        use("10.0.0.0/24", own=OWN)

        async def get(url, lan=True, follow=True):
            conn = host_check._SSRFSafeConnector(connection_lan=lan)
            async with aiohttp.ClientSession(connector=conn) as s:
                try:
                    async with s.get(url, allow_redirects=follow) as r:
                        return r.status, await r.text()
                except aiohttp.ClientError as e:
                    cause = getattr(e, "os_error", None) or e.__cause__ or e
                    return ("blocked" if isinstance(cause, HostBlockedError) else "error"), repr(e)

        st, body = await get(f"http://lan.example:{port}/")
        check("the connector dials a listed private address", st == 200 and body == "listed", f"{st} {body}")
        st, body = await get(f"http://lan.example:{port}/same")
        check("a redirect to another listed name is followed", st == 200, f"{st} {body}")
        n = len(dialled)
        for path in ("other", "literal", "loop"):
            st, body = await get(f"http://lan.example:{port}/{path}")
            check(f"a redirect ({path}) to an address that is not listed is refused by the connector", st == "blocked", f"{st} {body}")
        check("nothing was dialled for those redirects but the first hop",
              dialled[n:].count("10.0.1.7") == 0 and dialled[n:].count("10.0.1.9") == 0 and "127.0.0.1" not in dialled, str(dialled[n:]))
        st, body = await get(f"http://lan.example:{port}/", lan=False)
        check("the same connector without connection_lan refuses the listed address", st == "blocked", f"{st}")
        use("10.0.0.0/24 10.0.1.9:1", own=OWN)
        st, body = await get(f"http://lan.example:{port}/literal")
        check("a literal whose entry has another port is refused", st == "blocked", f"{st}")
        use(f"10.0.0.0/24:{port + 1}", own=OWN)
        st, body = await get(f"http://lan.example:{port}/")
        check("the entry's port is enforced by the connector", st == "blocked", f"{st}")
        use(f"10.0.0.0/24:{port}", own=OWN)
        st, body = await get(f"http://lan.example:{port}/")
        check("and passes on the right port", st == 200, f"{st}")
        use("", own=OWN)
        st, body = await get(f"http://lan.example:{port}/")
        check("with an empty list the connector refuses as before", st == "blocked", f"{st}")
    finally:
        aiohappyeyeballs.start_connection = real
        await srv.close()


run(http_checks())

# --- the connection health probe uses the same policy ---------------------------------------------------------------
import connection_health as ch  # noqa: E402


async def probes():
    async def fake_try(addrs, attempt, timeout):
        class W:
            def close(self):
                pass

            async def wait_closed(self):
                pass
        return object(), W()

    ch.try_each_address = fake_try
    use("10.0.0.0/24", own=OWN)
    stub({})
    plain = ch.Target("tcp", "10.0.0.220", 22)
    listed = ch.Target("tcp", "10.0.0.220", 22, connection_lan=True)
    unlisted = ch.Target("tcp", "10.0.1.220", 22, connection_lan=True)
    r1, r2, r3 = await ch.probe_target(plain), await ch.probe_target(listed), await ch.probe_target(unlisted)
    check("health probe: a listed target of an administrator's connection is probed, others stay refused",
          (r1.kind, r2.kind, r3.kind) == ("refused", "ok", "refused"), str((r1, r2, r3)))
    check("health probe: a target the list applies to is not merged with one it does not apply to", plain.key != listed.key)


run(probes())

if failures:
    print(f"\n{len(failures)} FAILED: " + "; ".join(failures))
    sys.exit(1)
print("\ntest_connection_lan_policy: all checks passed")
