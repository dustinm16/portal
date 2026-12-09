"""Outbound host policy: which addresses user-supplied targets may reach.

This module is the single definition of a "blocked" address (`is_blocked_host`)
and the single way to apply it to something a user typed:

  * `resolve_checked_host()` resolves a name off the event loop, refuses it if
    ANY resolved address is blocked, and returns the checked addresses so the
    caller can connect to one of them (pinning: a second DNS answer cannot
    differ from the one that was checked).
  * `_SSRFSafeConnector()` gives aiohttp the same policy at connect time,
    including IP literals and redirect targets, with TLS SNI and the Host
    header still using the original hostname.

  * Connections only, and only when CONNECTION_LAN_ALLOW lists something: `connection_lan=True` on
    the functions and the connector below lets a listed private (address, port) through, see the
    section "LAN targets for user connections".

Callers must treat every `HostCheckError` as "Host not allowed" towards the
user. Exception text never carries the resolved address; it is logged
server-side instead.
"""

import asyncio
import contextvars
import hashlib
import ipaddress
import json
import logging
import re
import socket
import time
from typing import NamedTuple

import aiohttp
import aiohttp.resolver
import psutil

logger = logging.getLogger("portal")

# A caller that repeats the same check on a schedule (the connection health probe) sets this so that
# a refused name does not write one warning per attempt; it keeps its own, once-per-change log. Only
# the log line is affected: the refusal itself is raised exactly as before.
quiet_refusals: contextvars.ContextVar = contextvars.ContextVar("host_check_quiet_refusals", default=False)

# Blocked hosts for user connections (security - no local server access)
BLOCKED_HOSTS = {'localhost', '127.0.0.1', '::1', '0.0.0.0',
                 'host.docker.internal', 'kubernetes.default',
                 '169.254.169.254', 'metadata.google.internal'}


_CGNAT_V4 = ipaddress.ip_network('100.64.0.0/10')


def is_blocked_host(host: str) -> bool:
    """Check if host is blocked for user connections.

    Blocks localhost variants, cloud metadata, and RFC 1918/6598 private ranges
    to prevent SSRF attacks against internal network services.
    """
    if not host:
        return True
    h = host.lower().strip()
    # Direct matches
    if h in BLOCKED_HOSTS:
        return True
    # 127.x.x.x range
    if h.startswith('127.'):
        return True
    # IPv6 localhost variants
    if h.startswith('::ffff:127.'):
        return True
    # IP range checks (loopback, link-local, private, shared)
    try:
        ip = ipaddress.ip_address(h)
        if ip.is_loopback or ip.is_link_local or ip.is_private:
            return True
        # RFC 6598 shared address space (100.64.0.0/10): not covered by
        # is_private, so check it explicitly. is_reserved is extra safety.
        if ip.is_reserved:
            return True
        # Deprecated IPv6 site-local fec0::/10: not covered by is_private
        if ip.version == 6 and ip.is_site_local:
            return True
        if ip.version == 4 and ip in _CGNAT_V4:
            return True
    except ValueError:
        pass
    return False


class HostCheckError(OSError):
    """Base class: the target host may not be dialled. Text is always generic."""


class HostBlockedError(HostCheckError):
    """The host, or an address it resolves to, is blocked."""

    def __init__(self):
        super().__init__("Host not allowed")


class HostResolveError(HostCheckError):
    """The host could not be resolved (so it cannot be checked or dialled)."""

    def __init__(self):
        super().__init__("Host could not be resolved")


# Legacy numeric IPv4 spellings that the C resolver accepts: 2130706433,
# 0x7f000001, 0177.0.0.1, 127.1 (and plain dotted quads).
_NUMERIC_V4_RE = re.compile(r'^(0[xX][0-9a-fA-F]+|[0-9]+)(\.(0[xX][0-9a-fA-F]+|[0-9]+)){0,3}$')


def _normalise_ip(text: str) -> str | None:
    """Canonical text for an IP literal or legacy numeric IPv4 form, else None."""
    t = text.strip()
    if t.startswith('[') and t.endswith(']'):
        t = t[1:-1]
    if '%' in t:                       # IPv6 zone id
        t = t.split('%', 1)[0]
    try:
        return str(ipaddress.ip_address(t))
    except ValueError:
        pass
    if _NUMERIC_V4_RE.match(t):
        try:
            return socket.inet_ntoa(socket.inet_aton(t))
        except (OSError, ValueError):
            return None
    return None


def is_blocked_address(addr: str) -> bool:
    """is_blocked_host() applied to an address, also in its IPv4-mapped form.

    The check is made on the raw text and, for an IPv4-mapped IPv6 address,
    on the embedded IPv4 address too; blocked if either is blocked.
    """
    if is_blocked_host(addr):
        return True
    try:
        ip = ipaddress.ip_address(addr.strip().split('%', 1)[0])
    except ValueError:
        return False
    mapped = getattr(ip, 'ipv4_mapped', None)
    return bool(mapped) and is_blocked_host(str(mapped))


# ---------------------------------------------------------------------------
# Opt-in policy for a self-hosted receiver on the LAN or this machine
# (webhooks with allow_private). Loopback, RFC 1918, CGNAT and IPv6 ULA
# addresses are allowed; everything that can reach a metadata service, the
# link-local range, the unspecified address, multicast and reserved space stays
# blocked. Public addresses pass, so this widens the default policy only.
# ---------------------------------------------------------------------------

# Metadata endpoints that sit inside ranges the LAN policy allows (ULA, CGNAT)
# or that the cloud providers document: blocked by address.
_LAN_METADATA_ADDRS = frozenset(ipaddress.ip_address(a) for a in (
    '169.254.169.254', '169.254.170.2', 'fd00:ec2::254', '100.100.100.200', '192.0.0.192'))
# Tunnel ranges that carry an IPv4 address inside them (6to4 and Teredo): refused as
# the default policy refuses them, since the embedded address could be a metadata one
_LAN_TUNNEL_NETS = (ipaddress.ip_network('2002::/16'), ipaddress.ip_network('2001::/32'))
_THIS_NETWORK_V4 = ipaddress.ip_network('0.0.0.0/8')
_LAN_BLOCKED_NAMES = frozenset({'metadata.google.internal', 'metadata', 'instance-data',
                                'kubernetes.default'})


def is_blocked_address_lan(addr: str) -> bool:
    """The allow_private policy applied to one address (fails closed on text that is no address)."""
    text = (addr or '').strip()
    if text.startswith('[') and text.endswith(']'):
        text = text[1:-1]
    try:
        ip = ipaddress.ip_address(text.split('%', 1)[0])
    except ValueError:
        return True
    mapped = getattr(ip, 'ipv4_mapped', None)
    if mapped is not None:
        ip = mapped
    if ip in _LAN_METADATA_ADDRS or ip.is_unspecified or ip.is_link_local or ip.is_multicast:
        return True
    if ip.version == 4 and ip in _THIS_NETWORK_V4:     # all of 0.0.0.0/8, not only 0.0.0.0
        return True
    if ip.is_loopback:
        return False
    if ip.version == 6 and (ip.is_site_local or any(ip in n for n in _LAN_TUNNEL_NETS)):
        return True
    return bool(ip.is_reserved)


def is_private_or_loopback_address(addr: str) -> bool:
    """True for a loopback, RFC 1918, CGNAT, ULA (any non-public) address; False for a
    public one and for text that is no address. Used to keep plain http to the LAN."""
    text = (addr or '').strip()
    if text.startswith('[') and text.endswith(']'):
        text = text[1:-1]
    try:
        ip = ipaddress.ip_address(text.split('%', 1)[0])
    except ValueError:
        return False
    mapped = getattr(ip, 'ipv4_mapped', None)
    if mapped is not None:
        ip = mapped
    return not ip.is_global


def is_blocked_name_lan(host: str) -> bool:
    """Host text that is refused under the LAN policy before any lookup."""
    h = (host or '').lower().strip().rstrip('.')
    if not h:
        return True
    return h in _LAN_BLOCKED_NAMES


def _host_blocked(h: str, lan: bool) -> bool:
    return is_blocked_name_lan(h) if lan else (is_blocked_host(h) or is_blocked_host(h.rstrip('.')))


def _addr_blocked(a: str, lan: bool) -> bool:
    return is_blocked_address_lan(a) if lan else is_blocked_address(a)


# ---------------------------------------------------------------------------
# LAN targets for user connections (CONNECTION_LAN_ALLOW in .env)
#
# Off by default. When it lists something, a user connection may dial a private address that the
# default policy refuses, but only an (address, port) the list names, and never: loopback,
# link-local, multicast, unspecified, a cloud metadata address, or any address of this host's own
# interfaces (so none of the portal's own or its managed services' ports, on any address of this
# host). The decision is made on the address that is dialled, at every dial (resolve_checked_host
# and the checked connector with connection_lan=True), so a name that moved after it was saved is
# judged again. Callers pass connection_lan=True only for a connection whose owner may use it.
# ---------------------------------------------------------------------------

_PRIVATE_USE_NETS = tuple(ipaddress.ip_network(n) for n in (
    '10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '100.64.0.0/10', 'fc00::/7'))
LAN_MIN_PREFIX_V4 = 8
LAN_MIN_PREFIX_V6 = 48


class LanEntry(NamedTuple):
    net: object               # ipaddress network
    port: int | None          # None: any port
    text: str                 # normalised, for the superadmin's view


class ConnectionLanPolicy(NamedTuple):
    entries: tuple = ()
    ignored: tuple = ()       # (entry text, reason) pairs, for the start-up warnings
    notes: tuple = ()         # (entry text, remark) pairs of entries that are kept but may not mean what they look like

    def __bool__(self):
        return bool(self.entries)


def _split_lan_token(token: str):
    """(host text, port text or None) of one entry; ValueError when the shape is wrong."""
    if token.startswith('['):
        host, bracket, rest = token[1:].partition(']')
        if not bracket or (rest and not rest.startswith(':')):
            raise ValueError("unbalanced brackets")
        return host, (rest[1:] if rest else None)
    if token.count(':') == 1:
        host, _, port = token.partition(':')
        return host, port
    return token, None                      # no colon, or an IPv6 address without a port


def parse_connection_lan(text: str) -> ConnectionLanPolicy:
    """Parse CONNECTION_LAN_ALLOW: comma or space separated entries, each an IP address or CIDR
    network, optionally with :port (an IPv6 one in brackets when a port is given). Only private-use
    ranges are kept (RFC 1918, IPv6 ULA, CGNAT) and nothing broader than /8 (IPv4) or /48 (IPv6);
    every other entry is ignored with its reason. Never raises."""
    entries, ignored, notes = [], [], []
    for token in re.split(r"[,\s]+", text or ""):
        if not token:
            continue
        if '%' in token:
            ignored.append((token, "an IPv6 zone id (%) is not accepted"))
            continue
        try:
            host, port_text = _split_lan_token(token)
            port = None
            if port_text is not None:
                if not (port_text.isascii() and port_text.isdigit()) or not 0 < int(port_text) < 65536:
                    raise ValueError("the port is not a number from 1 to 65535")
                port = int(port_text)
            net = ipaddress.ip_network(host.strip(), strict=False)
        except ValueError as e:
            reason = str(e) if str(e).startswith(("unbalanced", "the port")) else "not an IP address or network"
            ignored.append((token, reason))
            continue
        if net.version == 6 and net.prefixlen == 128 and net.network_address.ipv4_mapped is not None:
            net = ipaddress.ip_network(net.network_address.ipv4_mapped)
        addr = net.network_address
        if net.prefixlen == net.max_prefixlen and addr in _LAN_METADATA_ADDRS:
            ignored.append((token, "a cloud metadata address"))
        elif addr.is_loopback or addr.is_link_local or addr.is_multicast or addr.is_unspecified:
            ignored.append((token, "loopback, link-local, multicast and unspecified addresses are never allowed"))
        elif net.prefixlen < (LAN_MIN_PREFIX_V4 if net.version == 4 else LAN_MIN_PREFIX_V6):
            ignored.append((token, f"broader than /{LAN_MIN_PREFIX_V4} (IPv4) or /{LAN_MIN_PREFIX_V6} (IPv6)"))
        elif not any(net.version == p.version and net.subnet_of(p) for p in _PRIVATE_USE_NETS):
            ignored.append((token, "not a private-use range (RFC 1918, IPv6 ULA or 100.64.0.0/10)"))
        else:
            shown = f"[{net}]:{port}" if (port and net.version == 6) else (f"{net}:{port}" if port else str(net))
            entries.append(LanEntry(net, port, shown))
            remark = _port_lookalike(token)
            if remark:
                notes.append((token, remark))
    return ConnectionLanPolicy(tuple(entries), tuple(ignored), tuple(notes))


def _port_lookalike(token: str) -> str | None:
    """A remark for an IPv6 entry without brackets whose last group could have been meant as a port
    (fd00::1:22 is the address fd00::1:22, not fd00::1 with port 22); None for anything else."""
    if token.startswith('[') or token.count(':') < 2 or '/' in token:
        return None
    head, _, last = token.rpartition(':')
    if not (last.isascii() and last.isdigit() and 0 < int(last) < 65536):
        return None
    try:
        ipaddress.ip_address(head)
    except ValueError:
        return None
    return f"read as the IPv6 address {token} with no port; to give port {last} to {head} write [{head}]:{last}"


_connection_lan: ConnectionLanPolicy = ConnectionLanPolicy()


def configure_connection_lan(text: str) -> ConnectionLanPolicy:
    """Parse CONNECTION_LAN_ALLOW, log one warning per ignored entry and make the result the
    process-wide policy (called once at start). Returns it."""
    global _connection_lan
    policy = parse_connection_lan(text)
    for entry, reason in policy.ignored:
        logger.warning(f"CONNECTION_LAN_ALLOW: entry {entry!r} ignored ({reason})")
    for entry, remark in policy.notes:
        logger.warning(f"CONNECTION_LAN_ALLOW: entry {entry!r} kept, but {remark}")
    _connection_lan = policy
    return policy


def connection_lan_policy() -> ConnectionLanPolicy:
    return _connection_lan


def connection_lan_active() -> bool:
    return bool(_connection_lan.entries)


_OWN_TTL = 5.0
_own_cache: tuple[float, frozenset | None] = (0.0, None)
_extra_own_addresses = None        # optional callable returning more addresses (the portal's configured host names)


def set_extra_own_addresses(provider) -> None:
    """Let the application name more addresses of this host (resolved host names); a callable
    returning an iterable of address strings, which must not block."""
    global _extra_own_addresses, _own_cache
    _extra_own_addresses = provider
    _own_cache = (0.0, None)


def _own_addresses() -> frozenset | None:
    """Every address of this host's interfaces (IPv4-mapped forms unwrapped), cached for a few
    seconds. None when they cannot be read, or when the interfaces show no address but loopback
    (an empty answer is a failure, not "this host has no addresses"): callers then refuse."""
    global _own_cache
    now = time.monotonic()
    if _own_cache[1] is not None and now - _own_cache[0] < _OWN_TTL:
        return _own_cache[1]
    found = set()
    try:
        for infos in psutil.net_if_addrs().values():
            for info in infos:
                if info.family in (socket.AF_INET, socket.AF_INET6):
                    found.add(info.address.split('%', 1)[0])
        seen_real = set()
        for a in found:
            try:
                ip = ipaddress.ip_address(a)
            except ValueError:
                continue
            if not ip.is_loopback:
                seen_real.add(ip)
        if not seen_real:
            logger.warning("Own addresses: the interfaces list no address but loopback: LAN targets refused")
            return None
        if _extra_own_addresses is not None:
            found.update(_extra_own_addresses() or ())
    except Exception as e:
        logger.warning(f"Own addresses could not be read ({type(e).__name__}): LAN targets refused")
        return None
    out = set()
    for a in found:
        try:
            ip = ipaddress.ip_address(str(a).split('%', 1)[0])
        except ValueError:
            continue
        out.add(getattr(ip, 'ipv4_mapped', None) or ip)
    _own_cache = (now, frozenset(out))
    return _own_cache[1]


def connection_lan_allowed(addr: str, port: int, policy: ConnectionLanPolicy | None = None) -> bool:
    """True when a connection may dial (addr, port) because CONNECTION_LAN_ALLOW lists it.

    Never for loopback, link-local, multicast, the unspecified address, a metadata address, the
    other ranges is_blocked_address_lan() refuses, or an address of this host. A listed entry with a
    port matches that port only; port 0 (unknown) matches only an entry without a port.
    """
    policy = _connection_lan if policy is None else policy
    if not policy.entries:
        return False
    text = (addr or '').strip()
    if text.startswith('[') and text.endswith(']'):
        text = text[1:-1]
    try:
        ip = ipaddress.ip_address(text.split('%', 1)[0])
    except ValueError:
        return False
    ip = getattr(ip, 'ipv4_mapped', None) or ip
    if ip.is_loopback or is_blocked_address_lan(str(ip)):
        return False
    own = _own_addresses()
    if own is None or ip in own:
        return False
    for entry in policy.entries:
        if ip in entry.net and (entry.port is None or (port and entry.port == port)):
            return True
    return False


# The config keys that carry an address the server dials (server.py keeps the same tuple for the save-time check)
LAN_URL_KEYS = ("target_url", "api_url", "webrtc_url", "hls_url")


def effective_port(port, conn_type, types) -> int:
    """The port a dial uses: the stored one, else the default port of the connection type (`types` maps a
    type to its info with "default_port"; an unknown type or none given has no default), else 0."""
    try:
        if port and int(port) > 0:
            return int(port)
    except (TypeError, ValueError):
        return -1
    try:
        return int(((types or {}).get(conn_type) or {}).get("default_port") or 0)
    except (TypeError, ValueError):
        return 0


def lan_target_fingerprint(host, port, config, conn_type="", types=None) -> str:
    """What an approval for LAN targets is bound to: the connection type, the host, the port that will be
    dialled (the stored one, else the type's default), the config's own port and every URL that carries a
    target. A change of any of them, the type or its default port included, makes a stored approval stop
    matching."""
    if isinstance(config, str):
        try:
            config = json.loads(config) if config else {}
        except ValueError:
            config = {}
    cfg = config if isinstance(config, dict) else {}
    parts = [str(conn_type or ""), str(host or "").strip().lower(), effective_port(port, conn_type, types),
             str(cfg.get("port") or "")]
    for key in LAN_URL_KEYS:
        val = cfg.get(key)
        parts.append(val.strip() if isinstance(val, str) else "")
    text = json.dumps(parts, separators=(",", ":"), sort_keys=True)
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:32]


def connection_lan_approved(connection: dict, types=None) -> bool:
    """Whether a full-scope administrator's save approved this connection's targets as they are now:
    the stored mark (set only by such a save) matches the fingerprint of the current host, port and URLs."""
    mark = (connection or {}).get("lan_approved_fp")
    if not mark or not isinstance(mark, str):
        return False
    return mark == lan_target_fingerprint(connection.get("host"), connection.get("port"), connection.get("config"),
                                          connection.get("type"), types)


def connection_lan_used(addrs) -> bool:
    """True when some of these (already checked) addresses are ones only the LAN list let through."""
    return any(is_blocked_address(a) for a in addrs)


def _conn_addr_blocked(addr: str, port: int) -> bool:
    """The connection policy for one address: the default one, relaxed by the LAN list."""
    return is_blocked_address(addr) and not connection_lan_allowed(addr, port)


async def _resolve(host: str, port: int) -> list[str]:
    """Resolve host to address strings (stream sockets, any family). Stubbed in tests."""
    loop = asyncio.get_running_loop()
    infos = await loop.getaddrinfo(host, port or None, family=socket.AF_UNSPEC,
                                   type=socket.SOCK_STREAM)
    out: list[str] = []
    for info in infos:
        addr = info[4][0].split('%', 1)[0]
        if addr not in out:
            out.append(addr)
    return out


async def resolve_checked_host(host: str, port: int = 0, *, timeout: float = 5.0,
                               allow_private: bool = False, connection_lan: bool = False) -> list[str]:
    """Resolve `host` and return its addresses, all of which passed the policy.

    Raises HostBlockedError if the literal host or ANY resolved address is
    blocked, HostResolveError if it cannot be resolved (fail closed). Numeric
    spellings of IPv4 addresses are normalised and checked without DNS.
    With allow_private the LAN policy applies instead (see is_blocked_address_lan).
    With connection_lan (a user connection whose owner may use it) an address the default
    policy refuses passes when CONNECTION_LAN_ALLOW lists it for `port`; every address of a
    name must be allowed one way or the other. Without a configured list it changes nothing.
    """
    if not isinstance(host, str) or not host.strip():
        raise HostBlockedError()
    h = host.strip()
    if h.startswith('[') and h.endswith(']'):
        h = h[1:-1]
    conn = bool(connection_lan) and not allow_private and connection_lan_active()
    if conn:
        literal = _normalise_ip(h)
        if literal is not None:
            if _conn_addr_blocked(literal, port):
                raise HostBlockedError()
            return [literal]
        if is_blocked_host(h) or is_blocked_host(h.rstrip('.')):      # names stay refused
            raise HostBlockedError()
    elif _host_blocked(h, allow_private):
        raise HostBlockedError()

    literal = _normalise_ip(h)
    if literal is not None:
        if _addr_blocked(literal, allow_private):
            raise HostBlockedError()
        return [literal]

    try:
        addrs = await asyncio.wait_for(_resolve(h.rstrip('.') or h, port), timeout)
    except (asyncio.TimeoutError, socket.gaierror, UnicodeError, OSError, ValueError):
        raise HostResolveError() from None
    if not addrs:
        raise HostResolveError()
    for addr in addrs:
        if _conn_addr_blocked(addr, port) if conn else _addr_blocked(addr, allow_private):
            if not quiet_refusals.get():
                logger.warning(f"Outbound host check: {h!r} resolves to a blocked address ({addr})")
            raise HostBlockedError()
    return addrs


_CACHE_TTL = 30.0
_CACHE_MAX = 512
# host -> (expiry on the monotonic clock, addresses, or True when blocked)
_check_cache: dict = {}


async def resolve_checked_host_cached(host: str, port: int = 0, *, ttl: float = _CACHE_TTL,
                                      connection_lan: bool = False) -> list[str]:
    """resolve_checked_host() with a short per-host result cache.

    For callers that check many requests to the same few names (the browser
    proxy): a repeat within `ttl` seconds does not resolve again. Both the
    checked addresses and a "blocked" verdict are cached; a resolve failure
    never is. The cache is bounded. It only saves a lookup: the connector's
    own connect-time check stays authoritative for the actual dial.
    """
    if not isinstance(host, str):
        raise HostBlockedError()
    key = host.strip().lower()
    if connection_lan and connection_lan_active():
        key = (key, port or 0, True)       # a verdict that depends on the port and the list is kept apart
    now = time.monotonic()
    hit = _check_cache.get(key)
    if hit and hit[0] > now:
        if hit[1] is True:
            raise HostBlockedError()
        return list(hit[1])
    try:
        addrs = await resolve_checked_host(host, port, connection_lan=connection_lan)
    except HostBlockedError:
        _cache_put(key, now + ttl, True)
        raise
    _cache_put(key, now + ttl, list(addrs))
    return addrs


def _cache_put(key: str, expiry: float, value) -> None:
    if len(_check_cache) >= _CACHE_MAX:
        now = time.monotonic()
        for k in [k for k, v in _check_cache.items() if v[0] <= now]:
            del _check_cache[k]
        while len(_check_cache) >= _CACHE_MAX:
            _check_cache.pop(next(iter(_check_cache)))
    _check_cache[key] = (expiry, value)


def pick_dial_address(addrs: list[str]) -> str:
    """Choose the address to connect to: first IPv4 if any, else the first."""
    for a in addrs:
        if ':' not in a:
            return a
    return addrs[0]


def dial_order(addrs: list[str]) -> list[str]:
    """All checked addresses, IPv4 first (same preference as pick_dial_address)."""
    return [a for a in addrs if ':' not in a] + [a for a in addrs if ':' in a]


async def try_each_address(addrs: list[str], attempt, timeout: float | None):
    """Await `attempt(address)` for each checked address until one succeeds.

    `attempt` is a callable returning an awaitable (for example
    ``lambda a: asyncio.open_connection(a, port)``). Only connect-level
    failures (OSError, timeout) move on to the next address; any other error
    (authentication, protocol) is raised at once, so a login is never retried
    against another address. `timeout` is the total budget, shared evenly by
    the addresses that are left, so a hanging address cannot use it all up;
    with None the attempts are not time-limited here (the caller's own
    connect timeout applies to each).
    The last connect-level error is raised if every address fails.
    """
    order = dial_order(addrs)
    if not order:
        raise HostResolveError()
    loop = asyncio.get_running_loop()
    deadline = loop.time() + (timeout or 0)
    last: BaseException = HostResolveError()
    for i, addr in enumerate(order):
        share = None if timeout is None else max(deadline - loop.time(), 0.1) / (len(order) - i)
        try:
            return await asyncio.wait_for(attempt(addr), share)
        except (OSError, asyncio.TimeoutError) as e:
            last = e
    raise last


# ---------------------------------------------------------------------------
# aiohttp: same policy at connect time (pins every connection, redirect hops
# and IP literals included; SNI and Host stay on the hostname)
# ---------------------------------------------------------------------------

# The connector override below relies on this private hook. If an aiohttp
# upgrade renames it, fail loudly at import instead of silently failing open.
if not hasattr(aiohttp.TCPConnector, "_resolve_host"):
    raise RuntimeError("aiohttp.TCPConnector._resolve_host missing: update host_check._CheckedConnector")


class _SSRFSafeResolver(aiohttp.resolver.DefaultResolver):
    """DNS resolver that rejects blocked addresses at connection time.

    Prevents DNS rebinding: even if a hostname changes its DNS between
    the initial check and the actual connection, this resolver catches it.
    """

    def __init__(self, *args, allow_private: bool = False, connection_lan: bool = False, **kwargs):
        super().__init__(*args, **kwargs)
        self._allow_private = allow_private
        self._connection_lan = connection_lan

    async def resolve(self, host: str, port: int = 0, family: int = 0):
        result = await super().resolve(host, port, family)
        conn = self._connection_lan and not self._allow_private and connection_lan_active()
        for entry in result:
            if _conn_addr_blocked(entry["host"], port) if conn else _addr_blocked(entry["host"], self._allow_private):
                logger.warning(f"Outbound host check: {host!r} resolved to a blocked address at connect time")
                raise HostBlockedError()
        return result


class _CheckedConnector(aiohttp.TCPConnector):
    """TCPConnector that applies the policy to every host it is asked to dial.

    With allow_private the LAN policy applies, and `endpoint_blocked(address,
    port)` (when given) can still refuse single (address, port) pairs, such as
    the portal's own listening sockets.
    """

    def __init__(self, *args, allow_private: bool = False, endpoint_blocked=None,
                 private_only: bool = False, connection_lan: bool = False, **kwargs):
        super().__init__(*args, **kwargs)
        self._connection_lan = connection_lan     # a user connection: CONNECTION_LAN_ALLOW applies, per (address, port)
        self._allow_private = allow_private
        self._endpoint_blocked = endpoint_blocked
        self._private_only = private_only     # plain http: every address must be non-public

    async def _resolve_host(self, host, port, traces=None):
        lan = self._allow_private
        conn = self._connection_lan and not lan and connection_lan_active()
        literal = _normalise_ip(host)
        if conn:
            if literal is None and (is_blocked_host(host) or is_blocked_host(host.rstrip('.'))):
                raise HostBlockedError()
            if literal is not None and _conn_addr_blocked(literal, port):
                raise HostBlockedError()
        else:
            if _host_blocked(host, lan):
                raise HostBlockedError()
            if literal is not None and _addr_blocked(literal, lan):
                raise HostBlockedError()
        result = await super()._resolve_host(host, port, traces)
        for entry in result:
            if conn:
                if _conn_addr_blocked(entry["host"], port):
                    logger.warning(f"Outbound host check: {host!r} resolved to a blocked address at connect time")
                    raise HostBlockedError()
                continue
            if self._private_only and not is_private_or_loopback_address(entry["host"]):
                logger.warning(f"Outbound host check: {host!r} resolves to a public address, plain http refused")
                raise HostBlockedError()
            if _addr_blocked(entry["host"], lan):
                logger.warning(f"Outbound host check: {host!r} resolved to a blocked address at connect time")
                raise HostBlockedError()
            if self._endpoint_blocked is not None and self._endpoint_blocked(entry["host"], port):
                logger.warning(f"Outbound host check: {host!r} resolved to a refused endpoint at connect time")
                raise HostBlockedError()
        return result


def _SSRFSafeConnector(*, allow_private: bool = False, endpoint_blocked=None,
                       private_only: bool = False, connection_lan: bool = False, **kwargs):
    """Create a TCPConnector that validates resolved IPs against the SSRF blocklist.

    allow_private switches to the LAN policy (loopback and private addresses
    allowed, link-local, metadata and unspecified still blocked), for a hook a
    superadmin marked as reaching a self-hosted receiver. private_only (for plain
    http) additionally refuses any destination that resolves to a public address.
    connection_lan (a user connection whose owner may use it) lets an (address, port) that
    CONNECTION_LAN_ALLOW lists through, for every dial of the connector: a redirect or a sub-request
    to a private address that is not listed stays refused.
    """
    return _CheckedConnector(resolver=_SSRFSafeResolver(allow_private=allow_private, connection_lan=connection_lan),
                             allow_private=allow_private, endpoint_blocked=endpoint_blocked,
                             private_only=private_only, connection_lan=connection_lan, **kwargs)
