"""The server's TLS context, and what can be said truthfully about it.

This module imports only the standard library, `cryptography` and `cert_manager` (no aiohttp, no dotenv, no config),
so the tests can run it under any interpreter, among them the one on a newer OpenSSL (the "rig").

* `build_server_context` is what `server.create_ssl_context` delegates to. With no new setting it is the context the
  portal always had: TLS 1.2 as the minimum, the same cipher string, the primary certificate chain (the process exits
  when it is missing or unloadable, the caller does the exit), plus a password callable that raises, so that an
  encrypted key stops start-up with a reason instead of waiting for a pass phrase on a terminal.
* An ADDITIONAL certificate chain (SSL_PQ_CERT and SSL_PQ_KEY) is loaded only when it can do no harm, see
  `evaluate_additional`. Otherwise it is skipped with one WARNING and the classical chain serves alone; the additional
  chain is never a reason to stop. Measured (rig, OpenSSL 4.1.1): with two chains loaded the server picks by the
  CLIENT's signature algorithms, and Chromium 156 advertises ML-DSA, so it receives the ML-DSA certificate whenever one
  is loaded. That is why the rules below exist.
* Key exchange: the portal sets NO group list on any runtime; the library's own default decides. (An explicit list was
  measured and is not better: the default already offers the hybrid group first and the classical groups after it, and
  a list drops groups the default accepts, such as the other hybrid groups.)
* `transport_status` answers "what does this server do for transport security" by measuring: an in-process handshake
  between a client context and the real server context (`ssl.MemoryBIO`), not by guessing from a version number.
"""

import datetime
import ipaddress
import json
import logging
import os
import ssl
import stat
import sys
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.x509.oid import ExtensionOID

import cert_manager

logger = logging.getLogger("portal")

# ---------------------------------------------------------------------------------------------------------------------
# What the context is made of (unchanged since before the additional chain existed)
# ---------------------------------------------------------------------------------------------------------------------
MINIMUM_VERSION = ssl.TLSVersion.TLSv1_2
CIPHERS = "ECDHE+AESGCM:DHE+AESGCM:ECDHE+CHACHA20:DHE+CHACHA20:!aNULL:!MD5:!DSS"

HYBRID_GROUP_NAME = "X25519MLKEM768"

ADDITIONAL_LIMIT_CERTS = cert_manager.CHAIN_MAX_CERTS
ADDITIONAL_LIMIT_BYTES = cert_manager.CHAIN_MAX_BYTES
ADDITIONAL_KEY_MAX_BYTES = 64 * 1024

# What this release does not change. Fixed text: it never depends on the state of the server.
NOT_POST_QUANTUM = (
    "Chat messages at rest are encrypted with AES-128 (Fernet) under a key held by the server.",
    "Web Push uses P-256 (elliptic curve), as the Web Push standard requires.",
    "WebRTC (voice and the DTLS handshake of a live stream) is the browsers' own implementation.",
    "The connection from a visitor's browser to Cloudflare is Cloudflare's; the portal does not control it.",
    "The connection from Cloudflare to this server depends on this server's TLS library and was not measured.",
)

MEDIA_NOTE = ("MediaMTX (live video) uses its own classical certificate and its own TLS library; it is never given "
              "the additional post-quantum certificate.")

OPENSSL_MEASURED_NO_ML_KEM = (
    "Measured on this host's OpenSSL 3.0.22: `openssl s_client -groups X25519MLKEM768` fails with \"group "
    "'X25519MLKEM768' cannot be set\", and Python's SSLContext.set_ecdh_curve('X25519MLKEM768') raises \"unknown "
    "elliptic curve name\". According to the OpenSSL change log ML-KEM arrived in OpenSSL 3.5 (not measured here on 3.5).")


# Shown wherever the portal's root is offered. ONE text, in cert_manager; tests compare every copy word for word.
ROOT_TRUST_WARNING = cert_manager.ROOT_TRUST_WARNING


class PrimaryChainError(Exception):
    """The main certificate cannot be used. `lines` are the log lines (in order) that tell the operator why;
    the caller logs them and exits, as the portal always did."""

    def __init__(self, lines):
        super().__init__(lines[0] if lines else "TLS certificate error")
        self.lines = list(lines)


# ---------------------------------------------------------------------------------------------------------------------
# Process state (what happened at start, for the status route)
# ---------------------------------------------------------------------------------------------------------------------
_state = {
    "additional": {"status": "not configured", "reason": ""},
    "context": None,
}


def process_state() -> dict:
    return {"additional": dict(_state["additional"])}


def reset_state() -> None:
    _state["additional"] = {"status": "not configured", "reason": ""}
    _state["context"] = None


# ---------------------------------------------------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------------------------------------------------
def _utc(dt):
    return dt if dt.tzinfo else dt.replace(tzinfo=datetime.timezone.utc)


def _not_before(cert):
    return _utc(cert.not_valid_before_utc if hasattr(cert, "not_valid_before_utc") else cert.not_valid_before)


def _not_after(cert):
    return _utc(cert.not_valid_after_utc if hasattr(cert, "not_valid_after_utc") else cert.not_valid_after)


def _first_cert(path):
    """(first certificate, number of certificate blocks) of a PEM file: the first block is the one a server presents.
    Blocks are found only through cert_manager._cert_blocks, the same reader the load check and check_installable use
    (so the portal and the library agree on what a block is). (None, 0) when there is none."""
    data = cert_manager._read_capped(os.fspath(path), ADDITIONAL_LIMIT_BYTES + 1)
    blocks = cert_manager._cert_blocks(data)
    if not blocks:
        return None, 0
    return x509.load_pem_x509_certificate(blocks[0][1]), len(blocks)


def _load_ca_cert(ca_dir):
    """The CA certificate (public part), or None: missing, not a regular file, too large or not a certificate."""
    try:
        return x509.load_pem_x509_certificate(cert_manager.read_ca_file(Path(ca_dir or "") / cert_manager.CA_FILE_CERT))
    except (OSError, ValueError):
        return None


def _is_ca_certificate(cert) -> bool:
    try:
        return bool(cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca)
    except x509.ExtensionNotFound:
        return False


def covers_hostname(cert, hostname: str) -> bool:
    """True when the certificate's subject alternative names cover `hostname` (a wildcard covers one label)."""
    host = (hostname or "").strip().lower().rstrip(".")
    if not host:
        return False
    try:
        san = cert.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME).value
    except x509.ExtensionNotFound:
        return False
    try:
        ip = ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        ip = None
    if ip is not None:
        return any(ip == one for one in san.get_values_for_type(x509.IPAddress))
    for name in san.get_values_for_type(x509.DNSName):
        n = name.lower().rstrip(".")
        if n == host:
            return True
        # a wildcard needs at least two labels after the star (`*.org` covers nothing): the same rule clients apply
        if n.startswith("*.") and "." in n[2:] and host.count(".") == n.count(".") and host.endswith(n[1:]) and host.split(".", 1)[0]:
            return True
    return False


def _fingerprint(cert) -> str:
    fp = cert.fingerprint(hashes.SHA256()).hex()
    return ":".join(fp[i:i + 2].upper() for i in range(0, len(fp), 2))


def leaf_names(cert):
    """(DNS names lower-cased, IP addresses as ipaddress objects) in the certificate's subject alternative names."""
    try:
        san = cert.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME).value
    except x509.ExtensionNotFound:
        return set(), set()
    dns = {n.lower().rstrip(".") for n in san.get_values_for_type(x509.DNSName)}
    ips = set(san.get_values_for_type(x509.IPAddress))
    return dns, ips


def missing_names(main_leaf, extra_leaf) -> list:
    """The names (DNS and IP) `main_leaf` covers and `extra_leaf` does not, wildcard-aware: a wildcard entry of the
    extra certificate covers one label (`*.example.org` covers `a.example.org`, not `a.b.example.org`); a wildcard name
    of the main certificate is covered only by the same wildcard entry. Sorted, for a reason an operator can read."""
    main_dns, main_ips = leaf_names(main_leaf)
    extra_dns, extra_ips = leaf_names(extra_leaf)
    missing = []
    for n in sorted(main_dns):
        if n in extra_dns:
            continue
        if not n.startswith("*.") and "." in n:
            first, rest = n.split(".", 1)
            if first and "." in rest and "*." + rest in extra_dns:      # `*.org` covers nothing: two labels after the star
                continue
        missing.append(n)
    for ip in sorted(main_ips, key=lambda a: (a.version, int(a))):
        if ip not in extra_ips:
            missing.append(str(ip))
    return missing


def _kind_of(cert):
    return cert_manager.describe_public_key(cert=cert)


def _new_context():
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = MINIMUM_VERSION
    return ctx


def _load(ctx, cert, key):
    # The password callable raises: Python 3.11 would otherwise stop at "Enter PEM pass phrase:" on a terminal.
    ctx.load_cert_chain(cert, key, password=cert_manager._refuse_passphrase)


# ---------------------------------------------------------------------------------------------------------------------
# An in-process handshake
# ---------------------------------------------------------------------------------------------------------------------
def loopback_handshake(server_ctx, client_ctx, server_hostname=None, rounds: int = 80):
    """Run a TLS handshake between two contexts in memory (no socket). Returns a dict:
    {"ok", "error", "error_kind", "version", "group", "cipher", "peer_der"}. `group` is None where the library
    offers no SSLObject.group()."""
    s_in, s_out, c_in, c_out = ssl.MemoryBIO(), ssl.MemoryBIO(), ssl.MemoryBIO(), ssl.MemoryBIO()
    done_s = done_c = False
    result = {"ok": False, "error": "", "error_kind": "", "version": None, "group": None, "cipher": None,
              "peer_der": None}
    try:
        srv = server_ctx.wrap_bio(s_in, s_out, server_side=True)
        # a host name that cannot be encoded (an empty label, a label over 63 characters) raises here
        cli = client_ctx.wrap_bio(c_in, c_out, server_side=False, server_hostname=server_hostname)
        for _ in range(rounds):
            if not done_c:
                try:
                    cli.do_handshake()
                    done_c = True
                except ssl.SSLWantReadError:
                    pass
            data = c_out.read()
            if data:
                s_in.write(data)
            if not done_s:
                try:
                    srv.do_handshake()
                    done_s = True
                except ssl.SSLWantReadError:
                    pass
            data = s_out.read()
            if data:
                c_in.write(data)
            if done_c and done_s:
                break
        else:
            result["error"], result["error_kind"] = "the handshake did not finish", "timeout"
            return result
    except ssl.SSLCertVerificationError as e:
        result["error"], result["error_kind"] = str(getattr(e, "verify_message", None) or e)[:160], "verify"
        return result
    except ssl.SSLError as e:
        result["error"], result["error_kind"] = (getattr(e, "reason", None) or type(e).__name__), "ssl"
        return result
    except (ValueError, UnicodeError) as e:
        result["error"], result["error_kind"] = "the host name cannot be used for a handshake (%s)" % type(e).__name__, "setup"
        return result
    result["ok"] = True
    result["version"] = srv.version()
    result["cipher"] = (srv.cipher() or (None,))[0]
    group = getattr(srv, "group", None)
    if callable(group):
        try:
            result["group"] = group()
        except Exception:
            result["group"] = None
    try:
        result["peer_der"] = cli.getpeercert(binary_form=True)
    except Exception:
        pass
    return result


def _client_context(trust_store=None, verify=False, hybrid_first=False):
    ctx = ssl.create_default_context(cafile=trust_store) if trust_store else ssl.create_default_context()
    if not verify:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    if hybrid_first and hasattr(ctx, "set_groups"):
        try:
            ctx.set_groups("X25519MLKEM768:X25519")
        except Exception:
            pass
    return ctx


def _publicly_trusted(cert_path, key_path, hostname, trust_store=None):
    """True when the main chain verifies for `hostname` against the system trust store (offline, standard library).

    Only a failed certificate verification means "not public"; any other failure is "unknown" (None)."""
    try:
        ctx = _new_context()
        _load(ctx, cert_path, key_path)
    except Exception:
        return None
    res = loopback_handshake(ctx, _client_context(trust_store, verify=True), server_hostname=hostname or None)
    if res["ok"]:
        return True
    if res["error_kind"] == "verify":
        return False
    return None


# ---------------------------------------------------------------------------------------------------------------------
# The additional chain: when is it safe to serve?
# ---------------------------------------------------------------------------------------------------------------------
class Verdict:
    """The outcome of evaluate_additional. `code` is a short stable name; `reason` is plain text for an operator."""

    def __init__(self, ok, code="", reason="", info=None):
        self.ok, self.code, self.reason, self.info = ok, code, reason, info or {}

    def __iter__(self):
        return iter((self.ok, self.reason))


def _refuse(code, reason):
    return Verdict(False, code, reason)


def _file_checks(label, cert_p, key_p):
    """Size bound and file-mode checks (the size bound is the primary's, install time; the mode rule is the one
    the private CA's key already has)."""
    try:
        cst, kst = os.stat(cert_p), os.stat(key_p)
    except FileNotFoundError:
        return _refuse("missing", "The additional %s certificate or key file does not exist" % label)
    except OSError as e:
        return _refuse("unreadable", "The additional %s certificate or key file cannot be read (%s)" % (label, type(e).__name__))
    if not stat.S_ISREG(cst.st_mode) or not stat.S_ISREG(kst.st_mode):
        return _refuse("unreadable", "The additional %s certificate or key is not a regular file" % label)
    if cst.st_size > ADDITIONAL_LIMIT_BYTES:
        return _refuse("oversized", "The additional certificate file is %d KiB, more than the %d KiB a server can send in one "
                       "handshake" % ((cst.st_size + 1023) // 1024, ADDITIONAL_LIMIT_BYTES // 1024))
    if kst.st_size > ADDITIONAL_KEY_MAX_BYTES:
        return _refuse("oversized", "The additional key file is %d KiB, more than the %d KiB a private key file ever needs"
                       % ((kst.st_size + 1023) // 1024, ADDITIONAL_KEY_MAX_BYTES // 1024))
    if kst.st_mode & 0o077:
        return _refuse("mode", "The additional key file can be read by other accounts (mode %s). Make it owner-only "
                       "(chmod 600) so a copy of the key cannot leak" % oct(kst.st_mode & 0o777))
    if cst.st_mode & 0o022:
        return _refuse("mode", "The additional certificate file can be changed by other accounts (mode %s)" % oct(cst.st_mode & 0o777))
    if not os.access(cert_p, os.R_OK) or not os.access(key_p, os.R_OK):
        return _refuse("unreadable", "The portal is not allowed to read the additional certificate or key file")
    return None


def _issued_by(leaf, ca_cert) -> bool:
    try:
        leaf.verify_directly_issued_by(ca_cert)
        return True
    except Exception:
        return False


def _leaf_trust_problem(role, leaf, ca_cert, hostname, now):
    """None when `leaf` was issued by the portal's own CA, is valid now and covers `hostname`; else the reason."""
    if _is_ca_certificate(leaf) or leaf.fingerprint(hashes.SHA256()) == ca_cert.fingerprint(hashes.SHA256()):
        return ("The %s certificate is a certificate authority's own certificate, not a server certificate issued by the "
                "portal's CA" % role)
    try:
        leaf.verify_directly_issued_by(ca_cert)
    except Exception:
        return ("The %s certificate was not issued by this portal's own certificate authority. A "
                "certificate from anywhere else (a self-signed one, another authority) cannot be served next to the "
                "other one, because members would trust one and not the other" % role)
    if not (_not_before(leaf) <= now <= _not_after(leaf)):
        which = "has expired" if now > _not_after(leaf) else "is not valid yet"
        return "The %s certificate %s" % (role, which)
    if not covers_hostname(leaf, hostname):
        return "The %s certificate does not cover this server's host name (%s)" % (role, hostname or "not set")
    return None


def evaluate_additional(pq_cert, pq_key, primary_cert, primary_key, hostname, ca_dir, trust_store=None, now=None) -> Verdict:
    """May the additional chain be served next to the main one? Every rule must hold, otherwise it is skipped:

    (d) size bound and file modes; (a) this runtime can load it (`cert_manager.can_load`); (b) it is a post-quantum
    signature (ML-DSA) chain and the main chain is a classical one, never two of the same kind, never ML-DSA as the
    main one; (c) trust cannot get worse for anyone: both leaves were issued by the portal's own CA,
    are valid now and cover the host name, which also means the main certificate is not a publicly trusted one."""
    now = _utc(now or datetime.datetime.now(datetime.timezone.utc))
    pq_cert, pq_key = os.fspath(pq_cert or ""), os.fspath(pq_key or "")
    if not pq_cert or not pq_key:
        return _refuse("incomplete", "Only one of SSL_PQ_CERT and SSL_PQ_KEY is set; both are needed")
    problem = _file_checks("post-quantum", pq_cert, pq_key)
    if problem is not None:
        return problem
    # (a) the library of this process can use it (measured by loading it, not guessed from a version)
    ok, why = cert_manager.can_load(pq_cert, pq_key)
    if not ok:
        return _refuse("cannot-load", why)
    # (b) kinds
    try:
        primary_leaf, _n = _first_cert(primary_cert)
        pq_leaf, pq_count = _first_cert(pq_cert)
    except Exception:
        return _refuse("unreadable", "A certificate file could not be read as a PEM certificate")
    if primary_leaf is None or pq_leaf is None:
        return _refuse("unreadable", "A certificate file holds no PEM certificate")
    if pq_count > ADDITIONAL_LIMIT_CERTS:
        return _refuse("oversized", "The additional certificate file holds %d certificates, more than the %d a server should "
                       "send" % (pq_count, ADDITIONAL_LIMIT_CERTS))
    primary_kind, pq_kind = _kind_of(primary_leaf), _kind_of(pq_leaf)
    if primary_kind["post_quantum"]:
        return _refuse("primary-pq", "The main certificate is itself a post-quantum signature (ML-DSA) certificate. "
                       "The main certificate must be a classical one (clients that cannot verify ML-DSA could not connect), "
                       "so no additional chain is added")
    if pq_kind["family"] != "ml-dsa":
        return _refuse("same-kind", "The additional certificate is not a post-quantum signature (ML-DSA) certificate (it is %s). "
                       "Two certificates of the same kind add nothing, so it is not loaded" % pq_kind["label"])
    # (c) trust. The portal's CA certificate, if there is one: a main certificate the portal's own CA issued is
    # never "public", even when somebody put the portal's root into this host's trust store.
    ca_cert = _load_ca_cert(ca_dir)
    if not (ca_cert is not None and _issued_by(primary_leaf, ca_cert)):
        # a publicly trusted main certificate gets the plain reason an operator needs
        public = _publicly_trusted(primary_cert, primary_key, hostname, trust_store)
        if public:
            return _refuse("public-primary", "Your main certificate comes from a publicly trusted authority (browsers already "
                           "trust it). Browsers that accept ML-DSA would be given the additional certificate instead of your "
                           "trusted one and would show a certificate warning. The additional chain is only for servers whose "
                           "certificates both come from the portal's own certificate authority")
    if ca_cert is None:
        return _refuse("no-ca", "This portal has no private certificate authority, so there is nothing that "
                       "makes both certificates trusted together. A self-signed pair, or two unrelated certificates, are "
                       "never served together")
    if not (_not_before(ca_cert) <= now <= _not_after(ca_cert)):
        return _refuse("ca-expired", "The portal's private certificate authority is not valid now (expired or not valid yet)")
    for role, leaf in (("main", primary_leaf), ("additional", pq_leaf)):
        problem = _leaf_trust_problem(role, leaf, ca_cert, hostname, now)
        if problem:
            return _refuse("trust-" + role, problem)
    # trust cannot get worse for any NAME either: a client that trusts the root and is given the additional certificate
    # must be able to verify every name it could verify against the main one (measured on the rig: it failed the
    # stream host name when only the main certificate carried it)
    missing = missing_names(primary_leaf, pq_leaf)
    if missing:
        return _refuse("names-missing", "The additional certificate does not cover every name the main certificate covers "
                       "(missing: %s). Browsers that accept ML-DSA would be given it and then fail on those names. Make both "
                       "certificates for the same names" % ", ".join(missing[:8]) + (" and more" if len(missing) > 8 else ""))
    return Verdict(True, "ok", "", {"key_type": pq_kind["label"], "not_after": _not_after(pq_leaf).isoformat()})


# ---------------------------------------------------------------------------------------------------------------------
# Building the context
# ---------------------------------------------------------------------------------------------------------------------
def _primary_lines(cert_path, key_path, error):
    why = cert_manager.can_load(cert_path, key_path)[1] or "unknown"
    if isinstance(error, PermissionError):
        return ["Permission denied reading TLS files. Run as root or fix permissions:",
                "  sudo chmod 644 %s" % cert_path, "  sudo chmod 600 %s" % key_path]
    return ["Failed to load TLS certificate: %s" % error,
            "  Why: %s" % why,
            "  Certificate: %s" % cert_path,
            "  Private key: %s" % key_path,
            "The certificate and key may be invalid or mismatched.",
            "Run 'sudo python server.py setup' to reconfigure TLS."]


def _assemble(cert_path, key_path):
    """The context with the main chain only (what the portal always built), plus the group list."""
    ctx = _new_context()
    try:
        _load(ctx, cert_path, key_path)
    except (ssl.SSLError, PermissionError, cert_manager._PassphraseNeeded) as e:
        raise PrimaryChainError(_primary_lines(cert_path, key_path, e))
    ctx.set_ciphers(CIPHERS)
    return ctx


def _build(cert_path, key_path, pq_cert, pq_key, hostname, ca_dir, trust_store, now):
    """(context, additional-chain record). Raises PrimaryChainError for the main pair only."""
    cert_path, key_path = os.fspath(cert_path), os.fspath(key_path)
    if not Path(cert_path).exists():
        raise PrimaryChainError([
            "SSL certificate file not found: %s" % cert_path,
            "Fix with one of:",
            "  1. Run 'sudo python server.py setup' to configure TLS",
            "  2. Set SSL_CERT and SSL_KEY in .env to valid PEM file paths",
            "  3. Generate self-signed cert: python -c \"import cert_manager; cert_manager.generate_self_signed_cert('localhost', 'certs')\""])
    if not Path(key_path).exists():
        raise PrimaryChainError([
            "SSL private key file not found: %s" % key_path,
            "Set SSL_KEY in .env to the correct private key path, or run 'sudo python server.py setup'"])
    ctx = _assemble(cert_path, key_path)
    add = {"status": "not configured", "reason": ""}
    if pq_cert or pq_key:
        try:
            verdict = evaluate_additional(pq_cert, pq_key, cert_path, key_path, hostname, ca_dir, trust_store, now)
        except Exception as e:                  # nothing the additional chain does may stop the portal from starting
            verdict = _refuse("check-failed", "The additional chain could not be checked (%s)" % type(e).__name__)
        add = {"status": "skipped", "reason": verdict.reason, "code": verdict.code}
        if verdict.ok:
            try:
                _load(ctx, os.fspath(pq_cert), os.fspath(pq_key))
                add = {"status": "loaded", "reason": "", "key_type": verdict.info.get("key_type"),
                       "not_after": verdict.info.get("not_after"), "file": os.path.basename(os.fspath(pq_cert))}
            except Exception as e:         # the checks passed and the load still failed: serve the main chain alone
                add = {"status": "skipped", "code": "load-failed",
                       "reason": "This TLS library could not load it (%s)" % (getattr(e, "reason", None) or type(e).__name__)}
                ctx = _assemble(cert_path, key_path)      # never serve a half-loaded context
    return ctx, add


def build_server_context(cert_path, key_path, pq_cert="", pq_key="", hostname="", ca_dir=None,
                         trust_store=None, now=None, record=True):
    """The server's TLS context. Raises PrimaryChainError (with the log lines) when the main pair is missing or
    cannot be loaded. The additional chain never raises: it is loaded or skipped with one WARNING.

    `record` stores what happened (loaded or skipped and why, the group mode, the context) for `transport_status`."""
    ctx, add = _build(cert_path, key_path, pq_cert, pq_key, hostname, ca_dir, trust_store, now)
    if add["status"] == "skipped" and record:
        logger.warning("Additional post-quantum certificate chain (SSL_PQ_CERT) not loaded: %s. "
                       "The classical certificate serves alone.", add["reason"])
    if record:
        _state["additional"] = add
        _state["context"] = ctx
    return ctx


# ---------------------------------------------------------------------------------------------------------------------
# The honest status
# ---------------------------------------------------------------------------------------------------------------------
def openssl_has_ml_kem() -> bool:
    """By version only: according to the OpenSSL change log, ML-KEM arrived in OpenSSL 3.5."""
    return ssl.OPENSSL_VERSION_INFO[:2] >= (3, 5)


def hybrid_key_exchange(server_ctx) -> dict:
    """Is the hybrid post-quantum key exchange (X25519MLKEM768) offered by `server_ctx`?

    Measured by an in-process handshake with a client that offers it, where SSLObject.group() exists (then also
    `negotiated_group`, basis "handshake"); otherwise decided by the library version (basis "version")."""
    can_name_group = hasattr(ssl.SSLObject, "group")
    if can_name_group and server_ctx is not None:
        res = loopback_handshake(server_ctx, _client_context(hybrid_first=True))
        if res["ok"] and res["group"]:
            offered = "MLKEM" in str(res["group"]).upper()
            return {"value": "offered" if offered else "not available", "basis": "handshake",
                    "negotiated_group": res["group"], "tls_version": res["version"]}
        return {"value": "library default (not confirmed)", "basis": "handshake failed",
                "negotiated_group": None, "detail": res["error"] or "no group reported"}
    if openssl_has_ml_kem():
        return {"value": "library default (not confirmed)", "basis": "version", "negotiated_group": None}
    return {"value": "not available", "basis": "version", "negotiated_group": None}


def classify_primary(cert_path, key_path, hostname, ca_dir=None, trust_store=None) -> dict:
    """Who issued the main certificate: 'public CA' (verifies against the system trust store for the host name),
    'portal CA' (issued by the portal's own CA), 'self-signed', or 'other authority (not verified here)'."""
    out = {"issuer_kind": "other authority (not verified here)"}
    leaf, count = _first_cert(cert_path)
    if leaf is None:
        return {"issuer_kind": "unknown"}
    kind = _kind_of(leaf)
    out.update({"key_type": kind["label"], "post_quantum": kind["post_quantum"],
                "not_after": _not_after(leaf).isoformat(),
                "days_until_expiry": (_not_after(leaf) - datetime.datetime.now(datetime.timezone.utc)).days,
                "chain_length": count})
    ca_cert = _load_ca_cert(ca_dir)
    if ca_cert is not None and _issued_by(leaf, ca_cert):
        out["issuer_kind"] = "portal CA"
        return out
    if _publicly_trusted(cert_path, key_path, hostname, trust_store):
        out["issuer_kind"] = "public CA"
        return out
    try:
        if leaf.subject == leaf.issuer:
            leaf.verify_directly_issued_by(leaf)
            out["issuer_kind"] = "self-signed"
    except Exception:
        pass
    return out


def transport_status(cert_path, key_path, hostname="", ca_dir=None, pq_cert="", pq_key="", trust_store=None,
                     outbound_ssh=None) -> dict:
    """Everything the Transport security card and `server.py check-tls` show. No secrets, no file contents, no
    absolute paths (file names only)."""
    ctx = _state["context"]
    notes = []
    if ctx is not None:
        add = dict(_state["additional"])
    else:                                # no running TLS site here (tests, the command line): a throwaway context
        try:
            ctx, add = _build(cert_path, key_path, pq_cert, pq_key, hostname, ca_dir, trust_store, None)
        except Exception:
            ctx, add = None, {"status": "unknown", "reason": "the main certificate could not be loaded"}
            notes.append("The main certificate could not be loaded here, so the key exchange could not be measured.")
    hybrid = hybrid_key_exchange(ctx)
    if hybrid["basis"] == "version" and hybrid["value"] == "not available":
        notes.append(OPENSSL_MEASURED_NO_ML_KEM)
    if hybrid["basis"] == "version" and hybrid["value"].startswith("library default"):
        notes.append("This Python cannot report the negotiated group, so only the library version is known: it is new "
                     "enough for the hybrid group, which is then offered by default.")
    try:
        primary = classify_primary(cert_path, key_path, hostname, ca_dir, trust_store)
    except Exception:
        primary = {"issuer_kind": "unknown"}
    primary["file"] = os.path.basename(os.fspath(cert_path))
    ca = None
    try:
        info = cert_manager.get_ca_info(ca_dir) if ca_dir else None
        if info:
            ca = {"present": True, "key_type": info["key_type"], "fingerprint_sha256": info["fingerprint_sha256"],
                  "not_after": info["not_after"]}
    except Exception:
        ca = None
    additional = {"configured": bool(pq_cert or pq_key), "status": add.get("status"), "reason": add.get("reason", "")}
    for k in ("key_type", "not_after", "file"):
        if add.get(k):
            additional[k] = add[k]
    return {
        "interpreter": "Python %d.%d.%d" % tuple(sys.version_info[:3]),
        "openssl": cert_manager.tls_library_name(),
        "openssl_version": ssl.OPENSSL_VERSION,
        "set_groups_available": hasattr(ssl.SSLContext, "set_groups"),
        "mldsa_loadable": cert_manager.library_loads_mldsa(),
        "hybrid_key_exchange": hybrid["value"],
        "hybrid_basis": hybrid["basis"],
        "basis": hybrid["basis"],
        "hybrid_detail": {k: v for k, v in hybrid.items() if k not in ("value", "basis") and v is not None},
        "key_exchange_groups": {"mode": "library default",
                                "reason": "the portal sets no group list: the TLS library's own default decides"},
        "primary_certificate": primary,
        "additional_chain": additional,
        "certificate_authority": ca or {"present": False},
        "outbound_ssh": outbound_ssh or {},
        "media": {"note": MEDIA_NOTE, "shares_this_certificate": False},
        "not_post_quantum": list(NOT_POST_QUANTUM),
        "notes": notes,
    }


def unused_certificates_text(unused: dict) -> str:
    """One sentence for the card and `check-tls`: how many old server certificate folders (each with a private key) nothing uses."""
    n = unused.get("count")
    return ("%d folder%s under data/certs hold%s a private key that .env does not use. List them, and delete them only on "
            "your say, with: %s" % (n, "" if n == 1 else "s", "s" if n == 1 else "", unused.get("command") or cert_manager.PRUNE_COMMAND))


def format_status(f: dict) -> str:
    """The status as plain text for `server.py check-tls`."""
    p, a, ca, g, ssh = f["primary_certificate"], f["additional_chain"], f["certificate_authority"], f["key_exchange_groups"], f["outbound_ssh"]
    hd = f.get("hybrid_detail") or {}
    lines = [
        "Transport security (each line says whether it was measured by a handshake or read from the library version)",
        "  Python / TLS library      : %s / %s" % (f["interpreter"], f["openssl"]),
        "  Hybrid key exchange       : %s (%s%s)" % (
            f["hybrid_key_exchange"],
            {"handshake": "measured by a handshake", "version": "from the library version, not measured by a handshake"}.get(
                f["hybrid_basis"], "the test handshake failed, so the answer is not confirmed"),
            (", negotiated " + hd["negotiated_group"]) if hd.get("negotiated_group") else ""),
        "  Key exchange groups       : %s (%s)" % (g.get("mode"), g.get("reason")),
        "  Main certificate          : %s, issued by: %s, expires %s" % (p.get("key_type", "?"), p.get("issuer_kind", "?"),
                                                                       (p.get("not_after") or "?")[:10]),
        "  Additional ML-DSA chain   : %s%s" % (a.get("status"), (" - " + a["reason"]) if a.get("reason") else ""),
        "  Private certificate authority: %s" % (("present, SHA-256 " + ca["fingerprint_sha256"]) if ca.get("present") else "none"),
        "  Outbound SSH (asyncssh)   : offers first: %s (the far end decides)" % (", ".join(ssh.get("offered_first") or []) or "unknown"),
        "  Live video (MediaMTX)     : %s" % f["media"]["note"],
        ("  Root trust warning        : " + cert_manager.ROOT_TRUST_WARNING) if ca.get("present") else "  Root trust warning        : (no private certificate authority)",
        "  Restart pending           : %s" % ("yes: .env names other certificate files than the running server uses"
                                             if f.get("restart_pending") else "no"),
        "", "This release does not change:"]
    lines += ["  - " + t for t in f["not_post_quantum"]]
    unused = f.get("unused_certificates") or {}
    if unused.get("count"):
        lines.insert(len(lines) - len(f["not_post_quantum"]) - 2, "  Old certificate folders     : %s" % unused_certificates_text(unused))
    if f.get("notes"):
        lines += ["", "Notes:"] + ["  - " + n for n in f["notes"]]
    return "\n".join(lines)


# ---------------------------------------------------------------------------------------------------------------------
# Using the portal's own certificate authority for this server (the route and the tests call this)
# ---------------------------------------------------------------------------------------------------------------------
def issue_server_certificates(ca_dir, certs_dir, env_path, hostname, stream_hostname="", previous=None,
                              trust_store=None, now=None):
    """Issue the server's certificate from the portal's own CA: an ECDSA P-256 leaf and, only when this runtime can load
    ML-DSA, an ML-DSA-65 leaf; check both exactly as the start-up does (`check_installable`, `evaluate_additional`,
    a throwaway context holding both); only then move them into `certs_dir` under a new folder name and write
    SSL_CERT and SSL_KEY (and SSL_PQ_CERT and SSL_PQ_KEY when made) with ONE .env write.

    Safe by construction: everything that can raise (issuing, every check, reading the staged leaf for the answer's
    fingerprint and dates) happens on the STAGED files before the folder is moved and .env is written; nothing that can
    raise follows the .env write. A failure anywhere leaves .env and every certificate folder byte-identical
    (raises cert_manager.CertRefused or CertError, or the unexpected exception itself). It never restarts anything.

    `certs_dir` is where new pairs live (Config.DATA_CERTS_DIR). `previous` is the operator's pair as .env named it
    before this call (returned so the way back is known). Existing files are never overwritten."""
    import secrets
    import shutil
    import tempfile
    ca_dir, certs_dir = Path(ca_dir), Path(certs_dir)
    state = cert_manager.ca_state(ca_dir)
    if state != "complete":
        raise cert_manager.CertError(
            "This portal has no complete private certificate authority yet. Create it first (POST /api/certs/ca, "
            "or `server.py make-cert --ca` on the server), then try again." if state == "none" else
            "The private certificate authority is incomplete (a key without its certificate, or the reverse). "
            "Recover it on the server with `server.py make-cert --ca --replace` first.")
    ca_cert, _ca_key = cert_manager.load_ca(ca_dir)           # refuses a key file other accounts can read
    if cert_manager.describe_public_key(cert=ca_cert)["post_quantum"]:
        raise cert_manager.CertRefused(
            "The private certificate authority signs with ML-DSA. A classical certificate signed by it cannot be "
            "verified by clients on OpenSSL 3.0-era libraries, so it cannot be the server's main certificate. "
            "Use an ECDSA P-256 authority for this.")
    hostname, sans = cert_manager.server_names(hostname, stream_hostname)
    make_pq = bool(cert_manager.mldsa_available() and cert_manager.library_loads_mldsa() is True)

    cert_manager._mkdir_private(certs_dir)
    stage = Path(tempfile.mkdtemp(prefix=".issue-", dir=str(certs_dir)))
    final = None
    try:
        os.chmod(str(stage), 0o700)
        ec_c, ec_k = cert_manager.issue_leaf(ca_dir, hostname, sans, "ecdsa-p256", out_dir=stage, require_loadable=True)
        cert_manager.check_installable(ec_c, ec_k)
        pq_c = pq_k = None
        if make_pq:
            pq_c, pq_k = cert_manager.issue_leaf(ca_dir, hostname, sans, "ml-dsa-65", out_dir=stage, require_loadable=True)
            verdict = evaluate_additional(pq_c, pq_k, ec_c, ec_k, hostname, ca_dir, trust_store, now)
            if not verdict.ok:
                raise cert_manager.CertRefused("The post-quantum certificate would not be served: " + verdict.reason)
        # a throwaway context holding what start-up would hold
        _ctx, add = _build(ec_c, ec_k, pq_c or "", pq_k or "", hostname, ca_dir, trust_store, now)
        if make_pq and add.get("status") != "loaded":
            raise cert_manager.CertRefused("The two certificates could not be loaded together: %s" % add.get("reason", "unknown reason"))
        # the answer, from the staged files, before anything is moved or written
        leaf, _count = _first_cert(ec_c)
        out = {
            "key_type": "ECDSA P-256", "fingerprint_sha256": _fingerprint(leaf), "hostnames": [hostname] + list(sans),
            "previous": dict(previous or {}), "additional": None, "restart_required": True,
            "ca_fingerprint_sha256": _fingerprint(ca_cert), "not_after": _not_after(leaf).isoformat(),
        }
        if not make_pq:
            out["additional_not_made"] = ("This server's TLS library (%s) cannot load a post-quantum signature (ML-DSA) "
                                          "certificate, so only the classical one was made. To serve one too it needs a newer OpenSSL under the portal's Python (OpenSSL 3.5 introduced these algorithms, according to the OpenSSL change log; measured here on 4.1.1 and 3.0.22, not on 3.5)." % cert_manager.tls_library_name())
        for _ in range(20):
            name = "server-%s-%s" % (datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%d-%H%M%S"), secrets.token_hex(2))
            if not (certs_dir / name).exists():
                final = certs_dir / name
                break
        if final is None:
            raise cert_manager.CertError("Could not choose a free folder name for the new certificates")
        moved = lambda p: str(final / Path(p).name)                      # noqa: E731
        values = {"SSL_CERT": moved(ec_c), "SSL_KEY": moved(ec_k), "CERT_METHOD": "custom"}
        out.update({"cert": values["SSL_CERT"], "key": values["SSL_KEY"], "folder": str(final)})
        if make_pq:
            values.update({"SSL_PQ_CERT": moved(pq_c), "SSL_PQ_KEY": moved(pq_k)})
            out["additional"] = {"cert": values["SSL_PQ_CERT"], "key": values["SSL_PQ_KEY"], "key_type": "ML-DSA-65"}
        # What this run replaced, kept inside the new folder (so it lives and goes with it, and a failed run leaves
        # nothing behind): `server.py make-cert --prune` keeps that pair as the way back.
        cert_manager._write_file(stage / cert_manager.PREVIOUS_RECORD,
                                 json.dumps({k: v for k, v in dict(previous or {}).items() if isinstance(v, str)},
                                            sort_keys=True).encode("utf-8"), 0o600)
        # the point of no return: move, then ONE .env write; nothing that can raise comes after it
        # The .env lock is held from the move to the write, so `make-cert --prune` (which takes the same lock) can never run
        # between the two and see a folder .env does not name yet.
        with cert_manager._env_lock(Path(os.path.realpath(env_path))):
            os.rename(str(stage), str(final))
            stage = None
            def _env_bytes():
                try:
                    return Path(env_path).read_bytes()
                except OSError:
                    return None
            env_before = _env_bytes()
            try:
                cert_manager.update_env_values(env_path, values)
            except BaseException:
                # The new folder goes only when .env is exactly as it was: a writer that changed .env and then raised
                # must never leave .env naming a folder that was deleted.
                if _env_bytes() == env_before:
                    shutil.rmtree(final, ignore_errors=True)
                raise
    finally:
        if stage is not None:
            shutil.rmtree(stage, ignore_errors=True)
    return out
