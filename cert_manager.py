"""Certificate management for Open Relay Portal.

Handles certificate info parsing, self-signed generation, a small private
certificate authority, Let's Encrypt automation, custom cert upload/validation,
and .env file management.

Every path that installs a certificate (upload, self-signed generation,
Let's Encrypt, the apply step, setup, the command line) first loads the pair
into a throwaway TLS server context of the running interpreter (`can_load`) and
refuses with a plain reason when that fails: the service exits at start-up when
it cannot load its certificate, so a certificate this library cannot use must
never be written into .env.

This module imports only the standard library and `cryptography`, so the
command line and the tests can run it under any interpreter.
"""

import contextlib
import datetime
import fcntl
import ipaddress
import json
import os
import re
import secrets
import shutil
import ssl
import stat
import subprocess
import tempfile
import threading
from functools import lru_cache
from pathlib import Path

from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, ec, ed25519, ed448
from cryptography.x509.oid import NameOID, ExtensionOID

try:  # feature detection by import, never by version string
    from cryptography.hazmat.primitives.asymmetric import mldsa as _mldsa
except Exception:  # ImportError, or a build without the module
    _mldsa = None


# =============================================================================
# Key types
# =============================================================================

KEY_TYPES = ("ecdsa-p256", "rsa-4096", "ed25519", "ml-dsa-44", "ml-dsa-65", "ml-dsa-87")
CLASSICAL_KEY_TYPES = ("ecdsa-p256", "rsa-4096", "ed25519")
# What may be the server's main certificate: Chromium cannot connect to an Ed25519-only server (measured)
PRIMARY_KEY_TYPES = ("ecdsa-p256", "rsa-4096")
# What a private CA may be: not Ed25519 (unmeasured in browsers and, as a leaf, refused as the main certificate)
CA_KEY_TYPES = ("ecdsa-p256", "rsa-4096", "ml-dsa-44", "ml-dsa-65", "ml-dsa-87")
ML_DSA_KEY_TYPES = ("ml-dsa-44", "ml-dsa-65", "ml-dsa-87")
DEFAULT_KEY_TYPE = "ecdsa-p256"

CA_VALIDITY_DAYS = 3650
LEAF_VALIDITY_DAYS = 397
CA_FILE_CERT = "ca.pem"
CA_FILE_KEY = "ca.key"

# Public-key algorithm OIDs of the post-quantum signature families (FIPS 204 and 205)
_ML_DSA_OIDS = {
    "2.16.840.1.101.3.4.3.17": "ML-DSA-44",
    "2.16.840.1.101.3.4.3.18": "ML-DSA-65",
    "2.16.840.1.101.3.4.3.19": "ML-DSA-87",
}
_SLH_DSA_OID_PREFIX = "2.16.840.1.101.3.4.3."   # .20 to .31
_EC_CURVE_NAMES = {"secp256r1": "P-256", "secp384r1": "P-384", "secp521r1": "P-521"}


# Shown wherever the portal's root certificate is offered: the Transport security card, the /ca page, the API answers,
# the command line and the release notes. ONE text, here; tests compare every other copy with this one word for word
# (a pair of backticks marks a name; the pages show it in a code font).
ROOT_TRUST_WARNING = (
    "No client trusts a certificate from the CA (or a self-signed one) until the member installs the root; and an "
    "algorithm being supported by a client is a separate thing from trust. Installing this root lets whoever holds "
    "`data/ca/ca.key` on the server (the operator, and every administrator, who is root-equivalent) issue "
    "certificates your device trusts for ANY website. Install it only if you trust them with that, and remove it "
    "when you leave. The root has no name constraints, so it can vouch for any name. Whoever steals a copy of "
    "`ca.key` can impersonate any website to every member who installed the root, until the members remove it; the "
    "key is owner-only on the server and is in no backup archive. Snapshots made by 1.28.0 and later leave it out; a "
    "snapshot made by an older release after going back copies it. Members should compare the fingerprint of the "
    "file they install with what the administrator tells them.")

CA_FILE_MAX_BYTES = 64 * 1024


class CertError(ValueError):
    """A certificate request that cannot be carried out; the text is meant for the operator."""


class MLDSAUnavailable(CertError):
    """The installed cryptography has no ML-DSA support."""


class CertRefused(CertError):
    """A certificate the portal will not install. `reason` is the plain text."""

    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


class CertNotLoadable(CertRefused):
    """This server's TLS library cannot load the pair."""


class CertNotPrimary(CertRefused):
    """A post-quantum signature (ML-DSA) certificate offered as the server's only certificate."""


def mldsa_available() -> bool:
    """True when the installed cryptography can generate ML-DSA keys (detected by import)."""
    return _mldsa is not None and hasattr(_mldsa, "MLDSA65PrivateKey")


def normalize_key_type(key_type) -> str:
    kt = str(key_type or DEFAULT_KEY_TYPE).strip().lower().replace("_", "-")
    if kt not in KEY_TYPES:
        raise CertError("Unknown key type %r. Choose one of: %s" % (str(key_type)[:40], ", ".join(KEY_TYPES)))
    return kt


def tls_library_name() -> str:
    """'OpenSSL 3.0.22' for the library this interpreter's ssl module runs on."""
    parts = ssl.OPENSSL_VERSION.split()
    return " ".join(parts[:2]) if len(parts) >= 2 else ssl.OPENSSL_VERSION


def _new_private_key(key_type: str):
    if key_type == "ecdsa-p256":
        return ec.generate_private_key(ec.SECP256R1())
    if key_type == "rsa-4096":
        return rsa.generate_private_key(public_exponent=65537, key_size=4096)
    if key_type == "ed25519":
        return ed25519.Ed25519PrivateKey.generate()
    if key_type in ML_DSA_KEY_TYPES:
        if not mldsa_available():
            raise MLDSAUnavailable(
                "The installed cryptography library has no ML-DSA support, so a post-quantum signature "
                "(ML-DSA) certificate cannot be made on this server. Use ecdsa-p256, rsa-4096 or ed25519, "
                "or install a newer cryptography release.")
        cls = getattr(_mldsa, "MLDSA%sPrivateKey" % key_type.rsplit("-", 1)[1])
        try:
            return cls.generate()
        except UnsupportedAlgorithm:
            raise MLDSAUnavailable(
                "The cryptography library is installed but its crypto backend has no ML-DSA, so a "
                "post-quantum signature (ML-DSA) certificate cannot be made on this server.")
    raise CertError("Unknown key type %r" % (key_type,))


def _signing_hash(private_key):
    """The hash for builder.sign(): None for Ed25519, Ed448 and ML-DSA, whose signature scheme includes it."""
    if isinstance(private_key, (rsa.RSAPrivateKey, ec.EllipticCurvePrivateKey)):
        return hashes.SHA256()
    return None


def _private_key_pem(private_key) -> bytes:
    fmt = (serialization.PrivateFormat.TraditionalOpenSSL if isinstance(private_key, rsa.RSAPrivateKey)
           else serialization.PrivateFormat.PKCS8)   # RSA: as before; the others (ML-DSA seed-only form): PKCS8
    return private_key.private_bytes(serialization.Encoding.PEM, fmt, serialization.NoEncryption())


def describe_public_key(public_key=None, cert: "x509.Certificate | None" = None) -> dict:
    """Honest name of a key: {'label': 'ECDSA P-256', 'family': 'ecdsa', 'post_quantum': False, 'known': True}.

    Pass the public key, or the certificate when its key may be of a type the installed cryptography
    cannot parse (the algorithm OID is then used)."""
    if public_key is None and cert is not None:
        try:
            public_key = cert.public_key()
        except (UnsupportedAlgorithm, ValueError):
            oid = cert.public_key_algorithm_oid.dotted_string
            if oid in _ML_DSA_OIDS:
                return {"label": _ML_DSA_OIDS[oid], "family": "ml-dsa", "post_quantum": True, "known": True}
            if oid.startswith(_SLH_DSA_OID_PREFIX):
                return {"label": "SLH-DSA (OID %s)" % oid, "family": "slh-dsa", "post_quantum": True, "known": False}
            return {"label": "unrecognised key type (OID %s)" % oid, "family": "unknown",
                    "post_quantum": False, "known": False}
    if isinstance(public_key, rsa.RSAPublicKey):
        return {"label": "RSA %d" % public_key.key_size, "family": "rsa", "post_quantum": False, "known": True}
    if isinstance(public_key, ec.EllipticCurvePublicKey):
        name = _EC_CURVE_NAMES.get(public_key.curve.name, public_key.curve.name)
        return {"label": "ECDSA %s" % name, "family": "ecdsa", "post_quantum": False, "known": True}
    if isinstance(public_key, ed25519.Ed25519PublicKey):
        return {"label": "Ed25519", "family": "ed25519", "post_quantum": False, "known": True}
    if isinstance(public_key, ed448.Ed448PublicKey):
        return {"label": "Ed448", "family": "ed448", "post_quantum": False, "known": True}
    if type(public_key).__name__ == "DSAPublicKey":   # by name: importing the dsa module warns on newer cryptography
        return {"label": "DSA", "family": "dsa", "post_quantum": False, "known": True}
    if _mldsa is not None:
        for lvl in ("44", "65", "87"):
            cls = getattr(_mldsa, "MLDSA%sPublicKey" % lvl, None)
            if cls is not None and isinstance(public_key, cls):
                return {"label": "ML-DSA-%s" % lvl, "family": "ml-dsa", "post_quantum": True, "known": True}
    return {"label": type(public_key).__name__, "family": "unknown", "post_quantum": False, "known": False}


def _signature_name(cert: "x509.Certificate") -> str:
    oid = cert.signature_algorithm_oid
    if oid.dotted_string in _ML_DSA_OIDS:
        return _ML_DSA_OIDS[oid.dotted_string]
    name = getattr(oid, "_name", "") or ""
    return name if name and name != "Unknown OID" else oid.dotted_string


# =============================================================================
# Can this server's TLS library use a certificate?
# =============================================================================

# The blocks the TLS library reads as certificates: it accepts three labels and only a BEGIN at the start of a line
_PEM_CERT_BLOCK = re.compile(rb"^-----BEGIN (CERTIFICATE|X509 CERTIFICATE|TRUSTED CERTIFICATE)-----\r?\n.*?^-----END \1-----", re.S | re.M)


def _cert_blocks(data: bytes) -> list:
    """[(label, pem)] for every certificate block the library would read. An X509 CERTIFICATE block is returned
    relabelled CERTIFICATE so that cryptography reads it; a TRUSTED CERTIFICATE block is returned as it is."""
    out = []
    for m in _PEM_CERT_BLOCK.finditer(data):
        label, block = m.group(1), m.group(0)
        if label == b"X509 CERTIFICATE":
            block = block.replace(b"X509 CERTIFICATE", b"CERTIFICATE")
        out.append((label.decode(), block))
    return out


class _PassphraseNeeded(ValueError):
    pass


def _refuse_passphrase():
    # Raising (instead of returning "") stops OpenSSL from prompting on the terminal: measured, Python 3.11
    # blocks on "Enter PEM pass phrase:" when load_cert_chain gets no password callable (rig-results.md G2).
    raise _PassphraseNeeded("private key is encrypted and no password was supplied")


def _read_capped(path, limit: int = 1 << 20) -> bytes:
    with open(path, "rb") as f:
        data = f.read(limit + 1)
    if len(data) > limit:
        raise ValueError("the file is larger than %d bytes" % limit)
    return data


@lru_cache(maxsize=1)
def library_loads_mldsa():
    """Measured, not assumed: can this interpreter's TLS library load an ML-DSA certificate?

    True or False after trying a throwaway pair; None when the installed cryptography cannot make one."""
    if not mldsa_available():
        return None
    tmp = tempfile.mkdtemp(prefix="mldsa-probe-")
    try:
        os.chmod(tmp, 0o700)
        cert_path, key_path = _write_self_signed_pair(tmp, "probe", "localhost", None, 1, "ml-dsa-44")
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        try:
            ctx.load_cert_chain(cert_path, key_path, password=_refuse_passphrase)
            return True
        except Exception:
            return False
    except Exception:
        return None
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def can_load(cert_path, key_path) -> tuple[bool, str]:
    """Can this interpreter's ssl module serve with this certificate chain and key?

    Loads the pair into a throwaway server context. Returns (True, "") or (False, reason), where the reason is
    plain text for an operator. Never raises, whatever it is given."""
    try:
        return _can_load(cert_path, key_path)
    except Exception as e:  # the contract: any input, no exception
        return False, "Could not check the certificate (%s)" % type(e).__name__


def _can_load(cert_path, key_path):
    try:
        cert_p, key_p = os.fspath(cert_path), os.fspath(key_path)
    except TypeError:
        return False, "The certificate and key must be given as file names"
    for p in (cert_p, key_p):
        if isinstance(p, bytes):
            p = p.decode("utf-8", "replace")
        if not p or "\x00" in p:
            return False, "The certificate or key file name is empty or contains a NUL character"
    try:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(cert_p, key_p, password=_refuse_passphrase)
        return True, ""
    except _PassphraseNeeded:
        return False, ("The private key is protected by a passphrase, and the portal cannot ask for it at start-up. "
                       "Remove the passphrase first (for example: openssl pkey -in key.pem -out key-plain.pem)")
    except FileNotFoundError:
        return False, "A certificate or key file was not found"
    except IsADirectoryError:
        return False, "A certificate or key path is a folder, not a file"
    except PermissionError:
        return False, "The portal is not allowed to read the certificate or key file (permission denied)"
    except ssl.SSLError as e:
        return False, _explain_load_failure(cert_p, key_p, e)
    except (OSError, ValueError, TypeError) as e:
        return False, "The certificate or key file could not be read (%s)" % type(e).__name__


def _explain_load_failure(cert_p, key_p, err: ssl.SSLError) -> str:
    """Turn OpenSSL's text into a reason. The key type comes from parsing the certificate, not from the error text."""
    openssl_says = (getattr(err, "reason", None) or str(err)).strip()
    try:
        cert_data = _read_capped(cert_p)
    except Exception:
        return "The certificate file could not be read"
    blocks = _cert_blocks(cert_data)
    certs, damaged = [], []
    for n, (_label, block) in enumerate(blocks, 1):
        try:
            certs.append(x509.load_pem_x509_certificate(block))
        except Exception:
            damaged.append(n)
    if not blocks or (damaged and 1 in damaged) or not certs:
        return "The certificate file is not a PEM certificate (or it is damaged)"
    if damaged or cert_data.count(b"-----BEGIN CERTIFICATE-----") != len(blocks):
        which = damaged[0] if damaged else len(blocks) + 1
        return "Certificate number %d in the certificate chain file is damaged or cut off" % which
    leaf = certs[0]
    info = describe_public_key(cert=leaf)
    lib = tls_library_name()

    for number, one in enumerate(certs, 1):
        kinfo = info if number == 1 else describe_public_key(cert=one)
        unusable_type = False
        if kinfo["family"] == "ml-dsa":
            # measured on this interpreter: True means ML-DSA loads here, so the failure is something else
            unusable_type = library_loads_mldsa() is not True
        elif not kinfo["known"]:
            unusable_type = True
        if unusable_type:
            where = "" if number == 1 else " (certificate number %d in the chain file)" % number
            return "This server's TLS library (%s) cannot use this kind of key (%s)%s" % (lib, kinfo["label"], where)

    try:
        key_data = _read_capped(key_p)
    except Exception:
        return "The key file could not be read"
    key_obj = None
    if b"-----BEGIN" not in key_data:
        return "The key file is not a PEM private key"
    if b"ENCRYPTED" in key_data:
        return ("The private key is protected by a passphrase, and the portal cannot ask for it at start-up. "
                "Remove the passphrase first (for example: openssl pkey -in key.pem -out key-plain.pem)")
    try:
        key_obj = serialization.load_pem_private_key(key_data, password=None)
    except Exception:
        key_obj = None
    if key_obj is not None:
        try:
            if _public_pem(key_obj.public_key()) != _public_pem(leaf.public_key()):
                return "The private key does not belong to the certificate (they do not match)"
        except Exception:
            pass
    if "NO_CERTIFICATE_ASSIGNED" in openssl_says or "MISMATCH" in openssl_says.upper():
        return "The private key does not belong to the certificate (they do not match)"
    if len(certs) > 1 and key_obj is not None:
        # leaf and key agree, so a later block of the chain file is what OpenSSL refused
        return "The certificate chain file has a certificate block this TLS library cannot use (%s)" % openssl_says
    if "TOO_SMALL" in openssl_says.upper():
        return "The key is too small for this server's TLS library security level (%s, %s)" % (info["label"], lib)
    if key_obj is None:
        return "The key file is not a private key this TLS library can read (%s)" % openssl_says
    return "This server's TLS library (%s) refused the certificate (%s, %s)" % (lib, info["label"], openssl_says)


def _public_pem(public_key) -> bytes:
    return public_key.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)


CHAIN_MAX_CERTS = 10
CHAIN_MAX_BYTES = 100 * 1024


def check_installable(cert_path, key_path) -> None:
    """Raise CertRefused when this pair must not become the server's certificate (SSL_CERT/SSL_KEY).

    The one place that decides what may be the server's main certificate; every install path calls it
    (routes, update_env_ssl_paths, setup, make-cert --install). It fails closed: a leaf that cannot be read or
    parsed is refused. Rules:
    * a chain file of more than CHAIN_MAX_CERTS certificates or CHAIN_MAX_BYTES bytes is refused: measured,
      a leaf plus the system CA bundle (216 KiB) loads but Chromium (ERR_SSL_PROTOCOL_ERROR) and Python
      (EXCESSIVE_MESSAGE_SIZE) then cannot connect, 140 KiB still works, 200 KiB fails;
    * this interpreter's TLS library has to load the pair;
    * the first certificate block (the one the library serves) must not be a post-quantum signature (ML-DSA)
      certificate: clients on older libraries, ECDSA-only clients and TLS 1.2 clients cannot connect to a
      server that offers only that (rig-results.md section E);
    * it must not be an Ed25519 or Ed448 certificate: measured, Chromium 156 cannot complete a handshake with
      an Ed25519-only server (ERR_SSL_VERSION_OR_CIPHER_MISMATCH)."""
    try:
        size = os.stat(os.fspath(cert_path)).st_size
    except (OSError, TypeError, ValueError):
        size = None          # can_load below says what is wrong with the path
    if size is not None and size > CHAIN_MAX_BYTES:
        raise CertRefused(
            "The certificate file is %d KiB, more than the %d KiB a server can send in one handshake: "
            "browsers and Python then fail to connect. Keep only the server certificate and its intermediates "
            "(not a CA bundle)." % ((size + 1023) // 1024, CHAIN_MAX_BYTES // 1024))
    ok, reason = can_load(cert_path, key_path)
    if not ok:
        raise CertNotLoadable(reason)
    try:
        data = _read_capped(os.fspath(cert_path), CHAIN_MAX_BYTES)
    except Exception:
        raise CertRefused("The certificate file could not be read to check its key type")
    blocks = _cert_blocks(data)
    if len(blocks) > CHAIN_MAX_CERTS:
        raise CertRefused(
            "The certificate file holds %d certificates, more than the %d a server should send: browsers and "
            "Python fail to connect when the chain is too large. Keep only the server certificate and its "
            "intermediates (not a CA bundle)." % (len(blocks), CHAIN_MAX_CERTS))
    if not blocks:
        raise CertRefused("The certificate file holds no certificate the TLS library would read")
    label, first = blocks[0]
    if label == "TRUSTED CERTIFICATE":
        raise CertRefused("The first certificate in the file is a TRUSTED CERTIFICATE block, which the portal cannot "
                          "check. Convert it first (for example: openssl x509 -in cert.pem -out cert-plain.pem).")
    try:
        leaf = x509.load_pem_x509_certificate(first)
        cert_info = describe_public_key(cert=leaf)
    except Exception:
        raise CertRefused("The first certificate in the file could not be read, so its key type is unknown")
    # The library pairs the key with the certificate it serves, so the key file decides: it must parse (an
    # encrypted key does not) and it must be the key of the first certificate.
    try:
        key = serialization.load_pem_private_key(_read_capped(os.fspath(key_path), CHAIN_MAX_BYTES), password=None)
        key_info = describe_public_key(public_key=key.public_key())
        same = _public_pem(key.public_key()) == _public_pem(leaf.public_key())
    except Exception:
        raise CertRefused("The private key could not be read to check its type (it must be a plain PEM key, not "
                          "encrypted), so the certificate cannot be checked")
    if not same:
        raise CertRefused("The private key does not belong to the first certificate in the file, the one the TLS "
                          "library serves")
    for info in (key_info, cert_info):
        if info["post_quantum"]:
            raise CertNotPrimary(
                "A post-quantum signature (ML-DSA) certificate cannot be the server's only certificate: browsers do "
                "not trust a self-made root unless the member installs it, older TLS libraries and clients that offer "
                "only classical signatures cannot connect to it, and it does nothing for key exchange. Keep the "
                "classical certificate as the main one.")
        if info["family"] in ("ed25519", "ed448"):
            raise CertNotPrimary(
                "A %s certificate cannot be the server's main certificate: browsers based on Chromium (Chrome, "
                "Edge) cannot complete a connection to a server that offers only that. Use ecdsa-p256 or rsa-4096."
                % info["label"])


# =============================================================================
# Certificate Information
# =============================================================================

_CHAIN_LIST_MAX = 8


def _cert_summary(cert: "x509.Certificate") -> dict:
    not_after = cert.not_valid_after_utc if hasattr(cert, 'not_valid_after_utc') else cert.not_valid_after.replace(tzinfo=datetime.timezone.utc)
    key = describe_public_key(cert=cert)
    is_ca = False
    try:
        is_ca = bool(cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca)
    except x509.ExtensionNotFound:
        pass
    fp = cert.fingerprint(hashes.SHA256()).hex()
    return {
        "subject": _name_to_dict(cert.subject),
        "issuer": _name_to_dict(cert.issuer),
        "key_type": key["label"],
        "post_quantum": key["post_quantum"],
        "signature_algorithm": _signature_name(cert),
        "not_after": not_after.isoformat(),
        "is_ca": is_ca,
        "fingerprint_sha256": ":".join(fp[i:i + 2].upper() for i in range(0, len(fp), 2)),
    }


def get_cert_info(cert_path: str, key_path: str | None = None) -> dict:
    """Read a PEM certificate (or chain file) and return structured information.

    Returns dict with: subject, issuer, sans, not_before, not_after,
    days_until_expiry, is_expired, is_self_signed, fingerprint_sha256,
    key_type ("RSA 4096", "ECDSA P-256", "Ed25519", "ML-DSA-65", ...), signature_algorithm,
    post_quantum (True for an ML-DSA key), serial_number, method, chain_length and chain (the
    certificates after the first one in the file, a short list). With key_path also loadable and
    loadable_reason (whether this server's TLS library can load the pair; None when no key was given).
    """
    cert_data = Path(cert_path).read_bytes()
    certs = x509.load_pem_x509_certificates(cert_data)
    if not certs:
        raise ValueError("No certificate in the file")
    cert = certs[0]

    now = datetime.datetime.now(datetime.timezone.utc)
    not_after = cert.not_valid_after_utc if hasattr(cert, 'not_valid_after_utc') else cert.not_valid_after.replace(tzinfo=datetime.timezone.utc)
    not_before = cert.not_valid_before_utc if hasattr(cert, 'not_valid_before_utc') else cert.not_valid_before.replace(tzinfo=datetime.timezone.utc)
    days_until_expiry = (not_after - now).days

    # Extract subject and issuer as dicts
    subject = _name_to_dict(cert.subject)
    issuer = _name_to_dict(cert.issuer)

    # SANs
    sans = []
    try:
        san_ext = cert.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME)
        for name in san_ext.value:
            sans.append(str(name.value))
    except x509.ExtensionNotFound:
        pass

    key = describe_public_key(cert=cert)

    # Fingerprint
    fingerprint = cert.fingerprint(hashes.SHA256()).hex()
    fingerprint_formatted = ":".join(fingerprint[i:i+2].upper() for i in range(0, len(fingerprint), 2))

    # Self-signed check
    is_self_signed = cert.subject == cert.issuer

    # Detect method
    method = detect_cert_method(cert_path)

    loadable, loadable_reason = None, ""
    if key_path is not None:
        loadable, loadable_reason = can_load(cert_path, key_path)

    return {
        "subject": subject,
        "issuer": issuer,
        "sans": sans,
        "serial_number": str(cert.serial_number),
        "not_before": not_before.isoformat(),
        "not_after": not_after.isoformat(),
        "days_until_expiry": days_until_expiry,
        "is_expired": days_until_expiry <= 0,
        "is_self_signed": is_self_signed,
        "fingerprint_sha256": fingerprint_formatted,
        "key_type": key["label"],
        "signature_algorithm": _signature_name(cert),
        "post_quantum": key["post_quantum"],
        "loadable": loadable,
        "loadable_reason": loadable_reason,
        "chain_length": len(certs),
        "chain": [_cert_summary(c) for c in certs[1:1 + _CHAIN_LIST_MAX]],
        "method": method,
    }


def _name_to_dict(name: x509.Name) -> dict:
    """Convert x509.Name to a simple dict."""
    result = {}
    oid_map = {
        NameOID.COMMON_NAME: "CN",
        NameOID.ORGANIZATION_NAME: "O",
        NameOID.ORGANIZATIONAL_UNIT_NAME: "OU",
        NameOID.COUNTRY_NAME: "C",
        NameOID.STATE_OR_PROVINCE_NAME: "ST",
        NameOID.LOCALITY_NAME: "L",
    }
    for attr in name:
        key = oid_map.get(attr.oid, attr.oid.dotted_string)
        result[key] = attr.value
    return result


def validate_cert_key_pair(cert_pem: bytes, key_pem: bytes) -> tuple[bool, str]:
    """Validate that a certificate and private key match.

    Returns (is_valid, error_message).
    """
    try:
        cert = x509.load_pem_x509_certificate(cert_pem)
    except Exception as e:
        return False, f"Invalid certificate PEM: {e}"

    try:
        key = serialization.load_pem_private_key(key_pem, password=None)
    except Exception as e:
        return False, f"Invalid private key PEM: {e}"

    # Compare public keys
    try:
        cert_pub = _public_pem(cert.public_key())
        key_pub = _public_pem(key.public_key())
    except Exception as e:
        return False, f"Cannot compare the certificate and the key: {e}"

    if cert_pub != key_pub:
        return False, "Certificate and private key do not match"

    return True, ""


def detect_cert_method(cert_path: str) -> str:
    """Detect certificate method based on issuer.

    Returns 'letsencrypt', 'selfsigned', or 'custom'.
    """
    try:
        cert_data = Path(cert_path).read_bytes()
        cert = x509.load_pem_x509_certificate(cert_data)
        issuer = _name_to_dict(cert.issuer)
        subject = _name_to_dict(cert.subject)

        # Check for Let's Encrypt issuers
        issuer_o = issuer.get("O", "").lower()
        if "let's encrypt" in issuer_o or "letsencrypt" in issuer_o:
            return "letsencrypt"

        # Self-signed: subject == issuer
        if cert.subject == cert.issuer:
            return "selfsigned"

        # Check if cert path is in Let's Encrypt directory
        if "/letsencrypt/" in str(cert_path):
            return "letsencrypt"

        return "custom"
    except Exception:
        return "custom"


# =============================================================================
# Files and names shared by the generators
# =============================================================================

_HOST_RE = re.compile(r"^(\*\.)?[A-Za-z0-9_]([A-Za-z0-9_.-]*[A-Za-z0-9_])?$")


def _check_host(name) -> str:
    if not isinstance(name, str) or not name.strip():
        raise CertError("A host name is required")
    name = name.strip()
    if len(name) > 253:
        raise CertError("Host name is too long")
    try:
        ipaddress.ip_address(name)
        return name
    except ValueError:
        pass
    if not _HOST_RE.match(name) or ".." in name:
        raise CertError("Invalid host name %r: use letters, digits, dots and hyphens" % name[:60])
    if name.startswith("*.") and "." not in name[2:]:
        raise CertError("Invalid host name %r: a wildcard needs at least two parts after the star (*.example.org, not *.org)" % name[:60])
    for label in name.split("."):
        if label != "*" and (len(label) > 63 or label.startswith("-") or label.endswith("-")):
            raise CertError("Invalid host name %r: a part between dots is longer than 63 characters or starts or ends with a hyphen" % name[:60])
    return name


def _subject_name(host: str, others: list) -> "x509.Name":
    """Subject with the host name as common name. A common name is limited to 64 characters; a longer host name
    is left out of the subject and stays, in full, in the subject alternative names (which is what clients check)."""
    attrs = list(others)
    if len(host) <= 64:
        attrs.insert(0, x509.NameAttribute(NameOID.COMMON_NAME, host))
    return x509.Name(attrs)


def server_names(hostname, stream_hostname="") -> tuple:
    """(host name, [other names]) every certificate the portal issues for this server carries: HOSTNAME and, when it
    differs, STREAM_HOSTNAME (plus localhost and the loopback addresses, which `_san_entries` always adds). The one
    place that decides the name set, so the main and the additional leaf, `make-cert --ca` and the admin action cannot
    drift apart."""
    host = _check_host(hostname)
    extra = []
    if isinstance(stream_hostname, str) and stream_hostname.strip() and stream_hostname.strip() != host:
        extra.append(_check_host(stream_hostname))
    return host, extra


def _san_entries(hostname: str, extra_hostnames=None) -> list:
    """Host name, extras and localhost as DNS names; every IP address among them, 127.0.0.1 and ::1 as IP entries."""
    names = [_check_host(hostname)] + [_check_host(h) for h in (extra_hostnames or []) if h]
    dns = sorted(set(names) | {"localhost"})
    ips = {ipaddress.ip_address("127.0.0.1"), ipaddress.ip_address("::1")}
    for h in names:
        try:
            ips.add(ipaddress.ip_address(h))
        except ValueError:
            pass
    entries = []
    for h in dns:
        try:
            ipaddress.ip_address(h)      # an address goes in as an IP entry only, not as a DNS name
        except ValueError:
            entries.append(x509.DNSName(h))
    entries.extend(x509.IPAddress(ip) for ip in sorted(ips, key=lambda a: (a.version, int(a))))
    return entries


def _write_file(path, data: bytes, mode: int) -> None:
    """Write through a temporary name in the same folder, created with the final mode, then rename into place.
    A private key never exists with wider rights than `mode`, and a failed write leaves the old file as it was."""
    path = Path(path)
    tmp = path.with_name(".%s.%s.tmp" % (path.name, secrets.token_hex(4)))
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    try:
        try:
            os.fchmod(fd, mode)
            with os.fdopen(fd, "wb") as f:
                fd = -1
                f.write(data)
                f.flush()
                os.fsync(f.fileno())
        finally:
            if fd != -1:
                os.close(fd)
        os.replace(str(tmp), str(path))
    except BaseException:
        try:
            os.unlink(str(tmp))
        except OSError:
            pass
        raise


def _mkdir_private(path) -> None:
    """Make `path` and any missing parents with mode 0700 whatever the umask (a folder that exists is not changed)."""
    missing = []
    p = Path(path)
    while not p.exists() and p != p.parent:
        missing.append(p)
        p = p.parent
    for q in reversed(missing):
        try:
            os.mkdir(str(q), 0o700)
        except FileExistsError:
            continue
        os.chmod(str(q), 0o700)


def _validity(days) -> tuple:
    try:
        days = int(days)
    except (TypeError, ValueError):
        raise CertError("Validity must be a number of days")
    if days < 1 or days > 36500:
        raise CertError("Validity must be between 1 and 36500 days")
    now = datetime.datetime.now(datetime.timezone.utc)
    return now - datetime.timedelta(minutes=5), now + datetime.timedelta(days=days)


def _server_key_usage(private_key) -> "x509.KeyUsage":
    # key_encipherment is for RSA key transport only; it means nothing for ECDSA, Ed25519 or ML-DSA
    return x509.KeyUsage(
        digital_signature=True,
        key_encipherment=isinstance(private_key, rsa.RSAPrivateKey),
        content_commitment=False, data_encipherment=False, key_agreement=False,
        key_cert_sign=False, crl_sign=False, encipher_only=False, decipher_only=False,
    )


def _leaf_builder(subject, issuer, private_key, hostname, extra_hostnames, validity_days):
    not_before, not_after = _validity(validity_days)
    return (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(private_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(not_before)
        .not_valid_after(not_after)
        .add_extension(x509.SubjectAlternativeName(_san_entries(hostname, extra_hostnames)), critical=False)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(_server_key_usage(private_key), critical=True)
        .add_extension(x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(private_key.public_key()), critical=False)
    )


def _write_self_signed_pair(directory, stem: str, hostname: str, extra_hostnames, validity_days,
                            key_type: str) -> tuple[str, str]:
    key = _new_private_key(key_type)
    subject = _subject_name(_check_host(hostname), [
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Open Relay Portal"),
        x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, "Self-Signed"),
    ])
    cert = _leaf_builder(subject, subject, key, hostname, extra_hostnames, validity_days or 365).sign(key, _signing_hash(key))
    cert_path = Path(directory) / ("%s_cert.pem" % stem)
    key_path = Path(directory) / ("%s_key.pem" % stem)
    _write_file(key_path, _private_key_pem(key), 0o600)
    _write_file(cert_path, cert.public_bytes(serialization.Encoding.PEM), 0o644)
    return str(cert_path), str(key_path)


def _publish_pair(staged_cert: str, staged_key: str, cert_dest: Path, key_dest: Path, overwrite: bool) -> None:
    if not overwrite and (cert_dest.exists() or key_dest.exists()):
        raise FileExistsError("A certificate already exists at %s; it was not replaced" % cert_dest)
    os.replace(staged_key, str(key_dest))
    os.replace(staged_cert, str(cert_dest))


# =============================================================================
# Self-Signed Certificate Generation
# =============================================================================

def generate_self_signed_cert(
    hostname: str,
    output_dir: str,
    validity_days: int = 365,
    extra_hostnames: list[str] | None = None,
    key_type: str = DEFAULT_KEY_TYPE,
    overwrite: bool = False,
    require_loadable: bool = False,
    stem: str = "selfsigned",
) -> tuple[str, str]:
    """Generate a self-signed server certificate.

    key_type: ecdsa-p256 (default), rsa-4096, ed25519, ml-dsa-44, ml-dsa-65 or ml-dsa-87 (a post-quantum
    signature, only where cryptography has ML-DSA; MLDSAUnavailable otherwise). SANs: hostname, extra_hostnames,
    localhost, 127.0.0.1 and ::1. The key file is 0600 and written through a temporary name.

    The pair is made in a private staging folder and moved into place at the end: nothing at the final
    names changes unless the whole pair was made. An existing pair is never replaced unless overwrite=True
    (FileExistsError). With require_loadable=True the pair must also load into this interpreter's TLS library
    first (CertNotLoadable, with the reason, and nothing is written at the final names).
    Returns (cert_path, key_path) as <stem>_cert.pem / <stem>_key.pem in output_dir.
    """
    key_type = normalize_key_type(key_type)
    output_path = Path(output_dir)
    _mkdir_private(output_path)
    cert_dest = output_path / ("%s_cert.pem" % stem)
    key_dest = output_path / ("%s_key.pem" % stem)
    if not overwrite and (cert_dest.exists() or key_dest.exists()):
        raise FileExistsError("A certificate already exists at %s; it was not replaced" % cert_dest)
    stage = tempfile.mkdtemp(prefix=".stage-", dir=str(output_path))
    try:
        os.chmod(stage, 0o700)
        staged_cert, staged_key = _write_self_signed_pair(stage, stem, hostname, extra_hostnames,
                                                         validity_days, key_type)
        if require_loadable:
            ok, reason = can_load(staged_cert, staged_key)
            if not ok:
                raise CertNotLoadable(reason)
        _publish_pair(staged_cert, staged_key, cert_dest, key_dest, overwrite)
    finally:
        shutil.rmtree(stage, ignore_errors=True)
    return str(cert_dest), str(key_dest)


# =============================================================================
# A small private certificate authority
# =============================================================================
# The CA key is a secret of the same weight as the .env file: files 0600, folder 0700, never returned by a
# route, never logged, never put in a webhook. Only ca.pem (the public part) is ever served.

def ca_exists(ca_dir) -> bool:
    d = Path(ca_dir)
    return (d / CA_FILE_CERT).is_file() and (d / CA_FILE_KEY).is_file()


def ca_state(ca_dir) -> str:
    """'none', 'complete' (certificate and key) or 'incomplete' (one of the two: a write that failed half way)."""
    d = Path(ca_dir)
    have = [(d / CA_FILE_CERT).exists(), (d / CA_FILE_KEY).exists()]
    return "complete" if all(have) else ("incomplete" if any(have) else "none")


class CAExists(FileExistsError):
    """A CA (or the leftovers of one) is there. `incomplete` is True for a key without its certificate or the reverse."""

    def __init__(self, incomplete: bool):
        self.incomplete = incomplete
        super().__init__(
            "A private certificate authority was started here but is incomplete (a key without its certificate, "
            "or the reverse). Nothing was replaced. On the server, run `server.py make-cert --ca --replace` to "
            "make a new one (every member has to trust the new certificate again)."
            if incomplete else
            "A private certificate authority already exists; it was not replaced")


def _exclusive_key_write(path: Path, data: bytes) -> None:
    """Create `path` with mode 0600 only if it does not exist (FileExistsError otherwise): the content goes to a
    temporary name first and is hard-linked into place, which fails when the name is taken."""
    tmp = path.with_name(".%s.%s.tmp" % (path.name, secrets.token_hex(4)))
    _write_file(tmp, data, 0o600)
    try:
        os.link(str(tmp), str(path))
    except FileExistsError:
        raise
    except OSError:
        # a file system without hard links (some network and FAT-like mounts): create the name exclusively and write
        # into it; the caller holds the folder lock, and a failed write removes the half-written file
        fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            with os.fdopen(fd, "wb") as f:
                f.write(data)
                f.flush()
                os.fsync(f.fileno())
        except BaseException:
            try:
                os.unlink(str(path))
            except OSError:
                pass
            raise
    finally:
        try:
            os.unlink(str(tmp))
        except OSError:
            pass


def create_ca(ca_dir, key_type: str = DEFAULT_KEY_TYPE, overwrite: bool = False) -> tuple[str, str]:
    """Create the private CA: ca_dir/ca.pem (0644) and ca_dir/ca.key (0600), ca_dir itself 0700.

    The default ecdsa-p256 root can be verified by every client. An ML-DSA root (post-quantum signature) is
    offered, with the stated limit that clients on OpenSSL 3.0-era libraries cannot verify it. Valid 10 years,
    CA:TRUE (path length 0), keyCertSign and cRLSign. A CA that exists is never replaced unless overwrite=True
    (CAExists, a FileExistsError, otherwise). Two creations at once cannot both win: a lock on the folder
    serialises them and the key is created exclusively, so exactly one returns and the other gets CAExists.
    Returns (cert_path, key_path)."""
    key_type = normalize_key_type(key_type)
    if key_type not in CA_KEY_TYPES:
        raise CertError("A private CA cannot use %s. Choose one of: %s" % (key_type, ", ".join(CA_KEY_TYPES)))
    d = Path(ca_dir)
    _mkdir_private(d)
    os.chmod(str(d), 0o700)
    cert_path, key_path = d / CA_FILE_CERT, d / CA_FILE_KEY
    key = _new_private_key(key_type)
    not_before, not_after = _validity(CA_VALIDITY_DAYS)
    name = x509.Name([
        x509.NameAttribute(NameOID.COMMON_NAME, "Open Relay Portal CA %s" % secrets.token_hex(4)),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Open Relay Portal"),
        x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, "Private CA"),
    ])
    cert = (
        x509.CertificateBuilder()
        .subject_name(name).issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(not_before).not_valid_after(not_after)
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(x509.KeyUsage(
            digital_signature=False, content_commitment=False, key_encipherment=False, data_encipherment=False,
            key_agreement=False, key_cert_sign=True, crl_sign=True, encipher_only=False, decipher_only=False),
            critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .sign(key, _signing_hash(key))
    )
    lock_fd = os.open(str(d / ".lock"), os.O_WRONLY | os.O_CREAT, 0o600)
    try:
        fcntl.flock(lock_fd, fcntl.LOCK_EX)
        state = ca_state(d)
        if state != "none" and not overwrite:
            raise CAExists(state == "incomplete")
        # the key first: never a certificate without its key
        if overwrite:
            _write_file(key_path, _private_key_pem(key), 0o600)
        else:
            _exclusive_key_write(key_path, _private_key_pem(key))
        _write_file(cert_path, cert.public_bytes(serialization.Encoding.PEM), 0o644)
    finally:
        os.close(lock_fd)
    return str(cert_path), str(key_path)


def read_ca_file(path) -> bytes:
    """The bytes of a file in the CA folder: a regular file of at most CA_FILE_MAX_BYTES. A pipe, a device or a huge
    file there would block or exhaust memory every time the CA is read, so it is refused before it is opened."""
    path = os.fspath(path)
    st = os.stat(path)                     # FileNotFoundError is the caller's "there is none"
    if not stat.S_ISREG(st.st_mode):
        raise CertError("A file of the certificate authority is not a regular file")
    if st.st_size > CA_FILE_MAX_BYTES:
        raise CertError("A file of the certificate authority is larger than %d KiB" % (CA_FILE_MAX_BYTES // 1024))
    return _read_capped(path, CA_FILE_MAX_BYTES)


def load_ca(ca_dir):
    """(certificate, private key) of the CA. Refuses a key file that other accounts can read."""
    d = Path(ca_dir)
    key_path, cert_path = d / CA_FILE_KEY, d / CA_FILE_CERT
    try:
        st = key_path.stat()
        cert = x509.load_pem_x509_certificate(read_ca_file(cert_path))
    except FileNotFoundError:
        raise CertError("There is no certificate authority yet")
    if st.st_mode & 0o077:
        raise CertError("The CA key file is readable by other accounts; run: chmod 600 %s" % key_path)
    try:
        key = serialization.load_pem_private_key(read_ca_file(key_path), password=None)
    except Exception:
        raise CertError("The CA key file could not be read")
    if _public_pem(key.public_key()) != _public_pem(cert.public_key()):
        raise CertError("The CA key does not belong to the CA certificate")
    return cert, key


def ca_certificate_pem(ca_dir) -> bytes:
    """The public part only: the CA certificate, re-encoded, so nothing else in the file can leave with it."""
    cert = x509.load_pem_x509_certificate(read_ca_file(Path(ca_dir) / CA_FILE_CERT))
    return cert.public_bytes(serialization.Encoding.PEM)


def get_ca_info(ca_dir) -> dict | None:
    """Public facts about the CA, or None when there is none. Never any key material."""
    if not ca_exists(ca_dir):
        return None
    cert = x509.load_pem_x509_certificate(read_ca_file(Path(ca_dir) / CA_FILE_CERT))
    info = _cert_summary(cert)
    not_before = cert.not_valid_before_utc if hasattr(cert, 'not_valid_before_utc') else cert.not_valid_before.replace(tzinfo=datetime.timezone.utc)
    info["not_before"] = not_before.isoformat()
    info["days_until_expiry"] = (datetime.datetime.fromisoformat(info["not_after"]) - datetime.datetime.now(datetime.timezone.utc)).days
    return info


def issue_leaf(
    ca_dir,
    hostname: str,
    sans: list[str] | None = None,
    key_type: str = DEFAULT_KEY_TYPE,
    out_dir=None,
    validity_days: int = LEAF_VALIDITY_DAYS,
    overwrite: bool = False,
    require_loadable: bool = False,
) -> tuple[str, str]:
    """Issue a server certificate from the CA: CA:FALSE, keyUsage, serverAuth, SubjectKeyIdentifier and
    AuthorityKeyIdentifier (measured: Python 3.13+ verifies strictly and needs the leaf's authority key identifier and
    the CA's keyCertSign: rig-results.md section F; the subject key identifier is not one of the measured
    requirements), 397 days.

    The chain file is the leaf followed by the CA certificate. The leaf may use any key type, so an ECDSA root
    can sign an ML-DSA leaf. Files: <out_dir>/issued-<key_type>_cert.pem and _key.pem; out_dir defaults to the
    folder above ca_dir. Same staging, loadable check and overwrite rule as generate_self_signed_cert.
    Returns (chain_path, key_path)."""
    key_type = normalize_key_type(key_type)
    ca_cert, ca_key = load_ca(ca_dir)
    out_path = Path(out_dir) if out_dir else Path(ca_dir).resolve().parent
    _mkdir_private(out_path)
    stem = "issued-%s" % key_type
    cert_dest, key_dest = out_path / ("%s_cert.pem" % stem), out_path / ("%s_key.pem" % stem)
    if not overwrite and (cert_dest.exists() or key_dest.exists()):
        raise FileExistsError("A certificate already exists at %s; it was not replaced" % cert_dest)
    key = _new_private_key(key_type)
    host = _check_host(hostname)
    subject = _subject_name(host, [x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Open Relay Portal")])
    builder = _leaf_builder(subject, ca_cert.subject, key, host, sans, validity_days)
    ca_not_after = ca_cert.not_valid_after_utc if hasattr(ca_cert, 'not_valid_after_utc') else ca_cert.not_valid_after.replace(tzinfo=datetime.timezone.utc)
    if datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=int(validity_days)) > ca_not_after:
        raise CertError("The CA expires before this certificate would: renew the CA first")
    try:
        aki = x509.AuthorityKeyIdentifier.from_issuer_subject_key_identifier(
            ca_cert.extensions.get_extension_for_class(x509.SubjectKeyIdentifier).value)
    except x509.ExtensionNotFound:
        aki = x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_cert.public_key())
    cert = builder.add_extension(aki, critical=False).sign(ca_key, _signing_hash(ca_key))
    stage = tempfile.mkdtemp(prefix=".stage-", dir=str(out_path))
    try:
        os.chmod(stage, 0o700)
        staged_cert = str(Path(stage) / "c.pem")
        staged_key = str(Path(stage) / "k.pem")
        _write_file(staged_key, _private_key_pem(key), 0o600)
        _write_file(staged_cert, cert.public_bytes(serialization.Encoding.PEM)
                    + ca_cert.public_bytes(serialization.Encoding.PEM), 0o644)
        if require_loadable:
            ok, reason = can_load(staged_cert, staged_key)
            if not ok:
                raise CertNotLoadable(reason)
        _publish_pair(staged_cert, staged_key, cert_dest, key_dest, overwrite)
    finally:
        shutil.rmtree(stage, ignore_errors=True)
    return str(cert_dest), str(key_dest)


# =============================================================================
# Let's Encrypt
# =============================================================================

def request_letsencrypt_cert(
    hostname: str,
    email: str,
    method: str = "standalone",
) -> tuple[bool, str]:
    """Request or renew a Let's Encrypt certificate via certbot.

    Returns (success, message).
    """
    if not shutil.which("certbot"):
        return False, "certbot is not installed. Install with: apt install certbot"

    # Validate hostname to prevent injection via certbot arguments
    if not re.match(r'^[a-zA-Z0-9][a-zA-Z0-9.\-]*[a-zA-Z0-9]$', hostname):
        return False, "Invalid hostname format"

    cmd = [
        "certbot", "certonly",
        "--non-interactive",
        "--agree-tos",
        "--email", email,
        "-d", hostname,
    ]

    if method == "standalone":
        cmd.extend(["--standalone", "--preferred-challenges", "http"])
    elif method == "webroot":
        cmd.extend(["--webroot", "-w", "/var/www/html"])
    else:
        return False, f"Unsupported method: {method}"

    try:
        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=120,
        )
        if result.returncode == 0:
            cert_path, key_path = get_letsencrypt_cert_paths(hostname)
            return True, f"Certificate issued. Cert: {cert_path}, Key: {key_path}"
        else:
            error = result.stderr.strip() or result.stdout.strip()
            return False, f"certbot failed: {error}"
    except subprocess.TimeoutExpired:
        return False, "certbot timed out after 120 seconds"
    except Exception as e:
        return False, f"Failed to run certbot: {e}"


def get_letsencrypt_cert_paths(hostname: str) -> tuple[str, str]:
    """Return standard Let's Encrypt certificate paths."""
    base = f"/etc/letsencrypt/live/{hostname}"
    return f"{base}/fullchain.pem", f"{base}/privkey.pem"


def install_renewal_hook(service_name: str = "portal") -> bool:
    """Install a certbot post-renewal hook to restart the portal service.

    Returns True if hook was installed successfully.
    """
    hook_dir = Path("/etc/letsencrypt/renewal-hooks/post")
    try:
        hook_dir.mkdir(parents=True, exist_ok=True)
        hook_path = hook_dir / f"{service_name}-reload.sh"
        hook_path.write_text(
            f"#!/bin/bash\n"
            f"# Reload {service_name} after certificate renewal\n"
            f"systemctl restart {service_name}.service 2>/dev/null || true\n"
        )
        hook_path.chmod(0o755)
        return True
    except Exception:
        return False


def check_letsencrypt_renewal(hostname: str) -> dict:
    """Check certbot renewal status for a hostname."""
    result = {
        "installed": bool(shutil.which("certbot")),
        "cert_exists": False,
        "auto_renew": False,
    }

    cert_path, _ = get_letsencrypt_cert_paths(hostname)
    result["cert_exists"] = Path(cert_path).exists()

    # Check if certbot timer is active
    try:
        timer_check = subprocess.run(
            ["systemctl", "is-active", "certbot.timer"],
            capture_output=True, text=True, timeout=5,
        )
        result["auto_renew"] = timer_check.stdout.strip() == "active"
    except Exception:
        pass

    return result


# =============================================================================
# Custom Certificate Upload
# =============================================================================

def save_uploaded_cert(
    cert_data: bytes,
    key_data: bytes,
    output_dir: str,
) -> tuple[str, str]:
    """Validate and save uploaded PEM certificate and key files.

    The pair must match and this interpreter's TLS library must be able to load it, and it must not be a
    post-quantum signature (ML-DSA) certificate on its own (see check_installable). The check runs on files in a
    private staging folder: when it refuses (CertRefused, with the reason), the files and the .env file are
    exactly as they were.
    Sets proper file permissions (0o644 for cert, 0o600 for key).
    Returns (cert_path, key_path).
    Raises ValueError on invalid input.
    """
    # Validate the pair first
    is_valid, error = validate_cert_key_pair(cert_data, key_data)
    if not is_valid:
        raise ValueError(error)

    output_path = Path(output_dir)
    _mkdir_private(output_path)

    cert_path = output_path / "custom_cert.pem"
    key_path = output_path / "custom_key.pem"

    if not cert_data.endswith(b"\n"):
        cert_data += b"\n"
    if not key_data.endswith(b"\n"):
        key_data += b"\n"

    stage = tempfile.mkdtemp(prefix=".stage-", dir=str(output_path))
    try:
        os.chmod(stage, 0o700)
        staged_cert = str(Path(stage) / "c.pem")
        staged_key = str(Path(stage) / "k.pem")
        _write_file(staged_key, key_data, 0o600)
        _write_file(staged_cert, cert_data, 0o644)
        check_installable(staged_cert, staged_key)
        _publish_pair(staged_cert, staged_key, cert_path, key_path, overwrite=True)
    finally:
        shutil.rmtree(stage, ignore_errors=True)

    return str(cert_path), str(key_path)


# =============================================================================
# .env File Management
# =============================================================================

_ENV_KEY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_ENV_BAD_VALUE_RE = re.compile("[\x00-\x1f\x7f\x85\u2028\u2029]")


def update_env_values(env_path: str, values: dict) -> None:
    """Update or add several key=value pairs in a .env file with one write.

    A key that exists has its value replaced; a new one is appended. A key that is not a plain name, or a value that
    holds a control character (a line break, NUL, the rest of C0, DEL) or any character that str.splitlines()
    treats as a line end, is refused with CertError before anything is written: it would add or alter a line of
    the file, and dotenv would then read it.
    """
    for key, value in values.items():
        if not isinstance(key, str) or not _ENV_KEY_RE.match(key):
            raise CertError("Not a valid .env key: %r" % (str(key)[:40],))
        if not isinstance(value, str) or _ENV_BAD_VALUE_RE.search(value):
            raise CertError("The value for %s holds a control or line-break character, so it was not written" % key)
    env_file = Path(os.path.realpath(env_path))

    # One lock for every writer of this .env (upload, apply, hostname, Let's Encrypt, the admin action, make-cert,
    # setup): the read, the change and the replace happen under it, so no writer can lose another one's update.
    with _env_lock(env_file):
        old_text = env_file.read_text() if env_file.exists() else ""
        lines = old_text.splitlines()

        for key, value in values.items():
            pattern = re.compile(rf"^{re.escape(key)}\s*=")
            found = False
            new_lines = []
            for line in lines:
                if pattern.match(line):
                    new_lines.append(f"{key}={value}")
                    found = True
                else:
                    new_lines.append(line)
            if not found:
                new_lines.append(f"{key}={value}")
            lines = new_lines

        new_text = "\n".join(lines) + "\n"
        _prove_env_round_trip(old_text, new_text, values)
        _write_env_atomically(env_file, new_text)


_env_lock_held = threading.local()


@contextlib.contextmanager
def _env_lock(env_file: Path):
    """An exclusive lock on a file next to .env (`.env.lock`, mode 0600): it holds across threads and processes.
    Taking it again in the thread that already holds it (issue-server holds it from the move of the new folder to the
    .env write, and the writer inside takes it too) does not wait for itself."""
    lock_path = env_file.with_name(env_file.name + ".lock")
    held = getattr(_env_lock_held, "paths", None)
    if held is None:
        held = _env_lock_held.paths = set()
    if str(lock_path) in held:
        yield
        return
    fd = os.open(str(lock_path), os.O_WRONLY | os.O_CREAT, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        held.add(str(lock_path))
        try:
            yield
        finally:
            held.discard(str(lock_path))
    finally:
        os.close(fd)             # closing releases the lock


def _env_read(text: str) -> dict:
    """What the portal reads from this text: python-dotenv, the reader config.py uses (quotes, ' #' comments and ${VAR}
    expansion included)."""
    import io
    from dotenv import dotenv_values
    return dict(dotenv_values(stream=io.StringIO(text)))


def _prove_env_round_trip(old_text: str, new_text: str, values: dict) -> None:
    """Refuse the write unless every key reads back exactly as intended and every other key reads back as before."""
    before, after = _env_read(old_text), _env_read(new_text)
    for key, value in values.items():
        if after.get(key) != value:
            raise CertError("The value for %s would not be read back as it is written (quotes, ' #', ${...} or a "
                            "leading or trailing space change it), so it was not written" % key)
    for key in set(before) | set(after):
        if key not in values and before.get(key) != after.get(key):
            raise CertError("Writing %s would change how %s is read, so it was not written" % (", ".join(values), key))


def _write_env_atomically(env_file: Path, text: str) -> None:
    """Temporary file in the same folder (0600 from the start), flushed, then renamed over .env: a crash leaves the old
    file or the new one, never half of one. The owner and group of an existing file are kept when we may."""
    try:
        st = env_file.stat()
    except FileNotFoundError:
        st = None
    fd, tmp = tempfile.mkstemp(prefix=".env.", suffix=".tmp", dir=str(env_file.parent))
    try:
        with os.fdopen(fd, "w") as f:
            f.write(text)
            f.flush()
            os.fsync(f.fileno())
        if st is not None:
            try:
                os.chown(tmp, st.st_uid, st.st_gid)
            except OSError:
                pass
        os.replace(tmp, str(env_file))
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def update_env_value(env_path: str, key: str, value: str) -> None:
    """Update or add a key=value pair in a .env file.

    If the key exists, its value is replaced. If not, it's appended.
    """
    update_env_values(env_path, {key: value})


def update_env_ssl_paths(env_path: str, cert_path: str, key_path: str) -> None:
    """Update SSL_CERT and SSL_KEY in .env file, after check_installable.

    Raises CertRefused (and writes nothing) when the pair cannot be loaded by this interpreter's TLS library
    or is an ML-DSA certificate on its own, so a certificate the service cannot start with never reaches .env."""
    check_installable(cert_path, key_path)
    update_env_values(env_path, {"SSL_CERT": cert_path, "SSL_KEY": key_path})


def write_env_file(env_path: str, config: dict) -> None:
    """Write a complete .env file from a config dict.

    Backs up existing .env if present.
    """
    env_file = Path(env_path)

    # Backup existing
    if env_file.exists():
        backup = env_file.with_suffix(".env.backup")
        shutil.copy2(env_file, backup)

    lines = ["# Open Relay Portal Configuration", f"# Generated by setup wizard on {datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}", ""]

    # Group config by section
    sections = {
        "JWT": ["JWT_SECRET"],
        "Server": ["HOST", "PORT", "HOSTNAME"],
        "SSL": ["SSL_CERT", "SSL_KEY", "CERT_METHOD", "CERT_EMAIL"],
        "Database": ["DATABASE_PATH"],
        "Tokens": ["TOKEN_EXPIRY_HOURS"],
        "Rate Limiting": ["RATE_LIMIT_REQUESTS", "RATE_LIMIT_WINDOW"],
    }

    written_keys = set()
    for section_name, keys in sections.items():
        section_lines = []
        for key in keys:
            if key in config:
                section_lines.append(f"{key}={config[key]}")
                written_keys.add(key)
        if section_lines:
            lines.append(f"# {section_name}")
            lines.extend(section_lines)
            lines.append("")

    # Write any remaining keys not in sections
    remaining = []
    for key, value in config.items():
        if key not in written_keys:
            remaining.append(f"{key}={value}")
    if remaining:
        lines.append("# Additional Settings")
        lines.extend(remaining)
        lines.append("")

    env_file.write_text("\n".join(lines))
    try:
        os.chmod(str(env_file), 0o600)
    except OSError:
        pass


# =============================================================================
# Command line: server.py make-cert
# =============================================================================

PQ_LIMITS = (
    "Limits of a post-quantum signature (ML-DSA) certificate: browsers do not trust a self-made root unless the "
    "member installs it; public certificate authorities do not issue ML-DSA certificates; clients and servers on "
    "OpenSSL 3.0-era libraries cannot use it; and it does nothing for key exchange."
)


# =============================================================================
# Old server certificate folders (server.py make-cert --prune)
# =============================================================================
# Every "Use the portal's own certificate authority for this server" run (and every `make-cert` without --out) leaves a
# folder with a private key under data/certs, and nothing removed them. This lists the ones nothing uses and, only on
# an explicit yes, deletes them. It reads .env itself (never the running server's memory alone), keeps every folder any
# .env value points into (through a relative path or a link too), keeps the pair the most recent issue-server run
# named as `previous` (the way back), and never goes near certs/ (the older folder), data/ca or a link.

PREVIOUS_RECORD = "previous.json"           # written inside every folder issue-server makes: what that run replaced
_SERVER_FOLDER_RE = re.compile(r"^server-\d{8}-\d{6}-[0-9a-f]{4}$")
_PRUNE_MAX_ENTRIES = 20                     # a pair folder holds a handful of files; more is not one of ours
_PRUNE_CONFIRM_WORD = "delete"
PRUNE_COMMAND = "venv/bin/python server.py make-cert --prune"


def _path_forms(value, bases) -> set:
    """Every absolute spelling of an .env value that could name a file: as written (a relative one against each of
    `bases`), normalised, and with links resolved."""
    out = set()
    if not isinstance(value, str) or not value or "\x00" in value or len(value) > 4096:
        return out
    raws = {value, os.path.expanduser(value)}
    for raw in list(raws):
        cands = [raw] if os.path.isabs(raw) else [os.path.join(b, raw) for b in bases]
        for c in cands:
            try:
                out.add(os.path.normpath(c))
                out.add(os.path.realpath(c))
            except (OSError, ValueError):
                continue
    return out


def _inside(path: str, folder_forms) -> bool:
    return any(path == f or path.startswith(f.rstrip(os.sep) + os.sep) for f in folder_forms)


def _read_previous_record(folder: Path):
    """The paths a folder's previous.json names, or None when it has none or it is unusable."""
    p = folder / PREVIOUS_RECORD
    try:
        st = os.lstat(str(p))
        if not stat.S_ISREG(st.st_mode) or st.st_size > CA_FILE_MAX_BYTES:
            return None
        data = json.loads(_read_capped(p, CA_FILE_MAX_BYTES).decode("utf-8"))
    except (OSError, ValueError, RecursionError):
        return None
    if not isinstance(data, dict):
        return None
    return [v for v in data.values() if isinstance(v, str)]


def _pair_folder_facts(path: Path):
    """What a candidate folder holds: None when it is not a certificate pair folder at all, else a dict with the
    key types of its certificates, whether a private key is in it, its file names, its time and whether it is safe to
    delete (only plain files, a handful of them)."""
    try:
        entries = sorted(os.scandir(str(path)), key=lambda e: e.name)
    except OSError:
        return None
    files, plain, certs = [], True, []
    newest_old = None
    has_key = False
    for e in entries:
        files.append(e.name)
        try:
            st = e.stat(follow_symlinks=False)
        except OSError:
            plain = False
            continue
        if not stat.S_ISREG(st.st_mode):
            plain = False
            continue
        newest_old = st.st_mtime if newest_old is None else min(newest_old, st.st_mtime)
        if st.st_size > (1 << 20):
            continue
        try:
            data = _read_capped(e.path)
        except (OSError, ValueError):
            continue
        if b"PRIVATE KEY-----" in data:
            has_key = True
        for _label, block in _cert_blocks(data):
            try:
                certs.append(describe_public_key(cert=x509.load_pem_x509_certificate(block))["label"])
            except Exception:
                certs.append("unreadable certificate")
    if not certs:
        return None
    if newest_old is None:
        try:
            newest_old = os.lstat(str(path)).st_mtime
        except OSError:
            newest_old = 0
    created = datetime.datetime.fromtimestamp(newest_old, datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    return {"key_types": list(dict.fromkeys(certs)), "has_key": has_key, "files": files, "created": created,
            "deletable": bool(plain and len(files) <= _PRUNE_MAX_ENTRIES)}


def _config_named_and_protected():
    """(what the running server was started with, the folders that are never touched, the generated MediaMTX
    configuration files, which name their own certificate and key) from the portal's own settings."""
    import glob
    from config import Config
    base = Path(__file__).parent
    texts = sorted(glob.glob(str(Path(Config.DATA_CERTS_DIR).parent / "service_*.conf")))
    return ([Config.SSL_CERT, Config.SSL_KEY, Config.SSL_PQ_CERT, Config.SSL_PQ_KEY], [Config.CA_DIR, str(base / "certs")], texts)


def _prune_defaults(certs_dir, env_path, also_named, protect, also_text=None):
    """Fill what the caller left out (None) from the portal's settings; an explicit empty list means none."""
    if certs_dir is None:
        from config import Config
        certs_dir = Config.DATA_CERTS_DIR
    if env_path is None:
        env_path = str(Path(__file__).parent / ".env")
    if also_named is None or protect is None or also_text is None:
        named, prot, texts = _config_named_and_protected()
        also_named = named if also_named is None else also_named
        protect = prot if protect is None else protect
        also_text = texts if also_text is None else also_text
    return certs_dir, env_path, also_named, protect, also_text


def _text_names_folder(text_files, forms) -> bool:
    """True when one of the text files (a generated MediaMTX configuration, which names its certificate and key
    files) holds a path into the folder, as written or with links resolved."""
    needles = {f.rstrip(os.sep) + os.sep for f in forms}
    for tf in text_files or ():
        try:
            data = _read_capped(tf).decode("utf-8", "replace")
        except (OSError, ValueError):
            continue
        if any(n in data for n in needles):
            return True
    return False


def _scan_unused(certs_dir, env_path, also_named, protect, also_text=()) -> dict:
    """{"unused": [facts...], "way_back": [folder names kept as the way back]}. Raises CertError when .env cannot be read."""
    certs_dir = Path(certs_dir)
    env_file = Path(env_path)
    try:
        text = env_file.read_text(encoding="utf-8")
        env = _env_read(text)
    except (OSError, UnicodeError, ValueError) as e:
        raise CertError("The .env file %s could not be read (%s): nothing is listed and nothing is deleted."
                        % (env_file.name, type(e).__name__)) from None
    bases = []
    for b in (os.path.dirname(os.path.abspath(str(env_file))), os.getcwd(), str(Path(__file__).parent)):
        if b not in bases:
            bases.append(b)
    named = set()
    for v in list(env.values()) + list(also_named or ()):
        named |= _path_forms(v, bases)
    protected = set()
    for p in protect or ():
        if p:
            protected |= _path_forms(str(p), bases)

    try:
        children = [e for e in os.scandir(str(certs_dir))]
    except FileNotFoundError:
        return {"unused": [], "way_back": [], "kept_no_record": None}
    except OSError as e:
        raise CertError("The certificate folder %s could not be read (%s)." % (certs_dir.name, type(e).__name__)) from None
    folders = []
    for e in children:
        try:
            if e.name.startswith(".") or e.name == "ca" or not e.is_dir(follow_symlinks=False):
                continue            # a link, a file, a staging folder (.issue-*, .stage-*) or a CA folder: never touched
        except OSError:
            continue
        folders.append(e)
    folders.sort(key=lambda e: e.name)

    # the way back: what the most recent issue-server run replaced (a legacy folder without the record: the one before it)
    def _age(e):
        # The run time is in the name (server-YYYYmmdd-HHMMSS-xxxx, UTC); the folder's own time only breaks a tie inside one
        # second (it moves whenever a file is added to or removed from the folder, so it cannot order runs by itself).
        try:
            return (e.name[:len("server-20260101-000000")], e.stat(follow_symlinks=False).st_mtime_ns, e.name)
        except OSError:
            return (e.name[:len("server-20260101-000000")], 0, e.name)
    server_folders = sorted((e for e in folders if _SERVER_FOLDER_RE.match(e.name)), key=_age)
    keep_paths = set()
    way_back = []
    no_record = False
    if server_folders:
        newest = server_folders[-1]
        rec = _read_previous_record(Path(newest.path))
        if rec is not None:
            for v in rec:
                keep_paths |= _path_forms(v, bases)
        else:
            no_record = True        # made by 1.28.0: nothing says which pair came before it, and none is guessed
    # The pair .env names now may not be the newest folder (a later run that was never installed, or an older pair put
    # back): what its own record says it replaced is its way back too.
    current_forms = set()
    for key in ("SSL_CERT", "SSL_KEY", "SSL_PQ_CERT", "SSL_PQ_KEY"):
        if env.get(key):
            current_forms |= _path_forms(env[key], bases)
    for e in folders:
        forms = {os.path.normpath(e.path), os.path.realpath(e.path)}
        if any(_inside(n, forms) for n in current_forms):
            rec = _read_previous_record(Path(e.path))
            for v in rec or ():
                keep_paths |= _path_forms(v, bases)

    unused = []
    for e in folders:
        forms = {os.path.normpath(e.path), os.path.realpath(e.path)}
        if any(_inside(n, forms) for n in named) or _text_names_folder(also_text, forms):
            continue                                            # .env, the running server or a generated configuration uses it
        if any(_inside(n, forms) or _inside(f, {n}) for n in protected for f in forms):
            continue                                            # certs/, data/ca, or a folder holding or inside one
        if any(_inside(k, forms) for k in keep_paths):
            if e.name not in way_back:
                way_back.append(e.name)
            continue
        facts = _pair_folder_facts(Path(e.path))
        if facts is None:
            continue                                            # not a certificate pair folder: not ours
        facts.update({"name": e.name, "path": e.path})
        unused.append(facts)
    kept_no_record = None
    if no_record and unused:
        # The newest folder nothing uses stays: it may be the pair that came before the newest run, and the folders of
        # 1.28.0 hold no record of which one that was.
        newest_unused = max(unused, key=lambda f: (f["created"], f["name"]))
        unused.remove(newest_unused)
        kept_no_record = newest_unused["name"]
    return {"unused": unused, "way_back": way_back, "kept_no_record": kept_no_record}


def list_unused_pairs(certs_dir=None, env_path=None, also_named=None, protect=None, also_text=None) -> list:
    """Certificate pair folders under `certs_dir` (default Config.DATA_CERTS_DIR) that nothing uses: no value in .env
    (SSL_CERT, SSL_KEY, SSL_PQ_CERT, SSL_PQ_KEY or any other), none of `also_named` and no text file in `also_text`
    points into them, directly, through a relative path or through a link; and that are not the pair the most
    recent issue-server run replaced (the way back). Folders that are links, start with a dot, are not certificate
    pair folders, certs/, data/ca and anything holding or inside `protect` are never listed.

    `also_named` defaults to what THIS process loaded from the settings. Inside the running server that is what
    it was started with (the card passes it: a pair it still serves is kept); in the command line it is only the
    .env of today, so with a restart pending the card can count one folder fewer than the command lists.
    `also_text` defaults to the generated MediaMTX configurations (data/service_*.conf), which name their own
    certificate and key; a MediaMTX service whose configuration was set but never started has none yet.

    Returns [{"name", "path", "created", "key_types", "has_key", "files", "deletable"}], oldest name first. Raises
    CertError when .env cannot be read: with no list there is nothing to delete."""
    certs_dir, env_path, also_named, protect, also_text = _prune_defaults(certs_dir, env_path, also_named, protect, also_text)
    return _scan_unused(certs_dir, env_path, also_named, protect, also_text)["unused"]


def prune_unused_pairs(certs_dir=None, env_path=None, also_named=None, protect=None, also_text=None, only=None) -> dict:
    """Delete what list_unused_pairs lists (only the deletable folders), under the .env lock and after a fresh read of
    .env, so a pair installed a moment ago is never taken. Returns {"deleted": [names], "failed": [names]}."""
    certs_dir, env_path, also_named, protect, also_text = _prune_defaults(certs_dir, env_path, also_named, protect, also_text)
    deleted, failed = [], []
    with _env_lock(Path(os.path.realpath(env_path))):
        scan = _scan_unused(certs_dir, env_path, also_named, protect, also_text)
        for f in scan["unused"]:
            if not f["deletable"] or (only is not None and f["name"] not in only):
                continue
            try:
                if not stat.S_ISDIR(os.lstat(f["path"]).st_mode):
                    raise OSError("not a folder")
                shutil.rmtree(f["path"])
                deleted.append(f["name"])
            except OSError:
                failed.append(f["name"])
    return {"deleted": deleted, "failed": failed}


def cli_prune(certs_dir, env_path, assume_yes=False, ask=None, echo=print, also_named=None, protect=None, also_text=None) -> int:
    """The body of `server.py make-cert --prune`. Lists, then deletes only with --yes (`assume_yes`) or after the word
    delete is typed (`ask`, given at a terminal). Exit status: 0 nothing to do or done, 1 an error (an unreadable .env
    included), 2 something was listed and not deleted."""
    try:
        certs_dir, env_path, also_named, protect, also_text = _prune_defaults(certs_dir, env_path, also_named, protect, also_text)
        scan = _scan_unused(certs_dir, env_path, also_named, protect, also_text)
    except CertError as e:
        echo("make-cert --prune: %s" % e)
        return 1
    unused = scan["unused"]
    for name in scan["way_back"]:
        echo("Kept as the way back to the pair the last issue-server run replaced: %s" % name)
    if scan.get("kept_no_record"):
        echo("Kept: %s (no record of which pair came before the newest run: the folders of 1.28.0 hold none, so the newest "
             "folder nothing uses stays)" % scan["kept_no_record"])
    if not unused:
        echo("No unused certificate folders under %s." % certs_dir)
        return 0
    echo("Certificate folders under %s that .env does not use (each holds a private key: %d):" % (certs_dir, len(unused)))
    for f in unused:
        echo("  %s  created %s  %s%s%s" % (f["name"], f["created"], ", ".join(f["key_types"]),
                                           "  (private key)" if f["has_key"] else "",
                                           "" if f["deletable"] else "  (unexpected content: left alone)"))
    echo("This command reads .env and the generated MediaMTX configurations. It does not ask the running portal: if the "
         "certificate was changed since the portal was last restarted, restart it first, or the list can include the pair "
         "it is still serving.")
    todo = [f for f in unused if f["deletable"]]
    if not todo:
        echo("Nothing can be deleted by this command.")
        return 2
    if not assume_yes:
        answer = ask("Type '%s' to delete the %d folder(s) above: " % (_PRUNE_CONFIRM_WORD, len(todo))) if ask else None
        if answer is None or answer.strip().lower() != _PRUNE_CONFIRM_WORD:
            echo("Nothing was deleted. Run again with --yes (or type '%s' at a terminal) to delete them." % _PRUNE_CONFIRM_WORD)
            return 2
    try:
        res = prune_unused_pairs(certs_dir, env_path, also_named, protect, also_text, only={f["name"] for f in todo})
    except CertError as e:
        echo("make-cert --prune: %s" % e)
        return 1
    except OSError as e:
        echo("make-cert --prune: could not delete: %s" % type(e).__name__)
        return 1
    for name in res["deleted"]:
        echo("Deleted %s" % name)
    for name in res["failed"]:
        echo("Could not delete %s" % name)
    return 1 if res["failed"] else 0


def cli_make_cert(
    key_type: str,
    hostname: str,
    certs_dir: str,
    env_path: str,
    out_dir: str | None = None,
    use_ca: bool = False,
    ca_type: str = DEFAULT_KEY_TYPE,
    install: bool = False,
    validity_days: int | None = None,
    echo=print,
    replace_ca: bool = False,
    ca_dir=None,
    confirm_replace: bool = False,
    ask=None,
    stream_hostname: str = "",
) -> int:
    """The body of `server.py make-cert`. Returns the exit status.

    Writes a certificate and key into out_dir (default: a new folder under certs_dir named made-<time>; the server passes data/certs), a
    self-signed one or, with use_ca, one issued by the private CA in ca_dir (default certs_dir/ca; the server passes data/ca; created first when there is
    none, of type ca_type). Says what this server's TLS library can load. Never touches env_path or the live
    certificate unless install is True; install first runs check_installable, refuses an ML-DSA certificate
    (it cannot be the only certificate) and writes nothing when it refuses."""
    try:
        key_type = normalize_key_type(key_type)
        if use_ca:
            ca_type = normalize_key_type(ca_type)
            if ca_type not in CA_KEY_TYPES:
                echo("make-cert: a private CA cannot use %s. Choose one of: %s" % (ca_type, ", ".join(CA_KEY_TYPES)))
                return 2
        if install and key_type in ML_DSA_KEY_TYPES:
            echo("make-cert: --install refused: a post-quantum signature (ML-DSA) certificate cannot be the "
                 "server's only certificate. Make it without --install and keep the classical one as the main "
                 "certificate.")
            return 2
        if install and key_type not in PRIMARY_KEY_TYPES:
            echo("make-cert: --install refused: a %s certificate cannot be the server's main certificate "
                 "(Chromium-based browsers cannot connect to it). Use ecdsa-p256 or rsa-4096." % key_type)
            return 2
        out = Path(out_dir) if out_dir else Path(certs_dir) / ("made-" + datetime.datetime.now().strftime("%Y%m%d-%H%M%S"))
        ca_dir = Path(ca_dir) if ca_dir else Path(certs_dir) / "ca"
        if use_ca:
            state = ca_state(ca_dir)
            if state == "complete" and not replace_ca:
                echo("Using the private CA in %s" % ca_dir)
            elif state == "incomplete" and not replace_ca:
                echo("make-cert: %s" % CAExists(True))
                return 1
            else:
                if replace_ca and (Path(ca_dir) / CA_FILE_CERT).exists():
                    old = get_ca_info(ca_dir) if state == "complete" else None
                    if old is None:
                        try:
                            old = _cert_summary(x509.load_pem_x509_certificate(read_ca_file(Path(ca_dir) / CA_FILE_CERT)))
                        except Exception:
                            old = {"fingerprint_sha256": "(the certificate could not be read)"}
                    echo("Replacing the private CA in %s. Its fingerprint is %s. Every member who installed it has to "
                         "install the new one and should remove this one." % (ca_dir, old["fingerprint_sha256"]))
                    if not confirm_replace:
                        answer = ask("Type 'replace' to go on: ") if ask else None
                        if answer is None or answer.strip().lower() != "replace":
                            echo("make-cert: the CA was not replaced. Run again with --yes-replace-ca-members-must-reinstall "
                                 "(or answer the question by typing 'replace' at a terminal) to replace it.")
                            return 2
                ca_cert, _ca_key = create_ca(ca_dir, ca_type, overwrite=replace_ca)
                echo("Created the private CA (%s): %s (public), key in %s (owner only)" % (ca_type, ca_cert, ca_dir))
                if ca_type in ML_DSA_KEY_TYPES:
                    echo("Note: clients on OpenSSL 3.0-era libraries cannot verify an ML-DSA root.")
            # the same name set as the admin action issues (HOSTNAME and STREAM_HOSTNAME): see server_names
            host, extra = server_names(hostname, stream_hostname)
            cert_path, key_path = issue_leaf(
                ca_dir, host, extra, key_type, out_dir=str(out),
                validity_days=validity_days or LEAF_VALIDITY_DAYS)
            echo("What installing the root means (members read this on the /ca page before they download it): "
                 + ROOT_TRUST_WARNING)
        else:
            host, extra = server_names(hostname, stream_hostname)
            cert_path, key_path = generate_self_signed_cert(
                host, str(out), validity_days=validity_days or 365, extra_hostnames=extra, key_type=key_type)
    except FileExistsError as e:
        echo("make-cert: %s" % e)
        return 1
    except CertError as e:
        echo("make-cert: %s" % e)
        return 1
    except OSError as e:
        echo("make-cert: could not write the files: %s" % e)
        return 1

    echo("Certificate: %s" % cert_path)
    echo("Private key: %s (owner only)" % key_path)
    try:
        if get_cert_info(cert_path)["is_expired"]:
            echo("WARNING: this certificate has already expired.")
    except Exception:
        pass
    ok, reason = can_load(cert_path, key_path)
    lib = tls_library_name()
    if ok:
        echo("This server's TLS library (%s) can load it." % lib)
    else:
        echo("This server's TLS library (%s) cannot load it: %s" % (lib, reason))
    if key_type in ML_DSA_KEY_TYPES:
        echo(PQ_LIMITS)
    if not install:
        echo("Nothing was installed: the .env file and the live certificate are unchanged. "
             "Add --install to use it (ecdsa-p256 or rsa-4096 only).")
        return 0 if ok or key_type in ML_DSA_KEY_TYPES else 1
    try:
        update_env_ssl_paths(env_path, cert_path, key_path)
    except CertRefused as e:
        echo("make-cert: not installed: %s" % e.reason)
        return 1
    update_env_value(env_path, "CERT_METHOD", "custom" if use_ca else "selfsigned")
    echo("Installed: SSL_CERT and SSL_KEY in %s now point to these files. Restart the portal to use them." % env_path)
    return 0
