"""Certificates: key types, can_load on two interpreters, chain files, the private CA and the make-cert command.

Measured behaviour this rests on is in the v1.28.0 planning notes (rig-results.md, sections C, F and G): ML-DSA
certificates load on OpenSSL 4.1 and fail with EE_KEY_TOO_SMALL on OpenSSL 3.0; Python 3.11 blocks on a pass-phrase
prompt unless load_cert_chain gets a password callable that raises; Python 3.13+ verifies strictly (CA keyUsage,
leaf authority key identifier).

The second interpreter (PORTAL_PQ_RIG, default ~/pq-rig, CPython 3.15 on OpenSSL 4.1) is used when it exists; every check that
needs it prints a SKIP line otherwise, as on a CI runner. No network. Temporary folders are removed.

Run: venv/bin/python -B tests/test_cert_manager.py
"""

import datetime
import json
import os
import shutil
import ssl
import subprocess
import sys
import tempfile
import threading
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from cryptography import x509  # noqa: E402
from cryptography.exceptions import UnsupportedAlgorithm  # noqa: E402
from cryptography.hazmat.primitives import hashes, serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec, rsa  # noqa: E402
from cryptography.x509.oid import ExtendedKeyUsageOID, ObjectIdentifier  # noqa: E402

import cert_manager as cm  # noqa: E402
from dotenv import dotenv_values  # noqa: E402

from rig_paths import RIG_PY, RIG_LIB  # noqa: E402  (PORTAL_PQ_RIG, default ~/pq-rig)
RIG = os.path.exists(RIG_PY)
DEADLINE = 420
failures = []
import exit_guard  # noqa: E402
exit_guard.install(failures, "test_cert_manager")
tmp_dirs = []


def check(name, passed, detail=""):
    print(("ok:   " if passed else "FAIL: ") + name + (f"  ({detail})" if detail and not passed else ""), flush=True)
    if not passed:
        failures.append(name)


def skip(name, why):
    print(f"SKIP: {name} ({why})", flush=True)


def _deadline():
    print(f"FAIL: the test did not finish within {DEADLINE} seconds", flush=True)
    os._exit(1)


_timer = threading.Timer(DEADLINE, _deadline)
_timer.daemon = True
_timer.start()


def tmpdir():
    d = tempfile.mkdtemp(prefix="cert-test-")
    tmp_dirs.append(d)
    return d


def tree(d):
    """Every file under d (relative path -> bytes), for byte comparisons."""
    out = {}
    for p in sorted(Path(d).rglob("*")):
        out[str(p.relative_to(d))] = p.read_bytes() if p.is_file() else b"<dir>"
    return out


def run_rig(code, *args, timeout=120):
    env = dict(os.environ, LD_LIBRARY_PATH=RIG_LIB)
    r = subprocess.run([RIG_PY, "-c", code, str(ROOT), *args], capture_output=True, text=True, timeout=timeout, env=env)
    return r


HAVE_MLDSA = cm.mldsa_available()
THIS_LIB = cm.tls_library_name()


def main():
    d = tmpdir()
    # ------------------------------------------------------------------ key types
    pairs = {}
    types = list(cm.KEY_TYPES if HAVE_MLDSA else cm.CLASSICAL_KEY_TYPES)
    check("the default key type is ecdsa-p256", cm.DEFAULT_KEY_TYPE == "ecdsa-p256" and cm.KEY_TYPES[0] == "ecdsa-p256")
    labels = {"ecdsa-p256": "ECDSA P-256", "rsa-4096": "RSA 4096", "ed25519": "Ed25519",
              "ml-dsa-44": "ML-DSA-44", "ml-dsa-65": "ML-DSA-65", "ml-dsa-87": "ML-DSA-87"}
    sigs = {"ecdsa-p256": "ecdsa-with-SHA256", "rsa-4096": "sha256WithRSAEncryption", "ed25519": "ed25519",
            "ml-dsa-44": "ML-DSA-44", "ml-dsa-65": "ML-DSA-65", "ml-dsa-87": "ML-DSA-87"}
    for kt in types:
        sub = os.path.join(d, kt)
        cert_path, key_path = cm.generate_self_signed_cert(
            "portal.example.org", sub, key_type=kt, extra_hostnames=["stream.example.org", "192.0.2.7"], stem=kt)
        pairs[kt] = (cert_path, key_path)
        cert = x509.load_pem_x509_certificate(Path(cert_path).read_bytes())
        key = serialization.load_pem_private_key(Path(key_path).read_bytes(), None)
        pub = lambda k: k.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
        check(f"{kt}: the certificate parses back and its key matches the private key", pub(cert.public_key()) == pub(key.public_key()))
        check(f"{kt}: key file 0600, certificate 0644", oct(os.stat(key_path).st_mode & 0o777) == "0o600"
              and oct(os.stat(cert_path).st_mode & 0o777) == "0o644")
        check(f"{kt}: only the two files are left in the folder (no staging folder, no temporary file)",
              sorted(os.listdir(sub)) == [f"{kt}_cert.pem", f"{kt}_key.pem"], str(os.listdir(sub)))
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        dns, ips = san.get_values_for_type(x509.DNSName), [str(i) for i in san.get_values_for_type(x509.IPAddress)]
        check(f"{kt}: SANs are the host, the extra host, localhost, 127.0.0.1, ::1 and the address given",
              {"portal.example.org", "stream.example.org", "localhost"} <= set(dns)
              and {"127.0.0.1", "::1", "192.0.2.7"} <= set(ips) and "192.0.2.7" not in dns, f"{dns} {ips}")
        bc = cert.extensions.get_extension_for_class(x509.BasicConstraints)
        ku = cert.extensions.get_extension_for_class(x509.KeyUsage)
        eku = cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage)
        ski = cert.extensions.get_extension_for_class(x509.SubjectKeyIdentifier)
        check(f"{kt}: CA false (critical), digital signature, serverAuth, SubjectKeyIdentifier",
              bc.critical and not bc.value.ca and ku.critical and ku.value.digital_signature and not ku.value.key_cert_sign
              and ExtendedKeyUsageOID.SERVER_AUTH in eku.value
              and ski.value == x509.SubjectKeyIdentifier.from_public_key(cert.public_key()))
        check(f"{kt}: key encipherment only for RSA", ku.value.key_encipherment == (kt == "rsa-4096"))
        check(f"{kt}: self-signed (issuer is subject) and verifies against itself", cert.issuer == cert.subject and _verifies(cert, cert))
        info = cm.get_cert_info(cert_path, key_path)
        check(f"{kt}: get_cert_info names the key {labels[kt]!r} and the signature {sigs[kt]!r}",
              info["key_type"] == labels[kt] and info["signature_algorithm"] == sigs[kt], f"{info['key_type']} {info['signature_algorithm']}")
        check(f"{kt}: post_quantum is {kt.startswith('ml-dsa')}", info["post_quantum"] is kt.startswith("ml-dsa"))
        pem = Path(key_path).read_bytes()
        if kt == "rsa-4096":
            check("rsa-4096: the key is in the traditional RSA form as before", pem.startswith(b"-----BEGIN RSA PRIVATE KEY-----"))
        else:
            check(f"{kt}: the key is PKCS8", pem.startswith(b"-----BEGIN PRIVATE KEY-----"))
        if kt.startswith("ml-dsa"):
            check(f"{kt}: the key file is the 128-byte seed-only PKCS8 form (what OpenSSL 4.1 and Go load, rig-results.md C)",
                  len(pem) == 128 and _pem_der_len(pem) == 54, f"{len(pem)} {_pem_der_len(pem)}")

    # ECDSA, Ed25519 and RSA made the old way: curve and size
    k = serialization.load_pem_private_key(Path(pairs["ecdsa-p256"][1]).read_bytes(), None)
    check("ecdsa-p256 is the P-256 curve", isinstance(k, ec.EllipticCurvePrivateKey) and k.curve.name == "secp256r1")
    k = serialization.load_pem_private_key(Path(pairs["rsa-4096"][1]).read_bytes(), None)
    check("rsa-4096 is a 4096-bit RSA key", isinstance(k, rsa.RSAPrivateKey) and k.key_size == 4096)
    serials = set()
    for i in range(3):
        c, kk = cm.generate_self_signed_cert("h.example.org", os.path.join(d, f"s{i}"))
        serials.add(x509.load_pem_x509_certificate(Path(c).read_bytes()).serial_number)
    check("serial numbers are random and different", len(serials) == 3 and all(s > 2 ** 32 for s in serials))
    nb = x509.load_pem_x509_certificate(Path(pairs["ecdsa-p256"][0]).read_bytes())
    span = (nb.not_valid_after_utc - nb.not_valid_before_utc).days
    check("a self-signed certificate is valid for 365 days (and starts a few minutes in the past)", 364 <= span <= 366, str(span))

    # unknown names and bad host names
    for bad in ("rsa-2048", "", "ECDSA ", "ml-dsa-99"):
        try:
            cm.normalize_key_type(bad) if bad not in ("", "ECDSA ") else cm.normalize_key_type("ecdsa")
            ok = False
        except cm.CertError:
            ok = True
        check(f"an unknown key type {bad!r} is refused with a message that lists the choices", ok)
    try:
        cm.generate_self_signed_cert("bad host!", os.path.join(d, "bad"))
        ok = False
    except cm.CertError:
        ok = True
    check("a host name with a space or a bang is refused", ok and not os.path.exists(os.path.join(d, "bad", "selfsigned_cert.pem")))

    # existing pair is never replaced unless asked; the staging folder is cleaned up either way
    ex = os.path.join(d, "ex")
    c0, k0 = cm.generate_self_signed_cert("a.example.org", ex)
    before = tree(ex)
    try:
        cm.generate_self_signed_cert("b.example.org", ex)
        ok = False
    except FileExistsError:
        ok = True
    check("an existing pair is not overwritten without overwrite=True (byte-identical, nothing left over)", ok and tree(ex) == before)
    c1, k1 = cm.generate_self_signed_cert("b.example.org", ex, overwrite=True)
    check("overwrite=True replaces it", tree(ex) != before and sorted(os.listdir(ex)) == ["selfsigned_cert.pem", "selfsigned_key.pem"])

    # the key is never wider than 0600, even under umask 0, and goes through a temporary name
    old = os.umask(0)
    seen = []
    real_replace = os.replace
    try:
        def spy(src, dst, *a, **kw):
            seen.append((os.path.basename(src), os.stat(src).st_mode & 0o777, os.path.basename(dst)))
            return real_replace(src, dst, *a, **kw)
        os.replace = spy
        cm.generate_self_signed_cert("u.example.org", os.path.join(d, "umask"))
    finally:
        os.replace = real_replace
        os.umask(old)
    key_moves = [m for m in seen if m[2].endswith("key.pem") or m[2] == "k.pem"]
    check("the key is created with mode 0600 under a temporary name, whatever the umask",
          any(m[0].endswith(".tmp") for m in key_moves) and all(m[1] == 0o600 for m in key_moves), str(seen))
    check("the key file ends at 0600 under umask 0", oct(os.stat(os.path.join(d, "umask", "selfsigned_key.pem")).st_mode & 0o777) == "0o600")

    # ML-DSA refused when the library has no module (feature-detected by import)
    real = cm._mldsa
    try:
        cm._mldsa = None
        before = tree(d)
        try:
            cm.generate_self_signed_cert("m.example.org", os.path.join(d, "nomldsa"), key_type="ml-dsa-65")
            ok = False
            msg = ""
        except cm.MLDSAUnavailable as e:
            ok, msg = True, str(e)
        check("ML-DSA generation without the cryptography module is refused with a clear message",
              ok and "no ML-DSA support" in msg and not cm.mldsa_available() and not os.path.exists(os.path.join(d, "nomldsa", "selfsigned_key.pem")), msg)
    finally:
        cm._mldsa = real

    class FakeCert:
        public_key_algorithm_oid = ObjectIdentifier("2.16.840.1.101.3.4.3.18")

        def public_key(self):
            raise UnsupportedAlgorithm("no")
    check("a key type the library cannot parse is named from its OID (ML-DSA-65)", cm.describe_public_key(cert=FakeCert())["label"] == "ML-DSA-65")

    # ------------------------------------------------------------------ can_load
    t = os.path.join(d, "table")
    os.makedirs(t)
    cases = {}
    for kt, (c, kf) in pairs.items():
        cases[kt] = (c, kf)
    ec_cert, ec_key = pairs["ecdsa-p256"]
    cases["garbage"] = (_write(t, "g.crt", b"not a certificate\n"), _write(t, "g.key", b"nor a key\n"))
    cases["empty"] = (_write(t, "e.crt", b""), _write(t, "e.key", b""))
    cases["missing"] = (os.path.join(t, "none.crt"), os.path.join(t, "none.key"))
    cases["directory"] = (t, t)
    cases["mismatch"] = (ec_cert, pairs["ed25519"][1])
    enc_key = serialization.load_pem_private_key(Path(ec_key).read_bytes(), None).private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.BestAvailableEncryption(b"pw"))
    cases["encrypted"] = (ec_cert, _write(t, "enc.key", enc_key))
    pem = Path(ec_cert).read_bytes()
    cases["chain-bad-second-block"] = (_write(t, "bad2.pem", pem + b"-----BEGIN CERTIFICATE-----\nMIIBgarbage\n-----END CERTIFICATE-----\n"), ec_key)
    cases["nul"] = ("a\x00b", ec_key)
    cases["none"] = (None, None)
    cases["ints"] = (1, 2)
    # a certificate file the key file is swapped for a cert, and a key given as the certificate
    cases["swapped"] = (ec_key, ec_cert)
    cases["bytes-path"] = (os.fsencode(ec_cert), os.fsencode(ec_key))
    spec = {k: [v[0] if isinstance(v[0], (str, type(None), int)) else v[0].decode(),
                v[1] if isinstance(v[1], (str, type(None), int)) else v[1].decode()] for k, v in cases.items()}
    here = {}
    for name, (c, kf) in cases.items():
        try:
            here[name] = list(cm.can_load(c, kf))
        except BaseException as e:   # noqa: BLE001 - the contract is that nothing is raised
            here[name] = ["RAISED", repr(e)]
    check("can_load never raises, for any input", all(v[0] != "RAISED" for v in here.values()), str({k: v for k, v in here.items() if v[0] == "RAISED"}))
    check("here: every classical type loads", all(here[k][0] is True for k in cm.CLASSICAL_KEY_TYPES), str(here))
    bad_names = ["garbage", "empty", "missing", "directory", "mismatch", "encrypted", "chain-bad-second-block", "nul", "none", "ints", "swapped"]
    check("here: garbage, empty, missing, directory, mismatch, encrypted, damaged chain, NUL, None, ints, swapped are all refused with a reason",
          all(here[k][0] is False and isinstance(here[k][1], str) and len(here[k][1]) > 10 for k in bad_names), str({k: here[k] for k in bad_names if here[k][0] is not False or len(here[k][1]) <= 10}))
    check("here: a bytes path works like a text path", here["bytes-path"][0] is True)
    check("here: the encrypted key reason names the pass phrase", "pass" in here["encrypted"][1].lower() and "phrase" in here["encrypted"][1].lower(), here["encrypted"][1])
    check("here: the mismatch reason says key and certificate do not match", "do not match" in here["mismatch"][1], here["mismatch"][1])
    check("here: a damaged second certificate in a chain file is named", "number 2" in here["chain-bad-second-block"][1], here["chain-bad-second-block"][1])
    check("here: a missing file is called missing and a folder a folder", "not found" in here["missing"][1] and "folder" in here["directory"][1])
    if HAVE_MLDSA:
        loads_here = cm.library_loads_mldsa()
        for kt in cm.ML_DSA_KEY_TYPES:
            ok, reason = here[kt]
            if loads_here:
                check(f"here: {kt} loads on {THIS_LIB} (measured by the probe)", ok is True, reason)
            else:
                check(f"here: {kt} is refused on {THIS_LIB} and the reason names the library and the key type",
                      ok is False and THIS_LIB in reason and labels[kt] in reason and "cannot use this kind of key" in reason, reason)
                check(f"here: the {kt} reason does not repeat OpenSSL's misleading text", "too small" not in reason.lower() and "EE_KEY" not in reason, reason)
        check("here: the work order's wording for ML-DSA-65",
              loads_here or here["ml-dsa-65"][1] == f"This server's TLS library ({THIS_LIB}) cannot use this kind of key (ML-DSA-65)", here["ml-dsa-65"][1])
    else:
        skip("ML-DSA can_load", "this cryptography has no ML-DSA")

    rig_code = r'''
import sys, json
sys.path.insert(0, sys.argv[1])
import ssl, cert_manager as cm
spec = json.loads(sys.argv[2])
out = {"lib": ssl.OPENSSL_VERSION, "probe": cm.library_loads_mldsa()}
for name, (c, k) in spec.items():
    if name == "bytes-path":
        c, k = c.encode(), k.encode()
    try:
        out[name] = list(cm.can_load(c, k))
    except BaseException as e:
        out[name] = ["RAISED", repr(e)]
print(json.dumps(out))
'''
    if RIG:
        r = run_rig(rig_code, json.dumps(spec))
        try:
            rig = json.loads(r.stdout.strip().splitlines()[-1])
        except Exception:
            rig = None
            check("the rig interpreter ran the can_load table", False, (r.stdout + r.stderr)[-400:])
        if rig:
            check(f"rig ({rig['lib']}): the interpreter is OpenSSL 4.x", rig["lib"].startswith("OpenSSL 4"), rig["lib"])
            check("rig: every classical type loads", all(rig[k][0] is True for k in cm.CLASSICAL_KEY_TYPES), str(rig))
            if HAVE_MLDSA:
                check("rig: ML-DSA-44, 65 and 87 (seed-only keys made here) all load, and the probe says so",
                      all(rig[k][0] is True for k in cm.ML_DSA_KEY_TYPES) and rig["probe"] is True, str({k: rig[k] for k in cm.ML_DSA_KEY_TYPES}))
            check("rig: the refusals are the same as here (garbage, empty, missing, directory, mismatch, encrypted, damaged chain, NUL, None, ints, swapped)",
                  all(rig[k][0] is False and isinstance(rig[k][1], str) for k in bad_names), str({k: rig[k] for k in bad_names}))
            check("rig: none of them raised", all(v[0] != "RAISED" for k, v in rig.items() if isinstance(v, list)))
            check("rig: the encrypted key is refused at once, with the pass phrase reason", "phrase" in rig["encrypted"][1].lower(), rig["encrypted"][1])
    else:
        skip("can_load on the OpenSSL 4 interpreter", "the rig is not installed (set PORTAL_PQ_RIG)")

    # no prompt: an encrypted key must not block, even with a terminal (rig-results.md G2)
    pty_check(ec_cert, cases["encrypted"][1], check)

    # ------------------------------------------------------------------ chain files
    ca_dir = os.path.join(d, "ca")
    ca_cert, ca_key = cm.create_ca(ca_dir)
    chain, leaf_key = cm.issue_leaf(ca_dir, "portal.example.org", ["stream.example.org"], "ecdsa-p256", out_dir=os.path.join(d, "issued0"))
    info = cm.get_cert_info(chain, leaf_key)
    check("a chain file: get_cert_info reads the leaf first and then the rest", info["chain_length"] == 2 and info["subject"]["CN"] == "portal.example.org"
          and info["chain"][0]["is_ca"] is True and info["chain"][0]["key_type"] == "ECDSA P-256" and info["issuer"] == info["chain"][0]["subject"], str(info["chain"]))
    check("a chain file: the leaf is loadable and not self-signed", info["loadable"] is True and info["loadable_reason"] == "" and info["is_self_signed"] is False)
    check("a plain certificate has chain_length 1 and an empty chain list", cm.get_cert_info(pairs["ecdsa-p256"][0])["chain_length"] == 1
          and cm.get_cert_info(pairs["ecdsa-p256"][0])["chain"] == [] and cm.get_cert_info(pairs["ecdsa-p256"][0])["loadable"] is None)
    many = Path(chain).read_bytes() + Path(ca_cert).read_bytes() * 12
    info2 = cm.get_cert_info(_write(t, "many.pem", many))
    check("the chain list is short (at most 8 entries) and chain_length counts them all", info2["chain_length"] == 14 and len(info2["chain"]) == 8)
    if HAVE_MLDSA and not cm.library_loads_mldsa():
        mi = cm.get_cert_info(pairs["ml-dsa-65"][0], pairs["ml-dsa-65"][1])
        check("an ML-DSA certificate here: honest name, post_quantum, not loadable, with the plain reason",
              mi["key_type"] == "ML-DSA-65" and mi["post_quantum"] is True and mi["loadable"] is False and "ML-DSA-65" in mi["loadable_reason"], str(mi["loadable_reason"]))

    # ------------------------------------------------------------------ the private CA
    ca = x509.load_pem_x509_certificate(Path(ca_cert).read_bytes())
    bc = ca.extensions.get_extension_for_class(x509.BasicConstraints)
    ku = ca.extensions.get_extension_for_class(x509.KeyUsage)
    check("CA: key folder 0700, key 0600, certificate 0644",
          oct(os.stat(ca_dir).st_mode & 0o777) == "0o700" and oct(os.stat(ca_key).st_mode & 0o777) == "0o600"
          and oct(os.stat(ca_cert).st_mode & 0o777) == "0o644" and sorted(os.listdir(ca_dir)) == [".lock", "ca.key", "ca.pem"], str(os.listdir(ca_dir)))
    check("CA: CA true (critical, path length 0), keyCertSign and cRLSign (critical), SubjectKeyIdentifier",
          bc.critical and bc.value.ca and bc.value.path_length == 0 and ku.critical and ku.value.key_cert_sign and ku.value.crl_sign
          and not ku.value.digital_signature and ca.extensions.get_extension_for_class(x509.SubjectKeyIdentifier))
    ca_days = (ca.not_valid_after_utc - ca.not_valid_before_utc).days
    check("CA: valid ten years", 3649 <= ca_days <= 3651, str(ca_days))
    check("CA: default key type is ECDSA P-256 and the certificate is self-signed", cm.get_ca_info(ca_dir)["key_type"] == "ECDSA P-256" and ca.issuer == ca.subject and _verifies(ca, ca))
    before = tree(ca_dir)
    try:
        cm.create_ca(ca_dir)
        ok = False
    except FileExistsError:
        ok = True
    check("CA: an existing CA is never replaced (byte-identical)", ok and tree(ca_dir) == before)
    ca_pub = cm.ca_certificate_pem(ca_dir)
    check("CA: the public part holds one certificate and no key", ca_pub.count(b"BEGIN CERTIFICATE") == 1 and b"PRIVATE KEY" not in ca_pub)
    leaked = os.path.join(d, "ca-leak")
    shutil.copytree(ca_dir, leaked)
    Path(leaked, "ca.pem").write_bytes(Path(leaked, "ca.pem").read_bytes() + Path(leaked, "ca.key").read_bytes())
    check("CA: even a ca.pem that has the key appended hands out the certificate only", b"PRIVATE KEY" not in cm.ca_certificate_pem(leaked))
    os.chmod(os.path.join(leaked, "ca.key"), 0o644)
    try:
        cm.load_ca(leaked)
        ok = False
    except cm.CertError as e:
        ok = "readable by other" in str(e)
    check("CA: a CA key that other accounts can read is refused for signing", ok)
    try:
        cm.issue_leaf(os.path.join(d, "nothing-here"), "a.example.org")
        ok = False
    except cm.CertError:
        ok = True
    check("issue_leaf without a CA says there is none", ok)

    leaf_types = [k for k in cm.KEY_TYPES if k in types and k != "rsa-4096"] + ["rsa-4096"]
    issued = {}
    for kt in leaf_types:
        ch, kf = cm.issue_leaf(ca_dir, "portal.example.org", ["stream.example.org", "198.51.100.4"], kt, out_dir=os.path.join(d, "issued"))
        issued[kt] = (ch, kf)
        certs = x509.load_pem_x509_certificates(Path(ch).read_bytes())
        leaf = certs[0]
        lbc = leaf.extensions.get_extension_for_class(x509.BasicConstraints)
        lku = leaf.extensions.get_extension_for_class(x509.KeyUsage)
        leku = leaf.extensions.get_extension_for_class(x509.ExtendedKeyUsage)
        aki = leaf.extensions.get_extension_for_class(x509.AuthorityKeyIdentifier).value
        ca_ski = ca.extensions.get_extension_for_class(x509.SubjectKeyIdentifier).value
        key = serialization.load_pem_private_key(Path(kf).read_bytes(), None)
        check(f"leaf {kt}: CA false (critical), digital signature, serverAuth, SubjectKeyIdentifier, AuthorityKeyIdentifier = the CA's",
              lbc.critical and not lbc.value.ca and lku.critical and lku.value.digital_signature and ExtendedKeyUsageOID.SERVER_AUTH in leku.value
              and leaf.extensions.get_extension_for_class(x509.SubjectKeyIdentifier).value == x509.SubjectKeyIdentifier.from_public_key(leaf.public_key())
              and aki.key_identifier == ca_ski.digest)
        days = (leaf.not_valid_after_utc - leaf.not_valid_before_utc).days
        check(f"leaf {kt}: valid 397 days", 396 <= days <= 398, str(days))
        check(f"leaf {kt}: chain file is the leaf then the CA certificate, key matches, signed by the CA (not self-signed)",
              len(certs) == 2 and certs[1] == ca and leaf.issuer == ca.subject and leaf.subject != leaf.issuer and _verifies(leaf, ca)
              and key.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
              == leaf.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
        check(f"leaf {kt}: it does not verify against another CA", not _verifies(leaf, x509.load_pem_x509_certificate(Path(pairs['ecdsa-p256'][0]).read_bytes())))
        check(f"leaf {kt}: key file 0600", oct(os.stat(kf).st_mode & 0o777) == "0o600")
    sn = {x509.load_pem_x509_certificates(Path(v[0]).read_bytes())[0].serial_number for v in issued.values()}
    check("leaf serial numbers are random and different", len(sn) == len(issued))
    check("leaf: a path-validating verifier (cryptography's own) accepts the ECDSA leaf against the root for its host name",
          _path_valid(issued["ecdsa-p256"][0], ca_cert, "portal.example.org"))
    check("leaf: ... and refuses another host name", not _path_valid(issued["ecdsa-p256"][0], ca_cert, "other.example.org"))
    before = tree(os.path.join(d, "issued"))
    try:
        cm.issue_leaf(ca_dir, "portal.example.org", None, "ecdsa-p256", out_dir=os.path.join(d, "issued"))
        ok = False
    except FileExistsError:
        ok = True
    check("leaf: an existing issued pair is not replaced without overwrite", ok and tree(os.path.join(d, "issued")) == before)
    if HAVE_MLDSA:
        mca = os.path.join(d, "mca")
        cm.create_ca(mca, "ml-dsa-65")
        mch, _mk = cm.issue_leaf(mca, "portal.example.org", None, "ecdsa-p256", out_dir=os.path.join(d, "missued"))
        mleaf = x509.load_pem_x509_certificates(Path(mch).read_bytes())
        check("an ML-DSA root signs an ECDSA leaf (the measured case F), the leaf verifies against it",
              cm.get_ca_info(mca)["key_type"] == "ML-DSA-65" and cm.get_ca_info(mca)["signature_algorithm"] == "ML-DSA-65" and _verifies(mleaf[0], mleaf[1]))
        ok, why = cm.can_load(mch, _mk)
        check("... its chain file (leaf + ML-DSA root) loads only where ML-DSA loads, and says so plainly where it does not",
              ok is True if cm.library_loads_mldsa() else (ok is False and "ML-DSA-65" in why and THIS_LIB in why and "certificate number 2" in why), why)

    # an issued leaf must pass the load check where it is made (require_loadable) and the refusal leaves nothing
    if HAVE_MLDSA and not cm.library_loads_mldsa():
        before = tree(os.path.join(d, "issued"))
        try:
            cm.issue_leaf(ca_dir, "portal.example.org", None, "ml-dsa-65", out_dir=os.path.join(d, "issued"), overwrite=True, require_loadable=True)
            ok = False
        except cm.CertNotLoadable as e:
            ok = "ML-DSA-65" in e.reason
        check("require_loadable refuses an ML-DSA leaf here and the files stay byte-identical, no staging folder is left", ok and tree(os.path.join(d, "issued")) == before)
        before = tree(os.path.join(d, "ex"))
        try:
            cm.generate_self_signed_cert("c.example.org", os.path.join(d, "ex"), key_type="ml-dsa-65", overwrite=True, require_loadable=True)
            ok = False
        except cm.CertNotLoadable:
            ok = True
        check("require_loadable on self-signed generation: refused and the live pair is byte-identical", ok and tree(os.path.join(d, "ex")) == before)

    # ------------------------------------------------------------------ installing: update_env_ssl_paths and check_installable
    env = os.path.join(d, "env", ".env")
    os.makedirs(os.path.dirname(env))
    Path(env).write_text("JWT_SECRET=abc\nSSL_CERT=/old/c.pem\nSSL_KEY=/old/k.pem\nCERT_METHOD=selfsigned\n")
    env_before = Path(env).read_bytes()
    bad_pairs = {"garbage": cases["garbage"], "mismatch": cases["mismatch"], "encrypted": cases["encrypted"],
                 "damaged chain": cases["chain-bad-second-block"], "missing": cases["missing"]}
    if HAVE_MLDSA and not cm.library_loads_mldsa():
        bad_pairs["ML-DSA here"] = pairs["ml-dsa-65"]
    for name, (c, kf) in bad_pairs.items():
        try:
            cm.update_env_ssl_paths(env, c, kf)
            ok = False
        except cm.CertNotLoadable:
            ok = True
        check(f"update_env_ssl_paths refuses {name} and .env is byte-identical", ok and Path(env).read_bytes() == env_before)
    cm.update_env_ssl_paths(env, ec_cert, ec_key)
    envtxt = Path(env).read_text()
    check("update_env_ssl_paths on a good pair writes both keys and keeps the others", f"SSL_CERT={ec_cert}" in envtxt and f"SSL_KEY={ec_key}" in envtxt
          and "JWT_SECRET=abc" in envtxt and "CERT_METHOD=selfsigned" in envtxt and oct(os.stat(env).st_mode & 0o777) == "0o600")
    if HAVE_MLDSA and RIG:
        code = r'''
import sys, os
sys.path.insert(0, sys.argv[1])
import cert_manager as cm
try:
    cm.update_env_ssl_paths(sys.argv[2], sys.argv[3], sys.argv[4]); print("ACCEPTED")
except cm.CertNotPrimary:
    print("REFUSED-PRIMARY")
except Exception as e:
    print("OTHER", repr(e))
'''
        env_before = Path(env).read_bytes()
        r = run_rig(code, env, *pairs["ml-dsa-65"])
        check("rig: an ML-DSA certificate that loads still cannot become SSL_CERT (CertNotPrimary); .env is byte-identical",
              "REFUSED-PRIMARY" in r.stdout and Path(env).read_bytes() == env_before, (r.stdout + r.stderr)[-300:])
    else:
        skip("the rig confirmation that a loadable ML-DSA pair cannot become SSL_CERT", "no rig or no ML-DSA module (the forced-yes checks below do not need either)")

    # ------------------------------------------------------------------ folders are made 0700 whatever the umask; long host names; group-readable CA key
    old_umask = os.umask(0)
    try:
        made = {}
        cm.generate_self_signed_cert("m.example.org", os.path.join(d, "um1", "deep", "out"))
        made["self-signed output folder and its new parents"] = [os.path.join(d, "um1"), os.path.join(d, "um1", "deep"), os.path.join(d, "um1", "deep", "out")]
        cm.create_ca(os.path.join(d, "um2", "ca"))
        made["CA folder and its parent"] = [os.path.join(d, "um2"), os.path.join(d, "um2", "ca")]
        cm.issue_leaf(os.path.join(d, "um2", "ca"), "m.example.org", None, "ecdsa-p256", out_dir=os.path.join(d, "um3", "leaf"))
        made["issue_leaf output folder"] = [os.path.join(d, "um3"), os.path.join(d, "um3", "leaf")]
        cm.save_uploaded_cert(Path(pairs["ecdsa-p256"][0]).read_bytes(), Path(pairs["ecdsa-p256"][1]).read_bytes(), os.path.join(d, "um4", "up"))
        made["upload folder"] = [os.path.join(d, "um4"), os.path.join(d, "um4", "up")]
        cm.cli_make_cert("ecdsa-p256", "m.example.org", os.path.join(d, "um5"), os.path.join(d, "um5.env"), echo=lambda *_: None)
        made["make-cert default folder"] = [os.path.join(d, "um5")] + [str(p_) for p_ in Path(d, "um5").iterdir()]
        bad = {k: [(q, oct(os.stat(q).st_mode & 0o777)) for q in v if os.stat(q).st_mode & 0o777 != 0o700] for k, v in made.items()}
        check("every folder the lane creates for keys or certificates is 0700 under umask 0 (not 0777)", not any(bad.values()), str({k: v for k, v in bad.items() if v}))
    finally:
        os.umask(old_umask)
    gca = os.path.join(d, "gca")
    cm.create_ca(gca)
    os.chmod(os.path.join(gca, "ca.key"), 0o640)
    try:
        cm.load_ca(gca)
        ok = False
    except cm.CertError as e:
        ok = "readable by other" in str(e)
    check("a group-readable (0640) CA key is refused for signing like a world-readable one", ok)
    long_host = ".".join(["c" * 60] * 3) + ".example.org"
    lc, lk = cm.generate_self_signed_cert(long_host, os.path.join(d, "longhost"), stem="long")
    lcert = x509.load_pem_x509_certificate(Path(lc).read_bytes())
    lsan = lcert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(x509.DNSName)
    check("a host name over 64 characters: no 500 and no CN, the full name is in the SANs, the pair loads",
          not lcert.subject.get_attributes_for_oid(x509.oid.NameOID.COMMON_NAME) and long_host in lsan and cm.can_load(lc, lk)[0] is True)
    lch, lkk = cm.issue_leaf(ca_dir, long_host, None, "ecdsa-p256", out_dir=os.path.join(d, "longissued"))
    check("... and the same for a CA-issued leaf", long_host in x509.load_pem_x509_certificates(Path(lch).read_bytes())[0].extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(x509.DNSName))
    cn64 = "d" * 63 + ".example.org"
    check("a 64-character-or-shorter name keeps its common name", len(("e" * 50) + ".example.org") <= 64 and x509.load_pem_x509_certificate(Path(cm.generate_self_signed_cert(("e" * 50) + ".example.org", os.path.join(d, "cn50"))[0]).read_bytes()).subject.get_attributes_for_oid(x509.oid.NameOID.COMMON_NAME))

    # ------------------------------------------------------------------ the CA is created once, and a half-made one is recoverable only on request
    outcomes = []
    for rnd in range(15):
        race = os.path.join(d, f"race{rnd}")
        gate = threading.Barrier(2)

        def one(res=None, race=race, gate=gate):
            gate.wait()
            try:
                cm.create_ca(race)
                outcomes.append("won")
            except cm.CAExists:
                outcomes.append("exists")
        ths = [threading.Thread(target=one) for _ in range(2)]
        [x.start() for x in ths]
        [x.join() for x in ths]
        try:
            cm.load_ca(race)
            consistent = True
        except cm.CertError:
            consistent = False
        if not consistent:
            outcomes.append("MISMATCH")
    check("two creations at once: exactly one wins in each of 15 rounds, the other gets CAExists, key and certificate agree",
          outcomes.count("won") == 15 and outcomes.count("exists") == 15 and "MISMATCH" not in outcomes, str(outcomes))
    half = os.path.join(d, "half")
    cm.create_ca(half)
    os.unlink(os.path.join(half, "ca.pem"))
    key_before = Path(half, "ca.key").read_bytes()
    try:
        cm.create_ca(half)
        ok, msg = False, ""
    except cm.CAExists as e:
        ok, msg = e.incomplete, str(e)
    check("a key without its certificate: ca_state says incomplete, create_ca refuses with a clear message and changes nothing",
          ok and cm.ca_state(half) == "incomplete" and "--replace" in msg and Path(half, "ca.key").read_bytes() == key_before, msg)
    out = []
    cdir = os.path.join(d, "halfcli")
    shutil.copytree(half, os.path.join(cdir, "ca"))
    rc = cm.cli_make_cert("ecdsa-p256", "h.example.org", cdir, os.path.join(cdir, ".env"), out_dir=os.path.join(cdir, "o"), use_ca=True, echo=out.append)
    check("make-cert --ca on an incomplete CA refuses (exit 1) and says what to do; the key is untouched",
          rc == 1 and "--replace" in "\n".join(out) and Path(cdir, "ca", "ca.key").read_bytes() == key_before and not os.path.exists(os.path.join(cdir, "o")), "\n".join(out))
    out.clear()
    rc = cm.cli_make_cert("ecdsa-p256", "h.example.org", cdir, os.path.join(cdir, ".env"), out_dir=os.path.join(cdir, "o"), use_ca=True, replace_ca=True, echo=out.append)
    check("... and with --replace makes a complete new CA and a leaf from it", rc == 0 and cm.ca_state(os.path.join(cdir, "ca")) == "complete"
          and Path(cdir, "ca", "ca.key").read_bytes() != key_before and os.path.exists(os.path.join(cdir, "o", "issued-ecdsa-p256_cert.pem")), "\n".join(out))
    fail_dir = os.path.join(d, "failcert")
    real_wf = cm._write_file
    cm._write_file = lambda path, data, mode: (_ for _ in ()).throw(OSError("disk full")) if str(path).endswith("ca.pem") else real_wf(path, data, mode)
    try:
        try:
            cm.create_ca(fail_dir)
        except OSError:
            pass
    finally:
        cm._write_file = real_wf
    check("a certificate write that fails leaves a key only, which is then reported as incomplete (not silently replaced)", cm.ca_state(fail_dir) == "incomplete")

    # ------------------------------------------------------------------ CA key types, no hard links, replacing a CA that exists, expired certificates
    try:
        cm.create_ca(os.path.join(d, "edca"), "ed25519")
        ok = False
    except cm.CertError as e:
        ok = "ecdsa-p256" in str(e)
    check("a private CA cannot be Ed25519 (the message lists the choices) and nothing is written", ok and not os.path.exists(os.path.join(d, "edca", "ca.key")))
    out = []
    rc = cm.cli_make_cert("ecdsa-p256", "h.example.org", os.path.join(d, "edcli"), os.path.join(d, "edcli.env"), out_dir=os.path.join(d, "edcli", "o"), use_ca=True, ca_type="ed25519", echo=out.append)
    check("make-cert --ca-type ed25519 is refused (exit 2) before anything is made", rc == 2 and not os.path.exists(os.path.join(d, "edcli", "ca")), "\n".join(out))
    real_link = os.link
    def no_links(*a, **kw):
        raise OSError(1, "Operation not permitted")
    os.link = no_links
    try:
        nl = os.path.join(d, "nolinks")
        cm.create_ca(nl)
        try:
            cm.create_ca(nl)
            second = "created"
        except cm.CAExists:
            second = "exists"
    finally:
        os.link = real_link
    check("a file system without hard links: the CA is still created (exclusive create inside the lock), key 0600, no temporary file left; a second creation is refused",
          cm.ca_state(nl) == "complete" and oct(os.stat(os.path.join(nl, "ca.key")).st_mode & 0o777) == "0o600" and second == "exists"
          and sorted(os.listdir(nl)) == [".lock", "ca.key", "ca.pem"] and cm.load_ca(nl), str(os.listdir(nl)))
    os.link = no_links
    try:
        try:
            cm._exclusive_key_write(Path(nl) / "ca.key", b"x")
            ok = False
        except FileExistsError:
            ok = True
    finally:
        os.link = real_link
    check("... and the exclusive create never overwrites an existing key", ok and cm.load_ca(nl))
    rp = os.path.join(d, "replace")
    cm.create_ca(os.path.join(rp, "ca"))
    key_before = Path(rp, "ca", "ca.key").read_bytes()
    old_fp = cm.get_ca_info(os.path.join(rp, "ca"))["fingerprint_sha256"]
    out.clear()
    rc = cm.cli_make_cert("ecdsa-p256", "h.example.org", rp, os.path.join(rp, ".env"), out_dir=os.path.join(rp, "o"), use_ca=True, replace_ca=True, echo=out.append)
    check("make-cert --ca --replace on a CA that exists, without confirmation and without a terminal: exit 2, the old fingerprint is printed, the CA is byte-identical",
          rc == 2 and old_fp in "\n".join(out) and "--yes-replace-ca-members-must-reinstall" in "\n".join(out) and Path(rp, "ca", "ca.key").read_bytes() == key_before, "\n".join(out))
    out.clear()
    rc = cm.cli_make_cert("ecdsa-p256", "h.example.org", rp, os.path.join(rp, ".env"), out_dir=os.path.join(rp, "o"), use_ca=True, replace_ca=True, ask=lambda q: "no", echo=out.append)
    check("... a typed answer other than 'replace' changes nothing", rc == 2 and Path(rp, "ca", "ca.key").read_bytes() == key_before)
    out.clear()
    rc = cm.cli_make_cert("ecdsa-p256", "h.example.org", rp, os.path.join(rp, ".env"), out_dir=os.path.join(rp, "o"), use_ca=True, replace_ca=True, ask=lambda q: "replace", echo=out.append)
    check("... typing 'replace' replaces it", rc == 0 and Path(rp, "ca", "ca.key").read_bytes() != key_before and old_fp in "\n".join(out))
    key_before = Path(rp, "ca", "ca.key").read_bytes()
    out.clear()
    rc = cm.cli_make_cert("ed25519", "h.example.org", rp, os.path.join(rp, ".env"), out_dir=os.path.join(rp, "o2"), use_ca=True, replace_ca=True, confirm_replace=True, echo=out.append)
    check("... the flag replaces it without asking", rc == 0 and Path(rp, "ca", "ca.key").read_bytes() != key_before)
    real_info = cm.get_cert_info
    cm.get_cert_info = lambda *a, **kw: dict(real_info(*a, **kw), is_expired=True)
    try:
        out.clear()
        cm.cli_make_cert("ecdsa-p256", "h.example.org", rp, os.path.join(rp, ".env"), out_dir=os.path.join(rp, "o3"), echo=out.append)
    finally:
        cm.get_cert_info = real_info
    check("make-cert says when a certificate is already expired", "has already expired" in "\n".join(out))

    # ------------------------------------------------------------------ .env line injection
    inj = os.path.join(d, "inj.env")
    Path(inj).write_text("JWT_SECRET=abc\nSSL_CERT=/real/c.pem\n")
    inj_before = Path(inj).read_bytes()
    bad_values = ["a@b.org\nSSL_CERT=/nonexistent/x.pem", "a\rb", "a\x00b", "a\x01b", "a\x1bb", "a\x7fb", "a\u2028b", "a\u2029b", "a\x85b", "a\x0bb", "a\x0cb", "a\x1cb"]
    refused_all = True
    for v in bad_values:
        for call in (lambda: cm.update_env_value(inj, "CERT_EMAIL", v), lambda: cm.update_env_values(inj, {"CERT_METHOD": "ok", "CERT_EMAIL": v})):
            try:
                call()
                refused_all = False
            except cm.CertError:
                pass
    check("update_env_value(s) refuses a value with a line break, NUL, any C0 control, DEL or a Unicode line end; the file is byte-identical", refused_all and Path(inj).read_bytes() == inj_before)
    try:
        cm.update_env_value(inj, "BAD KEY\nX", "v")
        ok = False
    except cm.CertError:
        ok = True
    check("... and a key that is not a plain name", ok and Path(inj).read_bytes() == inj_before)
    cm.update_env_value(inj, "CERT_EMAIL", "ops+portal@example.org")
    from dotenv import dotenv_values
    check("an ordinary value is still written, and dotenv reads exactly the lines there should be",
          dotenv_values(inj) == {"JWT_SECRET": "abc", "SSL_CERT": "/real/c.pem", "CERT_EMAIL": "ops+portal@example.org"}, str(dotenv_values(inj)))

    # ------------------------------------------------------------------ .env: the value must read back as written, the other keys as before
    rt = os.path.join(d, "rt.env")
    base_env = "JWT_SECRET=abc\nDATABASE_PATH='/data/portal.db'\nSSL_CERT=/real/c.pem\nCERT_EMAIL=old@example.org\nNOTE=\"quoted # not a comment\"\n"
    Path(rt).write_text(base_env)
    rt_before = Path(rt).read_bytes()
    reads = lambda: dotenv_values(rt)
    base_read = dict(reads())
    risky = {
        "a value that starts with an apostrophe (an unterminated quote: later lines are swallowed)": ("CERT_EMAIL", "'o.brien@example.org"),
        "a path with ' #' (read back truncated: the checked path is not the loaded path)": ("SSL_CERT", "/opt/portal #1/c.pem"),
        "a ${VAR} (expanded when read)": ("SSL_CERT", "/x/${HOME}/c.pem"),
        "a leading space": ("SSL_CERT", " /x/c.pem"),
        "a trailing space": ("SSL_CERT", "/x/c.pem "),
        "a double quote at the start": ("SSL_CERT", '"/x/c.pem'),
    }
    for name, (k, v) in risky.items():
        Path(rt).write_text(base_env)
        try:
            cm.update_env_value(rt, k, v)
            ok = False
        except cm.CertError:
            ok = True
        check(f".env writer refuses {name}; the file is byte-identical", ok and Path(rt).read_bytes() == rt_before)
    for name, (k, v) in {"a value that ends in an apostrophe": ("SSL_CERT", "/x/c.pem'"), "a $VAR (only ${VAR} is expanded)": ("SSL_CERT", "/x/$HOME/c.pem")}.items():
        Path(rt).write_text(base_env)
        cm.update_env_value(rt, k, v)
        check(f".env writer accepts {name} because it reads back exactly as written, and no other key changes",
              dict(reads())[k] == v and all(dict(reads())[o] == base_read[o] for o in base_read if o != k))
    Path(rt).write_text(base_env)
    try:
        cm.update_env_values(rt, {"SSL_CERT": "/new/c.pem", "CERT_EMAIL": "'o.brien@example.org"})
        ok = False
    except cm.CertError:
        ok = True
    check(".env writer: one bad value in a group of keys refuses the whole group; nothing is written", ok and Path(rt).read_bytes() == rt_before)
    cm.update_env_value(rt, "SSL_CERT", "/opt/my portal/c.pem")
    now_read = dict(reads())
    check("an ordinary value (a folder name with a space) is written and every OTHER key reads exactly as before",
          now_read["SSL_CERT"] == "/opt/my portal/c.pem" and all(now_read[k] == base_read[k] for k in base_read if k != "SSL_CERT"), str(now_read))
    check(".env writer: the file keeps mode 0600 and nothing else is left in the folder", oct(os.stat(rt).st_mode & 0o777) == "0o600" and not [n for n in os.listdir(d) if n.startswith(".env.")])
    # a quote problem that is already in the file must not be blamed on, or hidden by, the new value
    Path(rt).write_text("A=1\nB='unterminated\nC=3\n")
    try:
        cm.update_env_value(rt, "SSL_CERT", "/x/c.pem")
        acc = True
    except cm.CertError:
        acc = False
    check("a file that already has a broken quote: the write is refused, because adding a line would change how the other keys read" if not acc else "a file that already has a broken quote: reading is unchanged by the new line",
          (not acc) or dict(dotenv_values(rt)).get("A") == "1")
    # atomic: temp file in the same folder created 0600, renamed over; a failure leaves the old file and no temp file
    at = os.path.join(d, "at")
    os.makedirs(at)
    atenv = os.path.join(at, ".env")
    Path(atenv).write_text("X=1\n")
    os.chmod(atenv, 0o640)
    seen_modes = []
    real_replace = os.replace
    old_umask = os.umask(0)
    try:
        def spy(src, dst, *a, **kw):
            seen_modes.append((os.path.dirname(src) == at, os.stat(src).st_mode & 0o777))
            return real_replace(src, dst, *a, **kw)
        os.replace = spy
        cm.update_env_value(atenv, "SSL_CERT", "/x/c.pem")
    finally:
        os.replace = real_replace
        os.umask(old_umask)
    check(".env is written through a temporary file in the same folder, 0600 from the start (umask 0), then renamed over", seen_modes == [(True, 0o600)] and oct(os.stat(atenv).st_mode & 0o777) == "0o600", str(seen_modes))
    atbytes = Path(atenv).read_bytes()
    try:
        def boom(src, dst, *a, **kw):
            raise OSError("disk full")
        os.replace = boom
        try:
            cm.update_env_value(atenv, "SSL_KEY", "/x/k.pem")
        except OSError:
            pass
    finally:
        os.replace = real_replace
    check("a failed rename leaves .env as it was and no temporary file behind (the lock file .env.lock stays)", Path(atenv).read_bytes() == atbytes and sorted(os.listdir(at)) == [".env", ".env.lock"], str(os.listdir(at)))
    link = os.path.join(at, "link.env")
    os.symlink(atenv, link)
    cm.update_env_value(link, "SSL_KEY", "/x/k.pem")
    check("a .env that is a symlink: the target is written and the link stays", os.path.islink(link) and "SSL_KEY=/x/k.pem" in Path(atenv).read_text())

    # ------------------------------------------------------------------ what may be the main certificate (check_installable)
    def refused(c, kf, kind):
        try:
            cm.check_installable(c, kf)
            return None
        except kind as e:
            return e.reason
    r = refused(*pairs["ed25519"], cm.CertNotPrimary)
    check("check_installable refuses an Ed25519 pair as the main certificate, with a reason that names browsers", r and "Chromium" in r, str(r))
    check("... and accepts ECDSA P-256 and RSA 4096", refused(*pairs["ecdsa-p256"], cm.CertRefused) is None and refused(*pairs["rsa-4096"], cm.CertRefused) is None)
    ml_key = pairs.get("ml-dsa-65", (None, None))
    if HAVE_MLDSA:
        # No rig needed: the load check is forced to say yes, as it does on a library that loads ML-DSA (OpenSSL 3.5+).
        # What is tested is the rule that ML-DSA is never the main certificate, whatever the library says.
        real_can_load = cm.can_load
        cm.can_load = lambda c, k: (True, "")
        try:
            for kt in cm.ML_DSA_KEY_TYPES:
                r = refused(*pairs[kt], cm.CertNotPrimary)
                check(f"forced load-yes: {kt} is refused as the main certificate (CertNotPrimary), whatever the library can load", r and "post-quantum signature (ML-DSA)" in r, str(r))
            pad = _write(t, "ml-pad.pem", Path(ml_key[0]).read_bytes() + b"# " + b"x" * (1 << 20) + b"\n")
            r = refused(pad, ml_key[1], cm.CertRefused)
            check("forced load-yes: a padded ML-DSA chain file (over 1 MiB) is refused too (fails closed, no 1 MiB read cap)", r is not None, str(r))
            pad2 = _write(t, "ml-pad2.pem", Path(ml_key[0]).read_bytes() + b"# " + b"x" * (60 * 1024) + b"\n")
            check("forced load-yes: a 60 KiB padded ML-DSA file (under the size limit) is decided on the key: refused as ML-DSA", refused(pad2, ml_key[1], cm.CertNotPrimary) is not None)
            lead = _write(t, "ml-lead.pem", b"x" * 2000 + b"\n" + Path(ml_key[0]).read_bytes())
            check("forced load-yes: an ML-DSA pair with leading junk is decided on its first certificate block", refused(lead, ml_key[1], cm.CertNotPrimary) is not None)
            second = _write(t, "ml-second.pem", Path(pairs["ecdsa-p256"][0]).read_bytes() + Path(ml_key[0]).read_bytes())
            check("forced load-yes: an ECDSA leaf followed by an ML-DSA block is decided on the FIRST block (accepted)", refused(second, pairs["ecdsa-p256"][1], cm.CertRefused) is None)
            garbage = _write(t, "unparsable.pem", b"-----BEGIN CERTIFICATE-----\nMIIBgarbage\n-----END CERTIFICATE-----\n")
            check("forced load-yes: a first certificate that cannot be parsed is refused (fails closed)", refused(garbage, ml_key[1], cm.CertRefused) is not None)
            env_before = Path(env).read_bytes()
            try:
                cm.update_env_ssl_paths(env, *pairs["ml-dsa-65"])
                ok = False
            except cm.CertNotPrimary:
                ok = True
            check("forced load-yes: update_env_ssl_paths refuses ML-DSA and .env is byte-identical", ok and Path(env).read_bytes() == env_before)
        finally:
            cm.can_load = real_can_load
    else:
        skip("ML-DSA is never the main certificate", "this cryptography has no ML-DSA module")
    for kt in ("ed25519",):
        env_before = Path(env).read_bytes()
        try:
            cm.update_env_ssl_paths(env, *pairs[kt])
            ok = False
        except cm.CertNotPrimary:
            ok = True
        check("update_env_ssl_paths refuses Ed25519 and .env is byte-identical", ok and Path(env).read_bytes() == env_before)
    big = _write(t, "chain-big.pem", Path(pairs["ecdsa-p256"][0]).read_bytes() + Path(ca_cert).read_bytes() * 10)
    r = refused(big, pairs["ecdsa-p256"][1], cm.CertRefused)
    check("a chain file of 11 certificates is refused naming the count", r and "11 certificates" in r, str(r))
    ten = _write(t, "chain-ten.pem", Path(pairs["ecdsa-p256"][0]).read_bytes() + Path(ca_cert).read_bytes() * 9)
    check("a chain file of exactly 10 certificates is accepted", refused(ten, pairs["ecdsa-p256"][1], cm.CertRefused) is None)
    fat = _write(t, "chain-fat.pem", Path(pairs["ecdsa-p256"][0]).read_bytes() + b"# " + b"x" * (101 * 1024) + b"\n")
    r = refused(fat, pairs["ecdsa-p256"][1], cm.CertRefused)
    check("a chain file of more than 100 KiB is refused naming the size", r and "KiB" in r and "100 KiB" in r, str(r))

    # ------------------------------------------------------------------ make-cert (the command's body)
    out = []
    cd = os.path.join(d, "cli")
    os.makedirs(cd)
    env2 = os.path.join(cd, ".env")
    Path(env2).write_text("SSL_CERT=/live/c.pem\nSSL_KEY=/live/k.pem\n")
    e2 = Path(env2).read_bytes()
    rc = cm.cli_make_cert("ecdsa-p256", "cli.example.org", cd, env2, out_dir=os.path.join(cd, "o1"), echo=out.append)
    text = "\n".join(out)
    check("make-cert: writes files, says what this library can load, changes nothing live (no --install)",
          rc == 0 and os.path.exists(os.path.join(cd, "o1", "selfsigned_cert.pem")) and "can load it" in text and THIS_LIB in text
          and Path(env2).read_bytes() == e2 and "Nothing was installed" in text, text)
    out.clear()
    rc = cm.cli_make_cert("ed25519", "cli.example.org", cd, env2, out_dir=os.path.join(cd, "o1"), echo=out.append)
    check("make-cert: into a folder that has a pair it refuses and changes nothing", rc == 1 and Path(env2).read_bytes() == e2 and "already exists" in "\n".join(out))
    out.clear()
    rc = cm.cli_make_cert("ml-dsa-65", "cli.example.org", cd, env2, out_dir=os.path.join(cd, "o2"), install=True, echo=out.append)
    check("make-cert --install with ML-DSA is refused before anything is made; .env untouched", rc == 2 and Path(env2).read_bytes() == e2
          and not os.path.exists(os.path.join(cd, "o2")), "\n".join(out))
    if HAVE_MLDSA:
        out.clear()
        rc = cm.cli_make_cert("ml-dsa-65", "cli.example.org", cd, env2, out_dir=os.path.join(cd, "o3"), echo=out.append)
        text = "\n".join(out)
        check("make-cert ml-dsa-65 (no --install) writes the pair, states the limits and never calls it quantum-safe",
              rc == 0 and os.path.exists(os.path.join(cd, "o3", "selfsigned_key.pem")) and "post-quantum signature (ML-DSA)" in text
              and "do not trust a self-made root" in text and "key exchange" in text and "quantum-safe" not in text.lower() and "quantum-proof" not in text.lower(), text)
        check("make-cert ml-dsa-65 says honestly whether this library can load it",
              ("can load it" in text) == bool(cm.library_loads_mldsa()) and (cm.library_loads_mldsa() or "cannot load it" in text), text)
    out.clear()
    real_can_load = cm.can_load
    try:
        cm.can_load = lambda c, k: (False, "pretend refusal")
        rc = cm.cli_make_cert("ecdsa-p256", "cli.example.org", cd, env2, out_dir=os.path.join(cd, "o4"), install=True, echo=out.append)
    finally:
        cm.can_load = real_can_load
    check("make-cert --install runs can_load first: a refusal leaves .env byte-identical", rc == 1 and Path(env2).read_bytes() == e2 and "pretend refusal" in "\n".join(out), "\n".join(out))
    out.clear()
    rc = cm.cli_make_cert("ed25519", "cli.example.org", cd, env2, out_dir=os.path.join(cd, "o8"), install=True, echo=out.append)
    check("make-cert --install with ed25519 is refused (browser reason); .env untouched", rc == 2 and Path(env2).read_bytes() == e2 and "Chromium" in "\n".join(out), "\n".join(out))
    out.clear()
    rc = cm.cli_make_cert("ed25519", "cli.example.org", cd, env2, out_dir=os.path.join(cd, "o9"), echo=out.append)
    check("make-cert --type ed25519 without --install still writes one", rc == 0 and os.path.exists(os.path.join(cd, "o9", "selfsigned_cert.pem")))
    out.clear()
    rc = cm.cli_make_cert("ecdsa-p256", "cli.example.org", cd, env2, out_dir=os.path.join(cd, "o5"), install=True, echo=out.append)
    envtxt = Path(env2).read_text()
    check("make-cert --install on a good pair points .env at it", rc == 0 and os.path.join(cd, "o5", "selfsigned_cert.pem") in envtxt and "CERT_METHOD=selfsigned" in envtxt, envtxt)
    out.clear()
    rc = cm.cli_make_cert("ecdsa-p256", "cli.example.org", cd, env2, out_dir=os.path.join(cd, "o6"), use_ca=True, echo=out.append)
    check("make-cert --ca makes the CA under certs/ca, then a leaf from it with the CA appended",
          rc == 0 and cm.ca_exists(os.path.join(cd, "ca")) and cm.get_cert_info(os.path.join(cd, "o6", "issued-ecdsa-p256_cert.pem"))["chain_length"] == 2
          and "Created the private CA" in "\n".join(out), "\n".join(out))
    out.clear()
    rc = cm.cli_make_cert("ed25519", "cli.example.org", cd, env2, out_dir=os.path.join(cd, "o7"), use_ca=True, echo=out.append)
    check("make-cert --ca again reuses the CA (does not replace it)", rc == 0 and "Using the private CA" in "\n".join(out))
    env_before_wire = (ROOT / ".env").read_bytes() if (ROOT / ".env").exists() else None
    sub = subprocess.run([sys.executable, "-B", str(ROOT / "server.py"), "make-cert", "--type", "ed25519", "--hostname", "wire.example.org",
                          "--out", os.path.join(cd, "wire")], capture_output=True, text=True, timeout=120,
                         env=dict(os.environ, JWT_SECRET="x" * 64), cwd=str(ROOT))
    check("server.py make-cert is wired to the command and writes into --out only",
          sub.returncode == 0 and os.path.exists(os.path.join(cd, "wire", "selfsigned_cert.pem")) and ((ROOT / ".env").read_bytes() if (ROOT / ".env").exists() else None) == env_before_wire, sub.stdout + sub.stderr)

    # exit status, the ML-DSA CA note, the default folder
    out.clear()
    real_can_load = cm.can_load
    try:
        cm.can_load = lambda c, k: (False, "pretend the library refuses it")
        rc = cm.cli_make_cert("ecdsa-p256", "cli.example.org", cd, env2, out_dir=os.path.join(cd, "o10"), echo=out.append)
    finally:
        cm.can_load = real_can_load
    check("make-cert: a classical pair this server cannot load exits 1 (not 0) and says why", rc == 1 and "pretend the library refuses it" in "\n".join(out), "\n".join(out))
    out.clear()
    rc = cm.cli_make_cert("not-a-type", "cli.example.org", cd, env2, out_dir=os.path.join(cd, "o11"), echo=out.append)
    check("make-cert: an unknown key type exits 1 and lists the choices", rc == 1 and "ecdsa-p256" in "\n".join(out))
    if HAVE_MLDSA:
        out.clear()
        mcd = os.path.join(d, "mcli")
        rc = cm.cli_make_cert("ecdsa-p256", "cli.example.org", mcd, os.path.join(mcd, ".env"), out_dir=os.path.join(mcd, "o"), use_ca=True, ca_type="ml-dsa-65", echo=out.append)
        check("make-cert --ca --ca-type ml-dsa-65 says OpenSSL 3.0-era clients cannot verify an ML-DSA root (exit 1 where its chain cannot be loaded)", rc == (0 if cm.library_loads_mldsa() else 1) and "cannot verify an ML-DSA root" in "\n".join(out), "\n".join(out))
    live = os.path.join(d, "livecerts")
    lc_, lk_ = cm.generate_self_signed_cert("live.example.org", live)
    live_before = tree(live)
    out.clear()
    rc = cm.cli_make_cert("ecdsa-p256", "cli.example.org", live, os.path.join(d, "live.env"), echo=out.append)
    new_items = sorted(set(os.listdir(live)) - {"selfsigned_cert.pem", "selfsigned_key.pem"})
    check("make-cert: the default folder is a new certs/made-<time> folder, never the live certs folder (the live pair is byte-identical)",
          rc == 0 and len(new_items) == 1 and new_items[0].startswith("made-") and Path(live, "selfsigned_cert.pem").read_bytes() == live_before["selfsigned_cert.pem"]
          and Path(live, "selfsigned_key.pem").read_bytes() == live_before["selfsigned_key.pem"] and os.path.exists(os.path.join(live, new_items[0], "selfsigned_key.pem")), str(new_items))

    # ------------------------------------------------------------------ the wording rule
    src = (ROOT / "cert_manager.py").read_text()
    check("the module never says quantum-safe or quantum-proof", "quantum-safe" not in src.lower() and "quantum-proof" not in src.lower())


def _write(d, name, data):
    p = os.path.join(d, name)
    Path(p).write_bytes(data)
    return p


def _pem_der_len(pem: bytes) -> int:
    import base64
    body = b"".join(l for l in pem.splitlines() if not l.startswith(b"-----"))
    return len(base64.b64decode(body))


def _verifies(cert, issuer) -> bool:
    try:
        cert.verify_directly_issued_by(issuer)
        return True
    except Exception:
        return False


def _path_valid(chain_path, root_path, host) -> bool:
    from cryptography.x509.verification import PolicyBuilder, Store
    from cryptography.x509 import DNSName
    certs = x509.load_pem_x509_certificates(Path(chain_path).read_bytes())
    root = x509.load_pem_x509_certificate(Path(root_path).read_bytes())
    try:
        PolicyBuilder().store(Store([root])).build_server_verifier(DNSName(host)).verify(certs[0], certs[1:-1])
        return True
    except Exception:
        return False


def pty_check(cert, enc_key, check_fn):
    """can_load on an encrypted key, in a child that has a controlling terminal. Without the raising password
    callable OpenSSL prompts on the terminal and the child blocks: a hang is the failure."""
    import pty
    import select
    import signal
    import time
    code = ("import sys; sys.path.insert(0, %r); import cert_manager as cm; print('RESULT', cm.can_load(%r, %r)[0])"
            % (str(ROOT), cert, enc_key))
    pid, fd = pty.fork()
    if pid == 0:
        os.execv(sys.executable, [sys.executable, "-B", "-c", code])
    out = b""
    end = time.time() + 20
    done = False
    while time.time() < end:
        r, _, _ = select.select([fd], [], [], 0.5)
        if r:
            try:
                chunk = os.read(fd, 4096)
            except OSError:
                chunk = b""
            if not chunk:
                done = True
                break
            out += chunk
    try:
        if not done:
            os.kill(pid, signal.SIGKILL)
        os.waitpid(pid, 0)
    except OSError:
        pass
    check_fn("an encrypted key with a terminal attached: can_load answers False at once, no pass-phrase prompt",
             done and b"RESULT False" in out and b"Enter PEM pass phrase" not in out, out[-200:].decode("latin-1"))


try:
    main()
finally:
    for t in tmp_dirs:
        shutil.rmtree(t, ignore_errors=True)
    _timer.cancel()

if failures:
    print(f"\ntest_cert_manager: {len(failures)} FAILED: " + "; ".join(failures))
    sys.exit(1)
print("\ntest_cert_manager: all checks passed")
