"""The gate looks at the certificate the TLS library serves, and at the key that goes with it.

OpenSSL reads a first block labelled CERTIFICATE, X509 CERTIFICATE or TRUSTED CERTIFICATE, and skips a BEGIN line that
does not start a line. A gate that looks at another block than the one the library serves can be fooled (an Ed25519 leaf
in an X509 CERTIFICATE block, followed by an ECDSA certificate). The key file decides the key type, because the library
pairs the key with the certificate it serves; the certificate side is kept and the two must agree.

The ML-DSA variants force the load check to say yes (no rig needed). The same attacks run on the OpenSSL 4 interpreter
when it exists. Ordinary shapes must keep passing: SEC1, PKCS#8, PKCS#1, CRLF, EC PARAMETERS plus key, Bag Attributes
text, a certificate file that also holds the key.

Run: venv/bin/python -B tests/test_cert_gate.py
"""

import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import cert_fixtures as fx  # noqa: E402
import cert_manager as cm  # noqa: E402
from cryptography.hazmat.primitives import serialization as S  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec, rsa  # noqa: E402

from rig_paths import RIG_PY, RIG_LIB  # noqa: E402  (PORTAL_PQ_RIG, default ~/pq-rig)
failures = []
import exit_guard  # noqa: E402
exit_guard.install(failures, "test_cert_gate")


def check(name, passed, detail=""):
    print(("ok:   " if passed else "FAIL: ") + name + (f"  ({detail})" if detail and not passed else ""), flush=True)
    if not passed:
        failures.append(name)


def _deadline():
    print("FAIL: the test did not finish within 300 seconds", flush=True)
    os._exit(1)


timer = threading.Timer(300, _deadline)
timer.daemon = True
timer.start()


def w(d, name, data):
    p = os.path.join(d, name)
    Path(p).write_bytes(data if isinstance(data, bytes) else data.encode())
    return p


def relabel(pem: bytes, label: str) -> bytes:
    return pem.replace(b"CERTIFICATE", label.encode())


def gate(c, k):
    """(None | exception class name, can_load result) for a pair."""
    try:
        cm.check_installable(c, k)
        return None
    except cm.CertRefused as e:
        return type(e).__name__


def attacks(d, bad_kt, forced):
    """Build the attack files for a bad leaf type; returns {name: (cert, key)}."""
    good_c, _gk = cm.generate_self_signed_cert("good.example.org", os.path.join(d, "good-" + bad_kt))
    bad_c, bad_k = cm.generate_self_signed_cert("bad.example.org", os.path.join(d, "bad-" + bad_kt), key_type=bad_kt)
    good_pem, bad_pem = Path(good_c).read_bytes(), Path(bad_c).read_bytes()
    out = {
        "X509 CERTIFICATE leaf, then an ECDSA certificate": (w(d, f"x509-{bad_kt}.pem", relabel(bad_pem, "X509 CERTIFICATE") + good_pem), bad_k),
        "TRUSTED CERTIFICATE leaf, then an ECDSA certificate": (w(d, f"trusted-{bad_kt}.pem", relabel(bad_pem, "TRUSTED CERTIFICATE") + good_pem), bad_k),
        "inline BEGIN in leading text (the ECDSA one) before the real leaf": (
            w(d, f"inline-{bad_kt}.pem", b"see: " + good_pem.split(b"\n", 1)[0] + b"\n" + good_pem.split(b"\n", 1)[1] + bad_pem), bad_k),
        "plain bad leaf": (bad_c, bad_k),
    }
    return out


def main():
    d = tempfile.mkdtemp(prefix="cert-gate-")
    try:
        # ---------------- Ed25519 (the real library; no forcing needed: OpenSSL 3.0 loads Ed25519)
        for name, (c, k) in attacks(d, "ed25519", False).items():
            check(f"Ed25519: {name} -> the library loads it", cm.can_load(c, k)[0] is True, str(cm.can_load(c, k)))
            check(f"Ed25519: {name} -> refused by the gate", gate(c, k) in ("CertNotPrimary", "CertRefused"), str(gate(c, k)))
        # ---------------- ML-DSA, load check forced to yes
        if cm.mldsa_available():
            real = cm.can_load
            cm.can_load = lambda c, k: (True, "")
            try:
                for name, (c, k) in attacks(d, "ml-dsa-65", True).items():
                    check(f"ML-DSA (forced load-yes): {name} -> refused by the gate", gate(c, k) in ("CertNotPrimary", "CertRefused"), str(gate(c, k)))
            finally:
                cm.can_load = real
        else:
            print("SKIP: the ML-DSA variants (this cryptography has no ML-DSA)", flush=True)
        # the key decides: an ECDSA certificate block first but an Ed25519 key -> mismatch (the library refuses it too)
        ec_c, ec_k = cm.generate_self_signed_cert("e.example.org", os.path.join(d, "e"))
        ed_c, ed_k = cm.generate_self_signed_cert("ed.example.org", os.path.join(d, "ed"), key_type="ed25519")
        check("an ECDSA certificate with an Ed25519 key is refused", gate(ec_c, ed_k) is not None)
        enc = ec.generate_private_key(ec.SECP256R1()).private_bytes(S.Encoding.PEM, S.PrivateFormat.PKCS8, S.BestAvailableEncryption(b"pw"))
        check("an encrypted key is refused", gate(ec_c, w(d, "enc.key", enc)) is not None)
        check("a key file that holds no key is refused", gate(ec_c, w(d, "nokey", "nothing here\n")) is not None)
        tr = w(d, "trusted-ecdsa.pem", relabel(Path(ec_c).read_bytes(), "TRUSTED CERTIFICATE"))
        r = None
        try:
            cm.check_installable(tr, ec_k)
        except cm.CertRefused as e:
            r = e.reason
        check("an ordinary ECDSA certificate in a TRUSTED CERTIFICATE block is refused with the way to convert it", r and "openssl x509" in r, str(r))
        x509ok = w(d, "x509-ecdsa.pem", relabel(Path(ec_c).read_bytes(), "X509 CERTIFICATE"))
        check("an ordinary ECDSA certificate in an X509 CERTIFICATE block is accepted (the library serves it)", cm.can_load(x509ok, ec_k)[0] and gate(x509ok, ec_k) is None, str(gate(x509ok, ec_k)))

        # ---------------- ordinary shapes still pass
        ck = ec.generate_private_key(ec.SECP256R1())
        rk = rsa.generate_private_key(65537, 2048)
        cert_ec = fx._cert("shape.example.org", ck, host="shape.example.org").public_bytes(S.Encoding.PEM)
        cert_rsa = fx._cert("shape.example.org", rk, host="shape.example.org").public_bytes(S.Encoding.PEM)
        pkcs8 = ck.private_bytes(S.Encoding.PEM, S.PrivateFormat.PKCS8, S.NoEncryption())
        sec1 = ck.private_bytes(S.Encoding.PEM, S.PrivateFormat.TraditionalOpenSSL, S.NoEncryption())
        pkcs1 = rk.private_bytes(S.Encoding.PEM, S.PrivateFormat.TraditionalOpenSSL, S.NoEncryption())
        ecparams = b"-----BEGIN EC PARAMETERS-----\nBggqhkjOPQMBBw==\n-----END EC PARAMETERS-----\n" + sec1
        bag = b"Bag Attributes\n    friendlyName: portal\n    localKeyID: 01 02\nKey Attributes: <No Attributes>\n" + pkcs8
        shapes = {
            "SEC1 key": (cert_ec, sec1), "PKCS#8 key": (cert_ec, pkcs8), "PKCS#1 RSA key": (cert_rsa, pkcs1),
            "CRLF line ends in both files": (cert_ec.replace(b"\n", b"\r\n"), pkcs8.replace(b"\n", b"\r\n")),
            "EC PARAMETERS before the key": (cert_ec, ecparams), "Bag Attributes text before the key": (cert_ec, bag),
            "Bag Attributes text before the certificate": (b"Bag Attributes\n    friendlyName: portal\nsubject=/CN=x\n" + cert_ec, pkcs8),
        }
        for name, (cb, kb) in shapes.items():
            c, k = w(d, "s-" + name[:6].replace(" ", "_") + "c.pem", cb), w(d, "s-" + name[:6].replace(" ", "_") + "k.pem", kb)
            check(f"ordinary shape passes: {name}", cm.can_load(c, k)[0] and gate(c, k) is None, f"{cm.can_load(c, k)} {gate(c, k)}")
        both = w(d, "both.pem", cert_ec + pkcs8)
        check("ordinary shape passes: one file that holds the certificate and the key", cm.can_load(both, both)[0] and gate(both, both) is None, f"{cm.can_load(both, both)} {gate(both, both)}")
        for kind in ("rsa2048", "p384", "p256-intermediate"):
            c, k = fx.make_pair(os.path.join(d, "fx"), kind)
            check(f"ordinary certificate still passes: {kind}", gate(c, k) is None)

        # ---------------- the same attacks on the OpenSSL 4 interpreter
        if os.path.exists(RIG_PY):
            spec = {}
            for kt in ("ed25519", "ml-dsa-65"):
                if kt == "ml-dsa-65" and not cm.mldsa_available():
                    continue
                for name, (c, k) in attacks(os.path.join(d, "rig"), kt, False).items():
                    spec[f"{kt}: {name}"] = [c, k]
            code = r'''
import sys, json
sys.path.insert(0, sys.argv[1])
import cert_manager as cm
out = {}
for name, (c, k) in json.loads(sys.argv[2]).items():
    try:
        cm.check_installable(c, k); out[name] = "ACCEPTED"
    except cm.CertRefused as e:
        out[name] = type(e).__name__
print(json.dumps(out))
'''
            r = subprocess.run([RIG_PY, "-c", code, str(ROOT), json.dumps(spec)], capture_output=True, text=True, timeout=120, env=dict(os.environ, LD_LIBRARY_PATH=RIG_LIB))
            try:
                res = json.loads(r.stdout.strip().splitlines()[-1])
            except Exception:
                res = {}
                check("the OpenSSL 4 interpreter ran the attacks", False, (r.stdout + r.stderr)[-300:])
            for name, v in res.items():
                check(f"OpenSSL 4 interpreter: {name} -> refused", v in ("CertNotPrimary", "CertRefused"), v)
        else:
            print("SKIP: the attacks on the OpenSSL 4 interpreter (the rig is not installed: set PORTAL_PQ_RIG)", flush=True)
    finally:
        shutil.rmtree(d, ignore_errors=True)
        timer.cancel()


main()
if failures:
    print(f"\ntest_cert_gate: {len(failures)} FAILED: " + "; ".join(failures))
    sys.exit(1)
print("\ntest_cert_gate: all checks passed")
