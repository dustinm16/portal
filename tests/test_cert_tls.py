"""Certificates over a real handshake on loopback: a private CA's leaves are verified by a default-context client.

* The production interpreter (OpenSSL 3.0 here): ECDSA root with an ECDSA leaf, and the negative cases.
* The OpenSSL 4.1 interpreter (the rig, PORTAL_PQ_RIG, Python 3.15, which verifies strictly): ECDSA root with an ECDSA
  leaf, ECDSA root with an ML-DSA-65 leaf (measured case, rig-results.md F), made by this checkout AND by the rig's
  own cryptography, and a leaf without an authority key identifier, which strict verification refuses.
  Skipped with a SKIP line when the rig is absent (a CI runner).

No network beyond 127.0.0.1. Run: venv/bin/python -B tests/test_cert_tls.py
"""

import datetime
import json
import os
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import cert_manager as cm  # noqa: E402

from rig_paths import RIG_PY, RIG_LIB  # noqa: E402  (PORTAL_PQ_RIG, default ~/pq-rig)
DEADLINE = 300
failures = []
import exit_guard  # noqa: E402
exit_guard.install(failures, "test_cert_tls")


def check(name, passed, detail=""):
    print(("ok:   " if passed else "FAIL: ") + name + (f"  ({detail})" if detail and not passed else ""), flush=True)
    if not passed:
        failures.append(name)


def _deadline():
    print(f"FAIL: the test did not finish within {DEADLINE} seconds", flush=True)
    os._exit(1)


timer = threading.Timer(DEADLINE, _deadline)
timer.daemon = True
timer.start()

HANDSHAKE = r'''
import json, socket, ssl, sys, threading
def handshake(chain, key, ca, host):
    """(ok, detail) for one handshake on loopback: a server with chain+key, a default-context client trusting ca."""
    sctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    sctx.load_cert_chain(chain, key)
    srv = socket.socket(); srv.bind(("127.0.0.1", 0)); srv.listen(1); srv.settimeout(15)
    port = srv.getsockname()[1]
    res = {}
    def serve():
        try:
            c, _ = srv.accept()
            try:
                with sctx.wrap_socket(c, server_side=True) as s:
                    s.sendall(b"hello")
                res["server"] = "ok"
            except Exception as e:
                res["server"] = type(e).__name__
        except Exception as e:
            res["server"] = "accept:" + type(e).__name__
    t = threading.Thread(target=serve, daemon=True); t.start()
    cctx = ssl.create_default_context(cafile=ca) if ca else ssl.create_default_context()
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=15) as raw:
            with cctx.wrap_socket(raw, server_hostname=host) as s:
                got = s.recv(5)
                der = s.getpeercert(binary_form=True)
                out = (got == b"hello", s.version())
                res["peer_der"] = der.hex()
    except ssl.SSLCertVerificationError as e:
        out = (False, "verify: " + str(e.verify_message))
    except Exception as e:
        out = (False, type(e).__name__ + ": " + str(e)[:120])
    t.join(10); srv.close()
    return out, res
'''


def local_handshake(chain, key, ca, host):
    ns = {}
    exec(HANDSHAKE, ns)
    (ok, detail), _res = ns["handshake"](chain, key, ca, host)
    return ok, detail


def main():
    d = tempfile.mkdtemp(prefix="cert-tls-")
    try:
        ca_dir = os.path.join(d, "ca")
        ca_cert, _ = cm.create_ca(ca_dir)
        other_dir = os.path.join(d, "other-ca")
        other_ca, _ = cm.create_ca(other_dir)
        host = "portal.example.org"
        # ---- the production interpreter, classical leaves
        for kt in ("ecdsa-p256", "ed25519"):
            chain, key = cm.issue_leaf(ca_dir, host, None, kt, out_dir=os.path.join(d, "out"))
            ok, detail = local_handshake(chain, key, ca_cert, host)
            check(f"here ({cm.tls_library_name()}): an {kt} leaf from the ECDSA root verifies for {host} (TLS handshake on loopback)", ok is True, str(detail))
            ok, detail = local_handshake(chain, key, ca_cert, "localhost")
            check(f"here: the same {kt} leaf also verifies for localhost (always in the SANs)", ok is True, str(detail))
            ok, detail = local_handshake(chain, key, ca_cert, "wrong.example.org")
            check(f"here: ... and not for a name that is not in it", ok is False and "match" in str(detail).lower(), str(detail))
            ok, detail = local_handshake(chain, key, other_ca, host)
            check(f"here: ... and not when the client trusts a different CA", ok is False and "verify" in str(detail), str(detail))
            ok, detail = local_handshake(chain, key, None, host)
            check(f"here: ... and not when the client trusts only the system roots", ok is False, str(detail))
        # a host name longer than 64 characters: no common name, the full name in the SANs; clients accept it
        long_host = ".".join(["b" * 60] * 3) + ".example.org"
        lc, lk = cm.generate_self_signed_cert(long_host, os.path.join(d, "long"))
        ok, detail = local_handshake(lc, lk, lc, long_host)
        check("here: a self-signed certificate for a 194-character host name (no common name) verifies for that name over TLS", ok is True, str(detail))
        lchain, lkey = cm.issue_leaf(ca_dir, long_host, None, "ecdsa-p256", out_dir=os.path.join(d, "longissued"))
        ok, detail = local_handshake(lchain, lkey, ca_cert, long_host)
        check("here: a CA-issued leaf for that host name verifies too", ok is True, str(detail))
        # a self-signed certificate is only trusted when the client is given it
        sc, sk = cm.generate_self_signed_cert(host, os.path.join(d, "self"))
        ok, detail = local_handshake(sc, sk, sc, host)
        check("here: a self-signed ECDSA certificate verifies when the client trusts that certificate", ok is True, str(detail))
        ok, detail = local_handshake(sc, sk, None, host)
        check("here: ... and is refused by a client that does not", ok is False, str(detail))

        # ---- the OpenSSL 4.1 interpreter
        if not os.path.exists(RIG_PY):
            print("SKIP: handshakes under OpenSSL 4.1 and strict verification (the rig is not installed: set PORTAL_PQ_RIG)", flush=True)
            return
        if cm.mldsa_available():
            ml_chain, ml_key = cm.issue_leaf(ca_dir, host, None, "ml-dsa-65", out_dir=os.path.join(d, "out"))
        else:
            ml_chain = ml_key = None
        ec_chain, ec_key = cm.issue_leaf(ca_dir, host, None, "ecdsa-p256", out_dir=os.path.join(d, "out"), overwrite=True)
        # a leaf with no authority key identifier, made the way the first rig draft was
        noaki_chain, noaki_key = _leaf_without_aki(ca_dir, host, d)
        code = HANDSHAKE + r'''
sys.path.insert(0, sys.argv[1])
import cert_manager as cm
from cryptography import x509
spec = json.loads(sys.argv[2])
out = {"lib": ssl.OPENSSL_VERSION}
for name, (chain, key, ca, host) in spec.items():
    (ok, detail), res = handshake(chain, key, ca, host)
    label = ""
    if res.get("peer_der"):
        label = cm.describe_public_key(cert=x509.load_der_x509_certificate(bytes.fromhex(res["peer_der"])))["label"]
    out[name] = [ok, detail, label]
# made by the rig's own cryptography as well
work = sys.argv[3]
cdir = work + "/rigca"
cacert, _ = cm.create_ca(cdir)
for kt in ("ecdsa-p256", "ml-dsa-65"):
    chain, key = cm.issue_leaf(cdir, "portal.example.org", None, kt, out_dir=work + "/rigout")
    (ok, detail), res = handshake(chain, key, cacert, "portal.example.org")
    label = cm.describe_public_key(cert=x509.load_der_x509_certificate(bytes.fromhex(res["peer_der"])))["label"] if res.get("peer_der") else ""
    out["rig-made " + kt] = [ok, detail, label]
print(json.dumps(out))
'''
        spec = {"ecdsa root, ecdsa leaf": [ec_chain, ec_key, ca_cert, host],
                "ecdsa root, ecdsa leaf, other CA trusted": [ec_chain, ec_key, other_ca, host],
                "ecdsa root, leaf without authority key identifier": [noaki_chain, noaki_key, ca_cert, host]}
        if ml_chain:
            spec["ecdsa root, ml-dsa-65 leaf"] = [ml_chain, ml_key, ca_cert, host]
            spec["ecdsa root, ml-dsa-65 leaf, other CA trusted"] = [ml_chain, ml_key, other_ca, host]
        env = dict(os.environ, LD_LIBRARY_PATH=RIG_LIB)
        r = subprocess.run([RIG_PY, "-c", code, str(ROOT), json.dumps(spec), d], capture_output=True, text=True, timeout=200, env=env)
        try:
            res = json.loads(r.stdout.strip().splitlines()[-1])
        except Exception:
            check("the OpenSSL 4.1 interpreter ran the handshakes", False, (r.stdout + r.stderr)[-500:])
            return
        check(f"rig ({res['lib']}): ECDSA root with an ECDSA leaf verifies under the strict default client (Python 3.15)",
              res["ecdsa root, ecdsa leaf"][0] is True and res["ecdsa root, ecdsa leaf"][2] == "ECDSA P-256", str(res["ecdsa root, ecdsa leaf"]))
        check("rig: the same leaf is refused by a client that trusts another CA", res["ecdsa root, ecdsa leaf, other CA trusted"][0] is False)
        check("rig: a leaf without an authority key identifier is refused by strict verification (so the AKI is what makes the others pass)",
              res["ecdsa root, leaf without authority key identifier"][0] is False and "Authority Key Identifier" in res["ecdsa root, leaf without authority key identifier"][1],
              str(res["ecdsa root, leaf without authority key identifier"]))
        if ml_chain:
            check("rig: ECDSA root with an ML-DSA-65 leaf verifies, and the client was handed the ML-DSA certificate",
                  res["ecdsa root, ml-dsa-65 leaf"][0] is True and res["ecdsa root, ml-dsa-65 leaf"][2] == "ML-DSA-65", str(res["ecdsa root, ml-dsa-65 leaf"]))
            check("rig: the ML-DSA leaf is refused by a client that trusts another CA", res["ecdsa root, ml-dsa-65 leaf, other CA trusted"][0] is False)
            check("rig: the ML-DSA leaf made on the rig by its own cryptography verifies too", res["rig-made ml-dsa-65"][0] is True and res["rig-made ml-dsa-65"][2] == "ML-DSA-65", str(res["rig-made ml-dsa-65"]))
        check("rig: the ECDSA leaf made on the rig by its own cryptography verifies too", res["rig-made ecdsa-p256"][0] is True, str(res["rig-made ecdsa-p256"]))
    finally:
        shutil.rmtree(d, ignore_errors=True)


def _leaf_without_aki(ca_dir, host, d):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID
    ca_cert, ca_key = cm.load_ca(ca_dir)
    key = ec.generate_private_key(ec.SECP256R1())
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, host)]))
            .issuer_name(ca_cert.subject).public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(minutes=5)).not_valid_after(now + datetime.timedelta(days=30))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(host)]), critical=False)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .sign(ca_key, hashes.SHA256()))
    p = os.path.join(d, "noaki")
    os.makedirs(p)
    Path(p, "c.pem").write_bytes(cert.public_bytes(serialization.Encoding.PEM) + ca_cert.public_bytes(serialization.Encoding.PEM))
    Path(p, "k.pem").write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    return str(Path(p, "c.pem")), str(Path(p, "k.pem"))


try:
    main()
finally:
    timer.cancel()

if failures:
    print(f"\ntest_cert_tls: {len(failures)} FAILED: " + "; ".join(failures))
    sys.exit(1)
print("\ntest_cert_tls: all checks passed")
