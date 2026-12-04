"""tls_context on real loopback servers, on the rig (OpenSSL 4.1, Python 3.15) and with Chromium 156.

SKIPs cleanly, part by part, when the rig (PORTAL_PQ_RIG, default ~/pq-rig) is absent (a CI runner), and the Chromium part when
/usr/bin/chromium or Playwright is missing. What the refusal rules do is proven without the rig in
tests/test_tls_context.py; here the same file is run under the rig interpreter as well.

* a dual chain issued by the private CA (ECDSA P-256 main, ML-DSA-65 additional) served through tls_context:
  the system OpenSSL 3.0 client and a TLS 1.2-only client receive the ECDSA leaf; the rig client with default settings
  receives the ML-DSA leaf; a rig Python client that trusts ONLY the CA certificate verifies BOTH leaves by name;
  Chromium 156 completes the handshake, its negotiated group and certificate are recorded;
* the group list keeps every client connecting (clients limited to each classical group in turn, TLS 1.2, the system
  3.0 client, an RSA main certificate with a DHE-RSA TLS 1.2 client) and the hybrid group is what a default rig client
  and Chromium negotiate;
* the status route's facts on the rig: hybrid offered (measured), and the version path when SSLObject.group is missing;
* issue_server_certificates on the rig: both leaves, one .env write, a loadable configuration.

No network beyond 127.0.0.1; Chromium runs with the offline flags of tools/make_screenshots.py.
Run: venv/bin/python -B tests/test_tls_rig.py
"""

import ast
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
from rig_paths import RIG_PY, RIG_LIB, RIG_OPENSSL  # noqa: E402,F401  (PORTAL_PQ_RIG, default ~/pq-rig)
SYS_OPENSSL = "/usr/bin/openssl"
CHROMIUM = "/usr/bin/chromium"
DEADLINE = 800
failures = []
import exit_guard  # noqa: E402
exit_guard.install(failures, "test_tls_rig")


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

RIG_ENV = dict(os.environ, LD_LIBRARY_PATH=RIG_LIB)

PY_CLIENT = r'''
import json, socket, ssl, sys
port, ca, tls12 = int(sys.argv[1]), sys.argv[2], sys.argv[3] == "1"
name = sys.argv[4] if len(sys.argv) > 4 else "localhost"
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec
ctx = ssl.create_default_context(cafile=ca)
if tls12:
    ctx.maximum_version = ssl.TLSVersion.TLSv1_2
out = {}
try:
    with socket.create_connection(("127.0.0.1", port), timeout=20) as raw:
        with ctx.wrap_socket(raw, server_hostname=name) as s:
            cert = x509.load_der_x509_certificate(s.getpeercert(binary_form=True))
            out = {"ok": True, "version": s.version(), "group": s.group() if hasattr(s, "group") else None,
                   "key": "ecdsa" if isinstance(cert.public_key(), ec.EllipticCurvePublicKey) else type(cert.public_key()).__name__}
except Exception as e:
    out = {"ok": False, "error": type(e).__name__ + ": " + str(e)[:160]}
print(json.dumps(out))
'''


def s_client(binary, port, *args, env=None):
    p = subprocess.run([binary, "s_client", "-connect", f"127.0.0.1:{port}", *args], input=b"\n", capture_output=True,
                       timeout=60, env=env)
    text = (p.stdout + p.stderr).decode("utf-8", "replace")
    m = re.search(r"^New, (\S+), Cipher is (\S+)", text, re.M)
    ok = bool(m) and m.group(2) not in ("(NONE)", "0000")
    leaf = re.search(r"^ *a:PKEY: (.+?),", text, re.M)
    grp = re.search(r"Negotiated TLS1.3 group: (\S+)", text) or re.search(r"Server Temp Key: ([^,]+)", text)
    return {"ok": ok, "proto": m.group(1) if m else None, "leaf": leaf.group(1) if leaf else None,
            "group": grp.group(1) if grp else None, "verify": re.search(r"Verify return code: (\d+)", text).group(1) if re.search(r"Verify return code: (\d+)", text) else None,
            "text": text}


class Server:
    def __init__(self, work, primary="ecdsa-p256"):
        self.proc = subprocess.Popen([RIG_PY, "-B", str(ROOT / "tests" / "tls_rig_server.py"), str(ROOT), work, "serve", primary],
                                     stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, env=RIG_ENV)
        self.lines = []
        first = self.proc.stdout.readline()
        try:
            self.info = json.loads(first)
        except ValueError:
            self.info = {"error": first + (self.proc.stdout.read(2000) if self.proc.poll() is not None else "")}
        self.port = self.info.get("port")
        if self.port:
            threading.Thread(target=self._pump, daemon=True).start()

    def _pump(self):
        for line in self.proc.stdout:
            self.lines.append(line.strip())

    def stop(self):
        self.proc.kill()
        self.proc.wait()


def chromium_probe(port, base):
    """(details dict) of a Chromium 156 handshake to https://localhost:port/, or {'skip': reason}."""
    if not os.path.exists(CHROMIUM):
        return {"skip": "no /usr/bin/chromium"}
    try:
        from playwright.sync_api import sync_playwright
    except Exception:
        return {"skip": "Playwright is not installed in this interpreter"}
    tree = ast.parse((ROOT / "tools" / "make_screenshots.py").read_text(encoding="utf-8"))
    flags = []
    for node in tree.body:
        if isinstance(node, ast.Assign) and isinstance(node.targets[0], ast.Name) and node.targets[0].id == "OFFLINE_CHROMIUM_ARGS":
            flags = ast.literal_eval(node.value)
    args = ["--no-sandbox", "--ignore-certificate-errors", "--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE localhost"] + list(flags)
    out = {}
    with sync_playwright() as p:
        b = p.chromium.launch(executable_path=CHROMIUM, headless=True, args=args)
        try:
            ctx = b.new_context(ignore_https_errors=True)
            pg = ctx.new_page()
            cdp = ctx.new_cdp_session(pg)
            cdp.send("Network.enable")
            seen = {}
            cdp.on("Network.responseReceived", lambda e: seen.setdefault("r", e["response"]) if e.get("type") == "Document" else None)
            resp = pg.goto(f"https://localhost:{port}/", timeout=30000)
            sd = (seen.get("r") or {}).get("securityDetails") or {}
            out = {"status": resp.status if resp else None, "group": sd.get("keyExchangeGroup"), "protocol": sd.get("protocol"),
                   "sigalg": sd.get("serverSignatureAlgorithm")}
            try:
                tc_ = cdp.send("Network.getCertificate", {"origin": f"https://localhost:{port}"})
                import base64
                sys.path.insert(0, str(ROOT))
                import cert_manager as cm
                from cryptography import x509
                der = base64.b64decode((tc_.get("tableNames") or tc_.get("tableOfContents"))[0])
                out["leaf_key"] = cm.describe_public_key(cert=x509.load_der_x509_certificate(der))["label"]
            except Exception as e:
                out["leaf_key_error"] = str(e)[:100]
        finally:
            b.close()
    return out


def dotenv_shim(base):
    """The rig interpreter has no python-dotenv, which cert_manager.update_env_values uses to prove a .env write reads
    back as written. It is pure Python: link this interpreter's own copy into a folder that only the rig's helper
    processes get on their path."""
    shim = os.path.join(base, "dotenv-shim")
    os.makedirs(shim, exist_ok=True)
    import dotenv
    os.symlink(os.path.dirname(os.path.abspath(dotenv.__file__)), os.path.join(shim, "dotenv"))
    return shim


def main():
    if not os.path.exists(RIG_PY):
        print("SKIP: the rig (PORTAL_PQ_RIG, default ~/pq-rig) is not installed: handshakes under OpenSSL 4.1 and Chromium are not run here", flush=True)
        return
    base = tempfile.mkdtemp(prefix="tls-rig-")
    try:
        run(base)
    finally:
        shutil.rmtree(base, ignore_errors=True)


def run(base):
    global RIG_ENV
    RIG_ENV = dict(RIG_ENV, PYTHONPATH=dotenv_shim(base))
    # 0. the context tests under the rig interpreter: the same rules, a library that really loads ML-DSA
    r = subprocess.run([RIG_PY, "-B", str(ROOT / "tests" / "test_tls_context.py")], capture_output=True, text=True, timeout=900, env=RIG_ENV)
    check("tests/test_tls_context.py passes unchanged under the rig interpreter (ML-DSA loads there, so the additional chain is really loaded)",
          r.returncode == 0 and "all checks passed" in r.stdout, (r.stdout + r.stderr)[-600:])

    # 1. the dual chain on a loopback server
    w1 = os.path.join(base, "dual")
    srv = Server(w1)
    check("the server through tls_context starts under the rig with the additional chain 'loaded' (no group list is set)",
          srv.port and srv.info["state"]["additional"]["status"] == "loaded" and "groups" not in srv.info["state"],
          str(srv.info)[:300])
    if not srv.port:
        return
    try:
        ca = srv.info["ca"]
        sysr = s_client(SYS_OPENSSL, srv.port, "-CAfile", ca, "-verify_hostname", "localhost")
        check("the system OpenSSL 3.0 client is given the ECDSA leaf (and X25519), verified by name against the CA",
              sysr["ok"] and sysr["leaf"] == "id-ecPublicKey" and sysr["verify"] == "0" and sysr["group"] and sysr["group"].startswith("X25519"),
              str({k: v for k, v in sysr.items() if k != "text"}))
        t12 = subprocess.run([RIG_PY, "-B", "-c", PY_CLIENT, str(srv.port), ca, "1"], capture_output=True, text=True, timeout=60, env=RIG_ENV)
        j12 = json.loads(t12.stdout.strip().splitlines()[-1]) if t12.stdout.strip() else {}
        check("a TLS 1.2-only client that trusts ONLY the CA certificate gets the ECDSA leaf and verifies it by name",
              j12.get("ok") and j12.get("version") == "TLSv1.2" and j12.get("key") == "ecdsa", str(j12) + t12.stderr[-200:])
        dflt = subprocess.run([RIG_PY, "-B", "-c", PY_CLIENT, str(srv.port), ca, "0"], capture_output=True, text=True, timeout=60, env=RIG_ENV)
        jd = json.loads(dflt.stdout.strip().splitlines()[-1]) if dflt.stdout.strip() else {}
        check("a rig Python client with default settings that trusts ONLY the CA certificate is given the ML-DSA leaf and verifies it by name, with the hybrid group",
              jd.get("ok") and jd.get("key") == "MLDSA65PublicKey" and jd.get("group") == "X25519MLKEM768", str(jd) + dflt.stderr[-200:])
        # every name of the main leaf verifies on the additional one too (measured before the rule: it lost the stream host name)
        for name in ("stream.example.org", "localhost"):
            j12n = json.loads(subprocess.run([RIG_PY, "-B", "-c", PY_CLIENT, str(srv.port), ca, "1", name], capture_output=True, text=True, timeout=60, env=RIG_ENV).stdout.strip().splitlines()[-1])
            jdn = json.loads(subprocess.run([RIG_PY, "-B", "-c", PY_CLIENT, str(srv.port), ca, "0", name], capture_output=True, text=True, timeout=60, env=RIG_ENV).stdout.strip().splitlines()[-1])
            check(f"a client that trusts only the CA verifies BOTH leaves for the name {name}: the ECDSA leaf (TLS 1.2) and the ML-DSA leaf (default)",
                  j12n.get("ok") and j12n["key"] == "ecdsa" and jdn.get("ok") and jdn["key"] == "MLDSA65PublicKey", str((j12n, jdn)))
        rigd = s_client(RIG_OPENSSL, srv.port, "-CAfile", ca, "-verify_hostname", "localhost", env=RIG_ENV)
        check("the rig openssl client with default settings gets the ML-DSA leaf and the hybrid group, verified",
              rigd["ok"] and rigd["leaf"] == "ML-DSA-65" and rigd["group"] == "X25519MLKEM768" and rigd["verify"] == "0",
              str({k: v for k, v in rigd.items() if k != "text"}))
        # with the library default (the portal sets no group list) every client connects
        for label, binary, args, env in (
                ("rig client limited to X25519", RIG_OPENSSL, ["-groups", "X25519"], RIG_ENV),
                ("rig client limited to prime256v1", RIG_OPENSSL, ["-groups", "prime256v1"], RIG_ENV),
                ("rig client limited to secp384r1", RIG_OPENSSL, ["-groups", "secp384r1"], RIG_ENV),
                ("rig client limited to secp521r1", RIG_OPENSSL, ["-groups", "secp521r1"], RIG_ENV),
                ("rig client limited to the hybrid group", RIG_OPENSSL, ["-groups", "X25519MLKEM768"], RIG_ENV),
                ("rig client, TLS 1.2 only", RIG_OPENSSL, ["-tls1_2"], RIG_ENV),
                ("system OpenSSL 3.0 client, TLS 1.2 only", SYS_OPENSSL, ["-tls1_2"], None),
                ("system OpenSSL 3.0 client limited to secp384r1", SYS_OPENSSL, ["-groups", "secp384r1"], None),
                ("system OpenSSL 3.0 client, default", SYS_OPENSSL, [], None)):
            res = s_client(binary, srv.port, *args, env=env)
            print("RECORDED: library default, %s -> %s, group %s, leaf %s" % (label, res["proto"], res["group"], res["leaf"]), flush=True)
            check(f"library default groups: {label} connects ({res['group']})", res["ok"], res["text"][-300:])
        # Chromium
        ch = chromium_probe(srv.port, base)
        if "skip" in ch:
            print("SKIP: Chromium handshake (%s)" % ch["skip"], flush=True)
        else:
            print("RECORDED: Chromium 156 -> %s" % json.dumps(ch), flush=True)
            check("Chromium 156 completes the handshake (status 200), negotiates the hybrid group and is given the ML-DSA-65 leaf (measured, rig-results.md D)",
                  ch.get("status") == 200 and ch.get("group") == "X25519MLKEM768" and ch.get("sigalg") == 0x0905 and ch.get("leaf_key") == "ML-DSA-65", str(ch))
        time.sleep(0.5)
        groups_seen = [json.loads(x).get("group") for x in srv.lines if x.startswith("{") and '"ok"' in x]
        check("the server saw the hybrid group and the classical groups of the clients above", "X25519MLKEM768" in groups_seen and "x25519" in groups_seen
              and "secp256r1" in groups_seen and "secp384r1" in groups_seen and "secp521r1" in groups_seen, str(groups_seen))
    finally:
        srv.stop()

    # 2. an RSA main certificate: a TLS 1.2 client that offers only DHE-RSA still connects (the library default offers the ffdhe groups)
    srv2 = Server(os.path.join(base, "rsa"), "rsa-4096")
    try:
        if srv2.port:
            res = s_client(RIG_OPENSSL, srv2.port, "-tls1_2", "-cipher", "DHE-RSA-AES256-GCM-SHA384", env=RIG_ENV)
            check("an RSA main certificate: a DHE-RSA TLS 1.2 client still connects (the library default; measured: an explicit list without the ffdhe groups turned it away)", res["ok"] and res["leaf"] == "RSA", res["text"][-300:])
            res = s_client(RIG_OPENSSL, srv2.port, "-sigalgs", "rsa_pss_rsae_sha256", env=RIG_ENV)
            check("an RSA main certificate: a client that offers only RSA signatures gets the RSA leaf", res["ok"] and res["leaf"] == "RSA", res["text"][-300:])
        else:
            check("the RSA server starts", False, str(srv2.info))
    finally:
        srv2.stop()

    # 3. the status on the rig
    r = subprocess.run([RIG_PY, "-B", str(ROOT / "tests" / "tls_rig_server.py"), str(ROOT), os.path.join(base, "st"), "status"],
                       capture_output=True, text=True, timeout=300, env=RIG_ENV)
    try:
        st = json.loads(r.stdout.strip().splitlines()[-1])
    except Exception:
        check("the status helper ran", False, (r.stdout + r.stderr)[-500:])
        st = None
    if st:
        a, b = st["status"], st["no_group_api"]
        check("status on the rig: hybrid key exchange 'offered', measured by a handshake, negotiated group X25519MLKEM768",
              a["hybrid_key_exchange"] == "offered" and a["hybrid_basis"] == "handshake" and a["hybrid_detail"]["negotiated_group"] == "X25519MLKEM768", str(a["hybrid_detail"]))
        check("status on the rig: the additional chain is loaded, the main certificate is from the portal CA, the CA fingerprint is shown",
              a["additional_chain"]["status"] == "loaded" and a["primary_certificate"]["issuer_kind"] == "portal CA"
              and a["certificate_authority"]["present"] and a["certificate_authority"]["fingerprint_sha256"].count(":") == 31, str(a["additional_chain"]))
        check("status on the rig: without SSLObject.group the answer is decided by the version and not confirmed",
              b["hybrid_key_exchange"] == "library default (not confirmed)" and b["hybrid_basis"] == "version", str(b["hybrid_key_exchange"]))
        blob = json.dumps(st["status"]) + json.dumps(st["no_group_api"])      # both answers, not the helper's own key_bodies
        check("status on the rig: no key material and no PEM text, and none of the keys' own base64 text (the ML-DSA key is its seed, 128 bytes) in either answer",
              "PRIVATE KEY" not in blob and "BEGIN " not in blob
              and all(k[:40] not in blob for k in st["key_bodies"]) and all(len(k) > 40 for k in st["key_bodies"]), str([len(k) for k in st["key_bodies"]]))
        check("status on the rig: both the field hybrid_basis and the field basis say how it was decided",
              a["basis"] == a["hybrid_basis"] == "handshake" and b["basis"] == "version")

    # 4. issue_server_certificates on the rig
    r = subprocess.run([RIG_PY, "-B", str(ROOT / "tests" / "tls_rig_server.py"), str(ROOT), os.path.join(base, "iss"), "issue"],
                       capture_output=True, text=True, timeout=300, env=RIG_ENV)
    try:
        iss = json.loads(r.stdout.strip().splitlines()[-1])
    except Exception:
        check("the issue helper ran", False, (r.stdout + r.stderr)[-500:])
        iss = None
    if iss:
        res = iss["result"]
        check("issue on the rig: ECDSA P-256 and ML-DSA-65 leaves, both written to .env in one go, previous pair named, restart needed",
              iss["env_keys"] == sorted(["JWT_SECRET", "SSL_CERT", "SSL_KEY", "CERT_METHOD", "SSL_PQ_CERT", "SSL_PQ_KEY"])
              and res["additional"]["key_type"] == "ML-DSA-65" and res["previous"]["cert"] == "/old/cert.pem" and res["restart_required"], str(iss)[:400])
        check("issue on the rig: the written configuration loads (additional chain loaded, handshake works) and the key files are 0600",
              iss["additional"]["status"] == "loaded" and iss["handshake_ok"] and set(iss["key_modes"].values()) == {"0o600"}, str(iss)[:300])


try:
    main()
finally:
    timer.cancel()

if failures:
    print(f"\ntest_tls_rig: {len(failures)} FAILED: " + "; ".join(failures))
    sys.exit(1)
print("\ntest_tls_rig: all checks passed")
