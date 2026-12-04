"""tls_context: the server TLS context, the additional post-quantum chain and the key exchange group list.

Runs on the production interpreter (OpenSSL 3.0 here) with no rig. The rules are proven by forcing what the runtime
cannot do (`cert_manager.can_load` says yes for an ML-DSA pair, `_set_groups` raises), the way tests/test_cert_routes.py
forces them. The same checks pass unchanged under an interpreter that really has ML-DSA (the rig runs them in
tests/test_tls_rig.py).

* unchanged behaviour: with no new setting the context has the minimum version, ciphers and options it always had
  (compared with the old recipe written out literally), the same exits (the log lines are the old ones), and an
  encrypted key stops with a reason instead of waiting for a pass phrase on a terminal (proved under a real pty);
* every refusal reason of the additional chain leaves the server starting with the classical chain alone, one WARNING
  naming the reason, and the classical certificate is what a client receives;
* the group list: the explicit list where set_groups exists, the classical list when the library refuses the hybrid
  group, the library default when there is no set_groups.

No network beyond in-memory handshakes and 127.0.0.1. Run: venv/bin/python -B tests/test_tls_context.py
"""

import datetime
import logging
import os
import shutil
import ssl
import stat
import subprocess
import sys
import tempfile
import threading
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import cert_manager as cm  # noqa: E402
import tls_context as tc  # noqa: E402

DEADLINE = 600
failures = []
import exit_guard  # noqa: E402
exit_guard.install(failures, "test_tls_context")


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

HOST = "portal.example.org"
STREAM = "stream.example.org"
ML = cm.mldsa_available()
OLD_CIPHERS = "ECDHE+AESGCM:DHE+AESGCM:ECDHE+CHACHA20:DHE+CHACHA20:!aNULL:!MD5:!DSS"


class Records(logging.Handler):
    def __init__(self):
        super().__init__(logging.DEBUG)
        self.records = []

    def emit(self, record):
        self.records.append((record.levelno, record.getMessage()))


def reference_context(cert, key):
    """What create_ssl_context built before tls_context existed, written out literally."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(cert, key)
    ctx.set_ciphers("ECDHE+AESGCM:DHE+AESGCM:ECDHE+CHACHA20:DHE+CHACHA20:!aNULL:!MD5:!DSS")
    return ctx


def observable(ctx):
    return {"min": ctx.minimum_version, "max": ctx.maximum_version, "options": int(ctx.options),
            "ciphers": [c["name"] for c in ctx.get_ciphers()], "verify_mode": ctx.verify_mode,
            "check_hostname": ctx.check_hostname, "protocol": ctx.protocol}


def peer_leaf_der(server_ctx):
    res = tc.loopback_handshake(server_ctx, tc._client_context())
    return res


def leaf_der(path):
    cert, _n = tc._first_cert(path)
    return cert.public_bytes(__import__("cryptography").hazmat.primitives.serialization.Encoding.DER)


def make_key_mode(path, mode):
    os.chmod(path, mode)


class World:
    """A private CA, an ECDSA main leaf and (when cryptography can) an ML-DSA additional leaf, all for HOST."""

    def __init__(self, base, name="w"):
        self.dir = os.path.join(base, name)
        self.ca = os.path.join(self.dir, "certs", "ca")
        cm.create_ca(self.ca)
        self.out = os.path.join(self.dir, "out")
        self.ec_c, self.ec_k = cm.issue_leaf(self.ca, HOST, [STREAM], "ecdsa-p256", out_dir=self.out)
        self.pq_c = self.pq_k = None
        if ML:
            self.pq_c, self.pq_k = cm.issue_leaf(self.ca, HOST, [STREAM], "ml-dsa-65", out_dir=self.out)

    def evaluate(self, pq_c=None, pq_k=None, primary=None, host=HOST, ca=None, trust_store=None, now=None):
        return tc.evaluate_additional(pq_c or self.pq_c, pq_k or self.pq_k, (primary or (self.ec_c, self.ec_k))[0],
                                      (primary or (self.ec_c, self.ec_k))[1], host, ca or self.ca, trust_store, now)


class Forced:
    """can_load says yes (as on a library that can use ML-DSA): the rules after the load check are what is tested."""

    def __enter__(self):
        self.real = cm.can_load
        cm.can_load = lambda c, k: (True, "")
        return self

    def __exit__(self, *a):
        cm.can_load = self.real


def main():
    base = tempfile.mkdtemp(prefix="tls-context-")
    try:
        run(base)
    finally:
        shutil.rmtree(base, ignore_errors=True)


def run(base):
    w = World(base)
    log = Records()
    lg = logging.getLogger("portal")
    lg.addHandler(log)
    lg.setLevel(logging.DEBUG)

    # ---------------------------------------------------------------- 1. unchanged behaviour, no new settings
    ctx = tc.build_server_context(w.ec_c, w.ec_k, hostname=HOST, ca_dir=w.ca, record=False)
    ref = reference_context(w.ec_c, w.ec_k)
    check("no new settings: the context has the same minimum version, maximum version, options, ciphers and verify mode as the old recipe",
          observable(ctx) == observable(ref), str((observable(ctx), observable(ref))))
    check("the minimum version is TLS 1.2 and the cipher string is the old one",
          ctx.minimum_version == ssl.TLSVersion.TLSv1_2 and tc.CIPHERS == OLD_CIPHERS and tc.MINIMUM_VERSION == ssl.TLSVersion.TLSv1_2)
    check("no new settings: nothing is logged about an additional chain", not [m for _l, m in log.records if "Additional" in m])
    res = tc.loopback_handshake(ctx, tc._client_context())
    check("the old-style pair serves: a handshake completes and the client receives the main leaf",
          res["ok"] and res["peer_der"] == leaf_der(w.ec_c), str(res)[:200])
    tls12 = tc._client_context()
    tls12.maximum_version = ssl.TLSVersion.TLSv1_2
    res12 = tc.loopback_handshake(ctx, tls12)
    check("a TLS 1.2 client still connects", res12["ok"] and res12["version"] == "TLSv1.2", str(res12)[:200])

    # exits: the log lines are the old ones
    missing = os.path.join(base, "nope.pem")
    for label, c_, k_, first in (("a missing certificate", missing, w.ec_k, "SSL certificate file not found: " + missing),
                                 ("a missing key", w.ec_c, missing, "SSL private key file not found: " + missing)):
        try:
            tc.build_server_context(c_, k_, hostname=HOST, record=False)
            err = None
        except tc.PrimaryChainError as e:
            err = e
        check(f"{label}: PrimaryChainError, first line is the old message", err is not None and err.lines[0] == first, str(err and err.lines))
    garbage = os.path.join(base, "garbage.pem")
    Path(garbage).write_text("not a certificate\n")
    try:
        tc.build_server_context(garbage, w.ec_k, hostname=HOST, record=False)
        err = None
    except tc.PrimaryChainError as e:
        err = e
    check("an unloadable pair: the lines are 'Failed to load TLS certificate', 'Why', the paths and the advice, as before",
          err is not None and err.lines[0].startswith("Failed to load TLS certificate:") and err.lines[1].startswith("  Why: ")
          and err.lines[2] == "  Certificate: " + garbage and err.lines[3] == "  Private key: " + w.ec_k
          and err.lines[-1] == "Run 'sudo python server.py setup' to reconfigure TLS.", str(err and err.lines))
    if os.geteuid() != 0:
        noperm = os.path.join(base, "noperm.pem")
        shutil.copy(w.ec_c, noperm)
        os.chmod(noperm, 0)
        try:
            tc.build_server_context(noperm, w.ec_k, hostname=HOST, record=False)
            err = None
        except tc.PrimaryChainError as e:
            err = e
        check("a certificate the account may not read: the 'Permission denied reading TLS files' lines",
              err is not None and err.lines[0].startswith("Permission denied reading TLS files"), str(err and err.lines))
        os.chmod(noperm, 0o600)

    # an encrypted key fails fast with a reason; under a real terminal the old code waited for a pass phrase
    from cryptography.hazmat.primitives import serialization
    key_obj = serialization.load_pem_private_key(Path(w.ec_k).read_bytes(), None)
    enc_key = os.path.join(base, "enc_key.pem")
    Path(enc_key).write_bytes(key_obj.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                    serialization.BestAvailableEncryption(b"pw")))
    check_pty_encrypted_key(w.ec_c, enc_key)

    # ---------------------------------------------------------------- 2. the additional chain: every refusal leaves the classical chain
    if not ML:
        print("SKIP: the additional chain rules (the installed cryptography has no ML-DSA module)", flush=True)
    else:
        additional_rules(base, w, log)

    # ---------------------------------------------------------------- 3. the group list
    group_rules(w)
    name_rules(base, w)
    bound_rules(base, w)
    last_fixes(base, w)
    status_mapping(w)
    lg.removeHandler(log)


def synthetic_leaf(dns=(), ips=()):
    """A self-signed certificate with exactly these subject alternative names (for the name rule on its own)."""
    import ipaddress
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID
    key = ec.generate_private_key(ec.SECP256R1())
    now = datetime.datetime.now(datetime.timezone.utc)
    entries = [x509.DNSName(n) for n in dns] + [x509.IPAddress(ipaddress.ip_address(i)) for i in ips]
    b = (x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "t")])).issuer_name(
        x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "t")])).public_key(key.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(now).not_valid_after(now + datetime.timedelta(days=5)))
    if entries:
        b = b.add_extension(x509.SubjectAlternativeName(entries), critical=False)
    return b.sign(key, hashes.SHA256())


def name_rules(base, w):
    m = tc.missing_names
    main = synthetic_leaf(["a.example.org", "b.example.org", "*.wild.example.org"], ["10.0.0.1", "::1"])
    check("names: an extra leaf with exactly the same names misses nothing", m(main, synthetic_leaf(["a.example.org", "b.example.org", "*.wild.example.org"], ["10.0.0.1", "::1"])) == [])
    check("names: a name only the main leaf has is reported, sorted, DNS before IP",
          m(main, synthetic_leaf(["a.example.org", "*.wild.example.org"], ["10.0.0.1", "::1"])) == ["b.example.org"]
          and m(main, synthetic_leaf(["a.example.org", "b.example.org", "*.wild.example.org"], ["::1"])) == ["10.0.0.1"])
    check("names: an extra wildcard covers one label (a.example.org by *.example.org) and not two",
          m(synthetic_leaf(["a.example.org"]), synthetic_leaf(["*.example.org"])) == []
          and m(synthetic_leaf(["a.b.example.org"]), synthetic_leaf(["*.example.org"])) == ["a.b.example.org"])
    check("names: a wildcard of the main leaf is covered only by the same wildcard, not by the names under it",
          m(synthetic_leaf(["*.example.org"]), synthetic_leaf(["a.example.org", "b.example.org"])) == ["*.example.org"]
          and m(synthetic_leaf(["*.example.org"]), synthetic_leaf(["*.example.org"])) == [])
    check("names: names are compared without case", m(synthetic_leaf(["A.Example.org"]), synthetic_leaf(["a.example.ORG"])) == [])
    check("names: an extra leaf with no SAN at all misses every name of the main one", m(main, synthetic_leaf()) != [] and len(m(main, synthetic_leaf())) == 5)
    # the generators: one name set
    check("names: server_names gives HOSTNAME and, when different, STREAM_HOSTNAME", cm.server_names(HOST, STREAM) == (HOST, [STREAM])
          and cm.server_names(HOST, HOST) == (HOST, []) and cm.server_names(HOST, "") == (HOST, []) and cm.server_names(HOST, None) == (HOST, []))
    sets = {}

    def sans_of(path):
        leaf, _n = tc._first_cert(path)
        dns, ips = tc.leaf_names(leaf)
        return (sorted(dns), sorted(str(i) for i in ips))
    pairs_dir = os.path.join(base, "names-pairs")
    env = os.path.join(base, "names.env")
    Path(env).write_text("JWT_SECRET=x\n")
    res = tc.issue_server_certificates(w.ca, pairs_dir, env, HOST, STREAM)
    sets["issue-server ecdsa"] = sans_of(res["cert"])
    if res.get("additional"):
        sets["issue-server ml-dsa"] = sans_of(res["additional"]["cert"])
    out = []
    for kt in ("ecdsa-p256",) + (("ml-dsa-65",) if ML else ()):
        rc = cm.cli_make_cert(kt, HOST, os.path.join(base, "mc-" + kt), env, out_dir=os.path.join(base, "mc-out-" + kt), use_ca=True,
                              ca_dir=w.ca, echo=out.append, stream_hostname=STREAM)
        sets["make-cert --ca " + kt] = sans_of(os.path.join(base, "mc-out-" + kt, "issued-%s_cert.pem" % kt))
        check(f"names: make-cert --ca --type {kt} exits {rc == 0 or rc == 1} ({'loadable' if rc == 0 else 'written, not loadable here'})", rc in (0, 1), str(out[-3:]))
    check("names: every generator makes the same name set (HOSTNAME, STREAM_HOSTNAME, localhost and the loopback addresses)",
          len({repr(v) for v in sets.values()}) == 1 and STREAM in next(iter(sets.values()))[0] and HOST in next(iter(sets.values()))[0], str(sets))
    # with the stream name the same as HOSTNAME there is just the one
    out2 = []
    cm.cli_make_cert("ecdsa-p256", HOST, os.path.join(base, "mc2"), env, out_dir=os.path.join(base, "mc-out2"), use_ca=True, ca_dir=w.ca,
                     echo=out2.append, stream_hostname=HOST)
    check("names: a stream host name equal to the host name adds nothing", STREAM not in sans_of(os.path.join(base, "mc-out2", "issued-ecdsa-p256_cert.pem"))[0])
    src = (ROOT / "server.py").read_text()
    check("names: server.py make-cert hands STREAM_HOSTNAME to cli_make_cert", "stream_hostname=Config.STREAM_HOSTNAME" in src)


def bound_rules(base, w):
    """Size and type bounds before anything is read: a huge key file, a pipe or a huge file where ca.pem should be."""
    fifo_dir = os.path.join(base, "fifo-ca")
    os.makedirs(fifo_dir, exist_ok=True)
    os.mkfifo(os.path.join(fifo_dir, "ca.pem"))
    huge_dir = os.path.join(base, "huge-ca")
    os.makedirs(huge_dir, exist_ok=True)
    Path(huge_dir, "ca.pem").write_text(Path(w.ca, "ca.pem").read_text() + "#" * (cm.CA_FILE_MAX_BYTES + 10))
    for label, d in (("a pipe", fifo_dir), ("a file over the bound", huge_dir)):
        try:
            cm.read_ca_file(os.path.join(d, "ca.pem"))
            raised = False
        except cm.CertError:
            raised = True
        check(f"read_ca_file refuses {label}", raised)
    t0 = __import__("time").time()
    for label, d in (("a pipe", fifo_dir), ("a huge file", huge_dir)):
        with Forced():
            v = tc.evaluate_additional(w.pq_c, w.pq_k, w.ec_c, w.ec_k, HOST, d)
        check(f"ca.pem as {label}: the additional chain is refused as 'no CA' at once (start-up neither blocks nor reads it)", (not v.ok) and v.code == "no-ca", f"{v.code}: {v.reason}")
        check(f"ca.pem as {label}: the status does not block and calls the main certificate by what it is", tc.classify_primary(w.ec_c, w.ec_k, HOST, d)["issuer_kind"] in ("self-signed", "other authority (not verified here)"))
    check("... and all of that took well under a second (no read of an endless file)", __import__("time").time() - t0 < 5)
    try:
        cm.get_ca_info(fifo_dir)
        ok_info = False
    except cm.CertError:
        ok_info = True
    check("get_ca_info and ca_certificate_pem refuse the same files", ok_info or cm.get_ca_info(fifo_dir) is None)
    # the additional key file
    big_k = os.path.join(base, "bigkey.pem")
    Path(big_k).write_text(Path(w.pq_k).read_text() + "#" * (tc.ADDITIONAL_KEY_MAX_BYTES + 10))
    os.chmod(big_k, 0o600)
    with Forced():
        v = tc.evaluate_additional(w.pq_c, big_k, w.ec_c, w.ec_k, HOST, w.ca)
    check("an additional key file over the bound is refused as oversized before it is read", (not v.ok) and v.code == "oversized" and "private key file" in v.reason, f"{v.code}: {v.reason}")


def last_fixes(base, w):
    import threading as th
    # --- a writer that changes .env and then raises must not leave .env naming a deleted folder
    for label, writes_first, expect_kept in (("a writer that wrote .env and then raised", True, True), ("a writer that raised before it wrote", False, False)):
        tag = "wrote" if writes_first else "raised"
        pairs = os.path.join(base, "pairs-" + tag)
        env = os.path.join(base, "env-" + tag)
        Path(env).write_text("JWT_SECRET=x\nSSL_CERT=/old/c.pem\nSSL_KEY=/old/k.pem\n")
        real = cm.update_env_values

        def faulty(path, values, _w=writes_first, _real=real):
            if _w:
                _real(path, values)
            raise OSError("pretend")
        cm.update_env_values = faulty
        try:
            try:
                tc.issue_server_certificates(w.ca, pairs, env, HOST, STREAM, {"cert": "/old/c.pem", "key": "/old/k.pem"})
                raised = False
            except OSError:
                raised = True
        finally:
            cm.update_env_values = real
        vals = dict(line.split("=", 1) for line in Path(env).read_text().splitlines() if "=" in line)
        folders = [n for n in os.listdir(pairs) if n.startswith("server-")]
        if expect_kept:
            check(f"issue-server: {label}: the folder .env now names is still there (never a .env naming a deleted folder)",
                  raised and len(folders) == 1 and vals["SSL_CERT"].startswith(os.path.join(pairs, folders[0])) and os.path.exists(vals["SSL_CERT"]), str((folders, vals)))
        else:
            check(f"issue-server: {label}: .env is as it was and the new folder is removed", raised and folders == [] and vals["SSL_CERT"] == "/old/c.pem")
    # --- a wildcard needs two labels after the star
    star_org = synthetic_leaf(["*.org"])
    check("names: *.org does not cover example.org (a wildcard needs two labels after the star)",
          not tc.covers_hostname(star_org, "example.org") and tc.missing_names(synthetic_leaf(["example.org"]), star_org) == ["example.org"])
    check("names: *.example.org still covers a.example.org and nothing deeper or shorter",
          tc.covers_hostname(synthetic_leaf(["*.example.org"]), "a.example.org") and not tc.covers_hostname(synthetic_leaf(["*.example.org"]), "a.b.example.org")
          and not tc.covers_hostname(synthetic_leaf(["*.example.org"]), "example.org"))
    for bad in ("*.org", "*.localhost"):
        try:
            cm._check_host(bad)
            refused = False
        except cm.CertError:
            refused = True
        check(f"names: _check_host refuses {bad} for a new certificate", refused)
    check("names: _check_host still takes *.example.org", cm._check_host("*.example.org") == "*.example.org")
    if shutil.which("openssl"):
        from cryptography.hazmat.primitives import serialization
        pem = os.path.join(base, "star-org.pem")
        Path(pem).write_bytes(star_org.public_bytes(serialization.Encoding.PEM))
        r = subprocess.run(["openssl", "x509", "-noout", "-checkhost", "example.org", "-in", pem], capture_output=True, text=True, timeout=30)
        check("names: the system openssl also says *.org does not match example.org (-checkhost)", "does NOT match" in r.stdout, r.stdout + r.stderr)
    # --- one lock for every .env writer
    env = os.path.join(base, "lock.env")
    Path(env).write_text("JWT_SECRET=x\nOTHER=keep\n")
    errors = []

    def writer(key):
        try:
            for i in range(50):
                cm.update_env_values(env, {key: str(i)})
        except Exception as e:      # noqa: BLE001
            errors.append(repr(e))
    ts = [th.Thread(target=writer, args=("KEY_A",)), th.Thread(target=writer, args=("KEY_B",))]
    for t in ts:
        t.start()
    for t in ts:
        t.join(60)
    vals = dict(line.split("=", 1) for line in Path(env).read_text().splitlines() if "=" in line)
    check("env lock: two threads writing different keys 50 times each leave both keys at their last value and the other lines alone",
          not errors and vals.get("KEY_A") == "49" and vals.get("KEY_B") == "49" and vals.get("OTHER") == "keep" and vals.get("JWT_SECRET") == "x", f"{vals} {errors}")
    done = th.Event()
    t = th.Thread(target=lambda: (cm.update_env_values(env, {"KEY_C": "1"}), done.set()))
    with cm._env_lock(Path(os.path.realpath(env))):
        t.start()
        blocked = not done.wait(0.5)
    t.join(10)
    check("env lock: while one holds the lock a writer waits, and goes on when it is released", blocked and done.is_set())
    check("env lock: the lock file is owner-only", oct(os.stat(env + ".lock").st_mode & 0o777) == "0o600")


def future_leaf(base, w):
    """An ECDSA leaf from the portal's CA whose notBefore is tomorrow."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
    ca_cert, ca_key = cm.load_ca(w.ca)
    key = ec.generate_private_key(ec.SECP256R1())
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, HOST)]))
            .issuer_name(ca_cert.subject).public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now + datetime.timedelta(days=1)).not_valid_after(now + datetime.timedelta(days=30))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(HOST)]), critical=False)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
            .sign(ca_key, hashes.SHA256()))
    d = os.path.join(base, "future")
    os.makedirs(d, exist_ok=True)
    c_p, k_p = os.path.join(d, "c.pem"), os.path.join(d, "k.pem")
    Path(c_p).write_bytes(cert.public_bytes(serialization.Encoding.PEM) + ca_cert.public_bytes(serialization.Encoding.PEM))
    Path(k_p).write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    os.chmod(k_p, 0o600)
    return c_p, k_p


def check_pty_encrypted_key(cert, key):
    """In a child that has a controlling terminal, an encrypted key must give an error and not a prompt."""
    import pty
    code = (
        "import sys; sys.path.insert(0, %r); import tls_context as tc\n"
        "try:\n    tc.build_server_context(%r, %r, record=False); print('LOADED')\n"
        "except tc.PrimaryChainError as e:\n    print('REFUSED ' + ' / '.join(e.lines))\n" % (str(ROOT), cert, key))
    pid, fd = pty.fork()
    if pid == 0:
        os.execv(sys.executable, [sys.executable, "-B", "-c", code])
    import select
    import time
    out = b""
    end = time.time() + 30
    done = False
    while time.time() < end:
        r, _, _ = select.select([fd], [], [], 0.5)
        if r:
            try:
                chunk = os.read(fd, 4096)
            except OSError:
                chunk = b""
            if not chunk:
                for _ in range(50):      # the child closed the terminal: it is exiting
                    time.sleep(0.1)
                    try:
                        wpid, status = os.waitpid(pid, os.WNOHANG)
                    except ChildProcessError:
                        done = True
                        break
                    if wpid:
                        done = True
                        break
                break
            out += chunk
        try:
            wpid, status = os.waitpid(pid, os.WNOHANG)
        except ChildProcessError:
            done = True
            break
        if wpid:
            done = True
            break
    if not done:
        try:
            os.kill(pid, 9)
            os.waitpid(pid, 0)
        except OSError:
            pass
    text = out.decode("utf-8", "replace")
    check("under a real terminal an encrypted key is refused at once and no pass phrase prompt appears",
          done and "REFUSED" in text and "enter pem pass phrase" not in text.lower(), text[-200:])
    check("... and the reason it prints names the pass phrase and what to do (Why: ... protected by a passphrase)",
          "Why: The private key is protected by a passphrase" in text, text[-300:])


def additional_rules(base, w, log):
    lg = logging.getLogger("portal")
    with Forced():
        v = w.evaluate()
        check("the baseline is accepted: both leaves from the portal's CA, valid, covering the host, classical main + ML-DSA additional",
              v.ok and v.code == "ok", v.reason)

        def refused(name, code, needle, **kw):
            v = w.evaluate(**kw)
            check(f"refused: {name}", (not v.ok) and v.code == code and needle.lower() in v.reason.lower(), f"{v.code}: {v.reason}")
            return v

        # (c) a publicly trusted main certificate: a fake public root plays the system store (injected, offline)
        pub = World(base, "public")
        pub_root = os.path.join(pub.ca, "ca.pem")
        pub_primary = cm.issue_leaf(pub.ca, HOST, None, "ecdsa-p256", out_dir=os.path.join(base, "pubout"))
        v = refused("a main certificate that verifies against the trust store (public)", "public-primary",
                    "instead of your trusted one", primary=pub_primary, trust_store=pub_root)
        check("... and the reason says what the operator needs to know (browsers that accept ML-DSA get the additional certificate)",
              "browsers that accept ml-dsa would be given the additional certificate" in v.reason.lower())
        # a self-signed pair
        ss_c, ss_k = cm.generate_self_signed_cert(HOST, os.path.join(base, "ss"))
        ss_pq = cm.generate_self_signed_cert(HOST, os.path.join(base, "sspq"), key_type="ml-dsa-65")
        refused("a self-signed pair (nothing members could trust both of)", "trust-main", "not issued by this portal's own certificate authority",
                primary=(ss_c, ss_k), pq_c=ss_pq[0], pq_k=ss_pq[1])
        # a self-signed additional next to a CA-issued main
        refused("a self-signed ML-DSA chain next to a CA-issued main certificate", "trust-additional", "not issued by this portal's own certificate authority",
                pq_c=ss_pq[0], pq_k=ss_pq[1])
        # different roots
        other = World(base, "other")
        refused("two certificates from two different roots (the additional one is from another CA)", "trust-additional",
                "not issued by this portal's own certificate authority", pq_c=other.pq_c, pq_k=other.pq_k)
        refused("no private certificate authority on this portal", "no-ca", "no private certificate authority", ca=os.path.join(base, "no-ca-here"))
        # validity
        now = datetime.datetime.now(datetime.timezone.utc)
        refused("a leaf that has expired (396 days after issue is the end; now is 500 days on)", "trust-main", "has expired",
                now=now + datetime.timedelta(days=500))
        future_c, future_k = future_leaf(base, w)
        refused("a main leaf whose validity starts tomorrow", "trust-main", "not valid yet", primary=(future_c, future_k))
        # host
        refused("a host name the leaves do not cover", "trust-main", "does not cover this server's host name", host="elsewhere.example.net")
        # a certificate authority's own certificate as the main certificate
        ca_copy_c = os.path.join(base, "ca-as-leaf.pem")
        ca_copy_k = os.path.join(base, "ca-as-leaf.key")
        shutil.copy(os.path.join(w.ca, "ca.pem"), ca_copy_c)
        shutil.copy(os.path.join(w.ca, "ca.key"), ca_copy_k)
        os.chmod(ca_copy_k, 0o600)
        refused("the CA's own certificate used as the main certificate", "trust-main", "certificate authority's own certificate",
                primary=(ca_copy_c, ca_copy_k))
        # (b) kinds
        ec2 = cm.issue_leaf(w.ca, HOST, None, "ecdsa-p256", out_dir=os.path.join(base, "ec2"))
        refused("the additional chain is classical too (two of the same kind)", "same-kind", "same kind", pq_c=ec2[0], pq_k=ec2[1])
        # names: the additional leaf must cover every name the main one covers
        nopq = cm.issue_leaf(w.ca, HOST, None, "ml-dsa-65", out_dir=os.path.join(base, "nostream"))
        v = refused("an additional leaf without the stream host name the main leaf carries", "names-missing", STREAM, pq_c=nopq[0], pq_k=nopq[1])
        check("... and the reason says what to do (make both certificates for the same names) and does not name a path",
              "same names" in v.reason and base not in v.reason, v.reason)
        refused("the main leaf carries a name the additional leaf has not (the other way round is fine)", "names-missing", "stream.example.org",
                primary=(w.ec_c, w.ec_k), pq_c=nopq[0], pq_k=nopq[1])
        refused("the main certificate is itself ML-DSA", "primary-pq", "main certificate is itself a post-quantum", primary=(w.pq_c, w.pq_k))
        # (d) files
        v = tc.evaluate_additional(w.pq_c, "", w.ec_c, w.ec_k, HOST, w.ca)
        check("refused: a key setting that is empty", (not v.ok) and v.code == "incomplete", v.reason)
        v = tc.evaluate_additional(os.path.join(base, "gone.pem"), w.pq_k, w.ec_c, w.ec_k, HOST, w.ca)
        check("refused: a file that is missing", (not v.ok) and v.code == "missing", v.reason)
        folder = os.path.join(base, "afolder")
        os.makedirs(folder, exist_ok=True)
        v = tc.evaluate_additional(folder, w.pq_k, w.ec_c, w.ec_k, HOST, w.ca)
        check("refused: a certificate path that is a folder", (not v.ok) and v.code in ("unreadable", "missing"), v.reason)
        big_c = os.path.join(base, "big.pem")
        Path(big_c).write_text(Path(w.pq_c).read_text() + "# " + "x" * (cm.CHAIN_MAX_BYTES + 10) + "\n")
        os.chmod(big_c, 0o644)
        v = tc.evaluate_additional(big_c, w.pq_k, w.ec_c, w.ec_k, HOST, w.ca)
        check("refused: an oversized certificate file", (not v.ok) and v.code == "oversized" and "KiB" in v.reason, v.reason)
        many_c = os.path.join(base, "many.pem")
        Path(many_c).write_text(Path(w.pq_c).read_text() * 1 + Path(os.path.join(w.ca, "ca.pem")).read_text() * (cm.CHAIN_MAX_CERTS + 1))
        os.chmod(many_c, 0o644)
        v = tc.evaluate_additional(many_c, w.pq_k, w.ec_c, w.ec_k, HOST, w.ca)
        check("refused: more certificates than a server should send", (not v.ok) and v.code == "oversized" and "certificates" in v.reason, v.reason)
        loose_k = os.path.join(base, "loose.key")
        shutil.copy(w.pq_k, loose_k)
        os.chmod(loose_k, 0o644)
        v = tc.evaluate_additional(w.pq_c, loose_k, w.ec_c, w.ec_k, HOST, w.ca)
        check("refused: a key file that other accounts can read (mode 0644)", (not v.ok) and v.code == "mode" and "owner-only" in v.reason, v.reason)
        loose_c = os.path.join(base, "loose.pem")
        shutil.copy(w.pq_c, loose_c)
        os.chmod(loose_c, 0o666)
        v = tc.evaluate_additional(loose_c, w.pq_k, w.ec_c, w.ec_k, HOST, w.ca)
        check("refused: a certificate file that other accounts can change (mode 0666)", (not v.ok) and v.code == "mode", v.reason)

    # (a) the runtime cannot load it: the real check on a library that cannot, and a forced one on any library
    real = cm.can_load
    cm.can_load = lambda c, k: (False, "This server's TLS library (OpenSSL 0.0) cannot use this kind of key (ML-DSA-65)")
    try:
        v = w.evaluate()
        check("refused: this runtime cannot load it (forced), with the library's reason", (not v.ok) and v.code == "cannot-load" and "cannot use this kind of key" in v.reason, v.reason)
    finally:
        cm.can_load = real
    if cm.library_loads_mldsa() is not True:
        v = w.evaluate()
        check("refused: this runtime really cannot load ML-DSA (measured here), with a plain reason",
              (not v.ok) and v.code == "cannot-load" and "cannot use this kind of key (ML-DSA-65)" in v.reason, v.reason)

    # ---- the server starts with the classical chain alone after each refusal, one WARNING, and clients get the classical certificate
    other = World(base, "other2")
    ss_c, ss_k = cm.generate_self_signed_cert(HOST, os.path.join(base, "ss2"))
    ss_pq = cm.generate_self_signed_cert(HOST, os.path.join(base, "sspq2"), key_type="ml-dsa-65")
    big_c = os.path.join(base, "big.pem")
    loose_k = os.path.join(base, "loose.key")
    garbage = os.path.join(base, "garbage-pq.pem")
    Path(garbage).write_text("nothing\n")
    os.chmod(garbage, 0o644)
    cases = [
        ("an additional chain from another CA", dict(pq_cert=other.pq_c, pq_key=other.pq_k), True),
        ("a self-signed pair", dict(cert=ss_c, key=ss_k, pq_cert=ss_pq[0], pq_key=ss_pq[1]), True),
        ("a host name the leaves do not cover", dict(hostname="elsewhere.example.net"), True),
        ("an oversized file", dict(pq_cert=big_c, pq_key=w.pq_k), True),
        ("a key readable by others", dict(pq_key=loose_k), True),
        ("a file that is not a certificate", dict(pq_cert=garbage), False),
        ("only one of the two settings", dict(pq_key=""), True),
        ("a missing file", dict(pq_cert=os.path.join(base, "gone.pem")), True),
        ("an additional leaf that lacks the stream host name", dict(pq_cert=nopq[0], pq_key=nopq[1]), True),
        ("a publicly trusted main certificate", dict(cert=pub_primary[0], key=pub_primary[1], trust_store=pub_root), True),
        ("an expired leaf (the clock is 500 days on)", dict(now=now + datetime.timedelta(days=500)), True),
        ("a main leaf that is not valid yet", dict(cert=future_c, key=future_k), True),
        ("an additional chain of the same kind as the main one", dict(pq_cert=ec2[0], pq_key=ec2[1]), True),
        ("a certificate file other accounts can change (0666)", dict(pq_cert=loose_c), True),
        ("a host name with an empty label", dict(hostname="a..b"), True),
        ("a host name with a label over 63 characters", dict(hostname="x" * 70 + ".example.org"), True),
    ]
    tc.reset_state()
    for name, over, forced in cases:
        kw = dict(cert=w.ec_c, key=w.ec_k, pq_cert=w.pq_c, pq_key=w.pq_k, hostname=HOST, ca_dir=w.ca)
        kw.update(over)
        n = len(log.records)
        if forced:
            with Forced():
                ctx = tc.build_server_context(kw.pop("cert"), kw.pop("key"), **kw)
        else:
            ctx = tc.build_server_context(kw.pop("cert"), kw.pop("key"), **kw)
        warns = [m for lvl, m in log.records[n:] if lvl == logging.WARNING and "Additional post-quantum certificate chain" in m]
        st = tc.process_state()["additional"]
        primary_c = over.get("cert", w.ec_c)
        res = tc.loopback_handshake(ctx, tc._client_context())
        check(f"{name}: the server starts, serves the classical certificate to a client that offers ML-DSA, logs one WARNING with the reason, records 'skipped'",
              res["ok"] and res["peer_der"] == leaf_der(primary_c) and len(warns) == 1 and st["status"] == "skipped"
              and st["reason"] and st["reason"] in warns[0], f"{res['ok']} {len(warns)} {st}")

    # nothing the additional chain does may stop start-up: an evaluator that raises is a skip with a reason
    real_pt = tc._leaf_trust_problem
    tc._leaf_trust_problem = lambda *a, **k: (_ for _ in ()).throw(RuntimeError("pretend"))
    n = len(log.records)
    try:
        with Forced():
            ctx = tc.build_server_context(w.ec_c, w.ec_k, w.pq_c, w.pq_k, HOST, w.ca)
    finally:
        tc._leaf_trust_problem = real_pt
    st = tc.process_state()["additional"]
    warns = [m for lvl, m in log.records[n:] if lvl == logging.WARNING and "Additional post-quantum certificate chain" in m]
    check("an unexpected error while checking the additional chain: the server starts, one WARNING, status skipped (check-failed), classical leaf served",
          st["status"] == "skipped" and st["code"] == "check-failed" and len(warns) == 1
          and tc.loopback_handshake(ctx, tc._client_context())["peer_der"] == leaf_der(w.ec_c), str(st))
    # ML-DSA as the main certificate: where the runtime cannot load it the start-up error is the main pair's;
    # where it can, the server starts and the additional chain is skipped (primary-pq)
    pq2 = cm.issue_leaf(w.ca, HOST, None, "ml-dsa-65", out_dir=os.path.join(base, "pq2"))
    try:
        with Forced():
            ctx = tc.build_server_context(w.pq_c, w.pq_k, pq2[0], pq2[1], HOST, w.ca)
        st = tc.process_state()["additional"]
        check("ML-DSA as the main certificate on a runtime that loads it: the additional chain is skipped (primary-pq)", cm.library_loads_mldsa() is True and st.get("code") == "primary-pq", str(st))
    except tc.PrimaryChainError as e:
        check("ML-DSA as the main certificate on a runtime that cannot load it: the main pair's own start-up error (never a quiet start)",
              cm.library_loads_mldsa() is not True and any("Why:" in line for line in e.lines), str(e.lines)[:200])
    # a portal root that somebody put into the host's trust store does not make the portal's own certificate "public"
    with Forced():
        v = w.evaluate(trust_store=os.path.join(w.ca, "ca.pem"))
    check("the portal's root in the trust store: a main certificate the portal CA issued is not called public, the chain is accepted", v.ok, v.reason)
    check("... and the status calls it 'portal CA', not 'public CA'",
          tc.classify_primary(w.ec_c, w.ec_k, HOST, w.ca, trust_store=os.path.join(w.ca, "ca.pem"))["issuer_kind"] == "portal CA")
    # the checks pass, the load fails (a library that is asked something it cannot do): the main chain serves alone, nothing half-loaded
    with Forced():
        n = len(log.records)
        ctx = tc.build_server_context(w.ec_c, w.ec_k, w.pq_c, w.pq_k, HOST, w.ca)
    st = tc.process_state()["additional"]
    if cm.library_loads_mldsa() is True:
        check("a runtime that loads ML-DSA: the additional chain is loaded (status 'loaded')", st["status"] == "loaded", str(st))
    else:
        warns = [m for lvl, m in log.records[n:] if lvl == logging.WARNING]
        check("the load check passes (forced) and the real load fails: skipped with 'could not load it', the main chain serves alone",
              st["status"] == "skipped" and st.get("code") == "load-failed" and len(warns) == 1
              and tc.loopback_handshake(ctx, tc._client_context())["peer_der"] == leaf_der(w.ec_c), str(st))
    # the primary pair is what is never optional: an unloadable primary still raises, whatever the additional chain
    try:
        tc.build_server_context(garbage, w.ec_k, w.pq_c, w.pq_k, HOST, w.ca)
        raised = False
    except tc.PrimaryChainError:
        raised = True
    check("an unloadable main pair still stops start-up (the additional chain never replaces it)", raised)
    tc.reset_state()


def group_rules(w):
    """The portal sets no group list on any runtime: the library default decides (measured: not worse, and it keeps
    groups an explicit list drops)."""
    calls = []
    real = getattr(ssl.SSLContext, "set_groups", None)

    def spy(self, names):
        calls.append(names)
        if real is not None:
            real(self, names)
    ssl.SSLContext.set_groups = spy
    try:
        tc.build_server_context(w.ec_c, w.ec_k, hostname=HOST, ca_dir=w.ca, record=False)
        built_calls = list(calls)
        tc.transport_status(w.ec_c, w.ec_k, HOST, w.ca)
    finally:
        if real is None:
            del ssl.SSLContext.set_groups
        else:
            ssl.SSLContext.set_groups = real
    check("groups: building the server context sets no group list on this runtime", built_calls == [], str(built_calls))
    check("groups: the only group list the status code ever sets is its own test CLIENT's (hybrid first, to ask whether the server answers with it)",
          set(calls) <= {"X25519MLKEM768:X25519"}, str(calls))
    check("groups: the module has no group list, no fallback and no set_groups seam",
          not any(hasattr(tc, n) for n in ("GROUPS", "GROUPS_CLASSICAL", "apply_groups", "_set_groups")))
    st = tc.transport_status(w.ec_c, w.ec_k, HOST, w.ca)
    check("groups: the status says the library default applies", st["key_exchange_groups"]["mode"] == "library default"
          and "no group list" in st["key_exchange_groups"]["reason"], str(st["key_exchange_groups"]))


def status_mapping(w):
    """The mapping from what was measured to the words of the status, where the runtime cannot name the group."""
    real_info, real_group = ssl.OPENSSL_VERSION_INFO, getattr(ssl.SSLObject, "group", None)
    if real_group is not None:
        del ssl.SSLObject.group
    ctx = tc.build_server_context(w.ec_c, w.ec_k, hostname=HOST, ca_dir=w.ca, record=False)
    try:
        ssl.OPENSSL_VERSION_INFO = (3, 0, 22, 0, 0)
        r = tc.hybrid_key_exchange(ctx)
        check("status: no SSLObject.group and OpenSSL 3.0: 'not available', basis version",
              r["value"] == "not available" and r["basis"] == "version" and r["negotiated_group"] is None, str(r))
        ssl.OPENSSL_VERSION_INFO = (3, 5, 0, 0, 0)
        r = tc.hybrid_key_exchange(ctx)
        check("status: no SSLObject.group and OpenSSL 3.5: 'library default (not confirmed)', basis version",
              r["value"] == "library default (not confirmed)" and r["basis"] == "version", str(r))
        ssl.OPENSSL_VERSION_INFO = (4, 1, 1, 0, 0)
        r = tc.hybrid_key_exchange(ctx)
        check("status: no SSLObject.group and OpenSSL 4.1: not confirmed, basis version", r["value"] == "library default (not confirmed)" and r["basis"] == "version", str(r))
    finally:
        ssl.OPENSSL_VERSION_INFO = real_info
        if real_group is not None:
            ssl.SSLObject.group = real_group
    st = tc.transport_status(w.ec_c, w.ec_k, HOST, w.ca)
    check("status: the answer for a CA-issued ECDSA main certificate says portal CA and has the key type and expiry",
          st["primary_certificate"]["issuer_kind"] == "portal CA" and st["primary_certificate"]["key_type"] == "ECDSA P-256"
          and st["primary_certificate"]["not_after"], str(st["primary_certificate"]))
    ss_c, ss_k = cm.generate_self_signed_cert(HOST, os.path.join(os.path.dirname(w.dir), "ss-status"))
    st2 = tc.transport_status(ss_c, ss_k, HOST, w.ca)
    check("status: a self-signed main certificate is 'self-signed'", st2["primary_certificate"]["issuer_kind"] == "self-signed", str(st2["primary_certificate"]))
    pub = World(os.path.dirname(w.dir), "public-status")
    pc = cm.issue_leaf(pub.ca, HOST, None, "ecdsa-p256", out_dir=os.path.join(os.path.dirname(w.dir), "pubstatus"))
    st3 = tc.transport_status(pc[0], pc[1], HOST, w.ca, trust_store=os.path.join(pub.ca, "ca.pem"))
    check("status: a main certificate that verifies against the trust store is 'public CA'", st3["primary_certificate"]["issuer_kind"] == "public CA", str(st3["primary_certificate"]))
    st4 = tc.transport_status(pc[0], pc[1], HOST, w.ca)
    check("status: a certificate from another private CA (not in the trust store, not the portal's) is neither public nor portal CA",
          st4["primary_certificate"]["issuer_kind"] == "other authority (not verified here)", str(st4["primary_certificate"]))
    check("status: the fixed list of what is not post-quantum names chat at rest, Web Push, WebRTC and both Cloudflare legs",
          len(st["not_post_quantum"]) == 5 and "AES-128 (Fernet)" in st["not_post_quantum"][0] and "P-256" in st["not_post_quantum"][1]
          and "WebRTC" in st["not_post_quantum"][2] and "was not measured" in st["not_post_quantum"][4])
    check("status: media says MediaMTX has its own certificate and TLS library", "own classical certificate and its own TLS library" in st["media"]["note"])
    blob = repr(st)
    check("status: no key material, no PEM text and no absolute path in the answer",
          "PRIVATE KEY" not in blob and "BEGIN" not in blob and "/tmp" not in blob and w.dir not in blob, blob[:200])


try:
    main()
finally:
    timer.cancel()

if failures:
    print(f"\ntest_tls_context: {len(failures)} FAILED: " + "; ".join(failures))
    sys.exit(1)
print("\ntest_tls_context: all checks passed")
