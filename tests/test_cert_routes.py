"""Certificate routes: a certificate this server cannot load is refused before anything is written, the private CA,
and who may do what.

The real app on a loopback test server with a temporary database (tests/grant_harness.py). The harness moves the
app's own file to a temporary folder, so the .env the routes write is a temporary one; Config.CERTS_DIR, SSL_CERT and
SSL_KEY are pointed at temporary files, Config.STAGE_MODE is on (no restart can happen), the Let's Encrypt calls are
replaced. Nothing here touches the checkout or the host.

Run: venv/bin/python -B tests/test_cert_routes.py
"""

import asyncio
import json
import logging
import os
import shutil
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import grant_harness as h  # noqa: E402
from grant_harness import check, server  # noqa: E402
import exit_guard  # noqa: E402
exit_guard.install(h.failures, "test_cert_routes")
import cert_manager as cm  # noqa: E402
import secevents  # noqa: E402
from cryptography.hazmat.primitives import serialization  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
J = {"Accept": "application/json"}
answers = []          # every body any /api/certs call returned, scanned for key material at the end


class Records(logging.Handler):
    def __init__(self):
        super().__init__(logging.DEBUG)
        self.lines = []

    def emit(self, record):
        try:
            self.lines.append(record.getMessage())
        except Exception:
            self.lines.append("?")


def tree(d):
    out = {}
    for p in sorted(Path(d).rglob("*")):
        out[str(p.relative_to(d))] = p.read_bytes() if p.is_file() else b"<dir>"
    return out


def plain():
    import aiohttp
    return aiohttp.ClientSession(cookie_jar=aiohttp.DummyCookieJar())


async def call(sess, method, url, **kw):
    kw.setdefault("headers", J)
    async with sess.request(method, url, **kw) as r:
        body = await r.read()
        answers.append((method, url, body))
        try:
            data = json.loads(body)
        except Exception:
            data = None
        return r.status, data, body


async def main():
    work = tempfile.mkdtemp(prefix="cert-routes-")
    env = await h.boot(names=("bob", "adm", "adm2", "mod"), superadmin=("adm",))
    db = env.db
    await db.set_user_role(env.uid["adm2"], "admin")
    await db.set_user_role(env.uid["mod"], "moderator")
    for n in ("adm2", "mod"):
        await env.sessions[n].close()
        env.sessions[n] = await h.login(env.base, n)
    adm, adm2, bob, mod = (env.sessions[n] for n in ("adm", "adm2", "bob", "mod"))
    base = env.base
    log = Records()
    for name in ("", "portal", "cert_manager"):
        logging.getLogger(name).addHandler(log)

    certs_dir = os.path.join(work, "certs")
    os.makedirs(certs_dir)
    live_cert, live_key = cm.generate_self_signed_cert("live.example.org", os.path.join(work, "live"))
    saved = (server.Config.DATA_CERTS_DIR, server.Config.SSL_CERT, server.Config.SSL_KEY, server.Config.STAGE_MODE,
             server.Config.HOSTNAME, server.Config.STREAM_HOSTNAME, server.Config.CA_DIR)
    check("the production defaults put everything new under data/ (data/certs and data/ca), not certs/",
          saved[0] == str(ROOT / "data" / "certs") and saved[6] == str(ROOT / "data" / "ca") and server.Config.CERTS_DIR == str(ROOT / "certs"))
    server.Config.DATA_CERTS_DIR, server.Config.SSL_CERT, server.Config.SSL_KEY = certs_dir, live_cert, live_key
    server.Config.CA_DIR = os.path.join(certs_dir, "ca")
    server.Config.STAGE_MODE = True
    server.Config.HOSTNAME, server.Config.STREAM_HOSTNAME = "live.example.org", "stream.example.org"
    env_file = Path(server.__file__).parent / ".env"
    check("the app's .env is in the temporary folder, not the checkout", str(env_file).startswith(tempfile.gettempdir()) and not str(env_file).startswith(str(ROOT)), str(env_file))
    env_seed = (f"JWT_SECRET={'x' * 40}\nSSL_CERT={live_cert}\nSSL_KEY={live_key}\nCERT_METHOD=selfsigned\n").encode()
    env_file.write_bytes(env_seed)

    def snapshot():
        return (tree(certs_dir), env_file.read_bytes(), tree(os.path.join(work, "live")))

    # material for the uploads
    mat = os.path.join(work, "mat")
    good_c, good_k = cm.generate_self_signed_cert("up.example.org", os.path.join(mat, "good"))
    mm_c, _ = cm.generate_self_signed_cert("mm.example.org", os.path.join(mat, "mm"))
    other_k = cm.generate_self_signed_cert("other.example.org", os.path.join(mat, "other"))[1]
    rd = lambda p: Path(p).read_text()
    bad_second = rd(good_c) + "-----BEGIN CERTIFICATE-----\nMIIBgarbagegarbage\n-----END CERTIFICATE-----\n"
    enc_pem = serialization.load_pem_private_key(Path(good_k).read_bytes(), None).private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.BestAvailableEncryption(b"pw")).decode()
    ml_ok = cm.mldsa_available()
    if ml_ok:
        ml_c, ml_k = cm.generate_self_signed_cert("ml.example.org", os.path.join(mat, "ml"), key_type="ml-dsa-65")
    loads_ml = bool(ml_ok and cm.library_loads_mldsa())

    up = f"{base}/api/certs/upload"
    refusals = [
        ("an encrypted private key", {"cert": rd(good_c), "key": enc_pem}),
        ("a certificate with the wrong key", {"cert": rd(mm_c), "key": rd(other_k)}),
        ("garbage in both fields", {"cert": "not a certificate", "key": "not a key"}),
        ("a valid leaf followed by a damaged certificate block (only the load check sees that)", {"cert": bad_second, "key": rd(good_k)}),
        ("a certificate field that is not text", {"cert": 5, "key": rd(good_k)}),
    ]
    if ml_ok and not loads_ml:
        refusals.insert(0, ("an ML-DSA pair (this server's OpenSSL 3.0 cannot load it)", {"cert": rd(ml_c), "key": rd(ml_k)}))
    elif ml_ok:
        refusals.insert(0, ("an ML-DSA pair (it loads here, but it cannot be the only certificate)", {"cert": rd(ml_c), "key": rd(ml_k)}))
    for name, body in refusals:
        before = snapshot()
        st, j, raw = await call(adm, "POST", up, json=body)
        check(f"upload: {name} is refused with 400 and a reason", st == 400 and j and j.get("error"), f"{st} {raw[:200]}")
        check(f"upload: ... and the certificate files, the live pair and .env are byte-identical afterwards", snapshot() == before)
        if "ML-DSA pair" in name and not loads_ml:
            check("upload: the refusal names the library and the key type in plain words",
                  f"This server's TLS library ({cm.tls_library_name()}) cannot use this kind of key (ML-DSA-65)" == j["error"], j["error"])
    # the staging folder never survives a refusal
    check("upload: no staging folder or temporary file is left in the certificate folder", not any(n.startswith(".") for n in os.listdir(certs_dir)), str(os.listdir(certs_dir)))

    # No rig needed: the load check is forced to say yes, as on a library that loads ML-DSA. The rule that ML-DSA is
    # never the server's main certificate must hold whatever the library says: upload, apply and self-signed.
    if ml_ok:
        real_can = cm.can_load
        cm.can_load = lambda c_, k_: (True, "")
        try:
            before = snapshot()
            st, j, raw = await call(adm, "POST", up, json={"cert": rd(ml_c), "key": rd(ml_k)})
            check("forced load-yes: upload of an ML-DSA pair is refused as the only certificate; files and .env byte-identical",
                  st == 400 and "cannot be the server's only certificate" in j["error"] and snapshot() == before, f"{st} {raw[:200]}")
            padded = rd(ml_c) + "# " + "x" * (1 << 20) + "\n"
            st, j, raw = await call(adm, "POST", up, json={"cert": padded, "key": rd(ml_k)})
            check("forced load-yes: the same ML-DSA certificate padded to over 1 MiB is refused too; nothing changes", st == 400 and snapshot() == before, f"{st} {raw[:200]}")
            env_file.write_text(f"JWT_SECRET={'x' * 40}\nSSL_CERT={ml_c}\nSSL_KEY={ml_k}\n")
            before = snapshot()
            st, j, raw = await call(adm, "POST", f"{base}/api/certs/apply")
            check("forced load-yes: apply with .env pointing at an ML-DSA pair is refused before any restart", st == 400 and j["error"].startswith("Not restarting:") and snapshot() == before, f"{st} {raw[:200]}")
            env_file.write_bytes(env_seed)
        finally:
            cm.can_load = real_can
    ed_c2, ed_k2 = cm.generate_self_signed_cert("ed2.example.org", os.path.join(mat, "ed2"), key_type="ed25519")
    env_file.write_text(f"JWT_SECRET={'x' * 40}\nSSL_CERT={ed_c2}\nSSL_KEY={ed_k2}\n")
    before = snapshot()
    st, j, raw = await call(adm, "POST", f"{base}/api/certs/apply")
    check("apply with .env pointing at an Ed25519 pair is refused before any restart (browser reason)", st == 400 and "Chromium" in j["error"] and snapshot() == before, f"{st} {raw[:200]}")
    env_file.write_bytes(env_seed)
    # a leaf followed by a big bundle (what pasting the CA bundle gives): refused, nothing changes
    before = snapshot()
    bundle = Path("/etc/ssl/certs/ca-certificates.crt")
    if bundle.exists() and bundle.stat().st_size > 150 * 1024:
        st, j, raw = await call(adm, "POST", up, json={"cert": rd(good_c) + bundle.read_text(), "key": rd(good_k)})
        check("upload: a leaf followed by the system CA bundle is refused (it would load but browsers could not connect); nothing changes",
              st == 400 and ("KiB" in j["error"] or "certificates" in j["error"]) and snapshot() == before, f"{st} {raw[:200]}")
    else:
        print("SKIP: leaf plus the system CA bundle (no bundle of that size on this host); the 300-certificate chain below covers it", flush=True)
    st, j, raw = await call(adm, "POST", up, json={"cert": rd(good_c) + rd(mm_c) * 300, "key": rd(good_k)})
    check("upload: a leaf followed by 300 certificates is refused naming the size or the count; nothing changes", st == 400 and ("KiB" in j["error"] or "certificates" in j["error"]) and snapshot() == before, f"{st} {raw[:200]}")

    before = snapshot()
    st, j, raw = await call(adm, "POST", up, json={"cert": rd(good_c), "key": rd(good_k)})
    envtxt = env_file.read_text()
    check("upload: a good pair is accepted, written, and .env points to it", st == 200 and j["status"] == "success"
          and f"SSL_CERT={certs_dir}/custom_cert.pem" in envtxt and f"SSL_KEY={certs_dir}/custom_key.pem" in envtxt and "CERT_METHOD=custom" in envtxt, f"{st} {raw[:200]}")
    check("upload: the answer shows the key type, that it loads, and no key", j["cert_info"]["key_type"] == "ECDSA P-256" and j["cert_info"]["loadable"] is True
          and b"PRIVATE KEY" not in raw)
    check("upload: the key file is 0600 and the certificate 0644", oct(os.stat(f"{certs_dir}/custom_key.pem").st_mode & 0o777) == "0o600"
          and oct(os.stat(f"{certs_dir}/custom_cert.pem").st_mode & 0o777) == "0o644")
    check("upload: the live pair is untouched", tree(os.path.join(work, "live")) == before[2])

    # --------------------------------------------------------------- self-signed
    ss = f"{base}/api/certs/self-signed"
    env_file.write_bytes(env_seed)
    before = snapshot()
    if ml_ok:
        st, j, raw = await call(adm, "POST", ss, json={"key_type": "ml-dsa-65"})
        check("self-signed: ML-DSA is refused on this route (it must never be the only certificate), nothing changes",
              st == 400 and j.get("refused") and "cannot be the server's only certificate" in j["error"] and snapshot() == before, f"{st} {raw[:200]}")
    st, j, raw = await call(adm, "POST", ss, json={"key_type": "rsa-1024"})
    check("self-signed: an unknown key type is refused and lists the choices", st == 400 and "ecdsa-p256" in j["error"] and snapshot() == before, f"{st} {raw[:200]}")
    real_can_load = cm.can_load
    try:
        cm.can_load = lambda c, k: (False, "pretend: the library refused")
        st, j, raw = await call(adm, "POST", ss, json={"hostname": "x.example.org"})
    finally:
        cm.can_load = real_can_load
    check("self-signed: when the generated pair does not load it is refused, the files and .env are byte-identical",
          st == 400 and "pretend" in j["error"] and snapshot() == before, f"{st} {raw[:200]}")
    st, j, raw = await call(adm, "POST", ss, json={"hostname": "bad host!"})
    check("self-signed: a bad host name is 400", st == 400 and snapshot() == before, f"{st} {raw[:200]}")
    st, j, raw = await call(adm, "POST", ss, json={})
    check("self-signed: the default key type is ECDSA P-256, with the stream host in the SANs", st == 200
          and j["cert_info"]["key_type"] == "ECDSA P-256" and "stream.example.org" in j["cert_info"]["sans"] and j["cert_info"]["loadable"] is True, f"{st} {raw[:300]}")
    check("self-signed: .env points at the new pair with the selfsigned method", f"SSL_CERT={certs_dir}/selfsigned_cert.pem" in env_file.read_text()
          and "CERT_METHOD=selfsigned" in env_file.read_text())
    before = snapshot()
    st, j, raw = await call(adm, "POST", ss, json={"key_type": "ed25519", "validity_days": 90})
    check("self-signed: ed25519 is refused as the main certificate (Chromium cannot connect to it, measured) and nothing changes",
          st == 400 and j.get("refused") and "Chromium" in j["error"] and snapshot() == before, f"{st} {raw[:200]}")
    st, j, raw = await call(adm, "POST", ss, json={"key_type": "rsa-4096", "validity_days": 90})
    check("self-signed: rsa-4096 can still be chosen (replaces the earlier pair: the caller asked)", st == 200 and j["cert_info"]["key_type"] == "RSA 4096", f"{st} {raw[:200]}")
    # upload of an Ed25519 pair and of a chain that is too big
    ed_c, ed_k = cm.generate_self_signed_cert("ed.example.org", os.path.join(mat, "ed"), key_type="ed25519")
    before = snapshot()
    st, j, raw = await call(adm, "POST", up, json={"cert": rd(ed_c), "key": rd(ed_k)})
    check("upload: an Ed25519 pair is refused with the browser reason; nothing changes", st == 400 and "Chromium" in j["error"] and snapshot() == before, f"{st} {raw[:200]}")
    big = rd(good_c) + rd(mm_c) * 12
    st, j, raw = await call(adm, "POST", up, json={"cert": big, "key": rd(good_k)})
    check("upload: a chain of 13 certificates is refused naming the count; nothing changes", st == 400 and "13 certificates" in j["error"] and snapshot() == before, f"{st} {raw[:200]}")
    st, j, raw = await call(adm, "POST", up, json={"cert": rd(good_c) + "# " + "x" * 110000 + "\n", "key": rd(good_k)})
    check("upload: a padded file of more than 100 KiB is refused naming the size; nothing changes", st == 400 and "KiB" in j["error"] and snapshot() == before, f"{st} {raw[:200]}")

    # --------------------------------------------------------------- Let's Encrypt and apply
    hooks = []
    real_req, real_paths, real_hook = cm.request_letsencrypt_cert, cm.get_letsencrypt_cert_paths, cm.install_renewal_hook
    le_pair = {"p": (good_c, good_k)}
    cm.request_letsencrypt_cert = lambda hostname, email, method="standalone": (True, "issued")
    cm.get_letsencrypt_cert_paths = lambda hostname: le_pair["p"]
    cm.install_renewal_hook = lambda name="portal": hooks.append(name) or True
    try:
        le_bad = [("a damaged chain", (os.path.join(work, "le_bad.pem"), good_k))]
        Path(le_bad[0][1][0]).write_text(bad_second)
        if ml_ok and not loads_ml:
            le_bad.append(("an ML-DSA pair", (ml_c, ml_k)))
        env_file.write_bytes(env_seed)
        for name, pair in le_bad:
            le_pair["p"] = pair
            before = snapshot()
            st, j, raw = await call(adm, "POST", f"{base}/api/certs/letsencrypt", json={"hostname": "live.example.org", "email": "a@example.org"})
            check(f"letsencrypt: {name} that was issued is not switched in (400), .env byte-identical, no renewal hook installed",
                  st == 400 and j.get("refused") and "not switched in" in j["error"] and snapshot() == before and hooks == [], f"{st} {raw[:200]} {hooks}")
        le_pair["p"] = (good_c, good_k)
        before = snapshot()
        asked_certbot = []
        cm.request_letsencrypt_cert = lambda hostname, email, method="standalone": asked_certbot.append(email) or (True, "issued")
        for bad_mail in ("a@b.org\nSSL_CERT=/nonexistent/x.pem", "a@b.org\r\nX=1", "--x@b.org", "a b@example.org", "nobody", "o'brien@b.org", "a$b@b.org", "a{b}@b.org", "a`b@b.org", "a\"b@b.org"):
            st, j, raw = await call(adm, "POST", f"{base}/api/certs/letsencrypt", json={"hostname": "live.example.org", "email": bad_mail})
            check(f"letsencrypt: the e-mail {bad_mail!r} is refused (400) before certbot runs; .env is byte-identical", st == 400 and "e-mail" in j["error"] and snapshot() == before and not asked_certbot, f"{st} {raw[:150]} {asked_certbot}")
        cm.request_letsencrypt_cert = lambda hostname, email, method="standalone": (True, "issued")
        st, j, raw = await call(adm, "POST", f"{base}/api/certs/letsencrypt", json={"hostname": "live.example.org", "email": "a@example.org"})
        check("letsencrypt: a loadable pair is adopted, CERT_METHOD and the hook follow", st == 200 and f"SSL_CERT={good_c}" in env_file.read_text()
              and "CERT_METHOD=letsencrypt" in env_file.read_text() and hooks == ["portal"], f"{st} {raw[:200]}")
    finally:
        cm.request_letsencrypt_cert, cm.get_letsencrypt_cert_paths, cm.install_renewal_hook = real_req, real_paths, real_hook

    ap = f"{base}/api/certs/apply"
    if ml_ok and not loads_ml:
        env_file.write_text(f"JWT_SECRET={'x' * 40}\nSSL_CERT={ml_c}\nSSL_KEY={ml_k}\n")
        before = snapshot()
        st, j, raw = await call(adm, "POST", ap)
        check("apply: .env pointing at a pair this server cannot load is refused before any restart, with the reason",
              st == 400 and j["error"].startswith("Not restarting:") and "ML-DSA-65" in j["error"] and snapshot() == before, f"{st} {raw[:200]}")
    env_file.write_text(f"JWT_SECRET={'x' * 40}\nSSL_CERT={good_c}\nSSL_KEY={good_k}\n")
    st, j, raw = await call(adm, "POST", ap)
    check("apply: a loadable pair gets past every check (the stage-mode answer 409 proves no restart was scheduled)", st == 409 and "staged test mode" in j["error"], f"{st} {raw[:200]}")
    env_file.write_text(f"JWT_SECRET={'x' * 40}\nSSL_CERT={mm_c}\nSSL_KEY={other_k}\n")
    st, j, raw = await call(adm, "POST", ap)
    check("apply: a mismatched pair is still refused", st == 400, f"{st} {raw[:200]}")
    env_file.write_bytes(env_seed)
    server.Config.SSL_CERT, server.Config.SSL_KEY = good_c, good_k      # the pair "in use" for the info route below

    # --------------------------------------------------------------- the start-up message names the reason
    bad_chain_path = os.path.join(work, "startup_bad.pem")
    Path(bad_chain_path).write_text(bad_second)
    startup_cases = [("a damaged chain file", bad_chain_path, good_k, "Certificate number 2 in the certificate chain file is damaged")]
    if ml_ok and not loads_ml:
        startup_cases.append(("an ML-DSA pair on this OpenSSL", ml_c, ml_k, f"This server's TLS library ({cm.tls_library_name()}) cannot use this kind of key (ML-DSA-65)"))
    for name, c_, k_, want in startup_cases:
        server.Config.SSL_CERT, server.Config.SSL_KEY = c_, k_
        n = len(log.lines)
        try:
            server.create_ssl_context()
            exited = False
        except SystemExit:
            exited = True
        mine = log.lines[n:]
        check(f"start-up: {name} exits, and the log names the reason after 'Why:'", exited and any(l == f"  Why: {want}" or (l.startswith("  Why: ") and want in l) for l in mine), str(mine)[:300])
    server.Config.SSL_CERT, server.Config.SSL_KEY = live_cert, live_key

    # --------------------------------------------------------------- info
    st, j, raw = await call(adm, "GET", f"{base}/api/certs/info")
    need = {"key_type", "signature_algorithm", "post_quantum", "loadable", "loadable_reason", "chain_length", "chain", "tls_library", "ca_present"}
    check("info: the new fields are there", st == 200 and need <= set(j) and j["key_type"] == "ECDSA P-256" and j["post_quantum"] is False and j["loadable"] is True, f"{st} {raw[:300]}")
    check("info: the library is named", j["tls_library"] == cm.tls_library_name() and j["ca_present"] is False)
    st, j2, raw = await call(adm2, "GET", f"{base}/api/certs/info")
    check("info: can_change is true for a superadmin and false for an administrator (the admin card turns its buttons off on it)", j["can_change"] is True and j2["can_change"] is False, f"{j.get('can_change')} {j2.get('can_change')}")

    # --------------------------------------------------------------- the private CA
    st, j, raw = await call(bob, "GET", f"{base}/api/certs/ca")
    check("CA: before there is one, the download is 404", st == 404, f"{st}")
    ca_dir = Path(certs_dir) / "ca"
    st, j, raw = await call(adm, "POST", f"{base}/api/certs/ca", json={"key_type": "nope"})
    check("CA: an unknown key type is 400 and creates nothing", st == 400 and not ca_dir.exists(), f"{st} {raw[:200]}")
    st, j, raw = await call(adm, "POST", f"{base}/api/certs/ca", json={})
    check("CA: a superadmin creates it (ECDSA P-256 by default)", st == 200 and j["status"] == "success" and j["ca"]["key_type"] == "ECDSA P-256" and j["ca"]["is_ca"], f"{st} {raw[:300]}")
    key_pem_text = (ca_dir / "ca.key").read_text()
    key_body = "".join(l for l in key_pem_text.splitlines() if not l.startswith("-----"))
    check("CA: key 0600 in a 0700 folder, certificate 0644",
          oct(os.stat(ca_dir).st_mode & 0o777) == "0o700" and oct(os.stat(ca_dir / "ca.key").st_mode & 0o777) == "0o600" and oct(os.stat(ca_dir / "ca.pem").st_mode & 0o777) == "0o644")
    before = tree(ca_dir)
    st, j, raw = await call(adm, "POST", f"{base}/api/certs/ca", json={})
    check("CA: a second creation is 409 and the CA is byte-identical (never replaced)", st == 409 and tree(ca_dir) == before, f"{st}")
    rows = await db.get_audit_log(limit=20, action="certificate.ca_created")
    check("CA: an audit row was written", len(rows) == 1 and rows[0]["actor_username"] == "adm", str(rows)[:200])
    cur = await db.conn.execute("SELECT event, details FROM security_events WHERE event = 'ca_created'")
    ev = await cur.fetchall()
    check("CA: a security event was recorded, with the key type and fingerprint only", len(ev) == 1 and "ECDSA P-256" in (ev[0]["details"] or "") and key_body[:40] not in (ev[0]["details"] or ""), str([dict(e) for e in ev]))
    st, j, raw = await call(bob, "GET", f"{base}/api/certs/ca", headers={"Accept": "*/*"})
    check("CA: a signed-in member downloads the certificate as a PEM file", st == 200 and raw.startswith(b"-----BEGIN CERTIFICATE-----") and b"PRIVATE" not in raw, f"{st} {raw[:100]}")
    async with bob.get(f"{base}/api/certs/ca", headers={"Accept": "*/*"}) as r:
        cd = r.headers.get("Content-Disposition", "")
        ct = r.headers.get("Content-Type", "")
    check("CA: it is an attachment", "attachment" in cd and "application/x-pem-file" in ct, f"{cd} {ct}")
    st, j, raw = await call(bob, "GET", f"{base}/api/certs/ca", headers=J)
    check("CA: asking for JSON gives the certificate and its facts", st == 200 and j["pem"].startswith("-----BEGIN CERTIFICATE-----") and j["info"]["is_ca"] is True and "PRIVATE" not in j["pem"])
    st, j, raw = await call(plain(), "GET", f"{base}/api/certs/ca")
    check("CA: no sign-in is 401", st == 401, f"{st}")
    async with bob.get(f"{base}/api/certs/ca", headers={"Accept": "*/*"}) as r:
        cc1 = r.headers.get("Cache-Control", "")
    async with bob.get(f"{base}/api/certs/ca", headers=J) as r:
        cc2 = r.headers.get("Cache-Control", "")
    check("CA: the download (PEM and JSON) is sent with Cache-Control: no-store", cc1 == "no-store" and cc2 == "no-store", f"{cc1!r} {cc2!r}")
    # a key left without its certificate: GET 404, POST 409 with a clear message, nothing replaced
    held = (ca_dir / "ca.pem").read_bytes()
    (ca_dir / "ca.pem").unlink()
    st_get, _, _ = await call(bob, "GET", f"{base}/api/certs/ca")
    keyb = (ca_dir / "ca.key").read_bytes()
    st, j, raw = await call(adm, "POST", f"{base}/api/certs/ca", json={})
    check("CA: a key left without its certificate: GET 404, POST 409 'incomplete' with the way out, key untouched",
          st_get == 404 and st == 409 and j.get("incomplete") is True and "--replace" in j["error"] and (ca_dir / "ca.key").read_bytes() == keyb, f"{st_get} {st} {raw[:200]}")
    (ca_dir / "ca.pem").write_bytes(held)
    # two creations at once: exactly one wins
    wins = []
    for rnd in range(8):
        shutil.rmtree(ca_dir)
        res = await asyncio.gather(*(call(adm, "POST", f"{base}/api/certs/ca", json={}) for _ in range(2)))
        sts = sorted(r_[0] for r_ in res)
        try:
            cm.load_ca(ca_dir)
            agree = True
        except cm.CertError:
            agree = False
        wins.append((sts, agree))
    check("CA: two concurrent POSTs: one 200 and one 409 in each of 8 rounds, and the CA that is left is consistent", all(w == ([200, 409], True) for w in wins), str(wins))
    shutil.rmtree(ca_dir)
    await call(adm, "POST", f"{base}/api/certs/ca", json={})
    shutil.rmtree(ca_dir)
    before = snapshot()
    st, j, raw = await call(adm, "POST", f"{base}/api/certs/ca", json={"key_type": "ed25519"})
    check("CA: an Ed25519 root is refused (400, lists the choices) and nothing is created", st == 400 and "ecdsa-p256" in j["error"] and not ca_dir.exists(), f"{st} {raw[:200]}")
    await call(adm, "POST", f"{base}/api/certs/ca", json={})
    key_body = "".join(l for l in (ca_dir / "ca.key").read_text().splitlines() if not l.startswith("-----"))
    # an expired certificate may be installed; the answer says it is expired
    import datetime as _dt
    from cryptography import x509 as _x509
    from cryptography.hazmat.primitives import hashes as _h, serialization as _s
    from cryptography.hazmat.primitives.asymmetric import ec as _ec
    ek = _ec.generate_private_key(_ec.SECP256R1())
    nm = _x509.Name([_x509.NameAttribute(_x509.oid.NameOID.COMMON_NAME, "old.example.org")])
    past = _dt.datetime.now(_dt.timezone.utc) - _dt.timedelta(days=30)
    ecert = (_x509.CertificateBuilder().subject_name(nm).issuer_name(nm).public_key(ek.public_key()).serial_number(7)
             .not_valid_before(past - _dt.timedelta(days=60)).not_valid_after(past).sign(ek, _h.SHA256()))
    st, j, raw = await call(adm, "POST", up, json={"cert": ecert.public_bytes(_s.Encoding.PEM).decode(),
                                                    "key": ek.private_bytes(_s.Encoding.PEM, _s.PrivateFormat.PKCS8, _s.NoEncryption()).decode()})
    check("upload: an expired certificate is accepted (the operator may want it for a while) and the answer says it is expired",
          st == 200 and j.get("expired") is True and "expired" in j.get("warning", ""), f"{st} {raw[:200]}")
    env_file.write_bytes(env_seed)
    # an ML-DSA CA can be created too (key type choice), with the limit stated
    if ml_ok:
        shutil.rmtree(ca_dir)
        st, j, raw = await call(adm, "POST", f"{base}/api/certs/ca", json={"key_type": "ml-dsa-65"})
        check("CA: an ML-DSA-65 root can be chosen and the answer states the OpenSSL 3.0 limit",
              st == 200 and j["ca"]["key_type"] == "ML-DSA-65" and "OpenSSL 3.0-era libraries cannot verify it" in j["message"], f"{st} {raw[:300]}")
        shutil.rmtree(ca_dir)
        await call(adm, "POST", f"{base}/api/certs/ca", json={})
        key_body = "".join(l for l in (ca_dir / "ca.key").read_text().splitlines() if not l.startswith("-----"))
    st, j, raw = await call(adm, "GET", f"{base}/api/certs/info")
    check("info: ca_present is true now", j["ca_present"] is True)

    # --------------------------------------------------------------- permission matrix
    # a credential of each kind
    async def api_key(sess, scopes):
        async with sess.post(f"{base}/api/api-keys", json={"name": "k" + "".join(scopes)[:6], "scopes": scopes}) as r:
            j = await r.json()
        return j.get("key") or j.get("api_key")
    narrow = await api_key(adm, ["services:read"])
    admin_key = await api_key(adm, ["admin"])
    member_star = await api_key(bob, ["*"])
    check("the matrix has its three keys (a superadmin's narrow key, a superadmin's admin key, a member's key that asked for *)", all((narrow, admin_key, member_star)))

    def keyed(k):
        import aiohttp
        return aiohttp.ClientSession(cookie_jar=aiohttp.DummyCookieJar(), headers={"X-API-Key": k})
    actors = [("anonymous", plain()), ("member", bob), ("moderator", mod), ("member key asking for *", keyed(member_star)),
              ("administrator", adm2), ("superadmin narrow key", keyed(narrow)), ("superadmin", adm), ("superadmin admin-scope key", keyed(admin_key))]
    writes = [("POST", "/api/certs/upload", {}), ("POST", "/api/certs/self-signed", {"key_type": "ml-dsa-65"}), ("POST", "/api/certs/letsencrypt", {}),
              ("POST", "/api/certs/apply", {}), ("POST", "/api/certs/ca", {"key_type": "nope"})]
    state = snapshot()
    for who, sess in actors:
        for method, path, body in writes:
            st, j, raw = await call(sess, method, base + path, json=body)
            want_pass = who in ("superadmin", "superadmin admin-scope key")
            if want_pass:
                ok = st not in (401, 403)
            elif who == "anonymous":
                ok = st == 401
            else:
                ok = st == 403
            check(f"matrix: {method} {path} as {who} -> {'passes the permission check' if want_pass else ('401' if who == 'anonymous' else '403')}", ok, str(st))
    check("matrix: the refused calls changed nothing (the superadmin's own invalid calls change nothing either)", snapshot() == state)
    for who, sess in actors:
        st, j, raw = await call(sess, "GET", f"{base}/api/certs/info")
        want = {"anonymous": 401, "member": 403, "moderator": 403, "member key asking for *": 403, "administrator": 200,
                "superadmin narrow key": 403, "superadmin": 200, "superadmin admin-scope key": 200}[who]
        check(f"matrix: GET /api/certs/info as {who} -> {want}", st == want, str(st))
        st, j, raw = await call(sess, "GET", f"{base}/api/certs/ca")
        want = 401 if who == "anonymous" else 200
        check(f"matrix: GET /api/certs/ca (the public certificate) as {who} -> {want}", st == want, str(st))
    for who, sess in actors:
        if who not in ("member", "anonymous", "administrator", "moderator"):
            try:
                await sess.close()
            except Exception:
                pass

    # --------------------------------------------------------------- the CA key is in no answer, no log, no audit text
    check("no answer of any /api/certs call contains a PRIVATE KEY header", all(b"PRIVATE KEY" not in raw for _m, _u, raw in answers), str([u for _m, u, raw in answers if b"PRIVATE KEY" in raw][:3]))
    check("... or the CA key's own text (checked on the key body)", len(key_body) > 40 and all(key_body[:40].encode() not in raw for _m, _u, raw in answers))
    check("no log line holds the CA key text or a private key header", all(key_body[:40] not in line and "PRIVATE KEY" not in line for line in log.lines))
    cur = await db.conn.execute("SELECT details FROM security_events")
    sec_text = " ".join((r["details"] or "") for r in await cur.fetchall())
    check("no security event holds key text", key_body[:40] not in sec_text and "PRIVATE KEY" not in sec_text)
    cur = await db.conn.execute("SELECT count(*) AS n FROM audit_log")
    check("the audit table was readable for the scan", (await cur.fetchone())["n"] >= 1)

    # the sources: no route reads the CA key, and the key file name does not appear in any route
    src = (ROOT / "server.py").read_text()
    a = src.index("async def http_get_cert_ca(")
    b = src.index("async def http_get_server_hostname(")
    block = src[a:b]
    check("source: the CA routes never mention the key file or read a private key", "ca.key" not in block and "CA_FILE_KEY" not in block and "load_ca(" not in block and "private_bytes" not in block)

    for name in ("", "portal", "cert_manager"):
        logging.getLogger(name).removeHandler(log)
    (server.Config.DATA_CERTS_DIR, server.Config.SSL_CERT, server.Config.SSL_KEY, server.Config.STAGE_MODE,
     server.Config.HOSTNAME, server.Config.STREAM_HOSTNAME, server.Config.CA_DIR) = saved
    shutil.rmtree(work, ignore_errors=True)
    await h.shutdown(env)
    h.finish("test_cert_routes")


h.run(main, 300)
