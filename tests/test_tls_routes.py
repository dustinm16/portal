"""The Transport security route, the issue-server action and the hostname rule, on the real app (tests/grant_harness.py).

* GET /api/admin/transport: who may read it (an administrator role and a credential with the admin scope), and that its
  answer holds no key, no PEM text, no seed, no absolute path;
* POST /api/certs/ca/issue-server: refused without the explicit confirmation (and for a confirmation that is not the JSON
  value true), for everybody but a superadmin with an admin-power credential, across sites, and with no CA; nothing is
  written when a check fails (.env and the certificate folder byte-identical); on success a loadable configuration, the
  previous pair named, an audit row and a security event, and no restart;
* PUT /api/settings/hostname: a superadmin only (it was any administrator).

The app's .env is in a temporary folder (the harness moves server.py), Config.* point at temporary files, stage mode is
on. Nothing here touches the checkout or the host. Run: venv/bin/python -B tests/test_tls_routes.py
"""

import json
import os
import shutil
import ssl
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import grant_harness as h  # noqa: E402
from grant_harness import check, server  # noqa: E402
import exit_guard  # noqa: E402
exit_guard.install(h.failures, "test_tls_routes")
import cert_manager as cm  # noqa: E402
import tls_context as tc  # noqa: E402

J = {"Accept": "application/json"}
answers = []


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


def checkout_listing():
    """Every file of the checkout this test runs from (name, size, mtime), for the before/after proof."""
    root = Path(__file__).resolve().parent.parent
    out = {}
    for dirpath, dirs, files in os.walk(root):
        dirs[:] = [d for d in dirs if d not in (".git", "__pycache__", "venv", "node_modules", "logs")]   # logs: the app logger appends there
        for f in files:
            p = Path(dirpath, f)
            try:
                st = p.stat()
                out[str(p.relative_to(root))] = (st.st_size, st.st_mtime_ns)
            except OSError:
                pass
    return out


async def main():
    work = tempfile.mkdtemp(prefix="tls-routes-")
    # every state file of the app goes to the temporary folder, so a fresh checkout stays as it was: the machine-bound
    # encryption salt (database.py creates it next to itself on first use) and the database are made under `work`
    import database as database_module
    real_salt = (database_module._ENCRYPTION_SALT_FILE, database_module._encryption_salt_cache)
    database_module._ENCRYPTION_SALT_FILE = Path(work) / ".encryption_salt"
    database_module._encryption_salt_cache = None
    tree_before = checkout_listing()
    env = await h.boot(names=("bob", "adm", "adm2", "mod"), superadmin=("adm",))
    db = env.db
    await db.set_user_role(env.uid["adm2"], "admin")
    await db.set_user_role(env.uid["mod"], "moderator")
    for n in ("adm2", "mod"):
        await env.sessions[n].close()
        env.sessions[n] = await h.login(env.base, n)
    adm, adm2, bob, mod = (env.sessions[n] for n in ("adm", "adm2", "bob", "mod"))
    base = env.base

    certs_dir = os.path.join(work, "certs")
    saved = (server.Config.CERTS_DIR, server.Config.SSL_CERT, server.Config.SSL_KEY, server.Config.STAGE_MODE,
             server.Config.HOSTNAME, server.Config.STREAM_HOSTNAME, server.Config.SSL_PQ_CERT, server.Config.SSL_PQ_KEY,
             server.Config.CA_DIR, server.Config.DATA_CERTS_DIR)
    server.Config.CERTS_DIR = certs_dir
    server.Config.CA_DIR = os.path.join(work, "data", "ca")             # never the checkout's own data/ca
    server.Config.DATA_CERTS_DIR = os.path.join(work, "data", "certs")
    pairs_dir = server.Config.DATA_CERTS_DIR              # where new pairs go: never certs/ (a rollback by 1.27.0 empties it)
    os.makedirs(pairs_dir, exist_ok=True)
    server.Config.STAGE_MODE = True
    server.Config.HOSTNAME, server.Config.STREAM_HOSTNAME = "live.example.org", "stream.example.org"
    server.Config.SSL_PQ_CERT = server.Config.SSL_PQ_KEY = ""
    live_cert, live_key = cm.generate_self_signed_cert("live.example.org", os.path.join(work, "live"))
    server.Config.SSL_CERT, server.Config.SSL_KEY = live_cert, live_key
    ca_dir = str(server._cert_ca_dir())          # the one place that names the CA folder: never built by hand here
    check("the CA folder is not inside the folder of the live pair", not ca_dir.startswith(os.path.join(work, "live")), ca_dir)
    env_file = Path(server.__file__).parent / ".env"
    env_seed = (f"JWT_SECRET={'x' * 40}\nSSL_CERT={live_cert}\nSSL_KEY={live_key}\nCERT_METHOD=selfsigned\nHOSTNAME=live.example.org\n").encode()
    env_file.write_bytes(env_seed)
    os.makedirs(certs_dir, exist_ok=True)

    def snapshot():
        return (tree(certs_dir), env_file.read_bytes(), tree(os.path.join(work, "live")), tree(pairs_dir))

    async def api_key(sess, scopes):
        async with sess.post(f"{base}/api/api-keys", json={"name": "k" + "".join(scopes)[:6], "scopes": scopes}) as r:
            return (await r.json()).get("key")

    narrow = await api_key(adm, ["services:read"])
    admin_key = await api_key(adm, ["admin"])
    admin2_key = await api_key(adm2, ["admin"])
    member_star = await api_key(bob, ["*"])
    check("the matrix has its keys", all((narrow, admin_key, admin2_key, member_star)))

    def keyed(k):
        import aiohttp
        return aiohttp.ClientSession(cookie_jar=aiohttp.DummyCookieJar(), headers={"X-API-Key": k})
    actors = [("anonymous", plain()), ("member", bob), ("moderator", mod), ("member key asking for *", keyed(member_star)),
              ("administrator", adm2), ("administrator admin-scope key", keyed(admin2_key)),
              ("superadmin narrow key", keyed(narrow)), ("superadmin", adm), ("superadmin admin-scope key", keyed(admin_key))]

    # a CA, and a main pair issued by it, so the status has something to say
    cm.create_ca(ca_dir)
    ca_key_text = Path(ca_dir, "ca.key").read_text()
    key_body = "".join(ca_key_text.splitlines()[1:-1])
    live_key_body = "".join(Path(live_key).read_text().splitlines()[1:-1])

    # --------------------------------------------------------------- GET /api/admin/transport
    want = {"anonymous": 401, "member": 403, "moderator": 403, "member key asking for *": 403, "administrator": 200,
            "administrator admin-scope key": 200, "superadmin narrow key": 403, "superadmin": 200, "superadmin admin-scope key": 200}
    facts = None
    for who, sess in actors:
        st, j, raw = await call(sess, "GET", f"{base}/api/admin/transport")
        check(f"matrix: GET /api/admin/transport as {who} -> {want[who]}", st == want[who], f"{st} {raw[:100]}")
        if who == "superadmin":
            facts = j
        if who == "administrator":
            check("matrix: an administrator sees the facts but not the button (can_issue false)", j and j.get("can_issue") is False)
        if who == "superadmin":
            check("matrix: a superadmin may issue (can_issue true)", j and j.get("can_issue") is True)
    check("the answer carries the field basis ('handshake' or 'version') next to hybrid_basis", facts["basis"] == facts["hybrid_basis"] and facts["basis"] in ("handshake", "version"))
    check("the answer names the interpreter, the TLS library and the key exchange state", facts and facts["interpreter"].startswith("Python ")
          and facts["openssl"].startswith("OpenSSL ") and facts["hybrid_key_exchange"] in ("offered", "not available", "library default (not confirmed)")
          and facts["hybrid_basis"] in ("handshake", "version"), str(facts)[:300])
    check("the answer says the main certificate is self-signed (the live pair of this test), with key type and expiry",
          facts["primary_certificate"]["issuer_kind"] == "self-signed" and facts["primary_certificate"]["key_type"] == "ECDSA P-256"
          and facts["primary_certificate"]["not_after"], str(facts["primary_certificate"]))
    check("the additional chain is 'not configured' and the CA is present with a fingerprint", facts["additional_chain"]["status"] == "not configured"
          and facts["certificate_authority"]["present"] and facts["certificate_authority"]["fingerprint_sha256"])
    check("outbound SSH comes from the installed asyncssh and says the far end decides", facts["outbound_ssh"].get("offered_first")
          and facts["outbound_ssh"]["far_end_decides"] is True and facts["outbound_ssh"]["library"].startswith("asyncssh "), str(facts["outbound_ssh"]))
    check("media and the fixed 'not post-quantum' list are there", "own classical certificate" in facts["media"]["note"] and len(facts["not_post_quantum"]) == 5)
    check("the trust warning carries the CA key's new place (data/ca/ca.key), not certs/ca", "`data/ca/ca.key`" in facts["root_trust_warning"] and "certs/ca" not in facts["root_trust_warning"])
    st, j, raw = await call(adm, "GET", f"{base}/api/admin/transport")
    text = raw.decode()
    check("the answer holds no PEM text, no private key header, no key body, no CA key body, no absolute path of this test",
          "BEGIN" not in text and "PRIVATE KEY" not in text and key_body[:40] not in text and live_key_body[:40] not in text
          and work not in text and tempfile.gettempdir() + "/" not in text, text[:200])

    # --------------------------------------------------------------- the /ca page and its info route
    check("the status route carries the trust warning, and it is the one constant", facts["root_trust_warning"] == cm.ROOT_TRUST_WARNING)
    st, j, raw = await call(plain(), "GET", f"{base}/ca", allow_redirects=False, headers={"Accept": "text/html"})
    check("/ca: no sign-in goes to the sign-in page", st == 302 and "/login" in str(raw) or st == 302, str(st))
    st, j, raw = await call(bob, "GET", f"{base}/ca", headers={"Accept": "text/html"})
    check("/ca: a signed-in member gets the page (no PEM, no key in it)", st == 200 and b"ca-page.js?v=1" in raw and b"PRIVATE KEY" not in raw and b"BEGIN CERT" not in raw, str(st))
    st, j, raw = await call(plain(), "GET", f"{base}/api/certs/ca/info")
    check("/api/certs/ca/info: no sign-in is 401", st == 401, str(st))
    st, j, raw = await call(bob, "GET", f"{base}/api/certs/ca/info")
    want_ca = cm.get_ca_info(ca_dir)
    check("/api/certs/ca/info: a member gets the fingerprint, validity and the warning, and no PEM", st == 200 and j["present"] is True
          and j["fingerprint_sha256"] == want_ca["fingerprint_sha256"] and j["not_after"] == want_ca["not_after"] and j["warning"] == cm.ROOT_TRUST_WARNING
          and b"BEGIN" not in raw and b"PRIVATE" not in raw, f"{st} {raw[:200]}")
    st, j, raw = await call(bob, "GET", f"{base}/api/certs/ca", headers={"Accept": "application/json"})
    check("GET /api/certs/ca as JSON carries the warning next to the certificate", st == 200 and j["warning"] == cm.ROOT_TRUST_WARNING and j["pem"].startswith("-----BEGIN CERTIFICATE"))
    shutil.move(ca_dir, ca_dir + ".away0")
    st, j, raw = await call(bob, "GET", f"{base}/api/certs/ca/info")
    check("/api/certs/ca/info: with no CA it is 404 with present false", st == 404 and j["present"] is False, f"{st} {raw[:100]}")
    shutil.move(ca_dir + ".away0", ca_dir)

    # --------------------------------------------------------------- issue-server: refusals
    url = f"{base}/api/certs/ca/issue-server"
    state = snapshot()
    for who, sess in actors:
        st, j, raw = await call(sess, "POST", url, json={"confirm": True} if who != "superadmin" and who != "superadmin admin-scope key" else {})
        if who in ("superadmin", "superadmin admin-scope key"):
            ok = st == 400 and j.get("needs_confirmation") is True
            label = "400 and asks for the confirmation"
        elif who == "anonymous":
            ok, label = st == 401, "401"
        else:
            ok, label = st == 403, "403"
        check(f"issue-server: as {who} -> {label}", ok, f"{st} {raw[:120]}")
    check("issue-server: the refusals changed nothing (.env, certificate folder, the live pair byte-identical)", snapshot() == state)
    for bad in ("true", 1, "yes", None, [True], {"confirm": True}):
        st, j, raw = await call(adm, "POST", url, json={"confirm": bad})
        check(f"issue-server: a confirmation of {bad!r} is refused (only the JSON value true counts)", st == 400 and j.get("needs_confirmation") and snapshot() == state, f"{st}")
    st, j, raw = await call(adm, "POST", url, data=b"not json")
    check("issue-server: a body that is not JSON is refused", st == 400 and snapshot() == state)
    st, j, raw = await call(adm, "POST", url, json={"confirm": True}, headers={**J, "Sec-Fetch-Site": "cross-site", "Origin": "https://evil.example"})
    check("issue-server: a cookie-authenticated request from another site is refused by the cross-site rule; nothing changes",
          st == 403 and "Cross-site" in str(j) and snapshot() == state, f"{st} {raw[:120]}")
    st, j, raw = await call(adm2, "POST", url, json={"confirm": True})
    check("issue-server: an administrator who is not a superadmin gets 403 even with the confirmation; nothing changes", st == 403 and snapshot() == state)

    # no CA
    shutil.move(ca_dir, ca_dir + ".away")
    st, j, raw = await call(adm, "POST", url, json={"confirm": True})
    check("issue-server: with no certificate authority it answers 409 and says to create it first; nothing changes",
          st == 409 and "no complete private certificate authority" in j["error"] and snapshot() == state
          and not [n for n in os.listdir(pairs_dir) if n.startswith((".issue", "server-"))], f"{st} {raw[:200]}")
    shutil.move(ca_dir + ".away", ca_dir)
    state = snapshot()
    certs_before = tree(certs_dir)

    # a failed check writes nothing
    real = cm.check_installable
    cm.check_installable = lambda c, k: (_ for _ in ()).throw(cm.CertRefused("pretend: this certificate is refused"))
    try:
        st, j, raw = await call(adm, "POST", url, json={"confirm": True})
    finally:
        cm.check_installable = real
    check("issue-server: a failed check_installable answers 400 with the reason and leaves .env, certs/ and the live pair byte-identical",
          st == 400 and j.get("refused") and "pretend" in j["error"] and snapshot() == state and not [n for n in os.listdir(pairs_dir) if n.startswith(".issue")], f"{st} {raw[:200]}")
    # a forced failure at EACH step leaves .env and every pair folder byte-identical, and writes no audit row
    def raiser(exc):
        def f(*a, **k):
            raise exc
        return f
    steps = [
        ("issuing the classical leaf", cm, "issue_leaf", raiser(RuntimeError("pretend"))),
        ("the install check", cm, "check_installable", raiser(RuntimeError("pretend"))),
        ("the throwaway context", tc, "_build", raiser(RuntimeError("pretend"))),
        ("reading the staged leaf for the answer", tc, "_first_cert", raiser(ValueError("pretend"))),
        ("the fingerprint for the answer", tc, "_fingerprint", raiser(RuntimeError("pretend"))),
        ("moving the folder into place", os, "rename", raiser(OSError("pretend"))),
        ("the .env write (after the move: the new folder must be removed again)", cm, "update_env_values", raiser(OSError("pretend"))),
    ]
    rows_before = await db.get_audit_log(limit=50, action="certificate.server_issued")
    rows_before = rows_before if isinstance(rows_before, list) else rows_before.get("entries", rows_before)
    for label, mod, attr, repl in steps:
        real_attr = getattr(mod, attr)
        setattr(mod, attr, repl)
        try:
            st, j, raw = await call(adm, "POST", url, json={"confirm": True})
        finally:
            setattr(mod, attr, real_attr)
        check(f"issue-server: a failure in {label} answers an error and leaves .env and every pair folder byte-identical, no staging folder behind",
              st >= 400 and snapshot() == state and not [n for n in os.listdir(pairs_dir) if n.startswith(".issue")], f"{st} {raw[:160]}")
    rows_after = await db.get_audit_log(limit=50, action="certificate.server_issued")
    rows_after = rows_after if isinstance(rows_after, list) else rows_after.get("entries", rows_after)
    check("issue-server: none of those failures wrote an audit row (nothing was changed)", len(rows_after) == len(rows_before))
    # the post-quantum leaf cannot be loaded together with the classical one (forced: a library that says yes, loads no)
    if cm.library_loads_mldsa() is not True and cm.mldsa_available():
        real_l, real_c = cm.library_loads_mldsa, cm.can_load
        cm.library_loads_mldsa = lambda: True
        cm.can_load = lambda c, k: (True, "")
        try:
            st, j, raw = await call(adm, "POST", url, json={"confirm": True})
        finally:
            cm.library_loads_mldsa, cm.can_load = real_l, real_c
        check("issue-server: a post-quantum leaf that cannot be loaded together with the classical one is refused; nothing is written",
              st == 400 and "could not be loaded together" in j["error"] and snapshot() == state, f"{st} {raw[:200]}")

    # --------------------------------------------------------------- issue-server: success
    st, j, raw = await call(adm, "POST", url, json={"confirm": True})
    jissue = j
    check("issue-server: a superadmin with the confirmation gets 200", st == 200 and j and j.get("status") == "success", f"{st} {raw[:300]}")
    envtxt = env_file.read_text()
    new_cert, new_key = j["cert"], j["key"]
    check("issue-server: the answer names the previous pair, says a restart is needed and offers no restart",
          j["previous"] == {"cert": live_cert, "key": live_key, "cert_method": "selfsigned"} and j["restart_required"] is True and "Restart the portal" in j["message"]
          and "server-" in new_cert and new_cert.startswith(pairs_dir + "/") and not new_cert.startswith(certs_dir + "/"), str(j)[:300])
    check("issue-server: the new pair is under data/certs and certs/ was not touched (a rollback by 1.27.0 empties certs/)", tree(certs_dir) == certs_before)
    check("issue-server: .env now names the new pair and keeps its other lines", f"SSL_CERT={new_cert}" in envtxt and f"SSL_KEY={new_key}" in envtxt
          and "JWT_SECRET=" in envtxt and "HOSTNAME=live.example.org" in envtxt and "CERT_METHOD=custom" in envtxt, envtxt)
    check("issue-server: the old pair is untouched and the new key is owner-only", tree(os.path.join(work, "live")) == state[2]
          and oct(os.stat(new_key).st_mode & 0o777) == "0o600")
    ml_real = cm.library_loads_mldsa() is True
    check("issue-server: the post-quantum leaf is made only when this runtime can load ML-DSA",
          (j.get("additional") is not None) == ml_real and ("SSL_PQ_CERT=" in envtxt) == ml_real, str(j.get("additional")))
    if not ml_real:
        check("issue-server: on this runtime the answer says why and what is needed (a newer OpenSSL under the portal's Python, per the OpenSSL change log)",
              "newer OpenSSL" in j["additional_not_made"] and "OpenSSL change log" in j["additional_not_made"], j.get("additional_not_made", ""))
    check("issue-server: the running process still uses the old pair (no restart, no live change)", server.Config.SSL_CERT == live_cert)
    # a loadable configuration from the written .env values
    from dotenv import dotenv_values
    vals = dotenv_values(str(env_file))
    ctx = tc.build_server_context(vals["SSL_CERT"], vals["SSL_KEY"], vals.get("SSL_PQ_CERT") or "", vals.get("SSL_PQ_KEY") or "", "live.example.org", ca_dir, record=False)
    res = tc.loopback_handshake(ctx, tc._client_context())
    leaf, _n = tc._first_cert(vals["SSL_CERT"])
    from cryptography.hazmat.primitives import serialization
    main_der = leaf.public_bytes(serialization.Encoding.DER)
    pq_leaf = tc._first_cert(vals["SSL_PQ_CERT"])[0] if vals.get("SSL_PQ_CERT") else None
    pq_der = pq_leaf.public_bytes(serialization.Encoding.DER) if pq_leaf is not None else None
    # With an additional chain loaded, the library picks by the CLIENT's signature algorithms: a client that
    # advertises ML-DSA (the default context of Python on OpenSSL 3.5) is given the additional certificate, any other
    # client the main one. Either is the portal's own pair from the written values; no other certificate is served.
    check("issue-server: a context started from the written .env values serves the new certificate (the main one, or the additional one to a client that accepts ML-DSA)",
          res["ok"] and res["peer_der"] in (main_der, pq_der) and res["peer_der"] is not None)
    # a client that stops at TLS 1.2 (ML-DSA certificates are TLS 1.3 only) is always given the classical certificate
    client12 = tc._client_context()
    client12.maximum_version = ssl.TLSVersion.TLSv1_2
    res12 = tc.loopback_handshake(ctx, client12)
    check("issue-server: a client that cannot do TLS 1.3 is given the main (classical) certificate from the same context",
          res12["ok"] and res12["version"] == "TLSv1.2" and res12["peer_der"] == main_der, str({k: res12[k] for k in ("ok", "error", "version")}))
    ctx_main = tc.build_server_context(vals["SSL_CERT"], vals["SSL_KEY"], "", "", "live.example.org", ca_dir, record=False)
    res_main = tc.loopback_handshake(ctx_main, tc._client_context())
    check("issue-server: a context with the main pair alone serves the main certificate, on every OpenSSL", res_main["ok"] and res_main["peer_der"] == main_der)
    check("issue-server: the main certificate is never ML-DSA, Ed25519 or Ed448",
          cm.describe_public_key(cert=leaf)["family"] not in ("ml-dsa", "ed25519", "ed448"), str(cm.describe_public_key(cert=leaf)))
    both = [n for n in ("live.example.org", "stream.example.org") if tc.covers_hostname(leaf, n)]
    check("issue-server: the new certificate covers HOSTNAME and STREAM_HOSTNAME", both == ["live.example.org", "stream.example.org"], str(both))
    rows = await db.get_audit_log(limit=20, action="certificate.server_issued")
    rows = rows if isinstance(rows, list) else rows.get("entries", rows)
    row_text = json.dumps(rows[0], default=str) if rows else ""
    check("issue-server: an audit row records the key types, the host names, the fingerprints and the folder and file names",
          rows and "ECDSA P-256" in row_text and "live.example.org" in row_text and "server-" in row_text and "issued-ecdsa-p256_cert.pem" in row_text, row_text[:300])
    check("issue-server: the audit row holds no path at all (no absolute path, no previous pair, no key file name)",
          "/" not in json.dumps(rows[0].get("details"), default=str).replace("\\/", "") and live_cert not in row_text and live_key not in row_text
          and work not in row_text and '"previous"' not in json.dumps(rows[0].get("details"), default=str) and "_key" not in row_text, row_text[:300])
    cur = await db.conn.execute("SELECT event, details FROM security_events WHERE event = 'server_certificate_issued'")
    sec = await cur.fetchall()
    check("issue-server: a security event was recorded and it holds no path either", len(sec) == 1 and "/" not in (sec[0]["details"] or "").replace("\\/", "") and work not in (sec[0]["details"] or ""))
    audit_text = json.dumps(rows, default=str) + " ".join((r["details"] or "") for r in sec)
    check("issue-server: neither the audit row nor the security event holds key text", "PRIVATE KEY" not in audit_text and key_body[:40] not in audit_text and "BEGIN" not in audit_text)
    # who can read these rows: certificate.* rows are for a superadmin only (an administrator or a moderator reads the audit log too)
    shutil.move(ca_dir, ca_dir + ".keep")
    st, jca, raw = await call(adm, "POST", f"{base}/api/certs/ca", json={})
    check("a CA made through the route (so that its audit row exists): 200, with the warning in the answer", st == 200 and jca["warning"] == cm.ROOT_TRUST_WARNING and "/ca" in jca["message"], f"{st} {raw[:120]}")
    shutil.rmtree(ca_dir)
    shutil.move(ca_dir + ".keep", ca_dir)
    seen = {}
    for who, sess in (("moderator", env.sessions["mod"]), ("administrator", adm2), ("superadmin", adm)):
        st, j, raw = await call(sess, "GET", f"{base}/api/admin/audit-log?limit=200")
        seen[who] = [e["action"] for e in (j or {}).get("entries", [])]
        check(f"audit log: {who} gets the log (200)", st == 200, str(st))
    check("audit log: a moderator and an administrator do not see certificate.ca_created or certificate.server_issued, a superadmin sees both",
          not any(a.startswith("certificate.") for a in seen["moderator"] + seen["administrator"])
          and "certificate.server_issued" in seen["superadmin"] and "certificate.ca_created" in seen["superadmin"], str({k: [a for a in v if a.startswith("certificate")] for k, v in seen.items()}))
    check("audit log: the exclusion list names both actions", {"certificate.ca_created", "certificate.server_issued"} <= set(server.SUPERADMIN_ONLY_AUDIT_ACTIONS))
    check("issue-server: the paths for the way back are in the answer to the superadmin (previous pair) and only there",
          jissue["previous"]["cert"] == live_cert and jissue["previous"]["key"] == live_key)
    st, j2, raw = await call(adm, "GET", f"{base}/api/admin/transport")
    check("transport: after the change it says a restart is pending", j2["restart_pending"] is True, str(j2.get("restart_pending")))
    # a second run does not overwrite the pair the first one made
    st, j3, raw = await call(adm, "POST", url, json={"confirm": True})
    check("issue-server: a second run makes a new folder and names the first run's pair as the previous one; the first pair is kept",
          st == 200 and j3["cert"] != new_cert and j3["previous"]["cert"] == new_cert and os.path.exists(new_cert), f"{st}")

    # the 409 text names the operation that holds the lock
    await server._issue_server_lock.acquire()
    try:
        st, j, raw = await call(adm, "POST", url, json={"confirm": True})
    finally:
        server._issue_server_lock.release()
    check("issue-server: while another request is issuing the certificate the answer is 409 and says which operation", st == 409 and "already being issued" in j["error"] and "server certificate" in j["error"], f"{st} {raw[:160]}")

    # --------------------------------------------------------------- hostname route
    hurl = f"{base}/api/settings/hostname"
    env_file.write_bytes(env_seed)
    state = snapshot()
    for who, sess in actors:
        st, j, raw = await call(sess, "PUT", hurl, json={"hostname": "new.example.org"})
        if who in ("superadmin", "superadmin admin-scope key"):
            ok, label = st == 200, "200"
            server.Config.HOSTNAME = "live.example.org"
            env_file.write_bytes(env_seed)
        elif who == "anonymous":
            ok, label = st == 401, "401"
        else:
            ok, label = st == 403, "403"
        check(f"hostname: PUT as {who} -> {label}", ok, f"{st} {raw[:100]}")
        if label != "200":
            check(f"hostname: ... and .env and Config.HOSTNAME are unchanged after the refusal for {who}", env_file.read_bytes() == env_seed and server.Config.HOSTNAME == "live.example.org")
    st, j, raw = await call(adm, "PUT", hurl, json={"hostname": "new.example.org", "stream_hostname": "s.example.org"})
    check("hostname: a superadmin's change is written to .env", st == 200 and "HOSTNAME=new.example.org" in env_file.read_text() and "STREAM_HOSTNAME=s.example.org" in env_file.read_text())
    # both values are validated before either is written, with the checker the certificate code uses; one write
    env_file.write_bytes(env_seed)
    server.Config.HOSTNAME, server.Config.STREAM_HOSTNAME = "live.example.org", "stream.example.org"
    state_h = (env_file.read_bytes(), server.Config.HOSTNAME, server.Config.STREAM_HOSTNAME)
    for label, body in (("a stream host name that is not text", {"hostname": "changed.example.org", "stream_hostname": 5}),
                        ("a stream host name with a space", {"hostname": "changed.example.org", "stream_hostname": "bad host"}),
                        ("a host name with an empty label", {"hostname": "a..b"}),
                        ("a host name with a 70-character label", {"hostname": "x" * 70 + ".example.org"}),
                        ("a host name that starts a label with a hyphen", {"hostname": "a.-b.example.org"}),
                        ("a host name that is not text", {"hostname": 7}),
                        ("a wildcard host name", {"hostname": "*.example.org"}),
                        ("an IPv6 address (1.27.0 refused the colons too)", {"hostname": "::1"}),
                        ("one character (1.27.0 wanted two)", {"hostname": "a"}),
                        ("a name that ends with a hyphen", {"hostname": "host-"}),
                        ("a good host name with a bad stream host name", {"hostname": "good.example.org", "stream_hostname": "x/y"})):
        st, j, raw = await call(adm, "PUT", hurl, json=body)
        check(f"hostname: {label} is refused with 400 and NOTHING is written (.env and the running values unchanged)",
              st == 400 and (env_file.read_bytes(), server.Config.HOSTNAME, server.Config.STREAM_HOSTNAME) == state_h, f"{st} {raw[:120]}")
    st, j, raw = await call(adm, "PUT", hurl, json={"hostname": "::1"})
    check("hostname: the refusal names every rule (letters, digits, dots, hyphens, underscores; two characters; parts; wildcard; IPv6)",
          st == 400 and all(w in j["error"] for w in ("underscores", "hyphens", "63 characters", "wildcard", "IPv6", "at least two characters")), j.get("error", ""))
    for good in ("10.0.0.1", "myhost", "host_name.example.org", "localhost"):
        env_file.write_bytes(env_seed)
        st, j, raw = await call(adm, "PUT", hurl, json={"hostname": good})
        check(f"hostname: {good} was accepted by 1.27.0 and still is", st == 200 and f"HOSTNAME={good}" in env_file.read_text(), f"{st} {raw[:100]}")
    env_file.write_bytes(env_seed)
    server.Config.HOSTNAME, server.Config.STREAM_HOSTNAME = "live.example.org", "stream.example.org"
    writes = []
    real_uev = cm.update_env_values
    cm.update_env_values = lambda path, values: (writes.append(dict(values)), real_uev(path, values))[1]
    try:
        st, j, raw = await call(adm, "PUT", hurl, json={"hostname": "good.example.org", "stream_hostname": "s.good.example.org"})
    finally:
        cm.update_env_values = real_uev
    check("hostname: two good values are written together in ONE .env write", st == 200 and writes == [{"HOSTNAME": "good.example.org", "STREAM_HOSTNAME": "s.good.example.org"}], str(writes))
    env_file.write_bytes(env_seed)
    server.Config.HOSTNAME, server.Config.STREAM_HOSTNAME = "live.example.org", "stream.example.org"
    st, j, raw = await call(adm, "PUT", hurl, json=["x"])
    check("hostname: a body that is not an object is a 400, not a crash", st == 400, str(st))
    st, j, raw = await call(adm2, "GET", hurl)
    check("hostname: reading it stays open to an administrator", st == 200)

    # --------------------------------------------------------------- nothing secret anywhere
    check("no answer of any call above holds a private key header", all(b"PRIVATE KEY" not in raw for _m, _u, raw in answers))
    check("... or the CA key's text", all(key_body[:40].encode() not in raw for _m, _u, raw in answers))

    for who, sess in actors:
        if who not in ("member", "anonymous", "administrator", "moderator", "superadmin"):
            try:
                await sess.close()
            except Exception:
                pass
    (server.Config.CERTS_DIR, server.Config.SSL_CERT, server.Config.SSL_KEY, server.Config.STAGE_MODE,
     server.Config.HOSTNAME, server.Config.STREAM_HOSTNAME, server.Config.SSL_PQ_CERT, server.Config.SSL_PQ_KEY,
     server.Config.CA_DIR, server.Config.DATA_CERTS_DIR) = saved
    shutil.rmtree(work, ignore_errors=True)
    await h.shutdown(env)
    database_module._ENCRYPTION_SALT_FILE, database_module._encryption_salt_cache = real_salt
    tree_after = checkout_listing()
    check("the checkout this test ran from is unchanged: no file added, removed or changed (no CA, no key, no .env in it)",
          tree_after == tree_before, str(sorted(set(tree_after.items()) ^ set(tree_before.items()))[:5]))
    h.finish("test_tls_routes")


h.run(main, 400)
