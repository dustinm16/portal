"""Certificates over HTTP: the info route has the new fields, a refused upload (garbage, an ML-DSA pair) leaves .env and the
certificate folder byte-identical, the private CA can be created once and its download holds a certificate and no key,
and who may do what (anonymous, member, administrator, a superadmin's narrow token, a superadmin).

Users are made here with a random suffix, and nothing counts rows of a shared table or touches the staged certificate,
so the check also holds on a copy of a production database (no admin password is needed; the sign-in is a token for a
user made here). It skips when no token can be had. The staged instance runs in stage mode: Apply answers 409 after
its checks, and no restart can happen.
"""
import json
import secrets
from pathlib import Path

PW = "certs-pass-1234"

SETUP = '''
import asyncio, json
from database import db
from auth import create_user

async def main():
    await db.connect()
    m = await create_user(%r, %r)
    a = await create_user(%r, %r, is_admin=True)
    await db.set_user_role(a["id"], "admin")
    s = await create_user(%r, %r, is_admin=True)
    await db.set_user_role(s["id"], "superadmin")
    await db.close()
    print(json.dumps({"ok": True}))

asyncio.run(main())
'''

MAKE_ML = '''
import json, tempfile, os
import cert_manager as cm
if not cm.mldsa_available():
    print(json.dumps({"skip": "no ML-DSA in this cryptography"}))
else:
    d = tempfile.mkdtemp()
    c, k = cm.generate_self_signed_cert("ml.example.org", d, key_type="ml-dsa-65")
    print(json.dumps({"cert": open(c).read(), "key": open(k).read()}))
'''


async def _call(session, ctx, method, path, **kw):
    async with session.request(method, ctx.base_url + path, **kw) as r:
        raw = await r.read()
        try:
            data = json.loads(raw)
        except ValueError:
            data = None
        return r.status, data, raw, r.headers


async def _token(session, ctx, user, scopes):
    st, d, _, _ = await _call(session, ctx, "POST", "/api/token", json={"username": user, "password": PW, "scopes": scopes})
    return (d or {}).get("token") if st == 200 else None


def _state(ctx):
    """.env and everything under data/certs and data/ca (where this release puts new certificates and the CA)."""
    env = ctx.stage_dir / ".env"
    files = {}
    for folder in (ctx.stage_dir / "data" / "certs", ctx.stage_dir / "data" / "ca"):
        if folder.exists():
            for p in sorted(folder.rglob("*")):
                files[str(p.relative_to(ctx.stage_dir))] = p.read_bytes() if p.is_file() else b"<dir>"
    return (env.read_bytes() if env.exists() else None, files)


async def run(ctx):
    sfx = secrets.token_hex(3)
    member, admin, sup = f"cert_m_{sfx}", f"cert_a_{sfx}", f"cert_s_{sfx}"
    rc, out = await ctx.run_py(SETUP % (member, PW, admin, PW, sup, PW))
    if rc != 0:
        ctx.skip("certs: test users could not be made", out[-200:])
        return
    answers = []
    async with ctx.http() as s:
        mtok = await _token(s, ctx, member, ["*"])
        atok = await _token(s, ctx, admin, ["*"])
        stok = await _token(s, ctx, sup, ["*"])
        ntok = await _token(s, ctx, sup, ["services:read"])
        if not (mtok and atok and stok and ntok):
            ctx.skip("certs: no token for the test users (sign-in unavailable on this instance)")
            return
        H = lambda t: {"Authorization": f"Bearer {t}", "Accept": "application/json"}

        async def call(method, path, tok=None, **kw):
            headers = H(tok) if tok else {"Accept": "application/json"}
            st, d, raw, hd = await _call(s, ctx, method, path, headers=headers, **kw)
            answers.append(raw)
            return st, d, raw, hd

        # --- info
        st, d, raw, _ = await call("GET", "/api/certs/info", stok)
        need = {"key_type", "signature_algorithm", "post_quantum", "loadable", "loadable_reason", "chain_length", "chain", "tls_library", "ca_present", "can_change"}
        ctx.ok("certs: the info route has the key type, signature, post_quantum, loadable, chain and library fields", st == 200 and need <= set(d or {}), f"{st} {raw[:200]}")
        ctx.ok("certs: the staged certificate is named honestly and loads", st == 200 and d["loadable"] is True and d["post_quantum"] is False and d["key_type"].startswith(("RSA", "ECDSA")), str((d or {}).get("key_type")))
        ctx.ok("certs: a superadmin has can_change", st == 200 and d["can_change"] is True)
        st, d, raw, _ = await call("GET", "/api/certs/info", atok)
        ctx.ok("certs: an administrator reads the info and has can_change false", st == 200 and d["can_change"] is False, f"{st}")

        # --- permissions
        writes = [("POST", "/api/certs/upload", {}), ("POST", "/api/certs/self-signed", {"key_type": "ed25519"}), ("POST", "/api/certs/letsencrypt", {}),
                  ("POST", "/api/certs/apply", None), ("POST", "/api/certs/ca", {"key_type": "nope"})]
        before = _state(ctx)
        for who, tok, want in (("anonymous", None, 401), ("member", mtok, 403), ("administrator", atok, 403), ("superadmin narrow token", ntok, 403)):
            for method, path, body in writes:
                st, _d, _r, _h = await call(method, path, tok, **({"json": body} if body is not None else {}))
                ctx.ok(f"certs: {method} {path} as {who} -> {want}", st == want, str(st))
        ctx.ok("certs: the refused calls changed nothing (.env and the certificate folder byte-identical)", _state(ctx) == before)
        st, _d, _r, _h = await call("GET", "/api/certs/info", mtok)
        ctx.ok("certs: a member cannot read the info (403)", st == 403, str(st))

        # --- a refused upload leaves everything as it was
        bad = [("garbage", {"cert": "not a certificate", "key": "not a key"})]
        rc, out = await ctx.run_py(MAKE_ML)
        try:
            ml = json.loads(out.strip().splitlines()[-1])
        except (ValueError, IndexError):
            ml = {"skip": "could not make an ML-DSA pair: " + out[-100:]}
        if "cert" in ml:
            bad.append(("an ML-DSA pair", {"cert": ml["cert"], "key": ml["key"]}))
        else:
            ctx.skip("certs: the ML-DSA upload", ml.get("skip", ""))
        for name, body in bad:
            before = _state(ctx)
            st, d, raw, _ = await call("POST", "/api/certs/upload", stok, json=body)
            ctx.ok(f"certs: an upload of {name} is refused with 400 and a reason", st == 400 and bool((d or {}).get("error")), f"{st} {raw[:160]}")
            ctx.ok(f"certs: ... and .env and the certificate folder are byte-identical afterwards ({name})", _state(ctx) == before)
        before = _state(ctx)
        st, d, raw, _ = await call("POST", "/api/certs/self-signed", stok, json={"key_type": "ed25519"})
        ctx.ok("certs: an Ed25519 self-signed certificate is refused (Chromium cannot connect to it) and nothing changes", st == 400 and _state(ctx) == before, f"{st} {raw[:160]}")

        # --- the private CA
        st, _d, _r, _h = await call("GET", "/api/certs/ca", mtok)
        existed = st == 200
        ctx.ok("certs: before there is a CA, the download is 404", st in (200, 404), str(st))
        st, d, raw, _ = await call("POST", "/api/certs/ca", stok, json={})
        ctx.ok("certs: a superadmin creates the CA once (200), or gets 409 when one exists", st == (409 if existed else 200), f"{st} {raw[:160]}")
        st, d, raw, hd = await _call(s, ctx, "GET", "/api/certs/ca", headers={"Authorization": f"Bearer {mtok}", "Accept": "*/*"})
        answers.append(raw)
        ctx.ok("certs: a member downloads the CA certificate: a certificate, no key, never cached",
               st == 200 and raw.startswith(b"-----BEGIN CERTIFICATE-----") and b"PRIVATE KEY" not in raw and hd.get("Cache-Control") == "no-store", f"{st} {raw[:60]}")
        st, d, raw, _ = await call("POST", "/api/certs/ca", stok, json={})
        ctx.ok("certs: a second creation is 409 and does not replace it", st == 409, f"{st}")
        st, d, raw, _ = await call("GET", "/api/certs/ca", None)
        ctx.ok("certs: no sign-in is 401 on the CA download", st == 401, str(st))
        st, d, raw, hd = await call("GET", "/api/certs/ca/info", mtok)
        ctx.ok("certs: a member gets the CA's fingerprint, validity and the trust warning from /api/certs/ca/info (no PEM)",
               st == 200 and d and d.get("present") is True and d.get("fingerprint_sha256", "").count(":") == 31 and "Installing this root lets" in d.get("warning", "")
               and b"BEGIN" not in raw and hd.get("Cache-Control") == "no-store", f"{st} {raw[:160]}")
        st, d, raw, _ = await call("GET", "/api/certs/ca/info", None)
        ctx.ok("certs: /api/certs/ca/info without a sign-in is 401", st == 401, str(st))
        st, d, raw, hd = await _call(s, ctx, "GET", "/ca", headers={"Authorization": f"Bearer {mtok}", "Accept": "text/html"})
        ctx.ok("certs: the page /ca is served to a signed-in member and loads its script", st == 200 and b"ca-page.js" in raw and b"PRIVATE KEY" not in raw, f"{st}")

        # --- transport security: the status route, the issue-server refusals and the hostname rule.
        # Nothing here may replace the staged server's own certificate, so issue-server is only called where it must refuse.
        for who, tok, want in (("anonymous", None, 401), ("member", mtok, 403), ("administrator", atok, 200), ("superadmin narrow token", ntok, 403), ("superadmin", stok, 200)):
            st, d, raw, hd = await call("GET", "/api/admin/transport", tok)
            ctx.ok(f"transport: GET /api/admin/transport as {who} -> {want}", st == want, f"{st} {raw[:120]}")
            if want == 200:
                need = {"interpreter", "openssl", "hybrid_key_exchange", "hybrid_basis", "primary_certificate", "additional_chain", "certificate_authority",
                        "outbound_ssh", "media", "not_post_quantum", "can_issue"}
                ctx.ok(f"transport: the answer for {who} has the facts, the fixed not-post-quantum list and no key or PEM text",
                       need <= set(d or {}) and len(d["not_post_quantum"]) == 5 and b"PRIVATE KEY" not in raw and b"BEGIN" not in raw
                       and hd.get("Cache-Control") == "no-store", f"{st} {raw[:160]}")
                ctx.ok(f"transport: can_issue is {who == 'superadmin'} for {who}", d["can_issue"] is (who == "superadmin"))
        before = _state(ctx)
        for who, tok, body, want in (("anonymous", None, {"confirm": True}, 401), ("member", mtok, {"confirm": True}, 403),
                                     ("administrator", atok, {"confirm": True}, 403), ("superadmin narrow token", ntok, {"confirm": True}, 403),
                                     ("superadmin without the confirmation", stok, {}, 400), ("superadmin with confirm as a string", stok, {"confirm": "true"}, 400)):
            st, d, raw, _ = await call("POST", "/api/certs/ca/issue-server", tok, json=body)
            ctx.ok(f"transport: POST /api/certs/ca/issue-server as {who} -> {want}", st == want, f"{st} {raw[:140]}")
        ctx.ok("transport: the issue-server refusals changed nothing (.env and the certificate folder byte-identical, the staged certificate untouched)", _state(ctx) == before)
        for who, tok, want in (("anonymous", None, 401), ("member", mtok, 403), ("administrator", atok, 403), ("superadmin narrow token", ntok, 403)):
            st, d, raw, _ = await call("PUT", "/api/settings/hostname", tok, json={"hostname": "smoke-refused.example.org"})
            ctx.ok(f"transport: PUT /api/settings/hostname as {who} -> {want}", st == want, f"{st} {raw[:100]}")
        ctx.ok("transport: the refused hostname changes left .env and the certificate folder byte-identical", _state(ctx) == before)
        ctx.ok("certs: no answer of any certificate route holds a private key header", all(b"PRIVATE KEY" not in a for a in answers))
    ca = ctx.stage_dir / "data" / "ca"
    ctx.ok("certs: the CA key file is owner-only and its folder 0700 (when this instance made it)",
           not (ca / "ca.key").exists() or ((ca / "ca.key").stat().st_mode & 0o077 == 0 and ca.stat().st_mode & 0o077 == 0))
