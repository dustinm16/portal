"""The certificates an operator already has keep working: the refusal list is a deny list (ML-DSA, Ed25519, Ed448,
an unreadable first certificate, an oversized chain), never an allow list of the key types the generator offers.

RSA 2048, 3072 and 4096, ECDSA P-256 and P-384 leaves, and a P-256 leaf with one intermediate (a fullchain file) must be
accepted by check_installable, by the upload and apply routes and by setup (a custom pair, and keeping the existing one).
A host with a Let's Encrypt RSA 2048 or P-384 certificate must see no change.

Run: venv/bin/python -B tests/test_cert_existing.py
"""

import os
import shutil
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import grant_harness as h  # noqa: E402
from grant_harness import check, server  # noqa: E402
import exit_guard  # noqa: E402
exit_guard.install(h.failures, "test_cert_existing")
import cert_fixtures as fx  # noqa: E402
import cert_manager as cm  # noqa: E402
import setup  # noqa: E402

J = {"Accept": "application/json"}


async def main():
    work = tempfile.mkdtemp(prefix="cert-existing-")
    pairs = {k: fx.make_pair(os.path.join(work, "mat"), k) for k in fx.KINDS}

    # --- check_installable
    for kind, (c, k) in pairs.items():
        try:
            cm.check_installable(c, k)
            ok = True
        except cm.CertRefused as e:
            ok = False
            print("   refused:", kind, e.reason)
        check(f"check_installable accepts an ordinary {kind} certificate", ok)
    check("PRIMARY_KEY_TYPES only chooses what the generator offers: it is not consulted for a certificate that already exists",
          "PRIMARY_KEY_TYPES" not in open(Path(cm.__file__)).read().split("def check_installable")[1].split("\ndef ")[0])
    env_file = os.path.join(work, "plain.env")
    for kind, (c, k) in pairs.items():
        Path(env_file).write_text("JWT_SECRET=x\n")
        cm.update_env_ssl_paths(env_file, c, k)
        check(f"update_env_ssl_paths writes a {kind} pair", f"SSL_CERT={c}" in Path(env_file).read_text())

    # --- upload and apply
    env = await h.boot(names=("adm",), superadmin=("adm",))
    adm = env.sessions["adm"]
    base = env.base
    certs_dir = os.path.join(work, "certs")
    os.makedirs(certs_dir)
    saved = (server.Config.DATA_CERTS_DIR, server.Config.SSL_CERT, server.Config.SSL_KEY, server.Config.STAGE_MODE)
    server.Config.DATA_CERTS_DIR = certs_dir
    server.Config.STAGE_MODE = True
    env_path = Path(server.__file__).parent / ".env"
    for kind, (c, k) in pairs.items():
        env_path.write_text("JWT_SECRET=x\n")
        async with adm.post(f"{base}/api/certs/upload", json={"cert": Path(c).read_text(), "key": Path(k).read_text()}, headers=J) as r:
            st, j = r.status, await r.json()
        info = j.get("cert_info") or {}
        check(f"upload: an ordinary {kind} certificate is accepted", st == 200 and info.get("loadable") is True, f"{st} {j}")
        check(f"upload: .env points at the new {kind} files", f"SSL_CERT={certs_dir}/custom_cert.pem" in env_path.read_text())
        env_path.write_text(f"JWT_SECRET=x\nSSL_CERT={c}\nSSL_KEY={k}\n")
        async with adm.post(f"{base}/api/certs/apply", headers=J) as r:
            st2, j2 = r.status, await r.json()
        check(f"apply: a {kind} pair gets past every check (409 is the stage-mode answer after them)", st2 == 409 and "staged test mode" in j2.get("error", ""), f"{st2} {j2}")
    server.Config.DATA_CERTS_DIR, server.Config.SSL_CERT, server.Config.SSL_KEY, server.Config.STAGE_MODE = saved
    await h.shutdown(env)

    # --- setup: a custom pair and keeping the existing one
    real_input, real_yes = setup._prompt_input, setup._prompt_yes_no
    real_project = setup.PROJECT_DIR
    setup.PROJECT_DIR = Path(work) / "proj"
    try:
        for kind, (c, k) in pairs.items():
            it = iter([c, k])
            setup._prompt_input = lambda prompt, default="", it=it: next(it)
            setup._prompt_yes_no = lambda prompt, default_yes=True: False
            res = setup._setup_ssl_custom("ops.example.org", {})
            check(f"setup custom: an ordinary {kind} pair is handed back as it is", res == (c, k, "custom"), str(res))
            asked = []
            setup._prompt_yes_no = lambda prompt, default_yes=True: asked.append(prompt) or True
            cfg = {}
            setup._setup_certificate_step(cfg, {"SSL_CERT": c, "SSL_KEY": k, "CERT_METHOD": "letsencrypt"}, "ops.example.org")
            check(f"setup keep-existing: the {kind} certificate is offered and kept", any("Keep existing" in a for a in asked)
                  and cfg == {"SSL_CERT": c, "SSL_KEY": k, "CERT_METHOD": "letsencrypt"}, str(cfg))
    finally:
        setup._prompt_input, setup._prompt_yes_no = real_input, real_yes
        setup.PROJECT_DIR = real_project
        shutil.rmtree(work, ignore_errors=True)
    h.finish("test_cert_existing")


h.run(main, 300)
