"""setup.py and certificates: the self-signed paths make a pair this Python can load, reuse a good one and replace a
bad one, the openssl fallback never touches certs/selfsigned_* until its pair has loaded, and the custom-certificate
step does not hand back a pair this server cannot load.

Prompts are replaced; PROJECT_DIR is a temporary folder; nothing is written into the checkout. No network.

Run: venv/bin/python -B tests/test_cert_setup.py
"""

import os
import shutil
import sys
import tempfile
import threading
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import setup  # noqa: E402
import cert_manager as cm  # noqa: E402
sys.path.insert(0, str(Path(__file__).resolve().parent))
from cryptography.hazmat.primitives import serialization  # noqa: E402

failures = []
import exit_guard  # noqa: E402
exit_guard.install(failures, "test_cert_setup")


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


def tree(d):
    return {str(p.relative_to(d)): (p.read_bytes() if p.is_file() else b"<dir>") for p in sorted(Path(d).rglob("*"))}


def main():
    work = tempfile.mkdtemp(prefix="cert-setup-")
    real_project = setup.PROJECT_DIR
    real_input, real_yes = setup._prompt_input, setup._prompt_yes_no
    try:
        setup.PROJECT_DIR = Path(work)
        certs = Path(work) / "data" / "certs"
        check("importing setup has no side effects (no certs folder appeared)", not certs.exists())

        # auto-generate on a fresh install
        c, k, method = setup._auto_generate_selfsigned("setup.example.org")
        info = cm.get_cert_info(c, k)
        check("auto-generate makes a self-signed ECDSA P-256 pair that this Python can load", method == "selfsigned" and info["key_type"] == "ECDSA P-256"
              and info["loadable"] is True and Path(c).parent == certs, str(info["key_type"]))
        check("auto-generate: key 0600", oct(os.stat(k).st_mode & 0o777) == "0o600")
        before = tree(certs)
        c2, k2, _ = setup._auto_generate_selfsigned("setup.example.org")
        check("auto-generate again keeps a good pair that is there (byte-identical)", (c2, k2) == (c, k) and tree(certs) == before)
        before = tree(certs)
        c2b, k2b, _ = setup._auto_generate_selfsigned("other-host.example.org")
        check("auto-generate does not reuse a pair that does not name the new host: it makes one that does",
              cm.get_cert_info(c2b)["sans"].count("other-host.example.org") == 1 and tree(certs) != before and cm.can_load(c2b, k2b)[0] is True)
        c2b, k2b, _ = setup._auto_generate_selfsigned("setup.example.org")
        Path(k).write_text("damaged\n")
        c3, k3, _ = setup._auto_generate_selfsigned("setup.example.org")
        check("auto-generate replaces a pair that cannot be loaded with one that can", cm.can_load(c3, k3)[0] is True)

        # the openssl fallback
        if shutil.which("openssl"):
            before = tree(certs)
            real_can = setup._can_load_pair
            try:
                setup._can_load_pair = lambda cert, key: (False, "pretend refusal")
                oc, ok_, problem = setup._openssl_selfsigned_pair("setup.example.org", str(certs))
            finally:
                setup._can_load_pair = real_can
            check("openssl fallback: a pair that does not load is refused BEFORE anything is replaced (certs/ byte-identical, no staging folder)",
                  oc == "" and "pretend refusal" in problem and tree(certs) == before, f"{problem} {sorted(tree(certs))}")
            oc, ok_, problem = setup._openssl_selfsigned_pair("setup.example.org", str(certs))
            i2 = cm.get_cert_info(oc, ok_)
            check("openssl fallback: a good pair replaces the old one, loads, key 0600", i2["key_type"] == "RSA 4096" and i2["loadable"] is True
                  and oct(os.stat(ok_).st_mode & 0o777) == "0o600" and sorted(os.listdir(certs)) == ["selfsigned_cert.pem", "selfsigned_key.pem"], str(i2["key_type"]))
        else:
            print("SKIP: the openssl fallback (no openssl command)", flush=True)

        # custom certificate step
        mat = Path(work) / "mat"
        gc, gk = cm.generate_self_signed_cert("custom.example.org", str(mat / "good"))
        enc = serialization.load_pem_private_key(Path(gk).read_bytes(), None).private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.BestAvailableEncryption(b"pw"))
        ek = mat / "enc.key"
        ek.write_bytes(enc)
        asked = []

        def answers(pair):
            it = iter(pair)
            setup._prompt_input = lambda prompt, default="": next(it)
            setup._prompt_yes_no = lambda prompt, default_yes=True: asked.append(prompt) or False
        answers([gc, str(ek)])
        res = setup._setup_ssl_custom("custom.example.org", {})
        check("custom: a pair with an encrypted key is not handed back (a self-signed pair is made instead)", res[2] == "selfsigned" and res[1] != str(ek)
              and cm.can_load(res[0], res[1])[0] is True and any("Re-enter" in a for a in asked), str(res))
        asked.clear()
        answers([gc, gk])
        res = setup._setup_ssl_custom("custom.example.org", {})
        check("custom: a good pair is accepted as it is", res == (gc, gk, "custom"), str(res))
        if cm.mldsa_available() and not cm.library_loads_mldsa():
            mc, mk = cm.generate_self_signed_cert("ml.example.org", str(mat / "ml"), key_type="ml-dsa-65")
            asked.clear()
            answers([mc, mk])
            res = setup._setup_ssl_custom("ml.example.org", {})
            check("custom: an ML-DSA pair this Python cannot load is not handed back", res[0] not in (mc,) and res[2] == "selfsigned" and cm.can_load(res[0], res[1])[0] is True, str(res))
        ec_, ek_ = cm.generate_self_signed_cert("ed.example.org", str(mat / "ed"), key_type="ed25519")
        asked.clear()
        answers([ec_, ek_])
        res = setup._setup_ssl_custom("ed.example.org", {})
        check("custom: an Ed25519 pair is not handed back as the main certificate (Chromium cannot connect to it)", res[0] != ec_ and res[2] == "selfsigned", str(res))
        ok, why = setup._can_load_pair(ec_, ek_)
        check("the setup helper is the shared rule: it refuses Ed25519 with the browser reason", ok is False and "Chromium" in why, why)
        # a pair that does not load is reported with the reason by the helper
        ok, why = setup._can_load_pair(gc, str(ek))
        check("the helper gives the reason for an encrypted key", ok is False and "pass" in why.lower(), why)
        # ---- the load check forced to refuse: keep-existing and both Let's Encrypt checks
        import cert_fixtures as fx
        good = fx.make_pair(str(mat / "fx"), "p256")
        good_before = tree(mat / "fx")
        sentinel = ("SENTINEL-CERT", "SENTINEL-KEY", "selfsigned")
        real_can_load = cm.can_load
        real_ssl, real_selfsigned = setup._setup_ssl, setup._setup_ssl_selfsigned
        asked = []
        try:
            cm.can_load = lambda c, k: (False, "pretend the library refuses it")
            setup._setup_ssl = lambda hostname, existing: sentinel
            setup._prompt_yes_no = lambda prompt, default_yes=True: asked.append(prompt) or True
            cfg = {}
            setup._setup_certificate_step(cfg, {"SSL_CERT": good[0], "SSL_KEY": good[1], "CERT_METHOD": "custom"}, "ops.example.org")
            check("setup keep-existing: a pair the library refuses is not offered or kept; the step asks for another one; the files are byte-identical",
                  not any("Keep existing" in a for a in asked) and cfg == {"SSL_CERT": "SENTINEL-CERT", "SSL_KEY": "SENTINEL-KEY", "CERT_METHOD": "selfsigned"}
                  and tree(mat / "fx") == good_before, str(cfg))
            # Let's Encrypt, with the certbot parts replaced
            hooks = []
            real_cm = (cm.request_letsencrypt_cert, cm.get_letsencrypt_cert_paths, cm.install_renewal_hook)
            real_which, real_port, real_geteuid = setup.shutil.which, setup._check_port_available, os.geteuid
            cm.request_letsencrypt_cert = lambda hostname, email, method="standalone": (True, "issued")
            cm.get_letsencrypt_cert_paths = lambda hostname: good
            cm.install_renewal_hook = lambda name="portal": hooks.append(name) or True
            setup.shutil.which = lambda name: "/usr/bin/" + name
            setup._check_port_available = lambda port: True
            os.geteuid = lambda: 0
            setup._prompt_input = lambda prompt, default="": "ops@example.org"
            setup._setup_ssl_selfsigned = lambda hostname, certs_dir, existing: sentinel
            try:
                res = setup._setup_ssl_letsencrypt("ops.example.org", str(Path(work) / "certs"), {})
                check("setup Let's Encrypt (certificate path): a pair the library refuses is not adopted (falls back), no renewal hook, files byte-identical",
                      res == sentinel and hooks == [] and tree(mat / "fx") == good_before, str(res))
                cm.can_load = real_can_load
                res = setup._setup_ssl_letsencrypt("ops.example.org", str(Path(work) / "certs"), {})
                check("... and the same pair, when the library loads it, is adopted (control: the refusal above came from the check)", res == (good[0], good[1], "letsencrypt") and hooks == ["portal"], str(res))
            finally:
                cm.request_letsencrypt_cert, cm.get_letsencrypt_cert_paths, cm.install_renewal_hook = real_cm
            # the path that runs when cert_manager cannot be imported (certbot is called directly)
            bad = str(mat / "fx" / "damaged_cert.pem")
            Path(bad).write_text(Path(good[0]).read_text() + "-----BEGIN CERTIFICATE-----\nMIIBgarbage\n-----END CERTIFICATE-----\n")
            real_modules = sys.modules.get("cert_manager")
            real_run, real_choice, real_live = setup.subprocess.run, setup._prompt_choice, setup._letsencrypt_live_paths

            class Done:
                returncode, stdout, stderr = 0, "", ""
            setup.subprocess.run = lambda *a, **kw: Done()
            setup._prompt_choice = lambda prompt, options: 3
            setup._prompt_yes_no = lambda prompt, default_yes=True: True
            sys.modules["cert_manager"] = None
            try:
                setup._letsencrypt_live_paths = lambda hostname: (bad, good[1])
                try:
                    res = setup._setup_ssl_letsencrypt("ops.example.org", str(Path(work) / "certs"), {})
                except SystemExit:
                    res = "exit"
                check("setup Let's Encrypt (direct certbot path): a damaged pair is not adopted", res == "exit", str(res))
                setup._letsencrypt_live_paths = lambda hostname: good
                res = setup._setup_ssl_letsencrypt("ops.example.org", str(Path(work) / "certs"), {})
                check("... and an intact pair is adopted (control)", res == (good[0], good[1], "letsencrypt"), str(res))
            finally:
                sys.modules["cert_manager"] = real_modules
                setup.subprocess.run, setup._prompt_choice, setup._letsencrypt_live_paths = real_run, real_choice, real_live
                setup.shutil.which, setup._check_port_available, os.geteuid = real_which, real_port, real_geteuid
        finally:
            cm.can_load = real_can_load
            setup._setup_ssl, setup._setup_ssl_selfsigned = real_ssl, real_selfsigned

        # ---- ML-DSA and Ed25519 are never taken as the main certificate, whatever the library says (no rig needed)
        if cm.mldsa_available():
            mlc, mlk = cm.generate_self_signed_cert("ml2.example.org", str(mat / "ml2"), key_type="ml-dsa-65")
            ml_before = tree(mat / "ml2")
            try:
                cm.can_load = lambda c, k: (True, "")
                ok, why = setup._can_load_pair(mlc, mlk)
                check("setup helper, load forced to yes: an ML-DSA pair is still refused as the main certificate", ok is False and "post-quantum signature (ML-DSA)" in why, why)
                asked.clear()
                setup._prompt_yes_no = lambda prompt, default_yes=True: asked.append(prompt) or True
                setup._setup_ssl = lambda hostname, existing: sentinel
                cfg = {}
                setup._setup_certificate_step(cfg, {"SSL_CERT": mlc, "SSL_KEY": mlk}, "ml2.example.org")
                check("setup keep-existing, load forced to yes: an ML-DSA pair is not kept", cfg["SSL_CERT"] == "SENTINEL-CERT" and not any("Keep existing" in a for a in asked) and tree(mat / "ml2") == ml_before, str(cfg))
                it = iter([mlc, mlk])
                setup._prompt_input = lambda prompt, default="": next(it)
                setup._prompt_yes_no = lambda prompt, default_yes=True: False
                setup._setup_ssl_selfsigned = lambda hostname, certs_dir, existing: sentinel
                res = setup._setup_ssl_custom("ml2.example.org", {})
                check("setup custom, load forced to yes: an ML-DSA pair is not handed back", res == sentinel, str(res))
            finally:
                cm.can_load = real_can_load
                setup._setup_ssl, setup._setup_ssl_selfsigned = real_ssl, real_selfsigned
    finally:
        setup.PROJECT_DIR = real_project
        setup._prompt_input, setup._prompt_yes_no = real_input, real_yes
        shutil.rmtree(work, ignore_errors=True)
        timer.cancel()


main()
if failures:
    print(f"\ntest_cert_setup: {len(failures)} FAILED: " + "; ".join(failures))
    sys.exit(1)
print("\ntest_cert_setup: all checks passed")
