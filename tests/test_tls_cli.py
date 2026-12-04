"""`server.py check-tls` prints the transport facts without the web page, from the configuration the service would use.

A temporary certificate pair, CA and environment; nothing is read from or written to the checkout's own .env, and no
network is used. Run: venv/bin/python -B tests/test_tls_cli.py
"""

import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
import cert_manager as cm  # noqa: E402

failures = []
import exit_guard  # noqa: E402
exit_guard.install(failures, "test_tls_cli")


def check(name, passed, detail=""):
    print(("ok:   " if passed else "FAIL: ") + name + (f"  ({detail})" if detail and not passed else ""), flush=True)
    if not passed:
        failures.append(name)


d = tempfile.mkdtemp(prefix="tls-cli-")
try:
    ca = os.path.join(d, "certs", "ca")
    cm.create_ca(ca)
    c, k = cm.issue_leaf(ca, "cli.example.org", None, "ecdsa-p256", out_dir=os.path.join(d, "out"))
    env = {k_: v for k_, v in os.environ.items() if not k_.startswith(("SSL_", "PORTAL_"))}
    env.update({"SSL_CERT": c, "SSL_KEY": k, "HOSTNAME": "cli.example.org", "JWT_SECRET": "x" * 40, "PORTAL_STAGE_MODE": ""})
    r = subprocess.run([sys.executable, "-B", str(ROOT / "server.py"), "check-tls"], capture_output=True, text=True, timeout=120, env=env, cwd=d)
    out = r.stdout
    check("check-tls exits 0", r.returncode == 0, (r.stdout + r.stderr)[-400:])
    for needle in ("Transport security (each line says whether it was measured by a handshake or read from the library version)", "Hybrid key exchange", "Key exchange groups", "Main certificate",
                   "Additional ML-DSA chain   : not configured", "Outbound SSH (asyncssh)", "Live video (MediaMTX)", "This release does not change:",
                   "AES-128 (Fernet)", "was not measured"):
        check(f"check-tls prints: {needle}", needle in out, out[:300])
    check("check-tls reports the Python and OpenSSL it runs on", "OpenSSL" in out and "Python " in out)
    check("check-tls reports a hybrid answer that is one of the three allowed words",
          any(w in out for w in ("offered (", "not available (", "library default (not confirmed) (")), out[:300])
    check("check-tls names the key exchange names asyncssh offers first", "mlkem" in out or "curve25519" in out, out)
    check("check-tls says no key and no PEM text", "PRIVATE KEY" not in out and "BEGIN" not in out)
    check("check-tls changes nothing: the certificate folder is as it was", sorted(os.listdir(os.path.join(d, "out"))) == ["issued-ecdsa-p256_cert.pem", "issued-ecdsa-p256_key.pem"])
    check("check-tls names the certificate by issuer kind", "issued by:" in out, out)
finally:
    shutil.rmtree(d, ignore_errors=True)

if failures:
    print(f"\ntest_tls_cli: {len(failures)} FAILED: " + "; ".join(failures))
    sys.exit(1)
print("\ntest_tls_cli: all checks passed")
