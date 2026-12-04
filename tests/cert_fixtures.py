"""Ordinary certificates an operator already has, for the tests that pin what the portal must keep accepting.

Not a test. make_pair(folder, kind) writes <kind>_cert.pem and <kind>_key.pem and returns their paths. Kinds: rsa2048,
rsa3072, rsa4096, p256, p384 (self-signed leaves) and p256-intermediate (a leaf signed by an intermediate that a root
signed; the file holds the leaf and the intermediate, as a Let's Encrypt fullchain does)."""

import datetime
import os
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

KINDS = ("rsa2048", "rsa3072", "rsa4096", "p256", "p384", "p256-intermediate")


def _key(kind):
    if kind.startswith("rsa"):
        return rsa.generate_private_key(65537, int(kind[3:]))
    return ec.generate_private_key(ec.SECP384R1() if kind == "p384" else ec.SECP256R1())


def _cert(subject_cn, key, issuer_cert=None, issuer_key=None, ca=False, host=None):
    now = datetime.datetime.now(datetime.timezone.utc)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, subject_cn)])
    b = (x509.CertificateBuilder().subject_name(name).issuer_name(issuer_cert.subject if issuer_cert else name)
         .public_key(key.public_key()).serial_number(x509.random_serial_number())
         .not_valid_before(now - datetime.timedelta(minutes=5)).not_valid_after(now + datetime.timedelta(days=90))
         .add_extension(x509.BasicConstraints(ca=ca, path_length=0 if (ca and issuer_cert) else None), critical=True))
    if host:
        b = b.add_extension(x509.SubjectAlternativeName([x509.DNSName(host)]), critical=False)
        b = b.add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
    signer = issuer_key or key
    return b.sign(signer, hashes.SHA256())


def make_pair(folder, kind, host="ops.example.org"):
    Path(folder).mkdir(parents=True, exist_ok=True)
    pem = serialization.Encoding.PEM
    if kind == "p256-intermediate":
        root_key, mid_key, leaf_key = _key("p256"), _key("p256"), _key("p256")
        root = _cert("Test Root", root_key, ca=True)
        mid = _cert("Test Intermediate", mid_key, root, root_key, ca=True)
        leaf = _cert(host, leaf_key, mid, mid_key, host=host)
        chain = leaf.public_bytes(pem) + mid.public_bytes(pem)
        key = leaf_key
    else:
        key = _key(kind)
        chain = _cert(host, key, host=host).public_bytes(pem)
    cp, kp = Path(folder) / f"{kind}_cert.pem", Path(folder) / f"{kind}_key.pem"
    cp.write_bytes(chain)
    kp.write_bytes(key.private_bytes(pem, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    os.chmod(kp, 0o600)
    return str(cp), str(kp)
