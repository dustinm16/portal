"""Helper for tests/test_tls_rig.py, run under the rig interpreter (OpenSSL 4.x). Not a test.

usage: tls_rig_server.py CHECKOUT WORKDIR MODE [primary-kind]
  serve   a loopback TLS server through tls_context with a dual chain from a private CA (prints one JSON line when ready,
          then one JSON line per handshake); `primary-kind` is ecdsa-p256 (default) or rsa-4096
  status  prints tls_context.transport_status for the dual chain, and the mapping when SSLObject.group is missing
  issue   runs tls_context.issue_server_certificates and builds a context from the .env it wrote
"""
import json
import os
import socket
import ssl
import sys
import threading

checkout, work, mode = sys.argv[1], sys.argv[2], sys.argv[3]
primary_kind = sys.argv[4] if len(sys.argv) > 4 else "ecdsa-p256"
sys.path.insert(0, checkout)
import cert_manager as cm  # noqa: E402
import tls_context as tc  # noqa: E402

HOST = "localhost"
STREAM = "stream.example.org"
ca = os.path.join(work, "ca")
out = os.path.join(work, "out")


def make_world():
    if not os.path.exists(os.path.join(ca, "ca.pem")):
        cm.create_ca(ca)
    res = {}
    for kt in (primary_kind, "ml-dsa-65"):
        host, extra = cm.server_names(HOST, STREAM)
        res[kt] = cm.issue_leaf(ca, host, extra, kt, out_dir=os.path.join(out, kt), overwrite=True)
    return res[primary_kind], res["ml-dsa-65"]


if mode == "serve":
    (ec_c, ec_k), (pq_c, pq_k) = make_world()
    ctx = tc.build_server_context(ec_c, ec_k, pq_c, pq_k, HOST, ca)
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(16)
    print(json.dumps({"ready": True, "port": srv.getsockname()[1], "ca": os.path.join(ca, "ca.pem"),
                      "state": tc.process_state(), "lib": ssl.OPENSSL_VERSION}), flush=True)

    def one(c):
        try:
            with ctx.wrap_socket(c, server_side=True) as s:
                g = s.group() if hasattr(s, "group") else None
                print(json.dumps({"ok": s.version(), "cipher": s.cipher()[0], "group": g}), flush=True)
                try:
                    s.settimeout(3)
                    if s.recv(4096).startswith(b"GET"):
                        s.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                except Exception:
                    pass
        except Exception as e:
            print(json.dumps({"fail": str(e)[:120]}), flush=True)

    while True:
        c, _ = srv.accept()
        threading.Thread(target=one, args=(c,), daemon=True).start()

elif mode == "status":
    (ec_c, ec_k), (pq_c, pq_k) = make_world()
    tc.build_server_context(ec_c, ec_k, pq_c, pq_k, HOST, ca)          # records the real context
    st = tc.transport_status(ec_c, ec_k, HOST, ca, pq_c, pq_k)
    body = lambda path: "".join(open(path).read().splitlines()[1:-1])
    res = {"status": st, "key_bodies": [body(ec_k), body(pq_k), body(os.path.join(ca, "ca.key"))]}
    real = ssl.SSLObject.group
    del ssl.SSLObject.group
    try:
        res["no_group_api"] = tc.transport_status(ec_c, ec_k, HOST, ca, pq_c, pq_k)
    finally:
        ssl.SSLObject.group = real
    print(json.dumps(res))

elif mode == "issue":
    os.makedirs(work, exist_ok=True)
    env = os.path.join(work, ".env")
    open(env, "w").write("JWT_SECRET=x\nSSL_CERT=/old/cert.pem\nSSL_KEY=/old/key.pem\n")
    cm.create_ca(ca)
    r = tc.issue_server_certificates(ca, os.path.join(work, "pairs"), env, HOST, "stream.example.org",
                                     {"cert": "/old/cert.pem", "key": "/old/key.pem"})
    vals = dict(line.split("=", 1) for line in open(env).read().splitlines() if "=" in line)
    ctx = tc.build_server_context(vals["SSL_CERT"], vals["SSL_KEY"], vals.get("SSL_PQ_CERT", ""), vals.get("SSL_PQ_KEY", ""), HOST, ca)
    st = tc.process_state()["additional"]
    res = tc.loopback_handshake(ctx, tc._client_context())
    print(json.dumps({"result": r, "env_keys": sorted(vals), "additional": st, "handshake_ok": res["ok"],
                      "key_modes": {k: oct(os.stat(vals[k]).st_mode & 0o777) for k in ("SSL_KEY", "SSL_PQ_KEY") if k in vals}}))
