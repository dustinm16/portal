"""setup.py's download path (install-mediamtx) caps every read: the archive, the checksum file, and the body of a
redirect answer (urllib reads that to the end with no limit of its own before it follows the redirect).

A fake release server on 127.0.0.1 (a thread) serves the files; nothing leaves the machine. Checked: the limits are the
ones of mediamtx_integrity, an oversized checksum file (with and without a Content-Length), an oversized archive, and
an oversized redirect body each refuse with a message and install nothing, the old binary stays, and a small redirect
body is still followed.

Run: venv/bin/python -B tests/test_setup_download_caps.py   (exit code 0 means pass)
"""
import contextlib
import hashlib
import io
import os
import shutil
import sys
import tempfile
import threading
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))
import exit_guard  # noqa: E402

failures = []
exit_guard.install(failures, "test_setup_download_caps")

import mediamtx_integrity as mi  # noqa: E402
import setup as portal_setup  # noqa: E402


def check(name, cond, detail=""):
    print(("PASS  " if cond else "FAIL  ") + name + (f"  ({detail})" if detail and not cond else ""), flush=True)
    if not cond:
        failures.append(name)


VER = "1.22.1"
NAME = mi.archive_name(VER)
RELPATH = f"/bluenviron/mediamtx/releases/download/v{VER}/"
SMALL = b"small archive"
state = {"sums": b"", "archive": SMALL, "redirect_body": b"moved", "chunked_sums": False}


class H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def _send(self, code, body, headers=(), length=True, chunked=False):
        try:
            self.send_response(code)
            for k, v in headers:
                self.send_header(k, v)
            if chunked:
                self.send_header("Transfer-Encoding", "chunked")
            elif length:
                self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.end_headers()
            if chunked:
                for i in range(0, len(body), 8192):
                    part = body[i:i + 8192]
                    self.wfile.write(b"%x\r\n" % len(part) + part + b"\r\n")
                self.wfile.write(b"0\r\n\r\n")
            else:
                self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            pass        # the client refused the answer before the end: what the caps are for
        self.close_connection = True

    def do_GET(self):
        p = self.path
        if p == RELPATH + mi.CHECKSUM_ASSET:
            self._send(200, state["sums"], chunked=state["chunked_sums"], length=not state["chunked_sums"])
        elif p == RELPATH + "moved-checksums":
            self._send(302, state["redirect_body"], [("Location", RELPATH + mi.CHECKSUM_ASSET)])
        elif p == RELPATH + NAME:
            self._send(200, state["archive"])
        else:
            self._send(404, b"no")


srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
threading.Thread(target=srv.serve_forever, daemon=True).start()
base = f"http://127.0.0.1:{srv.server_address[1]}"
portal_setup._MEDIAMTX_DOWNLOAD_BASE = base
tmp = Path(tempfile.mkdtemp(prefix="setupcaps_"))


def fetch(path, cap):
    try:
        data = portal_setup._download_capped(urllib.request.Request(base + path, headers=portal_setup._MEDIAMTX_HEADERS), None, cap)
        return data, None
    except mi.IntegrityError as e:
        return None, str(e)


def install(outdir):
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        ok = portal_setup.install_mediamtx(str(outdir), VER)
    return ok, buf.getvalue()


try:
    check("the limits are the ones of mediamtx_integrity",
          mi.MAX_ARCHIVE_BYTES == 150 << 20 and mi.MAX_CHECKSUM_BYTES == 64 << 10 and mi.MAX_REDIRECT_BODY_BYTES == 64 << 10)

    # a redirect body
    state["sums"] = b"ok"
    state["redirect_body"] = b"moved"
    data, err = fetch(RELPATH + "moved-checksums", mi.MAX_CHECKSUM_BYTES)
    check("a small redirect body is still followed", data == b"ok" and err is None, (data, err))
    state["redirect_body"] = b"x" * (3 << 20)
    data, err = fetch(RELPATH + "moved-checksums", mi.MAX_CHECKSUM_BYTES)
    check("a redirect answer with a 3 MB body is refused with a message",
          data is None and err and "redirect answer is larger" in err, (data and len(data), err))

    # the checksum file
    state["sums"] = b"a" * (mi.MAX_CHECKSUM_BYTES + 1)
    data, err = fetch(RELPATH + mi.CHECKSUM_ASSET, mi.MAX_CHECKSUM_BYTES)
    check("a checksum file over 64 KB is refused (Content-Length)", data is None and err and "larger than" in err, (data and len(data), err))
    state["chunked_sums"] = True
    data, err = fetch(RELPATH + mi.CHECKSUM_ASSET, mi.MAX_CHECKSUM_BYTES)
    check("a checksum file over 64 KB is refused (chunked, no Content-Length)", data is None and err and "larger than" in err, (data and len(data), err))
    state["chunked_sums"] = False

    # whole install: the old binary stays
    outdir = tmp / "bin"
    outdir.mkdir()
    (outdir / "mediamtx").write_bytes(b"OLD BINARY")
    state["sums"] = b"a" * (mi.MAX_CHECKSUM_BYTES + 1)
    ok, out = install(outdir)
    check("install: an oversized checksum file fails, says why, and keeps the old binary",
          ok is False and "larger than" in out and "nothing was installed" in out and (outdir / "mediamtx").read_bytes() == b"OLD BINARY", out)
    state["sums"] = f"{hashlib.sha256(SMALL).hexdigest()} *{NAME}\n".encode()
    state["archive"] = b"z" * 5000
    saved = mi.MAX_ARCHIVE_BYTES
    mi.MAX_ARCHIVE_BYTES = 4000            # a 150 MB body is not sent in a test: the limit is read from the module at call time
    try:
        ok, out = install(outdir)
        check("install: an oversized archive fails, says why, and keeps the old binary",
              ok is False and "larger than" in out and "nothing was installed" in out and (outdir / "mediamtx").read_bytes() == b"OLD BINARY", out)
    finally:
        mi.MAX_ARCHIVE_BYTES = saved
    state["redirect_body"] = b"x" * (1 << 20)
    # an oversized redirect body in front of the checksum file, through install_mediamtx
    orig = mi.release_urls
    mi.release_urls = lambda b, v: (orig(b, v)[0], orig(b, v)[1].replace(mi.CHECKSUM_ASSET, "moved-checksums"))
    try:
        ok, out = install(outdir)
    finally:
        mi.release_urls = orig
    check("install: an oversized redirect body fails and keeps the old binary",
          ok is False and "redirect answer is larger" in out and (outdir / "mediamtx").read_bytes() == b"OLD BINARY", out)
finally:
    srv.shutdown()
    shutil.rmtree(tmp, ignore_errors=True)

if failures:
    print(f"\ntest_setup_download_caps: {len(failures)} FAILED: " + "; ".join(failures))
    sys.exit(1)
print("\ntest_setup_download_caps: all checks passed")
