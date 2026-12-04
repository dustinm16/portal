"""Guards for the additional certificate chain.

* SSL_PQ_CERT and SSL_PQ_KEY are read by tls_context.py, cert_manager.py, config.py and the routes of the transport lane
  in server.py, and by nothing else: not MediaMTX (it would refuse classical players, measured), not setup, plugins,
  services, the server-side browser or any script. A new reader fails this test.
* update_env_ssl_paths (the main pair's rule) never touches the additional keys.
* The trust warning in the code is word for word the one in the notes (docs/upgrade-notes/v1.28.0.md)
  (it names the CA key's folder data/ca; the older text said certs/ca).

Run: venv/bin/python -B tests/test_tls_guards.py
"""

import ast
import re
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
import cert_manager as cm  # noqa: E402
import tls_context as tc  # noqa: E402

failures = []
import exit_guard  # noqa: E402
exit_guard.install(failures, "test_tls_guards")


def check(name, passed, detail=""):
    print(("ok:   " if passed else "FAIL: ") + name + (f"  ({detail})" if detail and not passed else ""), flush=True)
    if not passed:
        failures.append(name)


ALLOWED_FILES = {"tls_context.py", "cert_manager.py", "config.py", "server.py", "transport-admin.js"}   # the card only names them in the way-back text
ALLOWED_SERVER_FUNCTIONS = {"create_ssl_context", "_transport_env_pending", "transport_status_facts", "http_cert_issue_server"}
SKIP_TOP = {"tests", "docs", ".git", "venv", "backups", "node_modules"}
EXTENSIONS = {".py", ".sh", ".js", ".html", ".service", ".example", ".yml", ".yaml", ".json", ".txt", ".toml", ".cfg", ".ini"}

readers = []
tracked = subprocess.run(["git", "ls-files"], cwd=ROOT, capture_output=True, text=True).stdout.split("\n")
files = [ROOT / f for f in tracked if f] if tracked != [""] else []
if not files:
    files = [p for p in ROOT.rglob("*") if p.is_file()]
for p in files:
    rel = p.relative_to(ROOT)
    if rel.parts[0] in SKIP_TOP or p.suffix.lower() not in EXTENSIONS or not p.is_file():
        continue
    if rel.name == "api-docs.html" or rel.name.endswith(".md"):
        continue
    try:
        text = p.read_text(encoding="utf-8", errors="replace")
    except OSError:
        continue
    if "SSL_PQ" in text and rel.name not in ALLOWED_FILES:
        readers.append(str(rel))
check("no file outside tls_context.py, cert_manager.py, config.py and server.py mentions SSL_PQ (services, plugins, setup, rbrowser, scripts, pages)", not readers, str(readers))

# server.py: only the lane's own functions
tree = ast.parse((ROOT / "server.py").read_text(encoding="utf-8"))
bad = []
for top in tree.body:
    fname = getattr(top, "name", "<module>")
    for node in ast.walk(top):
        hit = (isinstance(node, ast.Attribute) and "SSL_PQ" in node.attr) or (isinstance(node, ast.Name) and "SSL_PQ" in node.id) \
            or (isinstance(node, ast.Constant) and isinstance(node.value, str) and "SSL_PQ" in node.value)
        if hit and fname not in ALLOWED_SERVER_FUNCTIONS:
            bad.append((fname, getattr(node, "lineno", 0)))
check("in server.py only create_ssl_context, _transport_env_pending, transport_status_facts and the issue-server route (its docstring) name SSL_PQ", not bad, str(bad[:5]))

# MediaMTX: its certificate comes from its own settings and never from the portal's
mtx = (ROOT / "services" / "mediamtx.py").read_text(encoding="utf-8")
check("services/mediamtx.py takes its certificate from its own configuration (tls_cert_path / tls_key_path), never the portal's pair",
      "Config.SSL" not in mtx and "SSL_CERT" not in mtx and "SSL_PQ" not in mtx and "tls_cert_path" in mtx)

# cert_manager: the main pair's rule leaves the additional keys alone
d = tempfile.mkdtemp(prefix="tls-guards-")
try:
    c, k = cm.generate_self_signed_cert("guard.example.org", d + "/pair")
    env = Path(d) / ".env"
    env.write_text("JWT_SECRET=x\nSSL_CERT=/old\nSSL_KEY=/oldk\nSSL_PQ_CERT=/pq/cert.pem\nSSL_PQ_KEY=/pq/key.pem\n")
    cm.update_env_ssl_paths(str(env), c, k)
    lines = env.read_text().splitlines()
    check("update_env_ssl_paths writes SSL_CERT and SSL_KEY only: the additional keys are byte-for-byte what they were",
          lines == ["JWT_SECRET=x", f"SSL_CERT={c}", f"SSL_KEY={k}", "SSL_PQ_CERT=/pq/cert.pem", "SSL_PQ_KEY=/pq/key.pem"], str(lines))
finally:
    import shutil
    shutil.rmtree(d, ignore_errors=True)
src = (ROOT / "cert_manager.py").read_text(encoding="utf-8")
a = src.index("def update_env_ssl_paths(")
b = src.index("def write_env_file(")
check("source: update_env_ssl_paths does not name the additional keys", "SSL_PQ" not in src[a:b])

# the trust warning: ONE text, in cert_manager; every copy is that text word for word
import html as _html  # noqa: E402
from html.parser import HTMLParser  # noqa: E402


def plain_text(raw: str) -> str:
    """Markdown or HTML reduced to words: tags, backticks and entities gone, white space collapsed."""
    raw = re.sub(r"<[^>]+>", "", raw)
    raw = _html.unescape(raw).replace("`", "")
    return re.sub(r"\s+", " ", raw).strip()


WARNING = plain_text(cm.ROOT_TRUST_WARNING)
check("the constant lives in cert_manager and tls_context only re-exports it", tc.ROOT_TRUST_WARNING is cm.ROOT_TRUST_WARNING
      and "ROOT_TRUST_WARNING = cert_manager.ROOT_TRUST_WARNING" in (ROOT / "tls_context.py").read_text(encoding="utf-8"))
check("the trust warning names data/ca/ca.key, and says what is true of snapshots after going back",
      "data/ca/ca.key" in WARNING and "certs/ca" not in WARNING and "is in no backup archive" in WARNING
      and "in no snapshot" not in WARNING and "snapshot made by an older release after going back copies it" in WARNING, WARNING[-260:])
docs = [ROOT / "docs" / "API.md", ROOT / "static" / "api-docs.html"] + [ROOT / "docs" / "upgrade-notes" / "v1.28.0.md"]
for p in docs:
    text = plain_text(p.read_text(encoding="utf-8"))
    starts = text.count("Installing this root lets whoever holds")
    full = text.count(WARNING)
    check(f"{p.name}: every copy of the trust warning is the whole text word for word ({starts} copies, {full} exact)", starts >= 1 and starts == full, f"{starts} vs {full}")
check("the notes and API documents are all checked (API.md, api-docs.html and the 1.28.0 notes)", len(docs) >= 3
      and any(d.name == "v1.28.0.md" for d in docs))
check("no pending notes file is left (the notes are docs/upgrade-notes/v1.28.0.md)", not list((ROOT / "docs" / "upgrade-notes").glob("pending-*.md")))
notes_text = plain_text(next(d for d in docs if d.name == "v1.28.0.md").read_text(encoding="utf-8"))
for heading in ("In one minute", "Breaking changes", "What changes", "Security", "What to do", "What was measured, and what was not", "Going back to 1.27.0"):
    check(f"the 1.28.0 notes have the house section: {heading}", ("## " + heading) in next(d for d in docs if d.name == "v1.28.0.md").read_text(encoding="utf-8"))
for item in ("Firefox, Safari and real phones", "Cloudflare to the origin", "A production host on OpenSSL 3.5 or newer", "MediaMTX with a CA-issued pair in production"):
    check(f"the 1.28.0 notes list as not measured: {item}", item in next(d for d in docs if d.name == "v1.28.0.md").read_text(encoding="utf-8"))
check("the 1.28.0 notes say Chromium 156 WAS measured trusting the chain with the root installed (scratch NSS database, both names, the control without the root fails)",
      "trusted the dual chain from the private CA for both host names" in notes_text and "ERR_CERT_AUTHORITY_INVALID" in notes_text and "scratch NSS database" in notes_text
      and "never verified as trusted by Chromium" not in notes_text)
check("the 1.28.0 notes say ML-DSA is never the main certificate but can be served as an additional chain (no 'cannot be installed' leftovers)",
      "never the server's main certificate" in notes_text and "ML-DSA, `make-cert` and the CA only" not in notes_text and "make-cert and the CA only" not in notes_text)
# the command line shows it when it creates or uses a CA, and check-tls shows it when there is one
out = []
d2 = tempfile.mkdtemp(prefix="tls-guards-cli-")
try:
    cm.cli_make_cert("ecdsa-p256", "cli.example.org", d2 + "/certs", d2 + "/.env", out_dir=d2 + "/out", use_ca=True, ca_dir=d2 + "/ca", echo=out.append)
    check("make-cert --ca prints the whole trust warning", any(cm.ROOT_TRUST_WARNING in line for line in out), str(out)[:200])
finally:
    shutil.rmtree(d2, ignore_errors=True)
fake = {"interpreter": "Python", "openssl": "OpenSSL", "hybrid_key_exchange": "x", "hybrid_basis": "version", "hybrid_detail": {},
        "key_exchange_groups": {"mode": "library default", "reason": "r"}, "primary_certificate": {}, "additional_chain": {"status": "not configured"},
        "certificate_authority": {"present": True, "fingerprint_sha256": "AA"}, "outbound_ssh": {}, "media": {"note": "m"}, "not_post_quantum": [], "notes": []}
check("check-tls prints the whole trust warning when there is a CA", cm.ROOT_TRUST_WARNING in tc.format_status(fake))
check("the card and /ca show the server's text only (neither script carries a copy of the sentence)",
      "Installing this root" not in (ROOT / "static" / "js" / "transport-admin.js").read_text(encoding="utf-8")
      and "Installing this root" not in (ROOT / "static" / "js" / "ca-page.js").read_text(encoding="utf-8"))

# wording where a reader first meets the feature
texts = {n: (ROOT / n).read_text(encoding="utf-8") for n in ("static/admin.html", "static/js/transport-admin.js", "docs/API.md", "static/api-docs.html", "tls_context.py")}
for name in ("static/admin.html", "static/js/transport-admin.js", "docs/API.md", "static/api-docs.html"):
    t = plain_text(texts[name])
    check(f"{name}: says an ML-DSA certificate proves which server you reached and does not protect recorded traffic, and that public CAs do not issue ML-DSA certificates",
          "proves which server you reached" in t and "does not protect traffic that someone records today to decrypt later" in t
          and "Public certificate authorities do not issue ML-DSA certificates" in t)
check("no text says browsers or Cloudflare would simply stop trusting the site (the Cloudflare case is stated as not measured)",
      not any(re.search(r"browsers would stop trusting|Cloudflare would stop trusting|Cloudflare and the browsers", t) for t in texts.values())
      and "not measured here" in plain_text(texts["docs/API.md"]) and "That was not measured here" in texts["static/js/transport-admin.js"])
check("version numbers not measured here are said to come from the OpenSSL change log (no bare 'needs OpenSSL 3.5 or newer')",
      not any("needs OpenSSL 3.5 or newer" in t or "needs OpenSSL 3.5 or" in t for t in texts.values())
      and "according to the OpenSSL change log" in texts["static/js/transport-admin.js"] and "OpenSSL change log" in texts["tls_context.py"])
check("rows decided from the library version say so, and the card intro does not say everything was measured",
      "from the library version" in texts["static/js/transport-admin.js"] and "the test handshake failed, so the answer is not confirmed" in texts["static/js/transport-admin.js"]
      and "measured when this page loaded" not in texts["static/admin.html"] and "decided by the library version, not measured" not in texts["static/js/transport-admin.js"])
check("no error text refers to a certificate authority step on the card (there is none)", "certificate authority step" not in texts["tls_context.py"] and "the card's" not in texts["tls_context.py"])

# wording rule: no overclaiming in what an operator or member reads
read_by_people = [ROOT / "tls_context.py", ROOT / "static" / "js" / "transport-admin.js", ROOT / "docs" / "upgrade-notes" / "v1.28.0.md"]
banned = re.compile(r"quantum[- ]safe|quantum[- ]proof|quantum[- ]resistant", re.I)
hits = []
for p in read_by_people:
    if p.exists():
        for n, line in enumerate(p.read_text(encoding="utf-8").splitlines(), 1):
            if banned.search(line) and not re.search(r"never|not a claim|no claim|do not", line, re.I):
                hits.append(f"{p.name}:{n}")
check("no operator-facing text calls the portal quantum-safe, quantum-proof or quantum-resistant", not hits, str(hits))

if failures:
    print(f"\ntest_tls_guards: {len(failures)} FAILED: " + "; ".join(failures))
    sys.exit(1)
print("\ntest_tls_guards: all checks passed")
