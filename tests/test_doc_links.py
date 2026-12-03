"""Every relative markdown link and in-file anchor in README.md, CHANGELOG.md and docs/**/*.md points at a file
that exists and, when it has a #anchor, at a heading that exists in the target (GitHub's slug rules).

Markdown links and the targets of HTML `<img src>` and `<a href>` are checked. Links inside fenced code blocks and
inline code spans are not links and are skipped, as are http(s), mailto and other absolute URLs. A link to a
directory is fine when the directory exists. A root-absolute link (`/guides`) fails: on GitHub it points into the
repository, not at a route of a running portal, so it is dead; write the path in code instead.

Run: venv/bin/python tests/test_doc_links.py
"""

import re
import sys
from pathlib import Path
from urllib.parse import unquote

ROOT = Path(__file__).resolve().parent.parent
failures = []
checked = 0


def check(name, passed, detail=""):
    print(("ok:   " if passed else "FAIL: ") + name + (f"  ({detail})" if detail and not passed else ""), flush=True)
    if not passed:
        failures.append(name)


FENCE = re.compile(r"^\s{0,3}(`{3,}|~{3,})")


def visible_lines(text):
    """(line number, line) for every line outside a fenced code block."""
    fence = None
    for n, line in enumerate(text.split("\n"), 1):
        m = FENCE.match(line)
        if fence is None and m:
            fence = m.group(1)[0] * len(m.group(1))
            continue
        if fence is not None:
            if m and m.group(1)[0] == fence[0] and len(m.group(1)) >= len(fence) and line.strip() == m.group(1):
                fence = None
            continue
        yield n, line


def strip_code_spans(line):
    return re.sub(r"(`+)(.+?)\1", lambda m: " " * len(m.group(0)), line)


def slug(heading):
    """GitHub's anchor for a heading text: links and emphasis lose their markup, the text is lower-cased, anything
    that is not a letter, digit, space, hyphen or underscore is dropped, and each space becomes a hyphen."""
    h = re.sub(r"!?\[([^\]]*)\]\([^)]*\)", r"\1", heading)       # [text](url) -> text
    h = re.sub(r"<[^>]+>", "", h)                                   # inline html
    h = h.replace("`", "").replace("*", "").replace("~", "")
    h = h.strip().lower()
    h = "".join(c for c in h if c.isalnum() or c in " -_")
    return h.replace(" ", "-")


_anchors_cache = {}


def anchors(path):
    if path not in _anchors_cache:
        seen, out = {}, set()
        for _, line in visible_lines(path.read_text(encoding="utf-8")):
            m = re.match(r"^\s{0,3}#{1,6}\s+(.*?)(?:\s+#+)?\s*$", line)
            if not m:
                continue
            base = slug(m.group(1))
            n = seen.get(base, 0)
            seen[base] = n + 1
            out.add(base if n == 0 else f"{base}-{n}")
        _anchors_cache[path] = out
    return _anchors_cache[path]


LINK = re.compile(r"(?<!\\)!?\[(?:[^\[\]]|\[[^\]]*\])*\]\(\s*(<[^>]*>|[^)\s]*)(?:\s+\"[^\"]*\")?\s*\)")
HTML_ATTR = re.compile(r"""<(?:img|a)\b[^>]*?\b(?:src|href)\s*=\s*(?:"([^"]*)"|'([^']*)')""", re.I)
REFDEF = re.compile(r"^\s{0,3}\[[^\]]+\]:\s+(\S+)")


def links(path):
    for n, line in visible_lines(path.read_text(encoding="utf-8")):
        line = strip_code_spans(line)
        for m in LINK.finditer(line):
            yield n, m.group(1).strip("<>")
        for m in HTML_ATTR.finditer(line):
            yield n, (m.group(1) if m.group(1) is not None else m.group(2)).strip()
        m = REFDEF.match(line)
        if m:
            yield n, m.group(1).strip("<>")


def files():
    found = [ROOT / "README.md", ROOT / "CHANGELOG.md", ROOT / "ARCHITECTURE.md"] + sorted((ROOT / "docs").rglob("*.md"))
    return [p for p in found if p.is_file()]


# --- the slug rules, on headings the portal's documents use ---------------------------------------------------------
check("slug: spaces become hyphens and case is dropped", slug("Backups and Rollback") == "backups-and-rollback")
check("slug: punctuation goes, hyphen and underscore stay", slug("Web Browser (server-side)") == "web-browser-server-side"
      and slug("Rate_limits - v2") == "rate_limits---v2")
check("slug: code and link markup go", slug("`POST /api/x` and [a link](y.md)") == "post-apix-and-a-link")
check("slug: dots are dropped", slug("Upgrade notes for 1.11.0") == "upgrade-notes-for-1110")
check("slug: an em dash leaves two hyphens", slug("Step one — two") == "step-one--two")

# --- every link -----------------------------------------------------------------------------------------------------
for path in files():
    rel = path.relative_to(ROOT).as_posix()
    bad = []
    count = 0
    for n, target in links(path):
        if re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*:", target) or target.startswith("//"):
            continue                                            # http(s), mailto, other URL schemes
        if target.startswith("/"):
            count += 1
            bad.append(f"line {n}: {target} is a root-absolute link (dead on GitHub)")
            continue
        count += 1
        base, _, frag = target.partition("#")
        dest = path if base == "" else (path.parent / unquote(base)).resolve()
        if base != "":
            try:
                dest.relative_to(ROOT)
            except ValueError:
                bad.append(f"line {n}: {target} leaves the repository")
                continue
            if not dest.exists():
                bad.append(f"line {n}: {target} does not exist")
                continue
        if frag:
            if not dest.is_file() or dest.suffix.lower() != ".md":
                bad.append(f"line {n}: {target} has an anchor but the target is not a markdown file")
            elif unquote(frag).lower() not in anchors(dest):
                bad.append(f"line {n}: {target} has no heading with that anchor")
    checked += count
    check(f"{rel}: {count} relative links and anchors all resolve", not bad, "; ".join(bad[:8]) + (f" (+{len(bad) - 8} more)" if len(bad) > 8 else ""))

check("README.md, CHANGELOG.md and the upgrade notes were all read",
      {"README.md", "CHANGELOG.md", "docs/upgrade-notes/README.md"} <= {p.relative_to(ROOT).as_posix() for p in files()} and checked > 50, str(checked))

if failures:
    print(f"\ntest_doc_links: {len(failures)} FAILED: " + "; ".join(failures))
    sys.exit(1)
print(f"\ntest_doc_links: all checks passed ({checked} links)")
