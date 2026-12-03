"""Where the upgrade notes live, for the tests that read them.

Until release 1.26.3 every release's upgrade notes were a `### Upgrade notes for X.Y.Z` section of README.md.
They are now one file per release, docs/upgrade-notes/vX.Y.Z.md, because GitHub stops showing a README after
about 512 KB. The tests that check what the notes say use this module:

* readme()    the README as it is now (README-level checks)
* notes(v)    the text of one release's notes, without its title line
* combined()  the README with every notes file put back in place as a `### Upgrade notes for X.Y.Z` section,
              in the order the sections had in the README before they moved. Checks that look for a sentence
              anywhere in "the README or its notes", that search from one section to the next, or that
              compare the order of two sections read this text, so none of them got weaker.
"""
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
NOTES_DIR = ROOT / "docs" / "upgrade-notes"

# The order of the sections in the README before the move: 1.10.8 to 1.18.0 oldest first, then 1.26.3 down to
# 1.19.0 newest first. A release added later goes in front of 1.26.3 (newest first).
LEGACY_ORDER = ["1.10.8", "1.11.0", "1.12.0", "1.13.0", "1.14.0", "1.15.0", "1.16.0", "1.17.0", "1.18.0",
                "1.26.3", "1.26.2", "1.26.1", "1.26.0", "1.25.1", "1.25.0", "1.24.2", "1.24.1", "1.24.0",
                "1.23.1", "1.23.0", "1.22.0", "1.21.0", "1.20.0", "1.19.0"]


def vtuple(v):
    return tuple(int(x) for x in v.split("."))


def versions():
    """Every version that has a notes file, newest first."""
    found = [p.stem[1:] for p in NOTES_DIR.glob("v*.md")]
    return sorted(found, key=vtuple, reverse=True)


def readme():
    return (ROOT / "README.md").read_text(encoding="utf-8")


def notes(version):
    """The notes of one release: the file after its '# Upgrade notes for X' title line, ending with a newline."""
    raw = (NOTES_DIR / f"v{version}.md").read_text(encoding="utf-8")
    title, _, body = raw.partition("\n")
    assert title == f"# Upgrade notes for {version}", title
    return body


def combined():
    extra = [v for v in versions() if v not in LEGACY_ORDER]
    extra.sort(key=vtuple, reverse=True)
    order = LEGACY_ORDER[:9] + extra + LEGACY_ORDER[9:]
    rebuilt = "\n".join(f"### Upgrade notes for {v}\n" + notes(v).rstrip("\n") + "\n" for v in order)
    text = readme()
    m = re.search(r"^### Upgrade notes\n.*?(?=^## )", text, re.S | re.M)
    assert m, "README has no '### Upgrade notes' subsection"
    return text[:m.start()] + rebuilt + "\n" + text[m.end():]
