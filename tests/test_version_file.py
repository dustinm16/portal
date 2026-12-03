"""VERSION holds one valid semantic version, it is not older than the newest upgrade-notes page, and it equals the
newest released entry of CHANGELOG.md (the first `## [X.Y.Z]` heading; `## Unreleased` above it has no version).

Run: venv/bin/python tests/test_version_file.py
"""

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
failures = []

SEMVER = re.compile(r"^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$")


def check(name, passed, detail=""):
    print(("ok:   " if passed else "FAIL: ") + name + (f"  ({detail})" if detail and not passed else ""), flush=True)
    if not passed:
        failures.append(name)


def key(v):
    """Integer tuple of a plain X.Y.Z, so that 1.9.0 sorts below 1.26.0."""
    return tuple(int(x) for x in v.split("-")[0].split("+")[0].split("."))


raw = (ROOT / "VERSION").read_text(encoding="utf-8") if (ROOT / "VERSION").is_file() else ""
version = raw.strip()
check("VERSION exists and is one line with a final newline", raw == version + "\n" and "\n" not in version, repr(raw))
check("VERSION is a valid semantic version", SEMVER.match(version) is not None, repr(version))

if SEMVER.match(version):
    notes = [p.stem[1:] for p in (ROOT / "docs" / "upgrade-notes").glob("v*.md")]
    check("there are upgrade notes files", len(notes) > 0)
    newest = max(notes, key=key) if notes else "0.0.0"
    check(f"VERSION ({version}) is not older than the newest upgrade notes file (v{newest})", key(version) >= key(newest), f"{version} < {newest}")

    changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    heads = re.findall(r"^## \[(\d+\.\d+\.\d+)\]", changelog, re.M)
    check("CHANGELOG.md has released entries, newest first",
          len(heads) > 0 and heads == sorted(heads, key=key, reverse=True), str(heads[:3]))
    check("CHANGELOG.md starts with an empty '## Unreleased' heading above the first entry",
          re.search(r"^## Unreleased\n\s*\n## \[", changelog, re.M) is not None)
    check(f"VERSION ({version}) equals the top released entry of CHANGELOG.md ({heads[0] if heads else 'none'})",
          bool(heads) and heads[0] == version)
    check("every upgrade notes file has a CHANGELOG.md entry", all(v in heads for v in notes), str(sorted(set(notes) - set(heads))))

if failures:
    print(f"\ntest_version_file: {len(failures)} FAILED: " + "; ".join(failures))
    sys.exit(1)
print("\ntest_version_file: all checks passed")
