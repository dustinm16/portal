"""Which portal version last ran on this database, and what the admin page shows about it.

Admin > Updates > Roll back restores the code only, never the database. Nothing used to record
which release had touched the database, so starting older code on a newer one was silent. At
every start (after the migrations) record_start() stores, in the settings table:

- ``schema_last_version``    the version that is running now
- ``schema_highest_version`` the highest release (an exact tag) that ever ran on this database
- ``schema_highest_seen``    the highest base tag seen, dev builds included (what "older" is judged by)
- ``schema_version_history`` the last HISTORY_KEEP starts as JSON: version, UTC time, kind
                             (first, upgrade, same or older)

and, when the running base version is lower than the highest base seen, logs one WARNING and keeps
the fact for the admin status (public_status). One definition serves the history kind, the warning
and the admin state. The portal still starts: a rollback must work, and each
release's upgrade notes say how it behaves after going back.

A version counts only when it is a release tag (``v1.26.3``) or a ``git describe`` dev build
(``v1.26.3-4-gabc1234``); anything else ("unknown", a bare commit hash) is not recorded. A dev
build is compared by its base tag; it raises ``schema_highest_seen`` (so a rollback from a dev build
is warned) but never ``schema_highest_version`` (release bookkeeping).

An existing database from before this record has no marker; its first start is "first" and never
a downgrade warning.
"""

import json
import logging
import re
from datetime import datetime, timezone
from typing import Optional

logger = logging.getLogger("portal.database")

LAST_SETTING = "schema_last_version"
HIGHEST_SETTING = "schema_highest_version"
HISTORY_SETTING = "schema_version_history"
SEEN_SETTING = "schema_highest_seen"
HISTORY_KEEP = 20
MAX_VERSION_CHARS = 64

_RELEASE_RE = re.compile(r"v?(\d+)\.(\d+)\.(\d+)", re.ASCII)
_DEV_RE = re.compile(r"v?(\d+)\.(\d+)\.(\d+)-(\d+)-g[0-9a-f]{4,40}", re.ASCII)

# What this process found at its start; set by record_start, read by public_status.
_newer: Optional[dict] = None


def parse(version) -> Optional[tuple]:
    """((major, minor, patch), is_release) for a release tag or a dev build, else None."""
    if not isinstance(version, str):
        return None
    v = version.strip()
    if not v or len(v) > MAX_VERSION_CHARS:
        return None
    m = _RELEASE_RE.fullmatch(v)
    if m:
        return tuple(int(x) for x in m.groups()), True
    m = _DEV_RE.fullmatch(v)
    if m:
        return tuple(int(x) for x in m.groups()[:3]), False
    return None


def _canon(base: tuple) -> str:
    return "v%d.%d.%d" % base


def _read_history(raw) -> list:
    try:
        items = json.loads(raw) if raw else []
    except (TypeError, ValueError):
        return []
    if not isinstance(items, list):
        return []
    return [i for i in items if isinstance(i, dict)][-HISTORY_KEEP:]


async def highest_seen(db) -> Optional[tuple]:
    """The highest base version this database is known to have run: the larger of the three
    markers (highest release, highest base seen, last version), None without a marker."""
    marks = []
    for key in (SEEN_SETTING, HIGHEST_SETTING, LAST_SETTING):
        p = parse(await db.get_setting(key))
        if p:
            marks.append(p[0])
    return max(marks) if marks else None


async def is_older(db, version) -> bool:
    """True when ``version`` is a version that counts and is lower than the highest base seen.
    Reads only; used before the migrations run to tell how a failed schema change is worded."""
    parsed = parse(version)
    if parsed is None:
        return False
    seen = await highest_seen(db)
    return bool(seen and parsed[0] < seen)


async def record_start(db, version, now: Optional[datetime] = None) -> Optional[dict]:
    """Record this start in the settings; return what was found, or None when the version does
    not count. ``{"kind", "version", "highest", "older"}``; ``older`` is True when the running
    base version is lower than the highest base seen on this database (``highest`` is that one).

    The state and the WARNING come first; a failed write is logged once and does not raise."""
    global _newer
    _newer = None
    parsed = parse(version)
    if parsed is None:
        logger.info("Portal version %r is not a release or dev-build version; not recorded in the database",
                    str(version)[:MAX_VERSION_CHARS])
        return None
    base, is_release = parsed
    version = version.strip()

    seen = await highest_seen(db)
    last = parse(await db.get_setting(LAST_SETTING))
    last_base = last[0] if last else None
    high_raw = parse(await db.get_setting(HIGHEST_SETTING))
    highest = high_raw[0] if high_raw else None

    older = bool(seen and base < seen)
    if seen is None:
        kind = "first"
    elif older:
        kind = "older"
    elif base == seen:
        kind = "same"
    else:
        kind = "upgrade"

    new_highest = highest
    if is_release and (highest is None or base > highest):
        new_highest = base
    new_seen = seen if seen and seen > base else base
    info = {"kind": kind, "version": version,
            "highest": _canon(seen) if seen else None, "older": older}
    if older:
        _newer = {"running": version, "highest": info["highest"]}
        logger.warning("This database was last run by a newer release (%s); this code is %s. "
                       "A rollback restores code only, never the database: read the 'how to go back' "
                       "part of the upgrade notes of %s. Restore a database backup taken by this "
                       "release, or roll forward again (docs/upgrade-notes).",
                       info["highest"], version, info["highest"])
    try:
        stamp = (now or datetime.now(timezone.utc)).strftime("%Y-%m-%dT%H:%M:%SZ")
        history = _read_history(await db.get_setting(HISTORY_SETTING))
        history.append({"version": version, "at": stamp, "kind": kind})
        values = {LAST_SETTING: version, SEEN_SETTING: _canon(new_seen),
                  HISTORY_SETTING: json.dumps(history[-HISTORY_KEEP:])}
        if new_highest is not None:
            values[HIGHEST_SETTING] = _canon(new_highest)
        await db.set_settings(values)
    except Exception as e:
        logger.warning("Could not record the portal version in the database: %s", type(e).__name__)
    return info


def public_status(db) -> dict:
    """What the Updates tab shows: the newer-release state and the failed schema changes."""
    return {
        "newer_release": dict(_newer) if _newer else None,
        # failed schema changes are expected while an older release runs on a newer database
        "failures_expected": bool(_newer),
        "migration_failures": {
            "count": int(getattr(db, "migration_failure_total", 0)),
            "items": [dict(i) for i in getattr(db, "migration_failures", [])],
        },
    }
