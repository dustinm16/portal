# Upgrade notes (pending, 1.27.0): schema record, rollback warning, failed schema changes

Written by the "schema" lane; merge into the 1.27.0 upgrade notes.

## What the portal now records in the database

At every start, after the migrations, the portal writes three settings (Admin > Settings does not show
them; read them with `sqlite3 portal.db "select key, value from settings where key like 'schema_%'"`):

- `schema_last_version`: the version that ran at the last start.
- `schema_highest_version`: the highest release (an exact tag such as `v1.27.0`) that ever ran on this
  database. A dev build (`git describe` output such as `v1.27.0-4-gabc1234`) never raises this value.
- `schema_highest_seen`: the highest base tag seen, dev builds included. "Older" is judged by this one:
  code whose base tag is lower than it is older (a dev build of `v1.27.0` followed by the release
  `v1.26.3` warns; a dev build followed by its own base tag does not).
- `schema_version_history`: JSON list of the last 20 starts, each with `version`, `at` (UTC) and `kind`
  (`first`, `upgrade`, `same`, `older`).

A version that is neither a release tag nor a dev build (for example `unknown`, which a staged copy
without git metadata reports) is not recorded. A database from before 1.27.0 has no record; its first
start with 1.27.0 is `first` and never a warning.

## Going back to an older release (rollback)

Admin > Updates > Roll back restores the code only, never the database. If the code that starts is lower
than `schema_highest_seen`, the portal still starts (a rollback must work), logs one WARNING
("This database was last run by a newer release (...)") at every such start, and the Updates tab shows
"This database was last run by a newer release (X). Read the 'how to go back' part of its upgrade notes."
The warning stays until a release at or above that version runs again. How each release behaves after
going back is described in the "how to go back" part of that release's own upgrade notes; no alert event
is raised (a new alert kind would change the alert catalogue, the README count and the API documents).
To start over on purpose (restoring a backup taken by the older release), delete the `schema_*` settings.

## Schema changes that fail at start

A statement of `MIGRATIONS` or a migration step that fails is no longer only a log warning. The portal
still starts (refusing to start would lock the operator out over, say, a missing index), but:

- the failure is logged at ERROR ("Schema change failed at start (statement N): ...");
- the first 20 failures are kept (the first is usually the cause of the rest; later ones only raise the
  count) in memory and in the setting `schema_migration_failures` (JSON with
  `total` and `items`; each item has the statement index or step name, the first 120 characters of the
  statement and the SQLite error; never row data, and an error that is not from SQLite is kept by class only);
- the Updates tab shows a red line "N schema changes failed at the last start" with the list;
- the setting is removed at the next start where nothing fails;
- while older code runs on a newer database (see above) failed statements are expected, because the older
  statements meet tables and columns they do not know. They are still recorded, but logged at WARNING and
  shown in yellow with "(expected while this older release runs on a newer database)".

Find a failure with `journalctl -u portal | grep "Schema change failed"` or
`sqlite3 portal.db "select value from settings where key='schema_migration_failures'"`.
Statement N is the N-th entry (counted from 0) of `MIGRATIONS` in `database.py`.

Steps covered: the statements of `MIGRATIONS` and the steps that already logged a warning when they gave
up (`_migrate_orphaned_stream_channels`, `_migrate_reaction_anonymous`, `_migrate_member_recording_flags`,
`_migrate_blocked_ips_canonical`, `_migrate_totp_and_backup_codes`, `_migrate_webhooks_owner_nullable`,
`_migrate_recordings_connections`, `_migrate_stream_bans_anonymous`,
`_relabel_private_stream_activity_at_start`, `_migrate_private_stream_keys`). The quiet encryption
steps (debug-level, "no such table" cases) and per-row clean-ups are not counted.

## Tolerated "already exists" answers are now exact

The old check ignored any error whose text contained "already exists" or "duplicate column". It now
accepts only SQLite's own answer for the very object the statement makes: `duplicate column name: c`
for `ALTER TABLE t ADD COLUMN c`, and `<index|table|trigger|view> n already exists` for
`CREATE ... n`. The same words about another object, or from another kind of statement, count as a failure.
A clean install and a second start report no failures.
