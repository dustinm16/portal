# Pending upgrade notes: updates lane (for 1.27.0)

Operator-facing notes for the update changes. They are to be folded into the README by whoever owns it; this file
does not replace it.

## What changes

1. **When the portal asks GitHub is now a setting** (`update_check_mode`, Admin > Updates, superadmin changes it,
   every change is an audit log entry `updates.check_mode`).
   - `on_view` (default, same as before): a check when an administrator opens the Updates tab, at most one an hour.
     A system webhook that lists `update.available` still gets a daily look, as before.
   - `daily`: the portal also asks GitHub once a day by itself, with or without a webhook (the first one about ten
     minutes after start), for the portal and MediaMTX versions only; it does not run the pip or apt checks. This
     replaces the old `portal-update.timer` (which ran the full command line check, pip included).
   - `off`: the portal never asks GitHub for the portal or MediaMTX version, and never runs the pip check (PyPI), on its own: not when the Updates tab is
     opened, not on a timer, not for the alert. Only the **Check for Updates** button (superadmin only while off) or
     `sudo venv/bin/python server.py check-updates` asks. The update alert is silent while off.
   - What a check sends: up to three unauthenticated HTTPS GET requests to `api.github.com` (latest portal release,
     the list of releases, asked only when a newer one exists, latest MediaMTX release). GitHub sees the server's
     address and the time, and can tell from the request pattern (the list is only asked when a newer release exists)
     that an installation is behind. No account, no cookie, no portal version, no host name or member data is sent. The only header the portal
     chooses is the fixed `User-Agent: open-relay-portal-update-check` (before this release aiohttp's default
     `Python/3.x aiohttp/3.x` was sent, which named the library and Python versions).
   - **Python package check (pip, to PyPI).** `pip list --outdated` asks pypi.org once per installed package. PyPI
     therefore sees the server's address, the time, which packages are installed (the package names are the request
     addresses; installed versions are not sent) and pip's own User-Agent, which names
     the distribution name and version, the kernel release, the CPU type, and the Python, OpenSSL, glibc, pip and setuptools versions
     (measured with pip 26.2.2 against a local index, nothing was sent to PyPI). No package list is uploaded as a body. Before
     this release it ran on every view of the Updates tab in every mode. Now it follows the same rule as the GitHub
     checks: in `off` it never runs on its own (the Updates tab shows the last answer of this process, or "Not
     checked"); only Check for Updates by a superadmin, the command line check or applying a pip upgrade runs it. The
     daily tick never runs it. pip's own version check (a further request for `pip` itself) is switched off with
     `--disable-pip-version-check`.
   - **Requests to GitHub keep no cookie and read no proxy setting from the environment** (a dummy cookie jar,
     `trust_env` off). Redirects are followed by hand, at most 5, https only, and only to `api.github.com`,
     `github.com`, `objects.githubusercontent.com`, `release-assets.githubusercontent.com` and
     `codeload.github.com`; anything else is refused (the MediaMTX job fails with the host named in its log). A
     MediaMTX download therefore also talks to `github.com` and one of those storage hosts. `server.py install-mediamtx`
     applies the same rule.
   - Pressing **Apply** also contacts GitHub (`git fetch` against the configured git remote for the portal, the
     MediaMTX download, and `api.github.com` for the MediaMTX version) and, for pip, PyPI: that is an action of a
     superadmin, in every mode.
   - The **notice** is built from the last successful check, which is saved in the setting `update_last_check` (the
     latest version, the security flag and the time: nothing else), so it works after a restart without any request,
     in every mode. It shows only a plain `X.Y.Z` that is newer than the running version and clears itself when the
     running version is equal or newer. The list of skipped releases on the Updates tab comes from the answer of this
     process (empty after a restart until a check ran; in `off` mode until Check for Updates is pressed).
   - A check that **fails** no longer wipes what was known: the Updates tab keeps the last good answer and shows "Last
     check failed at <time>: <reason>" beside it; a failed check is not retried by a view within the hour.
   - A mode change is also recorded as the security event `update_check_mode_changed` (as well as the audit entry).
   - A **staged instance** (`PORTAL_STAGE_MODE=1`) makes no update request from any trigger.
   - Who may use the update routes is unchanged (the account's role decides, as before); the new settings route needs a
     superadmin whose credential carries admin power, like the backup settings. In `off` mode an administrator who is
     not a superadmin can no longer press Check for Updates (403).
2. **Notes for every skipped release.** When an update is available the check also fetches
   `/releases?per_page=100` (one more request) and the Updates tab lists every release between the running version and
   the new one, newest first, each collapsible, with a combined **Breaking changes** box (the section headed
   `Breaking changes` of each release) and a "security" mark for a release with a heading starting `Security`.
   Release text is shown as plain text (no markdown, no links except the release's own github.com address). Limits:
   100 releases, 64 KB per body, 512 KB in total (bodies and Breaking changes text together), each cut ends with `(cut)`. Every body is cut before it is looked at: the Breaking changes text and the security mark come only from the part that is kept, so a heading past the first 64 KB of a body is not seen, and a body that gets no room in the total is empty. For this to work release notes should use
   `## Breaking changes` and `## Security` headings.
3. **Admin notice.** Administrators see one dismissible line at the top of every page (floating over the top, below
   any announcement, on the full-height pages: terminal, remote desktop, browser, chat, watch, player) when the last
   check found a newer portal release:
   "Portal X.Y.Z is available (includes security fixes)", linking to Admin > Updates. Dismissal is per browser and per
   version; a security release shows again after 7 days. Members never see it (`/api/me` is asked first and the route
   refuses members). The notice never asks GitHub. In `on_view` mode it learns of a newer release when someone opens
   the Updates tab or the daily look for a listening system webhook runs (and remembers it across restarts); use `daily` for a notice that stays current.
4. **Version without git.** A `VERSION` file at the installation root (one line, `1.26.3`) is used when there is no
   `.git`. With `.git`, `git describe` stays authoritative. Without `.git` the Updates tab says updates cannot be
   applied from the page and shows the manual steps; the server refuses Apply for the portal (HTTP 409).
   **Keep `VERSION` equal to the release tag when you release** (it is only read without git).
   "No git" means the installation folder is not itself the top of a git repository (a real `.git` folder, or a
   worktree's `.git` file naming an existing folder). An install unpacked inside somebody else's repository, or with a
   stray empty `.git`, counts as no git everywhere: the version, Apply and the snapshot. Before, a snapshot there ran
   `git stash push` and could stash the parent repository's uncommitted work; now it runs git only in a real checkout.
5. **MediaMTX download check.** The Update Manager (and `server.py install-mediamtx`) downloads `checksums.sha256` from
   the same release, compares the SHA-256 of the archive before unpacking, and refuses (old binary kept, reason in
   the job log) on a mismatch, a missing checksum file or an archive with no line in it. Downloads are capped (archive
   150 MB, checksum file 64 KB). **This detects a corrupted or swapped archive. It does not detect a compromised
   release**: the archive and its checksum file come from the same place.
   MediaMTX publishes `checksums.sha256` from v1.13.0 on (checked: v1.12.3 and v1.11.0 have none; v1.13.0, v1.21.3 and
   later have it). Because of that `setup.py` now pins **1.21.3** (it was 1.9.3, which has no checksum file), the version
   production runs, and `sudo venv/bin/python server.py install-mediamtx [--version X.Y.Z]` takes an optional release.
   A fresh install therefore gets 1.21.3 instead of 1.9.3. The portal's generated `mediamtx.yml` was started against the
   real 1.21.3 binary on spare ports and loaded with no unknown-key error; it prints five deprecation warnings
   (`protocols`, `encryption`, `serverKey`, `serverCert`, `runOnNotReady`), which 1.21.3 still accepts. Only the
   `linux_amd64` archive is built (as before).
6. **`portal-update.service` and `portal-update.timer` are removed** from the repository (nothing installed them).
   If you installed them yourself: `sudo systemctl disable --now portal-update.timer` and delete the two files from
   `/etc/systemd/system`, then set the check mode to `daily` if you want the same daily check.

## What to do

- Nothing is required: the default (`on_view`) behaves as before.
- To stop automatic requests to GitHub: Admin > Updates > "Never by itself".
- To get the daily check without a timer: Admin > Updates > "Once a day by itself".
- Installations without `.git` (a tarball copy): create `VERSION` (it ships in the repository from 1.27.0) so the
  version shows; update by hand.

## How to go back

- The setting: choose "When an administrator opens the Updates tab" again (or delete the `update_check_mode` row from
  `settings`; a missing or unknown value is `on_view`).
- Code: the previous release has none of this; the new setting row and the new audit entries are ignored by it.
  No schema change, no migration.
- The removed unit files are in git history if you want them back (`git show v1.26.3:portal-update.timer`).
