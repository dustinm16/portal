# Changelog

All notable changes to Open Relay Portal are listed here, newest first, in the shape of [Keep a Changelog](https://keepachangelog.com/en/1.1.0/). Each entry links to its upgrade notes (what to do, and how to go back) and to its GitHub release page. The index of all upgrade notes is in [docs/upgrade-notes/](docs/upgrade-notes/README.md).

## Unreleased

## [1.29.1](https://github.com/dustinm16/portal/releases/tag/v1.29.1) - 2026-12-31

**v1.29.1 - the web terminal's key bar stays on screen on phones, also in "desktop site" mode**

- On a phone the web terminal's key bar could end up below the visible edge of the screen, so switching it on seemed to do nothing. The terminal page now shrinks to the visible area, and the bar sits above the browser's toolbar or the on-screen keyboard.
- In a phone browser's "desktop site" mode the key bar, the header buttons and the default text size are enlarged to finger and reading size. A text size already chosen in that browser is kept.
- Pinch zoom leaves the terminal size alone, as before. If you rotate the device or resize the window while zoomed in, the height settles when you zoom back out. The terminal is now also refitted when the header grows.
- Added: a keyboard button in the terminal header on touch devices, which brings up the phone's keyboard. The header buttons on touch devices are more compact and wrap when they do not fit.
- Static files: `terminal.js` version 8, `terminal-keybar.js` version 3. No server code, schema or setting changed.
- Verified in an emulated phone browser (headless Chromium) only, not yet on a real device; Safari and Firefox were not tested.
- Known limits: in normal mobile mode the header takes one more line below about 400 pixels wide with the shell selector shown (about 360 without it); in "desktop site" mode the paste dialog and the recording banner are not enlarged. The key bar is wider than a phone screen: swipe it sideways to reach the rest (`|`, `~`, `/`, Paste, A- and A+ on most phones; in normal mobile mode also the right arrow on phones narrower than about 410 pixels, and the up arrow below about 360).
- Upgrade: nothing to do beyond the usual update; reload a terminal tab that was already open.
- Security: no vulnerability is fixed.

Breaking changes: None.

[Upgrade notes](docs/upgrade-notes/v1.29.1.md) | [GitHub release](https://github.com/dustinm16/portal/releases/tag/v1.29.1)

## [1.29.0](https://github.com/dustinm16/portal/releases/tag/v1.29.0) - 2026-12-09

**v1.29.0 - connections can reach private devices that the host's owner lists in CONNECTION_LAN_ALLOW (off by default)**

- Added: `CONNECTION_LAN_ALLOW` in `.env` lists private addresses or networks (IP addresses or CIDR networks, each optionally with a port; an IPv6 address in brackets when a port is given) that connections (SSH, SFTP, web interfaces, Proxmox and the other types) may target. Only private-use ranges are accepted (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 100.64.0.0/10, fc00::/7), nothing broader than /8 (IPv4) or /48 (IPv6); other entries are ignored with a warning in the log at start. It is empty by default: every private address stays refused with "Host not allowed" and nothing changes for an install that does not set it.
- Always refused, whatever is listed: loopback, link-local, multicast, the unspecified address, cloud metadata addresses and every address of the portal's own host (refused too when the host's addresses cannot be read).
- Only an administrator (role `admin` or `superadmin`) with a full-scope credential can save a connection to a listed target; for members the answer stays "Host not allowed". Such a save stores an approval mark tied to the host, port and target URLs; any later change of one of them ends it. At every connect the address that is dialled is checked again, the mark must match and the owner must still be an administrator. People the connection is shared with may use it. Scope: connections only; webhooks, relays, link previews and the server-side browser are unchanged.
- Added: the audit entry `connection.lan_target` (who, which connection, `created` or `retargeted`; no address), a read-only line in Admin > Settings (the entries only for a superadmin) and the field `connection_lan` in `GET /api/settings/permissions`. For an administrator with a full-scope credential the `403` for a refused host now reads `Host not allowed. Private addresses need an entry in CONNECTION_LAN_ALLOW in .env`.
- What it exposes: whoever is granted such a connection reaches the listed devices through the internet-facing portal; the device sees the portal's LAN address; someone with a shell on a listed device can go onward from it; a broad range can cover containers or virtual machines behind the host's bridge interfaces; an administrator who is not a superadmin can find out what is listed by trying to save connections.
- Database: one nullable column, `user_connections.lan_approved_fp`, added at start. 1.28.4 ignores it and starts on the same database, but then refuses private addresses again.
- Security: no vulnerability is fixed.
- Upgrade: nothing to do. To use it, add the setting to `.env`, restart and save each connection again as an administrator.

Breaking changes: None for an install without the setting, except the API additions above (the longer `403` text for administrators, the new field and the new audit action).

[Upgrade notes](docs/upgrade-notes/v1.29.0.md) | [GitHub release](https://github.com/dustinm16/portal/releases/tag/v1.29.0)

## [1.28.4](https://github.com/dustinm16/portal/releases/tag/v1.28.4) - 2026-12-09

**v1.28.4 - the portal stops and restarts in bounded time: a managed service that does not exit is killed, with its whole process group**

- Stopping or restarting the portal could take systemd's full stop timeout (90 seconds) and end with a forced kill when a managed service did not exit. Seen on Debian 13 with the search service (uWSGI): the portal's 10-second timeout killed the uWSGI master only, its workers kept the output pipes open, and the portal waited for them without a deadline.
- Each managed service is now started in its own session (process group). Stopping it sends SIGTERM, waits up to 10 seconds, then sends SIGKILL to the whole group and waits up to 5 seconds for it to be gone; processes left behind in the group are killed too. The portal's shutdown stops all running services side by side, with a ceiling of 30 seconds for the step. A warning is logged when a kill was needed.
- Tests: the server-side browser bridge test no longer applies its patched listener check to other sessions (it failed intermittently on a faster host); product behaviour is unchanged.
- Who is affected: installs with a managed service that can ignore SIGTERM or leave workers behind; observed only on Debian 13. Nothing to do. The restart into 1.28.4 is still done by the old code and can take up to 90 seconds once more.
- Security: no vulnerability is fixed.

Breaking changes: None for members or administrators. For operators: managed services now run in their own process group and session, so a script that signals the portal's process group no longer reaches them; systemd still stops them with the unit (same cgroup).

[Upgrade notes](docs/upgrade-notes/v1.28.4.md) | [GitHub release](https://github.com/dustinm16/portal/releases/tag/v1.28.4)

## [1.28.3](https://github.com/dustinm16/portal/releases/tag/v1.28.3) - 2026-12-09

**v1.28.3 - the server-side browser starts on systemd 256 and later (Debian 13), and typed text keeps characters that are on no key**

- On systemd 256 and later (Debian 13 has 257) the server-side Web Browser could not start: its preflight refused because the session saw a large private `/tmp` instead of the 32 MiB capped one. There `DynamicUser=yes` implies `PrivateTmp=disconnected`, a tmpfs that covers the unit's bind of the capped folder onto `/tmp` and `/var/tmp`. The unit now names `PrivateTmp=yes`. On systemd 252 (Debian 12) nothing changes. The feature failed closed: no session ran with an uncapped `/tmp`; the preflight check is unchanged.
- Text typed into the server-side browser that contains characters on no key of the layout (for example CJK or Arabic) could lose some of them on a faster host (measured on Debian 13: 17 of 24 characters arrived). The wait after a key is remapped is now 50 ms instead of 10 ms (`TYPE_MAP_WAIT_S`); cost: 50 ms per such character.
- Measured: the end-to-end run with a real Chromium session on Debian 13 (systemd 257, kernel 6.12) passes all 47 steps with this release.
- Who is affected: installs with the server-side browser switched on (it is off by default); the start failure only on systemd 256 or later. Nothing to do: sessions started after the restart use the new unit.
- Security: no vulnerability is fixed; the refusal was the sandbox check working as designed.

Breaking changes: None. The session unit has one more property, `PrivateTmp=yes`, for anyone who compares unit properties.

[Upgrade notes](docs/upgrade-notes/v1.28.3.md) | [GitHub release](https://github.com/dustinm16/portal/releases/tag/v1.28.3)

## [1.28.2](https://github.com/dustinm16/portal/releases/tag/v1.28.2) - 2026-12-09

**v1.28.2 - the portal and its tests behave the same on Debian 13 as on Debian 12**

- The portal and its test suite behave the same on Debian 13 (Python 3.13.5, OpenSSL 3.5) as on Debian 12 (Python 3.11, OpenSSL 3.0); the full test suite and a staged smoke run pass on both.
- The server-side browser's deny list, URL blocklist literals and probe targets write an IPv6 address as hex groups on every Python version (Python 3.13 prints an IPv4-mapped address with a dotted tail, so the text differed by version). The set of blocked networks did not change.
- A recording staging folder set to `/tmp` or `/var/tmp` is refused as a shared temporary folder also where that folder is a mount of its own (Debian 13 mounts `/tmp` as tmpfs); before, the message there said "mounted filesystem". It was refused either way.
- Measured on Debian 13 with OpenSSL 3.5.10: the portal's TLS listener negotiates the hybrid group X25519MLKEM768 with an OpenSSL 3.5 client, with no configuration (the library default).
- Tests only: umask 022 in the backup-uploads and snapshot tests; the issue-server test accepts the additional ML-DSA certificate for a client that advertises ML-DSA; the update announcement test no longer spins on Python 3.12 and later; the update client test expects pip's setuptools field only where setuptools is installed; the live-session playlist tests poll.
- Documentation: pip's User-Agent carries the setuptools version only where setuptools is installed (a venv made by Python 3.12 or later has none); the README and the 1.27.0 notes say so.
- Security: there is no security fix in this release; the set of blocked addresses is unchanged.

Breaking changes: None. A script that compares the deny list text of the server-side browser sees hex-group IPv6 text on Python 3.13 where it saw a dotted tail; on Python 3.11 the text is unchanged.

[Upgrade notes](docs/upgrade-notes/v1.28.2.md) | [GitHub release](https://github.com/dustinm16/portal/releases/tag/v1.28.2)

## [1.28.1](https://github.com/dustinm16/portal/releases/tag/v1.28.1) - 2026-12-09

**v1.28.1 - restored uploads are private, checked MediaMTX tags and downloads, and old server certificates can be pruned**

- Restored member uploads (`restore-archive --with-uploads`, `--uploads-into`) are created 0700 (folders) and 0600 (files) from the start; they were 0755 and 0644, so every local account could read members' private chat and DM attachments. A target folder that group or other can write to is refused with what to do.
- The live member uploads (chat and direct-message attachments, emotes, thumbnails) are created 0700 and 0600 from the start, and one background pass at start tightens what older releases wrote (0755 and 0644, readable by every local account): every folder and regular file when the portal runs as root (only what its own account owns otherwise), links skipped, changes made through open descriptors, no bit ever added, no owner changed, capped, recorded in the settings.
- `setup.py` (install-mediamtx) also caps the body of a redirect answer (64 KB) next to the archive (150 MB) and checksum file (64 KB) limits; an oversized answer is refused with a message and the old binary stays.
- A MediaMTX release tag from GitHub's API must be exactly `vX.Y.Z` (ASCII digits) before any download address is built, in the update check, Apply and `setup.py`.
- Every pip command the portal starts carries `--disable-pip-version-check`, so pip asks PyPI nothing of its own.
- `server.py make-cert --prune [--yes]` lists the old server certificate folders under `data/certs` that nothing uses (with creation time and key type) and deletes them only on `--yes` or a typed word; the pair the last "own certificate authority" run replaced is kept, and so is what the record of the pair `.env` names today says it replaced. The Transport security card shows the count and the command. The command takes the `.env` lock that issue-server now holds from the move of its folder to the `.env` write; for folders made by 1.28.0 (no record) the newest unused one is kept.
- The error text that `database.py` and the encryption migrations log goes through `migration_error_text` (every except block of `database.py`: the chat upload clean-up and its report, the sweep, the search), so a text cell that is not valid UTF-8 cannot reach those log lines or the report. Log lines written elsewhere in the server are unchanged.
- The uploads start pass skips the whole folder when `static` or `static/uploads` is a link (one warning, no marker) and leaves files with more than one name as they are. Emote categories are limited to 1-32 letters, digits, spaces, underscores and dashes on create and change (existing ones are untouched); a body that is not an object, or a name or category that is not text, answers `400`.
- Fixed: creating, changing and deleting a custom emote (`POST /api/emotes`, `PUT` and `DELETE /api/emotes/{id}`) answered `500` for everyone since emotes were added in 1.1.0; administrators, superadmins and moderators can manage them again, members get `403`.
- Security: items 1, 2, 3 and 6 above are hardening of the paths named.

Breaking changes: restored uploads and the live uploads are 0700 and 0600 (another local account, or a web server reading `static/uploads` directly, loses access); a MediaMTX version must be exactly `X.Y.Z` or `vX.Y.Z` (`V1.2.3`, `vv1.2.3` and a trailing line break are refused); folders made by "use the portal's own certificate authority" hold a `previous.json`; `GET /api/admin/transport` has a new field `unused_certificates`; `make-cert` has `--prune` and `--yes`; a category given for an emote must be 1-32 letters, digits, spaces, underscores or dashes (and not `__proto__`).

[Upgrade notes](docs/upgrade-notes/v1.28.1.md) | [GitHub release](https://github.com/dustinm16/portal/releases/tag/v1.28.1)

## [1.28.0](https://github.com/dustinm16/portal/releases/tag/v1.28.0) - 2026-12-04

**v1.28.0 - post-quantum certificates, a private certificate authority and an honest transport status**

- Every certificate is loaded into a throwaway TLS context of the running Python before it is used (upload, self-signed, Let's Encrypt, Apply, `setup`, `make-cert --install`); a pair the service could not load, an encrypted key or a chain browsers cannot take is refused with a reason and nothing is written. New self-signed certificates are ECDSA P-256 (RSA 4096 stays selectable).
- A small private certificate authority (`POST /api/certs/ca`, `server.py make-cert --ca`) in `data/ca`, and a signed-in page `/ca` for members: fingerprint, the trust warning, generic install and remove steps, the download. New pairs live under `data/certs`, which every release's rollback keeps.
- A post-quantum signature (ML-DSA) certificate can be served as an additional chain (`SSL_PQ_CERT`, `SSL_PQ_KEY`) next to the classical one, only when both leaves come from the portal's own CA, cover the same names and the runtime can load it; otherwise it is skipped with one warning. It is never the only certificate.
- Admin > Settings > Transport security, `GET /api/admin/transport` and `server.py check-tls` report the Python and OpenSSL, whether the hybrid post-quantum key exchange (X25519MLKEM768) is offered (measured by a handshake where the Python can name the group, from the library version otherwise), the certificates, outbound SSH, MediaMTX, and what this release does not change. A guarded superadmin action issues the server's certificate from the private CA; it never restarts.
- Security: the certificate routes and `PUT /api/settings/hostname` were open to any credential with the `admin` scope and now need a superadmin; a certificate the server could not load could be written to `.env` and stopped the service at the next start; the `.env` writer could be made to add or change lines; a rollback could remove certificate files.

Breaking changes: the certificate routes and the hostname route need a superadmin whose credential carries admin power; new self-signed certificates are ECDSA P-256; certificates the portal makes have a new profile; ML-DSA, Ed25519 and Ed448 are refused as the server's main certificate; chains over 10 certificates or 100 KiB are refused; new certificate files live under `data/` and a rollback to 1.27.0 keeps them; `.env` values with control characters are refused; `generate_self_signed_cert` does not replace a pair unless asked; host names are checked more strictly (63-character parts, no leading or trailing hyphen, `*.org`); `make-cert --ca` leaves carry `STREAM_HOSTNAME`; the two certificate audit rows are visible to a superadmin only; a lock file `.env.lock` appears next to `.env`.

[Upgrade notes](docs/upgrade-notes/v1.28.0.md) | [GitHub release](https://github.com/dustinm16/portal/releases/tag/v1.28.0)

## [1.27.0](https://github.com/dustinm16/portal/releases/tag/v1.27.0) - 2026-12-04

**v1.27.0 - updates you can find, read and trust**

- A setting says when the portal asks GitHub: when an administrator opens Admin > Updates (the default, as before), once a day by itself, or never by itself. "Never" also stops the Python package check, which asks PyPI, from running on its own.
- Admin > Updates lists the notes of every release an update skips, with a combined Breaking changes box and a security mark; administrators see one dismissible line on every signed-in page when a newer release is known. Release text is shown as plain text and cut at fixed sizes.
- MediaMTX archives are compared with the release's checksum file before anything is unpacked; new installs get MediaMTX 1.21.3 instead of 1.9.3.
- The version is read from a `VERSION` file when the installation is not a git checkout of its own; the portal records which release last ran on the database, warns when older code starts on a newer one, and keeps and shows schema changes that failed at start.
- Security: Apply, rollback and snapshot create and delete needed only an administrator's login session or any key of a superadmin; they now need the superadmin role and a credential with the `admin` scope. GitHub's answers are read with a size cap, update requests keep no cookie and follow redirects only to GitHub hosts, the snapshot's `git stash` can no longer reach a parent repository, and the pip check and what each check sends are stated and under the setting.
- The upgrade notes moved out of the README (it had grown past what GitHub shows) into `docs/upgrade-notes/`; new `CHANGELOG.md`, `VERSION`, `SECURITY.md`, `CONTRIBUTING.md`, issue and pull request templates and a checks workflow.

Breaking changes: nothing locks a member out. Apply, rollback, snapshot create and delete need the superadmin role and a credential with the `admin` scope (a session, or an API key or token with `admin` or `*`; before, any administrator's session and any superadmin key passed); status, check, job, history and the snapshot list need the admin or superadmin role and a credential with the `admin` scope; the notice and reading the check-mode setting need the role only. New installs and `install-mediamtx` get MediaMTX 1.21.3, and an install or update of a MediaMTX release without a `checksums.sha256` file (before v1.13.0) is refused; `install-mediamtx` no longer reads proxy variables; redirects to hosts other than GitHub's are refused; the log line `Migration skipped` is replaced by `Schema change failed at start` (ERROR) and "already exists" errors count only for the very object; an install that is not a git checkout of its own cannot be updated from the page (`409`); the update status answer has new keys (`check_mode`, `schema`, `portal.git`, `portal.releases`); in `off` mode only a superadmin can press Check for Updates; `portal-update.service` and `portal-update.timer` are removed; old `README.md#upgrade-notes-for-...` links no longer land on the text (it is in `docs/upgrade-notes/`).

[Upgrade notes](docs/upgrade-notes/v1.27.0.md) | [GitHub release](https://github.com/dustinm16/portal/releases/tag/v1.27.0)

## [1.26.3](https://github.com/dustinm16/portal/releases/tag/v1.26.3) - 2026-11-28

**v1.26.3: the server-side browser types any character**

- Send text, paste as typing and the phone keyboard field now type any character through a new request, `POST /api/rbrowser/session/type`; before, a session took only 16 different characters outside its prepared keyboard table and dropped the rest.
- ASCII and the prepared table are typed with their own keys, and the keyboard map is not changed for them.
- Keys pressed on the picture are held back while a text is being typed; Caps Lock in the remote browser is switched off for the text and put back afterwards.
- The page says when the outcome is not certain and never sends the same text twice on its own.
- Known limit: a character that is on no key can come out as another such character under heavy load (measured 4 in 25000 with all CPUs busy, 0 at rest).

Breaking changes: nothing locks a member out. New route `POST /api/rbrowser/session/type` (session owner only, 300 a minute, 64 KiB, `403` when the clipboard setting is off, `429` while another text of the same session is typed); `POST /api/rbrowser/session/resize` is rate limited before its body is read and bounded at 1 KiB; typing on the picture with your own keyboard takes 7 different characters outside the table per session instead of 16; while a text is typed, key presses on the picture are ignored, a resize is applied after the text, and "Copy from the browser" can fail.

[Upgrade notes](docs/upgrade-notes/v1.26.3.md) | [GitHub release](https://github.com/dustinm16/portal/releases/tag/v1.26.3)

## [1.26.2](https://github.com/dustinm16/portal/releases/tag/v1.26.2) - 2026-11-28

**v1.26.2 - a strict sandbox check for the Web Browser on the server**

- The sandbox check of the Web Browser preflight now watches every process below a headless Chromium that loads a page, and requires every renderer to have its own user and pid namespace and a seccomp filter count above the browser's.
- A renderer the check cannot read counts as unproven and fails the check; the check never puts a URL in its detail.
- It needs a kernel that reports `Seccomp_filters` (5.9 or newer, as far as known); on an older kernel it fails closed and the feature stays unavailable.
- The first start after the upgrade runs the sandbox check once; if it fails, the browser stays off until it passes.
- No setting, database column, route or static file changes.

Breaking changes: none listed in the release notes.

[Upgrade notes](docs/upgrade-notes/v1.26.2.md) | [GitHub release](https://github.com/dustinm16/portal/releases/tag/v1.26.2)

## [1.26.1](https://github.com/dustinm16/portal/releases/tag/v1.26.1) - 2026-11-28

**v1.26.1 - typed characters outside the US keyboard**

- Fixes lost characters outside the US keyboard in the Web Browser on the server: a session had only 18 spare keys, so from the 19th different character on every new one was dropped (a 5000-character Russian text arrived at 28 percent).
- Before the browser starts, the session now writes the usual characters onto its keyboard map: Western European letters, the euro sign, typographic quotes and dashes, Russian, Ukrainian and Belarusian Cyrillic, and Polish.
- Typing on the picture and the page's own text paths send the same key code for a character; a page that was open during the upgrade needs one reload.
- Still limited: other characters (Greek, Czech, Turkish, CJK, emoji) share 16 spare keys per session.

Breaking changes: none listed in the release notes.

[Upgrade notes](docs/upgrade-notes/v1.26.1.md) | [GitHub release](https://github.com/dustinm16/portal/releases/tag/v1.26.1)

## [1.26.0](https://github.com/dustinm16/portal/releases/tag/v1.26.0) - 2026-11-26

**v1.26.0 - the Web Browser on the server follows the portal theme**

- The Web Browser on the server follows the member's portal theme: the page sends its toolbar colour (`#rrggbb`) and `dark` or `light`, and nothing else.
- `POST /api/rbrowser/session` takes an optional `theme`; anything invalid counts as absent and is never a `400`.
- Each session gets one read-only policy file, `portal-theme.json`, removed when the session ends; a dark theme adds `--force-dark-mode`.
- The remote toolbar row is not the same pixel colour as the page's toolbar; the tab strip is exact for the 24 dark themes and within about 22 per colour channel for the light themes and Nord.

Breaking changes: none. No setting, table, column or route is added and nothing is migrated; a host prepared before this release has no placeholder file until the portal's next start, so sessions start without the colour until then; the sandbox check runs once after the upgrade; static file `rbrowser.js` v3; going back to 1.25.1 needs nothing.

[Upgrade notes](docs/upgrade-notes/v1.26.0.md) | [GitHub release](https://github.com/dustinm16/portal/releases/tag/v1.26.0)

## [1.25.1](https://github.com/dustinm16/portal/releases/tag/v1.25.1) - 2026-11-26

**v1.25.1 - Web Browser page layout fixes**

- Two layout fixes to the Web Browser page: between 641 and about 1000 pixels of width End session was partly out of sight, and the row of controls now wraps there too.
- A phone held upright no longer shows an empty band above and below the picture; the page asks for a remote window of the stage's own shape.
- No setting, route or database change. Not yet tested: Safari and WebKit, a real phone with its on-screen keyboard, and the path through Cloudflare.

Breaking changes: none listed in the release notes.

[Upgrade notes](docs/upgrade-notes/v1.25.1.md) | [GitHub release](https://github.com/dustinm16/portal/releases/tag/v1.25.1)

## [1.25.0](https://github.com/dustinm16/portal/releases/tag/v1.25.0) - 2026-11-26

**v1.25.0 - Web Browser on the server (optional)**

- Adds one optional feature, the Web Browser on the server: a Chromium inside a locked-down systemd unit of its own, shown to a member as a picture at `/rbrowser`. It is off by default and nothing changes on an install that does not switch it on.
- To enable it: install the packages, meet the host requirements (portal running as root, systemd 249 or newer, cgroup v2, unprivileged user namespaces, a kernel that loads a small BPF filter), and switch it on in Admin > Settings > Web Browser on the server. No session starts before the sandbox check has passed. Administrators only until you change who may use it.
- Pages are fetched by the server, so sites see the server's address; name lookups go to Cloudflare's resolver at `1.1.1.1` and the home page and search are DuckDuckGo.
- The portal keeps no destination log, but administrators have a root shell on the server and could observe a running browser. This is not anonymity and not end-to-end encryption.
- Limits: no downloads, uploads, sound, printing, extensions, Chromium sign-in or password manager.

Breaking changes: none expected. New settings (ten `rbrowser_` rows, written only when saved), new routes (`/rbrowser`, `/api/rbrowser/*`, `/api/admin/rbrowser*`, `/ws/rbrowser/{sid}`), seven new security event names (`rbrowser_*`) and four audit actions. The setup wizard gained a step 10 for the optional install, so a script that waits for "STEP 10: Admin User" finds the new step there; the later steps moved by one.

[Upgrade notes](docs/upgrade-notes/v1.25.0.md) | [GitHub release](https://github.com/dustinm16/portal/releases/tag/v1.25.0)

## [1.24.2](https://github.com/dustinm16/portal/releases/tag/v1.24.2) - 2026-11-26

**v1.24.2: fixes**

- Fix release: about 120 small fixes to things recorded while earlier releases were built and reviewed. Nothing new except optional member uploads in backup archives, off by default.
- Isolated page addresses are encrypted and longer; a state change from a sibling subdomain is refused (`403`); stored connection secrets are removed on more changes of a connection.
- Embedded browser: the address bar marks an address it could not confirm. Chat, streams and VOD, alerts and admin pages got fixes (for example the Activity feed keeps up to 500 events instead of 50).
- Admin > Settings > Backups > Include member uploads adds chat files, avatars, emotes and thumbnails to archives; restore is command line only, and an archive with uploads cannot be restored by 1.24.1 or earlier.

Breaking changes: nothing locks a member out. Isolated page addresses are encrypted and longer (an isolated page open during the upgrade needs one reload); a state change from a sibling subdomain is refused with `403`, sign-in included; stored connection secrets are removed on any change of a connection's type and when certificate checking is switched off (`stored_secrets_cleared`); at most 50 live API keys per member (`400` above that); ending sessions is limited to 30 calls a minute per account (`429`); `POST /logout` with a cookie and another credential ends the cookie's session, not the other credential's; an ambiguous `Content-Type` on an isolated page is served as a download; the automod pattern field takes one pattern per line; stream info addresses are built from the configured public name, not the `Host` header; automod triggers appear in the audit log and a sign-in block that runs out writes an `ip_unblocked` event.

[Upgrade notes](docs/upgrade-notes/v1.24.2.md) | [GitHub release](https://github.com/dustinm16/portal/releases/tag/v1.24.2)

## [1.24.1](https://github.com/dustinm16/portal/releases/tag/v1.24.1) - 2026-11-25

**v1.24.1: security release**

- Security release; upgrading is recommended for every instance. It fixes: a proxied or embedded-browser page could act as the person viewing it; an uploaded chat file could be served as a web page and uploads could be fetched without signing in; a former administrator's webhooks kept receiving events; stored connection secrets were readable through the API.
- Untrusted proxied pages (a web connection owned by a member and opened by someone else, and every page in browser mode) now open isolated; a one-time notice is shown before a shared web connection first opens.
- Stored connection secrets are write-only; uploads are served only to signed-in members (custom emotes stay public); signing out needs a POST.
- Page scripts no longer come from a CDN: hls.js, xterm.js, Chart.js, highlight.js, marked, DOMPurify and noVNC ship with the portal, with checksums.
- After upgrading: purge your Cloudflare cache, look at the webhooks listed as disabled, and review Admin > Settings > Shared web connections.

Breaking changes: for API clients, `POST /api/admin/streams/{id}/end` and `.../stop-relays` answer `400` without `"confirm": true` and `regenerate_key` on End now defaults to false; `POST /api/streams/{id}/regenerate-key` on a live stream answers `409` unless the body has `"end_live_session": true`; an API key limited to some scopes gets `403` on connection create, update, delete, share and connect; connection answers no longer contain stored secrets; a cookie-authenticated `POST`, `PUT`, `PATCH`, `DELETE` or socket upgrade from another site or from a proxied page is refused with `403`; `GET /logout` no longer signs out.

[Upgrade notes](docs/upgrade-notes/v1.24.1.md) | [GitHub release](https://github.com/dustinm16/portal/releases/tag/v1.24.1)

## [1.24.0](https://github.com/dustinm16/portal/releases/tag/v1.24.0) - 2026-11-24

**v1.24.0: streamer tools**

- Stream health panel for a stream's owner and administrators: bitrate with a small graph, uptime, source and codecs, relay and recorder state, warnings such as "no data". Readings arrive every 30 seconds and are kept in memory only.
- New Live streams tab for administrators with two confirmed, audited actions: End now (disconnects the encoder, by default replaces the stream key) and Stop relays.
- Chat overlay for OBS: the owner creates an overlay link in the stream settings and adds it as a browser source. The link is a credential for a read-only view of that one chat, stored as a hash and shown once.
- Whatever the overlay shows is broadcast to everyone who can see the video, also for a stream that is not public.

Breaking changes: none for existing clients. `/ws/overlay` and `/overlay/stream/{id}` are new paths (a proxied service whose path is `overlay` is no longer reachable under `/ws/overlay`); when a browser publish and the media server report the same go-live it is now one live session with one "started" entry in the activity log.

[Upgrade notes](docs/upgrade-notes/v1.24.0.md) | [GitHub release](https://github.com/dustinm16/portal/releases/tag/v1.24.0)

## [1.23.1](https://github.com/dustinm16/portal/releases/tag/v1.23.1) - 2026-11-23

**v1.23.1: privacy-first streaming and community platform**

- Wording and page metadata only: the project is now described as a privacy-first, self-hosted streaming and community platform. No behaviour, route, setting or database change.
- The README has a new opening with a "Privacy by design" section that states what the software does and where its limits are; page titles, descriptions and link previews were updated.
- Corrected claims: nothing is end-to-end encrypted (chat and direct messages are encrypted at rest with a key the server holds, so the server and its administrator can read them); it is not free of third-party hosts; it is not an anonymity tool and promises no protection from the operator of the server, a hosting provider or a legal demand.

Breaking changes: none (no behaviour change).

[Upgrade notes](docs/upgrade-notes/v1.23.1.md) | [GitHub release](https://github.com/dustinm16/portal/releases/tag/v1.23.1)

## [1.23.0](https://github.com/dustinm16/portal/releases/tag/v1.23.0) - 2026-11-23

**v1.23.0: plans and keepsakes**

- Stream schedule: the owner adds one-off or weekly slots in a chosen time zone; the offline watch page shows a countdown with an Interested toggle; a member who marked Interested gets exactly one reminder 10 minutes before the start.
- Calendar feed: User settings has an `.ics` link with a dedicated read-only token. The token is part of the URL, so it appears in proxy logs such as Cloudflare's; revoke the link if it leaks.
- Saved messages and reminders: "Save message" and "Remind me" in the message menu. Only references are stored, resolved through the normal access checks at every view, and nobody else can see what a member saved.
- Limits: 500 saved entries and 100 pending reminders per member.

Breaking changes: none for existing clients. Two new notification types (`stream_reminder`, `reminder`) that a client listing notifications sees as ordinary entries; the push switch "Streams you follow going live" now also covers stream reminders; the calendar feed link is revoked when the member's password is changed or reset and when an administrator signs the member out everywhere.

[Upgrade notes](docs/upgrade-notes/v1.23.0.md) | [GitHub release](https://github.com/dustinm16/portal/releases/tag/v1.23.0)

## [1.22.0](https://github.com/dustinm16/portal/releases/tag/v1.22.0) - 2026-11-23

**v1.22.0: dashboard and connection health**

- Dashboard organising: each member can file connections into folders, add tags and pins, with a filter box and a Recently used row. The filing is personal and nobody else sees it.
- Connection health checks, off by default: a superadmin switches them on; a dot per card shows up, down or unknown. Every check goes through the same host policy as a real connection.
- Maintenance mode for a service, a connection or the whole proxy, and dismissible announcements, both managed by administrators.
- Request IDs on every response and log line; a blocked or rate-limited client sees a short reference, and Admin > System > Network has a Reference lookup.

Breaking changes: a blocked or rate-limited browser gets an HTML page instead of JSON (API clients keep JSON with a new `ref` field; answers are `Cache-Control: no-store`); a connection shared with a member is listed without its host, port and config values; a client's `X-Request-ID`, `X-Correlation-ID` and `Request-Id` headers are never passed to an upstream; log lines start with `[req=XXXXXXXX]`; `use_count` of a proxied connection counts minutes of use, not requests; search that is switched off is logged once per 10 minutes at INFO and a hanging search backend answers `504`; the alert cap is 33 per 10 minutes.

[Upgrade notes](docs/upgrade-notes/v1.22.0.md) | [GitHub release](https://github.com/dustinm16/portal/releases/tag/v1.22.0)

## [1.21.0](https://github.com/dustinm16/portal/releases/tag/v1.21.0) - 2026-11-22

**v1.21.0: watch VODs in the browser**

- Watch VODs in the browser: My VODs has a Play button on every chunk, and the player offers previous and next chunk, speed, a resume position and "Play whole session". Only the streamer who owns a VOD can play it.
- H.264 video with AAC or MP3 audio plays without re-encoding; other formats are download only. Playable copies are kept in a capped local cache (`vod_play_cache_mb`, default 512).
- Recording protection: a recording is stopped gracefully when the disk is short of `vod_min_free_gb` or a streamer's upload backlog passes `vod_max_backlog_gb`.
- Nothing on the remote storage is replaced, and a local chunk is removed only after the remote copy has the same size. Fixed: ffmpeg could stall because its log output was never read.

Breaking changes: a running recording can now be stopped by the portal (low free disk or too large an upload backlog; new alert `vod.recording_stopped`); remote chunk numbers can differ from local ones and the `_recovered` suffix is no longer used; symbolic links on the VOD storage are no longer listed and a link leading outside the owner's VOD folder is refused; a narrowly scoped API key or token gets `403` on `/api/sftp/vod/*`; the uploader no longer uses a replacing rename; deleting a VOD that does not exist answers `404` instead of `502` and a zip download with a missing storage root answers `404` instead of an empty zip.

[Upgrade notes](docs/upgrade-notes/v1.21.0.md) | [GitHub release](https://github.com/dustinm16/portal/releases/tag/v1.21.0)

## [1.20.0](https://github.com/dustinm16/portal/releases/tag/v1.20.0) - 2026-11-22

**v1.20.0: moderation, recordings and retention**

- SSH session recording: administrators can record sessions of their own SSH connections (output only; keystrokes are never recorded), the terminal shows "This session is recorded", and a new admin Recordings tab lists, plays, downloads and deletes them.
- Voice moderation: moderators can kick someone from a voice room (60 second rejoin block), server-mute them and lock the room; participants show connection-quality bars. Server mute is cooperative: audio travels between browsers, not through the portal.
- Per-channel retention (and a shorter file retention), and a Prune tool for moderators and administrators that shows the count first.

Breaking changes: voice rooms are capped at 8 people by default (2 to 25); a member who is timed out or muted in a channel can no longer join its voice room and their call there ends; only an administrator can switch session recording on or off (a member's `recording` value is ignored, and a flag stored earlier is removed once); recordings have a disk budget (2048 MB by default, nothing recorded below 1 GB or 5 percent free, web terminal recordings included); a stored chat upload file can be removed while its message stays, marked "file removed".

[Upgrade notes](docs/upgrade-notes/v1.20.0.md) | [GitHub release](https://github.com/dustinm16/portal/releases/tag/v1.20.0)

## [1.19.0](https://github.com/dustinm16/portal/releases/tag/v1.19.0) - 2026-11-21

**v1.19.0: notification levels, mass mentions and phone notifications**

- Notification levels per chat channel (All messages, Mentions only, Nothing, Default) and a mute for 1, 8 or 24 hours, stored on the server and private to the member; unread badges update live.
- `@here` and `@everyone` for staff, moderators and channels whose "allow mass mentions" switch is on (off by default), limited to one per sender and channel per 60 seconds and 500 members notified.
- Phone notifications (Web Push), switched on per device by the member. A push never contains message text, a sender name or a stream title. They pass through the browser makers' push services.
- On iPhone and iPad push works only from the installed home-screen app (iOS 16.4 or later).

Breaking changes: the star on a chat channel is replaced by a bell menu (a starred channel becomes "All messages"); `here` and `everyone` are reserved names; proxied responses lose the `Service-Worker-Allowed` header and proxied SVG, XHTML and XML documents get a content security policy; the portal serves `/sw.js` and `/manifest.webmanifest`; outbound connections to the browser makers' push services (Google, Mozilla, Apple, Microsoft), only for members who enabled notifications, switchable off in Admin > Settings > Push notifications.

[Upgrade notes](docs/upgrade-notes/v1.19.0.md) | [GitHub release](https://github.com/dustinm16/portal/releases/tag/v1.19.0)

## [1.18.0](https://github.com/dustinm16/portal/releases/tag/v1.18.0) - 2026-11-20

**v1.18.0: access, grants and login defence**

- A connection share and a service grant can expire (1 hour to 90 days, or until revoked), enforced on every read.
- An SSH connection can store its password (write-only; sent only to a host whose key is pinned and matches).
- API keys can be bound to up to 10 addresses or networks, with a scope picker and a Stale badge for unused keys.
- Login defence: failed sign-in bans (off by default) and a limit of about 30 requests a minute per address for logged-out requests to `/proxy/`, `/search` and `/browser`.

Breaking changes: new API keys expire in 90 days by default (send `"expires_days": "never"` to keep the old behaviour); an API key cannot create API keys (`403`); key creation is validated and answers `400` for an unknown scope, an empty scope list, an unreadable expiry or a bad address range; `has_password` is no longer sent for `ssh` and `sftp` connections (`has_stored_password` and `credential_mode` replace it); the file browser no longer sends a password to a connection that skips the host key check; revoking a share, leaving one, deleting the connection or the owner's account closes the other person's open terminal, file and relay sessions (close code `4010`); logged-out requests to `/proxy/`, `/search` and `/browser` are limited to about 30 a minute per address (`429`).

[Upgrade notes](docs/upgrade-notes/v1.18.0.md) | [GitHub release](https://github.com/dustinm16/portal/releases/tag/v1.18.0)

## [1.17.0](https://github.com/dustinm16/portal/releases/tag/v1.17.0) - 2026-11-20

**v1.17.0: real viewer counts, stream mods, game field**

- The viewer count is real: people who passed the portal's playback check lately, one signed-in person once across tabs and devices. It is kept in memory only, with no address or browser string stored and no list of who is watching.
- Stream mods: the owner appoints up to 20, who can pin, time out, ban, delete, run polls and set slow mode in that stream's chat only.
- Streams carry an optional game; title and game changes show without a reload.

Breaking changes: a stream ban now also refuses signed-in viewing (bans placed under 1.16.0 apply from the first start); `viewer_count` means something else (an external WHEP player must call the heartbeat route to stay counted); moderation in a stream chat follows one rank rule (an owner can no longer ban a staff member); an existing `moderator` row on a stream's own chat becomes a stream mod; the pinned list and message history no longer carry who pinned a message for ordinary members; `stream_info` is a new chat socket frame and out-of-range ids in moderation socket actions answer an error frame.

[Upgrade notes](docs/upgrade-notes/v1.17.0.md) | [GitHub release](https://github.com/dustinm16/portal/releases/tag/v1.17.0)

## [1.16.0](https://github.com/dustinm16/portal/releases/tag/v1.16.0) - 2026-11-20

**v1.16.0: private means private, go-live notices, follows**

- Security: a stream key was accepted as its owner's sign-in on every API route; stream keys now sign in nowhere. Upgrade recommended.
- Private streams are private everywhere: viewing is decided in one place, and the share link of a private stream no longer plays for anyone else. WebRTC viewers who are already connected keep receiving media after a stream turns private until they reconnect.
- Members can follow a stream; follows are private (the owner sees a count, never names). Go-live is announced once per 10 minutes per stream, with an optional go-live message, cards in the stream's chat and a live-now strip.

Breaking changes: stream keys sign in nowhere (`403`); scoped API keys no longer work on stream, recording (VOD) and follow routes; who may watch is one rule (owner and administrators always, a signed-in member only a public stream, a logged-out visitor only a public stream with the open link and its current `pub_` key), so share links of private streams stop working for everyone else; every viewing refusal is the same `404` and playback answers are `Cache-Control: private` unless the stream is public with the open link; `stream.live` webhook payloads carry a watch URL and no keys, and events of private streams go to system hooks only; stream listings and the detail route return a fixed set of fields to anyone but the owner; chat-page notification bells stored in the browser are replaced by follows (members follow again once).

[Upgrade notes](docs/upgrade-notes/v1.16.0.md) | [GitHub release](https://github.com/dustinm16/portal/releases/tag/v1.16.0)

## [1.15.0](https://github.com/dustinm16/portal/releases/tag/v1.15.0) - 2026-11-19

**v1.15.0: alert channels and operations events**

- Alert channels: outgoing webhook formats ntfy, Gotify, Discord and Slack next to the signed generic one, managed by superadmins under Admin > Webhooks. Nothing is sent anywhere until a superadmin creates a hook and picks events.
- By default a non-generic hook sends a title and a one-line summary only; message text, IP addresses and other details need the per-hook include details switch. Private channels, DMs and the chat of non-public streams are never sent in these formats.
- Per-format credentials are encrypted at rest and never returned by the API; a LAN or loopback receiver needs the allow private switch, which only a superadmin in a browser session can set.
- A first set of security and operations alerts, with cooldowns and a global limit of 30 alerts per 10 minutes. Tested only against a local test receiver.

Breaking changes: webhook routes check the credential, not only the role (stream keys are refused with `403`; creating, changing, deleting or testing a hook needs a full-scope credential); an incoming hook's URL token is returned only at creation and to its owner with a full-scope credential; changing a hook's format requires sending the URL again (`400` otherwise) and moving a hook to another scheme, host or port drops stored ntfy or Gotify credentials unless sent again; webhook payloads for anonymous posts carry no author id and presence events are not sent for members who appear offline; user hooks subscribe through an allow-list of events (operations and security alerts go to system hooks only); audit entries about system hooks and alert routing are visible to superadmins only.

[Upgrade notes](docs/upgrade-notes/v1.15.0.md) | [GitHub release](https://github.com/dustinm16/portal/releases/tag/v1.15.0)

## [1.14.0](https://github.com/dustinm16/portal/releases/tag/v1.14.0) - 2026-11-19

**v1.14.0: chat history, search and voice setup**

- Chat history: scroll up to load older messages, open replies, pins, search results and mentions in context, and a Jump to present bar.
- Search operators: `from:`, `in:`, `has:link`, `has:file`, `has:image`, `is:pinned`, `before:`, `after:`, negation for `from:` and `in:`, and quoted phrases.
- Voice setup panel that works: input and output device pickers, a real voice-activity gate, a level meter, an opt-in microphone test and a push-to-talk release delay.
- Access fixes: a member could point their own stream at any chat channel so that deleting the stream deleted the channel (now set by the server only); read access is checked again on every chat socket action.

Breaking changes: the chat of a stream that is not public is closed to everyone except the stream's owner and admins (and the channel is no longer listed for members who cannot read it); stream settings accept only the editable fields (`400` for a body with none of them or a wrong type or length); `GET /api/chat/thread/{id}` answers `404` instead of `403` for a message the caller may not read; `GET /api/chat/search` answers `400` for unknown operators, bad dates and out-of-range ids, limits `offset` to 2000 and refuses `channel_id=0`; a voice-detection threshold saved earlier now really gates the microphone.

[Upgrade notes](docs/upgrade-notes/v1.14.0.md) | [GitHub release](https://github.com/dustinm16/portal/releases/tag/v1.14.0)

## [1.13.0](https://github.com/dustinm16/portal/releases/tag/v1.13.0) - 2026-11-18

**v1.13.0: audit trail and sessions**

- Security event log: sign-ins, failures, session changes, key, role and block changes, kept with IP address and user agent for 180 days by default (`retention_security_events_days`) and readable by superadmins only.
- Sessions: a section in the profile settings lists signed-in devices and lets a member sign out one device or all others; administrators can sign a user out everywhere.
- Lockout-safe blocking: every automatic block checks one exemption rule first (loopback, this host, trusted proxies, Cloudflare, `NEVER_BAN_CIDRS`, a never-ban list); `server.py unblock` and `server.py clear-bans` work with the server stopped. Scanner blocking is still off by default.
- Cloudflare ranges are refreshed weekly (switch off with `cf_ranges_refresh`), validated and swapped atomically; a proxy-trust check warns about a risky `TRUSTED_PROXIES` setup.

Breaking changes: the portal now stores IP addresses and user agents (security event log kept 180 days by default, readable by superadmins only; each sign-in session records where it was made and last used); a failed sign-in no longer records or logs the typed name unless it is an existing account; a new scheduled outbound request, once a week, fetches Cloudflare's published IPv4 and IPv6 ranges and sends no portal or user data (turn off with `cf_ranges_refresh`); blocked addresses are stored in canonical form and duplicates are merged; API key "last used" is written at most once a minute; the audit entry for a never-ban list change holds counts only.

[Upgrade notes](docs/upgrade-notes/v1.13.0.md) | [GitHub release](https://github.com/dustinm16/portal/releases/tag/v1.13.0)

## [1.12.0](https://github.com/dustinm16/portal/releases/tag/v1.12.0) - 2026-11-18

**v1.12.0: quick wins**

- Voice: closing a second tab no longer drops the call, and the seat is held for 20 seconds on a dropped connection.
- Web terminal on phones gets a key bar; watch pages get a picture-in-picture button and a pop-out chat window.
- Moderation and proxy fixes: edits are moderated like new messages, regex automod rules are validated and bounded, and the proxy replaces client-supplied `X-Forwarded-*` headers.
- Thumbnails: one capture per stream at a time, at most two at once, at lower CPU and disk priority.

Breaking changes: logging out, revoking a session or an API key now ends everything opened with it (sockets, voice calls, in-flight proxied downloads); message edits are moderated like new messages; regex automod rules are validated and bounded (500 characters, nested quantifiers refused, a stored rule that fails shows "not enforced"); proxy: client-supplied `X-Forwarded-*` and client-IP headers are dropped and replaced, the `timeout` setting is an idle timeout, redirects are followed at most 5 times, and `rewrite_urls` and `preserve_host` are no longer options; embedded browser cookies are scoped per site (members may need to sign in again); chat upload files are deleted with their messages unless another message refers to them; at most 20 open sockets per user; a failed or busy thumbnail capture answers `503` with `Retry-After`.

[Upgrade notes](docs/upgrade-notes/v1.12.0.md) | [GitHub release](https://github.com/dustinm16/portal/releases/tag/v1.12.0)

## [1.11.0](https://github.com/dustinm16/portal/releases/tag/v1.11.0) - 2026-11-18

**v1.11.0: data safety and honest remote access**

- Backups: archives with a manifest and sha256 hashes, a superadmin Backups card, `server.py backup-archive` and `server.py restore-archive`. Scheduled backups are on by default (daily, newest 7 kept) and every update takes a backup first.
- SSH and SFTP connections verify the server's host key (pinned on first use, refused until the owner accepts a changed one).
- Only stored credentials are offered to remote hosts; the portal's own SSH keys, SSH config and agent are no longer used.
- Terminal recordings are written as the session runs, owner-only and capped at 50 MB each; VOD chunks waiting for upload survive a restart.

Breaking changes: existing SSH and SFTP connections and admin SSH services are refused until the owner (or an admin, for a service) accepts the host key; only stored credentials are offered to remote hosts (the portal's own SSH keys, SSH config and agent are no longer used, SSH agent authentication is removed, key file paths are refused on user connections); terminal recordings older than 30 days are deleted at the first cleanup (`retention_recordings_days` 0 keeps everything); scheduled backups are on by default and archives hold the database, `.env`, the encryption salt and the invite code, so treat them as secrets; every update takes a backup first and does not start if it fails; "RDP Desktop" is renamed "Desktop (VNC protocol)" with default port 5900 for new connections; accepting a host key, downloading or deleting a backup, changing the extra backup destination and lowering the keep count need a browser login session.

[Upgrade notes](docs/upgrade-notes/v1.11.0.md) | [GitHub release](https://github.com/dustinm16/portal/releases/tag/v1.11.0)

## [1.10.8](https://github.com/dustinm16/portal/releases/tag/v1.10.8) - 2026-11-18

**v1.10.8 — security patch**

- Security patch; upgrade recommended for every install. Second factor is enforced on token requests (`totp_code`), with wrong-code throttling.
- Connection, relay, webhook and VOD storage targets are checked against the address they resolve to, and the checked address is the one dialled.
- Private stream playback keys are no longer included in notifications, webhooks or listings for other users; anonymous chat authors are not identified to other members (moderators, admins and the author still see the identity).
- Tokens, API keys, stream keys and session values are redacted in the logs; update snapshots are owner-only.
- Added `server.py backup-db` and `tools/stage_smoke.py`.

Breaking changes: accounts with two-factor authentication must send `totp_code` with `POST /api/token` or use an API key; share links of private streams are replaced once on the first start, and private streams no longer send a go-live notification; connection, relay, webhook and VOD storage targets that resolve to private, loopback, link-local or shared (100.64.0.0/10) addresses are refused with "Host not allowed"; media stream connections need an API URL and a WebRTC URL, and VPN bridge connections created by users work in SOCKS mode only; an admin password reset or a role change signs the user out everywhere, including API keys.

[Upgrade notes](docs/upgrade-notes/v1.10.8.md) | [GitHub release](https://github.com/dustinm16/portal/releases/tag/v1.10.8)

## Earlier releases

Releases before 1.10.8 have no upgrade notes file; each one is described on its GitHub release page. Dates are the day each release was published on GitHub.

- 2026-11-18 - [v1.10.7 — Wine game servers, restart-safe terminals & proxy trust](https://github.com/dustinm16/portal/releases/tag/v1.10.7)
- 2026-10-04 - [v1.10.6 — Log viewer reliability & optional fail2ban](https://github.com/dustinm16/portal/releases/tag/v1.10.6)
- 2026-10-04 - [v1.10.5 — Storage locations & generalized game-server defaults](https://github.com/dustinm16/portal/releases/tag/v1.10.5)
- 2026-09-09 - [v1.10.4 — Security hardening (game-server config, audit)](https://github.com/dustinm16/portal/releases/tag/v1.10.4)
- 2026-09-09 - [v1.10.3 — Editable game-server launch options, shell-free units](https://github.com/dustinm16/portal/releases/tag/v1.10.3)
- 2026-09-09 - [v1.10.2 — Resizable file editor, update status on dashboard cards](https://github.com/dustinm16/portal/releases/tag/v1.10.2)
- 2026-09-09 - [v1.10.1 — Game servers: bigger catalog, adopt, backups, file browser](https://github.com/dustinm16/portal/releases/tag/v1.10.1)
- 2026-09-09 - [v1.10.0 — SteamCMD game-server management](https://github.com/dustinm16/portal/releases/tag/v1.10.0)
- 2026-09-09 - [v1.9.4 — Granted-service visibility](https://github.com/dustinm16/portal/releases/tag/v1.9.4)
- 2026-09-09 - [v1.9.3 — Service config lives in the Admin panel](https://github.com/dustinm16/portal/releases/tag/v1.9.3)
- 2026-09-09 - [v1.9.2 — Disabled managed services visibility](https://github.com/dustinm16/portal/releases/tag/v1.9.2)
- 2026-09-09 - [v1.9.1 — Navbar consistency + unit search](https://github.com/dustinm16/portal/releases/tag/v1.9.1)
- 2026-09-08 - [v1.9.0 — Shared access](https://github.com/dustinm16/portal/releases/tag/v1.9.0)
- 2026-09-08 - [v1.8.1 — Metrics tab sub-tabs + width fix](https://github.com/dustinm16/portal/releases/tag/v1.8.1)
- 2026-09-08 - [v1.8.0 — Device-Wide Metrics](https://github.com/dustinm16/portal/releases/tag/v1.8.0)
- 2026-09-08 - [v1.7.5 — Managed service editing + systemd units](https://github.com/dustinm16/portal/releases/tag/v1.7.5)
- 2026-09-08 - [v1.7.4 — Managed service health display + config secret exposure fix](https://github.com/dustinm16/portal/releases/tag/v1.7.4)
- 2026-09-08 - [v1.7.3 — Embedded browser result links, session expiry, Update Manager fix](https://github.com/dustinm16/portal/releases/tag/v1.7.3)
- 2026-09-08 - [v1.7.2 — Browser home fix, Web Browser preset, admin Services layout](https://github.com/dustinm16/portal/releases/tag/v1.7.2)
- 2026-09-08 - [v1.7.1 — More themes, private-search browser home, admin overflow fix](https://github.com/dustinm16/portal/releases/tag/v1.7.1)
- 2026-09-08 - [v1.7.0 — Theme consistency, SearXNG portal chrome & dashboard search](https://github.com/dustinm16/portal/releases/tag/v1.7.0)
- 2026-09-08 - [v1.6.1 — SearXNG proxy asset fix](https://github.com/dustinm16/portal/releases/tag/v1.6.1)
- 2026-09-08 - [v1.6.0 — Private Search (SearXNG)](https://github.com/dustinm16/portal/releases/tag/v1.6.0)
- 2026-08-22 - [v1.5.0 — Service Control, Metrics & IP Blocking](https://github.com/dustinm16/portal/releases/tag/v1.5.0)
- 2026-04-25 - [v1.4.1 — Relay Self-Healing](https://github.com/dustinm16/portal/releases/tag/v1.4.1)
- 2026-04-23 - [v1.4.0 — Visual Theming](https://github.com/dustinm16/portal/releases/tag/v1.4.0)
- 2026-04-01 - [v1.3.0 — Proxy Improvements & Relay Error Logs](https://github.com/dustinm16/portal/releases/tag/v1.3.0)
- 2026-03-18 - [v1.2.0 — Update Manager](https://github.com/dustinm16/portal/releases/tag/v1.2.0)
- 2026-03-14 - [v1.1.1 — Plugin Reliability Fixes](https://github.com/dustinm16/portal/releases/tag/v1.1.1)
- 2026-02-19 - [v1.1.0 — Webhooks, Presence & Syntax Highlighting](https://github.com/dustinm16/portal/releases/tag/v1.1.0)
- 2026-02-17 - [v1.0.9 — Metrics Expansion, Admin Toggles & Security Hardening](https://github.com/dustinm16/portal/releases/tag/v1.0.9)
- 2026-02-16 - [v1.0.8 — Security Audit & Hardening](https://github.com/dustinm16/portal/releases/tag/v1.0.8)
- 2026-02-14 - [v1.0.7 — Tabbed Browser, Opaque IDs & Adaptive Navbar](https://github.com/dustinm16/portal/releases/tag/v1.0.7)
- 2026-02-14 - [v1.0.6 — Embedded Browser & HTTP Proxy](https://github.com/dustinm16/portal/releases/tag/v1.0.6)
- 2026-02-14 - [v1.0.5 — Security Hardening, Reverse Proxy & Chat Embeds](https://github.com/dustinm16/portal/releases/tag/v1.0.5)
- 2026-02-14 - [v1.0.4 — Discord Feature Parity II](https://github.com/dustinm16/portal/releases/tag/v1.0.4)
- 2026-02-14 - [v1.0.3 — Discord Feature Parity I](https://github.com/dustinm16/portal/releases/tag/v1.0.3)
- 2026-02-12 - [v1.0.2 — About Page Public Features & Server-Side Content Stripping](https://github.com/dustinm16/portal/releases/tag/v1.0.2)
- 2026-02-12 - [v1.0.1 — SEO, Public Pages & Dashboard Fixes](https://github.com/dustinm16/portal/releases/tag/v1.0.1)
- 2026-02-10 - [v1.0.0 — Initial Public Release](https://github.com/dustinm16/portal/releases/tag/v1.0.0)
