# Open Relay Portal - Architecture Documentation

## Overview

Open Relay Portal is a privacy-first, self-hosted streaming and community platform. It also acts as an authenticated gateway for the infrastructure around it, and provides:

1. **Unified Services** - Both proxy routes to external backends AND managed server processes (MediaMTX, TURN, etc.)
2. **User Connections** - Personal authenticated access to external resources (SSH, VNC, Proxmox, etc.)
3. **Community Features** - Chat, user management, and collaboration tools

**Public Endpoint:** `https://portal.example.com`

### Codebase Statistics

| Category | Files | Lines |
|----------|------:|------:|
| Python (core) | 14 | 24,896 |
| Python (plugins) | 13 | 4,482 |
| Python (services) | 3 | 1,292 |
| **Python Total** | **30** | **30,670** |
| HTML | 20 | 30,875 |
| JavaScript | 9 | 7,260 |
| CSS | 1 | 3,520 |
| **All Code Total** | **60** | **72,325** |

- **237 HTTP routes** (130 GET, 68 POST, 16 PUT, 20 DELETE, 1 PATCH)
- **28 WebSocket message types** (13 chat, 9 DM, 6 voice)
- **75 connection types** across 17 categories
- **28 documented security features**

---

## System Architecture

```
                                 Internet
                                     │
                                     ▼
                           ┌─────────────────┐
                           │   Cloudflare    │
                           └────────┬────────┘
                                    │
                                    ▼
┌───────────────────────────────────────────────────────────────────────────────┐
│                            Open Relay Portal                                      │
│                                                                               │
│  ┌─────────────────────────────────────────────────────────────────────────┐  │
│  │                          Core Services                                   │  │
│  │  ┌──────────┐  ┌──────────┐  ┌──────────┐  ┌──────────────────────┐    │  │
│  │  │   Auth   │  │  Router  │  │ Database │  │   Service Manager    │    │  │
│  │  │  (JWT)   │  │          │  │ (SQLite) │  │  (Process Control)   │    │  │
│  │  └──────────┘  └──────────┘  └──────────┘  └──────────────────────┘    │  │
│  └─────────────────────────────────────────────────────────────────────────┘  │
│                                    │                                          │
│  ┌────────────────────────────────┬┴┬─────────────────────────────────────┐  │
│  │                                │ │                                      │  │
│  │    MANAGED SERVICES            │ │      REMOTE CONNECTIONS              │  │
│  │    (Portal runs these)         │ │      (Portal proxies to these)       │  │
│  │                                │ │                                      │  │
│  │  ┌──────────────────────┐     │ │     ┌──────────────────────┐        │  │
│  │  │  MediaMTX Relay      │     │ │     │  SSH Tunnels         │        │  │
│  │  │  (RTSP/WebRTC/HLS)   │     │ │     │  (asyncssh)          │        │  │
│  │  └──────────────────────┘     │ │     └──────────────────────┘        │  │
│  │  ┌──────────────────────┐     │ │     ┌──────────────────────┐        │  │
│  │  │  TURN/STUN Server    │     │ │     │  VNC Proxy           │        │  │
│  │  │  (WebRTC relay)      │     │ │     │  (noVNC)             │        │  │
│  │  └──────────────────────┘     │ │     └──────────────────────┘        │  │
│  │  ┌──────────────────────┐     │ │     ┌──────────────────────┐        │  │
│  │  │  Local Terminal      │     │ │     │  Proxmox API         │        │  │
│  │  │  (PTY shell)         │     │ │     │  (VM management)     │        │  │
│  │  └──────────────────────┘     │ │     └──────────────────────┘        │  │
│  │                                │ │     ┌──────────────────────┐        │  │
│  │                                │ │     │  HTTP Proxy          │        │  │
│  │                                │ │     │  (Web UIs)           │        │  │
│  │                                │ │     └──────────────────────┘        │  │
│  └────────────────────────────────┴─┴─────────────────────────────────────┘  │
│                                                                               │
│  ┌─────────────────────────────────────────────────────────────────────────┐  │
│  │                          Web Dashboard                                   │  │
│  │  ┌──────────┐  ┌──────────┐  ┌──────────┐  ┌──────────┐  ┌──────────┐  │  │
│  │  │Dashboard │  │  Admin   │  │ Terminal │  │  VNC     │  │   Chat   │  │  │
│  │  │          │  │  Panel   │  │ Emulator │  │  Viewer  │  │          │  │  │
│  │  └──────────┘  └──────────┘  └──────────┘  └──────────┘  └──────────┘  │  │
│  └─────────────────────────────────────────────────────────────────────────┘  │
└───────────────────────────────────────────────────────────────────────────────┘
                                    │
                    ┌───────────────┼───────────────┐
                    ▼               ▼               ▼
            ┌─────────────┐ ┌─────────────┐ ┌─────────────┐
            │  Linux PC   │ │  Proxmox    │ │  TrueNAS    │
            │  (SSH/VNC)  │ │  (API/VNC)  │ │  (API/SSH)  │
            └─────────────┘ └─────────────┘ └─────────────┘
```

---

## Key Concepts

### 1. Unified Services Model

Services are stored in a single `services` table with a `service_type` field:

| Aspect | Proxy Services | Managed Services | User Connections |
|--------|----------------|------------------|------------------|
| **service_type** | `proxy` | `managed` | N/A (separate table) |
| **Definition** | Proxy routing to external backend | Server process Portal runs | Personal remote connections |
| **Lifecycle** | Static configuration | Start/stop/restart by Portal | Static configuration |
| **Examples** | "Proxy /ssh to 192.168.1.10:22" | MediaMTX server, TURN server | "My home server SSH" |
| **Storage** | `services` table | `services` table | `user_connections` table |
| **Ownership** | System-wide (admin only) | System-wide (admin only) | Per-user (private) |
| **Process** | No process (just routing) | Runs on Portal server | No process (just routing) |
| **UI Location** | Dashboard > Services (admin) | Dashboard > Services (admin) | Dashboard > My Connections (Quick Add bar) |
| **API** | `/api/services` | `/api/services` + `/start`, `/stop`, `/restart` | `/api/connections` |

**Unified API:**
- `GET /api/services` - List all services (use `?type=proxy` or `?type=managed` to filter)
- `POST /api/services/{id}/start` - Start a managed service
- `POST /api/services/{id}/stop` - Stop a managed service
- `POST /api/services/{id}/restart` - Restart a managed service
- `GET /api/services/{id}/logs` - Get logs for a managed service

**Managed service types** are registered via `@register_service("<type>")` on a
`ManagedService` subclass in `services/`:

| Type | Process model |
|------|---------------|
| `mediamtx` | Portal spawns the binary and owns the process |
| `searxng` | Portal spawns uWSGI and owns the process |
| `systemd` | Portal does **not** own the process — `start`/`stop`/`restart` shell out to `systemctl` for a unit already installed on the host; status/health from `systemctl show` + `is-active`; logs from `journalctl` |
| `gameserver` | A thin `systemd` subclass for a server Portal deployed itself (`gameservers.py`): the `portal-gs-<name>.service` unit is generated at deploy time, everything else is `SystemdService` |

`create_service` writes the `enabled` flag explicitly (the column defaults to
`1`, so a service must be created disabled deliberately). For `systemd`
services a `sync_status()` hook — called by the 30s health monitor, on load,
on create, and on every status read — reconciles the card with the unit's real
state, so a unit started/stopped outside Portal is reflected. **Invariant:
Portal never stops an externally-owned (`systemd`) unit implicitly** — not on
Portal shutdown, not when the wrapper service is deleted; only an explicit
`stop` call does.

### Shared access (session-based grants)

Two grant tables let access cross the owner boundary without any credential
exchange — the grant row *is* the authorization, checked on every request, and
revoke is a row delete:

- **`connection_shares`** `(connection_id, grantee_user_id, granted_by)` — a
  connection owner shares their `user_connections` row with another user.
  `db.get_accessible_connection(uuid, user_id)` (owner **or** share) replaces
  `get_user_connection_by_uuid` at every *use* site — the popout tool pages
  (`/terminal`, `/vnc`, `/spice`, `/proxmox`, `/media`, `/github`, `/browser`),
  the user-connection WebSocket, and `/proxy/{uuid}`. Edit / delete / pin stay
  owner-only (`get_user_connection_by_uuid`). Shared connections are **not**
  reachable through the raw `/ws` relay used by native clients.
- **`service_grants`** `(service_id, grantee_user_id, actions)` where `actions`
  ⊆ `{control, logs, files}` — an admin grants a non-admin start/stop/restart,
  log access, and/or (for game servers) config-file editing on one managed
  service. `_can_control_service(token, id, need)` gates the control and logs
  endpoints; `_gs_access(token, gs, need)` gates the game-server endpoints
  (`admin` OR a matching grant). `GET /api/me` returns
  `granted_services: {id: [...]}` so the dashboard renders the right buttons.

### Game servers (SteamCMD)

`gameservers.py` deploys dedicated game servers from a catalog. A deployed
server is: a `game_servers` row + a generated `portal-gs-<name>.service` unit
(symlinked into `/etc/systemd/system`, `daemon-reload`ed) + a `gameserver`
managed service bound to that unit. `game_catalog` holds curated built-ins
(`builtin=1`, protected) plus admin-added entries; each entry carries a Steam
app id, start command/args, stop signal, and `config_paths` globs.

- **Storage roots** (v1.10.5): where a deploy's `install_dir` is allowed to
  land is an admin-managed list (`game_storage_roots`), not a single hardcoded
  disk — `gameservers._validate_install_dir` checks containment against every
  registered root instead of one constant, and a deploy can target a specific
  root (`storage_root_id`) or fall back to the admin-designated default. The
  list is kept in an in-process cache (`_storage_roots_cache`, mirroring the
  `_blocked_ips` pattern in `server.py`) so the containment checks — called
  from the jailed file browser too, via `_allowed_config_root_bases` — stay
  synchronous. `PORTAL_GAMEDATA_ROOT` seeds the first row on an empty table;
  further locations come from Admin > Game Servers > Storage Locations.
- **Runtime**: each catalog entry and server is `native` or `wine`. A `wine`
  server runs its `.exe` under `PORTAL_WINE_BIN` with
  `WINEPREFIX=<install>/.wineprefix`, still with no shell in `ExecStart`. Install
  and update fail if the launch file isn't on disk afterwards, and a native
  install with no launch file switches to Wine when Steam's launch entries show
  a Windows-only app. See [WINDOWS-GAME-SERVERS.md](WINDOWS-GAME-SERVERS.md),
  including why this is Wine and not Proton, before changing any of it.
- **Deploy** validates the name (`^[a-z0-9][a-z0-9-]{1,31}$`), writes the unit,
  creates the DB + service rows under a module lock with full rollback on
  failure, then runs `steamcmd +app_update <id> validate` as a streamed
  background job (`jobs.py`). Install/update/build-check subprocesses all run
  as the unprivileged game account via `sudo -n -u <user>`.
- **Unit generation** (`_unit_text`) uses **no shell**: `_resolve_launch_cmd`
  turns the start command into an absolute path confined to `install_dir`
  (plain relative path, charset-checked, no `..`), `_parse_launch_args`
  `shlex`-splits the argument string for the operator's convenience, and every
  token is emitted as a systemd-quoted `ExecStart` word (`%`→`%%`, `$`→`$$`).
  Shell metacharacters in arguments therefore reach the game as literal argv,
  never execute — which is what makes launch-arg editing safe for a
  non-admin `control` grant.
- **Launch options** — `set_launch_options` edits a deployed server's
  `start_args` / `stop_signal` (admin or `control` grant) and `start_cmd`
  (admin only; must be a file that exists in the install dir), regenerates the
  unit with rollback if `daemon-reload` fails, and updates the DB row. It does
  not restart; the response carries `restart_required`. Servers deployed
  before this keep their old `bash -lc` unit until options are saved once.
- **Update** compares the installed build (`steamapps/appmanifest_<id>.acf`)
  against the latest public-branch build (`steamcmd +app_info_print`); no-op
  when equal, else stop → `app_update` → restart.
- **File browser** — the `files` grant's actual access mechanism: `browse_dir`
  / `browse_read` / `browse_write` / `browse_download` operate through
  `file_manager._validate_path` (which rejects `..`, absolute paths and
  symlinks) **and** a redundant realpath containment check against the chosen
  root. Roots come from `file_roots(gs)`: the install dir, plus `config_root`
  when it resolves elsewhere — each re-validated to sit under the game-data
  disk or the run-as home. Writes are limited to *existing* files with a
  config-like extension (so a grantee can't drop/edit a script that
  `systemctl restart` would run) and are `chown`ed back to the game account.
  The catalog's `config_paths` matches are surfaced as a pinned shortcut list,
  not as the boundary. Endpoints require `admin` or a `files` grant and are
  audited. The legacy `/config/read|write` endpoints (glob-allowlisted) remain
  for API back-compat. `browse_upload` (new files, not just edits of existing
  ones) shares the same jail as the editor but a notch stricter allowlist —
  `_BROWSE_UPLOAD_SUFFIXES` drops `.lua` from `_BROWSE_WRITE_SUFFIXES`, so an
  existing Lua config stays editable but a `files` grantee can't upload a new
  one (creating a file that never existed is a bigger step than editing one
  already on disk — see audit finding F6) — with its own per-file (8 MB) and
  per-request (64 MB) caps; the target directory must already exist (no
  implicit `mkdir`). The frontend (`admin.html` /
  `dashboard.js`, shared `#gs-config-modal`) is a single-pane commander-style
  browser: a sortable (click a column header) Name/Size/Modified list with
  root tabs, breadcrumb, toolbar Upload + drag-and-drop onto the list, and
  Download-backup; right-click a row for a context menu (Edit/View, Download,
  and — where the extension allows it — Rename/Delete), or empty list space
  for "Upload files here". Opening a file swaps the pane to a full-width
  editor (Back returns to the list) rather than splitting the modal into a
  cramped list+editor pair; the editor head also carries Rename/Delete for
  the open file. Clicking a game server's card (admin Game Servers tab, or a
  dashboard service card for a viewer with `files` access) opens this
  browser directly. Rows carry path/name/type/root as `data-*` attributes
  (read back via `.dataset` by one delegated click/contextmenu listener) —
  not inline `onclick`/`oncontextmenu` JS — so a filename with a quote in it
  can't break the attribute it would otherwise be embedded in. The editor
  itself is CodeMirror 5, vendored locally under
  `static/js/vendor/codemirror/` (MIT, `LICENSE` alongside it — not CDN-
  loaded, unlike Chart.js/qrcode.js) and wired up via the shared
  `static/js/fileeditor.js` (extension → mode map, attach/setValue/getValue/
  setMode/setReadOnly); colors come from a custom `cm-s-portal` theme in
  `static/css/codemirror-portal.css` keyed to the site's own CSS custom
  properties rather than a bundled CM theme, so it follows whichever of the
  28 selectable themes is active. Same textarea-replacement wiring is used
  by the admin file manager's edit modal (`#files-edit-textarea`), with a
  broader extension→mode map since that editor can open any text file on
  the host, not just game-server configs; an unrecognized extension falls
  back to a plain-text editor (still gets line numbers/undo, no coloring).
- **Backup** — `make_backup_archive` tars (`.tar.gz`, in memory) every file
  matched by `config_paths` **plus** `backup_paths` (save/world globs, `**`
  supported), capped 512 MB total / 128 MB per file. Same `files` grant.
- **`config_root`** — config/backup globs (and the browser's second root)
  resolve against `install_dir` by default; a catalog/row `config_root` (`~`
  expands to the *run-as* account's home, not the process's) overrides it for
  games that keep config outside the install tree (Project Zomboid →
  `~/Zomboid`). `_config_root` clamps the result to an allowlist —
  `GAMEDATA_ROOT`, `<run-as home>/Zomboid`, and `PORTAL_GS_EXTRA_CONFIG_ROOTS`
  — **not** the whole run-as home (which holds `~/.ssh` and Portal's source);
  a value outside the allowlist falls back to `install_dir`. `write_config`
  additionally refuses executable/script files. All globs stay traversal-,
  absolute- and `~`-safe (`_as_glob_list`). `install_dir` is charset-checked
  and confined to a strict subdirectory of `GAMEDATA_ROOT`
  (`_validate_install_dir`) so it can't inject unit directives.
- **Catalog resync** — deploy snapshots `config_paths` / `backup_paths` /
  `config_root` onto the `game_servers` row, so a later catalog fix wouldn't
  reach an already-deployed server. `resync_from_catalog` (admin endpoint) and
  `resync_all_from_catalog` (every builtin-based server, at boot) re-pull them.
- **Build-check badge** — `_build_check_loop` (started at boot, 90 s delay,
  then every 6 h) runs `check_latest_build` for every deployed server, so the
  admin card shows a live "✓ Up to date" / "● Update available" pill without
  anyone clicking Check.
- **Adopt** — `adopt()` registers an already-installed server (existing dir +
  its own systemd unit) without running SteamCMD or touching the install dir.
  `reuse_service_id` converts an existing managed-service row in place so its
  id, grants and encrypted config survive; the caller does the systemd cut-over.
- **Destroy** disables + removes the unit, deletes the service and
  `game_servers` rows (FK `ON DELETE SET NULL` for the service link), and
  optionally `rm -rf`s the install dir.

The built-in catalog (~85 games) is re-synced from `CATALOG_SEED` on every boot
(`game_catalog_seed` upserts rows still marked `builtin`; admin-added or
overridden rows are left alone).

`jobs.py` is a small in-memory job registry (`start_job`, `get_job`,
`run_streamed`) independent of `update_manager`'s — game-server jobs live here.

`GET /api/users/lookup?q=` is a slim, any-authenticated-user username-prefix
search (id + username only) powering the pickers in both grant modals. Every
grant / revoke writes an `audit_log` entry (`connection.share`,
`connection.unshare`, `service.grant`, `service.ungrant`).

### Web Browser on the server (optional, 1.25.0)

A Chromium that runs on the portal's host and reaches a member as a picture. Off by default; nothing is started, mounted or loaded until a superadmin switches it on (ten `rbrowser_*` rows in `settings`, no table).

- **Registry (`rbrowser.py`).** One session per member, seats from memory and CPU, a sweeper every 5 seconds (idle, detach, lifetime, traffic budget, temporary-area quota, listener and display checks), the sandbox **preflight** that must pass before any start, and a `FakeLauncher` (stage mode with `PORTAL_RBROWSER_FAKE=1`) so tests and the smoke run need no root. It never logs or returns a URL, title, key, pointer position or clipboard text.
- **Unit (`rbrowser_launch.py`, `rbrowser_unit/session.py`).** Each session is a transient systemd unit with a dynamic user, limits, a kernel egress deny list (`rbrowser_policy.deny_list`), an ingress BPF filter (`rbrowser_bpf`) and a managed Chromium policy (`rbrowser_policy.build_policy`); Chromium's own sandbox stays on. Inside, a supervisor starts Xvfb, x11vnc on a unix socket, Chromium and a small window manager that shows only browser windows and pop-ups, and answers a control socket (resize, clipboard read).
- **Bridge (`handle_rbrowser_ws` in `server.py`).** `/ws/rbrowser/{sid}` connects the member's WebSocket to the unit's VNC socket; the member's bytes pass `rbrowser_rfb.ClientFilter`; the unit's bytes are passed on unparsed. Only the browser sign-in that created the session may attach, one window at a time.
- **Pages.** `static/rbrowser.html` with `js/rbrowser.js` (noVNC client, vendored) and `css/rbrowser.css`; the dashboard card in `dashboard.js`; the admin card in `admin.html` with `js/rbrowser-admin.js`.
- **Routes and events.** See [API.md](API.md#web-browser-on-the-server-optional-1250) and the [upgrade notes for 1.25.0](upgrade-notes/v1.25.0.md).

### 2. Authentication Model

```
┌─────────────────────────────────────────────────────────────┐
│                    Authentication Methods                    │
├─────────────────────────────────────────────────────────────┤
│  1. Session Cookie    - Web dashboard login                 │
│  2. JWT Bearer Token  - API access                          │
│  3. API Key           - Programmatic access (portal_xxx)    │
│  4. Stream Key        - Publish only (live_xxx), no sign-in │
│  5. WebSocket Auth    - Token in query/header               │
└─────────────────────────────────────────────────────────────┘
```

### 3. Role-Based Permissions

```
Permission Hierarchy:
  superadmin (Level 4) ─┬─ All permissions
                        ├─ Manage all users
                        ├─ Delete users
                        ├─ Manage services
                        └─ System configuration

  admin (Level 3) ──────┬─ Manage moderators/users
                        ├─ Reset passwords
                        └─ View all connections

  moderator (Level 2) ──┬─ View users
                        ├─ Chat moderation
                        └─ Limited user management

  user (Level 1) ───────┬─ Own connections only
                        ├─ Chat participation
                        └─ Profile management
```

### 4. Alerts and notification channels

Two modules, no database access and no network of their own:

- `webhook_formats.py` (pure functions) turns one event into the body and headers of one delivery. `generic` is the original signed JSON (HMAC-SHA256); `ntfy`, `gotify`, `discord` and `slack` get a minimal message (title, one-line summary, portal name) built from a fixed catalogue, with payload fields added only for hooks with `include_details` and only from an allow-list. Format credentials (a Gotify token, an ntfy token or login) go into request headers only.
- `alerts.py` decides whether an ops, security or moderation alert may be sent. `server.py` binds the delivery functions at start (`alerts.bind`); until then every emitter does nothing. Each emitter has a cooldown or a transition rule, and all share a global cap of 33 alerts per 10 minutes. Events that a stranger or an ordinary member can set off also have smaller per-kind caps, the global cap keeps a reserve of 10 slots they can never use, and a notice names what was held back. The counters are in memory.

**System hooks** are outgoing webhooks with `kind = 'system'` and no owner, managed by superadmins only (`/api/admin/webhooks`, Admin > Webhooks). Alert events and `webhook.test` go to system hooks only and are never matched by `*`; user hooks never receive them. Destination URLs and format credentials are stored encrypted and are write-only in the API: they are never returned (a generic hook's URL is the one exception). That is a property of the API, not of the database, which an administrator with terminal access can read.

**allow_private** lets a hook reach loopback and private (LAN) addresses for a self-hosted ntfy or Gotify. Link-local, metadata and this portal's own listening ports stay blocked, a plain-http destination must resolve to a non-public address, and only a superadmin in a browser session can switch it on or change the URL or format of such a hook (security event and audit entry `webhook_allow_private`). Delivery runs through the same checked connector as every outbound request, so a rebinding hostname is refused at connect time.

---

## Directory Structure

```
/opt/portal/
├── server.py              # Main aiohttp server (~13,730 lines, 237 routes)
├── database.py            # SQLite async database layer (~5,152 lines)
├── auth.py                # JWT/API key authentication (~467 lines)
├── config.py              # Environment configuration (~168 lines)
├── logger.py              # Logging with rotation (~279 lines)
├── ssh_keys.py            # SSH key generation/management (~260 lines)
├── shodan_integration.py  # Shodan API for recon (~307 lines)
├── traffic_metrics.py     # Portal connection metrics, in-memory time series (~399 lines)
├── resource_metrics.py    # Host CPU/mem/disk/net time series, in-memory 24h (~135 lines)
├── device_metrics.py      # Device-wide per-process/port/IP samples, persisted to SQLite (~330 lines)
├── vulnerability_scanner.py # CVE/port scanning (~1,524 lines)
├── cert_manager.py        # TLS certificate lifecycle (~510 lines)
├── setup.py               # Interactive setup wizard + MediaMTX installer (~1,265 lines)
├── system_monitor.py      # Process, systemd service, and network monitoring (~367 lines)
├── file_manager.py        # Local filesystem operations (admin) (~285 lines)
├── sftp_browser.py        # Remote SFTP file browsing (per-user) (~183 lines)
├── gameservers.py         # SteamCMD game-server deploy / adopt / update / jailed file browser / backup (~1200 lines)
├── jobs.py                # In-memory background job registry + streaming subprocess runner (~125 lines)
├── rbrowser.py            # Web Browser on the server: session registry, sweeper, stream checks, sandbox preflight, fake launcher for stage mode (~2,060 lines)
├── rbrowser_launch.py     # Web Browser: host preparation, availability, the systemd-run unit arguments, seats (~1,500 lines)
├── rbrowser_policy.py     # Web Browser: egress deny list and the managed Chromium policy (~440 lines)
├── rbrowser_bpf.py        # Web Browser: the ingress BPF filter that stops listeners (~480 lines)
├── rbrowser_rfb.py        # Web Browser: filter for the member's RFB client messages (~160 lines)
├── rbrowser_unit/         # Web Browser: what runs inside a session unit
│   ├── session.py         #   supervisor: Xvfb, x11vnc, Chromium, window manager, control socket
│   └── probe.py           #   the sandbox check, run in a probe unit with a session's limits
│
├── plugins/               # Connection plugins
│   ├── __init__.py        # Plugin registry
│   ├── base.py            # PluginBase, PluginInfo, ServiceTarget
│   ├── terminal.py        # Web PTY terminal
│   ├── ssh.py             # SSH over WebSocket
│   ├── vnc.py             # VNC via noVNC
│   ├── spice.py           # SPICE console
│   ├── proxmox.py         # Proxmox VE API
│   ├── github.py          # GitHub integration
│   ├── mediamtx.py        # MediaMTX streaming
│   ├── tcp_tunnel.py      # Generic TCP tunnel
│   ├── secure_tunnel.py   # Encrypted multiplex tunnel
│   ├── vpn_tunnel.py      # VPN bridge
│   └── http_proxy.py      # HTTP reverse proxy
│
├── services/              # Managed service controllers
│   ├── __init__.py        # ServiceManager, registration system
│   ├── base.py            # ManagedService base class, ServiceInfo
│   ├── mediamtx.py        # MediaMTX process manager
│   ├── searxng.py         # SearXNG process manager (uWSGI)
│   ├── systemd.py         # Wraps an existing systemd unit (systemctl control)
│   └── gameserver.py      # Portal-deployed game server (systemd.py subclass)
│
├── static/                # 20 HTML pages, 9 JS modules, 1 CSS file (~41,655 lines frontend)
│   ├── index.html         # Dashboard
│   ├── login.html         # Login page
│   ├── admin.html         # Admin panel
│   ├── browser.html       # Embedded HTTP browser (navigation, address bar, iframe sandbox)
│   ├── chat.html          # Community chat (mobile sidebar toggle)
│   ├── streams.html       # Community streams
│   ├── live.html          # Public live streams (unauthenticated)
│   ├── watch.html         # Stream viewer (HLS playback, mobile chat popout)
│   ├── terminal.html      # Terminal UI
│   ├── vnc.html           # VNC viewer
│   ├── spice.html         # SPICE viewer
│   ├── proxmox.html       # Proxmox dashboard
│   ├── mediamtx.html      # MediaMTX management
│   ├── github.html        # GitHub browser
│   ├── api-docs.html      # Interactive API documentation
│   ├── about.html         # Feature guide & docs (fully public, all features visible)
│   ├── guides.html        # Connection setup guides (75 types)
│   ├── files.html         # File manager (SFTP, admin local in admin panel)
│   ├── sysmon.html        # Redirects to /admin#system
│   ├── unauthorized.html  # Auth error page
│   ├── css/portal.css     # Shared styles (~3,520 lines, 6 responsive breakpoints)
│   ├── uploads/           # User-uploaded content (gitignored)
│   │   └── chat/          # Chat image uploads
│   └── js/
│       ├── portal.js      # Core utilities, Portal.isAdmin(), Portal.getRoleLabel()
│       ├── dashboard.js   # Dashboard logic
│       ├── admin.js       # Admin panel
│       ├── user-connections.js # Connection CRUD, presets with docs/guide links, type schemas
│       ├── ssh-keys.js    # SSH key management
│       ├── streams.js     # Stream management
│       ├── vods.js        # VOD file manager
│       ├── voice.js       # WebRTC voice chat (VAD/PTT)
│       ├── terminal-keybar.js # Terminal key bar helpers (pure functions)
│       └── terminal.js    # Terminal WebSocket client and key bar
│
├── docs/                  # Documentation
│   ├── ARCHITECTURE.md    # This file
│   ├── API.md             # API reference
│   └── SERVICES_PLAN.md   # Service implementation plan
│
├── certs/                 # SSL certificates
└── portal.db              # SQLite database
```

---

## Database Schema

### Core Tables

```sql
-- Users with role-based permissions
CREATE TABLE users (
    id INTEGER PRIMARY KEY,
    username TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    is_admin INTEGER DEFAULT 0,
    role TEXT DEFAULT 'user',        -- superadmin, admin, moderator, user
    nickname TEXT,
    status TEXT DEFAULT 'online',
    avatar TEXT DEFAULT '{}',
    chat_anonymous INTEGER DEFAULT 0,
    totp_secret TEXT,
    totp_enabled INTEGER DEFAULT 0,
    registration_ip TEXT,            -- IP at registration (rate limit: 1/IP/24h)
    created_at TEXT,
    updated_at TEXT
);

-- User's remote connections (private)
CREATE TABLE user_connections (
    id INTEGER PRIMARY KEY,
    user_id INTEGER NOT NULL,
    uuid TEXT,                       -- Opaque public ID (secrets.token_urlsafe)
    name TEXT NOT NULL,
    type TEXT NOT NULL,              -- ssh, vnc, rdp (VNC protocol), proxmox, etc.
    host TEXT NOT NULL,
    port INTEGER,
    config TEXT,                     -- JSON plugin config
    ssh_key_id INTEGER,
    icon TEXT,
    created_at TEXT,
    updated_at TEXT,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
    UNIQUE(user_id, name)
);

-- Managed services (system-wide, admin controlled)
CREATE TABLE managed_services (
    id INTEGER PRIMARY KEY,
    name TEXT UNIQUE NOT NULL,
    type TEXT NOT NULL,              -- mediamtx, turn, etc.
    display_name TEXT,
    description TEXT,
    enabled INTEGER DEFAULT 0,
    status TEXT DEFAULT 'stopped',   -- running, stopped, error
    pid INTEGER,                     -- Process ID when running
    config TEXT DEFAULT '{}',        -- JSON configuration
    port INTEGER,                    -- Primary listening port
    ports TEXT DEFAULT '[]',         -- Additional ports (JSON array)
    binary_path TEXT,                -- Custom binary path
    config_path TEXT,                -- Config file path
    working_dir TEXT,                -- Working directory
    last_health_check TEXT,
    health_status TEXT DEFAULT 'unknown',
    restart_count INTEGER DEFAULT 0,
    last_started_at TEXT,
    last_stopped_at TEXT,
    error_message TEXT,
    icon TEXT DEFAULT 'server',
    created_at TEXT,
    updated_at TEXT
);

-- Service logs for monitoring
CREATE TABLE service_logs (
    id INTEGER PRIMARY KEY,
    service_id INTEGER NOT NULL,
    message TEXT NOT NULL,
    level TEXT DEFAULT 'info',       -- debug, info, warn, error
    created_at TEXT DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (service_id) REFERENCES managed_services(id) ON DELETE CASCADE
);

-- Game-server catalog: curated built-ins (builtin=1, protected) + admin entries
CREATE TABLE game_catalog (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    key TEXT UNIQUE NOT NULL,
    name TEXT NOT NULL,
    steam_app_id INTEGER NOT NULL,
    steam_login TEXT DEFAULT 'anonymous',
    start_cmd TEXT NOT NULL,
    start_args TEXT DEFAULT '',
    stop_signal TEXT DEFAULT 'SIGTERM',
    config_paths TEXT DEFAULT '[]',      -- JSON array of globs, relative to config_root (editable)
    backup_paths TEXT DEFAULT '[]',      -- JSON array of globs for save/world dirs (backup only)
    config_root TEXT,                    -- overrides install_dir for config/backup (e.g. ~/Zomboid)
    game_port INTEGER,
    icon TEXT DEFAULT 'game',
    notes TEXT,
    builtin INTEGER DEFAULT 0,
    created_at TEXT DEFAULT CURRENT_TIMESTAMP,
    updated_at TEXT DEFAULT CURRENT_TIMESTAMP
);

-- Deployed game-server instances (each backed by a services row, plugin 'gameserver')
CREATE TABLE game_servers (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT UNIQUE NOT NULL,           -- instance name, also the unit suffix
    catalog_key TEXT,
    steam_app_id INTEGER NOT NULL,
    steam_login TEXT DEFAULT 'anonymous',
    install_dir TEXT NOT NULL,
    unit_name TEXT NOT NULL,             -- portal-gs-<name>
    start_cmd TEXT NOT NULL,
    start_args TEXT DEFAULT '',
    stop_signal TEXT DEFAULT 'SIGTERM',
    config_paths TEXT DEFAULT '[]',
    backup_paths TEXT DEFAULT '[]',
    config_root TEXT,
    service_id INTEGER,                  -- -> services.id (ON DELETE SET NULL)
    state TEXT DEFAULT 'installing',     -- installing | installed | updating | error
    install_job TEXT,
    installed_build TEXT, latest_build TEXT, build_checked_at TEXT,
    created_by INTEGER,
    created_at TEXT DEFAULT CURRENT_TIMESTAMP,
    updated_at TEXT DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (service_id) REFERENCES services(id) ON DELETE SET NULL,
    FOREIGN KEY (created_by) REFERENCES users(id) ON DELETE SET NULL
);

-- Admin-managed game-data deploy locations (v1.10.5). Seeded from
-- PORTAL_GAMEDATA_ROOT if empty; a new deploy's install_dir must resolve
-- under one of these (gameservers._validate_install_dir).
CREATE TABLE game_storage_roots (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    path TEXT NOT NULL UNIQUE,
    label TEXT,
    is_default INTEGER DEFAULT 0,        -- exactly one row; new deploys default here
    created_at TEXT DEFAULT CURRENT_TIMESTAMP
);

-- Temporary RTMP publish tokens (single-use, short-lived)
CREATE TABLE rtmp_tokens (
    id INTEGER PRIMARY KEY,
    stream_id INTEGER NOT NULL,
    user_id INTEGER NOT NULL,
    token_hash TEXT NOT NULL,        -- SHA-256 hash of rtmp_ prefixed token
    expires_at TEXT NOT NULL,
    used INTEGER DEFAULT 0,
    used_at TEXT,
    created_at TEXT,
    FOREIGN KEY (stream_id) REFERENCES user_streams(id) ON DELETE CASCADE,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);

-- user_streams table also includes:
--   rtmp_enabled INTEGER DEFAULT 0   -- Per-stream toggle for plain RTMP ingress

-- VOD remote storage config (per-user SFTP)
CREATE TABLE vod_storage (
    id INTEGER PRIMARY KEY,
    user_id INTEGER NOT NULL UNIQUE,
    name TEXT NOT NULL DEFAULT 'My VOD Storage',
    host TEXT NOT NULL,
    port INTEGER DEFAULT 22,
    username TEXT NOT NULL,
    auth_method TEXT NOT NULL DEFAULT 'password',
    remote_path TEXT NOT NULL DEFAULT '/home/user/vods',
    config TEXT DEFAULT '{}',              -- JSON: password or private_key
    created_at TEXT,
    updated_at TEXT,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);

-- API keys for programmatic access
CREATE TABLE api_keys (
    id INTEGER PRIMARY KEY,
    user_id INTEGER NOT NULL,
    name TEXT NOT NULL,
    key_hash TEXT NOT NULL,
    key_prefix TEXT NOT NULL,        -- portal_XX for lookup
    scopes TEXT DEFAULT '*',
    expires_at TEXT,
    revoked INTEGER DEFAULT 0,
    last_used_at TEXT,
    created_at TEXT,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
    UNIQUE(user_id, name)
);

-- Chat channels
CREATE TABLE chat_channels (
    id INTEGER PRIMARY KEY,
    name TEXT UNIQUE NOT NULL,
    description TEXT,
    topic TEXT,
    is_default INTEGER DEFAULT 0,
    created_at TEXT
);

-- Chat messages (encrypted)
CREATE TABLE chat_messages (
    id INTEGER PRIMARY KEY,
    channel_id INTEGER NOT NULL,
    user_id INTEGER NOT NULL,
    username TEXT NOT NULL,
    message TEXT NOT NULL,           -- Fernet encrypted
    message_type TEXT DEFAULT 'message',
    created_at TEXT,
    anonymous INTEGER DEFAULT 0,    -- Per-message anonymous flag (preserves anonymity in history)
    reply_to INTEGER,              -- References chat_messages(id) for reply threading
    image_url TEXT,                -- URL to uploaded chat image (/static/uploads/chat/...)
    edited_at TEXT,                -- ISO timestamp if message was edited (5-min window)
    is_pinned INTEGER DEFAULT 0,   -- 1 if pinned by a moderator
    pinned_by INTEGER,             -- User ID who pinned it
    pinned_at TEXT,                -- ISO timestamp of pin
    FOREIGN KEY (channel_id) REFERENCES chat_channels(id) ON DELETE CASCADE
);

-- Chat reactions (emoji reactions on messages)
CREATE TABLE chat_reactions (
    id INTEGER PRIMARY KEY,
    message_id INTEGER NOT NULL,
    user_id INTEGER NOT NULL,
    emoji TEXT NOT NULL,
    created_at TEXT,
    UNIQUE(message_id, user_id, emoji),
    FOREIGN KEY (message_id) REFERENCES chat_messages(id) ON DELETE CASCADE
);

-- Unread tracking per channel per user
CREATE TABLE channel_read_positions (
    user_id INTEGER NOT NULL,
    channel_id INTEGER NOT NULL,
    last_read_message_id INTEGER NOT NULL DEFAULT 0,
    updated_at TEXT,
    PRIMARY KEY (user_id, channel_id)
);

-- DM conversations (1:1 or group, max 10 participants)
CREATE TABLE dm_conversations (
    id INTEGER PRIMARY KEY,
    type TEXT NOT NULL DEFAULT '1on1',  -- '1on1' or 'group'
    name TEXT,
    created_by INTEGER NOT NULL,
    created_at TEXT, updated_at TEXT,
    FOREIGN KEY (created_by) REFERENCES users(id) ON DELETE CASCADE
);

CREATE TABLE dm_participants (
    conversation_id INTEGER NOT NULL,
    user_id INTEGER NOT NULL,
    joined_at TEXT, left_at TEXT, muted INTEGER DEFAULT 0,
    PRIMARY KEY (conversation_id, user_id)
);

-- DM messages (encrypted at rest, same Fernet scheme as chat_messages)
CREATE TABLE dm_messages (
    id INTEGER PRIMARY KEY,
    conversation_id INTEGER NOT NULL,
    user_id INTEGER NOT NULL,
    username TEXT NOT NULL,
    message TEXT NOT NULL,        -- Encrypted via encrypt_message()
    message_type TEXT DEFAULT 'message',
    reply_to INTEGER, image_url TEXT,
    reply_preview_username TEXT, reply_preview_text TEXT,
    edited_at TEXT, created_at TEXT
);

-- FTS5 full-text search (contentless indexes alongside encrypted data)
CREATE VIRTUAL TABLE chat_messages_fts USING fts5(message, content='', tokenize='porter unicode61');
CREATE VIRTUAL TABLE dm_messages_fts USING fts5(message, content='', tokenize='porter unicode61');

-- Invite codes (3 types: daily, single_use, timed)
CREATE TABLE invite_codes (
    id INTEGER PRIMARY KEY,
    code TEXT NOT NULL UNIQUE,
    type TEXT NOT NULL DEFAULT 'daily',  -- daily, single_use, timed
    label TEXT,
    created_by INTEGER REFERENCES users(id),
    created_at TEXT,
    expires_at TEXT,
    max_uses INTEGER,
    use_count INTEGER DEFAULT 0,
    is_active INTEGER DEFAULT 1
);

-- Notifications (persistent, pushed via WebSocket)
CREATE TABLE notifications (
    id INTEGER PRIMARY KEY,
    user_id INTEGER NOT NULL,
    type TEXT NOT NULL,
    title TEXT NOT NULL,
    message TEXT,
    data TEXT DEFAULT '{}',
    is_read INTEGER DEFAULT 0,
    created_at TEXT,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);

-- User blocking (bidirectional DM gate)
CREATE TABLE user_blocks (
    id INTEGER PRIMARY KEY,
    user_id INTEGER NOT NULL,
    blocked_user_id INTEGER NOT NULL,
    created_at TEXT,
    UNIQUE(user_id, blocked_user_id)
);

-- Chat polls (inline voting)
CREATE TABLE chat_polls (
    id INTEGER PRIMARY KEY,
    channel_id INTEGER NOT NULL,
    message_id INTEGER,
    user_id INTEGER NOT NULL,
    question TEXT NOT NULL,
    options TEXT NOT NULL,            -- JSON array of option strings
    allow_multiple INTEGER DEFAULT 0,
    anonymous_votes INTEGER DEFAULT 0,
    expires_at TEXT,
    is_closed INTEGER DEFAULT 0,
    created_at TEXT
);

CREATE TABLE chat_poll_votes (
    id INTEGER PRIMARY KEY,
    poll_id INTEGER NOT NULL,
    user_id INTEGER NOT NULL,
    option_index INTEGER NOT NULL,
    created_at TEXT,
    UNIQUE(poll_id, user_id, option_index)
);

-- Security events (v1.13.0): authentication and credential events, no FK to users
CREATE TABLE security_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT NOT NULL,
    event TEXT NOT NULL,
    category TEXT NOT NULL,          -- 'auth' | 'security'
    user_id INTEGER,                 -- nullable (unknown user)
    username_tried TEXT,             -- account typed or acting, <= 64 chars
    ip TEXT,
    user_agent TEXT,                 -- <= 200 chars
    result TEXT,
    details TEXT,                    -- JSON, never a secret
    count INTEGER NOT NULL DEFAULT 1,
    agg_key TEXT                     -- unique; set only on aggregated rows
);

-- Audit log (all moderation actions)
CREATE TABLE audit_log (
    id INTEGER PRIMARY KEY,
    action TEXT NOT NULL,
    actor_id INTEGER,
    actor_username TEXT,
    target_id INTEGER,
    target_type TEXT,
    target_name TEXT,
    details TEXT DEFAULT '{}',
    channel_id INTEGER,
    channel_name TEXT,
    ip_address TEXT,
    created_at TEXT
);

-- Auto-moderation rules and trigger log
CREATE TABLE automod_rules (
    id INTEGER PRIMARY KEY,
    type TEXT NOT NULL,               -- word_filter, spam_filter, link_filter, caps_filter, mention_spam
    name TEXT NOT NULL,
    config TEXT NOT NULL DEFAULT '{}',
    enabled INTEGER DEFAULT 1,
    action TEXT NOT NULL DEFAULT 'delete',  -- warn, delete, timeout, mute
    action_duration INTEGER,
    created_by INTEGER,
    created_at TEXT,
    updated_at TEXT
);

CREATE TABLE automod_actions (
    id INTEGER PRIMARY KEY,
    rule_id INTEGER,
    user_id INTEGER,
    channel_id INTEGER,
    message_text TEXT,
    action_taken TEXT,
    created_at TEXT
);

-- Per-channel permissions: visibility (public/private), mode (open/readonly)
-- ALTER TABLE chat_channels ADD COLUMN visibility TEXT DEFAULT 'public';
-- ALTER TABLE chat_channels ADD COLUMN mode TEXT DEFAULT 'open';

CREATE TABLE channel_members (
    id INTEGER PRIMARY KEY,
    channel_id INTEGER NOT NULL,
    user_id INTEGER NOT NULL,
    role TEXT DEFAULT 'member',       -- member, moderator
    added_by INTEGER,
    created_at TEXT,
    UNIQUE(channel_id, user_id)
);

-- App settings (key-value, used for data retention config, encryption version, etc.)
CREATE TABLE settings (
    key TEXT PRIMARY KEY,
    value TEXT
);
```

---

## API Reference

### Authentication & Registration

```
POST /login              - Session login (form)
GET  /logout             - End session
POST /api/register       - Register new account (requires invite code)
POST /api/token          - Create JWT token (2FA accounts also send totp_code)
GET  /api/tokens         - List active tokens
POST /api/token/revoke   - Revoke a token
POST /api/api-keys       - Create API key
GET  /api/api-keys       - List API keys
DELETE /api/api-keys/:id - Delete API key
```

### Invite Codes (Admin)

Three types of invite codes for registration: **daily** (auto-cycles every 24h), **single-use** (one registration, then invalidated), and **timed** (valid for a configurable duration).

```
GET    /api/invite-code                       - List all invite codes (admin)
POST   /api/admin/invite-codes                - Create invite code (admin)
DELETE /api/admin/invite-codes/:id            - Deactivate code (admin)
GET    /api/admin/invite-codes/:id/registrations - Users who registered with code (admin)
```

### User Management

```
GET  /api/me                    - Current user info
POST /api/me/password           - Change password
PUT  /api/me/status             - Update chat status
PUT  /api/me/nickname           - Update nickname
PUT  /api/me/avatar             - Update avatar
PUT  /api/me/anonymous          - Toggle anonymous mode
GET  /api/users                 - List users (admin)
POST /api/users                 - Create user (admin)
PUT  /api/users/:id/role        - Change user role (admin)
POST /api/users/:id/reset-password - Reset password (admin)
DELETE /api/users/:id           - Delete user (superadmin)
```

### Two-Factor Authentication

```
GET  /api/user/2fa/status     - Check 2FA status
POST /api/user/2fa/setup      - Generate TOTP secret and URI
POST /api/user/2fa/verify     - Verify code and enable 2FA
POST /api/user/2fa/disable    - Disable 2FA (requires password)
```

### SSH Keys

```
POST /api/ssh-keys              - Generate key pair
GET  /api/ssh-keys              - List keys
GET  /api/ssh-keys/:id          - Get key details
DELETE /api/ssh-keys/:id        - Delete key
GET  /api/ssh-keys/authorized   - Get authorized_keys format
GET  /api/ssh-keys/all          - All keys (admin)
```

### User Connections (Personal)

Connection IDs are opaque, URL-safe string tokens (not sequential integers).

```
GET  /api/connections           - List user's connections
POST /api/connections           - Create connection (returns opaque ID)
GET  /api/connections/{id}      - Get connection details
PUT  /api/connections/{id}      - Update connection
DELETE /api/connections/{id}    - Delete connection
GET  /api/connections/{id}/connect - Get connection info + WS URL
GET  /api/connections/types     - Available connection types
GET  /browser?connection={id}   - Embedded browser (tabbed, multi-site navigation)
*    /proxy/{id}/{path}         - HTTP reverse proxy (all methods + WebSocket)
```

### Services (Admin) - Unified API

All services (proxy routes and managed processes) use a single API endpoint.

```
GET  /api/services              - List all services (?type=proxy|managed)
POST /api/services              - Create service
GET  /api/services/:id          - Get service details
PUT  /api/services/:id          - Update service
DELETE /api/services/:id        - Delete service
GET  /api/services/types        - Available managed service types
POST /api/services/:id/start    - Start managed service
POST /api/services/:id/stop     - Stop managed service
POST /api/services/:id/restart  - Restart managed service
GET  /api/services/:id/logs     - Get managed service logs
```

### Game servers (Admin / granted users)

```
GET  /api/game-catalog                    - List catalog entries (any authed user)
POST /api/game-catalog                    - Add a custom entry (admin)
DELETE /api/game-catalog/:key              - Remove a custom entry (admin)
GET  /api/game-storage-roots               - List game-data storage roots + disk usage (admin)
POST /api/game-storage-roots               - Register a new storage root (admin)
POST /api/game-storage-roots/:id/set-default - Make a root the default for new deploys (admin)
DELETE /api/game-storage-roots/:id         - Remove a root (admin; refused if default/in-use/last)
GET  /api/game-servers                     - List servers (non-admins: only granted)
POST /api/game-servers                     - Deploy a server (admin) -> {game_server, job_id}
GET  /api/game-servers/:id                 - Server details (admin or grant)
DELETE /api/game-servers/:id?delete_files= - Tear down (admin)
POST /api/game-servers/:id/update          - SteamCMD update job (admin or control grant)
POST /api/game-servers/:id/check-build     - Refresh installed/latest build (admin or logs grant)
GET  /api/game-servers/jobs/:job_id        - Poll an install/update job log
GET  /api/game-servers/:id/config          - List config files + backup set (admin or files grant)
GET  /api/game-servers/:id/config/read?path= - Read one config file (admin or files grant)
POST /api/game-servers/:id/config/write    - Write one config file (admin or files grant)
GET  /api/game-servers/:id/config/download - Download config + saves as .tar.gz (admin or files grant)
GET  /api/game-servers/:id/files?root=&path= - Jailed file browser: one dir level (admin or files grant)
GET  /api/game-servers/:id/files/read?root=&path= - Read one file (admin or files grant)
POST /api/game-servers/:id/files/write    - Write one existing text file (admin or files grant)
GET  /api/game-servers/:id/files/download?root=&path= - Download one file, <=128 MB (admin or files grant)
POST /api/game-servers/:id/files/upload   - Upload one or more new files into a dir (admin or files grant)
DELETE /api/game-servers/:id/files/delete?root=&path= - Delete one file, never a dir (admin or files grant)
POST /api/game-servers/:id/files/rename   - Rename one file in place, same extension (admin or files grant)
POST /api/game-servers/:id/resync-catalog - Re-pull globs/config_root from the catalog entry (admin)
POST /api/game-servers/:id/launch-options - Edit start_args/stop_signal (admin or control), start_cmd (admin); regen unit
```

Start/stop/restart/logs reuse `/api/services/{service_id}/...`.

### Streaming

Publishing is available via two methods:
- **RTMPS** (port 1936) - Primary method, encrypted, always available: `rtmps://<STREAM_HOSTNAME>:1936/live`
- **RTMP** (port 1935) - Optional plain RTMP ingress using temporary tokens for security; enabled per-stream via `rtmp_enabled` flag

Playback is proxied through the portal: `https://<HOSTNAME>/api/stream/{key}/hls/...`

```
GET  /api/streams               - List user's streams
POST /api/streams               - Create stream config
GET  /api/streams/:id           - Get stream details
PUT  /api/streams/:id           - Update stream
DELETE /api/streams/:id         - Delete stream
GET  /api/streams/public        - List public streams
GET  /api/streams/open          - List currently live public streams
POST /api/streams/:id/thumbnail - Upload custom thumbnail
DELETE /api/streams/:id/thumbnail - Delete custom thumbnail
POST /api/streams/:id/rtmp-token - Generate temporary RTMP publish token
GET  /api/stream/:key/thumbnail - Dynamic stream thumbnail (ffmpeg; one capture per stream, two at once, 503 + Retry-After when busy or no frame can be made)
GET  /api/stream/:key/hls/...   - HLS playback proxy
POST /api/stream/event          - MediaMTX webhook (live/encoding/offline)
```

#### MediaMTX Configuration

The MediaMTX managed service configuration is generated dynamically by Portal. Key streaming settings:

- **RTMPS** (port 1936) - Always enabled with TLS encryption (`rtmpEncryption: strict`)
- **RTMP** (port 1935) - Conditionally enabled based on `rtmp_plain_enabled` config; when enabled, `rtmpEncryption: optional` is set to allow both plain and encrypted connections on the RTMPS port
- **Publish auth** - All publish requests validated via MediaMTX external auth webhook back to Portal
- **Playback** - Read/playback auth handled by Portal's HLS proxy, not MediaMTX
- **RTMP path mapping** - When publishing via `rtmp_` token, MediaMTX creates the path using the token instead of the `live_` key (i.e., `live/rtmp_xxx` not `live/live_xxx`). Portal maintains an internal mapping (`_rtmp_stream_paths`) so HLS proxy, thumbnails, and VOD recording resolve to the correct MediaMTX path.

#### SearXNG Configuration

SearXNG (privacy-respecting metasearch, [github.com/searxng/searxng](https://github.com/searxng/searxng), AGPL-3.0) is an **optional** managed service of type `searxng` (`services/searxng.py`).

- **Install** - `install-searxng.sh` creates the `searxng` system user, clones upstream to `/usr/local/searxng/searxng-src`, builds a venv. Not downloaded by the setup wizard.
- **Runtime** - Portal generates a uWSGI ini (`data/service_<id>.conf`) and `/etc/searxng/settings.yml` on every start, then runs `uwsgi --ini` bound to `127.0.0.1:8890` (8888/8889 are MediaMTX). uWSGI drops privileges to the `searxng` user.
- **`settings.yml`** - `use_default_settings: true` plus overrides: `base_url: https://<host>/search/`, `limiter: false`, `public_instance: false`, `formats: [html, json]`. `server.secret_key` is generated once and persisted in the encrypted service config so it survives restarts.
- **Sub-path** - SearXNG mounts its whole app under `/search/` natively via `base_url` — no `SCRIPT_NAME`/`mount` tricks.
- **Exposure** - `http_searxng_proxy` handles `GET|POST /search` and `/search/{path:.*}`, gated by `authenticate_request` (any logged-in user; unauthenticated browsers redirect to `/login`). It reverse-proxies verbatim to the uWSGI socket, buffers the response so `security_headers_middleware` still applies, and forces `Cache-Control: private, no-store`.
- **Admin toggle** - The route, the dashboard nav link, and the dashboard search bar's "Internet" option are live only while the `searxng` service row exists, is `enabled`, and is `running`. `GET /api/search/status` reports `{available: bool}`. Disable the service and the portal is unaffected.
- **Portal chrome + theme** - For `text/html` responses, `http_searxng_proxy` injects `theme.js` + `portal.css` + `searxng-portal.css` + `searxng-portal.js` before `</head>`. `searxng-portal.css` remaps SearXNG's ~105 `--color-*` vars onto the portal theme tokens; `searxng-portal.js` strips SearXNG's own `theme-*` `<html>` class, prepends the full portal navbar (identity from `/api/me`, SearXNG's About/Preferences folded in), and mounts the shared `ThemeSwitcher`. No SearXNG templates are forked. When `/search/` is iframed inside the embedded browser (`window.self !== window.top`), `searxng-portal.js` skips the navbar and routes external result-link clicks either into a new embedded tab through the proxy (`browser_mode` connections, via `window.parent.PORTAL_EMBEDDED_BROWSER`) or into a real top-level tab (single-origin connections).

### Theme system

`static/js/theme.js` is the single source: the `THEMES` list (28 entries), a synchronous pre-paint applier (`localStorage['portal-theme']` -> `html[data-theme]`, plus `html[data-theme-mode="light"]` for the light themes so `portal.css` can share the "black overlay -> dark-on-light" element tweaks), the `ThemeSwitcher` (swatch dropdown, mounts next to `.navbar-user` or an explicit `[data-theme-mount]`, repositions to stay on-screen), and a `storage`-event listener for cross-tab sync. Loaded in `<head>` before `portal.js` on every page — including `login.html`, `unauthorized.html` and `live.html`, which have no `portal.js` and get a standalone `[data-theme-mount]` corner control. The per-theme CSS variables live in `portal.css` (`:root` + `html[data-theme="<id>"]`), including `--text-primary-rgb` (used by `searxng-portal.css` for SearXNG's text-opacity blends). Three themes (`aurora`, `nebula`, `ember`) animate `body`'s gradient via `@keyframes theme-flow`; each sets an explicit `background-position: 50% 50%` so the global `prefers-reduced-motion` freeze lands on a mid-blend, not an edge colour.

### Stream Moderation

```
GET  /api/streams/:id/bans      - List banned users
POST /api/streams/:id/ban       - Ban user from stream chat
DELETE /api/streams/:id/ban/:uid - Unban user
```

### VOD Storage (Personal)

VODs are automatically recorded during live broadcasts as 5-minute MKV chunks (lossless remux via ffmpeg segment muxer). Chunks are continuously uploaded to the user's SFTP storage in an organized directory structure: `{StreamName}/{YYYY-MM-DD}/chunk_NNN.mkv`.

**Stream Lifecycle:** When a stream stops broadcasting, it transitions to an **Encoding** state (`is_live=2`) while ffmpeg finishes writing the current chunk and all remaining chunks are uploaded to SFTP. The stream only goes **Offline** (`is_live=0`) after all VOD data has been fully offloaded. This prevents incomplete VODs caused by premature ffmpeg termination.

| State | `is_live` | Description |
|-------|-----------|-------------|
| Live | `1` | Actively broadcasting |
| Encoding | `2` | Broadcast ended, VOD chunks finalizing and uploading |
| Offline | `0` | All VOD data offloaded, stream fully stopped |

```
GET  /api/vods/storage               - Get storage config
POST /api/vods/storage               - Save storage config
DELETE /api/vods/storage              - Remove storage config
POST /api/vods/storage/test          - Test SFTP connection
GET  /api/vods                       - List MKV files (recursive)
GET  /api/vods/download/{filename}   - Download single VOD file
POST /api/vods/download-archive      - Download multiple files as zip
DELETE /api/vods/{filename}          - Delete VOD file
```

### Chat

```
GET  /api/chat/channels              - List channels (filtered by access)
POST /api/chat/channels              - Create channel (with visibility/mode)
PUT  /api/chat/channels/:id          - Update channel (moderator+)
DELETE /api/chat/channels/:id        - Delete channel
POST /api/chat/channels/:id/clear    - Clear history (superadmin)
GET  /api/chat/channels/:id/members  - List channel members
POST /api/chat/channels/:id/members  - Add channel member (moderator+)
DELETE /api/chat/channels/:id/members/:uid - Remove member
PUT  /api/chat/channels/:id/members/:uid  - Update member role
GET  /api/chat/users                 - Search users for DMs (all auth users)
POST /api/chat/upload                - Upload chat image
GET  /api/chat/link-preview          - Fetch OpenGraph metadata for URL
GET  /api/chat/thread/:id            - Get reply chain for a message
GET  /api/chat/channels/:id/messages - Older messages / a window around a message (before_id, around_id, limit)
GET  /api/users/blocked              - List blocked users
POST /api/users/:id/block            - Block a user
DELETE /api/users/:id/block          - Unblock a user
WS   /ws/chat                        - Chat WebSocket (text + voice signaling)
```

Chat features: emoji reactions (toggle per-message), message editing (5-min window), pinned messages (mod/admin), unread tracking (per-channel badges), @mention autocomplete, link previews (OpenGraph), thread expansion (reply chain panel), spoiler tags (`||text||`), message headers (`# ## ###`), inline polls (create/vote/close via WS), user blocking (bidirectional DM gate). Per-channel permissions: visibility (public/private), mode (open/readonly), channel members with roles (member/moderator).

### Direct Messages

```
GET  /api/dm/conversations              - List DM conversations (with unread counts)
POST /api/dm/conversations              - Create DM (1:1 or group)
GET  /api/dm/conversations/:id          - Get conversation with participants
GET  /api/dm/conversations/:id/messages - Get messages (cursor pagination)
POST /api/dm/conversations/:id/mute     - Toggle mute
POST /api/dm/conversations/:id/leave    - Leave group DM
POST /api/dm/conversations/:id/participants - Add to group DM (max 10)
```

Private 1:1 and group DMs. All messages encrypted at rest (Fernet). Participant-only access enforced on every endpoint. Full feature parity with channel chat: reactions, replies, editing (5-min window), deletion, typing indicators, unread badges. WebSocket message types prefixed `dm_` (dm_message, dm_typing, dm_react, dm_edit, dm_delete, dm_mark_read, dm_history). Offline users receive persistent notifications.

### Message Search

```
GET  /api/chat/search                   - Full-text search (FTS5)
POST /api/chat/search/rebuild           - Rebuild search index (superadmin)
```

FTS5 full-text search across channels and DMs. Contentless index tables store plaintext alongside encrypted message data. The query is parsed on the server (`chat_search.py`): `from:`, `in:` (both negatable), `has:link|file|image`, `is:pinned`, `before:`/`after:` (YYYY-MM-DD), phrases; operator-only queries are newest first and capped at 200. Also scope, channel_id, conversation_id. Channels are searched only if `_can_read_channel` allows, and results are built with `_enrich_channel_messages` (anonymous authors masked as in history). DM results restricted to user's own conversations. Rate limited: 10 searches/min/user.

### Voice Chat

```
GET  /api/voice/ice-servers          - ICE server config (STUN/TURN)
WS   /ws/chat                        - Voice signaling (piggybacks on chat WS)
```

Voice chat uses WebRTC P2P mesh (2-10 users). Server relays signaling only — no audio processing or storage. Audio encrypted via DTLS-SRTP natively. A dropped chat socket keeps the voice seat for 20 s (`voice_user_reconnecting`, then `voice_user_resumed` or `voice_user_left`); see API.md. Voice works in both channels and DMs — DM voice uses room identifier `dm:{conversation_id}`. Per-user playback volume (0-200%, iOS and no-Web-Audio fallback to element volume capped at 100%; iOS Safari may ignore element volume, so the popover then points to the mute) and local mute are client-only: `voice.js` routes each remote stream through a shared playback AudioContext and a GainNode per peer (the muted `<audio>` element stays attached for Chromium), every loudness change goes through `_applyGain`, and the settings live in `localStorage` (`voice_peer_prefs_<own id>`), never on the server. Voice setup (v1.14.0) is client-only too: `voice.js` writes `track.enabled` of the sent microphone in one place (`_applyTxGate`: VAD gate, PTT with a 0-1000 ms release delay, mute), reads levels for the VAD and the settings meter from a `track.clone()` (a disabled track would hand silence to Web Audio), switches microphones during a call with `RTCRtpSender.replaceTrack` on the sender recorded per peer in `_micSenders`, and sets the speaker through `AudioContext.setSinkId`; device ids, threshold and delay live in `localStorage` (`voice_prefs`).

### System Info

```
GET  /api/shells                     - Available shells (admin)
GET  /api/plugins                    - Available plugins with schemas
```

### Notifications

```
GET  /api/notifications              - List notifications (paginated)
POST /api/notifications/{id}/read    - Mark notification as read
POST /api/notifications/read-all     - Mark all as read
```

### Public Stats

```
GET  /api/stats/public               - Live streams + online user count
```

Online user count is tracked globally via a ref-counted dict (`_online_users`) that increments on WebSocket connect (both service and chat handlers) and decrements on disconnect. Dashboard polls every 10 seconds.

### Traffic Metrics (Admin)

```
GET  /api/metrics                    - Summary metrics (uptime, connections, bandwidth, users)
GET  /api/metrics/services           - Per-service metrics
GET  /api/metrics/active             - Active connections (WebSocket + chat)
GET  /api/metrics/timeseries         - Time-series data (?hours=1-24, per-minute bandwidth deltas)
GET  /api/metrics/top                - Top services and users (?limit=1-50)
GET  /api/metrics/resources          - Host CPU/mem/disk/net time series (?hours=1-24)
GET  /api/metrics/device/processes   - Per service/process CPU + RSS over time (?hours=1-336)
GET  /api/metrics/device/ports       - Established connections per listening port over time
GET  /api/metrics/device/ips         - Remote IPs with connections to the host over time
```

The admin panel visualizes time-series data with Chart.js: a dual-axis line chart (connections + active users) and a stacked bar chart (bandwidth sent/received per minute). Time range selectors allow 1H/6H/12H/24H views. Data is recorded every 60 seconds by a background task and retained for 24 hours.

**Three metrics recorders run as background tasks** (all gated on `METRICS_ENABLED`):

| Module | Tracks | Storage |
|--------|--------|---------|
| `traffic_metrics` | Portal-relayed connections (per service, plugin, user, IP) | in-memory, 24h |
| `resource_metrics` | Host CPU / memory / disk / network totals | in-memory, 24h |
| `device_metrics` | Whole host: CPU+RSS per systemd unit / process, established connections per listening port, remote IPs and the ports/processes they hit | **SQLite** (`device_metric_samples`), retention-configurable (default 14d) |

`device_metrics` samples every 60s. Each tick writes one JSON-blob row per category (`process` / `port` / `ip`); the entry list is capped at write time (40 process groups / 250 ports / 120 IPs, dropped count recorded) so a port scan can't inflate a row. The sample body (`psutil.net_connections()` + `process_iter()` + per-pid cgroup reads) runs under `asyncio.to_thread` to keep the `/proc` walk off the event loop. Reads downsample to ~240 points and fold to the top-N entities per category. Systemd-unit attribution comes from `/proc/<pid>/cgroup` (cgroup v2); unmatched processes group by name. Everything is *sampled*, not a connection log — sub-60s connections may not appear.

### Server Logs (Admin)

```
GET  /api/logs                       - Recent log entries
GET  /api/logs/files                 - List log files
GET  /api/logs/settings              - Get log settings
PUT  /api/logs/settings              - Update log settings
```

### Shodan Integration (Admin)

```
GET  /api/shodan/info                - API key info and credits
POST /api/shodan/api-key             - Set Shodan API key
GET  /api/shodan/lookup/:ip          - Lookup IP
GET  /api/shodan/search              - Search query
```

### Vulnerability Scanner (Admin)

```
GET  /api/vuln/status                - Scanner status (nmap, NVD)
GET  /api/vuln/scan/:host            - Scan host ports
GET  /api/vuln/scan-service/:id      - Scan a service
GET  /api/vuln/cve/:id               - CVE details
GET  /api/vuln/mitigations/:cve      - Mitigation advice
GET  /api/vuln/known-cves            - All known CVEs
GET  /api/vuln/search                - Search CVEs
POST /api/vuln/nvd-api-key           - Set NVD API key
```

### Certificate Management (Admin)

```
GET  /api/certs/info                 - Certificate details (subject, issuer, SANs, expiry)
POST /api/certs/upload               - Upload custom PEM cert+key
POST /api/certs/self-signed          - Generate self-signed certificate
POST /api/certs/letsencrypt          - Request Let's Encrypt certificate
POST /api/certs/apply                - Restart server to apply new certs
```

### Server Settings (Admin)

```
GET  /api/settings/hostname          - Get hostname and port
PUT  /api/settings/hostname          - Update hostname
```

### System Monitor (Admin)

```
GET  /api/sysmon/processes           - List processes (sort, limit)
GET  /api/sysmon/processes/:pid      - Process details
POST /api/sysmon/processes/:pid/kill - Kill process (signal)
GET  /api/sysmon/services            - List systemd services (filter)
GET  /api/sysmon/services/:name      - Service status
GET  /api/sysmon/services/:name/logs - Service journal logs (lines)
POST /api/sysmon/services/:name/control - Control service (action)
GET  /api/sysmon/network             - Network interfaces
GET  /api/sysmon/ports               - Listening ports
```

### File Manager (Admin)

```
GET    /api/files/list               - List directory (?path=)
GET    /api/files/info               - File stat (?path=)
GET    /api/files/read               - Read text file (?path=)
GET    /api/files/download           - Download file (?path=)
POST   /api/files/upload             - Upload file (multipart)
POST   /api/files/write              - Write text file (JSON)
POST   /api/files/mkdir              - Create directory (JSON)
POST   /api/files/rename             - Rename/move (JSON)
DELETE /api/files/delete             - Delete file/directory (?path=)
```

Server file management is also integrated into the Admin Panel as a "Files" tab for quick access without leaving the admin interface. Its list view (sortable Name/Size/Modified columns, right-click context menu) shares `static/js/filebrowser.js` — icons, byte/date formatting, the sortable-header helper, and the context-menu component — with the game-server jailed browser below; the two keep separate fetch/render logic since their data differs (this one carries owner/permissions and is unrestricted to any path an admin can reach; the jailed one carries `writable` and is confined per server).

### Data Retention (Admin)

```
GET  /api/admin/retention            - Get retention config (Admin+)
PUT  /api/admin/retention            - Update retention config (Superadmin)
POST /api/admin/retention/run        - Run cleanup now (Superadmin)
```

Configurable retention policies:
- **retention_chat_days** (default 7) — Channel message retention
- **retention_dm_days** (default 30) — DM message retention
- **retention_notifications_days** (default 30) — Notification retention
- **retention_activity_max** (default 500) — Max activity log entries
- **retention_service_logs_max** (default 1000) — Max service log entries per service
- **retention_device_metrics_days** (default 14) — Device-wide metric samples (`device_metric_samples`)
- **retention_security_events_days** (default 180) — Security event log (`security_events`); `0` keeps everything
- **retention_recordings_days** (default 30) — Terminal recordings: the `.cast` file in `RECORDINGS_DIR` is unlinked first (only a plain file name inside that directory, never a path), then the `recordings` row is deleted. A recording whose session is still running is never removed. The same cleanup also removes orphan files: regular `.cast` files directly in `RECORDINGS_DIR` that no row refers to (left behind when a user or service is deleted), that belong to no running session and are older than one hour; symlinks are never followed. The orphan sweep runs whatever the retention setting, and its count is reported as `recording_orphans` by the manual run
- **Chat upload files**: Deleting a message also deletes its uploaded image or attachment file, after the deletion is committed, unless another row still names the same file: in a message image or attachment column (channel, DM or pinned), in decrypted message or DM text or reply preview, in a decrypted poll question or option, or in a plain-text user status message, channel topic or description, or stream name or description. Reading all that text happens once per cleanup run in a worker thread on a read-only SQLite connection (never on the event loop), not once per batch of 500. The last check and the unlinks then run together in one `BEGIN IMMEDIATE` transaction for exactly the candidate files, re-checking the plain columns and re-reading every row written or edited since the scan, so a row that names a file in the meantime keeps it. If any message cannot be decrypted, or the lock or check cannot complete, no file is removed; the manual cleanup result then carries `chat_files_skipped` (purges) or `chat_orphan_sweep.skipped` and the admin page shows it. Logged webhook payloads are not counted. This applies to retention, DM retention, clearing a channel (including the clear at the end of a stream) and deleting a single message. Files of messages removed some other way (a deleted channel, user or DM conversation) stay on disk and are only reported by the orphan sweep below. A daily orphan sweep looks at `static/uploads/chat` only: plain generated file names, regular files (links and folders are never followed or touched), older than 24 hours, that no row names as above. In 1.12.0 it only reports: the log shows the count, bytes and up to 20 names it would delete, and the manual run returns them as `chat_orphan_sweep`. Deletion is off until the setting `chat_orphan_sweep_delete` is `true`; it is not in the retention API or the admin UI.
- **cleanup_interval_hours** (default 6) — Auto-cleanup interval
- **auto_vacuum** (default true) — VACUUM database after cleanup

Setting any value to `0` disables cleanup for that category. A unified background task runs on the configured interval, cleaning up: old chat messages, DM messages, notifications, activity log entries, expired JWT tokens, expired API keys, and service logs. The `/run` endpoint triggers an immediate cleanup cycle.

### Audit Log (Moderator+)

```
GET  /api/admin/audit-log              - Query audit log (filters: action, actor, channel, since)
```

All moderation actions are logged: message_delete, pin/unpin, timeout/mute/unmute/ban/unban, channel CRUD, role changes, automod triggers, channel member management. Default 90-day retention.

### Security Event Log (Superadmin, v1.13.0)

```
GET  /api/admin/security-events                 - Page through events (category, event, ip, username, user_id, since, until, limit, offset)
GET  /api/admin/security-events/export          - Stream CSV or JSON (format=csv|json, same filters)
```

`secevents.py` plus the `security_events` table (no foreign key to `users`, so rows outlive accounts). `server.security_event()` (async) and `server.security_event_nowait()` (sync) never raise. Events in `secevents.AGGREGATED` (login failures, bad 2FA codes, probe blocks, rate-limit trips and similar) only increment an in-memory counter keyed by (ip, event, result, minute); a flusher task writes the counters in one transaction every 5 seconds and at shutdown, as an upsert on `agg_key` that adds to `count`. An IPv6 source is keyed by its /64. A per-minute set of keys (kept for the last three minutes, so it survives flushes) allows at most 300 rows per minute (`MINUTE_MAX_KEYS`); further sources count into one overflow bucket (`*`) per event and result. `clean_text` also strips bidi overrides/isolates and zero-width characters. All other events are written at once, with a 2 second cap on how long the caller waits. Timestamps are UTC `YYYY-MM-DD HH:MM:SS`. Reading and exporting need the superadmin role and an admin-scope credential; every export is recorded as `security_log_export`.

### Auto-Moderation (Admin)

```
GET    /api/admin/automod              - List automod rules
POST   /api/admin/automod              - Create rule
PUT    /api/admin/automod/:id          - Update rule
DELETE /api/admin/automod/:id          - Delete rule
GET    /api/admin/automod/actions      - View trigger log
```

5 rule types: `word_filter` (blocked words, exact/contains/regex), `spam_filter` (stored but not enforced), `link_filter` (allow/block lists), `caps_filter` (max caps %), `mention_spam` (max @mentions). 4 actions: `warn`, `delete`, `timeout`, `mute`. Rules cached 30s. Rules run through `apply_automod()` for new messages and for edits (an edit is checked before it is stored and indexed; a blocked edit keeps the old text and only the author is told). Moderator+ are still blocked but exempt from timeout/mute penalties. Config is validated by `automod.validate_automod_config()` on create and update. Regex rules run in a separate worker process (`automod.RegexRunner`) with a 0.25 s limit because Python's `re` holds the GIL: patterns are capped at 500 characters, nested quantifiers are refused by a heuristic, and text is truncated to 2000 characters before a regex sees it; a pattern that overruns its limit rejects the message being checked (the check fails closed: `RegexCheckError`; since 1.24.1 an ordinary member is told only "Message blocked by auto-moderation" without a rule name, error code `automod`, and moderators and administrators with error code `automod_unchecked`; no penalty, nobody else told) and is tried again for the next one, with the overruns of the last hour counted per rule as `slow_pattern_timeouts` in the admin list; a member's messages pass the rate limit before they reach automod; messages over the 4000-character chat limit never reach automod. A stored rule whose patterns now fail validation is skipped at run time, and `GET /api/admin/automod` reports `not_enforced_reason` per rule for the admin list.

### SEO & Public Endpoints

```
GET  /robots.txt                     - SEO robots directives (public, no auth)
GET  /sitemap.xml                    - XML sitemap (public, no auth)
GET  /google{id}.html                - Google Search Console verification (public, no auth)
```

### SFTP Browser (Per-User)

```
GET    /api/sftp/:conn_id/list       - List remote directory (?path=)
GET    /api/sftp/:conn_id/read       - Read remote text file (?path=)
GET    /api/sftp/:conn_id/download   - Download remote file (?path=)
POST   /api/sftp/:conn_id/upload     - Upload to remote (multipart)
POST   /api/sftp/:conn_id/write      - Write remote text file (JSON)
POST   /api/sftp/:conn_id/mkdir      - Create remote directory (JSON)
POST   /api/sftp/:conn_id/rename     - Rename/move remote path (JSON)
DELETE /api/sftp/:conn_id/delete     - Delete remote path (?path=)
```

### WebSocket Endpoints

```
WS /ws/chat                     - Chat real-time + voice signaling
WS /ws/terminal/local           - Local terminal (admin, ?shell= for shell selection)
WS /ws/terminal/:id             - Terminal session (falls back to user-connection if no service)
WS /ws/vnc/:id                  - VNC connection
WS /ws/spice/:id                - SPICE connection
WS /ws/user-connection/{id}     - User connection relay (opaque ID, ?shell= override for SSH)
WS /ws/rbrowser/{sid}          - Web Browser on the server: picture and input (browser sign-in only)
WS /ws/{path}                   - Service relay (catch-all)
```

### Web Pages

```
GET /                    - Redirect to /dashboard
GET /dashboard           - Main dashboard
GET /login               - Login page (SEO-optimized, remember me, 2FA UX)
GET /admin               - Admin panel (metrics charts, managed services, security)
GET /chat                - Community chat
GET /streams             - Community streams
GET /terminal            - Terminal UI
GET /vnc                 - VNC viewer
GET /spice               - SPICE viewer
GET /proxmox             - Proxmox dashboard
GET /browser              - Embedded HTTP browser (tabbed, multi-site navigation, ?connection={id})
*   /proxy/{id}/{path}     - HTTP reverse proxy for user connections (all methods + WebSocket, browser_mode for multi-site)
GET /watch/:id           - Stream viewer (HLS, picture-in-picture); ?chat=only = pop-out chat window (no player, same access checks)
GET /api-docs            - Interactive API documentation
GET /about               - About page (public; admin sections server-stripped for non-admins)
GET /files               - File manager (admin local + user SFTP)
GET /sysmon              - System monitor (redirects to /admin#system)
GET /guides              - Connection setup guides (75 types)
GET /live                - Public live streams (unauthenticated)
GET /robots.txt          - SEO robots file (public)
GET /sitemap.xml         - SEO sitemap (public)
GET /google{id}.html     - Google Search Console verification (public)
```

---

## Plugin System

### Plugin Interface

```python
class PluginBase:
    """Base class for connection plugins."""

    @classmethod
    def get_info(cls) -> PluginInfo:
        """Return plugin metadata."""

    async def handle_websocket(
        self,
        ws: WebSocketResponse,
        target: ServiceTarget,
        user_id: int
    ) -> None:
        """Handle WebSocket connection to target."""

    async def health_check(self, target: ServiceTarget) -> bool:
        """Check if target is reachable."""

    def validate_config(self, config: dict) -> bool:
        """Validate plugin configuration."""
```

### Available Plugins

| Plugin | Description | Default Port |
|--------|-------------|--------------|
| terminal | Web PTY terminal (DA1/DA2/DSR compat) | - |
| ssh | SSH over WebSocket (xterm.js-native DA1/DA2/DSR) | 22 |
| vnc | VNC via noVNC | 5900 |
| spice | SPICE console | 5930 |
| proxmox | Proxmox VE API | 8006 |
| github | GitHub integration | 443 |
| mediamtx | Media streaming | 8554 |
| tcp_tunnel | Generic TCP | - |
| secure_tunnel | Encrypted tunnel | - |
| vpn_tunnel | VPN bridge | - |
| http_proxy | HTTP reverse proxy (embedded browser, URL rewriting, JS interception, WebSocket relay) | 80 |

---

## Security Model

### Request Flow

```
Client Request
     │
     ▼
┌──────────────────┐
│ Security Headers │ ─── HSTS, X-Frame-Options, Server suppression
│   (middleware)    │     Applied to ALL responses (incl. redirects/errors)
└───────┬──────────┘
        │
        ▼
┌────────────────┐
│ Rate Limiting  │ ─── Too many requests? → 429 Too Many Requests
└───────┬────────┘
        │
        ▼
┌────────────────┐
│ Authentication │ ─── No valid token? → 401 Unauthorized
└───────┬────────┘
        │
        ▼
┌────────────────┐
│ Authorization  │ ─── Insufficient role? → 403 Forbidden
└───────┬────────┘
        │
        ▼
┌────────────────┐
│Input Validation│ ─── Invalid params? → 400 Bad Request
└───────┬────────┘
        │
        ▼
┌────────────────┐
│ Localhost Check│ ─── User connection to localhost? → 403 Blocked
└───────┬────────┘
        │
        ▼
    Handler
```

### Security Features

Open Relay Portal is designed with privacy and security as core principles:

1. **Password Security** - Argon2id hashing with secure defaults
2. **JWT Tokens** - Short-lived, scoped access tokens
3. **API Keys** - Prefix-based lookup, hashed storage
4. **2FA Support** - TOTP with encrypted backup codes
5. **Rate Limiting** - Per-IP request throttling, 1 registration per IP per 24 hours
6. **Localhost Blocking** - User connections cannot target localhost
7. **Chat Encryption** - Messages encrypted at rest (Fernet)
8. **Config Encryption** - Connection, service, and VOD configs encrypted at rest (Fernet, `enc:` prefix, separate PBKDF2 key from chat); keys bound to machine hardware
9. **Stream Key Encryption** - Stream keys encrypted at rest (Fernet); SHA-256 hashes stored for indexed lookups; decryption keys machine-bound
10. **API Credential Redaction** - GET endpoints never return passwords/keys; replaced with `has_<field>` flags
11. **HTTPS/WSS Only** - All traffic encrypted via TLS, HSTS with preload
12. **Security Headers** - Applied to all response types (including redirects and errors) via middleware; server version suppressed
13. **Input Validation** - All user-supplied `int()` and `json.loads()` conversions protected with try/except; path params, query params, WebSocket fields, and database configs all guarded
14. **Shell Whitelist** - SSH and terminal shell overrides validated against `ALLOWED_SHELLS` constant
15. **Stream Auth** - Default-deny for unmatched actions; read/playback auth handled by Portal's HLS proxy
16. **No Session Recording** - Privacy-first design, no session logging
17. **WebSocket Security** - All WebSocket connections use WSS (TLS encrypted)
18. **Authenticated Uploads** - Chat images/uploads require authentication (route intercepted before static file serving); only safe MIME types (images, video, audio, PDF) render inline; HTML/JS/SVG/CSS/XML forced to `application/octet-stream` with `Content-Disposition: attachment` to prevent stored XSS; `X-Content-Type-Options: nosniff` on all uploaded file responses
19. **Service Log PII Redaction** - Managed service logs auto-redact IPs, stream keys, passwords, tokens, and secrets
20. **Stream Hash Redaction** - Internal `stream_key_hash` and `public_key_hash` stripped from all API responses (open, public, non-owner individual stream endpoints)
21. **Watch Page Auth Expiry** - Expired sessions redirect to login instead of silently polling with 401s; API calls send `Accept: application/json` for proper error responses
22. **Voice Chat Security** - WebRTC DTLS-SRTP encryption for all audio; `Permissions-Policy: microphone=(self)` restricts mic access to same origin; voice state is ephemeral (in-memory only, no database persistence); multi-tab voice rejection (a voice entry belongs to its socket; a dropped socket is held 20 s and resumed only by the same account with the per-join token; revoked sessions end the call at once); speaking broadcasts rate-limited (1 per 100ms); signaling validates target user presence before forwarding
23. **RTMP Token Security** - Plain RTMP publish uses temporary `rtmp_` prefixed tokens; tokens are SHA-256 hashed in the database; IP-bound on first use with rolling grace period (5 min default) for reconnects; per-stream toggle (`rtmp_enabled`) prevents unauthorized plain RTMP usage
24. **Certificate Management** - Admin-only cert operations (upload, generation, Let's Encrypt); private keys never exposed via API; cert/key pair validation before activation; file permissions 0o600 on private keys
25. **File Manager Security** - Path traversal prevention via `Path.resolve()` + root check; blocked files list (`.env`, credentials); symlinks resolved and checked; configurable root directory; upload size limits enforced server-side
26. **SFTP Browser Security** - Per-user connection ownership enforced on every request; only SSH/SFTP connection types eligible; SFTP connections are ephemeral (opened per-request, closed after); no path traversal possible (remote filesystem)
27. **System Monitor Safety** - Process kill refuses PID 1, kernel threads, and portal process; systemd service control limited to start/stop/restart/enable/disable (no mask/daemon-reload); all subprocess calls use list args (no shell=True); service names validated with regex
28. **Machine-Bound Encryption** - Encryption keys are derived from `JWT_SECRET` + a machine-specific salt (SHA-256 of `/etc/machine-id` + random bytes). The salt file (`.encryption_salt`) is auto-generated on first run, chmod 600, and gitignored. Even with the same `.env`, a different machine produces different keys — cloning the repo cannot decrypt existing data. One-time migration re-encrypts all data on upgrade.
29. **Registration Validation** - Username: 3-32 chars, alphanumeric + underscores only; Password: min 8 chars. Server-side validation with client-side preview.
30. **Remember Me Sessions** - Login with `remember_me` extends session from 24 hours to 30 days. Cookie attributes (`max-age`, `httponly`, `secure`, `samesite=strict`) set accordingly.
31. **Server-Side Content Stripping** - API documentation page admin-only sections (admin endpoints, system management, vulnerability scanner, etc.) are removed server-side for non-admin users by parsing and stripping `<div class="admin-only">` blocks. Non-admin users never receive admin API documentation in the HTML response. User-facing API documentation is public.
32. **Reverse Proxy Isolation** - HTTP proxy connections open in an embedded browser (`/browser?connection={id}`) with sandboxed iframe and tabbed browsing; Portal session cookies and `Authorization` headers stripped from upstream requests; proxied HTML receives permissive CSP (`default-src * 'unsafe-inline' 'unsafe-eval'`) with `frame-ancestors 'self'` to prevent external embedding; upstream CSP/X-Frame-Options stripped to prevent conflicts; injected JS intercepts `fetch()`, `XMLHttpRequest`, `WebSocket`, form submissions (raw `getAttribute("action")`), `Location.prototype.assign/replace`, `history.pushState/replaceState`, link clicks, and `MutationObserver` for dynamic elements; portal-origin detection prevents self-proxying loops; redirects followed by the portal through the outbound host policy (at most 5 hops; in browser mode the `3xx` goes to the browser with `Location` rewritten to the site's own path) and any remaining `Location` kept under the proxy path and every `Set-Cookie` kept with its `Path` moved under the proxy path (per site in browser mode) and its `Domain` removed; forwarding headers (`X-Forwarded-For/Proto`, `X-Real-IP`, and `X-Forwarded-Host/Prefix` only when the connection config has `forwarded_host: true`) are set by the portal and never copied from the client (`X-Forwarded-Host` is the configured `HOSTNAME`, never the client's own `Host` unless it names it); a `?token=` parameter that authenticated the request is stripped from the forwarded query string (`_proxy_query_string`) (browser mode sends only the scheme); idle (`sock_read`) timeout of 5-300 s with a 10 s connect limit and no total limit for passed-through downloads (rewritten text responses must arrive within the timeout in total; in-flight proxied responses are aborted with the member's WebSockets when their credentials are revoked); browser-mode enables multi-site navigation with URL-in-path format (`/proxy/{id}/https://example.com/`); localhost/private IPs blocked for browser-mode targets; connection ownership verified on every request via opaque IDs; the `/browser` window is session-aware — it polls `/api/me` and watches for a same-origin `/login` redirect, and navigates itself to `/login` when the session is revoked so a logged-out user can't keep viewing a rendered page
33. **Opaque Connection IDs** - User connection IDs are URL-safe random tokens (`secrets.token_urlsafe(12)`, 96 bits of entropy) instead of sequential integers; prevents enumeration of total connections and predictable URLs; integer PKs retained internally for DB joins and traffic metrics
34. **Lockout-safe blocking** - One helper (`_never_ban_reason` in `server.py`) is asked by every automatic block: it exempts loopback, private and link-local networks, the host's own addresses, trusted proxies and Cloudflare, `NEVER_BAN_CIDRS` and the superadmin-edited never-ban list (setting `never_ban_cidrs`; nothing broader than /8 IPv4 or /16 IPv6). `Database.block_ip(source='auto')` never overwrites or shortens a manual or permanent block. `ban_cli.py` (`server.py unblock`, `clear-bans`) removes blocks with plain `sqlite3` while the server is stopped and runs no migration. A request-peer sample (`_note_request_peer`) reports a likely `TRUSTED_PROXIES` mistake without changing trust. `ipguard.py` validates the lists; the Cloudflare ranges are refreshed weekly (`refresh_cloudflare_ranges`, setting `cf_ranges_refresh`) from the two published lists with strict validation and an atomic swap of `_trusted_proxy_networks`. A list refused only by the new-range or coverage limits (`ipguard.ListLimitError`) is held as the pending setting `cf_ranges_pending` for a superadmin to approve or dismiss; the hard rules (`ipguard.validate_cf_hard`) are checked again on approval. One lock and a generation counter (`_cf_lock`, `_cf_generation`) make a reset win over a refresh that is fetching.

### Public (Unauthenticated) Pages

The following pages are accessible without login:

| Path | Purpose |
|------|---------|
| `/login` | Login/registration page |
| `/live` | Public live streams browser |
| `/about` | Feature guide and documentation (all features visible; adaptive navbar — authenticated users see full nav, visitors see Sign In) |
| `/guides` | Connection setup guides for 75+ connection types (adaptive navbar) |
| `/api-docs` | API documentation (admin endpoints stripped server-side for non-admin users; adaptive navbar) |
| `/robots.txt` | Search engine robots directives |
| `/sitemap.xml` | XML sitemap for search engines |

### Adaptive Navbar on Public Pages

Public pages (`/about`, `/guides`, `/api-docs`) use an adaptive navbar that shows different navigation depending on authentication state:

- **Unauthenticated**: Shows only "About" (active) and "Sign In" link
- **Authenticated**: Shows full nav (Dashboard, Chat, Streams, API Docs, About, Guides, username, Logout)

Implementation uses a CSS class toggle — `.navbar-menu .auth-nav` items are hidden by default via `.navbar-menu:not(.authenticated) .auth-nav { display: none }`. On page load, JS fetches `/api/me`; if authenticated, it adds the `.authenticated` class to `.navbar-menu`, which shows auth-nav items and hides the Sign In link via `.navbar-menu.authenticated .unauth-nav { display: none }`.

---

## Frontend Responsiveness

The portal uses a mobile-first enhancement strategy with progressive breakpoints:

| Breakpoint | Target | Key Changes |
|-----------|--------|-------------|
| `pointer: coarse` | Touch devices | 44px min touch targets, 16px form font (prevents iOS zoom), tap highlight |
| `900px` | Tablets | Stream viewer stacks, chat sidebars become overlay panels |
| `768px` | Small tablets | Dashboard stacks, hamburger nav, sidebar below content, modals resize |
| `600px` | Large phones | Form rows stack, grids single-column, VOD metadata hidden |
| `480px` | Phones | Compact cards/modals/navbar, log pre-wrap |
| `360px` | Small phones | Stats single-column, tabs wrap, brand text hidden (icon only) |

Additional mobile features:
- **Full-screen mobile modals**: At ≤600px, modals expand to 100vw/100dvh with no border-radius for maximum usable space
- **Chat mobile sidebar**: Slide transition (CSS `transform: translateX`) with backdrop blur overlay; max-width 80vw
- **Chat virtual keyboard**: `visualViewport` API resizes chat container when keyboard opens; `interactive-widget=resizes-content` viewport meta; input auto-scrolls into view on focus
- **Chat dynamic navbar offset**: JS measures actual navbar height on load/resize instead of hardcoded `70px`; sidebar overlay `top` matches measured height
- **Chat mobile input**: Send button icon-only on mobile, reduced padding, 480px breakpoint for extra-tight layouts
- **Notification dropdown**: Responsive width `min(320px, calc(100vw - 1rem))`
- **Table scroll**: `.table-responsive` wrapper and `overflow-x: auto` on docs content
- **Dynamic viewport height**: Chat uses `100dvh` with `100vh` fallback for correct height on mobile browsers
- **Z-index stacking**: Modals (10001) > Notification dropdown (10002) > Session banner (10000)

Visual polish:
- **Card glass-morphism**: `backdrop-filter: blur(12px)` with semi-transparent backgrounds and subtle borders
- **Button glow**: Primary buttons emit a subtle box-shadow glow on hover with `translateY(-1px)` lift
- **Navbar gradient accent**: Bottom border uses a `linear-gradient` that fades to transparent at edges
- **Modal backdrop blur**: All modal overlays use `backdrop-filter: blur(4px)`
- **Login animations**: Card glow shadow and subtle logo pulse animation
- **Stream card hover**: Cards lift with `translateY(-4px)` and gradient overlay on thumbnails
- **Scrollbar refinement**: 6px thin scrollbar with rounded thumb and hover glow

---

## Configuration

### Environment Variables

```bash
# Server
PORTAL_HOST=0.0.0.0
PORTAL_PORT=443
PORTAL_DOMAIN=portal.example.com

# Security
JWT_SECRET=<random-secret>
INVITE_CODE_SEED=<random-seed>

# Database
DATABASE_PATH=/opt/portal/portal.db

# SSL
SSL_CERT=/path/to/cert.pem
SSL_KEY=/path/to/key.pem

# Optional integrations
SHODAN_API_KEY=<key>
NVD_API_KEY=<key>

# SEO / Search Engine Verification
GOOGLE_SITE_VERIFICATION=<verification-id>   # Google Search Console verification
GOOGLE_VERIFICATION_FILE=<filename.html>      # Verification filename

# Plain RTMP ingress (optional)
RTMP_PLAIN_ENABLED=false          # Enable plain RTMP ingress (default: false)
RTMP_PLAIN_PORT=1935              # Plain RTMP port (default: 1935)
RTMP_TOKEN_EXPIRY_MINUTES=15      # Token expiry time in minutes (default: 15)
RTMP_TOKEN_GRACE_SECONDS=300      # Grace period for reconnects (default: 300)

# Certificate Management
CERT_METHOD=                      # letsencrypt, selfsigned, or custom
CERT_EMAIL=                       # Email for Let's Encrypt renewal notifications

# File Manager
FILE_MANAGER_ROOT=/               # Root directory for admin file browser
FILE_MANAGER_MAX_UPLOAD_MB=100    # Max upload size in MB
```

---

## Deployment

### Setup Wizard

The fastest way to deploy from a fresh clone:

```bash
git clone https://github.com/dustinm16/portal.git
cd portal
sudo python3 server.py setup
```

The wizard runs **before dependencies are installed** (early argv intercept bypasses third-party imports). It handles:
1. Hostname, port, and optional stream hostname configuration
2. Auto-generates a self-signed TLS certificate on fresh installs (openssl or Python cryptography)
3. JWT secret generation and `.env` file creation (chmod 600)
4. Virtual environment creation and `pip install -r requirements.txt`
5. **Downloads and installs MediaMTX** streaming server (Linux amd64)
6. Database initialization and admin user creation
7. Systemd service file generation, installation, and startup

On reconfiguration, existing settings are detected and preserved by default. The wizard validates the final configuration (cert files exist, key permissions, JWT secret set) before finishing.

Port 443 requires root — the wizard and `serve` command both need `sudo`. Alternatively, set `PORT=8443` in `.env` to avoid root.

### Let's Encrypt

The setup wizard includes Let's Encrypt with pre-flight checks:
- Verifies `certbot` is installed
- Checks port 80 is available for HTTP-01 challenge
- Validates hostname is a public domain (not localhost/IP)
- Falls back to self-signed if issuance fails

Switch from self-signed to Let's Encrypt at any time by re-running `sudo python3 server.py setup` or via the Admin Panel > Settings > Certificate Management.

### Systemd Service

The setup wizard auto-generates a service file with correct paths. A template is also provided at `portal.service.example`. Manual setup:

```ini
[Unit]
Description=Open Relay Portal
After=network.target

[Service]
Type=simple
User=root
WorkingDirectory=/path/to/portal
ExecStart=/path/to/portal/venv/bin/python server.py serve
Restart=always
RestartSec=5
PrivateTmp=true

[Install]
WantedBy=multi-user.target
```

### Commands

```bash
# Setup wizard (works on fresh clone, no venv needed, downloads MediaMTX)
sudo python3 server.py setup

# Initialize admin user (if not using setup wizard)
sudo venv/bin/python server.py init

# Start server directly (port 443 requires root)
sudo venv/bin/python server.py serve

# Install/update MediaMTX streaming server
sudo python server.py install-mediamtx

# Optional: fail2ban SSH jail (also offered as setup wizard step 9).
# Writes /etc/fail2ban/jail.d/portal-sshd.local (systemd backend, 5 fails/10m -> 1h ban)
sudo venv/bin/python server.py install-fail2ban --ignore-ip <your-ip>

# Systemd service management (after setup installs the service)
sudo systemctl start portal
sudo systemctl stop portal
sudo systemctl restart portal

# View logs
sudo journalctl -u portal -f

# Check status
sudo systemctl status portal
```

### Troubleshooting

| Symptom | Cause | Fix |
|---------|-------|-----|
| "page took too long to respond" | TLS cert missing or server not running | `sudo journalctl -u portal -n 50` — check for SSL errors |
| `ModuleNotFoundError: asyncssh` | Running `serve`/`init` without venv | `source venv/bin/activate` first, or use `sudo venv/bin/python server.py serve` |
| `PermissionError: port 443` | Not running as root | `sudo python server.py serve` or set `PORT=8443` in `.env` |
| `unable to open database file` | Database directory doesn't exist | Fixed automatically — `db.connect()` creates parent dirs |
| Browser security warning | Self-signed certificate | Click "Advanced" > "Proceed", or switch to Let's Encrypt |
