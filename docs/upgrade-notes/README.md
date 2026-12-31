# Upgrade notes

One page per release, newest first. Each page says what changes when you upgrade to that release and what to do before and after. From 1.14.0 on, each page also says how to go back to the release before it; the short pages for 1.10.8 to 1.13.0 do not, and for those the way back is the backup and rollback procedure in the [README](../../README.md#backups-and-rollback). The list of changes without the detail is in [CHANGELOG.md](../../CHANGELOG.md).

**Skipping several versions.** Read every page between your version and the one you are moving to, oldest first, not only the last one. Each page has what changes, what to do before and after, and (from 1.14.0 on) how to go back. Take a backup first (see the README), then upgrade.

| Release | Date | Title |
|---|---|---|
| [1.29.1](v1.29.1.md) | 2026-12-31 | the web terminal's key bar stays on screen on phones, also in "desktop site" mode |
| [1.29.0](v1.29.0.md) | 2026-12-09 | connections can reach private devices that the host's owner lists in CONNECTION_LAN_ALLOW (off by default) |
| [1.28.4](v1.28.4.md) | 2026-12-09 | the portal stops and restarts in bounded time: a managed service that does not exit is killed, with its whole process group |
| [1.28.3](v1.28.3.md) | 2026-12-09 | the server-side browser starts on systemd 256 and later (Debian 13), and typed text keeps characters that are on no key |
| [1.28.2](v1.28.2.md) | 2026-12-09 | the portal and its tests behave the same on Debian 13 as on Debian 12 |
| [1.28.1](v1.28.1.md) | 2026-12-09 | restored uploads are private, checked MediaMTX tags and downloads, and old server certificates can be pruned |
| [1.28.0](v1.28.0.md) | 2026-12-04 | post-quantum certificates, a private certificate authority and an honest transport status |
| [1.27.0](v1.27.0.md) | 2026-12-04 | updates you can find, read and trust |
| [1.26.3](v1.26.3.md) | 2026-11-28 | the server-side browser types any character |
| [1.26.2](v1.26.2.md) | 2026-11-28 | a strict sandbox check for the Web Browser on the server |
| [1.26.1](v1.26.1.md) | 2026-11-28 | typed characters outside the US keyboard |
| [1.26.0](v1.26.0.md) | 2026-11-26 | the Web Browser on the server follows the portal theme |
| [1.25.1](v1.25.1.md) | 2026-11-26 | Web Browser page layout fixes |
| [1.25.0](v1.25.0.md) | 2026-11-26 | Web Browser on the server (optional) |
| [1.24.2](v1.24.2.md) | 2026-11-26 | fixes |
| [1.24.1](v1.24.1.md) | 2026-11-25 | security release |
| [1.24.0](v1.24.0.md) | 2026-11-24 | streamer tools |
| [1.23.1](v1.23.1.md) | 2026-11-23 | privacy-first streaming and community platform |
| [1.23.0](v1.23.0.md) | 2026-11-23 | plans and keepsakes |
| [1.22.0](v1.22.0.md) | 2026-11-23 | dashboard and connection health |
| [1.21.0](v1.21.0.md) | 2026-11-22 | watch VODs in the browser |
| [1.20.0](v1.20.0.md) | 2026-11-22 | moderation, recordings and retention |
| [1.19.0](v1.19.0.md) | 2026-11-21 | notification levels, mass mentions and phone notifications |
| [1.18.0](v1.18.0.md) | 2026-11-20 | access, grants and login defence |
| [1.17.0](v1.17.0.md) | 2026-11-20 | real viewer counts, stream mods, game field |
| [1.16.0](v1.16.0.md) | 2026-11-20 | private means private, go-live notices, follows |
| [1.15.0](v1.15.0.md) | 2026-11-19 | alert channels and operations events |
| [1.14.0](v1.14.0.md) | 2026-11-19 | chat history, search and voice setup |
| [1.13.0](v1.13.0.md) | 2026-11-18 | audit trail and sessions |
| [1.12.0](v1.12.0.md) | 2026-11-18 | quick wins |
| [1.11.0](v1.11.0.md) | 2026-11-18 | data safety and honest remote access |
| [1.10.8](v1.10.8.md) | 2026-11-18 | security patch |
