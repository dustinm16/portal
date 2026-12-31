"""The README's upgrade notes for 1.13.0 state what an operator must know
before upgrading, and no bullet is repeated.

Run: venv/bin/python tests/test_readme_notes.py
"""

import os
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
import notes_text

# The upgrade notes moved out of README.md into docs/upgrade-notes/ (release 1.27.0). `text` is the README with every
# notes file put back as its "### Upgrade notes for X.Y.Z" section, in the old order, so each check below reads what it
# read before. The checks at the end of this file look at the README and the files as they are.
text = notes_text.combined()
failures = []


def check(name, passed, detail=""):
    print(("ok:   " if passed else "FAIL: ") + name + (f"  ({detail})" if detail and not passed else ""), flush=True)
    if not passed:
        failures.append(name)


m = re.search(r"### Upgrade notes for 1\.13\.0\n(.*?)(?=\n## |\n### )", text, re.S)
check("README has an 'Upgrade notes for 1.13.0' section", m is not None)
section = m.group(1) if m else ""
bullets = [b.strip() for b in re.findall(r"^- (.*)$", section, re.M)]
check("the section is a list of bullets", len(bullets) >= 10, str(len(bullets)))
check("no bullet is repeated (same first 80 characters)",
      len({b[:80] for b in bullets}) == len(bullets))
low = section.lower()


def says(name, *needles):
    check(f"states: {name}", all(n.lower() in low for n in needles), str(needles))


says("the security event log exists", "security event log", "security_events")
says("it stores IP addresses and user agents", "ip address and user agent")
says("retention defaults to 180 days and how to change it", "180 days", "retention_security_events_days")
says("only a superadmin reads it", "only a superadmin can read the log")
says("sessions store IP and user agent", "sessions now store the ip address and user agent")
says("the Cloudflare refresh is the only scheduled outbound request this release adds (two named older exceptions)",
     "only scheduled outbound request this release adds", "game servers", "portal-update.timer")
check("the old claim that the refresh is the only request the portal makes by itself is gone",
      "the portal makes by itself" not in low)
says("what the refresh fetches", "https://www.cloudflare.com/ips-v4", "https://www.cloudflare.com/ips-v6")
says("the refresh sends no portal data", "sends no portal data")
says("how to turn the refresh off", "cf_ranges_refresh", "turn it off")
says("scanner blocking is still off by default", "scanner blocking", "still off by default", "PROBE_BLOCK_STRIKES")
says("NEVER_BAN_CIDRS", "NEVER_BAN_CIDRS")
says("the unblock and clear-bans commands", "server.py unblock", "server.py clear-bans")
says("canonical block addresses", "canonical address form")
says("the caution before trusting a proxy", "really is your own proxy")
env_example = (ROOT / "." / ".env.example").read_text(encoding="utf-8")
check(".env.example has a commented NEVER_BAN_CIDRS example in a documentation range",
      re.search(r"^# NEVER_BAN_CIDRS=(192\.0\.2\.|198\.51\.100\.|203\.0\.113\.)\d+/\d+\s*$", env_example, re.M) is not None)
check("it does not claim the sessions values are shown to nobody else", "nobody else" not in low)
check("the scanner-blocking default is stated once as off, never as on",
      low.count("still off by default") == 1 and "scanner blocking is on" not in low)

# --- 1.15.0 notes: notification channels --------------------------------------
m15 = re.search(r"### Upgrade notes for 1\.15\.0\n(.*?)(?=\n## |\n### )", text, re.S)
check("README has an 'Upgrade notes for 1.15.0' section after the 1.14.0 one",
      m15 is not None and text.index("### Upgrade notes for 1.15.0") > text.index("### Upgrade notes for 1.14.0"))
sec15 = m15.group(1) if m15 else ""
b15 = [b.strip() for b in re.findall(r"^- (.*)$", sec15, re.M)]
check("1.15.0 notes are bullets and none is repeated", len(b15) >= 10 and len({b[:80] for b in b15}) == len(b15), str(len(b15)))
low15 = sec15.lower()


def says15(name, *needles):
    check(f"1.15.0 states: {name}", all(n.lower() in low15 for n in needles), str(needles))


says15("the formats and that generic stays signed", "ntfy", "gotify", "discord", "slack", "hmac-sha256")
says15("what leaves the machine by default", "title", "one-line summary", "include_details", "200 characters")
says15("message.created is opt-in and never private", "message.created", "`*` does not include it", "private channel")
says15("credentials are write-only", "never returned again", "encrypted")
says15("429 handling", "retry-after", "10 minutes", "3 waits", "never counts")
says15("allow_private rules", "allow_private", "superadmin using a browser login session", "link-local", "listening ports", "webhook_allow_private")
says15("system webhooks and the admin section", "system webhook", "admin > webhooks", "system-only", "webhook.test")
says15("the test button reports a status", "status code")
says15("the database change", "six columns", "rebuilt once", "user_id")
says15("no static version moved", "no `?v=` number moved")
says15("stage mode sink", "stage_webhook_sink_port")
says15("alert events exist and nothing is subscribed by default", "alert events", "nothing is subscribed", "`*` never includes an alert")
says15("alert payload rules", "include_details", "anonymous", "an anonymous member")
says15("alert storm bounds", "30 per 10 minutes", "alerts.suppressed", "three consecutive failed health checks", "14, 7 and 1 days")
says15("staff-subject sign-in bursts are capped", "at most 5 of the 10 reserved slots", "25 of the 30 slots")
says15("alert sub-caps and the notice", "smaller cap of its own", "at most one per 10 minutes", "which limit held them back")
says15("certificate check and update check outbound rules", "heuristic", "no new scheduled outbound request")
says15("rollback", "rollback")
rb = next((b for b in b15 if b.startswith("Rollback")), "").lower()
check("1.15.0 rollback does not claim a non-generic hook cannot be signed", "cannot be signed" not in rb and "looks like a generic" not in rb)
check("1.15.0 rollback says 1.14.0 skips hooks without a secret and shows the destination URL",
      "no signing secret" in rb and "skips" in rb and "full destination url" in rb and "credential" in rb, rb[:120])

# --- 1.16.0 notes: stream access --------------------------------------------------
m16 = re.search(r"### Upgrade notes for 1\.16\.0\n(.*?)(?=\n## |\n### )", text, re.S)
check("README has an 'Upgrade notes for 1.16.0' section after the 1.15.0 one",
      m16 is not None and text.index("### Upgrade notes for 1.16.0") > text.index("### Upgrade notes for 1.15.0"))
sec16 = m16.group(1) if m16 else ""
b16 = [b.strip() for b in re.findall(r"^- (.*)$", sec16, re.M)]
check("1.16.0 notes are bullets and none is repeated", len(b16) >= 8 and len({b[:80] for b in b16}) == len(b16), str(len(b16)))
low16 = sec16.lower()


def says16(name, *needles):
    check(f"1.16.0 states: {name}", all(n.lower() in low16 for n in needles), str(needles))


says16("the one rule and who is let in", "one rule", "owner", "administrators", "moderator is not an administrator", "allow_unauthenticated", "current")
says16("every refusal is a 404 with one body", "`404`", "same body", "never `401` or `403`", "rotated")
says16("the links that stop working, all of them", "links that stop working", "private", "without the open link",
       "other websites", "`live_` key", "scoped")
says16("what keeps working", "open link on", "vlc", "access-control-allow-origin: *")
says16("CORS and caching of everything else", "no wildcard cors", "cache-control: private")
says16("cache time and invalidation", "5 seconds", "signed out", "rotated")
says16("internal consumers", "relays", "recorder", "thumbnail capture", "loopback", "authhttpexclude")
says16("webrtc media is outside the rule", "webrtc media", "keeps flowing")
says16("the query token is not passed on", "?token=", "no longer passed on")
says16("the database columns and the one static version that moved", "three columns", "golive_message", "`?v=43`", "golive_audience", "stream_follow", "stream_cards")
says16("the go-live cooldown", "one announcement per 10 minutes", "stored in the database", "stream state lock", "`stream.offline`")
says16("the go-live message", "200 characters", "`{streamer}`, `{title}` and `{url}`", "`{0.__class__}`", "literal text")
says16("the payload change, no keys, where the URL comes from", "`public_key` is removed", "`public_key`", "`url`", "public_base_url", "host header")
says16("who is told, and private streams reach system hooks only", "who is told", "administrators", "only to system hooks", "members who may watch")
# the note must match the renderer: braces around a placeholder stay, the placeholder inside is filled
check("1.16.0 does not say {{title}} is shown exactly as typed",
      not re.search(r"\{\{title\}\}`?,? is shown exactly as typed", sec16) and "`{0}` and `{{title}}`" not in sec16)
says16("braces around a placeholder stay and the placeholder inside is filled", "braces around a placeholder stay",
       "`{{title}}`", "filled in")

says16("follows: who may follow, one 404, the cap", "following and go-live announcements", "`put /api/streams/{id}/follow`", "same `404`", "200 follows")
says16("who follows whom is private: a count for the owner, no list for anyone", "private", "number of followers", "never a name", "no route that returns one")
says16("a stream made private loses its follows and they do not come back", "making a stream private removes every follow", "does not bring old follows back")
says16("the audience: new streams follow, old streams stay on everyone", "golive_audience", "new stream defaults to followers", "exist before the upgrade stay on everyone")
says16("the hook answers at once and the cooldown still holds", "answers at once", "background task", "batches of 100", "10-minute cooldown")
says16("cards: stream_card, fallback text, no key or thumbnail, retention, not for a stream that is not public", "stream_card", "plain-text fallback", "no key and no thumbnail", "chat retention removes them", "not public")
says16("the announce channel: public streams only, checked again, deleted when private", "announce channel", "stream_announce_channel_id", "every member", "again at every go-live", "deleted from the announce channel")
says16("the old localStorage gate is replaced", "localstorage", "follow again")
says16("the live-now strip", "live now", "/api/streams/live")
check("1.16.0 does not still say a public stream notifies everybody except the owner as before",
      "for a public stream everybody except the owner, as before" not in sec16)

check("1.16.0 does not still say a WHIP publish announces nothing",
      "does not announce a go-live" not in sec16 and "whip" in low16 and "same background announcement" in low16)
says16("the fixes made after review", "fixes made after review", "activity feed", "plain playlist or segment file name",
       "lone surrogate", "announce channel setting is validated", "`public_base_url`")
says16("rollback", "rollback", "1.15.0")
says16("what was not tested", "not tested", "vlc", "cloudflare")

# --- 1.17.0 notes: viewer counts ----------------------------------------------------
m17 = re.search(r"### Upgrade notes for 1\.17\.0\n(.*?)(?=\n## |\n### )", text, re.S)
check("README has an 'Upgrade notes for 1.17.0' section after the 1.16.0 one",
      m17 is not None and text.index("### Upgrade notes for 1.17.0") > text.index("### Upgrade notes for 1.16.0"))
sec17 = m17.group(1) if m17 else ""
low17 = sec17.lower()


def says17(name, *needles):
    check(f"1.17.0 states: {name}", all(n.lower() in low17 for n in needles), str(needles))


says17("the portal keeps the count and the old figure was wrong", "kept by the portal", "recorder", "`rtmp_` token")
says17("what counts and the heartbeat", "playlist", "whep", "/api/stream/{key}/viewer", "same `404`", "`429`")
says17("identity", "by account", "x-viewer-id", "salted hash")
says17("bounds and timing", "5000", "5 anonymous", "15 seconds", "20 seconds", "only when it changes")
says17("privacy", "in memory only", "no address", "only a number")
says17("peak and unique", "last_peak_viewers", "last_unique_viewers", "nullable", "restart")
says17("rollback", "rollback", "1.16.0")
says17("what was not tested", "not tested", "hls.js", "safari", "mediamtx")

says17("game field", "live title and game", "60 characters", "`game`", "`stream_info`", "`{game}`", "/api/streams/games")
says17("game privacy", "judged per socket", "owner and administrators", "never contributes its game")
says17("game not tested", "datalist", "40 viewers behind one address")

says17("chat controls: the helper and its order", "`chat_mod_level(channel, user)`", "looked up on every call", "stream mod", "real stream chat",
       "stream b", "no longer read", "does not let them watch")
says17("chat controls: who acts on whom", "never on the owner, another mod or global staff", "never on staff", "role order",
       "same text", "`message_id`", "global moderator can now ban", "only the owner, its mods and staff can start a poll")
says17("chat controls: a timeout does not replace a penalty above the actor", "replaces the member's earlier penalty", "site-wide penalty", "automod penalty", "earlier penalty stays")
says17("chat controls: the mods routes", "/api/streams/{id}/mods", "same `404`", "at most 20", "not banned", "`409`", "/api/chat/channels/{id}/members")
says17("chat controls: audit", "audit entry", "actor", "target", "channel", "were not audited before")
says17("chat controls: slow mode", "`set_slowmode`", "0, 5, 15 or 30", "`slowmode_changed`", "http guard", "`mod_level`", "`stream_role`")
says17("chat controls: watch page", "pop-out", "pinned", "poll", "badge", "go-live cards", "plain text")
says17("chat controls: playback ban", "`_stream_read_allowed`", "same `404`", "cleared at every ban and unban", "`403` with `{\"banned\": true}`",
       "never confirms a private stream", "never banned from viewing", "open-link stream can still be watched signed out", "already flowing")
says17("chat controls: not tested", "no browser", "real hls playlist", "temporary database")
says17("chat controls: lifting a stream ban", "lifting a stream ban", "administrator or a superadmin", "by ban id", "`pinned_by_username`",
       "can lift a ban on staff")

# one coherent section: one statement of each fact, and what the three lanes said agrees
bullets17 = [b.strip() for b in re.findall(r"^- (.*)$", sec17, re.M)]
check("1.17.0: no bullet is repeated (same first 80 characters)", len({b[:80] for b in bullets17}) == len(bullets17))
check("1.17.0: no bullet is a left-over per-lane 'Not tested (...)', 'Fixes after review' or 'Database and static files'",
      not any(re.match(r"\*\*(Not tested \(|Fixes after review|Database and static files)", b) for b in bullets17))
sv = re.findall(r"`streams\.js`[^.]*?version (\d+)|`streams\.js` (?:is|moved to) (?:now )?(?:version |`\?v=)(\d+)", sec17)
index_html = (Path(__file__).resolve().parent.parent / "static" / "index.html").read_text()
real_v = re.search(r"streams\.js\?v=(\d+)", index_html).group(1)
stated = {a or b for a, b in sv}
check("1.17.0: exactly one streams.js version is stated and it is the one index.html loaded then (streams.js moved on in 1.20.0, in 1.23.0, in 1.24.0 and in 1.24.1)",
      stated == {"48"} and real_v == "54", f"stated {stated}, index.html {real_v}")
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
os.environ.setdefault("JWT_SECRET", "x" * 64)
import server as _server  # noqa: E402
check("1.17.0: the heartbeat limit stated is the one in the code",
      f"{_server._VIEWER_BEAT_LIMIT} requests per minute" in sec17 and f"{_server._VIEWER_REFUSED_LIMIT} refusals per minute" in sec17)
says17("external RTMPS and RTSP readers are no longer counted", "rtmps or rtsp port", "no longer counted")
says17("an external WHEP player must send the heartbeat", "external whep player", "heartbeat route", "`patch`")

# --- README: the live streaming section and the pictures of it ----------------------
ls = re.search(r"### Live Streaming\n(.*?)\n### ", text, re.S)
lstext = (ls.group(1) if ls else "").lower()
check("Live Streaming describes read access, follows, audience, message, cards, announce channel and the strip",
      all(n in lstext for n in ("private means private", "follow", "who is told", "go-live message", "card",
                                "announce channel", "live now")), lstext[:80])
check("Live Streaming no longer says private streams send no go-live notification",
      "private streams send no go-live notification" not in lstext)
shots = Path(__file__).resolve().parent.parent / "docs" / "screenshots"
for pic in ("streams", "streams-settings", "chat-golive", "watch-chat"):
    check(f"README shows docs/screenshots/{pic}.png and the file exists",
          f"docs/screenshots/{pic}.png" in text and (shots / f"{pic}.png").is_file())
mk = (Path(__file__).resolve().parent.parent / "tools" / "make_screenshots.py").read_text()
check("make_screenshots takes the stream pictures", all(f'@shot("{n}")' in mk for n in ("streams", "streams-settings", "chat-golive", "watch-chat")))

# --- 1.17.0: the feature sections and the other docs say what the code does ------------------
ms = re.search(r"### Moderation and Anonymous Posting\n(.*?)\n### ", text, re.S)
mstext = (ms.group(1) if ms else "").lower()
check("Live Streaming describes the portal-side count, last session figures, game field, live updates, mods and the playback ban",
      all(n in lstext for n in ("viewer count", "last session", "game", "stream mod", "pin a message", "slow mode", "poll", "badge", "banned")),
      lstext[:80])
check("Live Streaming says direct RTMPS and RTSP readers are not counted", "rtmps" in lstext and "not counted" in lstext)
check("Moderation describes stream mods and keeps stream slow mode apart from the channel one",
      all(n in mstext for n in ("stream mod", "time out", "5, 15 or 30 seconds", "5, 10 or 30 seconds")), mstext[:80])
api_html = (ROOT / "static" / "api-docs.html").read_text(encoding="utf-8")
check("api-docs.html states the heartbeat limit of the code, not an old one",
      f"{_server._VIEWER_BEAT_LIMIT} per minute" in api_html and "120 per minute" not in api_html
      and f"{_server._VIEWER_REFUSED_LIMIT} refused" in api_html)
about = (ROOT / "static" / "about.html").read_text(encoding="utf-8")
check("about.html does not say the viewer count is polled every 10 seconds", "polled every 10 seconds" not in about)
check("about.html says the owner and stream mods can pin in a stream chat", "stream mod" in about.lower())
api_md = (ROOT / "docs" / "API.md").read_text(encoding="utf-8")
check("docs/API.md does not say that only stream owners ban", "Stream owners can ban users from their stream's chat." not in api_md)

# --- 1.18.0 notes: expiring shares and grants -----------------------------------------
import apikey_policy as _apikey_policy  # noqa: E402

# --- 1.18.0 notes: API key least privilege --------------------------------------------
m18 = re.search(r"### Upgrade notes for 1\.18\.0\n(.*?)(?=\n## |\n### )", text, re.S)
check("README has an 'Upgrade notes for 1.18.0' section after the 1.17.0 one",
      m18 is not None and text.index("### Upgrade notes for 1.18.0") > text.index("### Upgrade notes for 1.17.0"))
sec18 = m18.group(1) if m18 else ""
low18 = sec18.lower()


def says18(name, *needles):
    check(f"1.18.0 states: {name}", all(n.lower() in low18 for n in needles), str(needles))


says18("the durations, the UI default and the API default", "`1h`", "`8h`", "`1d`", "`7d`", "`30d`", "`90d`", "`never`",
       "30 days preselected", "left out the api still means `never`", "`expires_at`", "`400`")
says18("where it is enforced and that the clock decides, not the sweeper", "one predicate", "not at the sweeper", "no end time")
says18("the sweeper", "every 60 seconds", "`connection.share_expired`", "`service.grant_expired`", "`4010`", "up to 60 seconds")
says18("revoke closes sessions", "revoking a share", "leaving a shared connection", "deleting a connection")
says18("views", "`get /api/me/shares`", "`get /api/admin/grants`")
says18("what is not there", "no read-only", "no reminder", "no guest link")
says18("database", "`connection_shares.expires_at`", "`service_grants.expires_at`", "nullable", "1.17.0's own database code")
says18("rollback makes unswept rows permanent", "rollback", "1.17.0", "permanent again")
says18("what was not tested", "not tested", "ssh", "browser", "cloudflare")
check("1.18.0: the sweeper interval and the close code stated are the ones in the code",
      "every 60 seconds" in low18 and f"`{_server.GRANT_ENDED_CLOSE_CODE}`" in sec18 and _server._GRANT_SWEEP_SECONDS == 60)
check("1.18.0: the user-connections and dashboard versions stated are the ones the pages loaded then (user-connections.js and terminal.js moved on in 1.20.0, user-connections.js and dashboard.js again in 1.22.0)",
      re.search(r"user-connections\.js\?v=(59|62|63)", (ROOT / "static" / "index.html").read_text())
      and "`user-connections.js` is now version 55" in sec18
      and re.search(r"dashboard\.js\?v=(60|61|62)", (ROOT / "static" / "index.html").read_text()) and "`dashboard.js` 59" in sec18
      and "`terminal.js` 6" in sec18)
check("1.18.0: the admin.js and portal.css versions stated are the ones the 1.18.0 pages loaded (admin.js moved on in 1.19.0, portal.css in 1.22.0)",
      re.search(r"js/admin\.js\?v=(39|[4-9]\d)", (ROOT / "static" / "index.html").read_text()) and "`admin.js` 38" in sec18
      and re.search(r"css/portal\.css\?v=56", (ROOT / "static" / "index.html").read_text()) and "`portal.css` 55" in sec18)
check("README feature section says a share can expire", "the card shows the time left" in text and "All grants on the portal" in text)
check("docs/API.md documents expires_in, the 400 case and both new routes",
      all(n in (ROOT / "docs" / "API.md").read_text(encoding="utf-8") for n in ("expires_in", "GET /api/me/shares", "/api/admin/grants", "connection.share_expired", "service.grant_expired")))
check("api-docs.html documents expires_in and both new routes",
      all(n in (ROOT / "static" / "api-docs.html").read_text(encoding="utf-8") for n in ("expires_in", "/api/me/shares", "/api/admin/grants", "4010")))

# --- 1.18.0 notes: stored SSH password -----------------------------------------------
says18("the stored password fields and modes", "store password", "prompt each time", "`credential_mode`", "`prompt`", "`stored`",
       "existing connections are not changed", "no migration")
says18("the password is write-only and the API change", "write-only", "`has_stored_password`", "`has_password` is no longer sent",
       "breaking for api clients", "`stored_password_cleared`", "without knowing the password")
says18("host keys", "unpinned or changed host key", "skips the host key check", "`400`", "behaviour change")
says18("revoke closes the terminal and sftp", "revoking a share", "local test ssh server")
says18("rollback", "rolling back", "ignores it")
says18("what was not tested for the stored password", "not tested", "no ssh key storage", "asyncssh's own")
check("README says in Sharing Access that a share of a stored password gives a shell without the password",
      "without knowing the password" in text[text.index("### Sharing Access"):text.index("### File Management")])
check("docs/API.md and api-docs.html document the stored password",
      all(n in (ROOT / "docs" / "API.md").read_text(encoding="utf-8") for n in ("has_stored_password", "credential_mode", "stored_password_cleared"))
      and all(n in (ROOT / "static" / "api-docs.html").read_text(encoding="utf-8") for n in ("has_stored_password", "credential_mode", "stored_password_cleared")))
says18("API keys: binding", "allowed_cidrs", "at most 10", "`/0`", "`\"any\"`", "generic `401`", "api_key_ip_denied")
says18("API keys: proxy trust must be clean first", "proxy-trust self-check is clean", "trusted_proxies", "/api/admin/proxy-trust")
says18("API keys: scope registry and the 400", "apikey_policy.py", "/api/api-keys/scopes", "`400`", "required_scopes")
says18("API keys: default expiry and what breaks", "90 days", "\"never\"", "breaking", "expires_in_days")
says18("API keys: last used and stale", "last_used_ip", "created_ip", "once a minute", "stale")
says18("API keys: migration, existing keys and rollback", "allowed_cidrs", "existing keys are unchanged", "works from any address again after a rollback")
says18("API keys: what is not tested", "not tested", "browser", "cloudflare")
check("1.18.0: the key defaults stated are the ones in the code",
      f"{_apikey_policy.DEFAULT_EXPIRY_DAYS} days" in sec18 and f"at most {_apikey_policy.MAX_CIDRS}" in sec18
      and f"from 1 to {_apikey_policy.MAX_EXPIRY_DAYS}" in sec18 and f"{_apikey_policy.STALE_DAYS} days" in sec18)
api_md18 = (ROOT / "docs" / "API.md").read_text(encoding="utf-8")
api_html18 = (ROOT / "static" / "api-docs.html").read_text(encoding="utf-8")
check("docs/API.md and api-docs.html describe the binding, the default expiry, the scope route and the stale flag",
      all(n in api_md18 for n in ("allowed_cidrs", "last_used_ip", "GET /api/api-keys/scopes", "expires in 90 days", "stale"))
      and all(n in api_html18 for n in ("allowed_cidrs", "last_used_ip", "/api/api-keys/scopes", "Omitted: 90 days", "stale")))
says18("API keys: only a sign-in creates keys, playback cache keyed on the address", "apikey-", "`403`", "only a sign-in creates keys", "caller's address")
check("docs/API.md and api-docs.html say an API key cannot create keys",
      "A key cannot create keys" in api_md18 and "API key gets 403" in api_html18)
check("docs/API.md no longer says an omitted expiry never expires", "omit (or `0`) for a key that never expires" not in api_md18)
# --- 1.18.0 notes: sign-in blocking ---------------------------------------------------

says18("sign-in blocking: off by default, the counter, no lockout", "sign-in blocking (off by default)",
       "nothing is blocked until you turn it on", "no per-account lockout", "/api/admin/login-ban")
says18("sign-in blocking: doubling, cap, never permanent", "doubles", "24 hours", "never permanent", "7 days")
says18("sign-in blocking: exemptions", "never-ban helper", "`never_ban_cidrs`", "30 days", "any account signed in from")
says18("sign-in blocking: stored bans, events, unblock", "`kind` `login`", "survives a restart", "ip_blocked", "clear-bans")
says18("scanner blocking: stored and escalating, still off", "`probe_block_strikes` is still 0", "kind `probe`", "no longer says")
says18("sign-in blocking: migration and rollback", "blocked_ips.kind", "ip_ban_history", "login_addresses", "1.17.0 starts on the migrated database")
says18("sign-in blocking: what is not tested", "not tested", "browser", "cloudflare", "rotating ipv6")
_d = _server.LOGIN_BAN_DEFAULTS
check("1.18.0: the sign-in blocking defaults stated are the ones in the code",
      _d["enabled"] is False and f"{_d['max_failures']} failures within {_d['find_minutes']} minutes" in sec18
      and f"blocked for {_d['base_minutes']} minutes" in sec18 and "15 minutes, 30, 60, up to 24 hours" in sec18
      and _server.AUTO_BAN_CAP_SECONDS == 24 * 3600)
check("docs/API.md and api-docs.html describe the sign-in blocking settings route and the kinds",
      all(n in api_md18 for n in ("GET /api/admin/login-ban", "PUT /api/admin/login-ban", "`login_ban_changed`", "`probe`"))
      and all(n in api_html18 for n in ("/api/admin/login-ban", "login_ban_changed", "<code>probe</code>")))
check("docs no longer say an automatic block is held in memory only",
      "Nothing in 1.13.0 writes an automatic block" not in api_md18 and "Nothing in 1.13.0 writes an automatic block" not in api_html18)
# --- 1.18.0 notes: logged-out limit on /proxy, /search and /browser ---------------------

says18("logged-out limit: on by default, paths, 429, valid credential decides",
       "logged-out limit on /proxy, /search and /browser (on by default)", "30 requests a minute", "`429`", "`retry-after`",
       "bogus, forged, empty or revoked", "300 assets", "no argon2")
says18("logged-out limit: api keys, never-limited paths, ipv6", "api keys:", "verified", "`/login`, `/api`, `/admin`, `/health`", "/64")
says18("logged-out limit: exemptions, table, event, setting, breaking change",
       "never-ban helper", "bounded at 10000", "`rate_limited`", "`logged_out_proxy`", "/api/admin/proxy-limit",
       "`proxy_limit.update`", "`proxy_limit_changed`", "changed behaviour", "shared address", "feeds no ban")
says18("logged-out limit: migration and rollback", "no migration", "`proxy_limit_enabled`", "`proxy_limit_per_minute`", "1.17.0 ignores the rows")
says18("logged-out limit: what is not tested", "not tested", "browser", "cloudflare", "real client address")
_pl = _server.PROXY_LIMIT_DEFAULTS
check("1.18.0: the logged-out limit defaults stated are the ones in the code",
      _pl == {"enabled": True, "per_minute": 30} and "30 requests a minute" in sec18
      and "5 to 600 requests a minute" in sec18 and _server.PROXY_LIMIT_LIMITS == {"per_minute": (5, 600)}
      and "bounded at 10000" in sec18 and _server._PROXY_LIMIT_TABLE_MAX == 10000)
check("docs/API.md and api-docs.html describe the logged-out limit route",
      all(n in api_md18 for n in ("GET /api/admin/proxy-limit", "PUT /api/admin/proxy-limit", "`proxy_limit_changed`", "`429`", "`Retry-After`"))
      and all(n in api_html18 for n in ("/api/admin/proxy-limit", "proxy_limit_changed", "<code>429</code>", "Retry-After")))
about18 = (ROOT / "static" / "about.html").read_text(encoding="utf-8")
check("about.html no longer lists scopes the code does not check", "<code>chat</code> &mdash; Send and receive chat messages" not in about18)


# --- 1.18.0 notes: one coherent section, not five lanes pasted together -------------------
b18 = [b.strip() for b in re.findall(r"^- (.*)$", sec18, re.M)]
lead18 = [re.match(r"\*\*([^*]+)\*\*", b).group(1) if re.match(r"\*\*([^*]+)\*\*", b) else "" for b in b18]
check("1.18.0: no bullet is repeated (same first 80 characters)", len({b[:80] for b in b18}) == len(b18))
for lead in ("Database.", "Static files.", "Rollback.", "Not tested."):
    check(f"1.18.0: exactly one '{lead}' bullet", lead18.count(lead) == 1, str(lead18.count(lead)))
check("1.18.0: no left-over per-lane Database, Static files, Rollback or Not tested bullet",
      not [x for x in lead18 if re.match(r"(Database|Static files|Rollback|Rolling back|Not tested)\b", x)
           and x not in ("Database.", "Static files.", "Rollback.", "Not tested.")], str(lead18))
check("1.18.0: the section has no blank line inside its list", "\n\n- " not in sec18.strip("\n"))
check("1.18.0: no contradiction about static files (one says only admin.html changed, one that nothing did)",
      "is the only static file that changed" not in sec18 and "No static file changed" not in sec18)
check("1.18.0: the logged-out limit answer is described with its Cache-Control header, not as having none",
      "carries no cache header" not in sec18 and "`Cache-Control: no-store`" in sec18)
import secevents as _secevents  # noqa: E402
check("1.18.0: the key-refused-by-address event is counted per key, with the cap per address",
      "per source and minute, because" not in sec18 and "per key" in sec18
      and f"at most {_secevents.KEY_ROWS_PER_ADDRESS} distinct keys" in sec18)
check("1.18.0: scopes are kept as written and an empty list is refused; only administrators name service scopes",
      "exactly as written" in sec18 and "empty list" in low18 and "only administrators" in low18 and "zone id" in low18)
check("1.18.0: two keys sharing a prefix both work (every candidate, at most 4)", "two live keys can share one" in low18 and "at most 4" in low18)
check("1.18.0: an automatic ban on an address that became exempt is dropped and never enforced",
      "never enforced at request time" in low18 and "exempt now" in low18)
check("1.18.0: an offence is counted only when a ban row was written", "only when a ban row was written" in low18)
check("1.18.0: deleting an account and the 2 second wait are stated", "deleting a user account" in low18 and "2 seconds" in low18)

# --- 1.18.0 pictures --------------------------------------------------------------------
for pic in ("share-expiry", "api-keys", "admin-signin-limits"):
    check(f"README shows docs/screenshots/{pic}.png and the file exists",
          f"docs/screenshots/{pic}.png" in text and (shots / f"{pic}.png").is_file())
check("make_screenshots takes the 1.18.0 pictures", all(f'@shot("{n}")' in mk for n in ("share-expiry", "api-keys", "admin-signin-limits")))

# --- 1.19.0 notes: notification levels --------------------------------------------------
m19 = re.search(r"### Upgrade notes for 1\.19\.0\n(.*?)(?=\n## |\n### )", text, re.S)
check("README has an 'Upgrade notes for 1.19.0' section after the 1.18.0 one",
      m19 is not None and text.index("### Upgrade notes for 1.19.0") > text.index("### Upgrade notes for 1.18.0"))
low19 = (m19.group(1) if m19 else "").lower()
for name, needles in (("the table and the routes", ("channel_notify_prefs", "/api/chat/channels/{id}/notify")),
                      ("the levels and the mute lengths", ("mentions only", "nothing", "1, 8 or 24 hours")),
                      ("stream chats and the level menu", ("api-only", "follows the stream")),
                      ("a mention still notifies while muted but not at level nothing", ("still notifies", "unless the level is nothing")),
                      ("the signal holds the channel id only and never reaches a non-reader", ("channel_activity", "nothing else", "same read check")),
                      ("the memory cache and the verdict memory", ("60 seconds", "forgotten whenever access is lost")),
                      ("the sound is local, with quiet hours and one tab", ("webaudio", "localstorage", "only one plays")),
                      ("the star migration", ("portal_notif_channels", "level all")),
                      ("the alert bug", ("wrong channel", "own tag")),
                      ("the static versions", ("chat-notify.js", "version 46")),
                      ("rollback", ("1.18.0", "ignores the table")),
                      ("what is not tested", ("not tested", "no browser", "phone", "push service", "cloudflare"))):
    check(f"1.19.0 states: {name}", all(n in low19 for n in needles), str(needles))

# --- 1.19.0 notes: @here and @everyone ---------------------------------------------------
for name, needles in (("the switch, the frame and who sets it", ("allow_mass_mentions", "set_mass_mentions", "stream mod", "mass_mentions_changed")),
                      ("who may use it", ("chat_mod_level", "global staff")),
                      ("the limit and its notice", ("60 seconds", "mass_mention_limited", "uses no slot")),
                      ("the recipients", ("@everyone** notifies every member who may read", "appear offline", "mentions only still gets it")),
                      ("the cap and the single transaction", ("500 members", "one transaction", "one row per member")),
                      ("anonymous senders", ("anonymous sender", "dropped")),
                      ("automod weight", ("mention_spam", "counts as 5", "staff are not exempt", "`max_mentions`", "cannot be chosen as a username or a nickname")),
                      ("code spans and no groups", ("code span", "no named groups")),
                      ("the column and the rollback", ("chat_channels.allow_mass_mentions", "1.18.0 ignores `allow_mass_mentions`")),
                      ("what is not proven", ("check_massmention", "real push service", "thousands of members"))):
    check(f"1.19.0 states: @here/@everyone {name}", all(n in low19 for n in needles), str(needles))
_defaults = (ROOT / "server.py").read_text()
check("1.19.0: the cap and the cooldown stated are the ones in the code",
      "MASS_MENTION_CAP = 500" in _defaults and "MASS_MENTION_COOLDOWN = 60.0" in _defaults and "MASS_MENTION_WEIGHT = 5" in _defaults)

# --- 1.19.0 notes: web push foundation --------------------------------------------------
for name, needles in (("what exists", ("web push foundation", "user settings > phone notifications", "webpush.py", "push_subscriptions", "no new dependency")),
                      ("the device routes and who may use them", ("/api/push/subscriptions", "/api/push/unsubscribe", "/api/push/config", "api keys (even with the all-scope)", "10 devices")),
                      ("the session lifecycle", ("session that registered it", "log out", "password change", "deleting an account", "sign out other sessions", "only expires")),
                      ("the allow-list and the outbound rules", ("fcm.googleapis.com", "*.push.apple.com", "*.notify.windows.com", "port 443", "no redirects", "4096 bytes", "never logged")),
                      ("the key storage and the flag", ("encrypted in the settings table", "push_enabled", "push_vapid_subject")),
                      ("the sender", ("send_push", "30 pushes per user per minute", "429", "retry-after", "build_payload")),
                      ("the worker, scope and policy", ("no fetch handler", "service-worker-allowed: /push-sw/", "worker-src 'none'", "/manifest.webmanifest")),
                      ("the migration and the rollback", ("create table if not exists", "1.18.0 starts on the migrated database")),
                      ("the static files", ("`push.js` is new", "`portal.js` is now version 46", "`admin.js` is now version 39")),
                      ("what is not proven", ("not tested", "no browser", "real push service", "cloudflare", "rfc 8291 appendix vector"))):
    check(f"1.19.0 states: web push {name}", all(n in low19 for n in needles), str(needles))
check("docs/API.md and api-docs.html describe the push routes",
      all(x in (ROOT / "docs" / "API.md").read_text() for x in ("/api/push/subscriptions", "/api/admin/push/test", "/sw.js"))
      and all(x in (ROOT / "static" / "api-docs.html").read_text() for x in ("/api/push/subscriptions", "/api/admin/push", "/sw.js")))
check("the limits stated for web push are the ones in the code",
      "MAX_DEVICES_PER_USER = 10" in (ROOT / "webpush.py").read_text() and "USER_RATE_LIMIT = 30" in (ROOT / "webpush.py").read_text()
      and "SEND_CONCURRENCY = 8" in (ROOT / "webpush.py").read_text() and "PRUNE_AFTER_FAILURES = 8" in (ROOT / "webpush.py").read_text()
      and "_PUSH_SUBSCRIBE_LIMIT = 10 " in _defaults)

# --- 1.19.0 notes: web push delivery ------------------------------------------------------
for name, needles in (("when a push is sent", ("when a push is sent", "no open chat socket", "@here never pushes", "followers only", "may watch the stream at the moment of the push")),
                      ("no text, no names", ("no message text, no sender or author name and no stream title", "anonymous sender", "new direct message", "you were mentioned in #channel", "<streamer> is live")),
                      ("the tap url and the collapse", ("/chat?dm=<conversation>", "/chat?channel_id=<id>&message_id=<id>", "/watch/<stream>", "`topic` header", "opaque keyed hash")),
                      ("the per-kind switches", ("push_prefs", "/api/push/prefs", "streams you follow going live")),
                      ("the settings screens", ("send test push to my devices", "install hint", "ios 16.4", "never as markup", "embedded browser")),
                      ("sign-out and backups", ("post /logout", "never in the url", "encryption_salt", "same public key")),
                      ("what is not proven", ("push delivery", "not proven at all", "installed ios or android app", "delivery latency"))):
    check(f"1.19.0 states: web push delivery {name}", all(n in low19 for n in needles), str(needles))
check("the README names the same tag, topic and kinds as the code",
      '"golive"' in _defaults and 'PUSH_KINDS = ("dm", "mention", "golive")' in (ROOT / "database.py").read_text()
      and "def _push_topic" in _defaults)
check("docs/API.md and api-docs.html describe the prefs route and POST /logout",
      all(x in (ROOT / "docs" / "API.md").read_text() for x in ("/api/push/prefs", "POST /logout"))
      and all(x in (ROOT / "static" / "api-docs.html").read_text() for x in ("/api/push/prefs", "/logout")))

# --- 1.19.0: one coherent section, the administrator statement, What You Get ----------------
sec19 = m19.group(1) if m19 else ""
for lead in ("**Database.**", "**Static files.**", "**Rollback.**", "**Not tested.**"):
    check(f"1.19.0 has exactly one bullet '{lead}'", len(re.findall(r"^- " + re.escape(lead), sec19, re.M)) == 1)
check("1.19.0 keeps no leftovers of the lane and fix-pass assembly",
      all(x not in low19 for x in ("fix pass", "not tested (web push)", "unchanged (version 46)")))
for name, needles in (("push services are contacted only for members who enabled it", ("google, mozilla, apple or microsoft", "only for members who", "enabled notifications")),
                      ("what those servers can see", ("that a notification was sent to a device and when", "its size", "encrypted", "no message text")),
                      ("how to switch it off", ("admin > settings", "push notifications enabled", "push_enabled")),
                      ("iOS needs the home screen", ("ios", "home screen", "16.4")),
                      ("the portal's own address is visible to the push service", ("vapid", "push_vapid_subject"))):
    check(f"1.19.0 tells administrators: {name}", all(n in low19 for n in needles), str(needles))
get = text.split("## What You Get", 1)[1].split("\n## ", 1)[0]
check("What You Get has a 'Phone Notifications' part", "### Phone Notifications" in get)
check("the chat part of What You Get describes levels, mute, badges and mass mentions",
      all(x in get.split("### Direct Messages")[0] for x in ("bell", "mute", "@everyone", "@here", "badge")))
check("the old 'enable desktop alerts' star sentence is gone from the chat part",
      "Enable desktop alerts to get browser notifications" not in text)
# Scripts whose version moved on in 1.22.0: an older release's notes state the version of their day.
MOVED_ON_1_22 = {"portal.js": 51, "admin.js": 40, "user-connections.js": 59, "portal.css": 56, "dashboard.js": 60}
# ... and in 1.23.0 (saved messages lane): an older release's notes keep the version of their day
MOVED_ON_1_23 = {"portal.js": 52, "push.js": 5}
# ... and in 1.24.1 (the share dialog's note on a trusted web connection and the API key buttons; the question when a live stream's key is
# replaced; the Live streams script that sends confirm)
MOVED_ON_1_24 = {"user-connections.js": 62, "streams.js": 54, "live-ops-admin.js": 4, "push.js": 6, "admin.js": 41}
# ... and in 1.24.2 (the time left on a granted service's card, the service form's Desktop preset port and the SFTP form's remove-password box; the chat, watch and streams pages; the Live streams figures that keep moving while a question is open and the xterm version of the Recordings script): the versions the pages load now
MOVED_ON_1_24_2 = {"admin.js": 42, "user-connections.js": 63, "push.js": 7, "voice.js": 16, "chat-notify.js": 2, "chat-retention.js": 4,
                   "live-ops-admin.js": 6, "recordings-admin.js": 5, "dashboard.js": 61}
# ... and in 1.25.0 (the Web Browser card on the dashboard, shown only when the status answer says allowed): the version the page loads now
MOVED_ON_1_25_0 = {"dashboard.js": 62}
# ... and in 1.27.0 (the update notice script is loaded by portal.js): the version the pages load now
MOVED_ON_1_27_0 = {"portal.js": 53}
# ... and after 1.29.0 (the web terminal on a phone in "desktop site" mode)
MOVED_ON_AFTER_1_29_0 = {"terminal.js": 8}
_pages = {p.name: p.read_text(encoding="utf-8") for p in (ROOT / "static").glob("*.html")}
for js, ver in (("portal.js", 46), ("push.js", 4), ("admin.js", 39), ("chat-notify.js", 1)):
    loaded = {m for t_ in _pages.values() for m in re.findall(rf"/static/js/{re.escape(js)}\?v=(\d+)", t_)}
    check(f"1.19.0 states {js} as version {ver} and the pages load exactly that",
          loaded in ({str(ver)}, {str(MOVED_ON_1_22.get(js))}, {str(MOVED_ON_1_23.get(js))}, {str(MOVED_ON_1_24.get(js))}, {str(MOVED_ON_1_24_2.get(js))}, {str(MOVED_ON_1_27_0.get(js))})
          and re.search(rf"`{re.escape(js)}`[^.]*?version {ver}", sec19) is not None, str(loaded))
check("the README names the three pictures and they exist",
      all(f"docs/screenshots/{n}.png" in text and (ROOT / "docs" / "screenshots" / f"{n}.png").is_file()
          for n in ("chat-notify-menu", "phone-notifications", "admin-push")))
_mk = (ROOT / "tools" / "make_screenshots.py").read_text()
check("make_screenshots takes the 1.19.0 pictures", all(f'@shot("{n}")' in _mk for n in ("chat-notify-menu", "phone-notifications", "admin-push")))
check("api-docs.html and docs/API.md both describe the rebind call",
      "rebind" in (ROOT / "docs" / "API.md").read_text() and "rebind" in _pages["api-docs.html"])

# --- 1.20.0 notes: recordings -------------------------------------------------------------
m20 = re.search(r"### Upgrade notes for 1\.20\.0\n(.*?)(?=\n## |\n### )", text, re.S)
check("README has an 'Upgrade notes for 1.20.0' section directly before the 1.19.0 one",
      m20 is not None and text.index("### Upgrade notes for 1.20.0") < text.index("### Upgrade notes for 1.19.0")
      and text.index("### Upgrade notes for 1.20.0") > text.index("### Upgrade notes for 1.18.0"))
low20 = (m20.group(1) if m20 else "").lower()
for name, needles in (("recording is off unless the flag is exactly true, 1, '1' or 'true'", ("off", '"recording"', "exactly", '"yes"')),
                      ("output only, never keystrokes, and what the remote echoes is recorded", ("output only", "keystrokes are never recorded", "echo")),
                      ("0600 files, the cap and retention", ("0600", "50 mb", "retention_recordings_days")),
                      ("a shared connection records the person at the keyboard", ("shared", "at the keyboard")),
                      ("the banner comes from the server before any output", ("this session is recorded", "connected", "before any output")),
                      ("only administrators, 404 for everyone else, 403 for API keys", ("administrators", "404", "every api key gets 403")),
                      ("the routes and the audit actions", ("/api/recordings", "/cast", "recording_play", "recording_download", "recording_delete")),
                      ("the refused rows", ("symlink", "outside the folder", "refused")),
                      ("why asciinema-player is not used", ("asciinema-player", "webassembly", "wasm-unsafe-eval")),
                      ("the table rebuild and what deleting a connection does", ("rebuilt", "service_id", "deleting a connection")),
                      ("the static versions", ("terminal.js", "version 7", "recordings-admin.js", "version 4", "user-connections.js", "version 56")),
                      ("rollback", ("1.19.0", "migrated database")),
                      ("what is not tested", ("not tested", "no browser", "no microphone", "cloudflare", "real ssh server"))):
    check(f"1.20.0 states: {name}", all(n in low20 for n in needles), str(needles))
_pages20 = {p.name: p.read_text(encoding="utf-8") for p in (ROOT / "static").glob("*.html")}
# user-connections.js moved on to 59 in 1.22.0 and 62 in 1.24.1: the 1.20.0 notes keep the version of their release
for js, ver, now in (("terminal.js", 7, 7), ("recordings-admin.js", 4, 5), ("user-connections.js", 56, 62)):
    loaded = {m for t_ in _pages20.values() for m in re.findall(rf"/static/js/{re.escape(js)}\?v=(\d+)", t_)}
    check(f"1.20.0 states {js} as version {ver} and the pages load exactly that",
          loaded in ({str(ver)}, {str(MOVED_ON_1_22.get(js))}, {str(MOVED_ON_1_23.get(js))}, {str(MOVED_ON_1_24.get(js))}, {str(MOVED_ON_1_24_2.get(js))},
                     {str(MOVED_ON_AFTER_1_29_0.get(js))}), str(loaded))
check("api-docs.html and docs/API.md both describe the recordings routes",
      all("/api/recordings" in t_ and "recording_play" in t_ for t_ in ((ROOT / "docs" / "API.md").read_text(), _pages20["api-docs.html"])))
# --- 1.20.0 notes: voice moderation and the room cap -----------------------------------
m20 = re.search(r"### Upgrade notes for 1\.20\.0\n(.*?)(?=\n## |\n### )", text, re.S)
check("README has an 'Upgrade notes for 1.20.0' section directly before the 1.19.0 one",
      m20 is not None and text.index("### Upgrade notes for 1.20.0") < text.index("### Upgrade notes for 1.19.0"))
low20 = (m20.group(1) if m20 else "").lower()
for name, needles in (("who is refused at join", ("timed out or muted", "locked room", "60 seconds", "resume")),
                      ("the cap, its range and who sets it", ("voice_room_cap", "2 to 25", "default 8", "superadmin", "does not remove anyone")),
                      ("the behaviour change", ("behaviour change", "ninth")),
                      ("the frames and the rule", ("voice_kick", "voice_server_mute", "voice_lock_room", "chat_mod_level", "equal or higher")),
                      ("server mute is advisory and a kick is enforced against normal clients", ("advisory", "modified client")),
                      ("the lock and the block are in memory", ("in memory", "restart")),
                      ("signalling is re-checked", ("dropped unless the sender is currently in that room",)),
                      ("a penalty ends the call", ("timeout or mute", "removes the member from that channel's voice room")),
                      ("the static version", ("voice.js", "version 15")),
                      ("rollback", ("1.19.0", "ignores the setting")),
                      ("what is not tested", ("not tested", "no browser", "microphone", "cloudflare"))):
    check(f"1.20.0 states: {name}", all(n in low20 for n in needles), str(needles))
check("1.20.0: the cap range and the default stated are the ones in the code",
      all(re.search(p_, (ROOT / "server.py").read_text()) for p_ in (
          r"VOICE_CAP_DEFAULT, VOICE_CAP_MIN, VOICE_CAP_MAX = 8, 2, 25", r"VOICE_KICK_BLOCK = 60\.0")))
_vj = {m for p_ in ("chat.html", "watch.html") for m in re.findall(r"/static/js/voice\.js\?v=(\d+)", (ROOT / "static" / p_).read_text())}
check("1.20.0 states voice.js as version 15 and chat.html and watch.html load exactly that", _vj in ({"15"}, {str(MOVED_ON_1_24_2["voice.js"])}), str(_vj))

# --- 1.20.0 notes: voice connection quality ---------------------------------------------
_vq_js = (ROOT / "static" / "js" / "voice.js").read_text()
for name, needles in (("what is shown", ("voice connection quality", "1 to 4 small bars", "every 4 seconds", "in place", "direct", "relayed")),
                      ("how it is scored", ("packetsreceived", "currentroundtriptime", "last interval", "never the lifetime totals", "worst one", "scoreQuality".lower())),
                      ("the thresholds", ("2 percent loss, 150 ms round trip and 30 ms jitter", "5 percent, 300 ms and 60 ms", "10 percent, 500 ms and 120 ms")),
                      ("the firefox fallback and privacy", ("nominated pair", "unknown", "no address, candidate ip or port")),
                      ("the hint", ("not advanced for 6 seconds", "self-muted nor server muted", "never closes, restarts or renegotiates")),
                      ("the lifecycle", ("pauses while the page is hidden", "stops when you leave")),
                      ("no server change and no breaking change", ("nothing new is sent to the server", "docs/api.md", "no frame, route, setting or database column changed")),
                      ("what is not tested", ("connection quality: there is no browser", "real `getstats` shapes"))):
    check(f"1.20.0 quality states: {name}", all(n in low20 for n in needles), str(needles))
check("1.20.0 quality: the thresholds stated are the ones in the code",
      all(s_ in _vq_js for s_ in ("QUALITY_POLL_MS = 4000", "QUALITY_NOAUDIO_MS = 6000", "QUALITY_LOSS_PCT = [2, 5, 10]",
                                  "QUALITY_RTT_MS = [150, 300, 500]", "QUALITY_JITTER_MS = [30, 60, 120]")))
# --- 1.20.0 notes: per-channel retention and prune ---------------------------------------
m20r = re.search(r"### Upgrade notes for 1\.20\.0\n(.*?)(?=\n## |\n### )", text, re.S)
check("README has an 'Upgrade notes for 1.20.0' section before the 1.19.0 one",
      m20r is not None and text.index("### Upgrade notes for 1.20.0") < text.index("### Upgrade notes for 1.19.0"))
low20r = (m20r.group(1) if m20r else "").lower()
for name, needles in (
        ("administrators only set it, moderators cannot", ("administrators only", "moderator", "cannot change")),
        ("the cap setting and its range", ("retention_chat_max_days", "3650", "1 to 3650")),
        ("empty means follow the global setting and nothing changes until set", ("follow the global setting", "nothing changes until an administrator")),
        ("a channel with a value is no longer touched by the global retention", ("no longer touched",)),
        ("file retention keeps the message and never exceeds it", ("file retention", "(file removed)", "can never be longer than the message retention")),
        ("pinned messages are kept", ("pinned messages are kept",)),
        ("shortening needs confirm and is audited", ("confirm", "would remove", "channel_retention_change")),
        ("the next-cleanup notice and its limits", ("next cleanup about", "not known until the cleanup task has started")),
        ("prune: who may, dry run, expected count, margin", ("chat_mod_level", "dry run", "expected", "max(2, 2 percent)")),
        ("prune: background batches, frame, one audit entry, one at a time", ("batches of 200", "messages_pruned", "chat_prune", "one prune per channel")),
        ("prune: unreadable and no-level callers get the 404 of a missing channel", ("404",)),
        ("prune: rank rules of a single delete, own posts, user filter counts 0", ("rank", "lower role", "counts and removes 0")),
        ("prune: a user filter never matches an anonymous post, for anybody", ("never matches an anonymous message, for anybody", "one at a time")),
        ("prune dialog: the fixed anonymous-post sentence", ("fixed sentence", "leaves every anonymous post in place whenever the rank rules exclude any author")),
        ("anonymous posts are not revealed", ("anonymous", "never matches an anonymous message", "neither the frames nor the audit entry")),
        ("DMs and stream chats are not covered", ("direct messages", "stream's own chat")),
        ("the rollback consequence", ("rolling back", "retention_chat_days")),
        ("a Not tested paragraph", ("**not tested.**", "no browser", "not proven"))):
    check(f"1.20.0 states: retention {name}", all(n in low20r for n in needles), str(needles))
_pages20 = {p_.name: p_.read_text(encoding="utf-8") for p_ in (ROOT / "static").glob("*.html")}
_loaded20 = {m_ for t_ in _pages20.values() for m_ in re.findall(r"/static/js/chat-retention\.js\?v=(\d+)", t_)}
check("1.20.0 states chat-retention.js as version 3 and the pages load exactly that",
      _loaded20 in ({"3"}, {str(MOVED_ON_1_24_2["chat-retention.js"])}) and re.search(r"`chat-retention\.js` version 3", m20r.group(1) if m20r else "") is not None, str(_loaded20))
_srv20 = (ROOT / "server.py").read_text(encoding="utf-8")
check("the margin and the batch size stated are the ones in the code",
      "return max(2, int(shown) // 50)" in _srv20 and "PRUNE_BATCH = 200" in _srv20)
check("the new audit actions are in the admin filter and the API reference",
      all(a in _pages20["admin.html"] and a in _pages20["api-docs.html"] for a in ("channel_retention_change", "chat_prune")))
check("docs/API.md and api-docs.html both describe the retention route, the prune route and the frame",
      all(x in (ROOT / "docs" / "API.md").read_text() and x in _pages20["api-docs.html"]
          for x in ("/retention", "/prune", "messages_pruned")))
check("the 1.20.0 retention notes carry no emoji", not re.search("[\U0001F000-\U0001FFFF\u2600-\u27BF]", m20r.group(1) if m20r else ""))

# --- 1.20.0 notes: one coherent section --------------------------------------------------
_sec = m20.group(1) if m20 else ""
_lead = re.findall(r"^- \*\*(.*?)\*\*", _sec, re.M)
for _name in ("Breaking changes.", "Database.", "Static files.", "Rollback.", "Not tested."):
    check(f"1.20.0: exactly one '{_name}' bullet", _lead.count(_name) == 1, str(_lead.count(_name)))
check("1.20.0: no stray Breaking, Not tested, Rollback or upgrading bullet of one feature",
      not [x for x in _lead if re.match(r"(?i)breaking|not tested|rollback|upgrading and going back|no server change|static files|database", x)
           and x not in ("Breaking changes.", "Database.", "Static files.", "Rollback.", "Not tested.")], str(_lead))
check("1.20.0: the four feature groups are headed", all(h in _sec for h in (
    "**SSH session recording**", "**Voice moderation and an enforced room cap**", "**Voice connection quality (client only)**",
    "**Per-channel retention and the prune tool**")))
check("1.20.0: the section has no 'see below' pointing upward and no 'unchanged' claim for the API reference",
      "see below" not in low20 and "are unchanged" not in low20 and "only other script that changed" not in low20)
_static = next((b for b in re.findall(r"^- (\*\*Static files\.\*\*.*)$", _sec, re.M)), "")
_stated = dict(re.findall(r"`([\w.-]+\.js)` version (\d+)", _static))
_loaded_all = {}
for _js in ("terminal.js", "recordings-admin.js", "user-connections.js", "voice.js", "chat-retention.js", "streams.js"):
    _loaded_all[_js] = {m_ for t_ in _pages20.values() for m_ in re.findall(rf"/static/js/{re.escape(_js)}\?v=(\d+)", t_)}
_moved20 = {"terminal.js": ("7", "8"), "user-connections.js": ("56", "63"), "streams.js": ("49", "54"), "voice.js": ("15", "16"), "chat-retention.js": ("3", "4"), "recordings-admin.js": ("4", "5")}  # stated in 1.20.0, loaded since 1.24.1 (user-connections.js, streams.js), 1.23.0 and 1.24.0 and 1.24.2 (user-connections.js, voice.js, chat-retention.js, recordings-admin.js); terminal.js after 1.29.0
check("1.20.0: the one Static files bullet states each changed script at the version the pages load (user-connections.js moved on in 1.24.1, streams.js in 1.23.0, 1.24.0 and 1.24.1)",
      all(_loaded_all[j] == {_moved20.get(j, (_stated.get(j),) * 2)[1]} and _stated.get(j) == _moved20.get(j, (_stated.get(j),) * 2)[0] for j in _loaded_all)
      and set(_stated) == set(_loaded_all), f"{_stated} vs {_loaded_all}")
for name, needles in (
        ("recordings can contain secrets shown on screen", ("recordings can contain secrets", "shown on screen")),
        ("who switches recording on and who plays", ("only administrators can switch recording on or off", "only administrators can list, play, download or delete")),
        ("what the banner tells the member", ("the banner tells the member only", "this session is recorded", "does not say")),
        ("a moderator's range prune removes anonymous posts, an administrator's leaves them",
         ("a moderator's range prune removes anonymous posts whoever wrote them", "an administrator's range prune leaves them")),
        ("a kick cannot cut a modified client's existing direct links", ("cannot cut an existing peer-to-peer link of a modified client",))):
    check(f"1.20.0 states plainly: {name}", all(n in low20 for n in needles), str(needles))
check("1.20.0: What You Get and the guides page mention the new features",
      all(x in text for x in ("### Remote Access", "session recording", "Recordings tab")) and "Session recording" in _pages20["guides.html"])

# --- 1.20.0 pictures ------------------------------------------------------------------------
_pics20 = ("admin-recordings", "chat-prune", "chat-retention", "voice-moderation")
check("make_screenshots takes the 1.20.0 pictures", all(f'@shot("{n}")' in _mk for n in _pics20))
check("the README Screenshots section shows each 1.20.0 picture and the file exists",
      all(f"docs/screenshots/{n}.png" in text and (ROOT / "docs" / "screenshots" / f"{n}.png").is_file() for n in _pics20))
try:
    import importlib.util
    sys.path.insert(0, str(ROOT / "tools"))
    _spec = importlib.util.spec_from_file_location("make_screenshots_for_test", ROOT / "tools" / "make_screenshots.py")
    _ms = importlib.util.module_from_spec(_spec)
    _spec.loader.exec_module(_ms)
    import getpass
    import socket
    _casts = " ".join(_ms.cast_text(ev, 0.0) + n + u for u, n, k, a_, ev in _ms.demo_casts())
    _real = [v for v in (socket.gethostname(), getpass.getuser(), str(Path.home()), str(ROOT)) if v and len(v) >= 4]
    check("the demo recordings hold nothing of this machine (host, user, home, source tree)",
          not [v for v in _real if v.lower() in _casts.lower()])
    _addrs = set(re.findall(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", _casts))
    check("the only addresses in the demo recordings are documentation addresses (192.0.2.0/24)",
          bool(_addrs) and all(a_.startswith("192.0.2.") for a_ in _addrs), str(_addrs))
    check("the demo recordings are written with mode 0600 into the stage's own folder and are guarded",
          "0o600" in (ROOT / "tools" / "make_screenshots.py").read_text() and "assert_clean" in (ROOT / "tools" / "make_screenshots.py").read_text())
except Exception as e_:  # the screenshot script needs aiohttp, which the project venv has
    check("the make_screenshots module loads for the picture checks", False, repr(e_))

# --- 1.21.0 notes: VOD disk guard and boot sweep ----------------------------------------
import vod_staging as _vs21  # noqa: E402
m21 = re.search(r"### Upgrade notes for 1\.21\.0\n(.*?)(?=\n### Upgrade notes for 1\.20\.0)", text, re.S)
check("README has an 'Upgrade notes for 1.21.0' section directly before the 1.20.0 one", m21 is not None)
_sec21 = m21.group(1) if m21 else ""
low21 = _sec21.lower()
for name, needles in {
        "the three settings and their defaults": ("`vod_min_free_gb` (default `1`)", "`vod_max_backlog_gb` (default `2`)",
                                                  "`vod_orphan_max_age_days` (default `14`)", "`0` switches a check off"),
        "the stop method and its limits": ("writes `q`", "exit with code 0", "ffprobe", "rtsps input", "sigint, then terminate, then kill",
                                           "never interrupted, only the recording"),
        "where the guard is seen": ("`recording_guard`", "activity log", "`vod.recording_stopped`", "once per recording and reason"),
        "the sweep rules": ("one folder at a time", "4 gib per pass", "pinned sftp", "skips a folder that a recording is using",
                            "cannot be niced", "pacing"),
        "the numbering rule": ("one above the highest `chunk_nnn`", "`.part` files", "gaps are never filled", "same name",
                               "never lost or replaced" if False else "never losing or replacing", "remote size is read and compared"),
        "the removal rules": ("logged with folder name, size and reason", "removed only when it is older than `vod_orphan_max_age_days`",
                              "`vod_discarded`", "never removed, only uploaded",
                              "a database error removes nothing"),
        "stage mode": ("`portal_stage_mode`", "only reports"),
        "behaviour changes and rollback": ("`_recovered` names are gone", "1.20.0 ignores the new settings", "no migration"),
        "what is not tested": ("**not tested.**", "no browser", "real remote storage", "cloudflare"),
}.items():
    check(f"1.21.0 states: {name}", all(n in low21 for n in needles), str([n for n in needles if n not in low21]))
check("1.21.0: the defaults stated are the ones in the code",
      (_vs21.DEFAULT_MIN_FREE_GB, _vs21.DEFAULT_MAX_BACKLOG_GB, _vs21.DEFAULT_ORPHAN_MAX_AGE_DAYS) == (1.0, 2.0, 14))
check("1.21.0: the vods.js version stated is the one index.html loads",
      "`vods.js` is now v8" in _sec21 and "/static/js/vods.js?v=8" in (ROOT / "static" / "index.html").read_text())
check("1.21.0: the new alert event is in the README event list, the API reference and the API page",
      "`vod.recording_stopped`" in text.split("### Upgrade notes for 1.21.0")[0]
      and "vod.recording_stopped" in (ROOT / "docs" / "API.md").read_text()
      and "vod.recording_stopped" in (ROOT / "static" / "api-docs.html").read_text())
check("1.21.0 states: the live uploader never replaces a remote chunk",
      all(n in low21 for n in ("the live uploader never replaces a remote chunk", "plain rename", "next free number")))
_srv21 = (ROOT / "server.py").read_text()
check("1.21.0: the live uploader's final rename no longer replaces or deletes the remote file",
      "posix_rename" not in _srv21 and "sftp.remove(final_path)" not in _srv21)
# --- 1.21.0: VOD playback in the browser ---------------------------------------------------------
import vod_play as _vp21  # noqa: E402
for name, needles in {
        "playback who and what": ("**vod playback in the browser**", "owner only", "another member, and an administrator", "same 404",
                                  "no sharing", "h.264 video", "415", "download only", "409", "-movflags +faststart"),
        "playback jobs": ("202", "one job per chunk", "two jobs at a time", "three queued or running", "`nice` and `ionice`",
                          "leaves nothing in the cache"),
        "playback cache": ("`data/vod_play_cache`", "`vod_play_cache_mb`", "**default 512**", "`0` switches playback off", "0700",
                           "`vod_min_free_gb`", "least recently used", "remote size and modification time", "reconciled",
                           "excluded from update snapshots"),
        "playback behaviour and rollback": ("no breaking changes", "no migration", "1.20.0 has no play routes"),
        "playback rollback empties the cache": ("copies it into every snapshot", "rollback therefore empties the cache folder",
                                                "set `vod_play_cache_mb` to `0` first"),
        "playback not tested": ("real remote storage", "cloudflare"),
}.items():
    check(f"1.21.0 states: {name}", all(n in low21 for n in needles), str([n for n in needles if n not in low21]))
check("1.21.0: the playback default stated is the one in the code and in the settings",
      _vp21.DEFAULT_CACHE_MB == 512 and _vp21.cache_cap_bytes(None) == 512 * 1024 * 1024)
check("1.21.0: the new files and versions stated are the ones the pages load",
      "`vod-player.js` is now v3" in _sec21 and "/static/js/vod-player.js?v=3" in (ROOT / "static" / "vod-player.html").read_text())
check("1.21.0: the playback routes and setting are in the API reference and the API page",
      all(x in (ROOT / "docs" / "API.md").read_text() and x in (ROOT / "static" / "api-docs.html").read_text()
          for x in ("/api/vods/play/{path}.mp4", "/api/vods/play-status/{path}.mp4", "vod_play_cache_mb")))
check("the player page has no inline handlers and the new JS adds none",
      "onclick" not in (ROOT / "static" / "vod-player.html").read_text().split("<nav")[0]
      and "onclick" not in (ROOT / "static" / "vod-player.html").read_text().split("</nav>")[1]
      and "onclick=" not in (ROOT / "static" / "js" / "vod-player.js").read_text()
      and "vod-play-btn" in (ROOT / "static" / "js" / "vods.js").read_text())
# --- 1.21.0: whole-session VOD playback ----------------------------------------------------------
for name, needles in {
        "session what and routes": ("**vod whole-session playback**", "`get /api/vods/session/{folder}/index.m3u8`",
                                    "`get /api/vods/session/{folder}/chunk_nnn.ts`", "`ext-x-discontinuity`", "`ext-x-endlist`",
                                    "no credential in any url", "not a valid hls segment", "owner only", "404",
                                    "no ffmpeg or ffprobe is started", "ordered numerically"),
        "session durations": ("`durations.json`", "first 256 kb", "never guessed from a file size", "`202`", "500 chunks",
                              "measure each chunk with ffprobe", "at most four sessions"),
        "session proxy limit": ("at most 55 seconds", "`503` with `retry-after: 2`", "never answers 202", "fits in the cache without evicting"),
        "session cache": ("the sum of both kinds", "`vod_play_cache_mb`", "3-hour session of 36 chunks"),
        "session live": ("the newest chunk is left out", "`ext-x-playlist-type:event`", "not offered as a finished vod"),
        "session client": ("**play whole session**", "hls.js file the live page already loads", "no new host", "safari", "falls back to chunk-by-chunk",
                           "`vodpos:session:<folder>`"),
        "session behaviour": ("no breaking changes", "no migration", "no new setting"),
        "session not tested": ("no browser, phone, picture in picture, safari, real hls.js playback", "real remote storage", "cloudflare", "fake hls.js"),
}.items():
    check(f"1.21.0 states: {name}", all(n in low21 for n in needles), str([n for n in needles if n not in low21]))
check("1.21.0: the session limits stated are the ones in the code",
      _vp21.MAX_SESSION_CHUNKS == 500 and _vp21.HEAD_BYTES == 256 * 1024 and _vp21.MAX_DURATIONS == 20000
      and "VOD_SESSION_SEG_WAIT = 55.0" in _srv21 and "VOD_SESSION_PROBE_MAX = 4" in _srv21)
check("1.21.0: the session routes are in the API reference and the API page",
      all(x in (ROOT / "docs" / "API.md").read_text() and x in (ROOT / "static" / "api-docs.html").read_text()
          for x in ("/api/vods/session/{folder}/index.m3u8", "/api/vods/session/{folder}/chunk_NNN.ts")))
check("the new API page entries use data-toggle-endpoint, not an inline handler",
      len(re.findall(r'<div class="endpoint-header" data-toggle-endpoint>\s*<span class="method method-get">GET</span>\s*'
                     r'<span class="endpoint-path">/api/vods/session/', (ROOT / "static" / "api-docs.html").read_text())) == 2)
# --- 1.21.0 pictures -------------------------------------------------------------------------------
_pics21 = ("my-vods", "my-vods-notice", "vod-player", "admin-vod-settings")
check("make_screenshots takes the 1.21.0 pictures", all(f'@shot("{n}")' in _mk for n in _pics21))
check("the README Screenshots section shows each 1.21.0 picture and the file exists",
      all(f"docs/screenshots/{n}.png" in text.split("## Streaming")[0] and (ROOT / "docs" / "screenshots" / f"{n}.png").is_file() for n in _pics21))
check("the 1.21.0 picture script answers the VOD routes itself, drops the hls.js request and checks each page for this machine's data",
      "route_vods" in _mk and "cdn.jsdelivr.net" in _mk and all(f'assert_clean(s, page, "{n}")' in _mk for n in _pics21))
check("the 1.21.0 notes carry no emoji", not re.search("[\U0001F000-\U0001FFFF\u2600-\u27BF]", _sec21))
# --- 1.21.0 notes: one coherent section ----------------------------------------------------------
_lead21 = re.findall(r"^- \*\*(.*?)\*\*", _sec21, re.M)
for _name in ("Breaking changes.", "Database and settings.", "Static files.", "Rollback.", "Not tested."):
    check(f"1.21.0: exactly one '{_name}' bullet", _lead21.count(_name) == 1, str(_lead21.count(_name)))
check("1.21.0: no stray Breaking, Not tested, Rollback, Static files, Settings or Behaviour changes bullet of one feature",
      not [x for x in _lead21 if re.match(r"(?i)breaking|not tested|rollback|static files|database|settings\.|behaviour changes", x)
           and x not in ("Breaking changes.", "Database and settings.", "Static files.", "Rollback.", "Not tested.")], str(_lead21))
check("1.21.0: the feature groups are headed and the administrators' summary comes first",
      all(h in _sec21 for h in ("**For administrators, in short**", "**Recording protection and the boot sweep**",
                                "**VOD playback in the browser**", "**VOD whole-session playback**"))
      and _sec21.index("**For administrators, in short**") < _sec21.index("**Recording protection and the boot sweep**"))
check("1.21.0: the old contradiction is gone (the cache is emptied by a rollback, not left alone)",
      "left alone by rollbacks" not in low21 and "left alone by rollback" not in low21 and "rollback therefore empties the cache folder" in low21)
_um = (ROOT / "update_manager.py").read_text()
check("update_manager's docstring says a rollback empties the playback cache, not that it must not touch it",
      "a rollback must not touch it" not in _um and "a rollback empties it" in _um)
check("1.21.0: the rollback bullet names every file the cleanup removes (.mp4, .ts, index.json, durations.json, job-*)",
      all(n in _sec21 for n in ("<32 hex>.mp4", "<32 hex>.ts", "`index.json`", "`durations.json`", "`job-*`")))
check("1.21.0: the administrators' summary says plainly who plays, the limits, the numbering and the codecs",
      all(n in low21 for n in ("only the owner can play a vod; administrators cannot", "counted per streamer",
                               "remote chunk numbers can differ from local ones", "never replaces another",
                               "there is no bitrate limit", "download only")))
_static21 = next((b for b in re.findall(r"^- (\*\*Static files\.\*\*.*)$", _sec21, re.M)), "")
_pl = (ROOT / "static" / "vod-player.html").read_text()
check("1.21.0: the Static files bullet states the versions vod-player.html really loads (portal.css moved on to 56 in 1.22.0)",
      all(f"`{f}` v{v}" in _static21 or str(MOVED_ON_1_22.get(f)) == v or str(MOVED_ON_1_23.get(f)) == v or str(MOVED_ON_1_24.get(f)) == v or str(MOVED_ON_1_24_2.get(f)) == v
                                                or str(MOVED_ON_1_27_0.get(f)) == v
          for f, v in re.findall(r"/static/(?:js|css)/([\w.-]+)\?v=(\d+)", _pl))
      and "`portal.css` v55" in _static21 and "portal.css?v=56" in _pl, _static21[:200])

# --- 1.21.0: the older paragraphs and the notes describe what the code does now ----------------------
_outside21 = text.replace(_sec21, "")
_vodpar = next(par for par in _outside21.split("\n") if "Chunks wait in a local staging folder" in par)
check("the older VOD paragraph no longer describes a _recovered suffix, a fixed 1 GB limit or a fixed 14 days",
      "gets a `_recovered` suffix" not in _outside21 and "kept for 14 days" not in _outside21
      and "less than 1 GB is free" not in _outside21 and "next free `chunk_NNN` number" in _vodpar
      and "`vod_orphan_max_age_days` days (default 14" in _vodpar and "`vod_min_free_gb` (default 1 GB" in _vodpar
      and "`vod_max_backlog_gb`" in _vodpar and "a running one is stopped" in _vodpar)
_envex = (ROOT / ".env.example").read_text()
check(".env.example no longer states a fixed 14 days or 1 GB, and lists VOD_PLAY_CACHE_DIR next to VOD_TEMP_DIR",
      "deleted after 14 days" not in _envex and "less than 1 GB is free" not in _envex
      and "# VOD_TEMP_DIR=data/vod_tmp" in _envex and "# VOD_PLAY_CACHE_DIR=data/vod_play_cache" in _envex
      and 0 < _envex.index("# VOD_PLAY_CACHE_DIR=") - _envex.index("# VOD_TEMP_DIR=") < 2500
      and "vod_play_cache_mb" in _envex.split("# VOD_PLAY_CACHE_DIR=")[0].split("# VOD_TEMP_DIR=")[1])
check(".env.example names the same default folders as config.py",
      "\"data\", \"vod_play_cache\"" in (ROOT / "config.py").read_text() and "\"data\", \"vod_tmp\"" in (ROOT / "config.py").read_text())
check("1.21.0 states: scoped keys, storage links, recovered names, rename on the storage, cache 0 bookkeeping",
      all(n in low21 for n in ("`/api/sftp/vod/*`", "narrowly scoped api key or token", "`403`", "symbolic link",
                               "itself a symbolic link is refused", "still inside the root", "`realpath`", "openssh",
                               "`chunk_nnn_recovered`", "not part of the whole-session timeline",
                               "refusing a plain rename onto a file that already exists",
                               "the small bookkeeping files stay")))
check("1.21.0: a chunk_NNN_recovered name plays alone (play route) but is not in the session timeline (as stated)",
      _vp21.chunk_path_from_url("Show/2026-01-01/chunk_001_recovered.mkv.mp4") == "Show/2026-01-01/chunk_001_recovered.mkv"
      and _vp21.session_chunks([("chunk_001_recovered.mkv", 1, 1), ("chunk_000.mkv", 1, 1)]) == [(0, "chunk_000.mkv", 1, 1)])
check("1.21.0: a link that is itself the chunk is refused, a folder link inside the root passes (as stated)",
      "S_ISREG(attrs.permissions)" in _srv21[_srv21.index("async def _vod_remote_confine("):_srv21.index("async def _vod_remote_confine_dir(")]
      and "real != real_root and not real.startswith(real_root" in _srv21)
check("the API reference describes the /api/sftp/vod routes and their credential rule",
      "#### /api/sftp/vod/* (your own VOD storage)" in (ROOT / "docs" / "API.md").read_text()
      and "narrowly scoped API key or token get `403`" in (ROOT / "docs" / "API.md").read_text()
      and 'id="sftp-vod"' in (ROOT / "static" / "api-docs.html").read_text())
check("1.21.0 states: the settings form refuses decimals in the whole-number fields",
      all(n in low21 for n in ("a decimal are refused with a message next to the field", "`0.5` can no longer be saved as `0`", "the form shows the values the server kept")))
check("1.21.0: no text says that cache 0 empties the folder (the small index, lengths and marker files stay)",
      "(it empties the folder)" not in text and "set `vod_play_cache_mb` to `0` first (it removes the playable copies" in text
      and "the cache emptied" not in (ROOT / "docs" / "API.md").read_text() and "the playable copies removed; the small `index.json`" in (ROOT / "docs" / "API.md").read_text()
      and "the cache emptied" not in (ROOT / "static" / "api-docs.html").read_text())
check("1.21.0: the player notes say a fallback leaves the remembered mode alone and a 401 goes to sign-in",
      "for that visit only" in low21 and "sign-in page" in low21 and "empty, `.` or `..` segment" in low21)

# --- 1.22.0: request IDs and the upstream error page -------------------------------------------------
m22 = re.search(r"### Upgrade notes for 1\.22\.0\n(.*?)(?=\n### Upgrade notes for 1\.21\.0)", text, re.S)
_sec22 = m22.group(1) if m22 else ""
low22 = _sec22.lower()
check("1.22.0 notes sit directly before the 1.21.0 notes", bool(m22))
for name, needles in {
        "request id": ("`x-request-id`", "8 character", "`secrets`", "never read, echoed or logged", "websocket handshake gets none"),
        "log format": ("[req=abcd2345]", "outside a request is unchanged", "`request_id` field", "access line"),
        "error page": ("`_upstream_error_page`", "502, 503 and 504", "`/search/`", "never shows the upstream host", "once",
                       "json with `request_id`"),
        "behaviour, breaking, not tested": ("behaviour changes", "breaking changes", "no migration", "not tested", "cloudflare", "fakes only"),
}.items():
    check(f"1.22.0 states: {name}", all(n in low22 for n in needles), str([n for n in needles if n not in low22]))
_srv22 = (ROOT / "server.py").read_text()
_log22 = (ROOT / "logger.py").read_text()
check("1.22.0: the log prefix and ID length stated are the ones in the code",
      "[req={rid}]" in _log22 and "REQUEST_ID_LENGTH = 8" in _log22)
check("1.22.0: the script and version stated are the ones the page loads",
      "`upstream-error.js` v2" in _sec22 and "/static/js/upstream-error.js?v=2" in _srv22
      and (ROOT / "static" / "js" / "upstream-error.js").is_file())
check("1.22.0: the request ID and the upstream errors are in the API reference and the API page",
      "X-Request-ID" in (ROOT / "docs" / "API.md").read_text() and "request_id" in (ROOT / "docs" / "API.md").read_text()
      and "X-Request-ID" in (ROOT / "static" / "api-docs.html").read_text())
# --- 1.22.0: maintenance mode and announcements -----------------------------------------------------
import maintenance as _maint
import announcements as _ann
for name, needles in {
        "per target": ("`maintenance_until`", "`maintenance_message`", "only an administrator sets them", "403", "no job",
                       "exactly what they got before", "`retry-after`", "at most 300 seconds", "before the upgrade"),
        "entry points": ("`_proxy_connection_authed`", "`http_browser_page`", "`http_searxng_proxy`", "`_get_sftp_connection`",
                         "`_ws_maintenance_refusal`", "4503", "tests/test_maintenance.py", "not covered, on purpose"),
        "global flag": ("`maintenance_global`", "`put /api/admin/maintenance`", "never by `/login`, `/logout`, `/api`, `/admin`, `/health`",
                        "every 3 seconds", "`server.py maintenance-off`", "`maintenance_changed`", "`maintenance.global_set`",
                        "`maintenance.global_clear`", "no migration", "never creates a database"),
        "announcements": ("`announcements`", "`/api/admin/announcements`", "`announcement.create`", "`announce.js`", "dom nodes",
                          "`http` and `https`", "`rel=\"noopener noreferrer\"`", "`localstorage`", "show before sign-in", "default off"),
        "database, rollback, not tested": ("`alter table", "`create table if not exists announcements`", "1.21.0 starts on the migrated database",
                                           "open to members again", "fakes only", "not proven at all", "cloudflare", "no browser"),
}.items():
    check(f"1.22.0 states: maintenance {name}", all(n in low22 for n in needles), str([n for n in needles if n not in low22]))
check("1.22.0: the limits stated for maintenance and announcements are the ones in the code",
      _maint.RETRY_AFTER_CAP == 300 and _maint.MESSAGE_MAX == 200 and _ann.BODY_MAX == 1000 and _ann.MAX_ROWS == 200
      and "up to 1000 characters" in _sec22 and "at most 200 rows" in _sec22 and _server._MAINT_CACHE_TTL == 3.0)
_srv_text = (ROOT / "server.py").read_text()
check("1.22.0: the close code, the CLI actor name and the setting stated are the ones in the code",
      "code=4503" in _srv_text and "4503" in _sec22 and "ACTOR_NAME" in (ROOT / "maintenance_cli.py").read_text()
      and "(command line: server.py maintenance-off)" in _sec22
      and "(command line: server.py maintenance-off)" in (ROOT / "maintenance_cli.py").read_text()
      and _maint.GLOBAL_KEY == "maintenance_global" and "maintenance-off" in _srv_text)
check("1.22.0: the static file versions stated are the ones the pages load",
      all(x in _sec22 for x in ("`announce.js` v2", "`maintenance-admin.js` v2", "`portal.js` v51", "`admin.js` v40", "`user-connections.js` v59"))
      and "/static/js/announce.js?v=2" in (ROOT / "static" / "js" / "portal.js").read_text()
      and "/static/js/maintenance-admin.js?v=2" in (ROOT / "static" / "admin.html").read_text()
      and "/static/js/announce.js?v=2" in (ROOT / "static" / "login.html").read_text())
_api22 = (ROOT / "docs" / "API.md").read_text()
_html22 = (ROOT / "static" / "api-docs.html").read_text()
check("1.22.0: maintenance and announcements are in the API reference and the API page",
      all(x in _api22 for x in ("/api/admin/maintenance", "/api/announcements", "/api/announcements/public", "/api/admin/announcements",
                                "maintenance_active", "maintenance.global_set", "announcement.delete", "maintenance_changed"))
      and all(x in _html22 for x in ("/api/admin/maintenance", "/api/announcements", "/api/announcements/public", "/api/admin/announcements",
                                     "maintenance_active", "maintenance.global_set", "announcement.delete", "maintenance_changed")))
check("the README feature section names maintenance mode and announcements",
      "**Maintenance mode and announcements.**" in text and "[notes for 1.22.0](docs/upgrade-notes/v1.22.0.md)" in text)
# --- 1.22.0: reference IDs on block and rate-limit pages ---------------------------------------------
import blockref as _blockref
for name, needles in {
        "answers": ("`_blocked_answer`", "`_limited`", "`secrets`", "8 characters", "`abcd-efgh`", "give this reference to an administrator.",
                    "not derived from an address or an account", "the same bytes", "no `retry-after`", "`ref`"),
        "storage": ("`block_refs`", "1 hour", "10,000 requests from one blocked address are one row", "60 new ids are made a minute", "`overflow`",
                    "5000 rows", "7 days", "never returned by the lookup"),
        "lookup": ("`get /api/admin/blocks/ref/{ref}`", "20 lookups a minute", "same `404`", "before the id is looked at",
                   "`static/js/block-ref-admin.js`", "`delete /api/admin/blocked-ips/{ip}?ref=...`", "`ip_unblocked`", "`block_ref_lookup`"),
        "behaviour, breaking, database, not tested": ("behaviour changes", "breaking changes", "`create table if not exists block_refs`",
                                                      "1.21.0 starts on the migrated database", "not tested", "cloudflare", "fakes only",
                                                      "not proven at all", "scanner blocking and the sign-in ban are unchanged"),
}.items():
    check(f"1.22.0 states: reference ids {name}", all(n in low22 for n in needles), str([n for n in needles if n not in low22]))
check("1.22.0: the bounds stated for reference IDs are the ones in the code",
      (_blockref.REUSE_SECONDS, _blockref.NEW_PER_MINUTE, _blockref.MAX_ROWS, _blockref.MAX_AGE_DAYS, _blockref.LOOKUP_PER_MINUTE,
       _blockref.REF_LENGTH, _blockref.CACHE_MAX) == (3600, 60, 5000, 7, 20, 8, 5000)
      and "capped at 5000 entries" in _sec22 and "at most every 10 minutes" in _sec22 and _blockref.PRUNE_SECONDS == 600)
check("1.22.0: the script version stated for the lookup is the one the admin page loads",
      "`block-ref-admin.js` v1" in _sec22 and "/static/js/block-ref-admin.js?v=1" in (ROOT / "static" / "admin.html").read_text())
check("1.22.0: reference IDs are in the API reference and the API page",
      all(x in (ROOT / "docs" / "API.md").read_text() for x in ("/api/admin/blocks/ref/{ref}", "ABCD-EFGH", "overflow", "?ref=", "block_ref_lookup"))
      and all(x in (ROOT / "static" / "api-docs.html").read_text() for x in ("/api/admin/blocks/ref/{ref}", "ABCD-EFGH", "overflow", "?ref=", "block_ref_lookup")))
check("1.22.0: the breaking change for a connection shared with a member (no host, port or config) is in the notes and both API pages",
      all(x in text for x in ("A connection shared with you no longer shows where it points", '"host": null', "`has_stored_password`", "`portal.js` went to v49"))
      and "carries no target" in (ROOT / "docs" / "API.md").read_text()
      and "carries no target" in (ROOT / "static" / "api-docs.html").read_text())
check("the README feature section names the reference IDs",
      "**Reference IDs on block and rate-limit pages.**" in text)
# --- 1.22.0: dashboard organising -----------------------------------------------------------------
_m122 = re.search(r"### Upgrade notes for 1\.22\.0\n(.*?)(?=\n### )", text, re.S)
check("README has an 'Upgrade notes for 1.22.0' section before the 1.21.0 one",
      _m122 is not None and text.index("### Upgrade notes for 1.22.0") < text.index("### Upgrade notes for 1.21.0"))
_low122 = (_m122.group(1) if _m122 else "").lower()
for _n in ("connection_user_prefs", "connections only", "not an administrator", "put /api/connections/{id}/prefs",
           "exactly the answer of a connection that does not exist", "at most 40 characters", "at most 10 tags",
           "at most once a minute per member and connection", "`use_count`", "when a share is revoked",
           "when a share expires", "the 60 second sweeper", "`/` focuses it", "recently used", "no route, field, setting or table of 1.21.0 was removed or renamed",
           "`conn-organise.js` v4", "`dashboard.js` v60", "`user-connections.js` v59", "`portal.css` v56",
           "**not tested.**", "no browser", "fake dom"):
    check(f"1.22.0 states: {_n}", _n in _low122, _n)
check("1.22.0: docs/API.md and api-docs.html document the prefs route and the prefs field",
      all("/api/connections/{id}/prefs" in t_ and "last_opened_at" in t_ for t_ in (
          (ROOT / "docs" / "API.md").read_text(encoding="utf-8"), (ROOT / "static" / "api-docs.html").read_text(encoding="utf-8"))))
check("the dashboard page loads the versions the 1.22.0 notes name",
      all(f'{f}?v={v}"' in (ROOT / "static" / "index.html").read_text()
          for f, v in (("conn-organise.js", 4), ("dashboard.js", MOVED_ON_1_25_0["dashboard.js"]), ("user-connections.js", 63), ("portal.css", 56))))

# --- 1.22.0: connection health checks ---------------------------------------------------------------
sys.path.insert(0, str(ROOT))
os.environ.setdefault("JWT_SECRET", "x" * 64)
import connection_health as _ch  # noqa: E402

_low122h = _low122
for _n in ("connection health checks", "off by default", "`put /api/admin/connection-health`", "60 to 900 seconds",
           "at most 100 probes per round", "5 at once", "6 seconds each", "never two probes of one target at once",
           "redirects are **not** followed", "no cookie, header or stored secret", "no user-supplied check url",
           "`resolve_checked_host`", "shows **unknown**, not down", "down after 3 failures in a row",
           "up after 2 successes in a row", "`connection_health_log`", "14 days", "`service.health_changed`",
           "no name and no host", "`get /api/connections/status`", "registered before `/api/connections/{id}`",
           "the same shape for owner and grantee", "only while the tab is visible", "`stage_health_target_ports`",
           "`conn-health.js` v2", "`conn-health.css` v2", "tests/test_connection_health_migration.py", "rollback."):
    check(f"1.22.0 health states: {_n}", _n in _low122h, _n)
check("1.22.0 health: the numbers stated are the ones in the code",
      (_ch.PROBE_ROUND_CAP, _ch.PROBE_PARALLEL, _ch.PROBE_TIMEOUT, _ch.DOWN_AFTER, _ch.UP_AFTER, _ch.LOG_KEEP_DAYS, _ch.RECENT_DAYS,
       _ch.INTERVAL_MIN, _ch.INTERVAL_MAX, _ch.INTERVAL_DEFAULT) == (100, 5, 6.0, 3, 2, 14, 7, 60, 900, 60))
check("1.22.0 health: the setting is off by default in the code", _ch.clamp_interval(None) == 60)
check("1.22.0 health: the dashboard page loads the versions the notes name",
      all(f'{f}?v={v}"' in (ROOT / "static" / "index.html").read_text()
          for f, v in (("conn-health.js", 2), ("conn-health.css", 2), ("conn-organise.js", 4))))
check("1.22.0 health: docs/API.md and api-docs.html document both routes",
      all("/api/connections/status" in t_ and "/api/admin/connection-health" in t_ for t_ in (
          (ROOT / "docs" / "API.md").read_text(encoding="utf-8"), (ROOT / "static" / "api-docs.html").read_text(encoding="utf-8"))))
check("1.22.0 health: the status route is registered before the {id} route",
      (ROOT / "server.py").read_text().index('"/api/connections/status"') < (ROOT / "server.py").read_text().index('"/api/connections/{id}", http_get_user_connection'))
# --- 1.22.0: the notes are one coherent section (the five lanes were merged) ---------------------------
for _label in ("Breaking changes", "Database", "Static files", "Rollback", "Not tested"):
    _count = len(re.findall(rf"^- \*\*{re.escape(_label)}\.\*\*", _sec22, re.M)) + len(re.findall(rf"^\*\*{re.escape(_label)}\*\*$", _sec22, re.M))
    check(f"1.22.0 has exactly one '{_label}' bullet or group", _count == 1, str(_count))
check("1.22.0 has a 'For administrators, in short' group before the feature groups",
      "**For administrators, in short**" in _sec22
      and _sec22.index("**For administrators, in short**") < _sec22.index("**Request IDs and the upstream error page**"))
check("1.22.0 has no heading of its own (both section patterns stop at the next ###)", "\n### " not in _sec22 and "\n## " not in _sec22)
check("1.22.0: the breaking-changes group names the HTML page, the blocked request-ID headers and use_count",
      "instead of json on a block or a rate limit" in low22 and "`x-correlation-id`" in low22 and "`request-id`" in low22
      and "`use_count` now counts minutes of use for proxied connections" in low22)
check("1.22.0: a member's maintenance fields are ignored, never answered with a 403 (the code ignores them)",
      "now gets 403" not in low22 and "ignored (not an error and not a 403" in low22
      and "a member's maintenance fields are\n        # ignored" in _srv_text)
check("1.22.0: the traceback of an unhandled error carries the request ID (no note says it does not)",
      "neither does the traceback" not in low22 and "carries the request id the response gave" in low22
      and "handle_error(request, 500, exc)" in _srv_text)
check("1.22.0: every table, column and setting the Database bullet names is in the code",
      all(x in (ROOT / "database.py").read_text() for x in (
          "CREATE TABLE IF NOT EXISTS announcements", "CREATE TABLE IF NOT EXISTS block_refs",
          "CREATE TABLE IF NOT EXISTS connection_user_prefs", "CREATE TABLE IF NOT EXISTS connection_health_log",
          "idx_conn_prefs_conn", "idx_conn_health_conn", "ALTER TABLE services ADD COLUMN maintenance_until",
          "ALTER TABLE user_connections ADD COLUMN maintenance_message"))
      and all(f"`CREATE TABLE IF NOT EXISTS {t}`" in _sec22 for t in ("announcements", "block_refs", "connection_user_prefs", "connection_health_log"))
      and (_ch.SETTING_ENABLED, _ch.SETTING_INTERVAL, _ch.SETTING_STAGE_PORTS) == (
          "connection_health_enabled", "connection_health_interval", "stage_health_target_ports")
      and all(f"`{k}`" in _sec22 for k in ("connection_health_enabled", "connection_health_interval", "stage_health_target_ports", "maintenance_global")))
_static_bullet = next((b for b in _sec22.splitlines() if b.startswith("- **Static files.**")), "")
_pages22 = {n: (ROOT / "static" / n).read_text(encoding="utf-8") for n in ("index.html", "admin.html", "login.html")}
check("1.22.0: every script and style version the Static files bullet names is the one a page loads",
      all(re.search(rf"{re.escape(f)}\?v={v}\b", "".join(_pages22.values()) + (ROOT / "static" / "js" / "portal.js").read_text()
                    + _srv_text)
                    or (f in MOVED_ON_1_23 and str(MOVED_ON_1_22.get(f)) == v)
                    or (f in MOVED_ON_1_24 and str(MOVED_ON_1_22.get(f)) == v)
                    or (f in MOVED_ON_1_24_2 and str(MOVED_ON_1_22.get(f)) == v) for f, v in re.findall(r"`([a-z-]+\.(?:js|css))` v(\d+)", _static_bullet))
      and len(re.findall(r"`([a-z-]+\.(?:js|css))` v(\d+)", _static_bullet)) >= 11)
check("1.22.0: the screenshots section shows the new pictures and each file exists",
      all(f"docs/screenshots/{n}.png" in text and (ROOT / "docs" / "screenshots" / f"{n}.png").is_file() for n in (
          "dashboard-organise", "dashboard-organise-dialog", "announcement-banner", "maintenance-page", "upstream-error-page",
          "block-page", "admin-block-lookup", "admin-maintenance", "admin-announcements")))
check("1.22.0: What You Get names request IDs and connection health checks",
      "**Request IDs and friendly error pages.**" in text and "**Connection health checks.**" in text
      and "**Organising the dashboard.**" in text)
check("1.22.0: the test that guards the reference IDs, the global-flag wording and the one-listener wording are in the notes",
      "`tests/test_blockref.py` fails on a `429` built by hand" in _sec22
      and "The global flag cannot lock anybody out" in _sec22 and "one closed loopback port" in text)
_break22 = _sec22.split("**Breaking changes**")[1].split("**Database, static files")[0]
_roll22 = next((b for b in _sec22.splitlines() if b.startswith("- **Rollback.**")), "")
_nt22 = next((b for b in _sec22.splitlines() if b.startswith("- **Not tested.**")), "")
_live22 = _srv_text.split("async def http_live_page")[1].split("\n\n\n")[0]
check("1.22.0: the behaviour changes the review found are stated and are in the code",
      "`/live` reads the session and varies by cookie" in _break22 and '"Vary": "Cookie"' in _live22 and "authenticate_request(request)" in _live22
      and "grant sweeper does one more thing" in _break22 and "cleanup_orphan_connection_prefs()" in _srv_text.split("async def sweep_expired_grants_once")[1][:600]
      and "small lookup before the upgrade" in _break22 and "await _ws_maintenance_refusal(request, token, path)" in _srv_text
      and "`block_ref_lookup`" in _break22 and 'audit_log("block_ref_lookup"' in _srv_text)
check("1.22.0: the Rollback bullet says the maintenance flags stay stored and come back on a later upgrade",
      "stay stored in the database while 1.21.0 runs" in _roll22 and "later upgrade to 1.22.0 makes every flag that is still set" in _roll22)
check("1.22.0: Not tested no longer says the 1.21.0 server was never started on a migrated database",
      "was not started on one" not in _nt22 and "served `/health`" in _nt22)
check("1.22.0: the Reference lookup works on the real page, so the notes no longer say it answers 'The lookup failed.'",
      "answered \"The lookup failed.\"" not in _nt22 and (ROOT / "tests" / "test_portal_global.py").is_file())
check("1.22.0 notes carry no emoji", not re.search("[\U0001F000-\U0001FFFF\u2600-\u27BF]", _sec22))


# --- 1.23.0: stream schedule, RSVP, reminders and the calendar feed ---------------------------------
m23 = re.search(r"### Upgrade notes for 1\.23\.0\n(.*?)(?=\n### Upgrade notes for 1\.22\.0)", text, re.S)
_sec23 = m23.group(1) if m23 else ""
low23 = _sec23.lower()
check("1.23.0 notes sit directly before the 1.22.0 notes", bool(m23))
for name, needles in {
        "who edits and who sees": ("only the stream's owner", "stream moderators", "`_stream_read_allowed`", "asked again on every read",
                                   "never who", "visitors", "sends anyone who is not signed in"),
        "entries and caps": ("100 characters", "iana zone", "5 to 1440", "20 entries per stream", "60 per owner", "200 upcoming"),
        "reminders": ("every 30 seconds", "9:30 before", "claimed in the database", "never sent twice", "across a restart",
                      "a mark made inside the 10 minutes", "at most one", "starts in 10 minutes", "no slot title"),
        "push": ("existing push path", "streams you follow going live", "names the streamer only for a public stream"),
        "go-live": ("15 minutes before to 30 minutes after", "offered to the owner", "nothing is renamed by the server"),
        "feed": ("no login", "256 random bits", "sha-256 hash", "shown once", "regenerate", "revoke", "accepted by this route alone",
                 "`vtimezone`", "`rrule:freq=weekly`", "`exdate;tzid=", "25 october 2026", "75 octets", "crlf", "`no-store`",
                 "`referrer-policy: no-referrer`", "identical `404`", "`[redacted]`", "proxies"),
        "behaviour, breaking, database, rollback, not tested": ("behaviour changes", "breaking changes", "`if not exists`", "250 mb",
                                                               "1.22.0's database layer", "not tested", "cloudflare",
                                                               "fakes only", "no calendar application"),
}.items():
    check(f"1.23.0 states: {name}", all(n in low23 for n in needles), str([n for n in needles if n not in low23]))
import stream_schedule as _ss23
check("1.23.0: the numbers stated are the ones in the code",
      _ss23.TITLE_MAX == 100 and (_ss23.DURATION_MIN, _ss23.DURATION_MAX) == (5, 1440) and _ss23.MAX_ENTRIES_PER_STREAM == 20
      and _ss23.MAX_ENTRIES_PER_OWNER == 60 and _ss23.MAX_FUTURE_RSVPS_PER_MEMBER == 200 and _ss23.MAX_CANCELLED_PER_ENTRY == 60
      and _ss23.REMINDER_LEAD_SECONDS == 600 and _ss23.GOLIVE_BEFORE_SECONDS == 900 and _ss23.GOLIVE_AFTER_SECONDS == 1800
      and "_SCHEDULE_TICK_SECONDS = 30" in _srv22 and "_FEED_TOKEN_LIMIT = (30, 600)" in _srv22 and "_FEED_ADDR_LIMIT = (120, 600)" in _srv22)
check("1.23.0: the static versions stated are the ones the pages load",
      "`stream-schedule.js` is new at version 8" in _sec23 and "`streams.js` is version 51" in _sec23
      and "/static/js/stream-schedule.js?v=9" in (ROOT / "static" / "watch.html").read_text()  # v8 then, v9 since 1.24.2
      and "/static/js/streams.js?v=54" in (ROOT / "static" / "index.html").read_text())  # 51 then, 53 in 1.24.0, 54 since 1.24.1
check("1.23.0: the notes say Revoke on the calendar link asks first and the code has the question",
      "Regenerate and Revoke ask first" in _sec23 and "Yes, revoke" in (ROOT / "static" / "js" / "stream-schedule.js").read_text())
check("1.23.0: the notes say the editor's Delete the whole entry asks first and the code has the question",
      "Delete the whole entry asks first" in _sec23 and "Yes, delete the entry" in (ROOT / "static" / "js" / "stream-schedule.js").read_text())
_api23 = (ROOT / "docs" / "API.md").read_text()
_docs23 = (ROOT / "static" / "api-docs.html").read_text()
check("1.23.0: every schedule route is in the API reference and on the API page",
      all(r in _api23 and r in _docs23 for r in ("/api/streams/schedule/upcoming", "/api/streams/{id}/schedule", "/rsvp/{start}",
                                                  "/api/streams/schedule/feed/{token}.ics", "/api/me/schedule-feed")))
check("1.23.0: the README feature section mentions the schedule", "**Schedule.**" in text)
_db_bullets23 = [b for b in re.findall(r"^- \*\*Database\.\*\* (.*)$", _sec23, re.M)]
_db23 = _db_bullets23[0] if len(_db_bullets23) == 1 else ""
_tables23 = re.search(r"^(\w+) tables are created", _db23)
_created23 = set(re.findall(r"CREATE TABLE IF NOT EXISTS (\w+)", (ROOT / "database.py").read_text()))
_new23 = {"stream_schedule", "stream_schedule_cancelled", "stream_schedule_started", "stream_rsvps", "stream_rsvp_sent",
          "schedule_feed_tokens", "saved_messages"}
check("1.23.0: one Database bullet counts seven tables, names every one the code creates (the sent marks and saved_messages included)",
      len(_db_bullets23) == 1 and _tables23 is not None and _tables23.group(1) == "Seven" and _new23 <= _created23
      and all(f"`{t}`" in _db23 for t in _new23) and "one table and two indexes" not in low23, str(_tables23))
check("1.23.0: the Database bullet names every index the code creates for the new tables",
      all(i in _db23 for i in re.findall(r"CREATE INDEX IF NOT EXISTS (idx_(?:stream_schedule|stream_rsvps|stream_rsvp_sent|saved_messages)\w*)",
                                         (ROOT / "database.py").read_text())))
_groups23 = [m_.group(0) for m_ in re.finditer(r"^\*\*(For administrators, in short|Breaking changes|Database, static files, rollback and what was not tested)\*\*$", _sec23, re.M)]
check("1.23.0: one admin summary, one Breaking changes group and one closing group, in that order",
      _groups23 == ["**For administrators, in short**", "**Breaking changes**", "**Database, static files, rollback and what was not tested**"], str(_groups23))
check("1.23.0: exactly one Static files, one Rollback and one Not tested bullet",
      all(len(re.findall(rf"^- \*\*{n}\.\*\*", _sec23, re.M)) == 1 for n in ("Static files", "Rollback", "Not tested")))
_brk23 = _sec23.split("**Breaking changes**", 1)[1].split("**Database, static files", 1)[0] if "**Breaking changes**" in _sec23 else ""
check("1.23.0: Breaking changes names both new notification types and the label change",
      "`stream_reminder`" in _brk23 and "`reminder`" in _brk23 and "new label" in _brk23)
check("1.23.0: one wording for the push condition (no portal tab open), never an open chat tab",
      "no open chat tab" not in low23 and low23.count("no portal tab open") >= 1)
check("1.23.0: the notes no longer say the release adds one table, one background task or that no pictures were made",
      "adds one table" not in low23 and "one new background task" not in low23 and "no pictures for the readme" not in low23)
check("1.23.0: the plain statements an administrator needs: who sees an entry, the token in proxy logs, what a reminder says, what no longer available means",
      all(n in low23 for n in ("who sees a schedule entry", "proxies and servers between", "can log a url", "revoke", "what a reminder says",
                               "saved entries are references", "no longer available")))
check("1.23.0: the notes say the claim comes first and the stream is read and checked after it",
      "right after the claim the stream is read again" in low23 and "no streamer name" in low23)
check("1.23.0: the notes say the feed's 429 carries a reference and the start values are bounded",
      "schedule_feed_token" in _sec23 and "neither the token nor its hash is stored" in low23 and "4102444800" in _sec23)
check("1.23.0: the push settings label that covers stream reminders is the one the notes quote",
      "reminders for streams you are interested in" in _sec23
      and "'Streams you follow going live, and reminders for streams you are interested in'" in (ROOT / "static" / "js" / "push.js").read_text())

# --- 1.23.0 notes: saved messages and reminders (the "saved" lane) -----------------------------------
m23s = re.search(r"### Upgrade notes for 1\.23\.0\n(.*?)(?=\n### Upgrade notes for 1\.22\.0)", text, re.S)
_sec23s = m23s.group(1) if m23s else ""
check("README has an 'Upgrade notes for 1.23.0' section directly before the 1.22.0 one", bool(m23s))
_low23s = _sec23s.lower()
_nt23s = _sec23s.split("- **Not tested.**")[-1] if "- **Not tested.**" in _sec23s else ""
for name, needles in (
        ("a saved entry is a reference and holds no copy", ("a reference, not a copy", "no message text, author or channel name is stored")),
        ("what 'no longer available' shows", ("no longer available", '"available": false', "only its entry id", "anonymous post stays")),
        ("message ids are not reused and lookups match the kind and scope", ("autoincrement", "never reused", "stored channel or conversation id")),
        ("the clean-up rule", ("there is none for gone messages", "until its member removes it", "which message was deleted")),
        ("privacy: no frame, no audit, no count for administrators", ("no frame is sent", "no audit or log line", "not even a count")),
        ("the limits", ("500 saved entries", "100 waiting reminders", "366 days", "absolute utc instant")),
        ("the reminder tick and exactly-once firing", ("every 30 seconds", "partial index", "at most 50", "one database transaction", "across a restart")),
        ("the fixed notification text and the Saved view fallback", ("reminder for a saved message", "/chat?saved=1", "ids only")),
        ("web push", ("fixed `reminder` kind", "never message text", "no portal tab open")),
        ("the phone reach: a visible button instead of a long press", ("does not fire a context menu on a long press", "message actions", "no inline handler")),
        ("the migration", ("`if not exists`", "`saved_messages`", "idx_saved_messages_due", "the 1.22.0 tree was started twice")),
        ("what is not tested", ("desktop chromium only, and no phone", "no real push service", "no calendar", "no cloudflare"))):
    check(f"1.23.0 (saved) states: {name}", all(n in _low23s or n in _sec23s for n in needles), str(needles))
check("1.23.0 (saved) Not tested paragraph is present", bool(_nt23s.strip()))
check("1.23.0 (saved) notes carry no emoji", not re.search("[\U0001F000-\U0001FFFF\u2600-\u27BF]", _sec23s))
_srv_saved = (ROOT / "server.py").read_text()
_db_saved = (ROOT / "database.py").read_text()
check("1.23.0 (saved): the limits and the title the notes state are the ones in the code",
      "SAVED_MAX_ENTRIES = 500" in _srv_saved and "SAVED_MAX_PENDING = 100" in _srv_saved and "SAVED_HORIZON_DAYS = 366" in _srv_saved
      and "SAVED_TICK_SECONDS = 30" in _srv_saved and "SAVED_TICK_CAP = 50" in _srv_saved and "SAVED_TICK_PER_MEMBER = 10" in _srv_saved and "SAVED_FIRST_TICK_SECONDS = 5" in _srv_saved
      and "SAVED_CLEANUP_GRACE_SECONDS" not in _srv_saved
      and 'SAVED_REMINDER_TITLE = "Reminder for a saved message"' in _db_saved)
check("1.23.0 (saved): the table, its cascade and the partial index are what the notes say",
      "CREATE TABLE IF NOT EXISTS saved_messages" in _db_saved and "UNIQUE (user_id, kind, message_id)" in _db_saved
      and "WHERE remind_at IS NOT NULL AND fired_at IS NULL" in _db_saved and '("saved_messages", "DELETE FROM saved_messages WHERE user_id = ?")' in _db_saved
      and "PUSH_KINDS = (\"dm\", \"mention\", \"golive\")" in _db_saved)
check("1.23.0 (saved): What You Get has a Saved Messages part, API.md and api-docs.html describe the routes",
      "### Saved Messages and Reminders" in text.split("## What You Get", 1)[1].split("\n## ", 1)[0]
      and "/api/saved/marks" in (ROOT / "docs" / "API.md").read_text() and "/api/saved/marks" in (ROOT / "static" / "api-docs.html").read_text()
      and "/api/saved/:id/remind" in (ROOT / "docs" / "API.md").read_text() and "/api/saved/{id}/remind" in (ROOT / "static" / "api-docs.html").read_text())
check("1.23.0 (saved): the static versions the notes name are the ones loaded",
      "`chat-saved.js` is new (v6" in _sec23s and "`portal.js` is now v52" in _sec23s
      and re.search(r"chat-saved\.js\?v=6\b", (ROOT / "static" / "chat.html").read_text()) is not None
      and all(f"portal.js?v={MOVED_ON_1_27_0['portal.js']}" in (ROOT / "static" / n).read_text() for n in ("chat.html", "index.html", "admin.html")))

_low74 = text.split("### Saved Messages and Reminders", 1)[1].split("\n###", 1)[0].lower()
check("1.23.0 (saved): the notes say a reminder for a direct message opens the Saved view and then the conversation, not the message in context",
      "a reminder for a direct message opens the saved view" in _low23s and "not the message in context" in _low23s
      and "no per-message jump for direct messages" in _low23s and "not the message in context" in _low74)
check("1.23.0 (saved): the notes say reminders have no per-kind push switch",
      "no per-kind push switch" in _low23s and "no per-kind push switch" in _low74)

# --- 1.23.0 pictures ------------------------------------------------------------------------------
_pics23 = ("watch-schedule", "streams-upcoming", "schedule-editor", "calendar-link", "chat-message-menu", "saved-view")
_shots_src = (ROOT / "tools" / "make_screenshots.py").read_text()
check("1.23.0: every new picture exists as a PNG, is shown in the Screenshots section and has a shot in tools/make_screenshots.py",
      all((ROOT / "docs" / "screenshots" / f"{n}.png").is_file() and f"docs/screenshots/{n}.png" in text.split("## Screenshots", 1)[1]
          and f'@shot("{n}")' in _shots_src for n in _pics23), str(_pics23))
check("1.23.0: the notes no longer say that no pictures or no browser were involved, and state the desktop-only limit",
      "no pictures for the readme" not in low23 and "desktop chromium only" in low23)

# --- 1.23.1: wording and metadata only (privacy-first streaming and community platform) ---------------
import asyncio as _asyncio23a  # noqa: E402
import json as _json23a  # noqa: E402
import struct as _struct23a  # noqa: E402
import types as _types23a  # noqa: E402

_EMOJI = "[\U0001F000-\U0001FFFF\u2600-\u27BF]"
m231 = re.search(r"### Upgrade notes for 1\.23\.1\n(.*?)(?=\n### Upgrade notes for 1\.23\.0)", text, re.S)
_sec231 = m231.group(1) if m231 else ""
_low231 = _sec231.lower()
check("1.23.1 notes sit directly before the 1.23.0 notes and after the 1.18.0 notes",
      bool(m231) and text.index("### Upgrade notes for 1.23.1") > text.index("### Upgrade notes for 1.18.0"))
check("1.23.1 states: wording and metadata only, nothing to do, nothing to undo, no database change",
      all(n in _low231 for n in ("wording and page metadata only", "no change in behaviour", "no database change",
                                 "nothing has to be done", "needs nothing undone")), str(_low231[:200]))
check("1.23.1 states what a self-hoster sees: page titles and descriptions, the manifest, the share image, robots.txt and sitemap.xml unchanged",
      all(n in _low231 for n in ("page titles and descriptions", "web app manifest", "static/og-image.png", "`robots.txt` and `sitemap.xml` are unchanged")))
check("1.23.1 notes say the old end-to-end and nothing-loaded-from-other-hosts wording is corrected",
      "end-to-end" in _low231 and "other hosts" in _low231 and "readable by the server" in _low231)
check("README carries no emoji", not re.search(_EMOJI, text))

_first = text.split("\n## ", 1)[0]
check("README opens with the tagline, a Privacy by design list and the demo link in the first screen",
      "**A privacy-first, self-hosted streaming and community platform.**" in _first and "### Privacy by design" in _first
      and "https://portal.dddvm.xyz" in _first)
check("README has a contents list that links to the sections", "## Contents" in text and "(#what-you-get)" in text and "(#security)" in text)
check("README does not claim zero third-party dependencies, even-if-compelled protection or end-to-end voice",
      "zero third-party dependencies" not in text.lower() and "even if compelled" not in text
      and "end-to-end encrypted voice" not in text.lower() and "zero-knowledge voice" not in text.lower())
check("README says plainly that chat is not end-to-end encrypted and that an administrator is effectively root",
      "nothing is **end-to-end encrypted**" in text and "effectively root" in _first)
check("README lists what is fetched from other hosts: the STUN default, GitHub, the Cloudflare list, link previews, push services (the libraries are vendored since 1.24.1)",
      all(n in text for n in ("static/vendor", "STUN_SERVER", "GitHub releases API", "Cloudflare address list", "link-preview", "push service")))
_get = text.split("## What You Get", 1)[1].split("\n## ", 1)[0]
check("What You Get puts streaming and chat before the remote access, file and service tools",
      _get.index("### Live Streaming") < _get.index("### Chat\n") < _get.index("### Voice Chat")
      < _get.index("### Running the Server: Remote Access, Files, Services and Administration") < _get.index("### Remote Access\n") < _get.index("### File Management"))
check("the journalists and activists audience promises no protection",
      "does not hide who you are from the server's operator" in text and "can't be censored or monitored" not in text)

# the evidence behind the privacy statements
import config as _config23a  # noqa: E402
_srv_src = (ROOT / "server.py").read_text(encoding="utf-8")
check("code backs the README: the STUN default is Google's, the CSP no longer allows jsDelivr (1.24.1), hls.js loads from the vendored copy on the public live page",
      "stun.l.google.com" in _config23a.Config.STUN_SERVER and "cdn.jsdelivr.net" not in _srv_src
      and "/static/vendor/hls.js/hls.min.js" in (ROOT / "static" / "live.html").read_text(encoding="utf-8"))
_db_src231 = (ROOT / "database.py").read_text(encoding="utf-8")
check("code backs the README: the search index is filled with the plaintext words of a message, and the README says so",
      'f"INSERT INTO {fts_table}(message) VALUES (?)", (plaintext or "",)' in _db_src231
      and "search index keeps the words of messages in readable form" in text and "cannot be read is not made" in _low231)
check("code backs the README: the daily update check runs only while an update.available hook exists",
      "def _alert_update_loop" in _srv_src and 'get_enabled_outgoing_webhooks_for_event("update.available")' in _srv_src)

# the pages a search engine or a link preview sees
_pg231 = {n: (ROOT / "static" / n).read_text(encoding="utf-8")
          for n in ("login.html", "about.html", "live.html", "guides.html", "api-docs.html")}
for _n, _t in _pg231.items():
    _d = re.search(r'<meta name="description" content="([^"]*)">', _t).group(1)
    _tags = {k: re.search(rf'<meta (?:name|property)="{k}" content="([^"]*)">', _t) for k in ("og:title", "og:description", "twitter:title", "twitter:description")}
    _ttl = re.search(r"<title>([^<]*)</title>", _t).group(1)
    check(f"{_n}: description leads with the new positioning and fits a search result",
          "privacy-first" in _d.lower() and len(_d) <= 160, f"{len(_d)} {_d}")
    check(f"{_n}: title, og and twitter tags are present and none uses the old tagline",
          all(_tags.values()) and "self-hosted" in _ttl.lower()
          and not any(w in (_ttl + _d + "".join(m.group(1) for m in _tags.values() if m)).lower()
                      for w in ("infrastructure gateway", "encrypted communication")))
    check(f"{_n}: og descriptions fit a link preview", all(len(m.group(1)) <= 165 for m in _tags.values() if m))
    check(f"{_n}: canonical and og:url keep the host name placeholder", _t.count("{{HOSTNAME}}") >= 3)
    check(f"{_n}: no emoji in the head (the metadata)", not re.search(_EMOJI, _t.split("</head>", 1)[0]))
    _ld = re.findall(r'<script type="application/ld\+json">(.*?)</script>', _t, re.S)
    check(f"{_n}: every JSON-LD block parses and none says infrastructure gateway or claims end-to-end",
          all(_json23a.loads(b.replace("{{HOSTNAME}}", "x")) is not None for b in _ld)
          and not any("infrastructure gateway" in b.lower() or re.search(r"(?<!not )end-to-end", b.lower()) for b in _ld))
check("about.html describes a privacy-first streaming and community platform in its JSON-LD and its first paragraph",
      "privacy-first, self-hosted streaming and community platform" in _pg231["about.html"].lower()
      and "<h1>About Open Relay Portal</h1>" in _pg231["about.html"] and "stream mod" in _pg231["about.html"].lower())
check("about.html and the sign-in page no longer call chat or DMs end-to-end and say who can read a DM",
      "End-to-end encrypted messages" not in _pg231["about.html"] and "Admins cannot read DM content" not in _pg231["about.html"]
      and "not end-to-end" in _pg231["about.html"])
check("the sign-in page subtitle states the new positioning in all three places",
      _pg231["login.html"].count("Sign in to your community") == 3 and "Sign in to access your services" not in _pg231["login.html"])
check("the guides no longer call a proxied connection end-to-end", "Ensures end-to-end encryption" not in _pg231["guides.html"]
      and "maintaining end-to-end" not in _pg231["guides.html"])

_man = _json23a.loads(_asyncio23a.run(_server.http_web_manifest(None)).text)
check("the web app manifest describes the platform and keeps its name", _man["name"] == "Open Relay Portal"
      and "streaming and community platform" in _man["description"].lower())
_req = _types23a.SimpleNamespace(host="portal.example.test")
_sm = _asyncio23a.run(_server.http_sitemap_xml(_req)).text
check("the sitemap lists the five public pages and nothing else",
      sorted(re.findall(r"<loc>https://[^/]+/([^<]*)</loc>", _sm)) == ["about", "api-docs", "guides", "live", "login"])
_rb = _asyncio23a.run(_server.http_robots_txt(_req)).text
check("robots.txt still disallows the signed-in areas and the API and allows nothing new",
      all(f"Disallow: {p}" in _rb for p in ("/api/", "/ws/", "/admin", "/chat", "/watch", "/static/uploads/"))
      and not any(ln.startswith("Allow:") for ln in _rb.splitlines()))
_png = (ROOT / "static" / "og-image.png").read_bytes()
check("the share image is a 1200x630 PNG", _png[:8] == b"\x89PNG\r\n\x1a\n" and _struct23a.unpack(">II", _png[16:24]) == (1200, 630))
_all_docs = "".join((ROOT / n).read_text(encoding="utf-8") for n in ("ARCHITECTURE.md", "docs/ARCHITECTURE.md"))
check("the architecture documents open with the new positioning", _all_docs.count("privacy-first, self-hosted streaming and community platform") == 2)

# --- 1.24.0: stream health and administrator live operations (health lane) -----------------------
import stream_health as _sh24  # noqa: E402

m240 = re.search(r"### Upgrade notes for 1\.24\.0\n(.*?)(?=\n### Upgrade notes for 1\.23\.1)", text, re.S)
_sec240 = m240.group(1) if m240 else ""
_low240 = _sec240.lower()
check("1.24.0 notes sit directly before the 1.23.1 notes", bool(m240))
check("1.24.0 notes carry no emoji", not re.search(_EMOJI, _sec240))
for name, needles in {
    "nothing to do, no database change, rollback": ("nothing has to be done", "or database change", "gone at a restart"),
    "the ingest feed is the 30 s service check and the panel says how coarse it is": (
        "fed by the existing 30 second mediamtx health check", "no new call to mediamtx", "`_ingest_feed`", "`ingest.available: false`",
        "until the second", "not collected", "five minutes",
        "stopped or unhealthy", "no data after 75 seconds"),
    "who reads the health": ("owner and administrators", "stream moderator", "same `404`", "90 reads a minute", "`stream_health`"),
    "what is never shown": ("never shows", "fixed sentence", "destination", "path on the server"),
    "who may end a stream": ("browser session or a full-scope token", "api keys", "`403`", "`live_ops`", "recordings'"),
    "warnings": ("`no_data`", "75 seconds", "`bitrate_drop`", "under half", "`relay_failing`", "`recording_stopped_by_guard`"),
    "end now": ("`stream_ended`", "an administrator ended your stream.", "`stream_end_now`", "before anything is done",
                "kick route", "srt, hls or camera", "no recording is deleted", "chat's live state ends", "what happens to the key"),
    "stop relays": ("`stream_stop_relays`", "relay monitor", "until the stream ends"),
    "both ask first": ("its own row", "0.6 seconds", "second click of a double click", "while another request is running"),
    "stage mode": ("never contacts a media server",),
    "fix pass A: sessions, claims, relay hold, own list limiter, paging, 1.9.3": (
        "`_stream_sessions`", "already being ended", "claimed under the stream state lock", "`stopped_by_admin`",
        "kept in the portal's memory only", "not stored", "`live_ops_list`", "`max_path_pages`", "at most 10 pages",
        "tests/fixtures/mediamtx-1.9.3", "rtmps, rtsps, webrtc, srt and hls sources were not", "accepted as they are",
        "path a live session was published on"),
    "behaviour, breaking, database, static, rollback, not tested": ("behaviour changes", "breaking changes", "**not tested.**", "version 1",
                                                                  "version 53", "1.9.3", "hand-written", "no browser", "no obs", "cloudflare", "fakes and captures"),
}.items():
    check(f"1.24.0 states: {name}", all(n in _low240 for n in needles), str([n for n in needles if n not in _low240]))
import services.mediamtx as _mtx24  # noqa: E402
check("1.24.0: the page bound stated is the one in the code and the 1.9.3 captures exist",
      _mtx24.MAX_PATH_PAGES == 10 and (ROOT / "tests" / "fixtures" / "mediamtx-1.9.3" / "kick_exchanges.json").is_file()
      and (ROOT / "tests" / "fixtures" / "mediamtx-1.9.3" / "paths_list_rtmp_rtsp_a.json").is_file())
check("1.24.0: the thresholds stated are the ones in the code",
      _sh24.NO_DATA_SECONDS == 75.0 and _sh24.NO_DATA_SECONDS >= 2 * 30.0 and _sh24.RING_SIZE == 30 and _sh24.DROP_RATIO == 0.5 and _sh24.DROP_BASELINE_MIN_SAMPLES == 4
      and _sh24.DROP_BASELINE_MIN_BPS == 50_000 and _sh24.DROP_BASELINE_SECONDS == 300.0
      and "_STREAM_HEALTH_LIMIT = 90" in _srv22 and "_LIVE_OPS_LIMIT = 30" in _srv22
      and "75 s" in (ROOT / "docs" / "API.md").read_text() and "90 reads per minute" in (ROOT / "docs" / "API.md").read_text()
      and '"no_data_seconds": 75.0' in (ROOT / "docs" / "API.md").read_text()
      and '"drop_baseline_seconds": 300.0' in (ROOT / "docs" / "API.md").read_text()
      and '"no_data_seconds": 20' not in (ROOT / "docs" / "API.md").read_text())
check("1.24.0: the static versions stated are the ones the pages load",
      "`stream-health.js` is new at version 4" in _sec240 and "`live-ops-admin.js` is new at version 3" in _sec240
      and "`streams.js` is version 53" in _sec240
      and "/static/js/stream-health.js?v=4" in (ROOT / "static" / "watch.html").read_text()
      and "/static/js/live-ops-admin.js?v=6" in (ROOT / "static" / "admin.html").read_text()  # 3 then, 4 since 1.24.1, 6 since 1.24.2
      and "/static/js/streams.js?v=54" in (ROOT / "static" / "index.html").read_text())
_api24 = (ROOT / "docs" / "API.md").read_text()
_docs24 = (ROOT / "static" / "api-docs.html").read_text()
check("1.24.0: every new route is in the API reference and on the API page",
      all(r in _api24 and r in _docs24 for r in ("/api/streams/{id}/health", "/api/admin/live-streams",
                                                  "/api/admin/streams/{id}/stop-relays", "/api/admin/streams/{id}/end")))
check("1.24.0: the API reference says where the ingest numbers come from and how coarse they are",
      "30 second MediaMTX health check" in _api24 and "30 second MediaMTX health check" in _docs24
      and "is empty for a live stream" not in _api24 and "is empty for a live stream" not in _docs24
      and "waits for a feed" not in _api24)
check("1.24.0: the README feature section mentions the health panel and its limit",
      "**Stream health and live controls.**" in text and "nothing feeds it" not in text
      and "30 seconds" in text[text.index("**Stream health and live controls.**"):text.index("**Stream health and live controls.**") + 4000])
_srv24 = (ROOT / "server.py").read_text()
check("1.24.0: the notes' claim that the tick fetches nothing holds (no MediaMTX call in the tick or in the ingest code)",
      "paths/list" not in _srv24[_srv24.index("async def _viewer_sync_task"):_srv24.index("async def _relay_health_monitor_task")]
      and not any(x in _srv24[_srv24.index("async def _ingest_tick"):_srv24.index("async def _stream_set_offline")]
                  for x in ("ClientSession", "http.get", "_mediamtx_kick_publisher"))
      and "async def _viewer_sync_once(paths=None)" in _srv24)
_svc24 = (ROOT / "services" / "mediamtx.py").read_text()
check("1.24.0: the ingest feed is the existing health check's answer: one list call, plus only the further pages it reports",
      _svc24.count("/v3/paths/list") == 3 and "async def _offer_paths" in _svc24
      and "await self._offer_paths(session, api_port, resp)" in _svc24[_svc24.index("async def health_check"):_svc24.index("async def list_streams")]
      and "set_paths_listener(_ingest_feed)" in _srv24 and "async def _ingest_feed" in _srv24
      and "ClientSession" not in _srv24[_srv24.index("async def _ingest_feed"):_srv24.index("async def _stream_set_offline")])
check("1.24.0: the notes say moderators do not read the live operation entries, and the code leaves them out",
      "left out for moderators" in text and "visible to moderators in the audit log" not in text
      and "LIVE_OPS_AUDIT_ACTIONS = (\"stream_end_now\", \"stream_stop_relays\")" in _srv24
      and "+ LIVE_OPS_AUDIT_ACTIONS" in _srv24 and "`stream_end_now`, `stream_stop_relays`, `stream_overlay_create` and `stream_overlay_revoke` (1.24.0)" in _api24)
_rb240 = re.search(r"- \*\*Rollback\.\*\*(.*?)(?=\n- \*\*Not tested)", _sec240, re.S)
_rb240 = _rb240.group(1) if _rb240 else ""
check("1.24.0: the rollback item does not call a rollback fully safe and gives the audit cleanup for 1.23.x moderators",
      "nothing to undo" not in _low240 and "needs nothing undone" not in _low240
      and _rb240.count("DELETE FROM audit_log") == 1
      and "DELETE FROM audit_log WHERE action IN ('stream_end_now','stream_stop_relays','stream_overlay_create','stream_overlay_revoke');" in _rb240
      and "1.23.1" in _rb240 and "1.23.0" not in _rb240
      and "moderator" in _rb240 and "private" in _rb240)

# --- 1.24.1: one coherent section (release notes assembled from four lanes) ---------------------------
_s241 = re.search(r"### Upgrade notes for 1\.24\.1\n(.*?)(?=\n### Upgrade notes for 1\.24\.0\n)", text, re.S)
_s241 = _s241.group(1) if _s241 else ""
check("1.24.1 notes: one heading each for what you will notice, what to do after upgrading and breaking changes, in that order",
      all(_s241.count(h) == 1 for h in ("\n**What you will notice**\n", "\n**What you should do after upgrading**\n", "\n**Breaking changes**\n"))
      and _s241.index("\n**What you will notice**\n") < _s241.index("\n**What you should do after upgrading**\n") < _s241.index("\n**Breaking changes**\n"))
check("1.24.1 notes: exactly one Database, Static files, Rollback and Not tested bullet, after Breaking changes",
      all(len(re.findall(rf"^- \*\*{n}\.\*\*", _s241, re.M)) == 1 for n in ("Database", "Static files", "Rollback", "Not tested"))
      and _s241.index("- **Database.**") > _s241.index("\n**Breaking changes**\n"))
check("1.24.1 notes: no section of the release is named after the lane that built it",
      not re.search(r"\bthe (authorisation|privacy|library|proxied pages) part\b|\blane\b", _s241, re.I))
_db241_txt = _s241.split("- **Database.**", 1)[1].split("- **Static files.**", 1)[0] if "- **Database.**" in _s241 else ""
check("1.24.1 notes: the Database bullet names every column, table and setting the code adds",
      all(n in _db241_txt for n in ("chat_reactions.anonymous", "user_connections.proxy_trusted_fp", "user_connections.proxy_trusted_by",
                                   "proxy_share_notice", "reaction_anonymous_marked", "orphaned_stream_channels", "orphaned_stream_channels_handled", "WEBHOOK_LOCAL_ALLOW"))
      and all(n in (ROOT / "database.py").read_text(encoding="utf-8") for n in (
          "ADD COLUMN anonymous INTEGER DEFAULT 0", "ADD COLUMN proxy_trusted_fp", "ADD COLUMN proxy_trusted_by",
          "CREATE TABLE IF NOT EXISTS proxy_share_notice", "reaction_anonymous_marked", "'orphaned_stream_channels'", "'orphaned_stream_channels_handled'")))
_st241_txt = _s241.split("- **Static files.**", 1)[1].split("- **Rollback.**", 1)[0] if "- **Static files.**" in _s241 else ""
_named241 = re.findall(r"`([a-z-]+\.js)` v(\d+)", _st241_txt)
_pages241 = "".join(p.read_text(encoding="utf-8") for p in (ROOT / "static").glob("*.html"))
check("1.24.1 notes: every script version the Static files bullet names is the one a page loads",
      len(_named241) >= 8 and all(f"/{n}?v={v}" in _pages241 or (n in MOVED_ON_1_24_2 and f"/{n}?v={MOVED_ON_1_24_2[n]}" in _pages241) for n, v in _named241), str(_named241))
check("1.24.1 notes: the Rollback bullet says what is lost and what does not come back",
      all(n in _s241.split("- **Rollback.**", 1)[-1] if "- **Rollback.**" in _s241 else False for n in ("What is lost on 1.24.0", "What does not come back", "WEBHOOK_LOCAL_ALLOW", "jsDelivr")))
check("1.24.1 notes: the limit of a trusted proxied application is stated in the notes, the Security list and the About page",
      "proxy only applications you trust" in _s241.lower()
      and "proxy only applications you trust" in text.split("\n## Security\n")[-1].split("\n## Backups", 1)[0].lower()
      and "proxy only applications you trust" in (ROOT / "static" / "about.html").read_text(encoding="utf-8").lower()
      and "Proxied content runs in a sandboxed iframe" not in (ROOT / "static" / "about.html").read_text(encoding="utf-8")
      and "HTTPS is enforced for all proxied connections" not in (ROOT / "static" / "about.html").read_text(encoding="utf-8"))
check("1.24.1 notes: the notes do not say the two-factor dialog has no QR code while the portal draws one, and do not say nothing on screen is new",
      (ROOT / "static" / "js" / "qr.js").exists() and "no qr code" not in _s241.lower() and "a real qr code needs a separate change" not in _s241.lower()
      and "nothing is added that a member sees as a feature" not in _s241.lower()
      and "two-factor entry" in _s241.lower())
check("1.24.1 notes: the Database bullet says the two user_connections columns hold the trust mark",
      "hold the superadmin's trust mark" in _db241_txt and "marks of isolated pages" not in _s241)
check("1.24.1 notes: no ready-made request spellings of the upload or header problems are published",
      not re.search(r"%2e|%2F|uploads%2|/\./uploads|x/\.\./uploads|max-age=0|fresh frame", _s241 + (ROOT / "docs" / "API.md").read_text(encoding="utf-8")
                    + (ROOT / "static" / "api-docs.html").read_text(encoding="utf-8"), re.I))

# --- 1.24.1: access lane (security release) --------------------------------------------------------
m241 = re.search(r"### Upgrade notes for 1\.24\.1\n(.*?)(?=\n### Upgrade notes for 1\.24\.0\n)", text, re.S)
_sec241 = m241.group(1) if m241 else ""
_low241 = _sec241.lower()
check("1.24.1 authorisation notes sit directly before the 1.24.0 notes", bool(m241))
check("1.24.1 authorisation notes carry no emoji", not re.search(_EMOJI, _sec241))
for name, needles in {
    "the closing bullets": ("- **database.**", "- **static files.**", "- **rollback.**", "- **not tested.**"),
    "end now and stop relays": ("`\"confirm\": true`", "`400`", "`regenerate_key` of end now no longer defaults to true", "stop-relays"),
    "connections need the whole authority": ("whole authority", "`403`", "member's default key", "`/connect`", "`get`) is unchanged", "`/proxy/{conn_id}`", "`auth_header` and `extra_headers`"),
    "regenerate while live": ("\"end_live_session\": true", "`409`", "path the session was published on", "recording is finished and kept"),
    "hooks of a demoted administrator": ("the owner is no longer an administrator", "read at every send", "`server.py set-admin --remove`", "system hooks", "`404`"),
    "webrtc kick": ("webrtcsessions/kick", "64 per stream", "staged instance"),
    "channels of a deleted account": ("chat channel of each of its streams", "`orphaned_stream_channels`", "made **private**", "nothing is deleted"),
    "small hardening": ("not per ipv6 /64", "no expiry", "6to4 and teredo", "spice or proxmox", "`stored_password_cleared: true`", "`textcontent`",
                        "fixed sentence", "no default of a blocking feature changes"),
    "the allow_private rule": ("`webhook_local_allow=127.0.0.1:8081`", "never the portal's own port", "after 10 in a row", "child of the portal"),
    "not tested": ("no browser", "no real encoder", "fake of mediamtx's api", "mediamtx v1.21.3", "fake exception", "fake page", "checked by reading the source only"),
}.items():
    check(f"1.24.1 authorisation states: {name}", all(n in _low241 for n in needles), str([n for n in needles if n not in _low241]))
check("1.24.1: the static versions stated are the ones the pages load",
      "`user-connections.js` v62" in _sec241 and "`streams.js` v54" in _sec241 and "`live-ops-admin.js` v4" in _sec241
      and "user-connections.js?v=63" in (ROOT / "static" / "index.html").read_text()
      and "/static/js/streams.js?v=54" in (ROOT / "static" / "index.html").read_text()
      and "/static/js/live-ops-admin.js?v=6" in (ROOT / "static" / "admin.html").read_text())  # 4 then, 6 since 1.24.2
# Counting failed sign-ins per IPv6 /64 was reverted in the lane and is not part of 1.24.1: nowhere may it be claimed.
# (The alert burst and the security log key an IPv6 source by its /64 since earlier releases; those sentences do not
# name the blocking of failed sign-ins and are not looked at here.)
def _sentences_claiming_64(txt):
    out = []
    for sent in re.split(r"(?<=[.!?])\s+|\n", txt):
        low = sent.lower()
        if "/64" in low and ("failed sign-in" in low or "failed login" in low) and not re.search(r"\bnot\b|\bno\b|\bnever\b", low):
            out.append(sent.strip()[:160])
    return out
_claims64 = {name: _sentences_claiming_64(txt) for name, txt in (
    ("the 1.24.1 notes", _sec241), ("tests/test_access_hardening.py (its description)", (ROOT / "tests" / "test_access_hardening.py").read_text().split('"""')[1]),
    ("docs/API.md", (ROOT / "docs" / "API.md").read_text()), ("static/api-docs.html", re.sub(r"<[^>]+>", "", (ROOT / "static" / "api-docs.html").read_text())))}
check("1.24.1: no sentence of the notes or the hardening test claims failed sign-ins are counted per IPv6 /64",
      not any(_claims64.values()) and "not per ipv6 /64" in _low241 and "not part of 1.24.1" in _low241, str(_claims64))
_api241 = (ROOT / "docs" / "API.md").read_text()
_html241 = (ROOT / "static" / "api-docs.html").read_text()
check("1.24.1: the API reference and the API page state each changed contract",
      all(n in _api241 for n in ('`{"confirm": true', "end_live_session", "`WEBHOOK_LOCAL_ALLOW`", "Since 1.24.1 the same holds for the `password` of a `spice`", "Since 1.24.1 the owner's role", "Credentials (1.24.1)", "reverse proxy `/proxy/{conn_id}`"))
      and all(n in _html241 for n in ('{"confirm": true', "end_live_session", "WEBHOOK_LOCAL_ALLOW", "Since 1.24.1 the <code>password</code> of a <code>spice</code>", "Since 1.24.1 the owner's role", "Credentials (1.24.1)", "reverse proxy <code>/proxy/{conn_id}</code>")))
check("1.24.1: the 1.24.0 sentence that names the audit actions is still in the API reference",
      "`stream_end_now`, `stream_stop_relays`, `stream_overlay_create` and `stream_overlay_revoke` (1.24.0)" in _api241)
check("1.24.1: the setting the notes name is the one the code writes and the example file names the allow-list",
      "orphaned_stream_channels" in (ROOT / "database.py").read_text(encoding="utf-8")
      and "WEBHOOK_LOCAL_ALLOW" in (ROOT / "config.py").read_text() and "WEBHOOK_LOCAL_ALLOW" in (ROOT / ".env.example").read_text())

# --- 1.24.0: chat overlay for an OBS browser source ---------------------------------------------------
import overlay_chat as _ov24  # noqa: E402

m24 = re.search(r"### Upgrade notes for 1\.24\.0\n(.*?)(?=\n### Upgrade notes for 1\.23\.1)", text, re.S)
_sec24 = m24.group(1) if m24 else ""
_low24 = _sec24.lower()
check("1.24.0 notes sit directly before the 1.23.1 notes", bool(m24) and text.index("### Upgrade notes for 1.24.0") > text.index("### Upgrade notes for 1.18.0"))
check("1.24.0 has the three groups and a Database, Static files, Rollback and Not tested bullet (exactly one each)",
      all(g in _sec24 for g in ("**For administrators, in short**", "**Breaking changes**", "**Database, static files, rollback and what was not tested**"))
      and all(len(re.findall(rf"^- \*\*{n}\.\*\*", _sec24, re.M)) >= 1 for n in ("Database", "Static files", "Rollback", "Not tested")))
check("1.24.0 states what the token reaches, that it is shown once, hashed and in the fragment, and the broadcast warning",
      all(n in _low24 for n in ("sha-256", "shown once", "after the `#`", "never sends to a server", "broadcast to everyone who can see the video",
                                "stream that is not public", "anonymous post is \"anonymous\"")), "")
check("1.24.0 states the limits the code has",
      f"at most {_ov24.MAX_SOCKETS_PER_TOKEN} sockets per token" in _low24 and f"{_ov24.HISTORY_LIMIT} messages" in _low24
      and f"{int(_ov24.AUTH_TIMEOUT)} seconds" in _low24 and f"({_ov24.QUEUE_MAX} frames)" in _low24 and f"{int(_ov24.SEND_TIMEOUT)} second timeout" in _low24
      and str(_ov24.CLOSE_REFUSED) in _sec24 and "10 in 10 minutes" in _sec24
      and "_OVERLAY_FAIL_LIMIT = (10, 600)" in (ROOT / "server.py").read_text(encoding="utf-8"), "")
check("1.24.0 states the static versions the pages load",
      "`overlay.js` is new at version 3 and `overlay.css` at version 1" in _sec24 and "`stream-overlay-settings.js` is new at version 3" in _sec24
      and "`streams.js` is version 53" in _sec24 and "/static/js/streams.js?v=54" in (ROOT / "static" / "index.html").read_text()
      and "overlay.js?v=3" in (ROOT / "static" / "overlay.html").read_text() and "stream-overlay-settings.js?v=3" in (ROOT / "static" / "index.html").read_text())
check("1.24.0 says the overlay link ends with the credentials, as the calendar link does, and that webhook lines and the history replacement are as the code does",
      all(n in _sec24 for n in ("when an administrator signs the owner out everywhere", "closes their sockets within 30 seconds",
                                "since 1.23.0", "`[hook] name`", "is the whole set the overlay shows"))
      and "overlay_tokens_delete_for_user" in (ROOT / "database.py").read_text(encoding="utf-8")
      and "ends when your password is changed or reset" in (ROOT / "static" / "js" / "stream-overlay-settings.js").read_text(encoding="utf-8")
      and "within 30 seconds" in (ROOT / "docs" / "API.md").read_text(encoding="utf-8"))
check("1.24.0 says what the log checks cover and what they cannot see",
      "finds no token in the log file nor in any record as it was written" in _sec24 and "at its normal INFO level" in _sec24
      and "_overlay_close_tasks" not in (ROOT / "server.py").read_text(encoding="utf-8"))
check("1.24.0 has a Not tested bullet that says no OBS, no browser, no Cloudflare and no real encoder",
      all(n in _low24.split("- **not tested.**")[-1] for n in ("no obs", "chromium", "cloudflare", "real encoder")))
check("1.24.0 says the dock needs to be opened again after sign-in and to replace the link everywhere after Regenerate",
      "open again (or reloaded)" in _sec24.replace("opened again", "open again").replace("(or reloaded)", "(or reloaded)") or "opened again (or reloaded)" in _sec24)
check("1.24.0 notes carry no emoji", not re.search(_EMOJI, _sec24))
check("the README feature section describes the overlay and the dock, and states the broadcast rule",
      "**Chat overlay for OBS.**" in text.split("## What You Get", 1)[1].split("\n## ", 1)[0] and "Custom Browser Docks" in text
      and "Whatever the overlay shows is broadcast to everyone who can see your video" in text)
check("docs/API.md and api-docs.html describe the overlay routes and the socket",
      all(x in t_ for t_ in ((ROOT / "docs" / "API.md").read_text(), (ROOT / "static" / "api-docs.html").read_text())
          for x in ("/api/streams/{id}/overlay", "/ws/overlay", "/overlay/stream/{id}", "4401")))
check("the code has the migration the notes describe: one new table, created if missing, nothing existing rewritten",
      "CREATE TABLE IF NOT EXISTS stream_overlay_tokens" in (ROOT / "database.py").read_text(encoding="utf-8"))
check("robots.txt disallows /overlay", "Disallow: /overlay" in _asyncio23a.run(_server.http_robots_txt(_types23a.SimpleNamespace(host="x.test"))).text)


# --- 1.24.0: the notes are one coherent section (release pass) -----------------------------------------
_short24 = _sec24.split("**For administrators, in short**", 1)[-1].split("**Stream health**", 1)[0]
_short24l = _short24.lower()
check("1.24.0 notes: Database, Static files, Rollback and Not tested are one bullet each",
      all(len(re.findall(rf"^- \*\*{n}\.\*\*", _sec24, re.M)) == 1 for n in ("Database", "Static files", "Rollback", "Not tested")))
check("1.24.0 notes carry no trace of how they were put together",
      not any(p_ in _low24 for p_ in ("built separately", "each part has its own list", "both parts changed", "other lanes", "fix pass", "two groups")))
check("1.24.0 notes: one group per feature, in the order short, health, live streams, overlay, breaking, database",
      [_sec24.find(h_) for h_ in ("**For administrators, in short**", "**Stream health**", "**Live streams (administrators)**", "**Chat overlay**",
                                  "**Breaking changes**", "**Database, static files, rollback and what was not tested**")]
      == sorted(_sec24.find(h_) for h_ in ("**For administrators, in short**", "**Stream health**", "**Live streams (administrators)**", "**Chat overlay**",
                                           "**Breaking changes**", "**Database, static files, rollback and what was not tested**"))
      and "-1" not in str([_sec24.find(h_) for h_ in ("**Stream health**", "**Live streams (administrators)**", "**Chat overlay**")]))
_brk24 = _sec24.split("**Breaking changes**", 1)[-1].split("**Database, static files", 1)[0]
check("1.24.0 notes: the Breaking changes group is one list of bullets and keeps the /ws/overlay ordering note",
      len(re.findall(r"^- ", _brk24, re.M)) >= 2 and not re.search(r"^[A-Z]", _brk24.strip().splitlines()[0]) and "`/ws/overlay` is registered before" in _brk24)
check("1.24.0 in short: who sees health data, the 30 second readings, what End now does, the overlay broadcast and the link as a credential",
      all(n in _short24l for n in (
          "owner and administrators", "stream moderator", "every 30 seconds", "replaces the stream key", "no recording is deleted",
          "broadcast to everyone who can see the video", "is a credential", "regenerate", "revoke", "ends by itself", "no end date of its own",
          "password is changed", "signs the owner out everywhere")),
      str([n for n in ("owner and administrators", "stream moderator", "every 30 seconds", "replaces the stream key", "no recording is deleted",
                       "broadcast to everyone who can see the video", "is a credential", "regenerate", "revoke", "ends by itself",
                       "no end date of its own", "password is changed", "signs the owner out everywhere") if n not in _short24l]))
check("1.24.0 in short is short: at most ten bullets", len(re.findall(r"^- ", _short24, re.M)) <= 10)
check("1.24.0 notes: the overlay audit actions are stated as left out for moderators, and the code leaves them out",
      "`stream_overlay_create`" in _sec24 and "a moderator reads them too" not in _sec24 and "left out for moderators" in _sec24
      and "STREAM_OVERLAY_AUDIT_ACTIONS = (\"stream_overlay_create\", \"stream_overlay_revoke\")" in _srv24
      and "+ LIVE_OPS_AUDIT_ACTIONS + STREAM_OVERLAY_AUDIT_ACTIONS" in _srv24
      and "`stream_overlay_create` and `stream_overlay_revoke` (1.24.0)" in _api24)
_rb_all = _rb240
check("1.24.0 rollback: the overlay tokens and the overlay audit entries are deleted before going back, and the notes say why",
      "DELETE FROM stream_overlay_tokens;" in _rb_all and "would read that owner's chat again" in _rb_all
      and "'stream_overlay_create','stream_overlay_revoke'" in _rb_all and "work again after a later upgrade" not in _rb_all)
check("1.24.0 notes and API docs: the overlay owner routes share a limiter, and the sockets are capped per owner and overall",
      "`overlay_manage`" in _sec24 and "20 a minute per account" in _sec24 and "at most 9 per owner" in _sec24 and "300 on the whole portal" in _sec24
      and "revoking has no limit" in _sec24.lower()
      and "`overlay_manage`" in _api24 and "overlay_manage" in (ROOT / "static" / "api-docs.html").read_text()
      and "_limited(request, \"overlay_manage\"" in _srv24 and _srv24.count("_overlay_manage_rate.allow(") == 1)
check("1.24.0 notes and API docs: at shutdown the overlay refuses new sockets with 503 and the end steps get a bounded wait",
      "stops accepting new chat overlay sockets first" in _sec24 and "waits up to 5 seconds" in _sec24 and "_SHUTDOWN_END_WAIT = 5.0" in _srv24
      and "answered `503` with `Retry-After` while the server is stopping" in _api24
      and "While the server is stopping this answers <code>503</code>" in (ROOT / "static" / "api-docs.html").read_text())
check("1.24.0 README and API docs: the health readings reuse the first page of the existing check, further pages only when MediaMTX reports more than one",
      "no extra call" not in text.lower() and "no extra call" not in _api24.lower()
      and "no extra call" not in (ROOT / "static" / "api-docs.html").read_text().lower()
      and "first page of its answer is reused" in text and "first page of that check's answer is reused" in text
      and "the health check's first page is reused" in _api24 and "the health check's first page is reused" in (ROOT / "static" / "api-docs.html").read_text())
_top24 = text.split("## Contents", 1)[0]
_priv24 = _top24.split("### Privacy by design", 1)[1]
check("1.24.0 README: the opening list names the health panel and the chat overlay, and Privacy by design states what is true for them",
      "stream health panel" in _top24.split("### Privacy by design", 1)[0] and "chat overlay" in _top24.split("### Privacy by design", 1)[0]
      and "SHA-256 hash" in _priv24 and "owner and the administrators" in _priv24 and "everyone who can see the video" in _priv24
      and "gone at a restart" in _priv24)
_g24 = (ROOT / "static" / "guides.html").read_text(encoding="utf-8")
check("1.24.0: the guides page has a chat overlay entry (index link and section) that says the link is a secret and how to add it to OBS",
      'href="#guide-chat_overlay"' in _g24 and 'id="guide-chat_overlay"' in _g24
      and all(n in _g24.split('id="guide-chat_overlay"', 1)[1].split("</section>", 1)[0] for n in (
          "Browser", "Custom Browser Docks", "Regenerate", "broadcast to everyone who can see the video", "password")))


# --- 1.24.0: the pictures of the new features ---------------------------------------------------------
_shots24 = ("stream-health", "admin-live-streams", "overlay-settings", "overlay-page")
_ms24 = (ROOT / "tools" / "make_screenshots.py").read_text(encoding="utf-8")
check("1.24.0 pictures: the screenshot tool defines the four shots and says how the health readings were made",
      all(f'@shot("{n}")' in _ms24 for n in _shots24) and "Pictures of 1.24.0" in _ms24 and "made-up series" in _ms24)
check("1.24.0 pictures: each is a PNG file in docs/screenshots and the README shows it with a caption",
      all((ROOT / "docs" / "screenshots" / f"{n}.png").read_bytes()[:8] == b"\x89PNG\r\n\x1a\n" and f"docs/screenshots/{n}.png" in text for n in _shots24))
check("1.24.0 pictures: the Not tested text says what the pictures did and did not show (a headless Chromium, made-up readings, not OBS)",
      "headless Chromium 156" in _sec24 and "readings in its picture are made up" in _sec24 and "not OBS's embedded browser" in _sec24)


check("1.24.0 pictures: the Live streams caption and the Not tested text say the question wraps inside the table, and the tool fails a picture whose table is wider than its window",
      "The question wraps inside the table, on a row of its own" in text and "runs past the edge of the table" not in text
      and "scrolling sideways; this was seen and left as it is" not in _sec24 and "the tool fails the picture when the table is wider than its window" in _sec24
      and "the question did not wrap" in _ms24)


# --- 1.24.1: libraries served from the portal's own server (vendor lane) ----------------------------------------
m241v = re.search(r"### Upgrade notes for 1\.24\.1\n(.*?)(?=\n### Upgrade notes for 1\.24\.0)", text, re.S)
_sec241v = m241v.group(1) if m241v else ""
_low241v = _sec241v.lower()
check("1.24.1 vendor notes sit directly before the 1.24.0 notes", bool(m241v))
check("1.24.1 vendor notes carry no emoji", not re.search(_EMOJI, _sec241v))
check("1.24.1 vendor notes have the administrators list, a behaviour changes group, Breaking changes and a Not tested paragraph",
      all(g in _sec241v for g in ("**What you will notice**", "**What you should do after upgrading**", "**Breaking changes**", "- **Not tested.**")))
_vend_lib = {"hls.js": "1.5.17", "xterm": "5.3.0", "xterm-addon-fit": "0.8.0", "chart.js": "4.4.7", "highlight.js": "11.12.0",
             "marked": "18.3.0", "dompurify": "3.5.0", "novnc": "1.4.0"}
check("1.24.1 vendor: the notes name every library with the version in its vendored README and the Third-Party table lists it",
      all(v in _sec241v and f"static/vendor/{d}/" in text and f"{v} (vendored)" in (ROOT / "static" / "vendor" / d / "README.md").read_text(encoding="utf-8")
          for d, v in _vend_lib.items())
      and all(re.search(rf"\| \[[^\]]+\]\([^)]+\) {re.escape(v)} \|[^\n]*static/vendor/{re.escape(d)}/", text) for d, v in _vend_lib.items()))
for name, needles in {
    "the CDN is gone from the pages and the policy, and says what a custom page will notice": (
        "no longer come from a cdn", "removed from `script-src`, `style-src` and `font-src`", "custom page", "no host is added"),
    "what still contacts other hosts": ("youtube", "stun_server", "push services", "github releases api", "cloudflare address list"),
    "where the files came from": ("registry.npmjs.org", "sha512", "sha256 of every file", "unchanged"),
    "the three floating versions and the two libraries that most likely did not load before": (
        "marked.min.js", "qrcode@1.5.3", "build/", "inferred from the package", "not compared with what the cdn served"),
    "Chart.js lost its integrity attribute": ("integrity attribute", "sha384"),
    "what was run in a browser and what was not": ("headless chromium", "offline flags", "not proven", "54 vendored files", "not part of the repository"),
    "rollback and no database change": ("no setting, `.env` entry, command or database change", "1.24.0 starts on the migrated database"),
}.items():
    check(f"1.24.1 vendor states: {name}", all(n in _low241v for n in needles), str([n for n in needles if n not in _low241v]))
check("1.24.1 vendor: the README no longer says the pages load libraries from the CDN, and the Privacy and Security bullets name what is true",
      "from the jsDelivr CDN rather than" not in text and "from `cdn.jsdelivr.net` instead of from your server" not in text
      and "A browser that blocks `cdn.jsdelivr.net`" not in text and "names no CDN" in text and "static/vendor/" in text.split("\n## Security\n", 1)[1].split("\n## Backups", 1)[0])
check("1.24.1 vendor: the download sizes the notes state are the sizes of the files",
      "hls.js 414 KB" in _sec241v and (ROOT / "static/vendor/hls.js/hls.min.js").stat().st_size // 1000 == 413
      and "Chart.js 206 KB" in _sec241v and (ROOT / "static/vendor/chart.js/chart.umd.js").stat().st_size // 1000 == 205
      and "noVNC 547 KB over 45 requests" in _sec241v
      and sum(f.stat().st_size for f in (ROOT / "static/vendor/novnc").rglob("*.js")) // 1000 == 547
      and sum(1 for f in (ROOT / "static/vendor/novnc/core").rglob("*.js")) + sum(1 for f in (ROOT / "static/vendor/novnc/vendor").rglob("*.js")) == 45)
check("1.24.1 vendor: the notes' claim that the dashboard's QR script is gone and no QR library was added holds",
      "qrcode" not in (ROOT / "static" / "index.html").read_text(encoding="utf-8").lower() and not (ROOT / "static" / "vendor" / "qrcode").exists())
# --- 1.24.1: proxied pages and the portal origin (proxyorigin lane) ------------------------------
import proxy_origin as _po241  # noqa: E402

m241 = re.search(r"### Upgrade notes for 1\.24\.1\n(.*?)(?=\n### Upgrade notes for 1\.24\.0)", text, re.S)
_sec241 = m241.group(1) if m241 else ""
_low241 = _sec241.lower()
_srv241 = (ROOT / "server.py").read_text(encoding="utf-8")
check("1.24.1 notes sit directly before the 1.24.0 notes", bool(m241))
check("1.24.1 notes carry no emoji", not re.search(_EMOJI, _sec241))
for name, needles in {
    "a Breaking changes group, behaviour that stays, trusted marks, known gaps and Not tested": (
        "**breaking changes**", "*what stays as it was*", "*trust marks (superadmin)*", "*known and not changed*", "- **not tested.**"),
    "the loss list: storage, cookies, service workers, nested frames": (
        "no local storage", "no `document.cookie`", "no service workers", "no frames inside"),
    "the cookie finding and what fixes it": ("no cookie of any kind", "separate host name", "chromium 156"),
    "the credential in the address": ("signed path segment", "6 hours", "removed from logs", "not to your network address"),
    "the notice": ("asked once", "continue and cancel", "bearer token or api key is not asked"),
    "the seat belt is not a wall": ("seat belt, not a wall", "without a `referer`"),
    "every caller considered": ("the portal's own pages", "embedded browser", "/api/push/", "obs", "api clients"),
    "cookies and Clear-Site-Data": ("clear-site-data", "any letter case", "dot segment"),
    "marks and audit": ("connection.proxy_trust", "shared web connections", "ignores what 1.24.1 added"),
    "known gaps": ("websocket sockets", "sandboxed popup"),
    "Not tested names the browsers": ("firefox, safari", "roughly 25 applications"),
}.items():
    check(f"1.24.1 states: {name}", all(n in _low241 for n in needles), str([n for n in needles if n not in _low241]))
check("1.24.1: the facts stated are the ones in the code (sandbox text, 6 hours, routes, audit actions)",
      _po241.ISOLATED_SANDBOX == "sandbox allow-scripts allow-forms allow-popups allow-downloads allow-modals"
      and _po241.CAP_TTL_SECONDS == 6 * 3600 and "/api/admin/connections/{id}/proxy-trust" in _srv241
      and '"connection.proxy_trust"' in _srv241 and "/api/connections/{id}/notice" in _srv241
      and '"clear-site-data"' in _srv241)
_api241 = (ROOT / "docs" / "API.md").read_text(encoding="utf-8")
_apih241 = (ROOT / "static" / "api-docs.html").read_text(encoding="utf-8")
check("1.24.1: every new route is in the API reference and on the API page",
      all(r in _api241 and r in _apih241 for r in ("/api/connections/{id}/notice", "/api/admin/proxy-trust-connections",
                                                     "/api/admin/connections/{id}/proxy-trust")))
check("1.24.1: the share dialog says what a sandbox takes away",
      "share-web-isolation-note" in (ROOT / "static" / "index.html").read_text(encoding="utf-8")
      and "service workers" in (ROOT / "static" / "index.html").read_text(encoding="utf-8"))
_ucjs241 = (ROOT / "static" / "js" / "user-connections.js").read_text(encoding="utf-8")
_idx241 = (ROOT / "static" / "index.html").read_text(encoding="utf-8")
check("1.24.1: the share dialog does not call an administrator's trusted web connection sandboxed, and the notes say so",
      'id="share-web-trusted-note"' in _idx241 and "is not sandboxed" in _idx241 and "share-web-trusted-note" in _ucjs241
      and "user-connections.js?v=63" in _idx241 and "`user-connections.js` v62" in _sec241
      and "not sandboxed" in _low241 and "byte for byte" in _low241)
check("1.24.1: the README feature text names the isolation", "runs in an opaque-origin sandbox" in text)
check("1.24.1: the notes say the portal keeps an isolated page's cookies, what ends them and what still breaks",
      all(n in _low241 for n in ("kept by the portal", "stored on the server", "sign out", "share ends", "restarts", "6 hours without a request",
                                 "`document.cookie` does not work", "4096 bytes", "60 cookies", "at most 40 jars", "the portal at most 500", "single sign-on across subdomains"))
      and "a login that relies on a cookie is not kept" not in _low241
      and _po241.CAP_TTL_SECONDS == 6 * 3600 and "_isolated_jars" in _srv241
      and "MAX_COOKIES = 60" in _srv241 and "MAX_VALUE_LEN = 4096" in _srv241 and "MAX_JARS = 500" in _srv241 and "MAX_PER_USER = 40" in _srv241)
check("1.24.1: the notes say a path that starts with ~ is the application's own and only the minted shape is a credential",
      "paths that start with `~`" in _low241 and "exact" in _low241 and "~pc1." in _sec241 and _po241.CAP_PREFIX == "~pc1."
      and _po241.is_capability(_po241.mint("s" * 32, user_id=1, token_id="t", conn_uuid="c"))
      and not _po241.is_capability("~alice"))


# --- 1.24.1: privacy lane --------------------------------------------------------------------------------
import inspect as _inspect241  # noqa: E402
import connection_health as _ch241  # noqa: E402
import database as _db241  # noqa: E402

m241 = re.search(r"### Upgrade notes for 1\.24\.1\n(.*?)(?=\n### Upgrade notes for 1\.24\.0)", text, re.S)
_sec241 = m241.group(1) if m241 else ""
_low241 = _sec241.lower()
check("1.24.1 privacy notes sit directly before the 1.24.0 notes", bool(m241))
check("1.24.1 privacy notes carry no emoji", not re.search(_EMOJI, _sec241))
check("1.24.1 privacy notes have Breaking changes, Behaviour changes, Database and Not tested",
      all(h in _sec241 for h in ("**Breaking changes**", "**What you will notice**", "- **Database.**", "- **Not tested.**")))
_srv241 = (ROOT / "server.py").read_text(encoding="utf-8")
check("1.24.1: the health-dot window stated is the one the code uses and the notes name the owner's own pin",
      _ch241.RECENT_DAYS == 7 and "last 7 days" in _sec241 and "owner's own pin" in _sec241
      and "owner_health_qualified_ids" in _inspect241.getsource(_ch241.Monitor.statuses_for))
check("1.24.1: the notification batch stated is the one in the code",
      "batches of 500" in _sec241 and _inspect241.signature(_db241.Database.withdraw_stream_notifications).parameters["batch"].default == 500)
check("1.24.1: the notes say the migration marks reactions once, name the settings row and the column",
      "reaction_anonymous_marked" in _sec241 and "chat_reactions.anonymous" in _sec241
      and "reaction_anonymous_marked" in (ROOT / "database.py").read_text(encoding="utf-8")
      and "ADD COLUMN anonymous INTEGER DEFAULT 0" in (ROOT / "database.py").read_text(encoding="utf-8"))
check("1.24.1: the notes' moderation decision is the one in the code (rankless on anonymous posts for non-staff, timeouts silence)",
      "_rankless_on_anonymous" in _srv241 and "as the range prune already treated them" in _sec241
      and "does not bind the stream's owner or an administrator either" in _sec241
      and "no longer ends the author's voice call at that moment" in _sec241
      and "if not _rankless_on_anonymous(user_role, msg_anon):\n                            await _voice_drop_for_penalty(target_user_id, channel)" in _srv241
      and "_penalty_in_force" in _srv241 and "_penalty_in_force(channel, user_id, user_role)" in _srv241.split("async def _chat_member_blocked")[1][:3000] and "does depend on the existing penalty" in _sec241)
check("1.24.1: the notes say the chat read check skips the owner and administrators, and the code does",
      "skips the stream's owner and administrators" in _sec241
      and "A stream ban never applies to the stream's owner or an administrator (_stream_read_allowed" in _srv241)
_am241 = _srv241.split("async def apply_automod")[1].split("if not automod_result:")[0]
check("1.24.1: the notes say the automod answer for an overrun names no rule and what a member can still infer, and the code names none",
      "with no rule name" in _sec241 and "What a member can still infer" in _sec241
      and "rule_name" not in _am241 and '"Message blocked by auto-moderation"' in _am241)
check("1.24.1: the notes say plain-mode proxied pages carry no origin for a grantee and browser mode is unchanged, and the code does",
      "`var TO`, `var FO`" in _sec241 and "/proxy/{id}/~/path" in _sec241 and "What this does not hide" in _sec241
      and "shared_viewer = bool(connection.get(\"shared\"))" in _srv241 and "own_alias" in _srv241
      and "origin_hidden = shared_viewer and not browser_mode" in _srv241
      and (ROOT / "tests" / "test_proxy_origin_hidden.py").exists())
check("1.24.1: the notes name the driver logger level and the logger sets it",
      "held at INFO" in _sec241 and 'logging.getLogger("aiosqlite").setLevel(logging.INFO)' in (ROOT / "logger.py").read_text(encoding="utf-8"))
check("1.24.1: the notes tell operators to purge the whole edge cache, not only the thumbnails",
      "purge the whole cache of the site once after upgrading" in _sec241 and 'private, no-store' in _sec241)
check("1.24.1: the notes describe the static-route guard, the spellings it refuses and what the code does about them",
      "nothing under `/static/uploads/` is served by any route but its own" in _sec241
      and "gets `404` from a guard in front of the plain static route" in _sec241
      and "is refused with `400` for every upload" not in _sec241 and "is the only spelling that is answered" not in _sec241
      and "static_uploads_guard_middleware" in _srv241 and "static_uploads_guard_middleware]" in _srv241.replace("\n", "").replace(" ", "")
      and "relative_to(uploads_root)" in _srv241)
check("1.24.1: the upload notes do not claim avatar files exist under static/uploads (avatars are a database setting)",
      "avatars" not in _sec241 and "avatars too" not in (ROOT / "docs" / "API.md").read_text(encoding="utf-8")
      and "def set_avatar" in (ROOT / "database.py").read_text(encoding="utf-8"))
check("1.24.1: the notes say what the browser page shows and that browser mode still shows addresses",
      "name in the address bar" in _sec241 and "browser mode" in _sec241 and "does not hide" in _sec241)
check("1.24.1: the notes say an open page and a sent push keep notifications, and the automod answer is documented",
      "reloaded" in _sec241 and "not recalled" in _sec241 and "automod_unchecked" in _sec241
      and "since 1.24.1" in (ROOT / "docs" / "API.md").read_text(encoding="utf-8")
      and "since 1.24.1" in (ROOT / "static" / "api-docs.html").read_text(encoding="utf-8"))
check("1.24.1: the notes say a chat attachment keeps only an allowed extension, and the code keeps one only from that list",
      "keeps its file extension only when the extension is on the allowed list" in _sec241 and "<random>.bin" in _sec241
      and "ext if (ext in ALLOWED_EXTENSIONS" in _srv241)


# --- 1.24.1 final review: the address of an isolated page is a copyable credential; emotes are public by design -----------
_m241r = re.search(r"### Upgrade notes for 1\.24\.1(.*?)(?=\n### |\n## |\Z)", text, re.S)
_sec241r = _m241r.group(1) if _m241r else ""
_low241r = _sec241r.lower()
check("1.24.1: the notes do not claim a copied isolated address fails elsewhere; they say it works from any network until it ends",
      "only from your address" not in _low241r and "to another network does not work" not in _low241r
      and "from any network" in _low241r and "treat the address as a password" in _low241r
      and _po241.CAP_TTL_SECONDS == 6 * 3600 and "address" not in _inspect241.signature(_po241.verify).parameters
      and "address" not in _inspect241.signature(_po241.mint).parameters)
_about241r = (ROOT / "static" / "about.html").read_text(encoding="utf-8")
_api241r = (ROOT / "docs" / "API.md").read_text(encoding="utf-8")
_apihtml241r = (ROOT / "static" / "api-docs.html").read_text(encoding="utf-8")
check("1.24.1: every place that says uploads are for signed-in members names the exception for custom emotes",
      "emotes" in _low241r and "public by design" in _low241r and "public by design" in _about241r.lower()
      and "public by design" in text.lower().split("\n## security\n")[1][:6000] and "public by design" in _api241r.lower()
      and "public by design" in _apihtml241r.lower() and "every answer of /static/uploads" not in (_about241r + _api241r + _apihtml241r + text).lower())
check("1.24.1: the notes say a browser-mode connection's stored headers go only to its own site, and the code decides by origin",
      "sent only to the connection's own site" in _low241r and "`~http`" in _sec241r and "unencrypted" in _low241r
      and "send_secrets" in _srv241 and "configured_origin" in _srv241)
check("1.24.1: the notes say a linked uploads folder keeps working, and the route accepts a file inside the folder's own resolved location",
      "symbolic link to another disk keeps working" in _sec241r and 'rel_path.partition("/")' in _srv241)

# --- 1.24.2 documentation: what the 1.24.1 notes did not say (E5, E14, E25, E39, E33, E48) -------------------------
_sec_e = _sec241r
_sec_e_cookies = _sec_e.split("- **Cookies are kept by the portal, not by the browser", 1)[-1].split("\n- **", 1)[0]
_sec_e_security = text.split("\n## Security\n", 1)[1].split("\n## ", 1)[0]
_e5 = "sites opened in one browser-mode connection can read each other's signed-in pages"
check("E5: the 1.24.1 notes, the Security list and the About page say sites of one browser-mode connection read each other's signed-in pages",
      _e5 in _sec_e_cookies.lower() and _e5 in _sec_e_security.lower() and _e5 in _about241r.lower()
      and "later feature" in _sec_e_cookies.lower())
_sec_e_after = _sec_e.split("**What you should do after upgrading**", 1)[-1].split("**Breaking changes**", 1)[0]
_sec_e_stale = _sec_e.split("- **A stale isolated page finds its way back.**", 1)[-1].split("\n- **", 1)[0]
check("E14: the stale-page entry and the upgrade steps say a tab open at upgrade has no capability and must be reloaded",
      "already open on a shared web connection when 1.24.1 was installed" in _sec_e_stale and "no capability" in _sec_e_stale
      and "reload proxied tabs after upgrading" in _sec_e_after.lower() and "reload proxied tabs after upgrading" in _sec_e_stale.lower())
_sec_e_rb = _sec_e.split("- **Rollback.**", 1)[-1].split("- **Not tested.**", 1)[0]
check("E25: the Rollback bullet names the stored headers, the cookie-less sign-out, the trust columns in answers and the open ~/x tab",
      all(n in _sec_e_rb for n in ("`auth_header` and `extra_headers` to every site again", "a cookie-less `POST /logout` deletes the cookie again",
                                   "`proxy_trusted_fp` and `proxy_trusted_by`", "asks its upstream for `~/x`")))
_sec_e_libs = _sec_e.split("- **Page scripts no longer come from a CDN.**", 1)[-1].split("\n- **", 1)[0]
check("E39: the libraries bullet and the Security list say the GitHub page's README images are fetched from their hosts, and the page-view sentence is about the libraries",
      "the github page" in _sec_e_libs.lower() and "every image host" in _sec_e_libs.lower()
      and "every image host that a repository's readme names" in _sec_e_security.lower()
      and "loading the libraries no longer tells a third party" in _sec_e_security.lower()
      and "a page view no longer tells a third party" not in text.lower())
_voice_line = [l for l in text.split("\n") if l.startswith("Voice rooms hold at most 8 people")]
_apimd_e = (ROOT / "docs" / "API.md").read_text(encoding="utf-8")
_exc = "a timeout that a stream owner or stream mod placed through an anonymous post does not end a running call"
check("E48: the voice paragraph, docs/API.md and the API page name the exception for a timeout placed through an anonymous post",
      len(_voice_line) == 1 and _exc in _voice_line[0].lower() and _exc in _apimd_e.lower()
      and _exc in re.sub(r"</?code>", "", _apihtml241r).lower())
check("E48: the join sentence names administrators and global moderators, and the stale 'not tested' voice clause is gone",
      "the stream's owner, its stream mods, administrators and global moderators are let in as always" in _sec_e.lower()
      and "neither was a voice call" not in text)
check("E33: the notes say a bearer token or API key client of an isolated connection gets no upstream Set-Cookie",
      "program clients (a bearer token or an api key) of an isolated connection receive no upstream `set-cookie`" in _sec_e_cookies.lower()
      and "keep the cookies themselves" in _sec_e_cookies.lower())

# --- 1.24.2 documentation: the 1.19.0 notes (149, 150) ----------------------------------------------------------------
_m119 = re.search(r"### Upgrade notes for 1\.19\.0\n(.*?)(?=\n### Upgrade notes for 1\.20\.0|\n## )", text, re.S)
_sec119 = _m119.group(1) if _m119 else ""
_rb119 = _sec119.split("- **Rollback.**", 1)[-1].split("\n- **", 1)[0]
_db119 = _sec119.split("- **Database.** Added automatically", 1)[-1].split("\n- **", 1)[0]
check("149: the 1.19.0 Rollback bullet says 1.18.0 has no /sw.js or manifest route, so a registered worker gets a 404, and that clearing site data removes it",
      "no `/sw.js`" in _rb119 and "`/manifest.webmanifest`" in _rb119 and "404" in _rb119 and "clearing the site data" in _rb119.lower())
_db_py = (ROOT / "database.py").read_text(encoding="utf-8")
check("150: the 1.19.0 Database bullet lists the index and the announced_at column that database.py creates",
      "idx_push_subscriptions_user" in _db119 and "announced_at" in _db119 and "one `CREATE INDEX IF NOT EXISTS`" in _db119
      and "idx_push_subscriptions_user ON push_subscriptions" in _db_py and "announced_at TEXT" in _db_py
      and "one `ALTER TABLE ... ADD COLUMN` and three `CREATE TABLE IF NOT EXISTS` statements, each repeatable" not in _db119)

# --- 181: the head probe is exempt from the free-space margin ------------------------------------------------------------
import vod_play as _vod_play_181
_apimd_181 = (ROOT / "docs" / "API.md").read_text(encoding="utf-8")
_srv_181 = (ROOT / "server.py").read_text(encoding="utf-8")
_probe_src_181 = _srv_181.split("async def _vod_session_probe_head(", 1)[1].split("\nasync def ", 1)[0]
_play_181 = _apimd_181.split("#### GET /api/vods/play/{path}.mp4", 1)[1].split("\n---\n", 1)[0]
check("181: docs/API.md says the head probe (256 KB, HEAD_BYTES) is exempt from the free-space margin that playback jobs keep, and the code agrees",
      _vod_play_181.HEAD_BYTES == 256 * 1024 and "VOD_PLAY_FREE_MARGIN_BYTES" not in _probe_src_181 and "min_free" not in _probe_src_181
      and "the first-bytes probe of a session (`HEAD_BYTES`, 256 KB per chunk) is exempt from that margin" in _play_181)

# --- 51: the PROBE_BLOCK_STRIKES comment in .env.example describes stored blocks ----------------------------------------
_env_51 = (ROOT / ".env.example").read_text(encoding="utf-8")
_probe_51 = _env_51.split("# Optional (off by default): block clients requesting scanner-only paths", 1)[1].split("# PROBE_BLOCK_STRIKES=0", 1)[0]
_probe_51 = re.sub(r"\s*\n#\s*", " ", _probe_51)
_srv_51 = (ROOT / "server.py").read_text(encoding="utf-8")
check("51: the .env.example comment says probe blocks are stored, temporary, longer on a repeat, listed in the admin blocked-IP list and survive a restart",
      "held in memory" not in _probe_51 and "not listed" not in _probe_51 and "restart the portal to" not in _probe_51
      and "stored in the database" in _probe_51 and "listed in the blocked-IP list" in _probe_51
      and "survives a restart" in _probe_51 and "longer after each repeat" in _probe_51 and "server.py unblock" in _probe_51
      and "_persist_probe_ban" in _srv_51 and '"probe"' in _srv_51.split("async def _persist_probe_ban(", 1)[1][:400])

# --- 1.24.2 documentation of what the other lanes built (docs-other-lanes) --------------------------------------------
_d_apimd = (ROOT / "docs" / "API.md").read_text(encoding="utf-8")
_d_apihtml = re.sub(r"</?(?:code|strong|em)>", "", (ROOT / "static" / "api-docs.html").read_text(encoding="utf-8"))
_d_notes = _sec241r
_d_403 = _d_notes.split("- **Some calls from a proxied page now answer `403`.**", 1)[-1].split("\n- **", 1)[0]
check("E7: the 403 bullet, docs/API.md and the API page say a cookie-carrying state change from another hostname of the portal's own domain is refused, and that sibling subdomains must not host member content",
      "another hostname of the portal's own domain" in _d_403 and "sibling subdomain" in _d_403.lower()
      and "`HOSTNAME` and `STREAM_HOSTNAME`" in _d_403 and "Cross-site request refused" in _d_403
      and "must not host content that members control" in _d_403
      and "another hostname of the portal's own domain" in _d_apimd.split("A login POST that the browser marks cross-site", 1)[1][:1200]
      and "another hostname of the portal's own domain" in _d_apimd.split("**Proxied pages (1.24.1).**", 1)[1][:4000]
      and "another hostname of the portal's own domain" in _d_apihtml.split("Isolated pages are served at /proxy/{id}/~pc1.{token}/", 1)[1][:3500])

_d_cap = _d_notes.split("- **The address of an isolated page holds a credential.**", 1)[-1].split("\n- **", 1)[0]
check("E34: the capability bullet, docs/API.md and the API page say the body of the address is encrypted, holds no readable id, is longer, and that pages open at upgrade need one reload",
      "the body of the credential is encrypted" in _d_cap and "cannot read a member id, a session id or a connection id" in _d_cap
      and "about 40 characters longer" in _d_cap and "needs one reload" in _d_cap
      and "an encrypted, signed path segment" in _d_apimd.split("**Proxied pages (1.24.1).**", 1)[1][:1500]
      and "an encrypted, signed path segment" in _d_apihtml.split("Isolated pages are served at /proxy/{id}/~pc1.{token}/", 1)[1][:400])

_d_cors = _d_notes.split("- **Isolated pages can make credentialed requests to their own address.**", 1)[-1].split("\n- **", 1)[0] \
    if "- **Isolated pages can make credentialed requests to their own address.**" in _d_notes else ""
check("E31: the notes, docs/API.md and the API page say what an isolated page can do with credentialed requests: its own address only, Allow-Origin null, Vary: Origin, cookies kept by the portal, session cookie never sent on",
      "Access-Control-Allow-Origin: null" in _d_cors and "Vary: Origin" in _d_cors and "the portal session cookie is never sent to the connection" in _d_cors
      and "without a valid capability" in _d_cors and "SignalR" in _d_cors
      and "Access-Control-Allow-Origin: null" in _d_apimd.split("**Proxied pages (1.24.1).**", 1)[1][:5200]
      and "Vary: Origin" in _d_apimd.split("**Proxied pages (1.24.1).**", 1)[1][:5200]
      and "Access-Control-Allow-Origin: null" in _d_apihtml.split("Isolated pages are served at /proxy/{id}/~pc1.{token}/", 1)[1][:4500])

_d_stale = _d_notes.split("- **A stale isolated page finds its way back.**", 1)[-1].split("\n- **", 1)[0]
check("E2: the stale-page entry, docs/API.md and the API page say a page left open after its address expired reloads in the embedded browser and shows 'This page expired. Reload the tab.' in a plain tab",
      "A page left open in an isolated tab or in the embedded browser stops working after its address expires (6 hours or sign-out)" in _d_stale
      and "makes the embedded browser reload the tab at the same page" in _d_stale and "This page expired. Reload the tab." in _d_stale
      and "only when `/api/me` answers `401`" in _d_stale
      and "This page expired. Reload the tab." in _d_apimd.split("**Proxied pages (1.24.1).**", 1)[1][:6500]
      and "This page expired. Reload the tab." in _d_apihtml.split("Isolated pages are served at /proxy/{id}/~pc1.{token}/", 1)[1][:5200])

_d_budget = text.split("- **Disk budget.** The recordings folder has a total budget", 1)[-1].split("\n- **", 1)[0]
_d_retention = _d_apimd.split("`recording_max_total_mb` (default `2048`, `0` = no limit, at most 10000000) is the budget", 1)[-1].split("**Auth**", 1)[0]
_d_retention_html = _d_apihtml.split("recording_max_total_mb (default 2048, 0 = no limit, at most 10000000) is the budget", 1)[-1].split("Response Example", 1)[0]
check("163: the disk budget bullet, docs/API.md and the API page say a running recording re-checks the budget and floor every 1 MB and overshoots by about 1 MB, and no longer name 50 MB",
      all("about 1 MB" in t and "recording truncated: size limit reached" in t and "50 MB" not in t for t in (_d_budget, _d_retention, _d_retention_html)))

_d_push = _d_apimd.split("`PUT /api/admin/push` takes any of", 1)[-1][:1400]
_d_push_html = _d_apihtml.split("PUT takes any of enabled, allowed_hosts", 1)[-1][:1200]
check("154: docs/API.md and the API page say a bearer client may send allowed_hosts unchanged, a changed list still needs a browser session, and an invalid host answers 400",
      all("unchanged" in t and "an invalid host name answers `400`".replace("`", "") in t.replace("`", "") for t in (_d_push, _d_push_html)))

_d_tok = _d_apimd.split("#### GET /api/tokens", 1)[1].split("#### GET /api/me/sessions", 1)[0]
_d_tok_html = _d_apihtml.split("/api/tokens List active tokens", 1)[1].split("Sessions", 1)[0] if "/api/tokens List active tokens" in _d_apihtml else ""
_d_tok_html = re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", _d_apihtml.split('<span class="endpoint-path">/api/tokens</span>', 1)[1].split("<!-- Sessions -->", 1)[0]))
check("9: docs/API.md and the API page say GET /api/tokens returns session_id and POST /api/token/revoke accepts it for the caller's own tokens, with the full token id still working",
      all("session_id" in t and "own tokens only" in t and "full token id still works" in t and "404" in t for t in (_d_tok, _d_tok_html)))

# --- 1.24.2: the release notes of the fix release, checked against the code they describe -------------------------------
_m242 = re.search(r"### Upgrade notes for 1\.24\.2\n(.*?)(?=\n### Upgrade notes for 1\.24\.1\n)", text, re.S)
_s242 = _m242.group(1) if _m242 else ""
check("1.24.2 notes sit directly before the 1.24.1 notes and open with one sentence that calls it a fix release of about 120 fixes",
      bool(_m242) and _s242.lstrip().split("\n", 1)[0].startswith("1.24.2 is a fix release: about 120 small fixes")
      and "optional member uploads in backup archives" in _s242.lstrip().split("\n", 1)[0])
_heads242 = ["\n**Breaking changes**\n", "\n**What you will notice**\n", "\n**Uploads in backups**\n", "\n**Database**\n", "\n**Rollback**\n", "\n**Not tested**\n"]
check("1.24.2 notes: Breaking changes, What you will notice, Uploads in backups, Database, Rollback and Not tested, once each and in that order",
      all(_s242.count(h) == 1 for h in _heads242) and [_s242.index(h) for h in _heads242] == sorted(_s242.index(h) for h in _heads242))
check("1.24.2 notes: no emoji and no lane named",
      not re.search(_EMOJI, _s242) and not re.search(r"\blane\b", _s242, re.I))
_notice242 = _s242.split("\n**What you will notice**\n", 1)[1].split("\n**Uploads in backups**\n", 1)[0] if _m242 else ""
check("1.24.2 notes: What you will notice is grouped by the six areas",
      all(g in _notice242 for g in ("*Proxied pages and the embedded browser*", "*Sign-in, sessions and API keys*", "*Connections*", "*Chat and moderation*",
                                    "*Streams and VOD*", "*Alerts, webhooks and push*", "*Admin pages*")))
_srv242 = (ROOT / "server.py").read_text(encoding="utf-8")
_bm242 = (ROOT / "backup_manager.py").read_text(encoding="utf-8")
_am242 = (ROOT / "automod.py").read_text(encoding="utf-8")
check("1.24.2 notes: the numbers stated are the ones in the code (50 live API keys, 30 session calls a minute with Retry-After 10, 20 voice frames in 10 seconds, "
      "100 regex patterns, 1.1 times the uploads, 5 seconds for a link preview name, 4 password hashes at once)",
      "API_KEYS_PER_USER = 50" in _srv242 and "50 live API keys" in _s242 and "_SESSION_REVOKE_LIMIT = 30" in _srv242 and "30 calls in a minute" in _s242
      and "VOICE_MOD_LIMIT = 20" in _srv242 and "VOICE_MOD_WINDOW = 10.0" in _srv242 and "20 `voice_kick`" in _s242 and "in 10 seconds" in _s242
      and "REGEX_MAX_PATTERNS = 100" in _am242 and "at most 100 patterns" in _s242
      and "UPLOADS_SPACE_FACTOR = 1.1" in _bm242 and "1.1 times the size of the uploads folder" in _s242
      and "_LINK_PREVIEW_DNS_TIMEOUT = 5.0" in _srv242 and "longer than 5 seconds to resolve" in _s242
      and "PASSWORD_HASH_WORKERS = 4" in (ROOT / "auth.py").read_text(encoding="utf-8") and "at most 4 at a time" in _s242)
check("1.24.2 notes: the restore command line is the one in the code, and the notes say 1.24.1 cannot restore an archive with uploads",
      all(f in _srv242 for f in ('"--with-uploads"', '"--uploads-into"', '"--overwrite"')) and all(f in _s242 for f in ("`--with-uploads`", "`--uploads-into DIR`", "`--overwrite`"))
      and "cannot be restored by 1.24.1 or earlier" in _s242 and "otherwise the command exits with 2" in _s242)
_db242 = _s242.split("\n**Database**\n", 1)[1].split("\n**Rollback**\n", 1)[0] if _m242 else ""
check("1.24.2 notes: the Database item names the one index and the two settings rows that the code has, and says no column or table is added",
      "idx_tokens_ip" in (ROOT / "database.py").read_text(encoding="utf-8") and "`idx_tokens_ip`" in _db242
      and "`backup_include_uploads`" in _db242 and "VOD_PART_REVISIT_KEY = \"vod_part_revisit\"" in _srv242 and "`vod_part_revisit`" in _db242
      and "No column and no table is added" in _db242 and "there is no trigger" in _db242)
_loaded242 = {}
for _f, _v in re.findall(r"`([a-z-]+\.js)` v(\d+)", _db242):
    _loaded242[_f] = _v
check("1.24.2 notes: every script version the Static files item states is the one the pages load",
      len(_loaded242) >= 9 and all(f"/{_f}?v={_v}" in "".join(p.read_text(encoding="utf-8") for p in (ROOT / "static").glob("*.html"))
                                   or (_f in MOVED_ON_1_25_0 and f"/{_f}?v={MOVED_ON_1_25_0[_f]}" in "".join(p.read_text(encoding="utf-8") for p in (ROOT / "static").glob("*.html")))
                                   for _f, _v in _loaded242.items()),
      str(_loaded242))
_rb242 = _s242.split("\n**Rollback**\n", 1)[1].split("\n**Not tested**\n", 1)[0] if _m242 else ""
check("1.24.2 notes: Rollback names the encrypted address, the activity log cut to 50, the refused archive with uploads and the trust marks",
      all(n in _rb242 for n in ("needs a reload", "cut back to 50 rows", "refused by the 1.24.1 `restore-archive`", "Trust marks")))
_sec242 = text.split("## Security", 1)[1].split("## Backups and Rollback", 1)[0]
_bk242 = text.split("## Backups and Rollback", 1)[1].split("### Upgrade notes for 1.10.8", 1)[0]
check("1.24.2: the Security list says the isolated address is encrypted, and the Backups section describes the uploads setting and the restore flags",
      "address of an isolated page is encrypted" in _sec242 and "**Include member uploads**" in _bk242 and "--uploads-into" in _bk242
      and "uploads` is now a part of the archive" not in _bk242 and "Include member uploads" in text.split("docs/screenshots/admin-backups.png", 1)[1][:400])
_a242 = (ROOT / "docs" / "API.md").read_text(encoding="utf-8")
_h242 = (ROOT / "static" / "api-docs.html").read_text(encoding="utf-8")
check("1.24.2: docs/API.md and the API page carry the new fields and answers (granted_service_expiry, unread_mentions, include_uploads, uploads_estimate, uploads_note, "
      "the 50 key cap, the session limit, the invalid host key fingerprint)",
      all(n in t for t in (_a242, _h242) for n in ("granted_service_expiry", "unread_mentions", "include_uploads", "uploads_estimate", "uploads_note", "You already have 50 active API keys",
                                                      "Retry-After: 10", "Invalid host key fingerprint", "Invalid message_id", "does not resolve within 5 seconds")))

# --- 1.24.2: the address bar of the embedded browser is a convenience, not a security indicator --------------------------
_bro242 = (ROOT / "static" / "browser.html").read_text(encoding="utf-8")
_abt242 = (ROOT / "static" / "about.html").read_text(encoding="utf-8")
_gui242 = (ROOT / "static" / "guides.html").read_text(encoding="utf-8")
_LIMIT = "convenience, not a security indicator"
_CASES = ("a page that reports an address on another site than the one the portal requested, and a page that does not answer the portal "
          "(an image, plain text, a file, or a page that stops the portal's script)")
_ABOUT_LIMIT = "check a site's identity by opening it in a real browser tab before entering a password"
_bar_docs = {"Security list": _sec242, "upgrade notes": _s242, "embedded browser section": text.split("## What You Get", 1)[1].split("## Screenshots", 1)[0],
             "About page": _abt242, "guides": _gui242, "tag title": _bro242}
check("1.24.2: the README (Security list, embedded browser section, upgrade notes), the About page, the guides and the tag's title all say the address bar is not a security indicator "
      "and to check the site's identity in a real browser tab",
      all(_LIMIT in v and "real browser tab" in v for v in _bar_docs.values())
      and all(_ABOUT_LIMIT in v for k, v in _bar_docs.items() if k != "tag title"), [k for k, v in _bar_docs.items() if _LIMIT not in v])
check("1.24.2: every place that describes the marking lists the two cases in the same words (README Security list, embedded browser section and notes, About page, guides, both tag titles)",
      all(_CASES.lower() in v.lower().replace("\\'", "'") for v in _bar_docs.values()) and _bro242.replace("\\'", "'").lower().count(_CASES.lower()) >= 2,
      [k for k, v in _bar_docs.items() if _CASES.lower() not in v.lower().replace("\\'", "'")])
check("1.24.2: the notes say what a multipart/x-mixed-replace and a text/xsl answer get, and the code does that for an isolated page only",
      "`multipart/x-mixed-replace` or `text/xsl` answer to an isolated page gets the scriptless sandbox policy" in _s242 and "was not verified" in _s242
      and 'if isolated and ct in ("multipart/x-mixed-replace", "text/xsl")' in (ROOT / "server.py").read_text(encoding="utf-8"))
check("1.24.2: the notes list both tags with the exact words the page shows, and say what each state does to the bar and to Open in new tab",
      "`reported by the page, not confirmed`" in _s242 and "`requested address, not confirmed by the page`" in _s242
      and "const REPORTED_TEXT = 'reported by the page, not confirmed';" in _bro242
      and "const REQUESTED_TEXT = 'requested address, not confirmed by the page';" in _bro242
      and "Open in new tab is off" in _s242 and "Open in new tab opens that address" in _s242)
check("1.24.2: no note says the spoofing is closed, that the bar is proof, or that a redirect is handled like a link without the limit; the old empty-bar sentence is gone",
      not any(old in text for old in ("a hint, not proof", "is empty when it reported nothing", "two seconds after it loaded", "spoofing is closed",
                                      "cannot be spoofed", "address bar cannot", "handled the same as a link", "address bar is secure"))
      and "A hostile page may still find a way to show a wrong address with no tag" in _s242)
check("1.24.2: the notes say what an isolated answer's Content-Type becomes, and the code has the one parser the notes describe",
      "carries exactly one `Content-Type` (a 204, 205 or 304 answer that had none gets none)" in _s242
      and "one header made from what it parsed (a 204, 205 or 304 answer that had none gets none)," in _s242
      and "with the charset the upstream named, if it named one" in _s242
      and "When the upstream names no charset, none is sent" in _s242
      and "the charset it decoded with" not in _s242
      and 'if resp.status not in (204, 205, 304) or "Content-Type" in resp.headers:' in (ROOT / "server.py").read_text(encoding="utf-8") and "**A missing, empty, comma-listed or unparseable `Content-Type`, and several different ones, are served as `application/octet-stream`**" in _s242
      and "def _isolated_content_type(" in (ROOT / "server.py").read_text(encoding="utf-8")
      and '_CT_FALLBACK = "application/octet-stream"' in (ROOT / "server.py").read_text(encoding="utf-8"))

# --- 1.25.0: the Web Browser on the server -----------------------------------------------------------------
import ast as _ast
_m250 = re.search(r"### Upgrade notes for 1\.25\.0\n(.*?)(?=\n### Upgrade notes for 1\.24\.2\n)", text, re.S)
check("README has an 'Upgrade notes for 1.25.0' section directly above the 1.24.2 notes", _m250 is not None)
_s250 = _m250.group(1) if _m250 else ""
_feat250 = text.split("### Web Browser (server-side)\n", 1)[1].split("\n### Data Retention", 1)[0] if "### Web Browser (server-side)\n" in text else ""
_srv250 = (ROOT / "server.py").read_text(encoding="utf-8")
_page250 = (ROOT / "static" / "rbrowser.html").read_text(encoding="utf-8")
_priv_page = re.search(r'id="rb-privacy">(.*?)</p>', _page250, re.S)
_priv_page = _priv_page.group(1).replace("&#39;", "'") if _priv_page else ""
_priv_readme = re.search(r"^> (The Web Browser runs on the server.*)$", _feat250, re.M)
_priv_readme = _priv_readme.group(1) if _priv_readme else ""
check("1.25.0: the privacy statement of the README is the paragraph the page shows, word for word", _priv_page != "" and _priv_page == _priv_readme,
      (_priv_page[:60], _priv_readme[:60]))
check("1.25.0: the statement does not claim end-to-end encryption, anonymity or that no third party is involved",
      all(w not in _priv_readme.lower() for w in ("end-to-end", "anonymous", "no third part", "untraceable", "private from"))
      and "Cloudflare's 1.1.1.1" in _priv_readme and "not protection from the people who run this portal" in _priv_readme.replace("This is not protection", "not protection"))
check("1.25.0: the feature section says it is off by default, optional, not anonymous, not end-to-end, and names the fixed resolver and DuckDuckGo",
      "**optional and off by default**" in _feat250 and "Not anonymity, and not end-to-end encryption" in _feat250
      and "fixed in the code (it is not a setting)" in _feat250 and "DuckDuckGo" in _feat250
      and "no sound" in _feat250 and "cannot be attributed to one member" in _feat250
      and "every administrator of this portal has a root shell" in _feat250)
check("1.25.0: the notes name the same limits, the administrators' root shell and the honest Not tested paragraph",
      "off by default" in _s250 and "**administrators of this portal have a root shell on the server" in _s250
      and "cannot be attributed to one member" in _s250 and "no sound" in _s250
      and "\n**Not tested**\n" in _s250 and "Debian 12, systemd 252, kernel 6.1" in _s250 and "fake stream" in _s250
      and "neither Firefox nor Safari" in _s250 and "No phone" in _s250
      and "Switch the feature off first" in _s250.replace("**Switch the feature off first**", "Switch the feature off first")
      and "\n**Rollback**\n" in _s250 and "No table, no column, no migration" in _s250 and "None expected." in _s250)
# the ten settings and their defaults are the ones in server.py (read as source text)
_defaults250 = {}
for _node in _ast.parse(_srv250).body:
    if isinstance(_node, _ast.Assign) and isinstance(_node.targets[0], _ast.Name) and _node.targets[0].id == "RBROWSER_DEFAULTS":
        for _k, _v in zip(_node.value.keys, _node.value.values):
            try:
                _defaults250[_k.value] = _ast.literal_eval(_v)
            except ValueError:
                _defaults250[_k.value] = None            # rbrowser_home_url: rbrowser_policy.DEFAULT_HOME_URL
check("1.25.0: the ten settings of the code are the ten of the notes and the feature section, with their defaults",
      len(_defaults250) == 10 and all(f"`{k}`" in _s250 and f"`{k[len('rbrowser_'):]}`" in _feat250 for k in _defaults250)
      and "`rbrowser_enabled` (false)" in _s250 and "`rbrowser_min_role` (`admin`)" in _s250 and "`rbrowser_max_sessions` (2)" in _s250
      and "`rbrowser_idle_minutes` (15)" in _s250 and "`rbrowser_memory_mb` (2048)" in _s250 and "`rbrowser_cpu_percent` (150)" in _s250
      and "`rbrowser_clipboard` (`both`;" in _s250 and "`rbrowser_upload_kbps` (4000)" in _s250 and "`rbrowser_extra_deny` (empty)" in _s250
      and _defaults250["rbrowser_enabled"] is False and _defaults250["rbrowser_min_role"] == "admin" and _defaults250["rbrowser_max_sessions"] == 2
      and _defaults250["rbrowser_idle_minutes"] == 15 and _defaults250["rbrowser_memory_mb"] == 2048 and _defaults250["rbrowser_cpu_percent"] == 150
      and _defaults250["rbrowser_clipboard"] == "both" and _defaults250["rbrowser_upload_kbps"] == 4000 and _defaults250["rbrowser_extra_deny"] == [],
      str(sorted(_defaults250)))
# every route of the code is named in the notes; the notes name no other
_routes250 = sorted({m_.group(2) for m_ in re.finditer(r'app\.router\.add_(get|post|put|delete)\("([^"]*rbrowser[^"]*)"', _srv250)})
check("1.25.0: every rbrowser route of the code (and the socket) is in the notes",
      len(_routes250) == 9 and all(r.replace("{sid_prefix}", "{sid_prefix}") in _s250 for r in _routes250) and "/ws/rbrowser/{sid}" in _s250
      and ('"/ws/rbrowser/' in _srv250 or "/ws/rbrowser/" in _srv250), str(_routes250))
_codes250 = sorted({int(c) for c in re.findall(r"(?:_rbrowser_close\((?:old|ws), |close_with = \()(\d{4})", _srv250)})
check("1.25.0: every close code the socket handler writes is in the notes",
      _codes250 == [4003, 4004, 4012, 4013, 4503] and all(f"`{c}`" in _s250 for c in _codes250) and "`1001`" in _s250 and "outcome[\"close\"] = (1001," in _srv250, str(_codes250))
import secevents as _sec250
_ev250 = sorted(k for k in _sec250.EVENTS if k.startswith("rbrowser_"))
_adm250 = (ROOT / "static" / "admin.html").read_text(encoding="utf-8")
check("1.25.0: the seven security events of the code are the ones the notes name, and the admin page lists them",
      len(_ev250) == 7 and all(f"`{e}`" in _s250 and f"'{e}'" in _adm250 for e in _ev250) and "`rbrowser_settings_update`" in _s250
      and all(a in _srv250 for a in ('"rbrowser_start"', '"rbrowser_end"', '"rbrowser_admin_end"', '"rbrowser_settings_update"')), str(_ev250))
_aud250 = re.search(r'RBROWSER_AUDIT_ACTIONS = \(([^)]*)\)', _srv250)
_aud250 = (re.findall(r'"(\w+)"', _aud250.group(1)) if _aud250 else []) + ["rbrowser_settings_update"]
_del250 = "DELETE FROM audit_log WHERE action IN (" + ",".join(f"'{a}'" for a in _aud250) + ");"
_roll250 = _s250.split("\n**Rollback**\n", 1)[-1].split("\n**Not tested**", 1)[0]
check("1.25.0: the Rollback paragraphs give the DELETE statement for every audit action the feature adds (moderators read them on 1.24.2), "
      "and say a snapshot rollback does not remove them",
      len(_aud250) == 4 and _del250 in _roll250 and "moderators will read them" in _roll250 and "restores the code only" in _roll250, _del250)
import rbrowser as _rb250
import rbrowser_launch as _rl250
import rbrowser_policy as _rp250
check("1.25.0: the figures in the text are the constants of the code (4 hours, 5 minutes, 512 MiB, 8 GiB, 12 MiB, 32 MiB, 262144 bytes, systemd 249, 1.1.1.1, DuckDuckGo)",
      _rb250.LIFETIME_S == 240 * 60 and _rb250.DETACH_S == 300 and _rb250.UP_VOLUME == 512 * 1024 ** 2 and _rb250.DOWN_VOLUME == 8 * 1024 ** 3
      and _rb250.TMP_QUOTA_BYTES == 12 * 1024 ** 2 and _rl250.TMP_MB == 32 and _rb250.CLIP_TEXT_MAX == 262144 and _rl250.SYSTEMD_MIN == 249
      and _rp250.DOH_TEMPLATE == "https://1.1.1.1/dns-query" and _rp250.DEFAULT_HOME_URL == "https://duckduckgo.com/" and "duckduckgo.com" in _rp250.SEARCH_URL
      and "4 hours after it started" in _feat250 and "5 minutes after the last window left" in _feat250 and "512 MiB sent or 8 GiB received" in _feat250
      and "shared 32 MiB area" in _feat250 and "more than 12 MiB" in _feat250 and "at most 262144 bytes" in _feat250
      and "systemd 249 or newer" in _feat250 and "5000 characters" in _feat250
      and "TYPE_MAX_CHARS = 5000" in (ROOT / "static" / "js" / "rbrowser.js").read_text(encoding="utf-8"))
check("1.25.0: the containment named in the text is in the unit, the policy and the filter (dynamic user, egress deny, ingress filter, Chromium sandbox kept on, policy keys)",
      all(w in (ROOT / "rbrowser_launch.py").read_text(encoding="utf-8") for w in ('p("DynamicUser=yes")', 'p("IPAddressDeny="', "IPIngressFilterPath"))
      and "--no-sandbox" not in (ROOT / "rbrowser_unit" / "session.py").read_text(encoding="utf-8").replace("--no-sandbox is never used", "")
      and _rp250.build_policy("https://duckduckgo.com/", [])["DownloadRestrictions"] == 3
      and _rp250.build_policy("https://duckduckgo.com/", [])["AllowFileSelectionDialogs"] is False
      and _rp250.build_policy("https://duckduckgo.com/", [])["PrintingEnabled"] is False
      and _rp250.build_policy("https://duckduckgo.com/", [])["SafeBrowsingProtectionLevel"] == 0
      and _rp250.build_policy("https://duckduckgo.com/", [])["DnsOverHttpsMode"] == "secure"
      and "Safe Browsing is off" in _feat250 and "Chromium's **own sandbox stays on**" in _feat250)
_wiz250 = (ROOT / "setup.py").read_text(encoding="utf-8")
check("1.25.0: the notes name the wizard's new step 10 and it is in setup.py as the notes say (renumbered, default No, never switches on)",
      'print("STEP 10: Web Browser on the Server (optional)")' in _wiz250 and 'print("STEP 11: Admin User")' in _wiz250
      and "**step 10**" in _s250 and "default answer No" in _s250 and "never switches the feature on" in _s250)
_idx250 = (ROOT / "static" / "index.html").read_text(encoding="utf-8")
check("1.25.0: the Static files item names the script versions the pages load",
      "`dashboard.js` v62" in _s250 and f'dashboard.js?v={MOVED_ON_1_25_0["dashboard.js"]}"' in _idx250
      and "`rbrowser.js` v1" in _s250 and re.search(r"/static/js/rbrowser\.js\?v=(1|2|3|4|5|6)\b", _page250) is not None and "`rbrowser.css` v1" in _s250 and re.search(r"rbrowser\.css\?v=(1|2)\b", _page250) is not None   # rbrowser.js moved to 2 in 1.25.1, to 3 in 1.26.0, to 4 in 1.26.1 and to 5 in 1.26.3, rbrowser.css to 2 in 1.25.1
      and "`rbrowser-admin.js` v1" in _s250 and "/static/js/rbrowser-admin.js?v=1" in _adm250
      and "pathname !== '/rbrowser'" in (ROOT / "static" / "sw.js").read_text(encoding="utf-8"))
check("1.25.0: the README shows the two pictures, the files exist and the screenshot tool takes them",
      all(f"docs/screenshots/{n}.png" in text and (ROOT / "docs" / "screenshots" / f"{n}.png").is_file() and f'@shot("{n}")' in (ROOT / "tools" / "make_screenshots.py").read_text(encoding="utf-8") for n in ("rbrowser", "admin-rbrowser")))
check("1.25.0: the README states the two pictures, the Security list names the limits, and the third-party table names the packages",
      "docs/screenshots/rbrowser.png" in text and "docs/screenshots/admin-rbrowser.png" in text
      and "**Web Browser on the server (optional, off by default, 1.25.0)**" in text and "`RestrictNamespaces` cannot be set" in text
      and "[Chromium](https://www.chromium.org/)" in text and "x11vnc" in text.split("## Third-Party Components", 1)[1]
      and "optional Web Browser (off by default" in text.split("## Security", 1)[1].split("## Backups and Rollback", 1)[0])
check("1.25.0: no known stale sentence about the browser (a window manager package, Latin-1-only copying, a configurable resolver)",
      not any(w in _feat250 + _s250 for w in ("matchbox", "Latin-1", "configured DoH", "configurable resolver", "cannot watch")))

# ---- 1.26.0: the remote browser follows the portal theme ----
_m126 = re.search(r"### Upgrade notes for 1\.26\.0\n(.*?)(?=\n### )", text, re.S)
_s126 = _m126.group(1) if _m126 else ""
check("1.26.0: README has an 'Upgrade notes for 1.26.0' section above the 1.25.1 one", _m126 is not None and text.index("### Upgrade notes for 1.26.0") < text.index("### Upgrade notes for 1.25.1"))
check("1.26.0: the notes say it is cosmetic, per session, nothing to migrate, and that a theme change applies to the next session / a running session keeps its look",
      "cosmetic" in _s126 and "per session" in _s126 and "nothing is migrated" in _s126 and "keeps the look it started with" in _s126 and "Going back to 1.25.1 needs nothing" in _s126)
_pol126 = (ROOT / "rbrowser_policy.py").read_text(encoding="utf-8")
check("1.26.0: the notes name the merge rule and the file names, and they are the ones in the code",
      "portal-theme.json" in _s126 and "sorts before `portal.json`" in _s126 and "later by name wins" in _s126 and "BrowserThemeColor" in _s126
      and 'THEME_FILE_NAME = "portal-theme.json"' in _pol126 and "THEME_POLICY_KEYS = (\"BrowserThemeColor\",)" in _pol126
      and "portal-theme.json" < "portal.json")
check("1.26.0: the README does not claim that the theme can never fail a session start, and it names the counter of the fallback",
      "can never fail a session start" not in text and "theme_fallbacks" in _s126 and "can still fail" in _s126)
check("1.26.0: the notes say what was measured and that a real unit run of G25 is the release gate, and G25 exists",
      "Chromium 156.0.8078.108" in _s126 and "**Not run in this release's tests:**" in _s126 and "`G25`" in _s126 and "release gate" in _s126
      and "G25" in (ROOT / "tests" / "test_rbrowser_live.py").read_text(encoding="utf-8"))
check("1.26.0: the notes say the remote toolbar row is not the same pixel colour as the page's toolbar",
      "**not** the same pixel colour" in _s126 and "within about 22" in _s126)
check("1.26.0: the Static files item names rbrowser.js v3 (later 4 in 1.26.1, 6 in 1.26.3) and rbrowser.html loads it at one of them, rbrowser.css stays at v2",
      "`rbrowser.js` v3" in _s126 and re.search(r"/static/js/rbrowser\.js\?v=(3|4|5|6)\b", _page250) is not None and "rbrowser.css?v=2" in _page250 and "unchanged at v2" in _s126)
check("1.26.0: the README's Theme paragraph is in the Web Browser section and the old sentence that themes do not change the picture is gone",
      "**Theme.** The remote Chromium takes the member's portal theme when a session starts" in text and "themes do not change the picture" not in text
      and text.index("**Theme.** The remote Chromium") < text.index("**What it does not do.** No downloads"))
check("1.26.0: the API reference documents the optional theme field in both places, never a 400",
      all("theme" in (ROOT / f).read_text(encoding="utf-8") and "never a" in (ROOT / f).read_text(encoding="utf-8") for f in ("docs/API.md", "static/api-docs.html"))
      and '"theme"?' in (ROOT / "docs" / "API.md").read_text(encoding="utf-8") and '"theme"?' in (ROOT / "static" / "api-docs.html").read_text(encoding="utf-8"))
check("1.26.0: About and Guides say the remote browser follows the portal theme and a change applies to the next session",
      "next session" in (ROOT / "static" / "about.html").read_text(encoding="utf-8") and "next session" in (ROOT / "static" / "guides.html").read_text(encoding="utf-8"))

# ---- 1.26.1: the keyboard map of the remote browser ----
_m1261 = re.search(r"### Upgrade notes for 1\.26\.1\n(.*?)(?=\n### )", text, re.S)
_s1261 = _m1261.group(1) if _m1261 else ""
_sess1261 = (ROOT / "rbrowser_unit" / "session.py").read_text(encoding="utf-8")
check("1.26.1: README has an 'Upgrade notes for 1.26.1' section above the 1.26.0 one", _m1261 is not None and text.index("### Upgrade notes for 1.26.1") < text.index("### Upgrade notes for 1.26.0"))
check("1.26.1: the notes say nothing is migrated, rbrowser.js v4 is the one static file (and the page loads it at v4, rbrowser.css stays v2), running sessions keep the old map, and rollback needs nothing",
      "nothing is migrated" in _s1261 and "`rbrowser.js` v4" in _s1261 and "unchanged at v2" in _s1261 and "keeps its old keyboard map" in _s1261 and "Going back to 1.26.0 needs nothing" in _s1261
      and "/static/js/rbrowser.js?v=6" in _page250 and "rbrowser.css?v=2" in _page250)
check("1.26.1: the notes say both typing paths give one keysym per character through noVNC's keysymdef, name the generator and the 19th character",
      "keysymdef.js" in _s1261 and "tools/keymap_table.py" in _s1261 and "KEYMAP_KEYSYMS" in _s1261 and "19th different non-US character" in _s1261 and "Two typing paths" in _s1261
      and (ROOT / "tools" / "keymap_table.py").is_file())
check("1.26.1: the notes say x11vnc's arguments and the clipboard flags did not change, and the code agrees",
      "x11vnc's arguments did not change" in _s1261 and "-nosetclipboard" in _s1261 and "-add_keysyms" not in _sess1261.split("def x11vnc_argv")[1].split("def valid_theme_mode")[0])
check("1.26.1: the notes give the 18 free keys, the 16 kept free and say the step is not fatal, with the constant and the log line in the code",
      "18 such keys" in _s1261 and "16 keys stay free" in _s1261 and "KEYMAP_RESERVE = 15" in _sess1261 and "the keyboard map was not prepared" in _s1261 and "the keyboard map was not prepared" in _sess1261)
check("1.26.1: the notes say it was measured on a rig, not in a real unit, and that the two live gates were changed and not run",
      "A rig, not a real unit" in _s1261 and "**Not run:**" in _s1261 and "`G17`" in _s1261 and "`G21`" in _s1261 and "not \"cannot happen\"" in _s1261 and "real page" in _s1261 and "raw RFB client" in _s1261)

# ---- 1.26.2: the sandbox check requires every renderer to run in Chromium's own namespace sandbox ----
_m1262 = re.search(r"### Upgrade notes for 1\.26\.2\n(.*?)(?=\n### )", text, re.S)
_s1262 = _m1262.group(1) if _m1262 else ""
_probe1262 = (ROOT / "rbrowser_unit" / "probe.py").read_text(encoding="utf-8")
check("1.26.2: README has an 'Upgrade notes for 1.26.2' section above the 1.26.1 one", _m1262 is not None and text.index("### Upgrade notes for 1.26.2") < text.index("### Upgrade notes for 1.26.1"))
check("1.26.2: the notes say nothing is migrated, every renderer is required to run in its own namespaces with a filter count above the browser's, and an unreadable renderer fails",
      "nothing is migrated" in _s1262 and "**every renderer**" in _s1262 and "`Seccomp_filters`" in _s1262 and "above the browser's" in _s1262 and "unproven and fails" in _s1262
      and "`NoNewPrivs: 1`" in _s1262 and "Going back to 1.26.1 needs nothing" in _s1262)
check("1.26.2: the code holds exactly the switches the notes name (each as written in the notes), and the unit's own filter is said not to prove Chromium's layer",
      set(re.findall(r"`--(no-sandbox|disable-[a-z-]*sandbox)`", _s1262)) == set("--" + n for n in ()) | {n for n in re.findall(r"FORBIDDEN_FLAG_NAMES = \(([^)]*)\)", _probe1262)[0].replace('"', "").replace(" ", "").split(",")}
      and "`--disable-features`" in _s1262 and "DISABLE_FEATURES_SANDBOX" in _probe1262 and "necessary but prove nothing about Chromium's own layer" in _s1262)
check("1.26.2: the notes say what is proven (namespace sandbox by the namespace difference, seccomp layer by the filter count) and what is not (GPU process, network service, late renderers, a session's headful one), and that an old kernel fails closed",
      "What is proven, and by what" in _s1262 and "**namespace sandbox**" in _s1262 and "**seccomp layer**" in _s1262 and "What is not proven" in _s1262 and "GPU process and the network service" in _s1262
      and "more than a second and a half after" in _s1262 and "headful" in _s1262 and "fails the check closed" in _s1262 and "5.9 or newer" in _s1262 and text.count("5.9 or newer") >= 2)
check("1.26.2: the notes say chrome://sandbox prints nothing headless and is dropped, and the probe no longer loads it",
      "`chrome://sandbox` is not used" in _s1262 and "net::ERR_ABORTED" in _s1262 and "chrome://sandbox" not in _probe1262 and "unclear" not in _probe1262)
check("1.26.2: the notes say one sandbox check runs after the upgrade and name the preflight key (the probe's source)", "One sandbox check after the upgrade" in _s1262 and "covers the probe's source" in _s1262)
check("1.26.2: the Not tested item says it was measured outside a unit, that G26 is written and not run, and that the namespace read under ProtectProc is unconfirmed",
      "**Not tested.**" in _s1262 and "`G26`" in _s1262 and "26 filters against the browser's 25" in _s1262 and "`ProtectProc`" in _s1262 and "outside a unit" in _s1262 and "it still fails, on the filter count" in _s1262 and "hard gate" in _s1262)
check("1.26.2: the live test has G26 as a probe gate with the control that adds the flag for the probe only",
      '@gate("G26"' in (ROOT / "tests" / "test_rbrowser_live.py").read_text(encoding="utf-8") and "G26" in (ROOT / "tests" / "test_rbrowser_live.py").read_text(encoding="utf-8").split("PROBE_GATES = (")[1].split(")")[0]
      and "G26" in (ROOT / "tests" / "test_rbrowser_live.py").read_text(encoding="utf-8").split("HARD_GATES = (")[1].split(")")[0])

# ---- 1.26.3: the supervisor types text through XTEST ----
_m1263 = re.search(r"### Upgrade notes for 1\.26\.3\n(.*?)(?=\n### )", text, re.S)
_s1263 = _m1263.group(1) if _m1263 else ""
_sess1263 = (ROOT / "rbrowser_unit" / "session.py").read_text(encoding="utf-8")
check("1.26.3: README has an 'Upgrade notes for 1.26.3' section above the 1.26.2 one", _m1263 is not None and text.index("### Upgrade notes for 1.26.3") < text.index("### Upgrade notes for 1.26.2"))
check("1.26.3: the notes say nothing is migrated, name the route and rbrowser.js v6, that a portal restart ends every session so the old-unit fallback is only a guard",
      "Nothing has to be changed and nothing is migrated" in _s1263 and "`POST /api/rbrowser/session/type`" in _s1263 and "`rbrowser.js` v6" in _s1263 and "ends every running session (`portal_stop`)" in _s1263
      and "Going back to 1.26.2 needs nothing" in _s1263)
check("1.26.3: the notes say what was tried first and why it failed (wrong characters, not only drops), with the numbers measured",
      "giving keys back" in _s1263 and "285 wrong characters and 1473 dropped" in _s1263 and "995 of 1200" in _s1263 and "A wrong character is worse than a dropped one" in _s1263 and "MappingNotify" in _s1263)
check("1.26.3: the notes give the rule (own keys for characters on the map, scratch keys for the others, age rule) and the constants the code has",
      "is typed by pressing its own key" in _s1263 and "the map is not touched for it" in _s1263 and "**Only a character that is on no key**" in _s1263 and "never sooner than 80 ms after its last press" in _s1263
      and all(x in _s1263 for x in ("8 scratch keys", "waits 10 ms", "At most 5000 characters", "55 seconds", "70000 bytes"))
      and "SCRATCH_COUNT = 8 " in _sess1263 and "TYPE_SETTLE_S = 0.080 " in _sess1263 and "TYPE_MAX_CHARS = 5000 " in _sess1263
      and "TYPE_BUDGET_S = 55.0 " in _sess1263 and "CTL_TYPE_MAX = 70000 " in _sess1263 and "KEYMAP_RESERVE = 15 " in _sess1263)
check("1.26.3: the notes say the first version typed wrong characters in a pattern the first measurement did not cover, with the reviewer's numbers, and the corrected method error",
      "What the first version got wrong" in _s1263 and "119 and 148 wrong characters in 2000" in _s1263 and "collapses white space" in _s1263 and "a rare wrong character under load is not excluded" in _s1263)
check("1.26.3: the notes give the final measurement: 0 wrong and 0 dropped, 0 map changes for ASCII, passwords and the table, the burst pattern, and the relay-hold cases (110 trials, no shortcut, reload, blur, selection, modified key-down or window change) with the positive control",
      "0 wrong, 0 dropped, 0 extra characters" in _s1263 and "**0 map changes**" in _s1263 and "200 random 24-character passwords" in _s1263 and "3520" in _s1263 and "the burst-reuse pattern" in _s1263
      and "The shortcut cases, final code, with the hold" in _s1263 and "In all 110 trials: 0 shortcut presses, 0 page reloads, 0 blur events" in _s1263 and "The positive control, the same relay without the hold" in _s1263
      and "20 of 20 exact at rest, 10 of 10 under 8 busy loops" in _s1263 and "2492 X errors" in _s1263 and "Caps Lock on before a 500-character mixed request: 10 of 10 exact" in _s1263)
check("1.26.3: the notes say what the reviews found (7 of 8, Caps Lock, Shift, the grab does not keep x11vnc out) and describe the relay hold, its guarantee and what it does not cover; the false claims about the grab and the last check are gone",
      "**7 of 8**" in _s1263 and "XTestGrabControl" in _s1263 and "does **not** keep x11vnc out" in _s1263 and "the portal's relay holds the member's key-downs while a text is typed" in _s1263 and "`Session.typing`" in _s1263
      and "It does not cover a key-down that was already past the relay" in _s1263 and "not given back" in _s1263 and "a resize is applied after the text" in _s1263 and "a clipboard read in that time can fail" in _s1263
      and "the check is the last thing before the press" not in _s1263 and "rarely (not seen in 6 runs)" not in _s1263 and "no other client's request can come between" not in _s1263 and "cannot turn the text into shortcuts" not in _s1263
      and "The page never sends key events on a 429: it asks again" in _s1263 and "then the text is sent as key events" not in _s1263
      and "The residual wrong character under load, and it is not flagged" in _s1263 and "4 wrong characters in 25000 (in 4 of 5 runs)" in _s1263 and "the burst pattern 1 in 24000" in _s1263 and "**The reply does not flag it**" in _s1263)
check("1.26.3: the notes say the rare loss was not seen, that this is not 'never', and what the mitigation is",
      "The rare loss" in _s1263 and "not \"never\"" in _s1263 and "below about 1 in 5000" in _s1263 and "pause after a map change" in _s1263)
check("1.26.3: the notes say what stays limited: 7 instead of 16 different characters on the picture, no hold of the picture's keyboard, a modifier between check and press, Caps Lock, a long request",
      "**7 different characters outside the table per session instead of 16**" in _s1263 and "keys pressed on the picture are not passed on (key releases are)" in _s1263 and "Control 2 of 10, Alt 3 of 10" in _s1263 and "Caps Lock" in _s1263
      and "55 seconds is more than some proxies wait for" in _s1263)
check("1.26.3: the notes say what the real unit run of G27 showed, the one failure in the full round included, and that the gate reports the residual",
      "**The real unit run.**" in _s1263 and "the rig, not a real unit" in _s1263 and "`G27`" in _s1263 and "it failed once inside the full round" in _s1263
      and "reports up to 2 in 2000 as the accepted limit" in _s1263 and "xmodmap -pke" in _s1263
      and '@gate("G27"' in (ROOT / "tests" / "test_rbrowser_live.py").read_text(encoding="utf-8"))
check("1.26.3: the route is in the README's route list, in docs/API.md and in /api-docs, with the 413 and maintenance answers",
      "`POST /api/rbrowser/session/type`" in text.split("- **Routes:**")[1].split("\n")[0] and "#### POST /api/rbrowser/session/type" in (ROOT / "docs" / "API.md").read_text(encoding="utf-8")
      and "/api/rbrowser/session/type" in (ROOT / "static" / "api-docs.html").read_text(encoding="utf-8") and "`413`" in (ROOT / "docs" / "API.md").read_text(encoding="utf-8").split("#### POST /api/rbrowser/session/type")[1].split("####")[0])

# --- the notes live in docs/upgrade-notes/ (release 1.27.0) --------------------------------------------------------
_readme_now = notes_text.readme()
_nv = notes_text.versions()
check("every release of the old README has a notes file, titled 'Upgrade notes for X.Y.Z'",
      set(notes_text.LEGACY_ORDER) <= set(_nv)
      and all((ROOT / "docs" / "upgrade-notes" / f"v{v}.md").read_text(encoding="utf-8").startswith(f"# Upgrade notes for {v}\n")
              for v in notes_text.LEGACY_ORDER), str(_nv))
check("the README holds no per-release notes section any more", "### Upgrade notes for " not in _readme_now)
# GitHub stops rendering a README after about 512 KB, so everything after that point is cut off. 400 KB keeps a safe
# margin; the notes belong in docs/upgrade-notes/, not back in the README.
check("the README is small enough for GitHub to show all of it (under 400 KB)", len(_readme_now.encode("utf-8")) < 400_000,
      str(len(_readme_now.encode("utf-8"))))
check("the README has an 'Upgrade notes' subsection that links the index and the five newest files",
      "### Upgrade notes\n" in _readme_now and "(docs/upgrade-notes/README.md)" in _readme_now
      and all(f"(docs/upgrade-notes/v{v}.md)" in _readme_now for v in _nv[:5]))
check("the index in docs/upgrade-notes/README.md lists every notes file",
      all(f"(v{v}.md)" in (ROOT / "docs" / "upgrade-notes" / "README.md").read_text(encoding="utf-8") for v in _nv))

# ---- 1.27.0: updates you can find, read and trust (the notes are a file: docs/upgrade-notes/v1.27.0.md) ----
_n1270_raw = (ROOT / "docs" / "upgrade-notes" / "v1.27.0.md").read_text(encoding="utf-8") if (ROOT / "docs" / "upgrade-notes" / "v1.27.0.md").is_file() else ""
_n1270 = _n1270_raw
_heads1270 = re.findall(r"^## (.+)$", _n1270_raw, re.M)
check("1.27.0: the notes file exists, is titled 'Upgrade notes for 1.27.0' and has the In one minute, Breaking changes, Security and Going back headings",
      _n1270_raw.startswith("# Upgrade notes for 1.27.0\n")
      and all(h in _heads1270 for h in ("In one minute", "Breaking changes", "Security", "Going back to 1.26.3")), str(_heads1270))
check("1.27.0: In one minute comes first and Breaking changes is the next section (the order an operator reads them)",
      _heads1270[:2] == ["In one minute", "Breaking changes"], str(_heads1270))
_static1270 = {}
for _f, _v in re.findall(r"`([a-z-]+\.js)` v(\d+)", _n1270_raw.split("Static files in this release.")[-1]):
    _static1270[_f] = _v
_html1270 = {p.name: p.read_text(encoding="utf-8") for p in (ROOT / "static").glob("*.html")}
_loaders1270 = [n for n, t_ in _html1270.items() if "/static/js/portal.js?v=" in t_]
check("1.27.0: every static file version the notes name is the one loaded (portal.js by every page that loads it, the two admin scripts by admin.html, update-notice.js by portal.js)",
      set(_static1270) == {"portal.js", "update-notice.js", "updates-admin.js", "schema-admin.js"}
      and len(_loaders1270) >= 15
      and all(f"/static/js/portal.js?v={_static1270['portal.js']}" in _html1270[n] for n in _loaders1270)
      and f"/static/js/updates-admin.js?v={_static1270['updates-admin.js']}" in _html1270["admin.html"]
      and f"/static/js/schema-admin.js?v={_static1270['schema-admin.js']}" in _html1270["admin.html"]
      and f"/static/js/update-notice.js?v={_static1270['update-notice.js']}" in (ROOT / "static" / "js" / "portal.js").read_text(encoding="utf-8")
      and str(MOVED_ON_1_27_0["portal.js"]) == _static1270["portal.js"], str(_static1270))
check("1.27.0: the README no longer has the update-check marker, and says what each check sends to GitHub and PyPI",
      "<!-- update-check-disclosure -->" not in _readme_now
      and all(x in _readme_now.split("## Staying up to date")[1].split("\n## ")[0]
              for x in ("api.github.com", "pypi.org", "once per installed package", "a fixed `User-Agent`", "Never by itself", "Once a day by itself")), "marker or disclosure text")
_ver1270 = (ROOT / "VERSION").read_text(encoding="utf-8").strip()
_chg1270 = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
_top1270 = re.search(r"^## \[(\d+\.\d+\.\d+)\][^\n]*- (\d{4}-\d\d-\d\d)$", _chg1270, re.M)
_idx1270 = (ROOT / "docs" / "upgrade-notes" / "README.md").read_text(encoding="utf-8")
check("1.27.0: the CHANGELOG entry, the notes file and the index agree (2026-12-04, with Breaking changes and both links); VERSION has moved on with later releases",
      _top1270 is not None and re.search(r"^## \[1\.27\.0\][^\n]*- 2026-12-04$", _chg1270, re.M) is not None
      and "| [1.27.0](v1.27.0.md) | 2026-12-04 | updates you can find, read and trust |" in _idx1270
      and "(docs/upgrade-notes/v1.27.0.md)" in _chg1270.split("## [1.26.3]")[0].split("## [1.27.0]")[1] and "releases/tag/v1.27.0" in _chg1270.split("## [1.26.3]")[0]
      and "Breaking changes:" in _chg1270.split("## [1.26.3]")[0].split("## [1.27.0]")[1] and "**v1.27.0 - updates you can find, read and trust**" in _chg1270, f"{_ver1270} {_top1270}")
check("1.27.0: what the notes say about the code is what the code has (the pinned MediaMTX release, the User-Agent, the redirect hosts, the size limits, the modes, the removed units and the old log line)",
      all(x in _n1270_raw for x in ("`MEDIAMTX_VERSION = \"1.21.3\"`", "`User-Agent: open-relay-portal-update-check`", "100 releases, 64 KB per body, 512 KB in total", "`on_view`", "`daily`", "`off`", "`Migration skipped (non-duplicate error)`"))
      and __import__("setup").MEDIAMTX_VERSION == "1.21.3"
      and __import__("update_manager").GITHUB_USER_AGENT == "open-relay-portal-update-check"
      and (__import__("update_manager").MAX_RELEASES, __import__("update_manager").MAX_BODY_BYTES, __import__("update_manager").MAX_NOTES_BYTES) == (100, 64 << 10, 512 << 10)
      and __import__("update_manager").CHECK_MODES == ("on_view", "daily", "off")
      and all(f"`{h}`" in _n1270_raw for h in sorted(__import__("mediamtx_integrity").REDIRECT_HOSTS))
      and not (ROOT / "portal-update.service").exists() and not (ROOT / "portal-update.timer").exists()
      and "Migration skipped" not in (ROOT / "database.py").read_text(encoding="utf-8")
      and "Schema change failed at start" in (ROOT / "database.py").read_text(encoding="utf-8"))
check("1.27.0: the notes say the notice and the notes box only exist from 1.27.0 on, that a rollback to 1.26.3 is not recorded, what the old code does with the new settings, and what comes back",
      "have no notice and no notes box, so 1.27.0 itself is not flagged" in _n1270_raw and "**The rollback is not recorded.**" in _n1270_raw
      and "**The new settings are ignored.**" in _n1270_raw and "**The choice does not survive going back.**" in _n1270_raw
      and "**The things this release fixed come back with the code:**" in _n1270_raw
      and "no table, column or index was added" in _n1270_raw)
check("1.27.0: the notes say the checksum detects a corrupted or swapped archive and not a compromised release, and claim no anonymity, end-to-end encryption or third-party-free update",
      "does not detect a compromised release" in _n1270_raw and "This is not anonymity" in _n1270_raw
      and not re.search(r"end-to-end|no third part|anonymous request", _n1270_raw, re.I))
check("1.27.0: the notes carry no emoji", not re.search("[\U0001F000-\U0001FFFF\u2600-\u27BF]", _n1270_raw))
check("1.27.0: the upgrade-notes pending files are gone and no test or document refers to them",
      not [p for p in (ROOT / "docs" / "upgrade-notes").glob("pending-*.md") if p.name in (("pending-updates" + ".md"), ("pending-schema" + ".md"))]
      and not any(("pending-updates" + ".md") in p.read_text(encoding="utf-8") or ("pending-schema" + ".md") in p.read_text(encoding="utf-8")
                  for p in list((ROOT / "tests").glob("*.py")) + list((ROOT / "docs").rglob("*.md")) + [ROOT / "README.md", ROOT / "CHANGELOG.md"]))
check("1.27.0: the notes say where the old README anchors went",
      "README.md#upgrade-notes-for-1240" in _n1270_raw and "docs/upgrade-notes/v1.24.0.md" in _n1270_raw)
check("1.27.0: docs/API.md and /api-docs describe the schema key of the status answer",
      all("newer_release" in t_ and "migration_failures" in t_ and "failures_expected" in t_
          for t_ in ((ROOT / "docs" / "API.md").read_text(encoding="utf-8"), (ROOT / "static" / "api-docs.html").read_text(encoding="utf-8"))))

# ---- 1.28.0: post-quantum certificates, a private certificate authority and an honest transport status (docs/upgrade-notes/v1.28.0.md) ----
_n1280_path = ROOT / "docs" / "upgrade-notes" / "v1.28.0.md"
_n1280 = _n1280_path.read_text(encoding="utf-8") if _n1280_path.is_file() else ""
_heads1280 = re.findall(r"^## (.+)$", _n1280, re.M)
check("1.28.0: the notes file exists, is titled 'Upgrade notes for 1.28.0' and has the In one minute, Breaking changes, Security and Going back headings, in the order an operator reads them",
      _n1280.startswith("# Upgrade notes for 1.28.0\n") and all(h in _heads1280 for h in ("In one minute", "Breaking changes", "What changes", "Security", "What to do", "What was measured, and what was not", "Going back to 1.27.0"))
      and _heads1280[:2] == ["In one minute", "Breaking changes"], str(_heads1280))
_static1280 = dict(re.findall(r"`([a-z-]+\.js)` v(\d+)", _n1280.split("**Static files in this release.**")[-1].split("\n")[0]))
_html1280 = {p.name: p.read_text(encoding="utf-8") for p in (ROOT / "static").glob("*.html")}
check("1.28.0: the static file versions the notes name are the ones loaded (transport-admin.js by admin.html, at that version or a later one: 1.28.1 changed it; ca-page.js by ca.html)",
      set(_static1280) == {"transport-admin.js", "ca-page.js"}
      and int(re.search(r"/static/js/transport-admin\.js\?v=(\d+)", _html1280["admin.html"]).group(1)) >= int(_static1280["transport-admin.js"])
      and f"/static/js/ca-page.js?v={_static1280['ca-page.js']}" in _html1280["ca.html"], str(_static1280))
_ver1280 = (ROOT / "VERSION").read_text(encoding="utf-8").strip()
_chg1280 = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
_top1280 = re.search(r"^## \[(\d+\.\d+\.\d+)\][^\n]*- (\d{4}-\d\d-\d\d)$", _chg1280, re.M)
_idx1280 = (ROOT / "docs" / "upgrade-notes" / "README.md").read_text(encoding="utf-8")
_entry1280 = _chg1280.split("## [1.28.0]")[1].split("## [1.27.0]")[0] if "## [1.28.0]" in _chg1280 else ""
check("1.28.0: the CHANGELOG entry, the notes file and the index agree (2026-12-04, Breaking changes and both links); VERSION has moved on with later releases",
      re.search(r"^## \[1\.28\.0\][^\n]*- 2026-12-04$", _chg1280, re.M) is not None
      and "| [1.28.0](v1.28.0.md) | 2026-12-04 | post-quantum certificates, a private certificate authority and an honest transport status |" in _idx1280
      and "(docs/upgrade-notes/v1.28.0.md)" in _entry1280 and "releases/tag/v1.28.0" in _entry1280 and "Breaking changes:" in _entry1280
      and "**v1.28.0 - post-quantum certificates, a private certificate authority and an honest transport status**" in _entry1280, f"{_ver1280} {_top1280}")
check("1.28.0: the README links the 1.28.0 notes (the list of the five newest has moved on with later releases), and describes transport security, the certificate files and rollback",
      "(docs/upgrade-notes/v1.28.0.md)" in _readme_now
      and "**Transport security (1.28.0)**" in _readme_now and "### Certificates and Transport Security" in _readme_now
      and "**Certificates and rollback (1.28.0).**" in _readme_now and "data/ca/" in _readme_now and "`server.py check-tls`" in _readme_now)
check("1.28.0: the README carries the trust warning word for word where it mentions the private root, and no claim that the portal is safe against quantum computers",
      __import__("cert_manager").ROOT_TRUST_WARNING in _readme_now and not re.search(r"quantum[- ](safe|proof|resistant)", _readme_now + _n1280, re.I))
check("1.28.0: no pending notes file is left, and nothing refers to the old pending file names",
      not list((ROOT / "docs" / "upgrade-notes").glob("pending-*.md"))
      and not any(n in p.read_text(encoding="utf-8") for n in ("pending-certs.md", "pending-tls.md", "pending-1.28.0.md")
                  for p in list((ROOT / "docs").rglob("*.md")) + [ROOT / "README.md", ROOT / "CHANGELOG.md"]))
check("1.28.0: the notes say Chromium 156 was measured trusting the chain with the root installed, and keep Firefox, Safari and phones as not measured",
      "trusted the dual chain from the private CA for both host names" in _n1280 and "ERR_CERT_AUTHORITY_INVALID" in _n1280
      and "Firefox, Safari and real phones" in _n1280.split("What was not measured")[1] and "Cloudflare to the origin" in _n1280 and "A production host on OpenSSL 3.5 or newer" in _n1280
      and "MediaMTX with a CA-issued pair in production" in _n1280)
check("1.28.0: the notes carry no emoji", not re.search("[\U0001F000-\U0001FFFF\u2600-\u27BF]", _n1280))
check("1.28.0: what the notes say about the code is what the code has (the lock file, the 64 KiB bound, the typed word, the superadmin-only audit actions, the two-part wildcard)",
      ".env.lock" in _n1280 and (ROOT / ".gitignore").read_text(encoding="utf-8").count(".env.*") >= 1
      and __import__("cert_manager").CA_FILE_MAX_BYTES == 64 * 1024 and "at most 64 KiB" in _n1280
      and "the typed word `replace`" in _n1280 and "certificate.server_issued" in _n1280
      and {"certificate.ca_created", "certificate.server_issued"} <= set(__import__("server").SUPERADMIN_ONLY_AUDIT_ACTIONS))

# ---- 1.28.1: a small hardening release (docs/upgrade-notes/v1.28.1.md) ----
_n1281_path = ROOT / "docs" / "upgrade-notes" / "v1.28.1.md"
_n1281 = _n1281_path.read_text(encoding="utf-8") if _n1281_path.is_file() else ""
_heads1281 = re.findall(r"^## (.+)$", _n1281, re.M)
check("1.28.1: the notes file exists, is titled 'Upgrade notes for 1.28.1' and has In one minute, Breaking changes, Security, What to do and Going back to 1.28.0, in the order an operator reads them",
      _n1281.startswith("# Upgrade notes for 1.28.1\n")
      and all(h in _heads1281 for h in ("In one minute", "Breaking changes", "Security", "What to do", "Going back to 1.28.0"))
      and _heads1281[:2] == ["In one minute", "Breaking changes"] and _heads1281[-1] == "Going back to 1.28.0", str(_heads1281))
_ver1281 = (ROOT / "VERSION").read_text(encoding="utf-8").strip()
_chg1281 = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
_top1281 = re.search(r"^## \[(\d+\.\d+\.\d+)\][^\n]*- (\d{4}-\d\d-\d\d)$", _chg1281, re.M)
_idx1281 = (ROOT / "docs" / "upgrade-notes" / "README.md").read_text(encoding="utf-8")
_entry1281 = _chg1281.split("## [1.28.1]")[1].split("## [1.28.0]")[0] if "## [1.28.1]" in _chg1281 else ""
_title1281 = "restored uploads are private, checked MediaMTX tags and downloads, and old server certificates can be pruned"
check("1.28.1: the CHANGELOG entry, the notes file and the index agree (2026-12-09, Breaking changes and both links); VERSION has moved on with later releases",
      re.search(r"^## \[1\.28\.1\][^\n]*- 2026-12-09$", _chg1281, re.M) is not None
      and f"| [1.28.1](v1.28.1.md) | 2026-12-09 | {_title1281} |" in _idx1281
      and _idx1281.index("[1.28.1](v1.28.1.md)") < _idx1281.index("[1.28.0](v1.28.0.md)")
      and "(docs/upgrade-notes/v1.28.1.md)" in _entry1281 and "releases/tag/v1.28.1" in _entry1281 and "Breaking changes:" in _entry1281
      and f"**v1.28.1 - {_title1281}**" in _entry1281, f"{_ver1281} {_top1281}")
check("1.28.1: the README links the 1.28.1 notes (the list of the five newest has moved on with later releases)",
      "(docs/upgrade-notes/v1.28.1.md)" in _readme_now)
_sec1281 = _n1281.split("## Security")[1].split("\n## ")[0] if "## Security" in _n1281 else ""
_brk1281 = _n1281.split("## Breaking changes")[1].split("\n## ")[0] if "## Breaking changes" in _n1281 else ""
check("1.28.1: Breaking changes names the restored upload modes, and does not say 'none' for them; Security names the six items",
      "0700" in _brk1281 and "0600" in _brk1281 and "0755" in _brk1281 and "None locks a member or an administrator of the portal out" in _brk1281
      and all(w in _sec1281 for w in ("Restored member uploads", "redirect answer", "release tag", "migration_error_text", "pip", "certificate folders")), _sec1281[:100])
check("1.28.1: the static file version the notes name is the one admin.html loads, the notes name the command and the exit codes",
      "`static/js/transport-admin.js` is now `?v=2`" in _n1281 and "/static/js/transport-admin.js?v=2" in (ROOT / "static" / "admin.html").read_text(encoding="utf-8")
      and "make-cert --prune" in _n1281 and "exits 2" in _n1281 and "(exit 1)" in _n1281)
check("1.28.1: what the notes say about the code is what the code has (the limits, the tag rule, the record file, the typed word)",
      __import__("mediamtx_integrity").MAX_REDIRECT_BODY_BYTES == 64 << 10 and __import__("mediamtx_integrity").MAX_ARCHIVE_BYTES == 150 << 20
      and __import__("mediamtx_integrity").MAX_CHECKSUM_BYTES == 64 << 10
      and "^v?[0-9]+\\.[0-9]+\\.[0-9]+$" in _n1281 and __import__("cert_manager").PREVIOUS_RECORD in _n1281
      and "type `delete`" in _n1281 and __import__("cert_manager")._PRUNE_CONFIRM_WORD == "delete"
      and __import__("cert_manager").PRUNE_COMMAND in _n1281 and "--disable-pip-version-check" in _n1281)
check("1.28.1: the notes and the README name the live uploads change as the code has it (modes, marker, cap, the settings key, the opt-out that does not exist)",
      "0700" in _n1281 and "`uploads_private_pass_done`" in _n1281 and __import__("upload_modes").MARKER_SETTING == "uploads_private_pass_done"
      and "500000" in _n1281 and __import__("upload_modes").DEFAULT_CAP == 500000 and "Live upload modes" in _brk1281
      and "there is no setting to switch that off" in _brk1281 and "Kept: <folder> (no record of which pair came before the newest run" in _n1281
      and "`uploads_private_pass_done`" in _readme_now and "Member uploads are private files" in _readme_now
      and "live member uploads" in _entry1281.lower())
check("1.28.1: the notes have a Fixed section for the emote routes that says since when, and the changelog says it too",
      "## Fixed" in _n1281 and "`db.get_user`" in _n1281 and "release 1.1.0" in _n1281 and "custom emote" in _entry1281 and "since emotes were added in 1.1.0" in _entry1281
      and "db.get_user(" not in (ROOT / "server.py").read_text(encoding="utf-8"))
check("1.28.1: the README says what pip no longer asks, and names the prune command in the certificate file paragraph",
      "no request of its own to look for a newer pip" in _readme_now and "`server.py make-cert --prune [--yes]`" in _readme_now)
check("1.28.1: the notes and the changelog do not claim that no log can carry a database cell, and say the log lines elsewhere in the server are unchanged",
      "no log line or retention report carries" not in _n1281 and "cannot reach a log" not in _entry1281
      and "Log lines written elsewhere in the server" in _n1281 and "Log lines written elsewhere in the server are unchanged" in _entry1281
      and "  " not in _n1281.split("\n")[2] and "`migration_error_text`" in _n1281)
check("1.28.1: the notes name a stream key answer of 403 next to the 401, the linked uploads folder and files with more than one name, the emote category rule and the prune record rule",
      "a request that offers only a stream key gets `403`" in _n1281 and "the whole pass is skipped with one warning" in _n1281
      and "more than one name left as they are" in _n1281 and "1 to 32 letters, digits, spaces, underscores or dashes" in _brk1281
      and "`previous.json` of each folder that `.env` names today" in _n1281)
check("1.28.1: the notes carry no emoji and no 'quantum-safe' wording", not re.search("[\U0001F000-\U0001FFFF\u2600-\u27BF]", _n1281)
      and not re.search(r"quantum[- ](safe|proof|resistant)", _n1281, re.I))

# ---- 1.28.2: Debian 13 and Python 3.13 behave like Debian 12 and Python 3.11 (docs/upgrade-notes/v1.28.2.md) ----
_n1282_path = ROOT / "docs" / "upgrade-notes" / "v1.28.2.md"
_n1282 = _n1282_path.read_text(encoding="utf-8") if _n1282_path.is_file() else ""
_heads1282 = re.findall(r"^## (.+)$", _n1282, re.M)
check("1.28.2: the notes file exists, is titled 'Upgrade notes for 1.28.2', is short, and has In one minute, Breaking changes, Security, What to do and Going back to 1.28.1, in the order an operator reads them",
      _n1282.startswith("# Upgrade notes for 1.28.2\n") and len(_n1282.splitlines()) < 60
      and _heads1282 == ["In one minute", "Breaking changes", "Security", "What to do", "Going back to 1.28.1"], str(_heads1282))
_ver1282 = (ROOT / "VERSION").read_text(encoding="utf-8").strip()
_chg1282 = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
_top1282 = re.search(r"^## \[(\d+\.\d+\.\d+)\][^\n]*- (\d{4}-\d\d-\d\d)$", _chg1282, re.M)
_idx1282 = (ROOT / "docs" / "upgrade-notes" / "README.md").read_text(encoding="utf-8")
_entry1282 = _chg1282.split("## [1.28.2]")[1].split("## [1.28.1]")[0] if "## [1.28.2]" in _chg1282 else ""
_title1282 = "the portal and its tests behave the same on Debian 13 as on Debian 12"
check("1.28.2: the CHANGELOG entry, the notes file and the index agree (2026-12-09, Breaking changes and both links); VERSION has moved on with later releases",
      re.search(r"^## \[1\.28\.2\][^\n]*- 2026-12-09$", _chg1282, re.M) is not None
      and f"| [1.28.2](v1.28.2.md) | 2026-12-09 | {_title1282} |" in _idx1282
      and _idx1282.index("[1.28.2](v1.28.2.md)") < _idx1282.index("[1.28.1](v1.28.1.md)")
      and "(docs/upgrade-notes/v1.28.2.md)" in _entry1282 and "releases/tag/v1.28.2" in _entry1282 and "Breaking changes:" in _entry1282
      and f"**v1.28.2 - {_title1282}**" in _entry1282, f"{_ver1282} {_top1282}")
check("1.28.2: the README links the 1.28.2 notes (1.28.1 has left the list of the five newest with later releases)",
      "- [Upgrade notes for 1.28.2](docs/upgrade-notes/v1.28.2.md)" in _readme_now)
_sec1282 = _n1282.split("## Security")[1].split("\n## ")[0] if "## Security" in _n1282 else ""
_brk1282 = _n1282.split("## Breaking changes")[1].split("\n## ")[0] if "## Breaking changes" in _n1282 else ""
check("1.28.2: Breaking changes says None and names the deny list text; Security says there is no security fix and the blocked set is unchanged",
      _brk1282.strip().startswith("None.") and "hex-group IPv6 text on Python 3.13" in _brk1282 and "on Python 3.11 the text is unchanged" in _brk1282
      and "There is no security fix in this release" in _sec1282 and "unchanged" in _sec1282
      and "no security fix" in _entry1282 and "None." in _entry1282.split("Breaking changes:")[1])
check("1.28.2: the notes say what was measured about TLS, exactly, and nothing more (hybrid group, OpenSSL 3.5.10, library default)",
      "OpenSSL 3.5.10" in _n1282 and "X25519MLKEM768" in _n1282 and "with no configuration" in _n1282 and "OpenSSL 3.5 client" in _n1282
      and "X25519MLKEM768" in _entry1282 and "OpenSSL 3.5.10" in _entry1282)
check("1.28.2: what the notes say about the code is what the code has (hex-group text on every version, a mapped address, the shared temporary folder wording)",
      __import__("rbrowser_policy")._ip_text(__import__("ipaddress").ip_address("::ffff:1.2.3.4")) == "::ffff:102:304"
      and "::ffff:1.2.3.4" in _n1282 and "::ffff:102:304" in _n1282
      and __import__("vod_staging").dangerous_reason("/tmp", str(ROOT)) is not None
      and "shared temporary folder" in _n1282 and "mounted filesystem" in _n1282)
check("1.28.2: the README names setuptools in pip's User-Agent only where it is installed, the 1.27.0 notes agree, and the README names Debian 13 and Python 3.13 as tested",
      "and the setuptools version where setuptools is installed" in _readme_now
      and "glibc, pip and setuptools versions" not in _readme_now
      and "only where setuptools is installed" in (ROOT / "docs" / "upgrade-notes" / "v1.27.0.md").read_text(encoding="utf-8")
      and "Debian 13 (Python 3.13, OpenSSL 3.5)" in _readme_now and "Debian 12 (Python 3.11, OpenSSL 3.0)" in _readme_now)
check("1.28.2: the notes and the changelog carry no emoji, no 'quantum-safe' wording and no claim of end-to-end encryption or anonymity",
      not re.search("[\U0001F000-\U0001FFFF\u2600-\u27BF]", _n1282 + _entry1282)
      and not re.search(r"quantum[- ](safe|proof|resistant)|end-to-end|anonymous", _n1282 + _entry1282, re.I))

# ---- 1.28.3: the server-side browser starts on systemd 256 and later, typed text keeps characters that are on no key (docs/upgrade-notes/v1.28.3.md) ----
_n1283_path = ROOT / "docs" / "upgrade-notes" / "v1.28.3.md"
_n1283 = _n1283_path.read_text(encoding="utf-8") if _n1283_path.is_file() else ""
_heads1283 = re.findall(r"^## (.+)$", _n1283, re.M)
check("1.28.3: the notes file exists, is titled 'Upgrade notes for 1.28.3', is short, and has In one minute, Breaking changes, Security, What to do and Going back to 1.28.2, in the order an operator reads them",
      _n1283.startswith("# Upgrade notes for 1.28.3\n") and len(_n1283.splitlines()) < 50
      and _heads1283 == ["In one minute", "Breaking changes", "Security", "What to do", "Going back to 1.28.2"], str(_heads1283))
_ver1283 = (ROOT / "VERSION").read_text(encoding="utf-8").strip()
_chg1283 = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
_top1283 = re.search(r"^## \[(\d+\.\d+\.\d+)\][^\n]*- (\d{4}-\d\d-\d\d)$", _chg1283, re.M)
_idx1283 = (ROOT / "docs" / "upgrade-notes" / "README.md").read_text(encoding="utf-8")
_entry1283 = _chg1283.split("## [1.28.3]")[1].split("## [1.28.2]")[0] if "## [1.28.3]" in _chg1283 else ""
_title1283 = "the server-side browser starts on systemd 256 and later (Debian 13), and typed text keeps characters that are on no key"
check("1.28.3: the CHANGELOG entry, the notes file and the index agree (2026-12-09, Breaking changes and both links); VERSION has moved on with later releases",
      re.search(r"^## \[1\.28\.3\][^\n]*- 2026-12-09$", _chg1283, re.M) is not None
      and f"| [1.28.3](v1.28.3.md) | 2026-12-09 | {_title1283} |" in _idx1283
      and _idx1283.index("[1.28.3](v1.28.3.md)") < _idx1283.index("[1.28.2](v1.28.2.md)")
      and "(docs/upgrade-notes/v1.28.3.md)" in _entry1283 and "releases/tag/v1.28.3" in _entry1283 and "Breaking changes:" in _entry1283
      and f"**v1.28.3 - {_title1283}**" in _entry1283, f"{_ver1283} {_top1283}")
check("1.28.3: the README lists the 1.28.3 notes (then 1.28.2) among the five newest",
      "- [Upgrade notes for 1.28.3](docs/upgrade-notes/v1.28.3.md)\n- [Upgrade notes for 1.28.2](docs/upgrade-notes/v1.28.2.md)" in _readme_now)
_sec1283 = _n1283.split("## Security")[1].split("\n## ")[0] if "## Security" in _n1283 else ""
_brk1283 = _n1283.split("## Breaking changes")[1].split("\n## ")[0] if "## Breaking changes" in _n1283 else ""
check("1.28.3: Breaking changes says None and names PrivateTmp=yes; Security says no vulnerability is fixed and the refusal was the sandbox check working",
      _brk1283.strip().startswith("None.") and "`PrivateTmp=yes`" in _brk1283
      and "No vulnerability is fixed" in _sec1283 and "sandbox check working as designed" in _sec1283
      and "no vulnerability is fixed" in _entry1283 and "None." in _entry1283.split("Breaking changes:")[1])
_launch1283 = (ROOT / "rbrowser_launch.py").read_text(encoding="utf-8")
check("1.28.3: what the notes say about the code is what the code has (PrivateTmp=yes next to DynamicUser=yes, the 32 MiB cap, TYPE_MAP_WAIT_S of 50 ms)",
      'p("PrivateTmp=yes")' in _launch1283 and 'p("DynamicUser=yes")' in _launch1283
      and __import__("rbrowser_launch").TMP_MB == 32 and "32 MiB" in _n1283
      and __import__("rbrowser_unit.session", fromlist=["x"]).TYPE_MAP_WAIT_S == 0.050 and "TYPE_MAP_WAIT_S" in _n1283 and "50 ms instead of 10 ms" in _n1283
      and "systemd 256" in _n1283 and "On systemd 252 (Debian 12) nothing changes" in _n1283)
check("1.28.3: the README says Debian 13 with systemd 257 is tested since 1.28.3",
      _readme_now.count("since 1.28.3, Debian 13 with systemd 257") + _readme_now.count("since 1.28.3, on Debian 13 with systemd 257") == 2)
check("1.28.3: the notes and the changelog carry no emoji, no 'quantum-safe' wording and no claim of end-to-end encryption or anonymity",
      not re.search("[\U0001F000-\U0001FFFF\u2600-\u27BF]", _n1283 + _entry1283)
      and not re.search(r"quantum[- ](safe|proof|resistant)|end-to-end encrypt|anonymous", _n1283 + _entry1283, re.I))

# ---- 1.28.4: stopping a managed service is bounded; the portal's stop and restart no longer wait for a service that does not exit (docs/upgrade-notes/v1.28.4.md) ----
_n1284_path = ROOT / "docs" / "upgrade-notes" / "v1.28.4.md"
_n1284 = _n1284_path.read_text(encoding="utf-8") if _n1284_path.is_file() else ""
_heads1284 = re.findall(r"^## (.+)$", _n1284, re.M)
check("1.28.4: the notes file exists, is titled 'Upgrade notes for 1.28.4', is short, and has In one minute, Breaking changes, Security, What to do and Going back to 1.28.3, in the order an operator reads them",
      _n1284.startswith("# Upgrade notes for 1.28.4\n") and len(_n1284.splitlines()) < 45
      and _heads1284 == ["In one minute", "Breaking changes", "Security", "What to do", "Going back to 1.28.3"], str(_heads1284))
_ver1284 = (ROOT / "VERSION").read_text(encoding="utf-8").strip()
_chg1284 = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
_top1284 = re.search(r"^## \[(\d+\.\d+\.\d+)\][^\n]*- (\d{4}-\d\d-\d\d)$", _chg1284, re.M)
_idx1284 = (ROOT / "docs" / "upgrade-notes" / "README.md").read_text(encoding="utf-8")
_entry1284 = _chg1284.split("## [1.28.4]")[1].split("## [1.28.3]")[0] if "## [1.28.4]" in _chg1284 else ""
_title1284 = "the portal stops and restarts in bounded time: a managed service that does not exit is killed, with its whole process group"
check("1.28.4: the CHANGELOG entry, the notes file and the index agree (2026-12-09, Breaking changes and both links); VERSION has moved on with later releases",
      re.search(r"^## \[1\.28\.4\][^\n]*- 2026-12-09$", _chg1284, re.M) is not None
      and f"| [1.28.4](v1.28.4.md) | 2026-12-09 | {_title1284} |" in _idx1284
      and _idx1284.index("[1.28.4](v1.28.4.md)") < _idx1284.index("[1.28.3](v1.28.3.md)")
      and "(docs/upgrade-notes/v1.28.4.md)" in _entry1284 and "releases/tag/v1.28.4" in _entry1284 and "Breaking changes:" in _entry1284
      and f"**v1.28.4 - {_title1284}**" in _entry1284, f"{_ver1284} {_top1284}")
check("1.28.4: the README lists the 1.28.4 notes (then 1.28.3) among the five newest",
      "- [Upgrade notes for 1.28.4](docs/upgrade-notes/v1.28.4.md)\n- [Upgrade notes for 1.28.3](docs/upgrade-notes/v1.28.3.md)" in _readme_now)
_sec1284 = _n1284.split("## Security")[1].split("\n## ")[0] if "## Security" in _n1284 else ""
_brk1284 = _n1284.split("## Breaking changes")[1].split("\n## ")[0] if "## Breaking changes" in _n1284 else ""
check("1.28.4: Breaking changes says None for members and administrators and names the own process group for operators; Security says no vulnerability is fixed",
      _brk1284.strip().startswith("None for members or administrators.") and "own process group and session" in _brk1284 and "cgroup" in _brk1284
      and "No vulnerability is fixed" in _sec1284
      and "no vulnerability is fixed" in _entry1284 and "None for members or administrators." in _entry1284.split("Breaking changes:")[1])
_base1284 = (ROOT / "services" / "base.py").read_text(encoding="utf-8")
_mgr1284 = (ROOT / "services" / "__init__.py").read_text(encoding="utf-8")
check("1.28.4: what the notes say about the code is what the code has (own session, SIGTERM then 10 s, SIGKILL to the group, 5 s and 2 s waits, 30 s shutdown ceiling, a warning)",
      "start_new_session=True" in _base1284 and "os.killpg(pgid, sig)" in _base1284 and "signal.SIGKILL" in _base1284
      and "timeout: float = 10.0" in _base1284 and "KILL_WAIT_SECONDS = 5.0" in _base1284 and "LOG_DRAIN_SECONDS = 2.0" in _base1284
      and "SHUTDOWN_STOP_CEILING = 30.0" in _mgr1284 and "asyncio.wait(stops, timeout=self.SHUTDOWN_STOP_CEILING)" in _mgr1284
      and "logger.warning" in _base1284
      and all(x in _n1284 for x in ("up to 10 seconds", "up to 5 seconds", "up to 2 seconds", "ceiling of 30 seconds", "own session and process group", "side by side"))
      and "90 seconds" in _n1284 and "uWSGI" in _n1284 and "A warning is logged" in _n1284)
check("1.28.4: the notes say the restart into 1.28.4 can take up to 90 seconds once more, and the changelog says so too",
      "The restart into 1.28.4 is still done by the old code, so it can take up to 90 seconds once more" in _n1284
      and "The restart into 1.28.4 is still done by the old code and can take up to 90 seconds once more" in _entry1284)
check("1.28.4: the notes and the changelog carry no emoji, no 'quantum-safe' wording and no claim of end-to-end encryption or anonymity",
      not re.search("[\U0001F000-\U0001FFFF\u2600-\u27BF]", _n1284 + _entry1284)
      and not re.search(r"quantum[- ](safe|proof|resistant)|end-to-end encrypt|anonymous", _n1284 + _entry1284, re.I))

# ---- 1.29.0: CONNECTION_LAN_ALLOW, private devices that connections may reach (docs/upgrade-notes/v1.29.0.md) ----
_n1290_path = ROOT / "docs" / "upgrade-notes" / "v1.29.0.md"
_n1290 = _n1290_path.read_text(encoding="utf-8") if _n1290_path.is_file() else ""
_heads1290 = re.findall(r"^## (.+)$", _n1290, re.M)
check("1.29.0: the notes file exists, is titled 'Upgrade notes for 1.29.0', is short, and has In one minute, the exposure section, Breaking changes, Security, What to do, Using LAN targets and Going back to 1.28.4, in the order an operator reads them",
      _n1290.startswith("# Upgrade notes for 1.29.0\n") and len(_n1290.splitlines()) < 80
      and _heads1290 == ["In one minute", "What listing a device exposes", "Breaking changes", "Security", "What to do", "Using LAN targets", "Going back to 1.28.4"], str(_heads1290))
_ver1290 = (ROOT / "VERSION").read_text(encoding="utf-8").strip()
_chg1290 = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
_top1290 = re.search(r"^## \[(\d+\.\d+\.\d+)\][^\n]*- (\d{4}-\d\d-\d\d)$", _chg1290, re.M)
_idx1290 = (ROOT / "docs" / "upgrade-notes" / "README.md").read_text(encoding="utf-8")
_entry1290 = _chg1290.split("## [1.29.0]")[1].split("## [1.28.4]")[0] if "## [1.29.0]" in _chg1290 else ""
_title1290 = "connections can reach private devices that the host's owner lists in CONNECTION_LAN_ALLOW (off by default)"
check("1.29.0: the CHANGELOG entry, the notes file and the index agree (2026-12-09, Breaking changes and both links); VERSION has moved on with later releases",
      re.search(r"^## \[1\.29\.0\][^\n]*- 2026-12-09$", _chg1290, re.M) is not None
      and f"| [1.29.0](v1.29.0.md) | 2026-12-09 | {_title1290} |" in _idx1290
      and _idx1290.index("[1.29.0](v1.29.0.md)") < _idx1290.index("[1.28.4](v1.28.4.md)")
      and "(docs/upgrade-notes/v1.29.0.md)" in _entry1290 and "releases/tag/v1.29.0" in _entry1290 and "Breaking changes:" in _entry1290
      and f"**v1.29.0 - {_title1290}**" in _entry1290, f"{_ver1290} {_top1290}")
check("1.29.0: the README lists the 1.29.0 notes (then 1.28.4) among the five newest",
      "- [Upgrade notes for 1.29.0](docs/upgrade-notes/v1.29.0.md)\n- [Upgrade notes for 1.28.4](docs/upgrade-notes/v1.28.4.md)" in _readme_now)
_one1290 = _n1290.split("## In one minute")[1].split("\n## ")[0] if "## In one minute" in _n1290 else ""
_risk1290 = _n1290.split("## What listing a device exposes")[1].split("\n## ")[0] if "## What listing a device exposes" in _n1290 else ""
_sec1290 = _n1290.split("## Security")[1].split("\n## ")[0] if "## Security" in _n1290 else ""
_brk1290 = _n1290.split("## Breaking changes")[1].split("\n## ")[0] if "## Breaking changes" in _n1290 else ""
_back1290 = _n1290.split("## Going back to 1.28.4")[1] if "## Going back to 1.28.4" in _n1290 else ""
check("1.29.0: the notes say the setting is off by default and that nothing changes without it",
      "**Off by default.**" in _one1290 and "every private address is refused for connections with \"Host not allowed\", as in 1.28.4" in _one1290
      and "an install that does not set it behaves as before" in _n1290
      and "It is empty by default: every private address stays refused with \"Host not allowed\" and nothing changes for an install that does not set it." in _entry1290)
check("1.29.0: the exposure section states the five risks plainly (internet-facing path, the portal's LAN address, onward from a shell, broad ranges and bridges, finding the list by trying saves)",
      "reach the listed devices through the internet-facing portal" in _risk1290
      and "the portal's LAN address, not from the person" in _risk1290
      and "can go onward from it to whatever it can reach, outside the portal's control" in _risk1290
      and "containers or virtual machines behind this host's bridge interfaces" in _risk1290 and "172.16.0.0/12 covers the usual Docker and libvirt networks" in _risk1290
      and "can find out what is on it by trying to save connections" in _risk1290
      and "reaches the listed devices through the internet-facing portal" in _entry1290 and "the device sees the portal's LAN address" in _entry1290
      and "can go onward from it" in _entry1290 and "containers or virtual machines behind the host's bridge interfaces" in _entry1290
      and "by trying to save connections" in _entry1290)
check("1.29.0: Breaking changes says None without the setting and lists the API additions; Security says no vulnerability is fixed",
      _brk1290.strip().startswith("None for an install without the setting") and "connection_lan" in _brk1290 and "Private addresses need an entry in CONNECTION_LAN_ALLOW in .env" in _brk1290
      and "`connection.lan_target`" in _brk1290 and "No vulnerability is fixed" in _sec1290
      and "no vulnerability is fixed" in _entry1290 and "None for an install without the setting" in _entry1290.split("Breaking changes:")[1])
check("1.29.0: the notes say what going back means (one nullable column, the schema record, connections to listed devices refused again, the field shown by 1.28.4)",
      "`user_connections.lan_approved_fp`" in _back1290 and "does not read it" in _back1290 and "schema version record" in _back1290
      and "refused again at connect" in _back1290 and "`lan_approved_fp`, a 32-character fingerprint" in _back1290)
check("1.29.0: the notes carry the example entries, the IPv4 one with a port and an IPv6 one in brackets",
      "CONNECTION_LAN_ALLOW=10.0.0.220:7000" in _n1290 and "[fd00::5]:8006" in _n1290)
_host1290 = (ROOT / "host_check.py").read_text(encoding="utf-8")
_srv1290 = (ROOT / "server.py").read_text(encoding="utf-8")
_cfg1290 = (ROOT / "config.py").read_text(encoding="utf-8")
_db1290 = (ROOT / "database.py").read_text(encoding="utf-8")
check("1.29.0: what the notes say about the code is what the code has (default empty, the ranges, /8 and /48, the always-refused list, the full-scope check, the audit action, the message, the column)",
      'CONNECTION_LAN_ALLOW: str = os.getenv("CONNECTION_LAN_ALLOW", "")' in _cfg1290
      and "'10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '100.64.0.0/10', 'fc00::/7'" in _host1290
      and "LAN_MIN_PREFIX_V4 = 8" in _host1290 and "LAN_MIN_PREFIX_V6 = 48" in _host1290
      and "ip.is_loopback or is_blocked_address_lan(str(ip))" in _host1290 and "if own is None or ip in own:" in _host1290
      and '"*" not in (getattr(token, "scopes", None) or ())' in _srv1290
      and '"connection.lan_target"' in _srv1290
      and 'LAN_HINT = "Private addresses need an entry in CONNECTION_LAN_ALLOW in .env"' in _srv1290
      and '"Host not allowed. " + LAN_HINT if admin else "Host not allowed"' in _srv1290
      and "ALTER TABLE user_connections ADD COLUMN lan_approved_fp TEXT DEFAULT NULL" in _db1290
      and all(x in _n1290 for x in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "fc00::/7", "/8 (IPv4)", "/48 (IPv6)", "`connection.lan_target`", "`user_connections.lan_approved_fp`")))
check("1.29.0: the notes and the changelog carry no emoji, no 'quantum-safe' wording, no claim of end-to-end encryption or anonymity, and no unqualified 'safe' or 'secure'",
      not re.search("[\U0001F000-\U0001FFFF\u2600-\u27BF]", _n1290 + _entry1290)
      and not re.search(r"quantum[- ](safe|proof|resistant)|end-to-end encrypt|anonymous|\bsafe\b|\bsecure\b", _n1290 + _entry1290, re.I))

# ---- 1.29.1: the web terminal on a phone (docs/upgrade-notes/v1.29.1.md) ----
_n1291_path = ROOT / "docs" / "upgrade-notes" / "v1.29.1.md"
_n1291 = _n1291_path.read_text(encoding="utf-8") if _n1291_path.is_file() else ""
_heads1291 = re.findall(r"^## (.+)$", _n1291, re.M)
check("1.29.1: the notes file exists, is titled 'Upgrade notes for 1.29.1', is short, and has In one minute, Known limits, Breaking changes, Security, What to do and Going back to 1.29.0, in the order an operator reads them",
      _n1291.startswith("# Upgrade notes for 1.29.1\n") and len(_n1291.splitlines()) < 45
      and _heads1291 == ["In one minute", "Known limits", "Breaking changes", "Security", "What to do", "Going back to 1.29.0"], str(_heads1291))
_ver1291 = (ROOT / "VERSION").read_text(encoding="utf-8").strip()
_chg1291 = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
_top1291 = re.search(r"^## \[(\d+\.\d+\.\d+)\][^\n]*- (\d{4}-\d\d-\d\d)$", _chg1291, re.M)
_idx1291 = (ROOT / "docs" / "upgrade-notes" / "README.md").read_text(encoding="utf-8")
_entry1291 = _chg1291.split("## [1.29.1]")[1].split("## [1.29.0]")[0] if "## [1.29.1]" in _chg1291 else ""
_title1291 = 'the web terminal\'s key bar stays on screen on phones, also in "desktop site" mode'
check("1.29.1: VERSION, the top CHANGELOG entry, the notes file and the index agree (1.29.1, 2026-12-31, Breaking changes and both links)",
      _ver1291 == "1.29.1" and _top1291 is not None and _top1291.group(1) == "1.29.1" and _top1291.group(2) == "2026-12-31"
      and f"| [1.29.1](v1.29.1.md) | 2026-12-31 | {_title1291} |" in _idx1291
      and _idx1291.index("[1.29.1](v1.29.1.md)") < _idx1291.index("[1.29.0](v1.29.0.md)")
      and "(docs/upgrade-notes/v1.29.1.md)" in _entry1291 and "releases/tag/v1.29.1" in _entry1291 and "Breaking changes:" in _entry1291
      and f"**v1.29.1 - {_title1291}**" in _entry1291, f"{_ver1291} {_top1291}")
check("1.29.1: the README lists the 1.29.1 notes first among the five newest",
      "- [Upgrade notes for 1.29.1](docs/upgrade-notes/v1.29.1.md)\n- [Upgrade notes for 1.29.0](docs/upgrade-notes/v1.29.0.md)" in _readme_now)
_lim1291 = _n1291.split("## Known limits")[1].split("\n## ")[0] if "## Known limits" in _n1291 else ""
_sec1291 = _n1291.split("## Security")[1].split("\n## ")[0] if "## Security" in _n1291 else ""
_brk1291 = _n1291.split("## Breaking changes")[1].split("\n## ")[0] if "## Breaking changes" in _n1291 else ""
check("1.29.1: the notes say it was checked in an emulated phone browser only, and name the known limits; the changelog says so too",
      "Not yet tried on a real phone or tablet" in _lim1291 and "emulated phone browser" in _lim1291
      and "Whether a tap on the keyboard button raises the keyboard on your device is not confirmed" in _lim1291
      and "below about 400 pixels wide" in _lim1291 and "about 360 pixels without it" in _lim1291
      and "the paste dialog and the recording banner are not enlarged" in _lim1291
      and "emulated phone browser" in _entry1291 and "not yet on a real device" in _entry1291)
check("1.29.1: pinch zoom is not claimed as a fix (1.29.0 did not resize on it either); a rotation or resize while zoomed in is said to settle on zooming out",
      all("no longer resizes the terminal" not in t and "Pinch zoom leaves the terminal size alone" in t
          and "the height settles when you zoom back out" in t for t in (_n1291, _entry1291)))
check("1.29.1: the known limits say that the key bar is wider than the screen and which keys need a swipe; the changelog says so too",
      all("swipe it sideways" in t and "narrower than about 410 pixels" in t and "right arrow" in t
          and "`|`, `~`, `/`, Paste, A- and A+" in t for t in (_lim1291, _entry1291)))
check("1.29.1: Breaking changes says None; Security says no vulnerability is fixed; nothing to do beyond the usual update",
      _brk1291.strip() == "None." and "No vulnerability is fixed" in _sec1291
      and "no vulnerability is fixed" in _entry1291 and "None." in _entry1291.split("Breaking changes:")[1]
      and "Nothing beyond the usual update" in _n1291)
_page1291 = (ROOT / "static" / "terminal.html").read_text(encoding="utf-8")
_js1291 = (ROOT / "static" / "js" / "terminal.js").read_text(encoding="utf-8")
_bar1291 = (ROOT / "static" / "js" / "terminal-keybar.js").read_text(encoding="utf-8")
check("1.29.1: what the notes say about the code is what the code has (script versions, no minimum height, the keyboard button on touch screens, the enlargement, a chosen text size wins)",
      "terminal.js?v=8" in _page1291 and "terminal-keybar.js?v=3" in _page1291 and "min-height: 0;" in _page1291
      and 'id="keyboard-button"' in _page1291 and "#keyboard-button { display: none; }" in _page1291
      and "body.touch-scaled .keybar button" in _page1291 and "function touchScale(" in _bar1291 and "function viewportState(" in _bar1291
      and "if (term && !fontChosen)" in _js1291
      and "`terminal.js` version 8" in _entry1291 and "`terminal-keybar.js` version 3" in _entry1291)
check("1.29.1: the notes and the changelog carry no emoji, no 'quantum-safe' wording and no claim of end-to-end encryption or anonymity",
      not re.search("[\U0001F000-\U0001FFFF\u2600-\u27BF]", _n1291 + _entry1291)
      and not re.search(r"quantum[- ](safe|proof|resistant)|end-to-end encrypt|anonymous", _n1291 + _entry1291, re.I))

if failures:
    print(f"\ntest_readme_notes: {len(failures)} FAILED: " + "; ".join(failures))
    sys.exit(1)
print("\ntest_readme_notes: all checks passed")
