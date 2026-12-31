# Open Relay Portal

[![License: AGPL-3.0](https://img.shields.io/badge/License-AGPL_3.0-blue.svg)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/Python-3.11+-3776AB.svg?logo=python&logoColor=white)](https://python.org)
[![Release](https://img.shields.io/github/v/release/dustinm16/portal)](https://github.com/dustinm16/portal/releases)

**A privacy-first, self-hosted streaming and community platform.**

Open Relay Portal runs on a server you control and gives a community live streams with recordings and a schedule, chat, voice and notifications, with the moderation tools to run it. The same server can also give you browser-based SSH and VNC, a file manager and a proxy to your other services.

What you get:

- **Live streaming.** Go live from OBS or any RTMP app, viewers watch in the browser over HLS, every stream is recorded as VODs to your own storage, streams are private unless you make them public, the streamer gets a stream health panel, and a chat overlay puts the stream's chat over the picture in OBS.
- **Chat and voice.** Channels, direct messages, threads, search, reactions, and voice rooms that run between the participants' browsers.
- **Community tools.** Invite codes, roles, moderators, auto-moderation, announcements, anonymous posting, per-channel retention and an audit log.
- **The tools to run it.** Browser terminals and desktops (SSH, VNC and other connection types, 75 in all), a file manager, a proxy for your other web services, backups and system monitoring.

> **Dev/example instance:** [https://portal.dddvm.xyz](https://portal.dddvm.xyz) — a live development server running the latest build.

### Privacy by design

What the software does, and where its limits are:

- **No telemetry.** The portal has no analytics or tracking code and does not report usage to anyone, and you need no account on someone else's platform to run it.
- **Your server holds the data.** Messages, files and the database are on the machine you run it on. VOD recordings go to the SFTP storage the streamer configures, and a stream goes to Twitch, YouTube, Kick or another destination only if its owner sets up a relay. Chat and direct messages are encrypted at rest and the web interface is HTTPS only (publishing over plain RTMP, which is optional, is not encrypted), but nothing is **end-to-end encrypted**: the portal server, and so its administrator, can read chat, and the search index keeps the words of messages in readable form.
- **Private by default where it matters.** A stream is private until its owner makes it public. The health numbers of a live stream (bitrate, relay and recorder state) can be read only by its owner and the administrators, and they are kept in memory only and gone at a restart. Only the streamer who owns a VOD can play it in the portal; not even an administrator can play another member's. Who follows a stream is never listed, viewer counts are a number and nothing more, and a member's saved messages are visible only to that member.
- **The chat overlay link is a secret with a narrow reach.** It is a random token stored only as a SHA-256 hash and carried in the part of the address after the `#`, which a browser never sends to a server. It reaches a read-only view of one stream's chat and nothing else, and the content security policy of the overlay page allows no other host. It ends when the owner revokes or regenerates it, and when their password is changed or reset. What the overlay shows is broadcast to everyone who can see the video, also for a stream that is not public (see the limits below).
- **Notifications that say little.** A phone notification never carries message text, a sender's name or a stream title, and no alert leaves the machine until a superadmin sets up a webhook for it.
- **You decide how long things are kept.** Chat, direct messages, notifications, logs and recordings have retention settings, a channel can have its own, and moderators can prune a date range. Backup archives made with **Include member uploads** (off by default) keep their own copies of uploaded files until those archives are pruned, so deleting a file or a message does not remove it from them.
- **The optional Web Browser is not private from the server.** It hides the member's address from the sites visited, not from the portal: the portal keeps no destination log, but its administrators have root on the server and could watch a running browser, and the picture passes through the portal process (and Cloudflare, when you use it). Off by default; see [Web Browser (server-side)](#web-browser-server-side).
- **Anonymous posting has limits.** Ordinary members never learn who wrote an anonymous post, but moderators, administrators and the author can see it.
- **What does reach other hosts.** The pages' own scripts and styles all come from your server, including the libraries (hls.js for playback, Chart.js, xterm.js, highlight.js, marked, DOMPurify and noVNC, kept under `static/vendor/`; before 1.24.1 they came from the jsDelivr CDN). Voice calls ask a STUN server for each participant's address, and the default is Google's (change it with `STUN_SERVER` in `.env`). Phone notifications pass through your browser maker's push service. A link in a chat message can make a member's browser contact the linked site (preview image, YouTube embed), and the server fetches the page for the preview. With the optional Web Browser (off by default, 1.25.0) the server fetches every page a member opens, sends the name lookups of those pages to Cloudflare's DNS-over-HTTPS resolver at `1.1.1.1`, and uses DuckDuckGo as the home page and search engine; the sites see the server's address. An administrator's update check calls the GitHub API and its package check asks PyPI (a superadmin can set both to "Never by itself" under Admin > Updates), and the Cloudflare address list is refreshed weekly unless you switch that off. See [Security](#security) for the full list.
- **Limits you should know.** An administrator of the instance is effectively root on that host. A web application that an administrator proxies runs on the portal's own address with the sessions of the people who open it, so proxy only applications you trust. If you put Cloudflare or another proxy in front, it terminates TLS and can see the traffic. Your hosting provider can read what is on the disk. Portal records the IP address and browser of sign-ins in its security log, keeps the last address of each session and the addresses a member signed in from for 30 days, its device metrics keep the remote addresses connected to the host (14 days by default), and its activity feed keeps up to 500 events (`retention_activity_max`) that carry the address of the member's action. A chat overlay shows the stream's chat to everyone who can see the video, also when the stream is not public and its chat on the portal is closed to members, because the owner chose to put it on their own broadcast. It is not an anonymity tool and makes no promise to protect anyone from the operator of the server, from a host provider or from a legal demand served on either.

**Is it for you?** It suits a creator, a club, a gaming group or a small team that wants its own stream and chat on hardware it chooses, and is willing to run a server. It is not the right tool if you need messaging that the server operator cannot read, or if you do not want to maintain a server.

## Contents

[Why this exists](#why-this-exists) · [What you get](#what-you-get) · [Usage examples](#usage-examples) · [Screenshots](#screenshots) · [Quick start](#quick-start) · [Architecture](#architecture) · [Security](#security) · [Backups and rollback](#backups-and-rollback) · [Staying up to date](#staying-up-to-date) · [Streaming](#streaming) · [Reverse proxy configuration](#reverse-proxy-configuration) · [Connection types](#connection-types) · [API](#api) · [Contributing](#contributing) · [Third-party components](#third-party-components) · [License](#license)

## Why This Exists

Most of the tools a community uses to stream, chat and talk are run by someone else. That means someone else holds your messages, your recordings and your audience, and sets the rules. If they change their terms, raise prices or shut down, you lose what you built there.

Open Relay Portal puts a streaming server, chat, voice and the tools to moderate them on a server you own, so the data and the rules are yours. It is one Python process and one SQLite file, with no Docker required, and the same server can also give you remote access to your own machines.

### For communities
- **Content creators** who want to own their stream, their recordings and their audience
- **Friend groups and gaming communities** who want a private space they control
- **Clubs, teams and organizations** that want internal chat, voice and streaming without handing the data to a third party

### For people with higher privacy needs
- **Journalists, activists, organizers and NGOs** can use a server they host themselves, so chat and recordings are not held by a chat or streaming platform. That is all the software provides. It does not hide who you are from the server's operator or your hosting provider, it is not end-to-end encrypted, and whether it is safe for your situation is a judgement you have to make with your own threat model

### For infrastructure operators
- **Homelab enthusiasts** who want one portal to manage a setup from anywhere
- **Small businesses** that need remote access to internal services without maintaining a VPN
- **IT teams** who want browser-based SSH, VNC and database access with centralized authentication

## What You Get

### Live Streaming
Broadcast video to your community — like having your own private TV channel. Stream from OBS or any RTMP-compatible app, with support for hardware-accelerated encoding (NVENC, AMF, x264). Viewers watch in their browser over HLS. Every stream is automatically recorded as VOD clips and uploaded to your own storage, and you can watch your own recordings in the browser (Play in My VODs) without downloading them. Relay your stream simultaneously to Twitch, YouTube, Kick, or any custom RTMP destination. The stream settings open a health panel (bitrate with a small graph, uptime, source and codecs, relay and recorder state, warnings) and make a link for a chat overlay, a transparent page you add to OBS as a browser source. You keep full control — no platform cut, no algorithm deciding who sees your content, no surprise policy changes.

Streams are private unless you make them public. The chat of a stream that is not public can be read, joined and written to only by its owner and the admins, and its channel is left out of everyone else's channel list. **Rotate Share Link** in the stream settings replaces the viewing link, so old links, embeds and open watch pages stop working; making a public stream private rotates it for you. Private means private for the video as well: the playlist, segments, thumbnail, WebRTC playback and the info route all use one rule. The owner and the admins may always watch, a signed-in member may watch a public stream, and somebody who is not signed in may watch only a public stream whose **Allow unauthenticated access** switch is on, with its current share key. Everything else answers the same "Stream not found", so a private stream's existence and live state are not revealed. Viewing keys never appear in notifications, webhooks, cards or logs. **Allow unauthenticated access** is a separate switch that shows the video on the public live page and lets the share link play without a login.

**Following and go-live notices.** A member follows a stream from the streams page, the watch page or the bell beside a stream channel in chat, and can follow only a stream they may watch. Who follows whom is private: you see your own follows, the owner of a stream sees only a number of followers, and no one, admins included, gets a list of names. Making a stream private removes every follow of it. When a stream goes live, the owner's **Who is told** setting decides the audience: **followers** (the default for a new stream) or **everyone** who may watch it. Members in the audience get an in-portal notification, never the streamer. A stream is announced once per 10 minutes, however often the encoder reconnects, and the owner can write a **go-live message** of up to 200 characters with `{streamer}`, `{title}` and `{url}`; empty uses "{title} just went live".

**Schedule.** A stream's owner can schedule slots (one-off or weekly, in their own time zone, so a weekly slot keeps its local time across daylight saving); members who may watch the stream see a countdown on the offline watch page and an Upcoming strip on the Streams page, can mark a slot Interested and get one reminder 10 minutes before it starts, and can put the schedules they follow into a calendar application through a personal read-only link (User settings). A slot is visible exactly to those who may watch the stream: for a public stream every signed-in member who is not banned from it, for a stream that is not public only its owner and the administrators; nobody else sees an entry, a count or a reminder for it. The reminder says "<streamer> starts in 10 minutes" and nothing more for a public stream, and "A stream you are interested in starts in 10 minutes" for a stream that is not public, in the notification list, the desktop alert and the phone notification alike. The calendar link contains a secret token: proxies and servers between your calendar application and the portal can log it, so treat it like a password and use **Regenerate** or **Revoke** in User settings if it may have leaked. See the [notes for 1.23.0](docs/upgrade-notes/v1.23.0.md).

**Cards and the live strip.** A go-live also posts a card (the streamer, the title and a Watch button) into the stream's own chat. An admin can pick one **announce channel** (Admin > Settings > User Permissions) that receives the card of every public stream; it must be a channel every member can read. A card is removed from every channel when its stream becomes private, and is never posted for a private stream into a channel members can read. The chat page has a **Live now** strip above the messages with the streams that are live and that you may watch. Go-live notices to the outside (the `stream.live` webhook) carry the watch address and message but no stream key.

**Viewer counts, title and game.** The number of viewers on a stream card, in the live list and on the watch page is counted by the portal: a member is a viewer while their player passes the portal's playback check, and one account is one viewer however many tabs or devices it uses. Nothing is kept about who is watching, only a number. Somebody who reads the stream straight from the RTMPS or RTSP port is not counted. When a stream ends, its owner sees the highest count and the number of different viewers of that session as "Last session" in the stream settings; nobody else gets those figures. A stream can have a **game** of up to 60 characters, set when you create the stream or in its settings, with suggestions from the games you used before and those of public streams. It is shown with the title on cards, on the watch page and in go-live cards, and can be used as `{game}` in the go-live message. If you change the title or game while you are live, the watch page, the streams page player and the Live now strip update without a reload.

**Stream health and live controls.** The stream's owner (and an administrator) gets a **Stream health** button on the watch page, and a link to it in the stream settings, that opens a small panel: uptime, the relays and what state each is in, the recorder with the number of finished chunks still waiting to upload, the server's load, and warnings the server works out over a window so one late reading does not flap them (a relay failing, the recording stopped or refused by the disk guard, and, when the numbers exist, no data for 75 seconds and a bitrate that fell by more than half). Error texts are one of a few fixed sentences, never a destination address, URL, key or path. Nobody else can read it, a stream moderator included (the answer is the same "not found" as for an unknown stream), and nothing is stored: it lives in the server's memory and is gone at a restart. **Where the ingest numbers come from, and how coarse they are:** the panel's bitrate, graph, source and codecs, and the no-data and bitrate warnings, are worked out from MediaMTX's list of paths. The check that already asks MediaMTX every 30 seconds whether it is running reads that list, and the first page of its answer is reused for these numbers; the portal asks for further pages only when MediaMTX reports more than one (one call each, at most 10 pages in all), so with a short list there is no call of its own (the five-second viewer tick still asks MediaMTX nothing). A reading is therefore at most one every 30 seconds, so the graph has one point per 30 seconds, a stream shows no bitrate until its second reading (up to a minute after it went live), and a stopped encoder is reported after 75 seconds without growth of the received-bytes counter, not at once (the panel says so too). While MediaMTX is not running or does not answer, there are no readings. Administrators get a **Live streams** tab (Admin) listing live streams with owner, uptime, viewers, relays and recording, and two actions per stream, each asking first and each written to the audit log: **Stop relays** (the relays stay stopped until the stream ends) and **End now** (disconnects the encoder through MediaMTX, optionally replaces the stream key so it cannot reconnect with the old one, and ends the session the normal way; recordings are finished and uploaded, never deleted, and the stream chat is cleared as at any stream end). Details are in the [notes for 1.24.0](docs/upgrade-notes/v1.24.0.md).

**Chat controls on the watch page.** A stream owner can appoint up to 20 **stream mods** in the stream settings (Chat Moderators). The owner and the mods carry a Streamer or Mod badge and, in that stream's chat only, can pin a message (it shows as a banner above the chat, with an Unpin button for them), time out a member, delete messages, start and close polls, ban and unban, and set **slow mode** (off, 5, 15 or 30 seconds, from a selector in the chat header; they are not held back by it). A mod cannot act on the owner, another mod or site staff, and the owner cannot act on site staff. Appointing a mod does not let that person watch or read a private stream. A member who is banned from a stream can no longer watch it while signed in: playback answers "Stream not found" and the watch page says they are banned. Anybody who may read the chat can vote in its polls. Every one of these actions is written to the audit log.

**Watching your recordings and keeping the disk safe.** In My VODs the **Play** button on a chunk opens a player page that plays that chunk, and **Play whole session** plays all chunks of a recording as one continuous video with seeking across the whole session. Nothing is re-encoded (the portal repackages the chunk, H.264 video with AAC or MP3 audio plays, anything else is download only), and the portal keeps a size-capped playback cache on its own disk. Only the streamer who owns a VOD can play it: another member, and an administrator, get the same "not found" as for a recording that does not exist. A recording is stopped, or refused, when the disk that holds the waiting chunks is nearly full or too many chunks of one streamer wait for upload; the stream itself carries on, My VODs says what happened, and an administrator can be alerted. Chunks left over after a restart are delivered under new numbers and never replace a file on your storage. The limits are set under Admin > Settings > Data Retention. Details and what an administrator should know before upgrading are in the [notes for 1.21.0](docs/upgrade-notes/v1.21.0.md).

**Maintenance mode and announcements.** An administrator can put one service or one connection in maintenance (Edit service, Edit connection: a box, an optional end time and a short message): a member who opens it sees "Down for maintenance until 20:00" with the message and a countdown instead of an error, and the administrator still gets through. A superadmin can also switch on a global maintenance mode under Admin > Settings that does the same for everything reached through `/proxy`, the embedded browser and `/search`; sign-in, the admin pages, the API, chat and every other page keep working, and `server.py maintenance-off` clears it from the command line. Administrators can also publish announcements (info, warning or outage, with an optional start and end) that show as a banner at the top of every page until the member dismisses them or they end; the text is never turned into markup apart from bold, italic, code, http and https links and line breaks, and it is not shown on the sign-in page unless "Show before sign-in" is ticked. Details and what to know before upgrading are in the [notes for 1.22.0](docs/upgrade-notes/v1.22.0.md).

**Reference IDs on block and rate-limit pages.** A visitor who is blocked (a manual block, a failed-sign-in ban or a scanner block) or who hits a rate limit sees a short reference such as `ABCD-EFGH` and one sentence, "Give this reference to an administrator.", instead of a bare error; the page never says why, which rule or whether the block is permanent. An administrator pastes the reference into Admin > System > Network > Reference lookup, sees the stored event and whether the block is still active, and can unblock from there. Details are in the [notes for 1.22.0](docs/upgrade-notes/v1.22.0.md).

**Organising the dashboard.** Each member files the connections they can reach, their own and the ones shared with them, in their own folders and tags; nobody else sees that filing. The My Connections tab has a filter box that narrows the cards as you type (`/` focuses it from anywhere on the page, Enter opens the first match, Escape clears it), tag chips, collapsible folders, a **Recently used** row of the last five opened, a pin on every card and an **Open in** choice per card (default, same tab, new tab or the embedded browser). It works with a keyboard only and has a phone layout. Details are in the [notes for 1.22.0](docs/upgrade-notes/v1.22.0.md).

**Connection health checks.** Optional and off by default: a superadmin switches them on under Admin > Settings > Connection health checks, and a card of a pinned or recently opened connection then shows a small dot (up, down since a time, or unknown). The portal makes a plain TCP connect or a `HEAD` request to the connection's own target every minute or so, through the same refusals as a real connection (loopback, private, link-local and metadata addresses are never contacted), sends no cookie, header or secret, and never follows a redirect. Down and up are alerted once per change, with no name and no host in a third-party format. Details are in the [notes for 1.22.0](docs/upgrade-notes/v1.22.0.md).

**Request IDs and friendly error pages.** Every answer carries a short request ID (`X-Request-ID`) and every log line written while it was handled carries the same ID, so an administrator can find what happened with `journalctl -u portal | grep 'req=abcd2345'`. When a proxied service cannot be reached, the member sees a page with the connection name, that ID and a retry countdown instead of a bare error; it never shows the upstream host, address or error text. Details are in the [notes for 1.22.0](docs/upgrade-notes/v1.22.0.md).

**Chat overlay for OBS.** In the stream settings the owner can make an overlay link for the stream's chat: add it to OBS as a Browser source and the chat of that stream is drawn on a transparent background over the picture, newest line at the bottom, each line fading after a time you can set. The link carries a secret token that reaches one thing, a read-only copy of that one stream's chat as its viewers see it: the name they see (an anonymous post stays "Anonymous"), the text, the time and the owner or moderator badge, nothing else. It is not a login, no other page or socket accepts it, and it needs no cookie. A message that is deleted, moderated, pruned or wiped when the stream goes offline disappears from the overlay. Text is drawn as text only: a link in a message is not clickable and nothing in a message is loaded, so OBS never fetches an address because of what a viewer wrote. The owner has one link per stream, can regenerate it (the old one stops at once and its sockets are closed) or revoke it, and the link is shown once when it is made. The link also ends, like the calendar link, when the owner's password is changed or reset or an administrator signs them out everywhere. **Whatever the overlay shows is broadcast to everyone who can see your video**, also when the stream is not public and its chat on the portal is closed to members: the link works anyway, because you chose to put your own chat on your own broadcast. The stream settings also give the address of the compact chat window (`/watch/{id}?chat=only`) for OBS's Custom Browser Docks: a dock is your normal signed-in chat, so it uses the portal sign-in and no overlay token. At most three browser sources can use one link at the same time.

### Chat
Message your team or community in real time. Message bodies are stored encrypted on the server (encryption at rest, with a key kept on the server), but the search index holds the words of each message in readable form so that search works, and the portal itself, and so its administrator, can read the chat: it is not end-to-end encrypted. Organize conversations into channels, reply to specific messages, start threads, react with emoji, @mention people, share images, embed links and videos, and pin important messages. Scroll up to read older messages of a channel, 50 at a time, and jump from a reply, a pin, a search result or a mention straight to that message in context; a **Jump to present** bar brings you back to the newest messages. History reaches back as far as the chat retention keeps messages (7 days by default, set under Data Retention). An administrator can give one channel its own retention (and a shorter one for its uploaded files), and the moderators of a chat can prune a date range from it, with the count shown first. Search across everything with Ctrl+K. Every channel has a **bell menu** (hover the channel): choose All messages, Mentions only, Nothing or the default, or mute it for 1, 8 or 24 hours. The choice is kept on the server, is private to you and follows you to every browser. Channels you have not opened show an unread badge that updates live, a short tone can play for the channels you set to All and for mentions (with quiet hours that you set in your own browser), and desktop alerts reach you when the tab is in the background. Write `@everyone` or `@here` to notify a whole channel, in the channels where the sender is allowed to (staff, stream owners, and every member of a channel where staff switched it on), with a limit of one a minute for ordinary senders. A private channel, a direct message or the chat of a stream that is not public never shows its name or activity to anyone who may not read it. It's a full-featured chat system that lives entirely on your hardware.

### Direct Messages
Have private conversations with one person or a small group (up to 10 people), stored encrypted on the server like the rest of the chat. Supports reactions, replies, message editing, typing indicators, unread badges, and muting — everything you'd expect from a modern messaging experience, delivered instantly over WebSocket. If someone is offline, they'll see a notification when they return.

### Phone Notifications
Get a notice on your phone or in your browser when a direct message, a mention or a stream you follow needs you, even with the portal closed. Switch it on per device under **User settings > Phone notifications**, choose which of the three kinds you want, see your devices and remove any of them. On an iPhone or iPad install the portal to the home screen first (iOS 16.4 or later); on Android and in desktop browsers the browser's own permission prompt is all it needs. A push is sent only when you have no portal tab open, never carries message text, a sender's name or a stream title ("New direct message", "You were mentioned in #channel"), and is encrypted to your device; an anonymous poster is never named. It travels through the push service of your browser's maker (Google, Mozilla, Apple or Microsoft), which can see that a notification was sent to your device and when, and how big it was, but not what it says. Administrators can switch the feature off, add a push service, send a test push to their own devices and replace the push key in **Admin > Settings > Push notifications**. Nothing is sent to anyone who has not enabled it. Details and what an administrator should know before upgrading are in the [notes for 1.19.0](docs/upgrade-notes/v1.19.0.md).

### Saved Messages and Reminders
Right-click a message (or focus it with the arrow keys and press the menu key; on a phone or tablet tap the small **...** button that every message shows) and choose **Save message**; **Remind me...** saves it and asks when: in 1 hour, tomorrow 9:00, next week (Monday 9:00) or a date and time of your choosing, all in your own time zone. The **Saved** button above the chat lists what you saved with the newest first, with Jump to message, Remind me and Remove, and a saved message carries a small "Saved" marker that only you see. At the time you chose you get one notification, "Reminder for a saved message" (and a phone notification if you use them), that opens the message in context for a channel message; a reminder for a direct message opens the Saved view, where Jump to message opens the conversation, not the message in context (there is no per-message jump for direct messages). Reminders have no per-kind push switch: a phone notification follows the general push rules (push on, a registered device, no portal tab open). Only you can see what you saved: no other member, not even the author, and no administrator, sees an entry or a count. The portal keeps a reference to the message, never a copy of it, so the list shows what you can read right now: a message that was deleted or aged out, or in a channel you were removed from, shows only "No longer available" and the time you saved it. An anonymous post stays anonymous there. You can keep up to 500 saved messages and 100 waiting reminders, up to a year ahead. A reminder cannot be set for a message that is no longer available. Details are in the [notes for 1.23.0](docs/upgrade-notes/v1.23.0.md).

### Message Search
Find anything across your channels and DMs with full-text search (the Search button or Ctrl+K). Narrow it with operators: `from:name`, `in:channel`, `has:link`, `has:file`, `has:image`, `is:pinned`, `before:2026-11-01`, `after:2026-11-01` and "quoted phrases"; `from:` and `in:` can be negated with a leading `-`. Suggestion chips under the search box offer the operators, channel names and people in the room. A search made only of operators lists up to the 200 newest matches, and clicking a result opens that message in context.

You only find what you are allowed to read. A private channel you are not in, a stream chat you may not read and other people's DMs never match, and they look exactly like channels that do not exist. A search never reveals who wrote an anonymous post. Messages older than the chat retention are deleted and cannot be found.

### Voice Chat
Talk to people in real time. Choose between push-to-talk or automatic voice detection. Audio is encrypted between the participants (WebRTC DTLS-SRTP) and travels directly between their browsers; it is not stored, and it does not pass through the portal server unless you configure a TURN relay, which then carries the still-encrypted audio. The server carries only the call signalling, and the participants' browsers learn each other's network addresses.
A dropped connection (a Wi-Fi change, a brief outage) keeps your seat in the call for 20 seconds so you can rejoin it without starting over; a second tab of the same account cannot take it over.
The voice settings window (the Voice settings button next to the voice controls in chat) lets you pick your microphone and, in browsers that allow it, your speaker, shows a live level meter with the voice-detection threshold on it, can play your own microphone back to you as a test, and can keep the microphone open for a moment after you release the push-to-talk key. These choices stay in your own browser.
Right-click or long-press a name in the voice bar or the online list to set that person's volume (0 to 200%) or mute them for yourself. Like the voice settings, this is stored only in your own browser and never sent to the server.
While you are in a call, each other person's tile shows 1 to 4 small **connection-quality bars** (green is good, red is poor) from the browser's own round-trip, loss and jitter figures; hover for the numbers and whether the path is direct or relayed. Nothing about them is sent to the server.

Voice rooms hold at most 8 people by default (a superadmin sets 2 to 25 under Admin > Settings). Moderators (staff, and in a stream's own chat its owner and stream mods) can lock a room, server-mute a member or kick one from the member's menu; a timed-out or muted member cannot join and is taken out of the call. Server mute is cooperative and a kick is enforced against normal clients only: it cannot cut an existing direct link of a modified client. A penalty (timeout or mute) in a channel also takes the member out of its voice room; the one exception is that a timeout that a stream owner or stream mod placed through an anonymous post does not end a running call (the author is refused at their next join). See the [1.20.0 notes](docs/upgrade-notes/v1.20.0.md).

### Moderation and Anonymous Posting
Moderators and admins can give a channel a **slow mode** of 5, 10 or 30 seconds, or 1, 2 or 5 minutes, from its context menu; staff are exempt, and editing a message does not count as sending one. In a stream's own chat the slow mode is set from the watch page instead, to 0, 5, 15 or 30 seconds, by the stream owner, its mods and staff. **Stream mods.** In a stream's own chat the owner and the **stream mods** the owner appointed (see Live Streaming) moderate with the same tools, in that chat only: pin, time out (from the watch page for 1 minute up to a day), delete, ban, unban, polls and slow mode. A stream mod has no power in another stream's chat or in a general channel, and a refused action always gets the same "Not allowed" answer. Moderators and admins keep their site-wide powers, and an administrator can lift any stream ban, including one on staff.

The **Prune** button of a channel header (administrators, global moderators and, in a stream's own chat, its owner and stream mods) removes the messages of a date range, optionally of one member, keeping pinned messages unless you include them. It shows a **dry-run count** first and removes nothing until you confirm; for named posts it only removes what the same person could delete one message at a time, and it is audited. An anonymous post is never named in the dialog, the frames or the audit entry, a user filter never matches one, and anonymous posts follow their own rule: a moderator's range prune removes anonymous posts whoever wrote them, while an administrator's range prune leaves them in place whenever the rank rules exclude any author, for example another administrator (see the [1.20.0 notes](docs/upgrade-notes/v1.20.0.md) for the rules). In voice, moderators can kick, server-mute and lock (see Voice Chat above).

**Auto-moderation** rules (Admin > Auto-Mod) filter words (contains, exact word or regex), links (a block list of domains, or all links), excessive capitals and mention spam. A matching message is blocked and its author is told which rule stopped it; a rule can also time the author out or mute them. Edited messages are checked too, regex rules run in a separate time-limited process, and staff are stopped by a rule but never timed out or muted by it. Every trigger is recorded in the Auto-Mod action log (View Action Log).

Members can switch on **Hide my username** in the chat sidebar to post anonymously. Ordinary members never receive the account, role, nickname or avatar behind an anonymous post: not in history, search, reactions, reply previews, polls or webhooks. Moderators, admins and the author still see who wrote it, so anonymous does not mean unaccountable, and a stream owner, a stream mod or staff can ban or time out an anonymous author by message, without being shown who it is.

### Private Search
Search the web without the trackers. Portal can run [SearXNG](https://github.com/searxng/searxng) — a privacy-respecting metasearch engine that aggregates results from 70+ engines while stripping the profiling — as an optional managed service, reachable at `/search/` by logged-in users. No search history, no cookies handed to upstream engines, no ads. The SearXNG UI is re-skinned to your portal theme and carries the portal navbar, so it feels like a native page. The dashboard has a unified search bar with a **Portal** / **Internet** toggle — Portal searches your indexed chat history, Internet runs a private web search. It's a normal managed service: enable it from the Services panel to turn it on, disable it and the portal carries on exactly as before (the search bar quietly drops the Internet option). A JSON API (`/search/search?q=...&format=json`) is available for automation; scripts authenticate with a personal API key (`Authorization: Api-Key portal_...`), and any valid key can search.

### Web Browser (server-side)
A browser that runs on the portal's own server and reaches the member as a picture, at `/rbrowser` and from the dashboard card **Web Browser (on this server)**. It is for sites the embedded browser cannot handle (heavy JavaScript, sites that refuse to be framed) and for looking at the internet from the server's address instead of your own. It is **optional and off by default**: an install that does nothing gets no new process, package, mount, firewall rule or unit, the dashboard card is not drawn, and `/rbrowser` says the browser is not available.

> The Web Browser runs on the server, not on your device. Websites see the server's address, not yours. The portal has no function that records, logs or stores the addresses you open, what you type, or what is on the screen, and it keeps no history: the browser's profile lives in memory and is destroyed when the session ends. The portal does log that you started and ended a session, when, and how much data it moved; administrators can see that you have a session and whether it is active. This is not protection from the people who run this portal: its administrators have full access to the server and could observe a running browser there, including sites you are signed in to. The picture of the browser travels through the portal process and through Cloudflare's network like every other page of the portal (encrypted in transit, readable at those two points). Name lookups go to a DNS-over-HTTPS resolver (Cloudflare's 1.1.1.1), which sees the names of the sites opened from the server. Do not use it for anything you would not open on a computer that belongs to someone else.

That is the same text the page shows under **About this browser**. In plain terms, and checked against the code:

- **Pages are fetched by the server.** A site sees the server's address and location, not the member's, and a fresh browser profile every time (more CAPTCHAs, a sign-in on every visit, and some sites refuse data-centre addresses). The server's address is the operator's: every member browses from it, and a site that trusts that address trusts all of them.
- **Name lookups go to Cloudflare.** The resolver is DNS over HTTPS to `1.1.1.1`, fixed in the code (it is not a setting). The home page and the address-bar search are DuckDuckGo (`https://duckduckgo.com/`); the home page can be changed, the search engine cannot.
- **What the portal keeps.** No destination log, no page titles, no key codes, no pointer positions, no clipboard text and no picture of a session, in the database, the logs or the security events. It keeps that a session started and ended (the activity log: who, when, how many minutes, why it ended) and, in its log file, how many bytes the picture and the browser's internet traffic moved. Because no destination is kept, **two sessions that run at the same time cannot be attributed to one member in an abuse report**; an operator who needs attribution sets the number of sessions to 1.
- **What an administrator sees.** An administrator sees that a session exists (member, start time, active or idle, whether a window is attached, memory, CPU time, data in and out) and can end it. The portal has no function that lets anybody watch, join or take over a session: only the browser sign-in that created it can attach. But every administrator of this portal has a root shell on the server through the web terminal, so in practice administrators could observe a running browser, including sites a member is signed in to.
- **The picture** travels over the portal's own WebSocket (`/ws/rbrowser/{id}`), which accepts the browser sign-in only (no API key, no bearer token), through Cloudflare when you use it, like every other page.
- **Not anonymity, and not end-to-end encryption.** The portal and its operator see everything the member sees. The member's own address is hidden from the sites visited, not from the portal.

**What it needs.** Linux with systemd 249 or newer and cgroup v2 (tested on Debian 12 with systemd 252 and, since 1.28.3, on Debian 13 with systemd 257), the portal running as root (it starts the units), Chromium from the distribution (a snap does not work), `xvfb`, `x11vnc`, `xauth`, `x11-xserver-utils` (for `xrandr`), `xsel` and `python3`, a kernel that lets the portal load a small BPF filter, and unprivileged user namespaces (Chromium's own sandbox needs them; `--no-sandbox` is never used). `iptables` and `ip6tables` are optional and give only the upload limit. The admin card lists what is missing and prints the `apt-get` line; the setup wizard offers the install (step 10, default No).

**How to switch it on** (Admin > Settings, the card **Web Browser on the server**; every administrator can read it, only a superadmin signed in with the password can save):
1. Install the packages: the setup wizard offers it as an optional step (default No; re-running the wizard on an existing install rewrites the configuration from your answers, with a backup, so there run the `apt-get install -y --no-install-recommends ...` line the admin card shows instead). Nothing is installed without you.
2. Read the card: **This server** says whether the host can run it and why not, with the Chromium version (it warns when the binary is older than 45 days; the browser does not update itself, so keep Chromium and the kernel current).
3. Tick **Switched on** and save. The portal prepares the host (two small memory-backed areas under `/run`, a resource slice, the BPF filter and, with `iptables`, one firewall chain) and runs the **sandbox check** in the background: a probe unit with the same limits as a session tries the containment from the inside (blocked networks, listening sockets, hidden paths, mounts, the display, Chromium's policy and, since 1.26.2, that every renderer of a headless Chromium runs in Chromium's own namespace and seccomp sandbox). **No session can start until the check has passed**; **Run check** repeats it (it can take about 40 seconds), and a setting that changes the unit makes it run again.
4. Choose **Who may use it** (administrators only until you change it) and the limits below. The dashboard card appears for members who may use it.

**Settings** (ten keys, all under `rbrowser_`; the superadmin saves them in the card, `PUT /api/admin/rbrowser`): `enabled` (off), `min_role` (`admin`; `moderator` or `user` widen it), `max_sessions` (2; 1 to 8), `idle_minutes` (15; 5 to 120), `memory_mb` (2048 per session; 1024 to 4096), `cpu_percent` (150 per session; 50 to 400), `clipboard` (`both`; `in` or `off`), `home_url` (`https://duckduckgo.com/`; an https address of at most 300 characters), `upload_kbps` (4000; 0 for no kernel rule, or 500 to 50000) and `extra_deny` (empty; at most 32 networks in CIDR form). The seats that really exist are `min(max_sessions, max(1, memory / 3 / memory_mb))`, and the CPU per session is also held to what the host has beyond one and a half CPUs, so a small host gets fewer: with the defaults a host needs about 12 GB of memory for two sessions. The card shows the effective numbers. A change never alters a running unit; switching the feature off, or raising **Who may use it** above a member, ends the sessions affected.

**Using it.** The page starts a session (one per member, a few seconds) and shows the browser; **Fit**, **Quality** (Low, Balanced, Sharp), **Fullscreen**, **Keyboard** (a phone's on-screen keyboard), **Text** (shown where `clipboard` is not `off`: type a block of text into the browser, up to 5000 characters at a time; with `clipboard` set to `both` also **Copy from the browser**, plain text, at most 262144 bytes), **About this browser** and **End session**. A session ends when you end it, when the last browser tab in it is closed, after the idle minutes without a key or pointer move (a warning with **I am here** comes first), 5 minutes after the last window left, 4 hours after it started, when you sign out, when an administrator ends it, switches the feature off or raises **Who may use it** above you, when the portal restarts or stops, or when it uses up its data allowance (512 MiB sent or 8 GiB received, or a rate far above the upload limit or 40 Mbit/s received over a minute; a warning shows at 80%). A second sign-in of the same member (another device) cannot attach to a running session: it is offered to end it and start anew. Starting is limited to 6 sessions per 10 minutes per member.

**Theme.** The remote Chromium takes the member's portal theme when a session starts: the page sends the colour of its own toolbar and whether the theme is light or dark, and nothing else (no theme name). Chromium's tab strip then takes that colour, its toolbar row and menus a tint of the same hue, and it picks light or dark text for it; a dark theme also makes Chromium's own menus and settings dark and lets pages see `prefers-color-scheme: dark`, while a light theme leaves Chromium at its light default. A page's own content is never recoloured. The theme is fixed for the life of a session: a theme change applies to the next session. It is cosmetic and never stops a session from starting: a value that is not a six-digit colour or exactly `dark` or `light` is ignored. The colour reaches Chromium only as the policy `BrowserThemeColor`, in a small read-only file of its own beside the security policy, which holds no other key.

**What it does not do.** No downloads, no uploads (there is no file dialog), no sound, no printing, no camera, microphone or screen capture, no extensions, no developer tools, no page fullscreen, no password manager and no Chromium account or sync (a member can still sign in to a website inside a session, but the profile is thrown away at the end, so the next session starts clean). Windows other than a browser's own windows and ordinary pop-ups are never shown (a file dialog, Document Picture-in-Picture). Safe Browsing is off, so the browser gives no Safe Browsing warnings about known harmful sites. Text goes in as typed keys and dead keys do not compose (type the finished character); input methods for Chinese, Japanese and Korean work through the phone-keyboard path only. The clipboard of the device and the one in the remote browser are not linked: text goes in only where `clipboard` is `both` or `in`, and comes out only where it is `both`. Scrolling text is about 8 frames a second and video is choppy (the picture is capped at 8 Mbit/s and is a video of a browser: every key and pointer move has latency). A destination in a blocked range gives Chromium's blocked page at once when it is named as an address (`localhost`, a metadata address), and otherwise a connection that times out, because the kernel drops the packets. **At very small window sizes a page's drop-down list can touch the toolbar area, so the remote address bar is not a security indicator there; it never was one** (the same rule as the embedded browser's address bar). The search bar of the dashboard uses SearXNG; the address bar of the Web Browser searches DuckDuckGo.

**How it is contained** (the short version; see [Security](#security) for the limits):
- Every session is its own **transient systemd unit** in a resource slice, with a **dynamic user** that exists only for the session, no ambient capabilities, a read-only system, no `/home`, hidden configuration and storage paths, and memory, CPU, task and I/O limits.
- A **kernel egress deny list** (`IPAddressDeny`) blocks the loopback, private, link-local, carrier-grade NAT, multicast and reserved ranges of IPv4 and IPv6 (including the mapped, NAT64, Teredo and 6to4 forms that can carry an IPv4 address), the cloud metadata addresses, the host's own addresses and the networks they sit on, its gateways and DNS servers, and your `extra_deny` list. Over IP the browser cannot reach the server's own services or your local network (the Security list names what the unit shares with the host besides IP).
- An **ingress BPF filter** drops the first packet of every incoming TCP connection to the unit, so nothing in it can accept a connection; a check after the start and another every 30 seconds look for a listener anyway.
- A **managed Chromium policy** (blocked file, download, extension, sign-in, print, capture and device features, DNS over HTTPS only) is written into the unit; Chromium's **own sandbox stays on**.
- The member's input passes an **RFB client-message filter** in the portal: only six message types, whole and bounded, and nothing that could reach the display server's clipboard; anything else closes the connection and writes a security event.
- Everything the browser writes (profile, caches, `/tmp`) is in memory-backed areas of a fixed size, gone when the session ends. `/tmp` and `/var/tmp` are one **shared 32 MiB area for all sessions**; a session that takes more than 12 MiB of it is ended.

**Set-up steps worth doing.** Add the server's public address to `extra_deny` when it is not on one of its interfaces (behind a NAT, for example), so the browser cannot connect back to the server's services through it; add the addresses of any service that allow-lists the server, because every member then browses as that address. Set `kernel.yama.ptrace_scope=1` and keep the kernel and Chromium updated: the feature deliberately feeds web content from the internet to your machine, and Chromium's sandbox needs user namespaces, so a browser exploit that also escaped the sandbox would land in a locked-down unit but on your kernel. A portal update or restart ends every running session (the page says why). The card's **Kernel upload limit** line says whether the upload rule is in force (it needs `iptables` and `ip6tables`; without them the browser's upload is still budgeted but not shaped).

### Data Retention
Set policies for how long chat messages, DMs, notifications, activity logs, security events, session recordings, and expired tokens are kept. Automatic cleanup runs on a schedule (default every 6 hours) with optional database compaction. Run cleanup on demand anytime from the admin panel. An administrator can also give one chat channel its own retention in days, and its uploaded files a shorter one, from the **Retention** window of the channel header (an empty field follows the global setting; a shorter value needs a confirmation that shows how many messages and files the next cleanup would remove). The recordings folder has a total size budget (`recording_max_total_mb`, default 2048 MB, `0` for none).

### Running the Server: Remote Access, Files, Services and Administration
The parts below are for running the portal and reaching your own machines: remote access, files, services, game servers, metrics, themes, administration, access control and backups.

### Remote Access
Control other computers from your browser — no special software needed on your end. Connect to SSH terminals, VNC desktops, SPICE consoles, databases, and more — all through a secure WebSocket connection. 75 connection types are supported across 17 categories, each with a setup guide. A Quick Add bar lets you create common connections (SSH, VNC, MySQL, PostgreSQL, Proxmox, HTTP Proxy) with one click. Each member files connections in their own folders and tags (also ones shared with them), finds them with the filter box (`/` focuses it, Enter opens the first match) and sees the last five opened under Recently used.

On a phone or tablet the web terminal shows a **key bar** above the on-screen keyboard: Esc, Tab, sticky Ctrl and Alt (tap once, then type the next key), arrow keys, `|`, `~`, `/`, Paste and text size buttons (swipe the bar sideways to reach the ones that do not fit). A button in the terminal header brings up the on-screen keyboard. Pasting more than one line asks for confirmation first, and when the browser will not let the page read the clipboard a text box takes the paste instead. On a phone set to "desktop site" the controls and the default text are enlarged to stay usable. The bar is shown by default only on touch screens; the key bar button in the terminal header turns it on or off and the choice is remembered in the browser.

SSH and SFTP connections verify the remote server's host key. The first time you connect, Portal shows the key's fingerprint (SHA256) instead of connecting; compare it with the server's, then choose **Accept this key**. If the key later changes, the connection is refused until the connection's owner accepts the new one. Portal sends a remote host only the credentials stored on the connection, never the server account's own SSH keys or agent. The connection form has a **Do not verify host key** option; it is off by default and not recommended.

**Session recording (SSH).** An administrator can switch on **Record sessions** on an SSH connection of their own; the session's output (never keystrokes; what the remote side echoes back, such as typed commands, is output and is recorded) is then saved as an asciicast file, and the terminal shows **This session is recorded** to whoever is using it, before anything is captured. Recordings can contain secrets that were shown on screen, so only administrators can list, play, download or delete them, in the **Recordings** tab of the admin page (every play, download and delete is written to the audit log, and a disk budget keeps the folder in check). It is off for every connection until it is switched on. Details are in the [1.20.0 notes](docs/upgrade-notes/v1.20.0.md).

For web-based services, Portal includes a built-in embedded browser with tabbed browsing and keyboard shortcuts (Ctrl+T for new tab, Ctrl+W to close, Alt+arrows for back/forward). Browse web dashboards, admin panels, or any website through Portal's secure proxy. Every user gets a default **Web Browser** connection; its home page is Portal's own private search (SearXNG) when that service is enabled, otherwise DuckDuckGo. From the private-search home, clicking a result opens it in a new tab *inside* the embedded browser (multi-site connections) or in a real browser tab (single-site connections). The embedded browser is session-aware — log out anywhere and any open browser window returns to the login page. Add it from the connection form's **Web Browser (private search)** preset. The address bar of the embedded browser is a convenience, not a security indicator: the portal marks an address it could not confirm in two cases (a page that reports an address on another site than the one the portal requested, and a page that does not answer the portal (an image, plain text, a file, or a page that stops the portal's script)), but a hostile page may still find a way to show a wrong address, so check a site's identity by opening it in a real browser tab before entering a password. For general browsing, the optional [Web Browser (server-side)](#web-browser-server-side) (1.25.0) runs a real Chromium on the server instead; the embedded browser stays for proxied applications and this release does not change it. No VPN required — if you can reach your portal, you can reach everything behind it.

**Devices on your own network (`CONNECTION_LAN_ALLOW`, 1.29.0).** Step by step, with troubleshooting: [Connecting to a device on your own network](docs/lan-devices.md). A connection (SSH, SFTP, a web interface, Proxmox and the other types) cannot point at a private address: loopback, link-local, private (RFC 1918), shared (100.64.0.0/10) and every other non-public address is refused with "Host not allowed". This setting is off by default. When Portal runs inside the network that holds the devices, the owner of the host can list them in `.env`: `CONNECTION_LAN_ALLOW=10.0.0.0/24, 10.0.0.220:7000`, IP addresses or CIDR networks, each optionally with a port (an IPv6 address in brackets when a port is given). Only private-use ranges are accepted (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 100.64.0.0/10 and IPv6 fc00::/7), nothing broader than /8 (IPv4) or /48 (IPv6), and any other entry is ignored with one warning in the log at start. It is a file setting on purpose: changing it needs access to the host, so a browser session of an administrator cannot widen it, and Admin > Settings shows it read-only (the entries to a superadmin only). Whatever is listed, a connection can never reach loopback, link-local, multicast or the unspecified address, a cloud metadata address, or any address of the machine Portal runs on (so none of Portal's own or its managed services' ports). Only an administrator (role `admin` or `superadmin`, with a browser session or a full-access key) can create or edit a connection to a listed address; for anyone else the answer stays "Host not allowed", and a connection whose owner is no longer an administrator stops reaching listed addresses. The listed address and its port are checked again each time a connection is opened, for every address a name resolves to, and for every redirect and sub-request of a web connection, so a name that later points elsewhere, or a page that redirects to an unlisted private address, is refused. Anyone the connection is shared with can then open it: for them Portal becomes a path from the internet-facing site into the listed devices, and the device sees the connection coming from Portal's LAN address, not from the person. List only what you mean to expose: single addresses with their port where possible. A broad range can cover more than the devices you have in mind, for example containers or virtual machines behind this host's own bridge interfaces (172.16.0.0/12 covers the usual Docker and libvirt networks). An entry with a port restricts both saving and opening to that port. Someone who is given a shell on a listed device (an SSH connection) can go onward from that device to anything it can reach, outside Portal's control. An administrator who is not a superadmin cannot read the list, but can find out which addresses are on it by trying to save connections. A connection reaches a listed address only after an administrator with a full-scope credential (a browser session, or a full-access token or key) has saved it with that target and the list covered it at that moment: the approval is stored with the connection and is lost as soon as its host, port or a target URL is edited (by anyone; the same administrator saving it again earns it back), so a name that was public, or did not resolve yet, when it was saved, or a connection saved before its owner became an administrator, never reaches the list later. Creating a connection to a listed address or changing its host is written to the audit log (`connection.lan_target`: who and which connection, no address).

### Sharing Access
Give another Portal user access to a connection you set up — click **Share** on the connection card, type their username (multiple people allowed), and they'll see it on their own dashboard and can use it through the embedded browser, web shell, xterm or VNC. They can't edit or delete it, and access is revoked the moment you remove them: their open sessions on it are closed too. A web connection opens for the people it is shared with in an isolated sandbox that cannot act as them in the portal (they are asked once before it first opens), unless it is an administrator's own connection, which runs on the portal's own address as each person who opens it; the share dialog says which ([notes](docs/upgrade-notes/v1.24.1.md)). A share can end by itself: the dialog asks how long it lasts (30 days preselected; 1 hour, 8 hours, 1 day, 7 days, 90 days or until you revoke it), the card shows the time left, and **All my shares** lists every share with who gave it, when and until when. Admins can likewise grant a non-admin user the ability to **start / stop / restart**, **view logs**, or (for Portal-deployed game servers) **browse and edit the server's files and download backups** — jailed to that server's own directory tree — for a single managed service — no full admin rights needed, and a grant can carry an end time just like a share (an admin sees every grant and share on the portal under **All grants on the portal**). Every action they're allowed shows as a labelled button on that service's card on their own dashboard.

An SSH connection with a password can **store the password** (the connection form's "Store password", with "Prompt each time" turned off). The password is kept encrypted, is never shown again to you or to anyone you share the connection with, and is used without asking by the web shell and the file browser, so a person you share it with opens a shell as that account in one click, **without knowing the password**: the share dialog warns you of that. It is sent only to a host whose key you have accepted, and changing the connection's host, port or username removes it. With "Prompt each time" (the default) the terminal asks every time, as before.

### File Management
Browse, upload, download, and edit files on your server or on remote machines through the web. The file manager works with your server's local filesystem (for admins) and with any SFTP connection you've set up. When you have multiple SFTP connections, a dual-pane commander-style view lets you move files between remote machines side by side.

### System Monitoring
See what's running on your server at a glance — active processes, systemd services, network interfaces, and open ports. Start, stop, or restart services. Kill runaway processes. All integrated directly into the admin panel as a tab, so you don't need to open a terminal for routine server management. Portal also watches managed services: after three failed health checks in a row a service counts as down, and after two good ones as up again. A service you stopped on purpose, or a game server stopped for an update, stays quiet. Starting, stopping and restarting from the panel is written to the audit log.

You can also promote any installed systemd unit — a game server, a database, a file share — to a **managed service** of type `systemd`. Portal then shows it alongside MediaMTX and SearXNG with the same start/stop/restart controls, health, and (journal) logs, and reflects the unit's state even when it's changed outside Portal. Portal only ever stops such a unit when you explicitly click Stop — never on its own restart or when you remove the entry.

### Game Servers
Deploy dedicated game servers straight from the admin panel. The **Game Servers** tab has a searchable catalog of ~85 games (Palworld, Valheim, Project Zomboid, Rust, ARK, CS2, Team Fortress 2, Arma 3, DayZ, Satisfactory, 7 Days to Die, and many more — admins can add their own entries too); pick a game, name the instance, and Portal runs the SteamCMD install, generates a systemd unit, and registers it as a managed service. From there you get start/stop/restart, live journal logs, a one-click **SteamCMD update** (with an "already up to date" check), an **editor for the launch arguments and stop signal** (no shell runs them — arguments reach the game verbatim), and a **commander-style file browser** jailed to that server's own directory tree — click the server's card to open it. Navigate the install dir (and, for games like Project Zomboid that store config elsewhere, the config/saves dir), sort the list by name, size, or modified date, right-click a file for a context menu to edit, download, rename, or delete it, upload new files (multi-select or drag-and-drop), or pull a full `.tar.gz` **backup** of the config and save/world files. The editor has syntax highlighting for the config formats you'll actually run into (INI/CFG, JSON, XML, YAML, TOML, Lua, properties). The game's known settings files are pinned at the top for quick access. Everything runs under the same unprivileged account as a hand-rolled setup would — and, as of the same tab's **Storage Locations** card, more than one disk: register additional directories, pick which one new deploys default to, or point an individual deploy at a specific one. No `.env` edit or restart needed to add a second disk once the first is configured.

Each server is a managed service, so you can **grant** a non-admin user `Control`, `Logs`, and/or `Files` — every action they're allowed shows up as a clearly-labelled button on that server's card on their own dashboard (start/stop/restart, view logs, edit config, download a backup), and nothing else. Already running servers via hand-rolled systemd units can be adopted onto this machinery without a reinstall.

Servers with no Linux build, such as Enshrouded, run under Wine in their own prefix. A deploy detects a Windows-only game and sets this up itself, including installing Wine on Debian-based hosts. Only some of these games have been tested; see [Windows-only game servers](docs/WINDOWS-GAME-SERVERS.md) for the limits.

### Device-Wide Metrics
The Metrics tab keeps a persisted, whole-host history — not just Portal's own traffic. Every 60 seconds Portal samples CPU and memory per service/process, every listening port and the connections sitting on it, and which remote IPs are talking to the box (with the ports they're hitting and the process serving them). Charts cover anywhere from 6 hours to 14 days; history survives restarts. Retention is configurable under Settings → Data Retention (default 14 days). Counts are point-in-time samples, so a connection that opens and closes between ticks won't appear.

### Visual Theming
Twenty-eight built-in themes — switch with the palette icon in the navbar. The core set: **Dark** (navy, default), **Black** (OLED), **Grey**, **Slate**, **Light**, and **High Contrast**; accent hues **Blue**, **Purple**, **Cyan**, **Green**, **Red**, **Rose**, **Orange**, **Amber**; developer palettes **Nord**, **Dracula**, **Solarized** (dark & light), **Gruvbox**, **Tokyo Night**; light readers **Sepia** and **Nord Light**; vibrant **Synthwave**, **Matrix**, **Cyberpunk**; and three animated gradients — **Aurora**, **Nebula**, **Ember** (which hold a static mid-blend under `prefers-reduced-motion`). Your preference persists across sessions via localStorage and applies before the first paint so there's no flash. The theme follows you everywhere — the login page, every public page, and the SearXNG search UI, which is re-skinned to the active portal theme and wears the portal navbar.

### Administration
Manage users with a clear role hierarchy — Super Admin, Admin, Moderator, and User. Create invite codes to let people register (daily rotating, single-use, or time-limited). Require two-factor authentication. Issue API keys for automation, scoped to what the script needs, expiring after 90 days by default and optionally bound to the networks they are used from. Manage SSH keys, monitor traffic patterns, and scan for vulnerabilities. Administrators also play, download and delete SSH session recordings in the **Recordings** tab, and nobody else can see that they exist. Administrators put a service or a connection in maintenance and publish announcements, and look up the reference ID a blocked visitor reports (Admin > System > Network > Reference lookup); a superadmin switches the global maintenance mode and the connection health checks on. All administration happens through the admin panel in your browser.

### Sessions
**Dashboard > Profile Settings > Sessions** lists every browser login and token of your account with the browser and system (read from the User-Agent by a small local parser, nothing is looked up online), when it was signed in and last used, and its last IP address. Sign out one device, or choose **Sign out other devices**; a signed-out session loses its chat, voice call and proxied downloads at once. API keys are listed separately and are not touched. Admins can sign a user out everywhere from Manage Users, within the role hierarchy.

### API Keys
Scripts and integrations sign in with a personal **API key**, made in the dashboard's **API Keys** window (shown once, stored only as a hash). The key window asks for what the key may do and where it may be used from, so a key can be as small as the script needs:

- **Scopes.** A scope picker lists every scope the portal checks (`*`, `admin`, `services:read`, `access:*`, plus any a service requires, for administrators). A member who is not an administrator always gets `services:read,access:*`. A key with `*` and no expiry shows a warning.
- **Expiry.** A new key expires in 90 days by default; choose 30, 90, 180 or 365 days or Never (the API takes `expires_days`, 1 to 3650, or `"never"`). An expired key stops working and is cleaned up with the other expired keys.
- **Address binding.** A key can be limited to up to 10 addresses or networks (for example `203.0.113.0/24`). From any other address it answers the same `401` as a wrong key, and the refusal is a security event. Binding relies on the portal seeing real visitor addresses: check that Admin > Overview shows no Proxy Trust warning first.
- **Where it was used.** The key list shows the address the key was created from and the address it was last used from, and gives an administrator's own keys a **Stale** badge when they have not been used for 90 days.
- **Only a sign-in creates keys.** A request authenticated with an API key cannot create another key, so a bound or expiring key cannot be used to make an unbound one.

See the [notes for 1.18.0](docs/upgrade-notes/v1.18.0.md) before upgrading: a script that made keys without an expiry now gets 90-day keys.

### Security Events and Audit Trail
A **security event log** records sign-ins and failures, two-factor events, logouts and session sign-outs, API key, password, role, user and invite changes, IP blocks and unblocks, SSH host key accepts, rate-limit trips and changes to the log's own settings. Each row stores the IP address and user agent it came from. Passwords, codes, tokens and keys are never recorded, and a failed login for a name that is not an account does not store the typed name. Only a superadmin can read it (Admin > Audit Log, with Security and Auth filters and CSV or JSON export), and it is kept 180 days by default (Data Retention). Floods from outsiders are aggregated per source and minute, so they cannot fill the database.

The moderation **audit log** next to it records what staff do: moderation actions, service control, backup downloads and settings changes.

### Address Blocking
Admins can block IP addresses, permanently or for a time. Automatic blocks (the optional scanner blocking) are lockout-safe: they skip loopback, private networks, this host's own addresses, trusted proxies, Cloudflare and a **never-ban list** you edit in Admin > Settings (or set with `NEVER_BAN_CIDRS`), and they never override a manual block. If you lock yourself out, stop the portal and run `server.py unblock <ip>` or `clear-bans`. **Failed sign-in blocking** is optional and off by default (Admin > Settings > Failed sign-in blocking): when turned on, an address that fails 20 sign-ins in 10 minutes is blocked for 15 minutes, doubling on a repeat within 7 days up to 24 hours, never permanently. Blocks are stored (they survive a restart) and show in the block list with a Kind column (`login` or `probe` for an automatic block, a dash for one made by hand) and their expiry. A failure from an address that any account signed in from within the last 30 days is not counted, whichever account it names, so only the general rate limit of 100 requests a minute per address slows guessing from such an address; the never-ban list applies as above. Scanner (probe) blocks do not have the sign-in exemption: only the never-ban rules protect an address from them. A **logged-out request limit** (Admin > Settings > Logged-out request limit, on by default, 5 to 600 requests a minute, 30 by default) answers `429` to a client with no valid sign-in that sends too many requests to `/proxy`, `/search` or `/browser`; it blocks nothing and never touches `/login`. A weekly job refreshes the built-in Cloudflare range list (on by default, can be switched off, sends no portal data); a list that fails the safety checks is held for a superadmin to approve or dismiss, and **Use the built-in list** undoes it. The portal also warns when `TRUSTED_PROXIES` looks wrong. A blocked visitor, and one held by a rate limit, sees a page with a **reference ID** such as `ABCD-EFGH` and no reason; the **Reference lookup** field in Admin > System > Network shows the stored event and can unblock from there ([notes](docs/upgrade-notes/v1.22.0.md)).

### Certificates and Transport Security
Every way of installing a certificate (upload, self-signed, Let's Encrypt, Apply, `setup`, `server.py make-cert --install`) first loads the pair into a throwaway TLS context of the Python the portal runs on, the same thing the service does at start-up, and refuses a pair that cannot be used (an encrypted key, an ML-DSA or Ed25519 certificate as the main one, a chain over 10 certificates or 100 KiB) with a plain reason and nothing written. New self-signed certificates are ECDSA P-256 (RSA 4096 stays selectable). Changing the certificate or the host name needs a superadmin. `server.py make-cert --type {ecdsa-p256,rsa-4096,ed25519,ml-dsa-44,ml-dsa-65,ml-dsa-87} [--ca] [--install]` makes a pair in `data/certs/made-<time>/` and says whether this server's TLS library can load it; `server.py check-tls` prints the facts of the Transport security card without the web page ([notes](docs/upgrade-notes/v1.28.0.md)).

**Where the files live.** The private certificate authority is in `data/ca/` (`ca.pem` public, `ca.key` owner-only); pairs made by the admin routes, `setup`, `make-cert` and the admin action are under `data/certs/`; a pair that was already in `certs/` stays there. Every run of "Use the portal's own certificate authority for this server" leaves a `server-*` folder (with a private key) there. Since 1.28.1 ([notes](docs/upgrade-notes/v1.28.1.md)) the Transport security card counts the ones nothing uses, and `server.py make-cert --prune [--yes]` lists them with their creation time and key type and deletes them only with `--yes` or a typed `delete`; it takes the `.env` lock that the run holds while it writes `.env`, keeps every folder `.env` names (through a link or a relative path too) and the pair the last such run replaced (the way back; for folders made by 1.28.0, which hold no record of it, the newest folder nothing uses stays), never touches `certs/`, `data/ca` or a link, and does nothing when `.env` cannot be read. Every release's rollback keeps `data/`; snapshots made by 1.28.0 and backup archives do not copy `data/ca` and `data/certs` (copy `data/ca/` by hand to a place only you can read).

**A private certificate authority (optional).** `POST /api/certs/ca` or `server.py make-cert --ca` makes one. Send members to the page `/ca` (signed-in members): it shows the root's SHA-256 fingerprint to compare with what you tell them outside the portal, the warning below, generic install and remove steps and the download.

> No client trusts a certificate from the CA (or a self-signed one) until the member installs the root; and an algorithm being supported by a client is a separate thing from trust. Installing this root lets whoever holds `data/ca/ca.key` on the server (the operator, and every administrator, who is root-equivalent) issue certificates your device trusts for ANY website. Install it only if you trust them with that, and remove it when you leave. The root has no name constraints, so it can vouch for any name. Whoever steals a copy of `ca.key` can impersonate any website to every member who installed the root, until the members remove it; the key is owner-only on the server and is in no backup archive. Snapshots made by 1.28.0 and later leave it out; a snapshot made by an older release after going back copies it. Members should compare the fingerprint of the file they install with what the administrator tells them.

**Transport security.** Admin > Settings > Transport security reports what the server does for the connection between a browser and the portal. Each row says whether it was measured by a handshake inside the server or read from the library version. A post-quantum signature (ML-DSA) certificate proves which server you reached while the connection is being made; it does not protect traffic someone records today to decrypt later, which is the job of the key exchange. Public certificate authorities do not issue ML-DSA certificates, so one is only for members who install the portal's own root, and it is served only as an additional chain next to the classical certificate (`SSL_PQ_CERT`, `SSL_PQ_KEY`), when both leaves come from the portal's own authority, cover the same names and the runtime can load it; otherwise it is skipped with one warning.

### Backups and Restore
Daily backup archives are on by default (the newest 7 are kept). An archive holds a consistent copy of the database, the files needed to read it and a manifest of hashes; you can add an extra destination directory, run **Back Up Now**, and download an archive (superadmin, browser login only). `server.py restore-archive` verifies an archive and unpacks it into an empty directory. Every update takes a backup first and does not start if it fails. Archives can optionally carry the member uploads (off by default, 1.24.2). Treat an archive like root access to the portal. Details are under [Backups and Rollback](#backups-and-rollback).

### Notifications and Alerts
Besides signed generic JSON, outgoing webhooks can send to **ntfy, Gotify, Discord and Slack**. A superadmin can create **system webhooks** (Admin > Webhooks) and subscribe them to fourteen kinds of alert, plus a notice sent whenever alerts were held back by the limits: failed sign-in bursts, two-factor turned off, API key created, role changed, IP blocked, update available, service health changes, certificate expiry and renewal failure, game server crashes, backup success and failure, moderation actions and automod triggers. Each alert can also appear as an in-portal notification for admins. When a stream you follow (or, if its owner chose everyone, any stream you may watch) goes live you get an in-portal notification with the owner's go-live message, linked to the stream. The `stream.live` webhook goes to the hooks subscribed to it for a public stream, and only to system webhooks (generic format) for a private one; its payload carries the watch address and message and no stream key.

The defaults are cautious. **No alert leaves the machine until a superadmin creates a system webhook and picks alert events**; `*` never includes an alert. A message to ntfy, Gotify, Discord or Slack carries a title, a one-line summary and the portal name, and no message text, IP address or token. IP addresses, user agents and rule names are added only when a hook's **include_details** switch is on (off by default). `message.created` goes to such a hook only when listed by name, and never for private channels, DMs or non-public stream chats. An anonymous post is sent with its author shown only as "Anonymous". Credentials are stored encrypted and never shown again, and a hook cannot be aimed at private or loopback addresses unless a superadmin allows it for a self-hosted ntfy or Gotify. Alerts are rate-limited, and a notice says what was held back. The formats were tested against local test receivers only, so press **Test** on a new hook before relying on it.
## Usage Examples

Here are a few ways people use Open Relay Portal:

- **"I want to stream for my friends without a public platform."** Go live from OBS to your portal's RTMPS address. Your friends open your portal URL in their browser and watch. Recordings are saved automatically.

- **"Our team needs a private group chat with voice."** Create channels for different topics, invite your team with an invite code, and use voice chat when you need to talk. Everything stays on your server.

- **"Our organization wants chat and voice on infrastructure it runs itself."** Deploy Portal on your own infrastructure. Chat is encrypted at rest and voice goes between the participants' browsers, so a third party does not hold the data; whoever administers the server can still read the chat.

- **"My friend needs help with their computer."** Open a VNC connection in your browser and see their screen in real time — walk them through the fix or take control directly.

- **"I need a file from my home server while I'm traveling."** Log into your portal from any browser, open the file manager, and download what you need. No VPN setup, no special app.

- **"I manage a home server with several services."** Add each service as a connection in Portal — Proxmox, Home Assistant, Grafana, Pi-hole, whatever you run. Access all of them through one authenticated dashboard in your browser, from anywhere.

## Screenshots

All pictures are taken from a throwaway demo instance with made-up members and addresses.

### Overview

![Dashboard](docs/screenshots/dashboard.png)
*Dashboard — services, connections, streams, recent activity and system stats*

![Organised connections](docs/screenshots/dashboard-organise.png)
*My Connections (1.22.0) — the filter box, tag chips, the Recently used row, folders (two collapsed) and a pin on each card. The status dots are the optional health checks working on a demo instance: green for up, red for down, grey for unknown. The demo's checks were pointed at one loopback listener (up) and one closed loopback port (down) made for the picture, and the host names shown on those cards are the fictional ones the connections were created with*

![Folder and tags dialog](docs/screenshots/dashboard-organise-dialog.png)
*Folder and tags dialog — the filing is the member's own, also for a connection shared with them*

<table>
<tr>
<td valign="top" width="50%"><img src="docs/screenshots/about.png" alt="About" width="100%"><br><em>Feature guide and documentation</em></td>
<td valign="top" width="50%"><img src="docs/screenshots/login.png" alt="Login" width="100%"><br><em>Sign-in page with TOTP two-factor support</em></td>
</tr>
</table>

<table>
<tr>
<td valign="top" width="50%"><img src="docs/screenshots/guides.png" alt="Guides" width="100%"><br><em>Connection setup guides — step-by-step documentation for all 75 connection types</em></td>
<td valign="top" width="50%"><img src="docs/screenshots/guides-detail.png" alt="Guide detail" width="100%"><br><em>Guide detail — requirements, setup steps and security advice per type</em></td>
</tr>
</table>

![API Docs](docs/screenshots/api-docs.png)
*API Documentation — interactive endpoint reference*

### Announcements, maintenance and error pages

![Announcement banner](docs/screenshots/announcement-banner.png)
*An administrator announcement (warning level) as a banner above the navbar of every page, with Dismiss*

<table>
<tr>
<td valign="top" width="50%"><img src="docs/screenshots/maintenance-page.png" alt="Maintenance page" width="100%"><br><em>What a member sees for a connection in maintenance: the name, the end time, the administrator's message and a request ID</em></td>
<td valign="top" width="50%"><img src="docs/screenshots/upstream-error-page.png" alt="Upstream error page" width="100%"><br><em>The page for a service that cannot be reached (here: search, which is not running on the demo) with its request ID and a retry countdown; no host, address or error text</em></td>
</tr>
</table>

<img src="docs/screenshots/block-page.png" alt="Block page" width="480"><br>
*What a blocked visitor sees: a reference and one sentence, no reason*

### Chat and voice

![Chat](docs/screenshots/chat.png)
*Chat — channels, polls, pinned messages and online users*

![Chat scrollback](docs/screenshots/chat-scrollback.png)
*Scrollback — reading older messages with a Jump to present bar*

![Chat search](docs/screenshots/chat-search.png)
*Search operators — `from:casey has:link` with link badges on the results*

![Message menu with Save message and Remind me](docs/screenshots/chat-message-menu.png)
*Message menu (1.23.0) — Save message and Remind me... next to Reply, React and Copy Text; the two messages above it carry the small Saved marker that only you see*

![Saved view](docs/screenshots/saved-view.png)
*Saved view (1.23.0) — the Remove unavailable entries button above the list, a saved message with Jump to message, Remind me and Remove, one with a reminder set for tomorrow 9:00, and one that is no longer available (deleted: only the time it was saved is left)*

![Direct Messages](docs/screenshots/dms.png)
*Direct Messages — private 1:1 and group conversations with encryption at rest*

![Voice moderation](docs/screenshots/voice-moderation.png)
*Voice — a moderator's view of a room: the connection-quality bars on the other member's tile, the Lock room button and the member's menu with Server mute and Kick (two demo members, Chromium's fake microphone)*

<table>
<tr>
<td valign="top" width="50%"><img src="docs/screenshots/chat-prune.png" alt="Prune dialog with a dry-run count" width="100%"><br><em>Prune — the dry run shows how many messages a range would remove before anything is removed, and what a range prune does with anonymous posts</em></td>
<td valign="top" width="50%"><img src="docs/screenshots/chat-retention.png" alt="Channel retention window" width="100%"><br><em>Retention — an administrator's per-channel days for messages and for uploaded files (typed, not saved)</em></td>
</tr>
</table>

<img src="docs/screenshots/voice-settings.png" alt="Voice settings" width="300">

*Voice Settings — voice detection mode, live level meter with the threshold line, sensitivity, and input and output pickers*

### Notifications

![Channel notification menu](docs/screenshots/chat-notify-menu.png)
*Chat bell menu — a notification level or a timed mute per channel, with a live unread badge on a channel that is not open*

<table>
<tr>
<td valign="top" width="50%"><img src="docs/screenshots/phone-notifications.png" alt="Phone notifications" width="100%"><br><em>User settings > Phone notifications — the switch for this browser, the three kinds and the list of your devices</em></td>
<td valign="top" width="50%"><img src="docs/screenshots/admin-push.png" alt="Push notifications admin card" width="100%"><br><em>Admin > Settings > Push notifications — feature switch, device count, extra push services, test push and key reset</em></td>
</tr>
</table>

### Streams

![Streams](docs/screenshots/streams.png)
*Community Streams — public streams with their game under the title and a Follow toggle on each stream that is not yours, two of them live with the viewer count on the thumbnail*

<img src="docs/screenshots/streams-settings.png" alt="Stream settings" width="360">

*Stream settings — OBS server and masked stream key, the game field, the go-live message and who is told when you go live (followers or everyone), public and unauthenticated switches, viewing key, playback URL, the Chat Moderators list with the member search, and Regenerate Key and Rotate Share Link*

![Watch page with stream chat](docs/screenshots/watch-chat.png)
*The watch page of a live stream: the game next to the title, the viewer count, the Streamer and Mod badges in the chat and a pinned message banner above it*

![Offline watch page with the countdown](docs/screenshots/watch-schedule.png)
*The offline watch page of a stream with a schedule (1.23.0) — the next slot, a countdown and the Interested toggle*

![Upcoming strip on the Streams page](docs/screenshots/streams-upcoming.png)
*The Upcoming strip on the Streams page (1.23.0) — the next slots of the streams you may watch; one slot is marked Interested ("reminder set"), and your own stream shows only how many are interested*

<img src="docs/screenshots/schedule-editor.png" alt="Schedule editor" width="560">

*The owner's schedule editor in the stream settings (1.23.0) — a weekly slot and a one-off slot with Cancel this one and Delete the whole entry, and the form to add a slot in your own time zone*

<img src="docs/screenshots/calendar-link.png" alt="Calendar link in User settings" width="360">

*The calendar link in User settings (1.23.0) — Regenerate and Revoke, and the warning that the link is a secret. The address is shown once when it is made and cannot be shown again, so this picture shows the state afterwards*

<img src="docs/screenshots/stream-health.png" alt="Stream health panel" width="320">

*The stream health panel on the watch page of the owner (1.24.0) — warnings, uptime, the bitrate the server receives with its graph (one point per 30 seconds), source and codecs, relays, the recorder and the server load. The readings in this picture are made up: the demo instance has no media server, so the picture's browser replaces the ingest part of the portal's answer, and also its uptime and load average (relays, recorder and warnings are what the demo instance answered)*

![Live streams tab with the End now question](docs/screenshots/admin-live-streams.png)
*Admin > Live streams (1.24.0) — two live demo streams, and the End now question open on its own row with the choice to replace the stream key; the confirm button is not pressed. The question wraps inside the table, on a row of its own, in a window 1280 pixels wide*

<img src="docs/screenshots/overlay-settings.png" alt="Chat overlay block in the stream settings" width="460">

*The Chat Overlay block in the stream settings (1.24.0) — the broadcast notice, Regenerate and Revoke, and the dock note. The link is shown once when it is made and cannot be shown again, so this picture shows the state afterwards and no link*

<img src="docs/screenshots/overlay-page.png" alt="The chat overlay page over a checkerboard" width="420">

*The chat overlay page itself (1.24.0) — the demo stream's chat as an OBS browser source draws it: a transparent page (here laid over a checkerboard so the transparency can be seen), newest line at the bottom, Owner and Mod badges, text only*

![Go-live cards in chat](docs/screenshots/chat-golive.png)
*Go-live cards in the announce channel, the Live now strip above the messages, and live streams in the channel list*

### VODs

![My VODs](docs/screenshots/my-vods.png)
*My VODs — the chunks of each recording on your own storage; pointing at a chunk shows its Play, Download and Delete buttons*

![My VODs with the recording notice](docs/screenshots/my-vods-notice.png)
*My VODs after the disk guard stopped a recording: the notice at the top says which recording and why (the live stream was not interrupted)*

![VOD player](docs/screenshots/vod-player.png)
*The player page, paused on a frame of a synthetic test pattern: previous and next chunk, Play whole session, speed, Picture in picture and Download*

![VOD settings](docs/screenshots/admin-vod-settings.png)
*Admin > Settings > Data Retention — the four VOD fields: minimum free space and maximum waiting chunks of the VOD temp folder, the browser playback cache and the age of leftover folders*

### Remote access

![Embedded Browser](docs/screenshots/browser.png)
*Embedded Browser — tabbed browsing with address bar, navigation controls and multi-site proxy*

<table>
<tr>
<td valign="top" width="50%"><img src="docs/screenshots/rbrowser.png" alt="The Web Browser page with the About panel open" width="100%"><br><em>Web Browser (server-side, 1.25.0) — the page with its About panel (the privacy statement and the limits). A demo frame: the staged demo instance cannot start a browser, so a stand-in server answers and the picture area is empty; a real session shows the website there</em></td>
<td valign="top" width="50%"><img src="docs/screenshots/admin-rbrowser.png" alt="The Web Browser card of the admin settings" width="100%"><br><em>Admin card — the host's state, the sandbox check, the ten settings, the seats and the running sessions (a demo session of the stand-in server; the card shows no address, title or picture of a session)</em></td>
</tr>
</table>

![File Manager](docs/screenshots/files.png)
*File Manager — remote files over SFTP*

<table>
<tr>
<td valign="top" width="60%"><img src="docs/screenshots/hostkey-prompt.png" alt="Host key prompt" width="100%"><br><em>Host key check — the fingerprint is shown and must be accepted before the first connection</em></td>
<td valign="top" width="40%"><img src="docs/screenshots/terminal-keybar.png" alt="Terminal key bar" width="240"><br><em>Mobile terminal — key bar with Esc, Tab, Ctrl, Alt and arrows; swipe it sideways for the rest</em></td>
</tr>
</table>

<table>
<tr>
<td valign="top" width="30%"><img src="docs/screenshots/share-expiry.png" alt="Share dialog with the Access lasts list" width="100%"><br><em>Share dialog — the note on what a shared web connection runs as and what the sandbox takes away (1.24.1), the Access lasts list, who has access with the time left, and All my shares</em></td>
<td valign="top" width="70%"><img src="docs/screenshots/api-keys.png" alt="API key window" width="100%"><br><em>API keys — scope picker, expiry and the addresses a key may be used from, with where each key was created and last used and a Stale badge</em></td>
</tr>
</table>

### Administration and security

![Admin Panel](docs/screenshots/admin.png)
*Admin Panel — server statistics, traffic, community stats and resource gauges*

<table>
<tr>
<td valign="top" width="50%"><img src="docs/screenshots/sysmon.png" alt="System resources" width="100%"><br><em>System resources — CPU, memory and disk gauges</em></td>
<td valign="top" width="50%"><img src="docs/screenshots/sysmon-services.png" alt="Managed services" width="100%"><br><em>Managed Services — start, stop and restart with health and logs</em></td>
</tr>
</table>

![Recordings](docs/screenshots/admin-recordings.png)
*Recordings tab (administrators only) — the list with Play, Download and Delete, and a made-up demo recording playing in the player*

![Auto-moderation](docs/screenshots/admin-automod.png)
*Auto-Mod — word, caps, link and mention rules*

![Security events](docs/screenshots/admin-security-events.png)
*Audit Log, Security filter — sign-in failures, blocks and list changes with source addresses*

<img src="docs/screenshots/admin-signin-limits.png" alt="Failed sign-in blocking and logged-out request limit" width="340"><br>
*Admin > Settings — Failed sign-in blocking (off by default) and the Logged-out request limit*

![Address blocking](docs/screenshots/admin-blocking.png)
*Blocked IPs with the never-ban list and the effective list*

![Reference lookup](docs/screenshots/admin-block-lookup.png)
*Admin > System > Network, Reference lookup — the reference from the block page above finds the stored event, whether the block is still active and an Unblock button (not pressed)*

<table>
<tr>
<td valign="top" width="50%"><img src="docs/screenshots/admin-maintenance.png" alt="Maintenance mode" width="100%"><br><em>Admin > Settings > Maintenance mode — the global switch with a message and end time, and the connections in maintenance with Clear</em></td>
<td valign="top" width="50%"><img src="docs/screenshots/admin-announcements.png" alt="Announcements" width="100%"><br><em>Admin > Settings > Announcements — the new announcement form and an active announcement with Edit, End now and Delete</em></td>
</tr>
</table>

<table>
<tr>
<td valign="top" width="50%"><img src="docs/screenshots/admin-cloudflare.png" alt="Cloudflare ranges" width="100%"><br><em>Cloudflare ranges — built-in list, weekly refresh switch and reset</em></td>
<td valign="top" width="50%"><img src="docs/screenshots/admin-webhook-edit.png" alt="Edit system webhook" width="100%"><br><em>Edit system webhook — format, events, include details and private-address switches</em></td>
</tr>
</table>

<table>
<tr>
<td valign="top" width="50%"><img src="docs/screenshots/sessions.png" alt="Sessions" width="100%"><br><em>Sessions — your devices, with Sign out other devices</em></td>
<td valign="top" width="50%"><img src="docs/screenshots/admin-backups.png" alt="Backups" width="100%"><br><em>Backups — archives with an Uploads column, schedule, extra destination, the Include member uploads box (1.24.2) and Back Up Now</em></td>
</tr>
</table>

![System webhooks](docs/screenshots/admin-webhooks.png)
*System webhooks — generic, ntfy, Gotify, Discord and Slack destinations, and the alert events*

### Themes

![Theme Picker](docs/screenshots/themes.png)
*Theme Switcher — 28 built-in themes (core, accent hues, developer palettes, light readers, vibrant and animated gradients)*

<table>
<tr>
<td valign="top" width="50%"><img src="docs/screenshots/dashboard-light.png" alt="Light theme" width="100%"><br><em>Light Theme — full light mode with dark text and blue accent</em></td>
<td valign="top" width="50%"><img src="docs/screenshots/dashboard-hc.png" alt="High Contrast theme" width="100%"><br><em>High Contrast Theme — maximum readability with yellow accent on pure black</em></td>
</tr>
</table>

## Quick Start

```bash
git clone https://github.com/dustinm16/portal.git
cd portal
sudo python3 server.py setup
```

That's it. The setup wizard handles everything automatically:
1. Creates a virtual environment and installs all dependencies
2. **Auto-generates a self-signed TLS certificate** (server starts immediately)
3. Generates a JWT secret and writes `.env` configuration
4. **Downloads MediaMTX** streaming server (for RTMPS/HLS live streaming): release 1.21.3 since 1.27.0 (1.9.3 before), compared with the release's `checksums.sha256` before it is unpacked; an existing binary is kept unless you say otherwise
5. Creates the database and initial admin user
6. Installs and starts a systemd service

Step 10 of the wizard is optional: it explains the server-side Web Browser and offers to install its packages (the default answer is No); it never switches the feature on.

Open `https://your-hostname` in a browser. Self-signed certs show a warning — click "Advanced" > "Proceed" to continue. Switch to Let's Encrypt or a custom certificate later via the Admin Panel or by re-running setup.

### Manual Setup

```bash
# Create virtual environment and install dependencies
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt

# Configure (or copy .env.example and edit)
cp .env.example .env
chmod 600 .env
# Edit .env: set JWT_SECRET, HOSTNAME, SSL_CERT, SSL_KEY

# Generate a self-signed cert if you don't have one
python -c "import cert_manager; cert_manager.generate_self_signed_cert('localhost', 'certs')"

# Install MediaMTX for streaming (optional, Linux amd64)
sudo python server.py install-mediamtx            # release 1.21.3; add --version X.Y.Z for another (v1.13.0 or later: older ones publish no checksum file)

# Install fail2ban with an SSH jail (optional host hardening, Debian/Ubuntu)
sudo venv/bin/python server.py install-fail2ban --ignore-ip <your-ip>

# Install SearXNG for private web search (optional, Debian/Ubuntu)
sudo ./install-searxng.sh
# then, in the admin Services panel: add a managed service of type "searxng" and enable it

# Packages for the optional server-side Web Browser (Debian/Ubuntu; it stays off until a superadmin switches it on in Admin > Settings)
sudo apt-get install -y --no-install-recommends chromium xvfb x11vnc xauth x11-xserver-utils xsel

# Initialize database and create admin user
python server.py init

# Run (port 443 requires root)
sudo venv/bin/python server.py serve
```

### Requirements
- Python 3.11+. Tested on Debian 12 (Python 3.11, OpenSSL 3.0) and Debian 13 (Python 3.13, OpenSSL 3.5): the full test suite and a staged smoke run pass on both
- Linux (systemd for service management features)
- Port 443 (HTTPS) — requires root, or use a higher port in `.env`
- Optional Web Browser (server-side): the portal running as root on Linux with systemd 249+ and cgroup v2 (tested on Debian 12 with systemd 252 and, since 1.28.3, Debian 13 with systemd 257), plus the packages `chromium`, `xvfb`, `x11vnc`, `xauth`, `x11-xserver-utils` and `xsel` (the setup wizard offers them, default No); see [Web Browser (server-side)](#web-browser-server-side)

## Architecture

```
Python/aiohttp backend ──── SQLite database (FTS5 search)
       │                         │
       ├── WebSocket relay ──── Plugins (SSH, VNC, SPICE, ...)
       ├── HLS streaming ────── MediaMTX (managed process)
       ├── Private search ───── SearXNG (optional managed process)
       ├── Web Browser ──────── Chromium in a locked-down systemd unit per session (optional, off by default)
       ├── Chat engine ──────── Fernet encryption at rest
       ├── Direct messages ──── Encrypted 1:1 & group DMs
       ├── Message search ───── FTS5 full-text index
       ├── Voice signaling ──── WebRTC P2P (no server-side audio)
       ├── File manager ─────── Local + remote SFTP
       ├── System monitor ───── psutil + systemd
       └── Data retention ───── Configurable auto-cleanup
```

Single binary. No Docker required. No microservices. No external databases. One Python process, one SQLite file, one `.env` config.

## Security

- **HTTPS only** — TLS 1.2+ with HSTS preload, no HTTP fallback
- **Encryption at rest** — Chat messages, connection configs, stream keys, TOTP secrets all encrypted (Fernet/PBKDF2)
- **Machine-bound keys** — Encryption keys derived from hardware ID + random salt; cloning the repo cannot decrypt data
- **Argon2id** password hashing
- **Voice** — WebRTC DTLS-SRTP between the participants' browsers; the portal server carries signalling only (a TURN relay, if you configure one, carries the encrypted audio)
- **Path traversal protection** — File manager validates all paths with `Path.resolve()`
- **Input validation** — All user input sanitized, no shell injection vectors
- **Upload content security** — Uploaded files sanitized: only safe types (images, video, audio, PDF) render inline; HTML/JS/SVG forced to download to prevent stored XSS. Since 1.24.1 an upload (custom emotes excepted: they are public by design) is served only through the signed-in route, judged by the file its address resolves to (any other way of spelling the path is refused), with `Cache-Control: private`, and a chat attachment sent as a generic binary keeps its extension only when it is on the allowed list (any other is stored as `.bin`) ([notes](docs/upgrade-notes/v1.24.1.md))
- **API credential redaction** — Passwords and keys never returned from API endpoints; since 1.24.1 every stored secret of a connection (the Proxmox API token, extra HTTP headers, GitHub tokens, a VPN key and the rest) is write-only too, and a test reads every connection type's schema so a new credential field cannot be forgotten ([notes](docs/upgrade-notes/v1.24.1.md))
- **Stream key encryption** — SHA-256 hashed for lookups, encrypted at rest
- **Opaque connection IDs** — URL-safe tokens replace sequential integers, preventing enumeration
- **Proxy isolation** — Embedded browser strips session cookies and auth headers from upstream requests. Since 1.24.1 a proxied page runs in the portal's own origin, as the person viewing it, only when an administrator owns the connection, the viewer owns it, or a superadmin marked it trusted; every other page, and every page of browser mode, runs in an opaque-origin sandbox that cannot call the portal as the viewer. **A limit you should know:** an application an administrator proxies runs with that administrator's session, and with the session of every person it is shared with, on the portal's own address, and a connection a superadmin marks trusted does the same for everybody who opens it. Proxy only applications you trust, and mark nothing trusted unless you trust it as much as an administrator. Cookie-authenticated calls that change something are refused when the browser marks them cross-site or when they come from a proxied page, and signing out needs a POST; this is a seat belt for trusted pages, not a wall. Since 1.24.2 the address of an isolated page is encrypted (it shows the page no member, session or connection id), isolated pages send no `Referer` to other sites, and an isolated page can make credentialed requests, cookies the portal keeps for the connection included, to its own address only; the portal session cookie is never sent to the connection. **Another limit:** the credential of an isolated page belongs to the connection, not to one site, so sites opened in one browser-mode connection can read each other's signed-in pages (binding it to a site is a later feature). **A third limit:** the embedded browser's address bar is a convenience, not a security indicator; the portal marks an address it could not confirm in two cases (a page that reports an address on another site than the one the portal requested, and a page that does not answer the portal (an image, plain text, a file, or a page that stops the portal's script)), a hostile page may still find a way to show a wrong address, so check a site's identity by opening it in a real browser tab before entering a password ([notes](docs/upgrade-notes/v1.24.1.md); the address bar: [1.24.2 notes](docs/upgrade-notes/v1.24.2.md))
- **Rate limiting** — Per-IP throttling on sign-in, registration, token creation, incoming webhooks and relay WebSocket connections; per-member limits on chat messages, search and history paging; a logged-out client is held to about 30 requests a minute on `/proxy`, `/search` and `/browser` (admin setting, on by default)
- **Trusted proxies** — `CF-Connecting-IP` / `X-Forwarded-For` are honoured only from Cloudflare and `TRUSTED_PROXIES` (add `127.0.0.1,::1` for a reverse proxy on the same host); direct-to-origin clients cannot spoof their address
- **Lockout-safe blocking** — Every automatic block skips loopback, private networks, this host's own addresses, trusted proxies and Cloudflare, `NEVER_BAN_CIDRS` from `.env` and an admin-editable never-ban list (Admin > Settings > Never-ban list, which shows the effective list). An automatic block never shortens or overwrites a manual or permanent one. `sudo venv/bin/python server.py unblock <ip>` and `sudo venv/bin/python server.py clear-bans` lift blocks with the portal stopped
- **Scanner blocking (optional)** — Set `PROBE_BLOCK_STRIKES=3` to block non-browser clients for an hour (`PROBE_BLOCK_SECONDS`) after repeated requests for `.env`, `.git/config`, `*.php` and similar. A block is stored (it survives a restart) and a repeat within 7 days lasts longer, up to 24 hours. Off by default because blocks are per IP and shared by everyone behind one NAT
- **Failed sign-in blocking (optional)** — Admin > Settings turns on temporary, stored bans for an address that keeps failing to sign in (off by default; the never-ban rules apply). See the [notes](docs/upgrade-notes/v1.18.0.md)
- **Request and reference IDs** — Every answer has a random `X-Request-ID` made by the portal (a client's own is never read, echoed or forwarded); a block or rate-limit answer has a separate reference ID that names no reason, rule or address, and an unreachable upstream's page never shows its host or error text ([notes](docs/upgrade-notes/v1.22.0.md))
- **Health probes obey the outbound policy** — The optional connection health checks resolve and dial only checked addresses, never follow a redirect and send nothing of the member's ([notes](docs/upgrade-notes/v1.22.0.md))
- **API key limits** — Keys can carry only the scopes a script needs, expire (90 days by default) and be bound to addresses; only a sign-in can create a key ([notes](docs/upgrade-notes/v1.18.0.md))
- **Restart-safe terminal sessions** — Each local web-terminal shell runs in its own systemd scope, so `tmux`/`screen` sessions started from it survive a portal restart (`TERMINAL_OWN_SCOPE`)
- **Web Browser on the server (optional, off by default, 1.25.0)** — Every session is a transient systemd unit with a dynamic user, a read-only system, hidden paths, no `/home`, memory, CPU, task and I/O limits, a kernel egress deny list (`IPAddressDeny`: loopback, private, link-local, carrier-grade NAT, multicast and reserved ranges of both IP versions, the cloud metadata addresses, the host's own addresses and on-link networks, its gateways and DNS servers, plus the superadmin's `rbrowser_extra_deny`), an ingress BPF filter that drops the first packet of every incoming TCP connection, a managed Chromium policy, Chromium's own sandbox (never `--no-sandbox`), and an RFB client-message filter between the member's browser and the display server (six message types, whole and bounded, nothing that reaches the clipboard). The portal checks that the unit holds no listener at start and again about every 30 seconds, and that the socket it attaches to belongs to the unit each time a window attaches; the unit's own supervisor proves at start that the display belongs to its own Xvfb and exits if not. A finding ends the session and writes a security event (`rbrowser_listener_found`, `rbrowser_socket_mismatch`, `rbrowser_display_mismatch`; also `rbrowser_settings_changed`, `rbrowser_preflight_failed`, `rbrowser_protocol_violation` and `rbrowser_traffic_limit`), with a fixed word as detail and never an address, title or text. No session starts before the sandbox check has passed. **Limits you should know:** (1) the unit shares the host's network namespace, so it can read `/proc/net/tcp`, `/proc/net/udp` and `/proc/net/unix` (remote addresses of the host's other connections, names of its unix sockets) and connect to abstract unix sockets of other processes (the sandbox check counts the ones that answer and the admin card shows the number); a private network namespace would hide them and is not built. (2) A browser exploit that also escaped Chromium's sandbox would land in a unit with a throwaway user and no host `/run`, but it could read world-readable files under `/etc` and `/usr`, use the session's CPU and data allowance, and reach the kernel: Chromium's sandbox needs unprivileged user namespaces, so `RestrictNamespaces` cannot be set; keep the kernel and Chromium updated (the browser does not update itself) and set `kernel.yama.ptrace_scope=1`. (3) The ingress filter stops TCP connections only: a UDP server inside the unit could still receive datagrams from outside. (4) Members browse from the operator's address; third parties that allow-list it trust every member, and captchas caused by browser sessions can touch everything else that uses that address, SearXNG included. (5) There is no destination log, by decision, so concurrent sessions cannot be attributed to one member in an abuse report; set the sessions to 1 if you need attribution. (6) Download traffic is budgeted (the session ends when the allowance is used), not shaped; only upload is rate-limited in the kernel, and only with `iptables` and `ip6tables`. (7) The 32 MiB `/tmp` area is shared by all sessions. (8) Every administrator has a root shell on the portal's server, so an administrator could watch a running browser even though the portal gives no function for it ([notes](docs/upgrade-notes/v1.25.0.md); the section above lists what it does not do)
- **Transport security (1.28.0)** — Admin > Settings > Transport security, `GET /api/admin/transport` and `server.py check-tls` report the Python and OpenSSL the server runs on, whether the hybrid post-quantum key exchange (X25519MLKEM768) is offered (measured by a handshake where the Python can name the negotiated group, otherwise read from the library version: OpenSSL 3.5 or newer according to the OpenSSL change log; the portal sets no group list and needs no setting for it), the main certificate and who issued it, the additional ML-DSA chain (served only together with the portal's own certificate authority, and only when it cannot make trust worse for anyone), outbound SSH key exchange, and MediaMTX (its own classical certificate and TLS library). What is NOT post-quantum, as the status states it: chat messages at rest (AES-128 in Fernet), Web Push (P-256), WebRTC (the browsers' own), the connection from a visitor's browser to Cloudflare (Cloudflare's), and the connection from Cloudflare to this server (depends on this server's TLS library; not measured) ([notes](docs/upgrade-notes/v1.28.0.md))
- **Security headers** — HSTS, X-Frame-Options, X-Content-Type-Options, CSP on every response
- **No telemetry, and what does contact other hosts** — The portal has no analytics or tracking code and reports no usage to anyone. Since 1.24.1 the libraries the pages use (hls.js on the live, watch, streams and VOD player pages, Chart.js on the admin page, xterm.js and its fit addon on the terminal page, highlight.js in chat, marked and DOMPurify on the GitHub page, noVNC on the VNC page) are served from your own server under `static/vendor/` (each folder has a README with the version, the source and the sha256 of every file, and a test checks them), and the Content-Security-Policy names no CDN: `script-src` allows the portal's own origin, inline scripts and `blob:`, `style-src` its own origin and inline styles, `font-src` its own origin. Loading the libraries no longer tells a third party which portal page was opened. Images are another matter: the GitHub page shows a repository's README (marked, then DOMPurify) and `img-src` allows any https host, so viewing a repository makes the browser fetch every image host that a repository's README names (badges, screenshots), and those hosts see the visitor's address. The policy still allows YouTube embeds (`frame-src`), any https image (`img-src`) and secure WebSockets (`connect-src`). Because `img-src` allows any https image, a chat image or link-preview image is loaded by the member's browser from the site that hosts it. Voice calls use the STUN server in `STUN_SERVER` (Google's by default; set it empty or to your own, and add a `TURN_SERVER` for a relay). From the server: the update check, which asks the GitHub API (when an administrator opens Admin > Updates, at most once an hour; once a day by itself in the mode "Once a day by itself"; and once a day while a system webhook listens for `update.available`) and, for the package check on the same tab, pypi.org (one request per installed Python package, so PyPI sees the server's address, the time, the package names and pip's own User-Agent); the setting under Admin > Updates, "Never by itself", stops both from running on their own, and [Staying up to date](#staying-up-to-date) says what each sends; a weekly refresh of the Cloudflare address list (on by default, switchable off, sends no portal data), the page behind a link when chat asks for a preview (through the outbound address checks), the push service of the member's browser maker for members who switched notifications on, webhook destinations that members or a superadmin configured, the search engines behind the optional private search (the requests come from the server), the sites a member opens in the optional Web Browser (off by default; the server fetches them, and its name lookups go to Cloudflare's resolver at 1.1.1.1, with DuckDuckGo as the home page and search engine), and, when an administrator runs a vulnerability scan or a Shodan lookup, the CVE databases (NVD, CIRCL) and Shodan (which needs a key). Installers (MediaMTX, SteamCMD, SearXNG, Wine, game servers) download from their own sources when an administrator runs them. A custom page of your own that relied on jsDelivr being allowed by that policy no longer works until you serve its library from the portal.
- **SSH host key verification** — Every SSH and SFTP connection pins the remote host key on first use and refuses a changed key until the owner accepts it; the portal's own SSH keys and agent are never offered to remote hosts ([notes](docs/upgrade-notes/v1.11.0.md))
- **Security event log** — Sign-ins, failures, session sign-outs, key, role and block changes are recorded with IP address and user agent, readable by a superadmin only and kept 180 days by default ([notes](docs/upgrade-notes/v1.13.0.md))
- **Sessions** — Members can see and sign out their own sessions; signing out closes the sockets, voice call and proxied downloads opened with it ([notes](docs/upgrade-notes/v1.13.0.md))
- **Closed chat and anonymity** — One access check decides every read of a channel (history, search, pins, notifications, voice), so a private channel or a non-public stream chat answers like a missing one. Ordinary members never receive the real author of an anonymous post ([notes](docs/upgrade-notes/v1.14.0.md))
- **Cautious notifications** — No alert leaves the machine until a superadmin creates a system webhook; payloads are minimal unless a hook turns on `include_details`; webhook credentials are stored encrypted and never shown again; private and loopback destinations need an explicit superadmin opt-in ([notes](docs/upgrade-notes/v1.15.0.md))

See [ARCHITECTURE.md](docs/ARCHITECTURE.md) for the full security model, and
[SECURITY-AUDIT-2026-09.md](docs/SECURITY-AUDIT-2026-09.md) for the most recent
audit (releases v1.7.0 → v1.10.3, RCE / host-access focus).

## Backups and Rollback

```bash
sudo venv/bin/python server.py backup-archive            # backups/archives/portal-backup-<UTC time>.tar.gz
sudo venv/bin/python server.py restore-archive /path/to/portal-backup-<time>.tar.gz --into /path/to/empty-dir
sudo venv/bin/python server.py restore-archive /path/to/portal-backup-<time>.tar.gz --into /path/to/empty-dir --with-uploads   # 1.24.2: also the member uploads, when the archive has them
sudo venv/bin/python server.py restore-archive /path/to/portal-backup-<time>.tar.gz --uploads-into /path/to/folder [--overwrite]   # 1.24.2: only the member uploads
sudo venv/bin/python server.py backup-db                 # database copy only: backups/portal-db-<timestamp>.db
sudo venv/bin/python server.py backup-db --out /path/to/copy.db
```

**Backup archives.** An archive is a `.tar.gz` with a `manifest.json` (portal version, schema marker, sha256 and size of every file), a consistent copy of the database made through the SQLite backup API (safe while the portal runs, integrity-checked), and the files needed to read it: `.env` (JWT secret), `.encryption_salt` and `.invite_code` when present. Without the salt and the JWT secret, encrypted chat messages, connection configs and two-factor secrets in the database cannot be read. Since 1.24.2 an archive can also carry the member uploads (`static/uploads`: chat files, avatars, emotes, thumbnails), but only when **Include member uploads** is switched on in the Backups card; it is off by default, and an archive made with it on cannot be restored by 1.24.1 or earlier. Uploads are plain files in the archive with the same file permissions as the database, nothing more.

Because of that, an archive is as sensitive as root access to the portal. Archives are written owner-only (0600) into `backups/archives/` (0700), through a temporary name that is renamed when complete. Nothing is written when less than twice the database size is free; the refusal is logged and shown in the Backups card. Keep copies on storage you trust.

- **Schedule**: on by default, once a day, keeping the newest 7 archives. Change it in Admin > Settings > Backups (superadmin only): enabled, interval in hours (1 to 720), number to keep (1 to 100), and an optional extra destination directory. The scheduled job runs from the data cleanup loop, so it is checked every "cleanup interval" hours (Data Retention, default 6, at most 168); with a long cleanup interval a daily backup runs no more often than that. The due check also runs once about two minutes after the server starts, so an install that restarts more often than the cleanup interval still gets its backups; the first scheduled backup of a new install happens at that check. Use Back Up Now for an immediate one. Scheduled backups are skipped in staged test mode, Back Up Now still works.
- **Extra destination**: after each archive, a copy is written there (0600, renamed into place) and older copies beyond the keep count are removed from that directory, only files named like portal archives. The directory must exist, be absolute, and not be writable by group or others unless it has the sticky bit. Directories under `/tmp`, `/var/tmp` and `/dev/shm` are refused: the service runs with PrivateTmp, so a copy written there would be invisible to the host and deleted on every restart. The destination may not be the installation directory or anything under it, nor inside a directory the portal serves or exposes: a file-manager root other than `/`, a game-server storage root, `RECORDINGS_DIR` or the VOD temp directory; this is checked when the setting is saved and again before every copy. Changing the extra destination needs the superadmin's browser login session (like a download); lowering the number to keep needs it too, the other settings also work with an API key or token, and an extra destination that is left unchanged is not checked when saving, so an unmounted disk does not block editing them. A failed extra copy is reported and logged, the archive in `backups/archives/` is still kept.
- **Download and delete** are in the same card and need a superadmin logged in with the browser cookie; API keys, bearer tokens and `?token=` links are refused for download. Every download is written to the audit log. Archives are never served to anyone else.
- **Every update** (Apply in Admin > Updates, or `server.py update`) takes a backup archive first and does not start if the backup fails.
- **Member uploads are private files** (since 1.28.1): the portal creates `static/uploads` folders 0700 and files 0600, and at the first start of 1.28.1 one background pass removes the group and other access of what older releases wrote (every folder and regular file when the portal runs as root, only what its own account owns otherwise; links skipped, never adding a permission or changing an owner; it logs one line with the number changed and records `uploads_private_pass_done` in the settings). Everything that reads the tree is the portal process itself, so another local account, or a web server you pointed at `static/uploads` yourself, loses access ([notes](docs/upgrade-notes/v1.28.1.md)).
- **Member uploads** (off by default, superadmin only): the box **Include member uploads** adds `static/uploads` to scheduled and manual archives, never to the backup taken before an update. It cannot be switched on when the backup disk is short of 1.1 times the size of the folder plus twice the database, and a backup that finds too little space later is written without uploads, says so in the card (`uploads skipped: not enough space`) and sends `backup.failed`. Every archive kept (and the extra destination copy) holds its own copy of the uploads, and files deleted since stay in older archives until those are pruned.
- **Alerts**: a superadmin can subscribe a system webhook to `backup.ok` and `backup.failed` (off by default, see [notes for 1.15.0](docs/upgrade-notes/v1.15.0.md)); a failed extra copy sends `backup.failed`.

**Restore.** `restore-archive` verifies the manifest hashes of every file, then unpacks into a directory that is empty (or does not exist yet). It refuses a directory that has anything in it and never reads or writes the live installation. If anything is wrong, nothing is left in the target. The member uploads of an archive are restored only on request: `--with-uploads` with `--into` puts them in `DIR/static/uploads`, and `--uploads-into DIR` restores only the uploads into a folder that may already hold files (existing files are kept unless `--overwrite` is given, nothing is deleted, and the live uploads folder is refused even when `static/uploads` is a link, and so is a folder that is, holds or lies inside a top-level uploads folder that is a link to another disk). The folder must belong to the account that runs the command. There is no way to write into the live `static/uploads`: restore into a new folder and move the files. To bring a portal back from the unpacked files:

1. Stop the damaged portal, or prepare a new host. Check out the same portal release as the manifest's `portal_version` (the command prints it) into a fresh directory with its virtual environment.
2. Copy `portal.db`, `.env`, `.encryption_salt` and `.invite_code` from the restored directory into it. Keep the files owner-only (`chmod 600`).
3. Edit `.env`: `DATABASE_PATH` and `RECORDINGS_DIR` must point inside the new directory (otherwise it opens the original database), and `SSL_CERT`, `SSL_KEY`, `HOSTNAME` and `PORT` must suit the new host. The command prints a warning for each of these that points outside the target.
4. Start the portal. Users, chat, connection configs and two-factor secrets work again because the JWT secret and the salt came with the database.

`backup-db` takes a consistent copy of the database only and runs an integrity check on it. It never overwrites an existing file, writes the copy owner-only (0600), needs free space of about twice the database size, and refuses a destination directory that other accounts can write to (a sticky directory such as `/tmp` is accepted).

Update snapshots (`backups/snapshots/`) are owner-only and contain the code plus an integrity-checked copy of the database. Before a snapshot copies the code, an installation that is a git checkout of its own runs `git stash push`, which sets aside uncommitted changes to tracked files (they stay in that repository's stash list); an installation without its own `.git` folder (a copy unpacked inside another repository counts as such) is never stashed, and the portal cannot be updated from the page either. A rollback restores the code only: it does not restore the database, `.env`, the virtual environment or `backups/`, and it logs the `restore-archive` command and the newest archive instead of restoring anything. Rollback refuses to run if the snapshot or the backup directories are owned by another account or writable by group or others; fix the ownership and modes (`chown` to the portal's account, `chmod 700`) and retry.

**Certificates and rollback (1.28.0).** The private CA (`data/ca/`) and the pairs 1.28.0 makes (`data/certs/`) live under `data/`, which every release's rollback keeps; this release's rollback also leaves the live `certs/` alone, and snapshots made by 1.28.0 do not copy `data/ca` and `data/certs`. A rollback run by 1.27.0's own code replaces `certs/` with the snapshot's copy (pairs that were in `certs/` come back from the snapshot, a pair you put there afterwards does not) and, because 1.27.0's snapshot code copies `data/`, a snapshot made by it after going back holds `data/ca/ca.key`. Neither `certs/`, `data/certs/` nor `data/ca/` is in a backup archive: restore certificates by hand, or reissue them ([notes](docs/upgrade-notes/v1.28.0.md)).

The upgrade notes below explain each release in detail, including how to go back: [1.11.0](docs/upgrade-notes/v1.11.0.md) (backups, host keys), [1.13.0](docs/upgrade-notes/v1.13.0.md) (security events, sessions, blocking), [1.14.0](docs/upgrade-notes/v1.14.0.md) (history, search) and [1.15.0](docs/upgrade-notes/v1.15.0.md) (alert channels).

### Upgrade notes

Every release has its own page that says what changes and what to do before and after the upgrade (and, from 1.14.0 on, how to go back). The index lists all of them, newest first: [docs/upgrade-notes/](docs/upgrade-notes/README.md). The five newest:

- [Upgrade notes for 1.29.1](docs/upgrade-notes/v1.29.1.md)
- [Upgrade notes for 1.29.0](docs/upgrade-notes/v1.29.0.md)
- [Upgrade notes for 1.28.4](docs/upgrade-notes/v1.28.4.md)
- [Upgrade notes for 1.28.3](docs/upgrade-notes/v1.28.3.md)
- [Upgrade notes for 1.28.2](docs/upgrade-notes/v1.28.2.md)

If you skip several versions, read every page between your version and the target, oldest first. The list of changes per release is in [CHANGELOG.md](CHANGELOG.md).

## Staying up to date

- Releases: https://github.com/dustinm16/portal/releases. On GitHub use **Watch > Custom > Releases** to be told about each one.
- Atom feed of releases: https://github.com/dustinm16/portal/releases.atom
- [CHANGELOG.md](CHANGELOG.md) lists what changed in every release, newest first, with the breaking changes.
- The [upgrade notes index](docs/upgrade-notes/README.md) has one page per release: what changes, what to do, how to go back.
- Inside the portal, **Admin > Updates** shows whether a newer release exists and applies it (a backup is taken first). Administrators can read the tab; only a superadmin (with a credential that has the `admin` scope) can apply an update, restore or delete a snapshot or create one.

**When the portal asks, and what a check sends.** A superadmin chooses under Admin > Updates: by default GitHub is asked when an administrator opens the Updates tab (at most once an hour, and once a day while a system webhook listens for `update.available`); "Once a day by itself" also asks once a day without anyone looking, for the portal and MediaMTX versions; "Never by itself" asks nothing on its own, so only a superadmin's Check for Updates, `server.py check-updates` or applying an update does. The GitHub check is up to three unauthenticated HTTPS GET requests to `api.github.com` (the latest portal release, the list of releases, asked only when a newer one exists, and the latest MediaMTX release): GitHub sees the server's address and the time, can tell from the pattern whether the installation is behind, and gets nothing about the installation, its members or its version; the only header the portal chooses is a fixed `User-Agent`. The Python package check (`pip list --outdated`, which follows the same setting) asks pypi.org once per installed package, so PyPI sees the server's address, the time, the names (not the versions) of the installed packages and pip's own User-Agent, which names the kernel release, the CPU type and the Python, OpenSSL, glibc and pip versions, and the setuptools version where setuptools is installed (a virtual environment made by Python 3.12 or later has none). Applying an update contacts GitHub (and PyPI for pip) whatever the setting; since 1.28.1 every pip command the portal starts (the list, the install and upgrade, the freeze, setup's installs) carries `--disable-pip-version-check`, so pip makes no request of its own to look for a newer pip; none of this is anonymous, and the MediaMTX checksum detects a damaged download, not a compromised release. Details: [upgrade notes for 1.27.0](docs/upgrade-notes/v1.27.0.md).

![Admin > Updates, checking for updates](docs/screenshots/admin-updates.png)
*Admin > Updates, the choice of when the portal asks GitHub and what a check sends (a staged demo instance with "Never by itself" selected; it made no update request)*

**What an administrator sees.** The Updates tab lists the notes of every release an update skips (shown as plain text, cut at fixed sizes) with a combined **Breaking changes** box, which comes from the `## Breaking changes` heading of each release's text on GitHub, and marks a release with a `## Security` heading; a dismissible line at the top of every signed-in page tells administrators when the last check found a newer release (it never asks GitHub itself). An installation that is not a git checkout of its own reads its version from the `VERSION` file and has to be updated by hand.

## Streaming

Publish from OBS or any RTMP client:

| Method | URL | Auth |
|--------|-----|------|
| RTMPS (recommended) | `rtmps://your-domain:1936/live` | Stream key (`live_xxx`) |
| RTMP (optional) | `rtmp://your-domain:1935/live` | Temporary token |

Two things sit beside the video. The **health panel** shows the owner (and an administrator) what the server receives from the encoder, from readings that arrive every 30 seconds, and administrators can stop the relays of a live stream or end it from Admin > Live streams. The **chat overlay** is a page that draws a stream's chat on a transparent background for an OBS browser source; its link is a read-only credential for that one chat, and what it shows is broadcast to everyone who can see the video. See the [notes for 1.24.0](docs/upgrade-notes/v1.24.0.md) for both.

Playback is HLS over HTTPS, and who may watch is decided in one place (owner and administrators always, signed-in members for a public stream, nobody signed in unless the stream is public with the open share link on and the request carries its current `pub_` key; everything else is a `404`, see the upgrade notes for 1.16.0). The watch page and the public live page have a picture-in-picture button that floats the video above other windows; it is shown only in browsers that support it (Chrome, Edge, Safari; Firefox has its own toggle on the video). Browsers that play HLS natively without the portal's player (for example iPhone Safari) show a reduced control bar with only that button, and the native video controls offer picture in picture as well. On the watch page, "Pop out" in the chat header opens the chat alone in a small window (`/watch/<id>?chat=only`), for example on a second screen; it follows the same access rules as the watch page and does not announce you twice or add a second entry to the users list. VODs are automatically recorded as 5-minute MKV chunks and uploaded to your configured SFTP storage. Multi-platform relay supports Twitch, YouTube, Kick, and custom RTMP destinations (up to 10 per stream). Chunks wait in a local staging folder until they are uploaded (`data/vod_tmp` in the project folder by default, mode 0700; set `VOD_TEMP_DIR` in `.env` to change it). The folder is not under `/tmp`, so a portal restart does not delete chunks that have not uploaded yet: on the next start they are uploaded, each under the next free `chunk_NNN` number of its remote day folder, so a chunk is never overwritten on the storage side (chunks that an older version stored as `chunk_NNN_recovered` stay as they are). If the storage could not be reached, the upload is tried again every data cleanup interval (6 hours by default). A custom `VOD_TEMP_DIR` must be a folder of its own: the portal refuses the filesystem root, a mount point, `/tmp`, `/var/tmp` and anything below them, a home directory, the project folder and any existing folder that is not empty and was not created by the portal (it marks its own folder with a `.portal_vod_staging` file; an empty folder is adopted and marked). A refused folder is left untouched, the reason is written to the log, and the default folder is used instead. Update snapshots skip the staging folder and a rollback leaves it alone, also when it is a custom folder inside the project folder. Chunks that can never be delivered (the session record is missing, or the owner or the owner's storage was removed) are kept for `vod_orphan_max_age_days` days (default 14, counted from the newest file in the folder; `0` = never deleted) and then deleted; the log line names the number of chunks and bytes and the owner, when there is still one, gets an activity-log row. Chunks of a reachable storage that is merely failing are never deleted. A folder left in the old `/tmp/portal_vods` location is moved over on start, which only applies to installs without `PrivateTmp` (the generated service unit sets `PrivateTmp`, so there the old folder is not visible to the portal). A new recording is not started, and a running one is stopped, when less than `vod_min_free_gb` (default 1 GB, `0` = off) is free in the staging folder or when the chunks of that streamer that wait for upload add up to more than `vod_max_backlog_gb` (default 2 GB, `0` = off); the reason is written to the stream owner's activity feed and shown in My VODs. Relays are self-healing: a background health monitor automatically restarts any relay that dies without a reconnect event, and individual relays that crash after running for 30+ seconds are auto-restarted with exponential backoff (10s → 30s → 60s, 3 attempts). When a relay fails, the last ffmpeg error is persisted and viewable from the stream management panel. The ffmpeg processes the portal starts (thumbnails, relays, recordings) run at `nice 10`, and thumbnails and relays also in the idle I/O class (recordings: best-effort class, priority 7) when `nice` and `ionice` are installed; MediaMTX keeps normal priority. Thumbnail capture runs once per stream at a time and at most twice in parallel; a stuck capture is killed after 10 seconds, and when no new frame can be made the last good frame is served if it is at most 5 minutes old (otherwise 503 with `Retry-After`, also when the capture failed or timed out). The stream cards retry a failed thumbnail 3 times (after 2, 4 and 8 seconds) before they show the placeholder.

**Recording and watching VODs.** Every stream is recorded in 5-minute MKV chunks that are staged on the portal's disk and uploaded to the streamer's own SFTP storage. The `vod_min_free_gb`, `vod_max_backlog_gb` and `vod_orphan_max_age_days` settings protect the staging disk: below the free-space floor, or above the streamer's backlog limit, a recording is refused or stopped (the stream is not), and leftover chunks are delivered after a restart under the next free remote number, never replacing a remote file. The streamer watches a chunk with Play in My VODs, or a whole recording with Play whole session; the portal pulls the chunk from the streamer's storage, repackages it without re-encoding (`vod_play_cache_mb` caps the local cache; H.264 video with AAC or MP3 audio plays, anything else is download only) and serves it to that streamer alone. No other member and no administrator can play someone else's VOD. See the [notes for 1.21.0](docs/upgrade-notes/v1.21.0.md).

## Reverse Proxy Configuration

Web interface connections (`http_proxy` plugin) support the following per-connection config options, all configurable from the connection form:

| Field | Type | Description |
|-------|------|-------------|
| `auth_header` | string (masked) | Authorization header value injected into every request to the connection's own site (in browser mode, not to other sites; e.g. `Bearer token123` or `Basic dXNlcjpwYXNz`) |
| `timeout` | integer (5–300) | Longest the upstream may stay silent, in seconds (default: 60; values outside the range are adjusted). Connecting is limited to 10 s. A download that is passed through as it arrives has no total time limit and continues while data keeps arriving; an HTML, CSS, JavaScript or JSON response is rewritten in memory and must arrive within this time in total. A silent upstream gives `504`. Revoking a member's sessions (password change, admin reset, role change, deletion, signing out, revoking one session or an API key) ends the in-progress downloads opened with them. |
| `path_rewrite_rules` | array | Regex match/replace pairs applied to the upstream request path before forwarding (e.g. strip a prefix, rewrite versioned paths) |
| `forward_headers` | array | Header names or glob patterns forwarded from the client to upstream (e.g. `X-User-*`, `X-Tenant-Id`). `Authorization`, the portal session cookie, the `X-API-Key` and `X-Stream-Key` portal credentials, `Host`, `Forwarded`, `X-Real-IP`, `CF-Connecting-IP`, `True-Client-IP`, `X-Client-IP`, `X-Request-ID`, `X-Correlation-ID`, `Request-Id` and every `X-Forwarded-*` header are never copied from the client regardless of this setting. Max 20 entries. |
| `forwarded_host` | boolean | Send `X-Forwarded-Host` (the portal's host name) and `X-Forwarded-Prefix` (`/proxy/<id>`) to the app (default: false). Turn it on only for an app that builds its links from both, for example one with a base path setting: an app that honours the host but not the prefix writes links outside the proxy path. Not used in general-browsing mode. |
| `verify_ssl` | boolean | Verify upstream SSL certificates (default: false — useful for self-signed internal certs) |

Every proxied request carries `X-Forwarded-For` and `X-Real-IP` (the client's address, resolved as for rate limiting) and `X-Forwarded-Proto` (the scheme the client used; `CF-Visitor` / `X-Forwarded-Proto` are believed only from a trusted proxy). With `forwarded_host` on, it also carries `X-Forwarded-Host` (the portal's configured `HOSTNAME`, with the client's port when it reached the portal by that name; never a name the client chose) and `X-Forwarded-Prefix` (`/proxy/<id>`, for apps that support a base path); without it neither is sent. Values sent by the client are always dropped. A `?token=` parameter that authenticated the request is not passed on to the upstream. In general-browsing mode only `X-Forwarded-Proto` is sent. Every upstream `Set-Cookie` is kept, with its `Path` moved under the proxy path (in general-browsing mode under that site's own path, so one site's cookies are never sent to another) and its `Domain` removed; a cookie named like the portal's own session cookie is dropped. Upstream redirects are followed by the portal itself (at most 5 hops, every hop dialled through the outbound host policy, so a redirect to a blocked address is refused). A `Location` on the portal's own host, or under `/proxy/<id>/`, as an app that honours `X-Forwarded-Host` or `X-Forwarded-Prefix` builds it, is mapped back onto the upstream (prefix removed) instead of being dialled; a hop to another origin carries no cookie, `auth_header`, `extra_headers`, forwarded host or prefix; a `Set-Cookie` sent by an intermediate hop is not passed on to the browser. No further hop is made once the member's session was revoked. In general-browsing mode the `3xx` goes to the browser instead, with its `Location` kept under that site's own path (a protocol-relative `//host/path` names that host, with the current site's scheme). A `Location` that still reaches the browser from a single-site connection (a `201`, a `300`) is kept under `/proxy/<id>/`: a value already under it is left as is, an absolute URL on the portal's own host is mapped to its path, and one on the upstream's host with another scheme or port is returned unchanged. The old `rewrite_urls` and `preserve_host` options did nothing and are gone; a stored value is ignored.

## Connection Types

75 types across 17 categories: Remote Access (SSH, VNC, SPICE, SFTP, Telnet), Media Servers, *arr Stack, Download Clients, Files & Photos, Virtualization, Home Automation, Security, Monitoring, Dashboards, Dev Tools, Databases, Networking, and more. Each type has a dedicated setup guide (at `/guides` on your portal) with requirements, configuration steps, and security best practices. When creating a connection from a preset, inline links to both the software's official documentation and the Portal setup guide are shown directly in the modal.

## API

Full REST API with JWT authentication, API keys, and session cookies. See [API.md](docs/API.md) for the complete reference.

API keys are created from the dashboard (**API Keys** card, see [API Keys](#api-keys)) or `POST /api/api-keys` with a browser session or a token (a key cannot create keys), are shown once, and stored only as a hash. They expire after 90 days unless you choose otherwise, so send `"expires_days": "never"` for a key that must not. Send them as `Authorization: Api-Key portal_...` or `X-API-Key: portal_...` (not `Bearer`, which is for JWTs). For example, a private web search:

```bash
curl -H "Authorization: Api-Key $PORTAL_KEY" \
  "https://your-domain/search/search?q=debian&format=json"
```

Interactive API documentation is available at `/api-docs` when the server is running.

## Contributing

Contributions welcome. The codebase is vanilla Python and vanilla JS — no frameworks, no build steps, no transpilation. [CONTRIBUTING.md](CONTRIBUTING.md) says how to report a problem, how to run the checks and what a pull request should have; a security problem goes through [SECURITY.md](SECURITY.md), not a public issue.

```bash
# Syntax errors and undefined names (the same command the checks workflow runs)
venv/bin/python -m flake8 --select=E9,F63,F7,F82 *.py plugins tools tests
```

The checks workflow (`.github/workflows/checks.yml`) runs that command, compiles every Python file and runs `tests/test_doc_links.py`, `tests/test_version_file.py` and `tests/test_readme_notes.py` on every pull request and push to `master`. It does not run the other test files (each is a plain script: `venv/bin/python tests/test_<name>.py`) or the staged smoke test below; those are part of the release procedure.

### Staged smoke test (developer notes)

`tools/stage_smoke.py` copies the working tree into a private temporary directory (mode 0700), starts the portal there on `127.0.0.1` with its own database, `.env`, encryption salt and self-signed certificate, runs every check in `tools/smoke_checks/`, prints one line per check and exits non-zero if any check failed. It never touches the real database, `.env`, service or port 443. Run it with the project's interpreter:

```bash
venv/bin/python tools/stage_smoke.py                  # fresh database, port 8461
venv/bin/python tools/stage_smoke.py --only baseline  # one check module
venv/bin/python tools/stage_smoke.py --keep           # keep the stage directory for inspection
venv/bin/python tools/stage_smoke.py --selftest-fail  # adds a check that always fails: must exit 1 and name it
```

The runner starts the staged server, stops it and starts it again on the same database, and fails if either start logs a traceback or a failed schema change (`Schema change failed at start`; before 1.27.0 the line was `Migration skipped`) or if the schema changed on the second start. Exit status: 0 all checks passed, 1 a check failed, 2 the runner could not set up or start the stage (it prints the tail of the staged server log), 130 interrupted (Ctrl-C), 143 terminated (SIGTERM), 129 hangup (SIGHUP). The staged server is stopped and the directory removed on a normal exit and on SIGINT, SIGTERM and SIGHUP (not on SIGKILL, which cannot be caught).

To test against a copy of existing data, pass a database, and optionally its `.env` and `.encryption_salt` (the database is copied through the SQLite backup API, opened read-only, and the runner compares checksums of the source files before and after):

```bash
venv/bin/python tools/stage_smoke.py --from-db /path/to/portal.db --env /path/to/.env \
    --salt /path/to/.encryption_salt [--admin-password '...']
```

Point it at a copy, not at a database that is in use. HOST, PORT, HOSTNAME, SSL_CERT, SSL_KEY, DATABASE_PATH, RECORDINGS_DIR, VOD_TEMP_DIR and VOD_PLAY_CACHE_DIR are overridden in the staged `.env`, other settings that hold an absolute path and the Shodan and NVD API keys are dropped, and the checks that need the admin password are reported as SKIP unless `--admin-password` is given.

The staged server runs with `PORTAL_STAGE_MODE=1`, which skips managed-service autostart, outgoing webhooks (except the loopback test receiver), update, rollback and restart actions, game-server background work and MediaMTX polling. It is for testing only; the server refuses to start with it on a non-loopback address or on port 80/443. It does not block an explicit admin action that runs a host command (for example starting a systemd-backed service from the admin panel), so do not click through the staged UI against real data.

A check is a file `tools/smoke_checks/check_<name>.py` with `async def run(ctx) -> None`. The `ctx` object offers `base_url`, `stage_dir`, `admin_user`, `admin_password`, `http()` (an aiohttp session with TLS verification off), `await login(session, user, password, totp_code=None)`, `await run_py(code)` (runs Python against the staged database), `ok(name, passed, detail)` and `skip(name, reason)`. A check must only talk to `base_url`. One that has to stop the server (the lockout recovery check does) uses `await stop_server()` and `await start_server(wait_healthy=True)` and must leave it running and healthy; `server_log()` returns the staged server log so far.

## Third-Party Components

Portal is a single Python/aiohttp application, but it can download and manage a few
external open-source servers as optional local processes. They run on your hardware,
bound to localhost, and Portal is the only thing that talks to them. The rows from
xterm.js to noVNC are not processes: they are scripts and styles of the
browser pages, kept in `static/vendor/` and served by your own server (nothing is
loaded from a CDN since 1.24.1).

| Component | Role | License | Source |
|-----------|------|---------|--------|
| [MediaMTX](https://github.com/bluenviron/mediamtx) | RTSP/RTMP/HLS/WebRTC media server behind the live-streaming feature | MIT | github.com/bluenviron/mediamtx |
| [SearXNG](https://github.com/searxng/searxng) | Privacy-respecting metasearch engine behind `/search/` (optional) | AGPL-3.0 | github.com/searxng/searxng |
| [uWSGI](https://github.com/unbit/uwsgi) | WSGI application server that hosts SearXNG | GPL-2.0-with-linking-exception | github.com/unbit/uwsgi |
| [xterm.js](https://github.com/xtermjs/xterm.js) 5.3.0 | Terminal renderer of the terminal page and of the Recordings player, vendored unchanged in `static/vendor/xterm/` (version and sha256 of each file in the README there) | MIT | github.com/xtermjs/xterm.js |
| [xterm-addon-fit](https://github.com/xtermjs/xterm.js) 0.8.0 | Fits the terminal to its window, vendored unchanged in `static/vendor/xterm-addon-fit/` | MIT | github.com/xtermjs/xterm.js |
| [hls.js](https://github.com/video-dev/hls.js) 1.5.17 | HLS playback on the live, watch, streams and VOD player pages, vendored unchanged in `static/vendor/hls.js/` | Apache-2.0 | github.com/video-dev/hls.js |
| [Chart.js](https://github.com/chartjs/Chart.js) 4.4.7 | Charts of the admin page, vendored unchanged in `static/vendor/chart.js/` | MIT | github.com/chartjs/Chart.js |
| [highlight.js](https://github.com/highlightjs/highlight.js) 11.12.0 | Code highlighting in chat, vendored unchanged in `static/vendor/highlight.js/` (script and the github-dark style) | BSD-3-Clause | github.com/highlightjs/highlight.js |
| [marked](https://github.com/markedjs/marked) 18.3.0 | Markdown rendering of the GitHub page's README view, vendored unchanged in `static/vendor/marked/` | MIT | github.com/markedjs/marked |
| [DOMPurify](https://github.com/cure53/DOMPurify) 3.5.0 | Sanitises the rendered Markdown, vendored unchanged in `static/vendor/dompurify/` | MPL-2.0 OR Apache-2.0 | github.com/cure53/DOMPurify |
| [noVNC](https://github.com/novnc/noVNC) 1.4.0 | VNC client of the VNC page and of the Web Browser page (the modules `core/rfb.js` imports, with the bundled pako), vendored unchanged in `static/vendor/novnc/` | MPL-2.0 (pako: MIT) | github.com/novnc/noVNC |
| [Chromium](https://www.chromium.org/) | The browser of the optional server-side Web Browser, from your distribution's `chromium` package (not bundled, not a snap) | BSD-3-Clause and others (see the package's copyright file) | chromium.org |
| [Xvfb](https://www.x.org/) (`xvfb`), [x11vnc](https://github.com/LibVNC/x11vnc) (`x11vnc`), xsel (`xsel`) | The virtual display, its VNC server and the clipboard reader inside a Web Browser session, from your distribution's packages | X11/MIT-style, GPL-2.0 (x11vnc, with an OpenSSL exception), X11-style | packages of your distribution |

The optional Web Browser starts the distribution packages above as short-lived processes in locked-down systemd units; Portal downloads and bundles none of them.

Windows-only game servers use [Wine](https://www.winehq.org/) (LGPL-2.1-or-later),
installed from your distribution's packages the first time one is deployed.

SearXNG is installed with `install-searxng.sh` (creates a dedicated `searxng`
system user, clones the upstream source, builds a virtualenv). Portal generates its
`settings.yml` and runs it under uWSGI on `127.0.0.1:8890`; the `/search/` route
reverse-proxies to it behind Portal authentication. Enable or disable it like any
other managed service — Portal is fully functional without it, and the `/search/`
route and the dashboard's Search link go dark until it is enabled and running.

All third-party components retain their own licenses and copyrights. Portal itself
is AGPL-3.0.

## License

AGPL-3.0 — If you run a modified version as a network service, you must share your source code. This ensures the software stays free and open for everyone, especially the communities that need it most.

See [LICENSE](LICENSE) for the full text.
