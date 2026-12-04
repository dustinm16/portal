/* The update notice: one dismissible line at the top of every page for administrators when the last update check
   found a newer portal release ("Portal 1.27.0 is available (includes security fixes)", linking to Admin > Updates).

   Loaded by portal.js on every signed-in page (never inside a frame). It first asks /api/me and does nothing for
   anyone who is not an administrator, then reads /api/admin/updates/notice, which answers from the last check the
   portal made and never makes a request to GitHub. A dismissal is remembered in this browser, per version; for a
   release with security fixes it lasts 7 days, then the line shows again. The text is built with textContent.

   The same file runs under Node (tests/updates_admin_harness.js) against a small fake document. */
(function (root) {
    'use strict';

    var STORE_KEY = 'portal.updatenotice.dismissed';
    var SECURITY_REAPPEAR_MS = 7 * 24 * 3600 * 1000;
    var POLL_MS = 10 * 60 * 1000;
    var MAX_ENTRIES = 20;
    // Pages whose body cannot scroll (terminal, remote desktop, player, chat; the same list as announce.js): the line floats
    // over the top there, below any announcement banner, instead of pushing their controls out of view.
    var OVERLAY_PATHS = /^\/(terminal|vnc|media|spice|proxmox|github|browser|rbrowser|vods\/play|chat|watch)(\/|$)/;

    function read(storage) {
        try {
            var v = JSON.parse(storage.getItem(STORE_KEY) || '{}');
            return v && typeof v === 'object' && !Array.isArray(v) ? v : {};
        } catch (e) { return {}; }
    }
    function write(storage, map) {
        var keys = Object.keys(map);
        if (keys.length > MAX_ENTRIES) {
            keys.sort(function (a, b) { return (map[a].at || 0) - (map[b].at || 0); });
            keys.slice(0, keys.length - MAX_ENTRIES).forEach(function (k) { delete map[k]; });
        }
        try { storage.setItem(STORE_KEY, JSON.stringify(map)); } catch (e) { /* not remembered */ }
    }

    // Should the line be shown for this answer? info: {available, version, security}
    var VERSION_RE = /^\d{1,6}\.\d{1,6}\.\d{1,6}$/;

    function shouldShow(info, map, now) {
        // Only a plain X.Y.Z is ever shown (and used as a storage key): anything else, whatever the server says, is no notice.
        if (!info || !info.available || typeof info.version !== 'string' || !VERSION_RE.test(info.version)) return false;
        if (!Object.prototype.hasOwnProperty.call(map, info.version)) return true;
        var entry = map[info.version];
        if (!info.security) return false;
        var at = entry && typeof entry.at === 'number' ? entry.at : 0;
        return now - at >= SECURITY_REAPPEAR_MS;
    }

    function dismiss(map, info, now) {
        map[info.version] = { at: now, security: !!info.security };
        return map;
    }

    function message(info) {
        return 'Portal ' + info.version + ' is available' + (info.security ? ' (includes security fixes)' : '');
    }

    var CSS = '#portal-update-notice{display:flex;align-items:center;gap:.75rem;padding:.45rem 1rem;font-size:.88rem;' +
        'background:#1d4ed8;color:#fff;border-bottom:1px solid rgba(0,0,0,.35)}' +
        '#portal-update-notice.update-notice-security{background:#b45309}' +
        '#portal-update-notice.update-notice-overlay{position:fixed;left:0;right:0;z-index:99999}' +
        '#portal-update-notice a{color:inherit;text-decoration:underline;flex:1;min-width:0;overflow-wrap:anywhere}' +
        '#portal-update-notice button{flex:none;background:rgba(0,0,0,.25);color:inherit;border:1px solid rgba(255,255,255,.5);' +
        'border-radius:4px;padding:.1rem .6rem;cursor:pointer;font:inherit}';

    function draw(doc, info, onDismiss, overlay) {
        var old = doc.getElementById('portal-update-notice');
        if (old && old.parentNode) old.parentNode.removeChild(old);
        if (!info) return null;
        if (!doc.getElementById('portal-update-notice-style')) {
            var st = doc.createElement('style');
            st.id = 'portal-update-notice-style';
            st.textContent = CSS;
            doc.head.appendChild(st);
        }
        var row = doc.createElement('div');
        row.id = 'portal-update-notice';
        row.className = (info.security ? 'update-notice-security' : '') + (overlay ? ' update-notice-overlay' : '');
        if (overlay) {
            var ann = doc.getElementById('portal-announcements');
            row.style.top = (ann && ann.offsetHeight ? ann.offsetHeight : 0) + 'px';
        }
        row.setAttribute('role', 'status');
        var a = doc.createElement('a');
        a.setAttribute('href', '/admin#updates');
        a.textContent = message(info);
        if (typeof info.checked_at === 'string' && info.checked_at.length <= 40) {
            // the saved answer can be old (mode off, or after a restart): say when it was made
            a.setAttribute('title', 'Checked ' + info.checked_at.slice(0, 16).replace('T', ' ') + ' UTC');
        }
        var btn = doc.createElement('button');
        btn.setAttribute('type', 'button');
        btn.setAttribute('aria-label', 'Dismiss this notice');
        btn.textContent = 'Dismiss';
        btn.addEventListener('click', function () { onDismiss(info); });
        row.appendChild(a);
        row.appendChild(btn);
        doc.body.insertBefore(row, doc.body.firstChild);
        return row;
    }

    function start(win) {
        var doc = win.document;
        var overlay = OVERLAY_PATHS.test((win.location && win.location.pathname) || '');
        var storage;
        try { storage = win.localStorage; } catch (e) { storage = null; }
        if (!storage) storage = { getItem: function () { return null; }, setItem: function () {} };
        var stopped = false;
        var timer = null;
        var info = null;
        function show() {
            var map = read(storage);
            draw(doc, shouldShow(info, map, Date.now()) ? info : null, function (i) {
                write(storage, dismiss(read(storage), i, Date.now()));
                show();
            }, overlay);
        }
        function json(url) {
            return win.fetch(url, { credentials: 'same-origin', cache: 'no-store', headers: { 'Accept': 'application/json' } })
                .then(function (r) {
                    if (r.status === 401) { stopped = true; if (timer !== null) win.clearInterval(timer); return null; }
                    return r.ok ? r.json() : null;
                });
        }
        var admin = null;   // unknown until /api/me answers
        var inflight = null;
        function load() {
            if (stopped || doc.hidden) return Promise.resolve();
            if (inflight) return inflight;
            var asked = admin === null
                ? json('/api/me').then(function (me) { admin = !!(me && (me.role === 'admin' || me.role === 'superadmin')); })
                : Promise.resolve();
            inflight = asked.then(function () {
                if (!admin) { stopped = true; if (timer !== null) win.clearInterval(timer); return null; }
                return json('/api/admin/updates/notice');
            }).then(function (data) {
                if (!data) return;
                info = data;
                show();
            }).catch(function () { /* offline: leave what is shown */ }).then(function () { inflight = null; });
            return inflight;
        }
        load();
        timer = win.setInterval(load, POLL_MS);
        doc.addEventListener('visibilitychange', function () { if (!doc.hidden) load(); });
        return { load: load };
    }

    var api = { shouldShow: shouldShow, dismiss: dismiss, message: message, read: read, write: write, draw: draw, start: start,
                STORE_KEY: STORE_KEY, SECURITY_REAPPEAR_MS: SECURITY_REAPPEAR_MS };
    if (typeof module !== 'undefined' && module.exports) module.exports = api;
    root.UpdateNotice = api;

    if (typeof document !== 'undefined' && document.currentScript && !root.__updateNoticeStarted) {
        root.__updateNoticeStarted = true;
        var go = function () { start(root); };
        if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', go); else go();
    }
})(typeof window !== 'undefined' ? window : globalThis);
