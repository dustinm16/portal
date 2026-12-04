/* Admin > Updates: the update check choice, the notes of the releases an update skips, the combined
   "Breaking changes" box, and the notice shown when the portal is not a git checkout.

   Everything is built with DOM nodes and textContent. The release names, dates and bodies are text that came
   from GitHub: they are never put into markup, so a tag, an event handler or a javascript: link in them is shown as
   the harmless text it is. The only link made is the release's own address, and only when it starts with
   https://github.com/. No markdown is rendered.

   The same file runs under Node (tests/updates_admin_harness.js) against a small fake document. */
(function (root) {
    'use strict';

    var MODES = [
        { id: 'on_view', label: 'When an administrator opens the Updates tab (default)',
          hint: 'GitHub is asked when the Updates tab is opened (the answer is kept for an hour), when Check for Updates ' +
                'is pressed, and once a day while a system webhook listens for update.available.' },
        { id: 'daily', label: 'Once a day by itself, and when an administrator opens the Updates tab',
          hint: 'The portal also asks once a day without anyone looking, so the notice on the admin pages stays current.' },
        { id: 'off', label: 'Never by itself',
          hint: 'Only Check for Updates (superadmin), "server.py check-updates", or applying an update asks GitHub or PyPI. ' +
                'Applying the portal update runs git fetch against the configured remote; applying MediaMTX downloads from GitHub.' }
    ];

    // The honest sentence under the choice: what a check sends.
    var SENT = 'GitHub checks: up to three unauthenticated HTTPS GET requests to api.github.com (the latest portal release, ' +
        'the list of releases, which is asked only when a newer release exists, and the latest MediaMTX release). GitHub sees ' +
        'this server\'s address and the time of each request, and can tell from the pattern whether this installation is behind; ' +
        'nothing about this installation, its members or its version is sent, and the only header the portal chooses is the ' +
        'fixed User-Agent "open-relay-portal-update-check". Python package check: pip asks pypi.org about every installed ' +
        'package, one request per package name, so PyPI sees this server\'s address, the time, which packages are installed ' +
        '(not their versions) and pip\'s own User-Agent, which names the distribution name and version, the kernel release, the CPU type, and the Python, OpenSSL, glibc, pip and setuptools versions. Under "Never by itself" neither check runs on its own; a superadmin\'s ' +
        'Check for Updates runs both, and pressing Apply contacts GitHub (and PyPI for pip) as well.';

    var NO_GIT = 'This installation is not a git checkout (it has no git repository of its own), so the portal cannot be updated from ' +
        'this page. To update it: download the release from GitHub and install it by hand over this folder (keep .env and ' +
        'the data), or install again with git clone and point the service at the new copy. Take a backup first.';

    function el(doc, tag, cls, text) {
        var n = doc.createElement(tag);
        if (cls) n.className = cls;
        if (text !== undefined && text !== null) n.textContent = String(text);
        return n;
    }
    function clear(node) { while (node.firstChild) node.removeChild(node.firstChild); }

    // Only GitHub's own address is made into a link.
    function releaseLink(url) {
        return typeof url === 'string' && url.indexOf('https://github.com/') === 0 && url.length < 500 ? url : '';
    }
    function dateOf(s) { return typeof s === 'string' ? s.slice(0, 10) : ''; }

    // ---- the choice -----------------------------------------------------------------------------------------
    // state: {check_mode, can_change}; onChange(modeId) is called when a different one is picked.
    function renderMode(doc, box, state, onChange) {
        clear(box);
        box.appendChild(el(doc, 'h3', '', 'Checking for updates'));
        MODES.forEach(function (m) {
            var row = el(doc, 'label', 'update-mode-row');
            var input = doc.createElement('input');
            input.setAttribute('type', 'radio');
            input.setAttribute('name', 'update-check-mode');
            input.setAttribute('value', m.id);
            if (state.check_mode === m.id) input.setAttribute('checked', 'checked');
            input.checked = state.check_mode === m.id;
            if (!state.can_change) input.setAttribute('disabled', 'disabled');
            input.addEventListener('change', function () { if (state.can_change && onChange) onChange(m.id); });
            row.appendChild(input);
            row.appendChild(el(doc, 'span', 'update-mode-label', ' ' + m.label));
            row.appendChild(el(doc, 'div', 'update-mode-hint', m.hint));
            box.appendChild(row);
        });
        box.appendChild(el(doc, 'p', 'update-mode-sent', SENT));
        if (!state.can_change) box.appendChild(el(doc, 'p', 'update-mode-sent', 'Only a superadmin can change this.'));
        return box;
    }

    // ---- no git ---------------------------------------------------------------------------------------------
    function renderNoGit(doc, box, portal) {
        clear(box);
        if (!portal || portal.git !== false) { box.style.display = 'none'; return box; }
        box.style.display = '';
        box.appendChild(el(doc, 'strong', '', 'Updates cannot be applied from this page. '));
        box.appendChild(doc.createTextNode(NO_GIT));
        return box;
    }

    // ---- the notes ------------------------------------------------------------------------------------------
    function renderNotes(doc, box, portal) {
        clear(box);
        var releases = portal && Array.isArray(portal.releases) ? portal.releases : [];
        if (!portal || !portal.update_available) { box.style.display = 'none'; return box; }
        box.style.display = '';
        var security = !!portal.security || releases.some(function (r) { return r && r.security; });

        var head = el(doc, 'h3', '', 'What changes in ' + (portal.latest || 'the update'));
        box.appendChild(head);
        if (portal.releases_error) {
            box.appendChild(el(doc, 'p', 'update-notes-error', 'The release notes could not be loaded: ' + portal.releases_error));
        }
        if (!releases.length) return box;

        var breaking = el(doc, 'div', 'update-breaking');
        breaking.appendChild(el(doc, 'strong', '', 'Breaking changes'));
        if (security) breaking.appendChild(el(doc, 'span', 'update-security', ' (includes security fixes)'));
        var any = false;
        releases.forEach(function (r) {
            if (!r || !r.breaking) return;
            any = true;
            breaking.appendChild(el(doc, 'div', 'update-breaking-version', r.tag));
            breaking.appendChild(el(doc, 'div', 'update-text', r.breaking));
        });
        if (!any) breaking.appendChild(el(doc, 'div', 'update-text', 'None announced in these releases.'));
        box.appendChild(breaking);

        releases.forEach(function (r) {
            if (!r) return;
            var d = doc.createElement('details');
            d.className = 'update-release';
            var sum = doc.createElement('summary');
            sum.appendChild(el(doc, 'strong', '', r.tag));
            if (r.name && r.name !== r.tag) sum.appendChild(doc.createTextNode(' ' + r.name));
            if (r.published_at) sum.appendChild(el(doc, 'span', 'update-date', ' ' + dateOf(r.published_at)));
            if (r.security) sum.appendChild(el(doc, 'span', 'update-security', ' security'));
            d.appendChild(sum);
            d.appendChild(el(doc, 'div', 'update-text', r.body || '(no notes)'));
            var link = releaseLink(r.url);
            if (link) {
                var a = el(doc, 'a', '', 'Open on GitHub');
                a.setAttribute('href', link);
                a.setAttribute('target', '_blank');
                a.setAttribute('rel', 'noopener noreferrer');
                d.appendChild(a);
            }
            box.appendChild(d);
        });
        return box;
    }

    var CSS = '.update-mode-row{display:block;margin:.4rem 0;cursor:pointer}' +
        '.update-mode-hint{margin-left:1.6rem;font-size:.78rem;color:var(--text-muted)}' +
        '.update-mode-sent{font-size:.8rem;color:var(--text-secondary);margin:.6rem 0 0}' +
        '.update-breaking{border:1px solid var(--accent-yellow,#f59e0b);border-radius:6px;padding:.6rem .8rem;margin:.6rem 0}' +
        '.update-breaking-version{font-weight:600;margin-top:.5rem}' +
        '.update-security{color:var(--accent-red,#ef4444);font-weight:600;font-size:.8rem}' +
        '.update-release{border:1px solid var(--border-color,#444);border-radius:6px;padding:.4rem .8rem;margin:.4rem 0}' +
        '.update-release summary{cursor:pointer}' +
        '.update-date{color:var(--text-muted);font-size:.8rem}' +
        '.update-text{white-space:pre-wrap;overflow-wrap:anywhere;font-size:.82rem;margin:.4rem 0}' +
        '.update-notes-error{color:var(--accent-red,#ef4444);font-size:.8rem}';

    function installStyle(doc) {
        if (doc.getElementById && doc.getElementById('updates-admin-style')) return;
        var st = doc.createElement('style');
        st.id = 'updates-admin-style';
        st.textContent = CSS;
        doc.head.appendChild(st);
    }

    var api = { renderMode: renderMode, renderNotes: renderNotes, renderNoGit: renderNoGit, installStyle: installStyle,
                releaseLink: releaseLink, MODES: MODES, SENT: SENT, NO_GIT: NO_GIT };
    if (typeof module !== 'undefined' && module.exports) module.exports = api;
    root.UpdatesAdmin = api;
})(typeof window !== 'undefined' ? window : globalThis);
