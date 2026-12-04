/* /ca: the page an administrator sends to members who want to trust the portal's own certificates.

   Shows what the root certificate is, its SHA-256 fingerprint and validity (from GET /api/certs/ca/info: the page
   parses no certificate), the trust warning, how to install and how to remove it (generic: it differs by system and
   browser), and the download. Everything that comes from the server goes in with textContent; the markup is built from
   fixed strings with DOM nodes. A pair of backticks in the warning marks a name and is shown in a code font.
   The same file runs under Node (tests/ca_page_harness.js) against a small fake document. */
(function (root) {
    'use strict';

    var NONE = 'This portal has no private certificate authority, so there is nothing to install. ' +
        'If an administrator sent you here, ask them whether the portal uses one.';

    var WHAT = 'The portal can make its own certificates for its own address, signed by a root certificate that only ' +
        'this portal holds the key of. Browsers and devices do not know that root, so they warn about the portal\'s ' +
        'address until you install it. This is the root.';

    var INSTALL = [
        'Download the file with the button below.',
        'Open your device\'s or browser\'s certificate settings (look for "certificates", "authorities" or "trusted roots") ' +
            'and import the file as a trusted root (authority) certificate. Where that is differs by system and browser.',
        'Before you accept, compare the fingerprint the import dialog shows with the fingerprint above, and with what the ' +
            'administrator told you in person or by another channel you trust. Do not install it if they differ.'
    ];

    var REMOVE = [
        'Open the same certificate settings and find the certificate with the name shown above in the list of authorities (trusted roots).',
        'Delete it, or switch its trust off. Do this when you leave the community, or when you are told the root\'s key may have leaked.'
    ];

    function make(doc, tag, cls, text) {
        var n = doc.createElement(tag);
        if (cls) n.className = cls;
        if (text !== undefined) n.textContent = text;
        return n;
    }

    function clear(node) {
        while (node.children && node.children.length) node.removeChild(node.children[0]);
        node.textContent = '';
    }

    // text with `names` between backticks: the names go in code nodes, everything as text
    function withCode(doc, node, text) {
        String(text).split('`').forEach(function (part, i) {
            if (!part) return;
            node.appendChild(i % 2 ? make(doc, 'code', '', part) : doc.createTextNode ? doc.createTextNode(part) : make(doc, 'span', '', part));
        });
        return node;
    }

    function list(doc, tag, items) {
        var l = make(doc, tag);
        items.forEach(function (t) { l.appendChild(make(doc, 'li', '', t)); });
        return l;
    }

    function renderNone(container, doc, text) {
        clear(container);
        container.appendChild(make(doc, 'h1', '', 'The portal\'s own certificate authority'));
        container.appendChild(make(doc, 'p', 'none', text || NONE));
    }

    function render(container, info, doc) {
        doc = doc || root.document;
        clear(container);
        container.appendChild(make(doc, 'h1', '', 'The portal\'s own certificate authority'));
        container.appendChild(make(doc, 'p', '', WHAT));
        container.appendChild(make(doc, 'h2', '', 'Its fingerprint'));
        container.appendChild(make(doc, 'p', 'muted', 'Name: ' + String(info.name || 'unknown') + '. Key type: ' + String(info.key_type || 'unknown') +
            '. Valid from ' + String(info.not_before || '').slice(0, 10) + ' to ' + String(info.not_after || '').slice(0, 10) + '.'));
        container.appendChild(make(doc, 'div', 'fingerprint', String(info.fingerprint_sha256 || 'unknown')));
        container.appendChild(make(doc, 'p', 'muted', 'SHA-256 of the certificate. Compare it with what the administrator tells you outside the portal.'));
        container.appendChild(make(doc, 'h2', '', 'Read this before you install it'));
        container.appendChild(withCode(doc, make(doc, 'p', 'warning'), info.warning || ''));
        container.appendChild(make(doc, 'h2', '', 'How to install it'));
        container.appendChild(list(doc, 'ol', INSTALL));
        container.appendChild(make(doc, 'h2', '', 'How to remove it again'));
        container.appendChild(list(doc, 'ol', REMOVE));
        var row = make(doc, 'div', 'row');
        var dl = make(doc, 'a', 'btn btn-primary', 'Download the root certificate');
        dl.setAttribute('href', '/api/certs/ca');
        dl.setAttribute('download', 'open-relay-portal-ca.pem');
        row.appendChild(dl);
        var back = make(doc, 'a', 'btn btn-secondary', 'Back to the portal');
        back.setAttribute('href', '/dashboard');
        row.appendChild(back);
        container.appendChild(row);
    }

    async function load(container, deps) {
        var doc = deps.doc || root.document;
        var resp;
        try { resp = await deps.fetch('/api/certs/ca/info', { headers: { 'Accept': 'application/json' }, credentials: 'same-origin' }); }
        catch (e) { renderNone(container, doc, 'Could not reach the portal. Try again in a moment.'); return null; }
        if (resp.status === 404) { renderNone(container, doc, NONE); return null; }
        if (resp.status === 401) { renderNone(container, doc, 'You are signed out. Sign in to the portal and open this page again.'); return null; }
        if (!resp.ok) { renderNone(container, doc, 'The portal could not show the certificate (it answered ' + resp.status + ').'); return null; }
        var info = await resp.json();
        render(container, info, doc);
        return info;
    }

    var api = { render: render, renderNone: renderNone, load: load, withCode: withCode, NONE: NONE, INSTALL: INSTALL, REMOVE: REMOVE };
    if (typeof module !== 'undefined' && module.exports) module.exports = api;
    if (typeof window !== 'undefined') window.CaPage = api;
    if (typeof window !== 'undefined' && typeof document !== 'undefined' && document) {
        var box = document.getElementById('ca-page');
        if (box) load(box, { fetch: function (u, o) { return fetch(u, o); }, doc: document });
    }
})(typeof window !== 'undefined' ? window : globalThis);
