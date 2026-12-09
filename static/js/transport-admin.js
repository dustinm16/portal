/* Admin > Settings > Transport security: what this server does for transport security, as measured by the server
   (GET /api/admin/transport), and, for a superadmin, the guarded action "Use the portal's own certificate authority
   for this server" (POST /api/certs/ca/issue-server).

   Everything that comes from the server goes into the page with textContent; markup is built from fixed strings
   only, with DOM nodes. The same file runs under Node (tests/transport_admin_harness.js) against a small fake
   document.

   Wording: "post-quantum signature (ML-DSA)" and "hybrid post-quantum key exchange (X25519MLKEM768)". The card states
   limits; it makes no claim that the portal as a whole holds up against quantum computers. */
(function (root) {
    'use strict';

    var CONFIRM_WORD = 'replace';
    var MEANING = 'A post-quantum signature (ML-DSA) certificate proves which server you reached while the connection is being made. ' +
        'It does not protect traffic that someone records today to decrypt later: that is the job of the key exchange (X25519MLKEM768), ' +
        'a separate thing. Public certificate authorities do not issue ML-DSA certificates, so it is only for members who install the portal\'s root.';
    var SUPERADMIN_ONLY = 'Only a superadmin can use the portal\'s own certificate authority for this server.';

    var CONSEQUENCES = [
        'This replaces the server\'s certificate.',
        'If visitors reach this server directly, their browsers will warn until they install the portal\'s root certificate (the file linked below).',
        'If this server is behind Cloudflare in Full (strict) mode, Cloudflare validates the origin certificate against its own ' +
            'trust rules, and a certificate from a private authority is not accepted unless you configure that at Cloudflare: ' +
            'the site can stop working. That was not measured here. Do not do this behind Cloudflare in Full (strict) mode.',
        'If the current certificate is a public one (for example Let\'s Encrypt), do not do this: browsers that reach the server ' +
            'directly would start to warn.',
        'To go back: the answer to this click names the previous certificate and key files, and the previous method and additional ' +
            'files if there were any. It is shown here only and is not kept in the audit log, so copy it. Point SSL_CERT and SSL_KEY ' +
            'in .env at them again (restore CERT_METHOD and SSL_PQ_CERT, SSL_PQ_KEY too if they were set), or upload them on the ' +
            'certificate card above, then restart. The portal does not restart by itself, and a new pair made with ' +
            'server.py make-cert --install is a different certificate, not the previous one.'
    ];


    function reasonFor(status, data) {
        var text = data && typeof data.error === 'string' ? data.error : '';
        if (status === 403) return text && text !== 'Admin access required' ? text : SUPERADMIN_ONLY;
        if (status === 401) return 'You are signed out. Sign in again.';
        return text || ('The server answered ' + status);
    }

    function str(v, dflt) { return v === undefined || v === null || v === '' ? (dflt || '') : String(v); }

    // [label, text] rows for the facts
    function rows(f) {
        var out = [];
        var hybrid = str(f.hybrid_key_exchange, 'unknown');
        var d = f.hybrid_detail || {};
        var how = f.hybrid_basis === 'handshake' ? 'measured by a handshake inside the server' +
            (d.negotiated_group ? ', negotiated ' + d.negotiated_group : '') :
            f.hybrid_basis === 'version' ? 'from the library version, not measured by a handshake' :
            'the test handshake failed, so the answer is not confirmed';
        out.push(['Hybrid post-quantum key exchange (X25519MLKEM768)', hybrid + ' (' + how + ')']);
        out.push(['Key exchange groups', 'the library default applies: the portal sets no group list']);
        out.push(['Python and TLS library', str(f.interpreter) + ', ' + str(f.openssl)]);
        var p = f.primary_certificate || {};
        out.push(['Main certificate', str(p.key_type, 'unknown') + ', issued by: ' + str(p.issuer_kind, 'unknown') +
            (p.not_after ? ', expires ' + String(p.not_after).slice(0, 10) : '') + (p.file ? ' (' + p.file + ')' : '')]);
        var a = f.additional_chain || {};
        var addText;
        if (!a.configured) addText = 'not configured';
        else if (a.status === 'loaded') addText = 'loaded: ' + str(a.key_type, 'post-quantum signature (ML-DSA)') + (a.file ? ' (' + a.file + ')' : '');
        else addText = 'skipped: ' + str(a.reason, 'unknown reason');
        out.push(['Additional post-quantum signature (ML-DSA) chain', addText]);
        var ca = f.certificate_authority || {};
        out.push(['Private certificate authority', ca.present ? 'present, SHA-256 ' + str(ca.fingerprint_sha256) : 'none']);
        var ssh = f.outbound_ssh || {};
        var names = (ssh.offered_first || []).join(', ');
        out.push(['Outbound SSH', (names ? 'offers first: ' + names : 'unknown') + '. The far end decides.']);
        out.push(['Live video (MediaMTX)', str((f.media || {}).note)]);
        var un = f.unused_certificates || {};
        if (typeof un.count === 'number' && un.count > 0) {
            out.push(['Old server certificate folders', un.count + (un.count === 1 ? ' folder' : ' folders') +
                ' under data/certs hold a private key that .env does not use. List them, and delete them only on your say, with: ' +
                str(un.command, 'venv/bin/python server.py make-cert --prune') + ' (nothing is deleted without --yes or a typed confirmation).']);
        }
        if (f.restart_pending) out.push(['Restart', 'The certificate files named in .env differ from the ones the running server uses: restart the portal to use them.']);
        return out;
    }

    function make(doc, tag, cls, text) {
        var n = doc.createElement(tag);
        if (cls) n.className = cls;
        if (text !== undefined) n.textContent = text;
        return n;
    }

    // text with `names` between backticks: the names go in code nodes, everything as text
    function withCode(doc, node, text) {
        String(text).split('`').forEach(function (part, i) {
            if (!part) return;
            node.appendChild(i % 2 ? make(doc, 'code', '', part) : (doc.createTextNode ? doc.createTextNode(part) : make(doc, 'span', '', part)));
        });
        return node;
    }

    function clear(node) {
        while (node.children && node.children.length) node.removeChild(node.children[0]);
        node.textContent = '';
    }

    function render(container, f, doc) {
        doc = doc || root.document;
        clear(container);
        rows(f).forEach(function (r) {
            var row = make(doc, 'div', 'stat-row');
            row.appendChild(make(doc, 'span', 'stat-label', r[0]));
            row.appendChild(make(doc, 'span', 'stat-value', r[1]));
            container.appendChild(row);
        });
        var notes = (f.notes || []);
        if (notes.length) {
            container.appendChild(make(doc, 'p', 'hint', 'Notes'));
            notes.forEach(function (n) { container.appendChild(make(doc, 'p', 'hint', n)); });
        }
        container.appendChild(make(doc, 'p', 'hint', 'This release does not change:'));
        var ul = make(doc, 'ul', 'hint');
        (f.not_post_quantum || []).forEach(function (t) { ul.appendChild(make(doc, 'li', '', t)); });
        container.appendChild(ul);
    }

    // The guarded action: the word replace must be typed, and a click is guarded while the request is in flight.
    function renderIssue(container, f, doc, onIssue) {
        doc = doc || root.document;
        clear(container);
        container.appendChild(make(doc, 'h4', '', 'Use the portal\'s own certificate authority for this server'));
        var ul = make(doc, 'ul', 'hint');
        CONSEQUENCES.forEach(function (t) { ul.appendChild(make(doc, 'li', '', t)); });
        container.appendChild(ul);
        container.appendChild(withCode(doc, make(doc, 'p', 'hint'), f.root_trust_warning || ''));
        var link = make(doc, 'a', 'btn btn-secondary btn-sm', 'Download the portal\'s root certificate');
        link.setAttribute('href', '/api/certs/ca');
        link.setAttribute('download', 'open-relay-portal-ca.pem');
        container.appendChild(link);
        var page = make(doc, 'a', 'btn btn-secondary btn-sm', 'The page to send to members (/ca)');
        page.setAttribute('href', '/ca');
        container.appendChild(page);
        container.appendChild(make(doc, 'p', 'hint', 'Members open /ca after they sign in: it shows the fingerprint, the warning above, how to install and remove the root, and the download.'));
        var ca = f.certificate_authority || {};
        if (!ca.present) {
            container.appendChild(make(doc, 'p', 'hint', 'There is no certificate authority yet. Create it first (POST /api/certs/ca, ' +
                'or server.py make-cert --ca on the server); then the button below works.'));
        }
        var canLoad = f.mldsa_loadable === true;
        container.appendChild(make(doc, 'p', 'hint', canLoad ?
            'This server can also make and serve a post-quantum signature (ML-DSA-65) certificate next to the classical one.' :
            'This server\'s TLS library (' + str(f.openssl) + ') cannot load a post-quantum signature (ML-DSA) certificate, so only the classical ' +
            'certificate (ECDSA P-256) is made. To serve an ML-DSA certificate too, the portal\'s Python needs a newer OpenSSL (OpenSSL 3.5 introduced ' +
            'these algorithms, according to the OpenSSL change log; measured here on 4.1.1 and 3.0.22, not on 3.5).'));
        container.appendChild(make(doc, 'p', 'hint', MEANING));
        var label = make(doc, 'label', 'hint');
        label.appendChild(make(doc, 'span', '', 'To go on, type the word ' + CONFIRM_WORD + ' here: '));
        var box = make(doc, 'input');
        box.setAttribute('type', 'text');
        box.setAttribute('id', 'transport-issue-confirm');
        box.setAttribute('autocomplete', 'off');
        box.value = '';
        label.appendChild(box);
        container.appendChild(label);
        var btn = make(doc, 'button', 'btn btn-primary', 'Use the portal\'s own certificate authority for this server');
        btn.setAttribute('id', 'transport-issue-btn');
        var allowed = f.can_issue === true && !!ca.present;
        btn.disabled = !allowed;
        if (f.can_issue !== true) btn.setAttribute('title', SUPERADMIN_ONLY);
        // in flight: the button and the box are off before the request is sent, and come back only after an error
        var inflight = false;
        btn.onclick = async function () {
            if (inflight || btn.disabled || !onIssue) return;
            inflight = true;
            btn.disabled = true;
            box.disabled = true;
            var ok = false;
            try { ok = await onIssue(String(box.value || '')); } finally {
                inflight = false;
                if (!ok) { btn.disabled = !allowed; box.disabled = false; }
            }
        };
        container.appendChild(btn);
        if (f.can_issue !== true) container.appendChild(make(doc, 'p', 'hint', SUPERADMIN_ONLY));
        var result = make(doc, 'div', 'hint');
        result.setAttribute('id', 'transport-issue-result');
        container.appendChild(result);
        return { box: box, button: btn, result: result };
    }

    // POST with the explicit confirmation. Unless the word was typed, nothing is sent.
    async function issue(deps, typed) {
        if (String(typed || '').trim().toLowerCase() !== CONFIRM_WORD) {
            deps.toast('Type the word ' + CONFIRM_WORD + ' first: this replaces the server\'s certificate.', 'error');
            return { sent: false };
        }
        var resp;
        try {
            resp = await deps.fetch('/api/certs/ca/issue-server', {
                method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ confirm: true }) });
        } catch (e) {
            deps.toast('The request failed. Check your connection and try again.', 'error');
            return { sent: true, ok: false };
        }
        var data = {};
        try { data = await resp.json(); } catch (e) { data = {}; }
        if (!resp.ok) {
            deps.toast(reasonFor(resp.status, data), 'error');
            return { sent: true, ok: false, status: resp.status };
        }
        deps.toast('Certificate issued. Restart the portal to use it.', 'success');
        return { sent: true, ok: true, data: data };
    }

    function resultLines(data) {
        var lines = [];
        lines.push('A restart is needed: the running server still uses its old certificate.');
        if (data.previous && (data.previous.cert || data.previous.key)) {
            lines.push('Previous certificate: ' + str(data.previous.cert) + ' and key: ' + str(data.previous.key) + ' (to go back).');
        }
        if (data.previous && (data.previous.cert_method || data.previous.additional_cert)) {
            lines.push('Also kept for the way back: CERT_METHOD=' + str(data.previous.cert_method || '(not set)') +
                (data.previous.additional_cert ? ', additional chain ' + str(data.previous.additional_cert) + ' and ' + str(data.previous.additional_key || '') : '') + '.');
        }
        lines.push('New certificate: ' + str(data.cert) + ' (' + str(data.key_type) + ').');
        if (data.additional) lines.push('Additional certificate: ' + str(data.additional.cert) + ' (' + str(data.additional.key_type) + ').');
        else if (data.additional_not_made) lines.push(String(data.additional_not_made));
        return lines;
    }

    function showResult(node, doc, data) {
        clear(node);
        resultLines(data).forEach(function (l) { node.appendChild(make(doc, 'p', '', l)); });
    }

    // Load the facts and build both parts. `deps` = { fetch, toast, doc }.
    async function load(infoEl, issueEl, deps) {
        var doc = deps.doc || root.document;
        var resp;
        try { resp = await deps.fetch('/api/admin/transport'); } catch (e) { resp = null; }
        if (!resp || !resp.ok) {
            clear(infoEl);
            var data = {};
            try { data = resp ? await resp.json() : {}; } catch (e) { data = {}; }
            infoEl.appendChild(make(doc, 'p', 'hint', 'Could not read the transport status: ' + reasonFor(resp ? resp.status : 0, data)));
            clear(issueEl);
            return null;
        }
        var facts = await resp.json();
        render(infoEl, facts, doc);
        var parts = renderIssue(issueEl, facts, doc, async function (typed) {
            var r = await issue(deps, typed);
            if (r.ok) { showResult(parts.result, doc, r.data); parts.button.disabled = true; }
            return !!r.ok;
        });
        return facts;
    }

    var api = { rows: rows, render: render, renderIssue: renderIssue, issue: issue, load: load, resultLines: resultLines,
                withCode: withCode, MEANING: MEANING, reasonFor: reasonFor, CONFIRM_WORD: CONFIRM_WORD, CONSEQUENCES: CONSEQUENCES, SUPERADMIN_ONLY: SUPERADMIN_ONLY };
    if (typeof module !== 'undefined' && module.exports) module.exports = api;
    if (typeof window !== 'undefined') window.TransportAdmin = api;
})(typeof window !== 'undefined' ? window : globalThis);
