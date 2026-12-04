/* Admin > Settings > Certificate Management: what the card does with the server's answers.

   Everything that comes from the server (a reason, a key type, a chain count) goes into the page with
   textContent; markup is only built from fixed strings here. The three write routes and Apply need a superadmin
   (the server answers 403 to anybody else, and 400 "Not restarting: <reason>" when this server cannot load the
   certificate it would restart into): the card shows that reason instead of "Server restarting". */
(function () {
    'use strict';

    var SUPERADMIN_ONLY = 'Only a superadmin can change the certificate.';
    var KEY_TYPES = [
        { value: 'ecdsa-p256', label: 'ECDSA P-256 (default)' },
        { value: 'rsa-4096', label: 'RSA 4096 (slow to make; for clients that only know RSA)' }
    ];

    function reasonFor(status, data) {
        var text = data && typeof data.error === 'string' ? data.error : '';
        if (status === 403) return text && text !== 'Admin access required' ? text : SUPERADMIN_ONLY;
        if (status === 401) return 'You are signed out. Sign in again.';
        return text || ('The server answered ' + status);
    }

    // Apply & Restart: only a 2xx answer means the server is restarting. A refusal (400 with the reason, 403 for
    // a non-superadmin) is shown as text and the page stays. A dropped connection is the restart itself.
    async function apply(deps) {
        if (!deps.confirm('This will restart the server to apply the new certificate. All active connections will be briefly interrupted. Continue?')) {
            return { sent: false };
        }
        var resp;
        try {
            resp = await deps.fetch('/api/certs/apply', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{}' });
        } catch (e) {
            // Portal.fetch redirects to the login page and throws 'Session expired' on a 401: that is not a restart
            if (e && e.message === 'Session expired') {
                deps.toast(reasonFor(401, {}), 'error');
                return { sent: true, restarting: false, status: 401 };
            }
            deps.toast('Server restarting... Page will reload in 5 seconds.', 'success');
            deps.later(deps.reload, 5000);
            return { sent: true, restarting: true, dropped: true };
        }
        var data = {};
        try { data = await resp.json(); } catch (e) { data = {}; }
        if (!resp.ok) {
            deps.toast(reasonFor(resp.status, data), 'error');
            return { sent: true, restarting: false, status: resp.status };
        }
        deps.toast('Server restarting... Page will reload in 5 seconds.', 'success');
        deps.later(deps.reload, 5000);
        return { sent: true, restarting: true };
    }

    function selfSignedBody(hostname, days, keyType) {
        var ok = KEY_TYPES.some(function (k) { return k.value === keyType; });
        return { hostname: hostname, validity_days: days, key_type: ok ? keyType : 'ecdsa-p256' };
    }

    // [label, text] rows for what the certificate is and whether this server can use it
    function infoRows(info) {
        var rows = [];
        var key = String(info.key_type || 'unknown');
        if (info.post_quantum) key += ' (post-quantum signature)';
        rows.push(['Key type', key]);
        if (info.signature_algorithm) rows.push(['Signature', String(info.signature_algorithm)]);
        if (info.loadable === true) rows.push(['This server can load it', 'Yes']);
        else if (info.loadable === false) rows.push(['This server can load it', 'No: ' + String(info.loadable_reason || 'unknown reason')]);
        if (typeof info.chain_length === 'number') {
            rows.push(['Certificates in the file', String(info.chain_length)]);
        }
        if (info.tls_library) rows.push(['TLS library', String(info.tls_library)]);
        return rows;
    }

    function renderExtra(container, info) {
        var old = container.querySelectorAll ? container.querySelectorAll('[data-cert-extra]') : [];
        for (var i = 0; i < old.length; i++) old[i].parentNode.removeChild(old[i]);
        infoRows(info).forEach(function (r) {
            var row = document.createElement('div');
            row.className = 'stat-row';
            row.setAttribute('data-cert-extra', '1');
            var l = document.createElement('span');
            l.className = 'stat-label';
            l.textContent = r[0];
            var v = document.createElement('span');
            v.className = 'stat-value';
            v.textContent = r[1];
            if (r[0] === 'This server can load it' && r[1] !== 'Yes') v.style.color = 'var(--accent-red)';
            row.appendChild(l);
            row.appendChild(v);
            container.appendChild(row);
        });
    }

    // The write buttons are off for an account the server would refuse (same pattern as the Updates tab)
    function setWriteAccess(root, canChange) {
        var buttons = root.querySelectorAll('[data-cert-write]');
        for (var i = 0; i < buttons.length; i++) {
            buttons[i].disabled = !canChange;
            if (canChange) buttons[i].removeAttribute('title'); else buttons[i].setAttribute('title', SUPERADMIN_ONLY);
        }
        var note = root.getElementById ? root.getElementById('cert-role-note') : null;
        if (note) note.style.display = canChange ? 'none' : '';
    }

    var api = { reasonFor: reasonFor, apply: apply, selfSignedBody: selfSignedBody, infoRows: infoRows,
                renderExtra: renderExtra, setWriteAccess: setWriteAccess, KEY_TYPES: KEY_TYPES, SUPERADMIN_ONLY: SUPERADMIN_ONLY };
    if (typeof module !== 'undefined' && module.exports) module.exports = api;
    if (typeof window !== 'undefined') window.CertAdmin = api;
})();
