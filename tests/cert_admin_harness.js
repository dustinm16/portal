// Runs static/js/cert-admin.js under Node against a tiny fake document.
// usage: node cert_admin_harness.js <cert-admin.js>   (prints one JSON object)
const path = require('path');
function node(tag) {
    const n = { tag, children: [], attrs: {}, style: {}, textContent: '', className: '', disabled: false, parentNode: null };
    n.appendChild = (c) => { c.parentNode = n; n.children.push(c); return c; };
    n.removeChild = (c) => { n.children = n.children.filter((x) => x !== c); };
    n.setAttribute = (k, v) => { n.attrs[k] = v; };
    n.removeAttribute = (k) => { delete n.attrs[k]; };
    n.querySelectorAll = (sel) => n.children.filter((c) => sel === '[data-cert-extra]' && c.attrs['data-cert-extra']);
    return n;
}
global.document = { createElement: (t) => node(t) };
global.window = global;
const api = require(path.resolve(process.argv[2]));
const out = {};
function deps(resp, opts) {
    const log = { toasts: [], reloads: 0, later: [], fetched: [] };
    return { log, d: {
        confirm: () => !(opts && opts.decline),
        fetch: async (u, o) => { log.fetched.push(u); if (opts && opts.throws) throw new Error((opts && opts.message) || 'connection reset'); return resp; },
        toast: (m, k) => log.toasts.push([m, k]),
        later: (fn, ms) => { log.later.push(ms); },
        reload: () => { log.reloads++; } } };
}
function resp(status, body) { return { ok: status >= 200 && status < 300, status, json: async () => { if (body === undefined) throw new Error('no json'); return body; } }; }
(async () => {
    let r = deps(resp(400, { error: 'Not restarting: This server\'s TLS library (OpenSSL 3.0.22) cannot use this kind of key (ML-DSA-65)', refused: true }));
    out.refused = { res: await api.apply(r.d), toasts: r.log.toasts, later: r.log.later };
    r = deps(resp(403, { error: 'Superadmin required' }));
    out.forbidden = { res: await api.apply(r.d), toasts: r.log.toasts, later: r.log.later };
    r = deps(resp(403, { error: 'Admin access required' }));
    out.forbiddenGeneric = { toasts: (await api.apply(r.d), r.log.toasts) };
    r = deps(resp(200, { status: 'success' }));
    out.ok = { res: await api.apply(r.d), toasts: r.log.toasts, later: r.log.later };
    r = deps(null, { throws: true });
    out.dropped = { res: await api.apply(r.d), toasts: r.log.toasts, later: r.log.later };
    r = deps(null, { throws: true, message: 'Session expired' });
    out.signedOut = { res: await api.apply(r.d), toasts: r.log.toasts, later: r.log.later };
    r = deps(resp(401, { error: 'Unauthorized' }));
    out.unauthorized = { res: await api.apply(r.d), toasts: r.log.toasts, later: r.log.later };
    r = deps(resp(500));
    out.noJson = { res: await api.apply(r.d), toasts: r.log.toasts };
    r = deps(resp(200, {}), { decline: true });
    out.declined = { res: await api.apply(r.d), fetched: r.log.fetched };
    out.body = [api.selfSignedBody('h.example.org', 365, 'rsa-4096'), api.selfSignedBody('h.example.org', 90, 'ed25519'), api.selfSignedBody('h.example.org', 90, undefined)];
    out.rows = api.infoRows({ key_type: 'ML-DSA-65', post_quantum: true, signature_algorithm: 'ML-DSA-65', loadable: false, loadable_reason: '<img src=x onerror=1>', chain_length: 2, tls_library: 'OpenSSL 3.0.22' });
    out.rowsOk = api.infoRows({ key_type: 'ECDSA P-256', loadable: true, chain_length: 1 });
    const box = node('div');
    api.renderExtra(box, { key_type: 'ECDSA P-256', loadable: false, loadable_reason: '<b>x</b>', chain_length: 3 });
    api.renderExtra(box, { key_type: 'RSA 4096', loadable: true, chain_length: 1 });
    out.rendered = box.children.map((c) => [c.children[0].textContent, c.children[1].textContent]);
    out.renderedHtmlUsed = box.children.some((c) => c.innerHTML !== undefined);
    const b1 = node('button'), b2 = node('button'), note = node('p');
    const root = { querySelectorAll: () => [b1, b2], getElementById: (id) => id === 'cert-role-note' ? note : null };
    api.setWriteAccess(root, false);
    out.off = { disabled: [b1.disabled, b2.disabled], title: b1.attrs.title, note: note.style.display };
    api.setWriteAccess(root, true);
    out.on = { disabled: [b1.disabled, b2.disabled], title: b1.attrs.title, note: note.style.display };
    console.log(JSON.stringify(out));
})();
