// Runs static/js/transport-admin.js under Node against a tiny fake document.
// usage: node transport_admin_harness.js <transport-admin.js>   (prints one JSON object)
const path = require('path');
function node(tag) {
    const n = { tag, children: [], attrs: {}, style: {}, _text: '', className: '', disabled: false, checked: false, parentNode: null, onclick: null };
    Object.defineProperty(n, 'textContent', {
        get() { return n._text + n.children.map((c) => c.textContent).join(''); },
        set(v) { n._text = String(v); n.children = []; } });
    n.appendChild = (c) => { c.parentNode = n; n.children.push(c); return c; };
    n.removeChild = (c) => { n.children = n.children.filter((x) => x !== c); };
    n.setAttribute = (k, v) => { n.attrs[k] = v; };
    return n;
}
const doc = { createElement: (t) => node(t), createTextNode: (t) => { const n = node('#text'); n._text = String(t); return n; } };
global.window = global;
global.document = doc;
const api = require(path.resolve(process.argv[2]));
const out = {};
function all(n, acc) { acc = acc || []; acc.push(n); n.children.forEach((c) => all(c, acc)); return acc; }
function text(n) { return all(n).map((x) => x._text).join('\n'); }
function resp(status, body) { return { ok: status >= 200 && status < 300, status, json: async () => { if (body === undefined) throw new Error('no json'); return body; } }; }
const FACTS = {
    interpreter: 'Python 3.11.2', openssl: 'OpenSSL 3.0.22', hybrid_key_exchange: 'not available', hybrid_basis: 'version', hybrid_detail: {},
    key_exchange_groups: { mode: 'library default', reason: 'the portal sets no group list: the TLS library\'s own default decides' },
    primary_certificate: { key_type: 'ECDSA P-256', issuer_kind: '<img src=x onerror=1>', not_after: '2027-01-02T00:00:00+00:00', file: 'fullchain.pem' },
    additional_chain: { configured: true, status: 'skipped', reason: '<b>why</b>' },
    certificate_authority: { present: true, fingerprint_sha256: 'AA:BB' },
    outbound_ssh: { offered_first: ['mlkem768x25519-sha256'], far_end_decides: true },
    media: { note: 'MediaMTX uses its own classical certificate and its own TLS library' },
    not_post_quantum: ['Chat messages at rest are encrypted with AES-128 (Fernet)'], notes: ['a note'], restart_pending: true,
    unused_certificates: { count: 3, command: 'venv/bin/python server.py make-cert --prune' },
    mldsa_loadable: false, can_issue: true, root_trust_warning: 'TRUST WARNING TEXT with `data/ca/ca.key` inside'
};
(async () => {
    out.rows = api.rows(FACTS);
    const info = node('div');
    api.render(info, FACTS, doc);
    api.render(info, FACTS, doc);          // rebuilt, not stacked
    out.renderedRows = info.children.filter((c) => c.className === 'stat-row').length;
    out.renderedHtml = all(info).some((n) => n.innerHTML !== undefined);
    out.renderedText = text(info);
    const iss = node('div');
    let ticks = [];
    const parts = api.renderIssue(iss, FACTS, doc, (t) => ticks.push(t));
    out.issueText = text(iss);
    out.link = all(iss).filter((n) => n.tag === 'a').map((n) => n.attrs.href);
    out.warnText = all(iss).filter((n) => n.className === 'hint' && n.textContent.startsWith('TRUST WARNING TEXT')).map((n) => n.textContent);
    out.warnCodes = all(iss).filter((n) => n.tag === 'code').map((n) => n.textContent);
    out.btn = { disabled: parts.button.disabled };
    // order: the consequences and the warning come before the button
    const flat = all(iss);
    out.order = { warn: flat.findIndex((n) => n._text.startsWith('TRUST WARNING TEXT')), link: flat.findIndex((n) => n.tag === 'a'), btn: flat.findIndex((n) => n === parts.button) };
    const f2 = Object.assign({}, FACTS, { can_issue: false });
    const iss2 = node('div');
    const p2 = api.renderIssue(iss2, f2, doc, null);
    out.nonSuper = { disabled: p2.button.disabled, title: p2.button.attrs.title, text: text(iss2).includes(api.SUPERADMIN_ONLY) };
    const f3 = Object.assign({}, FACTS, { certificate_authority: { present: false } });
    const p3 = api.renderIssue(node('div'), f3, doc, null);
    out.noCa = { disabled: p3.button.disabled };
    const f4 = Object.assign({}, FACTS, { mldsa_loadable: true });
    const iss4 = node('div');
    api.renderIssue(iss4, f4, doc, null);
    out.mldsaYes = text(iss4).includes('can also make and serve a post-quantum signature');
    // the action
    function deps(r, opts) {
        const log = { fetched: [], toasts: [] };
        return { log, d: { fetch: async (u, o) => { log.fetched.push([u, o && o.body, o && o.method]); if (opts && opts.throws) throw new Error('x'); return r; },
            toast: (m, k) => log.toasts.push([m, k]), doc } };
    }
    let d = deps(resp(200, {}));
    out.unticked = { res: await api.issue(d.d, 'Replace it'), fetched: d.log.fetched, toasts: d.log.toasts };
    d = deps(resp(200, { cert: '/c/new.pem', key: '/c/new.key', key_type: 'ECDSA P-256', previous: { cert: '/old/c.pem', key: '/old/k.pem' }, additional: null, additional_not_made: 'needs OpenSSL 3.5' }));
    out.ticked = { res: await api.issue(d.d, ' Replace '), fetched: d.log.fetched, toasts: d.log.toasts };
    out.resultLines = api.resultLines(out.ticked.res.data);
    d = deps(resp(403, { error: 'Admin access required' }));
    out.forbidden = { res: await api.issue(d.d, 'replace'), toasts: d.log.toasts };
    d = deps(resp(400, { error: 'This server has refused: reason', refused: true }));
    out.refused = { toasts: (await api.issue(d.d, 'replace'), d.log.toasts) };
    d = deps(null, { throws: true });
    out.dropped = { res: await api.issue(d.d, 'replace'), toasts: d.log.toasts };
    // load(): the whole path
    const infoEl = node('div'), issEl = node('div');
    d = deps(resp(200, FACTS));
    const facts = await api.load(infoEl, issEl, d.d);
    out.loaded = { got: !!facts, fetched: d.log.fetched.map((x) => x[0]), has: text(infoEl).includes('Hybrid post-quantum key exchange (X25519MLKEM768)') };
    const infoEl2 = node('div'), issEl2 = node('div');
    d = deps(resp(403, { error: 'Admin access required' }));
    out.loadForbidden = { facts: await api.load(infoEl2, issEl2, d.d), text: text(infoEl2), issueEmpty: issEl2.children.length };
    // in flight: a second click before the answer sends nothing; an error brings the button back; a success keeps it off
    function find(n, id) { return all(n).find((x) => x.attrs.id === id); }
    async function flight(response) {
        let release; const gate = new Promise((r) => { release = r; });
        const calls = [];
        const ie = node('div'), iss2 = node('div');
        const dd = { doc, toast: () => {}, fetch: async (u, o) => { if (u === '/api/admin/transport') return resp(200, FACTS); calls.push(u); await gate; return response; } };
        await api.load(ie, iss2, dd);
        const btn = find(iss2, 'transport-issue-btn'), box = find(iss2, 'transport-issue-confirm');
        box.value = 'replace';
        const first = btn.onclick();
        const during = { disabled: btn.disabled, boxDisabled: box.disabled };
        const second = btn.onclick();
        release();
        await first; await second;
        return { calls: calls.length, during, after: { disabled: btn.disabled, boxDisabled: box.disabled }, boxType: box.attrs.type, typed: !!find(iss2, 'transport-issue-confirm') };
    }
    out.flightError = await flight(resp(400, { error: 'refused' }));
    out.flightOk = await flight(resp(200, { cert: '/c/n.pem', key: '/c/n.key', key_type: 'ECDSA P-256', previous: {}, additional: null, additional_not_made: 'x' }));
    // the word is required: wrong words send nothing
    {
        const ie = node('div'), iss3 = node('div'); const calls = [];
        await api.load(ie, iss3, { doc, toast: () => {}, fetch: async (u) => { if (u === '/api/admin/transport') return resp(200, FACTS); calls.push(u); return resp(200, {}); } });
        const btn = find(iss3, 'transport-issue-btn'), box = find(iss3, 'transport-issue-confirm');
        box.value = 'yes'; await btn.onclick();
        box.value = ''; await btn.onclick();
        out.wrongWord = { calls: calls.length, buttonBack: btn.disabled === false };
    }
    console.log(JSON.stringify(out));
})();
