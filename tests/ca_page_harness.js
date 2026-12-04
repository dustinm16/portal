// Runs static/js/ca-page.js under Node against a tiny fake document.
// usage: node ca_page_harness.js <ca-page.js>   (prints one JSON object)
const path = require('path');
function node(tag) {
    const n = { tag, children: [], attrs: {}, _text: '', className: '', parentNode: null };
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
global.document = undefined;
const api = require(path.resolve(process.argv[2]));
function all(n, acc) { acc = acc || []; acc.push(n); n.children.forEach((c) => all(c, acc)); return acc; }
function resp(status, body) { return { ok: status >= 200 && status < 300, status, json: async () => body }; }
const INFO = { present: true, fingerprint_sha256: 'AA:BB:CC', key_type: 'ECDSA P-256', not_before: '2026-12-01T00:00:00+00:00',
    not_after: '2036-12-01T00:00:00+00:00', name: 'Open Relay Portal CA 1234', warning: 'WARN with `data/ca/ca.key` inside <img src=x onerror=1>' };
(async () => {
    const out = {};
    const box = node('main');
    box.appendChild(node('p'));
    const fetched = [];
    const info = await api.load(box, { doc, fetch: async (u, o) => { fetched.push([u, o && o.credentials]); return resp(200, INFO); } });
    out.fetched = fetched;
    out.got = !!info;
    out.text = box.textContent;
    out.htmlUsed = all(box).some((n) => n.innerHTML !== undefined);
    out.links = all(box).filter((n) => n.tag === 'a').map((n) => [n.attrs.href, n.attrs.download || null]);
    out.codes = all(box).filter((n) => n.tag === 'code').map((n) => n.textContent);
    out.fingerprintNode = all(box).filter((n) => n.className === 'fingerprint').map((n) => n.textContent);
    out.order = ['Its fingerprint', 'Read this before you install it', 'How to install it', 'How to remove it again']
        .map((h) => all(box).findIndex((n) => n.tag === 'h2' && n._text === h));
    const none = node('main');
    await api.load(none, { doc, fetch: async () => resp(404, { present: false }) });
    out.none = none.textContent;
    const out401 = node('main');
    await api.load(out401, { doc, fetch: async () => resp(401, {}) });
    out.signedOut = out401.textContent;
    const err = node('main');
    await api.load(err, { doc, fetch: async () => resp(500, {}) });
    out.error = err.textContent;
    const down = node('main');
    await api.load(down, { doc, fetch: async () => { throw new Error('x'); } });
    out.down = down.textContent;
    console.log(JSON.stringify(out));
})();
