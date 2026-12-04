// Runs static/js/updates-admin.js and static/js/update-notice.js under Node against a small fake document.
// Used by tests/test_update_client.py. usage: node updates_admin_harness.js <updates-admin.js> <update-notice.js>
// prints one line per check: RESULT {"name":..., "ok":..., "detail":...}
'use strict';
const U = require(process.argv[2]);
const N = require(process.argv[3]);
const results = [];
function check(name, ok, detail) { results.push({ name, ok: !!ok, detail: detail === undefined ? '' : String(detail) }); }

class Node_ {
  constructor(tag) { this.tagName = tag; this.children = []; this.attrs = {}; this.listeners = {}; this.className = ''; this.style = {}; this.parentNode = null; this.id = ''; }
  get firstChild() { return this.children[0] || null; }
  appendChild(c) { if (c.parentNode) c.parentNode.removeChild(c); c.parentNode = this; this.children.push(c); return c; }
  insertBefore(c, ref) { c.parentNode = this; const i = ref ? this.children.indexOf(ref) : -1; if (i < 0) this.children.push(c); else this.children.splice(i, 0, c); return c; }
  removeChild(c) { const i = this.children.indexOf(c); if (i >= 0) this.children.splice(i, 1); c.parentNode = null; return c; }
  setAttribute(k, v) { this.attrs[k] = String(v); }
  getAttribute(k) { return k in this.attrs ? this.attrs[k] : null; }
  addEventListener(t, f) { (this.listeners[t] = this.listeners[t] || []).push(f); }
  click() { (this.listeners.click || []).forEach(f => f({})); }
  set textContent(v) { this.children = [{ tagName: '#text', text: String(v), parentNode: this }]; }
  get textContent() { return this.children.map(c => c.tagName === '#text' ? c.text : c.textContent).join(''); }
  set innerHTML(v) { throw new Error('innerHTML must never be assigned'); }
  set outerHTML(v) { throw new Error('outerHTML must never be assigned'); }
  insertAdjacentHTML() { throw new Error('insertAdjacentHTML must never be used'); }
}
function makeDoc() {
  const created = [];
  const doc = {
    created, head: new Node_('head'), body: new Node_('body'), hidden: false, listeners: {}, readyState: 'complete',
    createElement(t) { const n = new Node_(t.toUpperCase()); created.push(n); return n; },
    createTextNode(t) { return { tagName: '#text', text: String(t) }; },
    getElementById(id) { return find(doc.body, n => n.id === id) || find(doc.head, n => n.id === id); },
    addEventListener(t, f) { (doc.listeners[t] = doc.listeners[t] || []).push(f); },
  };
  return doc;
}
function find(n, pred) { if (!n || !n.children) return null; for (const c of n.children) { if (pred(c)) return c; const r = find(c, pred); if (r) return r; } return null; }
function all(n, pred, out) { out = out || []; (n.children || []).forEach(c => { if (pred(c)) out.push(c); all(c, pred, out); }); return out; }
function tags(doc) { return doc.created.map(n => n.tagName); }
function store(init) { const m = new Map(Object.entries(init || {})); return { getItem: k => m.has(k) ? m.get(k) : null, setItem: (k, v) => m.set(k, String(v)), _m: m }; }

const HOSTILE = '<script>alert(1)</script> <img src=x onerror=alert(1)> [x](javascript:alert(1)) <a href="javascript:alert(1)">y</a>';
const portal = {
  update_available: true, latest: 'v1.27.0', security: true, git: true,
  releases: [
    { tag: 'v1.27.0', name: 'Name <b>bold</b>', published_at: '2026-11-28T10:00:00Z', url: 'https://github.com/dustinm16/portal/releases/tag/v1.27.0', body: HOSTILE, breaking: HOSTILE, security: true },
    { tag: 'v1.26.3', name: 'v1.26.3', published_at: '2026-11-27', url: 'javascript:alert(1)', body: 'plain\n(cut)', breaking: '', security: false },
    { tag: 'v1.26.0', name: 'x', published_at: '', url: 'https://evil.example/x', body: '', breaking: 'Use y.', security: false },
  ],
};

// ---- notes --------------------------------------------------------------------------------------------------------
let doc = makeDoc(); let box = doc.createElement('div'); box.id = 'n'; doc.body.appendChild(box);
U.renderNotes(doc, box, portal);
const t = tags(doc);
check('hostile release text makes no script, image, bold or link element', !t.includes('SCRIPT') && !t.includes('IMG') && !t.includes('B'), t.join());
check('the hostile text is shown as written', box.textContent.includes(HOSTILE) && box.textContent.includes('Name <b>bold</b>'));
const links = all(box, n => n.tagName === 'A');
check('the only link is the release address on github.com (javascript: and foreign addresses are not links)',
      links.length === 1 && links[0].attrs.href === 'https://github.com/dustinm16/portal/releases/tag/v1.27.0' && links[0].attrs.rel === 'noopener noreferrer', JSON.stringify(links.map(a => a.attrs)));
check('no element carries an event handler attribute', !doc.created.some(n => Object.keys(n.attrs).some(k => k.toLowerCase().startsWith('on'))));
check('each release is a collapsible details element, newest first', all(box, n => n.tagName === 'DETAILS').length === 3
      && all(box, n => n.tagName === 'STRONG').map(n => n.textContent).filter(x => /^v1\./.test(x)).join() === 'v1.27.0,v1.26.3,v1.26.0');
const bk = find(box, n => n.className === 'update-breaking');
check('the breaking box lists the versions that have a section, labelled, and says security', bk
      && bk.textContent.includes('Breaking changes') && bk.textContent.includes('includes security fixes')
      && bk.textContent.includes('v1.27.0') && bk.textContent.includes('v1.26.0') && bk.textContent.includes('Use y.') && !bk.textContent.includes('v1.26.3'), bk && bk.textContent);
check('the cut marker in a body stays visible', box.textContent.includes('(cut)'));
doc = makeDoc(); box = doc.createElement('div');
U.renderNotes(doc, box, Object.assign({}, portal, { security: false, releases: [Object.assign({}, portal.releases[1])] }));
check('without a section the box says none were announced, and no security line',
      box.textContent.includes('None announced') && !box.textContent.includes('includes security fixes'), box.textContent);
box = doc.createElement('div');
U.renderNotes(doc, box, { update_available: false, releases: [] });
check('no update: the notes box is hidden', box.style.display === 'none');

// ---- no git -------------------------------------------------------------------------------------------------------
box = doc.createElement('div');
U.renderNoGit(doc, box, { git: false });
check('no .git: the page says updates cannot be applied here and gives the manual steps',
      box.textContent.includes('cannot be applied') && box.textContent.includes('git clone') && box.textContent.includes('download the release'), box.textContent);
box = doc.createElement('div');
U.renderNoGit(doc, box, { git: true });
check('with .git: the box stays hidden', box.style.display === 'none');

// ---- the choice ---------------------------------------------------------------------------------------------------
box = doc.createElement('div'); let picked = null;
U.renderMode(doc, box, { check_mode: 'daily', can_change: true }, m => { picked = m; });
const radios = all(box, n => n.tagName === 'INPUT');
check('three choices, the saved one checked', radios.length === 3 && radios.map(r => r.attrs.value).join() === 'on_view,daily,off'
      && radios.filter(r => r.checked).length === 1 && radios.find(r => r.checked).attrs.value === 'daily');
const hints = U.MODES.reduce((m, x) => { m[x.id] = x.hint; return m; }, {});
check('on_view hint says exactly when GitHub is asked: the tab (kept an hour), Check for Updates, daily while a system webhook listens',
      /Updates tab is opened/.test(hints.on_view) && /an hour/.test(hints.on_view) && /Check for Updates/.test(hints.on_view)
      && /once a day while a system webhook listens for update\.available/.test(hints.on_view) && !/only while an administrator looks/.test(hints.on_view), hints.on_view);
check('off hint names applying an update and git fetch to the configured remote as ways GitHub is contacted',
      /applying an update/.test(hints.off) && /git fetch/.test(hints.off) && /configured remote/.test(hints.off), hints.off);
radios[2].listeners.change[0]();
check('picking one reports it', picked === 'off');
check('the sentence names api.github.com, the address and the time, the fixed User-Agent, and what is not sent',
      box.textContent.includes('api.github.com') && box.textContent.includes('address') && box.textContent.includes('open-relay-portal-update-check')
      && box.textContent.includes('nothing about this installation, its members or its version is sent') && box.textContent.includes('asked only when a newer release exists')
      && box.textContent.includes('pypi.org') && box.textContent.includes('one request per package name') && box.textContent.includes('the distribution name and version, the kernel release, the CPU type, and the Python, OpenSSL, glibc, pip and setuptools versions')
      && box.textContent.includes('(not their versions)') && !box.textContent.includes('is not changed by this setting'));
box = doc.createElement('div'); picked = null;
U.renderMode(doc, box, { check_mode: 'on_view', can_change: false }, m => { picked = m; });
const r2 = all(box, n => n.tagName === 'INPUT');
r2[1].listeners.change[0]();
check('an administrator who is not a superadmin sees the choice disabled and cannot change it', r2.every(r => r.attrs.disabled) && picked === null && box.textContent.includes('Only a superadmin'));

// ---- the notice ---------------------------------------------------------------------------------------------------
const DAY = 24 * 3600 * 1000, NOW = 1e12;
const plain = { available: true, version: '1.27.0', security: false };
const sec = { available: true, version: '1.27.0', security: true };
check('shown when there is an update and nothing dismissed', N.shouldShow(plain, {}, NOW));
check('not shown when nothing is available', !N.shouldShow({ available: false }, {}, NOW) && !N.shouldShow(null, {}, NOW));
check('dismissed per version: a plain release stays dismissed', !N.shouldShow(plain, { '1.27.0': { at: NOW - 30 * DAY } }, NOW));
check('dismissed per version: another version shows again', N.shouldShow({ available: true, version: '1.27.1' }, { '1.27.0': { at: NOW } }, NOW));
check('a security release stays hidden for 6 days', !N.shouldShow(sec, { '1.27.0': { at: NOW - 6 * DAY } }, NOW));
check('a security release reappears after 7 days', N.shouldShow(sec, { '1.27.0': { at: NOW - 7 * DAY } }, NOW));
check('the text says includes security fixes only then', N.message(sec) === 'Portal 1.27.0 is available (includes security fixes)' && N.message(plain) === 'Portal 1.27.0 is available');
doc = makeDoc();
const row = N.draw(doc, sec, () => {});
check('the line is the first thing in the page, links to the Updates tab, text only',
      doc.body.children[0] === row && find(row, n => n.tagName === 'A').attrs.href === '/admin#updates' && row.textContent.startsWith('Portal 1.27.0'));
const tdoc = makeDoc();
const trow = N.draw(tdoc, Object.assign({ checked_at: '2026-12-03T23:40:12.123+00:00' }, sec), () => {});
check('the notice says when the saved answer was made (title of the link)', find(trow, n => n.tagName === 'A').attrs.title === 'Checked 2026-12-03 23:40 UTC', JSON.stringify(find(trow, n => n.tagName === 'A').attrs));
const trow2 = N.draw(makeDoc(), Object.assign({ checked_at: 'x'.repeat(500) }, sec), () => {});
check('a checked-at that is not a short text gives no title', find(trow2, n => n.tagName === 'A').attrs.title === undefined);
const m = {}; N.dismiss(m, sec, NOW);
check('dismiss records the version and the time', m['1.27.0'].at === NOW && m['1.27.0'].security === true);

// hostile version strings: never shown by the logic, and only text if drawn at all
['<img src=x onerror=alert(1)>', '__proto__', '9'.repeat(5000), '1.27.0<script>alert(1)</script>', '1.27.0-rc1', '', null, 5].forEach(function (v) {
  check('a hostile version (' + String(v).slice(0, 30) + ') is no notice', !N.shouldShow({ available: true, version: v, security: true }, {}, NOW));
});
['<img src=x onerror=alert(1)>', '__proto__', '9'.repeat(5000), 'a</div><script>alert(1)</script>'].forEach(function (v) {
  const d2 = makeDoc();
  const row2 = N.draw(d2, { available: true, version: v, security: true }, () => {});
  const made = d2.created.map(n => n.tagName).filter(t => t !== 'DIV' && t !== 'STYLE');
  check('drawn directly with a hostile version (' + v.slice(0, 20) + '): only A and BUTTON are made and the text is the input',
        made.sort().join() === 'A,BUTTON' && row2.textContent === 'Portal ' + v + ' is available (includes security fixes)Dismiss', made.join());
});

// start(): members never ask the notice route; admins do; the storage is per browser
async function run(role, noticeBody, initial, path) {
  const d = makeDoc(); const calls = [];
  const st = store(initial);
  const win = {
    document: d, localStorage: st, location: { pathname: path || '/' }, setInterval: () => 1, clearInterval: () => {},
    fetch: (url) => { calls.push(url); return Promise.resolve({ status: 200, ok: true, json: () => Promise.resolve(url === '/api/me' ? { role } : noticeBody) }); },
  };
  const h = N.start(win);
  if (h) await h.load();
  await new Promise(r => setTimeout(r, 5));
  return { d, calls, st };
}
(async () => {
  let r = await run('user', sec);
  check('a member: /api/me is asked, the notice route is not, nothing is drawn', r.calls.join() === '/api/me' && !r.d.getElementById('portal-update-notice'), r.calls.join());
  r = await run('admin', sec);
  check('an administrator: the line is drawn', r.calls.join() === '/api/me,/api/admin/updates/notice' && !!r.d.getElementById('portal-update-notice'));
  r.d.getElementById('portal-update-notice').children[1].click();
  check('Dismiss removes the line and remembers it in this browser', !r.d.getElementById('portal-update-notice') && JSON.parse(r.st.getItem(N.STORE_KEY))['1.27.0']);
  r = await run('superadmin', sec, { [N.STORE_KEY]: JSON.stringify({ '1.27.0': { at: Date.now() - 8 * DAY } }) });
  check('a security release dismissed 8 days ago is drawn again', !!r.d.getElementById('portal-update-notice'));
  r = await run('superadmin', plain, { [N.STORE_KEY]: JSON.stringify({ '1.27.0': { at: Date.now() - 80 * DAY } }) });
  check('a plain release dismissed long ago stays hidden', !r.d.getElementById('portal-update-notice'));
  r = await run('admin', { available: true, version: '<img src=x onerror=alert(1)>', security: true });
  check('an administrator whose server answers a hostile version sees no line', !r.d.getElementById('portal-update-notice'));
  r = await run('admin', sec, {}, '/terminal/abc');
  const ov = r.d.getElementById('portal-update-notice');
  check('on a full-height page (terminal) the line is drawn as an overlay', !!ov && / update-notice-overlay/.test(ov.className));
  r = await run('admin', sec, {}, '/');
  check('on an ordinary page it is not an overlay', !/overlay/.test(r.d.getElementById('portal-update-notice').className));
  results.forEach(x => console.log('RESULT ' + JSON.stringify(x)));
})();
