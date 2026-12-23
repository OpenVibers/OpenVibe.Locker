'use strict';
// The printable account register on /passwords (plan 394): every login's site, username and whether it has two-factor,
// never a secret, with its own Print button (a private paper sheet is the separate, approved print of secrets).
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const R = require('../public/js/account-register.js');
const read = (f) => fs.readFileSync(path.join(__dirname, '..', f), 'utf8');

// Just enough of a document for render(): elements, text nodes, attributes, textContent.
function fakeDoc() {
    const text = (t) => ({ text: true, textContent: t });
    const createElement = (tag) => ({
        tagName: tag.toUpperCase(), className: '', attrs: {}, kids: [],
        append(...xs) { this.kids.push(...xs); },
        setAttribute(k, v) { this.attrs[k] = String(v); },
        getAttribute(k) { return k in this.attrs ? this.attrs[k] : null; },
        get textContent() { return this.kids.map((k) => k.textContent).join(''); },
        set textContent(t) { this.kids = [text(String(t))]; },
    });
    return { createElement, createTextNode: text };
}
const all = (n, cls) => (n.text ? [] : [...(n.className.split(' ').includes(cls) ? [n] : []), ...n.kids.flatMap((k) => all(k, cls))]);

const SECRETS = ['hunter2-password', 'JBSWY3DPEHPK3PXP', 'backup-code-1234', 'urlpass', 'reset-token-abc', 'frag-key'];
const items = [
    { row: { type: 'login' }, data: { name: 'Purelymail', uris: ['https://www.purelymail.com/login?token=reset-token-abc#k=frag-key'], username: 'me@example.com', password: 'hunter2-password', totp: 'otpauth://totp/x?secret=JBSWY3DPEHPK3PXP', notes: 'backup-code-1234' } },
    { row: { type: 'login' }, data: { name: '', uris: ['https://alice:urlpass@bank.example/'], username: 'alice', password: 'hunter2-password', totp: '' } },
    { row: { type: 'login' }, data: { name: 'Another', uris: [], username: '', password: 'hunter2-password', totp: '   ' } },
    { row: { type: 'note' }, data: { name: 'Wi-Fi', notes: 'backup-code-1234' } },
    { row: { type: 'login', deleted_at: '2026-12-01T00:00:00Z' }, data: { name: 'Trashed', username: 'gone' } },
    { row: { type: 'login' }, data: { name: 'An item this device could not open', broken: true } },
];

test('the register lists each open login by name, site, username and two-factor, and holds no secret', () => {
    const rows = R.rowsOf(items);
    assert.deepEqual(rows.map((r) => ({ ...r })), [
        { name: 'Another', site: '', username: '', twoFactor: false },
        { name: '', site: 'bank.example', username: 'alice', twoFactor: false },
        { name: 'Purelymail', site: 'purelymail.com', username: 'me@example.com', twoFactor: true },
    ], 'notes, the trash and items that could not open are left out; only the host of an address is kept');
    for (const r of rows) assert.deepEqual(Object.keys(r), ['name', 'site', 'username', 'twoFactor'], 'no other field reaches the list');
    const json = JSON.stringify(rows);
    for (const s of SECRETS) assert.ok(!json.includes(s), `the register never carries ${s}`);
    assert.ok(Object.isFrozen(rows) && rows.every(Object.isFrozen));
    assert.deepEqual(R.rowsOf(null), []);
});

test('the printed register shows the sites, usernames and two-factor, never a secret, and stays text', () => {
    const doc = fakeDoc();
    const hostile = { row: { type: 'login' }, data: { name: '<img src=x onerror=alert(1)>', username: '<b>me</b>', password: 'hunter2-password' } };
    const art = R.render(doc, R.rowsOf(items.concat(hostile)), { date: '22/12/2026' });
    const text = art.textContent;
    for (const s of SECRETS) assert.ok(!text.includes(s), `the printed list never shows ${s}`);
    assert.match(text, /OpenVibe\.Locker · account list/);
    assert.match(text, /4 logins · 22\/12\/2026/);
    const rows = all(art, 'paper-register-row').map((r) => r.textContent);
    assert.deepEqual(rows, [
        '<img src=x onerror=alert(1)><b>me</b>Two-factor: no',
        'AnotherNo usernameTwo-factor: no',
        'bank.examplealiceTwo-factor: no',
        'Purelymailpurelymail.com · me@example.comTwo-factor: yes',
    ]);
    const tags = (n) => (n.text ? [] : [n.tagName, ...n.kids.flatMap(tags)]);
    assert.ok(!tags(art).includes('IMG') && !tags(art).includes('B'), 'hostile names stay text');
    assert.equal(art.getAttribute('translate'), 'no');
    assert.match(R.render(doc, []).textContent, /0 logins.*No logins yet\./);
    assert.ok(!/innerHTML|insertAdjacentHTML/.test(read('public/js/account-register.js')), 'an item is never parsed as HTML');
});

test('/passwords has the register with its own Print button, apart from the approved private sheet', () => {
    const app = read('public/js/vault-app.js');
    const draw = app.slice(app.indexOf('function drawRegister()'), app.indexOf('// ── logins saved before the vault'));
    assert.match(draw, /'Print list'/);
    assert.match(draw, /printCopy\(R\.render\(document, R\.rowsOf\(st\.items\)/, 'it prints the register, rebuilt from the vault at that moment');
    assert.ok(!/password|totp|notes|sheetGate|S\./.test(draw.replace(/No passwords, codes or notes/, '')), 'the register panel touches no secret and not the private sheet');
    assert.match(app, /drawOld\(\);\n\s+drawRegister\(\);/);
    assert.match(app, /function printSheet\(sheet\) \{ printCopy\(S\.render\(document, sheet\)\); \}/, 'the private sheet still prints only what the gate hands it');
    assert.match(app, /function lock\(why\) \{[^}]*\n\s+st\.registerOpen = false;\n/, 'locking closes the list');
    assert.match(read('server/pages.js'), /<script defer src="\/js\/account-register\.js"><\/script><script defer src="\/js\/paper-sheet\.js"><\/script><script defer src="\/js\/vault-app\.js">/);
    const css = read('public/css/locker.css');
    assert.match(css, /\.paper-register-row\{display:grid;grid-template-columns:minmax\(0,1fr\) auto;/, 'a row reflows instead of scrolling sideways');
    assert.match(css, /\.vault-register \.actions button\{min-height:44px\}/);
});

// The real /passwords app (account-register.js, paper-sheet.js, vault-app.js) in a DOM, with a stub vault: the server's
// answers are canned and "decrypting" an item is reading its JSON, or failing for one this device cannot open.
async function openVault(items) {
    const vm = require('node:vm');
    const { parseHTML } = require('linkedom');
    const { window, document } = parseHTML('<html><body><p id="notice"></p><section id="vault"></section></body></html>');
    const prints = [], timers = [];
    const ctx = {
        document, Event: window.Event, console, JSON, URL, Promise, Uint8Array, TextDecoder, Date,
        // No real timer: the 15-minute lock and the notice fade are kept, never waited for.
        setTimeout: (f) => timers.push(f), clearTimeout() {}, setInterval: () => 0, clearInterval() {},
        navigator: {}, crypto: { subtle: {}, getRandomValues: (a) => a },
        addEventListener() {}, removeEventListener() {},
        print: () => prints.push([...document.querySelectorAll('.paper-print')].map((n) => n.textContent).join('|')),
    };
    ctx.window = ctx.globalThis = ctx;
    const sync = { items: items.map((it, i) => ({ id: `i${i}`, type: it.type, data: JSON.stringify(it.data), deleted_at: it.deleted_at || null, revision: 1 })), folders: [] };
    const answers = {
        '/auth/me': { user: { username: 'me' } }, '/api/v1/me': { subject: 's' }, '/api/v1/vault/sync': sync,
        '/api/v1/vault': { vault: { salt: 's', kdf: {}, protected_key: 'p', has_key_pair: true } },
    };
    ctx.fetch = async (url) => { const b = answers[url] || { items: [] }; return { ok: true, status: 200, json: async () => b, text: async () => JSON.stringify(b) }; };
    ctx.OVVault = {
        unlock: async () => new Uint8Array(32).fill(7),
        decryptText: async (d, key) => { if (!key || JSON.parse(d).cannotOpen) throw new Error('cannot open'); return d; },
    };
    vm.createContext(ctx);
    for (const f of ['account-register.js', 'paper-sheet.js', 'vault-app.js']) vm.runInContext(read(`public/js/${f}`), ctx, { filename: f });
    const settle = async () => { for (let i = 0; i < 50; i++) await new Promise((r) => setImmediate(r)); };
    await settle();
    document.querySelector('input[name=vault-password]').value = 'the vault password';
    document.querySelector('#vault form').dispatchEvent(new window.Event('submit', { cancelable: true }));
    await settle();
    return { document, prints };
}

test('a login this device could not open is said to be missing from the list, on screen and on paper', async () => {
    const { document, prints } = await openVault([
        { type: 'login', data: { v: 1, name: 'Bank', uris: ['https://bank.example/'], username: 'alice', password: 'hunter2-password', totp: '' } },
        { type: 'login', data: { cannotOpen: true } },
        { type: 'login', data: { cannotOpen: true } },
        { type: 'note', data: { cannotOpen: true } },
        { type: 'login', data: { cannotOpen: true }, deleted_at: '2026-12-01T00:00:00Z' },
    ]);
    const panel = document.querySelector('.vault-register');
    assert.ok(panel, 'the panel is there');
    const lead = panel.querySelector('p').textContent;
    assert.ok(!/^All /.test(lead), 'it does not claim to be every login');
    assert.match(lead, /^1 of your 3 logins:/);
    assert.match(lead, /2 logins this device could not open are not on this list\./);
    const [print, show] = panel.querySelectorAll('button');
    show.click();
    assert.match(document.getElementById('vault-register-view').textContent, /1 login.*2 logins this device could not open are not on this list\./);
    print.click();
    assert.equal(prints.length, 1);
    assert.match(prints[0], /Bankbank\.example · alice/);
    assert.match(prints[0], /2 logins this device could not open are not on this list\./, 'the paper says so too');
    assert.ok(!prints[0].includes('hunter2-password'));
});

test('a vault whose only login could not be opened still shows the list and says why it is empty', async () => {
    const { document } = await openVault([{ type: 'login', data: { cannotOpen: true } }]);
    const panel = document.querySelector('.vault-register');
    assert.ok(panel, 'the panel is there');
    assert.match(panel.textContent, /0 of your 1 logins:.*1 login this device could not open is not on this list\./);
    panel.querySelectorAll('button')[1].click();
    const view = document.getElementById('vault-register-view').textContent;
    assert.match(view, /0 logins1 login this device could not open is not on this list\./);
    assert.ok(!view.includes('No logins yet.'), 'it does not say there are none');
});

test('unopened counts only logins outside the trash that could not be opened, and a full vault reads as all of them', async () => {
    assert.equal(R.unopened(items), 1, 'the broken login; not the note, the trash or the logins that opened');
    assert.equal(R.unopened(null), 0);
    const { document } = await openVault([{ type: 'login', data: { v: 1, name: 'Bank', uris: [], username: 'alice', password: 'x' } }]);
    assert.match(document.querySelector('.vault-register p').textContent, /^All 1 login:/);
    assert.ok(!/could not open/.test(document.querySelector('.vault-register').textContent));
});
