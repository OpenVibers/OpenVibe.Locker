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
