'use strict';
// Exact imports into the vault (plan 322): a Bitwarden export comes in with every website, its secure notes and its
// favourites, and the kinds Locker does not hold yet are named, not dropped in silence. Importing the same file again
// (after a lost reply or a failure halfway) adds no copies. The fixtures are synthetic interchange files in Bitwarden's
// own export layouts; nothing here is a real vault.
const test = require('node:test');
const assert = require('node:assert/strict');
const V = require('../public/js/vault-core.js');
const C = require('../public/js/vault-cipher.js');
const P = require('../public/js/passwords.js');
const { boot, SUBJECT } = require('./helpers');

const KDF = { iterations: 100000 };
const OTP = 'otpauth://totp/Example:ada?secret=JBSWY3DPEHPK3PXP&issuer=Example';
const base = { organizationId: null, folderId: null, reprompt: 0, fields: [], collectionIds: null, creationDate: '2025-03-01T10:00:00.000Z', revisionDate: '2025-06-01T10:00:00.000Z' };
const BITWARDEN_JSON = JSON.stringify({ encrypted: false, folders: [], items: [
    { ...base, id: 'a1', type: 1, name: 'Example', notes: 'two sites', favorite: true,
        login: { username: 'ada', password: 'correct horse', totp: OTP, uris: [
            { match: null, uri: 'https://example.com/login' }, { match: null, uri: 'accounts.example.org' },
            { match: null, uri: 'androidapp://com.example.app' }, { match: null, uri: 'https://example.com/other' }] } },
    { ...base, id: 'a2', type: 2, name: 'Wi-Fi at home', notes: 'SSID ov-test\npassword in the drawer', favorite: false, secureNote: { type: 0 } },
    { ...base, id: 'a3', type: 3, name: 'A card', favorite: false, card: { cardholderName: 'Test', number: '4111111111111111', code: '123' } },
    { ...base, id: 'a4', type: 4, name: 'Me', favorite: false, identity: { firstName: 'Test' } },
    { ...base, id: 'a5', type: 3, name: 'Another card', favorite: false, card: { number: '5555555555554444' } },
    { ...base, id: 'a6', type: 1, name: 'Twice', notes: null, favorite: false, login: { username: 'bob', password: 'same', totp: null, uris: [{ match: null, uri: 'https://twice.example' }] } },
    { ...base, id: 'a7', type: 1, name: 'Twice', notes: null, favorite: false, login: { username: 'bob', password: 'same', totp: null, uris: [{ match: null, uri: 'https://twice.example' }] } },
] });
const BITWARDEN_CSV = 'folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\n'
    + ',1,login,Shop,,,0,"https://shop.example/a,https://pay.example/b",sam,pw1,\n'
    + ',,note,Door code,1234 then enter,,0,,,,\n'
    + ',,card,Old card,,,0,,,,\n';

test('a Bitwarden JSON export: every website, secure notes and favourites come in; cards and identities are named', () => {
    const p = P.parseImport(BITWARDEN_JSON, 'bitwarden_export.json', { notes: true });
    assert.equal(p.format, 'bitwarden');
    assert.equal(p.records.length, 4);
    const [login, note] = p.records;
    assert.deepEqual(login.uris, ['https://example.com', 'https://accounts.example.org'], 'every web site, once each; an app link is not a website');
    assert.deepEqual([login.kind, login.site, login.username, login.password, login.totp, login.notes, login.favorite], ['login', 'https://example.com', 'ada', 'correct horse', OTP, 'two sites', true]);
    assert.deepEqual([note.kind, note.name, note.notes, note.uris, note.password], ['note', 'Wi-Fi at home', 'SSID ov-test\npassword in the drawer', [], '']);
    assert.deepEqual([p.skipped, p.left], [3, { card: 2, identity: 1 }]);
    assert.equal(P.importSaid(p, 4, 0), 'Imported 4 from Bitwarden; 3 skipped (2 cards, 1 identity: Locker does not hold those yet).');
    assert.equal(P.importSaid(p, 1, 3), 'Imported 1 from Bitwarden; 3 already in your vault; 3 skipped (2 cards, 1 identity: Locker does not hold those yet).');
});

test('a Bitwarden CSV export: its type, favorite and several websites in login_uri', () => {
    const p = P.parseImport(BITWARDEN_CSV, 'bitwarden_export.csv', { notes: true });
    assert.equal(p.format, 'csv');
    assert.deepEqual(p.records.map((r) => [r.kind, r.name, r.uris, r.favorite]), [['login', 'Shop', ['https://shop.example', 'https://pay.example'], true], ['note', 'Door code', [], false]]);
    assert.equal(p.records[1].notes, '1234 then enter');
    assert.deepEqual([p.skipped, p.left], [1, { card: 1 }]);
    // Other managers' CSVs (no type column) are logins as before, a comma in a URL's query kept in one site.
    const c = P.parseImport('name,url,username,password\nSite,"https://example.com/a?x=1,2",bob,pw\n');
    assert.deepEqual([c.records[0].kind, c.records[0].uris], ['login', ['https://example.com']]);
});

test('imported into a real vault: what comes back opens to the same record, and a second import adds no copies', async (t) => {
    const ctx = await boot();
    t.after(() => ctx.close());
    const call = async (method, url, json) => { const r = await ctx.request(method, url, { json }); const x = await r.text(); return { status: r.status, body: x ? JSON.parse(x) : null }; };
    const mk = await V.makeMasterKey('import test', 'owner@openvibe.network', KDF);
    const uk = V.makeUserKey();
    assert.equal((await call('POST', '/api/v1/vault', { salt: 'owner@openvibe.network', kdf: KDF, protected_key: await V.protectUserKey(uk, mk), auth_hash: await V.authHash(mk, 'import test') })).status, 201);
    const opened = async () => {
        const s = (await call('GET', '/api/v1/vault/sync')).body;
        return Promise.all(s.items.filter((it) => !it.deleted_at).map(async (it) => ({ row: it, data: Object.assign({}, await C.fromCipher(V, it.data, uk), { kind: it.type }) })));
    };
    // The page's steps (vault-app.js): what the vault has now, then only the fresh records, sealed in Bitwarden's layout.
    const importFile = async (text, stopAfter = Infinity) => {
        const parsed = P.parseImport(text, '', { notes: true });
        const { fresh, already } = P.newRecords(parsed.records, (await opened()).map((x) => ({ ...x.data, favorite: !!x.row.favorite })));
        let n = 0;
        for (const r of fresh) {
            if (n >= stopAfter) break;
            const { kind, favorite, record } = P.vaultRecord(r);
            assert.equal((await call('POST', '/api/v1/vault/items', { type: kind, favorite, data: JSON.stringify(await C.toCipher(V, kind, record, uk)) })).status, 201);
            n++;
        }
        return { saved: n, already };
    };

    // A failure after two items, then the same file again: only the rest is saved.
    assert.deepEqual(await importFile(BITWARDEN_JSON, 2), { saved: 2, already: 0 });
    assert.deepEqual(await importFile(BITWARDEN_JSON), { saved: 2, already: 2 });
    let items = await opened();
    assert.equal(items.length, 4, 'four records, no copies; the same login twice in the file stays twice');
    const byName = (name) => items.filter((x) => x.data.name === name);
    const ex = byName('Example')[0];
    assert.deepEqual([ex.row.type, ex.row.favorite, ex.data.uris, ex.data.username, ex.data.password, ex.data.totp, ex.data.notes],
        ['login', true, ['https://example.com', 'https://accounts.example.org'], 'ada', 'correct horse', OTP, 'two sites']);
    const wifi = byName('Wi-Fi at home')[0];
    assert.deepEqual([wifi.row.type, wifi.row.favorite, wifi.data.notes], ['note', false, 'SSID ov-test\npassword in the drawer']);
    assert.equal(byName('Twice').length, 2);

    // A third time: nothing new. An item moved to the trash is not in the vault, so importing brings it back once.
    assert.deepEqual(await importFile(BITWARDEN_JSON), { saved: 0, already: 4 });
    assert.equal((await call('DELETE', `/api/v1/vault/items/${wifi.row.id}`)).status < 300, true);
    assert.deepEqual(await importFile(BITWARDEN_JSON), { saved: 1, already: 3 });
    items = await opened();
    assert.equal(items.length, 4);
});

// A vault-app.js cached from before plan 322 (the static files are cached for an hour, each on its own) saves every
// record parseImport returns as a login. To a caller that does not ask for notes, a secure note stays a skipped row.
test('a caller that does not ask for notes (a vault-app.js from before) gets logins only, as it always did', () => {
    const json = P.parseImport(BITWARDEN_JSON, 'bitwarden_export.json');
    assert.deepEqual(json.records.map((r) => [r.kind, r.name]), [['login', 'Example'], ['login', 'Twice'], ['login', 'Twice']]);
    assert.deepEqual([json.skipped, json.left], [4, { card: 2, identity: 1 }]);
    const csv = P.parseImport(BITWARDEN_CSV, 'bitwarden_export.csv');
    assert.deepEqual(csv.records.map((r) => [r.kind, r.name]), [['login', 'Shop']]);
    assert.equal(csv.skipped, 2);
});

// The real page (vault-core, vault-cipher, hardware-keys, paper-sheet, passwords and vault-app, as /passwords loads them) in a DOM,
// talking to a real local Locker. Nothing below copies the page's steps: it clicks and chooses a file.
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const { parseHTML } = require('linkedom');
const ZERO = new Uint8Array(64);
const turn = () => new Promise((r) => setImmediate(r));
async function until(what, cond) {
    for (let i = 0; i < 200000; i++) { if (cond()) return; await turn(); }
    throw new Error(`never: ${what}`);
}
async function vaultPage(t, { keyPair = true, items = [], before } = {}) {
    const ctx = await boot();
    t.after(() => ctx.close());
    const call = async (method, url, json) => { const r = await ctx.request(method, url, { json }); const x = await r.text(); return { status: r.status, body: x ? JSON.parse(x) : null }; };
    const mk = await V.makeMasterKey('page test', 'owner@openvibe.network', KDF);
    const uk = V.makeUserKey();
    assert.equal((await call('POST', '/api/v1/vault', { salt: 'owner@openvibe.network', kdf: KDF, protected_key: await V.protectUserKey(uk, mk), auth_hash: await V.authHash(mk, 'page test') })).status, 201);
    if (keyPair) { const kp = await V.makeKeyPair(uk); assert.equal((await call('PUT', '/api/v1/vault/keys', { public_key: kp.publicKey, encrypted_private_key: kp.encryptedPrivateKey })).status, 200); }
    for (const it of items) assert.equal((await call('POST', '/api/v1/vault/items', { type: it.type, favorite: !!it.favorite, data: await it.data(uk) })).status, 201);
    const { document, Event } = parseHTML('<!doctype html><html><body><div id="notice"></div><section id="vault"></section></body></html>');
    // linkedom has no input.checked (the editor's "On the first key" box): the browser's, reflecting the attribute.
    const inputProto = Object.getPrototypeOf(document.createElement('input'));
    if (!('checked' in inputProto)) {
        Object.defineProperty(inputProto, 'checked', { configurable: true, get() { return this.hasAttribute('checked'); }, set(on) { if (on) this.setAttribute('checked', ''); else this.removeAttribute('checked'); } });
        t.after(() => { delete inputProto.checked; });
    }
    let pending = 0;
    const g = {
        document, Event, crypto: globalThis.crypto, TextEncoder, TextDecoder, URL, btoa, atob, console,
        // The page's timers (the 15-minute lock, a notice fading) never hold the test process open.
        setTimeout: (f, ms) => { const h = setTimeout(f, ms); h.unref(); return h; }, clearTimeout, setInterval: () => 0, addEventListener() {},
        navigator: {},
        // The browser's new Option(text, value, defaultSelected, selected), which the editor's selects use.
        Option: function (text, value, d, selected) { const o = document.createElement('option'); o.textContent = text; o.setAttribute('value', value); if (selected) o.setAttribute('selected', ''); return o; },
        async fetch(url, opts = {}) {
            pending++;
            try { return await fetch(ctx.base + url, { method: opts.method || 'GET', headers: { ...opts.headers, Authorization: `Bearer ${SUBJECT}` }, body: opts.body }); } finally { pending--; }
        },
    };
    g.window = g;
    vm.createContext(g);
    for (const f of ['vault-core.js', 'vault-cipher.js', 'hardware-keys.js', 'paper-sheet.js', 'passwords.js', 'vault-app.js']) vm.runInContext(fs.readFileSync(path.join(__dirname, '..', 'public', 'js', f), 'utf8'), g, { filename: f });
    // Vault crypto in flight counts as busy too: an RSA key pair takes far longer than a few turns of the loop.
    for (const name of ['encrypt', 'decrypt', 'decryptText', 'makeKeyPair', 'unlock']) {
        const real = g.OVVault[name];
        g.OVVault[name] = async (...args) => { pending++; try { return await real(...args); } finally { pending--; } };
    }
    const mount = document.getElementById('vault'), notice = document.getElementById('notice');
    const button = (text) => [...mount.querySelectorAll('button')].find((b) => b.textContent === text);
    // Every request answered, no vault crypto running and nothing new for a while: the page has done what it was doing.
    const settle = async () => { for (let quiet = 0; quiet < 50;) { await turn(); quiet = pending ? 0 : quiet + 1; } };
    await until('the unlock form', () => mount.querySelector('input[name="vault-password"]'));
    // A script cached from before, swapped in before the vault is opened: everything it reads, it reads its own way.
    if (before) before(g);
    const page = {
        ctx, call, uk, mount, notice, button, settle, Event, V: g.OVVault, C: g.OVVaultCipher,
        async unlock(open = true) {
            mount.querySelector('input[name="vault-password"]').value = 'page test';
            mount.querySelector('form').dispatchEvent(new Event('submit', { cancelable: true }));
            if (open) await until('the open vault', () => button('Import'));
        },
        async choose(text, name) {
            const input = mount.querySelector('input[type="file"]');
            Object.defineProperty(input, 'files', { configurable: true, value: [{ name, text: async () => text }] });
            input.dispatchEvent(new Event('change'));
        },
        async stored() { return (await call('GET', '/api/v1/vault/sync')).body.items; },
    };
    return page;
}
// Does any field of a stored v2 item open with an all-zero key (a key lock() has wiped)?
async function opensWithZero(item) {
    const c = JSON.parse(item.data);
    const fields = [c.name, c.notes, c.login && c.login.username, c.login && c.login.password, c.login && c.login.totp, ...((c.login && c.login.uris) || []).map((u) => u.uri)].filter(Boolean);
    for (const f of fields) { try { await V.decrypt(f, ZERO); return true; } catch { /* not under the zero key */ } }
    return false;
}

test('the page imports a Bitwarden export with its notes and favourites, and the same file again adds nothing', async (t) => {
    const page = await vaultPage(t);
    await page.unlock();
    await page.choose(BITWARDEN_JSON, 'bitwarden_export.json');
    await until('the import to end', () => page.notice.textContent.startsWith('Imported'));
    assert.equal(page.notice.textContent, 'Imported 4 from Bitwarden; 3 skipped (2 cards, 1 identity: Locker does not hold those yet).');
    await page.settle();
    page.notice.textContent = '';
    await until('the import button back', () => page.button('Import') && !page.button('Import').disabled);
    await page.choose(BITWARDEN_JSON, 'bitwarden_export.json');
    await until('the second import to end', () => page.notice.textContent.startsWith('Imported'));
    assert.equal(page.notice.textContent, 'Imported 0 from Bitwarden; 4 already in your vault; 3 skipped (2 cards, 1 identity: Locker does not hold those yet).');
    const items = await page.stored();
    assert.deepEqual(items.map((it) => it.type).sort(), ['login', 'login', 'login', 'note']);
    const opened = await Promise.all(items.map(async (it) => ({ it, d: await C.fromCipher(V, it.data, page.uk) })));
    const wifi = opened.find((x) => x.d.name === 'Wi-Fi at home');
    assert.deepEqual([wifi.it.type, wifi.d.notes], ['note', 'SSID ov-test\npassword in the drawer'], 'a secure note comes in as a note');
    assert.equal(opened.find((x) => x.d.name === 'Example').it.favorite, true);
});

test('Lock pressed while an import seals a login: nothing sealed under the wiped key is saved', async (t) => {
    const page = await vaultPage(t);
    await page.unlock();
    const lockButton = page.button('Lock');
    // Lock is pressed between the encryptions of one item: after its name, before its password.
    const real = page.V.encrypt;
    page.V.encrypt = async (data, key, o) => { const out = await real(data, key, o); if (data === 'First') lockButton.click(); return out; };
    const file = JSON.stringify({ encrypted: false, folders: [], items: [
        { type: 1, name: 'First', login: { username: 'ada', password: 'the first password', uris: [{ uri: 'https://first.example' }] } },
        { type: 1, name: 'Second', login: { username: 'bob', password: 'the second password', uris: [] } },
    ] });
    await page.choose(file, 'bitwarden_export.json');
    await until('the import to stop', () => /locked before/.test(page.notice.textContent));
    await page.settle();
    const items = await page.stored();
    for (const it of items) assert.equal(await opensWithZero(it), false, 'no field of a saved item opens with the all-zero key');
    assert.equal(items.length, 0, 'the login being sealed when Lock was pressed is not saved');
    assert.equal(page.notice.textContent, 'Your vault locked before this was saved.');
});

test('Lock pressed while an old item is moved to Bitwarden\'s layout: the item stays as it was, readable', async (t) => {
    const record = { v: 1, name: 'Old login', uris: ['https://old.example'], username: 'ada', password: 'an old password', totp: '', notes: 'kept' };
    const page = await vaultPage(t, { items: [{ type: 'login', data: (uk) => V.encrypt(JSON.stringify(record), uk) }] });
    // The upgrade starts as soon as the vault opens; Lock is pressed between its encryptions.
    let lockButton = null;
    const real = page.V.encrypt;
    page.V.encrypt = async (data, key, o) => { const out = await real(data, key, o); if (data === 'Old login') { lockButton = page.button('Lock'); lockButton.click(); } return out; };
    await page.unlock();
    await until('Lock pressed', () => lockButton);
    await page.settle();
    const [it] = await page.stored();
    assert.equal(await (C.isCipher(it.data) ? opensWithZero(it) : false), false, 'no field opens with the all-zero key');
    const back = C.isCipher(it.data) ? await C.fromCipher(V, it.data, page.uk) : JSON.parse(await V.decryptText(it.data, page.uk));
    assert.deepEqual([back.name, back.password, back.notes], ['Old login', 'an old password', 'kept'], 'the item still opens with the vault key');
});

test('Lock pressed while the account key pair is made: its private half is not saved under the wiped key', async (t) => {
    const page = await vaultPage(t, { keyPair: false });
    const real = page.V.makeKeyPair;
    let pressed = false;
    page.V.makeKeyPair = async (key) => { const out = real(key); page.button('Lock').click(); pressed = true; return out; };
    await page.unlock(false);
    await until('Lock pressed', () => pressed);
    await page.settle();
    const v = (await page.call('GET', '/api/v1/vault')).body.vault;
    assert.equal(v.has_key_pair, false, 'no key pair is saved from a lock-overtaken make');
});

// Review of #292 (12-27). 1: a website marked Never (and an exact rule, and a re-prompt) is a restriction; the import
// keeps it as Bitwarden wrote it, and the item Bitwarden's apps sync carries it.
const RULES_JSON = JSON.stringify({ encrypted: false, folders: [], items: [
    { ...base, id: 'r1', type: 1, name: 'Ruled', notes: null, favorite: false, reprompt: 1, login: { username: 'ada', password: 'pw', totp: null, uris: [
        { match: null, uri: 'https://example.com/login' }, { match: 5, uri: 'https://admin.example.com/panel' }, { match: 3, uri: 'https://example.com/exact?a=1' }] } },
] });
test('a website marked Never, an exact rule and a re-prompt come in as Bitwarden wrote them', () => {
    const [r] = P.parseImport(RULES_JSON, 'bitwarden_export.json', { notes: true }).records;
    assert.deepEqual([r.uris, r.matches, r.reprompt], [['https://example.com', 'https://admin.example.com/panel', 'https://example.com/exact?a=1'], [null, 5, 3], 1]);
    // A reader of one website only (app.js's old list, a cached vault-app.js) saves site with the default rule: never a Never one.
    const never = P.parseImport(JSON.stringify({ items: [{ type: 1, name: 'N', login: { password: 'pw', uris: [{ uri: 'https://no.example', match: 5 }, { uri: 'https://yes.example/x' }] } }] })).records[0];
    assert.deepEqual([never.site, never.uris], ['https://yes.example', ['https://no.example', 'https://yes.example']]);
    const { record } = P.vaultRecord(r);
    assert.deepEqual([record.uris, record.matches, record.reprompt], [r.uris, [null, 5, 3], 1]);
    // The same login without the rule or the re-prompt is another record, not a copy of this one.
    const plain = { ...r, kind: 'login', matches: [null, null, null] };
    assert.equal(P.newRecords([r], [plain]).fresh.length, 1);
    assert.equal(P.newRecords([r], [{ ...r, reprompt: 0 }]).fresh.length, 1);
    assert.equal(P.newRecords([r], [{ ...r }]).fresh.length, 0);
});

test('the page imports a website marked Never with its rule, so Bitwarden\'s apps never offer the password there', async (t) => {
    const page = await vaultPage(t);
    await page.unlock();
    await page.choose(RULES_JSON, 'bitwarden_export.json');
    await until('the import to end', () => page.notice.textContent.startsWith('Imported'));
    await page.settle();
    const [it] = await page.stored();
    const c = JSON.parse(it.data);
    assert.deepEqual(c.login.uris.map((u) => u.match), [null, 5, 3], 'each website keeps its match rule in the stored cipher');
    assert.equal(c.reprompt, 1, 'the re-prompt is kept');
    const back = await C.fromCipher(V, it.data, page.uk);
    assert.deepEqual([back.uris, back.matches, back.reprompt], [['https://example.com', 'https://admin.example.com/panel', 'https://example.com/exact?a=1'], [null, 5, 3], 1]);
});

// 2: only Bitwarden's own CSV says what kind a row is.
test('another manager\'s CSV with a type column: every row is a login, as before', () => {
    const p = P.parseImport('type,name,url,username,password\ncredential,Mail,https://mail.example,ada,pw\nnote,Shop,https://shop.example,bob,pw2\n', 'export.csv', { notes: true });
    assert.deepEqual(p.records.map((r) => [r.kind, r.name, r.uris]), [['login', 'Mail', ['https://mail.example']], ['login', 'Shop', ['https://shop.example']]]);
    assert.deepEqual([p.skipped, p.left], [0, {}]);
});

// 3: Bitwarden's login_uri joins websites by commas, with or without a scheme.
test('Bitwarden CSV: a second website without a scheme is a website of its own; a comma in a query is not', () => {
    const head = 'folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\n';
    const p = P.parseImport(head + ',,login,Two,,,0,"https://first.example/a,second.example",ada,pw,\n'
        + ',,login,Query,,,0,"https://q.example/a?x=1,2,third.example:8443/p",bob,pw,\n'
        + ',,login,Guarded,,,1,https://g.example,cy,pw,\n', 'bitwarden_export.csv');
    assert.deepEqual(p.records.map((r) => r.uris), [['https://first.example', 'https://second.example'], ['https://q.example', 'https://third.example:8443'], ['https://g.example']]);
    assert.deepEqual(p.records.map((r) => r.reprompt), [0, 0, 1], 'Bitwarden\'s reprompt column is kept');
});

// 4: a star is part of the record.
test('the page: a starred login beside the same one unstarred is saved with its star; the same starred one again is not', async (t) => {
    const login = { v: 1, name: 'Starred', uris: ['https://star.example'], username: 'ada', password: 'pw', totp: '', notes: '' };
    const page = await vaultPage(t, { items: [
        { type: 'login', data: async (uk) => JSON.stringify(await C.toCipher(V, 'login', login, uk)) },
        { type: 'login', favorite: true, data: async (uk) => JSON.stringify(await C.toCipher(V, 'login', { ...login, name: 'Kept' }, uk)) },
    ] });
    await page.unlock();
    const file = JSON.stringify({ encrypted: false, folders: [], items: [
        { type: 1, name: 'Starred', favorite: true, login: { username: 'ada', password: 'pw', uris: [{ uri: 'https://star.example' }] } },
        { type: 1, name: 'Kept', favorite: true, login: { username: 'ada', password: 'pw', uris: [{ uri: 'https://star.example' }] } },
    ] });
    await page.choose(file, 'bitwarden_export.json');
    await until('the import to end', () => page.notice.textContent.startsWith('Imported'));
    assert.equal(page.notice.textContent, 'Imported 1 from Bitwarden; 1 already in your vault.');
    await page.settle();
    const items = await Promise.all((await page.stored()).map(async (it) => [(await C.fromCipher(V, it.data, page.uk)).name, it.favorite]));
    assert.deepEqual(items.sort(), [['Kept', true], ['Starred', false], ['Starred', true]]);
});

// 5 (older than #292): the form shows the first website; an edit keeps the others, their rules and the re-prompt.
test('the page: changing only the password of a login with several websites keeps every website and its rule', async (t) => {
    const login = { v: 1, name: 'Many', uris: ['https://one.example', 'https://two.example', 'https://admin.one.example'], matches: [null, 1, 5],
        username: 'ada', password: 'old password', totp: '', notes: '', reprompt: 1 };
    const page = await vaultPage(t, { items: [{ type: 'login', data: async (uk) => JSON.stringify(await C.toCipher(V, 'login', login, uk)) }] });
    await page.unlock();
    await until('the login', () => page.button('Edit'));
    // linkedom draws no layout: the editor's scroll into view is a no-op here.
    let proto = page.mount; while (proto && !Object.prototype.hasOwnProperty.call(proto, 'click')) proto = Object.getPrototypeOf(proto);
    proto.scrollIntoView = function () {};
    t.after(() => { delete proto.scrollIntoView; });
    page.button('Edit').click();
    await until('the editor', () => page.mount.querySelector('.vault-form input[name="password"]'));
    const form = page.mount.querySelector('.vault-form');
    assert.equal(form.querySelector('input[name="site"]').value, 'https://one.example');
    assert.match(form.textContent, /Its 2 other websites stay as they are\./);
    form.querySelector('input[name="password"]').value = 'new password';
    form.dispatchEvent(new page.Event('submit', { cancelable: true }));
    await until('saved', () => page.notice.textContent === 'Saved.');
    await page.settle();
    const [it] = await page.stored();
    const back = await C.fromCipher(V, it.data, page.uk);
    assert.deepEqual([back.password, back.uris, back.matches, back.reprompt], ['new password', login.uris, [null, 1, 5], 1]);
});

// The twin of 1: a vault-cipher.js cached from before this (an hour at most) writes every rule as the default, so the page
// seals nothing with it until it is reloaded.
test('the page with a vault-cipher.js from before (no RULES): an import saves nothing and asks for a reload', async (t) => {
    const page = await vaultPage(t);
    await page.unlock();
    delete page.C.RULES;
    await page.choose(RULES_JSON, 'bitwarden_export.json');
    await until('the import to stop', () => /Reload the page/.test(page.notice.textContent));
    await page.settle();
    assert.equal((await page.stored()).length, 0, 'nothing written with the default rule in place of Never');
});

// Plan 321 fitted to the rule above: a vault-cipher.js from before custom fields (RULES but no FIELDS) never reads them,
// so a login it opened at unlock looks as if it had none, and an edit would write it back with none (a Bitwarden app's
// own and the hardware key marks). Nothing is saved with it; the page with the current copy keeps them.
const FIELDS_LOGIN = { v: 1, name: 'Registrar', uris: ['https://registrar.example'], matches: [null], username: 'ops', password: 'old password', totp: '', notes: '', reprompt: 0,
    fields: [{ name: 'Account PIN', value: 'pin-not-shown', type: 1, linkedId: null }, { name: 'Hardware key 1', value: 'on', type: 0, linkedId: null }] };
function noScroll(t, page) {
    let proto = page.mount; while (proto && !Object.prototype.hasOwnProperty.call(proto, 'click')) proto = Object.getPrototypeOf(proto);
    proto.scrollIntoView = function () {};
    t.after(() => { delete proto.scrollIntoView; });
}
const rowOf = (page, title) => [...page.mount.querySelectorAll('.vault-row')].find((r) => r.querySelector('h3').textContent === title);
async function editAndSave(page, title, password) {
    const edit = [...rowOf(page, title).querySelectorAll('button')].find((b) => b.textContent === 'Edit');
    edit.click();
    await until('the editor', () => page.mount.querySelector('.vault-form input[name="password"]'));
    const form = page.mount.querySelector('.vault-form');
    form.querySelector('input[name="password"]').value = password;
    form.dispatchEvent(new page.Event('submit', { cancelable: true }));
    return form;
}
test('the page with a vault-cipher.js from before custom fields, from unlock: an edit saves nothing and asks for a reload', async (t) => {
    const page = await vaultPage(t, {
        items: [{ type: 'login', data: async (uk) => JSON.stringify(await C.toCipher(V, 'login', FIELDS_LOGIN, uk)) }],
        before(g) {
            // The copy from before: no FIELDS, and fromCipher/toCipher that know nothing of fields.
            const c = g.OVVaultCipher, from = c.fromCipher, to = c.toCipher;
            delete c.FIELDS;
            c.fromCipher = async (...a) => { const r = await from(...a); delete r.fields; delete r.partial; return r; };
            c.toCipher = async (...a) => { const out = await to(...a); delete out.fields; return out; };
        },
    });
    await page.unlock();
    noScroll(t, page);
    const was = (await page.stored())[0];
    const form = await editAndSave(page, 'Registrar', 'stale password');
    await until('the save to stop', () => /Reload the page/.test(form.textContent));
    await page.settle();
    const now = (await page.stored())[0];
    assert.deepEqual([now.data, now.revision], [was.data, was.revision], 'nothing written');
    const back = await C.fromCipher(V, now.data, page.uk);
    assert.deepEqual([back.password, back.fields], ['old password', FIELDS_LOGIN.fields]);
});
test('the page: an edit keeps a login\'s custom fields', async (t) => {
    const page = await vaultPage(t, { items: [{ type: 'login', data: async (uk) => JSON.stringify(await C.toCipher(V, 'login', FIELDS_LOGIN, uk)) }] });
    await page.unlock();
    noScroll(t, page);
    await editAndSave(page, 'Registrar', 'new password');
    await until('saved', () => page.notice.textContent === 'Saved.');
    await page.settle();
    const back = await C.fromCipher(V, (await page.stored())[0].data, page.uk);
    assert.deepEqual([back.password, back.fields], ['new password', FIELDS_LOGIN.fields]);
});

// Review of 177c60a, point 4: a login whose custom field does not open here still shows its password, and one that does
// not open at all shows a placeholder name; Edit then Save on either would write what this device saw over the item.
test('the page: a login opened only in part, or not at all, is shown and never saved over', async (t) => {
    const other = V.makeUserKey();
    const page = await vaultPage(t, { items: [
        { type: 'login', data: async (uk) => { const c = await C.toCipher(V, 'login', FIELDS_LOGIN, uk); c.fields[0].value = await V.encrypt('pin-not-shown', other); return JSON.stringify(c); } },
        { type: 'login', data: async () => JSON.stringify(await C.toCipher(V, 'login', { name: 'Elsewhere', username: 'x', password: 'not here' }, other)) },
    ] });
    await page.unlock();
    noScroll(t, page);
    const before = await page.stored();
    const registrar = rowOf(page, 'Registrar');
    assert.ok(registrar, 'the partial login is listed by its own name');
    assert.ok([...registrar.querySelectorAll('button')].some((b) => b.textContent === 'Copy password'), 'and its password can be copied');
    assert.ok(rowOf(page, 'An item this device could not open'), 'the other one is the placeholder');
    for (const title of ['Registrar', 'An item this device could not open']) {
        const form = await editAndSave(page, title, 'overwritten');
        await until('the save to stop', () => /will not save over it/.test(form.querySelector('.ovl-msg').textContent));
        await page.settle();
        [...form.querySelectorAll('button')].find((b) => b.textContent === 'Cancel').click();
    }
    const after = await page.stored();
    assert.deepEqual(after.map((it) => [it.id, it.data, it.revision]), before.map((it) => [it.id, it.data, it.revision]), 'neither item written');
});

// Review of f852dbf9, point 2: choosing "Not started" on a login with two "Hardware key 2" fields ("pending", then a
// hidden "confirmed") saved it as confirmed. The editor now says why and writes nothing.
test('the page: clearing a mark that another field of the same name would replace saves nothing', async (t) => {
    const login = Object.assign({}, FIELDS_LOGIN, { fields: [...FIELDS_LOGIN.fields,
        { name: 'Hardware key 2', value: 'pending', type: 0, linkedId: null },
        { name: 'Hardware key 2', value: 'confirmed', type: 1, linkedId: null }] });
    const page = await vaultPage(t, { items: [{ type: 'login', data: async (uk) => JSON.stringify(await C.toCipher(V, 'login', login, uk)) }] });
    await page.unlock();
    noScroll(t, page);
    const was = (await page.stored())[0];
    [...rowOf(page, 'Registrar').querySelectorAll('button')].find((b) => b.textContent === 'Edit').click();
    await until('the editor', () => page.mount.querySelector('.vault-form select[name="key2"]'));
    const form = page.mount.querySelector('.vault-form');
    // The user picks "Not started".
    Object.defineProperty(form.querySelector('select[name="key2"]'), 'value', { configurable: true, value: '' });
    form.dispatchEvent(new page.Event('submit', { cancelable: true }));
    await until('the save to stop', () => /more than one "Hardware key 2" field/.test(form.querySelector('.ovl-msg').textContent));
    await page.settle();
    const now = (await page.stored())[0];
    assert.deepEqual([now.data, now.revision], [was.data, was.revision], 'nothing written');
    const back = await C.fromCipher(V, now.data, page.uk);
    assert.deepEqual(back.fields, login.fields, 'both fields kept, the hidden one included');
});

// Old fault found reading #293 (12-31): toCipher wrote only a login's or a note's own fields, so the web Edit of a card
// Bitwarden's apps made (its own item key, every field under it) saved it back with no card at all. It now keeps them.
const ENC = /^2\.[A-Za-z0-9+/]{22}==\|[A-Za-z0-9+/=]{24,}\|[A-Za-z0-9+/]{43}=$/;
const CARD = { cardholderName: 'Ada Lovelace', brand: 'Visa', number: '4111111111111111', expMonth: '12', expYear: '2030', code: '123' };
async function cardFromApp(uk) {
    const itemKey = V.makeUserKey(), card = {};
    for (const k of Object.keys(CARD)) card[k] = await V.encrypt(CARD[k], itemKey);
    return JSON.stringify({ v: 2, type: 3, key: await V.encrypt(itemKey, uk), name: await V.encrypt('Travel card', itemKey), notes: null, card });
}
async function editCardName(t, page, name) {
    noScroll(t, page);
    [...rowOf(page, 'Travel card').querySelectorAll('button')].find((b) => b.textContent === 'Edit').click();
    await until('the editor', () => page.mount.querySelector('.vault-form input[name="name"]'));
    const form = page.mount.querySelector('.vault-form');
    form.querySelector('input[name="name"]').value = name;
    form.dispatchEvent(new page.Event('submit', { cancelable: true }));
    return form;
}
test('the page: renaming a card Bitwarden\'s apps made keeps its number, expiry and code', async (t) => {
    const page = await vaultPage(t, { items: [{ type: 'card', data: cardFromApp }] });
    await page.unlock();
    await until('the card', () => rowOf(page, 'Travel card'));
    await editCardName(t, page, 'Work card');
    await until('saved', () => page.notice.textContent === 'Saved.');
    await page.settle();
    const [it] = await page.stored();
    const c = JSON.parse(it.data);
    assert.equal(c.type, 3);
    assert.ok(c.card && Object.values(c.card).every((s) => ENC.test(s)), 'every card field is stored encrypted');
    assert.ok(!it.data.includes('4111'), 'nothing in the clear');
    const back = await C.fromCipher(V, it.data, page.uk);
    assert.deepEqual([back.name, back.card], ['Work card', CARD], 'the card is as Bitwarden\'s app made it');
});
test('the page with a vault-cipher.js from before (no PAYLOADS): a card edit saves nothing and asks for a reload', async (t) => {
    const page = await vaultPage(t, { items: [{ type: 'card', data: cardFromApp }], before(g) { delete g.OVVaultCipher.PAYLOADS; } });
    await page.unlock();
    await until('the card', () => rowOf(page, 'Travel card'));
    const was = (await page.stored())[0];
    const form = await editCardName(t, page, 'Work card');
    await until('the save to stop', () => /Reload the page/.test(form.querySelector('.ovl-msg').textContent));
    await page.settle();
    const now = (await page.stored())[0];
    assert.deepEqual([now.data, now.revision], [was.data, was.revision], 'nothing written');
});
