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
        const { fresh, already } = P.newRecords(parsed.records, (await opened()).map((x) => x.data));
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

// The real page (vault-core, vault-cipher, paper-sheet, passwords and vault-app, as /passwords loads them) in a DOM,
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
async function vaultPage(t, { keyPair = true, items = [] } = {}) {
    const ctx = await boot();
    t.after(() => ctx.close());
    const call = async (method, url, json) => { const r = await ctx.request(method, url, { json }); const x = await r.text(); return { status: r.status, body: x ? JSON.parse(x) : null }; };
    const mk = await V.makeMasterKey('page test', 'owner@openvibe.network', KDF);
    const uk = V.makeUserKey();
    assert.equal((await call('POST', '/api/v1/vault', { salt: 'owner@openvibe.network', kdf: KDF, protected_key: await V.protectUserKey(uk, mk), auth_hash: await V.authHash(mk, 'page test') })).status, 201);
    if (keyPair) { const kp = await V.makeKeyPair(uk); assert.equal((await call('PUT', '/api/v1/vault/keys', { public_key: kp.publicKey, encrypted_private_key: kp.encryptedPrivateKey })).status, 200); }
    for (const it of items) assert.equal((await call('POST', '/api/v1/vault/items', { type: it.type, data: await it.data(uk) })).status, 201);
    const { document, Event } = parseHTML('<!doctype html><html><body><div id="notice"></div><section id="vault"></section></body></html>');
    let pending = 0;
    const g = {
        document, Event, crypto: globalThis.crypto, TextEncoder, TextDecoder, URL, btoa, atob, console,
        // The page's timers (the 15-minute lock, a notice fading) never hold the test process open.
        setTimeout: (f, ms) => { const h = setTimeout(f, ms); h.unref(); return h; }, clearTimeout, setInterval: () => 0, addEventListener() {},
        navigator: {},
        async fetch(url, opts = {}) {
            pending++;
            try { return await fetch(ctx.base + url, { method: opts.method || 'GET', headers: { ...opts.headers, Authorization: `Bearer ${SUBJECT}` }, body: opts.body }); } finally { pending--; }
        },
    };
    g.window = g;
    vm.createContext(g);
    for (const f of ['vault-core.js', 'vault-cipher.js', 'paper-sheet.js', 'passwords.js', 'vault-app.js']) vm.runInContext(fs.readFileSync(path.join(__dirname, '..', 'public', 'js', f), 'utf8'), g, { filename: f });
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
    const page = {
        ctx, call, uk, mount, notice, button, settle, V: g.OVVault,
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
