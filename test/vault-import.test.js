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
const { boot } = require('./helpers');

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
    const p = P.parseImport(BITWARDEN_JSON, 'bitwarden_export.json');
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
    const p = P.parseImport(BITWARDEN_CSV, 'bitwarden_export.csv');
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
        const parsed = P.parseImport(text);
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
