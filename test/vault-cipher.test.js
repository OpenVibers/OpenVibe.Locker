'use strict';
// Vault items in Bitwarden's cipher layout (plan §11 step 3a, 12-13): every text field its own EncString, so Bitwarden's
// apps can read them (step 3b). The device writes them with public/js/vault-cipher.js; the server takes one only when
// every text in it is encrypted and its type is the item's kind; a v1 item (one EncString) can be rewritten as v2.
const test = require('node:test');
const assert = require('node:assert/strict');
const V = require('../public/js/vault-core.js');
const C = require('../public/js/vault-cipher.js');
const { boot, SUBJECT } = require('./helpers');

const ENC = /^2\.[A-Za-z0-9+/]{22}==\|[A-Za-z0-9+/=]{24,}\|[A-Za-z0-9+/]{43}=$/;

test('an item with its own key (as Bitwarden\'s apps make them) opens with the vault key (12-13, note #716)', async () => {
    const uk = V.makeUserKey();
    const itemKey = V.makeUserKey();
    // Bitwarden's apps: a 64-byte key per item, wrapped by the vault key, and every field under the item's key.
    const c = { v: 2, type: 1, key: await V.encrypt(itemKey, uk), name: await V.encrypt('Made by the CLI', itemKey), notes: null,
        login: { username: await V.encrypt('proof-user', itemKey), password: await V.encrypt('p@ss', itemKey), totp: null, uris: [{ uri: await V.encrypt('https://example.org', itemKey), match: null }] } };
    const back = await C.fromCipher(V, JSON.stringify(c), uk);
    assert.deepEqual([back.name, back.username, back.password, back.uris], ['Made by the CLI', 'proof-user', 'p@ss', ['https://example.org']]);
    await assert.rejects(() => C.fromCipher(V, c, V.makeUserKey()), /not made with this key/, 'another vault key cannot open it');
    // An edit here writes it back under the vault key, with no item key: both readers open it.
    const again = await C.toCipher(V, 'login', back, uk);
    assert.equal(again.key, undefined);
    assert.equal((await C.fromCipher(V, again, uk)).password, 'p@ss');
});

test('a login and a note round-trip through the cipher layout, every text encrypted', async () => {
    const uk = V.makeUserKey();
    const login = { name: 'Example', uris: ['https://example.com'], username: 'ada', password: 'correct horse', totp: 'JBSWY3DPEHPK3PXP', notes: 'old account' };
    const c = await C.toCipher(V, 'login', login, uk);
    assert.equal(c.v, 2);
    assert.equal(c.type, 1);
    const texts = [c.name, c.notes, c.login.username, c.login.password, c.login.totp, c.login.uris[0].uri];
    assert.ok(texts.every((s) => ENC.test(s)), 'every text is an EncString');
    assert.ok(!JSON.stringify(c).includes('correct horse') && !JSON.stringify(c).includes('example.com'), 'nothing in the clear');
    const back = await C.fromCipher(V, JSON.stringify(c), uk);
    assert.deepEqual([back.name, back.uris, back.username, back.password, back.totp, back.notes], [login.name, login.uris, login.username, login.password, login.totp, login.notes]);
    const note = await C.toCipher(V, 'note', { name: 'Wi-Fi', notes: 'the code is 1234' }, uk);
    assert.deepEqual([note.type, note.secureNote, note.login], [2, { type: 0 }, undefined]);
    assert.equal((await C.fromCipher(V, note, uk)).notes, 'the code is 1234');
    const empty = await C.toCipher(V, 'login', { name: 'Only a name' }, uk);
    assert.deepEqual([empty.notes, empty.login.username, empty.login.password, empty.login.totp, empty.login.uris], [null, null, null, null, []], 'nothing empty is encrypted');
    assert.ok(C.isCipher(JSON.stringify(c)) && !C.isCipher(await V.encrypt('x', uk)));
});

test('the server keeps a cipher only when every text is encrypted and its type is the kind', async () => {
    const ctx = await boot();
    try {
        const call = async (method, url, json) => { const r = await ctx.request(method, url, { user: SUBJECT, json }); const t = await r.text(); return { status: r.status, body: t ? JSON.parse(t) : null }; };
        const mk = await V.makeMasterKey('pw', 'owner@openvibe.network', { iterations: 100000 });
        const uk = V.makeUserKey();
        assert.equal((await call('POST', '/api/v1/vault', { salt: 'owner@openvibe.network', kdf: { iterations: 100000 }, protected_key: await V.protectUserKey(uk, mk), auth_hash: await V.authHash(mk, 'pw') })).status, 201);
        const login = await C.toCipher(V, 'login', { name: 'Example', uris: ['https://example.com'], username: 'ada', password: 'secret' }, uk);
        const made = await call('POST', '/api/v1/vault/items', { type: 'login', data: JSON.stringify(login) });
        assert.equal(made.status, 201, JSON.stringify(made.body));
        const leak = JSON.parse(JSON.stringify(login)); leak.login.password = 'secret';
        const refused = await call('POST', '/api/v1/vault/items', { type: 'login', data: JSON.stringify(leak) });
        assert.deepEqual([refused.status, refused.body.code], [400, 'vault.bad_data'], 'a password in the clear is refused');
        assert.match(refused.body.detail || refused.body.error || '', /password must be encrypted/);
        assert.equal((await call('POST', '/api/v1/vault/items', { type: 'note', data: JSON.stringify(login) })).body.code, 'vault.bad_data', 'its type must be the kind');
        assert.equal((await call('POST', '/api/v1/vault/items', { type: 'login', data: '{"v":2,"type":1,"name":"plain"}' })).body.code, 'vault.bad_data');
        // A v1 item written again as v2 (what the page does at unlock).
        const v1 = (await call('POST', '/api/v1/vault/items', { type: 'login', data: await V.encrypt(JSON.stringify({ v: 1, name: 'Old', password: 'x' }), uk) })).body.item;
        const v2 = await call('PUT', `/api/v1/vault/items/${v1.id}`, { data: JSON.stringify(await C.toCipher(V, 'login', { name: 'Old', password: 'x' }, uk)), revision: v1.revision });
        assert.equal(v2.status, 200, JSON.stringify(v2.body));
        assert.ok(C.isCipher(v2.body.item.data));
        const sync = (await call('GET', '/api/v1/vault/sync')).body;
        const opened = await Promise.all(sync.items.map((it) => (C.isCipher(it.data) ? C.fromCipher(V, it.data, uk) : null)));
        assert.deepEqual(opened.filter(Boolean).map((r) => r.name).sort(), ['Example', 'Old']);
    } finally { await ctx.close(); }
});

test('each website\'s match rule and the re-prompt go into the cipher and come back (a Never rule is a restriction)', async () => {
    const uk = V.makeUserKey();
    const login = { name: 'Ruled', uris: ['https://one.example', 'https://admin.one.example', 'https://one.example/exact'], matches: [null, 5, 3], username: 'ada', password: 'pw', reprompt: 1 };
    const c = await C.toCipher(V, 'login', login, uk);
    assert.deepEqual([c.login.uris.map((u) => u.match), c.reprompt], [[null, 5, 3], 1]);
    const back = await C.fromCipher(V, JSON.stringify(c), uk);
    assert.deepEqual([back.uris, back.matches, back.reprompt], [login.uris, [null, 5, 3], 1]);
    // An item from before (no rules, no re-prompt) reads as the default, and a rule out of Bitwarden's range is not kept.
    const plain = await C.toCipher(V, 'login', { name: 'Old', uris: ['https://old.example'], matches: [9] }, uk);
    assert.deepEqual([plain.login.uris[0].match, plain.reprompt], [null, undefined]);
    assert.deepEqual([(await C.fromCipher(V, plain, uk)).matches, (await C.fromCipher(V, plain, uk)).reprompt], [[null], 0]);
    assert.equal(C.RULES, true);
});

// Old fault found reading #293 (12-31): only a login's or a note's own fields went into the cipher, so an edit here of an
// identity or an SSH key Bitwarden's apps made wrote it back empty. One that does not open is partial, never saved over.
test('an identity and an SSH key keep their own fields through an edit; one that does not open is partial', async () => {
    const uk = V.makeUserKey();
    const identity = { title: 'Dr', firstName: 'Ada', lastName: 'Lovelace', email: 'ada@example.org', passportNumber: 'X123', ssn: null };
    const c = await C.toCipher(V, 'identity', { name: 'Me', identity }, uk);
    assert.deepEqual([c.type, c.login, c.secureNote], [4, undefined, undefined]);
    assert.ok(['title', 'firstName', 'lastName', 'email', 'passportNumber'].every((k) => ENC.test(c.identity[k])) && c.identity.ssn === null, 'every text encrypted, nothing empty');
    assert.ok(!JSON.stringify(c).includes('X123'), 'nothing in the clear');
    const back = await C.fromCipher(V, JSON.stringify(c), uk);
    assert.deepEqual([back.kind, back.identity, back.partial], ['identity', identity, undefined]);
    const again = await C.fromCipher(V, await C.toCipher(V, back.kind, Object.assign({}, back, { name: 'Renamed' }), uk), uk);
    assert.deepEqual([again.name, again.identity], ['Renamed', identity]);
    const sshKey = { privateKey: '-----BEGIN OPENSSH PRIVATE KEY-----', publicKey: 'ssh-ed25519 AAAA', keyFingerprint: 'SHA256:abc' };
    assert.deepEqual((await C.fromCipher(V, await C.toCipher(V, 'ssh_key', { name: 'Server', sshKey }, uk), uk)).sshKey, sshKey);
    // A card whose number was sealed under some other key: the record says partial, so vault-app.js never saves over it.
    const card = await C.toCipher(V, 'card', { name: 'Card', card: { number: '4111' } }, uk);
    card.card.number = await V.encrypt('4111', V.makeUserKey());
    const part = await C.fromCipher(V, card, uk);
    assert.deepEqual([part.name, part.partial, part.card], ['Card', true, undefined]);
});
