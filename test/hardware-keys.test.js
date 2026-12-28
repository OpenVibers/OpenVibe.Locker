'use strict';
// The second hardware key (plan 321, 12-23): a login records whether its two-factor entry is on the first key and how
// far the copy to the second key got, in Bitwarden custom fields encrypted on the device. The list of what is left comes
// out by priority, never with a code, secret or password; an entry is never taken off the first key; and an edit in
// Locker keeps every custom field (it used to drop them all, Bitwarden's own included).
const test = require('node:test');
const assert = require('node:assert/strict');
const V = require('../public/js/vault-core.js');
const C = require('../public/js/vault-cipher.js');
const H = require('../public/js/hardware-keys.js');
const { boot, SUBJECT } = require('./helpers');

const ENC = /^2\.[A-Za-z0-9+/]{22}==\|[A-Za-z0-9+/=]{24,}\|[A-Za-z0-9+/]{43}=$/;

test('an edit keeps every custom field, Bitwarden\'s and the key marks, each encrypted, and the server stores it', async () => {
    const uk = V.makeUserKey();
    // A login a Bitwarden app made, with its own hidden field.
    const fromApp = { name: 'Registrar', uris: ['https://registrar.example'], username: 'ops', password: 'pw-not-shown', totp: 'JBSWY3DPEHPK3PXP',
        fields: [{ name: 'Account PIN', value: 'pin-not-shown', type: 1, linkedId: null }] };
    const opened = await C.fromCipher(V, JSON.stringify(await C.toCipher(V, 'login', fromApp, uk)), uk);
    assert.deepEqual(opened.fields, fromApp.fields, 'the field comes back as the app wrote it');
    // Locker marks it on the first key; the app's field stays.
    const edited = Object.assign({}, opened, { fields: H.write(opened, { first: true, second: 'pending', priority: 'domains' }) });
    const c = await C.toCipher(V, 'login', edited, uk);
    assert.equal(c.fields.length, 4);
    assert.ok(c.fields.every((f) => ENC.test(f.name) && ENC.test(f.value) && Number.isInteger(f.type)), 'every name and value encrypted');
    const raw = JSON.stringify(c);
    for (const clear of ['Hardware key', 'pending', 'domains', 'pin-not-shown', 'Account PIN']) assert.ok(!raw.includes(clear), `${clear} is not in the clear`);
    const back = await C.fromCipher(V, c, uk);
    assert.deepEqual(back.fields[0], fromApp.fields[0], 'the hidden field kept its value and type');
    assert.deepEqual(H.read(back), { first: true, second: 'pending', priority: 'domains' });

    const ctx = await boot();
    try {
        const call = async (method, url, json) => { const r = await ctx.request(method, url, { user: SUBJECT, json }); const t = await r.text(); return { status: r.status, body: t ? JSON.parse(t) : null }; };
        const mk = await V.makeMasterKey('pw', 'owner@openvibe.network', { iterations: 100000 });
        assert.equal((await call('POST', '/api/v1/vault', { salt: 'owner@openvibe.network', kdf: { iterations: 100000 }, protected_key: await V.protectUserKey(uk, mk), auth_hash: await V.authHash(mk, 'pw') })).status, 201);
        const made = await call('POST', '/api/v1/vault/items', { type: 'login', data: JSON.stringify(c) });
        assert.equal(made.status, 201, JSON.stringify(made.body));
        const sync = await call('GET', '/api/v1/vault/sync');
        const stored = sync.body.items.find((it) => it.id === made.body.item.id);
        assert.deepEqual(H.read(await C.fromCipher(V, stored.data, uk)), { first: true, second: 'pending', priority: 'domains' });
    } finally { await ctx.close(); }
});

test('writing the marks replaces only Locker\'s three fields, and an item made before them reads as untracked', () => {
    const other = { name: 'Recovery email', value: 'x', type: 0, linkedId: null };
    let fields = H.write({ fields: [other] }, { first: true, second: 'confirmed', priority: 'identity' });
    fields = H.write({ fields }, { first: true, second: '', priority: 'nonsense' });
    assert.deepEqual(fields, [other, { name: H.FIRST, value: 'on', type: 0 }]);
    assert.deepEqual(H.read({}), { first: false, second: '', priority: '' }, 'no fields at all');
    assert.deepEqual(H.read({ fields: [{ name: H.SECOND, value: 'done' }, { name: H.PRIORITY, value: 'constructor' }] }), { first: false, second: '', priority: '' }, 'unknown words are ignored');
    assert.equal(H.label('constructor'), 'No priority');
});

test('an entry is never taken off the first key, and the second is tracked only beside it', () => {
    assert.match(H.check({ first: true }, { first: false, second: 'confirmed' }), /never takes an entry off/);
    assert.match(H.check({ first: false }, { first: false, second: 'pending' }), /first key too/);
    assert.equal(H.check({ first: false }, { first: true, second: 'pending', priority: 'money' }), null);
    assert.equal(H.check({ first: true, second: 'confirmed' }, { first: true, second: 'pending' }), null, 'a copy can be checked again');
    assert.equal(H.check(null, { first: false, second: '' }), null, 'a login with no marks stays as it is');
});

test('coverage lists what is left by priority, counts what it could not open, and never holds a secret', () => {
    const marks = (first, second, priority) => H.write({}, { first, second, priority });
    const login = (id, data, row = {}) => ({ row: Object.assign({ id, type: 'login', deleted_at: null }, row), data });
    const items = [
        login('a', { name: 'Chat channel', password: 'pw-a', totp: 'SECRETA', fields: marks(true, '', 'channels') }),
        login('b', { name: '', uris: ['https://www.mail.example/login'], password: 'pw-b', fields: marks(true, 'pending', 'identity') }),
        login('c', { name: 'Bank', password: 'pw-c', fields: marks(true, 'confirmed', 'money') }),
        login('d', { name: 'Cloud', password: 'pw-d', fields: marks(true, 'pending', '') }),
        login('e', { name: 'Servers', password: 'pw-e', fields: marks(true, '', 'servers') }),
        login('f', { name: 'Not on a key', password: 'pw-f' }),
        login('g', { name: 'In the trash', fields: marks(true, '', 'identity') }, { deleted_at: '2026-12-01T00:00:00Z' }),
        { row: { id: 'h', type: 'note', deleted_at: null }, data: { name: 'A note', fields: marks(true, '', 'code') } },
        login('i', { name: 'An item this device could not open', broken: true }),
    ];
    const c = H.coverage(items);
    assert.deepEqual([c.onFirst, c.confirmed, c.pending, c.notStarted, c.unreadable], [5, 1, 2, 2, 1]);
    assert.deepEqual(c.left.map((x) => [x.id, x.title, x.priority, x.second]), [
        ['b', 'mail.example', 'identity', 'pending'], ['e', 'Servers', 'servers', ''], ['a', 'Chat channel', 'channels', ''], ['d', 'Cloud', '', 'pending']]);
    const out = JSON.stringify(c);
    assert.ok(!/pw-|SECRET/.test(out), 'no password or two-factor secret in the list');
    assert.deepEqual(H.coverage(undefined), { onFirst: 0, confirmed: 0, pending: 0, notStarted: 0, unreadable: 0, left: [] });
});

test('an edit that leaves the marks alone keeps fields of the same name that Locker does not read, exactly as they were', async () => {
    const uk = V.makeUserKey();
    // Marked by hand in a Bitwarden app: a boolean "Hardware key 1" (true), a free-text priority, and a linked field.
    const fromApp = { name: 'Registrar', username: 'ops', password: 'pw', uris: [], fields: [
        { name: H.FIRST, value: 'true', type: 2, linkedId: null },
        { name: H.PRIORITY, value: 'Banking', type: 0, linkedId: null },
        { name: 'Username link', value: '', type: 3, linkedId: 100 }] };
    const opened = await C.fromCipher(V, JSON.stringify(await C.toCipher(V, 'login', fromApp, uk)), uk);
    const before = H.read(opened);
    assert.deepEqual(before, { first: false, second: '', priority: '' }, 'Locker does not read these values');
    // The editor's marks default to what it read; saving a new password must not erase the app's fields.
    const saved = await C.fromCipher(V, await C.toCipher(V, 'login', Object.assign({}, opened, { password: 'new', fields: H.write(opened, before) }), uk), uk);
    assert.deepEqual(saved.fields, fromApp.fields, 'every field kept, in order, with its type');
    // Changing one mark adds Locker's own field for it; the app's boolean of the same name is not Locker's, and stays.
    const marked = H.write(opened, Object.assign({}, before, { first: true }));
    assert.deepEqual(marked, [...fromApp.fields, { name: H.FIRST, value: 'on', type: 0 }]);
    assert.deepEqual(H.read({ fields: marked }), { first: true, second: '', priority: '' });
});

// Review of 177c60a, point 3: the mark is read from one field, so a change writes that field and no other of its name.
test('a changed mark rewrites only the field it was read from, in place, and keeps another field of the same name', () => {
    const hidden = { name: H.SECOND, value: 'kept in the app, not a mark', type: 1, linkedId: null };
    const record = { fields: [
        { name: H.FIRST, value: 'on', type: 0, linkedId: null },
        hidden,
        { name: H.SECOND, value: 'Pending', type: 1, linkedId: null },
        { name: 'Recovery email', value: 'x', type: 0, linkedId: null }] };
    assert.deepEqual(H.read(record), { first: true, second: 'pending', priority: '' }, 'the field Locker reads, past one it does not');
    const confirmed = H.write(record, { first: true, second: 'confirmed', priority: '' });
    assert.deepEqual(confirmed, [record.fields[0], hidden, { name: H.SECOND, value: 'confirmed', type: 1, linkedId: null }, record.fields[3]],
        'changed in place, its hidden type kept; the other "Hardware key 2" untouched');
    assert.deepEqual(H.read({ fields: confirmed }).second, 'confirmed');
    const cleared = H.write({ fields: confirmed }, { first: true, second: '', priority: '' });
    assert.deepEqual(cleared, [record.fields[0], hidden, record.fields[3]], 'clearing it removes that field only');
    assert.deepEqual(H.read({ fields: cleared }).second, '');
    assert.deepEqual(H.write({ fields: [hidden] }, { first: true, second: 'pending' }), [hidden, { name: H.FIRST, value: 'on', type: 0 }, { name: H.SECOND, value: 'pending', type: 0 }],
        'a mark with no field of its own is added; the unread one is left');
});

// Review of 177c60a, point 4: before custom fields were read, a login with one this device cannot open still showed its
// password. It still does, marked partial (never saved over: test/vault-import.test.js), and is not counted as on a key.
test('a custom field that does not open leaves the login readable, marked partial, without the fields', async () => {
    const uk = V.makeUserKey(), other = V.makeUserKey();
    const login = { name: 'Registrar', uris: ['https://registrar.example'], username: 'ops', password: 'still-readable', totp: '',
        fields: [{ name: H.FIRST, value: 'on', type: 0, linkedId: null }] };
    const c = await C.toCipher(V, 'login', login, uk);
    c.fields.push({ name: await V.encrypt('Account PIN', uk), value: await V.encrypt('1234', other), type: 1, linkedId: null });
    const back = await C.fromCipher(V, JSON.stringify(c), uk);
    assert.deepEqual([back.name, back.username, back.password, back.uris], ['Registrar', 'ops', 'still-readable', ['https://registrar.example']]);
    assert.equal(back.partial, true);
    assert.equal(back.fields, undefined, 'no half list of fields to save back');
    const full = await C.fromCipher(V, JSON.stringify(await C.toCipher(V, 'login', login, uk)), uk);
    assert.equal(full.partial, undefined, 'one that opens in full is not partial');
    const cov = H.coverage([{ row: { id: 'p', type: 'login', deleted_at: null }, data: back }]);
    assert.deepEqual([cov.onFirst, cov.unreadable], [0, 1], 'its marks are unknown, and counted as such');
});

// Review of f852dbf9, point 2: with two "Hardware key 2" fields, "pending" then a hidden "confirmed", clearing the mark
// removed "pending" and promoted "confirmed" (the login left the list of what is left), and clearing it again deleted the
// app's hidden field. A clear that would not read back as chosen is refused before anything is written.
test('a clear that would promote another field of the same name is refused; a change in place is not', () => {
    const record = { fields: [
        { name: H.FIRST, value: 'on', type: 0, linkedId: null },
        { name: H.SECOND, value: 'pending', type: 0, linkedId: null },
        { name: H.SECOND, value: 'confirmed', type: 1, linkedId: null },
        { name: H.PRIORITY, value: 'identity', type: 0, linkedId: null },
        { name: H.PRIORITY, value: 'money', type: 1, linkedId: null }] };
    const before = H.read(record);
    assert.deepEqual(before, { first: true, second: 'pending', priority: 'identity' });
    // Without the record the old two rules alone pass it, which is how the hidden "confirmed" got promoted.
    assert.equal(H.check(before, { first: true, second: '', priority: 'identity' }), null);
    assert.equal(H.read({ fields: H.write(record, { first: true, second: '', priority: 'identity' }) }).second, 'confirmed', 'what writing it would have saved');
    assert.match(H.check(before, { first: true, second: '', priority: 'identity' }, record), /more than one "Hardware key 2" field/);
    assert.match(H.check(before, { first: true, second: 'pending', priority: '' }, record), /more than one "Key priority" field/);
    // Changing a mark rewrites the tracked field in place, so it reads back as chosen and is allowed.
    assert.equal(H.check(before, { first: true, second: 'confirmed', priority: 'money' }, record), null);
    assert.equal(H.check(before, before, record), null, 'leaving the marks alone is allowed');
    // One field of the name, or a second the editor does not read ("true"), clears as before.
    const single = { fields: [record.fields[0], record.fields[1], { name: H.SECOND, value: 'true', type: 2, linkedId: null }] };
    assert.equal(H.check(H.read(single), { first: true, second: '', priority: '' }, single), null);
    assert.equal(H.check(null, { first: true, second: 'pending', priority: 'code' }, {}), null, 'a new login');
});
