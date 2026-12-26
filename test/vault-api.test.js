'use strict';
// The password vault's API (plan §11 step 1b), driven the way the web app will drive it: keys made and items
// encrypted with public/js/vault-core.js on "the device", the server holding only EncStrings and a slow hash.
const test = require('node:test');
const assert = require('node:assert/strict');
const V = require('../public/js/vault-core.js');
const { boot, SUBJECT, OTHER } = require('./helpers');

const KDF = { iterations: 100000 };
async function keysFor(password, salt = 'owner@openvibe.network') {
    const mk = await V.makeMasterKey(password, salt, KDF);
    return { mk, auth: await V.authHash(mk, password) };
}

test('a vault: made once, unlocked on the device, items kept in order, the trash kept 30 days, the password changed, removed', async (t) => {
    const ctx = await boot();
    t.after(() => ctx.close());
    const call = async (method, url, json, user = SUBJECT) => {
        const r = await ctx.request(method, url, { user, json });
        const text = await r.text();
        return { status: r.status, body: text ? JSON.parse(text) : null };
    };

    // None yet.
    assert.deepEqual((await call('GET', '/api/v1/vault')).body, { vault: null });
    assert.equal((await call('GET', '/api/v1/vault/sync')).body.code, 'vault.none');

    // Made: the user key wrapped by the password; the server gets only that and the password's hash.
    const { mk, auth } = await keysFor('first password');
    const uk = V.makeUserKey();
    const made = await call('POST', '/api/v1/vault', { salt: ' Owner@OpenVibe.Network ', kdf: KDF, protected_key: await V.protectUserKey(uk, mk), auth_hash: auth });
    assert.equal(made.status, 201);
    assert.equal(made.body.vault.salt, 'owner@openvibe.network');
    assert.equal(made.body.vault.kdf.iterations, 100000);
    assert.equal((await call('POST', '/api/v1/vault', { salt: 'x', kdf: KDF, protected_key: made.body.vault.protected_key, auth_hash: auth })).body.code, 'vault.exists');
    const row = await ctx.db.one('SELECT * FROM locker_vaults WHERE subject=$1', [SUBJECT]);
    assert.ok(!row.auth_check.includes(auth), 'the hash is hashed again, never kept as sent');

    // Unlocked on the device from what the server gives back.
    const got = (await call('GET', '/api/v1/vault')).body.vault;
    const unlocked = await V.unlock('first password', got.salt, got.kdf, got.protected_key);
    assert.equal(Buffer.from(unlocked).toString('hex'), Buffer.from(uk).toString('hex'));
    await assert.rejects(V.unlock('not it', got.salt, got.kdf, got.protected_key), { code: 'vault.wrong_password' });

    // Only encrypted values are taken.
    assert.equal((await call('POST', '/api/v1/vault/items', { type: 'login', data: '{"password":"hunter2"}' })).body.code, 'vault.bad_data');
    assert.equal((await call('POST', '/api/v1/vault/items', { type: 'spaceship', data: await V.encrypt('x', uk) })).body.code, 'vault.bad_type');
    assert.equal((await call('POST', '/api/v1/vault', { salt: 'a', kdf: { iterations: 5000 }, protected_key: got.protected_key, auth_hash: auth }, OTHER)).body.code, 'vault.bad_kdf');

    // An item and a folder.
    const folder = (await call('POST', '/api/v1/vault/folders', { name: await V.encrypt('Work', uk) })).body.folder;
    const login = { name: 'Example', uris: ['https://example.com'], username: 'alex', password: 'hunter2' };
    const added = await call('POST', '/api/v1/vault/items', { type: 'login', data: await V.encrypt(JSON.stringify(login), uk), folder: folder.id });
    assert.equal(added.status, 201);
    const item = added.body.item;
    assert.equal(item.folder, folder.id);
    let synced = (await call('GET', '/api/v1/vault/sync')).body;
    assert.equal(synced.items.length, 1);
    assert.deepEqual(JSON.parse(await V.decryptText(synced.items[0].data, uk)), login);
    assert.equal(await V.decryptText(synced.folders[0].name, uk), 'Work');
    assert.equal(synced.trash_days, 30);

    // Two devices: the second edit, made from the older copy, is refused with the newer one.
    const edited = await call('PUT', `/api/v1/vault/items/${item.id}`, { data: await V.encrypt(JSON.stringify({ ...login, password: 'new' }), uk), revision: item.revision });
    assert.equal(edited.status, 200);
    assert.ok(edited.body.item.revision > item.revision);
    const stale = await call('PUT', `/api/v1/vault/items/${item.id}`, { data: await V.encrypt('{}', uk), revision: item.revision });
    assert.equal(stale.status, 409);
    assert.equal(stale.body.code, 'vault.item.stale');
    assert.equal(stale.body.item.revision, edited.body.item.revision, 'the newer copy comes with the refusal');

    // Someone else never reaches it.
    const other = await keysFor('theirs', 'friend@openvibe.network');
    await call('POST', '/api/v1/vault', { salt: 'friend@openvibe.network', kdf: KDF, protected_key: await V.protectUserKey(V.makeUserKey(), other.mk), auth_hash: other.auth }, OTHER);
    assert.equal((await call('PUT', `/api/v1/vault/items/${item.id}`, { data: await V.encrypt('{}', uk), revision: edited.body.item.revision }, OTHER)).body.code, 'vault.item.none');
    assert.equal((await call('GET', '/api/v1/vault/sync', undefined, OTHER)).body.items.length, 0);
    assert.equal((await call('POST', '/api/v1/vault/items', { type: 'login', data: await V.encrypt('{}', uk), folder: folder.id }, OTHER)).body.code, 'vault.bad_folder');

    // A folder removed: its items stay, outside it.
    assert.equal((await call('DELETE', `/api/v1/vault/folders/${folder.id}`)).status, 200);
    synced = (await call('GET', '/api/v1/vault/sync')).body;
    assert.equal(synced.items[0].folder, null);
    assert.equal(synced.folders.length, 0);

    // The trash: out and back, then kept 30 days and erased after.
    assert.equal((await call('DELETE', `/api/v1/vault/items/${item.id}?forever=1`)).body.code, 'vault.item.not_in_trash');
    assert.ok((await call('DELETE', `/api/v1/vault/items/${item.id}`)).body.item.deleted_at);
    assert.equal((await call('POST', `/api/v1/vault/items/${item.id}/restore`)).body.item.deleted_at, null);
    await call('DELETE', `/api/v1/vault/items/${item.id}`);
    ctx.advance(29 * 864e5);
    assert.equal(await ctx.vault.purgeTrash(), 0, 'kept for 30 days');
    ctx.advance(2 * 864e5);
    assert.equal(await ctx.vault.purgeTrash(), 1, 'erased after');
    synced = (await call('GET', '/api/v1/vault/sync')).body;
    assert.equal(synced.items.length, 0);

    // The password changed: the same vault key, wrapped anew; the old password no longer opens it.
    const kept = (await call('POST', '/api/v1/vault/items', { type: 'note', data: await V.encrypt('still here', uk) })).body.item;
    const next = await keysFor('second password', 'alex@openvibe.network');
    const change = { salt: 'alex@openvibe.network', kdf: { iterations: 120000 }, protected_key: await V.protectUserKey(uk, await V.makeMasterKey('second password', 'alex@openvibe.network', { iterations: 120000 })), new_auth_hash: (await V.authHash(await V.makeMasterKey('second password', 'alex@openvibe.network', { iterations: 120000 }), 'second password')) };
    assert.equal((await call('PUT', '/api/v1/vault/password', { ...change, auth_hash: next.auth })).body.code, 'vault.wrong_password');
    const changed = await call('PUT', '/api/v1/vault/password', { ...change, auth_hash: auth });
    assert.equal(changed.status, 200);
    const now = changed.body.vault;
    const again = await V.unlock('second password', now.salt, now.kdf, now.protected_key);
    assert.equal(await V.decryptText((await call('GET', '/api/v1/vault/sync')).body.items.find((i) => i.id === kept.id).data, again), 'still here');
    await assert.rejects(V.unlock('first password', now.salt, now.kdf, now.protected_key), { code: 'vault.wrong_password' });

    // Removed: only with the password; everything in it goes.
    assert.equal((await call('DELETE', '/api/v1/vault', { auth_hash: auth })).body.code, 'vault.wrong_password');
    assert.equal((await call('DELETE', '/api/v1/vault', { auth_hash: change.new_auth_hash })).status, 204);
    assert.deepEqual((await call('GET', '/api/v1/vault')).body, { vault: null });
    assert.equal((await ctx.db.one('SELECT count(*)::int AS n FROM locker_vault_items WHERE owner=$1', [SUBJECT])).n, 0);
});

test('the account export carries the vault, still encrypted; deleting the account erases it', async (t) => {
    const ctx = await boot();
    t.after(() => ctx.close());
    const { mk, auth } = await keysFor('pw');
    const uk = V.makeUserKey();
    await ctx.request('POST', '/api/v1/vault', { json: { salt: 'owner@openvibe.network', kdf: KDF, protected_key: await V.protectUserKey(uk, mk), auth_hash: auth } });
    await ctx.request('POST', '/api/v1/vault/items', { json: { type: 'login', data: await V.encrypt('{"password":"hunter2"}', uk) } });
    const part = await ctx.accountData.exportPart(SUBJECT);
    const file = (n) => part.files.find((x) => x.name === n);
    assert.equal(file('vault-items.json').content.length, 1);
    assert.equal(file('vault.json').content.length, 1);
    assert.ok(!JSON.stringify(part).includes('hunter2'), 'only ciphertext leaves');
    assert.ok(!JSON.stringify(part).includes('auth_check') && !JSON.stringify(part).includes('scrypt$'), 'the password check stays home');
    await ctx.accountData.erase([SUBJECT]);
    assert.equal(await ctx.db.value('SELECT count(*)::int FROM locker_vaults WHERE subject=$1', [SUBJECT]), 0);
    assert.equal(await ctx.db.value('SELECT count(*)::int FROM locker_vault_items WHERE owner=$1', [SUBJECT]), 0);
});

test('/passwords is the vault app (vault-core + vault-cipher + vault-health + paper-sheet + vault-app), not the old envelope form', async (t) => {
    const ctx = await boot();
    t.after(() => ctx.close());
    const html = await (await ctx.request('GET', '/passwords')).text();
    assert.match(html, /<section id="vault" class="vault"/);
    // The whole deferred order, so a script added to the page has to be placed here on purpose: the cipher layout and the
    // health check (plan 320), the hardware key marks (plan 321), the account list and the paper sheet (plan 394) before the
    // app that reads window.OVVaultCipher, window.OVVaultHealth, window.OVHardwareKeys, window.OVRegister and
    // window.OVPaperSheet once, and the app last.
    const deferred = [...html.matchAll(/<script\b[^>]*\bdefer\b[^>]*>/g)].map((m) => (m[0].match(/src="([^"?]+)/) || [])[1]);
    assert.deepEqual(deferred.filter((src) => src.startsWith('/js/')), ['/js/vault-core.js', '/js/vault-cipher.js', '/js/vault-health.js', '/js/hardware-keys.js', '/js/account-register.js', '/js/paper-sheet.js', '/js/vault-app.js'], 'the page scripts, complete and in order');
    assert.equal(deferred.at(-1), '/js/vault-app.js', 'the app runs after every other deferred script');
    assert.ok(!html.includes('id="login-form"') && !html.includes('id="items"'), 'the old form and list are gone');
    const app = require('node:fs').readFileSync(require('node:path').join(__dirname, '..', 'public/js/app.js'), 'utf8');
    assert.match(app, /page\.mode === 'passwords' && \$\('#vault'\)\) return;/, 'app.js leaves the page to the vault app');
});

test('signed out: no vault', async (t) => {
    const ctx = await boot();
    t.after(() => ctx.close());
    const r = await ctx.request('GET', '/api/v1/vault', { user: null });
    assert.equal(r.status, 401);
});
