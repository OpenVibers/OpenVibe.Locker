'use strict';
// Bitwarden's own apps on a Locker vault (plan §11 step 3b, 12-13): a whole session as Bitwarden's clients make it
// (prelogin, the password grant with the hash, sync, ciphers, folders, the key pair, refresh), encrypted with
// public/js/vault-core.js on "the device". Off until the person turns it on with the vault password; a password change
// or the switch going off ends the sessions; sign-ins are limited per email.
const test = require('node:test');
const assert = require('node:assert/strict');
const V = require('../public/js/vault-core.js');
const C = require('../public/js/vault-cipher.js');
const { boot, SUBJECT } = require('./helpers');

const EMAIL = 'owner@openvibe.network';
const KDF = { iterations: 100000 };

test('Bitwarden apps: off by default, then a whole session', async () => {
    const ctx = await boot();
    try {
        const mine = async (method, url, json) => { const r = await ctx.request(method, url, { json }); const t = await r.text(); return { status: r.status, body: t ? JSON.parse(t) : null }; };
        const bw = async (method, url, { json, form, token, headers = {} } = {}) => {
            const h = { ...headers };
            if (token) h.Authorization = `Bearer ${token}`;
            let body;
            if (form) { h['Content-Type'] = 'application/x-www-form-urlencoded'; body = new URLSearchParams(form).toString(); }
            else if (json !== undefined) { h['Content-Type'] = 'application/json; charset=utf-8'; body = JSON.stringify(json); }
            const r = await ctx.request(method, url, { user: null, body, headers: h });
            const t = await r.text();
            let b = null; try { b = t ? JSON.parse(t) : null; } catch { b = t; }
            return { status: r.status, body: b };
        };
        const mk = await V.makeMasterKey('correct horse', EMAIL, KDF);
        const auth = await V.authHash(mk, 'correct horse');
        const uk = V.makeUserKey();
        const made = await mine('POST', '/api/v1/vault', { salt: EMAIL, kdf: KDF, protected_key: await V.protectUserKey(uk, mk), auth_hash: auth });
        assert.equal(made.status, 201);
        assert.equal(made.body.vault.bitwarden_apps, false, 'off by default');
        const signIn = (password = auth, username = EMAIL) => bw('POST', '/identity/connect/token', { form: { grant_type: 'password', username, password,
            scope: 'api offline_access', client_id: 'cli', deviceType: '8', deviceIdentifier: '6f1c2a49-9a1d-4a7e-9a55-6d8a3c2b1f00', deviceName: 'linux' } });

        // Off: prelogin answers the default, the right password is refused like a wrong one.
        assert.equal((await bw('POST', '/identity/accounts/prelogin', { json: { email: EMAIL } })).body.kdfIterations, 600000);
        const off = await signIn();
        assert.deepEqual([off.status, off.body.error], [400, 'invalid_grant']);

        // On, with the vault password only, once the web vault has made the account key pair (2026 apps need it).
        assert.equal((await mine('PUT', '/api/v1/vault/bitwarden', { on: true, auth_hash: auth })).body.code, 'vault.no_key_pair');
        const kp = await V.makeKeyPair(uk);
        const withKeys = await mine('PUT', '/api/v1/vault/keys', { public_key: kp.publicKey, encrypted_private_key: kp.encryptedPrivateKey });
        assert.equal(withKeys.body.vault.has_key_pair, true);
        assert.equal((await mine('PUT', '/api/v1/vault/bitwarden', { on: true, auth_hash: await V.authHash(mk, 'wrong') })).status, 403);
        const on = await mine('PUT', '/api/v1/vault/bitwarden', { on: true, auth_hash: auth });
        assert.equal(on.body.vault.bitwarden_apps, true);
        assert.deepEqual((await bw('POST', '/identity/accounts/prelogin', { json: { email: EMAIL } })).body, { kdf: 0, kdfIterations: 100000, kdfMemory: null, kdfParallelism: null,
            kdfSettings: { kdfType: 0, iterations: 100000, memory: null, parallelism: null }, salt: EMAIL });

        // The password grant: the hash Locker already checks; the vault key wrapped as Locker keeps it.
        assert.equal((await signIn(await V.authHash(mk, 'nope'))).body.error, 'invalid_grant');
        const tok = await signIn();
        assert.equal(tok.status, 200, JSON.stringify(tok.body));
        assert.equal(tok.body.Key, made.body.vault.protected_key);
        assert.equal(tok.body.KdfIterations, 100000);
        assert.equal(tok.body.UserDecryptionOptions.HasMasterPassword, true);
        assert.deepEqual(tok.body.AccountKeys.publicKeyEncryptionKeyPair, { wrappedPrivateKey: kp.encryptedPrivateKey, publicKey: kp.publicKey, signedPublicKey: null });
        const claims = JSON.parse(Buffer.from(tok.body.access_token.split('.')[1], 'base64url').toString());
        assert.equal(claims.email, EMAIL);
        assert.match(claims.sub, /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/);
        assert.ok(claims.exp > claims.nbf);
        const stored = await ctx.db.one('SELECT access_hash, refresh_hash FROM locker_bw_sessions');
        assert.ok(!JSON.stringify(stored).includes(tok.body.access_token) && !JSON.stringify(stored).includes(tok.body.refresh_token), 'only hashes kept');
        let T = tok.body.access_token;

        // Unlock as a Bitwarden app does: the key from the token answer.
        const key = await V.unlock('correct horse', EMAIL, { type: 'pbkdf2-sha256', iterations: tok.body.KdfIterations }, tok.body.Key);

        // A v1 item (the web vault's older layout) is not shown; a cipher made by the app is, and the web vault reads it.
        await mine('POST', '/api/v1/vault/items', { type: 'note', data: await V.encrypt(JSON.stringify({ v: 1, name: 'Old' }), uk) });
        assert.equal((await bw('GET', '/api/sync', { token: 'nope' })).status, 401);
        let sync = await bw('GET', '/api/sync?excludeDomains=true', { token: T });
        assert.equal(sync.status, 200, JSON.stringify(sync.body));
        assert.deepEqual([sync.body.object, sync.body.profile.email, sync.body.profile.key, sync.body.ciphers.length], ['sync', EMAIL, made.body.vault.protected_key, 0]);
        const e = (s) => V.encrypt(s, key);
        const created = await bw('POST', '/api/ciphers', { token: T, json: { type: 1, folderId: null, favorite: false, reprompt: 0,
            name: await e('Example'), notes: null, login: { username: await e('ada'), password: await e('secret'), totp: null, uris: [{ uri: await e('https://example.com'), match: null }] },
            fields: [{ name: await e('PIN'), value: await e('1234'), type: 1, linkedId: null }] } });
        assert.equal(created.status, 200, JSON.stringify(created.body));
        assert.equal(created.body.object, 'cipherDetails');
        assert.equal(await V.decryptText(created.body.login.password, key), 'secret');
        const id = created.body.id;
        const plain = await bw('POST', '/api/ciphers', { token: T, json: { type: 1, name: 'Example in the clear', login: {} } });
        assert.equal(plain.status, 400, 'a name in the clear is refused');
        const leak = await bw('POST', '/api/ciphers', { token: T, json: { type: 1, name: await e('x'), login: { password: 'hunter2' } } });
        assert.equal(leak.status, 400, 'a password in the clear is refused');
        const web = (await mine('GET', '/api/v1/vault/sync')).body.items.find((it) => it.id === id);
        assert.equal((await C.fromCipher(V, web.data, uk)).password, 'secret', 'the web vault reads what the app wrote');

        // Edit, stale edit, favourite, trash, restore, erase.
        const edited = await bw('PUT', `/api/ciphers/${id}`, { token: T, json: { ...created.body, login: { ...created.body.login, password: await e('new secret') }, lastKnownRevisionDate: created.body.revisionDate } });
        assert.equal(edited.status, 200, JSON.stringify(edited.body));
        assert.equal(await V.decryptText(edited.body.login.password, key), 'new secret');
        ctx.advance(5000);
        await bw('PUT', `/api/ciphers/${id}/partial`, { token: T, json: { favorite: true } });
        const stale = await bw('PUT', `/api/ciphers/${id}`, { token: T, json: { ...created.body, lastKnownRevisionDate: created.body.revisionDate } });
        assert.equal(stale.status, 400, 'an out-of-date copy is refused');
        assert.equal((await bw('PUT', `/api/ciphers/${id}/delete`, { token: T })).status, 200);
        sync = await bw('GET', '/api/sync', { token: T });
        assert.ok(sync.body.ciphers.find((c) => c.id === id).deletedDate, 'in the trash');
        assert.equal((await bw('PUT', `/api/ciphers/${id}/restore`, { token: T })).body.deletedDate, null);
        assert.equal((await bw('DELETE', `/api/ciphers/${id}`, { token: T })).status, 200);
        assert.equal((await bw('GET', `/api/ciphers/${id}`, { token: T })).status, 404);

        // Folders.
        const folder = await bw('POST', '/api/folders', { token: T, json: { name: await e('Work') } });
        assert.equal(folder.body.object, 'folder');
        assert.equal((await bw('PUT', `/api/folders/${folder.body.id}`, { token: T, json: { name: await e('Jobs') } })).status, 200);
        assert.equal((await bw('GET', '/api/folders', { token: T })).body.data.length, 1);
        assert.equal((await bw('DELETE', `/api/folders/${folder.body.id}`, { token: T })).status, 200);

        // The key pair is kept once: an app cannot replace the one the web vault made.
        const pub = Buffer.alloc(294, 7).toString('base64');
        const keys = await bw('POST', '/api/accounts/keys', { token: T, json: { publicKey: pub, encryptedPrivateKey: await e('another') } });
        assert.equal(keys.status, 200, JSON.stringify(keys.body));
        assert.equal(keys.body.privateKey, kp.encryptedPrivateKey, 'never replaced');
        assert.equal(typeof (await bw('GET', '/api/accounts/revision-date', { token: T })).body, 'number');

        // Refresh rotates; the old refresh token is spent.
        const fresh = await bw('POST', '/identity/connect/token', { form: { grant_type: 'refresh_token', refresh_token: tok.body.refresh_token, client_id: 'cli' } });
        assert.equal(fresh.status, 200);
        assert.equal(fresh.body.PrivateKey, keys.body.privateKey);
        assert.equal((await bw('POST', '/identity/connect/token', { form: { grant_type: 'refresh_token', refresh_token: tok.body.refresh_token } })).status, 400);
        T = fresh.body.access_token;
        assert.equal((await bw('GET', '/api/accounts/profile', { token: T })).status, 200);

        // A password change ends the session; so does the switch going off.
        const mk2 = await V.makeMasterKey('battery staple', EMAIL, KDF);
        const changed = await mine('PUT', '/api/v1/vault/password', { salt: EMAIL, kdf: KDF, protected_key: await V.protectUserKey(uk, mk2), auth_hash: auth, new_auth_hash: await V.authHash(mk2, 'battery staple') });
        assert.equal(changed.status, 200, JSON.stringify(changed.body));
        assert.equal((await bw('GET', '/api/sync', { token: T })).status, 401, 'the old session ended');
        const auth2 = await V.authHash(mk2, 'battery staple');
        assert.equal((await signIn(auth2)).status, 200);
        await mine('PUT', '/api/v1/vault/bitwarden', { on: false, auth_hash: auth2 });
        assert.equal((await signIn(auth2)).status, 400, 'off again');
        assert.equal(Number((await ctx.db.one('SELECT count(*)::int AS n FROM locker_bw_sessions')).n), 0);

        // Sign-ins are limited per email.
        await mine('PUT', '/api/v1/vault/bitwarden', { on: true, auth_hash: auth2 });
        let limited = null;
        for (let i = 0; i < 12 && !limited; i++) { const r = await signIn(await V.authHash(mk, 'guess')); if (r.status === 429) limited = r; }
        assert.ok(limited, 'too many tries for one email are refused');
        // The CORS preflight answers without a cookie.
        const pre = await fetch(`${ctx.base}/api/sync`, { method: 'OPTIONS', headers: { Origin: 'chrome-extension://abc', 'Access-Control-Request-Method': 'GET' } });
        assert.equal(pre.status, 204);
        assert.equal(pre.headers.get('access-control-allow-origin'), '*');
        void SUBJECT;
    } finally { await ctx.close(); }
});
