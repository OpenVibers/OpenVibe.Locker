'use strict';
// The proof (plan §11 step 3c, 12-13): the real Bitwarden CLI on a Locker vault. A local Locker, a vault made as the
// web vault makes it, "Bitwarden apps" turned on with the vault password; then the CLI exactly as a person runs it:
// bw config server, bw login (the email and the master password), bw sync, bw create item, bw list items, bw get
// item; and the item the CLI wrote reads back through Locker's own API as a v2 cipher with every field encrypted.
// Skipped (exit 0) where the CLI is not installed (BW_BIN, else `bw` on the PATH); CI has none, the workstation does.
//   node test/bitwarden-cli.test.js
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { execFile, execFileSync } = require('child_process');
const https = require('https');
const V = require('../public/js/vault-core.js');
const C = require('../public/js/vault-cipher.js');
const { boot } = require('./helpers');

const which = (name) => (process.env.PATH || '').split(path.delimiter).map((d) => path.join(d, name)).find((f) => { try { fs.accessSync(f, fs.constants.X_OK); return true; } catch { return false; } });
const BW = process.env.BW_BIN || which('bw');
if (!BW || process.env.OV_SKIP_BW === '1') { console.log('bitwarden-cli: skipped (no Bitwarden CLI; set BW_BIN)'); process.exit(0); }

const EMAIL = 'cli-proof@openvibe.network';
const PASSWORD = 'correct horse battery staple';
const KDF = { iterations: 600000 };   // the web vault's own setting; under 600,000 the CLI tries to raise it (POST /api/accounts/kdf)

test('the Bitwarden CLI logs in, syncs, creates and reads an item on a Locker vault', { timeout: 180000 }, async () => {
    const ctx = await boot();
    const appdata = fs.mkdtempSync(path.join(os.tmpdir(), 'bw-proof-'));
    // The CLI refuses a server that is not HTTPS: the same app behind a throwaway certificate for 127.0.0.1, trusted
    // by the CLI's process alone (NODE_EXTRA_CA_CERTS), never by the system.
    const keyFile = path.join(appdata, 'key.pem'), certFile = path.join(appdata, 'cert.pem');
    execFileSync('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', keyFile, '-out', certFile, '-days', '1',
        '-subj', '/CN=127.0.0.1', '-addext', 'subjectAltName=IP:127.0.0.1,DNS:localhost'], { stdio: 'ignore' });
    const tls = https.createServer({ key: fs.readFileSync(keyFile), cert: fs.readFileSync(certFile) }, ctx.app);
    await new Promise((ok) => tls.listen(0, '127.0.0.1', ok));
    const secure = `https://127.0.0.1:${tls.address().port}`;
    const env = { ...process.env, BITWARDENCLI_APPDATA_DIR: appdata, BW_NOINTERACTION: 'true', NODE_EXTRA_CA_CERTS: certFile };
    delete env.BW_SESSION;
    const bw = (args, extra = {}) => new Promise((resolve) => {
        execFile(BW, args, { env: { ...env, ...extra }, timeout: 60000, maxBuffer: 8 << 20 }, (err, stdout, stderr) => resolve({ code: err ? (err.code || 1) : 0, out: String(stdout).trim(), err: String(stderr).trim() }));
    });
    try {
        const mine = async (method, url, json) => { const r = await ctx.request(method, url, { json }); const t = await r.text(); return { status: r.status, body: t ? JSON.parse(t) : null }; };
        const mk = await V.makeMasterKey(PASSWORD, EMAIL, KDF);
        const auth = await V.authHash(mk, PASSWORD);
        const uk = V.makeUserKey();
        assert.equal((await mine('POST', '/api/v1/vault', { salt: EMAIL, kdf: KDF, protected_key: await V.protectUserKey(uk, mk), auth_hash: auth })).status, 201);
        const kp = await V.makeKeyPair(uk);
        assert.equal((await mine('PUT', '/api/v1/vault/keys', { public_key: kp.publicKey, encrypted_private_key: kp.encryptedPrivateKey })).status, 200);
        assert.equal((await mine('PUT', '/api/v1/vault/bitwarden', { on: true, auth_hash: auth })).body.vault.bitwarden_apps, true);

        const conf = await bw(['config', 'server', secure]);
        assert.equal(conf.code, 0, `config server: ${conf.err || conf.out}`);
        const wrong = await bw(['login', EMAIL, 'not the password', '--raw']);
        assert.notEqual(wrong.code, 0, 'a wrong password is refused');
        const login = await bw(['login', EMAIL, PASSWORD, '--raw']);
        assert.equal(login.code, 0, `login: ${login.err || login.out}`);
        const session = login.out.split('\n').pop();
        assert.match(session, /^[A-Za-z0-9+/=]{20,}$/, 'a session key');
        const S = { BW_SESSION: session };

        const sync = await bw(['sync'], S);
        assert.equal(sync.code, 0, `sync: ${sync.err || sync.out}`);
        const status = JSON.parse((await bw(['status'], S)).out);
        assert.equal(status.status, 'unlocked');
        assert.equal(status.userEmail, EMAIL);

        const item = { type: 1, name: 'Proof login', notes: 'made by the Bitwarden CLI', login: { username: 'proof-user', password: 'p@ss-from-cli', uris: [{ match: null, uri: 'https://example.org/login' }] } };
        const encoded = Buffer.from(JSON.stringify(item)).toString('base64');
        const made = await bw(['create', 'item', encoded], S);
        assert.equal(made.code, 0, `create item: ${made.err || made.out}`);
        const created = JSON.parse(made.out);
        assert.equal(created.name, 'Proof login');

        await bw(['sync'], S);
        const list = JSON.parse((await bw(['list', 'items'], S)).out);
        assert.deepEqual(list.map((i) => [i.name, i.login && i.login.username]), [['Proof login', 'proof-user']], 'the item lists, decrypted by the CLI');
        const got = JSON.parse((await bw(['get', 'item', created.id], S)).out);
        assert.equal(got.login.password, 'p@ss-from-cli');
        assert.equal(got.login.uris[0].uri, 'https://example.org/login');

        // Through Locker's own API: the same item, a v2 cipher whose readable fields are all EncStrings.
        const items = (await mine('GET', '/api/v1/vault/sync')).body.items;
        assert.equal(items.length, 1);
        const raw = JSON.stringify(items[0]);
        for (const plain of ['Proof login', 'proof-user', 'p@ss-from-cli', 'example.org', 'made by the Bitwarden CLI']) assert.ok(!raw.includes(plain), `"${plain}" is never stored readable`);
        // And Locker's own web vault opens it (12-13, Codex's note #716: the CLI's item carries its own key and read
        // "An item this device could not open" in Passwords).
        const opened = await C.fromCipher(V, items[0].data, uk);
        assert.deepEqual([opened.name, opened.username, opened.password, opened.uris, opened.notes],
            ['Proof login', 'proof-user', 'p@ss-from-cli', ['https://example.org/login'], 'made by the Bitwarden CLI'], 'the web vault reads what the CLI wrote');

        const out = await bw(['logout'], S);
        assert.equal(out.code, 0);
        console.log('bitwarden-cli: config server, login, sync, create, list, get and logout on a Locker vault; nothing stored readable');
    } finally {
        tls.close();
        ctx.server.close();
        fs.rmSync(appdata, { recursive: true, force: true });
    }
});
