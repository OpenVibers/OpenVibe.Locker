'use strict';
// The vault core (plan §11 step 1): Bitwarden's key scheme in Web Crypto, checked against an independent implementation
// (Python's hashlib, hmac and cryptography) value by value, so the composition is right and not only self-consistent:
// the master key, the hash the server keeps, the stretched keys and an EncString made with a fixed IV are the same bytes.
const test = require('node:test');
const assert = require('node:assert/strict');
const { execFileSync } = require('node:child_process');
const V = require('../public/js/vault-core.js');

const PY = `
import sys, json, hashlib, hmac, base64, subprocess
a = json.loads(sys.argv[1])
def aes_cbc(key, iv, data):
    try:
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
        from cryptography.hazmat.primitives import padding
        p = padding.PKCS7(128).padder(); padded = p.update(data) + p.finalize()
        e = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor(); return e.update(padded) + e.finalize()
    except ImportError:   # no cryptography package: the openssl tool (PKCS#7 padding by default)
        return subprocess.run(['openssl', 'enc', '-aes-256-cbc', '-K', key.hex(), '-iv', iv.hex()], input=data, capture_output=True, check=True).stdout
pw = a['password'].encode(); salt = a['salt'].strip().lower().encode(); it = a['iterations']
mk = hashlib.pbkdf2_hmac('sha256', pw, salt, it, 32)
auth = base64.b64encode(hashlib.pbkdf2_hmac('sha256', mk, pw, 1, 32)).decode()
encK = hmac.new(mk, b'enc\\x01', hashlib.sha256).digest()
macK = hmac.new(mk, b'mac\\x01', hashlib.sha256).digest()
iv = base64.b64decode(a['iv'])
ct = aes_cbc(encK, iv, a['plain'].encode())
mac = hmac.new(macK, iv + ct, hashlib.sha256).digest()
print(json.dumps({ 'mk': mk.hex(), 'auth': auth, 'stretched': (encK + macK).hex(),
  'enc': '2.' + base64.b64encode(iv).decode() + '|' + base64.b64encode(ct).decode() + '|' + base64.b64encode(mac).decode() }))
`;
const hex = (u8) => Buffer.from(u8).toString('hex');
const input = { password: 'correct horse battery staple ✓', salt: '  Alex@Example.COM ', iterations: 100000, iv: Buffer.alloc(16, 7).toString('base64'), plain: 'a login: hunter2 · ünïcödé' };
const py = JSON.parse(execFileSync('python3', ['-c', PY, JSON.stringify(input)], { encoding: 'utf8' }));

test('the master key, the server hash and the stretched keys match an independent implementation', async () => {
    const mk = await V.makeMasterKey(input.password, input.salt, { iterations: input.iterations });
    assert.equal(hex(mk), py.mk, 'PBKDF2-SHA256 over the lowercased, trimmed salt');
    assert.equal(await V.authHash(mk, input.password), py.auth, 'the server keeps PBKDF2(masterKey, password, 1)');
    assert.equal(hex(await V.stretch(mk)), py.stretched, 'HKDF-Expand "enc" and "mac"');
});

test('an EncString made with a fixed IV is the same bytes; it decrypts; a change or another key is refused', async () => {
    const mk = await V.makeMasterKey(input.password, input.salt, { iterations: input.iterations });
    const key = await V.stretch(mk);
    const es = await V.encrypt(input.plain, key, { iv: Buffer.from(input.iv, 'base64') });
    assert.equal(es, py.enc, 'AES-256-CBC + HMAC-SHA256 over iv ‖ ct, type 2');
    assert.equal(await V.decryptText(es, key), input.plain);
    const [head, ct, mac] = es.split('|');
    const flipped = Buffer.from(ct, 'base64'); flipped[0] ^= 1;
    await assert.rejects(V.decrypt(`${head}|${flipped.toString('base64')}|${mac}`, key), { code: 'vault.bad_mac' }, 'a changed ciphertext');
    await assert.rejects(V.decrypt(es, V.makeUserKey()), { code: 'vault.bad_mac' }, 'another key');
    await assert.rejects(V.decrypt('0.abc|def', key), { code: 'vault.bad_encstring' }, 'only type 2');
});

test('the user key is wrapped by the password and unlocks only with it', async () => {
    const uk = V.makeUserKey();
    assert.equal(uk.length, 64);
    assert.notEqual(hex(uk), hex(V.makeUserKey()), 'random every time');
    const mk = await V.makeMasterKey('pw-one', 'a@b.c', { iterations: 100000 });
    const wrapped = await V.protectUserKey(uk, mk);
    assert.match(wrapped, /^2\.[A-Za-z0-9+/=]+\|[A-Za-z0-9+/=]+\|[A-Za-z0-9+/=]+$/);
    const back = await V.unlock('pw-one', 'A@B.C', { iterations: 100000 }, wrapped);
    assert.equal(hex(back), hex(uk), 'the same key, the salt read case-blind');
    await assert.rejects(V.unlock('pw-two', 'a@b.c', { iterations: 100000 }, wrapped), { code: 'vault.wrong_password' });
    // An item is encrypted with the user key, never with the password's keys.
    const item = await V.encrypt(JSON.stringify({ site: 'https://example.com', username: 'alex' }), back);
    assert.deepEqual(JSON.parse(await V.decryptText(item, uk)), { site: 'https://example.com', username: 'alex' });
});

test('weak settings are refused', async () => {
    await assert.rejects(V.makeMasterKey('pw', 'a@b.c', { iterations: 1000 }), { code: 'vault.weak_kdf' });
    await assert.rejects(V.makeMasterKey('', 'a@b.c', { iterations: 100000 }), { code: 'vault.no_password' });
    await assert.rejects(V.encrypt('x', new Uint8Array(32)), { code: 'vault.bad_key' }, 'a key is 64 bytes');
    assert.equal(V.DEFAULT_ITERATIONS, 600000);
});
