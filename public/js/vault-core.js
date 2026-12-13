/* OpenVibe.Locker — the vault core (plan §11 step 1; decided 12-11, the owner: "choose whatever seems best and most
   secure and most modular and powerful and multipurpose and versatile").

   One client-side core on Bitwarden's audited key scheme, so the same vault can later answer Bitwarden's own apps
   (step 3) and Locker's web app, SDK and agents alike. Everything here runs on the person's device; the server only
   ever stores what `protectUserKey` and `encrypt` return, and the master password hash for sign-in checks.

     masterKey  = PBKDF2-SHA256(password, salt, iterations)            32 bytes (salt: the account's email, lowercased)
     authHash   = base64(PBKDF2-SHA256(masterKey, password, 1))        what the server compares; never the key
     stretched  = HKDF-Expand(masterKey, "enc", 32) ‖ HKDF-Expand(masterKey, "mac", 32)
     userKey    = 64 random bytes (32 encryption ‖ 32 MAC)              wrapped: encrypt(userKey, stretched)
     EncString  = "2." + b64(iv) + "|" + b64(AES-256-CBC(data, encKey, iv)) + "|" + b64(HMAC-SHA256(macKey, iv ‖ ct))

   Decryption checks the MAC first (constant time) and refuses anything else. Unlock providers (a passkey/YubiKey
   PRF, a trusted device, the Link app) are later modules that each wrap the same userKey; this file is the part they
   share. Works in browsers and in Node 19+ (globalThis.crypto).

     OVVault.makeMasterKey(password, salt, { iterations })  -> Uint8Array(32)
     OVVault.authHash(masterKey, password)                  -> base64 string
     OVVault.stretch(masterKey)                             -> Uint8Array(64)
     OVVault.makeUserKey()                                  -> Uint8Array(64)
     OVVault.encrypt(bytes|string, key64, { iv })           -> EncString
     OVVault.decrypt(encString, key64)                      -> Uint8Array (decryptText -> string)
     OVVault.protectUserKey(userKey, masterKey)             -> EncString
     OVVault.unlock(password, salt, kdf, protectedUserKey)  -> userKey (throws 'vault.wrong_password' on a bad MAC)
*/
(function (root, factory) {
    var api = factory();
    if (typeof module === 'object' && module.exports) module.exports = api;
    if (root && root.document) root.OVVault = api;
})(typeof globalThis !== 'undefined' ? globalThis : this, function () {
    'use strict';
    var subtle = function () {
        var c = globalThis.crypto;
        if (!c || !c.subtle) throw new Error('this device has no Web Crypto');
        return c.subtle;
    };
    var enc = new TextEncoder();
    var dec = new TextDecoder();
    // Bitwarden's default since 2023; a vault records its own count and a stronger one can be chosen.
    var DEFAULT_ITERATIONS = 600000;
    var MIN_ITERATIONS = 100000;

    function bytes(v) { return typeof v === 'string' ? enc.encode(v) : v instanceof Uint8Array ? v : new Uint8Array(v); }
    function b64(u8) {
        if (typeof Buffer !== 'undefined') return Buffer.from(u8).toString('base64');
        var s = ''; for (var i = 0; i < u8.length; i++) s += String.fromCharCode(u8[i]); return btoa(s);
    }
    function unb64(s) {
        if (typeof Buffer !== 'undefined') return new Uint8Array(Buffer.from(s, 'base64'));
        var bin = atob(s), out = new Uint8Array(bin.length); for (var i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i); return out;
    }
    function concat(a, b) { var o = new Uint8Array(a.length + b.length); o.set(a, 0); o.set(b, a.length); return o; }
    /** Equal without leaking where they differ. */
    function same(a, b) {
        if (a.length !== b.length) return false;
        var d = 0; for (var i = 0; i < a.length; i++) d |= a[i] ^ b[i];
        return d === 0;
    }
    function fail(code, message) { var e = new Error(message); e.code = code; return e; }

    async function pbkdf2(password, salt, iterations) {
        var key = await subtle().importKey('raw', bytes(password), 'PBKDF2', false, ['deriveBits']);
        return new Uint8Array(await subtle().deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt: bytes(salt), iterations: iterations }, key, 256));
    }
    async function hmac(key, data) {
        var k = await subtle().importKey('raw', key, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
        return new Uint8Array(await subtle().sign('HMAC', k, data));
    }
    /** HKDF-Expand (RFC 5869 §2.3) for one block: T(1) = HMAC(prk, info ‖ 0x01). The master key is the PRK (no extract). */
    async function hkdfExpand32(prk, info) { return hmac(prk, concat(bytes(info), new Uint8Array([1]))); }

    async function makeMasterKey(password, salt, opts) {
        var iterations = Math.floor(Number((opts && opts.iterations) || DEFAULT_ITERATIONS));
        if (!(iterations >= MIN_ITERATIONS)) throw fail('vault.weak_kdf', 'at least ' + MIN_ITERATIONS + ' PBKDF2 iterations');
        if (!password) throw fail('vault.no_password', 'a vault password is needed');
        return pbkdf2(String(password), String(salt || '').trim().toLowerCase(), iterations);
    }
    async function authHash(masterKey, password) { return b64(await pbkdf2(masterKey, String(password), 1)); }
    async function stretch(masterKey) {
        return concat(await hkdfExpand32(masterKey, 'enc'), await hkdfExpand32(masterKey, 'mac'));
    }
    function makeUserKey() { var k = new Uint8Array(64); globalThis.crypto.getRandomValues(k); return k; }

    function split(key64) {
        var k = bytes(key64);
        if (k.length !== 64) throw fail('vault.bad_key', 'a vault key is 64 bytes (encryption and MAC)');
        return { enc: k.slice(0, 32), mac: k.slice(32) };
    }
    async function encrypt(data, key64, opts) {
        var k = split(key64);
        var iv = (opts && opts.iv) ? bytes(opts.iv) : globalThis.crypto.getRandomValues(new Uint8Array(16));
        if (iv.length !== 16) throw fail('vault.bad_iv', 'an IV is 16 bytes');
        var ek = await subtle().importKey('raw', k.enc, { name: 'AES-CBC' }, false, ['encrypt']);
        var ct = new Uint8Array(await subtle().encrypt({ name: 'AES-CBC', iv: iv }, ek, bytes(data)));
        var mac = await hmac(k.mac, concat(iv, ct));
        return '2.' + b64(iv) + '|' + b64(ct) + '|' + b64(mac);
    }
    async function decrypt(encString, key64) {
        var m = /^2\.([A-Za-z0-9+/=]+)\|([A-Za-z0-9+/=]+)\|([A-Za-z0-9+/=]+)$/.exec(String(encString || ''));
        if (!m) throw fail('vault.bad_encstring', 'not an EncString of type 2 (AES-256-CBC + HMAC-SHA256)');
        var k = split(key64);
        var iv = unb64(m[1]), ct = unb64(m[2]), mac = unb64(m[3]);
        if (iv.length !== 16 || mac.length !== 32 || !ct.length || ct.length % 16) throw fail('vault.bad_encstring', 'an EncString with the wrong lengths');
        if (!same(await hmac(k.mac, concat(iv, ct)), mac)) throw fail('vault.bad_mac', 'this was not made with this key, or it was changed');
        var dk = await subtle().importKey('raw', k.enc, { name: 'AES-CBC' }, false, ['decrypt']);
        return new Uint8Array(await subtle().decrypt({ name: 'AES-CBC', iv: iv }, dk, ct));
    }
    async function decryptText(encString, key64) { return dec.decode(await decrypt(encString, key64)); }
    async function protectUserKey(userKey, masterKey) { return encrypt(userKey, await stretch(masterKey)); }
    async function unlock(password, salt, kdf, protectedUserKey) {
        var mk = await makeMasterKey(password, salt, kdf);
        try {
            var uk = await decrypt(protectedUserKey, await stretch(mk));
            if (uk.length !== 64) throw fail('vault.bad_key', 'the wrapped key is not a vault key');
            return uk;
        } catch (e) {
            if (e && e.code === 'vault.bad_mac') throw fail('vault.wrong_password', 'that is not this vault\'s password');
            throw e;
        }
    }

    // The account's key pair (plan §11 step 3b, 12-13): Bitwarden's apps need one from sign-in on (their 2026 clients stop
    // without it). Made as Bitwarden makes it at registration, RSA-OAEP 2048 with SHA-1: the private key (PKCS #8) encrypted
    // with the vault key, here on the device; the public key (SPKI, base64) in the clear.
    async function makeKeyPair(key64) {
        var pair = await subtle().generateKey({ name: 'RSA-OAEP', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-1' }, true, ['encrypt', 'decrypt']);
        var pub = new Uint8Array(await subtle().exportKey('spki', pair.publicKey));
        var priv = new Uint8Array(await subtle().exportKey('pkcs8', pair.privateKey));
        return { publicKey: b64(pub), encryptedPrivateKey: await encrypt(priv, key64) };
    }

    return {
        DEFAULT_ITERATIONS: DEFAULT_ITERATIONS, MIN_ITERATIONS: MIN_ITERATIONS,
        makeMasterKey: makeMasterKey, authHash: authHash, stretch: stretch, makeUserKey: makeUserKey,
        encrypt: encrypt, decrypt: decrypt, decryptText: decryptText, protectUserKey: protectUserKey, unlock: unlock, makeKeyPair: makeKeyPair,
        _b64: b64, _unb64: unb64,
    };
});
