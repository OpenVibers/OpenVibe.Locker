'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const { parseCsv, normalizeOrigin, importOrigin, breachRange, totp } = require('../public/js/passwords');

test('CSV parser preserves quoted commas, doubled quotes and newlines', () => {
    assert.deepEqual(parseCsv('url,username,password,notes\r\nhttps://example.com,"a,b",secret,"line 1\nline 2"\r\n'), [
        ['url', 'username', 'password', 'notes'], ['https://example.com', 'a,b', 'secret', 'line 1\nline 2'],
    ]);
    assert.deepEqual(parseCsv('site,password\n"https://example.com","a""b"'), [['site', 'password'], ['https://example.com', 'a"b']]);
    assert.throws(() => parseCsv('site,password\n"open'), /unclosed/);
});

test('site scope is reduced to a credential-free exact origin', () => {
    assert.equal(normalizeOrigin('https://example.com/login?q=x'), 'https://example.com');
    assert.throws(() => normalizeOrigin('https://user:pass@example.com'), /valid website/);
    assert.throws(() => normalizeOrigin('javascript:alert(1)'), /valid website/);
});

test('TOTP matches RFC 6238 SHA-1 test vector', async () => {
    assert.equal(await totp('GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ', 59000), '287082');
});

test('breach lookup exposes only the five-character SHA-1 prefix', async () => {
    const { prefix, suffix } = await breachRange('password');
    assert.equal(prefix, '5BAA6'); assert.equal(prefix.length, 5); assert.equal(suffix.length, 35);
});

test('TOTP accepts otpauth links with their algorithm, digits and period (RFC 6238 vectors)', async () => {
    const sha1 = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ';
    assert.equal(await totp(`otpauth://totp/Example:alice@example.com?secret=${sha1}&issuer=Example`, 59000), '287082');
    assert.equal(await totp(`otpauth://totp/x?secret=${sha1}&digits=8`, 59000), '94287082');
    const sha256 = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZA';
    assert.equal(await totp(`otpauth://totp/x?secret=${sha256}&digits=8&algorithm=SHA256`, 59000), '46119246');
    await assert.rejects(() => totp('otpauth://hotp/x?secret=ABC'), /time-based/);
    await assert.rejects(() => totp(`otpauth://totp/x?secret=${sha1}&algorithm=MD5`), /does not support/);
    await assert.rejects(() => totp(''), /empty/);
});

test('import keeps web origins only and adds https:// to a bare host', () => {
    assert.equal(importOrigin('example.com'), 'https://example.com');
    assert.equal(importOrigin('https://accounts.example.com/signin?x=1'), 'https://accounts.example.com');
    assert.equal(importOrigin('androidapp://com.example.app'), null);
    assert.equal(importOrigin('javascript:alert(1)'), null);
    assert.equal(importOrigin(''), null);
});

// The importer (12-05, the owner's vault moves from Bitwarden first): Bitwarden JSON, CSV, authenticator otpauth links.
{
    const assert = require('assert');
    const P = require('../public/js/passwords.js');
    const bw = JSON.stringify({ encrypted: false, folders: [], items: [
        { type: 1, name: 'GitHub', notes: 'n', login: { username: 'OpenVibers', password: 'p1', totp: 'otpauth://totp/GitHub:OpenVibers?secret=JBSWY3DPEHPK3PXP', uris: [{ uri: 'https://github.com/login' }] } },
        { type: 1, name: 'An app', login: { username: 'me', password: 'p2', uris: [] } },
        { type: 2, name: 'A note', notes: 'secure note' },
    ] });
    const a = P.parseImport(bw, 'bitwarden.json', { notes: true });
    assert.strictEqual(a.format, 'bitwarden');
    assert.strictEqual(a.records.length, 3);
    assert.deepStrictEqual([a.records[0].site, a.records[0].username, a.records[0].name], ['https://github.com', 'OpenVibers', 'GitHub']);
    assert.ok(a.records[0].totp.startsWith('otpauth://'), 'its authenticator comes along');
    assert.strictEqual(a.records[1].site, '', 'a login without a website keeps its name');
    assert.deepStrictEqual([a.records[2].kind, a.records[2].notes, a.skipped], ['note', 'secure note', 0], 'a secure note comes in as a note (plan 322)');
    assert.throws(() => P.parseImport(JSON.stringify({ encrypted: true, data: 'x' })), /encrypted/);
    const o = P.parseImport('otpauth://totp/Stripe:alex%40example.com?secret=JBSWY3DPEHPK3PXP&issuer=Stripe\nnot a link\n');
    assert.deepStrictEqual([o.format, o.records.length, o.records[0].name, o.records[0].username, o.skipped], ['otpauth', 1, 'Stripe', 'alex@example.com', 1]);
    const c = P.parseImport('name,url,username,password\nSite,https://example.com/login,bob,pw\n');
    assert.deepStrictEqual([c.format, c.records[0].site, c.records[0].username], ['csv', 'https://example.com', 'bob']);
    console.log('passwords import: Bitwarden JSON, otpauth links and CSV: passed');
}
