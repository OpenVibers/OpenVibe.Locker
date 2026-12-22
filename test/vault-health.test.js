'use strict';
// Vault health (plan 320): weak, reused and http-only logins, found on the device from the opened items
// (public/js/vault-health.js) and shown under the vault's Health filter on /passwords.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const H = require('../public/js/vault-health.js');
const { boot, SUBJECT } = require('./helpers');

const login = (id, password, uris = [], extra = {}) => ({ id, type: 'login', deleted: false, data: { password, uris }, ...extra });

test('weak, reused and http-only logins are found; the trash, notes and unopened items are left out', () => {
    const shared = 'purple tractor seven lanterns';
    const report = H.check([
        login('a', shared, ['https://one.example']),
        login('b', shared, ['https://two.example']),
        login('c', shared, ['http://three.example/login']),
        login('d', 'hunter22', ['https://four.example']),
        login('e', 'Gq7-vL2xRw9_Tz4mKp8sNb', ['https://five.example']),
        login('f', '', ['https://codes-only.example']),
        login('g', shared, [], { deleted: true }),
        login('h', 'hunter22', [], { broken: true }),
        { id: 'i', type: 'note', deleted: false, data: { password: shared, notes: 'x' } },
    ]);
    assert.deepEqual(report.issues.get('a'), [{ kind: 'reused', others: 2 }]);
    assert.deepEqual(report.issues.get('c'), [{ kind: 'reused', others: 2 }, { kind: 'insecure' }]);
    assert.deepEqual(report.issues.get('d'), [{ kind: 'weak' }], 'the same password in the trash or an unopened item does not count');
    for (const id of ['e', 'f', 'g', 'h', 'i']) assert.equal(report.issues.has(id), false, `${id} has no issue`);
    assert.deepEqual(report.counts, { weak: 1, reused: 3, insecure: 1 });
    assert.equal(report.total, 4);
    assert.equal(report.checked, 5, 'logins with a password, not in the trash and opened');
});

test('the words on a row and above the list are short and plain', () => {
    assert.equal(H.words([{ kind: 'weak' }, { kind: 'reused', others: 1 }, { kind: 'insecure' }]), 'Weak password · Same password on 1 other login · Site opens without https');
    assert.equal(H.words([{ kind: 'reused', others: 3 }]), 'Same password on 3 other logins');
    assert.equal(H.summary(H.check([])), 'No saved passwords to check yet.');
    assert.match(H.summary(H.check([login('a', 'Gq7-vL2xRw9_Tz4mKp8sNb')])), /^All 1 password looks good.*on this device only\.$/);
    assert.equal(H.summary(H.check([login('a', 'abc12345', ['http://x.example']), login('b', 'abc12345')])),
        '2 weak · 2 used on more than one login · 1 without https. Change each one on its site, then save it here. Checked on this device only.');
});

test('strength keeps the vault password meter: four words or 16 characters is good', () => {
    assert.equal(H.strength('blue tree cat sky').n, 3);
    assert.equal(H.strength('purple tractor seven lanterns').n, 4);
    assert.equal(H.strength('Gq7-vL2xRw9_Tz4mKp8sNb').n, 4);
    assert.equal(H.strength('password12345678').n, 1);
    assert.equal(H.strength('').words, '');
});

test('/passwords loads the health check before the vault app, which shows a Health filter', async (t) => {
    const ctx = await boot();
    t.after(() => ctx.close());
    const r = await ctx.request('GET', '/passwords', { user: SUBJECT });
    assert.equal(r.status, 200);
    const html = await r.text();
    const health = html.indexOf('<script defer src="/js/vault-health.js">'), app = html.indexOf('<script defer src="/js/vault-app.js">');
    assert.ok(health > 0 && health < app, 'vault-health.js comes first');
    const js = fs.readFileSync(path.join(__dirname, '..', 'public', 'js', 'vault-app.js'), 'utf8');
    assert.match(js, /\['health', 'Health'\]/);
    assert.match(js, /st\.health = H\.check\(/, 'checked after each sync, from the opened items');
    assert.doesNotMatch(js, /function score\(/, 'one strength rule, not two');
});
