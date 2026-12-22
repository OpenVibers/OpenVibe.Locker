'use strict';
// A private paper sheet (plan 394, the owner 12-05: "preview to the owner first, print only when they say"): a sheet holds
// the item's secrets, so it is previewed on the device first and prints only after its own approval, once.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const S = require('../public/js/paper-sheet.js');
const read = (f) => fs.readFileSync(path.join(__dirname, '..', f), 'utf8');

test('a login sheet carries its password, two-factor secret and backup codes, long codes in fours', () => {
    const sheet = S.sheetOf({ name: 'Purelymail', uris: ['https://www.purelymail.com/login'], username: 'me@example.com', password: 'aaaabbbbcccc', totp: 'otpauth://totp/x?secret=JBSWY3DPEHPK3PXP', notes: 'abcd-1234\nefgh-5678' }, 'login');
    assert.equal(sheet.title, 'Purelymail');
    assert.equal(sheet.site, 'purelymail.com');
    assert.equal(sheet.username, 'me@example.com');
    assert.deepEqual(sheet.secrets.map((x) => [x.label, x.value]), [
        ['Password', 'aaaa bbbb cccc'],
        ['Two-factor secret', 'JBSW Y3DP EHPK 3PXP'],
        ['Notes and backup codes', 'abcd-1234\nefgh-5678'],
    ]);
    assert.equal(S.groups('correct horse battery'), 'correct horse battery', 'a passphrase keeps its own spaces');
});

test('an item with no secret has no private sheet', () => {
    assert.equal(S.sheetOf({ name: 'Example', uris: ['https://example.com'], username: 'me' }, 'login'), null);
    assert.equal(S.sheetOf({ name: 'Empty note', notes: '  ' }, 'note'), null);
});

test('a sheet prints only after a preview and its own approval, and each approval prints once', () => {
    const g = S.gate();
    let printed = 0;
    const print = () => { printed++; };
    assert.throws(() => g.print(print), { code: 'sheet.not_approved' });
    assert.throws(() => g.approve(), { code: 'sheet.not_previewed' });
    g.preview();
    assert.throws(() => g.print(print), { code: 'sheet.not_approved' }, 'a preview alone does not print');
    g.approve();
    g.print(print);
    assert.equal(printed, 1);
    assert.throws(() => g.print(print), { code: 'sheet.not_approved' }, 'a second copy needs a new approval');
    g.approve(); g.preview();
    assert.throws(() => g.print(print), { code: 'sheet.not_approved' }, 'a new preview withdraws an earlier approval');
    assert.equal(printed, 1);
});

test('the vault page approves with the vault password, and the browser Print never prints the preview', () => {
    const app = read('public/js/vault-app.js');
    const draw = app.slice(app.indexOf('function drawSheet(box)'), app.indexOf('function printSheet('));
    assert.match(draw, /await V\.unlock\(pw\.value, st\.vault\.salt, st\.vault\.kdf, st\.vault\.protected_key\)\)\.fill\(0\)/);
    assert.ok(draw.indexOf('V.unlock(') < draw.indexOf('gate.approve()'), 'approval follows the password check');
    assert.match(draw, /gate\.print\(\(\) => printSheet\(sheet\)\)/);
    assert.equal((app.match(/printSheet\(/g) || []).length, 2, 'printSheet is reached only through the gate');
    assert.match(app, /act\('Paper sheet'/);
    assert.match(app, /st\.sheet = null;\n\s+document\.querySelectorAll\('\.paper-print'\)\.forEach\(\(n\) => n\.remove\(\)\);/, 'locking drops any approved copy');
    const css = read('public/css/locker.css');
    assert.match(css, /@media print\{.*body:has\(\.paper-print\)>:not\(\.paper-print\)\{display:none!important\}.*\.vault-sheet-preview\{display:none!important\}\}/);
    assert.match(css, /\.paper-print\{display:none\}/);
    assert.match(read('server/pages.js'), /<script defer src="\/js\/paper-sheet\.js"><\/script><script defer src="\/js\/vault-app\.js">/);
});
