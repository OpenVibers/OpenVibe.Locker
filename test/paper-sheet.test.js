'use strict';
// A private paper sheet (plan 394, the owner 12-05: "preview to the owner first, print only when they say"): a sheet holds
// the item's secrets, so it is previewed on the device first and prints only after its own approval of that preview, once.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const S = require('../public/js/paper-sheet.js');
const read = (f) => fs.readFileSync(path.join(__dirname, '..', f), 'utf8');

// Just enough of a document for render(): elements, text nodes, attributes, textContent.
function fakeDoc() {
    const text = (t) => ({ text: true, textContent: t });
    const createElement = (tag) => ({
        tagName: tag.toUpperCase(), className: '', attrs: {}, kids: [],
        append(...xs) { this.kids.push(...xs); },
        setAttribute(k, v) { this.attrs[k] = String(v); },
        getAttribute(k) { return k in this.attrs ? this.attrs[k] : null; },
        get textContent() { return this.kids.map((k) => k.textContent).join(''); },
        set textContent(t) { this.kids = [text(String(t))]; },
    });
    return { createElement, createTextNode: text };
}
const all = (n, cls) => (n.text ? [] : [...(n.className.split(' ').includes(cls) ? [n] : []), ...n.kids.flatMap((k) => all(k, cls))]);
const lone = /[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/;

test('a login sheet carries its password, two-factor secret and backup codes, exactly; long codes in fours', () => {
    const sheet = S.sheetOf({ name: 'Purelymail', uris: ['https://www.purelymail.com/login'], username: 'me@example.com', password: 'aaaabbbbcccc', totp: 'otpauth://totp/x?secret=JBSWY3DPEHPK3PXP', notes: 'abcd-1234\nefgh-5678' }, 'login');
    assert.equal(sheet.title, 'Purelymail');
    assert.equal(sheet.site, 'purelymail.com');
    assert.equal(sheet.username, 'me@example.com');
    assert.deepEqual(sheet.secrets.map((x) => [x.label, x.value]), [
        ['Password', 'aaaabbbbcccc'],
        ['Two-factor secret', 'JBSWY3DPEHPK3PXP'],
        ['Notes and backup codes', 'abcd-1234\nefgh-5678'],
    ]);
    assert.deepEqual(S.groups('aaaabbbbcccc'), ['aaaa', 'bbbb', 'cccc']);
    assert.deepEqual(S.groups('correct horse battery'), ['correct horse battery'], 'a passphrase keeps its own spaces');
});

test('an item with no secret has no private sheet', () => {
    assert.equal(S.sheetOf({ name: 'Example', uris: ['https://example.com'], username: 'me' }, 'login'), null);
    assert.equal(S.sheetOf({ name: 'Empty note', notes: '  ' }, 'note'), null);
});

test('a sheet prints only after a preview and its own approval, and each approval prints once', () => {
    const g = S.gate();
    const sheet = S.sheetOf({ name: 'A', password: 'p' }, 'login');
    let printed = 0;
    const print = () => { printed++; };
    assert.throws(() => g.print(print), { code: 'sheet.not_approved' });
    assert.throws(() => g.approve(1), { code: 'sheet.not_previewed' });
    const t = g.preview(sheet);
    assert.throws(() => g.print(print), { code: 'sheet.not_approved' }, 'a preview alone does not print');
    g.approve(t);
    g.print(print);
    assert.equal(printed, 1);
    assert.throws(() => g.print(print), { code: 'sheet.not_approved' }, 'a second copy needs a new approval');
    g.approve(t); g.preview(sheet);
    assert.throws(() => g.print(print), { code: 'sheet.not_approved' }, 'a new preview withdraws an earlier approval');
    assert.equal(printed, 1);
});

test('an approval is bound to the preview on screen, prints that preview, and a lifecycle change withdraws it', () => {
    const g = S.gate();
    const record = { name: 'Bank', password: 'first-password' };
    const sheet = S.sheetOf(record, 'login');
    const t1 = g.preview(sheet);
    // The item changed (a sync drew a new preview) while the vault password was being checked for the first one.
    const t2 = g.preview(S.sheetOf({ name: 'Bank', password: 'second-password' }, 'login'));
    assert.throws(() => g.approve(t1), { code: 'sheet.stale' }, 'the earlier preview cannot be approved any more');
    assert.equal(g.state().approved, false);
    g.approve(t2);
    let out = null;
    g.print((s) => { out = s; });
    assert.equal(out.secrets[0].value, 'second-password', 'what prints is the preview that was approved');

    const t3 = g.preview(sheet);
    sheet.secrets[0].value = 'changed after the preview';
    sheet.title = 'Someone else';
    g.approve(t3);
    g.print((s) => { out = s; });
    assert.equal(out.secrets[0].value, 'first-password', 'the printed copy is the previewed one, not a later change');
    assert.equal(out.title, 'Bank');
    assert.throws(() => { out.secrets[0].value = 'x'; }, TypeError, 'and it cannot be changed on its way to the printer');

    // Closed, edited or locked: reset() withdraws the preview, and no older token comes back to life.
    const t4 = g.preview(S.sheetOf(record, 'login'));
    g.reset();
    assert.throws(() => g.approve(t4), { code: 'sheet.not_previewed' });
    const t5 = g.preview(S.sheetOf(record, 'login'));
    assert.notEqual(t5, t4);
    assert.throws(() => g.approve(t4), { code: 'sheet.stale' });
    g.approve(t5);
    g.reset();
    assert.throws(() => g.print(() => {}), { code: 'sheet.not_approved' }, 'an approval does not outlive a reset');
    assert.throws(() => g.preview(null), { code: 'sheet.no_sheet' });
});

test('characters-and-keyboard: the sheet shows the exact characters, and hidden ones get a visible label', () => {
    const doc = fakeDoc();
    const passwords = [
        'aaaabbbbcccc',
        'café-e\u0301-ñandú-x',                  // a decomposed accent right where a group of four ends
        '👩‍💻👩‍💻👩‍💻👩‍💻👩‍💻pass',                       // emoji joined by U+200D, and plain surrogate pairs
        '🔑🔑🔑🔑🔑🔑🔑🔑🔑',
        ' leading and trailing ',
        'two  spaces\tand a tab',
        'zero\u200bwidth\u00a0nbsp',
        'abc\u202edef\u2066ghi',
    ];
    for (const pw of passwords) {
        const sheet = S.sheetOf({ name: 'Unicode', password: pw, notes: '  indented\n\ttabbed\n\ntrailing  \n' }, 'login');
        assert.equal(sheet.secrets[0].value, pw, 'the value is the password itself');
        assert.equal(sheet.secrets[1].value, '  indented\n\ttabbed\n\ntrailing  \n', 'notes keep their own whitespace');
        const art = S.render(doc, sheet);
        assert.equal(art.getAttribute('translate'), 'no', 'a browser translation never rewrites a secret');
        const [code] = all(art, 'paper-sheet-code');
        const [text] = all(art, 'paper-sheet-text');
        assert.equal(code.textContent, pw, `the password is printed character for character: ${JSON.stringify(pw)}`);
        assert.equal(text.textContent, sheet.secrets[1].value, 'and so are the notes');
        assert.equal(text.tagName, 'PRE');
        for (const g of all(code, 'paper-sheet-group')) assert.ok(!lone.test(g.textContent), `no group splits a character: ${JSON.stringify(g.textContent)}`);
        assert.deepEqual(S.chars(pw).join(''), pw);
        assert.equal(S.groups(pw).join(''), pw, 'grouping never adds a character');
    }
    assert.deepEqual(S.groups('café-e\u0301-ñandú-x').slice(0, 2), ['café', '-e\u0301-ñ'], 'an accent stays with its letter');
    assert.deepEqual(S.groups('👩‍💻👩‍💻👩‍💻👩‍💻👩‍💻pass'), ['👩‍💻👩‍💻👩‍💻👩‍💻', '👩‍💻pas', 's']);

    const labels = (pw) => all(S.render(doc, S.sheetOf({ password: pw }, 'login')), 'paper-sheet-mark').map((m) => [m.textContent, m.getAttribute('data-char')]);
    assert.deepEqual(labels(' leading and trailing '), [[' ', 'space'], [' ', 'space']], 'a space paper would lose is labelled; one between words is not');
    assert.deepEqual(labels('two  spaces\tand a tab'), [[' ', 'space'], [' ', 'space'], ['\t', 'tab']]);
    assert.deepEqual(labels('zero\u200bwidth\u00a0nbsp'), [['\u200b', 'U+200B'], ['\u00a0', 'U+00A0']]);
    assert.deepEqual(labels('abc\u202edef\u2066ghi'), [['\u202e', 'U+202E'], ['\u2066', 'U+2066']], 'a direction mark is shown, not obeyed');
    assert.deepEqual(labels('👩‍💻👩‍💻👩‍💻👩‍💻👩‍💻pass'), [], 'the joiner inside an emoji is part of it');

    const css = read('public/css/locker.css');
    assert.match(css, /\.paper-sheet \.paper-sheet-code\{[^}]*white-space:pre-wrap/, 'the page keeps every space of a code');
    assert.match(css, /\.paper-sheet-mark\{unicode-bidi:isolate\}/, 'a direction mark cannot reorder the rest of the sheet');
    assert.match(css, /\.paper-sheet-mark::after\{content:"\\27E8" attr\(data-char\) "\\27E9"/);
    assert.match(css, /\.paper-sheet-group\+\.paper-sheet-group\{margin-inline-start:/, 'fours are spaced by room, not by text');
});

test('characters-and-keyboard: the same characters without Intl.Segmenter', () => {
    const file = require.resolve('../public/js/paper-sheet.js');
    const saved = Intl.Segmenter;
    delete require.cache[file];
    Intl.Segmenter = undefined;
    let P;
    try { P = require(file); } finally { Intl.Segmenter = saved; delete require.cache[file]; }
    assert.deepEqual(P.chars('e\u0301👩‍💻🔑x'), ['e\u0301', '👩‍💻', '🔑', 'x']);
    for (const pw of ['café-e\u0301-ñandú-x', '🔑🔑🔑🔑🔑🔑🔑🔑🔑']) {
        assert.equal(P.groups(pw).join(''), pw);
        for (const g of P.groups(pw)) assert.ok(!lone.test(g) && !/^\p{M}/u.test(g), JSON.stringify(g));
    }
});

test('characters-and-keyboard-regional-pair: without Intl.Segmenter a flag, a skin tone or a jamo syllable is never split by the fours', () => {
    const file = require.resolve('../public/js/paper-sheet.js');
    const Seg = Intl.Segmenter;
    delete require.cache[file];
    Intl.Segmenter = undefined;
    let P;
    try { P = require(file); } finally { Intl.Segmenter = Seg; delete require.cache[file]; }
    const seg = new Seg(undefined, { granularity: 'grapheme' });
    const cuts = (s) => { const at = new Set([0]); for (const x of seg.segment(s)) at.add(x.index + x.segment.length); return at; };
    const doc = fakeDoc();
    const values = [
        'abc🇨🇦defgh',                                // the review's case: a flag across a group of four
        '🇨🇦🇺🇸🇫🇷🇩🇪🇯🇵',                                // flags back to back pair up from the start
        'ab🇨🇦🇺defghij',                              // an odd indicator after a flag stands alone
        'abc👍🏽defghij',                              // a skin tone stays on its hand
        'ab🏴\u{e0067}\u{e0062}\u{e0073}\u{e0063}\u{e0074}\u{e007f}cdefgh', // a tag flag keeps its tags
        'ab\u1112\u1161\u11abcdefghij',              // a Hangul syllable written as three jamo
        'abc\u0915\u094d\u0937defghij',              // a Devanagari conjunct
    ];
    for (const v of values) {
        const ok = cuts(v);
        let at = 0;
        for (const g of P.groups(v)) { at += g.length; assert.ok(ok.has(at), `${JSON.stringify(v)}: a group ends inside a character at ${at}: ${JSON.stringify(P.groups(v))}`); }
        assert.equal(P.groups(v).join(''), v);
        const [code] = all(P.render(doc, P.sheetOf({ password: v }, 'login')), 'paper-sheet-code');
        assert.equal(code.textContent, v, 'the sheet prints it exactly');
        at = 0;
        for (const g of all(code, 'paper-sheet-group')) { at += g.textContent.length; assert.ok(ok.has(at), `${JSON.stringify(v)}: the printed fours split a character`); }
    }
    assert.deepEqual(P.chars('abc🇨🇦defgh'), ['a', 'b', 'c', '🇨🇦', 'd', 'e', 'f', 'g', 'h'], 'two indicators are one flag');
    assert.deepEqual(P.chars('🇨🇦🇺🇸🇫'), ['🇨🇦', '🇺🇸', '🇫'], 'indicators pair from the start of a run');
    assert.deepEqual(P.chars('👍🏽x'), ['👍🏽', 'x']);
    assert.deepEqual(P.groups('JBSWY3DPEHPK3PXP'), ['JBSW', 'Y3DP', 'EHPK', '3PXP'], 'a plain code is still in fours');
    assert.deepEqual(P.groups('aaaabbbbcccc'), S.groups('aaaabbbbcccc'), 'and the same fours as with a segmenter');
    assert.deepEqual(S.groups('abc🇨🇦defgh'), ['abc🇨🇦', 'defg', 'h'], 'with Intl.Segmenter the flag is one character of a four');
});

test('characters-and-keyboard: a redraw gives focus and the caret back to the same control in the sheet', () => {
    const body = { name: 'body' };
    const doc = { activeElement: body };
    const control = (key) => ({
        key, isConnected: true, selectionStart: 0, selectionEnd: 0,
        getAttribute: (k) => (k === 'data-focus' ? key : null),
        focus(opts) { doc.activeElement = this; this.opts = opts; },
        setSelectionRange(a, b) { this.selectionStart = a; this.selectionEnd = b; },
    });
    const panelOf = (...kids) => ({ kids, contains(x) { return this.kids.includes(x); }, querySelector(sel) { const k = /data-focus="([^"]+)"/.exec(sel)[1]; return this.kids.find((c) => c.key === k) || null; } });

    // The same panel comes back (an unchanged item): the very field, with the caret where it was.
    const pw = control('password'), panel = panelOf(pw, control('approve'));
    pw.focus(); pw.selectionStart = 2; pw.selectionEnd = 5;
    let shown = panel;
    S.holdFocus(doc, () => shown, () => { pw.isConnected = false; doc.activeElement = body; pw.selectionStart = pw.selectionEnd = 0; pw.isConnected = true; });
    assert.equal(doc.activeElement, pw, 'focus is not left on the page');
    assert.deepEqual([pw.selectionStart, pw.selectionEnd], [2, 5]);
    assert.deepEqual(pw.opts, { preventScroll: true });

    // A new panel (the item changed): the same control in it.
    const go = panel.kids[1];
    go.focus();
    const go2 = control('approve'), panel2 = panelOf(control('password'), go2);
    S.holdFocus(doc, () => shown, () => { go.isConnected = false; doc.activeElement = body; shown = panel2; });
    assert.equal(doc.activeElement, go2);

    // Focus elsewhere on the page is none of the sheet's business; nor is a sheet that went away.
    const other = control('search');
    other.focus();
    S.holdFocus(doc, () => shown, () => { doc.activeElement = body; });
    assert.equal(doc.activeElement, body);
    go2.focus();
    S.holdFocus(doc, () => shown, () => { go2.isConnected = false; doc.activeElement = body; shown = null; });
    assert.equal(doc.activeElement, body);
});

test('the vault page approves this preview with the vault password, keeps focus, and the browser Print never prints the preview', () => {
    const app = read('public/js/vault-app.js');
    const draw = app.slice(app.indexOf('function drawSheet(box)'), app.indexOf('function printSheet('));
    assert.match(draw, /await V\.unlock\(pw\.value, st\.vault\.salt, st\.vault\.kdf, st\.vault\.protected_key\)\)\.fill\(0\)/);
    assert.ok(draw.indexOf('V.unlock(') < draw.indexOf('sheetGate.approve(view.token)'), 'approval of this panel\'s preview follows the password check');
    assert.match(draw, /token: sheetGate\.preview\(sheet\)/, 'each drawn preview is the gate\'s preview');
    assert.match(draw, /sheetGate\.print\(printSheet\)/, 'what prints is what the gate approved');
    assert.equal((app.match(/printSheet\b/g) || []).length, 2, 'printSheet is reached only through the gate');
    assert.equal((app.match(/S\.gate\(\)/g) || []).length, 1, 'one gate for the page, so a reset reaches every panel');
    assert.match(draw, /was\.sig === sig && sheetGate\.current\(\) === was\.token\) \{ box\.append\(was\.panel\); return; \}/, 'an unchanged sheet keeps its panel on a redraw');
    assert.match(app, /act\('Paper sheet'/);
    assert.match(app, /v\.pw\.focus\(\{ preventScroll: true \}\)/, 'opening the sheet puts focus in it');
    assert.match(app, /setAttribute\('data-sheet', String\(it\.row\.id\)\)/);
    assert.match(app, /function closeSheet\(\) \{[^]*?querySelectorAll\('button\[data-sheet\]'\)[^]*?back\.focus\(/, 'closing gives focus back to the item\'s button');
    assert.match(draw, /e\.key === 'Escape'[^\n]*closeSheet\(\)/, 'Escape closes the sheet');
    assert.match(draw, /\(ok \? go : pw\)\.focus\(\{ preventScroll: true \}\)/, 'after the check, focus is not lost to the page');
    assert.match(app, /function draw\(\) \{\n[^\n]*\n\s+if \(S && st\.sheetView\) return S\.holdFocus\(document, \(\) => st\.sheetView && st\.sheetView\.panel, drawNow\);/);
    const drop = app.slice(app.indexOf('function dropSheet()'), app.indexOf('function closeSheet()'));
    assert.match(drop, /sheetGate\.reset\(\)/);
    assert.match(drop, /document\.querySelectorAll\('\.paper-print'\)\.forEach\(\(n\) => n\.remove\(\)\);/, 'withdrawing drops any approved copy');
    assert.match(app, /st\.editing = null;\n\s+dropSheet\(\);\n\s+draw\(\);/, 'locking withdraws the sheet');
    assert.match(app, /add\.addEventListener\('click', \(\) => \{ dropSheet\(\);/, 'so does Add');
    assert.match(app, /act\('Edit', \(\) => \{ dropSheet\(\);/, 'and Edit');
    assert.match(app, /'aria-label': `Edit \$\{x\.title\}` \}\);\n\s+b\.addEventListener\('click', \(\) => \{ if \(!it\) return; dropSheet\(\); edit\(it\); \}\);/, 'and Edit in the second hardware key list');
    const css = read('public/css/locker.css');
    assert.match(css, /@media print\{.*body:has\(\.paper-print\)>:not\(\.paper-print\)\{display:none!important\}.*\.vault-sheet-preview\{display:none!important\}\}/);
    assert.match(css, /\.paper-print\{display:none\}/);
    assert.match(read('server/pages.js'), /<script defer src="\/js\/paper-sheet\.js"><\/script><script defer src="\/js\/vault-app\.js">/);
});

test("the browser's own Print on the open vault puts none of it on paper, and the page says how to print", () => {
    // The rows show usernames and live two-factor codes (vault-app.js row()); Ctrl+P with no approved copy prints neither.
    const css = read('public/css/locker.css');
    const print = css.slice(css.indexOf('@media print{'));
    assert.match(print, /^@media print\{\.vault\{display:none!important\}\.vault-print-note\{display:block\}/, 'in print the vault is hidden, always');
    assert.match(css, /\n\.vault-print-note\{display:none\}\n/, 'the note is print-only');
    const page = read('server/pages.js').split('\n').find((l) => l.includes("r.get('/passwords'"));
    assert.match(page, /<\/section><p class="vault-print-note" hidden>Your vault does not print\. To print, use Print list or a login's Paper sheet\.<\/p>/, 'outside the vault, so it prints; hidden on screen even with a stylesheet cached from before');
});
