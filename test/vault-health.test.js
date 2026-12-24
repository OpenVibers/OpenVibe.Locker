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
        '2 weak · 2 used on more than one login · 1 login without https. Change each weak or reused password on its site, then save it here. Where a site has an https:// address, save that one instead. Checked on this device only.');
});

test('site-only-summary: a login with no password on an http:// site is warned about, without password advice', () => {
    const report = H.check([login('a', '', ['http://router.example/'])]);
    assert.equal(report.checked, 0);
    assert.equal(report.total, 1);
    const line = H.summary(report);
    assert.equal(line, '1 login without https. Where a site has an https:// address, save that one instead. Checked on this device only.');
    assert.doesNotMatch(line, /No saved passwords|[Cc]hange .*password/);
    assert.equal(H.summary(H.check([login('a', ''), login('b', '', ['http://x.example', 'http://y.example'])])).split('.')[0], '1 login without https');
    assert.equal(H.summary(H.check([login('a', '', ['https://only.example'])])), 'No saved passwords to check yet.', 'nothing found and nothing checked');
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
    assert.match(js, /st\.health = H && H\.check\(/, 'checked after each sync, from the opened items');
    assert.doesNotMatch(js, /function score\(/, 'one strength rule, not two');
});

// vault-app.js in a small stand-in page (node:vm): the scripts a page loaded, a stub fetch and just enough DOM to draw.
function runVaultApp({ health, vault, vaultApi = {}, syncBody = null }) {
    const vm = require('node:vm');
    class Node {
        constructor(tag) { this.tag = tag; this.children = []; this.attrs = {}; this.listeners = {}; this.dataset = {}; this.className = ''; this.textContent = ''; this.value = ''; const c = new Set(); this.classList = { add: (k) => c.add(k), remove: (k) => c.delete(k), toggle: (k, on) => (on ? c.add(k) : c.delete(k)), contains: (k) => c.has(k) }; }
        setAttribute(k, v) { this.attrs[k] = v; if (k === 'type' || k === 'name' || k === 'value') this[k] = v; }
        append(...n) { this.children.push(...n); }
        replaceChildren(...n) { this.children = n; }
        get lastChild() { return this.children.at(-1); }
        addEventListener(ev, fn) { this.listeners[ev] = fn; }
        focus() {}
        select() {}
        all() { return [this, ...this.children.flatMap((n) => (n instanceof Node ? n.all() : []))]; }
    }
    const mount = new Node('section');
    const posts = [];
    const reply = (body) => Promise.resolve({ ok: true, status: 200, json: async () => body, text: async () => JSON.stringify(body) });
    const window = {
        OVVault: { DEFAULT_ITERATIONS: 600000, ...vaultApi },
        crypto: { subtle: {}, getRandomValues: (a) => a },
        addEventListener() {},
        fetch(url, opts = {}) {
            if (opts.method && opts.method !== 'GET') posts.push(url);
            if (url === '/auth/me') return reply({ user: { username: 'alice' } });
            if (url === '/api/v1/me') return reply({ subject: 'alice' });
            if (url === '/api/v1/vault') return reply({ vault });
            if (url === '/api/v1/vault/sync' && syncBody) return reply(syncBody);
            if (url.startsWith('/api/v1/files')) return reply({ items: [] });
            return new Promise(() => {});
        },
        document: { getElementById: (id) => (id === 'vault' ? mount : null), createElement: (tag) => new Node(tag) },
        setTimeout: () => 0, clearTimeout() {}, setInterval: () => 0,
    };
    window.window = window;
    const context = vm.createContext(Object.assign(window, { console, URL, Promise, JSON }));
    if (health) vm.runInContext(fs.readFileSync(path.join(__dirname, '..', 'public', 'js', 'vault-health.js'), 'utf8').replace("typeof module !== 'undefined'", 'false'), context);
    vm.runInContext(fs.readFileSync(path.join(__dirname, '..', 'public', 'js', 'vault-app.js'), 'utf8'), context);
    const settle = () => new Promise((resolve) => setImmediate(resolve));
    return { mount, posts, settle, find: (pred) => mount.all().find(pred) };
}

test('a page without vault-health.js (the previous release\'s HTML beside this script) still opens the vault', async () => {
    const page = runVaultApp({ health: false, vault: { salt: 'alice@openvibe.network', kdf: {}, protected_key: 'x' } });
    for (let i = 0; i < 10; i++) await page.settle();
    assert.ok(page.find((n) => n.textContent === 'Unlock your vault'), 'the unlock card is drawn, not an empty section');
});

test('without vault-health.js a new vault password is not taken unjudged; with it the rule still holds', async () => {
    const make = async (health, password) => {
        const page = runVaultApp({ health, vault: null });
        for (let i = 0; i < 10; i++) await page.settle();
        const inputs = page.mount.all().filter((n) => n.tag === 'input');
        assert.equal(inputs.length, 2, 'the Make your vault card is drawn');
        for (const input of inputs) input.value = password;
        const form = page.find((n) => n.tag === 'form');
        await form.listeners.submit({ preventDefault() {} });
        return { msg: page.find((n) => n.className === 'ovl-msg').textContent, posts: page.posts };
    };
    assert.deepEqual(await make(false, 'Gq7-vL2xRw9_Tz4mKp8sNb-long'), { msg: 'Reload this page, then make your vault.', posts: [] });
    assert.deepEqual(await make(true, 'hunter22'), { msg: 'Make it longer: four words, or 16 characters or more.', posts: [] });
});

test('the mounted Health filter tells the truth about a password-less login on an http:// site', async () => {
    // The real vault-app.js and vault-health.js; only the vault's crypto is stood in: "decrypting" an item reads its JSON.
    const record = { v: 1, name: 'Router', uris: ['http://router.example/'], username: 'admin', password: '', totp: '', notes: '' };
    const page = runVaultApp({
        health: true,
        vault: { salt: 'alice@openvibe.network', kdf: {}, protected_key: 'x', has_key_pair: true },
        vaultApi: { unlock: async () => new Uint8Array(64), decryptText: async (data) => data },
        syncBody: { items: [{ id: 'r1', type: 'login', revision: 1, deleted_at: null, data: JSON.stringify(record) }], folders: [] },
    });
    for (let i = 0; i < 10; i++) await page.settle();
    const pw = page.mount.all().find((n) => n.tag === 'input' && n.name === 'vault-password');
    pw.value = 'any words will do here';
    await page.find((n) => n.tag === 'form').listeners.submit({ preventDefault() {} });
    for (let i = 0; i < 10; i++) await page.settle();
    const chip = page.find((n) => n.tag === 'button' && n.attrs.role === 'tab' && n.children[0] && n.children[0].textContent === 'Health');
    assert.ok(chip, 'the Health chip is offered');
    assert.equal(chip.children[1].textContent, '1');
    chip.listeners.click();
    const sum = page.find((n) => n.className === 'vault-health-sum');
    assert.equal(sum.textContent, '1 login without https. Where a site has an https:// address, save that one instead. Checked on this device only.');
    assert.equal(page.find((n) => n.className === 'vault-issue').textContent, 'Site opens without https');
});
