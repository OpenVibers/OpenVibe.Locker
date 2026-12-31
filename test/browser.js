'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs/promises');
const path = require('node:path');
let chromium;
try { ({ chromium } = require('playwright')); }
catch { ({ chromium } = require('/home/workstation/openvibe/work/OpenVibe.Games/node_modules/playwright')); }
const { boot, SUBJECT, OTHER, locker } = require('./helpers');
(async () => {
    const t = await boot({ config: { networkUrl: 'https://openvibe.network' } });
    const out = path.resolve('artifacts'); await fs.mkdir(out, { recursive: true });
    const options = { headless: true };
    try { await fs.access('/usr/bin/google-chrome'); options.executablePath = '/usr/bin/google-chrome'; } catch { /* bundled Chromium in CI */ }
    const browser = await chromium.launch(options);
    const passphrase = 'violet lantern river cobalt';
    const privateKeys = await locker.exportPrivateKeys(t.people.get(SUBJECT));
    const backup = await locker.seal(JSON.stringify(privateKeys), { lock: 'password', password: passphrase });
    t.network.backups.set(SUBJECT, { passphrase: { envelope: Buffer.from(backup.bytes).toString('base64'), format: 'locker.envelope.v1' } });
    const pub = await locker.exportPersonKeys(t.people.get(SUBJECT));
    const errors = [], badRequests = [], traffic = [];
    let droppedPart = false, droppedCompletion = false, resumed = false;
    async function pageFor(width, scheme, signed = false) {
        const context = await browser.newContext({ viewport: { width, height: 900 }, colorScheme: scheme,
            deviceScaleFactor: 1, ...(signed ? { extraHTTPHeaders: { Authorization: `Bearer ${SUBJECT}` } } : {}) });
        await context.addInitScript((mode) => { document.cookie = `ov_theme_id=${mode === "light" ? "cloud" : "vibe"};path=/`; }, scheme);
        await context.route('https://openvibe.network/**', async (route) => {
            const url = new URL(route.request().url());
            const request = route.request();
            let json = {};
            if (url.pathname.endsWith('/keys/backup')) json = { subject: SUBJECT, backups: { passphrase: { envelope: Buffer.from(backup.bytes).toString('base64'), format: 'locker.envelope.v1' } } };
            else if (url.pathname.endsWith('/keys')) { const subject = url.pathname.includes(OTHER) ? OTHER : SUBJECT; const keys = await locker.exportPersonKeys(t.people.get(subject)); json = { subject, ecdh_public: keys.ecdh, signing_public: keys.signing, fingerprint: keys.fingerprint }; }
            else if (url.pathname.includes('me') || url.pathname.includes('session')) json = { user: null };
            const type = request.resourceType();
            await route.fulfill({ status: 200, contentType: type === 'script' ? 'application/javascript' : 'application/json', body: type === 'script' ? '' : JSON.stringify(json),
                headers: { 'Access-Control-Allow-Origin': t.base, 'Access-Control-Allow-Credentials': 'true', 'Access-Control-Allow-Headers': 'authorization,content-type,x-requested-with' } });
        });
        await context.route(`${t.base}/api/v1/uploads/**`, async (route) => {
            const request = route.request();
            if (request.method() === 'GET' && droppedPart) resumed = true;
            const dropPart = !droppedPart && request.method() === 'PUT' && request.url().includes('/parts/');
            const dropCompletion = !droppedCompletion && request.method() === 'POST' && request.url().endsWith('/complete');
            if (dropPart || dropCompletion) {
                const response = await route.fetch();
                assert.equal(response.status(), 200);
                if (dropPart) droppedPart = true; else droppedCompletion = true;
                return route.abort('connectionreset');
            }
            return route.continue();
        });
        const page = await context.newPage();
        page.on('pageerror', (e) => errors.push(e.message));
        page.on('console', (m) => { if (m.type() === 'error' && /Content Security Policy|Refused to/.test(m.text())) errors.push(m.text()); });
        context.on('request', (r) => {
            traffic.push(r.url() + '\n' + (r.postData() || '') + '\n' + (r.headers().referer || ''));
            if (r.url().startsWith(t.base) && /[?&]k=|#k=/.test(r.url())) badRequests.push(r.url());
        });
        return { page, context };
    }
    try {
        for (const width of (process.env.LOCKER_SKIP_SHOTS ? [] : [390, 1280])) for (const scheme of ['light', 'dark']) {
            const { page, context } = await pageFor(width, scheme);
            for (const route of ['/', '/drive', '/passwords', '/sends', '/recovery', '/docs']) {
                await page.goto(t.base + route, { waitUntil: 'networkidle' });
                assert.equal(await page.evaluate(() => document.documentElement.scrollWidth), width, `${route} ${width} ${scheme}: overflow`);
                const smallTargets = await page.locator('main button,main input,main select').evaluateAll((elements) => elements.filter((e) => {
                    const target = e.type === 'checkbox' ? e.closest('label') : e;
                    return e.getAttribute('aria-hidden') !== 'true' && target?.getBoundingClientRect().height && target.getBoundingClientRect().height < 44;
                }).map((e) => e.outerHTML.slice(0, 90)));
                assert.deepEqual(smallTargets, [], 'touch controls are at least 44px');
                await page.screenshot({ animations: 'disabled', timeout: 60000, path: path.join(out, `${route === '/' ? 'home' : route.slice(1)}-${width}-${scheme}.png`), fullPage: true });
            }
            await context.close();
        }
        const { page, context } = await pageFor(1280, 'light', true);
        await page.goto(`${t.base}/drive`, { waitUntil: 'networkidle' });
        await page.locator('[data-action=unlock]').click();
        await page.locator('[data-k=pass]').fill(passphrase); await page.locator('[data-k=unlock]').click();
        await page.waitForFunction(() => OVLocker.state().unlocked);
        const content = Buffer.alloc(2 * 1048576 + 57, 77);
        await page.locator('#upload-form input[type=file]').setInputFiles({ name: 'browser-private.txt', mimeType: 'text/plain', buffer: content });
        await page.locator('#upload-form button.primary').click();
        await page.waitForFunction(() => document.querySelector('#notice.error')?.textContent || [...document.querySelectorAll('main a')].some(a => a.textContent === 'browser-private.txt'), { timeout: 60000 });
        assert.equal(await page.locator('#notice').textContent(), '', 'upload error');
        await page.getByRole('link', { name: 'browser-private.txt', exact: true }).waitFor({ timeout: 5000 });
        assert.ok(droppedPart && droppedCompletion && resumed, 'worker resumes a lost part response and retries completion');
        console.log('Browser worker upload and connection-drop recovery passed.');
        const response = await t.request('GET', '/api/v1/files'); const { items } = await response.json(); assert.equal(items.length, 1);
        const encrypted = new Uint8Array(await (await t.request('GET', `/api/v1/files/${items[0].id}/content`)).arrayBuffer());
        const plain = await locker.open(encrypted, { person: t.people.get(SUBJECT) });
        assert.ok(Buffer.from(plain).includes(content));
        assert.ok(!JSON.stringify(await t.db.many('SELECT * FROM locker_items')).includes('browser-private.txt'));
        await page.goto(`${t.base}/files/${items[0].id}`, { waitUntil: 'networkidle' });
        await page.locator('[data-action=unlock]').click(); await page.locator('[data-k=pass]').fill(passphrase); await page.locator('[data-k=unlock]').click();
        await page.waitForFunction(() => OVLocker.state().unlocked);
        const saved = page.waitForEvent('download'); await page.locator('[data-action=download]').click();
        const download = await saved; const file = await download.path(); assert.deepEqual(await fs.readFile(file), content);
        console.log('Browser download passed.');
        await page.locator('#rename-form input').fill('renamed-privately.txt'); await page.locator('#rename-form button').click();
        await page.waitForFunction(() => document.querySelector('#file-name').textContent === 'renamed-privately.txt');
        console.log('Browser encrypted rename passed.');
        await page.locator('[data-action=share]').click();
        await page.locator('[data-k=add]').fill('friend'); await page.locator('[data-k=add-btn]').click();
        await page.getByRole('button', { name: 'Save', exact: true }).click();
        await page.waitForFunction(() => document.querySelector('.ov-share-note')?.textContent === 'Saved.' || document.querySelector('.ov-share-error')?.textContent, { timeout: 60000 });
        assert.equal((await t.request('GET', `/api/v1/files/${items[0].id}/content`, { user: OTHER })).status, 200, 'the real Share sheet saved its staged envelope receipt');
        const sharedBytes = new Uint8Array(await (await t.request('GET', `/api/v1/files/${items[0].id}/content`, { user: OTHER })).arrayBuffer());
        assert.ok(Buffer.from(await locker.open(sharedBytes, { person: t.people.get(OTHER) })).includes(content));
        console.log('Browser sharing passed.');
        // The password vault (12-12): an older login (an envelope locked to this person's keys, as Passwords saved them
        // before the vault) waits to move in; the vault is made with its own password, the older login moves in and its old
        // copy goes, a new login with a two-factor code is saved, and the database holds only ciphertext.
        const LockerPayload = require('../public/js/payload.js');
        const oldRecord = JSON.stringify({ version: 1, site: 'https://older.example', username: 'bob@older.example', password: 'older-browser-password', totp: '', notes: '' });
        const packed = new Uint8Array(await new Response(LockerPayload.pack({ name: 'login.json', type: 'application/json', size: oldRecord.length }, new Blob([oldRecord]).stream())).arrayBuffer());
        const oldSealed = await t.envelope(packed);
        assert.equal((await t.request('POST', '/api/v1/files?kind=login', { body: oldSealed.bytes })).status, 201);
        await page.goto(`${t.base}/passwords`, { waitUntil: 'networkidle' });
        await page.locator('#vault input[name=vault-password]').fill('purple tractor seven lanterns');
        await page.locator('#vault input[name=vault-password-again]').fill('purple tractor seven lanterns');
        await page.locator('#vault button[type=submit]').click();
        await page.locator('.vault-old').waitFor({ timeout: 60000 });
        await page.locator('.vault-old button.primary').click();
        await page.locator('[data-k=pass]').fill(passphrase); await page.locator('[data-k=unlock]').click();
        await page.waitForFunction(() => !document.querySelector('.vault-old') && document.querySelectorAll('.vault-row').length === 1, null, { timeout: 60000 });
        assert.match(await page.locator('.vault-row h3').first().textContent(), /older\.example/);
        assert.equal((await t.db.many("SELECT id FROM locker_items WHERE kind='login' AND deleted_at IS NULL")).length, 0, 'the old copy is gone once it is in the vault');
        await page.locator('.vault-add').click();
        await page.locator('.vault-form input[name=name]').fill('Example');
        await page.locator('.vault-form input[name=site]').fill('example.test/login');
        await page.locator('.vault-form input[name=username]').fill('alice@example.test');
        await page.locator('.vault-form input[name=password]').fill('browser-only-password');
        await page.locator('.vault-form input[name=totp]').fill('GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ');
        await page.locator('.vault-form button[type=submit]').click();
        await page.waitForFunction(() => document.querySelectorAll('.vault-row').length === 2, null, { timeout: 30000 });
        assert.equal(await page.locator('#notice.error').count(), 0, 'password login save/display error');
        const vaultRows = JSON.stringify(await t.db.many('SELECT * FROM locker_vault_items')) + JSON.stringify(await t.db.many('SELECT * FROM locker_vaults'));
        assert.equal(/browser-only-password|older-browser-password|alice@example|purple tractor/.test(vaultRows), false, 'the vault stays opaque in the database');
        assert.equal(await page.locator('[data-totp]').count(), 1, 'TOTP is computed in the browser');
        assert.match(await page.locator('.login-code').textContent(), /^Code · \d{3} \d{3} · \d+s$/);
        // The second hardware key (plan 321): marked on the first key, the login is listed as left to copy; taking it off
        // the first key is refused; the panel and the marks fit 390 px with 44 px targets.
        await page.locator('.vault-row').filter({ has: page.locator('h3', { hasText: /^Example$/ }) }).getByRole('button', { name: 'Edit', exact: true }).click();
        await page.locator('.vault-keys-edit summary').click();
        await page.locator('.vault-keys-edit input[name=key1]').check();
        await page.locator('.vault-keys-edit select[name=keyPriority]').selectOption('identity');
        await page.locator('.vault-form button[type=submit]').click();
        await page.locator('.vault-keys li').waitFor({ timeout: 30000 });
        assert.match(await page.locator('.vault-keys').textContent(), /0 of 1 on the first key are confirmed on the second\. 0 copying, 1 not started\..*Example Identity and email · Not started/s);
        assert.equal(/Identity|Hardware key|identity/.test(JSON.stringify(await t.db.many('SELECT * FROM locker_vault_items'))), false, 'the marks are ciphertext too');
        await page.locator('.vault-keys li button').click();
        await page.locator('.vault-keys-edit input[name=key1]').uncheck();
        await page.locator('.vault-form button[type=submit]').click();
        assert.match(await page.locator('.vault-form .ovl-msg').textContent(), /never takes an entry off/);
        for (const width of [390, 1280]) {
            await page.setViewportSize({ width, height: 900 });
            assert.equal(await page.evaluate(() => document.documentElement.scrollWidth), width, `hardware keys ${width}: overflow`);
            const small = await page.locator('.vault-keys button,.vault-keys-edit summary,.vault-check,.vault-keys-edit .ov-sel').evaluateAll((els) => els.filter((e) => e.getBoundingClientRect().height < 44).map((e) => e.outerHTML.slice(0, 90)));
            assert.deepEqual(small, [], 'hardware key targets are at least 44px');
            await page.screenshot({ animations: 'disabled', timeout: 60000, path: path.join(out, `hardware-keys-${width}-light.png`), fullPage: true });
        }
        await page.locator('.vault-form button', { hasText: 'Cancel' }).click();
        console.log('Browser hardware key marks passed: marked on the first key, listed by priority, never taken off it.');
        await page.locator('.vault-bar >> text=Lock').click();
        await page.locator('#vault input[name=vault-password]').fill('purple tractor seven lanterns');
        await page.locator('#vault button[type=submit]').click();
        await page.waitForFunction(() => document.querySelectorAll('.vault-row').length === 2, null, { timeout: 60000 });
        console.log('Browser password vault passed: made, an older login moved in, a login with a code saved, locked and unlocked, only ciphertext stored.');
        // The private paper sheet (plan 394), in a real browser at 390 and 1280, light and dark: the owner sees the preview;
        // the browser's own Print on it, or a wrong vault password, puts no secret on paper; an approval prints once, and
        // the page that prints is the sheet alone, black on white. window.print is held so the test can look at the page.
        const vaultPassword = 'purple tractor seven lanterns', twoFactor = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ';
        const secretOnPaper = (text) => { const flat = text.replace(/\s/g, ''); return flat.includes('browser-only-password') || flat.includes(twoFactor); };
        const sheetRuns = process.env.LOCKER_SKIP_SHOTS ? [[1280, 'dark']] : [[390, 'light'], [390, 'dark'], [1280, 'light'], [1280, 'dark']];
        for (const [width, scheme] of sheetRuns) {
            const run = await pageFor(width, scheme, true), p = run.page, at = `sheet ${width} ${scheme}`;
            await p.goto(`${t.base}/passwords`, { waitUntil: 'networkidle' });
            await p.evaluate(() => { window.__prints = 0; window.print = () => { window.__prints += 1; }; });
            await p.locator('#vault input[name=vault-password]').fill(vaultPassword);
            await p.locator('#vault button[type=submit]').click();
            await p.waitForFunction(() => document.querySelectorAll('.vault-row').length === 2, null, { timeout: 60000 });
            await p.waitForFunction(() => /\d{3} \d{3}/.test(document.querySelector('.vault-row .login-code')?.textContent || ''), null, { timeout: 10000 });
            // Ctrl+P on the open vault, with no sheet approved: no username, no live two-factor code, only how to print.
            await p.emulateMedia({ media: 'print' });
            const ctrlP = await p.evaluate(() => document.body.innerText);
            await p.emulateMedia({ media: 'screen' });
            assert.equal(/alice@example\.test|\d{3} \d{3}/.test(ctrlP), false, `${at}: the browser's own Print on the open vault prints no username or code`);
            assert.match(ctrlP, /Your vault does not print\./, `${at}: the printed page says how to print`);
            await p.locator('.vault-row', { hasText: 'alice@example.test' }).locator('button[data-sheet]').click();
            const sheet = p.locator('.vault-sheet'); await sheet.waitFor({ timeout: 10000 });
            assert.equal(secretOnPaper(await sheet.locator('.paper-sheet').innerText()), true, `${at}: the preview shows its owner the secrets`);
            assert.equal(await p.evaluate(() => document.documentElement.scrollWidth), width, `${at}: overflow`);
            const small = await sheet.locator('button,input').evaluateAll((all) => all.filter((e) => e.getBoundingClientRect().height < 44).map((e) => e.outerHTML.slice(0, 90)));
            assert.deepEqual(small, [], `${at}: sheet controls are at least 44px`);
            if (!process.env.LOCKER_SKIP_SHOTS) await p.screenshot({ animations: 'disabled', timeout: 60000, path: path.join(out, `passwords-sheet-${width}-${scheme}.png`), fullPage: true });
            const printing = async () => { await p.emulateMedia({ media: 'print' }); const text = await p.evaluate(() => document.body.innerText); await p.emulateMedia({ media: 'screen' }); return text; };
            assert.equal(secretOnPaper(await printing()), false, `${at}: the browser's own Print on the preview prints no secret`);
            await sheet.locator('input[name=vault-password]').fill('not the vault password');
            await sheet.locator('button[type=submit]').click();
            await sheet.locator('.ovl-msg.is-bad').waitFor({ timeout: 60000 });
            assert.equal(await p.evaluate(() => window.__prints), 0, `${at}: a wrong password prints nothing`);
            assert.equal(await p.locator('.paper-print').count(), 0, `${at}: a wrong password leaves no copy to print`);
            await sheet.locator('input[name=vault-password]').fill(vaultPassword);
            await sheet.locator('button[type=submit]').click();
            await p.waitForFunction(() => window.__prints === 1, null, { timeout: 60000 });
            await p.emulateMedia({ media: 'print' });
            const paper = await p.evaluate(() => {
                const copy = document.querySelector('.paper-print');
                const others = [...document.querySelectorAll('body *')].filter((e) => !copy.contains(e) && !e.contains(copy)).filter((e) => {
                    const r = e.getBoundingClientRect();
                    return r.width > 0 && r.height > 0 && getComputedStyle(e).visibility !== 'hidden';
                }).map((e) => `${e.tagName.toLowerCase()}.${e.className}`.slice(0, 80));
                const code = copy.querySelector('.paper-sheet-code');
                return { others, body: document.body.innerText.trim(), copy: copy.innerText.trim(), ink: getComputedStyle(code).color, ground: getComputedStyle(document.documentElement).backgroundColor };
            });
            assert.deepEqual(paper.others, [], `${at}: nothing but the approved sheet is on the printed page`);
            assert.equal(paper.body, paper.copy, `${at}: the printed text is the sheet's text`);
            assert.equal(secretOnPaper(paper.copy), true, `${at}: the approved sheet carries the secrets`);
            assert.equal(paper.ink, 'rgb(0, 0, 0)', `${at}: the sheet prints black`);
            assert.equal(paper.ground, 'rgb(255, 255, 255)', `${at}: on white, whatever the theme`);
            if (!process.env.LOCKER_SKIP_SHOTS) await p.screenshot({ animations: 'disabled', timeout: 60000, path: path.join(out, `passwords-sheet-print-${width}-${scheme}.png`), fullPage: true });
            await p.emulateMedia({ media: 'screen' });
            await p.evaluate(() => dispatchEvent(new Event('afterprint')));
            assert.equal(await p.locator('.paper-print').count(), 0, `${at}: the printed copy is gone after printing`);
            assert.equal(secretOnPaper(await printing()), false, `${at}: after printing, Print again puts no secret on paper`);
            // The approval is spent: the password is not left in the field, so Approve again starts no check at all (a check
            // under way disables the button at once; a print after it would only come once the key is derived, too late to see).
            assert.equal(await sheet.locator('input[name=vault-password]').inputValue(), '', `${at}: the vault password is not kept after an approval`);
            await sheet.locator('button[type=submit]').click();
            assert.equal(await sheet.locator('button[type=submit]').isEnabled(), true, `${at}: another copy needs the vault password again`);
            assert.equal(await p.evaluate(() => window.__prints), 1, `${at}: another copy needs the vault password again`);
            await sheet.locator('input[name=vault-password]').fill(vaultPassword);
            await sheet.locator('button[type=submit]').click();
            await p.waitForFunction(() => window.__prints >= 2, null, { timeout: 60000 });
            await sheet.locator('button[type=submit]:enabled').waitFor({ timeout: 60000 });
            assert.equal(await p.evaluate(() => window.__prints), 2, `${at}: a second approval prints exactly one more copy`);
            assert.equal(await p.locator('.paper-print').count(), 1, `${at}: one copy waits for the printer, never two`);
            await run.context.close();
        }
        console.log(`Browser private paper sheet passed: previewed, refused on a wrong password, each approval printed once, alone (${sheetRuns.length} widths/themes).`);
        await page.goto(`${t.base}/sends`, { waitUntil: 'networkidle' });
        await page.locator('#send-form textarea').fill('A browser round trip that stays private.');
        await page.locator('#send-form button.primary').click();
        await page.locator('#send-result input').waitFor({ timeout: 60000 }); const link = await page.locator('#send-result input').inputValue(); assert.match(link, /#k=[A-Za-z0-9_-]{43}$/);
        const anonymous = await pageFor(390, 'dark');
        await anonymous.page.goto(link, { waitUntil: 'networkidle' });
        await anonymous.page.locator('[data-action=open-send]').click();
        await anonymous.page.locator('#opened pre').waitFor({ timeout: 60000 });
        assert.equal(await anonymous.page.locator('#opened pre').textContent(), 'A browser round trip that stays private.');
        assert.deepEqual(badRequests, [], 'link keys never occur in HTTP requests');
        const linkKey = new URL(link).hash.slice(3);
        assert.equal(traffic.some((request) => request.includes(linkKey)), false, 'no request URL, body or referrer to any origin contains the link key');
        await anonymous.context.close(); await context.close();
        assert.deepEqual(errors, [], 'no browser exceptions or CSP refusals');
        console.log(`Browser: ${process.env.LOCKER_SKIP_SHOTS ? 'existing' : '32 local'} screenshots, no overflow/CSP errors; real worker upload, download, rename, sharing, password login, private paper sheet and anonymous Send round trips.`);
    } finally { await browser.close(); await t.close(); }
})().catch((e) => { console.error(e); process.exitCode = 1; });
