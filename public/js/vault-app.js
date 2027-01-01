/* OpenVibe.Locker — the password vault on /passwords (plan §11 step 1c), on vault-core.js (Bitwarden's key scheme).
   Make it once with a vault password; unlock it on each device; every login, note and code is encrypted here before it
   is saved, and the vault key lives only in this tab's memory (locked again after 15 minutes without a touch).
   Logins saved before the vault (Locker envelopes) move in with one button, then leave the old list. */
(function () {
    'use strict';
    const V = window.OVVault, P = window.LockerPasswords || {};
    // Items in Bitwarden's layout (step 3a, 12-13): read both, write v2, move v1 items over at unlock (vault-cipher.js).
    const C = window.OVVaultCipher;
    // lock() wipes the key in place, and a seal is many encryptions with awaits between them: one a lock overtook has its
    // later fields under a wiped (all-zero) key, which anyone can open. So a seal keeps the key it began with and is never
    // returned, and so never sent, unless that key is still the vault's when it ends.
    const LOCKED = 'Your vault locked before this was saved.';
    // A vault-cipher.js cached from before (an hour at most) writes every website with the default match rule and no
    // re-prompt, so a website marked Never would be offered: nothing is sealed with it until the page is reloaded. One
    // from before custom fields (no FIELDS) never read them, so a login it opened looks as if it had none and an edit
    // would write it back with none, the hardware key marks included: nothing is sealed with that one either. Nor is a
    // record this device opened only in part (UNREAD): saved, it would replace what it could not read.
    const UNREAD = 'Part of this item could not be opened on this device, so Locker will not save over it. Open it where it was made, or reload the page.';
    async function sealItem(kind, record) {
        const key = st.key;
        if (!key) throw new Error(LOCKED);
        // One from before PAYLOADS never read a card's, identity's or SSH key's own fields, so it would write them back empty.
        if (C && (!C.RULES || !C.FIELDS || (kind !== 'login' && kind !== 'note' && !C.PAYLOADS))) throw new Error('Locker was updated. Reload the page and try again.');
        if (record && (record.broken || record.partial)) throw new Error(UNREAD);
        const data = C ? JSON.stringify(await C.toCipher(V, kind, record, key)) : await V.encrypt(JSON.stringify(record), key);
        if (st.key !== key) throw new Error(LOCKED);
        return data;
    }
    const openItem = async (data) => (C && C.isCipher(data) ? C.fromCipher(V, data, st.key) : JSON.parse(await V.decryptText(data, st.key)));
    // Vault health (plan 320): weak, reused and http-only logins, found in this tab from the opened items (vault-health.js).
    // Optional like the cipher and the paper sheet: a page that did not load it (the previous release's HTML beside this
    // script, cached for an hour, or a failed load) still opens the vault, without the Health filter.
    const H = window.OVVaultHealth || null;
    const mount = document.getElementById('vault');
    if (!mount || !V || !window.crypto || !crypto.subtle) return;
    // The hardware key marks (plan 321, hardware-keys.js). Optional too: without it the editor passes the fields through.
    const L = window.OVLocker, S = window.OVPaperSheet, R = window.OVRegister, HK = window.OVHardwareKeys || null;
    const st = { vault: null, key: null, items: [], folders: [], filter: 'all', search: '', editing: null, sheet: null, sheetView: null, registerOpen: false, salt: '', old: [], lockTimer: 0, health: null };
    // One gate for the page: an approval holds only for the preview on screen, and closing, editing or locking withdraws it.
    const sheetGate = S ? S.gate() : null;

    // ── small helpers ────────────────────────────────────────────────────────
    function el(tag, cls, text, attrs) {
        const n = document.createElement(tag);
        if (cls) n.className = cls;
        if (text != null) n.textContent = text;
        if (attrs) for (const k of Object.keys(attrs)) { if (attrs[k] === false || attrs[k] == null) continue; n.setAttribute(k, attrs[k] === true ? '' : attrs[k]); }
        return n;
    }
    async function api(url, opts = {}) {
        const headers = { Accept: 'application/json', 'X-Requested-With': 'locker' };
        if (opts.json !== undefined) headers['Content-Type'] = 'application/json';
        const r = await fetch(url, { method: opts.method || 'GET', credentials: 'same-origin', headers, body: opts.json === undefined ? undefined : JSON.stringify(opts.json) });
        const text = await r.text();
        let body = null; try { body = text ? JSON.parse(text) : null; } catch { body = null; }
        if (!r.ok) { const e = new Error((body && body.detail) || 'Locker could not do that just now. Try again.'); e.status = r.status; e.code = body && body.code; e.body = body; throw e; }
        return body;
    }
    function say(text, bad) {
        const n = document.getElementById('notice');
        if (!n) return;
        n.textContent = text; n.classList.toggle('error', !!bad);
        clearTimeout(say.t); say.t = setTimeout(() => { if (n.textContent === text) n.textContent = ''; }, bad ? 9000 : 3500);
    }
    // One strength rule (vault-health.js). Without it a new vault password cannot be judged, so making one asks for a reload.
    const score = (pw) => (H ? H.strength(pw) : null);
    function hostOf(u) { try { return new URL(u).hostname.replace(/^www\./, ''); } catch { return ''; } }
    function generate() {
        const bytes = crypto.getRandomValues(new Uint8Array(18));
        return btoa(String.fromCharCode(...bytes)).replace(/[+/=]/g, (c) => ({ '+': '-', '/': '_', '=': '' })[c]);
    }
    async function copy(text, what) {
        try { await navigator.clipboard.writeText(text); say(`${what} copied.`); } catch { say(`Could not copy the ${what.toLowerCase()} here.`, true); }
    }
    function field(label, input, hint) {
        const wrap = el('label', 'ovl-field vault-field');
        wrap.append(el('span', 'ovl-label', label));
        const row = el('span', 'ovl-inputrow');
        row.append(input);
        wrap.append(row);
        if (hint) wrap.append(el('span', 'ovl-hint', hint));
        return { wrap, row, input };
    }
    function secretInput(attrs) {
        const input = el('input', 'ovl-input', null, Object.assign({ type: 'password', spellcheck: 'false', autocapitalize: 'off' }, attrs));
        return input;
    }
    function showToggle(row, input) {
        const b = el('button', 'ovl-iconbtn is-small', 'Show', { type: 'button', 'aria-pressed': 'false', 'aria-label': 'Show the password' });
        b.addEventListener('click', () => { const on = input.type === 'password'; input.type = on ? 'text' : 'password'; b.textContent = on ? 'Hide' : 'Show'; b.setAttribute('aria-pressed', String(on)); });
        row.append(b);
        return b;
    }
    function busy(button, text) {
        const was = button.textContent;
        button.disabled = true; button.textContent = text;
        return () => { button.disabled = false; button.textContent = was; };
    }

    // ── the key: never stored, forgotten after 15 minutes without a touch ─────
    function lock(why) {
        if (st.key) st.key.fill(0);
        if (st.filter === 'health') st.filter = 'all';
        st.registerOpen = false;
        st.key = null; st.items = []; st.folders = []; st.health = null; st.editing = null;
        dropSheet();
        draw();
        if (why) say(why);
    }
    function touch() {
        clearTimeout(st.lockTimer);
        if (st.key) st.lockTimer = setTimeout(() => lock('Your vault locked itself after 15 minutes without a touch.'), 15 * 60 * 1000);
    }
    for (const ev of ['pointerdown', 'keydown', 'touchstart']) addEventListener(ev, touch, { passive: true });

    async function decryptAll(sync) {
        const items = [];
        for (const it of sync.items) {
            let data = null;
            try { data = await openItem(it.data); } catch { data = { name: 'An item this device could not open', broken: true }; }
            items.push({ row: it, data });
        }
        const folders = [];
        for (const f of sync.folders) { let name = ''; try { name = await V.decryptText(f.name, st.key); } catch { name = 'A folder'; } folders.push({ row: f, name }); }
        st.items = items; st.folders = folders;
        st.health = H && H.check(items.map((it) => ({ id: it.row.id, type: it.row.type, deleted: !!it.row.deleted_at, broken: !!it.data.broken, data: it.data })));
    }
    async function sync() {
        const s = await api('/api/v1/vault/sync');
        await decryptAll(s);
        draw();
        upgradeItems();
        ensureKeyPair();
    }
    // The account key pair Bitwarden's apps need (step 3b): made here once, the private half locked with the vault key.
    async function ensureKeyPair() {
        if (!st.vault || st.vault.has_key_pair || !st.key || typeof V.makeKeyPair !== 'function' || ensureKeyPair.busy) return;
        ensureKeyPair.busy = true;
        try {
            const key = st.key;
            const kp = await V.makeKeyPair(key);
            if (st.key !== key) throw new Error(LOCKED);   // locked while it was made: its private half may be under a wiped key
            const out = await api('/api/v1/vault/keys', { method: 'PUT', json: { public_key: kp.publicKey, encrypted_private_key: kp.encryptedPrivateKey } });
            st.vault = Object.assign({}, st.vault, out.vault);
        } catch { /* the next unlock tries again */ }
        ensureKeyPair.busy = false;
    }
    // v1 items (one EncString of the whole record) are written again in Bitwarden's layout, one at a time, once a session.
    let upgrading = false;
    async function upgradeItems() {
        if (upgrading || !C) return;
        const old = st.items.filter((it) => !it.data.broken && !it.row.deleted_at && !C.isCipher(it.row.data) && C.TYPE[it.row.type]);
        if (!old.length) return;
        upgrading = true;
        let moved = 0;
        for (const it of old) {
            try {
                const data = await sealItem(it.row.type, it.data);
                await api(`/api/v1/vault/items/${it.row.id}`, { method: 'PUT', json: { data, revision: it.row.revision } });
                moved++;
            } catch { /* changed elsewhere or offline: the next unlock tries again */ }
        }
        upgrading = false;
        if (moved) { const s = await api('/api/v1/vault/sync').catch(() => null); if (s) { await decryptAll(s); draw(); } }
    }

    // ── drawing ──────────────────────────────────────────────────────────────
    function draw() {
        // A redraw (a sync, a filter, Bitwarden's switch) leaves whoever is in the paper sheet where they were.
        if (S && st.sheetView) return S.holdFocus(document, () => st.sheetView && st.sheetView.panel, drawNow);
        drawNow();
    }
    function drawNow() {
        mount.replaceChildren();
        if (st.vault === undefined) { mount.append(el('p', 'vault-wait', 'Opening your vault…')); return; }
        if (!st.vault) return drawMake();
        if (!st.key) return drawUnlock();
        drawOpen();
    }

    function drawMake() {
        const card = el('div', 'ovl-card vault-card');
        card.append(el('h2', 'ovl-cardtitle', 'Make your vault'),
            el('p', 'ovl-lead', 'One password opens every login, note and code you keep here, on any device. It never leaves this device: OpenVibe cannot see it, and cannot reset it, so keep it somewhere safe.'));
        const form = el('form', 'ovl-form', null, { novalidate: true });
        const a = field('Vault password', secretInput({ autocomplete: 'new-password', name: 'vault-password' }), 'Four or more words you will remember. Not one you use anywhere else.');
        showToggle(a.row, a.input);
        const meter = el('span', 'ovl-meter', null, { 'data-score': '0', 'aria-live': 'polite' });
        meter.append(el('span', 'ovl-meterbar'), el('span', 'ovl-meterwords'));
        a.wrap.append(meter);
        const b = field('The same again', secretInput({ autocomplete: 'new-password', name: 'vault-password-again' }));
        const msg = el('p', 'ovl-msg', null, { 'aria-live': 'polite' });
        const go = el('button', 'ovl-btn is-primary', 'Make my vault', { type: 'submit' });
        a.input.addEventListener('input', () => { const s = score(a.input.value) || { n: 0, words: '' }; meter.dataset.score = String(s.n); meter.lastChild.textContent = s.words; });
        form.append(a.wrap, b.wrap, msg, go);
        // 12-13 (Codex's note #669: an account with no vault saw nothing of Bitwarden's apps): say they come next.
        const after = el('p', 'ovl-lead vault-next', "Then use it in Bitwarden's own apps too (the browser extension, the phone and desktop apps): turn on Bitwarden's apps in your vault once it is made.");
        form.addEventListener('submit', async (e) => {
            e.preventDefault();
            msg.classList.remove('is-bad'); msg.textContent = '';
            const s = score(a.input.value);
            if (!s) { msg.textContent = 'Reload this page, then make your vault.'; msg.classList.add('is-bad'); return; }
            if (s.n < 3) { msg.textContent = 'Make it longer: four words, or 16 characters or more.'; msg.classList.add('is-bad'); return; }
            if (a.input.value !== b.input.value) { msg.textContent = 'The two do not match.'; msg.classList.add('is-bad'); return; }
            const done = busy(go, 'Locking it with your password…');
            try {
                const iterations = V.DEFAULT_ITERATIONS;
                const mk = await V.makeMasterKey(a.input.value, st.salt, { iterations });
                const uk = V.makeUserKey();
                const out = await api('/api/v1/vault', { method: 'POST', json: { salt: st.salt, kdf: { type: 'pbkdf2-sha256', iterations }, protected_key: await V.protectUserKey(uk, mk), auth_hash: await V.authHash(mk, a.input.value) } });
                mk.fill(0);
                st.vault = out.vault; st.key = uk; touch();
                await sync();
                say('Your vault is ready.');
            } catch (err) { done(); msg.textContent = err.message; msg.classList.add('is-bad'); }
        });
        card.append(form, after);
        mount.append(card);
        a.input.focus({ preventScroll: true });
    }

    function drawUnlock() {
        const card = el('div', 'ovl-card vault-card');
        card.append(el('h2', 'ovl-cardtitle', 'Unlock your vault'), el('p', 'ovl-lead', 'Your vault password opens it on this device. It stays here.'));
        const form = el('form', 'ovl-form', null, { novalidate: true });
        // A hidden username field lets the browser's own password manager tell vaults apart.
        const user = el('input', null, null, { type: 'text', name: 'username', autocomplete: 'username', value: st.salt, hidden: true, tabindex: '-1', 'aria-hidden': 'true' });
        const a = field('Vault password', secretInput({ autocomplete: 'current-password', name: 'vault-password' }));
        showToggle(a.row, a.input);
        const msg = el('p', 'ovl-msg', null, { 'aria-live': 'polite' });
        const go = el('button', 'ovl-btn is-primary', 'Unlock', { type: 'submit' });
        form.append(user, a.wrap, msg, go);
        form.addEventListener('submit', async (e) => {
            e.preventDefault();
            msg.classList.remove('is-bad'); msg.textContent = '';
            if (!a.input.value) { msg.textContent = 'Type your vault password.'; msg.classList.add('is-bad'); return; }
            const done = busy(go, 'Unlocking…');
            try {
                st.key = await V.unlock(a.input.value, st.vault.salt, st.vault.kdf, st.vault.protected_key);
                touch();
                await sync();
            } catch (err) {
                done();
                msg.textContent = err.code === 'vault.wrong_password' ? 'That is not your vault password.' : err.message;
                msg.classList.add('is-bad'); a.input.select();
            }
        });
        card.append(form);
        mount.append(card);
        a.input.focus({ preventScroll: true });
    }

    const KINDS = [['all', 'All'], ['login', 'Logins'], ['codes', 'Codes'], ['note', 'Notes'], ['health', 'Health'], ['trash', 'Trash']];
    const issuesOf = (it) => (st.health && st.health.issues.get(it.row.id)) || null;
    function shown() {
        const q = st.search.trim().toLocaleLowerCase();
        return st.items.filter((it) => {
            const trashed = !!it.row.deleted_at;
            if (st.filter === 'trash' ? !trashed : trashed) return false;
            if (st.filter === 'login' && it.row.type !== 'login') return false;
            if (st.filter === 'note' && it.row.type !== 'note') return false;
            if (st.filter === 'codes' && !it.data.totp) return false;
            if (st.filter === 'health' && !issuesOf(it)) return false;
            if (!q) return true;
            const d = it.data;
            return [d.name, d.username, (d.uris || []).join(' '), d.notes].join(' ').toLocaleLowerCase().includes(q);
        }).sort((x, y) => String(x.data.name || hostOf((x.data.uris || [])[0]) || '').localeCompare(String(y.data.name || hostOf((y.data.uris || [])[0]) || '')));
    }
    function countOf(kind) {
        if (kind === 'health') return st.health ? st.health.total : 0;
        return st.items.filter((it) => (kind === 'trash' ? !!it.row.deleted_at : !it.row.deleted_at) && (kind === 'all' || kind === 'trash' || (kind === 'codes' ? !!it.data.totp : it.row.type === kind))).length;
    }

    function drawOpen() {
        const bar = el('div', 'vault-bar');
        const search = el('input', 'vault-search', null, { type: 'search', placeholder: 'Search your vault', 'aria-label': 'Search your vault', value: st.search, autocomplete: 'off' });
        search.addEventListener('input', () => { st.search = search.value; drawList(list); });
        const add = el('button', 'ovl-btn is-primary vault-add', 'Add', { type: 'button' });
        add.addEventListener('click', () => { dropSheet(); st.editing = { type: 'login', data: {} }; drawEditor(editor); editor.scrollIntoView({ block: 'nearest', behavior: 'smooth' }); });
        const lockBtn = el('button', 'ovl-btn is-quiet', 'Lock', { type: 'button' });
        lockBtn.addEventListener('click', () => lock('Your vault is locked.'));
        // Import: a Bitwarden JSON export, a CSV from any password manager, or authenticator otpauth:// links.
        const file = el('input', null, null, { type: 'file', accept: '.json,.csv,.txt,application/json,text/csv,text/plain', hidden: true, 'data-ov-native': '' });
        const imp = el('button', 'ovl-btn is-quiet', 'Import', { type: 'button', title: 'A Bitwarden JSON export, a CSV from any password manager, or authenticator otpauth:// links' });
        // One import at a time: a redraw while it runs (a sync) draws this button again, still busy.
        if (st.importing) { imp.disabled = true; imp.textContent = 'Importing…'; }
        imp.addEventListener('click', () => file.click());
        file.addEventListener('change', async () => {
            const f = file.files && file.files[0];
            file.value = '';
            if (!f || !P.parseImport || st.importing) return;
            const done = busy(imp, 'Reading…');
            st.importing = true;
            let n = 0, fresh = null;
            try {
                // A passwords.js cached from before (an hour at most) has no newRecords: ask for a reload, never import blind.
                if (!P.newRecords || !P.vaultRecord || !P.importSaid) throw new Error('Locker was updated. Reload the page and import again.');
                const parsed = P.parseImport(await f.text(), f.name, { notes: true });
                // Checked against the vault as it is now (plan 322): what is already in it is not saved again, so a second
                // try after a failure or a lost reply adds only the rest.
                await decryptAll(await api('/api/v1/vault/sync'));
                const existing = st.items.filter((it) => !it.row.deleted_at && !it.data.broken).map((it) => Object.assign({}, it.data, { kind: it.row.type, favorite: !!it.row.favorite }));
                const plan = P.newRecords(parsed.records, existing);
                fresh = plan.fresh;
                for (const r of fresh) {
                    imp.textContent = `Saving ${n + 1} of ${fresh.length}…`;
                    if (!st.key) throw new Error('Your vault locked before the import finished.');
                    const { kind, favorite, record } = P.vaultRecord(r);
                    await api('/api/v1/vault/items', { method: 'POST', json: { type: kind, favorite, data: await sealItem(kind, record) } });
                    n++;
                }
                st.importing = false;
                await sync();
                say(P.importSaid(parsed, n, plan.already));
            } catch (err) {
                st.importing = false;
                done();
                say(fresh && n ? `Saved ${n} of ${fresh.length}, then: ${err.message} Import the file again to add the rest.` : err.message, true);
                if (n && st.key) sync().catch(() => {});
                else if (st.key && !imp.isConnected) draw();   // redrawn while it ran: the new button is busy no more
            } finally { st.importing = false; }
        });
        bar.append(search, add, imp, lockBtn, file);
        const chips = el('div', 'vault-chips', null, { role: 'tablist', 'aria-label': 'Show' });
        for (const [k, label] of KINDS) {
            const n = countOf(k);
            // Health shows once there is a password to check, so "all good" can be seen too.
            if (k !== 'all' && k !== st.filter && !n && !(k === 'health' && st.health && st.health.checked)) continue;
            const c = el('button', 'vault-chip', null, { type: 'button', role: 'tab', 'aria-selected': String(st.filter === k) });
            c.append(el('span', null, label), el('span', 'vault-chip-n', String(n)));
            c.addEventListener('click', () => { st.filter = k; draw(); });
            chips.append(c);
        }
        const editor = el('div', 'vault-editor');
        const list = el('div', 'vault-list', null, { 'aria-live': 'polite' });
        mount.append(bar, chips, editor, list);
        if (st.editing) { if (st.sheet) dropSheet(); drawEditor(editor); }
        else if (st.sheet) drawSheet(editor);
        drawList(list);
        drawCoverage();
        drawOld();
        drawRegister();
        drawBitwarden();
    }

    // ── Bitwarden's own apps (plan §11 step 3b): the browser extension, the phone and desktop apps and the CLI, pointed
    // at this site. Off until you turn it on with your vault password (it lets an app sign in with that password). ──
    function drawBitwarden() {
        if (!st.vault) return;
        const on = !!st.vault.bitwarden_apps;
        const box = el('section', 'panel vault-bw');
        box.append(el('h2', null, "Bitwarden's apps"));
        if (on) {
            const how = el('ol', 'vault-bw-how');
            how.append(el('li', null, 'In the app, before signing in, choose Self-hosted (the server setting).'),
                el('li', null, `Server URL: ${location.origin}`),
                el('li', null, `Email: ${st.vault.salt}, and this vault's password.`));
            box.append(el('p', null, 'On: the browser extension, the phone and desktop apps and the command line can open this vault. Everything stays encrypted on your devices.'), how);
        } else {
            box.append(el('p', null, "Use Bitwarden's browser extension, phone and desktop apps with this vault. Off until you turn it on: it lets an app sign in with your vault password."));
        }
        const pw = secretInput({ autocomplete: 'current-password', 'aria-label': 'Your vault password' });
        const f = field('Your vault password', pw, on ? 'To turn it off. Apps signed in are signed out.' : 'To turn it on.');
        const go = el('button', on ? 'ovl-btn is-quiet' : 'ovl-btn is-primary', on ? 'Turn off' : 'Turn on', { type: 'button' });
        const form = el('form', 'vault-bw-form');
        form.append(f.wrap, go);
        form.addEventListener('submit', (e) => { e.preventDefault(); go.click(); });
        go.addEventListener('click', async () => {
            if (!pw.value) { pw.focus(); return; }
            const done = busy(go, on ? 'Turning off…' : 'Turning on…');
            try {
                const mk = await V.makeMasterKey(pw.value, st.vault.salt, st.vault.kdf);
                const out = await api('/api/v1/vault/bitwarden', { method: 'PUT', json: { on: !on, auth_hash: await V.authHash(mk, pw.value) } });
                pw.value = '';
                st.vault = Object.assign({}, st.vault, out.vault);
                say(on ? "Bitwarden's apps are off and signed out." : "Bitwarden's apps can open this vault now.");
                draw();
            } catch (err) { done(); say(err.code === 'vault.wrong_password' ? 'That is not this vault\'s password.' : err.message, true); }
        });
        box.append(form);
        mount.append(box);
    }

    function drawList(list) {
        list.replaceChildren();
        const items = shown();
        if (st.filter === 'health') list.append(el('p', 'vault-health-sum', H.summary(st.health)));
        if (!items.length) {
            if (st.filter === 'health' && !st.search) return;
            const empty = !st.items.some((it) => !it.row.deleted_at);
            list.append(el('p', 'empty', st.filter === 'trash' ? 'The trash is empty. Things you delete wait here 30 days.' : st.search ? 'Nothing matches that.' : empty ? 'Nothing here yet. Add your first login, or move your older ones in below.' : 'Nothing of this kind yet.'));
            return;
        }
        for (const it of items) list.append(row(it));
    }

    function row(it) {
        const d = it.data, type = it.row.type;
        const site = (d.uris || [])[0] || '';
        const host = hostOf(site);
        const title = d.name || host || (type === 'note' ? 'A note' : 'A login');
        const r = el('article', 'vault-row');
        const mark = el('span', 'login-mark', (title || '?').slice(0, 1).toUpperCase(), { 'aria-hidden': 'true' });
        const body = el('div', 'login-body');
        body.append(el('h3', null, title));
        if (type === 'login') body.append(el('p', null, d.username || (host && d.name ? host : 'No username')));
        else body.append(el('p', null, 'Note'));
        if (st.filter === 'health' && issuesOf(it)) body.append(el('p', 'vault-issue', H.words(issuesOf(it))));
        if (d.totp && !it.row.deleted_at) {
            const code = el('p', 'login-code', 'Code · …', { 'data-totp': d.totp });
            body.append(code);
            tick(code);
        }
        // The one thing people come for sits beside the name; the rest is one compact row under it.
        const acts = el('div', 'vault-acts');
        let quick = null;
        const act = (label, fn, cls) => {
            const b = el('button', cls === 'primary' ? 'vault-quick primary' : cls || null, label, { type: 'button' });
            b.addEventListener('click', () => fn(b));
            if (cls === 'primary' && !quick) quick = b; else acts.append(b);
            return b;
        };
        if (it.row.deleted_at) {
            act('Restore', async (b) => { const done = busy(b, 'Restoring…'); try { await api(`/api/v1/vault/items/${it.row.id}/restore`, { method: 'POST' }); await sync(); say('Restored.'); } catch (e) { done(); say(e.message, true); } }, 'primary');
            act('Delete forever', async (b) => {
                if (b.dataset.sure !== '1') { b.dataset.sure = '1'; b.textContent = 'Delete it for good?'; setTimeout(() => { b.dataset.sure = ''; b.textContent = 'Delete forever'; }, 4000); return; }
                const done = busy(b, 'Deleting…');
                try { await api(`/api/v1/vault/items/${it.row.id}?forever=1`, { method: 'DELETE' }); await sync(); say('Deleted for good.'); } catch (e) { done(); say(e.message, true); }
            });
        } else {
            if (type === 'login' && d.username) act('Copy username', () => copy(d.username, 'Username'));
            if (type === 'login' && d.password) act('Copy password', () => copy(d.password, 'Password'), 'primary');
            if (d.totp) act('Copy code', async () => { const c = await codeOf(d.totp); if (c) copy(c.code, 'Code'); else say('This two-factor secret is not valid.', true); });
            if (type === 'note' && d.notes) act('Copy note', () => copy(d.notes, 'Note'), 'primary');
            if (site && host) { const a = el('a', 'button', 'Open', { href: site, target: '_blank', rel: 'noopener noreferrer' }); acts.append(a); }
            if (S && S.sheetOf(d, type)) {
                act('Paper sheet', () => {
                    st.editing = null; dropSheet(); st.sheet = { id: it.row.id }; draw();
                    const v = st.sheetView;
                    if (v) { v.panel.scrollIntoView({ block: 'nearest', behavior: 'smooth' }); v.pw.focus({ preventScroll: true }); }
                }).setAttribute('data-sheet', String(it.row.id));
            }
            act('Edit', () => { dropSheet(); edit(it); });
        }
        r.append(mark, body);
        if (quick) r.append(quick);
        if (acts.children.length) r.append(acts);
        return r;
    }

    // Opens the editor on one item. Each caller withdraws the paper sheet first (dropSheet), as Add and Lock do.
    function edit(it) {
        st.editing = { id: it.row.id, revision: it.row.revision, type: it.row.type, data: Object.assign({}, it.data) }; draw();
        const ed = mount.querySelector('.vault-editor'); if (ed) ed.scrollIntoView({ block: 'nearest', behavior: 'smooth' });
    }

    // ── the second hardware key (plan 321): what is on the first key, and what is left to copy, most important first ──
    // Only names and marks: never a code, secret or password. Shown once a login is marked on the first key.
    function drawCoverage() {
        if (!HK) return;
        const c = HK.coverage(st.items);
        if (!c.onFirst) return;
        const box = el('section', 'panel vault-keys', null, { 'aria-label': 'Second hardware key' });
        box.append(el('h2', null, 'Second hardware key'),
            el('p', null, `${c.confirmed} of ${c.onFirst} on the first key are confirmed on the second. ${c.pending} copying, ${c.notStarted} not started.`));
        if (c.unreadable) box.append(el('p', 'warning', `${c.unreadable} login${c.unreadable === 1 ? '' : 's'} could not be opened in full on this device, so ${c.unreadable === 1 ? 'it is' : 'they are'} not counted.`));
        if (c.left.length) {
            const list = el('ol', 'vault-keys-left');
            for (const x of c.left) {
                const li = el('li');
                const words = el('span', null, x.title);
                words.append(el('small', null, ` ${HK.label(x.priority)} · ${x.second === 'pending' ? 'Copying' : 'Not started'}`));
                const it = st.items.find((i) => i.row.id === x.id);
                const b = el('button', null, 'Edit', { type: 'button', 'aria-label': `Edit ${x.title}` });
                b.addEventListener('click', () => { if (!it) return; dropSheet(); edit(it); });
                li.append(words, b);
                list.append(li);
            }
            box.append(list);
        } else box.append(el('p', null, 'Every one is confirmed on the second key.'));
        box.append(el('p', 'vault-keys-rule', 'The first key keeps every entry, before and after the copy. Mark one confirmed only once a code from the second key worked.'));
        mount.append(box);
    }

    /** The current code and the seconds it has left, or null for a secret that is not valid. */
    async function codeOf(secret) {
        if (!P.totp || !P.totpParams) return null;
        try {
            const period = P.totpParams(secret).period || 30;
            return { code: await P.totp(secret), seconds: period - (Math.floor(Date.now() / 1000) % period) };
        } catch { return null; }
    }
    async function tick(node) {
        if (!node.isConnected && node.dataset.started) return;
        node.dataset.started = '1';
        const c = await codeOf(node.dataset.totp);
        node.textContent = c ? `Code · ${c.code.replace(/^(\d{3})(\d{3})$/, '$1 $2')} · ${c.seconds}s` : 'Code · this two-factor secret is not valid';
    }
    setInterval(() => { if (st.key) mount.querySelectorAll('.login-code').forEach((n) => tick(n)); }, 1000);

    function drawEditor(box) {
        box.replaceChildren();
        const ed = st.editing;
        if (!ed) return;
        const form = el('form', 'panel vault-form', null, { novalidate: true });
        form.append(el('h2', null, ed.id ? 'Edit' : 'Add to your vault'));
        if (!ed.id) {
            const kinds = el('div', 'vault-chips', null, { role: 'radiogroup', 'aria-label': 'Kind' });
            for (const [k, label] of [['login', 'Login'], ['note', 'Note']]) {
                const c = el('button', 'vault-chip', label, { type: 'button', role: 'radio', 'aria-checked': String(ed.type === k) });
                c.addEventListener('click', () => { ed.type = k; drawEditor(box); });
                kinds.append(c);
            }
            form.append(kinds);
        }
        const d = ed.data;
        // Opened only in part (or not at all: the placeholder name): shown, and can go to the trash, never saved over.
        const unread = !!(d.broken || d.partial);
        if (unread) form.append(el('p', 'warning', UNREAD));
        const name = field('Name', el('input', 'ovl-input', null, { name: 'name', value: d.name || '', autocomplete: 'off', placeholder: ed.type === 'note' ? 'Wi-Fi at home' : 'Example' }));
        form.append(name.wrap);
        let site, user, pass, totp;
        if (ed.type === 'login') {
            const more = Math.max(0, (d.uris || []).length - 1);
            site = field('Website', el('input', 'ovl-input', null, { name: 'site', type: 'url', inputmode: 'url', value: (d.uris || [])[0] || '', placeholder: 'https://example.com', autocomplete: 'off' }),
                more ? `${more === 1 ? 'Its other website stays' : `Its ${more} other websites stay`} as they are.` : undefined);
            user = field('Username or email', el('input', 'ovl-input', null, { name: 'username', value: d.username || '', autocomplete: 'off', autocapitalize: 'off', spellcheck: 'false' }));
            pass = field('Password', secretInput({ name: 'password', autocomplete: 'new-password', value: d.password || '' }));
            showToggle(pass.row, pass.input);
            const gen = el('button', 'ovl-iconbtn is-small', 'New', { type: 'button', 'aria-label': 'Make a new strong password' });
            gen.addEventListener('click', () => { pass.input.value = generate(); pass.input.type = 'text'; });
            pass.row.append(gen);
            totp = field('Two-factor secret', el('input', 'ovl-input', null, { name: 'totp', value: d.totp || '', autocomplete: 'off', spellcheck: 'false', placeholder: 'Optional: a secret or an otpauth:// link' }), 'Locker shows the six-digit codes, so it can be your authenticator.');
            form.append(site.wrap, user.wrap, pass.wrap, totp.wrap);
        }
        // The hardware key marks (hardware-keys.js); they are Bitwarden custom fields, encrypted with the rest.
        const before = HK ? HK.read(d) : null;
        let keys = null;
        if (HK && ed.type === 'login') {
            keys = el('details', 'vault-keys-edit');
            if (before.first) keys.open = true;
            keys.append(el('summary', null, 'Hardware keys'));
            const first = el('input', null, null, { type: 'checkbox', name: 'key1', checked: before.first });
            const firstLabel = el('label', 'vault-check'); firstLabel.append(first, el('span', null, 'On the first key'));
            const pick = (name, options, value) => { const s = el('select', 'ovl-input', null, { name }); for (const [v, t] of options) s.append(new Option(t, v, false, v === value)); return s; };
            const second = field('Second key', pick('key2', [['', 'Not started'], ['pending', 'Copying'], ['confirmed', 'Confirmed: a code from it worked']], before.second));
            const priority = field('Priority', pick('keyPriority', [['', 'No priority']].concat(HK.PRIORITIES), before.priority));
            keys.append(firstLabel, second.wrap, priority.wrap);
            keys.marks = () => ({ first: first.checked, second: second.input.value, priority: priority.input.value });
            form.append(keys);
        }
        const notes = el('textarea', 'ovl-input', null, { name: 'notes', rows: ed.type === 'note' ? '6' : '3' });
        notes.value = d.notes || '';
        form.append(field(ed.type === 'note' ? 'Note' : 'Notes', notes).wrap);
        const msg = el('p', 'ovl-msg', null, { 'aria-live': 'polite' });
        const acts = el('div', 'actions');
        const save = el('button', 'primary', 'Save', { type: 'submit' });
        const cancel = el('button', null, 'Cancel', { type: 'button' });
        cancel.addEventListener('click', () => { st.editing = null; draw(); });
        acts.append(save, cancel);
        if (ed.id) {
            const trash = el('button', 'vault-trash', 'Move to trash', { type: 'button' });
            trash.addEventListener('click', async () => {
                // An entry on the first key stays in the list of what that key holds: ask once more before it goes.
                if (before && before.first && trash.dataset.sure !== '1') { trash.dataset.sure = '1'; trash.textContent = 'It is on the first key. Trash it anyway?'; setTimeout(() => { trash.dataset.sure = ''; trash.textContent = 'Move to trash'; }, 4000); return; }
                const done = busy(trash, 'Moving…');
                try { await api(`/api/v1/vault/items/${ed.id}`, { method: 'DELETE' }); st.editing = null; await sync(); say('In the trash for 30 days.'); } catch (e) { done(); say(e.message, true); }
            });
            acts.append(trash);
        }
        form.append(msg, acts);
        form.addEventListener('submit', async (e) => {
            e.preventDefault();
            msg.textContent = ''; msg.classList.remove('is-bad');
            if (unread) { msg.textContent = UNREAD; msg.classList.add('is-bad'); return; }
            // What the form does not show is kept as it was: the re-prompt, and every website after the first with its
            // match rule (Bitwarden's apps and an import give a login several, the form edits the first).
            const record = { v: 1, name: name.input.value.trim(), notes: notes.value, reprompt: d.reprompt === 1 ? 1 : 0 };
            if (ed.type === 'login') {
                let uri = site.input.value.trim();
                const had = Array.isArray(d.uris) ? d.uris : [], rules = Array.isArray(d.matches) ? d.matches : [];
                if (uri && uri !== had[0] && !/^[a-z][a-z0-9+.-]*:/i.test(uri)) uri = 'https://' + uri;
                if (uri && uri !== had[0] && !hostOf(uri)) { msg.textContent = 'That website address does not look right.'; msg.classList.add('is-bad'); return; }
                const rule = (i) => (rules[i] === undefined ? null : rules[i]);
                const rest = had.slice(1), restRules = rest.map((x, i) => rule(i + 1));
                const uris = uri ? [uri, ...rest] : rest, matches = uri ? [had.length ? rule(0) : null, ...restRules] : restRules;
                Object.assign(record, { uris, matches, username: user.input.value.trim(), password: pass.input.value, totp: totp.input.value.trim() });
                if (!record.name && !uris.length) { msg.textContent = 'Give it a name or a website.'; msg.classList.add('is-bad'); return; }
            } else if (!record.name && !record.notes.trim()) { msg.textContent = 'Write something first.'; msg.classList.add('is-bad'); return; }
            if (keys) {
                const marks = keys.marks(), why = HK.check(before, marks, d);
                if (why) { msg.textContent = why; msg.classList.add('is-bad'); keys.open = true; return; }
                record.fields = HK.write(d, marks);
            } else if (Array.isArray(d.fields)) record.fields = d.fields;
            // The form shows no card, identity or SSH key fields (Bitwarden's apps make those): they go back as they came.
            for (const k of ['card', 'identity', 'sshKey']) if (d[k] && typeof d[k] === 'object') record[k] = d[k];
            const done = busy(save, 'Saving…');
            try {
                const data = await sealItem(ed.type, record);
                if (ed.id) await api(`/api/v1/vault/items/${ed.id}`, { method: 'PUT', json: { data, revision: ed.revision } });
                else await api('/api/v1/vault/items', { method: 'POST', json: { type: ed.type, data } });
                st.editing = null;
                await sync();
                say('Saved.');
            } catch (err) {
                done();
                if (err.code === 'vault.item.stale' && err.body && err.body.item) {
                    // Changed on another device: show the newer copy to edit from.
                    try { ed.data = await openItem(err.body.item.data); ed.revision = err.body.item.revision; } catch { /* keep */ }
                    drawEditor(box);
                    say('This changed on another device. Here is the newer copy; make your change again.', true);
                    return;
                }
                msg.textContent = err.message; msg.classList.add('is-bad');
            }
        });
        box.append(form);
        name.input.focus({ preventScroll: true });
    }

    // ── a private paper sheet (plan 394): a preview only you see, then your vault password approves one print ──
    // The sheet holds this item's secrets, so it is not the account register. Pressing the browser's Print on the preview
    // prints nothing of it (locker.css); only an approved copy, removed after printing, reaches the printer.
    function dropSheet() {
        st.sheet = null; st.sheetView = null;
        if (sheetGate) sheetGate.reset();
        document.querySelectorAll('.paper-print').forEach((n) => n.remove());
    }
    function closeSheet() {
        const id = st.sheet && st.sheet.id;
        dropSheet();
        draw();
        const back = [...mount.querySelectorAll('button[data-sheet]')].find((b) => b.getAttribute('data-sheet') === String(id));
        if (back) back.focus({ preventScroll: true });
    }
    function drawSheet(box) {
        box.replaceChildren();
        const it = st.items.find((x) => x.row.id === st.sheet.id && !x.row.deleted_at);
        const sheet = it && S.sheetOf(it.data, it.row.type);
        if (!sheet) { dropSheet(); return; }
        // The same item, unchanged, still the gate's preview: the same panel comes back (what was typed, where focus was).
        const sig = JSON.stringify(sheet), was = st.sheetView;
        if (was && was.id === st.sheet.id && was.sig === sig && sheetGate.current() === was.token) { box.append(was.panel); return; }
        const view = { id: st.sheet.id, sig, token: sheetGate.preview(sheet) };
        const panel = el('section', 'panel vault-sheet', null, { 'aria-label': 'Private paper sheet' });
        const preview = el('div', 'vault-sheet-preview');
        preview.append(S.render(document, sheet));
        const pw = secretInput({ autocomplete: 'current-password', name: 'vault-password', 'data-focus': 'password' });
        const f = field('Your vault password', pw, 'Approves printing this sheet once.');
        const go = el('button', 'primary', 'Approve and print', { type: 'submit', 'data-focus': 'approve' });
        const close = el('button', null, 'Close', { type: 'button', 'data-focus': 'close' });
        close.addEventListener('click', closeSheet);
        panel.addEventListener('keydown', (e) => { if (e.key === 'Escape' && !e.defaultPrevented) { e.preventDefault(); closeSheet(); } });
        const msg = el('p', 'ovl-msg', null, { 'aria-live': 'polite' });
        const form = el('form', 'vault-bw-form vault-sheet-form', null, { novalidate: true });
        form.append(f.wrap, go, close);
        form.addEventListener('submit', async (e) => {
            e.preventDefault();
            msg.textContent = ''; msg.classList.remove('is-bad');
            if (!pw.value) { pw.focus(); return; }
            const done = busy(go, 'Checking…');
            let ok = false;
            try {
                (await V.unlock(pw.value, st.vault.salt, st.vault.kdf, st.vault.protected_key)).fill(0);
                pw.value = '';
                // Only this panel's preview, if it is still the one on screen: a lock, a close or a changed item withdrew it.
                sheetGate.approve(view.token);
                sheetGate.print(printSheet);
                ok = true;
                say('Sent to print. Another copy needs your approval again.');
            } catch (err) {
                if (err.code === 'sheet.stale' && st.sheetView && st.sheetView !== view) say('This item changed while you approved it. Look at the new preview, then approve again.', true);
                msg.textContent = err.code === 'vault.wrong_password' ? 'That is not your vault password.' : err.message;
                msg.classList.add('is-bad');
            }
            done();
            if (panel.isConnected && !panel.contains(document.activeElement)) (ok ? go : pw).focus({ preventScroll: true });
        });
        panel.append(el('h2', null, 'Private paper sheet'),
            el('p', 'vault-sheet-lead', 'Only you see this preview. It shows secrets, so nothing prints until you approve it with your vault password.'),
            preview, form, msg);
        Object.assign(view, { panel, pw });
        st.sheetView = view;
        box.append(panel);
    }
    function printSheet(sheet) { printCopy(S.render(document, sheet)); }
    // The one way to the printer: only this copy prints (locker.css), and it is gone once printing is done.
    function printCopy(node) {
        document.querySelectorAll('.paper-print').forEach((n) => n.remove());
        const copy = el('div', 'paper-print');
        copy.append(node);
        document.body.append(copy);
        const gone = () => { copy.remove(); removeEventListener('afterprint', gone); };
        addEventListener('afterprint', gone);
        window.print();
    }

    // ── the account register (plan 394): every login's site, username and two-factor, never a secret ──
    // It holds no secret (account-register.js), so it has its own Print button and no approval step.
    function drawRegister() {
        if (!R) return;
        const rows = R.rowsOf(st.items), missing = R.unopened(st.items);
        if (!rows.length && !missing) return;
        const box = el('section', 'panel vault-register', null, { 'aria-label': 'Account list' });
        // A login this device could not open is not a row: the list says it is missing rather than claim to be all of them.
        const which = missing ? `${rows.length} of your ${rows.length + missing} logins` : `All ${rows.length} login${rows.length === 1 ? '' : 's'}`;
        box.append(el('h2', null, 'Account list'),
            el('p', null, `${which}: the site, the username and whether it has two-factor. No passwords, codes or notes, so it is safe to print.${missing ? ` ${R.missingLine(missing)}` : ''}`));
        const acts = el('div', 'actions');
        const show = el('button', null, st.registerOpen ? 'Hide list' : 'Show list', { type: 'button', 'aria-expanded': String(st.registerOpen), 'aria-controls': 'vault-register-view' });
        const print = el('button', 'primary', 'Print list', { type: 'button', 'data-register-print': '' });
        const view = el('div', 'vault-register-view', null, { id: 'vault-register-view', hidden: !st.registerOpen });
        if (st.registerOpen) view.append(R.render(document, rows, { unopened: missing }));
        show.addEventListener('click', () => {
            st.registerOpen = !st.registerOpen;
            show.textContent = st.registerOpen ? 'Hide list' : 'Show list';
            show.setAttribute('aria-expanded', String(st.registerOpen));
            view.replaceChildren();
            if (st.registerOpen) view.append(R.render(document, R.rowsOf(st.items), { unopened: R.unopened(st.items) }));
            view.hidden = !st.registerOpen;
        });
        print.addEventListener('click', () => printCopy(R.render(document, R.rowsOf(st.items), { date: new Date().toLocaleDateString(), unopened: R.unopened(st.items) })));
        acts.append(print, show);
        box.append(acts, view);
        mount.append(box);
    }

    // ── logins saved before the vault ────────────────────────────────────────
    async function loadOld() {
        try {
            let out = await api('/api/v1/files'), all = out.items || [], cursor = out.next_cursor;
            while (cursor && (out.items || []).length === 100) { out = await api(`/api/v1/files?before=${encodeURIComponent(cursor)}`); all = all.concat(out.items || []); cursor = out.next_cursor; }
            st.old = all.filter((i) => i.kind === 'login');
        } catch { st.old = []; }
    }
    async function readOld(id) {
        const r = await fetch(`/api/v1/files/${id}/content`, { credentials: 'same-origin' });
        if (!r.ok) throw new Error('An older login could not be opened.');
        const opened = await window.LockerPayload.unpack(await L.openStream(r.body));
        const data = JSON.parse(new TextDecoder().decode(await new Response(opened.stream).arrayBuffer()));
        if (!data || typeof data.password !== 'string') throw new Error('An older login has contents Locker does not know.');
        return data;
    }
    function drawOld() {
        if (!st.old.length || !L) return;
        const box = el('section', 'panel vault-old');
        box.append(el('h2', null, `Move your ${st.old.length} older login${st.old.length === 1 ? '' : 's'} in`),
            el('p', null, 'They were saved before the vault, locked with your Locker keys. Moving them opens each one here, saves it into your vault, then removes the old copy.'));
        const go = el('button', 'primary', 'Move them in', { type: 'button' });
        const status = el('p', 'vault-old-status', null, { role: 'status' });
        go.addEventListener('click', async () => {
            const done = busy(go, 'Unlocking your Locker keys…');
            try {
                await L.ensure();
                const moved = [];
                for (const [i, item] of st.old.entries()) {
                    go.textContent = `Moving ${i + 1} of ${st.old.length}…`;
                    const d = await readOld(item.id);
                    const record = { v: 1, name: d.name || '', uris: d.site ? [d.site] : [], username: d.username || '', password: d.password || '', totp: d.totp || '', notes: d.notes || '' };
                    await api('/api/v1/vault/items', { method: 'POST', json: { type: 'login', data: await sealItem('login', record) } });
                    moved.push(item.id);
                }
                // Only once every one is safely in the vault do the old copies go.
                for (const id of moved) await api(`/api/v1/files/${id}`, { method: 'DELETE' }).catch(() => {});
                st.old = [];
                await sync();
                say(`Moved ${moved.length} login${moved.length === 1 ? '' : 's'} into your vault.`);
            } catch (err) { done(); status.textContent = err.message; }
        });
        box.append(go, status);
        mount.append(box);
    }

    // ── start ────────────────────────────────────────────────────────────────
    (async function start() {
        st.vault = undefined; draw();
        try {
            const [who, me, v] = await Promise.all([
                fetch('/auth/me', { credentials: 'same-origin', headers: { Accept: 'application/json' } }).then((r) => (r.ok ? r.json() : null)).catch(() => null),
                api('/api/v1/me').catch(() => null),
                api('/api/v1/vault'),
            ]);
            const u = who && who.user;
            const name = u && (u.username || u.preferred_username);
            st.salt = String(name ? `${name}@openvibe.network` : `${(me && me.subject) || 'you'}@openvibe.network`).toLowerCase();
            st.vault = v.vault;
            await loadOld();
            draw();
        } catch (err) {
            mount.replaceChildren(el('p', 'warning', err.status === 401 ? 'Sign in to open your vault.' : err.message));
        }
    })();
})();
