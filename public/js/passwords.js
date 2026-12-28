(function (root) {
    'use strict';
    function parseCsv(text) {
        const rows = []; let row = [], field = '', quoted = false;
        for (let i = 0; i < text.length; i++) { const c = text[i]; if (quoted) { if (c === '"' && text[i + 1] === '"') { field += '"'; i++; } else if (c === '"') quoted = false; else field += c; }
            else if (c === '"') quoted = true; else if (c === ',') { row.push(field); field = ''; } else if (c === '\n' || c === '\r') { if (c === '\r' && text[i + 1] === '\n') i++; row.push(field); rows.push(row); row = []; field = ''; } else field += c; }
        if (quoted) throw new Error('CSV has an unclosed quoted field.'); if (field || row.length) { row.push(field); rows.push(row); } return rows.filter((r) => r.some(Boolean));
    }
    function normalizeOrigin(value) { const url = new URL(value); if (!['http:', 'https:'].includes(url.protocol) || url.username || url.password) throw new Error('Use a valid website URL.'); return url.origin; }
    async function breachRange(password) {
        const digest = new Uint8Array(await crypto.subtle.digest('SHA-1', new TextEncoder().encode(password)));
        const hash = [...digest].map((b) => b.toString(16).padStart(2, '0')).join('').toUpperCase();
        return { prefix: hash.slice(0, 5), suffix: hash.slice(5) };
    }
    // A bare Base32 secret, or an otpauth://totp/ link as authenticator QR codes and most exports carry it.
    function totpParams(value) {
        const raw = String(value || '').trim();
        if (!/^otpauth:\/\//i.test(raw)) return { secret: raw, algorithm: 'SHA-1', digits: 6, period: 30 };
        const url = new URL(raw); const p = url.searchParams;
        if (url.hostname.toLowerCase() !== 'totp') throw new Error('Only time-based (TOTP) codes are supported.');
        const algorithm = { SHA1: 'SHA-1', SHA256: 'SHA-256', SHA512: 'SHA-512' }[(p.get('algorithm') || 'SHA1').toUpperCase().replace('-', '')];
        const digits = Number(p.get('digits') || 6), period = Number(p.get('period') || 30);
        if (!algorithm || ![6, 7, 8].includes(digits) || !Number.isInteger(period) || period < 1 || period > 300) throw new Error('This TOTP link uses settings Locker does not support.');
        return { secret: p.get('secret') || '', algorithm, digits, period };
    }
    // A site from an import file: a bare host gets https://; anything that is not a web origin is skipped (null).
    function importOrigin(value) {
        const raw = String(value || '').trim(); if (!raw) return null;
        try { return normalizeOrigin(/^[a-z][a-z0-9+.-]*:\/\//i.test(raw) ? raw : `https://${raw}`); } catch { return null; }
    }
    async function totp(value, now = Date.now()) {
        const { secret, algorithm, digits, period } = totpParams(value);
        const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'; let bits = '', bytes = [];
        for (const c of secret.toUpperCase().replace(/[\s=-]/g, '')) { const v = alphabet.indexOf(c); if (v < 0) throw new Error('The TOTP secret is not valid Base32.'); bits += v.toString(2).padStart(5, '0'); }
        for (let i = 0; i + 8 <= bits.length; i += 8) bytes.push(parseInt(bits.slice(i, i + 8), 2));
        if (!bytes.length) throw new Error('The TOTP secret is empty.');
        const counter = BigInt(Math.floor(now / (period * 1000))); const msg = new Uint8Array(8); new DataView(msg.buffer).setBigUint64(0, counter);
        const key = await crypto.subtle.importKey('raw', new Uint8Array(bytes), { name: 'HMAC', hash: algorithm }, false, ['sign']); const mac = new Uint8Array(await crypto.subtle.sign('HMAC', key, msg));
        const off = mac.at(-1) & 15; const code = ((mac[off] & 127) << 24 | mac[off + 1] << 16 | mac[off + 2] << 8 | mac[off + 3]) % 10 ** digits; return String(code).padStart(digits, '0');
    }
    // One importer for every format a vault moves in from (12-05, the owner: Locker should replace Bitwarden; his vault moves
    // first). Returns { format, records, skipped, left }; a record is
    //   { kind: 'login' | 'note', name, site, uris, matches, username, password, totp, notes, favorite, reprompt }
    // (site is the first of uris with the default rule; matches[i] is uris[i]'s Bitwarden match rule or null for the default; reprompt 1 asks
    // for the vault password again before the item is used). Plan 322: an import is exact, so nothing it can hold is
    // dropped on the way in, least of all a restriction: a website marked Never, an exact or starts-with rule, a re-prompt.
    //   Bitwarden JSON (unencrypted export): logins with every website, secure notes, favourites, notes and TOTP; cards,
    //     identities and SSH keys are counted in left (Locker does not hold them yet), never half-imported; an encrypted
    //     export is refused.
    //   CSV (Bitwarden, Chrome, Firefox, 1Password, LastPass headers): Bitwarden's own (login_password) with its type,
    //     favorite, reprompt and several login_uri; any other CSV is logins only, whatever a column named type says.
    //   A list of otpauth:// links (what authenticator apps export): one authenticator entry each, named by issuer.
    // Notes come back only to a caller that asks ({ notes: true }, vault-app.js): a vault-app.js cached from before this
    // (an hour at most) saves every record as a login, so to it a secure note stays a skipped row, as it always was.
    const KEEPS = { 1: 'login', 2: 'note' }, LEFT = { 3: 'card', 4: 'identity', 5: 'ssh_key' };
    // Bitwarden's URI match rules: 0 base domain, 1 host, 2 starts with, 3 exact, 4 regular expression, 5 never. The
    // default (null, 0, 1) reads only the site, so that URI comes in as its origin; the others read the whole text
    // (and Never excludes it), so that URI comes in exactly as written, rule and all.
    const matchOf = (m) => (Number.isInteger(m) && m >= 0 && m <= 5 ? m : null);
    const WHOLE = [2, 3, 4, 5];
    function webUris(list) {
        const uris = [], matches = [];
        for (const e of list) {
            const u = e && typeof e === 'object' ? e.uri : e, match = matchOf(e && typeof e === 'object' ? e.match : null);
            const o = WHOLE.includes(match) ? String(u || '').trim() || null : importOrigin(u);
            if (!o || uris.some((x, i) => x === o && matches[i] === match)) continue;
            uris.push(o); matches.push(match);
        }
        return { uris, matches };
    }
    function makeRecord(kind, f) {
        const { uris, matches } = kind === 'login' ? webUris(f.uris || []) : { uris: [], matches: [] };
        // site is for a reader of one website only (app.js's old login list, a vault-app.js cached from before), which
        // writes it with the default rule: so it is the first website the default rule reads, never one marked Never.
        const site = uris.find((u, i) => !WHOLE.includes(matches[i])) || '';
        const r = { kind, name: String(f.name || ''), site, uris, matches, username: '', password: '', totp: '', notes: String(f.notes || ''), favorite: !!f.favorite, reprompt: f.reprompt === 1 ? 1 : 0 };
        if (kind === 'login') Object.assign(r, { username: String(f.username || ''), password: String(f.password || ''), totp: String(f.totp || '') });
        return r;
    }
    const worth = (r) => (r.kind === 'note' ? !!(r.name || r.notes.trim()) : !!(r.password || r.totp || r.username));
    function parseImport(text, filename = '', opts = {}) {
        const notes = !!(opts && opts.notes);
        const t = String(text || '').trim();
        if (t.startsWith('{')) {
            const doc = JSON.parse(t);
            if (doc.encrypted === true) throw new Error('This Bitwarden export is encrypted: export it again as "JSON" (not encrypted) and import that.');
            if (!Array.isArray(doc.items)) throw new Error('This JSON has no items: export your vault from Bitwarden as JSON.');
            const records = []; let skipped = 0; const left = {};
            for (const it of doc.items) {
                const kind = it && KEEPS[it.type] && (KEEPS[it.type] !== 'note' || notes) ? KEEPS[it.type] : null;
                if (!kind) { skipped++; if (it && LEFT[it.type]) left[LEFT[it.type]] = (left[LEFT[it.type]] || 0) + 1; continue; }
                const l = (kind === 'login' && it.login) || {};
                const r = makeRecord(kind, { name: it.name, notes: it.notes, favorite: it.favorite === true, reprompt: it.reprompt, username: l.username, password: l.password, totp: l.totp,
                    uris: Array.isArray(l.uris) ? l.uris.map((u) => (u ? { uri: u.uri, match: u.match } : null)) : [] });
                if (worth(r)) records.push(r); else skipped++;
            }
            return { format: 'bitwarden', records, skipped, left };
        }
        if (/^otpauth:\/\//m.test(t)) {
            const records = []; let skipped = 0;
            for (const line of t.split(/\r?\n/).map((x) => x.trim()).filter(Boolean)) {
                if (!line.startsWith('otpauth://')) { skipped++; continue; }
                let u; try { u = new URL(line); } catch { skipped++; continue; }
                const label = decodeURIComponent(u.pathname.replace(/^\/+/, '')).replace(/^totp\//, '');
                const issuer = u.searchParams.get('issuer') || label.split(':')[0] || 'Authenticator';
                records.push(makeRecord('login', { name: issuer, username: label.includes(':') ? label.split(':').slice(1).join(':').trim() : '', totp: line }));
            }
            return { format: 'otpauth', records, skipped, left: {} };
        }
        const rows = parseCsv(t); const headers = (rows.shift() || []).map((x) => String(x).toLowerCase());
        const col = (...names) => headers.findIndex((h) => names.includes(h));
        const siteCol = col('url', 'login_uri', 'website', 'hostname'), userCol = col('username', 'login_username'), passCol = col('password', 'login_password'),
            totpCol = col('totp', 'login_totp', 'otpauth', 'one-time password', 'otp'), noteCol = col('notes', 'note', 'extra', 'comments'), nameCol = col('name', 'title'),
            favCol = col('favorite');
        if (passCol < 0) throw new Error('This file is not a password export we know: export JSON from Bitwarden, or a CSV with URL and password columns.');
        const at = (row, c) => (c >= 0 ? row[c] || '' : '');
        // Only Bitwarden's own CSV (its login_* columns) says what kind a row is; in another manager's CSV a column named
        // type means something else, and every row is a login, as it always was.
        const bitwarden = headers.includes('login_password');
        const typeCol = bitwarden ? col('type') : -1, repromptCol = bitwarden ? col('reprompt') : -1;
        // Bitwarden's CSV puts every website of a login in login_uri, joined by commas, with or without a scheme
        // ("https://a.example/x,b.example"). A piece that is neither a URI nor a host name is the rest of the one before
        // it (a comma inside a query), not a website of its own.
        const HOSTLIKE = /^([a-z][a-z0-9+.-]*:\/\/|localhost(?=$|[:/?#])|[a-z0-9-]+(\.[a-z0-9-]+)+(?=$|[:/?#]))/i;
        const sites = (v) => {
            if (headers[siteCol] !== 'login_uri') return [v];
            const out = [];
            for (const piece of v.split(',')) {
                if (out.length && !HOSTLIKE.test(piece.trim())) out[out.length - 1] += `,${piece}`;
                else out.push(piece);
            }
            return out;
        };
        const records = []; let skipped = 0; const left = {};
        for (const row of rows) {
            const type = at(row, typeCol).trim().toLowerCase();
            if (type && type !== 'login' && type !== 'note') { skipped++; left[type] = (left[type] || 0) + 1; continue; }
            const kind = type === 'note' ? 'note' : 'login';
            if (kind === 'note' && !notes) { skipped++; continue; }
            if (kind === 'login' && !row[passCol] && !at(row, totpCol)) { skipped++; continue; }
            const r = makeRecord(kind, { name: at(row, nameCol), notes: at(row, noteCol), favorite: at(row, favCol) === '1', reprompt: at(row, repromptCol).trim() === '1' ? 1 : 0, username: at(row, userCol), password: row[passCol] || '', totp: at(row, totpCol), uris: sites(at(row, siteCol)) });
            if (worth(r)) records.push(r); else skipped++;
        }
        return { format: 'csv', records, skipped, left };
    }
    // What an import would add to a vault that already holds `existing` (the opened records of its items, trash left out):
    // a record equal to one already there, field for field (its websites with their match rules, its star and re-prompt
    // too, so a starred or restricted record is never taken for a plain one), is not saved again, so importing a file a second time, or
    // again after a lost reply or a failure halfway, makes no copies. Each existing item stands for one record, so a file
    // that holds the same login twice still brings both in.
    function sameKey(kind, r) {
        const m = Array.isArray(r.matches) ? r.matches : [];
        const uris = (r.uris || []).map((u, i) => JSON.stringify([u, matchOf(m[i])])).sort();
        return JSON.stringify([kind, r.name || '', r.username || '', r.password || '', r.totp || '', r.notes || '', uris, !!r.favorite, r.reprompt === 1 ? 1 : 0]);
    }
    function newRecords(records, existing) {
        const have = new Map();
        for (const e of existing || []) { const k = sameKey(e.kind, e); have.set(k, (have.get(k) || 0) + 1); }
        const fresh = []; let already = 0;
        for (const r of records) {
            const k = sameKey(r.kind, r), n = have.get(k) || 0;
            if (n) { have.set(k, n - 1); already++; } else fresh.push(r);
        }
        return { fresh, already };
    }
    // The vault item an import record becomes (vault-app.js seals record; kind and favorite go to POST /vault/items).
    function vaultRecord(r) {
        const kind = r.kind === 'note' ? 'note' : 'login', favorite = !!r.favorite, reprompt = r.reprompt === 1 ? 1 : 0;
        if (kind === 'note') return { kind, favorite, record: { v: 1, name: r.name || '', notes: r.notes || '', reprompt } };
        const uris = Array.isArray(r.uris) ? r.uris : r.site ? [r.site] : [];
        const m = Array.isArray(r.uris) && Array.isArray(r.matches) ? r.matches : [];
        return { kind, favorite, record: { v: 1, name: r.name || '', uris, matches: uris.map((u, i) => matchOf(m[i])), username: r.username || '', password: r.password || '', totp: r.totp || '', notes: r.notes || '', reprompt } };
    }
    // "Imported 12 from Bitwarden; 3 already in your vault; 2 skipped (1 card, 1 identity: Locker does not hold those yet)."
    function importSaid(parsed, saved, already) {
        const from = parsed.format === 'bitwarden' ? 'Bitwarden' : parsed.format === 'otpauth' ? 'your authenticator' : 'the file';
        const names = { card: ['card', 'cards'], identity: ['identity', 'identities'], ssh_key: ['SSH key', 'SSH keys'] };
        const left = Object.entries(parsed.left || {}).map(([k, c]) => `${c} ${(names[k] || [k, k])[c === 1 ? 0 : 1]}`);
        let out = `Imported ${saved} from ${from}`;
        if (already) out += `; ${already} already in your vault`;
        if (parsed.skipped) out += `; ${parsed.skipped} skipped${left.length ? ` (${left.join(', ')}: Locker does not hold those yet)` : ''}`;
        return out + '.';
    }
    const api = { parseCsv, normalizeOrigin, importOrigin, breachRange, totpParams, totp, parseImport, newRecords, vaultRecord, importSaid };
    if (typeof module !== 'undefined') module.exports = api;
    else root.LockerPasswords = api;
})(globalThis);
