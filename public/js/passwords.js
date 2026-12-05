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
    // first). Returns { format, records: [{ name, site, username, password, totp, notes }], skipped }.
    //   Bitwarden JSON (unencrypted export): logins with their first website, notes and TOTP; an encrypted export is refused.
    //   CSV (Bitwarden, Chrome, Firefox, 1Password, LastPass headers): as before.
    //   A list of otpauth:// links (what authenticator apps export): one authenticator entry each, named by issuer.
    function parseImport(text, filename = '') {
        const t = String(text || '').trim();
        const siteOf = (u) => { try { return importOrigin(u) || ''; } catch { return ''; } };
        if (t.startsWith('{')) {
            const doc = JSON.parse(t);
            if (doc.encrypted === true) throw new Error('This Bitwarden export is encrypted: export it again as "JSON" (not encrypted) and import that.');
            if (!Array.isArray(doc.items)) throw new Error('This JSON has no items: export your vault from Bitwarden as JSON.');
            const records = []; let skipped = 0;
            for (const it of doc.items) {
                const l = it && it.login;
                if (!it || it.type !== 1 || !l) { skipped++; continue; }
                const uri = (Array.isArray(l.uris) && l.uris.find((u) => u && u.uri)) || null;
                records.push({ name: String(it.name || ''), site: uri ? siteOf(uri.uri) : '', username: l.username || '', password: l.password || '', totp: l.totp || '', notes: it.notes || '' });
            }
            return { format: 'bitwarden', records: records.filter((r) => r.password || r.totp || r.username), skipped };
        }
        if (/^otpauth:\/\//m.test(t)) {
            const records = []; let skipped = 0;
            for (const line of t.split(/\r?\n/).map((x) => x.trim()).filter(Boolean)) {
                if (!line.startsWith('otpauth://')) { skipped++; continue; }
                let u; try { u = new URL(line); } catch { skipped++; continue; }
                const label = decodeURIComponent(u.pathname.replace(/^\/+/, '')).replace(/^totp\//, '');
                const issuer = u.searchParams.get('issuer') || label.split(':')[0] || 'Authenticator';
                records.push({ name: issuer, site: '', username: label.includes(':') ? label.split(':').slice(1).join(':').trim() : '', password: '', totp: line, notes: '' });
            }
            return { format: 'otpauth', records, skipped };
        }
        const rows = parseCsv(t); const headers = (rows.shift() || []).map((x) => String(x).toLowerCase());
        const col = (...names) => headers.findIndex((h) => names.includes(h));
        const siteCol = col('url', 'login_uri', 'website', 'hostname'), userCol = col('username', 'login_username'), passCol = col('password', 'login_password'),
            totpCol = col('totp', 'login_totp', 'otpauth', 'one-time password', 'otp'), noteCol = col('notes', 'note', 'extra', 'comments'), nameCol = col('name', 'title');
        if (passCol < 0) throw new Error('This file is not a password export we know: export JSON from Bitwarden, or a CSV with URL and password columns.');
        const records = []; let skipped = 0;
        for (const row of rows) {
            const site = siteCol >= 0 ? siteOf(row[siteCol]) : '';
            if (!row[passCol] && !(totpCol >= 0 && row[totpCol])) { skipped++; continue; }
            records.push({ name: nameCol >= 0 ? row[nameCol] || '' : '', site, username: userCol >= 0 ? row[userCol] || '' : '', password: row[passCol] || '', totp: totpCol >= 0 ? row[totpCol] || '' : '', notes: noteCol >= 0 ? row[noteCol] || '' : '' });
        }
        return { format: 'csv', records, skipped };
    }
    const api = { parseCsv, normalizeOrigin, importOrigin, breachRange, totpParams, totp, parseImport };
    if (typeof module !== 'undefined') module.exports = api;
    else root.LockerPasswords = api;
})(globalThis);
