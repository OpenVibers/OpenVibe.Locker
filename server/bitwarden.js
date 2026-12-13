'use strict';
/**
 * Bitwarden's own apps on a Locker vault (plan §11 step 3b, 12-13). A vault is Bitwarden's key scheme already
 * (public/js/vault-core.js: the same master key, the same password hash for sign-in, the same wrapped vault key) and its
 * items are Bitwarden's cipher JSON (vault-cipher.js, step 3a), so Bitwarden's browser extension, phone apps, desktop app
 * and CLI can use it as a self-hosted server: point them at https://openvibe.locker and sign in with the vault's email
 * (name@openvibe.network, its salt) and vault password. Nothing here ever sees a password or a key: only the password's
 * hash, checked against the slow hash Locker keeps, and EncStrings.
 *
 *   POST /identity/accounts/prelogin[/password]  { email } → the KDF and salt (an unknown email: the default, as Bitwarden's)
 *   POST /identity/connect/token            grant_type=password (username = email, password = the hash) | refresh_token
 *   GET  /api/config, /api/devices/knowndevice
 *   GET  /api/sync                          profile, folders, ciphers (v2 items; a v1 item moves when the web vault opens)
 *   GET  /api/accounts/profile, /api/accounts/revision-date; POST /api/accounts/keys (the key pair, once)
 *   GET/POST /api/ciphers, GET/PUT/POST/DELETE /api/ciphers/:id, PUT /api/ciphers/:id/{delete,restore,partial}
 *   GET/POST /api/folders, PUT/DELETE /api/folders/:id
 *
 * Off until the person turns "Bitwarden apps" on in Passwords with the vault password (vault.setBitwarden); a vault with
 * it off signs in like a wrong password. Sessions: a random access token (an hour; shaped as a JWT because Bitwarden's
 * apps read their account id, email and expiry from it, its signature a throwaway: it is checked by its SHA-256 in
 * locker_bw_sessions) and a refresh token (30 days, rotated on use). A password change or the switch going off ends them.
 * Sign-ins are limited per address and per email. Requests carry their bearer and no cookie, so any origin may call
 * (the browser extension and the web vault send one); Locker's own /api/v1 routes keep their same-site rule.
 */
const express = require('express');
const { createHash, createHmac, randomBytes, randomUUID } = require('node:crypto');
const { CIPHER_TYPE, ENC, UUID } = require('./vault');

const KIND = Object.fromEntries(Object.entries(CIPHER_TYPE).map(([k, v]) => [v, k]));
const ACCESS_S = 3600;
const REFRESH_MS = 30 * 864e5;
const DEFAULT_ITERATIONS = 600000;
const sha = (s) => createHash('sha256').update(String(s)).digest('base64url');
const b64url = (o) => Buffer.from(JSON.stringify(o)).toString('base64url');
const isoOf = (d) => (d ? new Date(d).toISOString() : null);

/** A UUID made from a string (Bitwarden's apps know an account and its stamp by UUIDs). */
function uuidOf(s) {
    const h = createHash('sha256').update(String(s)).digest('hex');
    return `${h.slice(0, 8)}-${h.slice(8, 12)}-4${h.slice(13, 16)}-${(8 + (parseInt(h[16], 16) & 3)).toString(16)}${h.slice(17, 20)}-${h.slice(20, 32)}`;
}

class BwError extends Error {
    constructor(status, message) { super(message); this.status = status; }
}
const bad = (message, status = 400) => { throw new BwError(status, message); };

/** A small limiter: at most `max` hits per key within `ms`. */
function limiter(max, ms) {
    const hits = new Map();
    return (key, now) => {
        if (hits.size > 5000) for (const [k, v] of hits) if (v.reset <= now) hits.delete(k);
        const h = hits.get(key);
        if (!h || h.reset <= now) { hits.set(key, { n: 1, reset: now + ms }); return true; }
        h.n += 1;
        return h.n <= max;
    };
}

function bitwardenRouter({ db, vault, config, now = Date.now }) {
    const r = express.Router();
    const base = String(config.baseUrl || 'https://openvibe.locker').replace(/\/+$/, '');
    const perAddress = limiter(30, 10 * 60e3);
    const perEmail = limiter(10, 10 * 60e3);

    // ── the edge: any origin with a bearer and no cookie; never cached ──
    const edge = (req, res, next) => {
        res.set({ 'Cache-Control': 'no-store', 'X-Robots-Tag': 'noindex' });
        if (req.headers.origin) {
            res.set({ 'Access-Control-Allow-Origin': '*', 'Access-Control-Allow-Methods': 'GET, POST, PUT, DELETE, OPTIONS',
                'Access-Control-Allow-Headers': 'Authorization, Content-Type, Accept, Device-Type, Bitwarden-Client-Name, Bitwarden-Client-Version, Auth-Email, Is-Prerelease',
                'Access-Control-Max-Age': '600' });
        }
        if (req.method === 'OPTIONS') return res.status(204).end();
        next();
    };
    const send = (fn, status = 200) => async (req, res) => {
        try {
            const out = await fn(req, res);
            if (res.headersSent) return;
            if (out === undefined) return res.status(status === 200 ? 200 : status).end();
            res.status(status).json(out);
        } catch (e) {
            const code = e instanceof BwError ? e.status : Number(e.status) || 500;
            if (code >= 500) console.error('[bitwarden]', e && e.message);
            res.status(code).json({ message: code >= 500 ? 'Something went wrong.' : e.message, validationErrors: null, object: 'error' });
        }
    };
    const json = express.json({ limit: '2mb', type: ['application/json', 'application/*+json', 'text/plain'] });
    const form = express.urlencoded({ extended: false, limit: '16kb' });

    // ── accounts and tokens ──
    const stamp = (v) => uuidOf(`stamp:${v.subject}:${v.auth_check}`);
    function accessToken(v, session, device) {
        const at = Math.floor(now() / 1000);
        const payload = { nbf: at, exp: at + ACCESS_S, iss: `${base}|login`, sub: uuidOf(`user:${v.subject}`), premium: true,
            name: String(v.salt).split('@')[0], email: v.salt, email_verified: true, sstamp: stamp(v), device: device || session,
            scope: ['api', 'offline_access'], amr: ['Application'], jti: randomBytes(24).toString('base64url') };
        const head = b64url({ alg: 'HS256', typ: 'JWT' }) + '.' + b64url(payload);
        return head + '.' + createHmac('sha256', randomBytes(32)).update(head).digest('base64url');
    }
    function unlockOf(v) {
        return { Kdf: { KdfType: 0, Iterations: v.kdf_iterations, Memory: null, Parallelism: null }, MasterKeyEncryptedUserKey: v.protected_key, Salt: v.salt };
    }
    /** The account key pair as 2026 clients read it (AccountKeys / accountKeys). */
    function accountKeys(v) {
        if (!v.private_key || !v.public_key) return null;
        return { publicKeyEncryptionKeyPair: { wrappedPrivateKey: v.private_key, publicKey: v.public_key, signedPublicKey: null },
            signatureKeyPair: null, securityState: null, object: 'privateKeys' };
    }
    function tokenAnswer(v, access, refresh) {
        return {
            AccountKeys: accountKeys(v),
            access_token: access, expires_in: ACCESS_S, token_type: 'Bearer', refresh_token: refresh, scope: 'api offline_access',
            Key: v.protected_key, PrivateKey: v.private_key || null, Kdf: 0, KdfIterations: v.kdf_iterations, KdfMemory: null, KdfParallelism: null,
            ResetMasterPassword: false, ForcePasswordReset: false, MasterPasswordPolicy: { Object: 'masterPasswordPolicy' }, unofficialServer: true,
            UserDecryptionOptions: { HasMasterPassword: true, Object: 'userDecryptionOptions', MasterPasswordUnlock: unlockOf(v) },
        };
    }
    const grantFail = (res, status = 400) => res.status(status).json({ error: 'invalid_grant', error_description: 'invalid_username_or_password',
        ErrorModel: { Message: 'Username or password is incorrect. Try again', Object: 'error' } });

    // Both prelogins: the older answer (kdf, kdfIterations) and the one 2026 clients ask /prelogin/password for
    // (kdfSettings and the salt, the email itself).
    const prelogin = send(async (req) => {
        const email = String((req.body && req.body.email) || '').trim().toLowerCase();
        const v = await vault.bySalt(email);
        const iterations = v && v.bitwarden_apps ? v.kdf_iterations : DEFAULT_ITERATIONS;
        return { kdf: 0, kdfIterations: iterations, kdfMemory: null, kdfParallelism: null,
            kdfSettings: { kdfType: 0, iterations, memory: null, parallelism: null }, salt: v && v.bitwarden_apps ? v.salt : email };
    });
    r.post('/identity/accounts/prelogin', edge, json, prelogin);
    r.post('/identity/accounts/prelogin/password', edge, json, prelogin);
    r.options('/identity/*', edge);

    r.post('/identity/connect/token', edge, form, json, async (req, res) => {
        try {
            const b = req.body || {};
            const at = now();
            if (!perAddress(`ip:${req.ip}`, at)) return res.status(429).json({ error: 'invalid_grant', error_description: 'too_many_requests', ErrorModel: { Message: 'Too many sign-ins from here. Wait a few minutes.', Object: 'error' } });
            if (b.grant_type === 'password') {
                const email = String(b.username || '').trim().toLowerCase();
                if (!perEmail(`email:${email}`, at)) return res.status(429).json({ error: 'invalid_grant', error_description: 'too_many_requests', ErrorModel: { Message: 'Too many sign-ins for this vault. Wait a few minutes.', Object: 'error' } });
                const v = await vault.bySalt(email);
                const ok = !!(v && v.bitwarden_apps) && await vault.checks(v, String(b.password || ''));
                if (!ok) return grantFail(res);
                const access = accessToken(v, null, b.deviceIdentifier || b.deviceidentifier);
                const refresh = randomBytes(48).toString('base64url');
                await db.exec('DELETE FROM locker_bw_sessions WHERE subject=$1 AND refresh_expires < $2', [v.subject, new Date(at).toISOString()]);
                await db.exec(`INSERT INTO locker_bw_sessions(id,subject,access_hash,refresh_hash,client_id,device_name,device_type,access_expires,refresh_expires,created_at,last_used_at)
                    VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$10)`, [randomUUID(), v.subject, sha(access), sha(refresh), String(b.client_id || 'unknown').slice(0, 40),
                    String(b.deviceName || b.devicename || '').slice(0, 120) || null, Number.isInteger(Number(b.deviceType || b.devicetype)) ? Number(b.deviceType || b.devicetype) : null,
                    new Date(at + ACCESS_S * 1000).toISOString(), new Date(at + REFRESH_MS).toISOString(), new Date(at).toISOString()]);
                return res.json(tokenAnswer(v, access, refresh));
            }
            if (b.grant_type === 'refresh_token') {
                const s = await db.maybe('SELECT * FROM locker_bw_sessions WHERE refresh_hash=$1', [sha(String(b.refresh_token || ''))]);
                if (!s || new Date(s.refresh_expires).getTime() <= at) return grantFail(res);
                const v = await db.maybe('SELECT * FROM locker_vaults WHERE subject=$1', [s.subject]);
                if (!v || !v.bitwarden_apps) return grantFail(res);
                const access = accessToken(v, s.id);
                const refresh = randomBytes(48).toString('base64url');
                await db.exec('UPDATE locker_bw_sessions SET access_hash=$2, refresh_hash=$3, access_expires=$4, refresh_expires=$5, last_used_at=$6 WHERE id=$1',
                    [s.id, sha(access), sha(refresh), new Date(at + ACCESS_S * 1000).toISOString(), new Date(at + REFRESH_MS).toISOString(), new Date(at).toISOString()]);
                return res.json(tokenAnswer(v, access, refresh));
            }
            return res.status(400).json({ error: 'unsupported_grant_type', ErrorModel: { Message: 'Sign in with your vault email and password.', Object: 'error' } });
        } catch (e) {
            console.error('[bitwarden] token', e && e.message);
            return res.status(500).json({ error: 'server_error', ErrorModel: { Message: 'Something went wrong.', Object: 'error' } });
        }
    });

    // ── signed-in calls: the bearer is an access token of a vault with Bitwarden apps on ──
    async function signedIn(req, res, next) {
        try {
            const m = /^Bearer\s+(\S+)$/i.exec(String(req.headers.authorization || ''));
            const s = m && await db.maybe('SELECT * FROM locker_bw_sessions WHERE access_hash=$1', [sha(m[1])]);
            if (!s || new Date(s.access_expires).getTime() <= now()) return res.status(401).json({ message: 'Sign in again.', validationErrors: null, object: 'error' });
            const v = await db.maybe('SELECT * FROM locker_vaults WHERE subject=$1', [s.subject]);
            if (!v || !v.bitwarden_apps) return res.status(401).json({ message: 'Sign in again.', validationErrors: null, object: 'error' });
            req.bw = { subject: s.subject, vault: v };
            next();
        } catch (e) { next(e); }
    }
    const api = (path) => [path, edge, json, signedIn];

    function profileOf(v) {
        return { id: uuidOf(`user:${v.subject}`), name: String(v.salt).split('@')[0], email: v.salt, emailVerified: true, premium: true,
            premiumFromOrganization: false, masterPasswordHint: null, culture: 'en-US', twoFactorEnabled: false, key: v.protected_key,
            privateKey: v.private_key || null, securityStamp: stamp(v), forcePasswordReset: false, usesKeyConnector: false, avatarColor: null,
            creationDate: isoOf(v.created_at), accountKeys: accountKeys(v), organizations: [], providers: [], providerOrganizations: [], object: 'profile' };
    }
    function folderOf(f) { return { id: f.id, name: f.name, revisionDate: isoOf(f.updated_at), object: 'folder' }; }
    /** A Locker item as Bitwarden's cipher, or null for a v1 item (one EncString, which Bitwarden's apps cannot read). */
    function cipherOf(it) {
        if (typeof it.data !== 'string' || it.data.charAt(0) !== '{') return null;
        let c; try { c = JSON.parse(it.data); } catch { return null; }
        const login = c.login ? {
            username: c.login.username ?? null, password: c.login.password ?? null, totp: c.login.totp ?? null,
            uris: Array.isArray(c.login.uris) ? c.login.uris.map((u) => ({ uri: u.uri ?? null, match: u.match ?? null, uriChecksum: u.uriChecksum ?? null })) : null,
            passwordRevisionDate: null, autofillOnPageLoad: null, fido2Credentials: null,
        } : null;
        return {
            id: it.id, organizationId: null, folderId: it.folder || null, type: c.type, name: c.name, notes: c.notes ?? null,
            login, secureNote: c.secureNote || (c.type === 2 ? { type: 0 } : null), card: c.card || null, identity: c.identity || null,
            sshKey: c.sshKey || null, fields: Array.isArray(c.fields) ? c.fields : null, passwordHistory: null, attachments: null,
            favorite: !!it.favorite, edit: true, viewPassword: true, organizationUseTotp: false, collectionIds: [],
            permissions: { delete: true, restore: true }, revisionDate: isoOf(it.updated_at), creationDate: isoOf(it.created_at),
            deletedDate: isoOf(it.deleted_at), reprompt: Number.isInteger(c.reprompt) ? c.reprompt : 0, key: c.key || null, object: 'cipherDetails',
        };
    }
    const pick = (o, keys) => (o && typeof o === 'object' ? Object.fromEntries(keys.map((k) => [k, o[k] ?? null])) : null);
    const IDENTITY = ['title', 'firstName', 'middleName', 'lastName', 'address1', 'address2', 'address3', 'city', 'state', 'postalCode', 'country',
        'company', 'email', 'phone', 'ssn', 'username', 'passportNumber', 'licenseNumber'];
    /** Bitwarden's cipher request as a Locker v2 item: { type: kind, data } (vault.addItem / editItem check every leaf). */
    function itemOf(b) {
        const t = Number(b && b.type);
        const kind = KIND[t];
        if (!kind) bad('That kind of item is not kept here yet.');
        if (b.organizationId) bad('Organizations are not part of a Locker vault.');
        if (typeof b.name !== 'string' || !ENC.test(b.name)) bad('The name must be encrypted on your device.');
        const c = { v: 2, type: t, name: b.name, notes: b.notes ?? null };
        if (t === 1) {
            const l = b.login || {};
            c.login = { username: l.username ?? null, password: l.password ?? null, totp: l.totp ?? null,
                // A website keeps its checksum (an EncString of its hash): 2026 clients drop a website whose checksum is missing.
                uris: Array.isArray(l.uris) ? l.uris.map((u) => ({ uri: (u && u.uri) ?? null, match: Number.isInteger(u && u.match) ? u.match : null, uriChecksum: (u && u.uriChecksum) ?? null })) : [] };
        } else if (t === 2) c.secureNote = { type: 0 };
        else if (t === 3) c.card = pick(b.card, ['cardholderName', 'brand', 'number', 'expMonth', 'expYear', 'code']);
        else if (t === 4) c.identity = pick(b.identity, IDENTITY);
        else if (t === 5) c.sshKey = pick(b.sshKey, ['privateKey', 'publicKey', 'keyFingerprint']);
        if (Array.isArray(b.fields)) c.fields = b.fields.map((f) => ({ name: (f && f.name) ?? null, value: (f && f.value) ?? null,
            type: Number.isInteger(f && f.type) ? f.type : 0, linkedId: Number.isInteger(f && f.linkedId) ? f.linkedId : null }));
        if (Number.isInteger(b.reprompt)) c.reprompt = b.reprompt;
        if (typeof b.key === 'string' && b.key) c.key = b.key;
        return { type: kind, data: JSON.stringify(c), folder: b.folderId || null, favorite: !!b.favorite };
    }
    const vaultCall = async (fn) => {
        try { return await fn(); } catch (e) {
            if (e && e.status && e.status < 500) bad(e.message, e.status === 409 ? 400 : e.status);
            throw e;
        }
    };

    r.get('/api/config', edge, send(() => ({
        version: '2025.6.0', gitHash: 'openvibe-locker', server: { name: 'OpenVibe.Locker', url: base },
        environment: { vault: `${base}/passwords`, api: `${base}/api`, identity: `${base}/identity`, notifications: null, sso: '' },
        featureStates: {}, push: { pushTechnology: 0, vapidPublicKey: null }, settings: { disableUserRegistration: true }, object: 'config',
    })));
    r.get('/api/devices/knowndevice', edge, send(() => true));
    r.options('/api/*', edge);

    r.get(...api('/api/sync'), send(async (req) => {
        const v = req.bw.vault;
        const rows = await db.many('SELECT * FROM locker_vault_items WHERE owner=$1 ORDER BY created_at, id', [req.bw.subject]);
        const folders = await db.many('SELECT * FROM locker_vault_folders WHERE owner=$1 ORDER BY created_at, id', [req.bw.subject]);
        return {
            profile: profileOf(v), folders: folders.map(folderOf), collections: [], policies: [], ciphers: rows.map(cipherOf).filter(Boolean),
            domains: String(req.query.excludeDomains) === 'true' ? null : { equivalentDomains: [], globalEquivalentDomains: [], object: 'domains' },
            sends: [], userDecryption: { masterPasswordUnlock: { kdf: { kdfType: 0, iterations: v.kdf_iterations }, masterKeyEncryptedUserKey: v.protected_key, salt: v.salt } },
            object: 'sync',
        };
    }));
    r.get(...api('/api/accounts/profile'), send((req) => profileOf(req.bw.vault)));
    r.get(...api('/api/accounts/revision-date'), send((req) => new Date(req.bw.vault.updated_at).getTime()));
    // 2026 clients tell the server the id of the vault key once (a migration they run after sign-in); kept, never trusted for anything.
    r.post(...api('/api/accounts/key-management/user-key-id'), send(async (req) => {
        if (process.env.LOCKER_BW_DEBUG) console.log('[bitwarden] user-key-id body', JSON.stringify(req.body).slice(0, 300));
        const id = req.body && (req.body.userKeyId || req.body.keyId || req.body.id);
        if (typeof id === 'string' && id.length <= 200) await db.exec('UPDATE locker_vaults SET user_key_id=$2 WHERE subject=$1', [req.bw.subject, id]);
        return undefined;
    }));
    r.post(...api('/api/accounts/keys'), send(async (req) => {
        const v = await vaultCall(() => vault.setKeyPair(req.bw.subject, req.body || {}));
        return { publicKey: v.public_key, privateKey: v.private_key, object: 'keys' };
    }));

    // ── ciphers ──
    const one = async (req) => {
        const it = await vaultCall(() => vault.item(req.bw.subject, req.params.id));
        const c = cipherOf(it);
        if (!c) bad('Open Passwords on openvibe.locker once to bring this item to Bitwarden\'s apps.', 404);
        return c;
    };
    r.get(...api('/api/ciphers'), send(async (req) => {
        const rows = await db.many('SELECT * FROM locker_vault_items WHERE owner=$1 AND deleted_at IS NULL ORDER BY created_at, id', [req.bw.subject]);
        return { data: rows.map(cipherOf).filter(Boolean), object: 'list', continuationToken: null };
    }));
    r.get(...api('/api/ciphers/:id'), send(one));
    r.get(...api('/api/ciphers/:id/details'), send(one));
    const create = send(async (req) => {
        const b = req.body && req.body.cipher ? req.body.cipher : req.body;
        const out = await vaultCall(() => vault.addItem(req.bw.subject, itemOf(b || {})));
        return cipherOf(out.item);
    });
    r.post(...api('/api/ciphers'), create);
    r.post(...api('/api/ciphers/create'), create);
    const edit = send(async (req) => {
        const cur = await vaultCall(() => vault.item(req.bw.subject, req.params.id));
        const b = req.body || {};
        if (b.lastKnownRevisionDate && new Date(b.lastKnownRevisionDate).getTime() + 1000 < new Date(cur.updated_at).getTime()) {
            bad('The client copy of this cipher is out of date. Resync the client and try again.');
        }
        const next = itemOf(b);
        const out = await vaultCall(() => vault.editItem(req.bw.subject, req.params.id, { ...next, revision: cur.revision }));
        return cipherOf(out.item);
    });
    r.put(...api('/api/ciphers/:id'), edit);
    r.post(...api('/api/ciphers/:id'), edit);
    r.put(...api('/api/ciphers/:id/partial'), send(async (req) => {
        const cur = await vaultCall(() => vault.item(req.bw.subject, req.params.id));
        const b = req.body || {};
        const out = await vaultCall(() => vault.editItem(req.bw.subject, req.params.id, { data: cur.data, revision: cur.revision,
            folder: b.folderId === undefined ? undefined : b.folderId || null, favorite: b.favorite === undefined ? undefined : !!b.favorite }));
        return cipherOf(out.item);
    }));
    r.put(...api('/api/ciphers/:id/delete'), send(async (req) => { await vaultCall(() => vault.trashItem(req.bw.subject, req.params.id)); }));
    r.put(...api('/api/ciphers/:id/restore'), send(async (req) => cipherOf((await vaultCall(() => vault.restoreItem(req.bw.subject, req.params.id))).item)));
    const erase = send(async (req) => {
        await vaultCall(() => vault.trashItem(req.bw.subject, req.params.id));
        await vaultCall(() => vault.trashItem(req.bw.subject, req.params.id, { forever: true }));
    });
    r.delete(...api('/api/ciphers/:id'), erase);
    r.post(...api('/api/ciphers/:id/delete'), erase);

    // ── folders ──
    r.get(...api('/api/folders'), send(async (req) => {
        const rows = await db.many('SELECT * FROM locker_vault_folders WHERE owner=$1 ORDER BY created_at, id', [req.bw.subject]);
        return { data: rows.map(folderOf), object: 'list', continuationToken: null };
    }));
    r.get(...api('/api/folders/:id'), send(async (req) => {
        if (!UUID.test(String(req.params.id))) bad('No such folder.', 404);
        const f = await db.maybe('SELECT * FROM locker_vault_folders WHERE id=$1 AND owner=$2', [req.params.id, req.bw.subject]);
        if (!f) bad('No such folder.', 404);
        return folderOf(f);
    }));
    r.post(...api('/api/folders'), send(async (req) => folderOf((await vaultCall(() => vault.addFolder(req.bw.subject, { name: req.body && req.body.name }))).folder)));
    const rename = send(async (req) => folderOf((await vaultCall(() => vault.renameFolder(req.bw.subject, req.params.id, { name: req.body && req.body.name }))).folder));
    r.put(...api('/api/folders/:id'), rename);
    r.post(...api('/api/folders/:id'), rename);
    const dropFolder = send(async (req) => { await vaultCall(() => vault.removeFolder(req.bw.subject, req.params.id)); });
    r.delete(...api('/api/folders/:id'), dropFolder);
    r.post(...api('/api/folders/:id/delete'), dropFolder);

    return r;
}

module.exports = { bitwardenRouter, uuidOf };
