'use strict';
// The password vault's server side (plan §11 step 1b). Everything secret is encrypted on the person's device by
// public/js/vault-core.js before it arrives; this module checks shapes, keeps order (one revision counter per vault,
// an item's own revision for safe concurrent edits) and keeps the trash 30 days.
//
//   GET    /api/v1/vault                       { vault: null } | { vault: { salt, kdf, protected_key, revision } }
//   POST   /api/v1/vault                       { salt, kdf: { iterations }, protected_key, auth_hash } → 201
//   PUT    /api/v1/vault/password              { auth_hash, salt, kdf, protected_key, new_auth_hash } (the same vault key, wrapped anew)
//   DELETE /api/v1/vault                       { auth_hash } → 204, the vault and everything in it
//   GET    /api/v1/vault/sync                  { revision, items, folders }
//   POST   /api/v1/vault/items                 { type, data, folder?, favorite? } → 201 { item }
//   PUT    /api/v1/vault/items/:id             { data, revision, type?, folder?, favorite? } → { item } | 409 vault.item.stale { item }
//   DELETE /api/v1/vault/items/:id             to the trash; ?forever=1 from the trash
//   POST   /api/v1/vault/items/:id/restore     out of the trash
//   POST   /api/v1/vault/folders               { name } → 201 { folder };  PUT …/:id { name };  DELETE …/:id
const { randomUUID, randomBytes, scrypt, timingSafeEqual } = require('node:crypto');
const { promisify } = require('node:util');
const { fail } = require('./errors');
const scryptAsync = promisify(scrypt);

const ENC = /^2\.[A-Za-z0-9+/]{22}==\|[A-Za-z0-9+/=]{24,}\|[A-Za-z0-9+/]{43}=$/;
const HASH = /^[A-Za-z0-9+/]{43}=$/;           // base64 of 32 bytes: PBKDF2(masterKey, password, 1)
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const TYPES = ['login', 'note', 'card', 'identity', 'ssh_key'];
// Bitwarden's CipherType for each kind (step 3a, 12-13): a v2 item is Bitwarden's cipher JSON, every text in it encrypted.
const CIPHER_TYPE = { login: 1, note: 2, card: 3, identity: 4, ssh_key: 5 };
const ITEM_MAX = 65536, KEY_MAX = 512, NAME_MAX = 2048;
const MAX_ITEMS = 20000, MAX_FOLDERS = 1000;
const TRASH_DAYS = 30;
const SCRYPT = { N: 16384, r: 8, p: 1, maxmem: 64 * 1024 * 1024 };

function createVault({ db, now = Date.now }) {
    const iso = () => new Date(now()).toISOString();
    const enc = (v, max, what) => {
        if (typeof v !== 'string' || v.length > max || !ENC.test(v)) fail(400, 'vault.bad_data', `${what} must be encrypted on your device first (an EncString of type 2).`);
        return v;
    };
    /**
     * An item's data: a v1 EncString of the whole record, or a v2 Bitwarden cipher (JSON) whose every string is an
     * EncString, so nothing is ever stored in the clear. Numbers (types, match rules) and booleans pass; keys are plain
     * words; at most six levels and 200 entries a list. Its type must be the item's kind.
     */
    const itemData = (v, kind) => {
        if (typeof v === 'string' && v.charAt(0) === '{') {
            if (v.length > ITEM_MAX) fail(400, 'vault.bad_data', 'An item is at most 64 KB.');
            let c;
            try { c = JSON.parse(v); } catch { fail(400, 'vault.bad_data', 'An item in Bitwarden\'s layout must be JSON.'); }
            if (!c || typeof c !== 'object' || Array.isArray(c) || c.v !== 2) fail(400, 'vault.bad_data', 'A v2 item says v: 2.');
            if (kind && c.type !== CIPHER_TYPE[kind]) fail(400, 'vault.bad_data', `A ${kind} item has type ${CIPHER_TYPE[kind]}.`);
            const walk = (x, depth, where) => {
                if (depth > 6) fail(400, 'vault.bad_data', 'An item nests at most six levels.');
                if (x === null || typeof x === 'boolean') return;
                if (typeof x === 'number') { if (!Number.isInteger(x) || Math.abs(x) > 1000) fail(400, 'vault.bad_data', `${where} must be a small whole number.`); return; }
                if (typeof x === 'string') { if (!ENC.test(x)) fail(400, 'vault.bad_data', `${where} must be encrypted on your device first (an EncString of type 2).`); return; }
                if (Array.isArray(x)) { if (x.length > 200) fail(400, 'vault.bad_data', 'A list in an item holds at most 200 entries.'); x.forEach((y) => walk(y, depth + 1, where)); return; }
                if (typeof x === 'object') {
                    for (const [k, y] of Object.entries(x)) {
                        if (!/^[A-Za-z][A-Za-z0-9]{0,39}$/.test(k)) fail(400, 'vault.bad_data', 'An item\'s field names are plain words.');
                        walk(y, depth + 1, k);
                    }
                    return;
                }
                fail(400, 'vault.bad_data', 'An item holds only encrypted text, numbers and true/false.');
            };
            walk(c, 0, 'item');
            return v;
        }
        return enc(v, ITEM_MAX, 'data');
    };
    const kdfOf = (b) => {
        const iterations = Number(b && b.kdf && b.kdf.iterations);
        if (!Number.isInteger(iterations) || iterations < 100000 || iterations > 2000000) fail(400, 'vault.bad_kdf', 'PBKDF2 iterations between 100,000 and 2,000,000.');
        if (b.kdf.type !== undefined && b.kdf.type !== 'pbkdf2-sha256') fail(400, 'vault.bad_kdf', 'Only PBKDF2-SHA256 for now.');
        const salt = String(b.salt || '').trim().toLowerCase();
        if (!salt || salt.length > 256) fail(400, 'vault.bad_salt', 'A salt of 1 to 256 characters.');
        return { iterations, salt };
    };
    const hashOf = (v, what = 'auth_hash') => {
        if (typeof v !== 'string' || !HASH.test(v)) fail(400, 'vault.bad_hash', `${what} is the base64 of 32 bytes.`);
        return v;
    };
    async function seal(authHash) {
        const salt = randomBytes(16);
        const out = await scryptAsync(authHash, salt, 32, SCRYPT);
        return `scrypt$${SCRYPT.N}$${SCRYPT.r}$${SCRYPT.p}$${salt.toString('base64')}$${out.toString('base64')}`;
    }
    async function matches(authHash, check) {
        const [kind, N, r, p, salt, want] = String(check).split('$');
        if (kind !== 'scrypt') return false;
        const got = await scryptAsync(authHash, Buffer.from(salt, 'base64'), 32, { N: Number(N), r: Number(r), p: Number(p), maxmem: SCRYPT.maxmem });
        const w = Buffer.from(want, 'base64');
        return w.length === got.length && timingSafeEqual(w, got);
    }
    const shown = (v) => v && { salt: v.salt, kdf: { type: 'pbkdf2-sha256', iterations: v.kdf_iterations }, protected_key: v.protected_key, revision: v.revision,
        bitwarden_apps: !!v.bitwarden_apps, has_key_pair: !!v.private_key };
    const itemOut = (r) => ({ id: r.id, type: r.type, data: r.data, folder: r.folder, favorite: r.favorite, revision: r.revision,
        created_at: r.created_at, updated_at: r.updated_at, deleted_at: r.deleted_at });
    const folderOut = (r) => ({ id: r.id, name: r.name, revision: r.revision, created_at: r.created_at, updated_at: r.updated_at });

    async function mine(subject, t = db) {
        const v = await t.maybe('SELECT * FROM locker_vaults WHERE subject=$1', [subject]);
        if (!v) fail(404, 'vault.none', 'Make your vault first.');
        return v;
    }
    /** The vault's next revision, inside the caller's transaction (the row lock orders concurrent writes). */
    async function bump(t, subject) {
        const r = await t.maybe('UPDATE locker_vaults SET revision=revision+1, updated_at=$2 WHERE subject=$1 RETURNING revision', [subject, iso()]);
        if (!r) fail(404, 'vault.none', 'Make your vault first.');
        return r.revision;
    }
    async function proven(t, subject, authHash) {
        const v = await mine(subject, t);
        if (!(await matches(hashOf(authHash), v.auth_check))) fail(403, 'vault.wrong_password', 'That is not this vault\'s password.');
        return v;
    }
    const folderOk = async (t, subject, folder) => {
        if (folder === undefined || folder === null || folder === '') return null;
        if (!UUID.test(String(folder)) || !(await t.maybe('SELECT 1 FROM locker_vault_folders WHERE id=$1 AND owner=$2', [folder, subject]))) fail(400, 'vault.bad_folder', 'No such folder in your vault.');
        return folder;
    };
    const itemIn = async (t, subject, id) => {
        if (!UUID.test(String(id))) fail(404, 'vault.item.none', 'No such item.');
        const r = await t.maybe('SELECT * FROM locker_vault_items WHERE id=$1 AND owner=$2 FOR UPDATE', [id, subject]);
        if (!r) fail(404, 'vault.item.none', 'No such item.');
        return r;
    };

    return {
        TRASH_DAYS,
        async get(subject) { return { vault: shown(await db.maybe('SELECT * FROM locker_vaults WHERE subject=$1', [subject])) }; },
        async create(subject, b) {
            const { iterations, salt } = kdfOf(b);
            const key = enc(b.protected_key, KEY_MAX, 'protected_key');
            const check = await seal(hashOf(b.auth_hash));
            const at = iso();
            const row = await db.maybe(`INSERT INTO locker_vaults(subject,salt,kdf_iterations,protected_key,auth_check,revision,created_at,updated_at)
                VALUES ($1,$2,$3,$4,$5,1,$6,$6) ON CONFLICT (subject) DO NOTHING RETURNING *`, [subject, salt, iterations, key, check, at]);
            if (!row) fail(409, 'vault.exists', 'You already have a vault. Unlock it, or remove it with its password first.');
            return { vault: shown(row) };
        },
        async changePassword(subject, b) {
            const { iterations, salt } = kdfOf(b);
            const key = enc(b.protected_key, KEY_MAX, 'protected_key');
            const next = await seal(hashOf(b.new_auth_hash, 'new_auth_hash'));
            return db.tx(async (t) => {
                await proven(t, subject, b.auth_hash);
                const row = await t.one(`UPDATE locker_vaults SET salt=$2,kdf_iterations=$3,protected_key=$4,auth_check=$5,revision=revision+1,updated_at=$6
                    WHERE subject=$1 RETURNING *`, [subject, salt, iterations, key, next, iso()]);
                // Bitwarden's apps signed in with the old password sign in again (step 3b).
                await t.exec('DELETE FROM locker_bw_sessions WHERE subject=$1', [subject]);
                return { vault: shown(row) };
            });
        },
        async remove(subject, b) {
            await db.tx(async (t) => {
                await proven(t, subject, b && b.auth_hash);
                await t.exec('DELETE FROM locker_vault_items WHERE owner=$1', [subject]);
                await t.exec('DELETE FROM locker_vault_folders WHERE owner=$1', [subject]);
                await t.exec('DELETE FROM locker_vaults WHERE subject=$1', [subject]);
            });
        },
        async sync(subject) {
            const v = await mine(subject);
            const [items, folders] = await Promise.all([
                db.many('SELECT * FROM locker_vault_items WHERE owner=$1 ORDER BY created_at, id', [subject]),
                db.many('SELECT * FROM locker_vault_folders WHERE owner=$1 ORDER BY created_at, id', [subject]),
            ]);
            return { revision: v.revision, trash_days: TRASH_DAYS, items: items.map(itemOut), folders: folders.map(folderOut) };
        },
        async addItem(subject, b) {
            const type = TYPES.includes(b && b.type) ? b.type : fail(400, 'vault.bad_type', `type is one of ${TYPES.join(', ')}.`);
            const data = itemData(b.data, type);
            return db.tx(async (t) => {
                const rev = await bump(t, subject);
                const n = await t.one('SELECT count(*)::int AS n FROM locker_vault_items WHERE owner=$1', [subject]);
                if (n.n >= MAX_ITEMS) fail(409, 'vault.full', `A vault holds up to ${MAX_ITEMS} items.`);
                const folder = await folderOk(t, subject, b.folder);
                const at = iso();
                const row = await t.one(`INSERT INTO locker_vault_items(id,owner,type,data,folder,favorite,revision,created_at,updated_at)
                    VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$8) RETURNING *`, [randomUUID(), subject, type, data, folder, !!b.favorite, rev, at]);
                return { item: itemOut(row) };
            });
        },
        async editItem(subject, id, b) {
            itemData(b && b.data, null);   // the shape now; its type once the item's kind is known
            const data = b.data;
            return db.tx(async (t) => {
                const cur = await itemIn(t, subject, id);
                if (Number(b.revision) !== Number(cur.revision)) {
                    const e = new Error('This item changed on another device. Here is the newer copy.');
                    throw Object.assign(e, { status: 409, code: 'vault.item.stale', extra: { item: itemOut(cur) } });
                }
                const type = b.type === undefined ? cur.type : TYPES.includes(b.type) ? b.type : fail(400, 'vault.bad_type', `type is one of ${TYPES.join(', ')}.`);
                itemData(data, type);
                const folder = b.folder === undefined ? cur.folder : await folderOk(t, subject, b.folder);
                const favorite = b.favorite === undefined ? cur.favorite : !!b.favorite;
                const rev = await bump(t, subject);
                const row = await t.one(`UPDATE locker_vault_items SET type=$3,data=$4,folder=$5,favorite=$6,revision=$7,updated_at=$8
                    WHERE id=$1 AND owner=$2 RETURNING *`, [id, subject, type, data, folder, favorite, rev, iso()]);
                return { item: itemOut(row) };
            });
        },
        async trashItem(subject, id, { forever = false } = {}) {
            return db.tx(async (t) => {
                const cur = await itemIn(t, subject, id);
                const rev = await bump(t, subject);
                if (forever) {
                    if (!cur.deleted_at) fail(409, 'vault.item.not_in_trash', 'Move it to the trash first.');
                    await t.exec('DELETE FROM locker_vault_items WHERE id=$1 AND owner=$2', [id, subject]);
                    return { deleted: id, revision: rev };
                }
                const row = await t.one('UPDATE locker_vault_items SET deleted_at=COALESCE(deleted_at,$3),revision=$4,updated_at=$3 WHERE id=$1 AND owner=$2 RETURNING *', [id, subject, iso(), rev]);
                return { item: itemOut(row) };
            });
        },
        async restoreItem(subject, id) {
            return db.tx(async (t) => {
                await itemIn(t, subject, id);
                const rev = await bump(t, subject);
                const row = await t.one('UPDATE locker_vault_items SET deleted_at=NULL,revision=$3,updated_at=$4 WHERE id=$1 AND owner=$2 RETURNING *', [id, subject, rev, iso()]);
                return { item: itemOut(row) };
            });
        },
        async addFolder(subject, b) {
            const name = enc(b && b.name, NAME_MAX, 'name');
            return db.tx(async (t) => {
                const rev = await bump(t, subject);
                const n = await t.one('SELECT count(*)::int AS n FROM locker_vault_folders WHERE owner=$1', [subject]);
                if (n.n >= MAX_FOLDERS) fail(409, 'vault.full', `A vault holds up to ${MAX_FOLDERS} folders.`);
                const at = iso();
                const row = await t.one('INSERT INTO locker_vault_folders(id,owner,name,revision,created_at,updated_at) VALUES ($1,$2,$3,$4,$5,$5) RETURNING *',
                    [randomUUID(), subject, name, rev, at]);
                return { folder: folderOut(row) };
            });
        },
        async renameFolder(subject, id, b) {
            const name = enc(b && b.name, NAME_MAX, 'name');
            if (!UUID.test(String(id))) fail(404, 'vault.folder.none', 'No such folder.');
            return db.tx(async (t) => {
                const rev = await bump(t, subject);
                const row = await t.maybe('UPDATE locker_vault_folders SET name=$3,revision=$4,updated_at=$5 WHERE id=$1 AND owner=$2 RETURNING *', [id, subject, name, rev, iso()]);
                if (!row) fail(404, 'vault.folder.none', 'No such folder.');
                return { folder: folderOut(row) };
            });
        },
        async removeFolder(subject, id) {
            if (!UUID.test(String(id))) fail(404, 'vault.folder.none', 'No such folder.');
            return db.tx(async (t) => {
                const rev = await bump(t, subject);
                // Its items stay, outside any folder, and sync as changed.
                await t.exec('UPDATE locker_vault_items SET folder=NULL,revision=$3,updated_at=$4 WHERE folder=$1 AND owner=$2', [id, subject, rev, iso()]);
                const row = await t.maybe('DELETE FROM locker_vault_folders WHERE id=$1 AND owner=$2 RETURNING id', [id, subject]);
                if (!row) fail(404, 'vault.folder.none', 'No such folder.');
                return { deleted: id, revision: rev };
            });
        },
        // ── Bitwarden's own apps (plan §11 step 3b, server/bitwarden.js) ──
        /** The vault whose salt is this email (Bitwarden's apps sign in with it), or null. */
        async bySalt(email) {
            const salt = String(email || '').trim().toLowerCase();
            if (!salt || salt.length > 256) return null;
            return db.maybe('SELECT * FROM locker_vaults WHERE salt=$1 ORDER BY created_at LIMIT 1', [salt]);
        },
        /** Whether this is the vault's password hash (never throws on a bad shape: a sign-in answers the same). */
        async checks(v, authHash) {
            if (!v || typeof authHash !== 'string' || !HASH.test(authHash)) return false;
            return matches(authHash, v.auth_check);
        },
        /** Turn Bitwarden's apps on or off, with the vault password; off ends their sessions. */
        async setBitwarden(subject, b) {
            const on = !!(b && b.on);
            return db.tx(async (t) => {
                const v = await proven(t, subject, b && b.auth_hash);
                // Their 2026 apps need the account key pair from sign-in on; the web vault makes it at unlock.
                if (on && !v.private_key) fail(409, 'vault.no_key_pair', 'Lock your vault and open it again on this page, then turn this on.');
                const row = await t.one('UPDATE locker_vaults SET bitwarden_apps=$2, updated_at=$3 WHERE subject=$1 RETURNING *', [subject, on, iso()]);
                if (!on) await t.exec('DELETE FROM locker_bw_sessions WHERE subject=$1', [subject]);
                return { vault: shown(row) };
            });
        },
        /** The account key pair Bitwarden's apps make on first sign-in; kept once, never replaced this way. */
        async setKeyPair(subject, b) {
            const priv = enc(b && (b.encryptedPrivateKey || b.encrypted_private_key), 8192, 'encryptedPrivateKey');
            const pub = String((b && (b.publicKey || b.public_key)) || '');
            if (!/^[A-Za-z0-9+/]{100,2000}={0,2}$/.test(pub)) fail(400, 'vault.bad_key', 'publicKey is a base64 SPKI public key.');
            const row = await db.maybe('UPDATE locker_vaults SET private_key=$2, public_key=$3, updated_at=$4 WHERE subject=$1 AND private_key IS NULL RETURNING *', [subject, priv, pub, iso()]);
            return row || mine(subject);
        },
        /** The web vault's call: the key pair it made, kept once. */
        async keyPair(subject, b) {
            return { vault: shown(await this.setKeyPair(subject, b)) };
        },
        /** One item of the vault (any state), as the routes show it. */
        async item(subject, id) {
            if (!UUID.test(String(id))) fail(404, 'vault.item.none', 'No such item.');
            const r = await db.maybe('SELECT * FROM locker_vault_items WHERE id=$1 AND owner=$2', [id, subject]);
            if (!r) fail(404, 'vault.item.none', 'No such item.');
            return itemOut(r);
        },
        /** Items in the trash longer than 30 days are erased (the job loop calls this). → how many */
        async purgeTrash() {
            const cut = new Date(now() - TRASH_DAYS * 864e5).toISOString();
            const rows = await db.many('DELETE FROM locker_vault_items WHERE deleted_at IS NOT NULL AND deleted_at < $1 RETURNING owner', [cut]);
            const owners = [...new Set(rows.map((r) => r.owner))];
            for (const o of owners) await db.exec('UPDATE locker_vaults SET revision=revision+1, updated_at=$2 WHERE subject=$1', [o, iso()]);
            return rows.length;
        },
    };
}

/** The routes, on the app Locker already guards (same-origin writes, JSON bodies, signed-in people). */
function vaultRoutes(app, { vault, auth, wrap }) {
    const j = (fn, status = 200) => wrap(async (req, res) => { const out = await fn(auth(req), req); if (out === undefined) return res.status(204).end(); res.status(status).json(out); });
    app.get('/api/v1/vault', j((s) => vault.get(s)));
    app.post('/api/v1/vault', j((s, req) => vault.create(s, req.body || {}), 201));
    app.put('/api/v1/vault/password', j((s, req) => vault.changePassword(s, req.body || {})));
    app.delete('/api/v1/vault', j(async (s, req) => { await vault.remove(s, req.body || {}); }));
    app.get('/api/v1/vault/sync', j((s) => vault.sync(s)));
    app.post('/api/v1/vault/items', j((s, req) => vault.addItem(s, req.body || {}), 201));
    app.put('/api/v1/vault/items/:id', j((s, req) => vault.editItem(s, req.params.id, req.body || {})));
    app.delete('/api/v1/vault/items/:id', j((s, req) => vault.trashItem(s, req.params.id, { forever: req.query.forever === '1' })));
    app.post('/api/v1/vault/items/:id/restore', j((s, req) => vault.restoreItem(s, req.params.id)));
    app.post('/api/v1/vault/folders', j((s, req) => vault.addFolder(s, req.body || {}), 201));
    app.put('/api/v1/vault/folders/:id', j((s, req) => vault.renameFolder(s, req.params.id, req.body || {})));
    app.delete('/api/v1/vault/folders/:id', j((s, req) => vault.removeFolder(s, req.params.id)));
    // Bitwarden's apps (step 3b): on or off with the vault password.
    app.put('/api/v1/vault/bitwarden', j((s, req) => vault.setBitwarden(s, req.body || {})));
    app.put('/api/v1/vault/keys', j((s, req) => vault.keyPair(s, req.body || {})));
}

module.exports = { createVault, vaultRoutes, TYPES, CIPHER_TYPE, ENC, UUID };
