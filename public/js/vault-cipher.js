/* OpenVibe.Locker — vault items in Bitwarden's cipher layout (plan §11 step 3a, 12-13).

   Bitwarden's apps read an item field by field: its name, notes, a login's username, password, two-factor secret and
   each website are each their own EncString (vault-core.js `encrypt`, the vault key). Locker's first items (v1) were one
   EncString of the whole record, which no Bitwarden app can read. An item is now stored as Bitwarden's cipher JSON with
   every text field encrypted on its own (v2); the server checks that every text in it is an EncString, so nothing is
   ever stored in the clear. vault-app.js reads both, writes v2 and moves v1 items to v2 at unlock.

     toCipher(V, kind, record, key)   { v: 2, type, name, notes, reprompt?, login?: { username, password, totp, uris: [{ uri, match }] },
                                        secureNote?: { type: 0 }, fields?: [{ name, value, type, linkedId }] }
                                      (every string an EncString)
     fromCipher(V, data, key)         the record vault-app draws: { name, notes, username, password, totp, uris, matches,
                                      reprompt, fields }; an item with its own key (Bitwarden's apps: cipher.key) is opened with that.
                                      Custom fields that do not open leave them out and set partial: true (never to be saved)
     RULES                            true: this copy keeps each website's match rule (record.matches[i], Bitwarden's 0-5,
                                      null for the default) and the re-prompt (record.reprompt 1) both ways. A website
                                      marked Never or a re-prompt is a restriction; writing it as the default would offer
                                      the password where its owner said not to.
     FIELDS                           true: this copy keeps every custom field (record.fields) both ways, Bitwarden's and
                                      the hardware key marks; a copy from before drops them all on an edit.
     PAYLOADS                         true: this copy keeps a card's, an identity's and an SSH key's own fields (record.card,
                                      record.identity, record.sshKey, each text opened) both ways; a copy from before wrote
                                      only a login's or a note's, so an edit of a card Bitwarden's apps made emptied it.
     isCipher(data)                   a v2 item (JSON) rather than a v1 EncString
*/
(function (root, factory) {
    var api = factory();
    if (typeof module === 'object' && module.exports) module.exports = api;
    if (root && root.document) root.OVVaultCipher = api;
})(typeof globalThis !== 'undefined' ? globalThis : this, function () {
    'use strict';
    // Bitwarden's CipherType numbers.
    var TYPE = { login: 1, note: 2, card: 3, identity: 4, ssh_key: 5 };
    var KIND = { 1: 'login', 2: 'note', 3: 'card', 4: 'identity', 5: 'ssh_key' };
    // The cipher member that holds each other kind's own fields (Bitwarden's card, identity and sshKey; all texts).
    var PAYLOAD = { card: 'card', identity: 'identity', ssh_key: 'sshKey' };

    // Bitwarden's UriMatchStrategy: 0 domain, 1 host, 2 starts with, 3 exact, 4 regular expression, 5 never; null the default.
    function matchOf(m) { return typeof m === 'number' && m % 1 === 0 && m >= 0 && m <= 5 ? m : null; }

    function isCipher(data) { return typeof data === 'string' && data.charAt(0) === '{'; }

    async function encOrNull(V, text, key) {
        if (text === undefined || text === null || text === '') return null;
        return V.encrypt(String(text), key);
    }
    async function decOrEmpty(V, s, key) { return s ? V.decryptText(s, key) : ''; }

    async function toCipher(V, kind, record, key) {
        var r = record || {};
        var out = {
            v: 2,
            type: TYPE[kind] || TYPE.note,
            // Bitwarden requires a name; an unnamed login is named by its website when the app shows it.
            name: await V.encrypt(String(r.name || ''), key),
            notes: await encOrNull(V, r.notes, key),
        };
        if (r.reprompt === 1) out.reprompt = 1;
        if (kind === 'login') {
            var uris = [];
            var list = Array.isArray(r.uris) ? r.uris : [];
            var matches = Array.isArray(r.matches) ? r.matches : [];
            for (var i = 0; i < list.length; i++) if (list[i]) uris.push({ uri: await V.encrypt(String(list[i]), key), match: matchOf(matches[i]) });
            out.login = {
                username: await encOrNull(V, r.username, key),
                password: await encOrNull(V, r.password, key),
                totp: await encOrNull(V, r.totp, key),
                uris: uris,
            };
        } else if (kind === 'note') {
            out.secureNote = { type: 0 };
        } else if (PAYLOAD[kind] && r[PAYLOAD[kind]] && typeof r[PAYLOAD[kind]] === 'object') {
            // A card, identity or SSH key goes back with its own fields (12-31): only logins and notes did before.
            var p = r[PAYLOAD[kind]], sealed = {};
            for (var k of Object.keys(p)) sealed[k] = typeof p[k] === 'string' ? await encOrNull(V, p[k], key) : null;
            out[PAYLOAD[kind]] = sealed;
        }
        // Custom fields (Bitwarden's, and the hardware key marks in hardware-keys.js) go back as they came: an edit here
        // used to drop every one of them (12-23).
        if (Array.isArray(r.fields) && r.fields.length) {
            out.fields = [];
            for (var j = 0; j < r.fields.length; j++) {
                var f = r.fields[j] || {};
                out.fields.push({ name: await encOrNull(V, f.name, key), value: await encOrNull(V, f.value, key),
                    type: Number.isInteger(f.type) ? f.type : 0, linkedId: Number.isInteger(f.linkedId) ? f.linkedId : null });
            }
        }
        return out;
    }

    async function fromCipher(V, data, key) {
        var c = typeof data === 'string' ? JSON.parse(data) : data;
        if (!c || c.v !== 2) throw new Error('not a v2 item');
        // An item Bitwarden's own apps made carries its own key (cipher.key: 64 bytes, an EncString under the vault key)
        // and its fields are encrypted with that (12-13, Codex's note #716: a login the Bitwarden CLI made opened there
        // but read "An item this device could not open" here). Open the item's key first; without one, the vault key.
        // An edit made here writes the fields under the vault key again and no item key, which those apps read too.
        if (c.key) key = await V.decrypt(c.key, key);
        var r = { v: 2, kind: KIND[c.type] || 'note', name: await decOrEmpty(V, c.name, key), notes: await decOrEmpty(V, c.notes, key), reprompt: c.reprompt === 1 ? 1 : 0 };
        if (c.login) {
            r.username = await decOrEmpty(V, c.login.username, key);
            r.password = await decOrEmpty(V, c.login.password, key);
            r.totp = await decOrEmpty(V, c.login.totp, key);
            r.uris = []; r.matches = [];
            var list = Array.isArray(c.login.uris) ? c.login.uris : [];
            for (var i = 0; i < list.length; i++) if (list[i] && list[i].uri) { r.uris.push(await V.decryptText(list[i].uri, key)); r.matches.push(matchOf(list[i].match)); }
        }
        // A card's, identity's or SSH key's own fields are read so an edit can write them back. One that does not open
        // leaves the record partial, as custom fields do: never saved over what it could not read.
        var own = PAYLOAD[r.kind], pc = own && c[own];
        if (pc && typeof pc === 'object') {
            try {
                var opened = {};
                for (var k of Object.keys(pc)) opened[k] = typeof pc[k] === 'string' && pc[k] ? await V.decryptText(pc[k], key) : null;
                r[own] = opened;
            } catch (e) { r.partial = true; }
        }
        // Custom fields this device cannot open do not hide a login that opens (before 12-23 they were not read at all):
        // the record comes back without them, marked partial, and vault-app.js never seals a partial record over the item.
        if (Array.isArray(c.fields)) {
            var fields = [];
            try {
                for (var j = 0; j < c.fields.length; j++) {
                    var f = c.fields[j] || {};
                    fields.push({ name: await decOrEmpty(V, f.name, key), value: await decOrEmpty(V, f.value, key),
                        type: Number.isInteger(f.type) ? f.type : 0, linkedId: Number.isInteger(f.linkedId) ? f.linkedId : null });
                }
                r.fields = fields;
            } catch (e) { r.partial = true; }
        }
        return r;
    }

    return { TYPE: TYPE, KIND: KIND, RULES: true, FIELDS: true, PAYLOADS: true, isCipher: isCipher, toCipher: toCipher, fromCipher: fromCipher };
});
