/* OpenVibe.Locker — which logins sit on the company's hardware keys (plan 321, 12-23).

   The two-factor entries live on a first hardware key; a second key is being copied. A login records, in three of
   Bitwarden's own custom fields (each encrypted on the device like every other field, and shown in Bitwarden's apps):

     "Hardware key 1"   "on"                         the entry is on the first key (current recovery)
     "Hardware key 2"   "pending" | "confirmed"      the copy to the second key: waiting, or a code from it worked
     "Key priority"     identity | domains | money | servers | code | ai | channels

   Only these marks are read: never a code, secret or password. `coverage` lists what is left by priority, and `check`
   keeps the plan's two rules: an entry is never taken off the first key, and the second key is only tracked for an
   entry the first key still holds. Other custom fields (made in Bitwarden's apps) are kept as they are.

     OVHardwareKeys.read(record)              { first, second, priority }
     OVHardwareKeys.write(record, marks)      the record's fields with the marks set, every other field kept
     OVHardwareKeys.check(before, after, record)   null, or the words that say why not (with the record: also when
                                              writing the marks would not read back as chosen, see below)
     OVHardwareKeys.coverage(items)           { onFirst, confirmed, pending, notStarted, unreadable, left: [{ id, title, priority, second }] }
*/
(function (root, factory) {
    var api = factory();
    if (typeof module === 'object' && module.exports) module.exports = api;
    if (root && root.document) root.OVHardwareKeys = api;
})(typeof globalThis !== 'undefined' ? globalThis : this, function () {
    'use strict';
    var FIRST = 'Hardware key 1', SECOND = 'Hardware key 2', PRIORITY = 'Key priority';
    // Most important first: losing these locks the company out of everything else.
    var PRIORITIES = [['identity', 'Identity and email'], ['domains', 'Domains'], ['money', 'Money'], ['servers', 'Servers'],
        ['code', 'Code'], ['ai', 'AI'], ['channels', 'Channels']];
    var RANK = {}; PRIORITIES.forEach(function (p, i) { RANK[p[0]] = i; });

    // Each mark is one tracked field: the first of that name whose value Locker reads. Every other field, a second one of
    // the same name included (a hidden note an app keeps there, a Bitwarden boolean "true"), is never read or written.
    function norm(f) { return String(f.value || '').trim().toLowerCase(); }
    var READS = {};
    READS[FIRST] = function (v) { return v === 'on'; };
    READS[SECOND] = function (v) { return v === 'pending' || v === 'confirmed'; };
    READS[PRIORITY] = function (v) { return Object.prototype.hasOwnProperty.call(RANK, v); };
    function tracked(list, name) {
        for (var i = 0; i < list.length; i++) if (list[i] && list[i].name === name && READS[name](norm(list[i]))) return i;
        return -1;
    }
    function listOf(record) { return Array.isArray(record && record.fields) ? record.fields : []; }
    function valueOf(list, name) { var i = tracked(list, name); return i < 0 ? '' : norm(list[i]); }
    function read(record) {
        var list = listOf(record);
        return { first: valueOf(list, FIRST) === 'on', second: valueOf(list, SECOND), priority: valueOf(list, PRIORITY) };
    }
    function wanted(marks) {
        var m = marks || {}, want = {};
        want[FIRST] = m.first ? 'on' : '';
        want[SECOND] = m.second === 'pending' || m.second === 'confirmed' ? m.second : '';
        want[PRIORITY] = Object.prototype.hasOwnProperty.call(RANK, m.priority) ? m.priority : '';
        return want;
    }
    // Only a mark that changed is written again, and only its tracked field: changed in place (its type and position
    // kept), removed when the mark is cleared, or added at the end when there was none.
    function write(record, marks) {
        var list = listOf(record), was = read(record), want = wanted(marks);
        var had = {};
        had[FIRST] = was.first ? 'on' : ''; had[SECOND] = was.second; had[PRIORITY] = was.priority;
        var out = list.slice(), drop = {}, added = [];
        [FIRST, SECOND, PRIORITY].forEach(function (n) {
            if (want[n] === had[n]) return;
            var i = tracked(list, n);
            if (i < 0) added.push({ name: n, value: want[n], type: 0 });
            else if (want[n]) out[i] = Object.assign({}, list[i], { value: want[n] });
            else drop[i] = true;
        });
        return out.filter(function (f, i) { return !drop[i]; }).concat(added);
    }
    // A clear is ambiguous when a second field of the mark's name also holds a value Locker reads ("pending", then a
    // hidden "confirmed"): removing the tracked one would promote the other, so the saved login would say what nobody
    // chose (the second key confirmed, the login off the list of what is left) and the next clear would delete the
    // app's field. Locker does not guess which one is meant: it refuses, and the user removes the spare in Bitwarden.
    function ambiguous(record, marks) {
        var want = wanted(marks), got = read({ fields: write(record, marks) });
        var back = {};
        back[FIRST] = got.first ? 'on' : ''; back[SECOND] = got.second; back[PRIORITY] = got.priority;
        var names = [FIRST, SECOND, PRIORITY];
        for (var i = 0; i < names.length; i++) {
            var n = names[i];
            if (back[n] !== want[n]) return 'This login has more than one "' + n + '" field, so Locker cannot change it without another taking its place. Remove the one you do not need in a Bitwarden app, then change it here.';
        }
        return null;
    }
    function check(before, after, record) {
        if (before && before.first && !(after && after.first)) return 'Keep it on the first key. Locker never takes an entry off it: the first key stays your way back in.';
        if (after && after.second && !after.first) return 'Mark it on the first key too. The first key keeps working while the second is copied.';
        if (record !== undefined) return ambiguous(record, after);
        return null;
    }
    function hostOf(u) { try { return new URL(u).hostname.replace(/^www\./, ''); } catch (e) { return ''; } }
    function coverage(items) {
        var out = { onFirst: 0, confirmed: 0, pending: 0, notStarted: 0, unreadable: 0, left: [] };
        (Array.isArray(items) ? items : []).forEach(function (it) {
            if (!it || !it.row || it.row.deleted_at || it.row.type !== 'login') return;
            // One this device could not open (or open in full: partial, vault-cipher.js) is not "not on a key": it is
            // unknown, and said so.
            if (!it.data || it.data.broken || it.data.partial) { out.unreadable++; return; }
            var m = read(it.data);
            if (!m.first) return;
            out.onFirst++;
            if (m.second === 'confirmed') { out.confirmed++; return; }
            if (m.second === 'pending') out.pending++; else out.notStarted++;
            out.left.push({ id: it.row.id, title: it.data.name || hostOf((it.data.uris || [])[0]) || 'A login', priority: m.priority, second: m.second });
        });
        var rank = function (p) { return Object.prototype.hasOwnProperty.call(RANK, p) ? RANK[p] : PRIORITIES.length; };
        out.left.sort(function (a, b) { return rank(a.priority) - rank(b.priority) || a.title.localeCompare(b.title); });
        return out;
    }
    function label(priority) { return Object.prototype.hasOwnProperty.call(RANK, priority) ? PRIORITIES[RANK[priority]][1] : 'No priority'; }

    return { FIRST: FIRST, SECOND: SECOND, PRIORITY: PRIORITY, PRIORITIES: PRIORITIES, read: read, write: write, check: check, coverage: coverage, label: label };
});
