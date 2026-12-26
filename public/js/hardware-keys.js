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
     OVHardwareKeys.check(before, after)      null, or the words that say why not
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

    function valueOf(fields, name) {
        var list = Array.isArray(fields) ? fields : [];
        for (var i = 0; i < list.length; i++) if (list[i] && list[i].name === name) return String(list[i].value || '').trim().toLowerCase();
        return '';
    }
    function read(record) {
        var f = record && record.fields;
        var second = valueOf(f, SECOND), priority = valueOf(f, PRIORITY);
        return {
            first: valueOf(f, FIRST) === 'on',
            second: second === 'pending' || second === 'confirmed' ? second : '',
            priority: Object.prototype.hasOwnProperty.call(RANK, priority) ? priority : '',
        };
    }
    // Only a mark that changed is written again. A field of the same name whose value Locker does not read (a Bitwarden
    // boolean "true", a priority typed in an app) is kept as it is by an edit that leaves that mark alone.
    function write(record, marks) {
        var was = read(record), m = marks || {};
        var want = {};
        want[FIRST] = m.first ? 'on' : '';
        want[SECOND] = m.second === 'pending' || m.second === 'confirmed' ? m.second : '';
        want[PRIORITY] = Object.prototype.hasOwnProperty.call(RANK, m.priority) ? m.priority : '';
        var had = {};
        had[FIRST] = was.first ? 'on' : ''; had[SECOND] = was.second; had[PRIORITY] = was.priority;
        var changed = [FIRST, SECOND, PRIORITY].filter(function (n) { return want[n] !== had[n]; });
        var kept = (Array.isArray(record && record.fields) ? record.fields : []).filter(function (f) { return !f || changed.indexOf(f.name) < 0; });
        changed.forEach(function (n) { if (want[n]) kept.push({ name: n, value: want[n], type: 0 }); });
        return kept;
    }
    function check(before, after) {
        if (before && before.first && !(after && after.first)) return 'Keep it on the first key. Locker never takes an entry off it: the first key stays your way back in.';
        if (after && after.second && !after.first) return 'Mark it on the first key too. The first key keeps working while the second is copied.';
        return null;
    }
    function hostOf(u) { try { return new URL(u).hostname.replace(/^www\./, ''); } catch (e) { return ''; } }
    function coverage(items) {
        var out = { onFirst: 0, confirmed: 0, pending: 0, notStarted: 0, unreadable: 0, left: [] };
        (Array.isArray(items) ? items : []).forEach(function (it) {
            if (!it || !it.row || it.row.deleted_at || it.row.type !== 'login') return;
            // One this device could not open is not "not on a key": it is unknown, and said so.
            if (!it.data || it.data.broken) { out.unreadable++; return; }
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
