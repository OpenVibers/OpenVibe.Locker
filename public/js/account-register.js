/* OpenVibe.Locker — the printable account register on /passwords (plan 394): every login's name, site, username and
   whether it has two-factor, and nothing else. It never holds a secret (no password, two-factor secret or code, no notes,
   no full address: a link's path or query can carry a token), so it prints with its own button and needs no approval,
   unlike a private paper sheet (paper-sheet.js). It runs on the device: the server never sees the list.

     OVRegister.rowsOf(items) -> [{ name, site, username, twoFactor }], sorted; items as vault-app.js keeps them
                                 ({ row: { type, deleted_at }, data }). Only logins that are open and not in the trash.
     OVRegister.render(doc, rows, { date }) -> the list as an <article> (text only, never HTML from an item)
*/
(function (root, factory) {
    var api = factory();
    if (typeof module === 'object' && module.exports) module.exports = api;
    if (root && root.document) root.OVRegister = api;
})(typeof globalThis !== 'undefined' ? globalThis : this, function () {
    'use strict';
    // Only the host name: never the scheme's user and password, the path, the query or the fragment.
    function host(u) { try { return new URL(String(u)).hostname.replace(/^www\./, ''); } catch (e) { return ''; } }
    function text(v) { return String(v == null ? '' : v).trim(); }

    function rowsOf(items) {
        var out = [];
        (items || []).forEach(function (it) {
            var row = (it && it.row) || {}, d = (it && it.data) || {};
            if (row.type !== 'login' || row.deleted_at || d.broken) return;
            out.push(Object.freeze({
                name: text(d.name),
                site: host((d.uris || [])[0] || ''),
                username: text(d.username),
                twoFactor: !!text(d.totp),
            }));
        });
        function key(r) { return (r.name || r.site || '').toLocaleLowerCase(); }
        out.sort(function (a, b) { return key(a).localeCompare(key(b)) || a.username.localeCompare(b.username); });
        return Object.freeze(out);
    }

    function render(doc, rows, opts) {
        function el(tag, cls, t) { var n = doc.createElement(tag); if (cls) n.className = cls; if (t != null) n.textContent = t; return n; }
        var art = el('article', 'paper-sheet paper-register');
        art.setAttribute('translate', 'no');
        var head = el('header', 'paper-sheet-head');
        var n = rows.length, date = opts && opts.date ? ' · ' + opts.date : '';
        head.append(el('p', 'paper-sheet-brand', 'OpenVibe.Locker · account list'), el('h3', null, 'Your accounts'),
            el('p', 'paper-sheet-who', n + (n === 1 ? ' login' : ' logins') + date));
        art.append(head);
        if (!n) art.append(el('p', 'paper-sheet-who', 'No logins yet.'));
        else {
            var list = el('ol', 'paper-register-list');
            rows.forEach(function (r) {
                var li = el('li', 'paper-register-row');
                var who = el('div', 'paper-register-who');
                who.append(el('p', 'paper-register-name', r.name || r.site || 'A login'));
                var sub = [r.name && r.site && r.site !== r.name.toLowerCase() ? r.site : '', r.username || 'No username'].filter(Boolean).join(' · ');
                who.append(el('p', 'paper-register-sub', sub));
                li.append(who, el('p', r.twoFactor ? 'paper-register-2fa is-on' : 'paper-register-2fa', r.twoFactor ? 'Two-factor: yes' : 'Two-factor: no'));
                list.append(li);
            });
            art.append(list);
        }
        art.append(el('p', 'paper-sheet-foot', 'No passwords, codes or notes are on this list. Those stay in your vault.'));
        return art;
    }

    return { rowsOf: rowsOf, render: render };
});
