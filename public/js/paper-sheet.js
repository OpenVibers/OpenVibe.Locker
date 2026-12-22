/* OpenVibe.Locker — a private paper sheet for one vault item (plan 394, the owner 12-05: "preview to the owner first,
   print only when they say"). A sheet holds the item's secrets (password, two-factor secret, notes such as backup
   codes), so it is not the account register, which never shows a secret. Everything here runs on the device: the
   server never sees a sheet.

     OVPaperSheet.sheetOf(record, type)  -> { title, site, username, secrets: [{ label, value, mono }] } or null
     OVPaperSheet.groups(value)          -> 'abcd efgh ij' (long codes in fours, easier to copy by hand)
     OVPaperSheet.gate()                 -> { preview(), approve(), print(fn), state() }
       Printing needs a preview and then its own approval; each approval prints once, then it is spent.
     OVPaperSheet.render(doc, sheet)     -> the sheet as an <article> (text only, never HTML from the item)
*/
(function (root, factory) {
    var api = factory();
    if (typeof module === 'object' && module.exports) module.exports = api;
    if (root && root.document) root.OVPaperSheet = api;
})(typeof globalThis !== 'undefined' ? globalThis : this, function () {
    'use strict';
    function fail(code, message) { var e = new Error(message); e.code = code; return e; }
    function host(u) { try { return new URL(u).hostname.replace(/^www\./, ''); } catch (e) { return ''; } }

    function groups(value) {
        var s = String(value || '');
        if (s.length < 9 || /\s/.test(s)) return s;
        return s.match(/.{1,4}/g).join(' ');
    }
    function totpSecret(t) {
        var s = String(t || '').trim();
        if (!/^otpauth:/i.test(s)) return s;
        try { return new URL(s).searchParams.get('secret') || s; } catch (e) { return s; }
    }

    function sheetOf(record, type) {
        var d = record || {};
        var site = (d.uris || [])[0] || '';
        var secrets = [];
        if (type === 'login' && d.password) secrets.push({ label: 'Password', value: groups(d.password), mono: true });
        if (type === 'login' && d.totp) secrets.push({ label: 'Two-factor secret', value: groups(totpSecret(d.totp).replace(/\s+/g, '')), mono: true });
        if (d.notes && String(d.notes).trim()) secrets.push({ label: type === 'note' ? 'Note' : 'Notes and backup codes', value: String(d.notes).trim(), mono: false });
        if (!secrets.length) return null;
        return { title: d.name || host(site) || (type === 'note' ? 'A note' : 'A login'), site: host(site), username: type === 'login' ? (d.username || '') : '', secrets: secrets };
    }

    function gate() {
        var s = { previewed: false, approved: false };
        return {
            preview: function () { s.previewed = true; s.approved = false; },
            approve: function () {
                if (!s.previewed) throw fail('sheet.not_previewed', 'look at the preview before approving it');
                s.approved = true;
            },
            print: function (fn) {
                if (!s.previewed || !s.approved) throw fail('sheet.not_approved', 'a private sheet prints only after you approve it');
                s.approved = false;
                return fn();
            },
            state: function () { return { previewed: s.previewed, approved: s.approved }; },
        };
    }

    function render(doc, sheet) {
        function el(tag, cls, text) { var n = doc.createElement(tag); if (cls) n.className = cls; if (text != null) n.textContent = text; return n; }
        var art = el('article', 'paper-sheet');
        var head = el('header', 'paper-sheet-head');
        head.append(el('p', 'paper-sheet-brand', 'OpenVibe.Locker · private sheet'), el('h3', null, sheet.title));
        var who = [sheet.site, sheet.username].filter(Boolean).join(' · ');
        if (who) head.append(el('p', 'paper-sheet-who', who));
        art.append(head);
        for (var i = 0; i < sheet.secrets.length; i++) {
            var x = sheet.secrets[i];
            var box = el('section', 'paper-sheet-secret');
            box.append(el('p', 'paper-sheet-label', x.label), el(x.mono ? 'p' : 'pre', x.mono ? 'paper-sheet-code' : 'paper-sheet-text', x.value));
            art.append(box);
        }
        art.append(el('p', 'paper-sheet-foot', 'Keep this somewhere only you can reach. Anyone holding it can use these.'));
        return art;
    }

    return { sheetOf: sheetOf, groups: groups, gate: gate, render: render };
});
