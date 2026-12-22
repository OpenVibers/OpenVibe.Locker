/* OpenVibe.Locker — a private paper sheet for one vault item (plan 394, the owner 12-05: "preview to the owner first,
   print only when they say"). A sheet holds the item's secrets (password, two-factor secret, notes such as backup
   codes), so it is not the account register, which never shows a secret. Everything here runs on the device: the
   server never sees a sheet.

     OVPaperSheet.sheetOf(record, type)  -> { title, site, username, secrets: [{ label, value, mono }] } or null
       Each value is the item's exact text (only a two-factor secret drops the spaces it is often written with).
     OVPaperSheet.chars(value)           -> the characters as a person sees them (a letter and its accents stay one)
     OVPaperSheet.groups(value)          -> ['abcd', 'efgh', 'ij']: long codes in fours, easier to copy by hand; joined
                                            they are the value again, so grouping only adds room on the page, never text;
                                            a group never splits a character (without Intl.Segmenter, only plain Latin
                                            codes are grouped)
     OVPaperSheet.gate()                 -> { preview(sheet), approve(token), print(fn), reset(), current(), state() }
       Printing needs a preview and then its own approval of that very preview: preview() returns its token, a new
       preview or reset() (closed, locked, edited) makes every earlier token stale, and print(fn) hands fn the sheet as
       it was previewed. Each approval prints once, then it is spent.
     OVPaperSheet.render(doc, sheet)     -> the sheet as an <article> (text only, never HTML from the item). Characters a
                                            page would not show (a leading or doubled space, a tab, a zero-width or
                                            direction mark) keep their place and get a visible label.
     OVPaperSheet.holdFocus(doc, within, redraw) -> runs redraw(); focus inside within() before it is given back after
*/
(function (root, factory) {
    var api = factory();
    if (typeof module === 'object' && module.exports) module.exports = api;
    if (root && root.document) root.OVPaperSheet = api;
})(typeof globalThis !== 'undefined' ? globalThis : this, function () {
    'use strict';
    function fail(code, message) { var e = new Error(message); e.code = code; return e; }
    function host(u) { try { return new URL(u).hostname.replace(/^www\./, ''); } catch (e) { return ''; } }

    var segmenter = null;
    try { segmenter = new Intl.Segmenter(undefined, { granularity: 'grapheme' }); } catch (e) { segmenter = null; }
    function chars(value) {
        var s = String(value == null ? '' : value);
        if (segmenter) return Array.from(segmenter.segment(s), function (x) { return x.segment; });
        // Without Intl.Segmenter: whole code points, with marks, joiners, variation selectors, skin tones and emoji tags
        // kept on the one before, and regional indicators in pairs (two make one flag).
        var out = [];
        Array.from(s).forEach(function (c) {
            var last = out.length ? out[out.length - 1] : '';
            if (last && (/^[\p{M}\u200c\u200d\ufe00-\ufe0f\u{1f3fb}-\u{1f3ff}\u{e0020}-\u{e007f}]/u.test(c) || /\u200d$/.test(last) ||
                (/^\p{Regional_Indicator}$/u.test(c) && /^\p{Regional_Indicator}$/u.test(last)))) out[out.length - 1] += c;
            else out.push(c);
        });
        return out;
    }
    // Without Intl.Segmenter, chars() is a close guess, not the rule (Hangul jamo, conjuncts, prepended marks), so only a
    // code whose every character is certainly one by itself (printable Latin) is put in fours; anything else stays whole.
    var PLAIN = /^[\u0021-\u007e\u00a1-\u00ac\u00ae-\u024f]*$/;
    function groups(value) {
        var s = String(value == null ? '' : value), cs = chars(s);
        if (cs.length < 9 || /\s/.test(s) || (!segmenter && !PLAIN.test(s))) return [s];
        var out = [];
        for (var i = 0; i < cs.length; i += 4) out.push(cs.slice(i, i + 4).join(''));
        return out;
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
        if (type === 'login' && d.password) secrets.push({ label: 'Password', value: String(d.password), mono: true });
        if (type === 'login' && d.totp && totpSecret(d.totp).replace(/\s+/g, '')) secrets.push({ label: 'Two-factor secret', value: totpSecret(d.totp).replace(/\s+/g, ''), mono: true });
        if (d.notes && String(d.notes).trim()) secrets.push({ label: type === 'note' ? 'Note' : 'Notes and backup codes', value: String(d.notes), mono: false });
        if (!secrets.length) return null;
        return { title: d.name || host(site) || (type === 'note' ? 'A note' : 'A login'), site: host(site), username: type === 'login' ? (d.username || '') : '', secrets: secrets };
    }

    function frozen(sheet) {
        var s = JSON.parse(JSON.stringify(sheet));
        s.secrets.forEach(Object.freeze);
        Object.freeze(s.secrets);
        return Object.freeze(s);
    }
    function gate() {
        var s = { sheet: null, token: 0, approved: 0 }, n = 0;
        return {
            preview: function (sheet) {
                if (!sheet || !Array.isArray(sheet.secrets)) throw fail('sheet.no_sheet', 'there is no sheet to preview');
                s.sheet = frozen(sheet); s.token = ++n; s.approved = 0;
                return s.token;
            },
            approve: function (token) {
                if (!s.sheet) throw fail('sheet.not_previewed', 'look at the preview before approving it');
                if (token !== s.token) throw fail('sheet.stale', 'this sheet changed after you looked at it; look at the preview again');
                s.approved = token;
            },
            print: function (fn) {
                if (!s.sheet || !s.approved || s.approved !== s.token) throw fail('sheet.not_approved', 'a private sheet prints only after you approve it');
                s.approved = 0;
                return fn(s.sheet);
            },
            reset: function () { s.sheet = null; s.token = 0; s.approved = 0; },
            current: function () { return s.token; },
            state: function () { return { previewed: !!s.sheet, approved: !!s.approved && s.approved === s.token }; },
        };
    }

    // The label a character gets when paper would not show it, or '' when it shows by itself.
    var HIDDEN = /[\p{Cc}\p{Cf}\p{Zs}\p{Zl}\p{Zp}]/u;
    function hidden(cs, i, code) {
        var c = cs[i];
        if (c === ' ') return code && (i === 0 || i === cs.length - 1 || cs[i - 1] === ' ' || cs[i + 1] === ' ') ? 'space' : '';
        if (c === '\n' || c === '\r\n' || c === '\r') return code ? 'new line' : '';
        if (c === '\t') return code ? 'tab' : '';
        var pic = /\p{Extended_Pictographic}/u.test(c);
        var odd = Array.from(c).filter(function (x) { return HIDDEN.test(x) && !(pic && x === '\u200d'); });
        return odd.map(function (x) { return 'U+' + x.codePointAt(0).toString(16).toUpperCase().padStart(4, '0'); }).join(' ');
    }
    function render(doc, sheet) {
        function el(tag, cls, text) { var n = doc.createElement(tag); if (cls) n.className = cls; if (text != null) n.textContent = text; return n; }
        function fill(parent, cs, from, to, code) {
            var run = '';
            for (var i = from; i < to; i++) {
                var label = hidden(cs, i, code);
                if (!label) { run += cs[i]; continue; }
                if (run) { parent.append(doc.createTextNode(run)); run = ''; }
                var m = el('span', 'paper-sheet-mark', cs[i]);
                m.setAttribute('data-char', label);
                parent.append(m);
            }
            if (run) parent.append(doc.createTextNode(run));
        }
        var art = el('article', 'paper-sheet');
        art.setAttribute('translate', 'no');
        var head = el('header', 'paper-sheet-head');
        head.append(el('p', 'paper-sheet-brand', 'OpenVibe.Locker · private sheet'), el('h3', null, sheet.title));
        var who = [sheet.site, sheet.username].filter(Boolean).join(' · ');
        if (who) head.append(el('p', 'paper-sheet-who', who));
        art.append(head);
        for (var i = 0; i < sheet.secrets.length; i++) {
            var x = sheet.secrets[i], cs = chars(x.value);
            var box = el('section', 'paper-sheet-secret');
            var out = el(x.mono ? 'p' : 'pre', x.mono ? 'paper-sheet-code' : 'paper-sheet-text');
            if (x.mono) {
                var at = 0;
                groups(x.value).forEach(function (g) {
                    var span = el('span', 'paper-sheet-group'), len = chars(g).length;
                    fill(span, cs, at, at + len, true);
                    at += len;
                    out.append(span);
                });
            } else fill(out, cs, 0, cs.length, false);
            box.append(el('p', 'paper-sheet-label', x.label), out);
            art.append(box);
        }
        art.append(el('p', 'paper-sheet-foot', 'Keep this somewhere only you can reach. Anyone holding it can use these.'));
        return art;
    }

    // A redraw replaces the page around the sheet; whoever was typing or tabbing inside it keeps their place: the same
    // control if it is back on the page, else the one with the same data-focus in the new sheet.
    function holdFocus(doc, within, redraw) {
        var box = within(), a = doc.activeElement;
        var had = a && box && box.contains(a) ? a : null;
        var key = had && had.getAttribute ? had.getAttribute('data-focus') : null;
        var sel = null;
        try { if (had && typeof had.selectionStart === 'number') sel = [had.selectionStart, had.selectionEnd]; } catch (e) { sel = null; }
        var out = redraw();
        if (!had) return out;
        var now = within();
        var to = now && had.isConnected && now.contains(had) ? had : (now && key && /^[a-z-]+$/.test(key) ? now.querySelector('[data-focus="' + key + '"]') : null);
        if (to && doc.activeElement !== to) {
            to.focus({ preventScroll: true });
            if (to === had && sel) { try { to.setSelectionRange(sel[0], sel[1]); } catch (e) { /* not a text field */ } }
        }
        return out;
    }

    return { sheetOf: sheetOf, chars: chars, groups: groups, gate: gate, render: render, holdFocus: holdFocus };
});
