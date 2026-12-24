/* OpenVibe.Locker — vault health (plan 320): which saved logins need a new password. It runs on the opened items in
   this tab only: nothing is sent anywhere, and the server never learns which logins are weak or share a password.
     weak      the password scores under "Good" (the same words as the vault password meter)
     reused    the same password is on two or more logins
     insecure  the website opens over plain http://
   Logins in the trash and items this device could not open are left out. */
(function (root) {
    'use strict';
    /** The kit's words (ov-locker.js): four words, or 16 characters or more, is good. */
    function strength(pw) {
        const s = String(pw || '');
        const words = s.trim().split(/\s+/).filter((w) => w.length >= 3).length;
        const kinds = [/[a-z]/, /[A-Z]/, /[0-9]/, /[^a-zA-Z0-9\s]/].filter((r) => r.test(s)).length;
        let n = s.length >= 20 || words >= 5 ? 4 : s.length >= 16 || words >= 4 ? 3 : s.length >= 12 && kinds >= 3 ? 3 : s.length >= 10 ? 2 : s.length >= 6 ? 1 : 0;
        if (/^(.)\1+$/.test(s) || /^(password|123456|qwerty)/i.test(s)) n = Math.min(n, 1);
        return { n, words: ['', 'Too easy to guess', 'Getting there', 'Good', 'Strong'][n] || '' };
    }
    function insecure(uris) {
        return (Array.isArray(uris) ? uris : []).some((u) => {
            try { return new URL(String(u)).protocol === 'http:'; } catch { return false; }
        });
    }
    /**
     * items: [{ id, type, deleted, broken, data: { password, uris } }].
     * Returns { issues: Map(id → [{ kind, others? }]), counts: { weak, reused, insecure }, checked, total }.
     */
    function check(items) {
        const live = (items || []).filter((it) => it && it.type === 'login' && !it.deleted && !it.broken && it.data);
        const byPassword = new Map();
        for (const it of live) {
            const pw = typeof it.data.password === 'string' ? it.data.password : '';
            if (!pw) continue;
            if (!byPassword.has(pw)) byPassword.set(pw, []);
            byPassword.get(pw).push(it.id);
        }
        const issues = new Map();
        const counts = { weak: 0, reused: 0, insecure: 0 };
        const add = (id, issue) => { if (!issues.has(id)) issues.set(id, []); issues.get(id).push(issue); counts[issue.kind]++; };
        let checked = 0;
        for (const it of live) {
            const pw = typeof it.data.password === 'string' ? it.data.password : '';
            if (pw) {
                checked++;
                if (strength(pw).n < 3) add(it.id, { kind: 'weak' });
                const same = byPassword.get(pw).length;
                if (same > 1) add(it.id, { kind: 'reused', others: same - 1 });
            }
            if (insecure(it.data.uris)) add(it.id, { kind: 'insecure' });
        }
        return { issues, counts, checked, total: issues.size };
    }
    /** Plain words for one login's issues, shown on its row. */
    function words(list) {
        return (list || []).map((i) => (i.kind === 'weak' ? 'Weak password'
            : i.kind === 'reused' ? `Same password on ${i.others} other login${i.others === 1 ? '' : 's'}`
                : i.kind === 'insecure' ? 'Site opens without https' : '')).filter(Boolean).join(' · ');
    }
    /** The line above the list: what was found, or that all is well. A login with no password can still be on a site
        without https, so "nothing to check" needs no password and no issue; and the advice matches what was found:
        changing a password for weak and reused ones, the site's address for http-only ones. */
    function summary(report) {
        if (!report || (!report.checked && !report.total)) return 'No saved passwords to check yet.';
        if (!report.total) return `All ${report.checked} password${report.checked === 1 ? ' looks' : 's look'} good: none weak, none used twice. Checked on this device only.`;
        const c = report.counts, parts = [], advice = [];
        if (c.weak) parts.push(`${c.weak} weak`);
        if (c.reused) parts.push(`${c.reused} used on more than one login`);
        if (c.insecure) parts.push(`${c.insecure} login${c.insecure === 1 ? '' : 's'} without https`);
        if (c.weak || c.reused) advice.push('Change each weak or reused password on its site, then save it here.');
        if (c.insecure) advice.push('Where a site has an https:// address, save that one instead.');
        return `${parts.join(' · ')}. ${advice.join(' ')} Checked on this device only.`;
    }
    const api = { strength, check, words, summary };
    if (typeof module !== 'undefined') module.exports = api;
    else root.OVVaultHealth = api;
})(globalThis);
