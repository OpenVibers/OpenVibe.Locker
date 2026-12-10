'use strict';
const express = require('express');
const shell = require('openvibe-shared/shell');
const kit = require('openvibe-shared/kit');
const { ID } = require('./service');
const esc = (x) => String(x).replace(/[&<>"']/g, (s) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[s]));
const warning = 'If you lose the password (or your locker passphrase and recovery kit), nobody can open this, including OpenVibe.';
const button = (action, label, cls = '') => `<button type="button" data-action="${action}" class="${cls}">${label}</button>`;
const device = `<section class="device panel"><div><span class="eyebrow">ON THIS DEVICE</span><h2 id="lock-state">Your locker is locked</h2><p id="fingerprint">Unlock to open your files. Your keys stay here.</p></div><div class="actions">${button('unlock', 'Unlock locker', 'primary')}${button('lock', 'Lock now')}</div></section>`;
const report = `<form id="report-form" class="report"><label>Report this item<select name="reason"><option value="abuse">Abuse</option><option value="illegal">Illegal content</option><option value="malware">Malware</option><option value="other">Other concern</option></select></label><button>Send report</button><p class="muted">Reports identify the item. Its content and key stay private.</p></form>`;
function createPages({ config }) {
    const r = express.Router();
    const nav = [{ label: 'Locker', href: '/' }, { label: 'Drive', href: '/drive' }, { label: 'Passwords', href: '/passwords' }, { label: 'Sends', href: '/sends' }, { label: 'Recovery kit', href: '/recovery' }, { label: 'Docs', href: '/docs' }];
    // The home and the docs are public (robots.txt allows them and the sitemap lists them); every other page is private
    // and stays out of search (the network SEO crawl of 2026-11-21 found the two listed pages marked noindex).
    const PUBLIC = new Set(['home', 'docs']);
    const DESCRIPTIONS = {
        home: 'Your files, passwords and private sends, locked on your device before they leave it. Private by math: OpenVibe stores only encrypted bytes.',
        docs: 'How Locker locks work for people and agents: people, password and link locks, Drive and Sends, and locking a file for an @name with the SDK.',
    };
    function page(req, res, title, body, mode, id = '') {
        const boot = JSON.stringify({ network: config.networkUrl, mode, id }).replaceAll('<', '\\u003c');
        const listed = PUBLIC.has(mode);
        res.set({ 'Cache-Control': 'private, no-store', 'Referrer-Policy': 'no-referrer', ...(listed ? {} : { 'X-Robots-Tag': 'noindex' }) }).type('html').send(shell.page({
            name: 'OpenVibe.Locker', siteName: 'OpenVibe.Locker', title: `${title} · OpenVibe.Locker`, titleSuffix: '', lang: 'en',
            description: DESCRIPTIONS[mode] || DESCRIPTIONS.home, canonical: `${config.baseUrl}${req.path}`, robots: listed ? 'index, follow' : 'noindex, nofollow',
            navbar: { service: 'locker', history: false, brandName: 'OpenVibe.Locker', apiBase: config.networkUrl, links: nav.map((n) => ({ ...n, active: req.path === n.href })),
                sessionUrl: '/auth/me', tokenUrl: '/auth/navbar-token', loginUrl: '/auth/login?next={path}', logoutUrl: '/auth/logout?next={path}',
                silentLogin: '/auth/login?silent=1&next={url}' },
            footer: { service: 'locker', variant: 'full', brandName: 'OpenVibe.Locker' },
            head: '<link rel="stylesheet" href="/shared/kit.css"><link rel="stylesheet" href="/shared/ov-locker.css"><link rel="stylesheet" href="/css/locker.css"><link rel="icon" href="/icon.svg"><meta name="referrer" content="no-referrer">',
            body: `<div id="navbar-mount"></div><main id="main" class="locker-page" data-mode="${mode}"><div id="notice" role="status" aria-live="polite"></div>${body}</main><script>window.LockerPage=${boot};window.OpenVibeLockerConfig={network:'',reauthUrl:'/reauth'};</script><script src="/shared/ov-locker-core.js"></script><script src="/shared/ov-locker.js"></script><script src="/shared/ov-share.js"></script><script src="/js/payload.js"></script><script src="/js/passwords.js"></script><script src="/js/app.js"></script>`,
        }));
    }
    const GONE = {
        page: { title: 'Page not found', text: 'There is nothing at this address. It may have moved, or the link has a typo.' },
        send: { title: 'This Send link is not right', text: 'A Send link has a long code after /s/. Copy the whole link again from the person who sent it.' },
    };
    function gone(req, res, what) {
        res.status(404);
        const html = /\btext\/html\b/.test(req.get('accept') || '');
        if (!html || req.path.startsWith('/api/')) return res.json({ error: 'not_found' });
        const g = GONE[what] || GONE.page;
        return page(req, res, g.title, kit.gone({ title: g.title, text: g.text, actions: [{ href: '/', label: 'Locker home' }, { href: '/drive', label: 'Your Drive' }] }), 'notfound');
    }
    r.get('/', (req, res) => page(req, res, 'Keep it yours', `<header class="hero"><div><h1>Keep it<br><em>yours.</em></h1><p class="lead">A private place for your files.<br>Locked on your device, before they leave it.</p><div class="actions"><a class="button primary" href="/drive">Open your Drive</a><a class="button" href="/sends">Send something privately</a></div></div><div class="lock-art" aria-hidden="true"><div class="shackle"></div><div class="lock-body"><span></span></div><span class="art-caption">ONLY YOU HOLD THE KEYS</span></div></header>${device}<section class="grid"><a class="panel feature" href="/drive"><span class="number">01 / DRIVE</span><h2>Your files.<br>Your keys.</h2><p>Files and folders encrypted on your device. Share with people you choose.</p><span class="link-label">Go to Drive</span></a><a class="panel feature" href="/sends"><span class="number">02 / SENDS</span><h2>A link with<br>a time limit.</h2><p>Send a file or a private note. Choose when it expires and how often it can be opened.</p><span class="link-label">Create a Send</span></a></section><section class="plain"><h2>Private, including from us.</h2><p>OpenVibe stores encrypted bytes. Names, file types and content stay inside the lock. We can see the owner, padded size and time.</p><p>${warning}</p><a class="button" href="/recovery">Set up your locker and keep a recovery kit</a></section>`, 'home'));
    r.get('/drive', (req, res) => page(req, res, 'Drive', `<header class="page-heading"><p class="eyebrow">YOUR PRIVATE SPACE</p><h1>Drive</h1><p>Files and folders that only you and the people you choose can open.</p></header>${device}<div id="account" class="storage"></div><section class="panel"><div class="section-heading"><h2>Your files</h2><a href="/files/shared">Shared with you</a></div><div class="upload-grid"><form id="upload-form"><label>Choose a file<input name="file" type="file" required></label><label>Folder<select id="upload-parent" name="parent"><option value="">Drive</option></select></label><button class="primary">Lock and upload</button></form><form id="folder-form"><label>New folder name<input name="name" maxlength="200" required autocomplete="off"></label><button>Create locked folder</button></form></div><p id="progress" role="status"></p><nav id="folders" aria-label="Folders" class="actions"></nav><div id="items" class="item-list"><p class="empty">Sign in to see your encrypted files.</p></div></section>`, 'drive'));
    r.get('/passwords', (req, res) => page(req, res, 'Passwords', `<header class="page-heading"><p class="eyebrow">LOCKED ON YOUR DEVICE</p><h1>Your passwords.</h1><p>Encrypted in your browser before they are saved, then ready on every device where you unlock your locker. OpenVibe cannot read them.</p></header>${device}<div id="account" class="storage"></div><section class="panel"><h2>Add a login</h2><form id="login-form"><div class="grid"><label>Website URL<input name="site" type="url" required autocomplete="url" placeholder="https://example.com"></label><label>Username<input name="username" autocomplete="username"></label><label>Password<input name="password" type="password" autocomplete="new-password" required></label><label>Two-factor secret or otpauth:// link (optional)<input name="totp" autocomplete="off" spellcheck="false"></label></div><label>Notes<textarea name="notes" rows="3"></textarea></label><div class="actions"><button class="primary">Save encrypted login</button><button id="generate-password" type="button">Generate password</button></div></form><p id="progress" role="status"></p></section><section class="panel"><div class="section-heading"><h2>Saved logins</h2><input id="login-search" type="search" placeholder="Search unlocked logins" aria-label="Search saved logins"><label class="codes-only" title="Only logins with an authenticator code: Locker as your authenticator app"><input id="login-codes-only" type="checkbox" role="switch"> Codes only</label><label class="button" title="A Bitwarden JSON export, a CSV from any password manager, or authenticator otpauth links">Import passwords<input id="login-import" type="file" accept=".csv,text/csv,.json,application/json,.txt,text/plain" hidden></label></div><p>Search and site icons are created on this device after unlock. CSV files are read here and uploaded only as encrypted login items.</p><div id="items" class="item-list"></div></section><section class="panel"><h2>Check for a breach</h2><p>For each check, only the first five characters of the password’s SHA-1 hash are sent to Have I Been Pwned. The rest stays on this device.</p><p id="breach-consent">Each check asks before sending that five-character prefix to Have I Been Pwned.</p></section>`, 'passwords'));
    r.get('/sends', (req, res) => page(req, res, 'Sends', `<header class="page-heading"><p class="eyebrow">PRIVATE, FOR A WHILE</p><h1>Sends</h1><p>A locked file or note. The recipient needs only the full link.</p></header><section class="panel"><h2>Create a Send</h2><form id="send-form"><div class="grid"><label>A file<input name="file" type="file"></label><label>Or a private note<textarea name="text" rows="4" maxlength="1048576" placeholder="Write your note here"></textarea></label></div><div class="grid"><label>Expires after<select name="expires"><option value="3600">1 hour</option><option value="86400" selected>1 day</option><option value="604800">7 days</option><option value="2592000">30 days</option></select></label><label>Download limit (optional)<input name="limit" type="number" min="1" max="100000" placeholder="Until it expires"></label></div><p class="warning">${warning}</p><button class="primary">Lock and create link</button></form><p id="progress" role="status"></p><div id="send-result"></div></section><section class="plain"><p>The key stays after # in the link and is never sent to OpenVibe. Anyone with the full link can open the Send and keep a copy. Each download attempt counts, including interrupted downloads.</p></section><section class="panel"><h2>Your Sends</h2><div id="items" class="item-list"><p class="empty">Sign in to create and manage Sends.</p></div></section>`, 'sends'));
    r.get('/recovery', (req, res) => page(req, res, 'Recovery kit', `<header class="page-heading"><p class="eyebrow">KEEP A WAY BACK IN</p><h1>Your recovery kit.</h1><p>24 words. Shown once. Kept by you.</p></header>${device}<section class="panel recovery"><h2>Make your locker</h2><p>Choose a passphrase or a supported passkey on this device. Your recovery kit can restore your keys on a new device.</p><p class="warning">${warning}</p><div class="actions">${button('setup', 'Set up my locker', 'primary')}${button('unlock', 'I already have a locker')}</div><p>The setup screen lets you print or save the words, then checks two of them. Store the kit somewhere only you can reach. OpenVibe cannot display it again.</p><p>A passkey belongs to this site and device. If it is unavailable, use your recovery kit.</p></section>`, 'recovery'));
    r.get('/s/:id', (req, res) => { if (!ID.test(req.params.id)) return gone(req, res, 'send'); page(req, res, 'A private Send', `<header class="page-heading"><p class="eyebrow">SOMEONE SENT YOU SOMETHING PRIVATE</p><h1>A locked Send.</h1><p id="item-description">Open it on this device with the key in your link.</p></header><section class="panel"><div id="opened"></div>${button('open-send', 'Open this Send', 'primary')}<p id="progress" role="status"></p></section>${report}`, 'send', req.params.id); });
    r.get('/files/shared', (req, res) => page(req, res, 'Shared with you', `<header class="page-heading"><p class="eyebrow">FOR YOUR EYES</p><h1>Shared with you.</h1></header>${device}<section class="panel"><div id="items" class="item-list"></div></section>`, 'shared'));
    r.get('/files/:id', (req, res) => { if (!ID.test(req.params.id)) return res.sendStatus(404); page(req, res, 'A locked file', `<header class="page-heading"><p class="eyebrow">OPEN ON YOUR DEVICE</p><h1 id="file-name">A locked file.</h1><p id="item-description">Its name and content are encrypted.</p></header>${device}<section class="panel"><div id="opened"></div><div class="actions">${button('download', 'Open and download', 'primary')}<span data-owner-only hidden>${button('share', 'Share with people')}</span></div><form id="rename-form" data-owner-only hidden><label>New file name<input name="name" required maxlength="200" autocomplete="off"></label><button>Rename inside the lock</button></form><p id="progress" role="status"></p></section>${report}`, 'file', req.params.id); });
    r.get('/staff', (req, res) => page(req, res, 'Reports', '<header class="page-heading"><p class="eyebrow">MODERATION</p><h1>Reports</h1><p>Review reports by item and account. Encrypted content stays private.</p></header><section class="panel"><div id="reports"></div></section>', 'staff'));
    // The public pages only: Drive, Sends, files and the recovery kit are private and stay out (the head links here).
    r.get('/sitemap.xml', (_req, res) => {
        const base = String(config.baseUrl || 'https://openvibe.locker').replace(/\/+$/, '');
        const urls = ['/', '/docs'].map((p) => `<url><loc>${base}${p}</loc></url>`).join('');
        res.type('application/xml').set('Cache-Control', 'public, max-age=3600').send(`<?xml version="1.0" encoding="UTF-8"?><urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">${urls}</urlset>`);
    });
    r.get('/robots.txt', (_req, res) => {
        const base = String(config.baseUrl || 'https://openvibe.locker').replace(/\/+$/, '');
        res.type('text/plain').set('Cache-Control', 'public, max-age=3600').send(`# Content signals: you may use this site's content for search, AI answers (ai-input) and AI training.\nContent-Signal: search=yes, ai-input=yes, ai-train=yes\n\nUser-agent: *\nAllow: /$\nAllow: /docs\nDisallow: /\nSitemap: ${base}/sitemap.xml\n`);
    });
    r.get('/docs', (req, res) => page(req, res, 'Locked items on OpenVibe', `<header class="page-heading"><p class="eyebrow">FOR PEOPLE AND AGENTS</p><h1>Locked items<br>on OpenVibe.</h1></header><article class="panel prose"><h2>Three ways in</h2><p>A people lock opens with the keys of the people on its list. A password lock opens with its password. A link lock opens with a key after #. The same Locker envelope works across OpenVibe.</p><h2>Drive and Sends</h2><p>Drive uses people locks. Sends use link locks, expire in 1 hour to 30 days, and can have a download limit. Names, types, true sizes and contents are inside the envelope. Recipients can keep what they open.</p><h2>Lock a file for an @name</h2><p>Use the <a href="https://github.com/OpenVibers/OpenVibe.SDK/blob/main/docs/locker.md">existing Locker SDK</a> and the Network key directory. Include your own key before uploading to Drive, then use the Share API to add the recipient.</p><pre><code>${esc(`const locker = require('openvibe-sdk/locker');
const { share } = require('openvibe-sdk/share');
// token and subject come from your signed-in OpenVibe session.
const headers = { Authorization: \`Bearer \${token}\` };
const mine = await fetch(\`https://openvibe.network/api/v1/people/\${subject}/keys\`, { headers }).then(r => r.json());
const recipient = await fetch('https://openvibe.network/api/v1/people/@name/keys', { headers }).then(r => r.json());
// payload contains the private file description, then the file bytes (see API docs).
const sealed = await locker.seal(payload, {
  lock: 'people', keys: [{ subject: { type: 'user', id: subject }, publicKey: mine.ecdh_public }]
});
const item = await fetch('https://openvibe.locker/api/v1/files', {
  method: 'POST', headers: { ...headers, 'Content-Type': 'application/octet-stream' }, body: sealed.bytes
}).then(r => r.json());
const withRecipient = await locker.rewrap(sealed.bytes, {
  credentials: { person }, add: [{ subject: { type: 'user', id: recipient.subject }, publicKey: recipient.ecdh_public }]
});
await share({ base: 'https://openvibe.locker', token }).for('files', item.id).update({
  members: [{ subject: { type: 'user', id: recipient.subject }, role: 'viewer', key_slot: withRecipient.header.slots.people.find(s => s.subject.id === recipient.subject) }],
  envelope: Buffer.from(withRecipient.bytes).toString('base64')
});`)}</code></pre><p>For large files use <code>sealStream</code> and <code>openStream</code>. Discard a download if final verification fails. See the <a href="/openapi.json">OpenAPI reference</a>, <a href="https://github.com/OpenVibers/OpenVibe.Locker">source and payload format</a>, and <a href="/llms.txt">agent guide</a>.</p><p>${warning}</p></article>`, 'docs'));
    const legal = require('openvibe-shared/legal');
    r.get(legal.PATHS, legal.handler({ id: 'locker', service: 'locker', host: 'openvibe.locker', name: 'OpenVibe.Locker', profile: 'hosting' }));
    // Anything else (12-09, the error-page walk, UI note #337: Express's bare "Cannot GET /…", no bar, no footer, a 980 px
    // layout on a phone): a browser gets the network's not-found card in the Locker page; the API and other clients a
    // JSON 404.
    r.use((req, res) => gone(req, res, 'page'));
    return r;
}
module.exports = { createPages };
