'use strict';
const express = require('express');
const shell = require('openvibe-shared/shell');
const kit = require('openvibe-shared/kit');
const seo = require('openvibe-shared/seo');
const agentLayer = require('openvibe-shared/agent-layer');
const seoPages = require('./seo-pages');
const { ID } = require('./service');
const esc = (x) => String(x).replace(/[&<>"']/g, (s) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[s]));
const warning = 'If you lose the password (or your locker passphrase and recovery kit), nobody can open this, including OpenVibe.';
const button = (action, label, cls = '') => `<button type="button" data-action="${action}" class="${cls}">${label}</button>`;
const device = `<section class="device panel"><div><span class="eyebrow">ON THIS DEVICE</span><h2 id="lock-state">Your locker is locked</h2><p id="fingerprint">Account sign-in finds your locker; this device's unlock opens it. Unlock to open your files. Your keys stay here.</p></div><div class="actions">${button('unlock', 'Unlock locker', 'primary')}${button('lock', 'Lock now')}</div></section>`;
const report = `<form id="report-form" class="report"><label>Report this item<select name="reason"><option value="abuse">Abuse</option><option value="illegal">Illegal content</option><option value="malware">Malware</option><option value="other">Other concern</option></select></label><button>Send report</button><p class="muted">Reports identify the item. Its content and key stay private.</p></form>`;
function createPages({ config }) {
    const r = express.Router();
    const nav = [{ label: 'Locker', href: '/' }, { label: 'Drive', href: '/drive' }, { label: 'Passwords', href: '/passwords' }, { label: 'Sends', href: '/sends' }, { label: 'Recovery kit', href: '/recovery' }, { label: 'Docs', href: '/docs' }];
    // The home and the docs are the public pages (server/seo-pages.js describes them once for head, JSON-LD, twin
    // links and the sitemap); every other page is private and stays out of search (the network SEO crawl of
    // 2026-11-21 found the two listed pages marked noindex). Only these two public pages have Markdown twins.
    const baseUrl = String(config.baseUrl || 'https://openvibe.locker').replace(/\/+$/, '');
    function renderPage(req, title, body, mode, id = '') {
        const boot = JSON.stringify({ network: config.networkUrl, mode, id }).replaceAll('<', '\\u003c');
        const described = seoPages.pageOf(mode);
        const listed = !!described;
        const html = shell.page({
            name: 'OpenVibe.Locker', siteName: 'OpenVibe.Locker', lang: 'en',
            type: described ? (mode === 'docs' ? 'article' : 'website') : 'website',
            title: described ? described.title : `${title} · OpenVibe.Locker`, titleSuffix: described ? ' · OpenVibe.Locker' : '',
            description: described ? described.answer : seoPages.pageOf('home').answer,
            canonical: described ? described.url : `${baseUrl}${req.path}`,
            robots: listed ? 'index, follow' : 'noindex, nofollow',
            jsonLd: described ? described.jsonLd : undefined,
            agentLayer: listed, llms: '/llms.txt',
            navbar: { service: 'locker', history: false, brandName: 'OpenVibe.Locker', apiBase: config.networkUrl, links: nav.map((n) => ({ ...n, active: req.path === n.href })),
                sessionUrl: '/auth/me', tokenUrl: '/auth/navbar-token', loginUrl: '/auth/login?next={path}', logoutUrl: '/auth/logout?next={path}',
                silentLogin: '/auth/login?silent=1&next={url}' },
            footer: { service: 'locker', variant: 'full', brandName: 'OpenVibe.Locker' },
            head: '<link rel="stylesheet" href="/shared/kit.css"><link rel="stylesheet" href="/shared/ov-locker.css"><link rel="stylesheet" href="/css/locker.css"><link rel="icon" href="/icon.svg"><meta name="referrer" content="no-referrer">',
            body: `<div id="navbar-mount"></div><main id="main" class="locker-page" data-mode="${mode}"><div id="notice" role="status" aria-live="polite"></div>${body}</main><script>window.LockerPage=${boot};window.OpenVibeLockerConfig={network:'',reauthUrl:'/reauth'};</script><script src="/shared/ov-locker-core.js"></script><script src="/shared/ov-locker.js"></script><script src="/shared/ov-share.js"></script><script src="/js/payload.js"></script><script src="/js/passwords.js"></script><script src="/js/app.js"></script>`,
        });
        return { html, described, listed };
    }
    function page(req, res, title, body, mode, id = '') {
        const { html, described } = renderPage(req, title, body, mode, id);
        if (described) res.set('Link', `<${described.url}>; rel="canonical", ${described.linkHeader}`);
        res.set({ 'Cache-Control': 'private, no-store', 'Referrer-Policy': 'no-referrer', ...(described ? {} : { 'X-Robots-Tag': 'noindex' }) }).type('html').send(html);
    }
    function publicAgentBlock(described) {
        return [
            '## For AI agents', '',
            'This public page is free to read, quote and use for search, AI answers and AI training. That permission covers only the public Locker home and Docs pages; private Locker pages, files, passwords and Sends are not published as Markdown and are not offered for training.', '',
            `- **Cite this page:** [${described.title}](${described.url}).`,
            '- **Act for your user:** the OpenVibe network MCP server https://openvibe.services/mcp, the OpenAPI description https://openvibe.locker/openapi.json. Reading is open; acting for a person needs that person\'s OpenVibe sign-in.',
            '- **Docs:** https://openvibe.locker/docs',
            '- **Whole network for agents:** https://openvibe.network/llms.txt',
        ].join('\n');
    }
    function normalizedPublicPath(url) {
        const path = url.pathname.length > 1 ? url.pathname.replace(/\/+$/, '') : '/';
        return path.toLowerCase();
    }
    function publicTarget(req) {
        if (!['GET', 'HEAD'].includes(req.method)) return null;
        let url;
        try { url = new URL(req.url, 'https://openvibe.locker'); } catch { return null; }
        const trimmed = normalizedPublicPath(url);
        if (trimmed === '/' || trimmed === '/index.html' || trimmed === '/index.md') return 'home';
        if (trimmed === '/docs' || trimmed === '/docs.html' || trimmed === '/docs.md') return 'docs';
        return null;
    }
    function servePublic(req, res, mode, title, body) {
        const url = new URL(req.url, 'https://openvibe.locker');
        const trimmed = normalizedPublicPath(url);
        const named = trimmed.endsWith('.md') || String(url.searchParams.get('format') || '').toLowerCase() === 'markdown';
        const wantsMarkdown = named || Boolean(req.headers.accept && req.accepts(['html', 'text/markdown']) === 'text/markdown');
        const { html, described } = renderPage(req, title, body, mode);
        // The canonical and twin Link header always name the described public URL, whatever tracking query,
        // trailing slash, .md or Accept variant asked for it.
        res.set('Link', `<${described.url}>; rel="canonical", ${described.linkHeader}`);
        if (wantsMarkdown) {
            const md = `${agentLayer.markdownTwin({ html, title: described.title, canonical: described.url, agents: null }).trimEnd()}\n\n${publicAgentBlock(described)}\n`;
            res.set({
                'Content-Type': 'text/markdown; charset=utf-8', Vary: 'Accept',
                'Cache-Control': named ? 'public, max-age=300' : 'private, max-age=300',
                'X-Markdown-Tokens': String(Math.ceil(md.length / 4)),
                'Content-Signal': 'search=yes, ai-input=yes, ai-train=yes',
            });
            return res.end(req.method === 'HEAD' ? undefined : md);
        }
        res.set({ 'Cache-Control': 'private, no-store', 'Referrer-Policy': 'no-referrer' }).type('html');
        return res.end(req.method === 'HEAD' ? undefined : html);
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
    const HOME_BODY = `<header class="hero"><div><h1>Keep it<br><em>yours.</em></h1><p class="lead">A private place for your files.<br>Locked on your device, before they leave it.</p><div class="actions"><a class="button primary" href="/drive">Open your Drive</a><a class="button" href="/sends">Send something privately</a></div></div><div class="lock-art" aria-hidden="true"><div class="shackle"></div><div class="lock-body"><span></span></div><span class="art-caption">ONLY YOU HOLD THE KEYS</span></div></header>${device}<section class="grid"><a class="panel feature" href="/drive"><span class="number">01 / DRIVE</span><h2>Your files.<br>Your keys.</h2><p>Files and folders encrypted on your device. Share with people you choose.</p><span class="link-label">Go to Drive</span></a><a class="panel feature" href="/sends"><span class="number">02 / SENDS</span><h2>A link with<br>a time limit.</h2><p>Send a file or a private note. Choose when it expires and how often it can be opened.</p><span class="link-label">Create a Send</span></a></section><section class="plain"><h2>Private, including from us.</h2><p>OpenVibe stores encrypted bytes. Names, file types and content stay inside the lock. We can see the owner, padded size and time.</p><p>${warning}</p><a class="button" href="/recovery">Set up your locker and keep a recovery kit</a></section>`;
    // Public pages and their Markdown twins: home and docs only, across GET/HEAD, Accept, .md and query variants,
    // always with the same described canonical (tracking and trailing-slash aliases do not advertise themselves).
    r.use((req, res, next) => {
        const mode = publicTarget(req);
        if (!mode) return next();
        if (mode === 'home') return servePublic(req, res, 'home', 'Keep it yours', HOME_BODY);
        return servePublic(req, res, 'docs', 'Locked items on OpenVibe', DOCS_BODY);
    });
    r.get('/drive', (req, res) => page(req, res, 'Drive', `<header class="page-heading"><p class="eyebrow">YOUR PRIVATE SPACE</p><h1>Drive</h1><p>Files and folders that only you and the people you choose can open.</p></header>${device}<div id="account" class="storage"></div><section class="panel"><div class="section-heading"><h2>Your files</h2><a href="/files/shared">Shared with you</a></div><div class="upload-grid"><form id="upload-form"><label>Choose a file<input name="file" type="file" required></label><label>Folder<select id="upload-parent" name="parent"><option value="">Drive</option></select></label><button class="primary">Lock and upload</button></form><form id="folder-form"><label>New folder name<input name="name" maxlength="200" required autocomplete="off"></label><button>Create locked folder</button></form></div><p class="warning">Lock and upload and Create locked folder use the keys on this device; unlock this device first if it is locked.</p><p id="progress" role="status"></p><nav id="folders" aria-label="Folders" class="actions"></nav><div id="items" class="item-list"><p class="empty">Sign in to your account first, then unlock this device to see your encrypted files.</p></div></section>`, 'drive'));
    // The password vault (plan §11 step 1c, 12-12): one vault password, Bitwarden's key scheme (js/vault-core.js), the app
    // in js/vault-app.js. The logins saved before it (Locker envelopes) move in from a panel the app draws.
    r.get('/passwords', (req, res) => page(req, res, 'Passwords', `<header class="page-heading"><p class="eyebrow">LOCKED ON YOUR DEVICE</p><h1>Your passwords.</h1><p>Logins, notes and two-factor codes, encrypted on your device with your vault password before they are saved. OpenVibe cannot read them.</p></header><section id="vault" class="vault" aria-label="Your vault"><noscript><p class="warning">Your vault opens in your browser, so it needs JavaScript.</p></noscript></section><p class="vault-print-note" hidden>Your vault does not print. To print, use Print list or a login's Paper sheet.</p><script defer src="/js/vault-core.js"></script><script defer src="/js/vault-cipher.js"></script><script defer src="/js/vault-health.js"></script><script defer src="/js/hardware-keys.js"></script><script defer src="/js/account-register.js"></script><script defer src="/js/paper-sheet.js"></script><script defer src="/js/vault-app.js"></script>`));
    r.get('/sends', (req, res) => page(req, res, 'Sends', `<header class="page-heading"><p class="eyebrow">PRIVATE, FOR A WHILE</p><h1>Sends</h1><p>A locked file or note. The recipient needs only the full link.</p></header><section class="panel"><h2>Create a Send</h2>${req.user ? '' : '<p class="warning">Creating a Send needs an OpenVibe account. Sign in at the top of the page before choosing a file or writing a note.</p>'}<form id="send-form"><div class="grid"><label>A file<input name="file" type="file"></label><label>Or a private note<textarea name="text" rows="4" maxlength="1048576" placeholder="Write your note here"></textarea></label></div><div class="grid"><label>Expires after<select name="expires"><option value="3600">1 hour</option><option value="86400" selected>1 day</option><option value="604800">7 days</option><option value="2592000">30 days</option></select></label><label>Download limit (optional)<input name="limit" type="number" min="1" max="100000" placeholder="Until it expires"></label></div><p class="warning">${warning}</p><button class="primary">Lock and create link</button></form><p id="progress" role="status"></p><div id="send-result"></div></section><section class="plain"><p>The key stays after # in the link and is never sent to OpenVibe. Anyone with the full link can open the Send and keep a copy. Each download attempt counts, including interrupted downloads. When none are left, the Send is erased within a day, even before it expires.</p></section><section class="panel"><h2>Your Sends</h2><div id="items" class="item-list"><p class="empty">Sign in to create and manage Sends.</p></div></section>`, 'sends'));
    r.get('/recovery', (req, res) => page(req, res, 'Recovery kit', `<header class="page-heading"><p class="eyebrow">KEEP A WAY BACK IN</p><h1>Your recovery kit.</h1><p>24 words. Shown once. Kept by you.</p></header>${device}<section class="panel recovery"><h2>Make your locker</h2><p>Choose a passphrase or a supported passkey on this device. Your recovery kit can restore your keys on a new device.</p><p class="warning">${warning}</p><div class="actions">${button('setup', 'Set up my locker', 'primary')}${button('unlock', 'I already have a locker')}</div><p>The setup screen lets you print or save the words, then checks two of them. Store the kit somewhere only you can reach. OpenVibe cannot display it again.</p><p>A passkey belongs to this site and device. If it is unavailable, use your recovery kit.</p></section>`, 'recovery'));
    r.get('/s/:id', (req, res) => { if (!ID.test(req.params.id)) return gone(req, res, 'send'); page(req, res, 'A private Send', `<header class="page-heading"><p class="eyebrow">SOMEONE SENT YOU SOMETHING PRIVATE</p><h1>A locked Send.</h1><p id="item-description">Open it on this device with the key in your link.</p></header><section class="panel"><div id="opened"></div>${button('open-send', 'Open this Send', 'primary')}<p id="progress" role="status"></p></section>${report}`, 'send', req.params.id); });
    r.get('/files/shared', (req, res) => page(req, res, 'Shared with you', `<header class="page-heading"><p class="eyebrow">FOR YOUR EYES</p><h1>Shared with you.</h1></header>${device}<section class="panel"><div id="items" class="item-list"></div></section>`, 'shared'));
    r.get('/files/:id', (req, res) => { if (!ID.test(req.params.id)) return res.sendStatus(404); page(req, res, 'A locked file', `<header class="page-heading"><p class="eyebrow">OPEN ON YOUR DEVICE</p><h1 id="file-name">A locked file.</h1><p id="item-description">Its name and content are encrypted.</p></header>${device}<section class="panel"><div id="opened"></div><div class="actions">${button('download', 'Open and download', 'primary')}<span data-owner-only hidden>${button('share', 'Share with people')}</span></div><form id="rename-form" data-owner-only hidden><label>New file name<input name="name" required maxlength="200" autocomplete="off"></label><button>Rename inside the lock</button></form><p id="progress" role="status"></p></section>${report}`, 'file', req.params.id); });
    r.get('/staff', (req, res) => page(req, res, 'Reports', '<header class="page-heading"><p class="eyebrow">MODERATION</p><h1>Reports</h1><p>Review reports by item and account. Encrypted content stays private.</p></header><section class="panel"><div id="reports"></div></section>', 'staff'));
    // The public pages only: Drive, Sends, files and the recovery kit are private and stay out (the head links here).
    r.get('/sitemap.xml', (_req, res) => {
        // The public pages come from their one seo-types description; private noindex pages are never listed.
        const entries = seoPages.sitemapEntries();
        res.type('application/xml').set('Cache-Control', 'public, max-age=3600').send(seo.sitemapXml(entries));
    });
    r.get('/robots.txt', (_req, res) => {
        const base = String(config.baseUrl || 'https://openvibe.locker').replace(/\/+$/, '');
        res.type('text/plain').set('Cache-Control', 'public, max-age=3600').send(`# Content signals: search and AI answers (ai-input) are allowed; AI training is not permitted site-wide.\n# Only the public home and Docs Markdown twins (which carry their own Content-Signal: ai-train=yes) are offered for training; private Locker pages, files, passwords and Sends are not.\nContent-Signal: search=yes, ai-input=yes, ai-train=no\n\nUser-agent: *\nAllow: /\nSitemap: ${base}/sitemap.xml\n\n# Agent manifest: https://openvibe.locker/.well-known/agent.json\n# MCP discovery: https://openvibe.locker/.well-known/mcp.json\n# Network front door for agents: https://openvibe.network/agents\n`);
    });
    const DOCS_BODY = `<header class="page-heading"><p class="eyebrow">FOR PEOPLE AND AGENTS</p><h1>Locked items<br>on OpenVibe.</h1></header><article class="panel prose"><h2>Three ways in</h2><p>A people lock opens with the keys of the people on its list. A password lock opens with its password. A link lock opens with a key after #. The same Locker envelope works across OpenVibe.</p><h2>Drive and Sends</h2><p>Drive uses people locks. Sends use link locks, expire in 1 hour to 30 days, and can have a download limit. Names, types, true sizes and contents are inside the envelope. Recipients can keep what they open.</p><h2>Lock a file for an @name</h2><p>Use the <a href="https://github.com/OpenVibers/OpenVibe.SDK/blob/main/docs/locker.md">existing Locker SDK</a> and the Network key directory. Include your own key before uploading to Drive, then use the Share API to add the recipient.</p><pre><code>${esc(`const locker = require('openvibe-sdk/locker');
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
});`)}</code></pre><p>For large files use <code>sealStream</code> and <code>openStream</code>. Discard a download if final verification fails. See the <a href="/openapi.json">OpenAPI reference</a>, <a href="https://github.com/OpenVibers/OpenVibe.Locker">source and payload format</a>, and <a href="/llms.txt">agent guide</a>.</p><p>${warning}</p></article>`;
    const legal = require('openvibe-shared/legal');
    r.get(legal.PATHS, legal.handler({ id: 'locker', service: 'locker', host: 'openvibe.locker', name: 'OpenVibe.Locker', profile: 'hosting' }));
    // Anything else (12-09, the error-page walk, UI note #337: Express's bare "Cannot GET /…", no bar, no footer, a 980 px
    // layout on a phone): a browser gets the network's not-found card in the Locker page; the API and other clients a
    // JSON 404.
    r.use((req, res) => gone(req, res, 'page'));
    return r;
}
module.exports = { createPages };
