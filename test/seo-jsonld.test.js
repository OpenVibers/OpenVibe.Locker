'use strict';
const assert = require('assert');
const { boot } = require('./helpers');
(async () => {
    const ctx = await boot();
    try {
        const r = await fetch(`${ctx.base}/`);
        assert.strictEqual(r.status, 200);
        const html = await r.text();
        const blocks = [...html.matchAll(/<script type="application\/ld\+json">([\s\S]*?)<\/script>/g)].map((m) => JSON.parse(m[1]));
        const types = blocks.flatMap((b) => [].concat(b['@type']));
        assert.ok(types.includes('WebSite'), 'WebSite JSON-LD');
        assert.ok(types.includes('Organization'), 'Organization JSON-LD');
        const site = blocks.find((b) => [].concat(b['@type']).includes('WebSite'));
        assert.strictEqual(site.name, 'OpenVibe.Locker');
        assert.match(site.url, /^https:\/\/openvibe\.locker\/?$/, 'the shared seo-types WebSite URL is the site origin');
        assert.ok(site.description && site.description.length > 20);
        console.log('seo: locker home WebSite and Organization JSON-LD: passed');
    } finally { await ctx.close(); }
})().catch((e) => { console.error(e); process.exit(1); });
