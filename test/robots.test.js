'use strict';
// robots.txt answers from the route, through the whole app (12-10: a public/robots.txt left from before the route was
// served first by express.static, so production never sent the content signals Connect, Directory and the rest send,
// and kept an older rule list). The signals, the home and the docs allowed, the private rest refused, the sitemap.
//   node test/robots.test.js
const assert = require('assert');
const fs = require('fs');
const path = require('path');
const { boot } = require('./helpers');

(async () => {
    assert.ok(!fs.existsSync(path.join(__dirname, '..', 'public', 'robots.txt')), 'no static file shadows the route');
    const ctx = await boot();
    try {
        const r = await fetch(`${ctx.base}/robots.txt`);
        const text = await r.text();
        assert.strictEqual(r.status, 200);
        assert.match(r.headers.get('content-type') || '', /text\/plain/);
        assert.match(text, /^Content-Signal: search=yes, ai-input=yes, ai-train=no$/m, 'the blanket training permission is aligned with the home/Docs-only statement');
        assert.match(text, /Only the public home and Docs Markdown twins/, 'robots names the pages offered for training');
        assert.match(text, /^User-agent: \*$/m, 'every crawler');
        assert.match(text, /^Allow: \/$/m, 'the whole site');
        assert.ok(!/^Disallow:/m.test(text), 'nothing refused');
        assert.match(text, /^Sitemap: .+\/sitemap\.xml$/m, 'the sitemap');
        const sm = await (await fetch(`${ctx.base}/sitemap.xml`)).text();
        assert.ok(sm.includes('<loc>') && sm.includes('/docs</loc>'), 'the public docs page is in the sitemap');
        assert.ok(!sm.includes('/passwords</loc>'), 'a noindex private vault page is not in the sitemap');
        console.log('robots: the route answers through the whole app, with the content signals: passed');
    } finally {
        await ctx.close();
    }
})().catch((e) => { console.error(e); process.exit(1); });
