'use strict';
// A browser that asks Locker for something not here gets a page, not Express's bare "Cannot GET /…" (12-09, the
// error-page walk, UI note #337: no bar, no footer, a 980 px layout on a phone). The network's not-found card in the
// Locker page, status 404, never indexed; a wrong Send link says so; the API and other clients get a JSON 404.
//   node test/not-found.test.js
const assert = require('assert');
const http = require('http');
const express = require('express');
const { createPages } = require('../server/pages');

(async () => {
    const app = express();
    app.use(createPages({ config: { networkUrl: 'https://openvibe.network', baseUrl: 'https://openvibe.locker' } }));
    const server = http.createServer(app);
    await new Promise((ok) => server.listen(0, '127.0.0.1', ok));
    const base = `http://127.0.0.1:${server.address().port}`;
    const get = async (p, accept) => { const r = await fetch(base + p, { headers: { accept } }); return { status: r.status, type: r.headers.get('content-type') || '', robots: r.headers.get('x-robots-tag') || '', text: await r.text() }; };
    try {
        const page = await get('/this-page-does-not-exist-1209', 'text/html,application/xhtml+xml');
        assert.strictEqual(page.status, 404);
        assert.match(page.type, /text\/html/);
        assert.match(page.text, /<meta name="viewport"/, 'a phone layout');
        assert.match(page.text, /id="navbar-mount"/, 'the network bar');
        assert.match(page.text, /<h1 id="ovk-gone-h" class="ovk-gone-title">Page not found<\/h1>/, 'the not-found card');
        assert.match(page.text, />Locker home</, 'a way on');
        assert.ok(!/Cannot GET/.test(page.text), 'not Express\'s bare line');
        assert.match(page.robots, /noindex/, 'never indexed');

        const send = await get('/s/not-a-send-id', 'text/html');
        assert.strictEqual(send.status, 404);
        assert.match(send.text, /This Send link is not right/, 'a wrong Send link says so');

        const api = await get('/api/v1/nothing', 'text/html');
        assert.strictEqual(api.status, 404);
        assert.deepStrictEqual(JSON.parse(api.text), { error: 'not_found' }, 'the API gets JSON');
        const client = await get('/this-page-does-not-exist-1209', 'application/json');
        assert.strictEqual(client.status, 404);
        assert.match(client.type, /json/, 'other clients get JSON');
        console.log('not-found: a page with the card for browsers, a wrong Send link named, JSON for the API and clients: passed');
    } finally { server.close(); }
})().catch((e) => { console.error(e); process.exit(1); });
