'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const ROOT = path.join(__dirname, '..');
const original = fs.readFileSync(path.join(ROOT, 'public', 'llms.txt'), 'utf8');
const catalog = require(path.join(path.dirname(require.resolve('openvibe-shared/seo')), 'crawl-sites.json'));
const others = catalog.sites.filter((site) => new URL(site.url).hostname !== 'openvibe.locker');
const maps = others.map((site) => new URL('/llms.txt', site.url).href);

test('llms.txt names every other public site exactly once and preserves the original map', () => {
    // Read the actual public handler without booting the private Locker service.
    const appSource = fs.readFileSync(path.join(ROOT, 'server', 'app.js'), 'utf8');
    const route = "require('./llms').mount(app)";
    const at = appSource.indexOf(route);
    // Without the change, the first public file middleware serves the original static map.
    let body = original;
    if (at >= 0) {
        assert.ok(at < appSource.indexOf("app.use(express.static("), 'generated route precedes the static file');
        const app = { get(url, handler) {
            assert.equal(url, '/llms.txt');
            handler({}, { type(value) { assert.equal(value, 'text/plain'); return this; },
                set(name, value) { assert.equal(name, 'Cache-Control'); assert.equal(value, 'public, max-age=3600'); return this; },
                send(value) { body = value; return this; } });
        } };
        require('../server/llms').mount(app);
    }
    const listed = [...body.matchAll(/^.* Map: (https:\/\/\S+)$/gm)].map((m) => m[1]);
    assert.deepEqual([...listed].sort(), [...maps].sort(), 'all other site maps, no duplicates or own map');
    const directory = body.slice(body.indexOf('## The rest of OpenVibe'));
    for (const site of others) {
        const title = /^Open/.test(site.name) ? site.name : 'OpenVibe.' + site.name;
        assert.ok(directory.includes('[' + title + '](' + site.url + '): '), title + ' has its own link');
    }
    assert.ok(body.startsWith(original), 'original text and links unchanged');
    assert.equal(body.match(/^## The rest of OpenVibe$/gm)?.length, 1);
    assert.doesNotMatch(body, /^## (?:For AI agents|What an agent can do here)$/m, 'only the directory is added');
    assert.ok(at >= 0, 'public route is mounted');
});
