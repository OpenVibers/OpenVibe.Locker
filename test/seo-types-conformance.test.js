'use strict';
// Locker's public pages described once with openvibe-shared/seo-types (plan-seo-agents §1 adoption): each answer is
// plain and under 160 characters with reading ease 60+, each page has one absolute https canonical, the home carries
// WebSite + Organization JSON-LD and the docs TechArticle + HowTo, the Markdown twins and Link headers name the public
// pages only, and the private pages stay noindex with no twin.
//   node test/seo-types-conformance.test.js
const assert = require('assert');
const { describe, readingEase } = require('openvibe-shared/seo-types');
const { INPUTS, PAGES, pageOf, sitemapEntries } = require('../server/seo-pages');
const { boot } = require('./helpers');

const jsonLdTypes = (html) => [...html.matchAll(/<script type="application\/ld\+json">([\s\S]*?)<\/script>/g)]
    .map((m) => JSON.parse(m[1])['@type']);

(async () => {
    // The type system's rules, for every described page.
    for (const mode of ['home', 'docs']) {
        const page = PAGES[mode];
        assert.ok(page, `${mode} is described`);
        assert.deepStrictEqual(page.problems, [], `${mode}: ${JSON.stringify(page.problems)}`);
        assert.deepStrictEqual(describe(INPUTS[mode]).problems, [], `${mode} is deterministic`);
        assert.ok(page.answer.length <= 160, `${mode} answer length`);
        assert.ok(readingEase(page.answer) >= 60, `${mode} answer reading ease ${readingEase(page.answer)}`);
        assert.match(page.url, /^https:\/\/openvibe\.locker\//, `${mode} canonical`);
        assert.ok(page.head.includes('rel="canonical"'), `${mode} head canonical`);
        assert.ok(page.linkHeader.includes('rel="alternate"; type="text/markdown"'), `${mode} link header twin`);
        assert.ok(page.sitemap && page.sitemap.loc === page.url, `${mode} sitemap entry`);
    }
    assert.equal(pageOf('drive'), null, 'a private page has no public description');
    const sitemap = sitemapEntries().map((x) => x.loc);
    assert.ok(sitemap.includes('https://openvibe.locker/') && sitemap.includes('https://openvibe.locker/docs'), 'sitemap lists the described pages');

    const ctx = await boot();
    try {
        for (const [path, mode, types] of [
            ['/', 'home', ['WebSite', 'Organization']],
            ['/docs', 'docs', ['TechArticle', 'HowTo']],
        ]) {
            const page = PAGES[mode];
            const r = await fetch(`${ctx.base}${path}`);
            assert.equal(r.status, 200, path);
            const html = await r.text();
            assert.equal((html.match(/<title>/g) || []).length, 1, `${path}: one title`);
            assert.ok(html.includes(`<title>${page.title} · OpenVibe.Locker</title>`), `${path}: described title`);
            assert.ok(html.includes(`<meta name="description" content="${page.answer}">`), `${path}: answer is the description`);
            assert.ok(html.includes(`<link rel="canonical" href="${page.url}">`), `${path}: described canonical`);
            assert.equal((html.match(/<link rel="canonical"/g) || []).length, 1, `${path}: one canonical`);
            assert.ok(html.includes('<meta name="robots" content="index, follow">'), `${path}: public robots`);
            assert.ok(html.includes(`<meta property="og:type" content="${mode === 'docs' ? 'article' : 'website'}">`), `${path}: described Open Graph type`);
            for (const type of types) assert.ok(jsonLdTypes(html).includes(type), `${path}: ${type} JSON-LD`);
            const link = r.headers.get('link') || '';
            assert.ok(link.includes(`<${page.url}>; rel="canonical"`), `${path}: Link canonical`);
            assert.ok(link.includes(`<${page.url === 'https://openvibe.locker/' ? 'https://openvibe.locker/index.md' : `${page.url}.md`}>; rel="alternate"; type="text/markdown"`), `${path}: Link twin`);
            assert.ok(link.includes('</llms.txt>; rel="describedby"'), `${path}: Link llms`);
            assert.ok(html.includes(`<link rel="alternate" type="text/markdown" href="${page.url === 'https://openvibe.locker/' ? 'https://openvibe.locker/index.md' : `${page.url}.md`}">`), `${path}: head twin link`);

            const twin = await fetch(`${ctx.base}${path === '/' ? '/index.md' : `${path}.md`}`);
            assert.equal(twin.status, 200, `${path}: Markdown twin`);
            assert.match(twin.headers.get('content-type') || '', /^text\/markdown/);
            const md = await twin.text();
            assert.ok(md.startsWith('---\n') && md.includes(`canonical: "${page.url}"`), `${path}: twin front matter`);
            assert.ok(md.includes('## For AI agents'), `${path}: twin names the agent block`);
            assert.ok(md.includes('not offered for training') && !md.includes('rest of OpenVibe.Locker') && !md.includes('Every page as Markdown'),
                `${path}: agent welcome scopes training and Markdown to these public pages`);
        }

        // One canonical across GET/HEAD, Accept, .md, query and trailing-slash variants; tracking aliases do not
        // advertise themselves in HTML or Markdown.
        const docsUrl = PAGES.docs.url, homeUrl = PAGES.home.url;
        for (const [variant, url, markdown] of [
            ['/docs/?utm_source=test', docsUrl, false],
            ['/docs?utm_source=test', docsUrl, false],
            ['/index.html?utm_campaign=x', homeUrl, false],
            ['/docs.md?utm_source=test', docsUrl, true],
            ['/docs?format=markdown&utm_source=test', docsUrl, true],
            ['/docs/?utm_source=test', docsUrl, true],
            ['/index.md?utm_source=test', homeUrl, true],
            ['/?utm_source=test', homeUrl, true],
        ]) {
            const headers = markdown ? { Accept: 'text/markdown' } : { Accept: 'text/html' };
            const r = await fetch(`${ctx.base}${variant}`, { headers });
            assert.equal(r.status, 200, variant);
            const type = r.headers.get('content-type') || '';
            if (markdown) {
                assert.match(type, /^text\/markdown/, `${variant}: markdown variant`);
                const md = await r.text();
                assert.ok(md.includes(`canonical: "${url}"`), `${variant}: canonical front matter is described URL`);
            } else {
                assert.match(type, /^text\/html/, `${variant}: HTML variant`);
                const html = await r.text();
                assert.ok(html.includes(`<link rel="canonical" href="${url}">`), `${variant}: HTML canonical is described URL`);
                assert.ok(!html.includes('utm_source') && !html.includes('utm_campaign'), `${variant}: tracking alias not advertised`);
            }
            const link = r.headers.get('link') || '';
            assert.ok(link.includes(`<${url}>; rel="canonical"`), `${variant}: Link canonical is described URL`);
            const head = await fetch(`${ctx.base}${variant}`, { method: 'HEAD', headers });
            assert.equal(head.status, 200, `${variant}: HEAD`);
            assert.ok((head.headers.get('link') || '').includes(`<${url}>; rel="canonical"`), `${variant}: HEAD Link canonical`);
        }

        // Casing, slash, tracking, named/query and GET/HEAD variants all share one canonical and one representation.
        for (const [variant, url, markdown] of [
            ['/DOCS', docsUrl, false], ['/Docs/', docsUrl, false], ['/DOCS/?utm_source=test', docsUrl, false],
            ['/DOCS.MD', docsUrl, true], ['/Docs.MD/', docsUrl, true], ['/DOCS/?format=markdown', docsUrl, true],
            ['/INDEX.HTML', homeUrl, false], ['/Index.html/?utm_campaign=x', homeUrl, false],
            ['/INDEX.MD', homeUrl, true], ['/Index.md/', homeUrl, true], ['/INDEX.MD?utm_source=test', homeUrl, true],
        ]) {
            const headers = { Accept: 'text/html' };
            const res = await fetch(`${ctx.base}${variant}`, { headers });
            assert.equal(res.status, 200, `${variant}: status`);
            const type = res.headers.get('content-type') || '';
            if (markdown) {
                assert.match(type, /^text\/markdown/, `${variant}: named twin wins over Accept`);
                const md = await res.text();
                assert.ok(md.includes(`canonical: "${url}"`), `${variant}: canonical front matter`);
                assert.ok(!md.includes('utm_'), `${variant}: tracking query not advertised`);
            } else {
                assert.match(type, /^text\/html/, `${variant}: HTML representation`);
                const html = await res.text();
                assert.ok(html.includes(`<link rel="canonical" href="${url}">`), `${variant}: canonical head`);
                assert.ok(!html.includes('utm_'), `${variant}: tracking query not advertised`);
            }
            assert.ok((res.headers.get('link') || '').includes(`<${url}>; rel="canonical"`), `${variant}: Link canonical`);
            const head = await fetch(`${ctx.base}${variant}`, { method: 'HEAD', headers: { Accept: 'text/html' } });
            assert.equal(head.status, 200, `${variant}: HEAD status`);
            assert.equal(head.headers.get('content-type'), type, `${variant}: HEAD representation`);
            assert.ok((head.headers.get('link') || '').includes(`<${url}>; rel="canonical"`), `${variant}: HEAD Link canonical`);
        }

        for (const [variant, url] of [['/DOCS', docsUrl], ['/Docs/?utm_source=test', docsUrl], ['/INDEX.HTML', homeUrl], ['/', homeUrl]]) {
            const res = await fetch(`${ctx.base}${variant}`, { headers: { Accept: 'text/markdown' } });
            assert.equal(res.status, 200, `${variant}: Accept markdown status`);
            assert.match(res.headers.get('content-type') || '', /^text\/markdown/, `${variant}: Accept negotiation`);
            const md = await res.text();
            assert.ok(md.includes(`canonical: "${url}"`), `${variant}: Accept markdown canonical`);
        }

        // The public Markdown scope is home and docs only: legal pages keep their HTML pages but gain no twins.
        for (const path of ['/terms.md', '/privacy.md', '/dmca.md', '/refunds.md', '/contact.md', '/how-it-works.md', '/stats.md']) {
            const r = await fetch(`${ctx.base}${path}`);
            assert.equal(r.status, 404, `${path}: legal page has no Markdown twin`);
        }
        const legal = await fetch(`${ctx.base}/terms`, { headers: { Accept: 'text/markdown' } });
        assert.equal(legal.status, 200);
        assert.match(legal.headers.get('content-type') || '', /^text\/html/, 'legal pages are not turned into Markdown twins');

        // Private pages: noindex HTML and no public twin.
        for (const path of ['/drive', '/passwords']) {
            const r = await fetch(`${ctx.base}${path}`);
            assert.equal(r.status, 200, path);
            assert.equal(r.headers.get('x-robots-tag'), 'noindex', `${path}: noindex header`);
            assert.ok((await r.text()).includes('<meta name="robots" content="noindex, nofollow">'), `${path}: noindex meta`);
        }
        for (const path of ['/drive.md', '/passwords.md', '/files/shared.md']) {
            const r = await fetch(`${ctx.base}${path}`);
            assert.equal(r.status, 404, `${path}: private page has no twin`);
        }

        const sm = await fetch(`${ctx.base}/sitemap.xml`);
        assert.equal(sm.status, 200);
        const xml = await sm.text();
        assert.ok(xml.includes('<loc>https://openvibe.locker/</loc>') && xml.includes('<loc>https://openvibe.locker/docs</loc>'), 'sitemap uses the described URLs');
        assert.ok(!xml.includes('/passwords</loc>'), 'sitemap omits the private noindex vault page');
        const robots = await (await fetch(`${ctx.base}/robots.txt`)).text();
        assert.ok(robots.includes('https://openvibe.locker/.well-known/agent.json') && robots.includes('https://openvibe.network/agents'), 'robots points agents to discovery');
        console.log('seo-types conformance: Locker home and docs described once, canonical variants, scoped twins and legal/private exclusions: passed');
    } finally { await ctx.close(); }
})().catch((e) => { console.error(e); process.exit(1); });
