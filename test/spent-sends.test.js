'use strict';
// A Send whose last allowed download was claimed can never be opened again. Its ciphertext is erased a day later (time
// for that transfer to finish), not kept until an expiry up to 30 days away; the owner's list says so and frees the quota.
const { test, after, before } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { boot, SUBJECT, locker } = require('./helpers');
const { SPENT_GRACE_MS } = require('../server/service');
const HOUR = 3600000;
let t;
before(async () => { t = await boot(); }); after(async () => t?.close());
const makeSend = async (query) => {
    const env = await t.envelope('a one-time note', { lock: 'link' });
    const r = await t.request('POST', `/api/v1/sends?expires_in=${30 * 86400}${query}`, { body: env.bytes });
    const body = await r.json(); assert.equal(r.status, 201, JSON.stringify(body));
    return { env, item: body, row: await t.db.one('SELECT * FROM locker_items WHERE id=$1', [body.id]) };
};
const used = () => t.db.value('SELECT used_bytes FROM locker_accounts WHERE subject=$1', [SUBJECT]);
const mine = async (id) => (await (await t.request('GET', '/api/v1/sends')).json()).items.find((x) => x.id === id);

test('the last claim stamps the Send; it is erased a day later, not at its 30-day expiry', async () => {
    const { env, item, row } = await makeSend('&download_limit=1');
    const before = await used();
    const got = await t.request('GET', `/api/v1/sends/${item.id}/content`, { user: null });
    assert.equal(got.status, 200);
    assert.equal(new TextDecoder().decode(await locker.open(new Uint8Array(await got.arrayBuffer()), { key: env.linkKey })), 'a one-time note');
    const listed = await mine(item.id);
    assert.ok(listed.spent_at, 'the owner sees when it was used up');
    assert.ok(Math.abs(Date.parse(listed.erases_at) - Date.parse(listed.spent_at) - SPENT_GRACE_MS) < 1000, 'erased a day after the last claim');
    assert.ok(Date.parse(listed.erases_at) < Date.parse(listed.expires_at));
    assert.ok(Math.abs(Date.parse(await t.service.nextDue()) - Date.parse(listed.erases_at)) < 1000, 'the cleanup timer is armed for it, not for the expiry');

    t.advance(SPENT_GRACE_MS - HOUR); await t.service.sweep();
    assert.ok(t.blobs.has(row.media_id), 'the last transfer keeps its bytes during the grace');
    assert.equal((await t.request('GET', `/api/v1/sends/${item.id}/content`, { user: null })).status, 410, 'and no one can claim it again');

    t.advance(2 * HOUR); await t.service.sweep();
    assert.ok(!t.blobs.has(row.media_id), 'erased from Media');
    assert.ok(t.deleted.includes(row.media_id));
    assert.equal(await used(), before - row.envelope_bytes, 'the quota is freed');
    assert.equal(await mine(item.id), undefined, 'gone from the owner list');
    const meta = await t.request('GET', `/api/v1/sends/${item.id}`, { user: null });
    assert.equal(meta.status, 410, 'the recipient is told it is gone, not that the link was never right');
    assert.equal((await meta.json()).code, 'locker.send.expired');
});

test('a Send with downloads left, or no limit, is kept until it expires', async () => {
    const limited = await makeSend('&download_limit=2');
    const open = await makeSend('');
    assert.equal((await t.request('GET', `/api/v1/sends/${limited.item.id}/content`, { user: null })).status, 200);
    assert.equal((await t.request('GET', `/api/v1/sends/${open.item.id}/content`, { user: null })).status, 200);
    t.advance(SPENT_GRACE_MS + HOUR); await t.service.sweep();
    for (const { item, row } of [limited, open]) {
        assert.ok(t.blobs.has(row.media_id));
        assert.equal((await mine(item.id)).spent_at, null);
    }
    assert.equal((await t.request('GET', `/api/v1/sends/${limited.item.id}/content`, { user: null })).status, 200, 'its last download still works');
    assert.ok((await mine(limited.item.id)).spent_at, 'and that one stamps it');
});

test('a Send used up before this release starts its day of grace at the first sweep', async () => {
    const { item, row } = await makeSend('&download_limit=1');
    // The earlier release counted the claim without a spent_at.
    await t.db.exec('UPDATE locker_items SET downloads=1 WHERE id=$1', [item.id]);
    await t.service.sweep();
    const stamped = await t.db.one('SELECT spent_at,deleted_at FROM locker_items WHERE id=$1', [item.id]);
    assert.ok(stamped.spent_at, 'stamped');
    assert.equal(stamped.deleted_at, null, 'not erased at once: a transfer may still be running');
    t.advance(SPENT_GRACE_MS + 1000); await t.service.sweep();
    assert.ok(!t.blobs.has(row.media_id));
});

test('an owner-deleted Send answers 410; a staff-disabled one still 404', async () => {
    const gone = await makeSend('');
    assert.equal((await t.request('DELETE', `/api/v1/sends/${gone.item.id}`)).status, 204);
    assert.equal((await t.request('GET', `/api/v1/sends/${gone.item.id}`, { user: null })).status, 410);
    assert.equal((await t.request('GET', `/api/v1/sends/${gone.item.id}/content`, { user: null })).status, 410);
    const file = await t.request('POST', '/api/v1/files', { body: (await t.envelope('drive')).bytes });
    const id = (await file.json()).id;
    assert.equal((await t.request('DELETE', `/api/v1/files/${id}`)).status, 204);
    assert.equal((await t.request('GET', `/api/v1/files/${id}`)).status, 404, 'Drive items are unchanged');
});

test('the Sends list says when a Send can no longer be opened', () => {
    const src = fs.readFileSync(path.join(__dirname, '..', 'public', 'js', 'app.js'), 'utf8');
    const start = src.indexOf('function sendState(item) {');
    assert.ok(start > 0, 'app.js draws Send rows with sendState');
    const body = src.slice(start, src.indexOf('\n    }\n', start) + 6);
    const sendState = new Function(`${body}; return sendState;`)();
    const later = new Date(Date.now() + 86400000).toISOString();
    const earlier = new Date(Date.now() - 1000).toISOString();
    assert.match(sendState({ expires_at: later, downloads: 1, download_limit: 1, erases_at: later }), /^No downloads left · 1 of 1 downloads · Erased by /);
    assert.match(sendState({ expires_at: earlier, downloads: 0, download_limit: null, erases_at: earlier }), /^Expired · 0 downloads · Being erased now$/);
    assert.match(sendState({ expires_at: later, downloads: 1, download_limit: 3, erases_at: later }), /^Expires .* · 1 of 3 downloads$/);
    assert.match(src, /const details = item\.kind === 'send' \? sendState\(item\)/, 'and the row uses it');
});
