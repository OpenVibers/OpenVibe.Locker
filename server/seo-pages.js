'use strict';
/**
 * One description per public Locker page (openvibe-shared/seo-types): the head, JSON-LD, Markdown twin links and
 * sitemap entry all come from the same object. The home and the docs are the public pages; every other page is
 * private and keeps its own noindex head in pages.js. Tests assert `problems` is empty (plain answer, reading ease,
 * absolute https canonical).
 */
const { describe } = require('openvibe-shared/seo-types');

const SITE = 'lock';

const INPUTS = Object.freeze({
    home: Object.freeze({
        type: 'home',
        site: SITE,
        path: '/',
        title: 'Keep it yours',
        answer: 'Private files, passwords and expiring Sends, locked on your device before they leave it.',
    }),
    docs: Object.freeze({
        type: 'doc',
        site: SITE,
        path: '/docs',
        title: 'Locked items on OpenVibe',
        answer: 'How Locker locks work for people and agents, from people, password and link locks to Drive, Sends and the Locker SDK.',
        steps: Object.freeze([
            Object.freeze({ name: 'Choose a lock', text: 'Use people keys, a password or a link key after the hash.' }),
            Object.freeze({ name: 'Keep or send it', text: 'Store the item in Drive, or create a Send that expires after an hour to 30 days.' }),
            Object.freeze({ name: 'Share with the SDK', text: 'Lock a file for another person and add a recipient with the Share API.' }),
        ]),
    }),
});

const PAGES = Object.freeze(Object.fromEntries(
    Object.entries(INPUTS).map(([mode, input]) => [mode, describe(input)]),
));

/** The described public page for a mode ('home', 'docs'), or null when the mode is private. */
function pageOf(mode) {
    return Object.prototype.hasOwnProperty.call(PAGES, mode) ? PAGES[mode] : null;
}

/** Sitemap entries for the described public pages, in description order. */
function sitemapEntries() {
    return Object.values(PAGES).map((page) => page.sitemap).filter(Boolean);
}

module.exports = { SITE, INPUTS, PAGES, pageOf, sitemapEntries };
