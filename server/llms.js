'use strict';
const fs = require('node:fs');
const path = require('node:path');
const seo = require('openvibe-shared/seo');

const BASE = 'https://openvibe.locker';
const DIRECTORY = '## The rest of OpenVibe';
const original = fs.readFileSync(path.join(__dirname, '..', 'public', 'llms.txt'), 'utf8');

function llmsText() {
    // Keep Locker's original public text and its narrower two-page scope. The shared helper generates
    // the public site directory; its other default sections are not appropriate for a private locker.
    const rendered = seo.llmsTxt({
        name: 'OpenVibe.Locker',
        summary: 'Private files, password logins and expiring Sends.',
        base: BASE,
        agents: true,
        sections: [
            { title: 'For AI agents' },
            { title: 'What an agent can do here' },
        ],
    });
    const at = rendered.indexOf(DIRECTORY + '\n');
    if (at === -1) return original; // Keep the original map available even if the shared helper changes.
    return original + (original.endsWith('\n') ? '\n' : '\n\n') + rendered.slice(at);
}

function mount(app) {
    app.get('/llms.txt', (_req, res) => {
        res.type('text/plain').set('Cache-Control', 'public, max-age=3600').send(llmsText());
    });
}

module.exports = { mount, llmsText };
