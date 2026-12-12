'use strict';
// Two logins whose names share a start must not read the same (12-12, UI note 614: "Locker QA import A" and "… B" both
// showed "Locker QA impo…" beside Copy password): a vault row's name wraps to two lines.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
test('a vault row name wraps to two lines', () => {
    const css = fs.readFileSync(path.join(__dirname, '..', 'public/css/locker.css'), 'utf8');
    assert.match(css, /\.vault-row \.login-body h3\{white-space:normal;overflow-wrap:anywhere;display:-webkit-box;-webkit-box-orient:vertical;-webkit-line-clamp:2\}/);
});
