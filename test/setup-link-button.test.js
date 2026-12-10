'use strict';
// The page's next step is a button (12-09, UI note #412, Codex's 360 px walk: "Set up your locker and keep a recovery
// kit" was a plain link that measured 314 x 23 px by hit test).
const assert = require('assert');
const fs = require('fs');
const path = require('path');

const src = fs.readFileSync(path.join(__dirname, '..', 'server', 'pages.js'), 'utf8');
assert.ok(src.includes('<a class="button" href="/recovery">Set up your locker and keep a recovery kit</a>'), 'the setup step is drawn as a button');
console.log('setup-link-button: the setup step is a button: passed');
