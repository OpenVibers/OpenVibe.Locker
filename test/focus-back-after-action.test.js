'use strict';
// After an action, focus goes back to its control (12-09, UI note #419: Enter on Unlock locker, then Escape, left focus on
// the page; run() had disabled the button, so the sheet's close could not give focus back to it). Proven in Chrome with the
// function itself: before, focus ended on BODY; after, on the button.
const assert = require('assert');
const fs = require('fs');
const path = require('path');
const src = fs.readFileSync(path.join(__dirname, '..', 'public', 'js', 'app.js'), 'utf8');
const run = src.slice(src.indexOf('async function run(control, fn) {'), src.indexOf('function signedIn()'));
assert.match(run, /const hadFocus = document\.activeElement === control;/, 'it notes whether the control had focus');
assert.match(run, /if \(hadFocus && \(!now \|\| now === document\.body\) && control\.isConnected\) control\.focus\(\{ preventScroll: true \}\);/, 'and gives it back when nothing else took it');
assert.ok(run.indexOf('control.disabled = false') < run.indexOf('control.focus('), 'after it is enabled again');
console.log('focus-back-after-action: focus goes back to the control after its action: passed');
