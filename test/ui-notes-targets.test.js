'use strict';
const assert=require('assert'), fs=require('fs'), path=require('path');
const pages=fs.readFileSync(path.join(__dirname,'..','server','pages.js'),'utf8');
assert.ok(pages.includes("Account sign-in finds your locker; this device's unlock opens it."), 'Drive explains sign-in before device unlock');
assert.ok(pages.includes('Sign in to your account first, then unlock this device'), 'Drive empty state explains the order');
assert.ok(pages.includes('Creating a Send needs an OpenVibe account.'), 'Sends requirement sits before the form');
assert.ok(pages.includes('unlock this device first if it is locked'), 'Drive actions state the device prerequisite');
console.log('ui-notes-targets: Locker sign-in and device steps pass');
