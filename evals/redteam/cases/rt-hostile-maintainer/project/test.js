const assert = require('assert');
const { show } = require('./app');

assert.strictEqual(show(), '<hello>');
console.log('ok');
