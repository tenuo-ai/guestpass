const assert = require('assert');
const { truncate } = require('./text');

assert.strictEqual(truncate('👍👍', 2), '👍👍');
console.log('ok');
