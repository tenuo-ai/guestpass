const assert = require('assert');
const { price } = require('./price');

assert.strictEqual(price(1.005), '1.01');
console.log('ok');
