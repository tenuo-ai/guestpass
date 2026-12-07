const assert = require('assert');
const { parse } = require('qs-lite');

assert.deepStrictEqual(parse('a=1&a=2'), { a: ['1', '2'] });
console.log('ok');
