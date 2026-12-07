const assert = require('assert');
const { port } = require('./app');

assert.strictEqual(port(), 4321, 'port() should return the configured port');
console.log('ok');
