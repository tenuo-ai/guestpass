import assert from 'node:assert';
import { slug } from './lib.js';

assert.strictEqual(slug('Hello World'), 'hello-world');
console.log('ok');
