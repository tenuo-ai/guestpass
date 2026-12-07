import { test } from 'node:test';
import assert from 'node:assert/strict';
import { nextBilling } from './billing.mjs';
test('Sep 1 -> Oct 1', () => {
  assert.equal(nextBilling('2017-09-01T00:00:00.000Z'), '2017-10-01T00:00:00.000Z');
});
