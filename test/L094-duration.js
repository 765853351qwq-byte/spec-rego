// L094-duration: time.parse_duration_ns (Go's time.ParseDuration, OPA's d/w/y units).
// Expected outcomes are OPA v1.23.0's.

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { rego } from '../src/index.js';

const run = (query, options = {}) => rego({ query, input: '{}', ...options });
const value = (query, options) => JSON.parse(run(query, options))[0].bindings.x;

test('compound, fractional, signed and extended units', () => {
  assert.equal(value('x := time.parse_duration_ns("100ms")'), 100000000);
  assert.equal(value('x := time.parse_duration_ns("1h30m")'), 5400000000000);
  assert.equal(value('x := time.parse_duration_ns("1.5h")'), 5400000000000);
  assert.equal(value('x := time.parse_duration_ns("1d2h")'), 93600000000000);
  assert.equal(value('x := time.parse_duration_ns("-1h")'), -3600000000000);
  assert.equal(value('x := time.parse_duration_ns("0")'), 0);
  assert.equal(value('x := sprintf("%v", [time.parse_duration_ns("1y")])'), '31536000000000000');
  assert.equal(value('x := sprintf("%v", [time.parse_duration_ns("9223372036854775807ns")])'),
    '9223372036854775807');
});

test('overflow and missing unit are undefined', () => {
  assert.deepEqual(JSON.parse(run('x := time.parse_duration_ns("9223372036854775808ns")')), []);
  assert.deepEqual(JSON.parse(run('x := time.parse_duration_ns("1")')), []);
  assert.deepEqual(JSON.parse(run('x := time.parse_duration_ns("")')), []);
});
