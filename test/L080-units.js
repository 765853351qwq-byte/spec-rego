// L080-units: units.parse, units.parse_bytes.
// Expected outcomes are OPA v1.23.0's.

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { rego } from '../src/index.js';

const run = (query, options = {}) => rego({ query, input: '{}', ...options });
const value = (query, options) => JSON.parse(run(query, options))[0].bindings.x;

test('units.parse decimal, binary and milli suffixes are exact', () => {
  assert.equal(value('x := units.parse("500m")'), 0.5);
  assert.equal(value('x := units.parse("0.0005K")'), 0.5);
  assert.equal(value('x := units.parse("1.1Ki")'), 1126.4);
  assert.equal(value('x := units.parse("10K")'), 10000);
  assert.equal(value('x := units.parse("10KI")'), 10240);
  assert.equal(value('x := units.parse("100M")'), 100000000);
  assert.equal(value('x := units.parse("128Gi")'), 137438953472);
  assert.equal(value('x := units.parse("-3.5E2m")'), -0.35);
  assert.equal(value('x := units.parse("2.5e3K")'), 2500000);
  assert.equal(value('x := units.parse("\\"100TI\\"")'), 109951162777600);
});

test('units.parse_bytes lowercases, takes a trailing b and truncates', () => {
  assert.equal(value('x := units.parse_bytes("1KB")'), 1000);
  assert.equal(value('x := units.parse_bytes("1KiB")'), 1024);
  assert.equal(value('x := units.parse_bytes("1.1KiB")'), 1126);
  assert.equal(value('x := units.parse_bytes("100m")'), 100000000);
  assert.equal(value('x := units.parse_bytes("2Mi")'), 2097152);
  assert.equal(value('x := units.parse_bytes("1e-2KB")'), 10);
  assert.equal(value('x := units.parse_bytes(".5KB")'), 500);
});

test('failures are undefined when not strict', () => {
  for (const bad of ['', 'foo', 'GB', '0.0.0', '.5.2', '100 kb', '1e999999', '1e-999999KB']) {
    assert.deepEqual(JSON.parse(run(`x := units.parse_bytes(${JSON.stringify(bad)})`)), [], bad);
  }
  assert.deepEqual(JSON.parse(run('x := units.parse("100 k")')), []);
});
