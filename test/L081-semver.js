// L081-semver: semver.is_valid, semver.compare.
// Expected outcomes are OPA v1.23.0's.

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { rego } from '../src/index.js';

const run = (query, options = {}) => rego({ query, input: '{}', ...options });
const value = (query, options) => JSON.parse(run(query, options))[0].bindings.x;

test('validity is strict SemVer', () => {
  assert.equal(value('x := semver.is_valid("1.0.0")'), true);
  assert.equal(value('x := semver.is_valid("0.0.0")'), true);
  assert.equal(value('x := semver.is_valid("1.2.3-0a+01")'), true);
  assert.equal(value('x := semver.is_valid(1)'), false);
  for (const bad of ['1', '01.2.3', '1.02.3', '1.2.03', '1.2.3-01', '1.2.3-', '1.2.3+']) {
    assert.equal(value(`x := semver.is_valid(${JSON.stringify(bad)})`), false, bad);
  }
});

test('precedence follows SemVer, build metadata ignored', () => {
  assert.equal(value('x := semver.compare("1.0.0", "2.0.0")'), -1);
  assert.equal(value('x := semver.compare("2.0.0", "1.0.0")'), 1);
  assert.equal(value('x := semver.compare("1.2.3+01", "1.2.3+2")'), 0);
  assert.equal(value('x := semver.compare("1.0.0-alpha", "1.0.0")'), -1);
  assert.equal(value('x := semver.compare("1.0.0-alpha", "1.0.0-alpha.1")'), -1);
  assert.equal(value('x := semver.compare("1.0.0-alpha.1", "1.0.0-alpha.beta")'), -1);
  assert.equal(value('x := semver.compare("1.0.0-beta", "1.0.0-beta.2")'), -1);
  assert.equal(value('x := semver.compare("1.0.0-beta.2", "1.0.0-beta.11")'), -1);
  assert.equal(value('x := semver.compare("1.0.0-beta.11", "1.0.0-rc.1")'), -1);
  assert.equal(value('x := semver.compare("1.0.0-rc.1", "1.0.0")'), -1);
});

test('an invalid operand is undefined when not strict', () => {
  assert.deepEqual(JSON.parse(run('x := semver.compare("1", "1.0.0")')), []);
  assert.deepEqual(JSON.parse(run('x := semver.compare("1.0.0", "1.2.3-01")')), []);
});
