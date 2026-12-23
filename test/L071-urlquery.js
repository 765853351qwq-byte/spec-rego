// L071-urlquery: urlquery.encode, .decode, .encode_object, .decode_object (Go's net/url).
// Expected outcomes are OPA v1.23.0's.

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { rego } from '../src/index.js';

const run = (query, options = {}) => rego({ query, input: '{}', ...options });
const value = (query, options) => JSON.parse(run(query, options))[0].bindings.x;

test('encode is Go QueryEscape, decode its inverse', () => {
  assert.equal(value('x := urlquery.encode("a=b+1")'), 'a%3Db%2B1');
  assert.equal(value('x := urlquery.encode("a b~c/d")'), 'a+b~c%2Fd');
  assert.equal(value('x := urlquery.encode("")'), '');
  assert.equal(value('x := urlquery.decode("a%3Db%2B1")'), 'a=b+1');
  assert.equal(value('x := urlquery.decode("a+b")'), 'a b');
});

test('encode_object sorts keys and repeats array and set values', () => {
  assert.equal(value('x := urlquery.encode_object({})'), '');
  assert.equal(value('x := urlquery.encode_object({"c": "d", "a": "b"})'), 'a=b&c=d');
  assert.equal(value('x := urlquery.encode_object({"a": ["b+1", "c+2"]})'), 'a=b%2B1&a=c%2B2');
  assert.equal(value('x := urlquery.encode_object({"a": {"b+1"}})'), 'a=b%2B1');
});

test('decode_object groups values in order', () => {
  assert.deepEqual(value('x := urlquery.decode_object("a=value_a1&b=value_b&a=value_a2")'),
    { a: ['value_a1', 'value_a2'], b: ['value_b'] });
  assert.deepEqual(value('x := urlquery.decode_object("a=value_a1&b")'), { a: ['value_a1'], b: [''] });
  assert.deepEqual(value('x := urlquery.decode_object("")'), {});
});

test('bad escapes and semicolons are builtin errors', () => {
  assert.throws(() => run('x := urlquery.decode("%zz")', { strict: true }),
    (err) => err.code === 'eval_builtin_error' && err.message.includes('invalid URL escape "%zz"'));
  assert.throws(() => run('x := urlquery.decode_object("a=1;b=2")', { strict: true }),
    (err) => err.code === 'eval_builtin_error' && err.message.includes('invalid semicolon separator in query'));
});
