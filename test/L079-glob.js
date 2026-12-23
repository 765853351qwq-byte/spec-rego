// L079-glob: glob.match with delimiters (gobwas/glob semantics), glob.quote_meta.
// Expected outcomes are OPA v1.23.0's (gobwas/glob Compile and QuoteMeta).

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { rego } from '../src/index.js';

const run = (query, options = {}) => rego({ query, input: '{}', ...options });
const value = (query, options) => JSON.parse(run(query, options))[0].bindings.x;
const q = (s) => JSON.stringify(s);
const match = (pattern, delimiters, text) =>
  value(`x := glob.match(${q(pattern)}, ${JSON.stringify(delimiters)}, ${q(text)})`);
const quote = (pattern) => value(`x := glob.quote_meta(${q(pattern)})`);

function error(query, code, message, input = '{}') {
  assert.throws(() => run(query, { strict: true, input }), (err) => {
    assert.deepEqual([err.name, err.code, err.message], ['RegoError', code, message]);
    return true;
  });
}
const builtinError = (query, message, input) => error(query, 'eval_builtin_error', message, input);
const typeError = (query, message, input) => error(query, 'eval_type_error', message, input);

test('delimiters: [] is the default dot, null is none, an array is those runes', () => {
  assert.equal(match('*.github.com', [], 'api.github.com'), true);
  assert.equal(match('*.github.com', [], 'api.cdn.github.com'), false);
  assert.equal(match('*', [], 'foo.bar'), false);
  assert.equal(match('*', null, 'foo.bar'), true);
  assert.equal(match('*hub.com', null, 'api.cdn.github.com'), true);
  assert.equal(match('*:github:com', [':'], 'api:github:com'), true);
  assert.equal(match('*:github:com', [':'], 'api.github.com'), false);
  assert.equal(match('*/*:*', ['/', ':'], 'registry.example.com/library/nginx:latest'), false);
  assert.equal(match('*/*/*:*', ['/', ':'], 'registry.example.com/library/nginx:latest'), true);
  assert.equal(match('**/*:*', ['/', ':'], 'registry.example.com/library/nginx:latest'), true);
  assert.equal(match('*?*', ['.', '/'], 'abc'), true);
  assert.equal(match('*?*', ['.', '/'], 'api.github.com'), false);
  assert.equal(match('*', ['.', '/'], 'a/b'), false);
  assert.equal(match('*', ['.', '.'], 'abc'), true);
  assert.equal(match('a*b', ['*'], 'axb'), true);
  assert.equal(match('a*b', ['*'], 'a*b'), false);
  assert.equal(match('?', ['😀'], '😀'), false);
  assert.equal(match('*', ['😀'], 'a😀b'), false);
  assert.equal(match('**', ['😀'], 'a😀b'), true);
});

test('super wildcard crosses delimiters but is not a globstar', () => {
  assert.equal(match('api.**.com', ['.'], 'api.github.com'), true);
  assert.equal(match('api.**.com', ['.'], 'api.cdn.github.com'), true);
  assert.equal(match('api.**.com', ['.'], 'api..com'), true);
  assert.equal(match('api.**.com', ['.'], 'api.com'), false);
  assert.equal(match('a/**/b', null, 'a/b'), false);
  assert.equal(match('a/**/b', null, 'a//b'), true);
  assert.equal(match('a/**/b', null, 'a/x/y/b'), true);
  assert.equal(match('**/x', null, 'x'), false);
  assert.equal(match('{**/,}x', null, 'x'), true);
  assert.equal(match('a/*/b', null, 'a/b'), false);
  assert.equal(match('a/*/b', null, 'a/x/b'), true);
  assert.equal(match('***', ['.'], ''), true);
  assert.equal(match('***', ['.'], 'a.b'), true);
  assert.equal(match('****', ['.'], 'a.b'), true);
  assert.equal(match('*', ['.'], ''), true);
  assert.equal(match('', null, ''), true);
  assert.equal(match('', null, 'a'), false);
});

test('single wildcard and character classes', () => {
  assert.equal(match('?at', [], 'cat'), true);
  assert.equal(match('?at', [], 'at'), false);
  assert.equal(match('?', null, ''), false);
  assert.equal(match('?at', ['f'], 'bat'), true);
  assert.equal(match('?at', ['f'], 'fat'), false);
  assert.equal(match('?', null, '😀'), true);
  assert.equal(match('??', null, '😀'), false);
  assert.equal(match('[abc]at', [], 'cat'), true);
  assert.equal(match('[abc]at', [], 'fat'), false);
  assert.equal(match('[!abc]at', [], 'fat'), true);
  assert.equal(match('[!abc]at', [], 'cat'), false);
  assert.equal(match('[a-c]at', [], 'bat'), true);
  assert.equal(match('[a-c]at', [], 'fat'), false);
  assert.equal(match('[!a-c]at', [], 'bat'), false);
  assert.equal(match('[!a-c]at', [], 'fat'), true);
  assert.equal(match('[!0-9]', null, ''), false);
  assert.equal(match('[a-a]', null, 'a'), true);
  assert.equal(match('[α-ω]', null, 'λ'), true);
  // Classes are not stopped by delimiters, and ^ does not negate.
  assert.equal(match('[.]', ['.'], '.'), true);
  assert.equal(match('[!a]', ['.'], '.'), true);
  assert.equal(match('[.-0]', ['.'], '/'), true);
  assert.equal(match('[^a]', null, '^'), true);
  assert.equal(match('[^a]', null, 'a'), true);
  assert.equal(match('[^a]', null, 'b'), false);
});

test('gobwas class quirks: a list or one range, never both', () => {
  assert.equal(match('[ab-c]', null, '-'), true);
  assert.equal(match('[ab-c]', null, 'c'), true);
  assert.equal(match('[ab-c]', null, 'd'), false);
  assert.equal(match('[-a]', null, '-'), true);
  assert.equal(match('[-]', null, '-'), true);
  assert.equal(match('[a\\-c]', null, '-'), true);
  assert.equal(match('[\\]]', null, ']'), true);
  assert.equal(match('[*?{,}]', null, ','), true);
  assert.equal(match('[!!a]', null, 'b'), true);
  assert.equal(match('[!!a]', null, '!'), false);
  assert.equal(match('[]-a]', null, '^'), true);
  assert.equal(match('[--0]', null, '.'), true);
  builtinError(`x := glob.match("[a-cx]", null, "b")`, 'glob.match: expected close range character');
  builtinError(`x := glob.match("[]", null, "a")`, 'glob.match: could not parse range');
  builtinError(`x := glob.match("[!]", null, "a")`, 'glob.match: could not parse range');
  builtinError(`x := glob.match("[z-a]", null, "m")`,
    "glob.match: hi character 'a' should be greater than lo 'z'");
});

test('alternatives, nesting, empty and unclosed', () => {
  assert.equal(match('{cat,bat,[fr]at}', [], 'cat'), true);
  assert.equal(match('{cat,bat,[fr]at}', [], 'rat'), true);
  assert.equal(match('{cat,bat,[fr]at}', [], 'at'), false);
  assert.equal(match('{a,{b,c}}d', null, 'cd'), true);
  assert.equal(match('{a,{b,c}}d', null, 'ad'), true);
  assert.equal(match('{a,{b,c}}d', null, 'd'), false);
  assert.equal(match('{}', null, ''), true);
  assert.equal(match('{,}', null, ''), true);
  assert.equal(match('{a,}', null, ''), true);
  assert.equal(match('{a}', null, 'a'), true);
  assert.equal(match('x{a,b}y', null, 'xby'), true);
  assert.equal(match('{a,b', null, 'b'), true);
  assert.equal(match('{', null, ''), true);
  assert.equal(match('{a,{b,c}', null, 'c'), true);
  assert.equal(match('{a\\,b,c}', null, 'a,b'), true);
  assert.equal(match('a,b}c]d!e', null, 'a,b}c]d!e'), true);
});

test('escapes and literal text', () => {
  assert.equal(match('\\*', null, '*'), true);
  assert.equal(match('\\*', null, 'a'), false);
  assert.equal(match('\\?\\[\\{\\\\', null, '?[{\\'), true);
  assert.equal(match('\\a', null, 'a'), true);
  assert.equal(match('a\\', null, 'a'), true);
  assert.equal(match('\\', null, ''), true);
  assert.equal(match('*.exe', [], 'setup\\.exe'), true);
  assert.equal(match('héllo*', null, 'héllo😀'), true);
  // A NUL ends its text run; at a term boundary it ends the pattern.
  assert.equal(match('a\0b', null, 'ab'), true);
  assert.equal(match('a\0b', null, 'a\0b'), false);
  assert.equal(match('*\0b', null, 'xyz'), true);
  assert.equal(match('[a\0]', null, 'a'), true);
});

test('quote_meta escapes only the meta characters', () => {
  assert.equal(quote('*.github.com'), '\\*.github.com');
  assert.equal(quote(''), '');
  assert.equal(quote('*?[]{}\\'), '\\*\\?\\[\\]\\{\\}\\\\');
  assert.equal(quote('{foo*}'), '\\{foo\\*\\}');
  assert.equal(quote('[foo*]'), '\\[foo\\*\\]');
  assert.equal(quote('a,b!c-d^e.f'), 'a,b!c-d^e.f');
  assert.equal(quote('héllo😀'), 'héllo😀');
  assert.equal(match(quote('*.github.com'), [], '*.github.com'), true);
  assert.equal(match(quote('{a,b}[c]'), null, '{a,b}[c]'), true);
});

test('malformed patterns are builtin errors, undefined without strict', () => {
  assert.equal(run('x := glob.match("[abc", null, "a")'), '[]');
  builtinError('x := glob.match("[abc", null, "a")', 'glob.match: unexpected end of input');
  builtinError('x := glob.match("[!", null, "a")', 'glob.match: unexpected end of input');
  builtinError('x := glob.match("[a-", null, "a")', 'glob.match: unexpected end of input');
  builtinError('x := glob.match("[a-c", null, "b")', 'glob.match: unexpected end of input');
  builtinError('x := glob.match("[a\\\\]", null, "a")', 'glob.match: unexpected end of input');
});

test('operand types and delimiter elements, in operand order', () => {
  const call = 'x := glob.match(input.p, input.d, input.s)';
  typeError(call, 'glob.match: operand 1 must be string but got number',
    '{"p": 1, "d": null, "s": "a"}');
  typeError(call, 'glob.match: operand 2 must be one of {null, array} but got string',
    '{"p": "*", "d": ".", "s": "a"}');
  typeError(call, 'glob.match: operand 2 must be array of runes but got array containing string',
    '{"p": "*", "d": ["::"], "s": "a"}');
  typeError(call, 'glob.match: operand 2 must be array of runes but got array containing string',
    '{"p": "*", "d": [""], "s": "a"}');
  typeError(call, 'glob.match: operand 2 must be array of runes but got array containing number',
    '{"p": "*", "d": [1], "s": "a"}');
  typeError(call, 'glob.match: operand 3 must be string but got boolean',
    '{"p": "*", "d": null, "s": true}');
  // Delimiters are checked before the string, and the string before the pattern is compiled.
  typeError(call, 'glob.match: operand 2 must be array of runes but got array containing string',
    '{"p": "*", "d": ["::"], "s": true}');
  typeError(call, 'glob.match: operand 3 must be string but got boolean',
    '{"p": "[abc", "d": null, "s": true}');
  typeError('x := glob.quote_meta(input.p)', 'glob.quote_meta: operand 1 must be string but got number',
    '{"p": 1}');
});
