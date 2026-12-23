// L072-uri: uri.parse, uri.is_valid (Go's net/url).
// Expected outcomes are OPA v1.23.0's.

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { rego } from '../src/index.js';

const run = (query, options = {}) => rego({ query, input: '{}', ...options });
const value = (query, options) => JSON.parse(run(query, options))[0].bindings.x;
const parse = (uri) => value(`x := uri.parse(${JSON.stringify(uri)})`);
const isValid = (uri) => value(`x := uri.is_valid(${JSON.stringify(uri)})`);
const fails = (uri, message) => assert.throws(
  () => run(`x := uri.parse(${JSON.stringify(uri)})`, { strict: true }),
  (err) => err.code === 'eval_builtin_error' && err.message === `uri.parse: ${message}`,
);

test('parse answers the non-empty components', () => {
  assert.deepEqual(parse('https://example.com:8080/api?q=1#top'), {
    scheme: 'https', hostname: 'example.com', port: '8080', path: '/api',
    raw_path: '/api', raw_query: 'q=1', fragment: 'top',
  });
  assert.deepEqual(parse('https://example.com/path'),
    { scheme: 'https', hostname: 'example.com', path: '/path', raw_path: '/path' });
  assert.deepEqual(parse('https://example.com?q=1#frag'),
    { scheme: 'https', hostname: 'example.com', raw_query: 'q=1', fragment: 'frag' });
  assert.deepEqual(parse('http://[::1]:8080/path'),
    { scheme: 'http', hostname: '::1', port: '8080', path: '/path', raw_path: '/path' });
  assert.deepEqual(parse(''), {});
  assert.deepEqual(parse('mailto:user@example.com'), { scheme: 'mailto' });
  assert.deepEqual(parse('HTTPS://EXAMPLE.com/'), // scheme lowercased, host as written
    { scheme: 'https', hostname: 'EXAMPLE.com', path: '/', raw_path: '/' });
});

test('raw_path is RawPath or the path itself, path and fragment are decoded', () => {
  assert.deepEqual(parse('https://example.com/path%2Fwith%2Fslashes'), {
    scheme: 'https', hostname: 'example.com',
    path: '/path/with/slashes', raw_path: '/path%2Fwith%2Fslashes',
  });
  for (const [escaped, plain] of [['%21', '!'], ['%27', "'"], ['%2A', '*'], ['%28b%29', '(b)']]) {
    assert.equal(parse(`https://example.com/a${escaped}b`).raw_path, `/a${plain}b`);
  }
  assert.equal(parse('https://example.com/a%2fb').raw_path, '/a%2fb'); // escape kept as written
  assert.equal(parse('https://example.com/a b').raw_path, '/a b'); // RawPath as written
  assert.equal(parse('https://example.com/%C3%A9').path, '/é');
  assert.equal(parse('https://example.com/%ff').path, '/�');
  assert.equal(parse('https://example.com/%ff').raw_path, '/%ff');
  assert.equal(parse('https://example.com/%FF').raw_path, '/�'); // RawPath empty: the path itself
  assert.equal(parse('https://example.com/#a%20b').fragment, 'a b');
  assert.equal(parse('https://example.com/?a=%zz').raw_query, 'a=%zz'); // query never unescaped
});

test('opaque parts, userinfo, relative references and empty pieces', () => {
  assert.deepEqual(parse('mailto:a@b?subject=x#y'),
    { scheme: 'mailto', raw_query: 'subject=x', fragment: 'y' });
  assert.deepEqual(parse('http://user:pass@example.com/'),
    { scheme: 'http', hostname: 'example.com', path: '/', raw_path: '/' });
  assert.deepEqual(parse('/a/b?x=1'), { path: '/a/b', raw_path: '/a/b', raw_query: 'x=1' });
  assert.deepEqual(parse('//example.com/a'),
    { hostname: 'example.com', path: '/a', raw_path: '/a' });
  assert.deepEqual(parse('a/b'), { path: 'a/b', raw_path: 'a/b' });
  assert.deepEqual(parse('http://example.com/?'), // a forced query is still empty
    { scheme: 'http', hostname: 'example.com', path: '/', raw_path: '/' });
  assert.deepEqual(parse('http://example.com:/?#'),
    { scheme: 'http', hostname: 'example.com', path: '/', raw_path: '/' });
  assert.deepEqual(parse('http://:8080/'), { scheme: 'http', port: '8080', path: '/', raw_path: '/' });
  assert.deepEqual(parse('*'), { path: '*', raw_path: '*' });
  assert.deepEqual(parse('http://foo]bar/'),
    { scheme: 'http', hostname: 'foo]bar', path: '/', raw_path: '/' });
  assert.equal(parse('http://[fe80::1%25eth0]/').hostname, 'fe80::1%eth0');
  assert.equal(parse('http://example%25.com/').hostname, 'example%.com');
});

test('is_valid is a non-empty string Go parses', () => {
  assert.equal(isValid('https://example.com/path?q=1'), true);
  assert.equal(isValid('mailto:user@example.com'), true);
  assert.equal(isValid('/relative/path'), true);
  assert.equal(isValid('http://foo]bar/'), true);
  assert.equal(isValid(''), false);
  assert.equal(isValid('http://[invalid'), false);
  assert.equal(isValid('http://exa%6dple.com/'), false); // %-escape of an ASCII byte in a host
  assert.equal(isValid('http://a<b@example.com/'), false);
  assert.equal(isValid('http://user name@example.com/'), false);
  assert.equal(isValid('http://example.com:٣٤/'), false); // port digits are ASCII only
  assert.equal(isValid('http://[::ffff:10.0.0.1]/'), true);
  assert.equal(isValid('http://[fe80::1%25eth0]/'), true);
  assert.equal(isValid('http://[foo]/'), false); // a bracketed host is an IP literal
  assert.equal(isValid('http://[10.0.0.1]/'), false);
  assert.equal(isValid('http://foo[bar/'), false);
  assert.equal(isValid('http://a:b:80/'), false); // http hosts carry no second colon
  assert.equal(isValid('postgres://a:b:80/'), true);
});

test('parse failures are Go url.Error text', () => {
  fails('http://exa%6dple.com/', 'parse "http://exa%6dple.com/": invalid URL escape "%6d"');
  fails('http://a<b@example.com/', 'parse "http://a<b@example.com/": net/url: invalid userinfo');
  fails('http://example.com:٣٤/', 'parse "http://example.com:٣٤/": invalid port ":٣٤" after host');
  fails(':foo', 'parse ":foo": missing protocol scheme');
  fails('1:2', 'parse "1:2": first path segment in URL cannot contain colon');
  fails('http://[::1', 'parse "http://[::1": missing \']\' in host');
  fails('http://[10.0.0.1]/', 'parse "http://[10.0.0.1]/": invalid IP-literal');
  fails('http://a:b:80/', 'parse "http://a:b:80/": invalid port ":b:80" after host');
  fails('http://exam\\ple.com/', 'parse "http://exam\\\\ple.com/": invalid character "\\\\" in host name');
  fails('http://example.com/%zz', 'parse "http://example.com/%zz": invalid URL escape "%zz"');
  fails('http://example.com/#%zz', 'parse "http://example.com/#%zz": invalid URL escape "%zz"');
  fails('http://example.com/\n', 'parse "http://example.com/\\n": net/url: invalid control character in URL');
  // A bad fragment escape quotes the whole url; an earlier failure quotes only the part before '#'.
  fails('http://example.com/%zz#frag', 'parse "http://example.com/%zz": invalid URL escape "%zz"');
});

test('a non-string operand is a type error', () => {
  for (const fn of ['uri.parse', 'uri.is_valid']) {
    assert.throws(() => run(`x := ${fn}(input)`, { input: '1', strict: true }),
      (err) => err.code === 'eval_type_error'
        && err.message === `${fn}: operand 1 must be string but got number`);
  }
});
