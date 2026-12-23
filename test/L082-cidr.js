// L082-cidr: net.cidr_is_valid, net.cidr_contains, net.cidr_intersects (Go's net.ParseCIDR and ParseIP).
// Expected outcomes are OPA v1.23.0's.

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { parseCIDR, parseIP } from '../src/builtins/cidr.js';
import { rego } from '../src/index.js';

const run = (query, options = {}) => rego({ query, input: '{}', ...options });
const value = (query, options) => JSON.parse(run(query, options))[0].bindings.x;
const call = (fn, a, b) => value(`x := ${fn}(${JSON.stringify(a)}, ${JSON.stringify(b)})`);
const contains = (a, b) => call('net.cidr_contains', a, b);
const intersects = (a, b) => call('net.cidr_intersects', a, b);
const isValid = (a) => value(`x := net.cidr_is_valid(${JSON.stringify(a)})`);

test('cidr_contains over subnets and addresses, both families', () => {
  assert.equal(contains('10.0.0.0/8', '10.1.0.0/24'), true);
  assert.equal(contains('172.17.0.0/24', '172.17.0.0/16'), false);
  assert.equal(contains('10.0.0.0/8', '192.168.1.0/24'), false);
  assert.equal(contains('10.0.0.0/8', '10.1.1.1/32'), true);
  assert.equal(contains('2001:4860:4860::8888/32', '2001:4860:4860:1234::8888/40'), true);
  assert.equal(contains('2001:4860::/96', '2001:4860::/32'), false);
  assert.equal(contains('10.0.0.0/8', '10.1.2.3'), true);
  assert.equal(contains('10.0.0.0/8', '192.168.1.1'), false);
  assert.equal(contains('10.1.2.3/24', '10.1.2.99'), true); // host bits are masked
  assert.equal(contains('::/80', '::/80'), true);
  assert.equal(contains('::8000:0:0/81', '::8000:0:0/81'), true);
  assert.equal(contains('::/79', '::/80'), true);
  assert.equal(contains('::/80', '::/79'), false);
  assert.equal(contains('0:0:0:1::/80', '::/80'), false);
  assert.equal(contains('2001:db8::/32', '2001:db8:1::/48'), true);
  assert.equal(contains('2001:db8::/32', '2001:db9::/48'), false);
});

test('the families do not mix, except through an IPv4-mapped form', () => {
  assert.equal(contains('::/0', '1.2.3.0/24'), false);
  assert.equal(contains('::/0', '1.2.3.4'), false);
  assert.equal(contains('0.0.0.0/0', '::/80'), false);
  assert.equal(contains('0.0.0.0/0', '::1'), false);
  assert.equal(contains('::ffff:10.0.0.0/104', '10.1.2.3'), true);
  assert.equal(contains('::ffff:10.0.0.0/104', '::ffff:10.1.2.3'), true);
  assert.equal(contains('10.0.0.0/8', '::ffff:10.1.2.3'), true);
  // A subnet test compares mask sizes first: 128 against 32 is never contained.
  assert.equal(contains('::ffff:10.0.0.0/104', '10.0.0.0/24'), false);
  assert.equal(contains('10.0.0.0/8', '::ffff:10.1.0.0/112'), false);
  assert.equal(intersects('::ffff:10.0.0.0/104', '10.0.0.0/8'), true);
  assert.equal(intersects('10.1.2.3/8', '::/0'), false);
  assert.equal(intersects('0.0.0.0/0', '::/0'), false);
});

test('cidr_intersects masks host bits before comparing', () => {
  assert.equal(intersects('192.168.1.0/25', '192.168.1.64/25'), true);
  assert.equal(intersects('192.168.1.0/24', '192.168.2.0/24'), false);
  assert.equal(intersects('fd1e:5bfe:8af3:9ddc::/64', 'fd1e:5bfe:8af3:9ddc:1111::/72'), true);
  assert.equal(intersects('fd1e:5bfe:8af3:9ddc::/64', '2001:4860:4860::8888/32'), false);
  assert.equal(intersects('10.1.2.3/24', '10.1.0.0/16'), true);
  assert.equal(contains('10.1.2.3/24', '10.1.0.0/16'), false);
  assert.equal(intersects('192.168.1.77/25', '192.168.1.1/25'), true);
  assert.equal(intersects('192.168.1.77/25', '192.168.1.200/25'), false);
  assert.equal(intersects('172.27.0.0/12', '172.16.0.0/12'), true);
  assert.equal(intersects('10.1.2.3/24', '10.1.3.0/24'), false);
});

test('cidr_is_valid follows Go parsing strictness', () => {
  assert.equal(isValid('192.168.1.0/24'), true);
  assert.equal(isValid('2002::1234:abcd:ffff:c0a8:101/64'), true);
  assert.equal(isValid('10.0.0.0/08'), true); // a leading zero in the prefix length stands
  assert.equal(isValid('::ffff:10.0.0.0/120'), true);
  assert.equal(isValid('00001::/16'), true); // and in an IPv6 group
  assert.equal(isValid(''), false);
  assert.equal(isValid('there goes a string'), false);
  assert.equal(isValid('192.168.1.2'), false); // a bare address is not a CIDR
  assert.equal(isValid('010.0.0.0/8'), false); // a leading zero in an octet does not
  assert.equal(isValid('10.0.0.256/8'), false);
  assert.equal(isValid('10.0.0/8'), false);
  assert.equal(isValid('10.0.0.0/33'), false);
  assert.equal(isValid('::/129'), false);
  assert.equal(isValid('10.0.0.0/255.0.0.0'), false);
  assert.equal(isValid('fe80::1%eth0/64'), false); // no zone
  assert.equal(isValid('[::1]/128'), false);
  assert.equal(isValid('1::2::3/64'), false);
  assert.equal(isValid('1:2:3:4:5:6:7:8::/64'), false); // '::' must stand for a group
  assert.equal(isValid('::ffff:010.0.0.0/120'), false);
  assert.equal(isValid('10.0.0.0/8/8'), false);
  assert.equal(isValid('10.0.0.0/'), false);
  assert.equal(isValid('10.0.0.0/-1'), false);
});

test('a malformed operand fails in Go words', () => {
  const fails = (query, message) => assert.throws(() => run(query, { strict: true }),
    (err) => err.code === 'eval_builtin_error' && err.message === message);
  fails('x := net.cidr_contains("10.1.2.3", "10.1.2.3")',
    'net.cidr_contains: invalid CIDR address: 10.1.2.3');
  fails('x := net.cidr_contains("::1", "::1")', 'net.cidr_contains: invalid CIDR address: ::1');
  fails('x := net.cidr_contains("10.0.0.0/8", "not-a-cidr")',
    'net.cidr_contains: invalid CIDR address: not-a-cidr');
  fails('x := net.cidr_intersects("10.1.2.0/24", "10.1.2.3")',
    'net.cidr_intersects: invalid CIDR address: 10.1.2.3');
  fails('x := net.cidr_intersects("not-a-cidr", "192.168.1.0/24")',
    'net.cidr_intersects: invalid CIDR address: not-a-cidr');
  assert.throws(() => run('x := net.cidr_is_valid(input)', { input: '1', strict: true }),
    (err) => err.code === 'eval_type_error'
      && err.message === 'net.cidr_is_valid: operand 1 must be string but got number');
});

test('the exported parsers answer masked prefixes and address bytes', () => {
  assert.deepEqual(parseIP('10.1.2.3'), { bytes: [10, 1, 2, 3] });
  assert.deepEqual(parseIP('::ffff:10.1.2.3'),
    { bytes: [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 255, 255, 10, 1, 2, 3] });
  assert.equal(parseIP('010.1.2.3'), null);
  assert.equal(parseIP('10.1.2.3/24'), null);
  assert.deepEqual(parseCIDR('10.1.2.3/24'), { ip: { bytes: [10, 1, 2, 0] }, bits: 24 });
  assert.deepEqual(parseCIDR('2001:db8::1/32'),
    { ip: { bytes: [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0] }, bits: 32 });
  assert.equal(parseCIDR('10.1.2.3'), null);
});
