// L087-hmac: crypto.hmac.md5, .sha1, .sha256, .sha512 (message first, key second, lowercase hex),
// crypto.hmac.equal, and the exported hmac(algorithm, key, message). Expected outcomes are OPA v1.23.0's,
// including its conformance cases (foo under bar, and the unicode pair).

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { hmac } from '../src/builtins/hmac.js';
import { rego } from '../src/index.js';

const run = (query, options = {}) => rego({ query, input: '{}', ...options });
const value = (query, options) => JSON.parse(run(query, options))[0].bindings.x;
const mac = (name, message, key) => value(`x := ${name}(input.message, input.key)`,
  { input: JSON.stringify({ message, key }) });
const hex = (bytes) => Buffer.from(bytes).toString('hex');

function failure(query, code, message, input = '{}') {
  assert.throws(() => run(query, { strict: true, input }), (err) => {
    assert.deepEqual([err.name, err.code, err.message], ['RegoError', code, message]);
    return true;
  });
}

test('foo under bar, for all four algorithms', () => {
  assert.equal(mac('crypto.hmac.md5', 'foo', 'bar'), '31b6db9e5eb4addb42f1a6ca07367adc');
  assert.equal(mac('crypto.hmac.sha1', 'foo', 'bar'), '85d155c55ed286a300bd1cf124de08d87e914f3a');
  assert.equal(mac('crypto.hmac.sha256', 'foo', 'bar'),
    '147933218aaabc0b8b10a2b3a5c34684c8d94341bcf10a4736dc7270f7741851');
  assert.equal(mac('crypto.hmac.sha512', 'foo', 'bar'),
    '24257d7210582a65c731ec55159c8184cc24c02489453e58587f71f44c23a2d61b4b72154a89d17b2d49448a8452ea066f4fc56a2bcead45c088572ffccdb3d8');
  // Message and key are not interchangeable: the swapped call is a different MAC.
  assert.notEqual(mac('crypto.hmac.sha256', 'bar', 'foo'),
    '147933218aaabc0b8b10a2b3a5c34684c8d94341bcf10a4736dc7270f7741851');
});

test('unicode message and key, empty message and key', () => {
  const message = 'åäöçß🥲♙Ω';
  const key = '秘密の';
  assert.equal(mac('crypto.hmac.md5', message, key), '20a8743c2157ac60b7e8b79c83651b8d');
  assert.equal(mac('crypto.hmac.sha1', message, key), '81759c39013935fcf0de833d44c8018d7c1455dd');
  assert.equal(mac('crypto.hmac.sha256', message, key),
    'eb90daeb76d4b2571fbdaf94bbb240809faa8fed93ec0c260dd38c3fdf8d963a');
  assert.equal(mac('crypto.hmac.sha512', message, key),
    '192f5afded233d6e21427aa26ed267ac118cfa2971013d91cbed530c0b208d78138b83dfe1d6cc3553d7bd518f22a481402c723028e1279d1ffbe8f11ea6b125');
  assert.equal(mac('crypto.hmac.md5', '', ''), '74e6f7298a9c2d168935f58c001bad88');
  assert.equal(mac('crypto.hmac.sha256', '', ''),
    'b613679a0814d9ec772f95d778c35fc5ff1697c493715653c6c712144292c5ad');
  assert.equal(mac('crypto.hmac.sha512', '', ''),
    'b936cee86c9f87aa5d3c6f2e84cb5a4239a5fe50480a6ec66b70ab5b1f4ac6730c6c515421b327ec1d69402e53dfb49ad7381eb067b338fd7b0cb22247225d47');
});

test('keys at, over and well over the block size; a long message', () => {
  // 64 bytes is SHA-256's block size, 128 SHA-512's: at the size the key stands, over it the key is hashed.
  assert.equal(mac('crypto.hmac.sha256', 'msg', 'k'.repeat(64)),
    'd62ad25bb128e96ab6ef43464aaf2bb91b5b85f013381e9ba6be747e8d0911b2');
  assert.equal(mac('crypto.hmac.sha256', 'msg', 'k'.repeat(65)),
    'c65585780e821bd312cfaa440c33cb28d6af6b323d4977ae83934834ce589e38');
  assert.equal(mac('crypto.hmac.sha512', 'msg', 'k'.repeat(128)),
    'ba15c246e6ec29c3d566b5d50b49d453cbb6dbd11daa364a042658cf6794a431ab9b4ac2d16ee1cea951caa3a1645588b4f6c26f69ef80105138f3ba374bec9d');
  assert.equal(mac('crypto.hmac.sha512', 'msg', 'k'.repeat(129)),
    '3dae3aa197b6e3e823c526c2d19edf22497995f4c1665982537854f02f50d213eb55460fc3578867bb2360e9a0304fe978d9afcd7359b16389ea431f1e8bb7f7');
  assert.equal(mac('crypto.hmac.md5', 'm'.repeat(1000), 'k'.repeat(200)), '3465cf8309ade4e07fcdbc2861f74ddc');
  assert.equal(mac('crypto.hmac.sha512', 'm'.repeat(1000), 'k'.repeat(200)),
    '5bedd944576592c8d77478a26870956bc93bea62c566e0810a737b82bf3dfdbe3454bfc3209ef76470fd44e2eef74e21b6a138950dba17485928e80e7e06d9c0');
});

test('hmac() answers raw bytes, key before message, sha384 included', () => {
  const encode = (text) => new TextEncoder().encode(text);
  assert.equal(hex(hmac('sha256', encode('bar'), encode('foo'))),
    '147933218aaabc0b8b10a2b3a5c34684c8d94341bcf10a4736dc7270f7741851');
  assert.equal(hex(hmac('sha384', encode('bar'), encode('foo'))),
    '1d9070d07cb7746e0664cccc6cec1fa996dc7f46368982acfa2095ee8d73fe25b5b6e32279900cdb0fd372a3654e41c5');
  assert.equal(hmac('md5', encode('k'), encode('m')).length, 16);
  assert.equal(hmac('sha512', encode('k'), encode('m')).length, 64);
  assert.throws(() => hmac('nope', encode('k'), encode('m')), /unknown hmac algorithm: nope/);
});

test('crypto.hmac.equal compares the decoded bytes', () => {
  const equal = (a, b) => value('x := crypto.hmac.equal(input.a, input.b)', { input: JSON.stringify({ a, b }) });
  const md5Mac = '31b6db9e5eb4addb42f1a6ca07367adc';
  assert.equal(equal(md5Mac, md5Mac), true);
  assert.equal(equal(md5Mac.toUpperCase(), md5Mac), true);
  assert.equal(equal('', ''), true);
  assert.equal(equal(md5Mac, '31b6db9e5eb4addb42f1a6ca07367add'), false);
  assert.equal(equal(md5Mac, '31b6db9e5eb4addb'), false);
  assert.equal(equal('31b6db9e5eb4addb', md5Mac), false);
  assert.equal(equal('', '00'), false);
});

test('crypto.hmac.equal refuses text that is not hex, in Go words', () => {
  assert.equal(run('x := crypto.hmac.equal("zz", "ab")'), '[]');
  failure('x := crypto.hmac.equal("zz", "ab")', 'eval_builtin_error',
    "crypto.hmac.equal: encoding/hex: invalid byte: U+007A 'z'");
  failure('x := crypto.hmac.equal("ab", "a!")', 'eval_builtin_error',
    "crypto.hmac.equal: encoding/hex: invalid byte: U+0021 '!'");
  failure('x := crypto.hmac.equal("abc", "ab")', 'eval_builtin_error',
    'crypto.hmac.equal: encoding/hex: odd length hex string');
  failure('x := crypto.hmac.equal("a\\u0007", "ab")', 'eval_builtin_error',
    "crypto.hmac.equal: encoding/hex: invalid byte: U+0007 '\\a'");
  failure("x := crypto.hmac.equal(\"a'\", \"ab\")", 'eval_builtin_error',
    "crypto.hmac.equal: encoding/hex: invalid byte: U+0027 '\\''");
});

test('non-string operands are eval_type_errors naming the operand', () => {
  failure('x := crypto.hmac.md5(input, "bar")', 'eval_type_error',
    'crypto.hmac.md5: operand 1 must be string but got number', '42');
  failure('x := crypto.hmac.sha512("foo", input)', 'eval_type_error',
    'crypto.hmac.sha512: operand 2 must be string but got array', '[1]');
  failure('x := crypto.hmac.equal(input, "ab")', 'eval_type_error',
    'crypto.hmac.equal: operand 1 must be string but got null', 'null');
  failure('x := crypto.hmac.equal("ab", input)', 'eval_type_error',
    'crypto.hmac.equal: operand 2 must be string but got boolean', 'true');
});
