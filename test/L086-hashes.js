// L086-hashes: crypto.md5, crypto.sha1, crypto.sha256 (lowercase hex of the string's UTF-8 bytes) and the
// exported digest(algorithm, bytes). Expected outcomes are OPA v1.23.0's; the vectors are the standards' own
// (RFC 1321, FIPS 180-4) and OPA's conformance cases.

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { digest } from '../src/builtins/hashes.js';
import { rego } from '../src/index.js';

const run = (query, options = {}) => rego({ query, input: '{}', ...options });
const hash = (name, text) => JSON.parse(run(`x := ${name}(input)`, { input: JSON.stringify(text) }))[0].bindings.x;
const hex = (bytes) => Buffer.from(bytes).toString('hex');

// [text, md5, sha1, sha256]
const VECTORS = [
  ['', 'd41d8cd98f00b204e9800998ecf8427e', 'da39a3ee5e6b4b0d3255bfef95601890afd80709',
    'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'],
  ['abc', '900150983cd24fb0d6963f7d28e17f72', 'a9993e364706816aba3e25717850c26c9cd0d89d',
    'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad'],
  ['lorem ipsum', '80a751fde577028640c419000e33eba6', 'bfb7759a67daeb65410490b4d98bb9da7d1ea2ce',
    '5e2bf57d3f40c4b6df69daf1936cb766f832374b4fc0259a7cbff06e2f70f269'],
  ['The quick brown fox jumps over the lazy dog', '9e107d9d372bb6826bd81d3542a419d6',
    '2fd4e1c67a2d28fced849ee1bb76e7391b93eb12', 'd7a8fbb307d7809469ca9abcb0082e4f8d5651e46d3cdb762d02d0bf37c9e592'],
  ['åäöçß🥲♙Ω', '773728a952c877ed0cc9305d50dece17', 'e39f3cab4d4257e23ffc355d8b5b72f4a9a7fd03',
    '5a529e5c7987895c4105059ad6a2a3cf5fe50e5bb5c05bb869d63644a0c382fa'],
];

test('known vectors, empty string and unicode included', () => {
  for (const [text, md5, sha1, sha256] of VECTORS) {
    assert.equal(hash('crypto.md5', text), md5, `md5 of ${JSON.stringify(text)}`);
    assert.equal(hash('crypto.sha1', text), sha1, `sha1 of ${JSON.stringify(text)}`);
    assert.equal(hash('crypto.sha256', text), sha256, `sha256 of ${JSON.stringify(text)}`);
  }
});

test('padding boundaries and a long input', () => {
  // 55 bytes is the longest one-block message, 56 the shortest two-block one; 64 and 65 straddle a block.
  const cases = [
    [55, 'ef1772b6dff9a122358552954ad0df65', '9f4390f8d30c2dd92ec9f095b65e2b9ae9b0a925a5258e241c9f1e910f734318'],
    [56, '3b0c8ac703f828b04c6c197006d17218', 'b35439a4ac6f0948b6d6f9e3c6af0f5f590ce20f1bde7090ef7970686ec6738a'],
    [64, '014842d480b571495a4a0363793f7367', 'ffe054fe7ae0cb6dc65c3af9b61d5209f439851db43d0ba5997337df154668eb'],
    [65, 'c743a45e0d2e6a95cb859adae0248435', '635361c48bb9eab14198e76ea8ab7f1a41685d6ad62aa9146d301d4f17eb0ae0'],
    [1000, 'cabe45dcc9ae5b66ba86600cca6b8ba8', '41edece42d63e8d9bf515a9ba6932e1c20cbc9f5a5d134645adb5db1b9737ea3'],
  ];
  for (const [length, md5, sha256] of cases) {
    assert.equal(hash('crypto.md5', 'a'.repeat(length)), md5, `md5 of ${length} bytes`);
    assert.equal(hash('crypto.sha256', 'a'.repeat(length)), sha256, `sha256 of ${length} bytes`);
  }
  assert.equal(hash('crypto.sha1', 'a'.repeat(1000)), '291e9a6c66994949b57ba5e650361e98fc36b1ba');
});

test('digest() answers raw bytes and leaves its input alone', () => {
  const abc = new TextEncoder().encode('abc');
  assert.deepEqual([...digest('md5', abc)], [...Buffer.from('900150983cd24fb0d6963f7d28e17f72', 'hex')]);
  assert.equal(digest('sha1', abc).length, 20);
  assert.equal(digest('sha256', abc).length, 32);
  assert.equal(hex(digest('sha256', new Uint8Array([0, 255, 128, 1]))),
    '6509423fd9da5c225d2f8619ffae394b40f9f7686fee55a38c54b1424ac65f46');
  assert.equal(hex(digest('sha256', [0, 255, 128, 1])),
    '6509423fd9da5c225d2f8619ffae394b40f9f7686fee55a38c54b1424ac65f46');
  const before = [...abc];
  digest('sha256', abc);
  assert.deepEqual([...abc], before);
  assert.throws(() => digest('sha512', abc), RangeError);
  assert.throws(() => digest('nope', abc), /unknown digest algorithm: nope/);
});

test('a non-string operand is an eval_type_error, undefined without strict', () => {
  assert.equal(run('x := crypto.md5(input)', { input: '42' }), '[]');
  for (const [name, input, got] of [
    ['crypto.md5', '42', 'number'],
    ['crypto.sha1', 'null', 'null'],
    ['crypto.sha256', 'true', 'boolean'],
    ['crypto.md5', '[1]', 'array'],
    ['crypto.sha256', '{"a":1}', 'object'],
  ]) {
    assert.throws(() => run(`x := ${name}(input)`, { input, strict: true }), (err) => {
      assert.deepEqual([err.name, err.code, err.message],
        ['RegoError', 'eval_type_error', `${name}: operand 1 must be string but got ${got}`]);
      return true;
    });
  }
});
