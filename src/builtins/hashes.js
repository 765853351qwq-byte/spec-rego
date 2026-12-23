// L086-hashes: crypto.md5, crypto.sha1, crypto.sha256 in plain JavaScript. Its row is in DESIGN.md "Leaves".
//
// Each builtin hashes the string's UTF-8 bytes and answers the digest in lowercase hex, as OPA does (Go's
// crypto/md5, crypto/sha1 and crypto/sha256 with hex.EncodeToString). The three digests are written out here
// from RFC 1321 (MD5) and FIPS 180-4 (SHA-1, SHA-256): 64-byte blocks, the message padded with a 1 bit, zeros
// and its bit length in 64 bits (little-endian for MD5, big-endian for the SHA family). Words are held as
// unsigned 32-bit numbers; additions are exact in a double and cut back with >>> 0. The constant tables are
// the standards' own: MD5's K is floor(abs(sin(i + 1)) * 2^32), SHA-256's K and initial state are the
// fractional parts of the cube and square roots of the first primes, times 2^32.

import { operandOf } from '../core/operands.js';
import { defineBuiltin } from '../core/registry.js';

const HEX = '0123456789abcdef';

/** The UTF-8 bytes of the well-formed string `text`. */
function utf8Bytes(text) {
  const bytes = [];
  for (let i = 0; i < text.length;) {
    const cp = text.codePointAt(i);
    i += cp > 0xffff ? 2 : 1;
    if (cp < 0x80) bytes.push(cp);
    else if (cp < 0x800) bytes.push(0xc0 | (cp >> 6), 0x80 | (cp & 0x3f));
    else if (cp < 0x10000) bytes.push(0xe0 | (cp >> 12), 0x80 | ((cp >> 6) & 0x3f), 0x80 | (cp & 0x3f));
    else bytes.push(0xf0 | (cp >> 18), 0x80 | ((cp >> 12) & 0x3f), 0x80 | ((cp >> 6) & 0x3f), 0x80 | (cp & 0x3f));
  }
  return Uint8Array.from(bytes);
}

/** `bytes` in lowercase hex. */
function hexOf(bytes) {
  let text = '';
  for (const byte of bytes) text += HEX[byte >> 4] + HEX[byte & 15];
  return text;
}

/** The 32-bit words written in hex in `text`, eight digits each. */
function wordsOf(text) {
  const words = [];
  for (let i = 0; i < text.length; i += 8) words.push(parseInt(text.slice(i, i + 8), 16));
  return words;
}

/**
 * `bytes` padded to a whole number of 64-byte blocks: a 0x80 byte, zeros, then the bit length in the last
 * eight bytes, little-endian when `little` (MD5) and big-endian otherwise (SHA-1, SHA-256).
 */
function padded(bytes, little) {
  const total = Math.ceil((bytes.length + 9) / 64) * 64;
  const out = new Uint8Array(total);
  out.set(bytes);
  out[bytes.length] = 0x80;
  const view = new DataView(out.buffer);
  const low = (bytes.length * 8) % 0x100000000;
  const high = Math.floor(bytes.length / 0x20000000);
  view.setUint32(total - 8, little ? low : high, little);
  view.setUint32(total - 4, little ? high : low, little);
  return out;
}

/** The digest bytes of the state words, each written in the given byte order. */
function stateBytes(state, little) {
  const out = new Uint8Array(state.length * 4);
  const view = new DataView(out.buffer);
  state.forEach((word, i) => view.setUint32(i * 4, word, little));
  return out;
}

const rotl = (x, n) => ((x << n) | (x >>> (32 - n))) >>> 0;
const rotr = (x, n) => ((x >>> n) | (x << (32 - n))) >>> 0;

// MD5 (RFC 1321): per-round left rotations and the K table.
const MD5_SHIFTS = [
  7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22,
  5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20,
  4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
  6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
];
const MD5_K = wordsOf(
  'd76aa478e8c7b756242070dbc1bdceeef57c0faf4787c62aa8304613fd469501698098d88b44f7afffff5bb1895cd7be6b901122fd987193a679438e49b40821' +
  'f61e2562c040b340265e5a51e9b6c7aad62f105d02441453d8a1e681e7d3fbc821e1cde6c33707d6f4d50d87455a14eda9e3e905fcefa3f8676f02d98d2a4c8a' +
  'fffa39428771f6816d9d6122fde5380ca4beea444bdecfa9f6bb4b60bebfbc70289b7ec6eaa127fad4ef308504881d05d9d4d039e6db99e51fa27cf8c4ac5665' +
  'f4292244432aff97ab9423a7fc93a039655b59c38f0ccc92ffeff47d85845dd16fa87e4ffe2ce6e0a30143144e0811a1f7537e82bd3af2352ad7d2bbeb86d391',
);

/** One MD5 step's round function value and message word index, for step `i` over state words b, c, d. */
function md5Round(i, b, c, d) {
  if (i < 16) return [(b & c) | (~b & d), i];
  if (i < 32) return [(d & b) | (~d & c), (5 * i + 1) % 16];
  if (i < 48) return [b ^ c ^ d, (3 * i + 5) % 16];
  return [c ^ (b | ~d), (7 * i) % 16];
}

function md5(bytes) {
  const data = padded(bytes, true);
  const view = new DataView(data.buffer);
  const state = [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476];
  for (let block = 0; block < data.length; block += 64) {
    const m = [];
    for (let j = 0; j < 16; j++) m.push(view.getUint32(block + j * 4, true));
    let [a, b, c, d] = state;
    for (let i = 0; i < 64; i++) {
      const [f, g] = md5Round(i, b, c, d);
      const sum = (a + (f >>> 0) + MD5_K[i] + m[g]) >>> 0;
      a = d;
      d = c;
      c = b;
      b = (b + rotl(sum, MD5_SHIFTS[i])) >>> 0;
    }
    state[0] = (state[0] + a) >>> 0;
    state[1] = (state[1] + b) >>> 0;
    state[2] = (state[2] + c) >>> 0;
    state[3] = (state[3] + d) >>> 0;
  }
  return stateBytes(state, true);
}

/** One SHA-1 step's round function value and constant, for step `i` over state words b, c, d. */
function sha1Round(i, b, c, d) {
  if (i < 20) return [((b & c) | (~b & d)) >>> 0, 0x5a827999];
  if (i < 40) return [(b ^ c ^ d) >>> 0, 0x6ed9eba1];
  if (i < 60) return [((b & c) | (b & d) | (c & d)) >>> 0, 0x8f1bbcdc];
  return [(b ^ c ^ d) >>> 0, 0xca62c1d6];
}

function sha1(bytes) {
  const data = padded(bytes, false);
  const view = new DataView(data.buffer);
  const state = [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0];
  for (let block = 0; block < data.length; block += 64) {
    const w = [];
    for (let j = 0; j < 80; j++) {
      w.push(j < 16 ? view.getUint32(block + j * 4, false) : rotl(w[j - 3] ^ w[j - 8] ^ w[j - 14] ^ w[j - 16], 1));
    }
    let [a, b, c, d, e] = state;
    for (let i = 0; i < 80; i++) {
      const [f, k] = sha1Round(i, b, c, d);
      const temp = (rotl(a, 5) + f + e + k + w[i]) >>> 0;
      e = d;
      d = c;
      c = rotl(b, 30);
      b = a;
      a = temp;
    }
    [a, b, c, d, e].forEach((word, j) => {
      state[j] = (state[j] + word) >>> 0;
    });
  }
  return stateBytes(state, false);
}

// SHA-256 (FIPS 180-4): the K table and the initial state.
const SHA256_K = wordsOf(
  '428a2f9871374491b5c0fbcfe9b5dba53956c25b59f111f1923f82a4ab1c5ed5d807aa9812835b01243185be550c7dc372be5d7480deb1fe9bdc06a7c19bf174' +
  'e49b69c1efbe47860fc19dc6240ca1cc2de92c6f4a7484aa5cb0a9dc76f988da983e5152a831c66db00327c8bf597fc7c6e00bf3d5a7914706ca635114292967' +
  '27b70a852e1b21384d2c6dfc53380d13650a7354766a0abb81c2c92e92722c85a2bfe8a1a81a664bc24b8b70c76c51a3d192e819d6990624f40e3585106aa070' +
  '19a4c1161e376c082748774c34b0bcb5391c0cb34ed8aa4a5b9cca4f682e6ff3748f82ee78a5636f84c878148cc7020890befffaa4506cebbef9a3f7c67178f2',
);
const SHA256_H = wordsOf('6a09e667bb67ae853c6ef372a54ff53a510e527f9b05688c1f83d9ab5be0cd19');

function sha256(bytes) {
  const data = padded(bytes, false);
  const view = new DataView(data.buffer);
  const state = [...SHA256_H];
  for (let block = 0; block < data.length; block += 64) {
    const w = [];
    for (let j = 0; j < 64; j++) {
      if (j < 16) {
        w.push(view.getUint32(block + j * 4, false));
      } else {
        const s0 = rotr(w[j - 15], 7) ^ rotr(w[j - 15], 18) ^ (w[j - 15] >>> 3);
        const s1 = rotr(w[j - 2], 17) ^ rotr(w[j - 2], 19) ^ (w[j - 2] >>> 10);
        w.push((w[j - 16] + s0 + w[j - 7] + s1) >>> 0);
      }
    }
    let [a, b, c, d, e, f, g, h] = state;
    for (let i = 0; i < 64; i++) {
      const sum1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
      const choose = (e & f) ^ (~e & g);
      const temp1 = (h + sum1 + choose + SHA256_K[i] + w[i]) >>> 0;
      const sum0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
      const majority = (a & b) ^ (a & c) ^ (b & c);
      const temp2 = (sum0 + majority) >>> 0;
      h = g;
      g = f;
      f = e;
      e = (d + temp1) >>> 0;
      d = c;
      c = b;
      b = a;
      a = (temp1 + temp2) >>> 0;
    }
    [a, b, c, d, e, f, g, h].forEach((word, j) => {
      state[j] = (state[j] + word) >>> 0;
    });
  }
  return stateBytes(state, false);
}

const DIGESTS = { md5, sha1, sha256 };

/** digest(algorithm, bytes): the digest (a Uint8Array) of `bytes` under md5, sha1 or sha256. */
export function digest(algorithm, bytes) {
  const fn = DIGESTS[algorithm];
  if (fn === undefined) throw new RangeError(`unknown digest algorithm: ${algorithm}`);
  return fn(Uint8Array.from(bytes));
}

/** A hash builtin: the lowercase hex digest of the one string operand's UTF-8 bytes. */
function hashBuiltin(name, algorithm) {
  return (args) => hexOf(digest(algorithm, utf8Bytes(operandOf(name, 1, args[0], 'string'))));
}

defineBuiltin('crypto.md5', { fn: hashBuiltin('crypto.md5', 'md5') });
defineBuiltin('crypto.sha1', { fn: hashBuiltin('crypto.sha1', 'sha1') });
defineBuiltin('crypto.sha256', { fn: hashBuiltin('crypto.sha256', 'sha256') });
