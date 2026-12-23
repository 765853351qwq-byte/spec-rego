// L087-hmac: crypto.hmac.md5, .sha1, .sha256, .sha512, crypto.hmac.equal. Its row is in DESIGN.md "Leaves".
//
// As in OPA, each MAC builtin takes the message first and the key second, both strings read as UTF-8 bytes,
// and answers the MAC in lowercase hex. MD5, SHA-1 and SHA-256 come from L086's digest; SHA-512 (and SHA-384,
// the same compression with its own initial state and a 48-byte answer, kept here for the JWT leaf below) is
// written out from FIPS 180-4 with BigInt 64-bit words, masked back to 64 bits after every addition. The K
// table and initial states are the fractional parts of the cube and square roots of the first primes, times
// 2^64. crypto.hmac.equal hex-decodes both operands (Go's encoding/hex, errors in Go's words) and compares
// the bytes without an early exit, as Go's hmac.Equal does; different lengths are simply unequal.

import { builtinError, operandOf } from '../core/operands.js';
import { defineBuiltin } from '../core/registry.js';
import { digest } from './hashes.js';

const MASK = (1n << 64n) - 1n;

/** The UTF-8 bytes of the well-formed string `text`. */
function utf8Bytes(text) {
  const bytes = [];
  for (const ch of text) {
    const cp = ch.codePointAt(0);
    const extra = cp < 0x80 ? 0 : cp < 0x800 ? 1 : cp < 0x10000 ? 2 : 3;
    if (extra === 0) {
      bytes.push(cp);
    } else {
      const lead = [0, 0xc0, 0xe0, 0xf0][extra];
      bytes.push(lead | (cp >> (6 * extra)));
      for (let k = extra - 1; k >= 0; k--) bytes.push(0x80 | ((cp >> (6 * k)) & 0x3f));
    }
  }
  return Uint8Array.from(bytes);
}

/** `bytes` in lowercase hex. */
const hexOf = (bytes) => [...bytes].map((byte) => byte.toString(16).padStart(2, '0')).join('');

/** The 64-bit words written in hex in `text`, sixteen digits each. */
function wordsOf(text) {
  const words = [];
  for (let i = 0; i < text.length; i += 16) words.push(BigInt(`0x${text.slice(i, i + 16)}`));
  return words;
}

const rotr = (x, n) => ((x >> n) | (x << (64n - n))) & MASK;

// SHA-512 (FIPS 180-4): the K table and the initial states of SHA-512 and SHA-384.
const SHA512_K = wordsOf(
  '428a2f98d728ae227137449123ef65cdb5c0fbcfec4d3b2fe9b5dba58189dbbc3956c25bf348b53859f111f1b605d019923f82a4af194f9bab1c5ed5da6d8118' +
  'd807aa98a303024212835b0145706fbe243185be4ee4b28c550c7dc3d5ffb4e272be5d74f27b896f80deb1fe3b1696b19bdc06a725c71235c19bf174cf692694' +
  'e49b69c19ef14ad2efbe4786384f25e30fc19dc68b8cd5b5240ca1cc77ac9c652de92c6f592b02754a7484aa6ea6e4835cb0a9dcbd41fbd476f988da831153b5' +
  '983e5152ee66dfaba831c66d2db43210b00327c898fb213fbf597fc7beef0ee4c6e00bf33da88fc2d5a79147930aa72506ca6351e003826f142929670a0e6e70' +
  '27b70a8546d22ffc2e1b21385c26c9264d2c6dfc5ac42aed53380d139d95b3df650a73548baf63de766a0abb3c77b2a881c2c92e47edaee692722c851482353b' +
  'a2bfe8a14cf10364a81a664bbc423001c24b8b70d0f89791c76c51a30654be30d192e819d6ef5218d69906245565a910f40e35855771202a106aa07032bbd1b8' +
  '19a4c116b8d2d0c81e376c085141ab532748774cdf8eeb9934b0bcb5e19b48a8391c0cb3c5c95a634ed8aa4ae3418acb5b9cca4f7763e373682e6ff3d6b2b8a3' +
  '748f82ee5defb2fc78a5636f43172f6084c87814a1f0ab728cc702081a6439ec90befffa23631e28a4506cebde82bde9bef9a3f7b2c67915c67178f2e372532b' +
  'ca273eceea26619cd186b8c721c0c207eada7dd6cde0eb1ef57d4f7fee6ed17806f067aa72176fba0a637dc5a2c898a6113f9804bef90dae1b710b35131c471b' +
  '28db77f523047d8432caab7b40c724933c9ebe0a15c9bebc431d67c49c100d4c4cc5d4becb3e42b6597f299cfc657e2a5fcb6fab3ad6faec6c44198c4a475817',
);
const SHA512_H = wordsOf('6a09e667f3bcc908bb67ae8584caa73b3c6ef372fe94f82ba54ff53a5f1d36f1510e527fade682d19b05688c2b3e6c1f1f83d9abfb41bd6b5be0cd19137e2179');
const SHA384_H = wordsOf('cbbb9d5dc1059ed8629a292a367cd5079159015a3070dd17152fecd8f70e593967332667ffc00b318eb44a8768581511db0c2e0d64f98fa747b5481dbefa4fa4');

/** `bytes` padded for SHA-512: a 0x80 byte, zeros, and the bit length in 128 bits, to a 128-byte block. */
function padded512(bytes) {
  const total = Math.ceil((bytes.length + 17) / 128) * 128;
  const out = new Uint8Array(total);
  out.set(bytes);
  out[bytes.length] = 0x80;
  let bits = BigInt(bytes.length) * 8n;
  for (let i = total - 1; i >= total - 16 && bits > 0n; i--) {
    out[i] = Number(bits & 0xffn);
    bits >>= 8n;
  }
  return out;
}

/** The SHA-512-family digest of `bytes` from `initial` state, cut to `outLength` bytes. */
function sha512Family(bytes, initial, outLength) {
  const data = padded512(bytes);
  const view = new DataView(data.buffer);
  const state = [...initial];
  for (let block = 0; block < data.length; block += 128) {
    const w = [];
    for (let j = 0; j < 80; j++) {
      if (j < 16) {
        w.push(view.getBigUint64(block + j * 8, false));
      } else {
        const s0 = rotr(w[j - 15], 1n) ^ rotr(w[j - 15], 8n) ^ (w[j - 15] >> 7n);
        const s1 = rotr(w[j - 2], 19n) ^ rotr(w[j - 2], 61n) ^ (w[j - 2] >> 6n);
        w.push((w[j - 16] + s0 + w[j - 7] + s1) & MASK);
      }
    }
    let [a, b, c, d, e, f, g, h] = state;
    for (let i = 0; i < 80; i++) {
      const sum1 = rotr(e, 14n) ^ rotr(e, 18n) ^ rotr(e, 41n);
      const choose = (e & f) ^ (~e & MASK & g);
      const temp1 = (h + sum1 + choose + SHA512_K[i] + w[i]) & MASK;
      const sum0 = rotr(a, 28n) ^ rotr(a, 34n) ^ rotr(a, 39n);
      const majority = (a & b) ^ (a & c) ^ (b & c);
      const temp2 = (sum0 + majority) & MASK;
      h = g;
      g = f;
      f = e;
      e = (d + temp1) & MASK;
      d = c;
      c = b;
      b = a;
      a = (temp1 + temp2) & MASK;
    }
    [a, b, c, d, e, f, g, h].forEach((word, j) => {
      state[j] = (state[j] + word) & MASK;
    });
  }
  const out = new Uint8Array(outLength);
  const outView = new DataView(out.buffer);
  for (let j = 0; j * 8 < outLength; j++) outView.setBigUint64(j * 8, state[j], false);
  return out;
}

/** The digest of `bytes` under any algorithm this leaf's HMAC takes. */
function hashBytes(algorithm, bytes) {
  if (algorithm === 'sha512') return sha512Family(bytes, SHA512_H, 64);
  if (algorithm === 'sha384') return sha512Family(bytes, SHA384_H, 48);
  return digest(algorithm, bytes);
}

// The block size each algorithm's HMAC pads its key to.
const BLOCK_SIZES = { md5: 64, sha1: 64, sha256: 64, sha384: 128, sha512: 128 };

/** `first` followed by `second`, as one byte array. */
function joined(first, second) {
  const out = new Uint8Array(first.length + second.length);
  out.set(first);
  out.set(second, first.length);
  return out;
}

/**
 * hmac(algorithm, key, message): the HMAC (a Uint8Array) of the bytes `message` under `key`, for md5, sha1,
 * sha256, sha384 or sha512. A key longer than the block size is hashed first; a shorter one is zero-padded.
 */
export function hmac(algorithm, key, message) {
  const blockSize = BLOCK_SIZES[algorithm];
  if (blockSize === undefined) throw new RangeError(`unknown hmac algorithm: ${algorithm}`);
  let keyBytes = Uint8Array.from(key);
  if (keyBytes.length > blockSize) keyBytes = hashBytes(algorithm, keyBytes);
  const innerPad = new Uint8Array(blockSize);
  const outerPad = new Uint8Array(blockSize);
  for (let i = 0; i < blockSize; i++) {
    const byte = i < keyBytes.length ? keyBytes[i] : 0;
    innerPad[i] = byte ^ 0x36;
    outerPad[i] = byte ^ 0x5c;
  }
  const inner = hashBytes(algorithm, joined(innerPad, Uint8Array.from(message)));
  return hashBytes(algorithm, joined(outerPad, inner));
}

/** A MAC builtin: message operand first, key second, the MAC in lowercase hex. */
function macBuiltin(name, algorithm) {
  return (args) => {
    const message = operandOf(name, 1, args[0], 'string');
    const key = operandOf(name, 2, args[1], 'string');
    return hexOf(hmac(algorithm, utf8Bytes(key), utf8Bytes(message)));
  };
}

/** fmt's %#U of a byte, for Go's hex error: `U+0067 'g'`, no quoted form when the byte is not printable. */
function quoteByte(byte) {
  const head = `U+${byte.toString(16).toUpperCase().padStart(4, '0')}`;
  const short = { 7: 'a', 8: 'b', 9: 't', 10: 'n', 11: 'v', 12: 'f', 13: 'r' }[byte];
  if (short !== undefined) return `${head} '\\${short}'`;
  if (byte === 0x27 || byte === 0x5c) return `${head} '\\${String.fromCodePoint(byte)}'`;
  const printable = (byte >= 0x20 && byte <= 0x7e) || (byte >= 0xa1 && byte !== 0xad);
  return printable ? `${head} '${String.fromCodePoint(byte)}'` : head;
}

/** The value of a hex digit byte, or -1 when the byte is no hex digit. */
const hexValue = (byte) => '0123456789abcdef'.indexOf(String.fromCodePoint(byte).toLowerCase());

/** Go's hex.DecodeString of `text`'s UTF-8 bytes, or its error in OPA's words under `name`. */
function decodeHex(name, text) {
  const bytes = utf8Bytes(text);
  const out = [];
  for (let i = 0; i < bytes.length; i += 2) {
    if (i + 1 === bytes.length) throw builtinError(name, 'encoding/hex: odd length hex string');
    const hi = hexValue(bytes[i]);
    if (hi < 0) throw builtinError(name, `encoding/hex: invalid byte: ${quoteByte(bytes[i])}`);
    const lo = hexValue(bytes[i + 1]);
    if (lo < 0) throw builtinError(name, `encoding/hex: invalid byte: ${quoteByte(bytes[i + 1])}`);
    out.push((hi << 4) | lo);
  }
  return out;
}

function hmacEqual(args) {
  const name = 'crypto.hmac.equal';
  const text1 = operandOf(name, 1, args[0], 'string');
  const text2 = operandOf(name, 2, args[1], 'string');
  const mac1 = decodeHex(name, text1);
  const mac2 = decodeHex(name, text2);
  if (mac1.length !== mac2.length) return false;
  let difference = 0;
  for (let i = 0; i < mac1.length; i++) difference |= mac1[i] ^ mac2[i];
  return difference === 0;
}

defineBuiltin('crypto.hmac.md5', { fn: macBuiltin('crypto.hmac.md5', 'md5') });
defineBuiltin('crypto.hmac.sha1', { fn: macBuiltin('crypto.hmac.sha1', 'sha1') });
defineBuiltin('crypto.hmac.sha256', { fn: macBuiltin('crypto.hmac.sha256', 'sha256') });
defineBuiltin('crypto.hmac.sha512', { fn: macBuiltin('crypto.hmac.sha512', 'sha512') });
defineBuiltin('crypto.hmac.equal', { fn: hmacEqual });
