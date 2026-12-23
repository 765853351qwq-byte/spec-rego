// L071-urlquery: urlquery.encode, .decode, .encode_object, .decode_object (Go's net/url). Its row is in
// DESIGN.md "Leaves".
//
// encode is Go's url.QueryEscape over the string's UTF-8 bytes: [A-Za-z0-9-_.~] stand, space is '+', every
// other byte is %XX uppercase. decode is url.QueryUnescape ('+' is space); a bad escape fails in Go's words,
// `invalid URL escape "%xx"`, and decoded bytes become a string as Go reads them (each invalid UTF-8 byte
// one U+FFFD). encode_object is url.Values.Encode: keys sorted, a string value one pair, an array or set
// value one pair per element in order. decode_object is url.ParseQuery: pairs split on '&', a part without
// '=' has value '', a semicolon anywhere or a bad escape is an error, and each key maps to its values in
// order of appearance.

import { builtinError, operandElementError, operandOf } from '../core/operands.js';
import { defineBuiltin } from '../core/registry.js';
import { arrayOf, compareStrings, isArray, isSet, isString, objectOf } from '../core/value.js';

const HEX = '0123456789ABCDEF';

/** The UTF-8 bytes of the well-formed string `text`. */
function utf8Bytes(text) {
  const bytes = [];
  for (const point of text) {
    const cp = point.codePointAt(0);
    if (cp < 0x80) bytes.push(cp);
    else if (cp < 0x800) bytes.push(0xc0 | (cp >> 6), 0x80 | (cp & 0x3f));
    else if (cp < 0x10000) bytes.push(0xe0 | (cp >> 12), 0x80 | ((cp >> 6) & 0x3f), 0x80 | (cp & 0x3f));
    else bytes.push(0xf0 | (cp >> 18), 0x80 | ((cp >> 12) & 0x3f), 0x80 | ((cp >> 6) & 0x3f), 0x80 | (cp & 0x3f));
  }
  return bytes;
}

// Go's utf8 acceptance ranges: for a leading byte, the sequence length and the second byte's range.
function acceptRange(first) {
  if (first >= 0xc2 && first <= 0xdf) return [2, 0x80, 0xbf];
  if (first === 0xe0) return [3, 0xa0, 0xbf];
  if (first >= 0xe1 && first <= 0xec) return [3, 0x80, 0xbf];
  if (first === 0xed) return [3, 0x80, 0x9f];
  if (first >= 0xee && first <= 0xef) return [3, 0x80, 0xbf];
  if (first === 0xf0) return [4, 0x90, 0xbf];
  if (first >= 0xf1 && first <= 0xf3) return [4, 0x80, 0xbf];
  if (first === 0xf4) return [4, 0x80, 0x8f];
  return null;
}

/** The string Go reads from `bytes`: valid UTF-8 as itself, each invalid byte one U+FFFD. */
function stringOfBytes(bytes) {
  let text = '';
  for (let i = 0; i < bytes.length;) {
    const first = bytes[i];
    if (first < 0x80) {
      text += String.fromCodePoint(first);
      i += 1;
      continue;
    }
    const range = acceptRange(first);
    let cp = -1;
    if (range !== null && i + range[0] <= bytes.length) {
      const [size, lo, hi] = range;
      const second = bytes[i + 1];
      if (second >= lo && second <= hi) {
        cp = first & (0x7f >> size);
        cp = (cp << 6) | (second & 0x3f);
        for (let k = 2; k < size; k++) {
          const cont = bytes[i + k];
          if (cont < 0x80 || cont > 0xbf) {
            cp = -1;
            break;
          }
          cp = (cp << 6) | (cont & 0x3f);
        }
        if (cp >= 0) i += size;
      }
    }
    if (cp < 0) {
      text += '�';
      i += 1;
    } else text += String.fromCodePoint(cp);
  }
  return text;
}

function unreserved(byte) {
  return (byte >= 0x41 && byte <= 0x5a) || (byte >= 0x61 && byte <= 0x7a) || (byte >= 0x30 && byte <= 0x39)
    || byte === 0x2d || byte === 0x5f || byte === 0x2e || byte === 0x7e;
}

/** Go's url.QueryEscape. */
function queryEscape(text) {
  let out = '';
  for (const byte of utf8Bytes(text)) {
    if (unreserved(byte)) out += String.fromCodePoint(byte);
    else if (byte === 0x20) out += '+';
    else out += `%${HEX[byte >> 4]}${HEX[byte & 15]}`;
  }
  return out;
}

function hexValue(byte) {
  if (byte >= 0x30 && byte <= 0x39) return byte - 0x30;
  if (byte >= 0x61 && byte <= 0x66) return byte - 0x61 + 10;
  if (byte >= 0x41 && byte <= 0x46) return byte - 0x41 + 10;
  return -1;
}

/** Go's url.QueryUnescape: the decoded string, or the bad escape's text. */
function queryUnescape(text) {
  const bytes = utf8Bytes(text);
  const out = [];
  for (let i = 0; i < bytes.length; i++) {
    const byte = bytes[i];
    if (byte === 0x2b) {
      out.push(0x20);
    } else if (byte === 0x25) {
      const hi = i + 1 < bytes.length ? hexValue(bytes[i + 1]) : -1;
      const lo = i + 2 < bytes.length ? hexValue(bytes[i + 2]) : -1;
      if (hi < 0 || lo < 0) return { error: stringOfBytes(bytes.slice(i, i + 3)) };
      out.push((hi << 4) | lo);
      i += 2;
    } else out.push(byte);
  }
  return { value: stringOfBytes(out) };
}

function unescapeOrThrow(name, text) {
  const result = queryUnescape(text);
  if (result.error !== undefined) throw builtinError(name, `invalid URL escape "${result.error}"`);
  return result.value;
}

function encodeObject(args) {
  const name = 'urlquery.encode_object';
  const object = operandOf(name, 1, args[0], 'object');
  const pairs = [];
  const entries = [...object.entries()].sort((a, b) => {
    if (!isString(a[0])) throw operandElementError(name, 1, object, a[0], 'string');
    if (!isString(b[0])) throw operandElementError(name, 1, object, b[0], 'string');
    return compareStrings(a[0], b[0]);
  });
  for (const [key, value] of entries) {
    if (!isString(key)) throw operandElementError(name, 1, object, key, 'string');
    const values = isString(value) ? [value] : isArray(value) ? value : isSet(value) ? value.values() : null;
    if (values === null) throw operandElementError(name, 1, object, value, 'string', 'array', 'set');
    for (const item of values) {
      if (!isString(item)) throw operandElementError(name, 1, object, item, 'string');
      pairs.push(`${queryEscape(key)}=${queryEscape(item)}`);
    }
  }
  return pairs.join('&');
}

function decodeObject(args) {
  const name = 'urlquery.decode_object';
  const text = operandOf(name, 1, args[0], 'string');
  const values = new Map();
  for (const part of text.split('&')) {
    if (part === '') continue;
    if (part.includes(';')) throw builtinError(name, 'invalid semicolon separator in query');
    const eq = part.indexOf('=');
    const key = unescapeOrThrow(name, eq < 0 ? part : part.slice(0, eq));
    const value = unescapeOrThrow(name, eq < 0 ? '' : part.slice(eq + 1));
    if (!values.has(key)) values.set(key, []);
    values.get(key).push(value);
  }
  return objectOf([...values.entries()].map(([key, list]) => [key, arrayOf(list)]));
}

defineBuiltin('urlquery.encode', {
  fn: (args) => queryEscape(operandOf('urlquery.encode', 1, args[0], 'string')),
});
defineBuiltin('urlquery.decode', {
  fn: (args) => unescapeOrThrow('urlquery.decode', operandOf('urlquery.decode', 1, args[0], 'string')),
});
defineBuiltin('urlquery.encode_object', { fn: encodeObject });
defineBuiltin('urlquery.decode_object', { fn: decodeObject });
