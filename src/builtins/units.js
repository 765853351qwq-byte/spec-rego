// L080-units: units.parse, units.parse_bytes. Its row is in DESIGN.md "Leaves".
//
// A signed decimal amount (integer, fraction, or scientific notation) with an optional unit suffix.
// Decimal suffixes scale by powers of 1000 (k/K, M, G, T, P, E; units.parse also takes m for milli,
// n and u), binary suffixes by powers of 1024 (Ki, Mi, Gi, Ti, Pi, Ei, any case). units.parse_bytes
// lowercases first, allows a trailing b, reads m as mega, and truncates to whole bytes; units.parse
// keeps the exact value (1.1Ki is 1126.4, 500m is 0.5). Quotes around the string are removed.
// Arithmetic is exact decimal (BigInt digits and a decimal exponent), so 0.0005K is exactly 0.5 and
// 1e30000 stays a number; an expanded form past 40000 digits is "exponent too large".

import { num } from '../core/number.js';
import { builtinError, operandOf } from '../core/operands.js';
import { defineBuiltin } from '../core/registry.js';

const LIMIT = 40000n;

// Suffix -> [multiplier digits as BigInt, decimal exponent shift]. Binary multipliers are exact
// integers; decimal ones are powers of ten; milli/nano/micro are negative shifts.
function suffixes(bytes) {
  const map = new Map();
  const dec = [['k', 3n], ['M', 6n], ['G', 9n], ['T', 12n], ['P', 15n], ['E', 18n]];
  const bin = [['ki', 1n], ['mi', 2n], ['gi', 3n], ['ti', 4n], ['pi', 5n], ['ei', 6n]];
  for (const [name, exp] of dec) map.set(bytes ? name.toLowerCase() : name, [1n, exp]);
  if (!bytes) {
    map.set('K', [1n, 3n]);
    map.set('e', [1n, 18n]); // exa, as in "10e"; scientific notation has digits after the e
    for (const [name, exp] of dec) if (name !== 'M') map.set(name.toLowerCase(), [1n, exp]);
    map.set('m', [1n, -3n]); // milli; mega is M
    map.set('n', [1n, -9n]);
    map.set('u', [1n, -6n]);
    map.set('µ', [1n, -6n]);
    for (const [name] of bin) {
      map.set(name, null);
      map.set(name[0].toUpperCase() + 'i', null);
      map.set(name.toUpperCase(), null);
    }
  }
  for (const [name, pow] of bin) {
    const mult = 1024n ** pow;
    for (const key of [...map.keys()]) if (key.toLowerCase() === name) map.set(key, [mult, 0n]);
    map.set(name, [mult, 0n]);
  }
  map.set('', [1n, 0n]);
  return map;
}

function parse(name, raw, bytes) {
  const label = bytes ? 'byte amount' : 'amount';
  let text = raw.replaceAll('"', '');
  if (bytes) text = text.toLowerCase();
  if (text.includes(' ')) throw builtinError(name, 'spaces not allowed in resource strings');
  const map = suffixes(bytes);
  // Longest suffix first so KiB/Ki/eib win over k/e; a trailing b is bytes-only decoration.
  const keys = [...map.keys()].filter((k) => k !== '').sort((a, b) => b.length - a.length);
  let suffix = '';
  let amount = text;
  for (const key of keys) {
    for (const cand of bytes ? [key + 'b', key] : [key]) {
      if (text.length > cand.length && text.endsWith(cand)) {
        suffix = key;
        amount = text.slice(0, -cand.length);
        break;
      }
    }
    if (suffix !== '') break;
  }
  // "10e" is exa, not scientific notation: the e/E suffix was taken above only when what precedes
  // it is a plain amount; "1e3" keeps its exponent because no suffix follows the digits.
  const m = /^([+-]?)([0-9]*)(?:\.([0-9]*))?(?:[eE]([+-]?[0-9]+))?$/.exec(amount);
  if (m === null || (m[2] === '' && (m[3] === undefined || m[3] === ''))) {
    const hasDigit = /[0-9]/.test(text);
    throw builtinError(name, hasDigit ? `could not parse ${label} to a number` : `no ${label} provided`);
  }
  const frac = m[3] ?? '';
  const digitsText = (m[2] + frac).replace(/^0+/, '');
  let exp = BigInt(m[4] ?? '0') - BigInt(frac.length);
  if (digitsText === '') return num(0n);
  let digits = BigInt(digitsText);
  const [mult, shift] = map.get(suffix);
  digits *= mult;
  exp += shift;
  // Trailing zeros fold into the exponent before the size check, so 1.000...0 stays small.
  const digitsStr = digits.toString();
  const trimmed = digitsStr.replace(/0+$/, '');
  exp += BigInt(digitsStr.length - trimmed.length);
  digits = BigInt(trimmed);
  const expanded = exp >= 0n ? BigInt(trimmed.length) + exp : -exp;
  if (expanded > LIMIT) throw builtinError(name, 'exponent too large');
  const sign = m[1] === '-' ? '-' : '';
  if (bytes) {
    // Whole bytes, truncated toward zero.
    let whole;
    if (exp >= 0n) whole = digits * 10n ** exp;
    else whole = digits / 10n ** (-exp);
    return num(sign === '-' ? -whole : whole);
  }
  return num(decimalText(sign, trimmed, exp));
}

// Exact decimal text for sign * digits * 10^exp, plain when short, scientific when long.
function decimalText(sign, digits, exp) {
  const point = BigInt(digits.length) + exp; // digits before the decimal point
  if (exp >= 0n && point <= 30n) return sign + digits + '0'.repeat(Number(exp));
  if (exp < 0n && point > -10n) {
    if (point > 0n) return `${sign}${digits.slice(0, Number(point))}.${digits.slice(Number(point))}`;
    return `${sign}0.${'0'.repeat(Number(-point))}${digits}`;
  }
  const mantissa = digits.length === 1 ? digits : `${digits[0]}.${digits.slice(1)}`;
  return `${sign}${mantissa}e${point - 1n}`;
}

function unitsParse(args) {
  return parse('units.parse', operandOf('units.parse', 1, args[0], 'string'), false);
}

function unitsParseBytes(args) {
  return parse('units.parse_bytes', operandOf('units.parse_bytes', 1, args[0], 'string'), true);
}

defineBuiltin('units.parse', { fn: unitsParse });
defineBuiltin('units.parse_bytes', { fn: unitsParseBytes });
