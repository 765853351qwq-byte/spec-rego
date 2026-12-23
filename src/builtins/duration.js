// L094-duration: time.parse_duration_ns (Go's time.ParseDuration, as OPA extends it). Its row is in
// DESIGN.md "Leaves".
//
// A signed sequence of decimal numbers (integer, fraction, or both) each with a unit: ns, us, µs (U+00B5),
// μs (U+03BC), ms, s, m, h, and OPA's d (24h), w (7d) and y (365d). The bare "0" (signed or not) is zero;
// any other number without a unit, an unknown unit, an empty string or a total outside int64 nanoseconds
// fails in Go's words, `time: invalid duration "<text>"` (overflow: `time: invalid duration "<text>"` too,
// as Go reports it). Fractions truncate toward zero at nanosecond precision. Arithmetic is exact (BigInt),
// so the int64 bounds are honoured to the nanosecond.

import { num } from '../core/number.js';
import { builtinError, operandOf } from '../core/operands.js';
import { defineBuiltin } from '../core/registry.js';

const NAME = 'time.parse_duration_ns';
const MAX = 9223372036854775807n;
const UNITS = new Map([
  ['ns', 1n],
  ['us', 1000n],
  ['µs', 1000n],
  ['μs', 1000n],
  ['ms', 1000000n],
  ['s', 1000000000n],
  ['m', 60000000000n],
  ['h', 3600000000000n],
  ['d', 86400000000000n],
  ['w', 604800000000000n],
  ['y', 31536000000000000n],
]);

function invalid(text) {
  return builtinError(NAME, `time: invalid duration "${text}"`);
}

function parseDuration(args) {
  const text = operandOf(NAME, 1, args[0], 'string');
  let rest = text;
  let sign = 1n;
  if (rest.startsWith('-') || rest.startsWith('+')) {
    sign = rest[0] === '-' ? -1n : 1n;
    rest = rest.slice(1);
  }
  if (rest === '' ) throw invalid(text);
  if (rest === '0') return num(0n);
  let total = 0n;
  while (rest !== '') {
    const match = /^([0-9]*)(?:\.([0-9]*))?/.exec(rest);
    const [, intPart, fracPart] = match;
    if (intPart === '' && (fracPart === undefined || fracPart === '')) throw invalid(text);
    rest = rest.slice(match[0].length);
    let unit = null;
    for (const name of UNITS.keys()) {
      if (rest.startsWith(name)) {
        unit = name;
        break;
      }
    }
    if (unit === null) throw invalid(text);
    rest = rest.slice(unit.length);
    const scale = UNITS.get(unit);
    let value = BigInt(intPart === '' ? '0' : intPart) * scale;
    if (fracPart) value += (BigInt(fracPart) * scale) / 10n ** BigInt(fracPart.length);
    total += value;
    if (total > MAX + (sign < 0n ? 1n : 0n)) throw invalid(text);
  }
  return num(sign * total);
}

defineBuiltin(NAME, { fn: parseDuration });
