// L081-semver: semver.is_valid, semver.compare. Its row is in DESIGN.md "Leaves".
//
// Strict SemVer 2.0.0: MAJOR.MINOR.PATCH with no leading zeros, an optional hyphenated pre-release
// of dot-separated identifiers (numeric ones without leading zeros), and optional build metadata
// (leading zeros allowed, ignored in precedence). semver.is_valid answers false for a non-string;
// semver.compare answers -1, 0 or 1 and fails on an invalid operand in OPA's words. Core numbers
// compare as BigInt, so versions past double precision still order exactly.

import { num } from '../core/number.js';
import { builtinError, operandOf } from '../core/operands.js';
import { defineBuiltin } from '../core/registry.js';

const CORE = '(?:0|[1-9][0-9]*)';
const IDENT = '(?:0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*)';
const SEMVER = new RegExp(
  `^(${CORE})\\.(${CORE})\\.(${CORE})(?:-(${IDENT}(?:\\.${IDENT})*))?(?:\\+[0-9A-Za-z-]+(?:\\.[0-9A-Za-z-]+)*)?$`,
);

function parseSemver(text) {
  if (typeof text !== 'string') return null;
  const m = SEMVER.exec(text);
  if (m === null) return null;
  return {
    core: [BigInt(m[1]), BigInt(m[2]), BigInt(m[3])],
    pre: m[4] === undefined ? null : m[4].split('.'),
  };
}

function comparePre(a, b) {
  if (a === null && b === null) return 0;
  if (a === null) return 1; // a release outranks its pre-releases
  if (b === null) return -1;
  const len = Math.max(a.length, b.length);
  for (let i = 0; i < len; i++) {
    if (i >= a.length) return -1; // fewer identifiers, when all preceding are equal, is lower
    if (i >= b.length) return 1;
    const x = a[i];
    const y = b[i];
    if (x === y) continue;
    const xNum = /^[0-9]+$/.test(x);
    const yNum = /^[0-9]+$/.test(y);
    if (xNum && yNum) return BigInt(x) < BigInt(y) ? -1 : 1;
    if (xNum) return -1; // numeric identifiers rank below alphanumeric ones
    if (yNum) return 1;
    return x < y ? -1 : 1; // ASCII sort order
  }
  return 0;
}

function isValid(args) {
  return parseSemver(args[0]) !== null;
}

function compare(args) {
  const name = 'semver.compare';
  const texts = [operandOf(name, 1, args[0], 'string'), operandOf(name, 2, args[1], 'string')];
  const parsed = texts.map((text, i) => {
    const version = parseSemver(text);
    if (version === null) {
      throw builtinError(name, `operand ${i + 1}: string ${JSON.stringify(text)} is not a valid SemVer`);
    }
    return version;
  });
  for (let i = 0; i < 3; i++) {
    if (parsed[0].core[i] !== parsed[1].core[i]) return num(parsed[0].core[i] < parsed[1].core[i] ? -1 : 1);
  }
  return num(comparePre(parsed[0].pre, parsed[1].pre));
}

defineBuiltin('semver.is_valid', { fn: isValid });
defineBuiltin('semver.compare', { fn: compare });
