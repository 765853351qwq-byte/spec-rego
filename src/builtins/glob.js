// L079-glob: glob.match with delimiters (gobwas/glob semantics), glob.quote_meta. Its row is in DESIGN.md
// "Leaves".
//
// OPA v1.23.0 passes the pattern and delimiters to gobwas/glob's Compile. Delimiters null means none, an
// empty array means the default ['.'], and otherwise each element must be one rune (else OPA's "array of
// runes" operand error). In a pattern `*` matches any run of non-delimiter characters, `**` any run at all
// (it is not a globstar: the literals around it still stand), `?` one non-delimiter character, `[...]` one
// character from a list or a single lo-hi range (`!` first negates; `^` is an ordinary list character, and
// neither list nor range is stopped by delimiters), `{a,b}` one of the alternatives (which may be empty or
// nested), and `\c` the literal c. Other characters, `]` `}` `,` included outside their constructs, are
// literal. gobwas's lexer quirks stand: a class is a list or one range, never both (`[a-cx]` fails, while
// `[ab-c]` is the list a, b, -, c); an unclosed `{` is accepted at the end of the pattern; a trailing `\`
// is dropped; and a NUL ends the text run it sits in (or the whole pattern, at a term boundary).
// A malformed pattern is a builtin error in gobwas's words. glob.quote_meta backslash-escapes the meta
// characters `* ? [ ] { } \`.

import { builtinError, operandElementError, operandOf } from '../core/operands.js';
import { defineBuiltin } from '../core/registry.js';
import { isString } from '../core/value.js';

const META = new Set(['*', '?', '[', ']', '{', '}', '\\']);

class SyntaxProblem extends Error {}

function fail(message) {
  throw new SyntaxProblem(message);
}

const atEnd = (p) => p.pos >= p.chars.length;
const peek = (p) => p.chars[p.pos];

/** A literal run until a breaker character, `\c` standing for c (a trailing `\` or NUL ends the run). */
function scanRun(p, breakers) {
  const text = [];
  while (!atEnd(p)) {
    const c = peek(p);
    if (c === '\0') {
      p.pos += 1;
      break;
    }
    if (c === '\\') {
      const next = p.chars[p.pos + 1];
      if (next === undefined) {
        p.pos += 1;
        break;
      }
      p.pos += 2;
      if (next === '\0') break;
      text.push(next);
      continue;
    }
    if (breakers.includes(c)) break;
    text.push(c);
    p.pos += 1;
  }
  return text;
}

function parseText(p, inTerms) {
  const text = scanRun(p, inTerms ? '?*[{,}' : '?*[{');
  return text.length === 0 ? null : { kind: 'text', text };
}

/** The `]` closing a class: gobwas's wantClose, after a range or a list. */
function closeClass(p) {
  if (atEnd(p) || peek(p) === '\0') fail('unexpected end of input');
  if (peek(p) !== ']') fail('expected close range character');
  p.pos += 1;
}

/** A `[...]` class: `[!]` then one lo-hi range (when the second character is `-`) or a list of characters. */
function parseClass(p) {
  p.pos += 1; // [
  let not = false;
  if (peek(p) === '!') {
    not = true;
    p.pos += 1;
  }
  if (atEnd(p) || peek(p) === '\0') fail('unexpected end of input');
  if (p.chars[p.pos + 1] === '-') {
    const lo = peek(p);
    const hi = p.chars[p.pos + 2];
    if (hi === undefined || hi === '\0') fail('unexpected end of input');
    p.pos += 3;
    closeClass(p);
    if (hi.codePointAt(0) < lo.codePointAt(0)) {
      fail(`hi character '${hi}' should be greater than lo '${lo}'`);
    }
    return { kind: 'range', lo: lo.codePointAt(0), hi: hi.codePointAt(0), not };
  }
  const chars = scanRun(p, ']');
  closeClass(p);
  if (chars.length === 0) fail('could not parse range');
  return { kind: 'list', chars: new Set(chars), not };
}

/** A sequence of terms, stopping at the end or, inside alternatives, at a `,` or `}` left unconsumed. */
function parseSeq(p, inTerms) {
  const items = [];
  while (!atEnd(p)) {
    const c = peek(p);
    if (inTerms && (c === ',' || c === '}')) break;
    if (c === '\0') {
      p.pos = p.chars.length;
      break;
    }
    if (c === '*') {
      const sup = p.chars[p.pos + 1] === '*';
      p.pos += sup ? 2 : 1;
      items.push({ kind: sup ? 'super' : 'any' });
    } else if (c === '?') {
      p.pos += 1;
      items.push({ kind: 'single' });
    } else if (c === '[') {
      items.push(parseClass(p));
    } else if (c === '{') {
      items.push(parseAlternatives(p));
    } else {
      const text = parseText(p, inTerms);
      if (text !== null) items.push(text);
    }
  }
  return { kind: 'seq', items };
}

/** `{a,b,...}`: alternatives may be empty, and the closing `}` may be missing at the end of the pattern. */
function parseAlternatives(p) {
  p.pos += 1; // {
  const alts = [];
  for (;;) {
    alts.push(parseSeq(p, true));
    if (atEnd(p)) break;
    if (peek(p) === '}') {
      p.pos += 1;
      break;
    }
    p.pos += 1; // ,
  }
  return { kind: 'alt', alts };
}

function parsePattern(pattern) {
  const p = { chars: [...pattern], pos: 0 };
  return parseSeq(p, false);
}

// The pattern as an epsilon NFA over code points, simulated with state sets, so wildcards and alternatives
// cost states x input rather than backtracking. A fragment is its start and end state indices; the end of
// one fragment epsilon-links to the start of the next.
function newState(states) {
  states.push({ eps: [], trans: [] });
  return states.length - 1;
}

function charFragment(states, pred) {
  const start = newState(states);
  const end = newState(states);
  states[start].trans.push({ pred, to: end });
  return { start, end };
}

function buildSeq(states, items) {
  const start = newState(states);
  let end = start;
  for (const item of items) {
    const frag = build(states, item);
    states[end].eps.push(frag.start);
    end = frag.end;
  }
  if (items.length === 0) {
    end = newState(states);
    states[start].eps.push(end);
  }
  return { start, end };
}

function buildAlt(states, alts) {
  const start = newState(states);
  const end = newState(states);
  for (const alt of alts) {
    const frag = build(states, alt);
    states[start].eps.push(frag.start);
    states[frag.end].eps.push(end);
  }
  return { start, end };
}

function build(states, node) {
  if (node.kind === 'seq') return buildSeq(states, node.items);
  if (node.kind === 'alt') return buildAlt(states, node.alts);
  if (node.kind === 'text') {
    return buildSeq(states, node.text.map((c) => ({ kind: 'lit', c })));
  }
  if (node.kind === 'any' || node.kind === 'super') {
    const start = newState(states);
    const end = newState(states);
    states[start].eps.push(end);
    states[start].trans.push({ pred: node, to: start });
    return { start, end };
  }
  return charFragment(states, node);
}

function predMatches(pred, c, delimiters) {
  switch (pred.kind) {
    case 'lit': return c === pred.c;
    case 'single': return !delimiters.has(c);
    case 'any': return !delimiters.has(c);
    case 'super': return true;
    case 'list': return pred.chars.has(c) !== pred.not;
    default: {
      const cp = c.codePointAt(0);
      return (cp >= pred.lo && cp <= pred.hi) !== pred.not;
    }
  }
}

function closure(states, seeds) {
  const seen = new Set(seeds);
  const stack = [...seeds];
  while (stack.length > 0) {
    const state = stack.pop();
    for (const next of states[state].eps) {
      if (!seen.has(next)) {
        seen.add(next);
        stack.push(next);
      }
    }
  }
  return seen;
}

function matches(node, delimiters, text) {
  const states = [];
  const frag = build(states, node);
  let current = closure(states, [frag.start]);
  for (const c of text) {
    const next = [];
    for (const state of current) {
      for (const trans of states[state].trans) {
        if (predMatches(trans.pred, c, delimiters)) next.push(trans.to);
      }
    }
    if (next.length === 0) return false;
    current = closure(states, next);
  }
  return current.has(frag.end);
}

/** The delimiter set: null none, [] the default '.', else each element one rune. */
function delimitersOf(name, value) {
  if (value === null) return new Set();
  const array = operandOf(name, 2, value, 'null', 'array');
  if (array.length === 0) return new Set(['.']);
  const delimiters = new Set();
  for (const item of array) {
    if (!isString(item) || [...item].length !== 1) {
      throw operandElementError(name, 2, array, item, 'rune');
    }
    delimiters.add(item);
  }
  return delimiters;
}

function globMatch(args) {
  const name = 'glob.match';
  const pattern = operandOf(name, 1, args[0], 'string');
  const delimiters = delimitersOf(name, args[1]);
  const text = operandOf(name, 3, args[2], 'string');
  let node;
  try {
    node = parsePattern(pattern);
  } catch (err) {
    if (err instanceof SyntaxProblem) throw builtinError(name, err.message);
    throw err;
  }
  return matches(node, delimiters, text);
}

function globQuoteMeta(args) {
  const pattern = operandOf('glob.quote_meta', 1, args[0], 'string');
  let out = '';
  for (const c of pattern) out += META.has(c) ? `\\${c}` : c;
  return out;
}

defineBuiltin('glob.match', { fn: globMatch });
defineBuiltin('glob.quote_meta', { fn: globQuoteMeta });
