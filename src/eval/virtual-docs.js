// L019-virtual-docs: Virtual documents: a ref that stops above rules (a package as an object), variables in refs
// over the rule tree, dynamic dispatch. Its row is in DESIGN.md "Leaves".
//
// The extent of a rule-tree node is the object of its children's documents: a child rule set contributes its
// value (a function and an undefined rule contribute nothing), a child package its own extent, recursively.
// The evaluation core already walks ground refs and a variable over a flat package; what it leaves reduced is a
// variable segment over a node whose children are themselves packages (data.a[x] over package a.b, data[x] over
// the root), where it answers nothing. This leaf registers the extent hook and stands in front of Ref evaluation
// for exactly that case: the document at the ground prefix is materialised once, then the rest of the ref walks
// it as an ordinary value, binding the variable to each key in OPA's order.

import { writtenKey } from '../compiler/modules.js';
import { Env } from '../core/env.js';
import { evaluate, intercept } from '../core/eval.js';
import { defineHook } from '../core/registry.js';
import { objectOf } from '../core/value.js';
import { baseStep, dataAtGround, valueStep, walkWithStep } from './eval/lookup.js';

/** The extent of `node`: an object of every child's document, undefined children omitted. */
export function extent(node, ctx) {
  const pairs = [];
  for (const child of node.children.values()) {
    const value = dataAtGround(child.path, Env.of(ctx));
    if (value !== undefined) pairs.push([child.key, value]);
  }
  return objectOf(pairs);
}

defineHook('extent', extent);

function nodeAtKeys(tree, keys) {
  let node = tree;
  for (const key of keys) {
    if (node === undefined || node.rules !== null) return undefined;
    node = node.children.get(writtenKey(key));
  }
  return node;
}

function baseAtKeys(data, keys) {
  let base = data;
  for (const key of keys) {
    if (base === undefined) return undefined;
    base = baseStep(base, key);
  }
  return base;
}

// Whether the core's reduced walk answers nothing for an unbound variable at this node: the node holds no
// rules and either a child is itself a package, or base data sits under the same path.
function reduced(node, base) {
  if (node === undefined || node.rules !== null) return false;
  const nested = [...node.children.values()].some((child) => child.rules === null && child.children.size > 0);
  return nested || base !== undefined;
}

function* prefixKeys(path, index, env, acc) {
  if (index === 0) {
    yield [acc, env];
    return;
  }
  for (const [key, e] of evaluate(path[acc.length], env)) {
    yield* prefixKeys(path, index - 1, e, [...acc, key]);
  }
}

function* evalVirtualRef(ref, env, next) {
  const at = ref.path.findIndex((seg) => seg.kind === 'Var' && !env.isBound(seg.name));
  if (at === -1) {
    yield* next();
    return;
  }
  const prefixes = [...prefixKeys(ref.path, at, env, [])];
  const anyReduced = prefixes.some(([keys, e]) => reduced(
    nodeAtKeys(e.ctx.program.tree, keys), baseAtKeys(e.ctx.data, keys),
  ));
  if (!anyReduced) {
    yield* next();
    return;
  }
  for (const [keys, e] of prefixes) {
    const doc = dataAtGround(keys, e);
    if (doc !== undefined) yield* walkWithStep(doc, ref.path, at, e, valueStep);
  }
}

intercept('node', 'Ref', (ref, env, next) => {
  if (ref.head.kind !== 'Var' || ref.head.name !== 'data' || env.isBound('data')) return next();
  return evalVirtualRef(ref, env, next);
});
