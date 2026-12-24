// L033-recursion: rules and functions that depend on themselves (DESIGN.md "Compile stages").
// Builds the rule dependency graph: an edge from a rule set to every rule set a data ref in
// its rules may read (at, under, or extending past the ref's path; a non-ground segment makes
// a may-be edge). Any cycle is OPA's rego_recursion_error, reported from the first rule set
// (module file-name order, then source order) that reaches itself.

import { walk } from '../core/ast-walk.js';
import { CODES, regoError } from '../core/errors.js';
import { defineStage } from '../core/registry.js';
import { refPathText } from '../core/text.js';
import { isNumber } from '../core/value.js';
import { treeNodeAt } from './modules.js';

function orderedModules(modules) {
  return [...modules].sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
}

function groundPrefix(ref) {
  const out = [];
  for (const seg of ref.path) {
    if (seg.kind !== 'Scalar') break;
    out.push(seg.value);
  }
  return out;
}

function segEqual(a, b) {
  return isNumber(a) && isNumber(b) ? a.text === b.text : a === b;
}

function segText(v) {
  return isNumber(v) ? v.text : JSON.stringify(v);
}

// Edges from one data ref to the rule sets it may read.
function refEdges(ref, sets, out) {
  for (const s of sets) {
    const n = Math.min(ref.path.length, s.path.length);
    let may = false;
    const binds = [];
    let matches = true;
    for (let i = 0; i < n; i += 1) {
      const seg = ref.path[i];
      if (seg.kind === 'Scalar') {
        if (!segEqual(seg.value, s.path[i])) { matches = false; break; }
      } else {
        may = true;
        if (seg.kind === 'Var') binds.push(`${seg.name} is ${segText(s.path[i])}`);
      }
    }
    if (!matches) continue;
    const explain = may && binds.length > 0
      ? ` (${ref.text} refers to ${refPathText(s.path)} if ${binds.join(' and ')})`
      : '';
    const prev = out.find((e) => e.to === s.node);
    if (prev === undefined) out.push({ to: s.node, may, explain });
    else if (prev.may && !may) { prev.may = false; prev.explain = ''; }
  }
}

function findCycle(start, byNode) {
  const path = [start];
  const via = [];
  const onPath = new Set([start]);
  const done = new Set();
  const frames = [{ node: start, idx: 0 }];
  while (frames.length > 0) {
    const frame = frames[frames.length - 1];
    const edges = byNode.get(frame.node)?.edges ?? [];
    if (frame.idx >= edges.length) {
      frames.pop();
      done.add(frame.node);
      if (frame.node !== start) { path.pop(); via.pop(); onPath.delete(frame.node); }
      continue;
    }
    const edge = edges[frame.idx];
    frame.idx += 1;
    if (edge.to === start) return { cycle: [...path, start], edges: [...via, edge] };
    if (onPath.has(edge.to) || done.has(edge.to)) continue;
    path.push(edge.to);
    via.push(edge);
    onPath.add(edge.to);
    frames.push({ node: edge.to, idx: 0 });
  }
  return null;
}

/** The `recursion` stage: every cycle of the rule graph reported. */
export function checkRecursion(program) {
  const tree = program.tree;
  if (tree === null || tree === undefined) return;
  const ordered = orderedModules(program.modules);
  const sets = [];
  const byNode = new Map();
  const entryOf = (mod, rule) => {
    const pkg = mod.package.path.map((s) => s.value);
    const node = treeNodeAt(tree, [...pkg, rule.ref.head.name, ...groundPrefix(rule.ref)]);
    if (!node?.rules) return undefined;
    if (!byNode.has(node)) {
      const entry = { node, path: node.path, edges: [] };
      byNode.set(node, entry);
      sets.push(entry);
    }
    return byNode.get(node);
  };
  for (const mod of ordered) for (const rule of mod.rules) entryOf(mod, rule);
  for (const mod of ordered) {
    for (const rule of mod.rules) {
      const entry = entryOf(mod, rule);
      if (!entry) continue;
      walk([rule], (node) => {
        if (node.kind === 'Ref' && node.head.kind === 'Var' && node.head.name === 'data') {
          refEdges(node, sets, entry.edges);
        }
      });
    }
  }
  for (const start of sets) {
    const found = findCycle(start.node, byNode);
    if (found === null) continue;
    const mayEdge = found.edges.find((e) => e.may);
    const kind = mayEdge !== undefined ? 'may be recursive' : 'is recursive';
    const chain = found.cycle.map((n) => refPathText(byNode.get(n).path)).join(' -> ');
    throw regoError(
      CODES.recursion,
      `rule ${refPathText(start.path)} ${kind}: ${chain}${mayEdge?.explain ?? ''}`,
    );
  }
}

defineStage('recursion', checkRecursion);
