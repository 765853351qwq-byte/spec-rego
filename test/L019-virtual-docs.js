// L019-virtual-docs: a package as an object, variables in refs over the rule tree, dynamic dispatch.
// Expected outcomes are OPA v1.23.0's.

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { rego } from '../src/index.js';

const rows = (modules, query, options = {}) => JSON.parse(rego({ modules, query, ...options }))
  .map((row) => row.bindings);

test('a ref that stops above rules is the package object', () => {
  assert.deepEqual(rows(['package a.b\np := 1\nq := 2'], 'data.a = x'), [{ x: { b: { p: 1, q: 2 } } }]);
  assert.deepEqual(rows(['package a\np := 1 if false\nq := 2'], 'data.a = x'), [{ x: { q: 2 } }]);
  assert.deepEqual(rows(['package a\nf(v) := v\nq := 2'], 'data.a = x'), [{ x: { q: 2 } }]);
  assert.deepEqual(rows(['package a.b'], 'data.a = x'), [{ x: { b: {} } }]);
});

test('a variable over nested packages binds each child package', () => {
  assert.deepEqual(rows(['package a.b\np := 1\nq := 2'], 'data.a[x] = y'), [{ x: 'b', y: { p: 1, q: 2 } }]);
  assert.deepEqual(rows(['package a.b.c\np := 1'], 'data.a[x] = y'), [{ x: 'b', y: { c: { p: 1 } } }]);
  assert.deepEqual(
    rows(['package a.b\np := 1', 'package a.c\nq := 2'], 'data.a[x][y] = z'),
    [{ x: 'b', y: 'p', z: 1 }, { x: 'c', y: 'q', z: 2 }],
  );
});

test('a variable over the root binds each top-level package', () => {
  assert.deepEqual(
    rows(['package a\np := 1', 'package b\nq := 2'], 'data[x] = y'),
    [{ x: 'a', y: { p: 1 } }, { x: 'b', y: { q: 2 } }],
  );
});

test('dynamic dispatch through a bound key and a variable prefix', () => {
  assert.deepEqual(rows(['package a\np := 1'], 'k := "a"; data[k].p = x'), [{ k: 'a', x: 1 }]);
  assert.deepEqual(
    rows(['package a.b\np := 1', 'package c\nq := 2'], 'data[["a", "c"][_]][x] = y'),
    [{ x: 'b', y: { p: 1 } }, { x: 'q', y: 2 }],
  );
});

test('virtual documents inside rule bodies and comprehensions', () => {
  assert.deepEqual(
    rows(['package a.b\np := 1', 'package t\nq := data.a[x].p'], 'data.t.q = v'),
    [{ v: 1 }],
  );
  assert.deepEqual(rows(['package a.b\np := 1\nq := 2'], 'x := {k: v | v := data.a.b[k]}'), [{ x: { p: 1, q: 2 } }]);
});
