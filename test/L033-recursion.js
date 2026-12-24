import assert from 'node:assert/strict';
import { test } from 'node:test';
import { rego } from '../src/index.js';

function expectRecursion(modules, message) {
  assert.throws(
    () => rego({ modules, query: 'data' }),
    (err) => err.code === 'rego_recursion_error' && err.message === message,
  );
}

test('self, mutual and long cycles are recursion errors', () => {
  expectRecursion(['package t\np := p'], 'rule data.t.p is recursive: data.t.p -> data.t.p');
  expectRecursion(
    ['package t\np := q\nq := p'],
    'rule data.t.p is recursive: data.t.p -> data.t.q -> data.t.p',
  );
  expectRecursion(
    ['package t\na := b\nb := c\nc := d\nd := a'],
    'rule data.t.a is recursive: data.t.a -> data.t.b -> data.t.c -> data.t.d -> data.t.a',
  );
  expectRecursion(
    ['package t\nf(x) := f(x)'],
    'rule data.t.f is recursive: data.t.f -> data.t.f',
  );
});

test('acyclic dependencies compile', () => {
  const rows = JSON.parse(rego({
    modules: ['package t\na := b + 1\nb := c + 1\nc := 1'],
    query: 'data.t.a',
  }));
  assert.equal(rows[0].expressions[0].value, 3);
});
