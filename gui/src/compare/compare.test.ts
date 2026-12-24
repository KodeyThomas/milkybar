import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import { parse, type Trace } from '../trace/format.ts';
import { nameOf, playOf, sourceOf } from '../state/model.ts';
import { differences, stepAt, windowOf } from './compare.ts';

const schnorr = parse(readFileSync('fixtures/schnorr.json', 'utf8'));
const both = (t: Trace, ...moves: string[]) => {
  const c = t.cases.find(c => c.moves?.map(m => `${m.move} ${m.name}`).join() === moves.join())!;
  return [playOf(t, c.run, 0), playOf(t, c.honest, 0)] as const;
};
const said = (t: Trace, ...moves: string[]) => differences(t, ...both(t, ...moves)).map(s => [s.at, ...s.lines.map(l => l.kind === 'value' ? `${t.roles[t.bindings[l.binding]!.role]} ${nameOf(t, l.binding)}${l.here ? '' : ' never'}` : l.kind === 'check' ? `check ${l.here}` : `part ${sourceOf(t, l.span)}`)]);

test('the honest run does not differ from itself', () => assert.deepEqual(said(schnorr), []));

test('a change shows where it arrives, and in everything that follows from it', () => {
  assert.deepEqual(said(schnorr, 'alter c'), [[3, 'Prover c'], [4, 'Prover s', 'Verifier s'], [5, 'check false']]);
});

test('what only the honest run reached is told once, after the message that got lost', () => {
  const all = said(schnorr, 'drop c');
  assert.deepEqual(all[0], [3, 'Prover c never']);
  assert.deepEqual(all.slice(1), [[null, 'Prover s never', 'Verifier s never'], [null, 'check null']]);
});

test('a value that the file leaves out is neither the same nor different', () => {
  const t = structuredClone(schnorr), [play, honest] = both(t, 'alter R');
  for (const held of play.held.values()) held.value = { left_out: 'other_run' };
  assert.equal(stepAt(t, play, honest, 2).lines.every(l => l.same === null), true);
  assert.deepEqual(differences(t, play, honest).flatMap(s => s.lines).filter(l => l.kind === 'value'), []);
});

test('a long value starts near its first difference', () => {
  const a = 'a'.repeat(128);
  assert.deepEqual([windowOf(a, a), windowOf(a, `${'a'.repeat(100)}b${'a'.repeat(27)}`), windowOf(a, `b${a.slice(1)}`)], [0, 64, 0]);
});

test('the expressions of an assertion stand between its values and its answer', () => {
  const t = structuredClone(schnorr), c = t.cases.find(c => c.moves?.length === 1 && c.moves[0]!.name === 's' && c.moves[0]!.move === 'alter')!;
  const at = (text: string) => { const start = t.files[0]!.text!.indexOf(text); return { file: 0, line: 37, start, end: start + text.length }; };
  for (const [run, hex] of [[c.run, 'aa'], [c.honest, 'bb']] as const) t.runs[run]!.sessions[0]!.entries.at(-1)!.computed = { total: 2, operations: [{ span: at('s * G'), type: 'Point', secret: false, round: 0, value: { hex } }, { span: at('c * X'), type: 'Point', secret: false, round: 0, value: { hex: 'cc' } }] };
  const { lines } = stepAt(t, playOf(t, c.run, 0), playOf(t, c.honest, 0), 5);
  assert.deepEqual(lines.slice(4).map(l => [l.kind === 'part' ? sourceOf(t, l.span) : l.kind, l.same]), [['s * G', false], ['c * X', true], ['check', false]]);
});
