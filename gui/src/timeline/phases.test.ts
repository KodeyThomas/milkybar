import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import { parse } from '../trace/format.ts';
import { playOf } from '../state/model.ts';
import { phasesOf, sizesOf, turn } from './phases.ts';

const t = parse(readFileSync('fixtures/schnorr.json', 'utf8')), play = playOf(t, 0, 0);

test('the phases follow one another and hold every entry once', () => {
  assert.deepEqual(phasesOf(play).map(p => [t.phases[p.phase]!.name, p.entries]), [['setup', [0, 1]], ['commit', [2, 3]], ['challenge', [4, 5]], ['respond', [6, 7]], ['verify', [8]]]);
});

test('without a count of instructions every entry is as wide', () => {
  assert.deepEqual(sizesOf({ ...play, entries: play.entries.map(e => ({ ...e, instructions: null, gas: null })) }), play.entries.map(() => 1));
});

test('turning a phase visits the whole run in both directions and stays in it', () => {
  const end = play.stops.length - 1, on = [0], back = [end];
  while (on.at(-1)! < end) { const next = turn(play, on.at(-1)!, 1); assert.ok(next > on.at(-1)!); on.push(next); }
  while (back.at(-1)! > 0) { const next = turn(play, back.at(-1)!, -1); assert.ok(next < back.at(-1)!); back.push(next); }
  assert.deepEqual([turn(play, end, 1), turn(play, 0, -1)], [end, 0]);
});
