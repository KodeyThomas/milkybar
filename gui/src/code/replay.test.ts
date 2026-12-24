import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import { parse, parsePath } from '../trace/format.ts';
import type { Code, Path } from '../trace/path.ts';
import { replayOf } from './replay.ts';

const op = (name: string, kind: Code['operations'][number]['kind'], pops = 0, gives = 0) => ({ name, kind, pops, gives, gas: 1 });
const code: Code = {
  words: ['0', '5', '7'],
  routines: [{ name: 'main', pops: 0, takes: 0, gives: 0, place: null }, { name: 'sum', pops: 4, takes: 2, gives: 1, place: null }],
  operations: [op('PUSH1', 'push'), op('CALL', 'call'), op('ADD', 'arithmetic', 2, 1), op('RET', 'return'), op('DUP1', 'dup'), op('SWAP1', 'swap'), op('STOP', 'end')],
  places: [],
  //  push 5, push 7, push 0, push 0, call sum | add, ret | dup1, swap1, stop
  pc: [0, 2, 4, 6, 8, 20, 21, 13, 14, 15], op: [0, 0, 0, 0, 1, 2, 3, 4, 5, 6], arg: [1, 2, 0, 0, 1, 0, 0, 1, 1, 0], of: [0, 0, 0, 0, 0, 1, 1, 0, 0, 0], at: Array(10).fill(0),
};
const path: Path = { runs: [0, 5, 5, 2, 7, 3], words: ['c'], results: [3], marks: [{ at: 0, results: 0, frames: [[]] }, { at: 6, results: 1, frames: [[], [3]] }], blocks: [], extra: [], stopped: false, writes: [], names: [] };
const seen = (step: number, r = replayOf(code, path)) => { const { words, depth } = r.stack(step); return [depth, words.map(r.word)]; };

test('a call takes its arguments without the buffer, and a return gives its result', () => {
  assert.deepEqual([4, 5, 6, 7, 8].map(n => seen(n)), [[0, ['5', '7', '0', '0']], [1, ['5', '7']], [1, ['c']], [0, ['c']], [0, ['c', 'c']]]);
});

test('a stack is the same whichever way it is reached', () => {
  const r = replayOf(code, path), forward = Array.from({ length: r.size }, (_, n) => seen(n, r));
  for (let n = r.size - 1; n >= 0; n--) assert.deepEqual(seen(n, r), forward[n]);
});

test('replaying a recorded path arrives at every stack that it recorded', () => {
  const t = parse(readFileSync('fixtures/schnorr_path.json', 'utf8'));
  let marks = 0;
  for (const run of t.runs) for (const { detail } of [...run.setup, ...run.sessions.flatMap(s => s.entries)]) {
    if (!detail) continue;
    const path = parsePath(t, detail.path);
    for (const [n, mark] of path.marks.entries()) {
      // Only what one block leads to the next of can be replayed: not a block that was cut.
      const before = path.blocks[n - 1];
      if (!before || before.kept < before.ran) continue;
      const r = replayOf(t.codes[detail.code]!, { ...path, marks: path.marks.slice(0, n) }), { words, depth } = r.stack(mark.at);
      if (depth !== mark.frames.length - 1) continue;
      assert.deepEqual(words, mark.frames.at(-1), `path ${detail.path}, block ${n}`);
      marks++;
    }
  }
  assert.ok(marks > 100, String(marks));
});
