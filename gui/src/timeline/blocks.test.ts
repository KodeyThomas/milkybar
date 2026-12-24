import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import { parse } from '../trace/format.ts';
import type { Block, Code } from '../trace/path.ts';
import { plain } from '../state/model.ts';
import { grainOf, wordsOf } from './blocks.ts';

const t = parse(readFileSync('fixtures/schnorr.json', 'utf8')), blocks = [{ ran: 1000 }, { ran: 1000 }];
const share = (...at: number[]) => Array.from({ length: 24 }, (_, n) => at.includes(n) ? 100 : 0);

test('grain stands where the stack differs, and nowhere else', () => {
  assert.deepEqual(grainOf(blocks, { parts: null, differs: [] }, 144), []);
  assert.deepEqual(grainOf(blocks, null, 144), []);
  assert.deepEqual(grainOf(blocks, { parts: null, differs: [{ block: 1, instructions: 42, share: share(0) }] }, 144), [[72, 1]]);
  assert.deepEqual(grainOf(blocks, { parts: null, differs: [{ block: 1, instructions: 42, share: share(23) }] }, 144), [[141, 1]]);
});

test('a difference too short for a column of its own is still drawn', () => {
  assert.deepEqual(grainOf([{ ran: 100_000 }, { ran: 1 }], { parts: null, differs: [{ block: 1, instructions: 1, share: share(5) }] }, 30), [[27, 1]]);
});

test('an operation has the words of its source', () => {
  const start = t.files[0]!.text!.indexOf('s * G =='), code = { places: [{ file: 0, line: 37, start, end: start + 5 }] } as Code;
  const block = { kind: 'compute', place: 0, binding: null, check: null } as Block;
  assert.equal(plain(wordsOf(t, code, block)), 's·G');
  assert.equal(plain(wordsOf(t, code, { ...block, kind: 'decode', place: null, binding: 5 })), 'decode R');
});
