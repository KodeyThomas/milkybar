import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import { parse } from '../trace/format.ts';
import { plain } from '../state/model.ts';
import { comparePlaces, placeAt, placesOf, ranOf, stepFrom, type Place } from '../state/place.ts';
import { initial, playNow, reduce } from '../state/store.ts';
import { changedNames, wordsOf } from '../timeline/blocks.ts';
import { beside, find, KNOWN, noteOf, partName, replayFor, takesOf, wordOf } from './read.ts';

const t = parse(readFileSync('fixtures/schnorr_path.json', 'utf8')), start = initial(t), attack = playNow(t, start), honest = playNow(t, { ...start, case: 0, session: 0 });
const named = (p: Place, play = attack) => { const ran = ranOf(t, play, p.entry)!; return plain(wordsOf(t, ran.code, ran.path.blocks[p.block]!)); };

test('stepping by operation stops at each operation of the source, on the instruction that does it', () => {
  const last = placesOf(t, attack, 'operation').filter(p => p.entry === attack.entries.length - 1), ran = ranOf(t, attack, attack.entries.length - 1)!;
  assert.deepEqual(last.map(p => [named(p), replayFor(ran).operation(p.step).name]), [['s·G', 'EC_SMUL'], ['c·X', 'EC_SMUL'], ['R + c·X', 'EC_ADD'], ['s·G == R + c·X', 'JUMPI']]);
  assert.equal(placesOf(t, attack, 'line').filter(p => p.entry === attack.entries.length - 1).length, 1);
});

test('stepping forward and back by instruction visits the same places', () => {
  const there: Place[] = [];
  let at: Place | null = null;
  while (there.length < 4_000 && (at = stepFrom(t, attack, at, 1, 'instruction'))) { if (there.length) assert.ok(comparePlaces(there.at(-1)!, at) < 0); there.push(at); }
  assert.ok(there.length > 1_000);
  for (let n = there.length - 1; n > 0; n--) assert.deepEqual(stepFrom(t, attack, there[n]!, -1, 'instruction'), there[n - 1]);
});

test('the stack names the words that equal a value of the role', () => {
  const ran = ranOf(t, attack, 8)!, first = placesOf(t, attack, 'operation').find(p => p.entry === 8)!, call = ran.starts[first.block]!, r = replayFor(ran);
  assert.equal(r.operation(call).name, 'CALL');
  const { words } = r.stack(call), taken = words.slice(-takesOf(ran, call, words.length));
  assert.deepEqual([taken.length, partName(t, wordOf(ran, taken[0]!))], [5, 's']);
  assert.deepEqual(noteOf(t, ran, first.block, call, false), { kind: 'strong', text: 'scale' });
});

test('a step is set beside the same one of the honest run, up to where they part', () => {
  const rejected = t.cases.findIndex(c => c.moves?.length === 1 && c.moves[0]!.name === 's' && c.moves[0]!.move === 'alter'), play = playNow(t, { ...start, case: rejected, session: 0 }), end = placeAt(t, play, play.stops.length - 1)!;
  const other = beside(t, play, honest, end)!;
  const top = (ran: ReturnType<typeof ranOf>, step: number) => { const r = replayFor(ran!); return r.word(r.stack(step).words.at(-1)!); };
  assert.deepEqual([top(ranOf(t, play, end.entry), end.step), top(other.ran, other.step)], ['0', '1']);
  assert.equal(beside(t, play, honest, { ...end, step: end.step + 1 }), null);
});

test('find gives the steps in order', () => {
  const ran = ranOf(t, attack, 8)!, found = find(ran, 'ec_smul');
  assert.equal(found.length, 2);
  assert.ok(found.every(s => replayFor(ran).operation(s).name === 'EC_SMUL'));
  assert.deepEqual(find(ran, ' '), []);
});

test('the smallest step opens a folded block, and the next size closes it', () => {
  let s = reduce(t, reduce(t, start, { do: 'unit', unit: 'instruction' }), { do: 'first' });
  s = reduce(t, s, { do: 'step', by: 1 });
  assert.equal(s.place!.inside, false);
  s = reduce(t, s, { do: 'resize', by: 1 });
  assert.equal(s.place!.inside, true);
  s = reduce(t, s, { do: 'resize', by: -1 });
  assert.deepEqual([s.place!.inside, s.unit], [false, 'instruction']);
});

test('a value that differs keeps its prime in the operations and on the stack', () => {
  const names = changedNames(t, attack, honest, 1), ran = ranOf(t, attack, 8)!, first = placesOf(t, attack, 'operation').find(p => p.entry === 8)!;
  assert.deepEqual([...names].sort(), ['R', 's']);
  assert.equal(plain(wordsOf(t, ran.code, ran.path.blocks[first.block]!, names)), 's′·G');
  assert.equal(changedNames(t, honest, honest, 1).size, 0);
});

test('the known constants are those of the compiler', () => {
  const rust = readFileSync('../crates/milkybar-core/src/group/mod.rs', 'utf8'), table = [...rust.matchAll(/name: "(\w+)",\s+order: hex32\("(\w+)"\),\s+field: hex32\("(\w+)"\)/g)];
  assert.equal(table.length, 2);
  for (const [, name, order, field] of table) assert.deepEqual([KNOWN[order!], KNOWN[field!]], [`${name} order`, `${name} field`]);
});
