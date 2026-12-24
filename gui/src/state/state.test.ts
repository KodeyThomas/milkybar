import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import { parse } from '../trace/format.ts';
import { endStory } from '../explain/story.ts';
import { commandOf, fileWord, flagsOf, inksOf, keptSecret, keysOf, listed, playOf, rowsOf, sentName, titleOf, verdictOf } from './model.ts';
import { initial, reduce, type Act, type State } from './store.ts';

const read = (name: string) => parse(readFileSync(`fixtures/${name}.json`, 'utf8'));
const schnorr = read('schnorr'), dh = read('signed_dh');
const after = (t: typeof schnorr, ...acts: Act[]) => acts.reduce<State>((s, act) => reduce(t, s, act), initial(t));
const titles = (t: typeof schnorr) => listed(t).map(g => [g.title, ...g.cases.map(n => titleOf(t, n))]);

test('Schnorr keeps the colours, the keys and the cases of the design', () => {
  assert.deepEqual(Object.fromEntries(schnorr.bindings.map((b, n) => [b.name, inksOf(schnorr)[n]])), { x: 'x', X: 'X', k: 'k', R: 'R', c: 'c', s: 's' });
  assert.deepEqual([...keysOf(schnorr)], [['R', 'r'], ['c', 'c'], ['s', 's']]);
  assert.deepEqual(titles(schnorr), [
    ['Found by scan', 'Add G to R, 1 to s'],
    ['Verifier rejects', 'Add G to R', 'Add 1 to c', 'Add 1 to s'],
    ['Never finishes', 'Drop R', 'Drop c', 'Drop s'],
    ['Unchanged', 'Honest run'],
  ]);
});

test('a change that nobody notices is told apart from one that is rejected', () => {
  assert.deepEqual(titles(dh).slice(0, 2), [['No role notices', 'Add G to c'], ['Client rejects', 'Add G to e', 'Flip a bit of t']]);
});

test('a role holds a value only from the stop at which it has it', () => {
  const name = (role: string, value: string) => dh.bindings.findIndex(b => dh.roles[b.role] === role && b.name === value);
  const { stops, held } = playOf(dh, 0, 0), at = (role: string, value: string) => stops[held.get(name(role, value))!.from];
  assert.deepEqual(stops.map(s => s.kind === 'arrive' ? sentName(dh, s.message) : s.kind), ['start', 'vk', 'e', 't', 'check', 'c']);
  assert.deepEqual(at('Client', 't'), { kind: 'arrive', message: 2 });
  assert.deepEqual(at('Client', 'k'), { kind: 'arrive', message: 3 });
  const rejected = dh.cases.findIndex(c => c.moves?.length === 1 && c.moves[0]!.name === 't' && c.moves[0]!.move === 'alter');
  assert.equal(playOf(dh, dh.cases[rejected]!.run, 0).held.has(name('Client', 'k')), false);
});

test('the switches lead to the attack, and to the case without its last change', () => {
  const start = initial(schnorr);
  assert.equal(verdictOf(schnorr, start.case).text, 'Agreement violated');
  const without = after(schnorr, { do: 'move', name: 's', to: 'deliver' });
  assert.equal(titleOf(schnorr, without.case), 'Add G to R');
  assert.equal(reduce(schnorr, without, { do: 'move', name: 's', to: 'alter' }).case, start.case);
});

test('an attack that changes nothing does not look like listening alone', () => {
  const t = read('diffie_hellman'), n = t.cases.findIndex(c => c.moves === null && t.goals[c.goals[0]!]!.text.endsWith(' forward'));
  assert.deepEqual([titleOf(t, n), verdictOf(t, n).text], ['No message changed', 'Forward secrecy violated']);
  const { head, parts } = endStory(t, n, playOf(t, t.cases[n]!.run, 0)), said = parts.flatMap(p => p.text).join(' ');
  assert.equal(head, 'Alice.shared_a does not survive a later leak');
  assert.match(said, /changed no message.*leaks later/s);
  assert.doesNotMatch(said, /Nothing in this session/);
});

test('dropping a message lets go of a change to one that is then never sent', () => {
  const s = after(schnorr, { do: 'move', name: 'R', to: 'drop' });
  assert.equal(titleOf(schnorr, s.case), 'Drop R');
  assert.equal(reduce(schnorr, s, { do: 'cycle', name: 's' }), s);
});

test('a mix without a run is said to be missing, and changes nothing else', () => {
  const fewer = { ...schnorr, cases: schnorr.cases.filter(c => c.moves === null || c.moves.length < 2) };
  const s = reduce(fewer, initial(fewer), { do: 'move', name: 'c', to: 'alter' });
  assert.deepEqual([s.case, s.missing], [initial(fewer).case, { R: 'alter', s: 'alter', c: 'alter' }]);
});

test('stepping and playing stay within the run', () => {
  const start = after(schnorr, { do: 'first' }, { do: 'step', by: -1 });
  assert.equal(start.at, 0);
  let s = reduce(schnorr, start, { do: 'play' });
  for (let n = 0; n < 20; n++) s = reduce(schnorr, s, { do: 'tick' });
  assert.deepEqual([s.playing, s.at], [false, initial(schnorr).at]);
});

test('every case of both protocols has rows, stops and a title at every position', () => {
  for (const t of [schnorr, dh]) for (const [n, c] of t.cases.entries()) t.runs[c.run]!.sessions.forEach((_, k) => {
    const play = playOf(t, c.run, k);
    assert.ok(play.stops.length > 1 && titleOf(t, n) && verdictOf(t, n).text);
    for (const { from } of play.held.values()) assert.ok(from > 0 && from < play.stops.length);
  });
  assert.equal(rowsOf(schnorr).length, 6);
});

test('a sent value is public although its own copy has a secret label', () => {
  const t = structuredClone(schnorr), s = t.bindings.findIndex(b => b.name === 's' && b.origin === 'let'), x = t.bindings.findIndex(b => b.name === 'x');
  t.bindings[s]!.secret = true;
  for (const e of t.runs[0]!.sessions[0]!.entries) for (const b of e.binds) if (b.binding === s) b.value = { left_out: 'secret' };
  const { session, held } = playOf(t, 0, 0);
  assert.deepEqual(held.get(s)?.value, session.transfers[3]!.sent);
  assert.deepEqual([keptSecret(t, session, s), keptSecret(t, session, x)], [false, true]);
});

test('a command to copy holds no text of a trace that a shell could run', () => {
  for (const name of ['x; echo hi', '$(id)', '`id`', "a'b", '--drop', 'a & calc', 'a|b', 'a b', '%PATH%', '’; id']) {
    assert.equal(flagsOf([{ name, move: 'alter' }]), ' --tamper NAME', name);
  }
  assert.equal(flagsOf([{ name: 'tag_b', move: 'drop' }, { name: 'größe', move: 'alter' }]), ' --drop tag_b --tamper größe');
  const file = (path: string) => fileWord({ ...schnorr, files: [{ path, text: null }] });
  for (const path of ['x; echo hi.mb', '$(id).mb', '`id`.mb', "a'b.mb", 'a & calc.mb', '~/a.mb', '%PATH%.mb', '’; id.mb']) assert.equal(file(path), 'FILE.mb', path);
  assert.deepEqual(['../a/b-c.mb', '--drop.mb', 'my file.mb', '-my file.mb'].map(file), ['../a/b-c.mb', './--drop.mb', "'my file.mb'", "'./-my file.mb'"]);
  const attack = schnorr.cases.findIndex(c => c.moves === null), altered = schnorr.cases.findIndex(c => c.moves?.length === 1);
  assert.equal(commandOf(schnorr, attack), 'milkybar scan schnorr.mb');
  assert.match(commandOf(schnorr, altered), /^milkybar run schnorr\.mb --(tamper|drop) \w+$/);
});

test('a change that only the check across roles catches is not called rejected', () => {
  const t = structuredClone(dh), n = t.cases.findIndex(c => c.moves?.length === 1 && c.moves[0]!.name === 'c' && c.moves[0]!.move === 'alter');
  t.runs[t.cases[n]!.run]!.sessions[0]!.verify = { result: 'rejected', span: null };
  assert.equal(verdictOf(t, n).text, 'Change not noticed');
});
