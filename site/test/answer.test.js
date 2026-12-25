import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import { tokenize } from '../docs/highlight.js';
import { RECORDED } from '../pages/record.js';
import '../assets/answer.js';

const read = globalThis.milkybarAnswer;
const recorded = JSON.parse(readFileSync(RECORDED, 'utf8'));

test('the messages of a file are the names that its steps send', () => {
  assert.deepEqual(read.messagesOf(tokenize(recorded.proof.source, 'milkybar')), ['R', 's']);
  assert.deepEqual(read.messagesOf(tokenize(recorded.schnorr.source, 'milkybar')), ['R', 'c', 's']);
  assert.deepEqual(read.messagesOf(tokenize('fn f(a: u8) -> u8 { return a; }', 'milkybar')), []);
});

test('a position in bytes becomes a position in the string', () => {
  assert.equal(read.charOffset('abc', 2), 2);
  assert.equal(read.charOffset('// é€😀\nx', 13), 8);
  assert.equal(read.charOffset('ab', 9), 2);
});

test('an honest run has its messages and its verification', () => {
  const { protocol, messages, verifies } = read.runOf(recorded.runs.dd.text);
  assert.equal(protocol, 'NoChallenge');
  assert.deepEqual(messages.map(({ name, fate, from, to, step }) => [step, from, to, name, fate]), [
    ['prove', 'Prover', 'Verifier', 'R', 'delivered'],
    ['prove', 'Prover', 'Verifier', 's', 'delivered'],
  ]);
  assert.equal(messages[0].sent, messages[0].delivered);
  assert.deepEqual(verifies, [{ role: 'Verifier', word: 'PASS' }]);
});

test('an altered and a dropped message keep what the tool said about them', () => {
  const { messages, verifies } = read.runOf(recorded.runs.ax.text);
  assert.equal(messages[0].fate, 'altered');
  assert.equal(messages[0].label, 'TAMPERED');
  assert.notEqual(messages[0].sent, messages[0].delivered);
  assert.match(messages[0].sent, /^[0-9a-f]{64}$/);
  assert.deepEqual([messages[1].fate, messages[1].label, messages[1].delivered], ['dropped', 'DROPPED', '']);
  assert.deepEqual(verifies, [{ role: 'Verifier', word: 'NOT RUN' }]);
});

test('errors are read from the text when there are no records', () => {
  const [error] = read.diagnosticsOf([], recorded.runs.xd.text);
  assert.deepEqual(
    { ...error, related: undefined },
    { severity: 'error', code: 'V0003', message: 'role `Verifier` is blocked: `R` was never delivered', line: 20, column: 29, start: null, end: null, related: undefined },
  );
});

test('errors are read from the records when there are some', () => {
  const site = { line: 3, column: 14, start: 82, end: 98, path: 'p.mb' };
  const records = [
    { kind: 'stage', stage: 'parse', status: 'passed', reason: null },
    { kind: 'diagnostic', severity: 'error', code: 'V0002', message: 'the assertion is false', site, related: [{ message: 'declared here', line: 4 }] },
    { kind: 'summary', ok: false, unchecked_goals: ['secrecy A.x'] },
  ];
  const [error] = read.diagnosticsOf(records, 'error[X]: other');
  assert.deepEqual([error.code, error.line, error.start, error.end, error.related], ['V0002', 3, 82, 98, [{ message: 'declared here', line: 4 }]]);
  assert.deepEqual(read.stagesOf(records), [{ stage: 'parse', status: 'passed', reason: '' }]);
  assert.deepEqual(read.summaryOf(records), { ok: false, warnings: 0 });
  assert.deepEqual(read.summaryOf([{ kind: 'summary', ok: true, warnings: 1 }]), { ok: true, warnings: 1 });
});

test('tests and properties are read with their detail', () => {
  const printed = 'ok: one (gas 166)\nFAIL two (the assertion is false)\nsummary: 1 test(s) passed, 1 failed\n';
  assert.deepEqual(read.testsOf(printed), {
    tests: [
      { ok: true, name: 'one', detail: 'gas 166' },
      { ok: false, name: 'two', detail: 'the assertion is false' },
    ],
    summary: '1 test(s) passed, 1 failed',
  });
  assert.equal(read.testsOf(recorded.test.text).tests.length, 4);
});

test('a violated goal has its trace, its values and its replay', () => {
  const found = read.scanOf(recorded.scan.text, [recorded.goal]);
  assert.match(found.threat, /^sessions 1 /);
  assert.match(found.model, /^sessions run one after another/);
  const [goal] = found.goals;
  assert.deepEqual([goal.line, goal.verdict, goal.goal], [27, 'VIOLATED', 'soundness Verifier accepts => knows Prover.x']);
  assert.match(goal.reason, /^the challenge is known before the commitment/);
  assert.deepEqual(goal.replay.status, 'confirmed');
  assert.deepEqual(goal.derivation, ["s' = 0", "R' = -7*X"]);
  assert.deepEqual(goal.wires.map(({ name, label }) => [name, label]), [
    ['R', "DERIVED R' = -7*X"],
    ['s', 'ATTACKER-CHOSEN zero/identity'],
  ]);
  assert.match(goal.wires[0].sent, /^[0-9a-f]{64}$/);
  assert.equal(goal.wires[1].delivered, '0'.repeat(64));
});

test('a goal that holds keeps its bounds apart from its assumption', () => {
  const assumption = 'assumes independent random draws of at least 128 bits are uniform and unguessable';
  const records = [{ line: 42, verdict: 'HOLDS', assumption }];
  const { goals } = read.scanOf(recorded.scanSchnorr.text, records);
  assert.deepEqual(goals.map(({ verdict }) => verdict), ['HOLDS', 'HOLDS', 'VIOLATED']);
  assert.equal(goals[0].assumption, assumption);
  assert.match(goals[0].reason, /^no attack found within bounds: 2 session\(s\)/);
  assert.ok(!goals[0].reason.includes('assumes'));
  assert.equal(goals[2].wires.length, 6);
  assert.deepEqual(goals[2].wires.map(({ session }) => session), [0, 0, 0, 1, 1, 1]);
});

test('every verdict of the recorded scans is read', () => {
  const verdicts = (key) => read.scanOf(recorded[key].text, []).goals.map(({ verdict }) => verdict);
  assert.deepEqual(verdicts('unknown'), ['HOLDS', 'UNKNOWN', 'VIOLATED']);
  assert.deepEqual(verdicts('vacuous'), ['VACUOUS', 'VACUOUS']);
  assert.deepEqual(verdicts('unsupported'), ['HOLDS', 'HOLDS', 'UNSUPPORTED', 'UNSUPPORTED']);
  assert.equal(read.scanOf(recorded.unknown.text, []).notes.length, 1);
});

test('a verification over all roles has no role', () => {
  const printed = [
    'protocol DiffieHellman',
    '  [exchange] Alice -> Bob send A: 2ca908e3f4a28cec26493170915e378f5266a0998ac52c76a6ab2efc2a573506',
    '  verify: PASS',
  ].join('\n');
  assert.deepEqual(read.runOf(printed).verifies, [{ role: '', word: 'PASS' }]);
  assert.deepEqual(read.runOf('  verify: FAIL\n').verifies, [{ role: '', word: 'FAIL' }]);
});

test('what the tool leaves unchecked is read by its kind', () => {
  const printed = [
    'unchecked: goal secrecy Alice.shared_a',
    'unchecked: goal secrecy Alice.shared_a forward',
    'unchecked: property limit',
    'unchecked: contract of available',
    'ok: last available slot (gas 237)',
  ].join('\n');
  assert.deepEqual(read.uncheckedOf(printed), {
    goals: ['secrecy Alice.shared_a', 'secrecy Alice.shared_a forward'],
    properties: ['limit'],
    contracts: ['available'],
  });
  assert.deepEqual(read.uncheckedOf(recorded.check.text).goals, ['soundness Verifier accepts => knows Prover.x']);
});

test('a revealed message stays in the trace with its values', () => {
  const printed = [
    'protocol CommitReveal',
    '  line 27: secrecy Alice.choice  VIOLATED',
    '      adversary derives Alice.choice: linear combination of {choice} (confirmed against concrete values)',
    '        session 0 [commit] Alice -> Bob: commitment  <honest>',
    '        session 0 [open] Alice -> Bob: choice (reveal)  <honest>',
    '        session 0 [open] Alice -> Bob: blind (reveal)  <honest>',
  ].join('\n');
  const wire = (name, step, reveal, value) => ({ action: { kind: 'honest' }, delivered: `Scalar(${value})`, from: 'Alice', reveal, sent: `Scalar(${value})`, session: 0, step, to: 'Bob', var: name });
  const record = {
    line: 27,
    verdict: 'VIOLATED',
    derivation: [],
    attack_trace: { sessions: 1, draws: [], wires: [wire('commitment', 'commit', false, 'ab'), wire('choice', 'open', true, '93'), wire('blind', 'open', true, 'bc')] },
  };
  const [goal] = read.scanOf(printed, [record]).goals;
  assert.deepEqual(goal.wires.map(({ name, reveal, sent, kind }) => [name, reveal, sent, kind]), [
    ['commitment', false, 'ab', 'honest'],
    ['choice', true, '93', 'honest'],
    ['blind', true, 'bc', 'honest'],
  ]);
});

test('the kind of each wire says whether the trace shows the derivation', () => {
  const [forged] = read.scanOf(recorded.scan.text, [recorded.goal]).goals;
  assert.deepEqual(forged.wires.map(({ kind }) => kind), ['derived', 'identity']);
});
