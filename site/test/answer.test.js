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
    { severity: 'error', code: 'V0003', message: 'role `Verifier` is blocked: `R` was never delivered', line: 20, column: 29, start: null, end: null, path: recorded.runs.xd.args[1], related: undefined },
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
  assert.deepEqual([error.code, error.line, error.start, error.end, error.related], ['V0002', 3, 82, 98, [{ message: 'declared here', line: 4, path: null }]]);
  assert.equal(error.path, 'p.mb');
  assert.deepEqual(read.stagesOf(records), [{ stage: 'parse', status: 'passed', reason: '' }]);
  assert.deepEqual(read.summaryOf(records), { ok: false, warnings: 0 });
  assert.deepEqual(read.summaryOf([{ kind: 'summary', ok: true, warnings: 1 }]), { ok: true, warnings: 1 });
});

test('tests and properties are read with their detail', () => {
  const printed = 'ok: one (gas 166)\nFAIL two (the assertion is false)\nsummary: 1 test(s) passed, 1 failed\n';
  assert.deepEqual(read.testsOf(printed, ['one', 'two']), {
    tests: [
      { ok: true, name: 'one', detail: 'gas 166' },
      { ok: false, name: 'two', detail: 'the assertion is false' },
    ],
    summary: '1 test(s) passed, 1 failed',
  });
  assert.equal(read.testsOf(recorded.test.text).tests.length, 4);
});

test('a test line is cut after the name that the file gives, never inside it', () => {
  const source = 'test "adds (mod 256)" { assert false; }\ntest "adds" { assert true; }\ntest "hidden\u2028x" { assert false; }\nproperty limit(used: u8) { used <= 255 }\ntest "a\\"b" { assert false; }';
  const names = read.testNamesOf(tokenize(source, 'milkybar'));
  assert.deepEqual(names, ['adds (mod 256)', 'hidden\u2028x', 'limit', 'adds']);
  const printed = [
    'FAIL adds (mod 256) (the assertion is false)',
    'ok: adds (gas 168)',
    'FAIL hidden\u2028x (the assertion is false)',
    'ok: limit (all 256 case(s) of `used: u8`)',
    'FAIL a"b (the assertion is false)',
    'ok: sha3_256 empty (FIPS 202) (gas 90210)',
    'summary: 3 test(s) passed, 3 failed',
  ].join('\n');
  assert.deepEqual(read.testsOf(printed, names).tests, [
    { ok: false, name: 'adds (mod 256)', detail: 'the assertion is false' },
    { ok: true, name: 'adds', detail: 'gas 168' },
    { ok: false, name: 'hidden\u2028x', detail: 'the assertion is false' },
    { ok: true, name: 'limit', detail: 'all 256 case(s) of `used: u8`' },
    { ok: false, name: 'a"b (the assertion is false)', detail: '' },
    { ok: true, name: 'sha3_256 empty (FIPS 202)', detail: 'gas 90210' },
  ]);
  assert.deepEqual(read.testsOf('FAIL adds (mod 256) (the assertion is false)\n').tests, [{ ok: false, name: 'adds (mod 256) (the assertion is false)', detail: '' }]);
});

test('a position in another file keeps the name of that file', () => {
  const related = [{ column: 19, end: 7594, line: 330, message: 'the implementation of the operator stopped here', path: 'std/algebra.mb', start: 7585 }];
  const record = { kind: 'diagnostic', severity: 'error', code: 'V0001', message: 'the test trapped: DivisionByZero', site: { column: 12, end: 200, line: 6, path: 'lib.mb', start: 195 }, related };
  const [error] = read.diagnosticsOf([record], '');
  assert.equal(error.path, 'lib.mb');
  assert.deepEqual(error.related, [{ message: 'the implementation of the operator stopped here', line: 330, path: 'std/algebra.mb' }]);
  const [printed] = read.diagnosticsOf([], 'error[T0001]: mismatched types\n  --> std/algebra.mb:330:19\n');
  assert.deepEqual([printed.path, printed.line, printed.column], ['std/algebra.mb', 330, 19]);
});

test('two goals on one line with one verdict each keep their own evidence', () => {
  const printed = [
    'protocol DiffieHellman',
    '  line 38: secrecy Alice.shared_a  VIOLATED',
    '      adversary derives Alice.shared_a (session 0)',
    '        session 0 [exchange] Bob -> Alice: B  <ATTACKER-CHOSEN value>',
    '  line 38: secrecy Alice.shared_a forward  VIOLATED',
    '      adversary derives Alice.shared_a (session 0)',
    '        session 0 [exchange] Bob -> Alice: B  <honest>',
  ].join('\n');
  const record = (kind, sent, delivered, gas) => ({
    line: 38,
    verdict: 'VIOLATED',
    derivation: [],
    vm_replay: { status: 'confirmed', isa: 'vm-isa-2', gas },
    attack_trace: { sessions: 1, draws: [{ name: 'Bob.b', value: `Scalar(${gas})` }], wires: [{ action: { kind }, delivered: `Point(${delivered})`, from: 'Bob', reveal: false, sent: `Point(${sent})`, session: 0, step: 'exchange', to: 'Alice', var: 'B' }] },
  });
  const records = [record('chosen', 'aa', 'bb', 2503268), record('honest', 'cc', 'cc', 2503262)];
  const evidence = (goals) => goals.map(({ replay, wires, draws }) => [replay && replay.gas, wires[0].kind, wires[0].sent, wires[0].delivered, draws && draws[0].value]);
  assert.deepEqual(evidence(read.scanOf(printed, records).goals), [
    ['2503268', 'chosen', 'aa', 'bb', '2503268'],
    ['2503262', 'honest', 'cc', 'cc', '2503262'],
  ]);
  assert.deepEqual(evidence(read.scanOf(printed, [records[0]]).goals), [
    [null, '', null, null, undefined],
    [null, '', null, null, undefined],
  ]);
  const other = [{ ...records[0], verdict: 'HOLDS' }, records[1]];
  assert.deepEqual(evidence(read.scanOf(printed, other).goals), [
    [null, '', null, null, undefined],
    ['2503262', 'honest', 'cc', 'cc', '2503262'],
  ]);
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
  const records = [{ line: 42, verdict: 'HOLDS', assumption }, { line: 43, verdict: 'HOLDS' }, { line: 44, verdict: 'VIOLATED' }];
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
