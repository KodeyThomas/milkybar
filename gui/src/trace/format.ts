import { code, detail, path, type Path } from './path.ts';
import { count, either, flag, hex, list, nullable, one, record, source, text, type Of } from './shape.ts';

export const VERSION = 'milkybar-debug-2';

const MANY = 65_536;
const name = text(4_096), prose = text(65_536);

/**
 * `line` counts from 1. `start` and `end` are UTF-8 byte offsets, half open. Both are null if the file
 * leaves values out, since the distance between two offsets gives the length of a literal secret.
 */
const span = record({ file: count, line: count, start: nullable(count), end: nullable(count) });

/**
 * `hex` has the bytes that a message would have. `left_out` tells why a value is not in this file:
 * it is `secret`, no role sent it, or it is from a run other than the honest one. `none` tells why it has no bytes.
 */
const value = either(
  record({ hex: hex(1 << 21) }),
  record({ left_out: one('secret', 'not_sent', 'other_run') }),
  record({ none: name }),
);

const phase = record({ kind: one('setup', 'step', 'verify'), name, span: nullable(span) });

/** `drawn` marks a value that an entry draws at random. */
const binding = record({
  role: count,
  phase: count,
  name,
  type: name,
  origin: one('secret', 'nonce', 'public', 'let', 'received', 'knows'),
  drawn: flag,
  secret: flag,
  span: nullable(span),
});

/** What `alter` does to a message. `part` is the component that changes, such as `receipt.paid`. */
const alter = either(
  record({ kind: one('add_one', 'flip_bit', 'negate', 'other_variant', 'other_length'), part: nullable(name) }),
  record({ kind: one('add_generator'), part: nullable(name), generator: name }),
  record({ kind: one('refused'), reason: prose }),
);

/** `sender` and `receiver` are the bindings of the two roles. Only a message on the wire has an `alter`. */
const message = record({
  phase: count,
  sender: count,
  receiver: count,
  reveal: flag,
  span: nullable(span),
  alter: nullable(alter),
});

/** An `assert`. `role` is null in the `verify` without a role. `uses` has the bindings that it names. */
const check = record({ role: nullable(count), phase: count, span, uses: list(count, MANY), secret: flag });

/** `declared` has the first place that sets each of them, or null if `scan` uses its default. */
const threat = record({
  span: nullable(span),
  sessions: list(record({ role: count, count }), MANY),
  network: one('active', 'passive'),
  corrupt: list(count, MANY),
  leaks: list(name, MANY),
  declared: record({ sessions: nullable(span), network: nullable(span), corrupt: nullable(span), leaks: nullable(span) }),
});

/**
 * What a verdict without an attack rests on: a `search` within these bounds, which is `exhaustive`
 * if it ran every configuration, or a proof `rule`. An `unknown` can have a search too.
 */
const basis = either(
  record({ kind: one('search'), sessions: count, configurations: count, exhaustive: flag }),
  record({ kind: one('rule'), name }),
);

/** The secret `bindings` that a goal itself gives the attacker, `after` a phase or, if null, the whole run. */
const leak = record({ after: nullable(count), bindings: list(count, MANY) });

/**
 * `reason` and `derivation` are about the attack that the trace shows, and `others` has those that
 * it does not show. Every reason is null and has no steps if the file leaves values out.
 */
const goal = record({
  text: prose,
  span: nullable(span),
  verdict: one('holds', 'violated', 'unknown', 'unsupported', 'vacuous'),
  basis: nullable(basis),
  leak: nullable(leak),
  reason: nullable(prose),
  derivation: list(prose, MANY),
  others: list(record({ reason: nullable(prose), steps: list(prose, MANY) }), MANY),
  replay: nullable(record({ status: one('confirmed', 'not_reproduced', 'unknown', 'skipped'), detail: nullable(prose) })),
});

const action = either(
  record({ kind: one('deliver', 'alter', 'drop', 'choose', 'identity') }),
  record({ kind: one('replay'), session: count }),
  record({ kind: one('derive'), text: nullable(prose) }),
);

/** `sent` is null if the sender never sent it. `delivered` is null if nothing arrived. */
const transfer = record({ message: count, action, sent: nullable(value), delivered: nullable(value) });

/** An operation of a role's own statements. `round` counts from 0 how often it ran before, as in a loop. */
const operation = record({ span, type: name, secret: flag, round: count, value });

/**
 * A condition in parts: the whole first, and each before the parts in it, whose indices are in `of`.
 * `operator` is that of a comparison or the function of a call. `sides` has the two of a comparison
 * or the arguments of a call, and the value is null of one that the program did not evaluate.
 */
const part = record({
  kind: one('and', 'or', 'not', 'compare', 'call', 'value'),
  operator: nullable(name),
  span,
  result: one('true', 'false', 'not_run', 'stopped', 'left_out'),
  of: list(count, MANY),
  sides: list(record({ span, type: name, secret: flag, value: nullable(value) }), MANY),
});

/**
 * A call of a role's code. `binds` has what this call wrote, never a value that it did not reach.
 * `instructions` and `gas` are null if the file leaves values out.
 */
const entry = record({
  role: nullable(count),
  phase: count,
  symbol: name,
  instructions: nullable(count),
  gas: nullable(count),
  ended: one('ok', 'rejected', 'trapped', 'exhausted'),
  receives: list(count, MANY),
  sends: list(count, MANY),
  binds: list(record({ binding: count, value }), MANY),
  /** The operations that ran, in order, or null if they are not known. There are fewer than `total` if some were left out for size. */
  computed: nullable(record({ total: count, operations: list(operation, MANY) })),
  /** How it ran on the VM. Null if the file leaves values out. */
  detail: nullable(detail),
});

/**
 * `accepted` is a `verify` that passed, and `finished` a role without one that ran to its end.
 * `waiting` names the message that never came. `stopped` is a role that another one's trap ended.
 */
const outcome = record({
  result: one('accepted', 'finished', 'rejected', 'trapped', 'exhausted', 'waiting', 'stopped'),
  message: nullable(count),
  span: nullable(span),
  reason: nullable(prose),
});

/**
 * `transfers` has every message in order, `outcomes` every role and `checks` every `assert`.
 * `verify` is the one without a role, or null if there is none.
 */
const session = record({
  transfers: list(transfer, MANY),
  entries: list(entry, MANY),
  outcomes: list(outcome, MANY),
  checks: list(one('holds', 'fails', 'not_run'), MANY),
  /**
   * By assertion, each time it was evaluated, in order. There are fewer than `total` if some were left
   * out for size, but never the last. Null if it did not run or its parts are not known.
   */
  sides: list(nullable(record({ total: count, evaluations: list(record({ round: count, parts: list(part, MANY) }), MANY) })), MANY),
  verify: nullable(record({ result: one('passed', 'rejected', 'trapped', 'exhausted', 'not_run'), span: nullable(span) })),
});

/**
 * Runs with the same `draws` drew the same random values, so their values can be compared. `setup`
 * runs once, before all sessions.
 */
const run = record({ draws: count, setup: list(entry, MANY), sessions: list(session, 1_024) });

/**
 * `moves` has the messages that change, by name as `--tamper` and `--drop` take them, or is null for
 * an attack that `scan` found.
 * `goals` are the goals that the attack breaks. `honest` is the untouched run with the same draws.
 * The first case is the honest run. `shared` has, for each session of `run`, the `drawn` bindings
 * that hold the same value as in the first session of that honest run, those of the setup included.
 */
const scenario = record({
  run: count,
  honest: count,
  moves: nullable(list(record({ name, move: one('alter', 'drop') }), MANY)),
  goals: list(count, MANY),
  shared: list(list(count, MANY), 1_024),
});

export const trace = record({
  version: one(VERSION),
  secrets: flag,
  protocol: name,
  files: list(record({ path: name, text: nullable(source(1 << 24)) }), 4_096),
  roles: list(name, MANY),
  phases: list(phase, MANY),
  bindings: list(binding, MANY),
  messages: list(message, MANY),
  checks: list(check, MANY),
  threat,
  goals: list(goal, MANY),
  codes: list(code, MANY),
  /** Each is the JSON of a `path`, which is read only when it is shown. */
  paths: list(source(1 << 27), MANY),
  /** What was left out to keep the file small. */
  missing: one('nothing', 'packing', 'words'),
  runs: list(run, MANY),
  cases: list(scenario, MANY),
});

export type Trace = Of<typeof trace>;
export type Span = Of<typeof span>;
export type Value = Of<typeof value>;
export type Binding = Of<typeof binding>;
export type Message = Of<typeof message>;
export type Alter = Of<typeof alter>;
export type Part = Of<typeof part>;
export type Computed = Of<typeof operation>;
export type Check = Of<typeof check>;
export type Goal = Of<typeof goal>;
export type Action = Of<typeof action>;
export type Transfer = Of<typeof transfer>;
export type Entry = Of<typeof entry>;
export type Outcome = Of<typeof outcome>;
export type Session = Of<typeof session>;
export type Scenario = Of<typeof scenario>;
export type Move = NonNullable<Scenario['moves']>[number];

/** Reads a trace, or throws an error whose text never quotes it. */
export function parse(json: string): Trace {
  let value: unknown;
  try { value = JSON.parse(json); } catch { throw new Error('The trace must be JSON.'); }
  const read = trace.read(value, 'trace');
  references(read);
  return read;
}

const read = new WeakMap<Trace, Map<number, Path>>();
/** A path of the trace. It is parsed the first time it is asked for. */
export function parsePath(t: Trace, n: number): Path {
  let known = read.get(t);
  if (!known) read.set(t, known = new Map());
  let found = known.get(n);
  if (!found) known.set(n, found = path.read(JSON.parse(t.paths[n]!), `path[${n}]`));
  return found;
}

function references(t: Trace) {
  const check = (fine: boolean, at: string, rule: string) => { if (!fine) throw new Error(`${at} ${rule}.`); };
  const within = (index: number | null, of: unknown[], at: string) => check(index === null || index < of.length, at, 'must refer to something in the trace');
  const names = new Set(t.messages.filter(m => m.alter).map(m => t.bindings[m.sender]?.name));
  const place = (s: Span | null, at: string) => { if (s) { within(s.file, t.files, `${at}.file`); check(s.line > 0 && (s.start === null ? s.end === null : s.end !== null && s.start <= s.end), at, 'must have a line, and both a start and an end after it or neither'); } };

  check(t.files.length > 0 && t.roles.length > 0 && t.cases.length > 0, 'trace', 'must have a file, a role and a case');
  t.phases.forEach((p, n) => place(p.span, `trace.phases[${n}].span`));
  t.bindings.forEach((b, n) => { const at = `trace.bindings[${n}]`; within(b.role, t.roles, at); within(b.phase, t.phases, at); place(b.span, at); });
  t.messages.forEach((m, n) => { const at = `trace.messages[${n}]`; within(m.phase, t.phases, at); within(m.sender, t.bindings, at); within(m.receiver, t.bindings, at); place(m.span, at); });
  t.checks.forEach((c, n) => { const at = `trace.checks[${n}]`; within(c.role, t.roles, at); within(c.phase, t.phases, at); c.uses.forEach(b => within(b, t.bindings, at)); place(c.span, at); });
  t.threat.sessions.forEach(s => within(s.role, t.roles, 'trace.threat.sessions'));
  t.threat.corrupt.forEach(r => within(r, t.roles, 'trace.threat.corrupt'));
  Object.values(t.threat.declared).forEach(s => place(s, 'trace.threat.declared'));
  t.goals.forEach((g, n) => {
    const at = `trace.goals[${n}]`;
    place(g.span, `${at}.span`);
    if (g.leak) { within(g.leak.after, t.phases, `${at}.leak`); g.leak.bindings.forEach(b => within(b, t.bindings, `${at}.leak`)); }
  });
  t.runs.forEach((r, n) => check(r.sessions.length > 0, `trace.runs[${n}]`, 'must have a session'));
  t.runs.forEach((r, n) => r.sessions.forEach((s, k) => {
    const at = `trace.runs[${n}].sessions[${k}]`;
    check(s.transfers.length === t.messages.length && s.transfers.every((x, i) => x.message === i), `${at}.transfers`, 'must have every message in order');
    check(s.outcomes.length === t.roles.length, `${at}.outcomes`, 'must have every role');
    check(s.checks.length === t.checks.length && s.sides.length === t.checks.length, `${at}.checks`, 'must have every check');
    place(s.verify?.span ?? null, `${at}.verify`);
    s.sides.forEach((c, i) => c?.evaluations.forEach(({ parts }) => parts.forEach((p, k) => p.of.forEach(n => check(n > k && n < parts.length, `${at}.sides[${i}]`, 'must have each part before the parts in it')))));
    for (const o of s.outcomes) { within(o.message, t.messages, `${at}.outcomes`); place(o.span, `${at}.outcomes`); }
    for (const e of [...r.setup, ...s.entries]) {
      within(e.role, t.roles, `${at}.entries`); within(e.phase, t.phases, `${at}.entries`);
      for (const m of [...e.receives, ...e.sends]) within(m, t.messages, `${at}.entries`);
      for (const b of e.binds) within(b.binding, t.bindings, `${at}.entries`);
      if (e.detail) { within(e.detail.code, t.codes, `${at}.entries`); within(e.detail.path, t.paths, `${at}.entries`); }
    }
  }));
  t.cases.forEach((c, n) => {
    const at = `trace.cases[${n}]`;
    within(c.run, t.runs, at); within(c.honest, t.runs, at); c.goals.forEach(g => within(g, t.goals, at));
    check(c.moves === null || (new Set(c.moves.map(m => m.name)).size === c.moves.length && c.moves.every(m => names.has(m.name))), `${at}.moves`, 'must name each changed message on the wire once');
    check(t.runs[c.run]!.draws === t.runs[c.honest]!.draws, `${at}.honest`, 'must be a run with the same draws');
    check(c.shared.length === t.runs[c.run]!.sessions.length && c.shared.flat().every(b => t.bindings[b]?.drawn), `${at}.shared`, 'must have drawn bindings for every session');
  });
  check(t.cases[0]!.moves?.length === 0 && t.cases[0]!.run === t.cases[0]!.honest, 'trace.cases[0]', 'must be the honest run');
}
