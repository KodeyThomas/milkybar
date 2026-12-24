import type { Entry, Session, Span, Trace, Value } from '../trace/format.ts';
import { sameValue, type Play } from '../state/model.ts';

type Sides<T> = { honest: T | null; here: T | null };
/** What the two runs have for a value that a role holds. A side is null if its run never got there. */
export type ValueLine = { kind: 'value'; binding: number; same: boolean | null } & Sides<Value>;
/** The same for a value that an expression gave. */
export type PartLine = { kind: 'part'; role: number | null; span: Span; same: boolean | null } & Sides<Value>;
/** The same for the answer of an assertion. */
export type CheckLine = { kind: 'check'; check: number; same: boolean } & Sides<boolean>;
export type Line = ValueLine | PartLine | CheckLine;

export interface Step {
  /** The stop in this run, or null if only the honest run has one. */
  at: number | null;
  /** The stop in the run that has it: this one, or else the honest one. */
  stop: Play['stops'][number];
  lines: Line[];
}

const alike = (honest: Value | null, here: Value | null) => honest && here ? sameValue(honest, here) : honest === here;
const valueLine = (binding: number, reference: Play, play: Play): ValueLine => {
  const honest = reference.held.get(binding)?.value ?? null, here = play.held.get(binding)?.value ?? null;
  return { kind: 'value', binding, honest, here, same: alike(honest, here) };
};

const answer = (check: number, play: Play) => { const result = play.session.checks[check]!; return result === 'not_run' ? null : result === 'holds'; };
const checkLine = (check: number, reference: Play, play: Play): CheckLine => {
  const honest = answer(check, reference), here = answer(check, play);
  return { kind: 'check', check, honest, here, same: honest === here };
};

/** What the expressions of some entries gave, by place. One that ran several times has a line for each. */
function given(entries: Entry[], sides: Session['sides'][number] | undefined) {
  const out = new Map<string, { role: number | null; span: Span; value: Value }>();
  const all = entries.flatMap(e => (e.computed ?? []).map(c => ({ ...c, role: e.role })));
  const seen = new Set(all.map(c => `${c.span.file}:${c.span.start}:${c.span.end}`)), role = entries[0]?.role ?? null;
  const more = (sides?.parts ?? []).flatMap(p => p.sides.flatMap(s => s.value && !seen.has(`${s.span.file}:${s.span.start}:${s.span.end}`) ? [{ span: s.span, value: s.value, role }] : []));
  for (const { span, value, role } of [...all, ...more]) {
    if (span.start === null) continue;
    let nth = 0, key = '';
    do key = `${span.file}:${span.start}:${span.end}#${nth++}`; while (out.has(key));
    out.set(key, { role, span, value });
  }
  return out;
}

/** The entries that a stop brought. */
const brought = (play: Play, at: number) => at > 0 ? play.entries.slice(play.ran[at - 1]!, play.ran[at]!) : [];
/** The honest run's own copy of an entry: the same role and the same code. */
const partners = (entries: Entry[], play: Play) => entries.flatMap(e => play.entries.find(o => o.role === e.role && o.symbol === e.symbol) ?? []);

/** Expressions that say more than the values already listed. */
function partLines(play: Play, reference: Play, at: number, check: number | null, listed: Line[]): PartLine[] {
  const mine = check === null ? brought(play, at) : play.entries.slice(Math.max(0, play.ran[at]! - 1), play.ran[at]!), side = (p: Play) => check === null ? undefined : p.session.sides[check];
  const here = given(mine, side(play)), honest = given(partners(mine, reference), side(reference));
  const known = new Set(listed.flatMap(l => l.kind === 'value' && l.here && 'hex' in l.here ? [l.here.hex] : []));
  return [...here].flatMap(([key, { role, span, value }]) => {
    if ('hex' in value && known.has(value.hex)) return [];
    const other = honest.get(key)?.value ?? null;
    return [{ kind: 'part' as const, role, span, here: value, honest: other, same: alike(other, value) }];
  });
}
/** The bindings that a play has from this stop on, in the order of the source. */
const bound = (play: Play, at: number) => [...play.held].flatMap(([binding, { from }]) => from === at ? [binding] : []).sort((a, b) => a - b);

/** What happens at a stop of this run, beside the honest run. */
export function stepAt(t: Trace, play: Play, reference: Play, at: number): Step {
  const stop = play.stops[at]!, line = (binding: number) => valueLine(binding, reference, play);
  if (stop.kind === 'check') {
    const uses = t.checks[stop.check]!.uses.map(line);
    return { at, stop, lines: [...uses, ...partLines(play, reference, at, stop.check, uses), checkLine(stop.check, reference, play)] };
  }
  const values = [...bound(play, at), ...stop.kind === 'lost' ? [t.messages[stop.message]!.receiver] : []].map(line);
  return { at, stop, lines: [...values, ...partLines(play, reference, at, null, values)] };
}

/** Whether a line tells the runs apart. A value that the file leaves out does not. */
export const parted = (line: Line) => line.same === false;

/**
 * Every step with a value or an assertion that differs, and only those of its lines, each once: first
 * the steps of this run, then what only the honest run reached.
 */
export function differences(t: Trace, play: Play, reference: Play): Step[] {
  const told = new Set<string>(), fresh = (line: Line) => {
    const key = line.kind === 'value' ? `b${line.binding}` : line.kind === 'check' ? `c${line.check}` : `p${line.role}:${line.span.file}:${line.span.start}:${line.span.end}`;
    if (told.has(key) || !parted(line)) return false;
    told.add(key);
    return true;
  };
  const mine = play.stops.map((_, at) => { const step = stepAt(t, play, reference, at); return { ...step, lines: step.lines.filter(fresh) }; });
  const missed = reference.stops.map((stop, at): Step => ({ at: null, stop, lines: [...bound(reference, at).map(b => valueLine(b, reference, play)), ...stop.kind === 'check' ? [checkLine(stop.check, reference, play)] : []].filter(line => line.here === null && fresh(line)) }));
  return [...mine, ...missed].filter(step => step.lines.length);
}

/** The two parts of a pair of hex strings: where they agree, and where not. */
export function pieces(hex: string, other: string): { text: string; same: boolean }[] {
  const out: { text: string; same: boolean }[] = [];
  for (let n = 0; n < hex.length; n++) {
    const same = hex[n] === other[n], last = out.at(-1);
    if (last?.same === same) last.text += hex[n];
    else out.push({ text: hex[n]!, same });
  }
  return out;
}

const WIDTH = 64, BEFORE = 8;
/** Where to start showing two long strings so that the first difference is in sight. */
export function windowOf(a: string, b: string): number {
  const longest = Math.max(a.length, b.length);
  if (longest <= WIDTH) return 0;
  let first = 0;
  while (first < longest && a[first] === b[first]) first++;
  return first < WIDTH - BEFORE || first === longest ? 0 : Math.min(first - BEFORE, longest - WIDTH);
}
