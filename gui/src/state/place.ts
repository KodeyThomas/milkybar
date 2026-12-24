import { parsePath, type Trace } from '../trace/format.ts';
import type { Block, Code, Detail, Path } from '../trace/path.ts';
import { lastAtMost } from '../code/replay.ts';
import type { Play } from './model.ts';

export type Unit = 'message' | 'line' | 'operation' | 'instruction';
export type Fine = Exclude<Unit, 'message'>;

/** Where a run is inside the code of one entry. A block is one step until it is entered: then it is `inside`. */
export interface Place { entry: number; block: number; step: number; inside: boolean }

export interface Ran {
  code: Code;
  path: Path;
  detail: Detail;
  /** The first kept instruction of each block, and after them how many there are. */
  starts: number[];
}

/** What an entry ran, or null if the trace does not have it. */
export function ranOf(t: Trace, play: Play, entry: number): Ran | null {
  const detail = play.entries[entry]?.detail;
  if (!detail) return null;
  const path = parsePath(t, detail.path), known = made.get(detail);
  if (known) return known;
  const starts = [0];
  for (const b of path.blocks) starts.push(starts.at(-1)! + b.kept);
  const ran = { code: t.codes[detail.code]!, path, detail, starts };
  made.set(detail, ran);
  return ran;
}
const made = new WeakMap<Detail, Ran>();

export const hasCode = (t: Trace) => t.paths.length > 0;
/** Whether a block does something that the source says, unlike the moving of bytes between places. */
export const speaks = ({ kind }: Block) => kind === 'draw' || kind === 'encode' || kind === 'decode' || kind === 'compute' || kind === 'check';

/** The instruction that a block is for: the branch of an assertion, or else its last cryptographic one. */
function heart({ code, path, starts }: Ran, block: number): number {
  const runs = path.runs, first = starts[block]!, end = starts[block + 1]!, checks = path.blocks[block]!.kind === 'check';
  let at = 0, crypto = first, branch = -1;
  for (let n = 0; n < runs.length && at < end; n += 2) {
    const row = runs[n]!, length = runs[n + 1]!;
    for (let k = Math.max(0, first - at); k < length && at + k < end; k++) {
      const { kind } = code.operations[code.op[row + k]!]!;
      if (kind === 'crypto') crypto = at + k; else if (kind === 'branch' && checks) branch = at + k;
    }
    at += length;
  }
  return branch < 0 ? crypto : branch;
}

export function land(ran: Ran, entry: number, block: number): Place {
  const b = ran.path.blocks[block]!;
  return { entry, block, step: b.kind === 'compute' || b.kind === 'check' ? heart(ran, block) : ran.starts[block]!, inside: b.kind === 'compute' || b.kind === 'check' };
}

/** The places at which stepping by line or by operation stops. */
export function placesOf(t: Trace, play: Play, unit: 'line' | 'operation'): Place[] {
  let known = stops.get(play);
  if (!known) stops.set(play, known = {});
  return known[unit] ??= play.entries.flatMap((_, entry) => {
    const ran = ranOf(t, play, entry);
    if (!ran) return [];
    const out: Place[] = [], lines: (number | null)[] = [];
    ran.path.blocks.forEach((b, block) => {
      if (!speaks(b) || !b.kept) return;
      const line = b.place === null ? null : ran.code.places[b.place]!.line;
      // A line is one step, and stops where its last operation is.
      if (unit === 'line' && line !== null && lines.at(-1) === line) out[out.length - 1] = land(ran, entry, block);
      else { out.push(land(ran, entry, block)); lines.push(line); }
    });
    return out;
  });
}
const stops = new WeakMap<Play, { line?: Place[]; operation?: Place[] }>();

export const comparePlaces = (a: Place, b: Place) => a.entry - b.entry || a.block - b.block || Number(a.inside) - Number(b.inside) || a.step - b.step;

/** The place that belongs to a stop: the last thing of its entry that the source says. */
export function placeAt(t: Trace, play: Play, at: number): Place | null {
  const stop = play.stops[at]!, entry = stop.kind === 'arrive' && play.ran[at]! < play.entries.length && play.entries[play.ran[at]!]!.receives.includes(stop.message) ? play.ran[at]! : play.ran[at]! - 1;
  if (at === 0 || entry < 0) return null;
  const ran = ranOf(t, play, entry);
  if (!ran) return null;
  const about = ran.path.blocks.findLastIndex(b => stop.kind === 'check' ? b.kind === 'check' && b.check === stop.check : 'message' in stop && b.binding !== null && (b.binding === t.messages[stop.message]!.receiver || b.binding === t.messages[stop.message]!.sender));
  const block = about >= 0 ? about : ran.path.blocks.findLastIndex(speaks);
  return land(ran, entry, Math.max(0, block));
}

/** The last stop that a place has behind it. */
export const stopBefore = (play: Play, { entry }: Place) => Math.max(0, lastAtMost(play.ran, entry));

/** One step from a place, or null at either end. */
export function stepFrom(t: Trace, play: Play, from: Place | null, by: 1 | -1, unit: Fine): Place | null {
  if (unit !== 'instruction') {
    const all = placesOf(t, play, unit);
    if (!from) return by > 0 ? all[0] ?? null : null;
    return (by > 0 ? all.find(p => comparePlaces(p, from) > 0) : all.findLast(p => comparePlaces(p, from) < 0)) ?? null;
  }
  const enter = (entry: number, block: number, last: boolean): Place | null => {
    for (let e = entry, b = block; e >= 0 && e < play.entries.length; e += by, b = by > 0 ? 0 : Infinity) {
      const ran = ranOf(t, play, e);
      if (!ran) continue;
      for (let n = Math.min(b, ran.path.blocks.length - 1); n >= 0 && n < ran.path.blocks.length; n += by) {
        if (!ran.path.blocks[n]!.ran) continue;
        const inside = speaks(ran.path.blocks[n]!) && ran.path.blocks[n]!.kept > 0;
        return { entry: e, block: n, step: inside && last ? ran.starts[n + 1]! - 1 : ran.starts[n]!, inside };
      }
    }
    return null;
  };
  if (!from) return by > 0 ? enter(0, 0, false) : null;
  const ran = ranOf(t, play, from.entry);
  if (from.inside && ran) {
    const step = from.step + by;
    if (step >= ran.starts[from.block]! && step < ran.starts[from.block + 1]!) return { ...from, step };
    if (by < 0 && !speaks(ran.path.blocks[from.block]!)) return { ...from, step: ran.starts[from.block]!, inside: false };
  }
  const block = from.block + by;
  return ran && block >= 0 && block < ran.path.blocks.length ? enter(from.entry, block, by < 0) : enter(from.entry + by, by > 0 ? 0 : Infinity, by < 0);
}
