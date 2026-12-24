import type { Trace } from '../trace/format.ts';
import { changed, commandOf, fileWord, flagsOf, listed, playOf, sentName, wires, type Play } from './model.ts';
import { hasCode, placeAt, ranOf, speaks, stepFrom, stopBefore, type Place, type Unit } from './place.ts';

export type Move = 'deliver' | 'alter' | 'drop';
export interface Changes { [name: string]: Exclude<Move, 'deliver'> }

export type View = 'messages' | 'code' | 'compare';
export interface State {
  case: number;
  session: number;
  /** The stop, when stepping by message. Inside an entry it is the last one before. */
  at: number;
  /** Where the run is inside an entry, or null if it is at the stop. */
  place: Place | null;
  view: View;
  unit: Unit;
  playing: boolean;
  /** How fast Play goes, as a factor. */
  speed: number;
  theme: 'dark' | 'light';
  side: boolean;
  /** The sidebar on a narrow window, where it is closed at first. */
  pin: boolean;
  explain: boolean;
  over: 'palette' | 'help' | null;
  /** A goal to explain instead of the run. */
  goal: number | null;
  /** A mix that the trace has no run of. */
  missing: Changes | null;
}

export type Act =
  | { do: 'open'; case: number }
  | { do: 'session'; session: number }
  | { do: 'step'; by: 1 | -1; times?: number }
  | { do: 'go'; at: number }
  | { do: 'goto'; place: Place }
  | { do: 'view'; view: View }
  | { do: 'unit'; unit: Unit }
  | { do: 'resize'; by: 1 | -1 }
  | { do: 'first' | 'last' | 'play' | 'pause' | 'tick' | 'speed' | 'theme' | 'explain' | 'close' }
  | { do: 'side'; narrow: boolean }
  | { do: 'goal'; goal: number }
  | { do: 'over'; what: 'palette' | 'help' }
  | { do: 'move'; name: string; to: Move }
  | { do: 'cycle'; name: string }
  | { do: 'neighbour'; by: 1 | -1 };

/** What the attacker does to each name in the session on screen, as far as the switches can say it. */
export function changesOf(t: Trace, n: number, session: number): Changes {
  const { moves, run } = t.cases[n]!, out: Changes = {};
  if (moves) for (const m of moves) out[m.name] = m.move;
  else for (const x of changed(t.runs[run]!.sessions[session]!)) if (x.action.kind === 'alter' || x.action.kind === 'drop') out[sentName(t, x.message)] = x.action.kind;
  return out;
}

const same = (a: Changes, b: Changes) => Object.keys(a).length === Object.keys(b).length && Object.entries(a).every(([name, move]) => b[name] === move);

/** The case with these changes. An attack that does the same, in one session only, comes first. */
export function find(t: Trace, wanted: Changes): { case: number; session: number } | null {
  for (const [n, c] of t.cases.entries()) {
    if (c.moves !== null) continue;
    const { sessions } = t.runs[c.run]!, busy = sessions.flatMap((s, i) => changed(s).length ? [i] : []);
    if (busy.length === 1 && changed(sessions[busy[0]!]!).every(x => x.action.kind === 'alter' || x.action.kind === 'drop') && same(changesOf(t, n, busy[0]!), wanted)) return { case: n, session: busy[0]! };
  }
  const n = t.cases.findIndex(c => c.moves !== null && same(Object.fromEntries(c.moves.map(m => [m.name, m.move])), wanted));
  return n < 0 ? null : { case: n, session: 0 };
}

/** Whether a switch does anything: its message is sent, and altering it is possible. */
export function usable(t: Trace, state: State, message: number): boolean {
  const { sent, action } = t.runs[t.cases[state.case]!.run]!.sessions[state.session]!.transfers[message]!;
  return sent !== null || action.kind !== 'deliver';
}

const plays = new WeakMap<Trace, Map<string, Play>>();
/** The run on screen, or the honest one beside it. */
export function playFor(t: Trace, run: number, session: number): Play {
  let known = plays.get(t);
  if (!known) plays.set(t, known = new Map());
  const key = `${run}/${session}`, play = known.get(key) ?? playOf(t, run, session);
  known.set(key, play);
  return play;
}
export const playNow = (t: Trace, s: State) => playFor(t, t.cases[s.case]!.run, s.session);
/** Only Play by message, at its usual speed or slower, moves things. Any other step shows its result at once. */
export const isSlow = (s: State) => s.playing && s.unit === 'message' && s.speed <= 1;
export const lastStop = (t: Trace, s: State) => playNow(t, s).stops.length - 1;
/** Where the code view is: the place, or the one that belongs to the stop. */
export const placeNow = (t: Trace, s: State) => s.place ?? placeAt(t, playNow(t, s), s.at);

/** The session in which an attack changes something, or else the first. */
const busiest = (t: Trace, n: number) => Math.max(0, t.runs[t.cases[n]!.run]!.sessions.findIndex(s => changed(s).length > 0));

export function initial(t: Trace, theme: State['theme'] = 'dark'): State {
  const attack = t.cases.findIndex(c => c.goals.length > 0), n = Math.max(0, attack);
  const state: State = { case: n, session: busiest(t, n), at: 0, place: null, view: 'messages', unit: 'message', playing: false, speed: 1, theme, side: true, pin: false, explain: true, over: null, goal: null, missing: null };
  return { ...state, at: lastStop(t, state) };
}

const KEEPS_GOAL = new Set<Act['do']>(['view', 'theme', 'side', 'explain', 'over', 'close', 'tick', 'speed']);

export const SPEEDS = [.5, 1, 2, 4];
const UNITS: Unit[] = ['message', 'line', 'operation', 'instruction'];
const speaksAt = (t: Trace, s: State, place: Place) => speaks(ranOf(t, playNow(t, s), place.entry)!.path.blocks[place.block]!);

function sized(t: Trace, s: State, unit: Unit): State {
  if (unit !== 'message' && !hasCode(t)) return s;
  return { ...s, unit, place: unit === 'message' ? null : s.place };
}

function moved(t: Trace, s: State, by: 1 | -1): State {
  const end = lastStop(t, s);
  if (s.unit === 'message') return { ...s, place: null, at: Math.min(end, Math.max(0, s.place && by < 0 ? s.at : s.at + by)) };
  const play = playNow(t, s), place = stepFrom(t, play, placeNow(t, s), by, s.unit);
  if (place) return { ...s, place, at: stopBefore(play, place) };
  return { ...s, place: null, at: by > 0 ? end : 0 };
}

function change(t: Trace, s: State, name: string, to: Move): State {
  const { [name]: _, ...rest } = changesOf(t, s.case, s.session), wanted: Changes = to === 'deliver' ? rest : { ...rest, [name]: to };
  let found = find(t, wanted), left = wanted;
  // After a drop, a later message may never be sent. A change to it then has no run of its own.
  for (const m of wires(t).toReversed()) {
    if (found) break;
    const later = sentName(t, m);
    if (later === name) break;
    const { [later]: _gone, ...fewer } = left;
    left = fewer;
    found = find(t, left);
  }
  if (!found) return { ...s, playing: false, explain: true, missing: wanted };
  const ended = s.at >= lastStop(t, s) && !s.place, next: State = { ...s, ...found, place: null, missing: null, playing: false };
  return { ...next, at: ended ? lastStop(t, next) : Math.min(s.at, lastStop(t, next)) };
}

export function reduce(t: Trace, state: State, act: Act): State {
  const s = state.goal === null || KEEPS_GOAL.has(act.do) ? state : { ...state, goal: null };
  const end = () => lastStop(t, s);
  switch (act.do) {
    case 'open': { const next: State = { ...s, case: act.case, place: null, session: busiest(t, act.case), playing: false, missing: null, over: null }; return { ...next, at: lastStop(t, next) }; }
    case 'session': { const next: State = { ...s, session: act.session, place: null, playing: false }; return { ...next, at: lastStop(t, next) }; }
    case 'step': {
      let next = moved(t, s, act.by);
      for (let n = act.times ?? 1; n > 1 && (next.place || (next.at > 0 && next.at < end())); n--) next = moved(t, next, act.by);
      return { ...next, missing: null, playing: false };
    }
    case 'speed': return { ...s, speed: SPEEDS[(SPEEDS.indexOf(s.speed) + 1) % SPEEDS.length]! };
    case 'goto': return { ...s, missing: null, playing: false, place: act.place, at: stopBefore(playNow(t, s), act.place) };
    case 'view': return { ...s, view: act.view };
    case 'unit': return sized(t, s, act.unit);
    case 'resize': {
      const place = placeNow(t, s), kept = place && ranOf(t, playNow(t, s), place.entry)?.path.blocks[place.block]!.kept;
      // The smallest step opens and closes the block that it is on.
      if (s.unit === 'instruction' && place && kept) {
        if (act.by > 0) return place.inside ? s : { ...s, place: { ...place, inside: true } };
        if (place.inside && !speaksAt(t, s, place)) return { ...s, place: { ...place, step: ranOf(t, playNow(t, s), place.entry)!.starts[place.block]!, inside: false } };
      }
      return sized(t, s, UNITS[Math.max(0, Math.min(UNITS.length - 1, UNITS.indexOf(s.unit) + act.by))]!);
    }
    case 'go': return { ...s, missing: null, place: null, playing: false, at: Math.min(end(), Math.max(0, act.at)) };
    case 'first': return { ...s, playing: false, place: null, at: 0 };
    case 'last': return { ...s, playing: false, place: null, at: end() };
    case 'play': return s.at >= end() && !s.place ? { ...s, playing: true, at: 0 } : { ...s, playing: true };
    case 'pause': return { ...s, playing: false };
    case 'tick': { if (!s.playing) return s; const next = moved(t, s, 1); return { ...next, playing: next.place !== null || next.at < end() }; }
    case 'theme': return { ...s, theme: s.theme === 'dark' ? 'light' : 'dark' };
    case 'side': return act.narrow ? { ...s, pin: !s.pin } : { ...s, side: !s.side };
    case 'goal': {
      const attack = t.cases.findIndex(c => c.goals.includes(act.goal));
      return attack < 0 ? { ...s, playing: false, explain: true, goal: act.goal } : reduce(t, s, { do: 'open', case: attack });
    }
    case 'explain': return { ...s, explain: !s.explain };
    case 'over': return { ...s, playing: false, over: act.what };
    case 'close': return { ...s, over: null };
    case 'move': return change(t, s, act.name, act.to);
    case 'cycle': {
      const m = wires(t).find(n => sentName(t, n) === act.name);
      if (m === undefined || !usable(t, s, m)) return s;
      const moves: Move[] = t.messages[m]!.alter?.kind === 'refused' ? ['deliver', 'drop'] : ['deliver', 'alter', 'drop'];
      return change(t, s, act.name, moves[(moves.indexOf(changesOf(t, s.case, s.session)[act.name] ?? 'deliver') + 1) % moves.length]!);
    }
    case 'neighbour': {
      const all = listed(t).flatMap(g => g.cases), now = all.indexOf(s.case);
      return reduce(t, s, { do: 'open', case: all[now < 0 ? 0 : (now + act.by + all.length) % all.length]! });
    }
  }
}

/** The command that the page shows and that `y` copies. */
export function commandNow(t: Trace, s: State): { text: string; note: string } {
  if (!s.missing) return { text: commandOf(t, s.case), note: 'The command draws its own values, so they will differ from these.' };
  const moves = Object.entries(s.missing).map(([name, move]) => ({ name, move }));
  return { text: `milkybar debug ${fileWord(t)}${flagsOf(moves)}`, note: 'It opens a new page.' };
}

export interface Store { get(): State; send(act: Act): void; watch(tell: () => void): () => void }
export function storeOf(t: Trace, start: State): Store {
  let state = start;
  const watchers = new Set<() => void>();
  return {
    get: () => state,
    send(act) { const next = reduce(t, state, act); if (next !== state) { state = next; for (const tell of watchers) tell(); } },
    watch(tell) { watchers.add(tell); return () => { watchers.delete(tell); }; },
  };
}
