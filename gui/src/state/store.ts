import type { Trace } from '../trace/format.ts';
import { changed, listed, playOf, sentName, wires } from './model.ts';

export type Move = 'deliver' | 'alter' | 'drop';
export interface Changes { [name: string]: Exclude<Move, 'deliver'> }

export interface State {
  case: number;
  session: number;
  at: number;
  playing: boolean;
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
  | { do: 'step'; by: 1 | -1 }
  | { do: 'go'; at: number }
  | { do: 'first' | 'last' | 'play' | 'pause' | 'tick' | 'theme' | 'explain' | 'close' }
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

export const lastStop = (t: Trace, s: State) => playOf(t, t.cases[s.case]!.run, s.session).stops.length - 1;

/** The session in which an attack changes something, or else the first. */
const busiest = (t: Trace, n: number) => Math.max(0, t.runs[t.cases[n]!.run]!.sessions.findIndex(s => changed(s).length > 0));

export function initial(t: Trace, theme: State['theme'] = 'dark'): State {
  const attack = t.cases.findIndex(c => c.goals.length > 0), n = Math.max(0, attack);
  const state: State = { case: n, session: busiest(t, n), at: 0, playing: false, theme, side: true, pin: false, explain: true, over: null, goal: null, missing: null };
  return { ...state, at: lastStop(t, state) };
}

const KEEPS_GOAL = new Set<Act['do']>(['theme', 'side', 'explain', 'over', 'close', 'tick']);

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
  const ended = s.at >= lastStop(t, s), next: State = { ...s, ...found, missing: null, playing: false };
  return { ...next, at: ended ? lastStop(t, next) : Math.min(s.at, lastStop(t, next)) };
}

export function reduce(t: Trace, state: State, act: Act): State {
  const s = state.goal === null || KEEPS_GOAL.has(act.do) ? state : { ...state, goal: null };
  const end = () => lastStop(t, s);
  switch (act.do) {
    case 'open': { const next: State = { ...s, case: act.case, session: busiest(t, act.case), playing: false, missing: null, over: null }; return { ...next, at: lastStop(t, next) }; }
    case 'session': { const next: State = { ...s, session: act.session, playing: false }; return { ...next, at: lastStop(t, next) }; }
    case 'step': return { ...s, missing: null, playing: false, at: Math.min(end(), Math.max(0, s.at + act.by)) };
    case 'go': return { ...s, missing: null, playing: false, at: Math.min(end(), Math.max(0, act.at)) };
    case 'first': return { ...s, playing: false, at: 0 };
    case 'last': return { ...s, playing: false, at: end() };
    case 'play': return { ...s, playing: true, at: s.at >= end() ? 0 : s.at };
    case 'pause': return { ...s, playing: false };
    case 'tick': { if (!s.playing) return s; const at = Math.min(end(), s.at + 1); return { ...s, at, playing: at < end() }; }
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
