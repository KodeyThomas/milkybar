import type { Action, Alter, Entry, Session, Span, Trace, Value } from '../trace/format.ts';

/** A value's colour: one of the six in the design, or none once they are used up. */
export type Ink = 'R' | 'c' | 's' | 'X' | 'x' | 'k' | null;

/** One stop when stepping by message. */
export type Stop =
  | { kind: 'start' }
  | { kind: 'arrive' | 'lost'; message: number }
  | { kind: 'check'; check: number }
  | { kind: 'compute'; role: number; bindings: number[] }
  | { kind: 'verify' };

export type Row =
  | { kind: 'own'; phase: number; left: number | null; right: number | null }
  | { kind: 'message'; phase: number; message: number; left: number; right: number };

export const nameOf = (t: Trace, binding: number) => t.bindings[binding]!.name;
export const sentName = (t: Trace, message: number) => nameOf(t, t.messages[message]!.sender);
export const onWire = (t: Trace, message: number) => t.messages[message]!.alter !== null;
export const wires = (t: Trace) => t.messages.flatMap((m, n) => m.alter === null ? [] : [n]);
export const sameValue = (a: Value | undefined, b: Value | undefined) => a !== undefined && b !== undefined && 'hex' in a && 'hex' in b ? a.hex === b.hex : null;

/** Sent values get a colour first, in order, then known ones and then secrets. */
export function inksOf(t: Trace): Ink[] {
  const inks: Ink[] = t.bindings.map(() => null), free = new Set<Ink>(['R', 'c', 's', 'X', 'x', 'k']);
  const give = (binding: number, ...wanted: Ink[]) => {
    if (inks[binding]) return;
    const ink = wanted.find(i => free.has(i)) ?? null;
    free.delete(ink);
    inks[binding] = ink;
  };
  const has = (origin: string) => t.bindings.some(b => b.origin === origin);
  const reserved = new Set<Ink>([...has('public') ? ['X' as const] : [], ...has('secret') ? ['x' as const] : [], ...has('nonce') ? ['k' as const] : []]);
  const spare = (['R', 'c', 's', 'X', 'x', 'k'] as const).filter(i => !reserved.has(i));
  for (const m of wires(t)) give(t.messages[m]!.sender, ...spare);
  t.bindings.forEach((b, n) => { if (b.origin === 'public') give(n, 'X'); });
  t.bindings.forEach((b, n) => { if (b.origin === 'nonce') give(n, 'k'); });
  t.bindings.forEach((b, n) => { if (b.origin === 'secret') give(n, 'x', 'k'); });
  for (const m of t.messages) inks[m.receiver] = inks[m.sender]!;
  return inks;
}

/** Orders places in one file. A file without offsets has only lines. */
const place = (span: Span | null) => span?.start ?? span?.line ?? 0;

/** The rows of the message view: what each role has of its own, and what goes between them. */
export function rowsOf(t: Trace): Row[] {
  const rows: Row[] = [];
  const received = new Set(t.messages.map(m => m.receiver));
  t.phases.forEach((_, phase) => {
    const messages = t.messages.flatMap((m, n) => m.phase === phase ? [n] : []);
    const shown = new Set(messages.map(n => t.messages[n]!.sender));
    const items = [
      ...t.bindings.flatMap((b, n) => b.phase === phase && !received.has(n) && !shown.has(n) ? [{ at: place(b.span), message: false, n }] : []),
      ...messages.map(n => ({ at: t.messages[n]!.alter ? place(t.messages[n]!.span) : place(t.bindings[t.messages[n]!.sender]!.span), message: true, n })),
    ].sort((a, b) => a.at - b.at);
    for (const { message, n } of items) {
      if (message) { rows.push({ kind: 'message', phase, message: n, left: Math.min(...ends(t, n)), right: Math.max(...ends(t, n)) }); continue; }
      const side = t.bindings[n]!.role === 0 ? 'left' : 'right', last = rows[rows.length - 1];
      if (t.roles.length === 2 && last?.kind === 'own' && last.phase === phase && last[side] === null) last[side] = n;
      else rows.push({ kind: 'own', phase, left: side === 'left' ? n : null, right: side === 'right' ? n : null });
    }
  });
  return rows;
}
const ends = (t: Trace, message: number) => [t.bindings[t.messages[message]!.sender]!.role, t.bindings[t.messages[message]!.receiver]!.role] as const;
export const senderRole = (t: Trace, message: number) => ends(t, message)[0];
export const receiverRole = (t: Trace, message: number) => ends(t, message)[1];

export interface Play {
  session: Session;
  entries: Entry[];
  stops: Stop[];
  /** How many entries have run at each stop. */
  ran: number[];
  /** By binding, the stop from which its role holds it, and its value. */
  held: Map<number, { from: number; value: Value }>;
}

/** Puts what happened in one session in order. */
export function playOf(t: Trace, run: number, at: number): Play {
  const { setup, sessions } = t.runs[run]!, session = sessions[at]!, entries = [...setup, ...session.entries];
  const stops: Stop[] = [{ kind: 'start' }], ran = [0], held: Play['held'] = new Map(), told = new Set<number>();
  const stop = (s: Stop, done: number) => { stops.push(s); ran.push(done); };
  const hold = (binding: number, value: Value) => { if (!held.has(binding)) held.set(binding, { from: stops.length - 1, value }); };
  const pass = (message: number, done: number) => {
    if (told.has(message)) return;
    told.add(message);
    const { delivered } = session.transfers[message]!;
    stop({ kind: delivered ? 'arrive' : 'lost', message }, done);
    if (delivered) hold(t.messages[message]!.receiver, delivered);
  };
  const place = (check: number) => {
    const { role, phase } = t.checks[check]!, fits = entries.flatMap((e, n) => e.role === role && e.phase === phase ? [n] : []);
    return session.checks[check] === 'fails' ? fits.find(n => entries[n]!.ended !== 'ok') ?? fits.at(-1) : fits.at(-1);
  };
  const checks = t.checks.flatMap((_, n) => session.checks[n] === 'not_run' ? [] : [{ n, entry: place(n) }]);
  entries.forEach((entry, n) => {
    for (const m of entry.receives) pass(m, n);
    for (const c of checks) if (c.entry === n) stop({ kind: 'check', check: c.n }, n + 1);
    const own = entry.binds.filter(b => !entry.receives.some(m => t.messages[m]!.receiver === b.binding));
    if (entry.role === null) { if (!checks.some(c => c.entry === n)) stop({ kind: 'verify' }, n + 1); return; }
    const first = stops.length;
    entry.sends.forEach(m => pass(m, n + 1));
    if (own.length && stops.length === first) stop({ kind: 'compute', role: entry.role, bindings: own.map(b => b.binding) }, n + 1);
    for (const b of own) {
      if (held.has(b.binding)) continue;
      // What a role sent is public, whatever the label of its own copy.
      const sent = entry.sends.find(m => t.messages[m]!.sender === b.binding), open = sent === undefined ? null : session.transfers[sent]!.sent;
      held.set(b.binding, { from: Math.min(first, stops.length - 1), value: open ?? b.value });
    }
  });
  // What runs after the last stop, such as reading its message, belongs to it.
  ran[ran.length - 1] = entries.length;
  return { session, entries, stops, ran, held };
}

export type Tone = 'ok' | 'bad' | 'warn' | '';
export type Group = 'attack' | 'unnoticed' | 'rejected' | 'waiting' | 'stopped' | 'honest';

export const changed = (session: Session) => session.transfers.filter(x => x.action.kind !== 'deliver');

export function groupOf(t: Trace, n: number): Group {
  const { goals, run, moves } = t.cases[n]!, { sessions } = t.runs[run]!, results = sessions.flatMap(s => s.outcomes.map(o => o.result)), verify = sessions.map(s => s.verify?.result);
  if (goals.length) return 'attack';
  if (moves?.length === 0) return 'honest';
  if (results.some(r => r === 'trapped' || r === 'exhausted') || verify.some(r => r === 'trapped' || r === 'exhausted')) return 'stopped';
  // The check across roles exists only here. If it alone fails, no role of a real run noticed.
  if (results.includes('rejected')) return 'rejected';
  return results.includes('waiting') ? 'waiting' : 'unnoticed';
}

/** The roles that rejected. */
export function rejecters(t: Trace, session: Session) {
  return session.outcomes.flatMap((o, n) => o.result === 'rejected' ? [t.roles[n]!] : []);
}

/** Marks a name in a sentence, so that it is drawn in its colour. No text of a trace has this character. */
export const marked = (name: string) => `\u0001${name}\u0001`;
export const plain = (text: string) => text.replaceAll('\u0001', '');

/** What a goal is about, in a word or two. A `forward` goal lets the secrets of the roles leak afterwards. */
export function goalKind(text: string): string {
  const [kind = '', , when] = text.split(' ');
  return kind === 'secrecy' && when === 'forward' ? 'forward secrecy' : kind === 'secrecy' && when === 'healing' ? 'secrecy after healing' : kind.replace('_', ' ');
}
/** The first session in which the attacker did something, or null. */
export function busySession(t: Trace, n: number): number | null {
  const at = t.runs[t.cases[n]!.run]!.sessions.findIndex(s => changed(s).length);
  return at < 0 ? null : at;
}
export const untouched = (t: Trace, n: number) => t.runs[t.cases[n]!.run]!.sessions.every(s => !changed(s).length);
export const capital = (text: string) => text.slice(0, 1).toUpperCase() + text.slice(1);

export function verdictOf(t: Trace, n: number): { text: string; tone: Tone; short: string } {
  const { goals, run } = t.cases[n]!, sessions = t.runs[run]!.sessions;
  switch (groupOf(t, n)) {
    case 'attack': return { text: `${capital(goalKind(t.goals[goals[0]!]!.text))} violated`, tone: 'bad', short: 'attack' };
    case 'rejected': return { text: 'Change rejected', tone: 'ok', short: 'rejected' };
    case 'waiting': return { text: 'Never finishes', tone: 'warn', short: 'stops' };
    case 'stopped': return { text: 'Stopped by the machine', tone: 'warn', short: 'stopped' };
    case 'unnoticed': return { text: 'Change not noticed', tone: '', short: 'not noticed' };
    case 'honest': {
      const fine = sessions.every(s => s.outcomes.every(o => o.result === 'accepted' || o.result === 'finished') && (s.verify === null || s.verify.result === 'passed'));
      const accepted = sessions.some(s => s.outcomes.some(o => o.result === 'accepted'));
      return fine ? { text: accepted ? 'Accepted' : 'Finished', tone: 'ok', short: accepted ? 'accepted' : 'finished' } : { text: 'Fails without an attacker', tone: 'bad', short: 'fails' };
    }
  }
}

/** What one change does, as the words around the name: "Add" "G to" R. */
export function alterWords(alter: Alter | null, name: string): { verb: string; object: string; done: string; label: string } {
  const part = marked(alter && 'part' in alter && alter.part ? alter.part : name);
  switch (alter?.kind) {
    case 'add_generator': return { verb: 'add', object: `${marked(alter.generator)} to ${part}`, done: `added ${marked(alter.generator)} to ${part}`, label: `Add ${alter.generator}` };
    case 'add_one': return { verb: 'add', object: `1 to ${part}`, done: `added 1 to ${part}`, label: 'Add 1' };
    case 'flip_bit': return { verb: 'flip', object: `a bit of ${part}`, done: `flipped a bit of ${part}`, label: 'Flip a bit' };
    case 'negate': return { verb: 'negate', object: part, done: `negated ${part}`, label: 'Negate' };
    case 'other_variant': return { verb: 'change', object: `the variant of ${part}`, done: `changed the variant of ${part}`, label: 'Other variant' };
    case 'other_length': return { verb: 'change', object: `the length of ${part}`, done: `changed the length of ${part}`, label: 'Other length' };
    default: return { verb: 'change', object: part, done: `changed ${part}`, label: 'Alter' };
  }
}

export function actionWords(t: Trace, message: number, action: Action) {
  const bare = sentName(t, message), name = marked(bare);
  switch (action.kind) {
    case 'alter': return alterWords(t.messages[message]!.alter, bare);
    case 'drop': return { verb: 'drop', object: name, done: `dropped ${name}`, label: 'Drop' };
    case 'choose': return { verb: 'replace', object: name, done: `replaced ${name} with a value of its own`, label: 'Own value' };
    case 'identity': return { verb: 'replace', object: `${name} with the identity`, done: `replaced ${name} with the identity`, label: 'Identity' };
    case 'replay': return { verb: 'replay', object: `${name} from session ${action.session}`, done: `replayed ${name} from session ${action.session}`, label: 'Replay' };
    case 'derive': return { verb: 'replace', object: `${name} with ${action.text ?? 'a derived value'}`, done: `replaced ${name} with ${action.text ?? 'a value that it derived'}`, label: 'Derived' };
    case 'deliver': return { verb: 'deliver', object: name, done: `delivered ${name}`, label: 'Deliver' };
  }
}

export const titleOf = (t: Trace, n: number) => plain(markedTitle(t, n));
export function markedTitle(t: Trace, n: number): string {
  const said: { verb: string; object: string }[] = [], seen = new Set<string>();
  for (const session of t.runs[t.cases[n]!.run]!.sessions) for (const x of changed(session)) {
    const words = actionWords(t, x.message, x.action), key = words.verb + words.object;
    if (!seen.has(key)) { seen.add(key); said.push(words); }
  }
  if (!said.length) return t.cases[n]!.goals.length ? 'No message changed' : 'Honest run';
  return capital(said.map((w, i) => i && said[i - 1]!.verb === w.verb ? w.object : `${w.verb} ${w.object}`).join(', '));
}

/** Whether a role keeps this value to itself: it is secret, and the role did not send it here. */
export const keptSecret = (t: Trace, session: Session, binding: number) =>
  t.bindings[binding]!.secret && !session.transfers.some(x => x.sent !== null && t.messages[x.message]!.sender === binding);

/** The cases that the sidebar lists: attacks, one change at a time, and the honest run. */
export function listed(t: Trace): { group: Group; title: string; cases: number[] }[] {
  const by = new Map<Group, number[]>();
  t.cases.forEach((c, n) => { if (c.moves === null || c.moves.length < 2) by.set(groupOf(t, n), [...by.get(groupOf(t, n)) ?? [], n]); });
  // In the order of the messages, however the trace has them.
  const order = [...new Set(wires(t).map(m => sentName(t, m)))], place = (n: number) => order.indexOf(t.cases[n]!.moves?.[0]?.name ?? '');
  for (const cases of by.values()) cases.sort((a, b) => place(a) - place(b));
  const who = new Set((by.get('rejected') ?? []).flatMap(n => t.runs[t.cases[n]!.run]!.sessions.flatMap(s => rejecters(t, s))));
  const titles: { [K in Group]: string } = { attack: 'Found by scan', unnoticed: 'No role notices', rejected: who.size === 1 ? `${[...who][0]} rejects` : 'Rejected', waiting: 'Never finishes', stopped: 'Stopped by the machine', honest: 'Unchanged' };
  return (['attack', 'unnoticed', 'rejected', 'waiting', 'stopped', 'honest'] as const).flatMap(group => by.has(group) ? [{ group, title: titles[group], cases: by.get(group)! }] : []);
}

const TAKEN = new Set('bfgijktxy');
/** A key for each name on the wire: a letter of the name that no other control uses, or else any free one. */
export function keysOf(t: Trace): Map<string, string> {
  const keys = new Map<string, string>(), used = new Set(TAKEN);
  for (const m of wires(t)) {
    const name = sentName(t, m);
    if (keys.has(name)) continue;
    const key = [...name.toLowerCase(), ...'abcdefghijklmnopqrstuvwxyz'].find(c => /[a-z]/.test(c) && !used.has(c));
    if (key) { used.add(key); keys.set(name, key); }
  }
  return keys;
}

export const lineOf = (span: { line: number } | null) => span ? `line ${span.line}` : 'an unknown line';

/** The text of a span, or null if the trace has no source. Offsets count UTF-8 bytes. */
export function sourceOf(t: Trace, span: Pick<Span, 'file' | 'start' | 'end'>): string | null {
  const text = t.files[span.file]!.text;
  return text === null || span.start === null || span.end === null ? null : new TextDecoder().decode(new TextEncoder().encode(text).subarray(span.start, span.end));
}

export function sessionsOf(t: Trace) {
  const counts = new Set(t.threat.sessions.map(s => s.count));
  return counts.size === 1 ? String([...counts][0]) : t.threat.sessions.map(s => `${t.roles[s.role]} ${s.count}`).join(', ') || '1';
}

/**
 * The root file, as a word of a command. Shells quote in different ways, and a trace may come from
 * anybody, so a path with more than letters, digits, spaces and `_./-` is not put into a command.
 */
export function fileWord(t: Trace): string {
  const { path } = t.files[0]!;
  if (!/^[\p{L}\p{M}\p{N}_./ -]+$/u.test(path)) return 'FILE.mb';
  const file = path.startsWith('-') ? `./${path}` : path;
  return file.includes(' ') ? `'${file}'` : file;
}

/** The flags that make these changes. A name that the language does not allow becomes `NAME`. */
export const flagsOf = (moves: { name: string; move: 'alter' | 'drop' }[]) =>
  moves.map(m => ` --${m.move === 'alter' ? 'tamper' : 'drop'} ${/^[\p{L}\p{M}\p{N}_]+$/u.test(m.name) ? m.name : 'NAME'}`).join('');

export function commandOf(t: Trace, n: number): string {
  const { moves } = t.cases[n]!;
  return moves === null ? `milkybar scan ${fileWord(t)}` : `milkybar run ${fileWord(t)}${flagsOf(moves)}`;
}
