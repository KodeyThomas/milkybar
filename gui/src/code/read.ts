import type { Trace } from '../trace/format.ts';
import type { Block, Operation } from '../trace/path.ts';
import { nameOf, type Play } from '../state/model.ts';
import { ranOf, speaks, type Place, type Ran } from '../state/place.ts';
import { wordsOf } from '../timeline/blocks.ts';
import { replayOf, type Replay } from './replay.ts';

const replays = new WeakMap<Ran, Replay>();
export function replayFor(ran: Ran): Replay {
  let known = replays.get(ran);
  if (!known) replays.set(ran, known = replayOf(ran.code, ran.path));
  return known;
}

export const shortWord = (hex: string) => hex.length > 10 ? `${hex.padStart(64, '0').slice(0, 6)}…${hex.slice(-4)}` : `0x${hex}`;

/** Constants that say more by name. The groups are those of milkybar-core. */
export const KNOWN: { [hex: string]: string } = {
  ['f'.repeat(64)]: 'all ones',
  '7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffed': 'Ristretto255 field',
  '1000000000000000000000000000000014def9dea2f79cd65812631a5cf5d3ed': 'Ristretto255 order',
  'fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f': 'Secp256k1 field',
  'fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141': 'Secp256k1 order',
};
export const COMPARES = /^(EQ|S?LT|S?GT|ISZERO)$/;
/** The name of a routine for a reader. The compiler wraps each entry in a routine of its own. */
export const routineName = (name: string) => name.startsWith('<entry ') ? 'the entry' : name;

export interface Named { hex: string; text: string; binding: number | null; part: string | null }
const names = new WeakMap<Ran, Map<number, { binding: number; part: string | null }>>();
/** A word and the binding of the role that it equals a part of, if there is one. */
export function wordOf(ran: Ran, index: number): Named {
  let known = names.get(ran);
  if (!known) names.set(ran, known = new Map(ran.path.names.map(n => [n.word, n])));
  const hex = replayFor(ran).word(index), found = known.get(index);
  return { hex, text: shortWord(hex), binding: found?.binding ?? null, part: found?.part ?? null };
}

/** How many words an operation takes from the stack, or looks at. */
export function takesOf(ran: Ran, step: number, height: number): number {
  const r = replayFor(ran), op = r.operation(step), row = r.row(step);
  switch (op.kind) {
    case 'call': return ran.code.routines[ran.code.arg[row]!]!.pops;
    case 'dup': return 1;
    case 'swap': return ran.code.arg[row]! + 1;
    case 'return': return height;
    default: return op.pops;
  }
}

/**
 * What an operand of a cryptographic operation points to: the word that this block last stored there.
 * Null if the block did not store one, because then it is not known.
 */
export function pointedAt(ran: Ran, block: number, step: number, address: number): Named | null {
  const r = replayFor(ran), { depth } = r.stack(step);
  for (let k = step - 1, low = Math.max(ran.starts[block]!, step - 512); k >= low; k--) {
    const { name } = r.operation(k);
    if (name !== 'MSTORE' && name !== 'MCOPY') continue;
    const { words, depth: at } = r.stack(k), top = (n: number) => r.word(words[words.length - 1 - n]!);
    if (at !== depth) continue;
    if (top(0) === r.word(address)) return name === 'MSTORE' ? wordOf(ran, words[words.length - 2]!) : pointedAt(ran, block, k, words[words.length - 2]!);
  }
  return null;
}

/** Whether the instruction after `step` is in the file and follows it. */
const follows = (ran: Ran, block: number, step: number) => step + 1 < ran.starts[block + 1]! || (ran.path.blocks[block]!.kept === ran.path.blocks[block]!.ran && step + 1 < ran.starts.at(-1)!);
export const branched = (ran: Ran, step: number) => { const r = replayFor(ran); return ran.code.pc[r.row(step + 1)] !== ran.code.pc[r.row(step)]! + 5; };

export type Note = { kind: 'text' | 'strong' | 'bad' | 'words'; text: string } | { kind: 'word'; before: string; word: Named } | null;

/** What stands beside an instruction. A result is told only once it is there. */
export function noteOf(t: Trace, ran: Ran, block: number, step: number, future: boolean, changed?: ReadonlySet<string>): Note {
  const r = replayFor(ran), op = r.operation(step), row = r.row(step), b = ran.path.blocks[block]!, more = follows(ran, block, step);
  const hex = (index: number) => `0x${r.word(index)}`;
  if (op.kind === 'push') return { kind: 'text', text: op.name === 'PUSH0' ? '0' : KNOWN[r.word(ran.code.arg[row]!)] ?? shortWord(r.word(ran.code.arg[row]!)) };
  if (op.kind === 'call') return { kind: 'strong', text: ran.code.routines[ran.code.arg[row]!]!.name };
  if (op.kind === 'return') return !more && step + 1 < ran.starts.at(-1)! ? null : { kind: 'text', text: more && step + 1 < r.size ? `back to ${routineName(ran.code.routines[ran.code.of[r.row(step + 1)]!]!.name)}` : 'back to the host' };
  if (op.kind === 'crypto') return speaks(b) ? { kind: 'words', text: wordsOf(t, ran.code, b, changed) } : null;
  if (future) return null;
  if (op.kind === 'branch') {
    if (!more) return null;
    const jumped = branched(ran, step);
    return b.kind !== 'check' ? { kind: 'text', text: jumped ? 'jumps' : 'does not jump' } : null;
  }
  const { words } = r.stack(step), top = (n: number) => words[words.length - 1 - n]!;
  const result = () => { const next = r.stack(step + 1).words; return wordOf(ran, next[next.length - 1]!); };
  if (op.name === 'MSTORE' || op.name === 'MSTORE8') return { kind: 'word', before: `${hex(top(0))} ←`, word: wordOf(ran, top(1)) };
  if (op.name === 'MCOPY') return { kind: 'text', text: `${hex(top(0))} ← ${hex(top(1))}, ${parseInt(r.word(top(2)), 16)} bytes` };
  if (!op.gives || !more) return null;
  if (COMPARES.test(op.name)) return { kind: 'text', text: `→ ${result().hex === '1'}` };
  return { kind: 'word', before: op.name.startsWith('MLOAD') ? `${hex(top(0))} →` : '→', word: result() };
}

const DOES: { [name: string]: string } = {
  ADD: 'Add the top two words.', SUB: 'Top word minus the second word.', MUL: 'Multiply the top two words.', DIV: 'Top word divided by the second word.', MOD: 'Remainder of the top word by the second word.', AND: 'Bitwise and of the top two words.', OR: 'Bitwise or of the top two words.', XOR: 'Bitwise xor of the top two words.', NOT: 'Flip every bit of the top word.',
  SHR: 'Shift the second word right by the top word.', SHL: 'Shift the second word left by the top word.', EQ: 'Give 1 if the top two words are equal, else 0.', LT: 'Give 1 if the top word is less than the second, else 0.', GT: 'Give 1 if the top word is greater than the second, else 0.', ISZERO: 'Give 1 if the top word is 0, else 0.', POP: 'Drop the top word.',
  MLOAD: 'Read one word from memory. The top word is the address.', MLOAD8: 'Read one byte from memory. The top word is the address.', MSTORE: 'Write the second word to memory. The top word is the address.', MSTORE8: 'Write one byte to memory. The top word is the address.', MCOPY: 'Copy bytes inside memory.', JUMP: 'Go on at another place.', JUMPI: 'Jump if the top word is not 0.', JUMPDEST: 'A place that a jump can go to.', STOP: 'End the run.', RETURN: 'End the run and give back bytes from memory.', REVERT: 'Stop and reject.', TRAP: 'Stop. This code cannot run.',
};
const CRYPTO: [RegExp, string][] = [[/^EC_SMUL/, 'Multiply a point by a scalar.'], [/^EC_ADD/, 'Add two points.'], [/^EC_MSM/, 'Multiply several points by scalars and add them.'], [/^F_ADD/, 'Add in the field.'], [/^F_SUB/, 'Subtract in the field.'], [/^F_MUL/, 'Multiply in the field.'], [/^F_SQR/, 'Square in the field.'], [/^F_NEG/, 'Negate in the field.'], [/^F_INV/, 'Invert in the field.'], [/^F_SQRT/, 'Take a square root in the field.'], [/^F_POW/, 'Raise to a power in the field.'], [/^SHA|^KECCAK/, 'Hash one block.']];
/** What an operation does, or null for one that has no words here. The page then shows only its name. */
export function doesOf(op: Operation, argument: number, routine: string, next: string): string | null {
  switch (op.kind) {
    case 'push': return 'Put a constant on the stack.';
    case 'dup': return argument === 1 ? 'Copy the top word.' : `Copy word ${argument - 1} to the top of the stack.`;
    case 'swap': return `Swap the top word with word ${argument}.`;
    case 'call': return `Call ${routine}.`;
    case 'return': return next ? `Return to ${next}.` : 'Return.';
    case 'crypto': return CRYPTO.find(([name]) => name.test(op.name))?.[1] ?? 'A cryptographic operation of the machine.';
    default: return DOES[op.name] ?? null;
  }
}

export const FOLDED: { [K in Block['kind']]: string } = {
  enter: 'The code around the entry.', load: 'Moves bytes from messages and saved state into place.', save: 'Moves values into the saved state and the messages to send.', draw: 'Turns random bytes into a value.', encode: 'Turns a value into the bytes on the wire.', decode: 'Reads a value from its bytes, and rejects bytes that are not one.', compute: 'An operation of the source.', check: 'An assertion.', other: 'Code between two operations of the source.',
};

/** The same entry of the honest run, and the same step in it. Null past the point where the two part. */
export function beside(t: Trace, play: Play, reference: Play, place: Place): { ran: Ran; step: number } | null {
  const e = play.entries[place.entry]!, mine = ranOf(t, play, place.entry), nth = play.entries.slice(0, place.entry).filter(x => x.role === e.role && x.symbol === e.symbol).length;
  const entry = reference.entries.flatMap((x, n) => x.role === e.role && x.symbol === e.symbol ? [n] : [])[nth], ran = entry === undefined ? null : ranOf(t, reference, entry);
  if (!mine || !ran || !mine.detail.against) return null;
  const { parts } = mine.detail.against, step = place.step - mine.starts[place.block]! + (ran.starts[place.block] ?? Infinity);
  return (parts !== null && place.step >= parts) || step >= (ran.starts[place.block + 1] ?? 0) ? null : { ran, step };
}

/** The steps of an entry whose operation, routine or offset has this text, in order. */
export function find(ran: Ran, query: string): number[] {
  const q = query.trim().toLowerCase(), { code, path } = ran;
  if (!q) return [];
  const hits = code.pc.map((pc, n) => code.operations[code.op[n]!]!.name.toLowerCase().includes(q) || code.routines[code.of[n]!]!.name.toLowerCase().includes(q) || pc.toString(16).padStart(4, '0') === q || (code.operations[code.op[n]!]!.kind === 'push' && code.words[code.arg[n]!] === q.replace(/^0x/, '')));
  const out: number[] = [];
  let at = 0;
  for (let n = 0; n < path.runs.length; n += 2) { for (let k = 0; k < path.runs[n + 1]!; k++) if (hits[path.runs[n]! + k]) out.push(at + k); at += path.runs[n + 1]!; }
  return out;
}

export interface SourceLine { text: string; start: number }
const sources = new WeakMap<Trace, Map<number, SourceLine[] | null>>();
/** The lines of a file with the byte at which each starts, or null if the trace has no text. */
export function linesOf(t: Trace, file: number): SourceLine[] | null {
  let known = sources.get(t);
  if (!known) sources.set(t, known = new Map());
  if (known.has(file)) return known.get(file)!;
  const text = t.files[file]?.text ?? null, size = (s: string) => new TextEncoder().encode(s).length;
  let start = 0;
  const lines = text === null ? null : text.replace(/\n$/, '').split('\n').map(line => { const out = { text: line, start }; start += size(line) + 1; return out; });
  known.set(file, lines);
  return lines;
}
/** Where in a line of text a byte of the file is. */
export function columnOf(line: SourceLine, byte: number): number {
  const want = byte - line.start;
  if (want <= 0) return 0;
  return new TextDecoder().decode(new TextEncoder().encode(line.text).subarray(0, want)).length;
}
export const partName = (t: Trace, w: Named, changed?: ReadonlySet<string>) => w.binding === null ? '' : `${nameOf(t, w.binding)}${changed?.has(nameOf(t, w.binding)) ? '′' : ''}${w.part ? ` ${w.part}` : ''}`;
