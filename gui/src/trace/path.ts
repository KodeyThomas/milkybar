import { count, flag, list, nullable, one, record, text, type Of, type Shape } from './shape.ts';

const MANY = 1 << 24, name = text(4_096);

/** A stack word in hex, without leading zeros. */
const word: Shape<string> = {
  read(value, at) {
    if (typeof value === 'string' && /^(?:0|[1-9a-f][0-9a-f]{0,63})$/.test(value)) return value;
    throw new Error(`${at} must be a word in hex without leading zeros.`);
  },
  schema: { type: 'string', pattern: '^(?:0|[1-9a-f][0-9a-f]{0,63})$' },
};

/** Where code comes from. The offsets count UTF-8 bytes. */
const place = record({ file: count, line: count, start: count, end: count });

/**
 * A call takes `pops` words from the caller. The lowest `takes` of them start the stack of the callee,
 * in the same order. A return gives the caller the lowest `gives` words of the callee.
 */
const routine = record({ name, pops: count, takes: count, gives: count, place: nullable(count) });

/** What an instruction does to the stack, and its fixed cost. Each mode of a precompile is its own operation. */
const operation = record({
  name,
  kind: one('push', 'dup', 'swap', 'call', 'return', 'jump', 'branch', 'crypto', 'memory', 'arithmetic', 'end', 'other'),
  pops: count,
  gives: count,
  gas: count,
});

/**
 * The code of one artifact, as far as a path ran it. The last five lists have one item for each
 * instruction: its offset, its operation, its argument, its routine, and one more than its place, or
 * 0 for code that the compiler made. The argument is the word of a push, the depth of a dup or swap
 * and the routine of a call, or else 0.
 */
export const code = record({
  words: list(word, MANY),
  routines: list(routine, MANY),
  operations: list(operation, 1_024),
  places: list(place, MANY),
  pc: list(count, MANY),
  op: list(count, MANY),
  arg: list(count, MANY),
  of: list(count, MANY),
  at: list(count, MANY),
});

/**
 * Instructions that belong together. Blocks follow one another without gaps. `ran` counts the
 * instructions and `kept` those in this file, from the first. `binding` is what is drawn, encoded,
 * decoded or computed. `check` is the assertion that is evaluated.
 */
const block = record({
  kind: one('enter', 'load', 'save', 'draw', 'encode', 'decode', 'compute', 'check', 'other'),
  place: nullable(count),
  binding: nullable(count),
  check: nullable(count),
  ran: count,
  kept: count,
  gas: count,
});

/** The stacks before a kept instruction, the outermost call first and each from its bottom, and how many results came before. */
const mark = record({ at: count, results: count, frames: list(list(count, 65_536), 4_096) });

/**
 * What a call of a role's code executed. `runs` has pairs: an instruction of the code, and how many
 * are kept from there in a row. A word is an index into those of the code and, after them, `words`.
 * `results` has what the operations gave, bottom first, except push, dup, swap, call and return, whose
 * effect follows from the code. The last instruction has none if it `stopped`. There is a mark at the
 * first kept instruction of each block, and at least every 4,096. `extra` has pairs: a kept
 * instruction and its gas beyond the fixed cost.
 */
export const path = record({
  runs: list(count, MANY),
  words: list(word, MANY),
  results: list(count, MANY),
  marks: list(mark, MANY),
  blocks: list(block, MANY),
  extra: list(count, MANY),
  stopped: flag,
  /** The memory that a cryptographic operation wrote. Its result is there, not on the stack. */
  writes: list(record({ at: count, offset: count, words: list(count, 65_536) }), MANY),
  /** Words that equal a part of what the role holds. `part` is such as the coordinate `x`. */
  names: list(record({ word: count, binding: count, part: nullable(name) }), MANY),
});

/**
 * How an entry ran. The path is an item of `paths`. `against` compares it with the same entry of the
 * honest run, which has the same session, role and symbol. It is null if there is no such entry.
 * `parts` is the kept instruction from which the two run different code; nothing after it is compared.
 * `differs` has the blocks in which a stack differs: in how many instructions, and in what share of
 * each 24th of the block, in percent.
 */
export const detail = record({
  code: count,
  path: count,
  against: nullable(record({
    parts: nullable(count),
    differs: list(record({ block: count, instructions: count, share: list(count, 24) }), MANY),
  })),
});

export type Code = Of<typeof code>;
export type Path = Of<typeof path>;
export type Block = Path['blocks'][number];
export type Operation = Code['operations'][number];
export type Detail = Of<typeof detail>;
