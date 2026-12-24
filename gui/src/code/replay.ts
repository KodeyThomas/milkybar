import type { Code, Operation, Path } from '../trace/path.ts';

/** A path that can be read at any kept instruction. Nothing here computes: every result comes from the trace. */
export interface Replay {
  code: Code;
  path: Path;
  /** How many instructions are kept. */
  size: number;
  word(index: number): string;
  /** The instruction of the code that ran at `step`. */
  row(step: number): number;
  operation(step: number): Operation;
  /** The stack of the current call before `step`, from its bottom, and how many calls are around it. */
  stack(step: number): { words: number[]; depth: number };
}

/** The last index whose item is at most `wanted`, in a sorted list. */
export function lastAtMost(sorted: ArrayLike<number>, wanted: number) {
  let low = 0, high = sorted.length - 1;
  while (low < high) { const mid = (low + high + 1) >> 1; if (sorted[mid]! <= wanted) low = mid; else high = mid - 1; }
  return low;
}

export function replayOf(code: Code, path: Path): Replay {
  const starts = new Uint32Array(path.runs.length / 2), marks = path.marks.map(m => m.at);
  let size = 0;
  for (let n = 0; n < starts.length; n++) { starts[n] = size; size += path.runs[2 * n + 1]!; }
  const row = (step: number) => { const run = lastAtMost(starts, step); return path.runs[2 * run]! + step - starts[run]!; };
  const word = (index: number) => index < code.words.length ? code.words[index]! : path.words[index - code.words.length]!;
  let zero = -1;
  const zeroWord = () => { if (zero < 0) { zero = code.words.indexOf('0'); if (zero < 0) zero = code.words.length + path.words.indexOf('0'); } return zero; };

  /** Where the last question was answered, so that the next step costs one instruction. */
  let at = -1, taken = 0, frames: number[][] = [];
  function run() {
    const r = row(at), op = code.operations[code.op[r]!]!, arg = code.arg[r]!, top = frames[frames.length - 1]!;
    switch (op.kind) {
      case 'push': top.push(op.name === 'PUSH0' ? zeroWord() : arg); break;
      case 'dup': top.push(top[top.length - arg]!); break;
      case 'swap': { const a = top.length - 1, b = a - arg, held = top[a]!; top[a] = top[b]!; top[b] = held; break; }
      case 'call': { const { pops, takes } = code.routines[arg]!; frames.push(top.splice(top.length - pops, pops).slice(0, takes)); break; }
      case 'return': if (frames.length > 1) { frames.pop(); frames[frames.length - 1]!.push(...top.slice(0, code.routines[code.of[r]!]!.gives)); } break;
      default:
        if (path.stopped && at === size - 1) break;
        top.length -= op.pops;
        for (let n = 0; n < op.gives; n++) top.push(path.results[taken++]!);
    }
    at++;
  }
  return {
    code, path, size, word, row,
    operation: step => code.operations[code.op[row(step)]!]!,
    stack(step) {
      const mark = path.marks[lastAtMost(marks, step)]!;
      if (at < 0 || at > step || mark.at > at) { at = mark.at; taken = mark.results; frames = mark.frames.map(f => [...f]); }
      while (at < step) run();
      return { words: [...frames[frames.length - 1]!], depth: frames.length - 1 };
    },
  };
}
