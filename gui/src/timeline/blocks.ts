import type { Trace } from '../trace/format.ts';
import type { Block, Code, Detail } from '../trace/path.ts';
import type { Place, Ran } from '../state/place.ts';
import { marked, nameOf, sourceOf } from '../state/model.ts';

/** The 24 parts of a block in which the format gives the share of stacks that differ. */
const PARTS = 24, COLUMN = 3;

/** The first instruction of each block, and after them how many there are. */
export function startsOf(blocks: Pick<Block, 'ran'>[]): number[] {
  const out = [0];
  for (const b of blocks) out.push(out.at(-1)! + b.ran);
  return out;
}

/**
 * Columns of grain for an entry drawn `width` pixels wide: where each is, and how much of the stack
 * comparison under it differs, from 0 to 1. A column takes the largest share that it covers.
 */
export function grainOf(blocks: Pick<Block, 'ran'>[], against: Detail['against'], width: number): [number, number][] {
  const starts = startsOf(blocks), total = starts.at(-1)!, columns = new Float32Array(Math.floor(width / COLUMN));
  if (!total || !columns.length) return [];
  for (const { block, share } of against?.differs ?? []) {
    const from = starts[block]!, each = blocks[block]!.ran / PARTS;
    share.forEach((percent, n) => {
      if (!percent) return;
      const first = Math.floor((from + n * each) / total * columns.length), last = Math.ceil((from + (n + 1) * each) / total * columns.length);
      for (let c = first; c < Math.min(last, columns.length); c++) columns[c] = Math.max(columns[c]!, percent / 100);
    });
  }
  return [...columns].flatMap((v, n) => v > 0 ? [[n * COLUMN, v] as [number, number]] : []);
}

/** How a block is drawn: an operation, a value on its way in or out, or the moving of bytes. */
export const styleOf = ({ kind }: Pick<Block, 'kind'>) => kind === 'compute' || kind === 'check' ? 'math' : kind === 'encode' || kind === 'decode' ? 'wire' : kind === 'draw' ? 'draw' : 'glue';

/** What a block does, in the words of the source where there are any. */
export function wordsOf(t: Trace, code: Code, block: Block): string {
  const name = block.binding === null ? '' : ` ${marked(nameOf(t, block.binding))}`;
  switch (block.kind) {
    case 'enter': return 'enter';
    case 'load': return `load${name || ' saved state'}`;
    case 'save': return `save${name || ' state'}`;
    case 'draw': case 'encode': case 'decode': return block.kind + name;
    case 'other': return 'other code';
    case 'compute': case 'check': {
      const place = block.place === null ? null : code.places[block.place]!, text = place && sourceOf(t, place)?.replace(/^assert\s+/, '').replace(/;$/, '').replace(/\s+/g, ' ');
      if (!text) return block.kind + name;
      const names = new Set(t.bindings.map(b => b.name));
      return text.split(/("[^"]*"|[A-Za-z_]\w*)/).map((word, n) => n % 2 && names.has(word) ? marked(word) : word).join('').replaceAll(' * ', '·');
    }
  }
}

/** How far into its entry a place is, from 0 to 1. */
export function shareOf({ path, starts }: Ran, { block, step }: Place): number {
  const all = startsOf(path.blocks);
  return (all[block]! + step - starts[block]!) / Math.max(1, all.at(-1)!);
}
