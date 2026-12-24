import type { Play } from '../state/model.ts';

/** Entries of one phase that follow one another. */
export interface Phase { phase: number; entries: number[] }

export function phasesOf(play: Play): Phase[] {
  const out: Phase[] = [];
  play.entries.forEach((entry, n) => {
    const last = out.at(-1);
    if (last?.phase === entry.phase) last.entries.push(n);
    else out.push({ phase: entry.phase, entries: [n] });
  });
  return out;
}

/** How wide each entry is beside the others: by instructions, by gas, or all the same. */
export function sizesOf(play: Play): number[] {
  for (const by of ['instructions', 'gas'] as const) if (play.entries.every(e => e[by] !== null)) return play.entries.map(e => Math.max(1, e[by]!));
  return play.entries.map(() => 1);
}

/** The last stop at which no more than `ran` entries have run. */
export const stopAfter = (play: Play, ran: number) => Math.max(0, play.ran.findLastIndex(r => r <= ran));

/** The stop one phase further or back: the end of a phase, or the start of the run. */
export function turn(play: Play, at: number, by: 1 | -1): number {
  const ends = [0, ...phasesOf(play).map(p => stopAfter(play, p.entries.at(-1)! + 1))];
  return by > 0 ? ends.find(end => end > at) ?? ends.at(-1)! : ends.findLast(end => end < at) ?? 0;
}
