import { useEffect, useRef } from 'react';
import type { Block, Code, Detail } from '../trace/path.ts';
import { plain } from '../state/model.ts';
import { Prose, useWorld } from '../app/parts.tsx';
import { styleOf, wordsOf } from './blocks.ts';

/** The second row: what one entry does, operation by operation. `now` is the block on screen, or null. */
export function Blocks({ who, code, blocks, against, now, changed, pick }: { who: string; code: Code; blocks: Block[]; against: Detail['against']; now: number | null; changed: ReadonlySet<string>; pick(block: number): void }) {
  const { trace } = useWorld(), row = useRef<HTMLDivElement>(null), differs = new Map(against?.differs.map(d => [d.block, d.instructions]));
  useEffect(() => {
    const box = row.current!, fit = () => { for (const b of box.querySelectorAll<HTMLElement>('.blk')) b.classList.toggle('tight', b.scrollWidth > b.clientWidth + 1 && b.clientWidth < 40); };
    fit();
    const watch = new ResizeObserver(fit);
    watch.observe(box);
    return () => watch.disconnect();
  }, [blocks]);
  useEffect(() => { row.current?.querySelector('.on')?.scrollIntoView({ block: 'nearest', inline: 'nearest' }); }, [now, blocks]);
  return <div className="zoom"><span className="who" title={who}>{who}</span>
    <div className="blocks" ref={row} role="group" aria-label={`Operations of ${who}`}>{blocks.map((block, n) => {
      const style = styleOf(block), words = wordsOf(trace, code, block, changed), text = plain(words), other = differs.get(n);
      const title = `${text}: ${block.ran.toLocaleString('en-US')} instructions${other ? `, ${other.toLocaleString('en-US')} with a stack that differs from the honest run` : ''}`;
      return <button key={n} className={`blk k-${style}${n === now ? ' on' : ''}`} tabIndex={n === (now ?? 0) ? 0 : -1} aria-pressed={n === now} aria-label={title} title={title} onClick={() => pick(n)}
        style={{ flex: style === 'glue' ? `${Math.sqrt(block.ran)} 1 0` : `0 1 ${Math.round(text.length * 6.6 + 18)}px` }}><span className="nm"><Prose text={words} /></span></button>;
    })}</div>
    {differs.size > 0 && <span className="leg"><i />stack differs from the honest run</span>}
  </div>;
}
