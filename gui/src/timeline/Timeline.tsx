import { useEffect, useRef, useState } from 'react';
import { isSlow, placeNow } from '../state/store.ts';
import { hasCode, land, placesOf, ranOf } from '../state/place.ts';
import { plain } from '../state/model.ts';
import { doing } from '../explain/story.ts';
import { track, type Track } from '../light/light.ts';
import { inkVar, useNow } from '../app/parts.tsx';
import { Blocks } from './Blocks.tsx';
import { changedNames, grainOf, shareOf } from './blocks.ts';
import { phasesOf, sizesOf, stopAfter, turn } from './phases.ts';
import './timeline.css';

export function Timeline() {
  const { trace, state, play, reference, inks, send } = useNow(), box = useRef<HTMLDivElement>(null), canvas = useRef<HTMLCanvasElement>(null), head = useRef<HTMLDivElement>(null), light = useRef<Track>(null);
  const [held, setHeld] = useState(false), phases = phasesOf(play), sizes = sizesOf(play), ran = play.ran[state.at]!, { place } = state;
  const now = place ? place.entry : ran - 1, share = place ? shareOf(ranOf(trace, play, place.entry)!, place) : 1;
  useEffect(() => {
    const draw = () => {
      const el = box.current!, left = el.getBoundingClientRect().left, halves = [...el.querySelectorAll<HTMLElement>('.half')].map(h => h.getBoundingClientRect());
      const half = halves[now], x = half ? Math.min(el.clientWidth - 1, Math.max(1, half.left - left + half.width * share)) : 1;
      head.current!.style.left = `${x}px`;
      const segs = halves.map((h, n) => { const sent = trace.messages.find(m => m.phase === play.entries[n]!.phase); return { x: h.left - left, w: h.width, ink: sent ? inkVar(inks[sent.sender]!) : 't1' }; });
      if (light.current?.el !== canvas.current) light.current = track(canvas.current!);
      const cols = segs.flatMap((s, n) => {
        if (!play.entries[n]!.detail?.against?.differs.length) return [];
        const { path, detail } = ranOf(trace, play, n)!;
        return grainOf(path.blocks, detail.against, s.w).map(([at, v]): [number, number] => [Math.round(s.x + at), v]);
      });
      light.current!.set({ segs, cols, at: half ? x : 0, now: !isSlow(state) });
    };
    draw();
    const watch = new ResizeObserver(draw);
    watch.observe(box.current!);
    return () => watch.disconnect();
  }, [trace, play, inks, now, share, isSlow(state)]);
  const seek = (x: number) => {
    const el = box.current!, halves = [...el.querySelectorAll('.half')], entry = halves.findIndex(h => x <= h.getBoundingClientRect().right);
    const half = halves[entry]?.getBoundingClientRect(), what = half && x > el.getBoundingClientRect().left + 4 && state.unit !== 'message' ? ranOf(trace, play, entry) : null;
    if (half && what) {
      const wanted = (x - half.left) / half.width, near = placesOf(trace, play, 'operation').filter(p => p.entry === entry), at = near.findLast(p => shareOf(what, p) <= wanted) ?? near[0];
      if (at) { send({ do: 'goto', place: at }); return; }
    }
    send({ do: 'go', at: x <= el.getBoundingClientRect().left + 4 ? 0 : stopAfter(play, entry < 0 ? halves.length : entry + 1) });
  };
  const at = placeNow(trace, state), shown = at?.entry ?? 0, what = hasCode(trace) ? ranOf(trace, play, shown) : null, entry = play.entries[shown]!;
  return <><div className={held ? 'track drag' : 'track'} ref={box} role="slider" tabIndex={0} aria-label="Position in the run" aria-valuemin={0} aria-valuemax={play.stops.length - 1} aria-valuenow={state.at} aria-valuetext={plain(doing(trace, play, play.stops[state.at]!))}
    onKeyDown={ev => {
      const by = ev.key === 'PageDown' ? 1 : ev.key === 'PageUp' ? -1 : null;
      if (by && !ev.metaKey && !ev.ctrlKey && !ev.altKey) { ev.preventDefault(); send({ do: 'go', at: turn(play, state.at, by) }); }
    }}
    onPointerDown={ev => { if (ev.button) return; ev.currentTarget.setPointerCapture(ev.pointerId); setHeld(true); seek(ev.clientX); }}
    onPointerMove={ev => { if (ev.currentTarget.hasPointerCapture(ev.pointerId)) seek(ev.clientX); }}
    onLostPointerCapture={() => setHeld(false)}>
    {phases.map(({ phase, entries }, g) => <div key={g} className={entries.includes(now) ? 'tseg on' : 'tseg'} style={{ flex: `${entries.reduce((sum, n) => sum + sizes[n]!, 0)} 1 0`, minWidth: `min(${trace.phases[phase]!.name.length * 7 + 20}px, ${70 / phases.length}%)` }}>
      {entries.map(n => { const { symbol, instructions } = play.entries[n]!; return <div key={n} className={n === now ? 'half on' : 'half'} style={{ flex: sizes[n] }} title={instructions === null ? symbol : `${symbol}: ${instructions.toLocaleString('en-US')} instructions`} />; })}<span className="lb">{trace.phases[phase]!.name}</span></div>)}
    <canvas ref={canvas} /><div className="head2" ref={head} />
  </div>
    {what && <Blocks who={`${entry.role === null ? 'All roles' : trace.roles[entry.role]}, ${trace.phases[entry.phase]!.name}`} code={what.code} blocks={what.path.blocks} against={what.detail.against} now={at?.block ?? null} changed={changedNames(trace, play, reference, entry.role)} pick={block => send({ do: 'goto', place: land(what, shown, block) })} />}
  </>;
}
