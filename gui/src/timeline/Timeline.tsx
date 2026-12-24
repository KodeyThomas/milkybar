import { useEffect, useRef, useState } from 'react';
import { plain } from '../state/model.ts';
import { doing } from '../explain/story.ts';
import { track, type Track } from '../light/light.ts';
import { inkVar, useNow } from '../app/parts.tsx';
import { phasesOf, sizesOf, stopAfter, turn } from './phases.ts';
import './timeline.css';

export function Timeline() {
  const { trace, state, play, inks, send } = useNow(), box = useRef<HTMLDivElement>(null), canvas = useRef<HTMLCanvasElement>(null), head = useRef<HTMLDivElement>(null), light = useRef<Track>(null);
  const [held, setHeld] = useState(false), phases = phasesOf(play), sizes = sizesOf(play), ran = play.ran[state.at]!;
  useEffect(() => {
    const draw = () => {
      const el = box.current!, left = el.getBoundingClientRect().left, halves = [...el.querySelectorAll<HTMLElement>('.half')].map(h => h.getBoundingClientRect());
      const x = ran === 0 ? 1 : ran >= halves.length ? el.clientWidth - 1 : halves[ran - 1]!.right - left;
      head.current!.style.left = `${x}px`;
      const segs = halves.map((h, n) => { const sent = trace.messages.find(m => m.phase === play.entries[n]!.phase); return { x: h.left - left, w: h.width, ink: sent ? inkVar(inks[sent.sender]!) : 't1' }; });
      if (light.current?.el !== canvas.current) light.current = track(canvas.current!);
      light.current!.set({ segs, at: ran ? x : 0 });
    };
    draw();
    const watch = new ResizeObserver(draw);
    watch.observe(box.current!);
    return () => watch.disconnect();
  }, [trace, play, inks, ran]);
  const seek = (x: number) => {
    const el = box.current!, halves = [...el.querySelectorAll('.half')], entry = halves.findIndex(h => x <= h.getBoundingClientRect().right);
    send({ do: 'go', at: x <= el.getBoundingClientRect().left + 4 ? 0 : stopAfter(play, entry < 0 ? halves.length : entry + 1) });
  };
  return <div className={held ? 'track drag' : 'track'} ref={box} role="slider" tabIndex={0} aria-label="Position in the run" aria-valuemin={0} aria-valuemax={play.stops.length - 1} aria-valuenow={state.at} aria-valuetext={plain(doing(trace, play, play.stops[state.at]!))}
    onKeyDown={ev => {
      const by = ev.key === 'PageDown' ? 1 : ev.key === 'PageUp' ? -1 : null;
      if (by && !ev.metaKey && !ev.ctrlKey && !ev.altKey) { ev.preventDefault(); send({ do: 'go', at: turn(play, state.at, by) }); }
    }}
    onPointerDown={ev => { if (ev.button) return; ev.currentTarget.setPointerCapture(ev.pointerId); setHeld(true); seek(ev.clientX); }}
    onPointerMove={ev => { if (ev.currentTarget.hasPointerCapture(ev.pointerId)) seek(ev.clientX); }}
    onLostPointerCapture={() => setHeld(false)}>
    {phases.map(({ phase, entries }, g) => <div key={g} className={ran && entries.includes(ran - 1) ? 'tseg on' : 'tseg'} style={{ flex: `${entries.reduce((sum, n) => sum + sizes[n]!, 0)} 1 0`, minWidth: `min(${trace.phases[phase]!.name.length * 7 + 20}px, ${70 / phases.length}%)` }}>
      {entries.map(n => { const { symbol, instructions } = play.entries[n]!; return <div key={n} className={n === ran - 1 ? 'half on' : 'half'} style={{ flex: sizes[n] }} title={instructions === null ? symbol : `${symbol}: ${instructions.toLocaleString('en-US')} instructions`} />; })}<span className="lb">{trace.phases[phase]!.name}</span></div>)}
    <canvas ref={canvas} /><div className="head2" ref={head} />
  </div>;
}
