import { useEffect, useRef } from 'react';
import { groupOf, verdictOf } from '../state/model.ts';
import { doing } from '../explain/story.ts';
import { hit, rim, track, wake, type Rim, type Track } from '../light/light.ts';
import { Icon, IconButton, inkVar, Prose, useNow } from './parts.tsx';

function PlayKey() {
  const { trace, state, play, inks, send } = useNow(), button = useRef<HTMLButtonElement>(null), light = useRef<Rim>(null);
  useEffect(() => {
    if (light.current?.el.parentElement !== button.current) light.current = rim(button.current!);
    const at = play.stops.map(s => 'message' in s ? s.message : -1), end = state.at === play.stops.length - 1;
    const parts = trace.messages.map((m, n) => ({ ink: inkVar(inks[m.sender]!), on: at.indexOf(n) >= 0 && at.indexOf(n) <= state.at && play.stops[at.indexOf(n)]!.kind === 'arrive' ? 1 : 0 }));
    const tone = groupOf(trace, state.case) === 'honest' ? 't1' : verdictOf(trace, state.case).tone || 't1';
    light.current.set({ parts: [...parts, { ink: tone, on: end ? 1 : 0 }] });
    if (state.playing) wake(1800);
  });
  return <button className="prism" data-key="space" ref={button} onClick={() => send({ do: state.playing ? 'pause' : 'play' })}><span className="ic"><Icon name={state.playing ? 'pause' : 'play'} /></span><span className="lb">{state.playing ? 'Pause' : 'Play'}</span><kbd>space</kbd></button>;
}

function Timeline() {
  const { trace, state, play, inks, send } = useNow(), box = useRef<HTMLDivElement>(null), canvas = useRef<HTMLCanvasElement>(null), head = useRef<HTMLDivElement>(null), light = useRef<Track>(null);
  const counted = play.entries.every(e => e.instructions !== null), priced = play.entries.every(e => e.gas !== null), size = (n: number) => counted ? play.entries[n]!.instructions! : priced ? play.entries[n]!.gas! : 1;
  const groups: { phase: number; entries: number[] }[] = [];
  play.entries.forEach((e, n) => { const last = groups.at(-1); if (last?.phase === e.phase) last.entries.push(n); else groups.push({ phase: e.phase, entries: [n] }); });
  const ran = play.ran[state.at]!, now = Math.max(0, ran - 1);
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
  const seek = (clientX: number) => {
    const halves = [...box.current!.querySelectorAll<HTMLElement>('.half')], entry = halves.findIndex(h => clientX <= h.getBoundingClientRect().right), stop = play.ran.findLastIndex(r => r <= (entry < 0 ? halves.length : entry + 1));
    send({ do: 'go', at: clientX <= box.current!.getBoundingClientRect().left + 4 ? 0 : Math.max(0, stop) });
  };
  return <div className="track" ref={box} onPointerDown={ev => { ev.currentTarget.setPointerCapture(ev.pointerId); seek(ev.clientX); }} onPointerMove={ev => { if (ev.currentTarget.hasPointerCapture(ev.pointerId)) seek(ev.clientX); }}>
    {groups.map(({ phase, entries }, g) => <div key={g} className={ran && entries.includes(now) ? 'tseg on' : 'tseg'} style={{ flex: `${entries.reduce((sum, n) => sum + size(n), 0)} 1 0`, minWidth: trace.phases[phase]!.name.length * 7 + 20 }}>
      {entries.map(n => <div key={n} className={ran && n === now ? 'half on' : 'half'} style={{ flex: size(n) }} title={`${play.entries[n]!.symbol}${play.entries[n]!.instructions === null ? '' : `: ${play.entries[n]!.instructions!.toLocaleString('en-US')} instructions`}`} />)}<span className="lb">{trace.phases[phase]!.name}</span></div>)}
    <canvas ref={canvas} /><div className="head2" ref={head} />
  </div>;
}

export function Dock() {
  const { trace, state, play, send } = useNow(), ran = play.entries.slice(0, play.ran[state.at]), counts = play.entries.map(e => e.instructions), counted = counts.every(n => n !== null);
  const sum = (all: (number | null)[]) => all.reduce<number>((a, b) => a + (b ?? 0), 0).toLocaleString('en-US');
  return <footer className="dock">
    <div className="ctl">
      <div className="play">
        <IconButton icon="first" keys="Home" label="Go to the start (Home)" onClick={() => send({ do: 'first' })} /><IconButton icon="prev" keys="ArrowLeft" label="Step back (←)" onClick={() => send({ do: 'step', by: -1 })} />
        <PlayKey />
        <IconButton icon="next" keys="ArrowRight" label="Step forward (→)" onClick={() => send({ do: 'step', by: 1 })} /><IconButton icon="last" keys="f End" label="Go to where it ends (f)" onClick={() => send({ do: 'last' })} />
      </div>
      <span className="keys"><kbd data-key="ArrowLeft">←</kbd><kbd data-key="ArrowRight">→</kbd></span>
      <span className="where" aria-live={state.playing ? 'off' : 'polite'}><Prose text={doing(trace, play, play.stops[state.at]!)} /></span>
      <span className="pos num">{state.at === 0 ? 'At the start' : counted ? `${sum(ran.map(e => e.instructions))} of ${sum(counts)} instructions` : `Step ${state.at} of ${play.stops.length - 1}`}</span>
      <button className="btn quiet" data-key="?" data-act="help" onClick={() => { hit('?'); send({ do: 'over', what: 'help' }); }}>Keys <kbd>?</kbd></button>
    </div>
    <Timeline />
  </footer>;
}
