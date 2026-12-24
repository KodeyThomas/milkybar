import { useEffect, useRef } from 'react';
import { groupOf, verdictOf } from '../state/model.ts';
import { doing } from '../explain/story.ts';
import { hit, rim, wake, type Rim } from '../light/light.ts';
import { Timeline } from '../timeline/Timeline.tsx';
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
