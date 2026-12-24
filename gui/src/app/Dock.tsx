import { useEffect, useRef } from 'react';
import { groupOf, verdictOf } from '../state/model.ts';
import { changedNames, wordsOf } from '../timeline/blocks.ts';
import { hasCode, ranOf, type Unit } from '../state/place.ts';
import { isSlow, placeNow } from '../state/store.ts';
import { placeSpan } from '../code/Code.tsx';
import { linesOf } from '../code/read.ts';
import { doing } from '../explain/story.ts';
import { hit, rim, wake, type Rim } from '../light/light.ts';
import { Timeline } from '../timeline/Timeline.tsx';
import { Icon, IconButton, inkVar, Prose, Seg, useNow } from './parts.tsx';

function PlayKey() {
  const { trace, state, play, inks, send } = useNow(), button = useRef<HTMLButtonElement>(null), light = useRef<Rim>(null);
  useEffect(() => {
    if (light.current?.el.parentElement !== button.current) light.current = rim(button.current!);
    const at = play.stops.map(s => 'message' in s ? s.message : -1), end = state.at === play.stops.length - 1;
    const parts = trace.messages.map((m, n) => ({ ink: inkVar(inks[m.sender]!), on: at.indexOf(n) >= 0 && at.indexOf(n) <= state.at && play.stops[at.indexOf(n)]!.kind === 'arrive' ? 1 : 0 }));
    const tone = groupOf(trace, state.case) === 'honest' ? 't1' : verdictOf(trace, state.case).tone || 't1';
    light.current.set({ parts: [...parts, { ink: tone, on: end ? 1 : 0 }], now: !isSlow(state) });
    if (state.playing) wake(1800);
  });
  return <button className="prism" data-key="space" ref={button} onClick={() => send({ do: state.playing ? 'pause' : 'play' })}><span className="ic"><Icon name={state.playing ? 'pause' : 'play'} /></span><span className="lb">{state.playing ? 'Pause' : 'Play'}</span><kbd>space</kbd></button>;
}

const UNITS: [Unit, string][] = [['message', 'Message'], ['line', 'Line'], ['operation', 'Operation'], ['instruction', 'Instruction']];
export function StepSize() {
  const { trace, state, send } = useNow(), fine = hasCode(trace);
  return <Seg small label="Step by">{UNITS.map(([unit, name]) => <button key={unit} aria-pressed={state.unit === unit} disabled={unit !== 'message' && !fine} title={fine || unit === 'message' ? undefined : 'This file leaves out what ran'} onClick={() => send({ do: 'unit', unit })}>{name}</button>)}</Seg>;
}

/** Where the run is, in words, and how many instructions ran before. */
function usePosition() {
  const { trace, state, play, reference } = useNow(), { place } = state, counts = play.entries.map(e => e.instructions), total = counts.every(n => n !== null) ? counts.reduce((a, b) => a + b, 0) : null;
  const before = (entry: number) => counts.slice(0, entry).reduce<number>((a, b) => a + (b ?? 0), 0), stop = play.stops[state.at]!;
  const at = placeNow(trace, state), found = at && ranOf(trace, play, at.entry), span = found && at ? placeSpan(found, at) : null, line = span ? linesOf(trace, span.file)?.[span.line - 1]?.text.trim() : undefined;
  const source = state.unit !== 'message' && span && line ? { n: span.line, line } : null;
  if (place && found) {
    const block = found.path.blocks[place.block]!, done = found.path.blocks.slice(0, place.block).reduce((a, b) => a + b.ran, 0) + place.step - found.starts[place.block]! + 1, role = play.entries[place.entry]!.role;
    return { text: `${role === null ? 'All roles' : trace.roles[role]}: ${wordsOf(trace, found.code, block, changedNames(trace, play, reference, role))}`, count: total === null ? '' : `Instruction ${(before(place.entry) + done).toLocaleString('en-US')} of ${total.toLocaleString('en-US')}`, source };
  }
  return { text: doing(trace, play, stop), count: state.at === 0 ? 'At the start' : total === null ? `Step ${state.at} of ${play.stops.length - 1}` : `${before(play.ran[state.at]!).toLocaleString('en-US')} of ${total.toLocaleString('en-US')} instructions`, source };
}

export function Dock() {
  const { state, send } = useNow(), { text, count, source } = usePosition();
  return <footer className="dock">
    <div className="ctl">
      <div className="play">
        <IconButton icon="first" keys="Home" label="Go to the start (Home)" onClick={() => send({ do: 'first' })} /><IconButton icon="prev" keys="ArrowLeft" label="Step back (←)" onClick={() => send({ do: 'step', by: -1 })} />
        <PlayKey /><button className="btn quiet speed num" data-key="x" title="Speed of Play (x)" aria-label={`Speed of Play: ${state.speed} times`} onClick={() => { hit('x'); send({ do: 'speed' }); }}>{state.speed}×</button>
        <IconButton icon="next" keys="ArrowRight" label="Step forward (→)" onClick={() => send({ do: 'step', by: 1 })} /><IconButton icon="last" keys="f End" label="Go to where it ends (f)" onClick={() => send({ do: 'last' })} />
      </div>
      <span className="keys"><kbd data-key="ArrowLeft">←</kbd><kbd data-key="ArrowRight">→</kbd></span>
      <StepSize />
      <span className="keys"><kbd data-key="ArrowUp">↑</kbd><kbd data-key="ArrowDown">↓</kbd></span>
      <span className="where" aria-live={state.playing ? 'off' : 'polite'}><Prose text={text} />{source && <span className="srcl mono"><span className="t4">{source.n}</span> {source.line}</span>}</span>
      <span className="pos num">{count}</span>
      <button className="btn quiet" data-key="?" data-act="help" onClick={() => { hit('?'); send({ do: 'over', what: 'help' }); }}>Keys <kbd>?</kbd></button>
    </div>
    <Timeline />
  </footer>;
}
