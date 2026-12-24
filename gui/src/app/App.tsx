import { useEffect, useLayoutEffect, useMemo, useRef, useState } from 'react';
import type { Trace } from '../trace/format.ts';
import { capital, fileWord, goalKind, listed, sessionsOf, titleOf, verdictOf } from '../state/model.ts';
import { commandNow, isSlow, type Act, type Store, type View } from '../state/store.ts';
import { Explain } from '../explain/Explain.tsx';
import { CodeView, Instruction } from '../code/Code.tsx';
import { Compare } from '../compare/Compare.tsx';
import { Messages } from '../messages/Messages.tsx';
import { hit } from '../light/light.ts';
import { Dock } from './Dock.tsx';
import { Over } from './Over.tsx';
import { copy, factsOf, IconButton, Seg, useNow, WorldContext } from './parts.tsx';

const VIEWS: [View, string][] = [['messages', 'Messages'], ['code', 'Code'], ['compare', 'Compare']];
const narrow = () => innerWidth <= 1040;
const TONE = { holds: 'ok', violated: 'bad', unknown: 'warn', unsupported: 'warn', vacuous: '' } as const;

function Head() {
  const { trace, state, send } = useNow(), verdict = verdictOf(trace, state.case);
  return <header className="head">
    <div><IconButton icon="side" keys="b" label="Show or hide the sidebar (b)" onClick={() => send({ do: 'side', narrow: narrow() })} /><span className="file">{trace.files[0]!.path}</span><span className="slash">/</span><button className="btn quiet casename" title="Choose a case (j, k)" onClick={() => send({ do: 'over', what: 'palette' })}><span>{titleOf(trace, state.case)}</span></button></div>
    <Seg label="View">{VIEWS.map(([view, name], n) => <button key={view} data-key={n + 1} aria-pressed={state.view === view} onClick={() => send({ do: 'view', view })}>{name} <kbd>{n + 1}</kbd></button>)}</Seg>
    <div className="end"><span className={`oc ${verdict.tone}`} aria-live="polite">{verdict.text}</span><button className="btn" data-key="⌘k /" aria-label="Commands" onClick={() => send({ do: 'over', what: 'palette' })}><span className="cmdt">Commands</span><kbd>⌘K</kbd></button><IconButton icon="theme" keys="t" label="Light or dark (t)" onClick={() => send({ do: 'theme' })} /><IconButton icon="explain" keys="i" label="Show or hide the explanation (i)" onClick={() => send({ do: 'explain' })} /></div>
  </header>;
}

function Side() {
  const { trace, state, send } = useNow(), groups = listed(trace), own = !groups.some(g => g.cases.includes(state.case)), { threat } = trace;
  const row = (n: number) => { const { tone, short } = verdictOf(trace, n); return <button key={n} className="row" aria-current={n === state.case} onClick={() => send({ do: 'open', case: n })}><span className={`dot ${tone}`} /><span className="grow">{titleOf(trace, n)}</span><span className="meta">{short}</span></button>; };
  const set = (name: string, value: string) => <div className="set"><span className="setn">{name}</span><span className="t1 setv">{value}</span></div>;
  return <nav className="side" aria-label="Goals and cases">
    <h2>Goals</h2>{trace.goals.length ? trace.goals.map((g, n) => <button key={n} className="goal" title={g.text} aria-pressed={n === state.goal} onClick={() => send({ do: 'goal', goal: n })}><span className={`dot ${TONE[g.verdict]}`} /><b className="t1">{goalKind(g.text)}</b><b className={TONE[g.verdict]}>{g.verdict}</b><span className="why">{g.text.slice(g.text.indexOf(' ') + 1)}</span></button>) : <p className="hint">This protocol declares no goals, so scan has nothing to look for.</p>}
    <h2>What scan assumes</h2>{set('sessions', sessionsOf(trace))}{set('network', threat.network)}{set('corrupt', threat.corrupt.map(r => trace.roles[r]).join(', ') || 'none')}{threat.leaks.length > 0 && set('leaks', threat.leaks.join(', '))}
    <h2>Cases</h2>{own && <><p className="hint">Your own mix</p>{row(state.case)}</>}{groups.map(g => <div key={g.group}><p className="hint">{capital(g.title)}</p>{g.cases.map(row)}</div>)}
  </nav>;
}

/** How long Play stays at a step, in milliseconds. */
const PACE = { message: 650, line: 500, operation: 375, instruction: 45 };
/** How many steps a held arrow makes in a second at first, and how often that doubles at most. */
const HOLD = { message: [10, 1], line: [15, 3], operation: [15, 3], instruction: [60, 9] } as const;
const DOUBLE = 500;

function Window({ opened }: { opened: boolean }) {
  const { trace, state, keys, send, store, tell } = useNow(), back = useRef<Element | null>(null);
  useEffect(() => { document.documentElement.dataset['theme'] = state.theme; }, [state.theme]);
  useEffect(() => { if (!state.playing) return; const timer = setInterval(() => send({ do: 'tick' }), PACE[state.unit] / state.speed); return () => clearInterval(timer); }, [state.playing, state.unit, state.speed, send]);
  const slow = isSlow(state);
  useLayoutEffect(() => { document.documentElement.toggleAttribute('data-play', slow); }, [slow]);
  useEffect(() => {
    if (state.over) { back.current ??= document.activeElement; return; }
    if (back.current instanceof HTMLElement) back.current.focus();
    back.current = null;
  }, [state.over]);
  useEffect(() => {
    const named = new Map([...keys].map(([name, key]) => [key, name]));
    // A held arrow steps once a frame, to the newest place. Key repeats never pile up.
    let held: { key: string; frame: number } | null = null;
    const release = () => { if (held) cancelAnimationFrame(held.frame); held = null; };
    const hold = (key: string, by: 1 | -1) => {
      const start = performance.now();
      let last = start, due = 0;
      const frame = (time: number) => {
        const [rate, doubles] = HOLD[store.get().unit];
        due += Math.max(0, time - last) / 1000 * rate * 2 ** Math.min(doubles, (time - start) / DOUBLE);
        last = Math.max(last, time);
        const times = Math.floor(due);
        due -= times;
        if (held) held.frame = requestAnimationFrame(frame);
        if (times) send({ do: 'step', by, times });
      };
      held = { key, frame: requestAnimationFrame(frame) };
    };
    const onKey = (ev: KeyboardEvent) => {
      const now = store.get(), search = (ev.metaKey || ev.ctrlKey) && ev.key.toLowerCase() === 'k';
      if (search) { ev.preventDefault(); hit('⌘k'); send(now.over ? { do: 'close' } : { do: 'over', what: 'palette' }); return; }
      if (ev.metaKey || ev.ctrlKey || ev.altKey) return;
      if (now.over) { if (ev.key === 'Escape' || (ev.key === '?' && now.over === 'help')) { ev.preventDefault(); send({ do: 'close' }); } return; }
      const target = ev.target as Element;
      // A button reached with Tab keeps Enter and space for itself.
      if (target.matches('button:focus-visible') && (ev.key === 'Enter' || ev.key === ' ')) return;
      if (target.matches('input')) return;
      if (ev.key === 'g' && now.view === 'code') { ev.preventDefault(); document.getElementById('find')?.focus(); return; }
      if (ev.key === 'y') { ev.preventDefault(); void copy(commandNow(trace, now).text, 'Command copied', tell); hit('y'); return; }
      const acts: { [key: string]: Act } = { 1: { do: 'view', view: 'messages' }, 2: { do: 'view', view: 'code' }, 3: { do: 'view', view: 'compare' }, ArrowDown: { do: 'resize', by: 1 }, ArrowUp: { do: 'resize', by: -1 }, ArrowRight: { do: 'step', by: 1 }, ArrowLeft: { do: 'step', by: -1 }, ' ': { do: now.playing ? 'pause' : 'play' }, f: { do: 'last' }, End: { do: 'last' }, Home: { do: 'first' }, j: { do: 'neighbour', by: 1 }, k: { do: 'neighbour', by: -1 }, i: { do: 'explain' }, b: { do: 'side', narrow: narrow() }, t: { do: 'theme' }, x: { do: 'speed' }, '?': { do: 'over', what: 'help' }, '/': { do: 'over', what: 'palette' } };
      const name = named.get(ev.key), act = name === undefined ? Object.hasOwn(acts, ev.key) ? acts[ev.key] : undefined : { do: 'cycle' as const, name };
      if (!act) return;
      ev.preventDefault();
      if (ev.repeat && (ev.key === ' ' || held?.key === ev.key)) return;
      release();
      if (ev.repeat && act.do === 'step') { hold(ev.key, act.by); return; }
      send(act);
      hit(ev.key);
    };
    addEventListener('keydown', onKey);
    addEventListener('keyup', release);
    addEventListener('blur', release);
    return () => { release(); removeEventListener('keydown', onKey); removeEventListener('keyup', release); removeEventListener('blur', release); };
  }, [keys, send, store, trace, tell]);
  return <>
    {opened && <div className="secrets top" role="note">
      <p><b>Milkybar did not check this file.</b> To check a protocol, run <span className="mono">milkybar scan</span> on its source.</p>
      <p>{trace.secrets ? <><b>This file holds the secrets of its runs.</b> Whoever has it can read every secret and nonce in it, so do not pass it on.</> : 'This file leaves out secrets, and the values of every run but the honest one.'}</p>
    </div>}
    <div className={`app${state.side ? '' : ' noside'}${state.pin ? ' pinside' : ''}`} data-view={state.view} inert={state.over !== null} onClick={ev => { if (ev.detail) (ev.target as Element).closest('button')?.blur(); }}>
      <Head /><Side />
      <main className={state.explain && state.view !== 'compare' ? 'panel' : 'panel noinsp'}><div className="view">{state.view === 'messages' ? <Messages /> : state.view === 'code' ? <CodeView /> : <Compare />}</div><aside className="insp" aria-label="Explanation">{state.view === 'code' && state.goal === null && !state.missing ? <Instruction /> : <Explain />}</aside></main>
      <Dock />
    </div>
    {!opened && <p className="secrets"><b>This page holds the secrets of this run.</b> Do not share it. For a file without them, use <span className="mono">milkybar debug {fileWord(trace)} --out trace.json</span></p>}
    <Over />
  </>;
}

/** `opened` tells that the trace is from a file and not from a run of this command. */
export function App({ trace, store, opened }: { trace: Trace; store: Store; opened: boolean }) {
  const [toast, setToast] = useState(''), timer = useRef(0);
  const world = useMemo(() => ({ ...factsOf(trace), store, tell(text: string) { setToast(text); clearTimeout(timer.current); timer.current = window.setTimeout(() => setToast(''), 1800); } }), [trace, store]);
  return <WorldContext value={world}><Window opened={opened} />{toast && <div className="toast" role="status">{toast}</div>}</WorldContext>;
}
