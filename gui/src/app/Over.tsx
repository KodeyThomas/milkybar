import { useEffect, useRef, useState, type ReactNode } from 'react';
import { alterWords, listed, markedTitle, plain, sentName, verdictOf, wires } from '../state/model.ts';
import { doing } from '../explain/story.ts';
import type { Act } from '../state/store.ts';
import { Prose, useNow } from './parts.tsx';

interface Item { group: string; text: string; note: ReactNode; words: string; act: Act; tone?: string }

function useItems(): Item[] {
  const { trace, play, keys } = useNow(), names = [...new Set(wires(trace).map(m => sentName(trace, m)))];
  return [
    ...listed(trace).flatMap(g => g.cases.map(n => ({ group: 'Cases', text: markedTitle(trace, n), note: verdictOf(trace, n).short, words: g.title, act: { do: 'open' as const, case: n }, tone: verdictOf(trace, n).tone }))),
    ...names.flatMap(name => {
      const { alter } = trace.messages[wires(trace).find(m => sentName(trace, m) === name)!]!, words = alterWords(alter, name), key = <kbd>{keys.get(name)}</kbd>;
      const item = (text: string, to: 'deliver' | 'alter' | 'drop') => ({ group: 'Attacker', text, note: key, words: 'attacker tamper switch', act: { do: 'move' as const, name, to } });
      return [item(`Deliver \u0001${name}\u0001`, 'deliver'), ...alter?.kind === 'refused' ? [] : [item(`${words.verb.slice(0, 1).toUpperCase()}${words.verb.slice(1)} ${words.object}`, 'alter')], item(`Drop \u0001${name}\u0001`, 'drop')];
    }),
    ...play.stops.map((stop, at) => ({ group: 'Go to', text: at ? doing(trace, play, stop) : 'The start', note: null, words: 'step', act: { do: 'go' as const, at } })),
    ...trace.goals.map((goal, n) => ({ group: 'Goals', text: goal.text, note: goal.verdict, words: 'goal scan', act: { do: 'goal' as const, goal: n } })),
    ...([['messages', 'Messages'], ['code', 'Code, instructions and stack'], ['compare', 'Compare with the honest run']] as const).map(([view, text], n) => ({ group: 'Views', text, note: <kbd>{n + 1}</kbd>, words: 'view vm trace', act: { do: 'view' as const, view } })),
    { group: 'Window', text: 'Change the speed of Play', note: <kbd>x</kbd>, words: 'faster slower pace', act: { do: 'speed' } }, { group: 'Window', text: 'Light or dark', note: <kbd>t</kbd>, words: 'theme', act: { do: 'theme' } }, { group: 'Window', text: 'Keys', note: <kbd>?</kbd>, words: 'help shortcuts', act: { do: 'over', what: 'help' } },
  ];
}

function Palette() {
  const { send } = useNow(), all = useItems(), [query, setQuery] = useState(''), [at, setAt] = useState(0), box = useRef<HTMLDivElement>(null);
  const words = query.toLowerCase().split(/\s+/).filter(Boolean), exact = (i: Item) => Number(plain(i.text).toLowerCase().includes(query.trim().toLowerCase())), found = all.filter(i => words.every(w => `${i.group} ${plain(i.text)} ${i.words}`.toLowerCase().includes(w))).sort((a, b) => exact(b) - exact(a)), now = Math.min(at, Math.max(0, found.length - 1));
  const choose = (item: Item | undefined) => { if (item) { send({ do: 'close' }); send(item.act); } };
  useEffect(() => { box.current?.querySelector('[aria-selected=true]')?.scrollIntoView({ block: 'nearest' }); }, [now]);
  return <div className="card" role="dialog" aria-modal="true" aria-label="Commands">
    <input autoFocus role="combobox" aria-expanded="true" aria-controls="found" aria-activedescendant={found.length ? `found-${now}` : undefined} placeholder="Search cases, steps and commands" aria-label="Search commands" value={query} onChange={ev => { setQuery(ev.target.value); setAt(0); }} onKeyDown={ev => {
      const by = { ArrowDown: 1, ArrowUp: -1 }[ev.key];
      if (by && found.length) { ev.preventDefault(); setAt((now + by + found.length) % found.length); }
      if (ev.key === 'Enter') { ev.preventDefault(); choose(found[now]); }
    }} />
    <div className="plist" id="found" role="listbox" aria-label="Commands" ref={box}>{found.map((item, n) => <div key={n} role="presentation">
      {found[n - 1]?.group !== item.group && <div className="g" role="presentation">{item.group}</div>}
      <button className="pi" id={`found-${n}`} role="option" tabIndex={-1} aria-selected={n === now} onClick={() => choose(item)}>{item.tone !== undefined && <span className={`dot ${item.tone}`} />}<span className="grow"><Prose text={item.text} /></span><span className="meta">{item.note}</span></button>
    </div>)}{!found.length && <p className="hint">Nothing matches. Try the name of a message.</p>}</div>
  </div>;
}

function Help() {
  const { keys } = useNow(), card = useRef<HTMLDivElement>(null);
  useEffect(() => card.current?.focus(), []);
  const rows = (...all: [string[], string][]) => <dl>{all.map(([caps, text]) => [<dt key={text}>{caps.map(c => <kbd key={c}>{c}</kbd>)}</dt>, <dd key={`${text}.`}>{text}</dd>])}</dl>;
  return <div className="card" role="dialog" aria-modal="true" aria-label="Keyboard shortcuts" tabIndex={-1} ref={card}><div className="sheet">
    <h2>Step through</h2>{rows([['←', '→'], 'Step back or forward. Hold to go on, faster and faster'], [['↑', '↓'], 'Bigger or smaller steps. ↓ also opens a fold'], [['space'], 'Play or pause'], [['x'], 'Speed of Play: 0.5, 1, 2 or 4 times'], [['f', 'Home'], 'Where it ends, or the start'])}
    <h2>Change the attack</h2>{rows([[...keys.values()].slice(0, 6), 'Change what the attacker does to that message'], [['j', 'k'], 'Next or previous case'])}
    <h2>Look around</h2>{rows([['1', '2', '3'], 'Messages, Code, Compare'], [['g'], 'Find in the instructions'], [['⌘K', '/'], 'Search cases, steps and commands'], [['b', 'i'], 'Sidebar, explanation'], [['y'], 'Copy the command for this case'], [['t'], 'Light or dark'])}
    <h2>Marks</h2><dl><dt className="mono">′</dt><dd>A value that is different without the attacker</dd></dl>
  </div></div>;
}

export function Over() {
  const { state, send } = useNow();
  return state.over && <div className="dim" onClick={ev => { if (ev.target === ev.currentTarget) send({ do: 'close' }); }}>{state.over === 'palette' ? <Palette /> : <Help />}</div>;
}
