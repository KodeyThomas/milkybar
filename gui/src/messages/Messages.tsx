import { useEffect, useLayoutEffect, useRef, useState, type CSSProperties, type RefObject } from 'react';
import type { Value } from '../trace/format.ts';
import { actionWords, alterWords, busySession, changed, goalKind, groupOf, keptSecret, lineOf, marked, nameOf, sameValue, sentName, sourceOf, type Row } from '../state/model.ts';
import { isSlow, usable, type Move } from '../state/store.ts';
import { beam, type Beam } from '../light/light.ts';
import { copy, inkClass, inkVar, Prose, Seg, short, useNow } from '../app/parts.tsx';

export const shown = (value: Value) => 'hex' in value ? short(value.hex) || 'empty' : 'none' in value ? value.none : value.left_out === 'secret' ? 'secret, left out' : 'left out';

/** Whether a value is the one of the same run without the attacker, or null if the trace cannot tell. */
function useSame() {
  const { play, reference } = useNow();
  return (binding: number) => sameValue(play.held.get(binding)?.value, reference.held.get(binding)?.value);
}
function useDiffers() {
  const same = useSame();
  return (binding: number) => same(binding) === false;
}

function Held({ binding, own, named }: { binding: number; own?: 'left' | 'right'; named?: boolean }) {
  const { trace, state, play, inks, tell } = useNow(), differs = useDiffers();
  const b = trace.bindings[binding]!, held = play.held.get(binding), on = held !== undefined && held.from <= state.at, other = on && differs(binding);
  const secret = keptSecret(trace, play.session, binding), text = on ? shown(held.value) : '';
  const take = () => {
    if (!on || !('hex' in held.value)) return;
    if (secret) tell(`${b.name} is secret, so it is not copied`);
    else void copy(held.value.hex, `${b.name} copied`, tell);
  };
  return <button key={`${text}${other}`} className={`val${own ? ` own ${own}` : ''}${on ? ' fresh' : ' off'}${other ? ' ch' : ''}`} disabled={!on} data-value={`${trace.roles[b.role]} ${b.name}`}
    style={{ '--role': b.role + 2, '--val': other ? 'var(--bad)' : `var(--${inkVar(inks[binding]!)})` } as CSSProperties}
    title={on ? `${b.type}${secret ? ', secret' : ''}\n${'hex' in held.value ? held.value.hex : text}` : `${trace.roles[b.role]} does not have ${b.name} yet`} onClick={take}>
    {named && <span className="who">{trace.roles[b.role]}</span>}<b className={inkClass(inks[binding])}>{b.name}{other ? '′' : ''}</b><span className="hex">{text}</span>
  </button>;
}

function Switch({ message }: { message: number }) {
  const { trace, state, play, keys, send } = useNow();
  const name = sentName(trace, message), { action } = play.session.transfers[message]!, { alter } = trace.messages[message]!, on = usable(trace, state, message);
  const options: [Move, string][] = [['deliver', 'Deliver'], ['alter', alterWords(alter, name).label], ['drop', 'Drop']], plain = options.some(([move]) => move === action.kind);
  return <div className="mid">
    <kbd data-key={keys.get(name)}>{keys.get(name)}</kbd>
    <Seg small label={`What the attacker does to ${name}`}>
      {options.map(([move, label]) => <button key={move} className={move === 'deliver' ? '' : 'hot'} aria-pressed={on ? action.kind === move : move === 'deliver'}
        disabled={!on || (move === 'alter' && alter?.kind === 'refused')} title={move === 'alter' && alter?.kind === 'refused' ? alter.reason : undefined}
        onClick={() => send({ do: 'move', name, to: move })}>{label}</button>)}
      {!plain && <button className="hot" aria-pressed="true">{actionWords(trace, message, action).label}</button>}
    </Seg>
  </div>;
}

function Wire({ message, back }: { message: number; back: boolean }) {
  const { trace, state, play, inks } = useNow(), canvas = useRef<HTMLCanvasElement>(null), light = useRef<Beam>(null), was = useRef(-1);
  const m = trace.messages[message]!, { action } = play.session.transfers[message]!;
  const from = play.stops.findIndex(s => (s.kind === 'arrive' || s.kind === 'lost') && s.message === message), on = from >= 0 && from <= state.at, now = from === state.at || undefined;
  useEffect(() => {
    const el = canvas.current!, look = { ink: inkVar(inks[m.sender]!), dir: back ? 'rtl' as const : 'ltr' as const, mode: action.kind === 'deliver' ? 'd' as const : action.kind === 'drop' ? 'x' as const : 'a' as const, on, mid: el.parentElement!.querySelector<HTMLElement>('.mid') };
    if (light.current?.el !== el) light.current = beam(el, { ...look, on: false });
    light.current.set({ ...look, now: was.current < 0 || !isSlow(state) });
    was.current = state.at;
  });
  return <div className={`wire ${inkClass(inks[m.sender])}`} data-now={now} data-wire={sentName(trace, message)}><canvas ref={canvas} />{m.alter ? <Switch message={message} /> : <div className="mid"><span className="pub">known beforehand</span></div>}</div>;
}

const Nothing = () => <span />;

/** Two roles have a side each. Three have a column each if there is room. Otherwise each row names its roles. */
type Layout = 'sides' | 'columns' | 'rows';

function Line({ row, first, layout }: { row: Row; first: boolean; layout: Layout }) {
  const { trace, state, play } = useNow(), stop = play.stops[state.at]!;
  const phase = 'message' in stop ? trace.messages[stop.message]!.phase : 'check' in stop ? trace.checks[stop.check]!.phase : -1;
  const step = first ? <span className={phase === row.phase ? 'step now' : 'step'}>{trace.phases[row.phase]!.name}</span> : <Nothing />;
  const named = layout === 'rows';
  if (row.kind === 'own') {
    if (layout === 'sides') return <>{step}{row.left === null ? <Nothing /> : <Held binding={row.left} own="left" />}<Nothing />{row.right === null ? <Nothing /> : <Held binding={row.right} own="right" />}</>;
    const held = <Held binding={(row.left ?? row.right)!} own="left" named={named} />;
    return named ? <>{step}{held}<Nothing /><Nothing /></> : <div className="line own">{step}{held}</div>;
  }
  const { sender, receiver } = trace.messages[row.message]!, from = trace.bindings[sender]!.role, to = trace.bindings[receiver]!.role, back = from > to;
  if (layout === 'sides') return <>{step}<Held binding={back ? receiver : sender} /><Wire message={row.message} back={back} /><Held binding={back ? sender : receiver} /></>;
  if (named) return <>{step}<Held binding={sender} named /><Wire message={row.message} back={false} /><Held binding={receiver} named /></>;
  const low = Math.min(from, to), high = Math.max(from, to);
  return <div className="line" style={{ '--from': low + 2, '--to': high + 3, '--span': high - low + 1 } as CSSProperties}>{step}<Held binding={sender} /><Wire message={row.message} back={back} /><Held binding={receiver} /></div>;
}

/** The text of an assertion, with the values it names in their colours. */
export function Expression({ check }: { check: number }) {
  const { trace, inks } = useNow(), differs = useDiffers(), { span, uses } = trace.checks[check]!;
  const text = sourceOf(trace, span)?.replace(/^assert\s+/, '').replace(/;$/, '').replace(/\s+/g, ' ').replaceAll(' * ', '·');
  if (!text) return <span className="eq t3">The source is not in this file</span>;
  return <span className="eq">{text.split(/("[^"]*"|[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)?)/).map((word, n) => {
    const name = word.split('.').at(-1)!, binding = n % 2 && !word.startsWith('"') ? uses.find(b => nameOf(trace, b) === name && (!word.includes('.') || trace.roles[trace.bindings[b]!.role] === word.split('.')[0])) : undefined;
    return binding === undefined ? word : <span key={n} className={inkClass(inks[binding])}>{word}{differs(binding) ? '′' : ''}</span>;
  })}</span>;
}

function Check({ check }: { check: number }) {
  const { trace, state, play, inks } = useNow(), same = useSame(), differs = useDiffers();
  const { role, phase, span, uses } = trace.checks[check]!, result = play.session.checks[check]!, stop = play.stops.findIndex(s => s.kind === 'check' && s.check === check);
  const done = stop >= 0 && stop <= state.at, still = !changed(play.session).length, attack = groupOf(trace, state.case) === 'attack', busy = busySession(trace, state.case), who = role === null ? 'the final check' : trace.roles[role]!, breaks = trace.cases[state.case]!.goals.map(g => trace.goals[g]!);
  const holds = result === 'holds', tone = !done ? 't3' : holds ? attack && !still ? 'bad' : 'ok' : still ? 'bad' : role === null ? 'warn' : 'ok';
  const verdict = result === 'not_run' ? 'Never runs' : !done ? 'Not checked yet' : holds ? trace.phases[phase]!.kind === 'verify' ? `True, so ${who} ${role === null ? 'passes' : 'accepts'}` : `True, so ${who} goes on` : `False, so ${who} ${role === null ? 'fails' : 'rejects'}`;
  const altered = [...new Set(play.session.transfers.flatMap(x => x.action.kind === 'deliver' || x.action.kind === 'drop' ? [] : [x.message]))], unused = altered.filter(m => uses.every(same) && !uses.includes(trace.messages[m]!.receiver));
  const because = result === 'not_run' && state.at === play.stops.length - 1 ? `${capitalWho(who)} never got as far as this line.` : !done ? '' : still ? !attack ? 'Nothing was changed on the way.' : busy === null ? 'The attacker changed no message.' : `Nothing was changed in this session. The attack is in session ${busy}.`
    : holds && breaks.length ? `Scan found that this run breaks the ${goalKind(breaks[0]!.text)} goal on ${lineOf(breaks[0]!.span)}.`
    : holds && unused.length ? `${unused.map(m => marked(sentName(trace, m))).join(' and ')} was changed, but this line does not use it.`
    : holds ? '' : !uses.some(differs) && uses.some(b => same(b) === null) ? 'The values of this run are left out, so they are not compared.' : role === null ? 'The roles hold different values, and none of them noticed.' : uses.some(differs) ? `${capitalWho(who)} holds a value that is different without the attacker.` : '';
  return <section className="check" data-now={(stop >= 0 && stop === state.at) || undefined} data-check={span.line}>
    <div className="top"><span className={play.stops[state.at] === play.stops[stop] ? 'step now' : 'step'}>line {span.line}</span><Expression check={check} /><span className={`verdict ${tone}`}>{verdict}</span></div>
    <div className={still ? 'uses plain' : 'uses'}>{uses.map(b => {
      const held = play.held.get(b), on = held !== undefined && held.from <= state.at;
      return <div key={b} className={on ? 'use' : 'use off'}><span className={`mono ${inkClass(inks[b])}`}>{nameOf(trace, b)}{on && differs(b) ? '′' : ''}</span>
        {!still && <span className={on && differs(b) ? 'chip differs' : 'chip'}>{!on ? state.at === play.stops.length - 1 ? 'never got here' : 'not here yet' : differs(b) ? 'different without the attacker' : same(b) === null ? 'not compared' : 'same as without the attacker'}</span>}
        <span className="mono hx">{on ? shown(held.value) : ''}</span></div>;
    })}</div>
    <p className={tone === 'bad' && holds ? 'because bad' : 'because'}>{because ? <Prose text={because} /> : '\u00a0'}</p>
  </section>;
}
const capitalWho = (who: string) => who.slice(0, 1).toUpperCase() + who.slice(1);

export function Sessions() {
  const { trace, state, send } = useNow(), { sessions } = trace.runs[trace.cases[state.case]!.run]!;
  return sessions.length > 1 && <div className="sessions"><Seg small label="Session">{sessions.map((_, n) => <button key={n} aria-pressed={n === state.session} onClick={() => send({ do: 'session', session: n })}>Session {n}</button>)}</Seg><span className="t3">The attack runs {sessions.length} sessions, one after another.</span></div>;
}

const ROOM = 640;
/** Whether there is room for a column for each of three roles. */
function useRoom(box: RefObject<HTMLElement | null>) {
  const [room, setRoom] = useState(true);
  useLayoutEffect(() => {
    const el = box.current!, measure = () => setRoom(el.clientWidth >= ROOM);
    measure();
    const watch = new ResizeObserver(measure);
    watch.observe(el);
    return () => watch.disconnect();
  }, [box]);
  return room;
}

function Lanes({ layout }: { layout: Layout }) {
  const { trace, play } = useNow(), busy = play.session.transfers.some(x => x.action.kind !== 'deliver');
  if (layout === 'columns') return <><span className="lane" />{trace.roles.map(role => <span key={role} className="lane">{role}</span>)}<span className="rails" aria-hidden="true">{trace.roles.map(role => <i key={role} />)}</span></>;
  const [left, right] = layout === 'sides' ? trace.roles : ['Sends', 'Receives'];
  return <><span className="lane" /><span className="lane">{left}</span><span className={busy ? 'lane mid on' : 'lane mid'}>{trace.threat.network === 'passive' ? 'Attacker, listening only' : 'Attacker'}</span><span className="lane">{right}</span></>;
}

export function Messages() {
  const { trace, state, rows } = useNow(), box = useRef<HTMLDivElement>(null), room = useRoom(box);
  const layout: Layout = trace.roles.length === 2 ? 'sides' : trace.roles.length === 3 && room ? 'columns' : 'rows';
  // What happens now must be in sight, also when it is further down. The page itself stays where it is
  // when the view opens, so that a phone starts at the top.
  const opened = useRef(false);
  useEffect(() => {
    const top = scrollY;
    box.current!.querySelector(state.at ? '[data-now]' : '.sessions, .lane + .lane')?.scrollIntoView({ block: 'nearest' });
    if (!opened.current) scrollTo(0, top);
    opened.current = true;
  }, [state.case, state.session, state.at, layout]);
  return <div className="msgs" ref={box}>
    <Sessions />
    <div className={`grid ${layout}`}><Lanes layout={layout} />{rows.map((row, n) => <Line key={n} row={row} layout={layout} first={rows[n - 1]?.phase !== row.phase} />)}</div>
    {trace.checks.map((_, n) => <Check key={n} check={n} />)}
  </div>;
}
