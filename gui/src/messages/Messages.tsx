import { useEffect, useRef, type CSSProperties } from 'react';
import type { Value } from '../trace/format.ts';
import { actionWords, alterWords, busySession, changed, goalKind, groupOf, keptSecret, lineOf, marked, nameOf, sameValue, senderRole, sentName, sourceOf, type Row } from '../state/model.ts';
import { usable, type Move } from '../state/store.ts';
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

function Held({ binding, own }: { binding: number; own?: 'left' | 'right' }) {
  const { trace, state, play, inks, tell } = useNow(), differs = useDiffers();
  const b = trace.bindings[binding]!, held = play.held.get(binding), on = held !== undefined && held.from <= state.at, other = on && differs(binding);
  const secret = keptSecret(trace, play.session, binding), text = on ? shown(held.value) : '';
  const take = () => {
    if (!on || !('hex' in held.value)) return;
    if (secret) tell(`${b.name} is secret, so it is not copied`);
    else void copy(held.value.hex, `${b.name} copied`, tell);
  };
  return <button key={`${text}${other}`} className={`val${own ? ` own ${own}` : ''}${on ? ' fresh' : ' off'}${other ? ' ch' : ''}`} disabled={!on} data-value={`${trace.roles[b.role]} ${b.name}`}
    style={{ '--val': other ? 'var(--bad)' : `var(--${inkVar(inks[binding]!)})` } as CSSProperties}
    title={on ? `${b.type}${secret ? ', secret' : ''}\n${'hex' in held.value ? held.value.hex : text}` : `${trace.roles[b.role]} does not have ${b.name} yet`} onClick={take}>
    <b className={inkClass(inks[binding])}>{b.name}{other ? '′' : ''}</b><span className="hex">{text}</span>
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

function Wire({ message }: { message: number }) {
  const { trace, state, play, inks } = useNow(), canvas = useRef<HTMLCanvasElement>(null), light = useRef<Beam>(null), was = useRef(-1);
  const m = trace.messages[message]!, { action } = play.session.transfers[message]!, back = senderRole(trace, message) > trace.bindings[m.receiver]!.role;
  const from = play.stops.findIndex(s => (s.kind === 'arrive' || s.kind === 'lost') && s.message === message), on = from >= 0 && from <= state.at;
  useEffect(() => {
    const el = canvas.current!, look = { ink: inkVar(inks[m.sender]!), dir: back ? 'rtl' as const : 'ltr' as const, mode: action.kind === 'deliver' ? 'd' as const : action.kind === 'drop' ? 'x' as const : 'a' as const, on, mid: el.parentElement!.querySelector<HTMLElement>('.mid') };
    if (light.current?.el !== el) light.current = beam(el, { ...look, on: false });
    light.current.set({ ...look, now: was.current < 0 });
    was.current = state.at;
  });
  return <div className={`wire ${inkClass(inks[m.sender])}`} data-wire={sentName(trace, message)}><canvas ref={canvas} />{m.alter ? <Switch message={message} /> : <div className="mid"><span className="pub">known beforehand</span></div>}</div>;
}

const Nothing = () => <span />;

function Line({ row, first }: { row: Row; first: boolean }) {
  const { trace, state, play } = useNow(), stop = play.stops[state.at]!, many = trace.roles.length > 2;
  const phase = 'message' in stop ? trace.messages[stop.message]!.phase : 'check' in stop ? trace.checks[stop.check]!.phase : -1;
  const label = first ? trace.phases[row.phase]!.name : '', now = first && phase === row.phase ? 'step now' : 'step';
  if (row.kind === 'own') {
    const who = many ? trace.roles[trace.bindings[(row.left ?? row.right)!]!.role] : '';
    return <><span className={now}>{[label, who].filter(Boolean).join(', ')}</span>{row.left === null ? <Nothing /> : <Held binding={row.left} own="left" />}<span />{row.right === null ? <Nothing /> : <Held binding={row.right} own="right" />}</>;
  }
  const m = trace.messages[row.message]!, [left, right] = senderRole(trace, row.message) <= trace.bindings[m.receiver]!.role ? [m.sender, m.receiver] : [m.receiver, m.sender];
  const who = many ? `${trace.roles[row.left]}, ${trace.roles[row.right]}` : '';
  return <>{label || who ? <span className={now}>{[label, who].filter(Boolean).join(': ')}</span> : <Nothing />}<Held binding={left} /><Wire message={row.message} /><Held binding={right} /></>;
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
  return <section className="check" data-check={span.line}>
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

export function Messages() {
  const { trace, rows, play } = useNow(), two = trace.roles.length === 2;
  const busy = play.session.transfers.some(x => x.action.kind !== 'deliver');
  return <div className="msgs">
    <Sessions />
    <div className="grid">
      <span className="lane" /><span className="lane">{two ? trace.roles[0] : ''}</span><span className={busy ? 'lane mid on' : 'lane mid'}>{trace.threat.network === 'passive' ? 'Attacker, listening only' : 'Attacker'}</span><span className="lane">{two ? trace.roles[1] : ''}</span>
      {rows.map((row, n) => <Line key={n} row={row} first={rows[n - 1]?.phase !== row.phase} />)}
    </div>
    {trace.checks.map((_, n) => <Check key={n} check={n} />)}
  </div>;
}
