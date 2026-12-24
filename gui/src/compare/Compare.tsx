import { useEffect, useRef, useState } from 'react';
import { changed, groupOf, lineOf, listed, markedTitle, nameOf, sameValue, sourceOf, type Stop } from '../state/model.ts';
import type { Trace, Value } from '../trace/format.ts';
import { doing } from '../explain/story.ts';
import { Expression, Sessions, shown } from '../messages/Messages.tsx';
import { inkClass, Prose, Seg, useNow } from '../app/parts.tsx';
import { differences, parted, pieces, stepAt, windowOf, type CheckLine, type Line, type PartLine, type Step, type ValueLine } from './compare.ts';
import './compare.css';

/** The hex of one side. The digits that the other side does not have stand out. */
function Hex({ value, other }: { value: Value; other: Value | null }) {
  if (!('hex' in value) || !value.hex) return shown(value);
  if (!other || !('hex' in other)) return value.hex;
  const from = windowOf(value.hex, other.hex);
  return <>{from > 0 && '…'}{pieces(value.hex.slice(from), other.hex.slice(from)).map((p, n) => p.same ? p.text : <em key={n}>{p.text}</em>)}</>;
}

const Mark = ({ line }: { line: Line }) => <td className="bad">{parted(line) && <><span aria-hidden="true">≠</span><span className="sr">differs</span></>}</td>;

function CheckRow({ line }: { line: CheckLine }) {
  const { trace, state, play, reference } = useNow(), { role, uses } = trace.checks[line.check]!, attack = groupOf(trace, state.case) === 'attack';
  const differs = (b: number) => sameValue(play.held.get(b)?.value, reference.held.get(b)?.value) === false, moved = uses.filter(differs).length;
  const who = role === null ? 'the final check fails' : `${trace.roles[role]} rejects`;
  const here = line.here === null ? 'never ran' : !line.here ? `false, so ${who}` : moved ? `true, although ${moved} of its values ${moved === 1 ? 'differs' : 'differ'}` : 'true';
  return <tr className="cur"><th scope="row"><Expression check={line.check} /></th>
    <td className={line.honest ? 'ok' : 'warn'}>{line.honest === null ? 'never ran' : String(line.honest)}</td><Mark line={line} />
    <td className={line.here === null ? 'warn' : line.here && moved && attack ? 'bad' : 'ok'}>{here}</td></tr>;
}
function Both({ line }: { line: ValueLine | PartLine }) {
  const whole = (value: Value | null) => value && 'hex' in value ? value.hex : undefined, never = <span className="warn">never got here</span>;
  return <><td className="h64" title={whole(line.honest)}>{line.honest ? <Hex value={line.honest} other={line.here} /> : never}</td><Mark line={line} />
    <td className="h64 r" title={whole(line.here)}>{line.here ? <Hex value={line.here} other={line.honest} /> : never}</td></>;
}

function ValueRow({ line }: { line: ValueLine }) {
  const { trace, inks } = useNow(), role = trace.roles[trace.bindings[line.binding]!.role]!, name = nameOf(trace, line.binding);
  return <tr className={parted(line) ? 'apart-row' : undefined}><th scope="row" title={`${role}, ${name}`}><span className={inkClass(inks[line.binding])}>{name}{parted(line) && line.here ? '′' : ''}</span> <span className="who">{role}</span></th><Both line={line} /></tr>;
}

function PartRow({ line }: { line: PartLine }) {
  const { trace, inks } = useNow(), text = (sourceOf(trace, line.span) ?? lineOf(line.span)).replace(/\s+/g, ' ').replaceAll(' * ', '·');
  return <tr><th scope="row" title={text}>{text.split(/([A-Za-z_]\w*)/).map((word, n) => {
    const binding = n % 2 ? trace.bindings.findIndex(b => b.role === line.role && b.name === word) : -1;
    return binding < 0 ? word : <span key={n} className={inkClass(inks[binding])}>{word}</span>;
  })}</th><Both line={line} /></tr>;
}

/** A loop can give thousands of lines. The answer of an assertion is the last, so it always stays. */
const MOST = 120;
const Lines = ({ step: { lines } }: { step: Step }) => lines.map((line, n) => n >= MOST && n < lines.length - 1 ? n === MOST && <tr key={n}><td colSpan={4}>{(lines.length - 1 - MOST).toLocaleString('en-US')} more lines are not shown.</td></tr> : line.kind === 'check' ? <CheckRow key={n} line={line} /> : line.kind === 'part' ? <PartRow key={n} line={line} /> : <ValueRow key={n} line={line} />);

/** The line of the source at which a stop happens, if there is one. */
function placeOf(t: Trace, stop: Stop): string {
  const span = 'message' in stop ? t.messages[stop.message]!.span : 'check' in stop ? t.checks[stop.check]!.span : stop.kind === 'compute' ? t.bindings[stop.bindings[0]!]!.span : null;
  return span ? `${lineOf(span)}: ` : '';
}

function Nothing() {
  const { trace, send } = useNow(), groups = listed(trace).filter(g => g.group !== 'honest'), picks = groups.map(g => g.cases[0]!).concat(groups.flatMap(g => g.cases.slice(1))).slice(0, 3);
  return <div className="empty"><p className="t">Nothing to compare yet</p><p>This view sets a changed run beside the honest one. {picks.length ? 'Pick a change to start.' : 'This trace has no changed run.'}</p>
    <div>{picks.map(n => <button key={n} className="btn" onClick={() => send({ do: 'open', case: n })}><Prose text={markedTitle(trace, n)} /></button>)}</div></div>;
}

export function Compare() {
  const { trace, state, play, reference, send } = useNow(), [all, setAll] = useState(false), box = useRef<HTMLDivElement>(null), scenario = trace.cases[state.case]!;
  useEffect(() => { box.current?.querySelector('tr.cur, tr.apart-row')?.scrollIntoView({ block: 'nearest' }); }, [state.at, state.case, state.session, all]);
  if (scenario.run === scenario.honest) return <Nothing />;
  const apart = differences(trace, play, reference), altered = play.stops.findIndex(s => 'message' in s && play.session.transfers[s.message]!.action.kind !== 'deliver'), count = apart.reduce((sum, s) => sum + s.lines.length, 0), step = stepAt(trace, play, reference, state.at);
  // Without the values, the message that was changed is still known.
  const first = altered >= 0 && (apart[0]?.at == null || apart[0].at > altered) ? stepAt(trace, play, reference, altered) : apart[0];
  const { sessions } = trace.runs[scenario.run]!, elsewhere = sessions.findIndex(s => changed(s).length > 0), alone = scenario.honest !== trace.cases[0]!.run, name = alone ? 'Without the attacker' : 'Honest run';
  const hidden = [...play.held.values()].some(h => 'left_out' in h.value);
  const heading = (s: Step) => <>{placeOf(trace, s.stop)}<Prose text={doing(trace, s.at === null ? reference : play, s.stop)} /></>;
  return <div className="cmp"><div className="lad" ref={box} tabIndex={0} role="region" aria-label="Values in both runs">
    <Sessions />
    <div className="apart">
      <p>{first ? <><b>The runs part at </b>{heading(first)}</> : hidden ? 'This file leaves out values, so they cannot be compared.' : elsewhere >= 0 && elsewhere !== state.session ? `Nothing was changed in this session. The attacker acts in session ${elsewhere}.` : 'Nothing differs in this session.'}{alone && ' This attack drew random values of its own, and is compared with a run that has the same ones.'}{first && hidden && ' Values that this file leaves out are not compared.'}</p>
      {first && first.at !== null && first.at !== state.at && <button className="btn" onClick={() => { setAll(false); send({ do: 'go', at: first.at! }); }}>Go there</button>}
      {count > 0 && <Seg small label="Rows"><button aria-pressed={!all} onClick={() => setAll(false)}>This step</button><button aria-pressed={all} onClick={() => setAll(true)}>All that differ <span className="num">{count}</span></button></Seg>}
    </div>
    <table><thead><tr><th scope="col">{all && count ? 'All that differ' : <Prose text={doing(trace, play, step.stop)} />}</th><th scope="col">{name}</th><th><span className="sr">Differs</span></th><th scope="col"><Prose text={markedTitle(trace, state.case)} /></th></tr></thead>
      {all && count ? apart.map((s, n) => <tbody key={n}><tr className="at"><th scope="rowgroup" colSpan={4}>{s.at === null ? <>{heading(s)}<span className="who"> in the honest run only</span></> : <button onClick={() => { setAll(false); send({ do: 'go', at: s.at! }); }}>{heading(s)}</button>}</th></tr><Lines step={s} /></tbody>)
        : <tbody>{step.lines.length ? <Lines step={step} /> : <tr><td colSpan={4}>No values here.</td></tr>}</tbody>}
    </table>
  </div></div>;
}
