import { useEffect, useLayoutEffect, useMemo, useRef, useState, type ReactNode } from 'react';
import type { Span, Trace } from '../trace/format.ts';
import { sameValue, type Play } from '../state/model.ts';
import { comparePlaces, land, placesOf, ranOf, speaks, type Place, type Ran } from '../state/place.ts';
import { placeNow } from '../state/store.ts';
import { changedNames, styleOf, wordsOf } from '../timeline/blocks.ts';
import { Sessions, shown } from '../messages/Messages.tsx';
import { endStory } from '../explain/story.ts';
import { inkClass, Prose, Seg, useNow, useWorld } from '../app/parts.tsx';
import { beside, branched, columnOf, COMPARES, doesOf, find, FOLDED, KNOWN, linesOf, noteOf, partName, pointedAt, replayFor, routineName, takesOf, wordOf, type Named, type Note } from './read.ts';
import './code.css';

const nf = (n: number) => n.toLocaleString('en-US');
/** The run that differences are marked from. An attack can have values of its own, and then its honest run is not the listed one. */
export const honestWords = (t: Trace, n: number) => t.cases[n]!.honest === t.cases[0]!.run || t.runs[t.cases[n]!.honest]!.draws === t.runs[t.cases[0]!.run]!.draws ? 'the honest run' : 'the same run without the attacker';
export const usePlaceNow = () => { const now = useNow(); return { ...now, place: placeNow(now.trace, now.state) }; };

/* ---------- source ---------- */

const KEYWORDS = new Set('protocol group encoding hash role secret public knows step nonce let mut verify assert threat sessions network active passive corrupt goal secrecy soundness agreement accepts with on random reveal fn return if else for in match struct enum import as pub const true false sig kem mac kdf aead psk opaque'.split(' '));
interface LineProps { n: number; text: string; current: boolean; done: boolean; failed: boolean; range: [number, number] | null; value: { text: string; changed: boolean; said: string } | null; pick: (() => void) | null }

/** One line of the source. `range` is the expression that runs, in characters. */
export function SourceLine({ n, text, current, done, failed, range, value, pick }: LineProps) {
  const { named } = useWorld(), box = useRef<HTMLDivElement>(null), comment = text.indexOf('//');
  useEffect(() => {
    const el = box.current!, pane = el.parentElement!;
    if (!current || !pane.clientHeight) return;
    if (el.offsetTop < pane.scrollTop + 40 || el.offsetTop > pane.scrollTop + pane.clientHeight - 60) pane.scrollTop = el.offsetTop - pane.clientHeight * .5;
  });
  const draw = (piece: string, from: number): ReactNode[] => piece.split(/("[^"]*"|[A-Za-z_]\w*)/).map((word, k) => k % 2 === 0 || word.startsWith('"') ? word : <span key={`${from}.${k}`} className={named.has(word) ? inkClass(named.get(word)) : KEYWORDS.has(word) ? 'kw' : undefined}>{word}</span>);
  const code = comment < 0 ? text : text.slice(0, comment), cut = range && [Math.min(range[0], code.length), Math.min(range[1], code.length)] as const;
  return <div ref={box} className={`sl${current ? ' cur' : ''}${done ? ' done' : ''}${failed ? ' err' : ''}${pick ? ' can' : ''}`} data-line={n} onClick={pick ?? undefined} aria-current={current ? 'step' : undefined}>
    <span className="n">{n}</span><pre>{cut && cut[1] > cut[0] ? <>{draw(code.slice(0, cut[0]), 0)}<span className="ex">{draw(code.slice(...cut), cut[0])}</span>{draw(code.slice(cut[1]), cut[1])}</> : draw(code, 0)}{comment >= 0 && <span className="cm">{text.slice(comment)}</span>}{!text && ' '}</pre>
    {value && <span className={value.changed ? 'iv ch' : 'iv'}><span aria-hidden="true">{value.text}</span><span className="sr">{value.said}</span></span>}
  </div>;
}

function Source() {
  const { trace, state, play, reference, place, send } = usePlaceNow(), honest = honestWords(trace, state.case), ran = place && ranOf(trace, play, place.entry), stop = play.stops[state.at]!;
  const from: Span | null = place && ran ? placeSpan(ran, place) : 'message' in stop ? trace.messages[stop.message]!.span : 'check' in stop ? trace.checks[stop.check]!.span : stop.kind === 'compute' ? trace.bindings[stop.bindings[0]!]!.span : null;
  const file = from?.file ?? 0, lines = linesOf(trace, file);
  const held = (binding: number) => {
    const h = play.held.get(binding);
    if (!h) return null;
    if (h.from <= state.at) return h.value;
    if (!place || !ran || trace.bindings[binding]!.role !== play.entries[place.entry]!.role) return null;
    const made = ran.path.blocks.findIndex(b => b.binding === binding && (b.kind === 'draw' || b.kind === 'compute' || b.kind === 'decode'));
    return made >= 0 && made < place.block && play.entries[place.entry]!.binds.some(b => b.binding === binding) ? h.value : null;
  };
  const values = new Map<number, { text: string; changed: boolean; said: string }>(), received = new Set(trace.messages.map(m => m.receiver));
  trace.bindings.forEach((b, n) => {
    const span = received.has(n) ? trace.messages.find(m => m.receiver === n)!.span : b.span, value = held(n);
    if (!span || span.file !== file || !value) return;
    const changed = sameValue(value, reference.held.get(n)?.value) === false;
    values.set(span.line, { text: `${b.name}${changed ? '′' : ''} = ${shown(value)}`, changed, said: `${trace.roles[b.role]} has ${b.name}, ${shown(value)}${changed ? `, which differs from ${honest}` : ''}` });
  });
  trace.checks.forEach((c, n) => {
    const at = play.stops.findIndex(s => s.kind === 'check' && s.check === n);
    if (at < 0 || at > state.at || c.span.file !== file) return;
    const holds = play.session.checks[n] === 'holds';
    values.set(c.span.line, { text: String(holds), changed: !holds || trace.cases[state.case]!.goals.length > 0, said: `${c.role === null ? 'The final check' : `The check of ${trace.roles[c.role]}`} is ${holds}` });
  });
  const all = placesOf(trace, play, 'operation'), lineAt = (p: Place) => placeSpan(ranOf(trace, play, p.entry)!, p);
  const spots = new Map<number, Place[]>();
  for (const p of all) { const s = lineAt(p); if (s?.file === file) spots.set(s.line, [...spots.get(s.line) ?? [], p]); }
  const failed = new Set([...play.session.outcomes.flatMap(o => o.span?.file === file && o.result !== 'accepted' && o.result !== 'finished' ? [o.span.line] : []), ...trace.cases[state.case]!.goals.flatMap(g => trace.goals[g]!.span?.file === file ? [trace.goals[g]!.span!.line] : [])]);
  const passed = (p: Place) => place ? comparePlaces(p, place) <= 0 : p.entry < play.ran[state.at]!;
  return <section className="pane"><div className="phead"><span className="mono">{trace.files[file]!.path}</span></div>
    <div className="src" tabIndex={0} role="region" aria-label="Source">{lines ? lines.map((line, k) => {
      const n = k + 1, here = spots.get(n), on = from?.line === n;
      const range = on && from.start !== null && from.end !== null ? [columnOf(line, from.start), columnOf(line, Math.min(from.end, line.start + new TextEncoder().encode(line.text).length))] as [number, number] : null;
      return <SourceLine key={n} n={n} text={line.text} current={on} done={!!here?.some(passed)} failed={failed.has(n)} range={range} value={values.get(n) ?? null}
        pick={here ? () => send({ do: 'goto', place: here.find(p => place && comparePlaces(p, place) > 0) ?? here[0]! }) : null} />;
    }) : <p className="hint">This file leaves out the source.</p>}</div></section>;
}

/** Where in the source a place is: its instruction, or else its block. */
export function placeSpan(ran: Ran, place: Place): Span | null {
  const r = replayFor(ran), own = place.inside && place.step < r.size ? ran.code.at[r.row(place.step)]! - 1 : -1, block = ran.path.blocks[place.block]!.place;
  const spot = block !== null ? ran.code.places[block]! : own >= 0 ? ran.code.places[own]! : null, fine = own >= 0 ? ran.code.places[own]! : null;
  // An operation in a library is shown at the line of the protocol that called it.
  return fine && spot && fine.file === spot.file && fine.line === spot.line ? fine : spot;
}

const nothing = (t: Trace) => t.paths.length ? 'The instructions of this session were not recorded.' : 'This file leaves out what ran.';

/* ---------- instructions ---------- */

const ROW = 22;
const rank = (kind: string) => kind === 'crypto' ? 3 : kind === 'call' || kind === 'return' || kind === 'branch' || kind === 'end' ? 2 : kind === 'arithmetic' ? 1 : 0;
type Changed = ReadonlySet<string>;
const Word = ({ word, changed }: { word: Named; changed?: Changed | undefined }) => { const { trace, inks } = useWorld(); return word.binding === null ? KNOWN[word.hex] ?? word.text : <span className={inkClass(inks[word.binding])}>{partName(trace, word, changed)}</span>; };
const NoteText = ({ note, changed }: { note: Note; changed?: Changed | undefined }) => !note ? null : note.kind === 'word' ? <>{note.before} <Word word={note.word} changed={changed} /></> : note.kind === 'words' ? <Prose text={note.text} /> : <span className={note.kind === 'strong' ? 't1' : note.kind === 'bad' ? 'bad' : undefined}>{note.text}</span>;

export function InstructionRow({ pc, name, kind, depth, note, current, past, top, changed, pick }: { pc: number; name: string; kind: string; depth: number; note: Note; current: boolean; past: boolean; top: number; changed?: Changed | undefined; pick(): void }) {
  return <div className={`ir${current ? ' cur' : ''}${past ? ' past' : ''}`} style={{ top }} role="listitem" aria-current={current ? 'step' : undefined} onClick={pick}>
    <span className="pc">{pc.toString(16).padStart(4, '0')}</span><span className={`op c${rank(kind)}`} style={{ paddingLeft: Math.min(3, Math.max(0, depth - 1)) * 7 }}>{name}</span><span className="nt"><NoteText note={note} changed={changed} /></span></div>;
}

/** What an entry ran: a row for each block, and the instructions of the open one. Only rows on screen exist. */
export function Instructions({ play, place, pick }: { play: Play; place: Place | null; pick(place: Place): void }) {
  const { trace, state, reference } = useNow(), honest = honestWords(trace, state.case), changed = changedNames(trace, play, reference, place ? play.entries[place.entry]!.role : null), box = useRef<HTMLDivElement>(null), [view, setView] = useState({ top: 0, height: 600 });
  const ran = place && ranOf(trace, play, place.entry), open = place?.inside ? place.block : -1, inner = ran && open >= 0 ? ran.path.blocks[open]!.kept : 0, cut = ran && open >= 0 && ran.path.blocks[open]!.ran > inner ? 1 : 0;
  const parts = ran?.detail.against?.parts ?? null, split = ran && open >= 0 && parts !== null && parts > ran.starts[open]! && parts < ran.starts[open + 1]! ? parts - ran.starts[open]! : -1, rows = ran ? ran.path.blocks.length + inner + cut + (split >= 0 ? 1 : 0) : 0;
  const line = !place || !ran ? -1 : place.block + (place.inside ? 1 + place.step - ran.starts[place.block]! + (split >= 0 && place.step >= parts! ? 1 : 0) : 0);
  useLayoutEffect(() => {
    const el = box.current!, show = () => {
      const y = line * ROW;
      if (line >= 0 && (y < el.scrollTop + ROW * 2 || y > el.scrollTop + el.clientHeight - ROW * 3)) el.scrollTop = y - el.clientHeight * .45;
      setView({ top: el.scrollTop, height: el.clientHeight });
    }, watch = new ResizeObserver(show);
    show();
    watch.observe(el);
    return () => watch.disconnect();
  }, [line, ran]);
  const depth = useMemo(() => { let known = new Map<number, number>(); return (step: number) => { let d = known.get(step); if (d === undefined) known.set(step, d = replayFor(ran!).stack(step).depth); return d; }; }, [ran]);
  const out: ReactNode[] = [];
  if (place && ran) for (let k = Math.max(0, Math.floor(view.top / ROW) - 6), end = Math.min(rows, Math.ceil((view.top + view.height) / ROW) + 8); k < end; k++) {
    const after = open >= 0 ? k - open - 1 : -1, top = k * ROW + 8;
    if (open >= 0 && after >= 0 && after < inner + cut + (split >= 0 ? 1 : 0)) {
      if (after === split) { out.push(<div key={k} className="ir cutrow" style={{ top }}>From here on, {honest} executes other code.</div>); continue; }
      const nth = after - (split >= 0 && after > split ? 1 : 0), step = ran.starts[open]! + nth;
      if (nth >= inner) { out.push(<div key={k} className="ir t3" style={{ top }}>{nf(ran.path.blocks[open]!.ran - inner)} more ran, and are not in this file</div>); continue; }
      const r = replayFor(ran), op = r.operation(step), b = ran.path.blocks[open]!;
      let note = noteOf(trace, ran, open, step, step > place.step, changed);
      if (op.kind === 'branch' && b.kind === 'check' && step <= place.step && step === land(ran, place.entry, open).step) note = branched(ran, step) ? { kind: 'strong', text: 'true, so it goes on' } : { kind: 'bad', text: 'false, so it rejects' };
      out.push(<InstructionRow key={k} top={top} pc={ran.code.pc[r.row(step)]!} name={op.name} kind={op.kind} depth={depth(step)} note={note} changed={changed} current={step === place.step} past={step < place.step} pick={() => pick({ ...place, step })} />);
      continue;
    }
    const n = open >= 0 && k > open ? k - inner - cut - (split >= 0 ? 1 : 0) : k, b = ran.path.blocks[n]!, other = ran.detail.against?.differs.find(d => d.block === n);
    out.push(<div key={k} role="listitem" className={`ir h${styleOf(b) === 'math' ? ' m' : ''}${n === place.block && !place.inside ? ' cur' : ''}${n < place.block ? ' past' : ''}`} style={{ top }} onClick={() => pick(n === place.block ? { ...place, step: ran.starts[n]!, inside: !place.inside && b.kept > 0 } : land(ran, place.entry, n))}>
      <span className={n === open ? 'tri op' : 'tri'} /><span className={styleOf(b) === 'math' ? 'mono' : undefined}><Prose text={wordsOf(trace, ran.code, b, changed)} /></span><span className="cnt num">{nf(b.ran)}</span><span className={other ? 'ne bad' : 'ne'} title={other ? `${nf(other.instructions)} instructions see a different stack than in ${honest}` : undefined}>{other ? '≠' : ''}</span></div>);
  }
  return <div className="list" ref={box} tabIndex={0} role="list" aria-label="Instructions" onScroll={ev => setView({ top: ev.currentTarget.scrollTop, height: ev.currentTarget.clientHeight })}>
    {!ran && !play.entries.some(e => e.detail) ? <div className="empty"><p>{nothing(trace)}</p></div> : <div className="pad" style={{ height: rows * ROW + 16 }}>{out}</div>}</div>;
}

/* ---------- stack ---------- */

export function StackRow({ index, word, points = null, condition = false, changed, taken, last, only, differs }: { index: number; word: Named; points?: Named | null; condition?: boolean; changed?: Changed | undefined; taken: boolean; last: boolean; only: boolean; differs: boolean }) {
  const { trace, inks } = useWorld(), shown = points ?? word, own = partName(trace, shown, changed) || (KNOWN[shown.hex] ?? (condition ? String(word.hex === '1') : '')), name = points ? `→ ${own || points.text}` : own;
  return <div className={`sw${taken ? ' take' : ''}${last ? ' lastt' : ''}${only ? ' only' : ''}`} title={`0x${word.hex}${points ? `\npoints to 0x${points.hex}` : ''}${own ? `\n${shown.binding === null ? '' : 'same as '}${own}` : ''}`}><span className="i">{index || 'top'}</span><span className="h">{word.text}</span><span className={`l ${shown.binding === null ? 't3' : inkClass(inks[shown.binding])}`}>{name}</span><span className="bad">{differs && <><span aria-hidden="true">≠</span><span className="sr">differs</span></>}</span></div>;
}

const MANY = 8, MOST = 64;
/** The stack of the current call at a place, from its top. `other` is the run to mark differences from. */
export function Stack({ play, place, other, after = false }: { play: Play; place: Place; other: Play | null; after?: boolean }) {
  const { trace, state, reference } = useNow(), changed = changedNames(trace, play, reference, play.entries[place.entry]!.role), [wide, setWide] = useState(false), ran = ranOf(trace, play, place.entry);
  if (!ran) return <p className="small">This file leaves out the stack.</p>;
  const r = replayFor(ran);
  if (place.step >= r.size) return null;
  const step = after && place.step + 1 < r.size ? place.step + 1 : place.step, { words } = r.stack(step), stack = words.toReversed().map(w => wordOf(ran, w)), takes = place.inside && step === place.step ? takesOf(ran, step, stack.length) : 0;
  const partner = other && other !== play ? beside(trace, play, other, { ...place, step }) : null, theirs = partner && replayFor(partner.ran).stack(partner.step).words.toReversed().map(w => replayFor(partner.ran).word(w));
  if (!stack.length) return <p className="small">The stack is empty.</p>;
  const rows: ReactNode[] = [], single = (n: number) => n < stack.length && stack[n]!.hex.length <= 2;
  let apart = 0;
  for (let n = 0; n < stack.length; n++) {
    let run = 0;
    if (!wide && n >= takes) while (single(n + run)) run++;
    if (run >= MANY) { rows.push(<button key={n} className="sw many" title="Show each byte" onClick={() => setWide(true)}><span className="i">{n || 'top'}</span><span className="t3">{run} single bytes</span><span className="t3">Show</span></button>); n += run - 1; continue; }
    if (!wide && rows.length >= MOST) { rows.push(<button key={n} className="sw many" onClick={() => setWide(true)}><span className="i" /><span className="t3">{nf(stack.length - n)} more words</span><span className="t3">Show</span></button>); break; }
    const points = n > 0 && n < takes && r.operation(step).kind === 'crypto' ? pointedAt(ran, place.block, step, words[words.length - 1 - n]!) : null;
    const target = points && partner ? pointedAt(partner.ran, place.block, partner.step, replayFor(partner.ran).stack(partner.step).words.at(-1 - n)!) : null;
    const differs = !!theirs && (theirs[n] !== stack[n]!.hex || (!!points && !!target && points.hex !== target.hex));
    if (differs) apart++;
    rows.push(<StackRow key={n} index={n} word={stack[n]!} points={points} changed={changed} condition={n === 0 && ((r.operation(step).kind === 'branch' && takes === 1) || (step > ran.starts[place.block]! && COMPARES.test(r.operation(step - 1).name)))} taken={n < takes} last={n === takes - 1} only={takes === 1 && n === 0} differs={differs} />);
  }
  return <><div className="stk">{rows}</div>{apart > 0 && <p className="small"><span className="bad">≠</span> differs from {honestWords(trace, state.case)}</p>}{wide && <button className="btn quiet" onClick={() => setWide(false)}>Fold single bytes</button>}</>;
}

/* ---------- the pane on the right ---------- */

export function Instruction() {
  const { trace, state, play, reference, place, send } = usePlaceNow(), [after, setAfter] = useState(false), ran = place && ranOf(trace, play, place.entry);
  if (!place || !ran) return <p>{play.entries.some(e => e.detail) ? 'Nothing has run yet. Step forward to begin.' : nothing(trace)}</p>;
  const block = ran.path.blocks[place.block]!, changed = changedNames(trace, play, reference, play.entries[place.entry]!.role), end = !state.place && state.at === play.stops.length - 1 ? endStory(trace, state.case, play) : null, other = play === reference ? null : reference;
  const ending = end && <div className="part ending"><h3><Prose text={end.head} /></h3>{end.parts[0]!.text.map((t, n) => <p key={n}><Prose text={t} /></p>)}<button className="btn" onClick={() => send({ do: 'view', view: 'messages' })}>The whole story <kbd>1</kbd></button></div>;
  if (!place.inside) return <><div className="opname words"><span><Prose text={wordsOf(trace, ran.code, block, changed)} /></span><span className="g num">{nf(block.gas)} gas</span></div><p>{nf(block.ran)} instructions, folded. {FOLDED[block.kind]}</p>
    {block.kept > 0 ? <><button className="btn" onClick={() => send({ do: 'goto', place: { ...place, inside: true } })}>Open them <kbd>↓</kbd></button><div className="sub"><span>Stack at the start</span></div><Stack play={play} place={place} other={other} /></> : <p>They and their stack are not in this file, to keep it small.</p>}{ending}</>;
  const r = replayFor(ran), row = r.row(place.step), op = r.operation(place.step), next = place.step + 1 < ran.starts[place.block + 1]! ? r.row(place.step + 1) : -1, extra = ran.path.extra;
  let gas = op.gas;
  for (let n = 0; n < extra.length; n += 2) if (extra[n] === place.step) gas += extra[n + 1]!;
  const wrote = ran.path.writes.filter(w => w.at === place.step), does = doesOf(op, ran.code.arg[row]!, op.kind === 'call' ? ran.code.routines[ran.code.arg[row]!]!.name : '', op.kind === 'return' && next >= 0 ? routineName(ran.code.routines[ran.code.of[next]!]!.name) : '');
  return <><div className="opname"><span>{op.name}</span><span className="g num">{nf(gas)} gas</span></div>{does && <p>{does}</p>}
    {speaks(block) && <p className="mono about"><Prose text={wordsOf(trace, ran.code, block, changed)} /></p>}
    {wrote.map((w, n) => <div key={n}><div className="sub"><span>Writes to memory at 0x{w.offset.toString(16)}</span></div><div className="stk">{w.words.slice(0, 8).map((x, k) => { const word = wordOf(ran, x); return <div key={k} className="sw wrote" title={`0x${word.hex}`}><span className="h">{word.text}</span><span className="l">{partName(trace, word, changed) || KNOWN[word.hex]}</span></div>; })}</div></div>)}
    <div className="sub"><span>Stack{after ? '' : `, it takes ${takesOf(ran, place.step, r.stack(place.step).words.length)}`}</span>{next >= 0 && <Seg small label="Stack"><button aria-pressed={!after} onClick={() => setAfter(false)}>Before</button><button aria-pressed={after} onClick={() => setAfter(true)}>After</button></Seg>}</div>
    <Stack play={play} place={place} other={other} after={after && next >= 0} />{ending}</>;
}

/* ---------- the view ---------- */

function Find({ ran, place }: { ran: Ran; place: Place }) {
  const { send } = useNow(), [query, setQuery] = useState(''), found = useMemo(() => find(ran, query), [ran, query]), at = found.indexOf(place.step);
  const go = (by: 1 | -1) => {
    if (!found.length) return;
    const step = by > 0 ? found.find(s => s > place.step || (s === place.step && !place.inside)) ?? found[0]! : found.findLast(s => s < place.step) ?? found.at(-1)!;
    send({ do: 'goto', place: { entry: place.entry, block: ran.starts.findLastIndex((s, n) => s <= step && n < ran.path.blocks.length && ran.path.blocks[n]!.kept > 0), step, inside: true } });
  };
  return <span className="find"><input id="find" type="search" value={query} placeholder="Find" aria-label="Find an operation, a function, an offset or a constant" onChange={ev => setQuery(ev.target.value)} onKeyDown={ev => {
    if (ev.key === 'Enter') { ev.preventDefault(); go(ev.shiftKey ? -1 : 1); } else if (ev.key === 'Escape') { setQuery(''); ev.currentTarget.blur(); } else return;
    ev.stopPropagation();
  }} />{query ? <span className="num t3" role="status">{found.length ? `${at >= 0 && place.inside ? `${nf(at + 1)} of ` : ''}${nf(found.length)}` : 'none'}</span> : <kbd data-key="g">g</kbd>}</span>;
}

export function CodeView() {
  const { trace, play, place, send } = usePlaceNow(), ran = place && ranOf(trace, play, place.entry), entry = place && play.entries[place.entry]!;
  const routine = ran && place.inside && place.step < replayFor(ran).size ? ran.code.routines[ran.code.of[replayFor(ran).row(place.step)]!]!.name : '';
  return <div className="codes"><Sessions /><div className="code"><Source /><section className="pane"><div className="phead"><span className="fnh">{entry ? <>{entry.role === null ? 'All roles' : trace.roles[entry.role]} <span className="t3">›</span> {trace.phases[entry.phase]!.name}{routine && routine !== entry.symbol && !routine.startsWith('<entry ') && <> <span className="t3">›</span> <span className="mono">{routine}</span></>}</> : 'Instructions'}</span>{ran && place && <Find ran={ran} place={place} />}</div>
    <Instructions play={play} place={place} pick={p => send({ do: 'goto', place: p })} /></section></div></div>;
}
