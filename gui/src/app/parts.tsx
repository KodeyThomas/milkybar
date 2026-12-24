import { Children, createContext, use, useEffect, useLayoutEffect, useMemo, useRef, useSyncExternalStore, type ReactNode } from 'react';
import type { Trace } from '../trace/format.ts';
import { inksOf, keysOf, playOf, rowsOf, type Ink } from '../state/model.ts';
import type { Store } from '../state/store.ts';
import { glide } from '../light/light.ts';

/** What follows from the trace alone, worked out once. */
export function factsOf(trace: Trace) {
  const inks = inksOf(trace), named = new Map<string, Ink>();
  trace.bindings.forEach((b, n) => { if (!named.get(b.name)) named.set(b.name, inks[n]!); });
  return { trace, inks, named, keys: keysOf(trace), rows: rowsOf(trace) };
}
interface World extends ReturnType<typeof factsOf> { store: Store; tell(text: string): void }
export const WorldContext = createContext<World | null>(null);
export const useWorld = () => use(WorldContext)!;

export function useNow() {
  const world = useWorld(), { store, trace } = world, state = useSyncExternalStore(store.watch, store.get), { run, honest } = trace.cases[state.case]!;
  const play = useMemo(() => playOf(trace, run, state.session), [trace, run, state.session]);
  const reference = useMemo(() => playOf(trace, honest, Math.min(state.session, trace.runs[honest]!.sessions.length - 1)), [trace, honest, state.session]);
  return { ...world, state, play, reference, send: store.send };
}

export const inkClass = (ink: Ink | undefined) => ink ? `ink-${ink}` : 't1';
export const inkVar = (ink: Ink) => ink ? `v-${ink}` : 't1';
export const short = (hex: string) => hex.length > 14 ? `${hex.slice(0, 6)}…${hex.slice(-4)}` : hex;

/** A sentence whose marked names have their colours, and whose long hex is shortened. */
export function Prose({ text }: { text: string }) {
  const { named } = useWorld();
  return text.split('\u0001').map((piece, n) => n % 2
    ? <span key={n} className={`mono ${inkClass(named.get(piece.replace('′', '')))}`}>{piece}</span>
    : piece.split(/([0-9a-f]{16,})/).map((bit, k) => k % 2 ? <span key={`${n}.${k}`} className="mono" title={bit}>{short(bit)}</span> : bit));
}

export function Seg({ children, small, label }: { children: ReactNode; small?: boolean; label: string }) {
  const box = useRef<HTMLDivElement>(null);
  useLayoutEffect(() => { if (box.current) glide(box.current); });
  // The font and the width of the window change the buttons without a render.
  useEffect(() => {
    const seg = box.current!, watch = new ResizeObserver(() => glide(seg));
    for (const button of seg.children) watch.observe(button, { box: 'border-box' });
    return () => watch.disconnect();
  }, [Children.count(children)]);
  return <div className={small ? 'seg sm' : 'seg'} ref={box} role="group" aria-label={label}>{children}</div>;
}

const ICONS = {
  play: <path d="M5 3.2v9.6l7.6-4.8z" />,
  pause: <path d="M4.5 3.5h2.6v9H4.5zM8.9 3.5h2.6v9H8.9z" />,
  prev: <path d="M10.8 3.6v8.8L4.6 8z" />,
  next: <path d="M5.2 3.6v8.8L11.4 8z" />,
  first: <path d="M3.4 3.6H5v8.8H3.4zM12.6 3.6v8.8L6.2 8z" />,
  last: <path d="M11 3.6h1.6v8.8H11zM3.4 3.6v8.8L9.8 8z" />,
  side: <g fill="none" stroke="currentColor" strokeWidth="1.3"><rect x="2" y="3" width="12" height="10" rx="2" /><path d="M6 3v10" /></g>,
  explain: <g fill="none" stroke="currentColor" strokeWidth="1.3"><rect x="2" y="3" width="12" height="10" rx="2" /><path d="M10 3v10" /></g>,
  theme: <><circle cx="8" cy="8" r="5.2" fill="none" stroke="currentColor" strokeWidth="1.3" /><path d="M8 2.8a5.2 5.2 0 0 1 0 10.4z" /></>,
};
export const Icon = ({ name }: { name: keyof typeof ICONS }) => <svg viewBox="0 0 16 16" fill="currentColor" aria-hidden="true">{ICONS[name]}</svg>;

export function IconButton({ icon, keys, label, onClick }: { icon: keyof typeof ICONS; keys: string; label: string; onClick(): void }) {
  return <button className="btn quiet sq" data-key={keys} title={label} aria-label={label.replace(/ \(.*/, '')} onClick={onClick}><Icon name={icon} /></button>;
}

export async function copy(text: string, said: string, tell: (text: string) => void) {
  try { await navigator.clipboard.writeText(text); tell(said); } catch { tell('The browser blocked copying'); }
}
