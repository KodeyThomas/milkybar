type Lch4 = [number, number, number, number];
type Lch = [number, number, number];
type Canvas = HTMLCanvasElement;
interface Item<O> { el: Canvas; o: O; jump(): void; draw(now: number, dt: number): boolean; set(o: Partial<O> & { now?: boolean }): void }
export interface RimPart { ink: string; on: number }
export interface Rim extends Item<{ parts: RimPart[] }> { press(x?: number): void }
export interface BeamLook { ink: string; dir: 'ltr' | 'rtl'; mode: 'd' | 'a' | 'x'; on: boolean; mid: HTMLElement | null }
export type Beam = Item<BeamLook>;
export interface TrackLook { segs: { x: number; w: number; ink: string }[]; cols: [number, number][]; at: number }
export type Track = Item<TrackLook>;

const calm = matchMedia('(prefers-reduced-motion: reduce)'), items = new Set<Item<never>>(), root = document.documentElement;
const TAU = Math.PI * 2, clamp = (v: number, a = 0, b = 1) => Math.min(b, Math.max(a, v)), frac = (n: number) => n - Math.floor(n), hash = (n: number) => frac(Math.sin(n * 127.1 + 11.7) * 43758.5453), ease = (t: number) => 1 - (1 - t) ** 3;
let inks: { [name: string]: Lch } | null = null, energy = 0, awake = 0, clock = 0, last = 0, raf = 0;

function ink(name: string): Lch {
  if (!inks) inks = {}; const known = inks[name]; if (known) return known;
  const m = getComputedStyle(root).getPropertyValue('--' + name).match(/oklch\(\s*([\d.]+)(%?)\s+([\d.]+)\s+([\d.]+|none)/);
  return inks[name] = m ? [m[2] ? +m[1]! / 100 : +m[1]!, +m[3]!, m[4] === 'none' ? 0 : +m[4]!] : [.6, 0, 0];
}
function mix(a: Lch, b: Lch, t: number): Lch { if (!a[1]) a = [a[0], 0, b[2]]; if (!b[1]) b = [b[0], 0, a[2]]; const d = ((b[2] - a[2] + 540) % 360) - 180; return [a[0] + (b[0] - a[0]) * t, a[1] + (b[1] - a[1]) * t, a[2] + d * t]; }
const css = (c: Lch, a = 1) => `oklch(${clamp(c[0]).toFixed(3)} ${Math.max(0, c[1]).toFixed(3)} ${c[2].toFixed(1)} / ${clamp(a).toFixed(3)})`;
function fit(el: Canvas): [CanvasRenderingContext2D, number, number] { const d = Math.min(3, devicePixelRatio || 1), w = el.clientWidth, h = el.clientHeight; if (el.width !== Math.round(w * d) || el.height !== Math.round(h * d)) { el.width = Math.round(w * d); el.height = Math.round(h * d); } const c = el.getContext('2d')!; c.setTransform(d, 0, 0, d, 0, 0); c.clearRect(0, 0, w, h); return [c, w, h]; }

function frame(now: number) {
  raf = 0; const dt = Math.min(50, now - last), up = now < awake && !calm.matches; last = now;
  energy += ((up ? 1 : 0) - energy) * Math.min(1, dt / (up ? 160 : 450)); if (!up && energy < .01) energy = 0; clock += dt / 1000 * energy;
  let busy = energy > 0; for (const it of items) { if (!it.el.isConnected) items.delete(it); else if (it.draw(now, dt)) busy = true; } if (busy) go();
}
const go = () => { if (!raf) { last = performance.now(); raf = requestAnimationFrame(frame); } };
export const wake = (ms = 2600) => { awake = Math.max(awake, performance.now() + ms); go(); };
function add<I extends { el: Canvas; o: object; jump(): void; draw(now: number, dt: number): boolean }>(it: I) { items.add(it as never); go(); return Object.assign(it, { set({ now, ...o }: { now?: boolean }) { Object.assign(it.o, o); if (now) it.jump(); go(); } }); }
for (const e of ['pointermove', 'pointerdown', 'keydown']) addEventListener(e, () => wake(), { passive: true, capture: true });
addEventListener('resize', go); new MutationObserver(() => { inks = null; go(); }).observe(root, { attributes: true, attributeFilter: ['data-theme'] });

export function rim(btn: HTMLElement): Rim {
  const halo = document.createElement('canvas'), el = document.createElement('canvas'); halo.className = 'halo'; el.className = 'rim'; btn.prepend(halo, el);
  const it = { el, o: { parts: [{ ink: 't1', on: 0 }] as RimPart[] }, lit: [] as number[], wave: -1, at: .5, hover: 0, red: undefined as number | undefined,
  jump() { it.lit = it.o.parts.map(p => p.on); }, press(x?: number) { it.wave = performance.now(); it.at = x === undefined ? .75 : x; wake(); },
  draw(now: number, dt: number): boolean {
    const [c, w, h] = fit(el), dark = root.dataset['theme'] !== 'light', { parts } = it.o; if (w < 8) return false; let busy = false;
    const m = 4, r = (h - m * 2) / 2, S = w - m * 2 - r * 2, L = S * 2 + TAU * r, N = Math.round(L / 1.25);
    parts.forEach((p, i) => { const a = it.lit[i] ?? 0, d = p.on - a; if (Math.abs(d) > .004 && !calm.matches) { it.lit[i] = a + d * Math.min(1, dt / 130); busy = true; } else it.lit[i] = p.on; });
    it.hover = it.hover + ((btn.matches(':hover, :focus-visible') ? 1 : 0) - it.hover) * (calm.matches ? 1 : Math.min(1, dt / 120));
    const end = parts[parts.length - 1]!, red = end.ink === 'bad' && end.on ? 1 : 0; it.red = it.red === undefined || calm.matches || Math.abs(red - it.red) < .01 ? red : it.red + (red - it.red) * Math.min(1, dt / 180); if (it.red !== red) busy = true; const light = mix(ink('t1'), ink('bad'), it.red);
    const wt = it.wave < 0 || calm.matches ? 2 : (now - it.wave) / 850; if (wt < 1) busy = true;
    const pt = (u: number): Lch4 => { let d = frac(u) * L; if (d < S) return [m + r + d, m, 0, -1]; d -= S; if (d < Math.PI * r) { const a = d / r - Math.PI / 2; return [w - m - r + Math.cos(a) * r, h / 2 + Math.sin(a) * r, Math.cos(a), Math.sin(a)]; } d -= Math.PI * r; if (d < S) return [w - m - r - d, h - m, 0, 1]; d -= S; const a = d / r + Math.PI / 2; return [m + r + Math.cos(a) * r, h / 2 + Math.sin(a) * r, Math.cos(a), Math.sin(a)]; };
    for (let i = 0; i < N; i++) {
      const u = i / N, q = u * parts.length, k = Math.floor(q) % parts.length, f = frac(q); let col = light, a = 1, wide = 1.7;
      const s = .5 + .5 * Math.sin(TAU * (2 * u - clock * .24) + 1.4 * Math.sin(TAU * (u + clock * .11)));
      a = clamp((it.lit[k]! * 1.12 - f) * 9) * (.5 + .5 * s);
      if (wt < 1) { let d = Math.abs(u - it.at); d = Math.min(d, 1 - d) * 2; const b = Math.exp(-(((d - ease(wt) * 1.12) / .1) ** 2)) * (1 - wt * .6); wide += b * 1.5; a = Math.max(a, b * .9); if (dark) col = [col[0] + b * .25, col[1] * (1 - b * .4), col[2]]; }
      if (a < .02) continue; col = mix(col, [dark ? .1 : 1, 0, col[2]], 1 - a); const A = pt(u - .6 / N), B = pt(u + 2.4 / N); c.strokeStyle = css(col); c.lineWidth = wide; c.beginPath(); c.moveTo(A[0], A[1]); c.lineTo(B[0], B[1]); c.stroke();
    }
    const [g] = fit(halo); if (dark) g.drawImage(el, 0, 0, w, h); return busy || Math.abs((btn.matches(':hover, :focus-visible') ? 1 : 0) - it.hover) > .02;
  } };
  it.jump(); btn.addEventListener('pointerdown', e => { const b = btn.getBoundingClientRect(); it.press(e.clientY < b.top + b.height / 2 ? .22 : .72); }); btn.addEventListener('pointerenter', go); btn.addEventListener('pointerleave', go); return add(it);
}

export function beam(el: Canvas, o: BeamLook): Beam {
  const it = { el, o, p: 0, jump() { it.p = it.o.on ? 1 : 0; },
  draw(_now: number, dt: number): boolean {
    const { ink: name, dir, mode, on, mid } = it.o, [c, w, h] = fit(el); if (w < 8) return false; let busy = false; const goal = on ? 1 : 0;
    if (it.p !== goal) { it.p = calm.matches || !goal ? goal : Math.min(1, it.p + dt / 520); busy = it.p !== goal; }
    const y = Math.round(h / 2), rtl = dir === 'rtl', dark = root.dataset['theme'] !== 'light', a = mid ? mid.offsetLeft : w / 2, b = mid ? a + mid.offsetWidth : w / 2, m0 = rtl ? w - b : a, m1 = rtl ? w - a : b, end = w - 9, head = it.p * end, X = (x: number) => rtl ? w - x : x, col = ink(name), bad = ink('bad');
    const bar = (x0: number, x1: number, t: number, f: string | CanvasGradient) => { if (x1 <= x0) return; c.fillStyle = f; c.fillRect(Math.min(X(x0), X(x1)), y - t / 2, x1 - x0, t); };
    bar(0, end, 1, css(ink('t1'), dark ? .1 : .12)); const honest = Math.min(head, mode === 'd' ? end : m0);
    const lit = (x0: number, x1: number, k: Lch, a: number) => { if (dark) { const g = c.createLinearGradient(0, y - 8, 0, y + 8); g.addColorStop(0, css(k, 0)); g.addColorStop(.5, css(k, .2 * a)); g.addColorStop(1, css(k, 0)); bar(x0, x1, 16, g); } bar(x0, x1, 2, css(k, a)); };
    if (honest > 0) lit(0, honest, col, 1);
    if (it.p > 0 && it.p < 1 && (mode !== 'x' || head < m0)) { bar(Math.max(0, head - 26), head, 2, css(mix(col, [dark ? 1 : .35, .02, col[2]], .7))); }
    if (mode === 'a' && head > m1) lit(m1, Math.min(head, end), bad, 1);
    if (mode === 'x' && head > m1) for (let x = m1; x < Math.min(head, m1 + 48); x += 2) lit(x, x + 2, col, (1 - (x - m1) / 48) ** 1.6);
    if (it.p > .985 && mode !== 'x') { c.fillStyle = css(mode === 'a' ? bad : col); c.beginPath(); c.moveTo(X(end - 1), y - 5); c.lineTo(X(w - 1), y); c.lineTo(X(end - 1), y + 5); c.closePath(); c.fill(); } return busy;
  } };
  return add(it);
}

export function track(el: Canvas): Track {
  const it = { el, o: { segs: [], cols: [], at: 0 } as TrackLook, at: null as number | null, jump() { it.at = it.o.at; },
  draw(_now: number, dt: number): boolean {
    const [c, w, h] = fit(el); if (w < 8) return false; let busy = false; if (it.at === null || calm.matches || el.closest('.drag')) it.at = it.o.at; const d = it.o.at - it.at; if (Math.abs(d) > .5) { it.at += d * Math.min(1, dt / 55); busy = true; } else it.at = it.o.at;
    for (const s of it.o.segs) { const cut = clamp(it.at - s.x, 0, s.w); c.fillStyle = css(ink('t1'), .13); c.fillRect(s.x, h - 2, s.w, 2); if (cut) { c.fillStyle = css(ink(s.ink)); c.fillRect(s.x, h - 2, cut, 2); } }
    const bad = ink('bad'); for (const [x, v] of it.o.cols) { const n = 1 + Math.round(v * 5), past = x <= it.at; for (let r = 0; r < n; r++) { const z = hash(x * 3.7 + r * 17.3); if (r && z < r / (n + 1) * .7 + .1 * Math.sin(clock * 2.2 + z * 40)) continue; c.fillStyle = css(bad, past ? 1 - r * .09 : .34); c.fillRect(x, h - 6 - r * 3, 2, 2); } } return busy;
  } };
  return add(it);
}

export function glide(seg: HTMLElement) { const b = seg.querySelector<HTMLElement>('[aria-pressed=true]'); seg.style.setProperty('--x', (b ? b.offsetLeft : 0) + 'px'); seg.style.setProperty('--w', (b ? b.offsetWidth : 0) + 'px'); if (!seg.dataset['set']) { void seg.offsetWidth; requestAnimationFrame(() => { seg.dataset['set'] = '1'; }); } }
const downs = new WeakMap<Element, number>();
export function hit(key: string) { for (const el of document.querySelectorAll(`[data-key~="${CSS.escape(key === ' ' ? 'space' : key)}"]`)) { el.classList.add('hit'); clearTimeout(downs.get(el)); downs.set(el, window.setTimeout(() => el.classList.remove('hit'), 170)); } }

{ const n = 48, cv = document.createElement('canvas'); cv.width = cv.height = n * 2; const c = cv.getContext('2d')!; c.scale(2, 2); c.fillStyle = '#ff4f49'; for (let x = 0; x < n; x += 3) for (let y = 0; y < n; y += 3) if (hash(x * 5.3 + y * 9.1) > .5) { c.globalAlpha = .25 + .5 * hash(x * 2.1 + y * 3.3); c.fillRect(x, y, 2, 2); } root.style.setProperty('--grain', `url(${cv.toDataURL()})`); }
