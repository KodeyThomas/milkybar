'use strict';
const $ = (s, b = document) => b.querySelector(s), $$ = (s, b = document) => [...b.querySelectorAll(s)], root = document.documentElement;
const v = (n, q = '') => `<span class="mono ink-${n}">${n}${q}</span>`;
const C = $$('.cs-c').filter((e, i, a) => a.findIndex(q => q.id === e.id) === i).map(e => ({ g: e.dataset.group, id: e.id, name: $('h2', e).textContent, opt: $('.cs-pick', e) && [$('.cs-pick > span', e).textContent, $$('.cs-pick button', e).map(b => b.textContent.trim())] }));

const STATE = ['Keep', 'Change']; let FB = {}; try { FB = JSON.parse(localStorage.getItem('mb-components') || '{}'); } catch { }
const say = (id, o) => { FB[id] = { ...FB[id], ...o }; try { localStorage.setItem('mb-components', JSON.stringify(FB)); } catch { } count(); }, chosen = id => (FB[id] || {}).o || 0;
const done = id => FB[id] && (FB[id].v !== undefined || FB[id].t || FB[id].o !== undefined);
$('.cs-nav').innerHTML = C.map((c, i) => `${i && C[i - 1].g === c.g ? '' : `<p>${c.g}</p>`}<a href="#${c.id}"><span>${c.name}</span><i></i></a>`).join('');
$('.cs-how').innerHTML = 'Every preview below is the real component. Mark what to keep and what to change, then copy your feedback. <kbd data-key="j">j</kbd> <kbd data-key="k">k</kbd> move between components, <kbd data-key="a">a</kbd> keeps one, <kbd data-key="x">x</kbd> asks for a change.';
$('#theme').innerHTML = ICON.theme;
for (const c of C) {
  $(`#${c.id} .cs-stage`).insertAdjacentHTML('afterend', `<div class="cs-fb"><div class="seg">${STATE.map((t, i) => `<button data-fb="${i}" aria-pressed="${(FB[c.id] || {}).v === i}">${t}</button>`).join('')}</div><input aria-label="Your note on ${c.name}" placeholder="What would you change?"></div>`);
  const i = $(`#${c.id} .cs-fb input`); i.value = (FB[c.id] || {}).t || ''; i.oninput = () => say(c.id, { t: i.value.trim() }); i.onkeydown = e => { if (e.key === 'Enter' || e.key === 'Escape') i.blur(); e.stopPropagation(); };
}
function count() { $('.cs-n').textContent = `${C.filter(c => done(c.id)).length} of ${C.length} reviewed`; for (const a of $$('.cs-nav a')) { const f = FB[a.hash.slice(1)]; $('i', a).textContent = f && f.v !== undefined ? STATE[f.v].toLowerCase() : f && f.t ? 'note' : f && f.o !== undefined ? 'picked' : ''; } }
count();
function report() {
  const o = [`Milkybar components, ${root.dataset.theme} theme`], left = C.filter(c => !done(c.id)).map(c => c.name);
  for (const { id, name, opt } of C) { const f = FB[id]; if (done(id)) o.push(`- ${name}: ${f.v !== undefined ? STATE[f.v].toLowerCase() : f.t ? 'note' : 'picked'}${opt ? `. ${opt[0]}: ${opt[1][f.o || 0]}` : ''}${f.t ? `. ${f.t}` : ''}`); }
  if (left.length) o.push(`Not reviewed: ${left.join(', ')}`); return o.join('\n');
}

const arcs = (n, alt = '', end = 't1') => ['X', 'R', 'c', 's'].map((q, i) => ({ ink: 'v-' + q, on: +(i < n), alt: alt.includes(q) })).concat({ ink: end, on: +(n > 4), alt: end === 'bad' });
const RIMS = { live: arcs(5), none: arcs(0), part: arcs(3), ddd: arcs(5), sds: arcs(5, 'Rs', 'bad'), playing: arcs(2) }, LOOK = ['run', 'flow', 'quiet'], BLOOK = ['solid', 'dash'], MODES = { live: 'a', X: 'd', c: 'd', s: 'a', x: 'x', off: 'd' }, made = new Map();
const of = (sel, f) => { for (const [el, it] of made) if (!el.isConnected) made.delete(el); else if (el.matches(sel)) f(it, el); };
const find = (box, s) => (box.matches && box.matches(s) ? [box] : []).concat($$(s, box));
function mount(box) {
  for (const b of find(box, '[data-prism]')) if (!made.has(b)) { $$('canvas', b).forEach(q => q.remove()); made.set(b, Light.rim(b, { parts: RIMS[b.dataset.prism], look: LOOK[chosen('play')] })); if (b.dataset.prism === 'live') b.addEventListener('click', () => play(b)); }
  for (const w of find(box, '[data-beam]')) if (!made.has(w)) { const id = w.dataset.beam, it = Light.beam($('canvas', w), { ink: 'v-' + w.className.match(/ink-(\w)/)[1], dir: w.classList.contains('rtl') ? 'rtl' : 'ltr', mid: $('.mid', w), mode: MODES[id], look: BLOOK[chosen('wire')] || BLOOK[0], on: id !== 'off', now: true }); it.o.now = false; made.set(w, it); }
  for (const t of find(box, '.track')) if (!made.has(t)) { made.set(t, null); track(t); t.addEventListener('pointerdown', drag); }
  for (const s of find(box, '.seg')) Light.glide(s);
}
const timers = new WeakMap();
function play(b) { const it = made.get(b), show = t => { $('.lb', b).textContent = t; $('.ic', b).innerHTML = ICON[t === 'Pause' ? 'pause' : 'play']; }; clearInterval(timers.get(b)); if ($('.lb', b).textContent === 'Pause') return show('Play'); let n = 0; show('Pause'); it.set({ parts: arcs(0) }); timers.set(b, setInterval(() => { it.set({ parts: arcs(++n) }); Light.wake(1500); if (n > 4) { clearInterval(timers.get(b)); show('Play'); } }, 620)); }
const again = () => of('[data-beam=live]', it => { it.set({ on: false }); requestAnimationFrame(() => requestAnimationFrame(() => it.set({ on: true }))); });
const NMS = (q, w) => [`${v('s', q)}<span class="mono">·G</span>`, `${v('R', w)}<span class="mono"> + </span>${v('c')}<span class="mono">·</span>${v('X')}`];
function check(el, k) { const S = [['', '', 't3', 'Not checked yet', '&nbsp;', '', 0, 0, 0], ['', '', 'ok', 'Equal, so Verifier accepts', 'Nothing was changed on the way.', '=', 1, 0, 0], ['′', '', 'ok', 'Not equal, so Verifier rejects', 'Only one side moved, so Verifier caught it.', '≠', 1, 1, 0], ['′', '′', 'bad', 'Equal, so Verifier accepts', `<span class="bad">Prover never sent this ${v('R')} or this ${v('s')}. That breaks the agreement goal on line 44.</span>`, '=', 1, 1, 1]][k], n = NMS(S[0], S[1]), put = (s, f) => { const q = $(s, el); if (q) f(q); };
  put('.eq', q => { q.innerHTML = `${n[0]} <span class="mono t3">==</span> ${n[1]}`; }); put('.verdict', q => { q.className = 'verdict ' + S[2]; q.textContent = S[3]; }); put('.because', q => { q.innerHTML = S[4]; }); put('.sign', q => { q.className = 'sign ' + S[2]; q.textContent = S[5]; });
  $$('.bar', el).forEach((b, i) => { b.classList.toggle('off', !S[6]); const nm = $('.nm', b), add = $('.add', b), hx = $('.hx', b); if (nm) nm.innerHTML = n[i]; if (add) add.classList.toggle('in', !!S[7 + i]); if (hx) hx.textContent = !S[6] ? '' : S[7 + i] ? 'a218a3…2040' : 'def4ca…454f'; }); }

const SEGS = [[0, .2007, 'v-X'], [.2013, .1763, 'v-X'], [.379, .1339, 'v-R'], [.5136, .1133, 'v-R'], [.6282, .0612, 'v-c'], [.6901, .0534, 'v-c'], [.7448, .0706, 'v-s'], [.8161, .0464, 'v-s'], [.8638, .1362, 't1']];
const COLS = '254:0.26 255:0.05 264:0.33 265:1 266:0.94 268:0.35 269:0.35 270:0.57 271:0.57 272:0.47 273:0.46 274:0.36 275:0.36 276:0.57 277:0.57 278:0.04 279:0.04 280:0.56 281:0.56 282:0.56 283:0.05 285:0.33 286:0.33 287:0.33 288:0.33 289:0.28 290:0.28 291:0.26 292:0.26 293:0.57 294:0.57 295:0.49 296:0.49 297:0.35 298:0.09 299:0.26 300:0.26 301:0.1 302:0.1 303:0.08 304:0.08 305:0.13 306:0.13 307:0.1 308:0.1 309:0.01 311:1 312:1 313:0.04 316:0.26 317:0.26 318:0.26 319:0.26 334:0.11 335:0.18 336:0.18 337:0.18 338:0.18 340:0.03 404:1 405:0.24 407:0.02 408:0.26 409:0.26 410:0.26 411:0.26 413:0.13 415:1 416:0.57 420:0.12 421:0.18 422:0.18 423:0.18 424:0.18 425:0.03 427:0.03 430:0.27 431:0.26 432:0.27 433:0.27 434:0.04 464:0.26 465:0.26 466:0.26 467:0.1 468:0.51 469:0.51 470:0.51 471:0.51 472:0.27 473:0.39 474:0.39 475:0.39 476:0.39 477:0.05 478:0.42 479:0.42 480:0.59 481:0.59 482:0.59 483:0.59 484:0.2 485:0.38 486:0.38 487:0.38 488:0.38 490:0.11 491:0.11 492:1 493:1'.split(' ').map(q => q.split(':').map(Number));
let at = .71;
function track(el) { const w = el.clientWidth, seen = new Map(), cv = $('canvas', el), hd = $('.head2', el); if (!cv || !w) return; for (const [k, q] of COLS) { const x = Math.round(k * 3 / 1484 * w / 3) * 3; seen.set(x, Math.max(q, seen.get(x) || 0)); } const o = { segs: SEGS.map(([x, z, ink]) => ({ x: x * w, w: z * w, ink })), cols: [...seen], at: at * w }, it = made.get(el); if (it) it.set(o); else made.set(el, Light.track(cv, o)); if (hd) hd.style.left = at * w + 'px'; $$('.half', el).forEach(h => { const [x, z] = SEGS[h.dataset.h]; h.classList.toggle('on', at >= x && at < x + z + .001); }); $$('.tseg', el).forEach(t => t.classList.toggle('on', !!$('.on', t))); }
const tracks = () => $$('.track').forEach(track);
function drag(e) { const el = e.currentTarget, mv = q => { const b = el.getBoundingClientRect(); at = Math.min(1, Math.max(0, (q.clientX - b.left) / b.width)); tracks(); }; el.setPointerCapture(e.pointerId); el.classList.add('drag'); mv(e); el.onpointermove = mv; el.onpointerup = el.onpointercancel = () => { el.onpointermove = null; el.classList.remove('drag'); }; }
addEventListener('resize', () => { tracks(); Light.glides(); });

function option(id, k) { if (id === 'play') { of('[data-prism]', it => it.set({ look: LOOK[k] })); if (k === 1) Light.wake(6000); } if (id === 'wire') of('[data-beam]', it => it.set({ look: BLOOK[k] || BLOOK[0] })); if (id === 'keys') $$('#keys').forEach(q => q.classList.toggle('boxed', k === 1)); }
const press = b => { for (const q of b.parentElement.children) q.setAttribute('aria-pressed', q === b); Light.glide(b.parentElement); };
mount(document.body); for (const c of C) if (c.opt && chosen(c.id)) { option(c.id, chosen(c.id)); press($$(`#${c.id} .cs-pick button`)[chosen(c.id)] || $(`#${c.id} .cs-pick button`)); }
new MutationObserver(ms => { for (const m of ms) for (const n of m.addedNodes) if (n.nodeType === 1 && n.tagName !== 'CANVAS') mount(n); }).observe($('.cs-main'), { childList: true, subtree: true });

document.addEventListener('click', e => {
  if (e.target.closest('#again')) return again(); if (e.target.closest('#fresh')) { const q = $('.val', e.target.closest('.cs-r')); if (q) { q.classList.remove('fresh'); q.offsetWidth; q.classList.add('fresh'); } return; }
  const k = e.target.closest('.blk'); if (k) return $$('.blk', k.parentElement).forEach(z => z.classList.toggle('on', z === k));
  const b = e.target.closest('.cs-c .seg button'); if (!b) return; const box = b.closest('.cs-c'), id = box.id;
  if (b.dataset.fb) { if (b.getAttribute('aria-pressed') === 'true') { b.setAttribute('aria-pressed', false); Light.glide(b.parentElement); return say(id, { v: undefined }); } press(b); say(id, { v: +b.dataset.fb }); if (b.dataset.fb === '1') $('.cs-fb input', box).focus({ preventScroll: true }); return; }
  press(b); const w = b.closest('[data-beam]');
  if (b.dataset.opt) { option(id, +b.dataset.opt); say(id, { o: +b.dataset.opt }); } else if (b.dataset.check) $$('.check', box).forEach(q => check(q, +b.dataset.check)); else if (w && made.get(w)) { const t = b.textContent.trim(); made.get(w).set({ mode: t === 'Deliver' ? 'd' : t === 'Drop' ? 'x' : 'a' }); Light.wake(); if (w.dataset.beam === 'live') again(); }
});
let here = 0; const spy = () => { const y = innerHeight * .3; let n = 0; C.forEach((c, i) => { if ($('#' + c.id).getBoundingClientRect().top < y) n = i; }); here = n; $$('.cs-nav a').forEach((a, i) => { const on = i === n; if (on && a.getAttribute('aria-current') !== 'true') a.scrollIntoView({ block: 'nearest' }); a.setAttribute('aria-current', on); }); }; addEventListener('scroll', spy, { passive: true }); spy();
const goTo = i => { const n = Math.max(0, Math.min(C.length - 1, i)); $('#' + C[n].id).scrollIntoView({ block: 'start' }); here = n; };
let tt; function toast(t) { let el = $('#cs-toast'); if (!el) { el = Object.assign(document.createElement('div'), { id: 'cs-toast', className: 'toast' }); el.setAttribute('role', 'status'); el.style.bottom = '28px'; document.body.append(el); } el.textContent = t; clearTimeout(tt); tt = setTimeout(() => el.remove(), 1700); }
const copy = () => { if (!C.some(c => done(c.id))) return toast('Mark a component first'); const t = report(); navigator.clipboard.writeText(t).then(() => toast('Feedback copied'), () => { prompt('Copy your feedback', t); }); }, theme = () => { root.dataset.theme = root.dataset.theme === 'dark' ? 'light' : 'dark'; };
$('#copy').onclick = copy; $('#theme').onclick = theme;
addEventListener('keydown', e => {
  const k = e.key, t = e.composedPath()[0]; if (/^(INPUT|SELECT|TEXTAREA)$/.test(t.tagName) || t.isContentEditable || (t.getRootNode && t.getRootNode() !== document)) return;
  if ((e.metaKey || e.ctrlKey) && k.toLowerCase() === 'k') { e.preventDefault(); return Light.hit('⌘k'); } if (e.metaKey || e.ctrlKey || e.altKey) return;
  const fb = n => $(`#${C[here].id} [data-fb="${n}"]`).click();
  const f = { j: () => goTo(here + 1), k: () => goTo(here - 1), a: () => fb(0), x: () => fb(1), t: theme, y: copy, ' ': () => { if (t.tagName === 'BUTTON' || C[here].id !== 'play') return false; of('[data-prism=live]', (it, b) => { it.press(); play(b); }); }, r: () => { const s = $$('[data-beam=live] .seg button'), i = s.findIndex(q => q.getAttribute('aria-pressed') === 'true'); s[(i + 1) % s.length].click(); } }[k];
  if (f && f() !== false) e.preventDefault(); if (/^Arrow/.test(k) && C[here].id === 'keys') e.preventDefault(); Light.hit(k);
});
document.fonts.ready.then(() => { Light.glides(); tracks(); if (location.hash) { const t = $(location.hash); if (t) t.scrollIntoView(); } document.body.dataset.ready = '1'; });
