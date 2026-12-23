'use strict';
const $ = s => document.querySelector(s), $$ = s => [...document.querySelectorAll(s)];
const esc = t => String(t).replace(/[&<>"]/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]));
const nf = n => n.toLocaleString('en-US'), sh = h => h ? h.slice(0, 6) + '…' + h.slice(-4) : '';
const FILE = 'examples/goals/schnorr.mb', SEED = '0xeaaf3666fc9dc024c4c4a01d0a25672161331c013987aa3a6de77c92ed4fd85f';
let D, LINES, LSTART;

const RUNS = {};
const idOf = m => m.R === 'x' ? 'xdd' : m.c === 'x' ? m.R + 'xd' : m.R + m.c + m.s;
const movesOf = id => ({ R: id[0], c: id[1], s: id[2] });
const WAIT = { R: ['Verifier', 19], c: ['Prover', 26], s: ['Verifier', 33] };
const opName = o => /^(F|Ec)[A-Z]/.test(o) ? o.replace(/([a-z\dA-Z])([A-Z])/g, '$1_$2').toUpperCase() : o;
const isBig = o => /^(F|Ec)[A-Z]/.test(o);
function getRun(id) {
  if (RUNS[id]) return RUNS[id]; const q = D.runs[id], m = movesOf(id); let off = 0;
  const r = { id, m, roles: q.roles, msgs: q.msgs, verify: q.verify, es: q.e.map((k, i) => { const e = { ...D.entries[k], i, off, run: id }; off += e.n; return e; }) }; r.total = off;
  const lost = 'Rcs'.split('').find(v => m[v] === 'x'); r.lost = lost;
  if (lost) r.es.push({ i: r.es.length, off, n: 0, run: id, role: WAIT[lost][0], step: 'blocked', blockedOn: lost, nav: [{ k: 'blocked', t: `waiting for ${lost}`, l: WAIT[lost][1], s: [], a: 0, n: 0, key: 0, sp: 0 }], ex: [], lab: {} });
  return RUNS[id] = r;
}
function prepare() {
  for (const E of D.entries) { E.nav = E.blocks.filter(b => b.k !== 'edge'); for (const b of E.nav) { b.key = 0; b.eq = /==/.test(b.t); if (b.k === 'math') b.s.forEach((s, i) => { const o = D.ops[s[3]]; if (b.eq ? o === 'JUMPI' : isBig(o)) b.key = i; }); } }
}
function steps(b) { if (b.st) return b.st; let p = null; return b.st = b.s.map(r => { p = r[7] < 0 ? r[8].slice() : p.slice(0, r[7]).concat(r[8]); return { pc: r[0], fn: D.fns[r[1]], d: r[2], op: D.ops[r[3]], imm: r[4] < 0 ? '' : D.words[r[4]], gas: r[5], sp: r[6] < 0 ? null : D.spans[r[6]], st: p, w: r[9] || [], x: r[10] }; }); }

const S = { view: 'messages', m: { R: 's', c: 'd', s: 's' }, e: 8, b: 0, i: 0, z: 0, model: { sessions: '2', network: 'active', corrupt: 'none' }, side: true, insp: true, theme: 'dark', play: 0, wide: false };
const run = () => getRun(idOf(S.m)), ent = () => run().es[S.e], blk = () => ent().nav[S.b], P = (e, b, i) => ({ e, b, i });
const cmp = (a, b) => a.e - b.e || a.b - b.b || a.i - b.i, here = () => P(S.e, S.b, S.i), go = p => Object.assign(S, p);
const land = b => b.k === 'math' ? b.key : -1, started = () => cmp(here(), P(0, 0, -1)) > 0;
const find = (E, t) => E.nav.findIndex(b => b.t === t);
function units(z) {
  const r = run(); r.u = r.u || []; if (r.u[z]) return r.u[z]; const u = [P(0, 0, -1)];
  for (const E of r.es) {
    if (E.blockedOn) { u.push(P(E.i, 0, -1)); continue; }
    if (z === 0) { const j = E.nav.findIndex(b => /^decode/.test(b.t)); if (j >= 0) u.push(P(E.i, j + 1, -1)); if (E.step === 'verify') u.push(P(E.i, E.nav.length - 1, E.nav[E.nav.length - 1].key)); continue; }
    let l = -1; E.nav.forEach((b, j) => { if (b.k === 'glue' || b.k === 'prep') return; if (z === 2 || b.l !== l) u.push(P(E.i, j, land(b))); l = b.l; });
    if (E.step === 'verify') { const j = E.nav.length - 1, q = P(E.i, j, E.nav[j].key); if (cmp(u[u.length - 1], q) < 0) u.push(q); }
  }
  return r.u[z] = u;
}
const endPos = () => { const u = units(0); return u[u.length - 1]; };
function step(dir) {
  const p = here();
  if (S.z < 3) { const u = units(S.z), n = dir > 0 ? u.find(q => cmp(q, p) > 0) : u.filter(q => cmp(q, p) < 0).pop(); if (!n) return false; go(n); return true; }
  const b = blk(), open = b.k === 'math' || S.i >= 0;
  if (dir > 0) { if (open && S.i + 1 < b.s.length) { S.i++; return true; } let e = S.e, j = S.b + 1; if (j >= ent().nav.length) { e++; j = 0; } if (e >= run().es.length) return false; go(P(e, j, 0)); S.i = blk().k === 'math' ? 0 : -1; return true; }
  if (S.i > 0) { S.i--; return true; } if (S.i === 0 && b.k !== 'math') { S.i = -1; return true; }
  let e = S.e, j = S.b - 1; if (j < 0) { e--; if (e < 0) return false; j = run().es[e].nav.length - 1; } go(P(e, j, 0)); S.i = blk().k === 'math' ? blk().s.length - 1 : -1; return true;
}
function setUnit(z) { S.z = Math.max(0, Math.min(3, z)); if (S.z === 3 && S.i < 0 && blk().s.length && started()) S.i = 0; }
const HOLD = { Prover: { x: [0, 'draw x'], X: [0, 'x * G'], k: [2, 'draw k'], R: [2, 'k * G'], c: [5, 'decode c'], s: [6, 'k + c * x'] }, Verifier: { X: [1, 'decode X'], R: [3, 'decode R'], c: [4, 'draw c'], s: [7, 'decode s'] } };
function past(e, t) { const E = run().es[e]; if (!E || E.blockedOn) return false; if (S.e !== e) return S.e > e; const j = find(E, t), b = E.nav[j]; return S.b > j || (S.b === j && b.k === 'math' && (b.eq ? S.i >= b.key : S.i > b.key)); }
const holds = (role, v) => past(...HOLD[role][v]);
const EQ = 's * G == R + c * X', exVal = (E, t) => (E.ex.find(x => x[0] === t) || [])[2];
function setMove(v, k) { const end = cmp(here(), endPos()) === 0; S.m[v] = k; const r = run(); if (end) go(endPos()); else if (S.e >= r.es.length || r.es[S.e].blockedOn) go(endPos()); }
const usable = v => S.model.network === 'active' && !(v !== 'R' && S.m.R === 'x') && !(v === 's' && S.m.c === 'x');
const cycle = v => { if (usable(v)) setMove(v, { d: 's', s: v === 'R' ? 'X' : 'x', X: 'x', x: 'd' }[S.m[v]]); };
function loadCase(id, start) { if (S.model.network === 'passive' && id !== 'ddd') { toast('Set network to active first'); return; } stop(); S.m = movesOf(id); if (start) { S.z = 0; go(P(0, 0, -1)); } else go(endPos()); }

const altered = (id, role) => { const m = movesOf(id), o = []; if (role === 'Verifier') { if (/[sX]/.test(m.R)) o.push('R'); if (m.s === 's') o.push('s'); } else if (m.c === 's') o.push('c'); return o; };
const pretty = t => t.replace(/ \* /g, '·');
const named = (t, E) => { let p = pretty(t); for (const v of altered(E.run, E.role)) p = p.replace(new RegExp(`(^|[^A-Za-z])${v}(?![A-Za-z′])`, 'g'), `$1${v}′`); return p; };
const INK = { 'x·G': 'X', 'k·G': 'R', 's·G': 's', 'c·X': 'X', 'R + c·X': 'R', 'c·x': 'c', 'k + c·x': 's' };
const inkOf = t => { t = pretty(t).replace(/′/g, ''); return INK[t] || (/^[xXkRcs]$/.test(t) ? t : ''); };
const tx = t => esc(t).replace(/(^|[^\w&;′.])([xXkRcsGn])(′?)(?![\w′;])/g, (_, a, v, q) => `${a}<span class="mono ${/[Gn]/.test(v) ? 't1' : 'ink-' + v}">${v}${q}</span>`);
const KNOWN = { ['7' + 'f'.repeat(61) + 'ed']: 'field prime', ['7' + 'f'.repeat(61) + 'ec']: 'curve a', '52036cee2b6ffe738cc740797779e89800700a4d4141d8ab75eb4dca135978a3': 'curve d', ['f'.repeat(64)]: 'all ones' };
function word(q, E) { const h = D.words[q], l = E.lab[q]; if (h.length <= 10) return { t: '0x' + h, n: '', c: '' }; const t = sh(h.padStart(64, '0')); if (KNOWN[h]) return { t, n: KNOWN[h], c: 't3' }; if (l) { const [n, a] = l.split('|'); return { t, n: named(n, E) + (a ? ' ' + a : ''), c: 'ink-' + inkOf(n) }; } return { t, n: '', c: '' }; }
const list = a => a.length < 2 ? a.join('') : a.slice(0, -1).join(', ') + ' and ' + a[a.length - 1];
const sides = m => ({ L: [m.s === 's' && 'G', m.c === 's' && 'X'].filter(Boolean).join(' + '), R: { s: 'G', X: 'X' }[m.R] || '' });
const forged = id => id === 'sds' || id === 'Xsd', split = () => run().verify === 'FAIL' && blk().eq && S.i > blk().key;
const breaks = id => forged(id) && goal(2)[0] === 'violated';
const CASES = [['Found by scan', ['sds', 'Xsd']], ['Verifier rejects', ['sdd', 'dsd', 'dds']], ['Never finishes', ['xdd', 'dxd', 'ddx']], ['Unchanged', ['ddd']]];
const LISTED = CASES.flatMap(c => c[1]);
const adds = m => [{ s: 'G to R', X: 'X to R' }[m.R], m.c === 's' && '1 to c', m.s === 's' && '1 to s'].filter(Boolean);
function title(id) { const m = movesOf(id), a = adds(m), x = 'Rcs'.split('').find(v => m[v] === 'x'), t = [a.length && 'add ' + a.join(', '), x && 'drop ' + x].filter(Boolean).join(', ') || 'honest run'; return t[0].toUpperCase() + t.slice(1); }
function outcome(id) { return forged(id) ? ['accepted', breaks(id) ? 'bad' : ''] : id === 'ddd' ? ['accepted', 'ok'] : /x/.test(id) ? ['stops', 'warn'] : ['rejected', 'ok']; }
const chip = id => breaks(id) ? ['Agreement violated', 'bad'] : forged(id) ? ['Accepted', ''] : id === 'ddd' ? ['Accepted', 'ok'] : /x/.test(id) ? ['Never finishes', 'warn'] : ['Change rejected', 'ok'];
function story(id) {
  const m = movesOf(id), a = adds(m), x = 'Rcs'.split('').find(v => m[v] === 'x'), did = a.length ? `The attacker added ${list(a)}. ` : '', c = m.c === 's' ? 'Prover answered the wrong challenge. ' : '';
  if (id === 'ddd') return { h: 'Verifier accepted, and nothing was changed', p: [['', 'Every message arrived as it was sent. Both sides of line 37 are the same point.']] };
  if (x) return { h: `${WAIT[x][0]} is still waiting for ${x}`, p: [['', `${did}${c}The attacker dropped ${x}. ${{ R: 'Verifier never sent c, and Prover never sent s. ', c: 'Prover never sent s. ', s: '' }[x]}Line 37 never ran, so nothing was accepted.`]] };
  if (forged(id)) {
    const p = [['What the attacker did', id === 'sds' ? 'The attacker added G to R and 1 to s. Both sides of line 37 moved by G, so they still match and the check passes.' : 'The attacker added X to R, and 1 to c on its way to Prover. That moved the left side by X, and the new R moved the right side by X. They still match, so the check passes.']];
    if (!breaks(id)) return { h: 'Verifier accepted values that Prover never sent', p: [...p, ['Why no goal breaks', `With ${S.model.corrupt} corrupt, the agreement goal claims nothing, so it cannot be violated.`]] };
    return { h: 'Verifier accepted values that Prover never sent', p: [...p, ['Why line 37 misses it', 'Line 37 checks that s fits the R and c that Verifier holds. It never checks that both sides saw the same R, c and s. Plain interactive Schnorr does not promise that. x is still secret.'], ['What stops it', 'Make the challenge a hash of X, R and a fresh n from Verifier. With this change, scan finds no attack on any goal. The goal on line 44 then covers n instead of c.']], fix: true };
  }
  const q = sides(m), mv = (n, d) => d ? `the ${n} side moved by ${d}` : `the ${n} side stayed where it was`;
  return { h: `Verifier caught the ${a.length > 1 ? 'changes' : 'change'}`, p: [['', `${did}${c}On line 37, ${mv('left', q.L)} and ${mv('right', q.R)}. They no longer match, so Verifier rejects.`]] };
}
const PATCH = /*PATCH*/'';
const FIX = [[24, 'let n = random(Scalar);'], [26, 'Verifier -> Prover: n;'], [31, 'let c = hash_scalar("schnorr", X, R, n);', '+'], [37, 'assert s * G == R + hash_scalar("schnorr", X, R, n) * X;'], [44, 'goal agreement Verifier accepts with Prover on { X, R, n, s };']];
const command = id => { const m = movesOf(id); if (breaks(id)) return `milkybar scan ${FILE} --seed ${SEED}`; if (m.R === 'X') return ''; return `milkybar run ${FILE}` + 'Rcs'.split('').map(v => m[v] === 's' ? ` --tamper ${v}` : m[v] === 'x' ? ` --drop ${v}` : '').join(''); };
const cmdNote = id => !breaks(id) ? 'run draws its own secrets, so its numbers will differ from these.' : id === 'sds' ? 'scan prints this attack with the same values. It is session 0 of 2; session 1 ran untouched.' : 'scan prints this one as a second forgery: R′ = R + Prover.X, c′ = c + 1.';
function doing() { const E = ent(); if (!started()) return 'Nothing has run yet'; if (E.blockedOn) return `${E.role} is waiting for ${E.blockedOn}`; return ['Prover makes x and X', 'Verifier learns X', 'Prover makes R and sends it', 'Verifier receives R', 'Verifier draws c and sends it', 'Prover receives c', 'Prover makes s and sends it', 'Verifier receives s', 'Verifier checks line 37'][S.e]; }

const SCAN = { 'active none': 'hhv', 'active Prover': '-?-', 'active Verifier': '?--', 'passive none': 'hhh', 'passive Prover': '-?-', 'passive Verifier': 'h--' };
const GOALS = [['secrecy', 42, 'secrecy Prover.x'], ['soundness', 43, 'soundness Verifier accepts => knows Prover.x'], ['agreement', 44, 'agreement Verifier accepts with Prover on { X, R, c, s }']];
function goal(i) { const { sessions, network, corrupt } = S.model, v = SCAN[`${network} ${corrupt}`][i]; if (v === 'v') return ['violated', 'bad', 'scan found two ways to break it']; if (v === '-') return ['vacuous', '', `claims nothing once ${corrupt} is corrupt`]; if (v === '?') return ['unknown', 'warn', 'the search cannot decide this']; return ['holds', 'ok', i === 1 ? 'proof rule: special soundness' : network === 'passive' ? 'no attack by listening' : `no attack in ${sessions === '2' ? '8,000' : '64'} configurations`]; }

function drawSide() {
  const id = idOf(S.m), ch = S.model.network !== 'active' || S.model.corrupt !== 'none', idle = S.model.network === 'passive';
  const caseRow = q => { const [o, c] = outcome(q), off = idle && q !== 'ddd'; return `<button class="row" data-case="${q}" aria-current="${q === id}"${off ? ' aria-disabled="true" title="Needs an active attacker"' : ''}><span class="dot ${c}"></span><span class="grow">${esc(title(q))}</span><span class="meta">${o}</span></button>`; };
  $('.side').innerHTML = `<h2>Goals</h2>${GOALS.map(([n, l, full], i) => { const [v, c, why] = goal(i); return `<button class="goal" data-goal="${i}" title="Line ${l}: ${esc(full)}"><span class="dot ${c}"></span><b class="t1">${n}</b><b class="${c}">${v}</b><span class="why">${tx(why)}</span></button>`; }).join('')}
  <h2>What scan assumes${ch ? '<button class="t3" data-act="resetmodel" style="text-decoration:underline">Reset to line 40</button>' : ''}</h2><div class="set"><span style="flex:1">sessions</span><span class="t1" style="padding-right:9px" title="Set on line 40. One session gives the same verdicts.">2</span></div>${[['network', ['active', 'passive']], ['corrupt', ['none', 'Prover', 'Verifier']]].map(([k, o]) => `<div class="set"><label for="m-${k}">${k}</label><select id="m-${k}" data-model="${k}">${o.map(v => `<option${v === S.model[k] ? ' selected' : ''}>${v}</option>`).join('')}</select></div>`).join('')}${idle ? '<p class="hint">A passive attacker only listens, so nothing can be changed or dropped.</p>' : ''}
  <h2>Cases</h2>${LISTED.includes(id) ? '' : `<p class="hint">Your own mix</p>${caseRow(id)}`}${CASES.map(([t, q]) => `<p class="hint">${t === 'Found by scan' && goal(2)[0] !== 'violated' ? 'Verifier accepts' : t}</p>${q.map(caseRow).join('')}`).join('')}`;
}

function mountMessages() {
  const pill = (r, v) => `<button class="val off" data-val="${r} ${v}"></button>`, sw = v => `<div class="mid"><kbd data-key="${v.toLowerCase()}">${v.toLowerCase()}</kbd><div class="seg sm"role="group" aria-label="What the attacker does to ${v}">${[['d', 'Deliver'], ['s', v === 'R' ? 'Add G' : 'Add 1'], ...(v === 'R' ? [['X', 'Add X']] : []), ['x', 'Drop']].map(([k, t]) => `<button data-move="${v}${k}" class="${k === 'd' ? '' : 'hot'}">${t}</button>`).join('')}</div></div>`;
  const wire = (v, dir, mid) => `<div class="wire ${dir} ink-${v}" data-wire="${v}"><canvas></canvas>${mid}</div>`, st = (t, e) => `<span class="step" data-step="${e}">${t}</span>`;
  $('.view').innerHTML = `<div class="msgs"><div class="grid"><span class="lane"></span><span class="lane">Prover</span><span class="lane mid">Attacker</span><span class="lane">Verifier</span>
  ${st('setup', '0,1')}${pill('Prover', 'x')}<span></span><span></span>
  <span></span>${pill('Prover', 'X')}${wire('X', 'ltr', '<div class="mid"><span class="pub">public, known beforehand</span></div>')}${pill('Verifier', 'X')}
  ${st('commit', '2,3')}${pill('Prover', 'k')}<span></span><span></span>
  <span></span>${pill('Prover', 'R')}${wire('R', 'ltr', sw('R'))}${pill('Verifier', 'R')}
  ${st('challenge', '4,5')}${pill('Prover', 'c')}${wire('c', 'rtl', sw('c'))}${pill('Verifier', 'c')}
  ${st('respond', '6,7')}${pill('Prover', 's')}${wire('s', 'ltr', sw('s'))}${pill('Verifier', 's')}</div>
  <section class="check"><div class="top"><span class="step" data-step="8">line 37</span><span class="eq"></span><span class="verdict" aria-live="polite"></span></div>
  <div class="bars">${['L', 'R'].map(k => `<div class="bar" data-bar="${k}"><span class="nm mono"></span><div class="len"><span class="bk base">honest value</span><span class="bk add" data-add="G">+ G</span><span class="bk add" data-add="X">+ X</span></div><span class="hx mono"></span></div>`).join('')}<span class="sign"></span></div><p class="because"></p></section></div>`;
  for (const el of $$('[data-wire]')) el.beam = Light.beam(el.firstChild, { ink: 'v-' + el.dataset.wire, dir: el.classList.contains('rtl') ? 'rtl' : 'ltr', mid: el.querySelector('.mid') });
}
let shown = {};
function drawMessages(fresh) {
  if (!$('.msgs')) { mountMessages(); shown = {}; }
  const r = run(), id = r.id, V = r.es[8];
  for (const el of $$('[data-val]')) {
    const [role, v] = el.dataset.val.split(' '), on = holds(role, v), h = on && r.roles[role][v], ch = altered(id, role).includes(v), key = el.dataset.val, was = shown[key], now = h || '';
    el.disabled = !on;
    el.className = `val${on ? '' : ' off'}${ch ? ' ch' : ''}${on && now !== was && !fresh ? ' fresh' : ''}`; el.innerHTML = `<b class="ink-${v}">${v}${ch && on ? '′' : ''}</b><span class="hex">${on ? sh(h) : ''}</span>`; el.title = on ? `${h}\nClick to copy` : 'Not known yet'; shown[key] = now;
  }
  for (const el of $$('[data-wire]')) {
    const v = el.dataset.wire, from = v === 'c' ? 'Verifier' : 'Prover', to = v === 'c' ? 'Prover' : 'Verifier', mv = v === 'X' ? 'd' : S.m[v], lost = r.lost === v && ent().blockedOn, arrived = holds(to, v) || lost;
    el.beam.set({ on: !!arrived, now: !!fresh, mode: mv === 'x' ? 'x' : mv === 'd' ? 'd' : 'a' });
    el.querySelectorAll('[data-move]').forEach(b => { b.setAttribute('aria-pressed', b.dataset.move[1] === (usable(v) ? mv : 'd')); b.disabled = !usable(v); });
  }
  $('.lane.mid').classList.toggle('on', id !== 'ddd'); $('.lane.mid').textContent = S.model.network === 'passive' ? 'Attacker, listening only' : 'Attacker';
  $$('[data-step]').forEach(el => el.classList.toggle('now', started() && el.dataset.step.split(',').includes(String(ent().blockedOn ? S.e - (r.lost === 'c' ? 1 : 1) : S.e))));
  const q = sides(r.m), dead = !!r.lost, Lon = !dead && past(8, 's * G'), Ron = !dead && past(8, 'R + c * X'), done = !dead && past(8, EQ), eq = q.L === q.R, E = V && !V.blockedOn ? V : { run: id, role: 'Verifier' };
  $('.eq').innerHTML = tx(named('s * G', E)) + ' <span class="t3">==</span> ' + tx(named('R + c * X', E));
  for (const [k, on, by, t] of [['L', Lon, q.L, 's * G'], ['R', Ron, q.R, 'R + c * X']]) { const el = $(`[data-bar=${k}]`); el.classList.toggle('off', !on); el.querySelector('.nm').innerHTML = tx(named(t, E)); el.querySelectorAll('.add').forEach(a => a.classList.toggle('in', on && by.split(' + ').includes(a.dataset.add))); el.querySelector('.hx').textContent = on ? sh(exVal(V, t)) : ''; }
  const sg = $('.sign'); sg.textContent = !done ? '' : eq ? '=' : '≠'; const vd = $('.verdict'), c = !done ? 't3' : eq ? breaks(id) ? 'bad' : 'ok' : 'ok'; vd.className = 'verdict ' + c; sg.className = 'sign ' + c; vd.textContent = dead ? 'Never runs' : !done ? 'Not checked yet' : eq ? 'Equal, so Verifier accepts' : 'Not equal, so Verifier rejects';
  $('.because').innerHTML = !done ? (dead ? tx(`${r.lost} never arrived, so there is nothing to check.`) : '&nbsp;') : breaks(id) ? '<span class="bad">' + tx(id === 'sds' ? 'Prover never sent this R or this s. That breaks the agreement goal on line 44.' : 'Prover never sent this R, and answered a c that Verifier never sent. That breaks the agreement goal on line 44.') + '</span>' : forged(id) ? tx(`Prover never sent this R. With ${S.model.corrupt} corrupt, no goal rules that out.`) : id === 'ddd' ? 'Nothing was changed on the way.' : q.L && q.R ? 'The two sides moved by different amounts, so Verifier caught it.' : 'Only one side moved, so Verifier caught it.';
}

const KW = /^(protocol|group|encoding|hash|role|secret|public|knows|step|nonce|let|verify|assert|threat|sessions|network|active|goal|secrecy|soundness|agreement|accepts|with|on|random|Scalar)$/;
const INLINE = { 6: ['Prover', 'x'], 7: ['Prover', 'X'], 11: ['Verifier', 'X'], 16: ['Prover', 'k'], 17: ['Prover', 'R'], 19: ['Verifier', 'R'], 24: ['Verifier', 'c'], 26: ['Prover', 'c'], 31: ['Prover', 's'], 33: ['Verifier', 's'] };
const curLine = () => started() ? blk().l || (ent().nav.slice(0, S.b).reverse().find(b => b.l) || ent().nav.find(b => b.l) || {}).l : 0;
function drawSource() {
  const r = run(), id = r.id, cur = curLine(), b = blk(), s = b.s.length && S.i >= 0 && b.k === 'math' ? steps(b)[S.i] : null, sp = s && s.sp && s.d <= 1 && s.sp[1] - s.sp[0] < 40 ? s.sp : b.sp, err = id === 'ddd' ? 0 : forged(id) ? breaks(id) ? 44 : 0 : r.lost ? WAIT[r.lost][1] : 37;
  const done = new Set(); r.es.forEach((E, i) => E.nav.forEach((q, j) => { if (q.l && cmp(P(i, j, 0), here()) < 0) done.add(q.l); })); const can = new Set(units(2).map(p => r.es[p.e].nav[p.b].l));
  $('.src').innerHTML = LINES.map((L, k) => {
    const n = k + 1, off = LSTART[k], on = n === cur; let h = '';
    if (L.trim().startsWith('//')) h = `<span class="cm">${esc(L)}</span>`; else for (const m of L.matchAll(/[A-Za-z_]\w*|\s+|[^\sA-Za-z_]+/g)) { const t = m[0], a = off + m.index, inside = on && sp && a >= sp[0] && a < sp[1], end = inside && a + t.length >= sp[1], first = inside && a === sp[0]; h += (first ? '<span class="ex">' : '') + (/^[xXkRcs]$/.test(t) ? `<span class="ink-${t}">${t}</span>` : KW.test(t) ? `<span class="kw">${t}</span>` : esc(inside && end ? t.slice(0, sp[1] - a) : t)) + (end ? '</span>' + esc(/^[^\sA-Za-z_]/.test(t) ? t.slice(sp[1] - a) : '') : ''); }
    let iv = ''; const q = INLINE[n]; if (q && holds(...q)) { const ch = altered(id, q[0]).includes(q[1]); iv = `<span class="iv${ch ? ' ch' : ''}">${q[1]}${ch ? '′' : ''} = ${sh(r.roles[q[0]][q[1]])}</span>`; } else if (n === 37 && !r.lost && past(8, EQ)) { const ok = exVal(r.es[8], EQ) === '1'; iv = `<span class="iv${ok && breaks(id) || !ok ? ' ch' : ''}">${ok}</span>`; }
    return `<div class="sl${on ? ' cur' : ''}${done.has(n) ? ' done' : ''}${n === err ? ' err' : ''}${can.has(n) ? ' can' : ''}" data-line="${n}"${n === err ? ' title="This is where the case fails"' : ''}><span class="n">${n}</span><pre>${h || ' '}</pre>${iv}</div>`;
  }).join('');
  const el = $('.sl.cur'), box = $('.src'); if (el && (el.offsetTop < box.scrollTop + 40 || el.offsetTop > box.scrollTop + box.clientHeight - 60)) box.scrollTop = el.offsetTop - box.clientHeight * .55;
}
const cls = o => isBig(o) ? 3 : /^(CALL|RET|JUMPI|REVERT|STOP|RETURN)$/.test(o) ? 2 : /^(PUSH|DUP|SWAP|MLOAD|MSTORE|MCOPY|POP|JUMP|ARGDATA|RETURNDATA)/.test(o) ? 0 : 1, H = 22;
const POPS = { ADD: 2, SUB: 2, MUL: 2, AND: 2, OR: 2, XOR: 2, EQ: 2, LT: 2, GT: 2, SHR: 2, SHL: 2, ISZERO: 1, NOT: 1, POP: 1, MLOAD: 1, MLOAD8: 1, MSTORE: 2, MSTORE8: 2, MCOPY: 3, ARGDATACOPY: 3, RETURNDATACOPY: 3, JUMPI: 1, RETURN: 2, REVERT: 2, SWAP1: 2, SWAP2: 3, FNeg: 3, FSqr: 3, FInv: 3, FSqrt: 3 };
const DOES = { ADD: 'Add the top two words.', SUB: 'Top word minus the second word.', MUL: 'Multiply the top two words.', AND: 'Bitwise and of the top two words.', OR: 'Bitwise or of the top two words.', XOR: 'Bitwise xor of the top two words.', NOT: 'Flip every bit of the top word.', SHR: 'Shift the second word right by the top word.', SHL: 'Shift the second word left by the top word.', EQ: 'Give 1 if the top two words are equal, else 0.', LT: 'Give 1 if the top word is less than the second, else 0.', GT: 'Give 1 if the top word is greater than the second, else 0.', ISZERO: 'Give 1 if the top word is 0, else 0.', POP: 'Drop the top word.', MLOAD: 'Read one word from memory. The top word is the address.', MLOAD8: 'Read one byte from memory. The top word is the address.', MSTORE: 'Write the second word to memory. The top word is the address.', MSTORE8: 'Write one byte to memory. The top word is the address.', JUMP: 'Continue at another address.', JUMPDEST: 'A place where jumps may land. It does nothing.', REVERT: 'Stop here and reject.', RETURN: 'End this part of the run. It succeeded.', STOP: 'End this part of the run. It succeeded.', ARGDATASIZE: 'Put the size of the call’s input buffer on the stack.', ARGDATACOPY: 'Copy the call’s input buffer into memory.', RETURNDATASIZE: 'Put the size of the last call’s output on the stack.', RETURNDATACOPY: 'Copy the last call’s output into memory.', EcSmul: 'Multiply a point by a scalar.', EcAdd: 'Add two points.', FMul: 'Multiply two numbers, modulo the last operand.', FAdd: 'Add two numbers, modulo the last operand.', FSub: 'Subtract two numbers, modulo the last operand.', FPow: 'Raise a number to a power, modulo the last operand.' };
const FOLDS = { glue: 'Moves bytes between messages, memory and saved state. No cryptography happens here.', prep: 'Puts the operands in place for the next operation.', wire: 'Converts between a value and its 32 bytes on the wire.', draw: 'Turns 64 random bytes into a scalar.' };
const nextOf = (b, i) => steps(b)[i + 1] || null;
function takes(b, i) { const s = steps(b)[i], n = nextOf(b, i); if (s.op === 'CALL') return n && n.d > s.d ? n.st.length : 0; return POPS[s.op] || (isBig(s.op) ? 4 : 0); }
function pointer(b, i, r, E) {
  const st = steps(b), s = st[i], n = takes(b, i); if (r === 0) return { n: '→ result', c: 't3', v: 0 }; if (r === n - 1) return { n: /^Ec/.test(s.op) ? '→ curve' : '→ modulus', c: 't3', v: 0 };
  const q0 = s.st[s.st.length - 1 - r], a = parseInt(D.words[q0], 16); for (let k = i - 1; k >= 0; k--) if (st[k].d === s.d) for (const m of st[k].w) { const q = (a - m[0]) / 32; if (Number.isInteger(q) && q >= 0 && q < m.length - 1) { const w = word(m[q + 1], E); return { n: '→ ' + (w.n ? /^F/.test(s.op) ? w.n : w.n.replace(/ x$/, '') : w.t), c: w.c || 't3', v: m[q + 1] }; } }
  const own = b.k === 'math' && { b740: 'c', b760: 'x', b720: 'k', b7e0: 'c * x' }[D.words[q0]]; return own ? { n: '→ ' + named(own, E), c: 'ink-' + inkOf(own), v: own.length === 1 ? D.runs[E.run].roles[E.role][own] : exVal(E, own) } : { n: '', c: '', v: 0 };
}
function note(b, i, E, future) {
  const st = steps(b), s = st[i], n = st[i + 1], W = q => { const w = word(q, E); return `<span class="${w.n ? w.c : ''}">${esc(w.n || w.t)}</span>`; }, top = k => s.st[s.st.length - 1 - k], ad = q => '0x' + D.words[q], res = () => n && n.d === s.d && n.st.length ? W(n.st[n.st.length - 1]) : '';
  if (/^PUSH/.test(s.op)) return s.imm ? esc(s.imm.length > 10 ? KNOWN[s.imm] || sh(s.imm) : '0x' + (s.imm.replace(/^0+/, '') || '0')) : '0'; if (s.op === 'CALL') return n ? `<span class="t1">${n.fn}</span>` : ''; if (s.op === 'RET') return n ? `to ${n.fn}` : 'done';
  if (isBig(s.op) && b.k === 'math' && !b.eq) return tx(named(b.t, E)); if (future) return ''; if (s.op === 'MLOAD') return `${ad(top(0))} → ${res()}`; if (s.op === 'MSTORE') return `${ad(top(0))} ← ${W(top(1))}`; if (s.op === 'MCOPY') return `${ad(top(0))} ← ${ad(top(1))}, ${parseInt(D.words[top(2)], 16)} bytes`;
  if (s.op === 'JUMPI') return b.eq ? s.x === 2 ? '<span class="t1">true, so line 37 holds</span>' : '<span class="bad">false, so line 37 fails</span>' : s.x === 2 ? 'jumps' : 'does not jump'; if (cls(s.op) === 1) return '→ ' + res(); return '';
}
let rowsMemo = { key: '' };
function rowsNow() { const E = ent(), open = blk().s.length && (blk().k === 'math' || S.i >= 0), key = `${E.run}/${S.e}/${S.b}/${open}`; if (rowsMemo.key === key) return rowsMemo.rows; const rows = []; E.nav.forEach((b, j) => { rows.push({ b, j, h: 1 }); if (j === S.b && open) { for (let i = 0; i < b.s.length; i++) { rows.push({ b, j, i }); if (b.eq && i === b.key && run().verify === 'FAIL') rows.push({ cut: 1 }); } if (b.s.length < b.n) rows.push({ b, j, more: b.n - b.s.length }); } }); rowsMemo = { key, rows }; return rows; }
function drawList(keep) {
  const box = $('.list'); if (!box) return; const E = ent(); if (E.blockedOn) { const B = run().es[S.e - 1]; box.innerHTML = `<div class="ran"><p class="t3">${tx(`${B.role}, ${B.step}: the last code that ran`)}</p>${B.nav.map(b => `<div class="ir past"><span class="${b.k === 'math' ? 'mono' : ''}">${tx(named(b.t, B))}</span><span class="cnt num">${nf(b.n)}</span></div>`).join('')}<p class="stopat">${tx(`${E.blockedOn} was dropped. Nothing runs after this.`)}</p><button class="btn" data-act="lastran">Go back to it <kbd>←</kbd></button></div>`; return; }
  if (!box.querySelector('.pad')) box.innerHTML = '<div class="pad"></div>'; const pad = box.firstChild, rows = rowsNow(), ci = rows.findIndex(q => q.j === S.b && (q.h ? S.i < 0 : q.i === S.i)); pad.style.height = rows.length * H + 16 + 'px';
  if (!keep) { const y = ci * H + 8; if (y < box.scrollTop + H * 2 || y > box.scrollTop + box.clientHeight - H * 3) box.scrollTop = y - box.clientHeight * .45; }
  const a = Math.max(0, Math.floor(box.scrollTop / H) - 6), z = Math.min(rows.length, a + Math.ceil(box.clientHeight / H) + 14); let h = '';
  for (let k = a; k < z; k++) {
    const q = rows[k], cur = k === ci, y = `style="top:${k * H + 8}px"`; if (q.h) { const op = q.j === S.b && (q.b.k === 'math' || S.i >= 0); h += `<div class="ir h${q.b.k === 'math' ? ' m' : ''}${cur ? ' cur' : ''}${q.j < S.b ? ' past' : ''}" ${y} data-b="${q.j}"><span class="tri${op ? ' op' : ''}"></span><span class="${q.b.k === 'math' ? 'mono' : ''}">${tx(named(q.b.t, E))}</span><span class="cnt num">${nf(q.b.n)}</span><span class="ne ${q.b.d ? 'bad' : ''}" title="${q.b.d ? nf(q.b.d) + ' instructions see a different stack than in the honest run' : ''}">${q.b.d ? '≠' : ''}</span></div>`; continue; }
    if (q.cut) { h += `<div class="ir cutrow" ${y}>Only in this case. The honest run jumps past this.</div>`; continue; }
    if (q.more) { h += `<div class="ir t3" ${y}>${nf(q.more)} more, not stored in this mockup</div>`; continue; }
    const s = steps(q.b)[q.i]; h += `<div class="ir${cur ? ' cur' : ''}${q.i < S.i ? ' past' : ''}" ${y} data-i="${q.i}"><span class="pc">${s.pc.toString(16).padStart(4, '0')}</span><span class="op c${cls(s.op)}" style="padding-left:${Math.min(3, Math.max(0, s.d - 1)) * 7}px">${opName(s.op)}</span><span class="nt">${note(q.b, q.i, E, q.i > S.i)}</span></div>`;
  }
  pad.innerHTML = h;
}
const refStep = () => { const E = getRun('ddd').es[S.e], b = E && E.nav[S.b]; return b && b.s.length ? steps(b)[Math.max(0, S.i)] : null; };
function stackHTML(E, other, after) {
  const b = E.nav[S.b]; if (!b.s.length) return ''; const at = Math.max(0, S.i); if (at >= b.s.length) return ''; const nx = after && S.i >= 0 ? nextOf(b, at) : null, i = nx ? at + 1 : at, s = steps(b)[i], n = S.i >= 0 && !nx ? takes(b, i) : 0, v = [...s.st].reverse(), big = isBig(s.op) && S.i >= 0 && !nx, F = other && !split() && getRun(other).es[S.e], fb = F && F.nav[S.b], o = fb && fb.s[i] ? [...steps(fb)[i].st].reverse() : null; let h = '', any = 0;
  if (!v.length) return '<p class="t3" style="font-size:12px">The stack is empty.</p>';
  for (let k = 0; k < v.length; k++) {
    let run_ = 0; if (k >= n && !S.wide) while (k + run_ < v.length && D.words[v[k + run_]].length <= 2) run_++;
    if (run_ >= 8) { const hx = v.slice(k, k + run_).map(q => D.words[q].padStart(2, '0')), W = { ...D.runs[E.run].roles.Verifier, ...D.runs[E.run].roles.Prover, ...D.runs[E.run].roles[E.role] }; let nm = ''; for (const t of [hx.join(''), [...hx].reverse().join('')]) for (const [q, w] of Object.entries(W)) if (!nm && t.length >= 16 && (w.includes(t) || t.includes(w))) nm = `<span class="ink-${q}">${named(q, E)}</span>`; h += `<button class="sw many" data-act="wide" title="Show each byte"><span class="i">${k}</span><span class="t3">${run_} single bytes ${nm ? 'of ' + nm : ''}</span><span class="t3">Show</span></button>`; k += run_ - 1; continue; }
    const w = big && k < n ? { ...word(v[k], E), ...(p => ({ n: p.n, c: p.c }))(pointer(b, i, k, E)) } : word(v[k], E); let df = o && o[k] !== v[k]; if (!df && o && big && k < n && k) df = pointer(b, i, k, E).v !== pointer(fb, i, k, F).v; if (df) any++;
    if (!k && !nx && s.op === 'JUMPI' && b.eq) { w.n = D.words[v[0]] === '1' ? 'true' : 'false'; w.c = 't1'; }
    h += `<div class="sw${k < n ? ' take' : ''}${k === n - 1 ? ' lastt' : ''}${n === 1 && !k ? ' only' : ''}"><span class="i">${k || 'top'}</span><span class="h">${w.t}</span><span class="l ${w.c}">${esc(w.n)}</span><span class="bad">${df ? '≠' : ''}</span></div>`; if (k > 60 && !S.wide) { h += `<p class="t3" style="font-size:12px;padding:4px 8px">${v.length - k - 1} more words</p>`; break; }
  }
  return `<div class="stk">${h}</div>${any ? '<p class="t3" style="font-size:12px;margin-top:6px"><span class="bad">≠</span> differs from the honest run</p>' : ''}${S.wide && v.length > 12 ? '<button class="btn quiet" data-act="wide" style="margin-top:6px">Fold single bytes</button>' : ''}`;
}
function instrHTML() {
  const E = ent(), b = blk(); if (E.blockedOn || !started()) return ''; const i = S.i, s = b.s.length && i >= 0 ? steps(b)[i] : null, n = s && nextOf(b, i), W = q => { const w = word(q, E); return `<span class="mono t1">${w.t}</span> <span class="mono ${w.c}">${esc(w.n)}</span>`; };
  if (!s) return `<div class="opname" style="font-family:var(--sans)">${tx(named(b.t, E))}<span class="g num">${nf(b.g1 - b.g)} gas</span></div><p style="margin-top:4px">${nf(b.n)} instructions, folded. ${FOLDS[b.k] || ''}</p>${b.s.length ? `<button class="btn" data-act="open" style="margin-top:10px">Open them <kbd>↓</kbd></button>` : ''}<div class="sub"><span>Stack at the start</span><span class="num">${b.s.length ? steps(b)[0].st.length : 0} words</span></div>${stackHTML(E, E.run === 'ddd' ? null : 'ddd', S.after)}`;
  const k = takes(b, i); let does = DOES[s.op] || ''; if (/^PUSH/.test(s.op)) does = 'Put a constant on the stack.'; if (/^DUP/.test(s.op)) does = 'Copy a word to the top of the stack.'; if (/^SWAP/.test(s.op)) does = `Swap the top word with word ${s.op.slice(4)}.`; if (s.op === 'CALL') does = n ? `Call ${n.fn} with ${k} words.` : 'Call a function.'; if (s.op === 'RET') does = n ? `Return to ${n.fn}.` : 'Return.'; if (s.op === 'MCOPY') does = `Copy ${parseInt(D.words[s.st[s.st.length - 3]], 16)} bytes inside memory.`; if (s.op === 'JUMPI') does = b.eq ? s.x === 2 ? 'The top word is 1, so line 37 holds. Jump past the reject.' : 'The top word is 0, so line 37 is false. Go on to the reject.' : 'Jump if the top word is not 0.';
  const puts = n && n.d === s.d && !/^(JUMP|REVERT)/.test(s.op) ? n.st.slice(s.st.length - k).reverse() : [], wr = s.w;
  return `<div class="opname">${opName(s.op)}<span class="g num">${nf(s.gas)} gas</span></div><p style="margin-top:4px">${tx(does)}</p>${puts.length && k + puts.length < 8 ? `<div class="sub" style="margin-top:12px"><span>Puts on the stack</span></div>${puts.map(q => `<p style="font-size:12px">${W(q)}${isBig(s.op) ? '<span class="t3">it worked</span>' : ''}</p>`).join('')}` : ''}${wr.length ? `<div class="sub" style="margin-top:12px"><span>Writes to memory at 0x${wr[0][0].toString(16)}</span></div>${wr[0].slice(1, 5).map(q => `<p style="font-size:12px;margin:0">${W(q)}</p>`).join('')}` : ''}<div class="sub" style="align-items:center"><span>${n ? `Stack${k ? `, it takes ${k}` : ''}` : 'Stack before it runs'}</span>${n ? `<span class="seg sm"><button data-act="before" aria-pressed="${!S.after}">Before</button><button data-act="after" aria-pressed="${!!S.after}">After</button></span>` : ''}</div>${stackHTML(E, E.run === 'ddd' ? null : 'ddd', S.after)}`;
}
function drawCode(first) {
  if (first || !$('.code')) $('.view').innerHTML = `<div class="code"><section class="pane"><div class="phead">${FILE.split('/').pop()}<span class="end"></span></div><div class="src" tabindex="-1"></div></section><section class="pane"><div class="phead fnh"></div><div class="list" tabindex="-1"></div></section></div>`;
  const E = ent(), b = blk(), s = b.s.length && S.i >= 0 ? steps(b)[S.i] : null; $('.fnh').innerHTML = E.blockedOn || !started() ? 'VM instructions' : `${E.role} <span class="t3">›</span> ${E.step}${s && s.d > 1 ? ` <span class="t3">›</span> <span class="mono">${s.fn}</span>` : ''}<span class="end num">${nf(b.a + Math.max(0, S.i) + 1)} of ${nf(E.n)}</span>`;
  drawSource(); drawList();
}

const LADDER = [[['x', 0], ['x * G', 1]], [['X', 0]], [['k', 0], ['k * G', 1]], [['R', 0]], [['c', 0]], [['c', 0]], [['c', 0], ['x', 0], ['c * x', 1], ['k', 0], ['k + c * x', 1]], [['s', 0]], [['s', 0], ['s * G', 1], ['c', 0], ['X', 0], ['c * X', 1], ['R', 0], ['R + c * X', 1], [EQ, 1]]];
function drawCompare() {
  const id = run().id; if (id === 'ddd') { $('.view').innerHTML = `<div class="empty"><p class="t">Nothing to compare yet</p><p>This view sets a changed run beside the honest one. Pick a change to start.</p><div>${['sds', 'dds', 'dsd'].map(q => `<button class="btn" data-case="${q}">${title(q)}</button>`).join('')}</div></div>`; return; }
  const E = ent(), lost = E.blockedOn, e = S.e, A = getRun('ddd').es[e], ra = D.runs.ddd.roles[E.role], rb = D.runs[id].roles[E.role], L = lost ? [[lost, 0]] : LADDER[e];
  const hx = (a, b) => [...a].map((c, i) => c !== b[i] ? `<em>${c}</em>` : c).join('').replace(/<\/em><em>/g, '');
  const tr = L.map(([t, x]) => { const a = x ? exVal(A, t) : ra[t], b = lost ? null : x ? exVal(E, t) : rb[t], ok = !x || past(e, t), on = blk().t === t; if (!ok) return `<tr class="${on ? 'cur' : ''}"><td>${tx(pretty(t))}</td><td></td><td></td><td></td></tr>`; if (/==/.test(t)) return `<tr class="${on ? 'cur' : ''}"><td>${tx(pretty(t))}</td><td class="ok">true</td><td class="bad">${a !== b ? '≠' : ''}</td><td class="${b === '1' && breaks(id) ? 'bad' : 'ok'}">${b === '1' ? 'true, both sides moved together' : 'false, so Verifier rejects'}</td></tr>`; return `<tr class="${on ? 'cur' : ''}"><td>${tx(pretty(t))}</td><td class="h64" title="${a}">${b ? hx(a, b) : a}</td><td class="bad">${a !== b ? '≠' : ''}</td><td class="h64 r" title="${b || ''}">${b ? hx(b, a) : '<span class="warn">never arrived</span>'}</td></tr>`; }).join('');
  const l = $('.list'), top = l ? l.scrollTop : 0, cut = !lost && split(), nm = title(id).replace(/^./, c => c.toLowerCase()); $('.view').innerHTML = `<div class="cmp"><div class="lad"><table><tr><th>${tx(doing())}</th><th>Honest run</th><th></th><th>${tx(title(id))}</th></tr>${started() ? tr : ''}</table></div><div class="tri3"><section class="pane"><div class="phead">Stack before it runs, honest run</div><div class="sbox"></div></section><section class="pane"><div class="phead">${cut ? 'Instructions, this case only' : run().verify === 'FAIL' && blk().eq ? 'Instructions, the same up to the JUMPI' : 'Instructions, the same in both'}</div><div class="list" tabindex="-1"></div></section><section class="pane"><div class="phead">Stack before it runs, this case</div><div class="sbox"></div></section></div></div>`;
  const [x, y] = $$('.sbox'); if (!lost && started() && A) { x.innerHTML = cut ? '<p style="padding-top:4px">The two runs split at the JUMPI. The honest run jumped past the reject and finished, so there is no matching instruction here.</p>' : stackHTML(A, id); y.innerHTML = stackHTML(E, cut ? null : 'ddd'); } $('.list').scrollTop = top; drawList();
}

function drawInsp() {
  const el = $('.insp'), id = run().id, q = story(id), atEnd = cmp(here(), endPos()) === 0; if (S.view === 'code' && !ent().blockedOn && started()) { const y = el.scrollTop; el.innerHTML = instrHTML() + (atEnd ? `<h3 style="margin-top:28px">${tx(q.h)}</h3><p>${tx(q.p[0][1])}</p>${q.fix ? '<button class="btn" data-view="messages" style="margin-top:10px">Why, and what stops it <kbd>1</kbd></button>' : ''}` : ''); el.scrollTop = y; return; }
  if (!started()) { el.innerHTML = `<p class="big">Nothing has run yet</p><p>Press <kbd>→</kbd> to bring in the first message, or <kbd>space</kbd> to play the whole run.</p><p>Flip a switch on a wire at any time to change what the attacker does.</p>`; return; }
  if (!atEnd && S.view === 'messages') {
    const to = { 1: ['Verifier', 'X'], 3: ['Verifier', 'R'], 5: ['Prover', 'c'], 7: ['Verifier', 's'] }[S.e], got = to && holds(...to), by = { s: 'G', X: 'X' }[S.m.R];
    const t = got && { 1: ['Verifier has X', 'X is public. Verifier has it before the protocol starts, and the attacker cannot change it.'], 3: ['R arrives', by ? `Prover drew k, made R from it and sent R. The attacker added ${by} on the way, so Verifier now holds a different R.` : 'Prover drew k, made R from it and sent R. Verifier now holds it.'], 5: ['c arrives', S.m.c === 's' ? 'Verifier drew c at random. The attacker added 1 on the way, so Prover will answer the wrong challenge.' : 'Verifier drew c at random and sent it. Prover can now answer.'], 7: ['s arrives', S.m.s === 's' ? 'Prover answered with s = k + c * x. The attacker added 1 on the way.' : 'Prover answered with s = k + c * x. Verifier now has everything line 37 needs.'] }[S.e];
    const b = blk(), what = b.k === 'math' ? `Next: ${named(b.t, ent())}` : b.k === 'draw' ? `Next: ${b.t}, from 64 random bytes.` : /^encode/.test(b.t) ? `Next: turn ${b.t.slice(7)} into 32 bytes to send.` : /^decode/.test(b.t) ? `Next: read ${named(b.t.slice(7), ent())} from its 32 bytes.` : FOLDS[b.k] || ''; el.innerHTML = `<p class="big">${tx(t ? t[0] : doing())}</p><p>${tx(t ? t[1] : what)}</p>${t ? '' : '<button class="btn" data-view="code" style="margin-top:12px">See it in the code <kbd>2</kbd></button>'}`; return;
  }
  const cmd = command(id); el.innerHTML = `<p class="big">${tx(q.h)}</p>${q.p.map(([h, t]) => `${h ? `<h3>${tx(h)}</h3>` : ''}<p>${tx(t)}</p>`).join('')}${q.fix ? `<div class="diff">${FIX.map(([n, c, s]) => `<div><span class="n">${n}</span><span class="a">${s || '~'}</span><span class="dc">${tx(c)}</span></div>`).join('')}</div><button class="btn" data-act="copyfix" style="margin-top:8px">Copy as a patch</button>` : ''}<h3 class="hrow">See it in the terminal${cmd ? '<button class="btn quiet" data-act="copycmd">Copy <kbd>y</kbd></button>' : ''}</h3>${cmd ? `<div class="cmd">${esc(cmd).replace(/--\w+(?: \S{1,12}(?=\s|$))?/g, '<span class="nb">$&</span>')}</div><p style="font-size:12px;line-height:16px;margin-top:8px" class="t3">${tx(cmdNote(id))}</p>` : '<p>No command adds X to R by hand yet.</p>'}`;
}

let trackKey = '', rim, tape;
function drawRim() {
  const id = run().id, m = S.m, hot = v => /[sX]/.test(m[v]), done = !run().lost && past(8, EQ), c = outcome(id)[1], arcs = [['X', 'Verifier'], ['R', 'Verifier'], ['c', 'Prover'], ['s', 'Verifier']].map(([v, to]) => ({ ink: 'v-' + v, on: +holds(to, v), alt: v !== 'X' && hot(v) }));
  rim = rim || Light.rim($('.prism')); rim.set({ parts: [...arcs, { ink: id === 'ddd' || !c ? 't1' : c, on: +done, alt: done && breaks(id) }] }); if (S.play) Light.wake(1800);
}
function drawDock() {
  const r = run(), E = ent(), b = blk(); const ln = curLine(); $('.where').innerHTML = `${tx(doing())}${ln && S.z ? `<span class="srcl mono"><span class="t4">${ln}</span> ${tx(LINES[ln - 1].trim())}</span>` : ''}`; $('.leg').hidden = !r.es.some(e => e.nav.some(q => q.d)); $('.pos').textContent = !started() ? 'At the start' : E.blockedOn ? 'Nothing left to run' : `Instruction ${nf(E.off + b.a + Math.max(0, S.i) + 1)} of ${nf(r.total)}`; $$('[data-unit]').forEach(x => x.setAttribute('aria-pressed', +x.dataset.unit === S.z)); $('.prism .ic').innerHTML = S.play ? ICON.pause : ICON.play; $('.prism .lb').textContent = S.play ? 'Pause' : 'Play'; drawRim();
  const tr = $('.track'), key = r.id + tr.clientWidth; if (trackKey !== key) {
    trackKey = key; const g = []; for (const e of r.es.filter(e => e.n)) { const q = g[g.length - 1]; if (q && q[0].step === e.step) q.push(e); else g.push([e]); }
    tr.innerHTML = g.map(q => `<div class="tseg" data-s="${q.map(e => e.i)}" style="flex:${q.reduce((a, e) => a + e.n, 0)} 1 0;min-width:${q[0].step.length * 7 + 20}px">${q.map(e => `<div class="half" data-e="${e.i}" style="flex:${e.n}" title="${e.role}, ${e.step}: ${nf(e.n)} instructions"></div>`).join('')}<span class="lb">${q[0].step}</span></div>`).join('') + '<canvas></canvas><div class="head2"></div>';
    const box = tr.getBoundingClientRect(), segs = [], cols = []; for (const el of tr.querySelectorAll('.half')) { const e = r.es[+el.dataset.e], q = el.getBoundingClientRect(), w = Math.floor(q.width / 3); segs.push({ x: q.left - box.left, w: q.width, ink: { setup: 'v-X', commit: 'v-R', challenge: 'v-c', respond: 'v-s' }[e.step] || 't1' }); for (let k = 0; k < w; k++) { const lo = k / w * e.n, hi = (k + 1) / w * e.n; let v = 0; for (const x of e.nav) { if (!x.d || x.a > hi || x.a + x.n < lo) continue; if (!x.dq) { v = Math.max(v, x.d / x.n); continue; } x.dq.forEach((z, i) => { const a = x.a + i * x.n / 24; if (a <= hi && a + x.n / 24 >= lo) v = Math.max(v, z); }); } if (v) cols.push([Math.round(q.left - box.left + k * 3), v]); } } tape = Light.track(tr.querySelector('canvas'), { segs, cols });
  }
  const at = E.blockedOn ? null : tr.querySelector(`[data-e="${S.e}"]`), box = tr.getBoundingClientRect(); let x; if (at) { const q = at.getBoundingClientRect(); x = q.left - box.left + (b.a + Math.max(0, S.i)) / E.n * q.width; } else x = box.width; if (at) { const q = at.getBoundingClientRect(); x = Math.min(x, box.width - 1); } $('.head2').style.left = Math.max(1, x) + 'px'; tape.set({ at: started() ? x : 0 });
  $$('.half').forEach(h => h.classList.toggle('on', +h.dataset.e === S.e)); $$('.tseg').forEach(t => t.classList.toggle('on', t.dataset.s.split(',').includes(String(S.e))));
  $('.who').textContent = E.blockedOn ? E.role : `${E.role}, ${E.step}`; $('.blocks').innerHTML = E.blockedOn ? '<span class="t3">Nothing runs here.</span>' : E.nav.map((q, j) => `<button class="blk k-${q.k}${j === S.b && started() ? ' on' : ''}" data-b="${j}" style="flex:${q.k === 'math' || q.k === 'wire' || q.k === 'draw' ? `0 0 ${Math.round(named(q.t, E).length * 6.3 + 16)}px` : `${Math.sqrt(q.n)} 1 0`}" title="${esc(named(q.t, E))}: ${nf(q.n)} instructions" aria-label="${esc(named(q.t, E))}"><span class="nm">${tx(named(q.t, E))}</span></button>`).join('');
  for (const q of $$('.blk')) if (q.scrollWidth > q.clientWidth + 1) q.firstChild.hidden = true;
}

let lastView = '';
function draw(fresh) {
  $('.app').dataset.view = S.view;
  const first = lastView !== S.view; lastView = S.view; document.documentElement.dataset.theme = S.theme; $('.app').classList.toggle('noside', !S.side && innerWidth > 1040); $('.app').classList.toggle('pinside', !!S.pin); $('.panel').classList.toggle('noinsp', !S.insp || S.view === 'compare');
  const id = run().id, [o, c] = chip(id); $('.casename span').textContent = title(id); $('.oc').className = 'oc ' + c; $('.oc').textContent = o;
  $$('[data-view].vt').forEach(b => b.setAttribute('aria-pressed', b.dataset.view === S.view)); drawSide(); if (S.view === 'messages') drawMessages(first || fresh); else if (S.view === 'code') drawCode(first); else drawCompare(); drawInsp(); drawDock(); Light.glides(); if (first) $('.view').scrollTop = 0; try { history.replaceState(null, '', '#' + link()); } catch { }
}
const link = () => [S.view, idOf(S.m), S.e, S.b, S.i, S.z, S.theme].join('/');
function restore(h) { const [v, id, e, b, i, z, th] = h.split('/'); if (!D.runs[id] || !['messages', 'code', 'compare'].includes(v)) return false; S.view = v; S.m = movesOf(id); S.z = +z || 0; const E = run().es[+e]; if (E && E.nav[+b]) go(P(+e, +b, +i)); else go(endPos()); if (th === 'light' || th === 'dark') S.theme = th; return true; }
function stop() { if (S.play) { clearInterval(S.play); S.play = 0; } }
function play() { if (S.play) return stop(); if (cmp(here(), endPos()) >= 0) go(P(0, 0, -1)); S.play = setInterval(() => { if (!step(1) || cmp(here(), endPos()) >= 0) stop(); draw(); }, [1300, 1000, 750, 90][S.z]); }
let toastT; function toast(t) { let el = $('.toast'); if (!el) { el = document.createElement('div'); el.className = 'toast'; el.setAttribute('role', 'status'); document.body.append(el); } el.textContent = t; clearTimeout(toastT); toastT = setTimeout(() => el.remove(), 1500); }
const copy = (t, m) => { try { navigator.clipboard.writeText(t).then(() => toast(m), () => toast('The browser blocked copying')); } catch { toast('The browser blocked copying'); } };
const nextCase = d => { const i = LISTED.indexOf(idOf(S.m)); loadCase(LISTED[i < 0 ? 0 : (i + d + LISTED.length) % LISTED.length]); };

const ACT = { play, prev: () => { stop(); step(-1); }, next: () => { stop(); step(1); }, first: () => { stop(); go(P(0, 0, -1)); }, last: () => { stop(); go(endPos()); }, side: () => { if (innerWidth <= 1040) S.pin = !S.pin; else S.side = !S.side; trackKey = ''; }, insp: () => { S.insp = !S.insp; }, theme: () => { S.theme = S.theme === 'dark' ? 'light' : 'dark'; }, copycmd: () => { const c = command(run().id); if (c) copy(c, 'Command copied'); else toast('No command for this case yet'); }, palette: () => openPalette(), help: () => openHelp(), wide: () => { S.wide = !S.wide; }, open: () => { S.z = 3; if (S.i < 0) S.i = 0; }, before: () => { S.after = false; }, after: () => { S.after = true; }, lastran: () => { stop(); const e = S.e - 1, B = run().es[e]; go(P(e, B.nav.length - 1, -1)); }, cases: () => openPalette('cases '), copyfix: () => copy(PATCH, 'Patch copied, use git apply'), resetmodel: () => { S.model = { sessions: '2', network: 'active', corrupt: 'none' }; } };
const view = v => { S.view = v; };
function items() { const mv = v => v === 'R' ? [['d', 'Deliver'], ['s', 'Add G to'], ['X', 'Add X to'], ['x', 'Drop']] : [['d', 'Deliver'], ['s', 'Add 1 to'], ['x', 'Drop']]; return [...LISTED.map(id => ['Cases', title(id), outcome(id)[0], () => loadCase(id), forged(id) ? 'attack violated forgery agreement' : 'tamper change', outcome(id)[1]]), ...'Rcs'.split('').flatMap(v => mv(v).map(([k, t]) => ['Attacker', `${t} ${v}`, v.toLowerCase(), () => { if (usable(v)) setMove(v, k); }, 'tamper params'])), ['Views', 'Stack and instructions', '2', () => view('code'), 'vm trace gas memory'], ['Views', 'Messages', '1', () => view('messages')], ['Views', 'Code', '2', () => view('code')], ['Views', 'Compare with the honest run', '3', () => view('compare')], ['Go to', 'Where it ends', 'f', ACT.last], ['Go to', 'The start', 'Home', ACT.first], ...[...new Set(units(1).slice(1).map(p => run().es[p.e].nav[p.b].l))].map(l => ['Go to', `Line ${l}: ${LINES[l - 1].trim()}`, '', () => { view('code'); go(units(1).find(p => run().es[p.e].nav[p.b].l === l)); }]), ['Do', 'Play from the start', '', () => { ACT.first(); play(); }], ['Do', 'Copy the command for this case', 'y', ACT.copycmd], ['Do', 'Switch light or dark', 't', ACT.theme], ['Do', 'Show or hide the sidebar', 'b', ACT.side], ['Do', 'Show or hide the explanation', 'i', ACT.insp], ['Do', 'Keyboard shortcuts', '?', ACT.help]]; }
let pal = null, back = null;
function showPanel() {
  pal.firstChild.setAttribute('aria-modal', 'true');
  for (const el of $$('.app, .rev, #nform, #nlist')) el.inert = true;
  document.body.append(pal);
}
function close() {
  if (!pal) return;
  pal.remove();
  pal = null;
  for (const el of $$('.app, .rev, #nform, #nlist')) el.inert = false;
  back?.focus();
}
function openPalette(q0 = '') {
  close(); back = document.activeElement; pal = document.createElement('div'); pal.className = 'dim'; pal.innerHTML = '<div class="card" role="dialog" aria-label="Commands"><input placeholder="Search cases, lines and commands" aria-label="Search commands"><div class="plist" role="listbox"></div></div>'; showPanel(); const all = items(), inp = pal.querySelector('input'), box = pal.querySelector('.plist'); let cur = 0, now = [];
  const fill = () => { const q = inp.value.toLowerCase().split(/\s+/).filter(Boolean); now = all.filter(x => q.every(w => (x[0] + ' ' + x[1] + ' ' + (x[4] || '')).toLowerCase().includes(w))); cur = Math.min(cur, Math.max(0, now.length - 1)); let g = ''; box.innerHTML = now.map((x, i) => (x[0] !== g ? `<div class="g">${g = x[0]}</div>` : '') + `<button class="pi" role="option" data-pi="${i}" aria-selected="${i === cur}">${x[0] === 'Cases' ? `<span class="dot ${x[5]}"></span>` : ''}<span>${tx(x[1])}</span><span class="meta">${x[2] && x[0] !== 'Cases' ? `<kbd>${esc(x[2])}</kbd>` : esc(x[2])}</span></button>`).join('') || '<p class="hint" style="padding:22px 10px;text-align:center">Nothing matches. Try a line number or a message name.</p>'; const s = box.querySelector('[aria-selected=true]'); if (s) s.scrollIntoView({ block: 'nearest' }); };
  const run_ = i => { const x = now[i]; if (!x) return; close(); x[3](); draw(); }; inp.oninput = () => { cur = 0; fill(); }; pal.onclick = ev => { const b = ev.target.closest('[data-pi]'); if (b) run_(+b.dataset.pi); else if (ev.target === pal) close(); }; inp.onkeydown = ev => { if (ev.key === 'ArrowDown') { cur = (cur + 1) % Math.max(1, now.length); fill(); ev.preventDefault(); } else if (ev.key === 'ArrowUp') { cur = (cur + now.length - 1) % Math.max(1, now.length); fill(); ev.preventDefault(); } else if (ev.key === 'Enter') run_(cur); else if (ev.key === 'Escape') close(); ev.stopPropagation(); }; inp.value = q0; fill(); inp.focus();
}
function openHelp() {
  close(); back = document.activeElement; pal = document.createElement('div'); pal.className = 'dim'; const dl = a => `<dl>${a.map(([k, t]) => `<dt>${k.split(' ').map(x => `<kbd>${x}</kbd>`).join('')}</dt><dd>${tx(t)}</dd>`).join('')}</dl>`;
  pal.innerHTML = `<div class="card" role="dialog" aria-label="Keyboard shortcuts" tabindex="-1"><div class="sheet"><h2>Step through</h2>${dl([['← →', 'Step back or forward'], ['↑ ↓', 'Bigger or smaller steps. ↓ also opens a fold'], ['space', 'Play or pause'], ['f Home', 'Where it ends, or the start']])}<h2>Change the attack</h2>${dl([['r c s', 'Change what the attacker does to that message'], ['j k', 'Next or previous case']])}<h2>Look around</h2>${dl([['1 2 3', 'Messages, Code, Compare. You stay on the same instruction'], ['⌘K', 'Search cases, lines and commands'], ['b i', 'Sidebar, explanation'], ['y', 'Copy the command for this case'], ['t', 'Light or dark']])}<h2>Marks</h2><dl><dt class="mono"><span class="ink-s">s′</span></dt><dd>A value that changed on the way</dd><dt class="bad">≠</dt><dd>Differs from the honest run at the same instruction</dd><dt class="leg"><i></i></dt><dd>Red grain: this part was altered. On the timeline, the stack differs from the honest run there</dd></dl></div></div>`;
  showPanel(); pal.onclick = ev => { if (ev.target === pal) close(); }; pal.firstChild.focus();
}
const openTrace = $('#open-trace'), traceFile = $('#trace-file');
openTrace.onclick = () => traceFile.click();
traceFile.onchange = async () => {
  const file = traceFile.files[0];
  if (!file) return;
  traceFile.value = '';
  if (file.size > 8 * 1024 * 1024) return toast('Trace exceeds the 8 MiB limit.');
  openTrace.disabled = true;
  try {
    const text = new TextDecoder('utf-8', { fatal: true }).decode(await file.arrayBuffer());
    const trace = JSON.parse(text);
    window.MilkybarTrace.validate(trace);
    stop();
    setNoting(false);
    draw();
    window.MilkybarTrace.open(trace, () => openTrace.focus());
  } catch {
    toast('Could not open trace. Choose a JSON file made by milkybar debug.');
  } finally {
    openTrace.disabled = false;
  }
};
addEventListener('keydown', ev => {
  if ($('dialog.trace-view[open]') || (ev.target === openTrace && ev.key === ' ')) return;
  if ((ev.metaKey || ev.ctrlKey) && ev.key.toLowerCase() === 'k') { ev.preventDefault(); Light.hit('⌘k'); pal ? close() : openPalette(); return; }
  if (ev.metaKey || ev.ctrlKey || ev.altKey || /^(INPUT|TEXTAREA|SELECT)$/.test(ev.target.tagName)) return; if (pal) { if (ev.key === 'Escape' || ev.key === '?') close(); return; }
  const k = ev.key; if (ev.target.tagName === 'BUTTON' && k === 'Enter') return; const f = { ArrowRight: ACT.next, ArrowLeft: ACT.prev, ArrowDown: () => { if (S.z === 3 && S.i < 0 && blk().s.length) S.i = 0; else setUnit(S.z + 1); }, ArrowUp: () => { if (S.z === 3 && S.i >= 0 && blk().k !== 'math') S.i = -1; else setUnit(S.z - 1); }, ' ': play, f: ACT.last, End: ACT.last, Home: ACT.first, 1: () => view('messages'), 2: () => view('code'), 3: () => view('compare'), r: () => cycle('R'), c: () => cycle('c'), s: () => cycle('s'), j: () => nextCase(1), k: () => nextCase(-1), y: ACT.copycmd, i: ACT.insp, b: ACT.side, t: ACT.theme, '?': ACT.help, '/': ACT.palette, Escape: () => setNoting(false) }[k];
  if (!f) return; ev.preventDefault(); if (k === ' ') rim.press(); if (S.play && /^Arrow(Up|Down)$/.test(k)) { stop(); f(); play(); } else f(); draw(); Light.hit(k);
});
document.addEventListener('click', ev => {
  if ($('dialog.trace-view[open]')) return;
  if (S.noting && !ev.target.closest('.rev, #nform, #nlist')) { ev.preventDefault(); ev.stopPropagation(); noteAt(ev); return; }
  const q = s => ev.target.closest(s); let el; if (q('.dim') || q('.rev') || q('#nform') || q('#nlist')) return;
  if ((el = q('[data-move]'))) setMove(el.dataset.move[0], el.dataset.move[1]); else if ((el = q('[data-case]'))) loadCase(el.dataset.case); else if ((el = q('[data-goal]'))) { if (el.dataset.goal === '2' && goal(2)[0] === 'violated') loadCase('sds'); else { view('code'); draw(); const l = $(`[data-line="${GOALS[el.dataset.goal][1]}"]`); l.scrollIntoView({ block: 'center' }); if (!matchMedia('(prefers-reduced-motion: reduce)').matches) l.animate([{ background: 'var(--fill-4)' }, { background: 'transparent' }], 1200); return; } } else if ((el = q('button[data-view]'))) view(el.dataset.view); else if ((el = q('[data-unit]'))) setUnit(+el.dataset.unit); else if ((el = q('[data-act]'))) ACT[el.dataset.act]();
  else if ((el = q('.val'))) { const [r, v] = el.dataset.val.split(' '); copy(run().roles[r][v], `${v} copied`); return; } else if ((el = q('.sl.can'))) { const l = +el.dataset.line, u = units(2).filter(p => run().es[p.e].nav[p.b].l === l); go(u.find(p => cmp(p, here()) > 0) || u[0]); } else if ((el = q('[data-i]'))) { S.i = +el.dataset.i; S.z = 3; } else if ((el = q('[data-b]'))) { const j = +el.dataset.b, same = j === S.b && el.classList.contains('ir'); S.b = j; if (same && blk().k !== 'math') S.i = S.i < 0 ? 0 : -1; else S.i = land(blk()); if (S.z < 2) S.z = 2; } else return; if (el && el.blur && ev.detail) el.blur(); draw();
}, true);
document.addEventListener('change', ev => { const k = ev.target.dataset && ev.target.dataset.model; if (!k) return; S.model[k] = ev.target.value; if (S.model.network === 'passive') { S.m = movesOf('ddd'); go(endPos()); } ev.target.blur(); draw(); });
document.addEventListener('scroll', ev => { if (ev.target.classList && ev.target.classList.contains('list')) drawList(true); }, true);
function scrub(ev) { const h = $$('.half').find(q => { const r = q.getBoundingClientRect(); return ev.clientX >= r.left - 1 && ev.clientX <= r.right + 1; }); if (!h) { if (run().lost) go(endPos()); } else { const e = +h.dataset.e, r = h.getBoundingClientRect(), at = (ev.clientX - r.left) / r.width * run().es[e].n, u = units(2).filter(p => p.e === e && cmp(p, P(0, 0, -1)) > 0); let best = u[0]; for (const p of u) if (run().es[e].nav[p.b].a <= at) best = p; if (e === 0 && at < 1500) best = P(0, 0, -1); go(best); } draw(); }
addEventListener('pointerdown', ev => { if (S.noting || !ev.target.closest('.track')) return; stop(); const t = $('.track'); t.setPointerCapture(ev.pointerId); t.classList.add('drag'); scrub(ev); t.onpointermove = scrub; t.onpointerup = t.onpointercancel = () => { t.onpointermove = null; t.classList.remove('drag'); }; });
addEventListener('resize', () => { trackKey = ''; draw(true); });

let notes = []; try { notes = JSON.parse(localStorage.getItem('mb-gui-notes') || '[]'); } catch { }
const saveNotes = () => { try { localStorage.setItem('mb-gui-notes', JSON.stringify(notes)); } catch { } $('#ncount').textContent = notes.length ? `Notes (${notes.length})` : 'Notes'; };
function setNoting(v) { S.noting = v; document.body.classList.toggle('noting', v); $('#nadd').setAttribute('aria-pressed', v); $('#nadd').textContent = v ? 'Click what you mean' : 'Add note'; }
function noteAt(ev) { const f = $('#nform'), near = (ev.target.closest('button, .row, .sl, .ir, .sw, tr, p, .check, .phead, section') || ev.target).textContent.trim().replace(/\s+/g, ' ').slice(0, 80); f.hidden = false; f.style.left = Math.min(innerWidth - 316, ev.clientX + 8) + 'px'; f.style.top = Math.min(innerHeight - 170, ev.clientY + 8) + 'px'; f.dataset.near = near; $('#ntext').value = ''; $('#ntext').focus(); }
function listNotes() { $('#nitems').innerHTML = notes.length ? notes.map((n, i) => `<div class="nitem"><button class="btn" data-n="${i}">${i + 1}. ${esc(n.t)}</button><button class="btn quiet" data-del="${i}">Delete</button></div>`).join('') : '<p class="t3" style="padding:4px 2px 10px">No notes yet. Choose Add note, then click the part you mean.</p>'; }
function wireNotes() {
  $('#nadd').onclick = () => setNoting(!S.noting); $('#nform').onsubmit = ev => { ev.preventDefault(); const t = $('#ntext').value.trim(); if (t) notes.push({ t, near: ev.target.dataset.near, at: link() }); saveNotes(); listNotes(); ev.target.hidden = true; setNoting(false); }; $('#ncancel').onclick = () => { $('#nform').hidden = true; setNoting(false); }; $('#ntext').onkeydown = ev => { if (ev.key === 'Enter' && !ev.shiftKey) { ev.preventDefault(); $('#nform').requestSubmit(); } if (ev.key === 'Escape') $('#ncancel').click(); };
  $('#ncount').onclick = () => { $('#nlist').hidden = !$('#nlist').hidden; listNotes(); }; $('#nclose').onclick = () => { $('#nlist').hidden = true; }; $('#nitems').onclick = ev => { const a = ev.target.closest('[data-n]'), d = ev.target.closest('[data-del]'); if (a) { restore(notes[+a.dataset.n].at); draw(true); } if (d) { notes.splice(+d.dataset.del, 1); saveNotes(); listNotes(); } }; $('#ncopy').onclick = () => { if (!notes.length) return toast('No notes yet'); copy(notes.map((n, i) => `${i + 1}. ${n.t}\n   on: ${n.near}\n   at: #${n.at}`).join('\n'), 'Notes copied'); }; saveNotes();
}
(async () => {
  const z = Uint8Array.from(atob($('#data').textContent.trim()), c => c.charCodeAt(0)); D = await new Response(new Blob([z]).stream().pipeThrough(new DecompressionStream('gzip'))).json();
  LINES = D.src.replace(/\n$/, '').split('\n'); LSTART = []; let o = 0; for (const l of LINES) { LSTART.push(o); o += l.length + 1; } prepare(); $$('[data-ico]').forEach(b => { b.innerHTML = ICON[b.dataset.ico]; });
  go(endPos()); if (location.hash.length > 2) restore(decodeURIComponent(location.hash.slice(1))); wireNotes(); draw(true); document.fonts.ready.then(() => { trackKey = ''; draw(true); }); document.body.dataset.ready = '1';
})();
