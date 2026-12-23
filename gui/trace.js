'use strict';
// Needs ICON (icons.js) and Light (light.js). Text from a trace is only ever set as textContent.
window.MilkybarTrace = (() => {
  const VERSION = 'milkybar-debug-1', MAX_FILES = 4096, MAX_ENTRIES = 4096, MAX_MESSAGES = 65536, MAX_INSTRUCTIONS = 65536, MAX_TEXT = 4096, MAX_PC = 2 ** 32 - 1;
  const FIELDS = {
    trace: ['version', 'protocol', 'files', 'entries'],
    entry: ['role', 'entry', 'status', 'failure', 'span', 'messages', 'instruction_count', 'instructions'],
    failure: ['kind', 'span'],
    message: ['direction', 'name', 'peer', 'bytes'],
    instruction: ['pc', 'op', 'span'],
    span: ['file', 'start', 'end'],
  };
  const FAILURES = {
    rejected: ['Rejected', 'The program stopped and rejected.'],
    trapped: ['Trapped', 'The machine hit an instruction it could not run.'],
    exhausted: ['Exhausted', 'The run reached a limit on gas, stack, call depth or memory.'],
  };

  const isRecord = value => value !== null && typeof value === 'object' && !Array.isArray(value);
  const hasFields = (value, kind) => isRecord(value) && Object.keys(value).length === FIELDS[kind].length && FIELDS[kind].every(field => Object.hasOwn(value, field));
  const isCount = (value, max = Number.MAX_SAFE_INTEGER) => Number.isInteger(value) && value >= 0 && value <= max;
  const isText = value => typeof value === 'string' && value !== '' && value.length <= MAX_TEXT && !/[\u0000-\u001f\u007f-\u009f]/.test(value);
  const TEXT = `text of 1 to ${MAX_TEXT} characters with no control characters`, COUNT = 'must be a whole number, zero or more';
  const fields = kind => `must have exactly these fields: ${FIELDS[kind].join(', ')}`;

  function spanFault(span, files) {
    if (span === null) return;
    if (!hasFields(span, 'span')) return `span must be null or ${fields('span')}`;
    if (!isCount(span.file, files - 1)) return 'span must point to a file in the trace';
    if (!isCount(span.start) || !isCount(span.end) || span.end < span.start) return 'span must have a start and an end, in that order';
  }
  function failureFault(failure, files) {
    if (!hasFields(failure, 'failure')) return `failure ${fields('failure')}`;
    if (!Object.hasOwn(FAILURES, failure.kind)) return `failure kind must be one of: ${Object.keys(FAILURES).join(', ')}`;
    const fault = spanFault(failure.span, files);
    return fault && `failure ${fault}`;
  }
  function messageFault(message) {
    if (!hasFields(message, 'message')) return fields('message');
    if (message.direction !== 'send' && message.direction !== 'receive') return 'direction must be send or receive';
    if (!isText(message.name)) return `name must be ${TEXT}`;
    if (!isText(message.peer)) return `peer must be ${TEXT}`;
    if (!isCount(message.bytes)) return `bytes ${COUNT}`;
  }
  function instructionFault(instruction, files) {
    if (!hasFields(instruction, 'instruction')) return fields('instruction');
    if (!isCount(instruction.pc, MAX_PC)) return `pc must be a whole number from 0 to ${MAX_PC}`;
    if (!isText(instruction.op)) return `op must be ${TEXT}`;
    return spanFault(instruction.span, files);
  }

  /** Returns `trace`, or throws an Error whose text never quotes the trace. */
  function validate(trace) {
    const check = (fine, where, rule) => { if (!fine) throw new Error(`${where} ${rule}.`); };
    check(isRecord(trace), 'The trace', 'must be an object');
    check(trace.version === VERSION, 'The trace', `must have the version ${VERSION}`);
    check(hasFields(trace, 'trace'), 'The trace', fields('trace'));
    const { protocol, files, entries } = trace;
    check(isText(protocol), 'The protocol name', `must be ${TEXT}`);
    check(Array.isArray(files) && files.length > 0 && files.length <= MAX_FILES, 'The trace', `must list 1 to ${MAX_FILES} files`);
    files.forEach((file, n) => check(isText(file), `File ${n + 1}`, `must be ${TEXT}`));
    check(Array.isArray(entries) && entries.length > 0 && entries.length <= MAX_ENTRIES, 'The trace', `must have 1 to ${MAX_ENTRIES} entries`);

    let messages = 0, instructions = 0;
    entries.forEach((entry, n) => {
      const where = `Entry ${n + 1}`, pass = fault => check(!fault, `${where}:`, fault);
      check(hasFields(entry, 'entry'), where, fields('entry'));
      check(entry.role === null || isText(entry.role), `${where} role`, `must be null or ${TEXT}`);
      check(isText(entry.entry), `${where} name`, `must be ${TEXT}`);
      check(entry.status === 'ok' || entry.status === 'failed', `${where} status`, 'must be ok or failed');
      check((entry.status === 'failed') === (entry.failure !== null), where, 'must have a failure exactly when its status is failed');
      if (entry.failure !== null) pass(failureFault(entry.failure, files.length));
      pass(spanFault(entry.span, files.length));

      check(Array.isArray(entry.messages), `${where} messages`, 'must be a list');
      messages += entry.messages.length;
      check(messages <= MAX_MESSAGES, 'The trace', `must have at most ${MAX_MESSAGES} messages`);
      entry.messages.forEach((message, i) => {
        const fault = messageFault(message);
        if (fault) check(false, `${where}, message ${i + 1}:`, fault);
      });

      check(Array.isArray(entry.instructions), `${where} instructions`, 'must be a list');
      instructions += entry.instructions.length;
      check(instructions <= MAX_INSTRUCTIONS, 'The trace', `must have at most ${MAX_INSTRUCTIONS} captured instructions`);
      check(isCount(entry.instruction_count) && entry.instruction_count >= entry.instructions.length, `${where} instruction_count`, 'must be a whole number, and at least the number captured');
      entry.instructions.forEach((instruction, i) => {
        const fault = instructionFault(instruction, files.length);
        if (fault) check(false, `${where}, instruction ${i + 1}:`, fault);
      });
    });
    return trace;
  }

  const ROW = 22;
  const RATES = { entry: [0.5, 1.5, 4], instruction: [4, 20, 500] };
  const MAX_SEGMENTS = 256;

  function node(tag, className, ...content) {
    const el = document.createElement(tag);
    if (className) el.className = className;
    el.append(...content);
    return el;
  }
  const nf = n => n.toLocaleString('en-US');
  const plural = (n, word) => `${nf(n)} ${word}${n === 1 ? '' : 's'}`;
  const rank = op => /^(F_|EC_|SHA|KECCAK)/.test(op) ? 3 : /^(CALL|RET|JUMPI|REVERT|TRAP|STOP|RETURN)$/.test(op) ? 2 : /^(PUSH|DUP|SWAP|MLOAD|MSTORE|MCOPY|POP|JUMP|ARGDATA|RETURNDATA)/.test(op) ? 0 : 1;
  const shortName = ({ role, entry }) => role !== null && entry.startsWith(`${role}_`) && entry.length > role.length + 1 ? entry.slice(role.length + 1) : entry;
  const plainName = entry => entry.role === null ? entry.entry : `${entry.role} › ${shortName(entry)}`;
  const richName = entry => entry.role === null ? [node('bdi', '', entry.entry)] : [node('bdi', '', entry.role), node('span', 't3', ' › '), node('bdi', '', shortName(entry))];

  const SHELL = `
<div class="app pinside">
<header class="head">
<div><button class="btn quiet" data-tv="close">Back to demo <kbd>esc</kbd></button></div>
<h2 class="tv-title"><bdi class="tv-protocol"></bdi> <span class="t3">recorded run</span></h2>
<div class="end"><bdi class="tv-file"></bdi></div>
</header>
<nav class="side" aria-label="Entries"><h2>Entries <span class="t3 num tv-total"></span></h2><p class="hint">What ran, in order. A trace does not say whether a goal holds.</p><div class="tv-entries"></div></nav>
<div class="panel">
<section class="pane" aria-label="Instructions"><div class="phead"><span class="tv-name"></span><span class="end num tv-count"></span></div><div class="tv-list" tabindex="0" role="list" aria-label="Instructions"><div class="tv-pad" role="none"></div></div></section>
<aside class="insp" aria-label="Details"><div class="tv-now"></div><div class="tv-about"></div></aside>
</div>
<footer class="dock">
<div class="ctl"><div class="play"><button class="btn quiet sq" data-key="Home" data-tv="first" title="Start (Home)" aria-label="Go to the start">${ICON.first}</button><button class="btn quiet sq" data-key="ArrowLeft" data-tv="prev" title="Step back (←)" aria-label="Step back">${ICON.prev}</button><button class="prism" data-key="space" data-tv="play"><span class="ic"></span><span class="lb"></span><kbd>space</kbd></button><button class="btn quiet sq" data-key="ArrowRight" data-tv="next" title="Step forward (→)" aria-label="Step forward">${ICON.next}</button><button class="btn quiet sq" data-key="f End" data-tv="last" title="Where it ends (f)" aria-label="Go to where it ends">${ICON.last}</button></div><span class="keys"><kbd data-key="ArrowLeft">←</kbd><kbd data-key="ArrowRight">→</kbd></span>
<div class="seg sm" role="group" aria-label="Step by"><button data-tv="entry" title="Bigger steps (↑)">Entry</button><button data-tv="instruction" title="Smaller steps (↓)">Instruction</button></div><span class="keys"><kbd data-key="ArrowUp">↑</kbd><kbd data-key="ArrowDown">↓</kbd></span>
<select class="tv-speed" aria-label="Playback speed"><option value="0">Slow speed</option><option value="1" selected>Normal speed</option><option value="2">Fast speed</option></select>
<span class="where"></span><span class="pos num"></span></div>
<div class="tv-tape"><div class="tv-segments" aria-hidden="true"></div><div class="head2"></div><input class="tv-scrub" type="range" min="0" step="1" aria-label="Position in the trace"></div>
</footer>
</div>`;

  /** Shows a trace that `validate` accepted, over the whole window. Returns a function that closes it. */
  function open(trace, onClose, closeLabel = 'Back to demo') {
    const { protocol, files, entries } = trace;
    // Position `starts[n]` is entry n before its first instruction. Each captured instruction is one further.
    const starts = [];
    let size = 0;
    for (const entry of entries) { starts.push(size); size += entry.instructions.length + 1; }
    const end = size - 1;

    const dialog = node('dialog', 'trace-view');
    dialog.setAttribute('aria-label', `Recorded run of ${protocol}`);
    dialog.innerHTML = SHELL;
    const $ = s => dialog.querySelector(s);
    const list = $('.tv-list'), pad = $('.tv-pad'), scrub = $('.tv-scrub'), tape = $('.tv-tape'), playKey = $('.prism'), seg = $('.seg'), speed = $('.tv-speed'), where = $('.where'), pos = $('.pos');

    let at = 0, e = -1, i = -1, unit = 'entry', raf = 0, last = 0, owed = 0;

    const place = span => node('span', '', node('bdi', '', files[span.file]), ', ', node('span', 'tv-bytes', `bytes ${nf(span.start)} to ${nf(span.end)}`));
    const missing = entry => entry.instruction_count - entry.instructions.length;

    const rows = entries.map((entry, n) => {
      const row = node('button', 'row', node('span', 'meta num', nf(n + 1)));
      const name = node('span', 'grow', ...richName(entry));
      if (entry.messages.length) {
        const some = entry.messages.slice(0, 6).map(m => `${m.direction === 'send' ? 'sends' : 'receives'} ${m.name}`);
        name.append(node('span', 'tv-wire', some.join(', ')));
      }
      row.append(name);
      if (entry.failure) row.append(node('span', 'oc warn', FAILURES[entry.failure.kind][0]));
      row.dataset.tvEntry = n;
      row.title = entry.entry;
      row.tabIndex = -1;
      return row;
    });
    $('[data-tv="close"]').firstChild.textContent = closeLabel + ' ';
    $('.tv-entries').append(...rows);
    $('.tv-protocol').textContent = protocol;
    $('.tv-file').textContent = $('.tv-file').title = files[0];
    $('.tv-total').textContent = nf(entries.length);
    scrub.max = end;

    const segments = entries.length > MAX_SEGMENTS ? [] : entries.map((entry, n) => {
      const segment = node('div', 'tv-segment', node('div', '', node('span', '', shortName(entry)), ...entry.failure ? [node('i', 'dot warn')] : [])), total = end || 1;
      segment.style.left = `${starts[n] / total * 100}%`;
      segment.style.width = `${((starts[n + 1] ?? end) - starts[n]) / total * 100}%`;
      return segment;
    });
    $('.tv-segments').append(...segments.length ? segments : [node('div', 'tv-segment tv-whole')]);

    function entryAt(position) {
      let low = 0, high = starts.length - 1;
      while (low < high) { const mid = (low + high + 1) >> 1; if (starts[mid] <= position) low = mid; else high = mid - 1; }
      return low;
    }

    function reveal() {
      const top = i * ROW;
      if (i < 0) list.scrollTop = 0;
      else if (top < list.scrollTop || top + ROW > list.scrollTop + list.clientHeight) list.scrollTop = top - list.clientHeight / 3;
    }

    function drawList() {
      const { instructions } = entries[e], cut = missing(entries[e]);
      const from = Math.max(0, Math.floor(list.scrollTop / ROW) - 8), to = Math.min(instructions.length, Math.ceil((list.scrollTop + list.clientHeight) / ROW) + 8);
      const visible = [];
      for (let n = from; n < to; n++) {
        const { pc, op, span } = instructions[n], row = node('div', `ir${n === i ? ' cur' : n < i ? ' past' : ''}`);
        row.append(node('span', 'pc', pc.toString(16).padStart(4, '0')), node('span', `op c${rank(op)}`, op), node('span', 'nt', span ? `${span.file ? `${files[span.file]} ` : ''}bytes ${span.start}–${span.end}` : ''));
        row.style.top = `${n * ROW}px`;
        row.dataset.tvInstruction = n;
        row.setAttribute('role', 'listitem');
        row.setAttribute('aria-posinset', n + 1);
        row.setAttribute('aria-setsize', instructions.length);
        if (n === i) row.setAttribute('aria-current', 'step');
        visible.push(row);
      }
      if (to === instructions.length && (cut || !to)) {
        const note = node('p', 'tv-cut', !cut ? 'This entry ran no instructions.' : to ? `${plural(cut, 'more instruction')} ran and ${cut === 1 ? 'was' : 'were'} not captured.` : `${plural(cut, 'instruction')} ran and ${cut === 1 ? 'was' : 'were'} not captured.`);
        note.style.top = `${to * ROW}px`;
        visible.push(note);
      }
      pad.replaceChildren(...visible);
    }

    function facts(...pairs) {
      const grid = node('dl', 'tv-facts');
      for (const [name, value, mono] of pairs) grid.append(node('dt', '', name), node('dd', mono ? 'mono' : '', value));
      return grid;
    }

    function drawAbout() {
      const entry = entries[e], { failure, messages, span } = entry, parts = [node('p', 'big', ...richName(entry))];
      if (failure) {
        const [title, meaning] = FAILURES[failure.kind];
        parts.push(node('p', '', node('span', 'oc warn', title)), node('p', '', meaning), node('p', '', ...failure.span ? ['It stopped at ', place(failure.span), '.'] : ['The trace has no source position for it.']));
      } else parts.push(node('p', '', 'This entry ran to its end.'));

      parts.push(node('h3', '', 'Messages'));
      if (messages.length) {
        const table = node('div', 'tv-messages');
        table.setAttribute('role', 'list');
        for (const { direction, name, peer, bytes } of messages) {
          const sent = direction === 'send';
          const row = node('p', '', node('span', 't3', sent ? 'Sent' : 'Received'), ' ', node('b', 'mono', name), ' ', node('span', '', sent ? 'to ' : 'from ', node('bdi', '', peer)), ' ', node('span', 't3 num', plural(bytes, 'byte')));
          row.setAttribute('role', 'listitem');
          table.append(row);
        }
        parts.push(table, node('p', 'tv-small', 'The trace has the size of a message, not its contents.'));
      } else parts.push(node('p', '', 'This entry received and sent nothing.'));

      parts.push(node('h3', '', 'Entry'), facts(
        ['Name', entry.entry, true],
        ['Role', entry.role ?? 'None. This check is global.'],
        ['Source', span ? place(span) : 'Not recorded'],
        ['Ran', plural(entry.instruction_count, 'instruction')],
        ...missing(entry) ? [['Captured', entry.instructions.length ? `The first ${nf(entry.instructions.length)}` : 'None']] : [],
      ));
      $('.tv-about').replaceChildren(...parts);
    }

    function drawNow() {
      const instruction = entries[e].instructions[i];
      $('.tv-now').hidden = !instruction;
      if (!instruction) return;
      const { pc, op, span } = instruction, cut = i === entries[e].instructions.length - 1 && missing(entries[e]);
      $('.tv-now').replaceChildren(
        node('p', 'opname', op),
        facts(['Source', span ? place(span) : 'Not recorded'], ['Bytecode', `Byte ${nf(pc)} (0x${pc.toString(16)})`], ['Stack', 'Not recorded']),
        ...cut ? [node('p', 'tv-small', `The capture ends here. ${plural(cut, 'more instruction')} ran in this entry.`)] : [],
      );
    }

    function draw() {
      const next = entryAt(at), moved = next !== e, focused = document.activeElement === rows[e];
      i = at - starts[next] - 1;
      if (moved) {
        if (rows[e]) { rows[e].removeAttribute('aria-current'); rows[e].tabIndex = -1; segments[e]?.classList.remove('on'); }
        e = next;
        rows[e].setAttribute('aria-current', 'true');
        rows[e].tabIndex = 0;
        if (focused) rows[e].focus({ preventScroll: true });
        rows[e].scrollIntoView({ block: 'nearest' });
        segments[e]?.classList.add('on');
        pad.style.height = `${(entries[e].instructions.length + (missing(entries[e]) ? 1 : 0)) * ROW}px`;
        list.scrollTop = 0;
        $('.tv-name').replaceChildren(...richName(entries[e]));
        $('.tv-count').textContent = plural(entries[e].instruction_count, 'instruction');
        drawAbout();
        $('.insp').scrollTop = 0;
      }
      reveal();
      drawList();
      drawNow();
      where.textContent = i < 0 ? plainName(entries[e]) : entries[e].instructions[i].op;
      pos.textContent = `${i < 0 ? 'Entry' : `Instruction ${nf(i + 1)} of ${nf(entries[e].instruction_count)}, entry`} ${nf(e + 1)} of ${nf(entries.length)}`;
      scrub.value = at;
      scrub.setAttribute('aria-valuetext', pos.textContent);
      tape.style.setProperty('--at', `${end ? at / end * 100 : 100}%`);
      for (const name of ['first', 'prev']) $(`[data-tv=${name}]`).setAttribute('aria-disabled', at === 0);
      for (const name of ['next', 'last']) $(`[data-tv=${name}]`).setAttribute('aria-disabled', at === end);
      rim.set({ parts: [{ ink: 't1', on: end ? at / end : 1 }] });
    }

    function go(position) { at = Math.max(0, Math.min(end, position)); draw(); }
    function step(direction) {
      if (unit === 'instruction') return at + direction;
      if (direction > 0) return starts[e + 1] ?? end;
      return at > starts[e] ? starts[e] : starts[Math.max(0, e - 1)];
    }

    function drawPlay() {
      $('.prism .ic').innerHTML = raf ? ICON.pause : ICON.play;
      $('.prism .lb').textContent = raf ? 'Pause' : 'Play';
      where.setAttribute('aria-live', raf ? 'off' : 'polite');
    }
    function stop() { if (!raf) return; cancelAnimationFrame(raf); raf = 0; drawPlay(); }
    function tick(now) {
      owed += Math.min(250, now - last) / 1000 * RATES[unit][speed.value];
      last = now;
      raf = requestAnimationFrame(tick);
      const steps = Math.floor(owed);
      if (!steps) return;
      owed -= steps;
      go(unit === 'instruction' ? at + steps : step(1));
      if (at === end) stop();
    }
    function play() {
      if (raf) { stop(); return; }
      if (at === end) go(0);
      owed = 0;
      last = performance.now();
      raf = requestAnimationFrame(tick);
      drawPlay();
    }
    function setUnit(name) {
      unit = name;
      owed = 0;
      for (const button of seg.children) button.setAttribute('aria-pressed', button.dataset.tv === name);
      Light.glide(seg);
    }

    const close = () => dialog.close();
    const act = {
      close, play,
      first: () => { stop(); go(0); },
      prev: () => { stop(); go(step(-1)); },
      next: () => { stop(); go(step(1)); },
      last: () => { stop(); go(end); },
      entry: () => setUnit('entry'),
      instruction: () => setUnit('instruction'),
    };
    const keys = { ' ': act.play, Home: act.first, End: act.last, f: act.last, ArrowLeft: act.prev, ArrowRight: act.next, ArrowUp: act.entry, ArrowDown: act.instruction };

    // On the window, so that the demo behind never sees a key, wherever the focus is.
    function onKey(ev) {
      ev.stopPropagation();
      if (ev.metaKey || ev.ctrlKey || ev.altKey || ev.target.tagName === 'SELECT' || !Object.hasOwn(keys, ev.key)) return;
      if (ev.key === ' ') {
        if (ev.target.tagName === 'BUTTON') return;
        if (!ev.repeat) rim.press();
      }
      ev.preventDefault();
      if (ev.key === ' ' && ev.repeat) return;
      keys[ev.key]();
      Light.hit(ev.key);
    }
    dialog.addEventListener('click', ev => {
      const target = ev.target.closest('[data-tv], [data-tv-entry], [data-tv-instruction]');
      if (!target) return;
      const { tv, tvEntry, tvInstruction } = target.dataset;
      if (tv) act[tv]();
      else { stop(); go(tvEntry ? starts[tvEntry] : starts[e] + 1 + Number(tvInstruction)); }
      // After a click, space plays. On a button reached with Tab, space presses that button.
      if (ev.detail) list.focus({ preventScroll: true, focusVisible: false });
    });
    list.addEventListener('scroll', drawList);
    scrub.addEventListener('input', () => { stop(); go(Number(scrub.value)); });
    const resize = new ResizeObserver(() => { reveal(); drawList(); Light.glide(seg); });
    dialog.addEventListener('close', () => {
      stop();
      resize.disconnect();
      removeEventListener('keydown', onKey, true);
      dialog.remove();
      onClose?.();
    }, { once: true });

    const rim = Light.rim(playKey);
    document.body.append(dialog);
    dialog.showModal();
    addEventListener('keydown', onKey, true);
    setUnit(unit);
    drawPlay();
    draw();
    resize.observe(list);
    list.focus({ preventScroll: true, focusVisible: false });
    return close;
  }

  return { open, validate };
})();
