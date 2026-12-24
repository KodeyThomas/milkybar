(() => {
  const programs = globalThis.milkybarPrograms ?? [];
  const highlighter = globalThis.milkybarHighlight;
  const read = globalThis.milkybarAnswer;
  const api = globalThis.milkybarEngine;
  const $ = (id) => document.getElementById(id);

  const bench = $('bench');
  const trouble = $('trouble');
  const area = $('source');
  const paintBox = $('paint');
  const gutter = $('gutter');
  const start = $('start');
  const form = $('ask');
  const go = $('go');
  const stop = $('stop');
  const loading = $('loading');
  const progress = $('progress');
  const progressText = $('progress-text');
  const status = $('status');
  const stale = $('stale');
  const answer = $('answer');
  const fault = $('fault');
  const message = $('message');

  const fail = (text) => {
    trouble.textContent = text;
    trouble.hidden = false;
  };

  if (!programs.length || !highlighter || !read) {
    fail('A part of this page did not load, so the playground cannot start. Load the page again.');
    return;
  }
  bench.hidden = false;

  const el = (tag, className, text) => {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined) node.textContent = text;
    return node;
  };
  const add = (parent, ...children) => {
    parent.append(...children.filter(Boolean));
    return parent;
  };
  const megabytes = (bytes) => (bytes / 1e6).toFixed(1);
  const short = (value) => (value.length > 20 ? `${value.slice(0, 8)}…${value.slice(-6)}` : value);

  const texts = new Map(programs.map(({ id, source }) => [id, source]));
  let program = programs.find(({ id }) => `#${id}` === window.location.hash) ?? programs[0];
  let seed = api ? api.randomSeed() : null;
  let running = null;
  let shown = null;
  let marks = [];
  let leaving = false;
  let painting = false;

  const command = () => form.elements.command.value;
  const fate = () => form.elements.fate.value;

  function paint() {
    painting = false;
    const source = area.value;
    const fresh = shown && shown.source === source ? marks : [];
    const cuts = fresh.filter(({ from, to }) => to > from).sort((a, b) => a.from - b.from);
    const fragment = document.createDocumentFragment();
    let at = 0;
    const put = (kind, text, marked) => {
      if (!text) return;
      const plain = kind === 'space' || kind === 'name' || kind === 'punctuation';
      if (plain && !marked) {
        fragment.append(text);
        return;
      }
      const span = el('span', [plain ? '' : `tok-${kind}`, marked ? 'marked' : ''].join(' ').trim(), text);
      fragment.append(span);
    };
    for (const { kind, text } of highlighter.tokenize(source, 'milkybar')) {
      let from = at;
      const end = at + text.length;
      for (const cut of cuts) {
        if (cut.to <= from || cut.from >= end) continue;
        put(kind, source.slice(from, Math.max(from, cut.from)), false);
        const until = Math.min(end, cut.to);
        put(kind, source.slice(Math.max(from, cut.from), until), true);
        from = until;
      }
      put(kind, source.slice(from, end), false);
      at = end;
    }
    fragment.append('\n');
    paintBox.replaceChildren(fragment);

    const count = source.split('\n').length;
    const flagged = new Set(fresh.map(({ line }) => line));
    while (gutter.childElementCount > count) gutter.lastElementChild.remove();
    while (gutter.childElementCount < count) gutter.append(el('span', '', String(gutter.childElementCount + 1)));
    [...gutter.children].forEach((number, index) => number.classList.toggle('flagged', flagged.has(index + 1)));
    scroll();
  }

  function repaint() {
    if (painting) return;
    painting = true;
    requestAnimationFrame(paint);
  }

  function scroll() {
    paintBox.scrollTop = area.scrollTop;
    paintBox.scrollLeft = area.scrollLeft;
    gutter.scrollTop = area.scrollTop;
  }

  function insert(text) {
    area.focus();
    if (!document.execCommand || !document.execCommand('insertText', false, text)) {
      area.setRangeText(text, area.selectionStart, area.selectionEnd, 'end');
      area.dispatchEvent(new Event('input', { bubbles: true }));
    }
  }

  area.addEventListener('keydown', (event) => {
    if (event.key === 'Escape') {
      leaving = true;
      status.textContent = 'Tab now leaves the editor.';
      return;
    }
    if (event.key === 'Tab' && !leaving && !event.shiftKey && !event.ctrlKey && !event.altKey && !event.metaKey) {
      event.preventDefault();
      insert('    ');
    } else if (event.key === 'Enter' && !event.isComposing && area.selectionStart === area.selectionEnd) {
      const before = area.value.slice(0, area.selectionStart);
      const [indent] = before.slice(before.lastIndexOf('\n') + 1).match(/^[ \t]*/);
      if (indent) {
        event.preventDefault();
        insert(`\n${indent}`);
      }
    }
    if (event.key !== 'Shift') leaving = false;
  });
  area.addEventListener('blur', () => {
    leaving = false;
  });
  area.addEventListener('scroll', scroll);
  area.addEventListener('input', () => {
    texts.set(program.id, area.value);
    repaint();
    wires();
    freshness();
  });

  function wires() {
    const names = read.messagesOf(highlighter.tokenize(area.value, 'milkybar'));
    const before = message.value;
    message.replaceChildren(...names.map((name) => el('option', '', name)));
    if (names.includes(before)) message.value = before;
    const none = names.length === 0;
    message.disabled = none;
    for (const radio of form.elements.fate) radio.disabled = none && radio.value !== 'd';
    if (none) form.elements.fate.value = 'd';
  }

  function freshness() {
    const old = Boolean(shown) && shown.source !== area.value;
    stale.hidden = !old;
    answer.classList.toggle('old', old);
    if (shown) repaint();
  }

  function choose(next, focus) {
    program = next;
    start.value = program.id;
    area.value = texts.get(program.id);
    area.setAttribute('aria-label', `The program, ${program.file}`);
    $('about').textContent = program.about;
    form.elements.command.value = program.command;
    area.scrollTop = 0;
    area.scrollLeft = 0;
    describe();
    wires();
    paint();
    freshness();
    if (focus) start.focus();
  }

  function describe() {
    const chosen = form.querySelector('input[name=command]:checked');
    $('what').textContent = chosen.dataset.what;
    fault.hidden = chosen.value !== 'run';
    $('reseed').hidden = chosen.value !== 'run' && chosen.value !== 'scan';
    go.textContent = `Ask milkybar ${chosen.value}`;
  }

  start.addEventListener('change', () => choose(programs.find(({ id }) => id === start.value)));
  $('reset').addEventListener('click', () => {
    texts.set(program.id, program.source);
    choose(program);
    status.textContent = `${program.file} is as it was at the start.`;
  });
  form.addEventListener('change', describe);
  $('reseed').addEventListener('click', () => {
    if (api) seed = api.randomSeed();
    status.textContent = 'The next run draws from a new seed.';
  });
  window.addEventListener('hashchange', () => {
    const next = programs.find(({ id }) => `#${id}` === window.location.hash);
    if (next) choose(next);
  });

  const mark = (word) => {
    const shape = $('marks').content.querySelector(`[data-verdict="${word}"]`);
    return shape ? shape.cloneNode(true) : null;
  };

  function jump(line, from, to) {
    const button = el('button', 'where', `Line ${line}`);
    button.type = 'button';
    button.addEventListener('click', () => {
      const lines = area.value.split('\n');
      const begin = lines.slice(0, line - 1).reduce((sum, text) => sum + text.length + 1, 0);
      const fresh = shown && shown.source === area.value && to > from;
      area.focus();
      area.setSelectionRange(fresh ? from : begin, fresh ? to : begin + (lines[line - 1] ?? '').length);
      const height = parseFloat(getComputedStyle(area).lineHeight);
      area.scrollTop = Math.max(0, (line - 4) * height);
      scroll();
    });
    return button;
  }

  function lane({ from, to, name, label, state, sent, delivered, step }) {
    const row = el('li', `lane is-${state}`);
    if (name === 'R' || name === 's') row.dataset.v = name;
    const end = (side, role, letter, value) => {
      const box = el('div', `end ${side}`);
      const head = add(el('span', 'whose'), el('span', '', role), el('b', '', letter));
      const code = el('code', '', value ? short(value) : '');
      if (value) code.title = value;
      return add(box, head, code);
    };
    const changed = state === 'altered';
    const got = state === 'dropped' || state === 'unsent' ? label : delivered;
    const plate = add(el('p', `plate${state === 'delivered' ? '' : ' hot'}`), el('span', 'step', step), el('span', '', label || 'delivered'));
    return add(row, end('sent', from, name, sent), plate, end('got', to, changed ? `${name}'` : name, got));
  }

  function chart(rows, label) {
    const list = el('ol', 'wires');
    list.setAttribute('aria-label', label);
    return add(list, ...rows.map(lane));
  }

  function diagnostics(found) {
    if (!found.length) return null;
    const list = el('ul', 'diagnostics');
    for (const { severity, code, message: text, line, from, to, related } of found) {
      const item = el('li', severity === 'error' ? 'is-error' : '');
      const head = add(el('p', 'd-head'), el('strong', '', code ? `${severity} ${code}` : severity), line ? jump(line, from, to) : null);
      add(item, head, el('p', 'd-text', text));
      for (const note of related) add(item, add(el('p', 'd-note'), el('span', '', `${note.message}, `), jump(note.line, 0, 0)));
      list.append(item);
    }
    return list;
  }

  function stages(found) {
    if (!found.length) return null;
    const list = el('ol', 'stages');
    for (const { stage, status: state } of found) {
      add(list, add(el('li', `is-${state}`), el('span', '', stage), el('span', '', state)));
    }
    return list;
  }

  const SCAN_EXITS = {
    0: 'every goal is HOLDS or VACUOUS',
    1: 'an error, so no verdict was reached',
    2: 'at least one goal is VIOLATED',
    3: 'no goal is VIOLATED, but at least one is UNKNOWN or UNSUPPORTED, or the protocol has no goals',
    4: 'the replay on the VM could not reproduce a reported attack',
  };
  const REACH = {
    HOLDS: 'It holds within these bounds, or by this rule, and no further.',
    UNKNOWN: 'Not decided. This gives no assurance.',
    VACUOUS: 'The threat model already corrupts someone the goal relies on. This gives no assurance.',
    UNSUPPORTED: 'No analysis exists for this goal. This gives no assurance.',
  };
  const ENDS = {
    stopped: 'You stopped the run. It decided nothing.',
    timeout: 'The run reached its time limit. It decided nothing.',
    flooded: 'The tool printed more than 16 MiB and was ended. It decided nothing.',
    crashed: 'The tool failed inside the browser, for example for lack of memory. It decided nothing.',
    refused: 'This command does not work in a browser tab.',
  };

  function replay(found) {
    if (!found) return null;
    const line = el('p', 'replay');
    if (found.status === 'confirmed') {
      add(line, el('strong', '', 'Replayed on the VM: confirmed.'), el('span', '', ` ${found.isa}, gas ${found.gas}`));
    } else {
      add(line, el('strong', '', `Replay on the VM: ${found.status.replace('_', ' ')}.`), el('span', '', found.reason ? ` ${found.reason}` : ''));
    }
    return line;
  }

  function goal(found) {
    const item = el('li', `goal is-${found.verdict.toLowerCase()}`);
    const head = add(el('h3', 'goal-h'), mark(found.verdict), el('span', 'word', found.verdict));
    add(item, head, add(el('p', 'goal-text'), el('code', '', found.goal), jump(found.line, 0, 0)));
    add(item, el('p', 'reason', found.reason));
    for (const line of found.lines) if (!/^(vm:|attacker derivation:)/.test(line)) add(item, el('p', 'reason', line));
    if (found.assumption) add(item, add(el('p', 'assumes'), el('strong', '', 'It assumes: '), el('span', '', found.assumption.replace(/^assumes /, ''))));
    if (REACH[found.verdict]) add(item, el('p', 'reach', REACH[found.verdict]));
    if (found.verdict !== 'VIOLATED') return item;
    add(item, replay(found.replay));
    if (found.derivation.length) {
      add(item, add(el('p', 'derived'), el('span', '', 'The attacker computes '), ...found.derivation.flatMap((text, index) => [index ? el('span', '', ' and ') : null, el('code', 'alt', text)])));
    }
    const sessions = [...new Set(found.wires.map(({ session }) => session))];
    for (const session of sessions) {
      if (sessions.length > 1) add(item, el('h4', 'session', `Session ${session}`));
      const rows = found.wires
        .filter((wire) => wire.session === session)
        .map(({ from, to, name, label, sent, delivered, step }) => {
          const dropped = delivered === null && sent !== null;
          const state = label === 'honest' ? 'delivered' : dropped ? 'dropped' : 'altered';
          return { from, to, name, step, label: label === 'honest' ? 'honest' : label, state, sent: sent ?? '', delivered: delivered ?? '' };
        });
      add(item, chart(rows, `Messages of session ${session} in the attack`));
    }
    if (found.draws && found.draws.length) {
      const more = add(el('details', 'draws'), el('summary', '', 'The random draws of this attack'));
      const list = el('dl');
      for (const { name, value } of found.draws) add(list, el('dt', '', name), el('dd', '', value));
      add(item, add(more, list));
    }
    return item;
  }

  function scanned(report, printed) {
    const found = read.scanOf(printed, report.records);
    const parts = [];
    if (found.model || found.threat) {
      const terms = el('dl', 'model');
      if (found.threat) add(terms, el('dt', '', 'Threat'), el('dd', '', found.threat));
      if (found.model) add(terms, el('dt', '', 'Model'), el('dd', '', found.model));
      for (const note of found.notes) add(terms, el('dt', '', 'Note'), el('dd', '', note));
      parts.push(terms);
    }
    if (found.goals.length) parts.push(add(el('ol', 'goals'), ...found.goals.map(goal)));
    else if (report.text.code === 3) parts.push(el('p', 'plainly', 'This file has no goals, so nothing was searched. A goal is a line such as “goal secrecy Role.name;” in a protocol.'));
    return parts;
  }

  function ran(report, printed) {
    const found = read.runOf(printed);
    const parts = [];
    if (found.messages.length) {
      const rows = found.messages.map((sent) => ({ ...sent, state: sent.fate }));
      parts.push(chart(rows, 'Messages of this session'));
    }
    for (const { role, word } of found.verifies) {
      parts.push(add(el('p', 'says'), el('span', '', `verify ${role}: `), el('strong', '', word)));
    }
    const { unchecked } = read.summaryOf(report.records);
    if (unchecked.length) {
      const note = unchecked.length === 1 ? 'One goal was not checked' : `${unchecked.length} goals were not checked`;
      parts.push(el('p', 'plainly', `${note}. A run plays one session and gives no verdict. Ask scan to look for attacks.`));
    }
    return parts;
  }

  function tested(report, printed) {
    const found = read.testsOf(printed);
    const parts = [];
    if (found.tests.length) {
      const list = el('ul', 'tests');
      for (const { ok, name, detail } of found.tests) {
        add(list, add(el('li', ok ? '' : 'is-failed'), el('strong', '', ok ? 'ok' : 'FAIL'), el('span', 't-name', name), el('span', 't-detail', detail)));
      }
      parts.push(list);
    }
    if (found.summary) parts.push(el('p', 'plainly', found.summary));
    return parts;
  }

  function checked(report) {
    const { ok, unchecked } = read.summaryOf(report.records);
    const parts = [];
    if (ok) {
      const more = unchecked.length ? ` ${unchecked.length === 1 ? 'One goal is' : `${unchecked.length} goals are`} not checked by this: ask scan.` : '';
      parts.push(el('p', 'plainly', `No mistake was found. That is no verdict on a goal.${more}`));
    }
    return parts;
  }

  function render(report, asked) {
    const { text, json } = report;
    const exited = text.end === 'exited' && json.end === 'exited';
    const printed = `${text.stdout}\n${text.stderr}`;
    const found = exited ? read.diagnosticsOf(report.records, text.stderr) : [];
    marks = found
      .filter(({ line }) => line)
      .map((entry) => {
        entry.from = entry.start === null ? 0 : read.charOffset(asked.source, entry.start);
        entry.to = entry.end === null ? 0 : read.charOffset(asked.source, entry.end);
        return { line: entry.line, from: entry.from, to: entry.to };
      });

    const head = el('div', 'answer-h');
    add(head, add(el('p', 'asked'), el('code', 'cmd', `milkybar ${report.args.join(' ')}`)));
    if (exited) {
      const meaning = asked.command === 'scan' ? SCAN_EXITS[text.code] : text.code === 0 ? 'no error' : 'an error';
      add(head, el('p', 'exit', `exit ${text.code}${meaning ? `: ${meaning}` : ''}, after ${(text.ms / 1000).toFixed(1)} s`));
    } else {
      const end = text.end === 'exited' ? json.end : text.end;
      add(head, el('p', 'ended', ENDS[end] ?? 'The run did not end by itself. It decided nothing.'));
      if (text.fault) add(head, el('p', 'exit', text.fault));
    }

    const parts = [head];
    if (exited) {
      const body = { scan: scanned, run: ran, test: tested, check: checked }[asked.command](report, printed);
      const steps = asked.command === 'scan' ? null : stages(read.stagesOf(report.records));
      parts.push(steps, diagnostics(found), ...body);
    }
    const plain = add(el('details', 'plain'), el('summary', '', 'Everything the tool printed'));
    const output = el('pre', 'scrolls');
    for (const { stream, text: piece } of text.output) add(output, el('span', stream === 'stderr' ? 'err' : '', piece));
    if (!text.output.length) output.textContent = 'Nothing.';
    plain.open = !exited || parts.filter(Boolean).length < 2;
    parts.push(add(plain, output));

    answer.replaceChildren(...parts.filter(Boolean));
    shown = { source: asked.source };
    freshness();
    paint();
    const verdicts = [...answer.querySelectorAll('.goal .word, .says strong')].map((node) => node.textContent);
    status.textContent = exited
      ? `milkybar ${asked.command} ended with exit ${text.code}.${verdicts.length ? ` ${verdicts.join(', ')}.` : ''}`
      : (ENDS[text.end] ?? 'The run did not end by itself.');
  }

  if (!api) {
    choose(program);
    go.disabled = true;
    fail('This copy of the site was built without the tool, so the playground can show the programs but cannot run them.');
    return;
  }

  let engine;
  try {
    engine = api.createEngine({
      onprogress: ({ loaded, total }) => {
        if (running && running.began) return;
        loading.hidden = false;
        progress.max = total;
        progress.value = loaded;
        progressText.textContent = `Downloading the tool: ${megabytes(loaded)} of ${megabytes(total)} MB`;
      },
    });
  } catch (error) {
    choose(program);
    go.disabled = true;
    fail(error.message);
    return;
  }

  const build = engine.build ?? {};
  if (build.commit) {
    const changed = build.changed ? ', with changes that are not in it' : '';
    $('made').textContent = `The tool here is milkybar built from commit ${String(build.commit).slice(0, 12)}${changed}. Its download is ${megabytes(build.gzipSize)} MB.`;
  }

  const ready = engine.load().then(
    () => {
      if (!running) loading.hidden = true;
      status.textContent = 'The tool is ready.';
      return true;
    },
    (error) => {
      if (!running) loading.hidden = true;
      fail(error.message);
      return false;
    },
  );

  const ask = async () => {
    if (running) return;
    const asked = { command: command(), source: area.value, file: program.file };
    const flags = [];
    if (asked.command === 'run' && fate() !== 'd' && message.value) flags.push(fate() === 'a' ? '--tamper' : '--drop', message.value);
    const seeded = asked.command === 'run' || asked.command === 'scan';
    running = asked;
    trouble.hidden = true;
    go.disabled = true;
    stop.hidden = false;
    status.textContent = `Asking milkybar ${asked.command}.`;
    await ready;
    asked.began = Date.now();
    loading.hidden = false;
    progress.removeAttribute('value');
    const tick = () => {
      progressText.textContent = `milkybar ${asked.command} is running: ${Math.round((Date.now() - asked.began) / 1000)} s`;
    };
    tick();
    const timer = setInterval(tick, 1000);
    try {
      const report = await engine.report({
        command: asked.command,
        file: asked.file,
        flags,
        seed: seeded ? seed : undefined,
        files: { [asked.file]: asked.source },
      });
      render(report, asked);
    } catch (error) {
      fail(error.message);
      status.textContent = error.message;
    } finally {
      clearInterval(timer);
      running = null;
      go.disabled = false;
      stop.hidden = true;
      loading.hidden = true;
    }
  };
  go.addEventListener('click', ask);
  form.addEventListener('submit', (event) => event.preventDefault());
  stop.addEventListener('click', () => engine.stop());

  choose(program);
})();
