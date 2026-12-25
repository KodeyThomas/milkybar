(() => {
  const programs = globalThis.milkybarPrograms ?? [];
  const highlighter = globalThis.milkybarHighlight;
  const read = globalThis.milkybarAnswer;
  const api = globalThis.milkybarEngine;
  const $ = (id) => document.getElementById(id);

  const bench = $('bench');
  const trouble = $('trouble');
  const editor = $('editor');
  const area = $('source');
  const paintBox = $('paint');
  const gutter = $('gutter');
  const start = $('start');
  const reset = $('reset');
  const form = $('ask');
  const go = $('go');
  const stop = $('stop');
  const loading = $('loading');
  const progress = $('progress');
  const progressText = $('progress-text');
  const status = $('status');
  const refused = $('refused');
  const stale = $('stale');
  const answer = $('answer');
  const idle = $('idle');
  const fault = $('fault');
  const message = $('message');
  const contracts = $('contracts');

  const BIG = 60000;
  const PAUSE = 300;

  if (!programs.length || !highlighter || !read) {
    trouble.textContent = 'A part of this page did not load, so the playground cannot start. Load the page again.';
    trouble.hidden = false;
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
  const sentence = (text) => text.replace(/[.\s]+$/, '');

  const worded = (tag, className, text) => {
    const node = el(tag, className);
    text.split('`').forEach((piece, index) => {
      if (piece) node.append(index % 2 ? el('code', '', piece) : piece);
    });
    return node;
  };

  const shortened = (value) => {
    const code = el('code');
    if (value.length > 20) add(code, el('span', '', value.slice(0, 8)), el('span', 'tail', `…${value.slice(-6)}`));
    else code.textContent = value;
    return code;
  };

  const texts = new Map(programs.map(({ id, source }) => [id, source]));
  const kept = new Map();
  let program = programs.find(({ id }) => `#${id}` === window.location.hash) ?? programs[0];
  let seed = api ? api.randomSeed() : null;
  let running = null;
  let shown = null;
  let marks = [];
  let leaving = false;
  let painting = false;
  let settled = true;
  let pause = null;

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
    const tokens = settled ? highlighter.tokenize(source, 'milkybar') : [{ kind: 'space', text: source }];
    for (const { kind, text } of tokens) {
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
    for (const number of gutter.querySelectorAll('.flagged')) number.classList.remove('flagged');
    for (const line of flagged) gutter.children[line - 1]?.classList.add('flagged');
    editor.style.setProperty('--lines', String(count));
    scroll();
  }

  function repaint() {
    if (painting) return;
    painting = true;
    requestAnimationFrame(paint);
  }

  function edited() {
    clearTimeout(pause);
    settled = area.value.length <= BIG;
    if (!settled) {
      pause = setTimeout(() => {
        settled = true;
        repaint();
      }, PAUSE);
    }
    repaint();
  }

  function scroll() {
    paintBox.style.transform = `translate(${-area.scrollLeft}px, ${-area.scrollTop}px)`;
    gutter.style.transform = `translateY(${-area.scrollTop}px)`;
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
    edited();
    wires();
    freshness();
  });

  function wires() {
    const names = area.value.length > BIG ? [] : read.messagesOf(highlighter.tokenize(area.value, 'milkybar'));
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
    reset.hidden = area.value === program.source;
    idle.hidden = Boolean(shown);
    if (shown) repaint();
  }

  function choose(next, focus) {
    if (shown) kept.set(program.id, { shown, marks, nodes: [...answer.childNodes] });
    program = next;
    const earlier = kept.get(program.id);
    shown = earlier ? earlier.shown : null;
    marks = earlier ? earlier.marks : [];
    answer.replaceChildren(...(earlier ? earlier.nodes : []));
    start.value = program.id;
    area.value = texts.get(program.id);
    area.setAttribute('aria-label', `The program, ${program.file}`);
    $('about').textContent = program.about;
    form.elements.command.value = program.command;
    area.scrollTop = 0;
    area.scrollLeft = 0;
    describe();
    wires();
    settled = true;
    paint();
    freshness();
    if (focus) start.focus();
  }

  function describe() {
    const chosen = form.querySelector('input[name=command]:checked');
    $('what').textContent = chosen.dataset.what;
    $('gives').textContent = chosen.dataset.gives;
    $('legend').hidden = chosen.value !== 'scan';
    fault.hidden = chosen.value !== 'run';
    $('with-contracts').hidden = chosen.value !== 'test';
    $('seeded').hidden = chosen.value !== 'run' && chosen.value !== 'scan';
    go.textContent = `Ask milkybar ${chosen.value}`;
  }

  const showSeed = () => {
    $('seed').textContent = seed ? `${seed.slice(0, 10)}…` : '';
  };

  start.addEventListener('change', () => choose(programs.find(({ id }) => id === start.value)));
  reset.addEventListener('click', () => {
    area.focus();
    area.select();
    insert(program.source);
    area.setSelectionRange(0, 0);
    area.scrollTop = 0;
    scroll();
    status.textContent = `${program.file} is as it was at the start. Undo in the editor brings your text back.`;
  });
  form.addEventListener('change', describe);
  $('reseed').addEventListener('click', () => {
    if (api) seed = api.randomSeed();
    showSeed();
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

  function lane({ from, to, name, label, state, sent, delivered, step, reveal }) {
    const row = el('li', `lane is-${state}`);
    if (name === 'R' || name === 's') row.dataset.v = name;
    const end = (side, role, letter, value) => {
      const box = el('div', `end ${side}`);
      const head = add(el('span', 'whose'), el('span', '', role), el('b', '', letter));
      return add(box, head, shortened(value || ''));
    };
    const changed = state === 'altered';
    const got = state === 'dropped' || state === 'unsent' ? label : delivered;
    const plate = add(el('p', `plate${state === 'delivered' ? '' : ' hot'}`), el('span', 'step', reveal ? `${step} (reveal)` : step), el('span', '', label || 'delivered'));
    return add(row, end('sent', from, name, sent), plate, end('got', to, changed ? `${name}'` : name, got));
  }

  function chart(rows, label) {
    const list = el('ol', 'wires');
    list.setAttribute('aria-label', label);
    return add(list, ...rows.map(lane));
  }

  const inEditor = (path, file) => path === null || path === file;

  function place({ path, line, from = 0, to = 0 }, file) {
    if (!line) return null;
    return inEditor(path, file) ? jump(line, from, to) : add(el('span', 'elsewhere'), el('code', '', path), `, line ${line}`);
  }

  function diagnostics(found, file) {
    if (!found.length) return null;
    const list = el('ul', 'diagnostics');
    for (const entry of found) {
      const { severity, code, message: text, related } = entry;
      const item = el('li', severity === 'error' ? 'is-error' : '');
      const head = add(el('p', 'd-head'), el('strong', '', code ? `${severity} ${code}` : severity), place(entry, file));
      add(item, head, worded('p', 'd-text', text));
      for (const note of related) add(item, add(el('p', 'd-note'), el('span', '', `${note.message}, `), place(note, file)));
      list.append(item);
    }
    return list;
  }

  function stages(found) {
    if (!found.length) return null;
    const list = el('ol', 'stages');
    list.setAttribute('aria-label', 'Stages of the tool');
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
  const REFUSALS = {
    blocked:
      'The browser refused to run the tool on this page. That happens to a page inside a frame or under a content security policy that forbids WebAssembly or web workers. Open the playground in a tab of its own.',
    download: 'The tool could not be downloaded. Press Ask to try again.',
    unsupported: 'This browser lacks a part that the tool needs, so the playground cannot run it here.',
    busy: 'The tool is still at work on the last request. Stop it first.',
  };

  function refuse(error) {
    const said = REFUSALS[error.code] ?? 'The tool could not run. Press Ask to try again.';
    const detail = add(el('details', 'said-more'), el('summary', '', 'What the browser said'), el('p', '', `${sentence(String(error.message))}.`));
    refused.replaceChildren(el('p', '', said), detail);
    refused.hidden = false;
    status.textContent = '';
  }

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

  const folded = (className, title, list) => add(el('details', className), el('summary', '', title), list);

  function derived(found, drawn) {
    if (!found.derivation.length) return null;
    const lead = drawn ? 'The attacker computes ' : 'The tool also printed an attacker derivation, which the messages above do not show: ';
    return add(el('p', 'derived'), el('span', '', lead), ...found.derivation.flatMap((text, index) => [index ? el('span', '', ' and ') : null, el('code', 'alt', text)]));
  }

  function goal(found) {
    const item = el('li', `goal is-${found.verdict.toLowerCase()}`);
    const head = add(el('h3', 'goal-h'), mark(found.verdict), el('span', 'word', found.verdict));
    add(item, head, add(el('p', 'goal-text'), el('code', '', found.goal), jump(found.line, 0, 0)));
    add(item, worded('p', 'reason', found.reason));
    for (const line of found.lines) if (!/^(vm:|attacker derivation:)/.test(line)) add(item, worded('p', 'reason', line));
    if (found.assumption) add(item, add(el('p', 'assumes'), el('strong', '', 'It assumes: '), el('span', '', found.assumption.replace(/^assumes /, ''))));
    if (REACH[found.verdict]) add(item, el('p', 'reach', REACH[found.verdict]));
    if (found.verdict !== 'VIOLATED') return item;
    add(item, replay(found.replay));
    const drawn = found.wires.some(({ kind }) => kind === 'derived');
    if (drawn) add(item, derived(found, true));
    const sessions = [...new Set(found.wires.map(({ session }) => session))];
    const values = el('dl');
    for (const session of sessions) {
      if (sessions.length > 1) add(item, el('h4', 'session', `Session ${session}`));
      const rows = found.wires
        .filter((wire) => wire.session === session)
        .map(({ from, to, name, label, sent, delivered, step, reveal }) => {
          const dropped = delivered === null && sent !== null;
          const state = label === 'honest' ? 'delivered' : dropped ? 'dropped' : 'altered';
          const where = sessions.length > 1 ? `session ${session}, ` : '';
          if (sent !== null) add(values, el('dt', '', `${where}${name}, sent by ${from}`), el('dd', '', sent));
          if (sent !== null) add(values, el('dt', '', `${where}${name}, received by ${to}`), el('dd', '', dropped ? 'nothing' : delivered));
          return { from, to, name, step, reveal, label, state, sent: sent ?? '', delivered: delivered ?? '' };
        });
      add(item, chart(rows, `Messages of session ${session} in the attack`));
    }
    if (!drawn) add(item, derived(found, false));
    if (values.childElementCount) add(item, folded('draws', 'The whole values on the wire', values));
    if (found.draws && found.draws.length) {
      const list = el('dl');
      for (const { name, value } of found.draws) add(list, el('dt', '', name), el('dd', '', value));
      add(item, folded('draws', 'The random draws of this attack', list));
    }
    return item;
  }

  function scanned(report, printed) {
    const found = read.scanOf(printed, report.records);
    const parts = [];
    if (found.model || found.threat) {
      const terms = el('dl', 'model');
      if (found.threat) add(terms, el('dt', '', 'Threat'), worded('dd', '', found.threat));
      if (found.model) add(terms, el('dt', '', 'Model'), worded('dd', '', found.model));
      for (const note of found.notes) add(terms, el('dt', '', 'Note'), worded('dd', '', note));
      parts.push(terms);
    }
    if (found.goals.length) parts.push(add(el('ol', 'goals'), ...found.goals.map(goal)));
    else if (report.text.code === 3) parts.push(el('p', 'plainly', 'This file has no goals, so nothing was searched. A goal is a line such as “goal secrecy Role.name;” in a protocol.'));
    return parts;
  }

  function left(printed, asked) {
    const { goals, properties, contracts: clauses } = read.uncheckedOf(printed);
    const group = (names, lead, advice) => {
      if (!names.length) return null;
      const line = add(el('p', ''), el('strong', '', lead));
      names.forEach((name, index) => add(line, index ? el('span', '', ', ') : null, el('code', '', name)));
      return add(line, el('span', '', `. ${advice}`));
    };
    const parts = [
      group(goals, goals.length === 1 ? 'Not checked: the goal ' : 'Not checked: the goals ', `${asked.command} gives no verdict on a goal. Ask scan to look for attacks.`),
      group(properties, properties.length === 1 ? 'Not checked: the property ' : 'Not checked: the properties ', 'Ask test to check it.'),
      group(clauses, clauses.length === 1 ? 'Not evaluated: the contract of ' : 'Not evaluated: the contracts of ', 'Choose test and tick “Evaluate the contracts too” to evaluate them.'),
    ].filter(Boolean);
    return parts.length ? add(el('div', 'left'), ...parts) : null;
  }

  function ran(report, printed) {
    const found = read.runOf(printed);
    const parts = [];
    if (found.messages.length) {
      const rows = found.messages.map((sent) => ({ ...sent, state: sent.fate }));
      parts.push(chart(rows, 'Messages of this session'));
    }
    for (const { role, word } of found.verifies) {
      parts.push(add(el('p', 'says'), el('span', '', role ? `verify ${role}: ` : 'verify: '), el('strong', '', word)));
    }
    return parts;
  }

  function tested(report, printed, asked) {
    const names = asked.source.length > BIG ? [] : read.testNamesOf(highlighter.tokenize(asked.source, 'milkybar'));
    const found = read.testsOf(printed, names);
    const parts = [];
    if (found.tests.length) {
      const list = el('ul', 'tests');
      for (const { ok, name, detail } of found.tests) {
        add(list, add(el('li', ok ? '' : 'is-failed'), el('strong', '', ok ? 'ok' : 'FAIL'), el('span', 't-name', name), detail ? el('span', 't-detail', detail) : null));
      }
      parts.push(list);
    }
    if (found.summary) parts.push(el('p', 'plainly', found.summary));
    return parts;
  }

  function checked(report) {
    const { ok, warnings } = read.summaryOf(report.records);
    if (!ok) return [];
    const found = warnings === 0 ? 'No mistake was found.' : `No error was found, but the tool printed ${warnings === 1 ? 'a warning' : `${warnings} warnings`}.`;
    return [el('p', 'plainly', `${found} That is no verdict on a goal.`)];
  }

  function render(report, asked) {
    const { text, json } = report;
    const exited = text.end === 'exited' && json.end === 'exited';
    const printed = `${text.stdout}\n${text.stderr}`;
    const found = exited ? read.diagnosticsOf(report.records, text.stderr) : [];
    const marked = found
      .filter(({ line, path }) => line && inEditor(path, asked.file))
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
      const body = { scan: scanned, run: ran, test: tested, check: checked }[asked.command](report, printed, asked);
      const every = read.stagesOf(report.records);
      const steps = asked.command === 'check' ? every : every.filter(({ status: state }) => state !== 'passed');
      parts.push(asked.command === 'scan' ? null : stages(steps), diagnostics(found, asked.file), ...body, asked.command === 'scan' ? null : left(printed, asked));
    }
    const plain = add(el('details', 'plain'), el('summary', '', 'Everything the tool printed'));
    const output = el('pre', 'scrolls');
    for (const { stream, text: piece } of text.output) add(output, el('span', stream === 'stderr' ? 'err' : '', piece));
    if (!text.output.length) output.textContent = 'Nothing.';
    plain.open = true;
    parts.push(add(plain, output));

    const nodes = parts.filter(Boolean);
    const verdicts = nodes.flatMap((node) => [...node.querySelectorAll('.goal .word, .says strong')]).map((node) => node.textContent);
    const ended = exited
      ? `milkybar ${asked.command} ended with exit ${text.code}.${verdicts.length ? ` ${verdicts.join(', ')}.` : ''}`
      : (ENDS[text.end] ?? 'The run did not end by itself.');
    const answered = { source: asked.source };
    if (asked.id !== program.id) {
      kept.set(asked.id, { shown: answered, marks: marked, nodes });
      status.textContent = `${ended} The answer is under ${asked.file}.`;
      return;
    }
    answer.replaceChildren(...nodes);
    shown = answered;
    marks = marked;
    freshness();
    paint();
    status.textContent = ended;
    const { top } = answer.getBoundingClientRect();
    if (top > window.innerHeight * 0.85) answer.scrollIntoView({ block: 'start' });
  }

  const without = (text) => {
    choose(program);
    go.disabled = true;
    refused.replaceChildren(el('p', '', text));
    refused.hidden = false;
  };

  if (!api) {
    const built = document.querySelector('main').dataset.engine === 'built';
    without(
      built
        ? 'The tool did not load, so the playground can show the programs but cannot run them. Load the page again.'
        : 'This copy of the site was built without the tool, so the playground can show the programs but cannot run them.',
    );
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
    without(`${sentence(String(error.message))}.`);
    return;
  }

  const build = engine.build ?? {};
  if (build.commit) {
    const changed = build.changed ? ', with changes that are not in it' : '';
    $('made').textContent = `The tool here is milkybar built from commit ${String(build.commit).slice(0, 12)}${changed}. Its download is ${megabytes(build.gzipSize)} MB.`;
  }

  let download = null;
  const load = () => {
    download ??= engine.load().catch((error) => {
      download = null;
      throw error;
    });
    return download;
  };

  load().then(
    () => {
      if (!running) loading.hidden = true;
      if (!running) status.textContent = 'The tool is ready.';
    },
    (error) => {
      if (running) return;
      loading.hidden = true;
      refuse(error);
    },
  );

  const idleAgain = () => {
    running = null;
    go.removeAttribute('aria-disabled');
    if (document.activeElement === stop) go.focus();
    stop.hidden = true;
    loading.hidden = true;
  };

  const ask = async () => {
    if (running) return;
    const asked = { command: command(), source: area.value, file: program.file, id: program.id, began: null };
    const flags = [];
    if (asked.command === 'run' && fate() !== 'd' && message.value) flags.push(fate() === 'a' ? '--tamper' : '--drop', message.value);
    if (asked.command === 'test' && contracts.checked) flags.push('--contracts');
    const seeded = asked.command === 'run' || asked.command === 'scan';
    const halted = new Promise((resolve) => {
      asked.halt = () => resolve('halted');
    });
    running = asked;
    refused.hidden = true;
    go.setAttribute('aria-disabled', 'true');
    stop.hidden = false;
    status.textContent = `Asking milkybar ${asked.command}.`;
    try {
      const first = await Promise.race([load(), halted]);
      if (first === 'halted') {
        status.textContent = 'You stopped before the tool had loaded. Nothing ran.';
        return;
      }
      asked.began = Date.now();
      loading.hidden = false;
      progress.removeAttribute('value');
      const tick = () => {
        progressText.textContent = `milkybar ${asked.command} is running: ${Math.round((Date.now() - asked.began) / 1000)} s`;
      };
      tick();
      asked.timer = setInterval(tick, 1000);
      const report = await engine.report({
        command: asked.command,
        file: asked.file,
        flags,
        seed: seeded ? seed : undefined,
        files: { [asked.file]: asked.source },
      });
      render(report, asked);
    } catch (error) {
      refuse(error);
    } finally {
      clearInterval(asked.timer);
      idleAgain();
    }
  };
  go.addEventListener('click', ask);
  form.addEventListener('submit', (event) => event.preventDefault());
  stop.addEventListener('click', () => {
    if (running && running.began === null) running.halt();
    else engine.stop();
  });

  showSeed();
  choose(program);
})();
