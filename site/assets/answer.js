(() => {
  const SEND = /^\s*\[(.+?)\] (\S+) -> (\S+) send (.+?): (\S+|NOT SENT)(?:\s+\((\w+), sent (\S+)\))?\s*$/;
  const VERIFY = /^\s*verify(?: (.+?))?: (PASS|FAIL|NOT RUN)\s*$/;
  const TESTED = /^(ok:|FAIL) (.*)$/s;
  const GOAL = /^ {2}line (\d+): (.*?) {2}(HOLDS|VIOLATED|UNKNOWN|VACUOUS|UNSUPPORTED)\s*$/;
  const TRACE = /^\s+session (\d+) \[(.+?)\] (\S+) -> (\S+): (\S+?)( \(reveal\))? {2}<(.*)>\s*$/;
  const UNCHECKED = /^unchecked: (goal|property|contract of) (.+?)\s*$/;
  const HEADER = /^ {2}(model|threat|note|engine): (.*)$/;
  const ERROR = /^(error|warning)(?:\[(\w+)\])?: (.*)$/;
  const WHERE = /^\s*--> (.*):(\d+):(\d+)\s*$/;

  const linesOf = (text) => text.split('\n');

  /** The names that a step sends, in the order of the file. `tokens` come from the highlighter. */
  function messagesOf(tokens) {
    const words = tokens.filter(({ kind }) => kind !== 'space' && kind !== 'comment');
    const names = [];
    for (let at = 0; at + 4 < words.length; at += 1) {
      const [from, arrow, to, colon, name] = words.slice(at, at + 5);
      const sends = arrow.text === '->' && colon.text === ':' && from.kind !== 'operator' && to.kind !== 'operator';
      if (sends && /^[A-Za-z_]\w*$/.test(name.text) && !names.includes(name.text)) names.push(name.text);
    }
    return names;
  }

  /** The place in a string of a position that the tool counts in bytes of UTF-8. */
  function charOffset(source, bytes) {
    let seen = 0;
    let at = 0;
    while (at < source.length && seen < bytes) {
      const point = source.codePointAt(at);
      seen += point < 0x80 ? 1 : point < 0x800 ? 2 : point < 0x10000 ? 3 : 4;
      at += point < 0x10000 ? 1 : 2;
    }
    return at;
  }

  function diagnosticsOf(records, printed) {
    const found = records
      .filter((record) => record && record.kind === 'diagnostic')
      .map(({ severity, code, message, site, related }) => ({
        severity: String(severity),
        code: code == null ? '' : String(code),
        message: String(message),
        line: site ? Number(site.line) : null,
        column: site ? Number(site.column) : null,
        start: site ? Number(site.start) : null,
        end: site ? Number(site.end) : null,
        path: site && site.path != null ? String(site.path) : null,
        related: Array.isArray(related) ? related.map((note) => ({ message: String(note.message), line: Number(note.line), path: note.path == null ? null : String(note.path) })) : [],
      }));
    if (found.length) return found;
    const lines = linesOf(printed);
    lines.forEach((line, index) => {
      const error = line.match(ERROR);
      if (!error) return;
      const where = (lines[index + 1] ?? '').match(WHERE);
      found.push({
        severity: error[1],
        code: error[2] ?? '',
        message: error[3],
        line: where ? Number(where[2]) : null,
        column: where ? Number(where[3]) : null,
        start: null,
        end: null,
        path: where ? where[1] : null,
        related: [],
      });
    });
    return found;
  }

  function stagesOf(records) {
    return records
      .filter((record) => record && record.kind === 'stage')
      .map(({ stage, status, reason }) => ({ stage: String(stage), status: String(status), reason: reason == null ? '' : String(reason) }));
  }

  function summaryOf(records) {
    const summary = records.find((record) => record && record.kind === 'summary');
    return { ok: summary ? summary.ok === true : null, warnings: summary ? Number(summary.warnings) || 0 : 0 };
  }

  function uncheckedOf(printed) {
    const left = { goals: [], properties: [], contracts: [] };
    for (const line of linesOf(printed)) {
      const [, kind, name] = line.match(UNCHECKED) ?? [];
      if (kind === 'goal') left.goals.push(name);
      else if (kind === 'property') left.properties.push(name);
      else if (kind) left.contracts.push(name);
    }
    return left;
  }

  function runOf(printed) {
    const messages = [];
    const verifies = [];
    let protocol = '';
    for (const line of linesOf(printed)) {
      const send = line.match(SEND);
      const verify = line.match(VERIFY);
      if (line.startsWith('protocol ')) protocol = line.slice(9).trim();
      if (send) {
        const [, step, from, to, name, value, fault, sent] = send;
        const fate = value === 'DROPPED' ? 'dropped' : value === 'NOT SENT' ? 'unsent' : fault ? 'altered' : 'delivered';
        messages.push({
          step,
          from,
          to,
          name,
          fate,
          label: fate === 'altered' ? fault : fate === 'delivered' ? '' : value,
          sent: fate === 'altered' ? sent : fate === 'delivered' ? value : '',
          delivered: fate === 'altered' || fate === 'delivered' ? value : '',
        });
      }
      if (verify) verifies.push({ role: verify[1] ?? '', word: verify[2] });
    }
    return { protocol, messages, verifies };
  }

  /** The names of the tests and properties of a file, longest first. `tokens` come from the highlighter. */
  function testNamesOf(tokens) {
    const words = tokens.filter(({ kind }) => kind !== 'space' && kind !== 'comment');
    const names = new Set();
    words.forEach(({ kind, text }, at) => {
      const next = words[at + 1];
      if (kind !== 'keyword' || !next) return;
      if (text === 'test' && next.kind === 'string' && !next.text.includes('\\')) names.add(next.text.slice(1, -1));
      if (text === 'property' && /^[A-Za-z_]\w*$/.test(next.text)) names.add(next.text);
    });
    return [...names].sort((a, b) => b.length - a.length);
  }

  /**
   * The lines of `test`. A name may hold ` (`, so a line is cut after a name of the file, or
   * before the gas of a passed test. A line that fits neither is kept whole, without a detail.
   */
  function testsOf(printed, names = []) {
    const tests = [];
    let summary = '';
    for (const line of linesOf(printed)) {
      const [, word, rest] = line.match(TESTED) ?? [];
      if (line.startsWith('summary: ')) summary = line.slice(9).trim();
      if (!word) continue;
      const said = rest.trimEnd();
      const ok = word === 'ok:';
      const known = said.endsWith(')') ? names.find((name) => said.startsWith(`${name} (`)) : undefined;
      const gas = ok ? said.search(/ \(gas \d+\)$/) : -1;
      const cut = known !== undefined ? known.length : gas;
      tests.push(cut > 0 ? { ok, name: said.slice(0, cut), detail: said.slice(cut + 2, -1) } : { ok, name: said, detail: '' });
    }
    return { tests, summary };
  }

  const plain = (value) => {
    const wrapped = typeof value === 'string' && value.match(/^(\w+)\((.*)\)$/);
    return wrapped ? { type: wrapped[1], text: wrapped[2] } : { type: '', text: value == null ? '' : String(value) };
  };

  function replayOf(replay) {
    if (!replay || typeof replay !== 'object') return null;
    return {
      status: String(replay.status),
      isa: replay.isa == null ? '' : String(replay.isa),
      gas: replay.gas == null ? '' : String(replay.gas),
      reason: replay.reason == null ? '' : String(replay.reason),
    };
  }

  /**
   * The goals of a scan from its text, with the values that only the records have. Text and
   * records list the goals in one order. A pair that differs in line or verdict gets no values.
   */
  function scanOf(printed, records) {
    const header = { protocol: '', model: '', threat: '', notes: [] };
    const goals = [];
    let goal = null;
    for (const line of linesOf(printed)) {
      const started = line.match(GOAL);
      const noted = line.match(HEADER);
      const traced = line.match(TRACE);
      if (line.startsWith('protocol ')) header.protocol = line.slice(9).trim();
      if (started) {
        goal = { line: Number(started[1]), goal: started[2], verdict: started[3], reason: '', assumption: '', lines: [], wires: [], derivation: [], replay: null, sessions: 0 };
        goals.push(goal);
      } else if (!goal && noted) {
        if (noted[1] === 'note') header.notes.push(noted[2]);
        else header[noted[1]] = noted[2];
      } else if (goal && traced) {
        goal.wires.push({ session: Number(traced[1]), step: traced[2], from: traced[3], to: traced[4], name: traced[5], reveal: Boolean(traced[6]), label: traced[7], kind: '', sent: null, delivered: null });
      } else if (goal && line.startsWith('      ')) {
        if (!goal.reason) goal.reason = line.trim();
        else goal.lines.push(line.trim());
      }
    }
    const answers = records.filter((record) => record && typeof record.verdict === 'string');
    if (answers.length !== goals.length) return { ...header, goals };
    for (const [index, record] of answers.entries()) {
      const mine = goals[index];
      if (mine.line !== record.line || mine.verdict !== record.verdict) continue;
      if (typeof record.assumption === 'string') {
        mine.assumption = record.assumption;
        const tail = `; ${record.assumption}`;
        if (mine.reason.endsWith(tail)) mine.reason = mine.reason.slice(0, -tail.length);
      }
      if (Array.isArray(record.derivation)) mine.derivation = record.derivation.map(String);
      mine.replay = replayOf(record.vm_replay);
      const trace = record.attack_trace;
      if (!trace || !Array.isArray(trace.wires)) continue;
      mine.sessions = Number(trace.sessions);
      mine.draws = Array.isArray(trace.draws) ? trace.draws.map(({ name, value }) => ({ name: String(name), value: plain(value).text })) : [];
      const taken = new Set();
      trace.wires.forEach((wire, index) => {
        const same = (entry) => entry && !taken.has(entry) && entry.name === wire.var && entry.session === wire.session && entry.step === wire.step;
        const shown = same(mine.wires[index]) ? mine.wires[index] : mine.wires.find(same);
        if (!shown) return;
        taken.add(shown);
        shown.sent = plain(wire.sent).text;
        shown.delivered = wire.delivered == null ? null : plain(wire.delivered).text;
        shown.kind = wire.action ? String(wire.action.kind) : '';
      });
    }
    return { ...header, goals };
  }

  globalThis.milkybarAnswer = { messagesOf, testNamesOf, charOffset, diagnosticsOf, stagesOf, summaryOf, uncheckedOf, runOf, testsOf, scanOf };
})();
