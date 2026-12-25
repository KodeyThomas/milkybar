import { escapeHtml } from '../docs/highlight.js';
import { commandLine, numbered, printed, shellLine } from './code.js';
import { GITHUB, TAGLINE, blob, foot, head, mark, top } from './shell.js';

const WIRES = { R: 'vR', s: 'vs' };
const STATES = ['dd', 'da', 'dx', 'ad', 'aa', 'ax', 'xd', 'xa', 'xx', 'scan'];

const hex = (line, name) => line.match(new RegExp(`send ${name}: ([0-9a-f]{64})`))[1];
const inner = (value) => value.replace(/^\w+\((.*)\)$/, '$1');
const short = (value) => `<span>${value.slice(0, 8)}</span><span class="tail">…${value.slice(-6)}</span>`;

function changed(before, after) {
  const marked = (from, to) =>
    [...after.slice(from, to)].map((digit, index) => (digit === before.slice(from, to)[index] ? digit : `<mark>${digit}</mark>`)).join('').replaceAll('</mark><mark>', '');
  return `<span>${marked(0, 8)}</span><span class="tail">…${marked(-6)}</span>`;
}

function toolWords({ action }) {
  return action.kind === 'derived' ? `DERIVED ${action.description}` : 'ATTACKER-CHOSEN zero/identity';
}

function lane(name, recorded) {
  const id = name.toLowerCase();
  const sent = hex(recorded.runs.dd.text, name);
  const altered = hex(recorded.runs[name === 'R' ? 'ad' : 'da'].text, name);
  const wire = recorded.goal.attack_trace.wires.find((entry) => entry.var === name);
  const choice = (value, label, hot) =>
    `<input type="radio" name="${name}" id="${id}-${value}" value="${value}"${value === 'd' ? ' checked' : ''}${hot ? ' class="hot"' : ''}><label for="${id}-${value}">${label}</label>`;
  return `<fieldset class="lane" data-v="${name}">
          <legend class="vh">Message ${name}, from Prover to Verifier</legend>
          <div class="end sent"><b>${name}</b><code class="in-run" title="${sent}">${short(sent)}</code><code class="in-scan" title="${inner(wire.sent)}">${short(inner(wire.sent))}</code></div>
          <div class="seg tap">${choice('d', 'Deliver')}${choice('a', 'Alter', true)}${choice('x', 'Drop', true)}</div>
          <p class="tap-scan"><code>${escapeHtml(toolWords(wire))}</code></p>
          <div class="end got">
            <span class="g-d"><b>${name}</b><code title="${sent}">${short(sent)}</code></span>
            <span class="g-a"><b>${name}'</b><code title="${altered}">${changed(sent, altered)}</code></span>
            <span class="g-x"><b>${name}</b><code>DROPPED</code></span>
            <span class="g-scan"><b>${name}'</b><code title="${inner(wire.delivered)}">${short(inner(wire.delivered))}</code></span>
          </div>
        </fieldset>`;
}

const WHY = {
  dd: ['The honest run passes.', 'The Verifier checks one equation, and it balances.'],
  one: ['One altered value fails.', 'The equation no longer balances. The check looks strict.'],
  aa: ['A forged run passes too.', 'The Verifier accepted two values that the Prover never sent. <code>--tamper</code> adds the generator to a point and one to a scalar, so both sides grew by G.'],
  dropped: ['Nothing arrives, nothing is checked.', 'The Verifier waits for a message that never comes. Dropping stops the run and convinces nobody.'],
  scan: ['A forgery that never needed x.', 'X is public, and the 7 was known before R was chosen. The replay line below, which starts with <code>vm:</code> in a pipe, says whether a replay on the VM confirmed this forgery.'],
};

const why = (state) => {
  const [lead, rest] = WHY[state] ?? (state.includes('x') ? WHY.dropped : WHY.one);
  return { lead: `<p class="lead">${lead}</p>`, rest: `<p class="why">${rest}</p>` };
};

function check(state) {
  const R = state === 'scan' || state[0] === 'a' ? `<span class="alt">R'</span>` : '<span class="vR">R</span>';
  const s = state === 'scan' || state[1] === 'a' ? `<span class="alt">s'</span>` : '<span class="vs">s</span>';
  const sums =
    state === 'scan'
      ? `\n<span class="alt">0</span> * G == <span class="alt">-7*X</span> + 7 * X\n0 == 0`
      : '';
  return `<pre class="st st-${state}">knows Prover.X;\nassert ${s} * G == ${R} + 7 * X;${sums}</pre>`;
}

function says(state, recorded) {
  if (state === 'scan') {
    const { line, goal, verdict } = recorded.goal;
    return `line ${line}: ${escapeHtml(goal)} <strong class="alt">${verdict}</strong>`;
  }
  const [, word] = recorded.runs[state].text.match(/verify Verifier: (.*)/);
  return `verify Verifier: <strong>${word}</strong>`;
}

const outcome = (state, recorded) => (state === 'scan' ? recorded.scan : recorded.runs[state]);

function terminal({ args, text, exit }, after = '') {
  return `<div class="term-h"><span>What the tool printed in a pipe. <span class="exit">exit ${exit}</span></span></div>
        <pre data-copy="${escapeHtml(shellLine(args))}">${commandLine(args)}\n${printed(text)}</pre>${after}`;
}

function wireValues({ attack_trace: trace }) {
  const rows = trace.wires.flatMap(({ var: name, from, to, sent, delivered }) => [
    `<dt>${escapeHtml(name)}, sent by ${escapeHtml(from)}</dt><dd>${escapeHtml(inner(sent))}</dd>`,
    `<dt>${escapeHtml(name)}', received by ${escapeHtml(to)}</dt><dd>${escapeHtml(inner(delivered))}</dd>`,
  ]);
  return `
        <details class="values"><summary>The whole values on the wire, from <code>scan --json</code></summary><dl>${rows.join('')}</dl></details>`;
}

function lineWith({ text }, pattern) {
  const line = text.split('\n').filter((entry) => pattern.test(entry)).pop().trim();
  return printed(line).replace(/\/(?=[0-9a-f]{64}$)/, '/<wbr>');
}

function quote({ text }, pattern) {
  const lines = text.split('\n');
  const at = lines.findIndex((line) => pattern.test(line));
  return `${printed(lines[at].trim())}<br>${printed(lines[at + 1].trim())}`;
}

function chart(recorded) {
  return `<form class="chart" autocomplete="off">
      <section class="role prover" aria-labelledby="h-prover">
        <h2 id="h-prover">Prover</h2>
        <pre><span class="tok-keyword">secret</span> x = random(Scalar);
<span class="tok-keyword">public</span> X = x * G;
<span class="tok-keyword">nonce</span> k = random(Scalar);
<span class="tok-keyword">let</span> <span class="vR">R</span> = k * G;
<span class="tok-keyword">let</span> <span class="vs">s</span> = k + 7 * x;</pre>
        <p class="aside">Wants to show that it knows x without sending it.</p>
        <p class="brief">Knows x. Sends <code><span class="vR">R</span> = k * G</code> and <code><span class="vs">s</span> = k + 7 * x</code>.</p>
      </section>

      <div class="mid">
        <fieldset class="who">
          <legend>On the wire</legend>
          <div class="seg">
            <input type="radio" name="mode" id="m-run" checked><label for="m-run">You<code>milkybar run</code></label>
            <input type="radio" name="mode" id="m-scan" class="hot"><label for="m-scan">The tool<code>milkybar scan</code></label>
          </div>
        </fieldset>
        <div class="wires">
        <p class="sides" aria-hidden="true"><span>Prover sends</span><span>Verifier receives</span></p>
        ${lane('R', recorded)}
        <p class="gap">No challenge is sent. <span>The file writes 7.</span></p>
        ${lane('s', recorded)}
        </div>
        <p class="scan-note"><code>scan</code> makes its own random draws, so the sent values differ from those of <code>run</code>.</p>
        <p class="no-has">This browser cannot switch the chart, so it shows the honest run only. The commands further down give the other answers.</p>
      </div>

      <section class="role verifier" aria-labelledby="h-verifier">
        <h2 id="h-verifier">Verifier</h2>
        <div id="check">
          ${STATES.map(check).join('\n          ')}
        </div>
        <div class="verdict" id="verdict">
          ${STATES.map((state) => `<div class="st st-${state}">${why(state).lead}<p class="says">${says(state, recorded)}</p>${why(state).rest}</div>`).join('\n          ')}
        </div>
      </section>
    </form>`;
}

const COMMANDS = [
  ['check', 'Find mistakes without running anything.', 'check', /^unchecked/],
  ['run', 'Play one session, honest or with a changed message.', 'honest', /verify/],
  ['scan', 'Search for attacks on your goals.', 'scan', /VIOLATED/],
  ['test', 'Run tests and check properties.', 'test', /^summary/],
  ['build', 'Compile a program that runs without its source.', 'build', /^built/],
];

const VERDICTS = [
  ['VIOLATED', '<strong>scan found a run that breaks the goal.</strong> It prints the messages and values. Read the replay line, which starts with <code>vm:</code> in a pipe: it says whether a replay on the VM confirmed the attack.', 'scan', 'examples/goals/unsound_no_challenge.mb'],
  ['HOLDS', '<strong>No attack within the printed bounds, or the named proof rule applies.</strong> It holds that far and no further.', 'scanSchnorr', 'examples/goals/schnorr.mb'],
  ['UNKNOWN', '<strong>Not decided.</strong> No assurance.', 'unknown', 'examples/goals/blind_schnorr.mb'],
  ['VACUOUS', '<strong>Your threat model already corrupts someone the goal relies on.</strong> No assurance.', 'vacuous', 'examples/corpus/vacuous_corrupt_goal.mb'],
  ['UNSUPPORTED', '<strong>No analysis exists for this goal or protocol.</strong> No assurance.', 'unsupported', 'examples/corpus/or_proof_hvzk_inexpressible.mb'],
];

const fileName = (path) => path.split('/').pop();

export function home({ recorded, url }) {
  const { proof, schnorr } = recorded;
  const shown = { ...recorded, honest: recorded.runs.dd };
  const commands = COMMANDS.map(
    ([name, what, key, pattern]) =>
      `<li><span class="c1">milkybar ${name}</span><span class="c2">${what}</span><span class="c3">${lineWith(shown[key], pattern)}</span></li>`,
  );
  const verdicts = VERDICTS.map(
    ([word, means, key, path]) => `<li>
        <h3>${mark[word]}${word}</h3>
        <p class="means">${means}</p>
        <blockquote><p>${quote(shown[key], new RegExp(`  ${word}$`))}</p><footer>From <code>milkybar scan</code> on <a href="${blob(path)}">${fileName(path)}</a>.</footer></blockquote>
      </li>`,
  );
  const clone = `git clone ${GITHUB} && cd milkybar`;
  const setup = [clone, 'cargo build --release --locked -p milkybar-cli', 'export PATH="$PWD/target/release:$PATH"'];
  const scanLine = `milkybar scan ${proof.path}`;

  return `${head({
    title: 'Milkybar: write a cryptographic protocol, find out how it breaks',
    description:
      'Milkybar is an open-source language and toolchain for cryptographic protocols. One file holds the roles, the messages, the goals and the cryptography. Check it, run it, attack it, test it and build it.',
    path: 'index.html',
    url,
  })}
${top({ here: 'home' })}
<main id="content">
<section class="rig wrap" aria-labelledby="h">
  <div class="intro">
    <h1 id="h">You are the attacker on this wire.</h1>
    <p><strong>${TAGLINE}</strong> Milkybar is a language and its tools. <span class="roomy">The roles, the messages, the goals and the cryptography go in one file.</span> These are recorded runs of one of its examples: change what the Verifier receives.</p>
  </div>

    ${chart(recorded)}

  <div class="term" id="printed">
      ${STATES.map((state) => `<div class="st st-${state}">\n        ${terminal(outcome(state, recorded), state === 'scan' ? wireValues(recorded.goal) : '')}\n      </div>`).join('\n      ')}
  </div>
  <p class="after-term"><span>The file is <a href="${blob(proof.path)}">${proof.path}</a>, one of the examples that CI scans. A terminal draws the same answers as a chart and shortens the values.</span> <a class="tall" href="playground.html#no-challenge">Run the tool on this file in the playground</a></p>
  <p class="vh" aria-live="polite" id="live"></p>
</section>

<section class="band sunk" id="one-file" aria-labelledby="h-file">
  <div class="wrap">
    <h2 id="h-file">One file, read by you and by the machine</h2>
    <p class="lede">This is the whole protocol that ran above. The check, the run, the search for attacks and the build all read this file.</p>
    <div class="file">
      <div class="code">
        <div class="code-h"><span class="name">${fileName(proof.path)}</span><span class="acts"><a href="playground.html#no-challenge">Open in the playground</a></span></div>
        <pre class="numbered">${numbered(proof.source, { wires: WIRES, anchor: 'file' })}</pre>
      </div>
      <ol class="reads">
        <li><h3>Who takes part, and what each one holds</h3><p>The Prover draws a secret <code>x</code> and publishes <code>X</code>. The Verifier knows only <code>X</code>.</p><a href="#file-5">Lines 5 to 12</a></li>
        <li><h3>What they compute and send</h3><p>The Prover computes <code>R</code> and <code>s</code> and sends both. A real proof of knowledge would wait for a random challenge between the two. This one multiplies by 7.</p><a href="#file-14">Lines 14 to 21</a></li>
        <li><h3>What the receiver checks</h3><p>One equation. If it fails, the Verifier rejects and the run stops with an error that points at this line.</p><a href="#file-24">Line 24</a></li>
        <li><h3>What you claim</h3><p>Whoever makes the Verifier accept knows <code>x</code>. <code>run</code> does not test this claim, and says so. <code>scan</code> searches for a run that breaks it.</p><a href="#file-27">Line 27</a></li>
      </ol>
    </div>

    <ul class="cmds">
        ${commands.join('\n        ')}
    </ul>
    <p class="note">The last text of each row is a line that the command printed for this file. <code>test</code> ran on <a href="${blob('lib/lang/sha256.mb')}">lib/lang/sha256.mb</a>, the SHA-256 of the standard library, because this file has no tests. There are nine more, among them commands to format, fuzz, audit, inspect and debug a program: <a href="docs/commands.html">see the command reference</a>.</p>
  </div>
</section>

<section class="band" id="challenge" aria-labelledby="h-fix">
  <div class="wrap">
    <h2 id="h-fix">Put the challenge back, and ask again</h2>
    <p class="lede">This is the Schnorr proof that the first file imitates. The Verifier draws a random <code>c</code> after it has seen <code>R</code>. The file declares two sessions, an active network and three goals. The answer has three parts, and each says how far it reaches.</p>
    <div class="fix">
      <div>
        <div class="code">
          <div class="code-h"><span class="name">${fileName(schnorr.path)}</span><span class="acts"><a href="playground.html#schnorr">Open in the playground</a></span></div>
          <pre class="numbered">${numbered(schnorr.source, { wires: WIRES, anchor: 'schnorr' })}</pre>
        </div>
      </div>
      <div>
        <ol class="three">
          <li><h3>${mark.HOLDS}secrecy HOLDS</h3><p>A search found no attack in two sessions. The line gives the bounds of the search and the assumption it rests on. <a href="#schnorr-42">Line 42</a></p></li>
          <li><h3>${mark.HOLDS}soundness HOLDS</h3><p>By a named rule this time, special soundness, and not by a search. The rule applies because <code>c</code> is drawn after <code>R</code> arrived. <a href="#schnorr-43">Line 43</a></p></li>
          <li><h3>${mark.VIOLATED}agreement VIOLATED</h3><p>The Verifier accepted values that no Prover session sent. The output says so twice. Its trace marks <code>R</code> and <code>s</code> of the first session as <code>TAMPERED (+1 / +G)</code>, the shift that passed in the chart above. A separate derivation search reports a second forgery, <code>R' = R + Prover.X, c' = c + 1</code>. <a href="#schnorr-44">Line 44</a></p></li>
        </ol>
        <div class="term">
          ${terminal(recorded.scanSchnorr)}
        </div>
      </div>
    </div>
  </div>
</section>

<section class="band sunk" id="verdicts" aria-labelledby="h-verdicts">
  <div class="wrap">
    <h2 id="h-verdicts">Five verdicts. Three of them give no assurance.</h2>
    <p class="lede"><code>scan</code> answers each goal with one word and the reason for it. A successful <code>check</code>, <code>test</code>, <code>build</code> or <code>run</code> is no verdict at all.</p>
    <ul class="verdicts">
      ${verdicts.join('\n      ')}
    </ul>
    <p class="ci">The project tests its own verdicts. On the example folders, <a href="${blob('scripts/check-examples.sh')}">CI fails if a replay does not confirm a <code>VIOLATED</code></a>. In a set of protocols with known answers, <a href="${blob('scripts/check-corpus.sh')}">CI fails on a false <code>HOLDS</code></a>. A nightly job compares verdicts with <a href="${blob('.github/workflows/crosscheck.yml')}">ProVerif</a>, another with <a href="${blob('.github/workflows/crosscheck-tamarin.yml')}">Tamarin</a>.</p>
  </div>
</section>

<section class="band sunk follows" id="limits" aria-labelledby="h-limits">
  <div class="wrap">
    <h2 id="h-limits">It searches. It doesn't prove.</h2>
    <p class="lede">This is a bounded search, not a prover. <code>HOLDS</code> holds within the printed bounds, or by the named rule, and no further. Read the rest before you rely on an answer.</p>
    <ul class="limits">
      <li><h3>Few sessions</h3><p>Without a <code>threat</code> block, <code>scan</code> searches one session. It doesn't try every way that sessions can overlap.</p></li>
      <li><h3>Ideal cryptography</h3><p>Hashes act as random oracles. <code>scan</code> reasons about symbols, so a weakness inside a real primitive is out of its sight.</p></li>
      <li><h3>Not every program</h3><p>Handlers, saved state, integers, arrays and more get <code>UNKNOWN</code> or <code>UNSUPPORTED</code>. <a href="docs/known-limitations.html#analysis">The known limitations</a> name them.</p></li>
      <li><h3>Good randomness is assumed</h3><p>Every <code>HOLDS</code> assumes that random draws of at least 128 bits can't be guessed.</p></li>
      <li><h3>Use test keys, not live ones</h3><p>Timing on hardware isn't established. <a href="docs/known-limitations.html#timing-on-hardware">What has been checked</a>.</p></li>
      <li><h3>The finer points</h3><p><a href="docs/what-scan-covers.html">What the search covers today</a> lists the bounds, the sessions and the cryptography that an answer assumes.</p></li>
    </ul>
  </div>
</section>

<section class="band" id="try-it" aria-labelledby="h-try">
  <div class="wrap">
    <h2 id="h-try">Try it</h2>
    <div class="get">
      <div>
        <h3>In your browser</h3>
        <p>The playground runs the same tool on a file that you can edit, with <code>check</code>, <code>run</code>, <code>scan</code> and <code>test</code>. The tool is downloaded when you open it. Your file stays on your machine.</p>
        <a class="go" href="playground.html">Open the playground</a>
      </div>
      <div>
        <h3>On your machine</h3>
        <p>There is no package to install yet. You build Milkybar from its source with Rust 1.88 or newer.</p>
        <div class="code">
          <div class="code-h"><span class="name">sh</span></div>
          <pre data-copy="${escapeHtml([...setup, scanLine].join('\n'))}">${[...setup, scanLine].map((line) => `<span class="cmd">${escapeHtml(line)}</span>`).join('\n')}</pre>
        </div>
        <p class="note">The last command exits with 2, because it finds the attack that this page showed.</p>
      </div>
    </div>
    <ol class="path" aria-label="After that">
      <li><h3><a href="docs/tutorials/index.html">Then write your own</a></h3><p>Six tutorials teach the language a step at a time. CI runs every one of them.</p></li>
      <li><h3><a href="docs/choose-a-check.html">Choose how to check it</a></h3><p>Which command answers which question, and what each answer is worth.</p></li>
      <li><h3><a href="docs/index.html">Look things up</a></h3><p>The <a href="docs/commands.html">commands</a> with their flags, output, JSON records and exit codes. The <a href="docs/grammar.html">grammar</a> and the <a href="docs/specification/index.html">specification</a>. The <a href="docs/library.html">standard library</a>: SHA-2, Keccak, HMAC, HKDF, ChaCha20-Poly1305, X25519, Ed25519 and secp256k1, written in Milkybar and checked in CI against published vectors.</p></li>
    </ol>
  </div>
</section>
</main>
${foot({})}`;
}
