import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { escapeHtml } from '../docs/highlight.js';
import { foot, head, mark, top } from './shell.js';

export const PROGRAMS = [
  {
    id: 'no-challenge',
    title: 'A proof without a challenge',
    path: 'examples/goals/unsound_no_challenge.mb',
    command: 'scan',
    about: 'The file of the home page. scan finds a forger who never knew x.',
  },
  {
    id: 'schnorr',
    title: 'The Schnorr proof',
    path: 'examples/goals/schnorr.mb',
    command: 'scan',
    about: 'Three goals in two sessions. This scan takes longer than the others.',
  },
  {
    id: 'nonce-reuse',
    title: 'A nonce used twice',
    path: 'examples/goals/bad_nonce_reuse.mb',
    command: 'scan',
    about: 'Two answers with one nonce. scan derives the secret from them.',
  },
  {
    id: 'diffie-hellman',
    title: 'A key exchange that nobody signs',
    path: 'examples/goals/diffie_hellman.mb',
    command: 'scan',
    about: 'Diffie-Hellman on an active network. Both secrecy goals break.',
  },
  {
    id: 'quota',
    title: 'A rule with a test and a property',
    path: 'examples/unified/quota.mb',
    command: 'test',
    about: 'One function used by a role, a test and a property over every input.',
  },
];

const COMMANDS = [
  ['check', 'Find mistakes without running anything.'],
  ['run', 'Play one session, honest or with a changed message.'],
  ['scan', 'Search for attacks on the goals.'],
  ['test', 'Run the tests and check the properties.'],
];

export function programsScript(root) {
  const programs = PROGRAMS.map((program) => ({
    ...program,
    file: program.path.split('/').pop(),
    source: readFileSync(join(root, program.path), 'utf8'),
  }));
  return `globalThis.milkybarPrograms = ${JSON.stringify(programs, null, 1)};\n`;
}

export function playground({ url }) {
  const options = PROGRAMS.map(({ id, title }) => `<option id="${id}" value="${id}">${escapeHtml(title)}</option>`);
  const commands = COMMANDS.map(
    ([name, what], index) =>
      `<input type="radio" name="command" id="c-${name}" value="${name}" data-what="${escapeHtml(what)}"${index === 2 ? ' checked' : ''}><label for="c-${name}">${name}</label>`,
  );
  return `${head({
    title: 'Playground · Milkybar',
    description:
      'Edit a Milkybar program and check it, run it, scan it for attacks and test it. The tool runs in your browser tab, and your file stays on your machine.',
    path: 'playground.html',
    url,
    styles: ['playground.css'],
  })}
${top({ here: 'playground' })}
<main id="content" class="wrap play">
  <div class="play-h">
    <h1>Playground</h1>
    <p>Edit one <code>.mb</code> file and ask the real tool about it. The tool runs in this tab. Your file is not sent anywhere. Use test keys, not live ones.</p>
  </div>
  <noscript><p class="notice">The playground needs JavaScript, because it runs the tool in this tab. The <a href="index.html">home page</a> and the <a href="docs/index.html">documentation</a> work without it.</p></noscript>
  <p class="notice" id="trouble" role="alert" hidden></p>

  <div class="bench" id="bench" hidden>
    <section class="desk" aria-labelledby="h-desk">
      <h2 class="vh" id="h-desk">The file</h2>
      <div class="desk-h">
        <label for="start">Start from</label>
        <select id="start">${options.join('')}</select>
        <button type="button" class="quiet" id="reset">Undo all my changes</button>
      </div>
      <p class="about" id="about"></p>
      <div class="editor" id="editor">
        <div class="gutter" id="gutter" aria-hidden="true"></div>
        <div class="page">
          <pre class="paint" id="paint" aria-hidden="true"></pre>
          <textarea id="source" wrap="off" spellcheck="false" autocapitalize="off" autocomplete="off" autocorrect="off" aria-label="The program" aria-describedby="keys"></textarea>
        </div>
      </div>
      <p class="hint" id="keys">Tab indents. To leave the editor with the keyboard, press Escape and then Tab.</p>
    </section>

    <section class="ask" aria-labelledby="h-ask">
      <h2 class="vh" id="h-ask">Ask the tool</h2>
      <form id="ask" autocomplete="off">
        <fieldset class="commands">
          <legend class="vh">Command</legend>
          <div class="seg">${commands.join('')}</div>
        </fieldset>
        <p class="what" id="what"></p>
        <fieldset class="fault" id="fault" hidden>
          <legend>On the wire</legend>
          <label class="vh" for="message">Message</label>
          <select id="message"></select>
          <div class="seg">
            <input type="radio" name="fate" id="f-d" value="d" checked><label for="f-d">Deliver</label>
            <input type="radio" name="fate" id="f-a" value="a" class="hot"><label for="f-a">Alter</label>
            <input type="radio" name="fate" id="f-x" value="x" class="hot"><label for="f-x">Drop</label>
          </div>
        </fieldset>
        <div class="act">
          <button class="go" id="go" type="button">Ask</button>
          <button class="quiet" id="stop" type="button" hidden>Stop</button>
          <button class="quiet" id="reseed" type="button">Draw a new seed</button>
        </div>
      </form>
      <div class="loading" id="loading" hidden>
        <progress id="progress" max="1" value="0" aria-labelledby="progress-text"></progress>
        <p id="progress-text"></p>
      </div>
      <p class="vh" role="status" id="status"></p>
      <p class="stale" id="stale" hidden>You changed the file after this was asked. The answer below is for the older text.</p>
      <div class="answer" id="answer"></div>
    </section>
  </div>
  <p class="made" id="made"></p>
  <template id="marks">${Object.entries(mark).map(([word, svg]) => svg.replace('<svg ', `<svg data-verdict="${word}" `)).join('')}</template>
</main>
${foot({ scripts: ['docs/highlight.js', 'assets/programs.js', 'engine/engine.js', 'assets/answer.js', 'assets/playground.js'] })}`;
}
