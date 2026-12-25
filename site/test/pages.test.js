import assert from 'node:assert/strict';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, posix, relative } from 'node:path';
import { after, before, test } from 'node:test';
import { build } from '../build.js';
import { PROGRAMS } from '../pages/playground.js';
import { RECORDED } from '../pages/record.js';
import { HEADERS, serve } from '../serve.js';

const recorded = JSON.parse(readFileSync(RECORDED, 'utf8'));
const site = join(dirname(RECORDED), '..');
const CLAIMS = /proved secure|proven secure|guarantee/i;
const ADDRESS = 'https://site.test/below/';
let plain;
let addressed;

const htmlFiles = (folder, below = folder) =>
  readdirSync(below).flatMap((name) => {
    const path = join(below, name);
    if (statSync(path).isDirectory()) return htmlFiles(folder, path);
    return name.endsWith('.html') ? [relative(folder, path).split('\\').join('/')] : [];
  });

const unescaped = (html) =>
  html
    .replace(/<[^>]*>/g, '')
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&quot;/g, '"')
    .replace(/&#39;/g, "'")
    .replace(/&amp;/g, '&');

const attributes = (html, name) => [...html.matchAll(new RegExp(`\\s${name}="([^"]*)"`, 'g'))].map(([, value]) => unescaped(value));
const page = (folder, path) => readFileSync(join(folder, path), 'utf8');

before(async () => {
  plain = mkdtempSync(join(tmpdir(), 'milkybar-site-test-'));
  addressed = mkdtempSync(join(tmpdir(), 'milkybar-site-test-'));
  await build({ out: plain, engine: 'keep' });
  await build({ out: addressed, engine: 'keep', url: ADDRESS.slice(0, -1) });
});

after(() => {
  for (const folder of [plain, addressed]) rmSync(folder, { recursive: true, force: true });
});

test('every link and anchor inside the site leads somewhere', () => {
  const ids = new Map();
  const idsOf = (path) => {
    if (!ids.has(path)) ids.set(path, new Set([...attributes(page(plain, path), 'id'), ...attributes(page(plain, path), 'name')]));
    return ids.get(path);
  };
  const broken = [];
  for (const from of htmlFiles(plain)) {
    const html = page(plain, from);
    for (const link of [...attributes(html, 'href'), ...attributes(html, 'src')]) {
      if (/^[a-z][a-z0-9+.-]*:/i.test(link)) continue;
      const [target, anchor] = link.split('#');
      const to = target ? posix.normalize(posix.join(posix.dirname(from), target)) : from;
      if (to.startsWith('engine/')) continue;
      if (to.startsWith('..') || !existsSync(join(plain, to))) broken.push(`${from}: ${link}`);
      else if (anchor && to.endsWith('.html') && !idsOf(to).has(decodeURIComponent(anchor))) broken.push(`${from}: ${link}`);
    }
  }
  assert.deepEqual(broken, []);
});

test('no page loads anything from another host', () => {
  const loaded = [];
  for (const from of htmlFiles(plain)) {
    const html = page(plain, from);
    const sources = [...attributes(html, 'src'), ...[...html.matchAll(/<link\s[^>]*href="([^"]*)"/g)].map(([, href]) => href)];
    for (const source of sources) if (/^([a-z][a-z0-9+.-]*:)?\/\//i.test(source)) loaded.push(`${from}: ${source}`);
    assert.doesNotMatch(html, /\sstyle="/, `${from} has an inline style`);
    assert.doesNotMatch(html, /<script(?![^>]*\ssrc=)[^>]*>/, `${from} has an inline script`);
    assert.doesNotMatch(html, /<meta property="og:(url|image)"|rel="canonical"/, `${from} names an address`);
  }
  for (const name of readdirSync(join(plain, 'assets')).filter((file) => file.endsWith('.css'))) {
    assert.doesNotMatch(readFileSync(join(plain, 'assets', name), 'utf8'), /url\(\s*['"]?([a-z]+:)?\/\//i, name);
  }
  assert.deepEqual(loaded, []);
});

test('every page has one title, one description and one first heading', () => {
  for (const from of htmlFiles(plain)) {
    const html = page(plain, from);
    assert.equal(html.match(/<title>[^<]+<\/title>/g)?.length, 1, from);
    assert.equal(html.match(/<meta name="description" content="[^"]+">/g)?.length, 1, from);
    assert.equal(html.match(/<h1[\s>]/g)?.length, 1, from);
    assert.match(html, /<html lang="en">/, from);
    const ids = attributes(html, 'id');
    assert.equal(new Set(ids).size, ids.length, `${from} repeats an id`);
  }
});

test('the home page shows what the tool printed, whole', () => {
  const html = page(plain, 'index.html');
  const terminals = [...html.matchAll(/<pre data-copy="[^"]*">([\s\S]*?)<\/pre>/g)].map(([, inside]) => unescaped(inside));
  const shown = (key) => {
    const { args, text } = key.length === 2 ? recorded.runs[key] : recorded[key];
    return `milkybar ${args.join(' ')}\n${text.replace(/\n+$/, '')}`;
  };
  for (const key of [...Object.keys(recorded.runs), 'scan', 'scanSchnorr']) {
    assert.ok(terminals.includes(shown(key)), `the output of ${key} is not on the page`);
  }
  const files = [...html.matchAll(/<pre class="numbered">([\s\S]*?)<\/pre>/g)].map(([, inside]) => unescaped(inside));
  assert.deepEqual(files, [recorded.proof.source, recorded.schnorr.source]);
  for (const key of ['check', 'test', 'build']) {
    const line = recorded[key].text.trimEnd().split('\n').filter((text) => /^(unchecked|summary|built)/.test(text)).pop();
    assert.ok(unescaped(html).includes(line), `no line of ${key} is on the page`);
  }
  for (const key of ['unknown', 'vacuous', 'unsupported']) {
    const word = key.toUpperCase();
    const lines = recorded[key].text.split('\n');
    const at = lines.findIndex((line) => line.endsWith(`  ${word}`));
    assert.ok(unescaped(html).includes(`${lines[at].trim()}${lines[at + 1].trim()}`), `no ${word} quote is on the page`);
  }
});

test('the home page says how its output was made and where the whole values are', () => {
  const html = page(plain, 'index.html');
  const text = unescaped(html);
  assert.match(text, /These are recorded runs of one of its examples/);
  assert.match(text, /What the tool printed in a pipe\./);
  assert.match(text, /A terminal draws the same answers as a chart and shortens the values\./);
  assert.doesNotMatch(text, /secrecy: passed/, 'a stage of check is not shown as if it were a verdict');
  for (const { sent, delivered } of recorded.goal.attack_trace.wires) {
    for (const value of [sent, delivered]) assert.ok(html.includes(`<dd>${value.replace(/^\w+\((.*)\)$/, '$1')}</dd>`), 'a value of the attack is only in a tooltip');
  }
});

test('the documentation carries the marks of the verdicts', () => {
  const start = page(plain, 'docs/start.html');
  for (const word of ['VIOLATED', 'HOLDS', 'UNKNOWN', 'VACUOUS', 'UNSUPPORTED']) {
    assert.match(start, new RegExp(`<code class="word"><svg class="mk mk-${word.toLowerCase()}"[^>]*>.*?</svg>${word}</code>`), word);
  }
  assert.match(start, /<span class="acts"><a href="\.\.\/playground\.html#no-challenge">Open in the playground<\/a><\/span>/);
  for (const from of htmlFiles(plain)) assert.doesNotMatch(page(plain, from), /<pre[^>]*>(?:(?!<\/pre>)[\s\S])*<code class="word">/, `${from} has a mark inside a code block`);
});

test('the home page keeps the limits of the tool', () => {
  const text = unescaped(page(plain, 'index.html'));
  assert.match(text, /Use test keys, not live ones/);
  assert.match(text, /There is no package to install yet/);
  assert.match(text, /No attack within the printed bounds, or the named proof rule applies/);
  assert.match(text, /milkybar-0\.1/);
  assert.doesNotMatch(text, CLAIMS);
});

test('the home page and the playground name nothing by its side of the screen', () => {
  for (const path of ['index.html', 'playground.html']) {
    assert.doesNotMatch(unescaped(page(plain, path)), /\b(on|to) the (right|left)\b/i, `${path} stacks its columns on a phone`);
  }
});

test('the playground starts from files of the repository', () => {
  const script = page(plain, 'assets/programs.js');
  const programs = new Function(`const globalThis = {}; ${script}; return globalThis.milkybarPrograms;`)();
  assert.deepEqual(programs.map(({ id }) => id), PROGRAMS.map(({ id }) => id));
  for (const { path, source, file } of programs) {
    assert.equal(source, readFileSync(join(dirname(RECORDED), '../..', path), 'utf8'));
    assert.equal(file, posix.basename(path));
  }
  const html = page(plain, 'playground.html');
  for (const { id } of PROGRAMS) assert.match(html, new RegExp(`<option id="${id}" value="${id}">`));
  assert.match(unescaped(html), /Your file is not sent anywhere\. Use test keys, not live ones\./);
  assert.match(html, /<main id="content" class="wrap play" data-engine="(built|none)">/);
  assert.equal(/data-engine="built"/.test(html), /<script src="engine\/engine\.js"/.test(html));
  assert.equal(/data-engine="built"/.test(html), /<a href="engine\/licences\.txt">/.test(html));
  assert.doesNotMatch(unescaped(html), /Both secrecy goals break/);
});

test('the playground claims no more than a verdict means', () => {
  const html = unescaped(page(plain, 'playground.html'));
  const script = page(plain, 'assets/playground.js');
  for (const text of [html, script]) assert.doesNotMatch(text, CLAIMS);
  assert.match(html, /HOLDSNo attack within the printed bounds, or the named proof rule applies\./);
  assert.match(script, /HOLDS: 'It holds within these bounds, or by this rule, and no further\.'/);
  for (const word of ['UNKNOWN', 'VACUOUS', 'UNSUPPORTED']) {
    assert.match(html, new RegExp(`${word}[^.]*\\.(?: [^.]*\\.)? No assurance\\.`), word);
    assert.match(script, new RegExp(`${word}: '[^']* This gives no assurance\\.'`), word);
  }
});

test('the scripts of the site never read text as HTML', () => {
  const sinks = /\.(innerHTML|outerHTML|insertAdjacentHTML|srcdoc|createContextualFragment|parseFromString|setHTMLUnsafe)\b|document\.write(ln)?\b|\beval\(|new Function\(/;
  const scripts = ['assets', 'engine'].flatMap((folder) =>
    readdirSync(join(site, folder))
      .filter((name) => name.endsWith('.js'))
      .map((name) => join(folder, name)),
  );
  assert.ok(scripts.includes('assets/playground.js') && scripts.includes('engine/engine.js'));
  for (const path of scripts) {
    const found = readFileSync(join(site, path), 'utf8').split('\n').flatMap((line, index) => (sinks.test(line) ? [`${path}:${index + 1}`] : []));
    assert.deepEqual(found, []);
  }
});

test('every font of the built site has its licence beside it', () => {
  const folder = join(plain, 'assets/fonts');
  const plainName = (name) => name.toLowerCase().replace(/[^a-z0-9]/g, '');
  const licences = readdirSync(folder).filter((name) => name.endsWith('-OFL.txt'));
  const fonts = readdirSync(folder).filter((name) => name.endsWith('.woff2'));
  assert.ok(fonts.length >= 2);
  for (const font of fonts) {
    const licence = licences.find((name) => plainName(font).startsWith(plainName(name.slice(0, -'-OFL.txt'.length))));
    assert.ok(licence, `${font} has no licence file`);
    const text = readFileSync(join(folder, licence), 'utf8');
    assert.match(text, /^Copyright /m, licence);
    assert.match(text, /SIL OPEN FONT LICENSE Version 1\.1/, licence);
  }
  const css = page(plain, 'assets/site.css');
  const used = [...css.matchAll(/url\(fonts\/([^)]+)\)/g)].map(([, name]) => name);
  assert.deepEqual([...new Set(used)].sort(), fonts.sort(), 'the stylesheet and the folder name the same fonts');
});

test('the headers that the README asks a host for are the ones of the preview server', () => {
  const readme = readFileSync(join(site, 'README.md'), 'utf8');
  const [, block] = readme.match(/\*\*Policy\.\*\*[^\n]*\n\n```text\n([\s\S]*?)```/);
  const asked = Object.fromEntries(block.trim().split('\n').map((line) => [line.slice(0, line.indexOf(': ')).toLowerCase(), line.slice(line.indexOf(': ') + 2)]));
  assert.deepEqual(asked, HEADERS);
});

test('a site with an address names it, and only then', () => {
  const home = page(addressed, 'index.html');
  assert.match(home, new RegExp(`<link rel="canonical" href="${ADDRESS}">`));
  assert.match(home, new RegExp(`<meta property="og:image" content="${ADDRESS}assets/card.png">`));
  assert.ok(existsSync(join(addressed, 'assets/card.png')));
  assert.match(page(addressed, 'docs/library.html'), new RegExp(`<link rel="canonical" href="${ADDRESS}docs/library.html">`));
  const lost = page(addressed, '404.html');
  assert.match(lost, new RegExp(`<link rel="stylesheet" href="${ADDRESS}assets/site.css">`));
  assert.match(lost, new RegExp(`href="${ADDRESS}index.html"`));
  assert.doesNotMatch(lost, /rel="canonical"/);
  assert.match(page(plain, '404.html'), /<link rel="stylesheet" href="assets\/site.css">/);
});

test('an engine is copied only from a folder that holds one', async () => {
  const folder = mkdtempSync(join(tmpdir(), 'milkybar-site-test-'));
  const out = join(folder, 'site');
  const made = join(folder, 'made');
  const record = '{"commit":"0123456789abcdef"}';
  try {
    mkdirSync(made);
    await assert.rejects(build({ out, engine: made }), /holds no engine/);
    writeFileSync(join(made, 'build.json'), record);
    await assert.rejects(build({ out, engine: made }), /without its licences\.txt/);
    writeFileSync(join(made, 'licences.txt'), 'MIT');
    assert.equal((await build({ out, engine: made })).engine, '0123456789abcdef');
    assert.equal((await build({ out, engine: join(out, 'engine') })).engine, '0123456789abcdef', 'the engine of the output is kept');
    assert.equal(readFileSync(join(out, 'engine/build.json'), 'utf8'), record);
    await assert.rejects(build({ out, engine: join(folder, 'missing') }), /holds no engine/);
    assert.ok(existsSync(join(out, 'engine/build.json')), 'a refused folder removes nothing');
  } finally {
    rmSync(folder, { recursive: true, force: true });
  }
});

test('the preview server answers a malformed address with the page for a missing one', async () => {
  const { server, port } = await serve({ folder: plain, prefix: '/below/' });
  try {
    const status = async (path) => (await fetch(`http://127.0.0.1:${port}${path}`)).status;
    assert.equal(await status('/below/%'), 404);
    assert.equal(await status('/below/%E0%A4%A'), 404);
    assert.equal(await status('/below/..%2f..%2fREADME.md'), 404);
    assert.equal(await status('/elsewhere/index.html'), 404);
    assert.equal(await status('/below/index.html'), 200);
    assert.equal(await status('/below/'), 200);
  } finally {
    server.close();
  }
});

test('a folder that holds something else is left alone', async () => {
  const folder = mkdtempSync(join(tmpdir(), 'milkybar-site-test-'));
  try {
    mkdtempSync(join(folder, 'other-'));
    await assert.rejects(build({ out: folder, engine: 'keep' }), /is not empty/);
  } finally {
    rmSync(folder, { recursive: true, force: true });
  }
});
