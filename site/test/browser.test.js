import assert from 'node:assert/strict';
import { existsSync, readdirSync, statSync } from 'node:fs';
import { createRequire } from 'node:module';
import { dirname, join, resolve } from 'node:path';
import { after, before, test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { serve } from '../serve.js';

const here = dirname(fileURLToPath(import.meta.url));
const folder = resolve(process.env.MILKYBAR_SITE ?? join(here, '../../target/site'));
const built = existsSync(join(folder, 'site.json'));
const hasEngine = existsSync(join(folder, 'engine/build.json'));
const PREFIX = '/below/a/path/';
const WIDTHS = [320, 390, 768, 1024, 1440];
const THEMES = ['light', 'dark'];

const longest = (below) => {
  const pages = readdirSync(join(folder, below)).filter((name) => name.endsWith('.html'));
  pages.sort((a, b) => statSync(join(folder, below, b)).size - statSync(join(folder, below, a)).size);
  return `${below}/${pages[0]}`;
};

const KINDS = built
  ? [
      'index.html',
      'playground.html',
      'no-such-page.html',
      'docs/index.html',
      'docs/tutorials/first-program.html',
      'docs/library.html',
      'docs/commands.html',
      'docs/specification/index.html',
      longest('docs/specification'),
    ]
  : [];

let browser;
let server;
let origin;

before(async () => {
  if (!built) return;
  const { chromium } = createRequire(import.meta.url)('playwright');
  browser = await chromium.launch();
  const started = await serve({ folder, prefix: PREFIX });
  server = started.server;
  origin = `http://127.0.0.1:${started.port}`;
});

after(async () => {
  await browser?.close();
  server?.close();
});

async function opened({ width = 1440, height = 900, theme = 'light', javaScript = true, path }) {
  const context = await browser.newContext({
    viewport: { width, height },
    colorScheme: theme,
    javaScriptEnabled: javaScript,
    reducedMotion: 'reduce',
  });
  const page = await context.newPage();
  const problems = [];
  page.on('console', (message) => {
    const missing = /status of 404/.test(message.text()) && path === 'no-such-page.html';
    if (message.type() === 'error' && !missing) problems.push(`console: ${message.text()}`);
  });
  page.on('pageerror', (error) => problems.push(`error: ${error.message}`));
  page.on('request', (request) => {
    const url = request.url();
    if (!url.startsWith(origin) && !url.startsWith('data:') && !url.startsWith('blob:')) problems.push(`request: ${url}`);
  });
  page.on('requestfailed', (request) => problems.push(`failed: ${request.url()}`));
  page.on('response', (response) => {
    if (response.status() >= 400 && !response.url().endsWith('no-such-page.html')) problems.push(`${response.status()}: ${response.url()}`);
  });
  await page.goto(`${origin}${PREFIX}${path}`, { waitUntil: 'load' });
  if (javaScript) await page.evaluate(() => document.fonts.ready);
  return { context, page, problems };
}

const overflow = (page) => page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);

test('the site was built', { skip: built ? false : `${folder} holds no site; run site/build.sh` }, () => {});

for (const path of KINDS) {
  test(`${path} loads cleanly and fits at every width in both themes`, async () => {
    for (const theme of THEMES) {
      for (const width of WIDTHS) {
        const { context, page, problems } = await opened({ width, theme, path });
        if (path === 'playground.html' && hasEngine) await page.waitForFunction(() => document.getElementById('loading').hidden);
        assert.deepEqual(problems, [], `${path} at ${width} px, ${theme}`);
        assert.equal(await overflow(page), 0, `${path} scrolls sideways at ${width} px`);
        await context.close();
      }
    }
  });

  test(`${path} reads without JavaScript`, async () => {
    for (const width of [320, 1440]) {
      const { context, page, problems } = await opened({ width, path, javaScript: false });
      assert.deepEqual(problems, []);
      assert.equal(await overflow(page), 0, `${path} scrolls sideways at ${width} px`);
      assert.ok(await page.locator('h1').isVisible());
      assert.ok((await page.locator('main').innerText()).length > 80);
      await context.close();
    }
  });

  test(`${path} passes the basic accessibility checks`, async () => {
    for (const [width, theme] of [[390, 'light'], [1440, 'dark']]) {
      const { context, page } = await opened({ width, theme, path });
      if (path === 'playground.html' && hasEngine) await page.waitForFunction(() => document.getElementById('loading').hidden);
      const found = await page.evaluate(audit);
      assert.deepEqual(found, [], `${path} at ${width} px, ${theme}`);
      await page.keyboard.press('Tab');
      const first = await page.evaluate(() => {
        const { top, left } = document.activeElement.getBoundingClientRect();
        return { skip: document.activeElement.classList.contains('skip'), top, left };
      });
      assert.ok(first.skip && first.top >= 0 && first.left >= 0, 'the first Tab shows the skip link');
      for (let stop = 0; stop < 14; stop += 1) {
        await page.keyboard.press('Tab');
        const outlined = await page.evaluate(() => {
          const at = document.activeElement;
          if (!at || at === document.body) return 'nothing';
          const shown = (node) => node && getComputedStyle(node).outlineStyle !== 'none' && parseFloat(getComputedStyle(node).outlineWidth) >= 2;
          const label = at.id && document.querySelector(`label[for="${at.id}"]`);
          return shown(at) || shown(label) || shown(at.closest('.editor')) ? '' : at.outerHTML.slice(0, 90);
        });
        if (outlined === 'nothing') break;
        assert.equal(outlined, '', 'a focused control has no visible outline');
      }
      await context.close();
    }
  });
}

function audit() {
  const problems = [];
  const name = (node) => node.outerHTML.slice(0, 100).replace(/\s+/g, ' ');
  const visible = (node) => {
    const box = node.getBoundingClientRect();
    const style = getComputedStyle(node);
    const drawn = node.checkVisibility({ contentVisibilityAuto: true, visibilityProperty: true });
    return drawn && box.width > 0 && box.height > 0 && style.visibility !== 'hidden' && !node.closest('[hidden], .vh, [aria-hidden="true"]');
  };
  const canvas = document.createElement('canvas');
  canvas.width = 1;
  canvas.height = 1;
  const pen = canvas.getContext('2d', { willReadFrequently: true });
  const rgba = (colour) => {
    pen.clearRect(0, 0, 1, 1);
    pen.fillStyle = colour;
    pen.fillRect(0, 0, 1, 1);
    return [...pen.getImageData(0, 0, 1, 1).data];
  };
  const luminance = ([r, g, b]) => {
    const [x, y, z] = [r, g, b].map((value) => {
      const part = value / 255;
      return part <= 0.03928 ? part / 12.92 : ((part + 0.055) / 1.055) ** 2.4;
    });
    return 0.2126 * x + 0.7152 * y + 0.0722 * z;
  };
  const ground = (node) => {
    for (let at = node; at; at = at.parentElement) {
      const colour = rgba(getComputedStyle(at).backgroundColor);
      if (colour[3] > 250) return colour;
    }
    return rgba(getComputedStyle(document.documentElement).backgroundColor);
  };

  for (const image of document.querySelectorAll('img')) if (!image.hasAttribute('alt')) problems.push(`no alt: ${name(image)}`);
  for (const drawing of document.querySelectorAll('svg')) {
    const named = drawing.getAttribute('aria-hidden') === 'true' || drawing.querySelector('title') || drawing.getAttribute('aria-label') || drawing.getAttribute('aria-labelledby');
    if (!named) problems.push(`unnamed drawing: ${name(drawing)}`);
  }
  for (const control of document.querySelectorAll('input, select, textarea, progress')) {
    const labelled = (control.labels && control.labels.length) || control.getAttribute('aria-label') || control.getAttribute('aria-labelledby');
    if (!labelled) problems.push(`no label: ${name(control)}`);
  }
  for (const control of document.querySelectorAll('a[href], button, summary')) {
    if (!visible(control)) continue;
    if (!(control.textContent.trim() || control.getAttribute('aria-label'))) problems.push(`no name: ${name(control)}`);
  }
  for (const target of document.querySelectorAll('a[href], button, select, summary, textarea, input:not([type=radio]), .seg label')) {
    if (!visible(target)) continue;
    if (target.tagName === 'A' && getComputedStyle(target).display === 'inline') continue;
    const { height, width } = target.getBoundingClientRect();
    if (height < 43.5 || width < 24) problems.push(`small target ${Math.round(width)}x${Math.round(height)}: ${name(target)}`);
  }
  const walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
  const seen = new Set();
  while (walker.nextNode()) {
    const node = walker.currentNode.parentElement;
    if (!walker.currentNode.data.trim() || seen.has(node) || !visible(node) || node.closest('script, style, template, :disabled, textarea')) continue;
    seen.add(node);
    const style = getComputedStyle(node);
    const text = rgba(style.color);
    if (text[3] < 250) continue;
    const [light, dark] = [luminance(text), luminance(ground(node))].sort((a, b) => b - a);
    const ratio = (light + 0.05) / (dark + 0.05);
    const size = parseFloat(style.fontSize);
    const large = size >= 24 || (size >= 18.66 && Number(style.fontWeight) >= 700);
    if (ratio < (large ? 3 : 4.5)) problems.push(`contrast ${ratio.toFixed(2)}: ${name(node)}`);
  }
  return [...new Set(problems)].slice(0, 25);
}

test('the chart of the home page switches without JavaScript', { skip: !built }, async () => {
  const { context, page } = await opened({ path: 'index.html', javaScript: false, width: 390, height: 844 });
  const word = () => page.locator('#verdict .st:visible strong').innerText();
  const position = await page.evaluate(() => ({
    word: document.querySelector('#verdict .st-dd strong').getBoundingClientRect().bottom,
    control: document.querySelector('label[for=r-a]').getBoundingClientRect().bottom,
  }));
  assert.ok(position.control <= 844 && position.word <= 844, 'a switch and the word of the verifier are on the first screen of a phone');
  assert.equal(await word(), 'PASS');
  await page.click('label[for=s-a]');
  assert.equal(await word(), 'FAIL');
  await page.click('label[for=r-a]');
  assert.equal(await word(), 'PASS');
  await page.click('label[for=r-x]');
  assert.equal(await word(), 'NOT RUN');
  await page.click('label[for=m-scan]');
  assert.equal(await word(), 'VIOLATED');
  assert.match(await page.locator('#printed .st:visible pre').innerText(), /^milkybar scan /);
  assert.equal(await overflow(page), 0);
  await context.close();
});

test('the chart follows the keyboard and tells a screen reader the result', { skip: !built }, async () => {
  const { context, page } = await opened({ path: 'index.html' });
  await page.focus('#r-d');
  await page.keyboard.press('ArrowRight');
  assert.equal(await page.evaluate(() => document.activeElement.id), 'r-a');
  assert.match(await page.locator('#live').textContent(), /verify Verifier: FAIL/);
  await context.close();
});

test('the host can set the theme against the system', { skip: !built }, async () => {
  const { context, page } = await opened({ path: 'index.html', theme: 'dark' });
  const lightness = () =>
    page.evaluate(() => {
      const canvas = document.createElement('canvas');
      const pen = canvas.getContext('2d');
      pen.fillStyle = getComputedStyle(document.body).backgroundColor;
      pen.fillRect(0, 0, 1, 1);
      return pen.getImageData(0, 0, 1, 1).data[0];
    });
  assert.ok((await lightness()) < 80);
  await page.evaluate(() => document.documentElement.setAttribute('data-theme', 'light'));
  assert.ok((await lightness()) > 200);
  await context.close();
  const other = await opened({ path: 'index.html', theme: 'light' });
  await other.page.evaluate(() => document.documentElement.setAttribute('data-theme', 'dark'));
  assert.ok((await other.page.evaluate(() => getComputedStyle(document.body).colorScheme)) === 'dark');
  await other.context.close();
});

test('the search of the documentation works from the keyboard', { skip: !built }, async () => {
  const { context, page, problems } = await opened({ path: 'docs/tutorials/first-program.html' });
  await page.keyboard.press('/');
  assert.equal(await page.evaluate(() => document.activeElement.id), 'q');
  await page.keyboard.type('tamper');
  await page.waitForSelector('#q-list [role=option]');
  assert.equal(await page.getAttribute('#q', 'aria-expanded'), 'true');
  await page.keyboard.press('ArrowDown');
  const chosen = await page.getAttribute('#q', 'aria-activedescendant');
  assert.equal(await page.getAttribute(`#${chosen}`, 'aria-selected'), 'true');
  await page.keyboard.press('Escape');
  assert.equal(await page.getAttribute('#q', 'aria-expanded'), 'false');
  await page.keyboard.press('ArrowDown');
  await page.keyboard.press('ArrowDown');
  await Promise.all([page.waitForNavigation(), page.keyboard.press('Enter')]);
  assert.match(page.url(), /\/docs\/[a-z/-]+\.html(#.*)?$/);
  assert.ok(await page.locator('h1').isVisible());
  assert.deepEqual(problems, []);
  await context.close();
});

test('a code block of the documentation can be copied', { skip: !built }, async () => {
  const { context, page } = await opened({ path: 'docs/tutorials/first-program.html' });
  await context.grantPermissions(['clipboard-read', 'clipboard-write']);
  await page.click('figure.code[data-language=console] .copy');
  assert.equal(await page.evaluate(() => navigator.clipboard.readText()), 'milkybar test approval.mb');
  await context.close();
});

const playground = { skip: built && hasEngine ? false : 'the site has no engine' };

test('the playground finds the attack and draws it', playground, async () => {
  const { context, page, problems } = await opened({ path: 'playground.html' });
  await page.click('#go');
  await page.waitForSelector('.goal', { timeout: 120_000 });
  assert.equal(await page.locator('.goal .word').innerText(), 'VIOLATED');
  assert.match(await page.locator('.goal .replay').innerText(), /^Replayed on the VM: confirmed\./);
  assert.deepEqual(await page.locator('.goal .plate span:last-child').allInnerTexts(), ["DERIVED R' = -7*X", 'ATTACKER-CHOSEN zero/identity']);
  assert.match(await page.locator('.answer-h .exit').innerText(), /^exit 2: at least one goal is VIOLATED/);
  assert.match(await page.locator('.plain pre').textContent(), /line 27: soundness Verifier accepts => knows Prover\.x {2}VIOLATED/);
  assert.ok(await page.locator('#stale').isHidden());
  await page.focus('#source');
  await page.evaluate(() => document.getElementById('source').setSelectionRange(0, 0));
  await page.keyboard.press('Tab');
  assert.ok((await page.inputValue('#source')).startsWith('    //'));
  assert.ok(await page.locator('#stale').isVisible());
  await page.keyboard.press('Escape');
  await page.keyboard.press('Tab');
  assert.notEqual(await page.evaluate(() => document.activeElement.id), 'source');
  assert.deepEqual(problems, []);
  await context.close();
});

test('the playground shows an error at its line and a tampered run', playground, async () => {
  const { context, page, problems } = await opened({ path: 'playground.html#schnorr' });
  assert.equal(await page.inputValue('#start'), 'schnorr');
  await page.click('label[for=c-run]');
  await page.selectOption('#message', 's');
  await page.click('label[for=f-a]');
  await page.click('#go');
  await page.waitForSelector('.answer .says', { timeout: 120_000 });
  assert.equal(await page.locator('.answer .says strong').innerText(), 'FAIL');
  assert.match(await page.locator('.asked').innerText(), /^milkybar run schnorr\.mb --tamper s --seed 0x[0-9a-f]{64}$/);
  assert.equal(await page.locator('.lane.is-altered .plate span:last-child').innerText(), 'TAMPERED');
  assert.equal(await page.locator('.diagnostics .where').first().innerText(), 'Line 37');
  assert.equal(await page.locator('.gutter .flagged').innerText(), '37');
  await page.fill('#source', 'fn f(a: u8) -> u8 { return <b>; }\n');
  await page.click('label[for=c-check]');
  await page.click('#go');
  await page.waitForSelector('.stages');
  assert.ok((await page.locator('.diagnostics li').count()) >= 1);
  assert.equal(await page.locator('.answer b').count(), 0, 'text of the tool is never read as HTML');
  await page.click('.diagnostics .where');
  assert.equal(await page.evaluate(() => document.activeElement.id), 'source');
  assert.deepEqual(problems, []);
  await context.close();
});

test('a run in the playground can be stopped and then decides nothing', playground, async () => {
  const { context, page } = await opened({ path: 'playground.html#schnorr' });
  await page.click('#go');
  await page.waitForFunction(() => /is running/.test(document.getElementById('progress-text').textContent));
  await page.click('#stop');
  await page.waitForSelector('.ended');
  assert.equal(await page.locator('.ended').innerText(), 'You stopped the run. It decided nothing.');
  assert.equal(await page.locator('.goal').count(), 0);
  await context.close();
});
