import assert from 'node:assert/strict';
import { existsSync, readFileSync, readdirSync, statSync } from 'node:fs';
import { createRequire } from 'node:module';
import { dirname, join, resolve } from 'node:path';
import { after, before, test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { POLICY, serve } from '../serve.js';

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
    for (let at = node; at; at = at.parentElement) {
      if (Number(getComputedStyle(at).opacity) < 1) problems.push(`dimmed by opacity: ${name(node)}`);
    }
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

test('the chart keeps its controls in place and its parts apart', { skip: !built }, async () => {
  const apart = (page) =>
    page.evaluate(() => {
      const box = (node) => node.getBoundingClientRect();
      const meet = (a, b) => a.left < b.right - 1 && b.left < a.right - 1 && a.top < b.bottom - 1 && b.top < a.bottom - 1;
      const shown = (node) => node.checkVisibility({ visibilityProperty: true }) && box(node).width > 0;
      const parts = [...document.querySelectorAll('.lane .end b, .lane .end code, .lane .tap, .lane .tap-scan, .role')].filter(shown);
      const clashes = [];
      parts.forEach((a, index) => {
        for (const b of parts.slice(index + 1)) {
          if (!a.contains(b) && !b.contains(a) && meet(box(a), box(b))) clashes.push(`${a.outerHTML.slice(0, 60)} over ${b.outerHTML.slice(0, 60)}`);
        }
      });
      for (const pill of [...document.querySelectorAll('.tap-scan, .lane .end code')].filter(shown)) {
        if (pill.scrollWidth > pill.clientWidth + 1) clashes.push(`cut: ${pill.outerHTML.slice(0, 60)}`);
      }
      return clashes;
    });
  for (const width of [320, 360, 390, 700, 768, 1000, 1024, 1100, 1180, 1200, 1280, 1300, 1440]) {
    const { context, page } = await opened({ path: 'index.html', width });
    const top = () => page.evaluate(() => document.querySelector('label[for=r-a]').getBoundingClientRect().top + window.scrollY);
    const before = await top();
    assert.deepEqual(await apart(page), [], `the honest run at ${width} px`);
    await page.click('label[for=r-a]');
    await page.click('label[for=s-a]');
    assert.equal(await top(), before, `the switches moved at ${width} px`);
    assert.deepEqual(await apart(page), [], `both altered at ${width} px`);
    await page.click('label[for=m-scan]');
    assert.deepEqual(await apart(page), [], `the scan at ${width} px`);
    await context.close();
  }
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
  assert.notEqual(await page.evaluate(() => document.activeElement.id), 'q', 'no key without a modifier moves the focus');
  await page.focus('#q');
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
  await page.keyboard.press('Tab');
  assert.ok(await page.locator('#q-list').isHidden(), 'the results close when the focus leaves the search');
  await page.focus('#q');
  await page.keyboard.press('ArrowDown');
  await page.keyboard.press('ArrowDown');
  await Promise.all([page.waitForNavigation(), page.keyboard.press('Enter')]);
  assert.match(page.url(), /\/docs\/[a-z/-]+\.html(#.*)?$/);
  assert.ok(await page.locator('h1').isVisible());
  assert.deepEqual(problems, []);
  await context.close();
});

test('a placeholder is whole in its field at every width', { skip: !built }, async () => {
  for (const path of ['docs/index.html', 'docs/library.html', 'playground.html']) {
    for (const width of WIDTHS) {
      const { context, page, problems } = await opened({ width, path });
      const cut = await page.evaluate(() => {
        const pen = document.createElement('canvas').getContext('2d');
        return [...document.querySelectorAll('input[placeholder], textarea[placeholder]')]
          .filter((field) => field.getClientRects().length > 0)
          .flatMap((field) => {
            const style = getComputedStyle(field, '::placeholder');
            const box = getComputedStyle(field);
            pen.font = `${style.fontWeight} ${style.fontSize} ${style.fontFamily}`;
            const room = field.clientWidth - parseFloat(box.paddingLeft) - parseFloat(box.paddingRight);
            const needed = Math.max(...field.placeholder.split('\n').map((line) => pen.measureText(line).width));
            return needed > room ? [`"${field.placeholder}" needs ${Math.ceil(needed)} px of ${Math.floor(room)}`] : [];
          });
      });
      assert.deepEqual(cut, [], `${path} at ${width} px`);
      assert.deepEqual(problems, []);
      await context.close();
    }
  }
});

test('a code block of the documentation can be copied', { skip: !built }, async () => {
  const { context, page } = await opened({ path: 'docs/tutorials/first-program.html' });
  await context.grantPermissions(['clipboard-read', 'clipboard-write']);
  await page.click('figure.code[data-language=console] .copy');
  assert.equal(await page.evaluate(() => navigator.clipboard.readText()), 'milkybar test approval.mb');
  await context.close();
});

const playground = { skip: built && hasEngine ? false : 'the site has no engine' };
const HELD = readFileSync(join(here, '../../examples/heldout/q10_challenge_resp_auth.mb'), 'utf8');
const CLAIMS = /proved secure|proven secure|guarantee/i;
const ready = (page) => page.waitForFunction(() => document.getElementById('status').textContent === 'The tool is ready.');

test('the playground finds the attack and draws it', playground, async () => {
  const { context, page, problems } = await opened({ path: 'playground.html' });
  assert.match(await page.locator('#idle').innerText(), /^No answer yet\.\s+scan answers each goal/);
  await page.focus('#go');
  await page.keyboard.press('Enter');
  assert.equal(await page.evaluate(() => document.activeElement.id), 'go', 'Ask keeps the focus while the tool runs');
  await page.waitForSelector('.goal', { timeout: 120_000 });
  assert.equal(await page.evaluate(() => document.activeElement.id), 'go', 'Ask keeps the focus after the answer');
  assert.ok(await page.locator('#idle').isHidden());
  assert.equal(await page.locator('.goal .word').innerText(), 'VIOLATED');
  assert.match(await page.locator('.goal .replay').innerText(), /^Replayed on the VM: confirmed\./);
  assert.deepEqual(await page.locator('.goal .plate span:last-child').allInnerTexts(), ["DERIVED R' = -7*X", 'ATTACKER-CHOSEN zero/identity']);
  assert.match(await page.locator('.goal .derived').innerText(), /^The attacker computes /);
  assert.match(await page.locator('.answer-h .exit').innerText(), /^exit 2: at least one goal is VIOLATED/);
  assert.match(await page.locator('.plain pre').textContent(), /line 27: soundness Verifier accepts => knows Prover\.x {2}VIOLATED/);
  assert.match(await page.locator('#status').innerText(), /^milkybar scan ended with exit 2\. VIOLATED\.$/);
  const values = await page.locator('.draws').first().locator('dd').allTextContents();
  assert.equal(values.length, 4);
  for (const value of values) assert.match(value, /^[0-9a-f]{64}$/, 'the whole values of the wire can be read');
  assert.ok(await page.locator('#stale').isHidden());
  assert.ok(await page.locator('#reset').isHidden());
  await page.focus('#source');
  await page.evaluate(() => document.getElementById('source').setSelectionRange(0, 0));
  await page.keyboard.press('Tab');
  assert.ok((await page.inputValue('#source')).startsWith('    //'));
  assert.ok(await page.locator('#stale').isVisible());
  assert.deepEqual(await page.evaluate(audit), [], 'an old answer keeps its contrast');
  await page.click('label[for=c-run]');
  await page.click('#reset');
  assert.ok((await page.inputValue('#source')).startsWith('// Broken'));
  assert.ok(await page.isChecked('#c-run'), 'undoing the changes keeps the command');
  await page.keyboard.press('Control+z');
  assert.ok((await page.inputValue('#source')).startsWith('    //'), 'the editor can undo the undoing');
  await page.selectOption('#start', 'quota');
  assert.equal(await page.locator('.goal').count(), 0, 'the answer of another file is not shown');
  assert.ok(await page.locator('#idle').isVisible());
  await page.selectOption('#start', 'no-challenge');
  assert.equal(await page.locator('.goal .word').innerText(), 'VIOLATED');
  await page.focus('#source');
  await page.keyboard.press('Escape');
  await page.keyboard.press('Tab');
  assert.notEqual(await page.evaluate(() => document.activeElement.id), 'source');
  const seed = await page.locator('#seed').innerText();
  await page.click('label[for=c-scan]');
  await page.click('#reseed');
  assert.notEqual(await page.locator('#seed').innerText(), seed, 'a new seed can be seen');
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
  assert.deepEqual(await page.locator('.stages li').allTextContents(), ['executefailed'], 'a run names only the stage that failed');
  assert.match(await page.locator('.left').innerText(), /^Not checked: the goals secrecy Prover\.x, soundness .* run gives no verdict on a goal\./);
  await page.fill('#source', 'fn f(a: u8) -> u8 { return <b>; }\n');
  await page.click('label[for=c-check]');
  await page.click('#go');
  await page.waitForSelector('.stages');
  assert.ok((await page.locator('.diagnostics li').count()) >= 1);
  await page.click('.diagnostics .where');
  assert.equal(await page.evaluate(() => document.activeElement.id), 'source');
  assert.deepEqual(problems, []);
  await context.close();
});

const MARKUP = '<img src=x onerror=alert(1)><script>document.title = 1</script>';
const markupIn = (page) => page.evaluate(() => document.querySelectorAll('#answer :is(img, script, iframe, object, embed, link, style, [onerror])').length);

test('text that the tool repeats from a hostile file is shown as text', playground, async () => {
  const { context, page, problems } = await opened({ path: 'playground.html#quota' });
  await page.fill('#source', `import "${MARKUP}.mb" as x;\n`);
  await page.click('label[for=c-check]');
  await page.click('#go');
  await page.waitForSelector('.diagnostics', { timeout: 120_000 });
  assert.ok((await page.locator('.diagnostics .d-text').innerText()).includes(MARKUP), 'the import path is shown as the tool printed it');
  assert.ok((await page.locator('.plain pre').innerText()).includes(MARKUP));
  assert.equal(await markupIn(page), 0, 'an import path became an element');
  await page.fill('#source', `test "${MARKUP}" { assert false; }\n`);
  await page.click('label[for=c-test]');
  await page.click('#go');
  await page.waitForSelector('.tests', { timeout: 120_000 });
  assert.deepEqual(await page.locator('.tests li').evaluateAll((items) => items.map((item) => [...item.children].map((part) => part.textContent))), [['FAIL', MARKUP, 'the assertion is false']]);
  assert.equal(await markupIn(page), 0, 'a test name became an element');
  assert.notEqual(await page.title(), '1');
  assert.deepEqual(problems, []);
  await context.close();
});

test('two goals on one line keep their own verdict, bounds and evidence', playground, async () => {
  const { context, page, problems } = await opened({ path: 'playground.html#diffie-hellman' });
  const source = await page.inputValue('#source');
  const joined = source.replace(/(goal secrecy Alice\.shared_a;)\s+(goal secrecy Alice\.shared_a forward;)/, '$1 $2');
  assert.notEqual(joined, source);
  await page.fill('#source', joined);
  await page.click('#go');
  await page.waitForSelector('.goal.is-violated', { timeout: 240_000 });
  const printed = await page.locator('.plain pre').innerText();
  const gas = [...printed.matchAll(/gas=(\d+)\)/g)].map(([, units]) => units);
  const lines = [...printed.matchAll(/^ {2}line (\d+): /gm)].map(([, line]) => line);
  assert.equal(lines.length, 2);
  assert.equal(lines[0], lines[1], 'both goals stand on one line');
  const goals = await page.locator('.goal').evaluateAll((items) =>
    items.map((item) => ({
      replay: item.querySelector('.replay')?.textContent ?? '',
      label: item.querySelector('.lane:last-child .plate span:last-child').textContent,
      altered: item.querySelector('.lane:last-child').classList.contains('is-altered'),
      values: [...item.querySelectorAll('.draws dd')].slice(2, 4).map((value) => value.textContent),
    })),
  );
  assert.deepEqual(goals.map(({ replay }) => replay.match(/gas (\d+)$/)?.[1]), gas, 'each goal has the replay that the tool printed for it');
  assert.deepEqual(goals.map(({ label, altered }) => [label, altered]), [['ATTACKER-CHOSEN value', true], ['honest', false]]);
  assert.notEqual(goals[0].values[0], goals[0].values[1], 'the changed message has two values');
  assert.equal(goals[1].values[0], goals[1].values[1], 'the honest message has one');

  await page.fill('#source', HELD);
  await page.click('#go');
  await page.waitForSelector('.goal.is-holds', { timeout: 240_000 });
  assert.equal(await page.locator('.goal').count(), 2);
  for (const goal of await page.locator('.goal.is-holds').all()) {
    assert.match(await goal.locator('.reason').first().innerText(), /^no attack found within bounds: 1 session\(s\)/);
    assert.equal(await goal.locator('.assumes').innerText(), 'It assumes: independent random draws of at least 128 bits are uniform and unguessable');
    assert.equal(await goal.locator('.reach').innerText(), 'It holds within these bounds, or by this rule, and no further.');
    assert.equal(await goal.locator('.replay, .wires').count(), 0);
  }
  assert.doesNotMatch(await page.locator('main').innerText(), CLAIMS);
  assert.deepEqual(problems, []);
  await context.close();
});

test('a position in a library module is named with its file and marks nothing in the editor', playground, async () => {
  const { context, page, problems } = await opened({ path: 'playground.html#quota' });
  const lines = [
    'import "std/binary.mb" as binary;',
    '',
    'test "divides (by zero)" {',
    '    let a: binary::Binary<283> = binary::Binary::reduce(3u8);',
    '    let z: binary::Binary<283> = binary::Binary::reduce(0u8);',
    '    assert(a / z == a);',
    '}',
    'test "adds (mod 256)" { assert(1u8 + 1u8 == 2u8); }',
  ];
  await page.fill('#source', `${lines.join('\n')}\n`);
  await page.click('#go');
  await page.waitForSelector('.tests', { timeout: 120_000 });
  const printed = await page.locator('.plain pre').innerText();
  const [, path, line] = printed.match(/stopped here \((std\/[\w/.]+):(\d+):\d+\)/);
  assert.equal(await page.locator('.d-note').innerText(), `the implementation of the operator stopped here, ${path}, line ${line}`);
  assert.equal(await page.locator('.d-note button').count(), 0, 'no button leads to a line of another file');
  assert.equal(await page.locator('.d-head .where').innerText(), 'Line 6');
  assert.deepEqual(await page.locator('.gutter .flagged').allInnerTexts(), ['6']);
  assert.deepEqual(await page.locator('.tests .t-name').allInnerTexts(), ['divides (by zero)', 'adds (mod 256)']);
  assert.match(await page.locator('.tests li').last().innerText(), /gas \d+$/);
  assert.deepEqual(problems, []);
  await context.close();
});

test('the playground says what a test left unevaluated, and evaluates it when asked', playground, async () => {
  const { context, page, problems } = await opened({ path: 'playground.html#quota' });
  const source = await page.inputValue('#source');
  assert.match(source, /ensures result == \(used < 2\)/);
  await page.fill('#source', source.replace('ensures result == (used < 2)', 'ensures result == (used < 1)'));
  await page.click('#go');
  await page.waitForSelector('.tests', { timeout: 120_000 });
  assert.match(await page.locator('.left').innerText(), /^Not evaluated: the contract of available\./);
  await page.check('#contracts');
  await page.click('#go');
  await page.waitForFunction(() => /--contracts/.test(document.querySelector('.asked')?.textContent ?? ''), null, { timeout: 120_000 });
  assert.match(await page.locator('.answer-h .exit').innerText(), /^exit 1: an error/);
  assert.equal(await page.locator('.left').count(), 0);
  await page.click('label[for=c-check]');
  await page.click('#go');
  await page.waitForFunction(() => /^milkybar check/.test(document.querySelector('.asked')?.textContent ?? ''), null, { timeout: 120_000 });
  assert.match(await page.locator('.left').innerText(), /Not checked: the property limit\..*Not evaluated: the contract of available\./s);
  assert.deepEqual(problems, []);
  await context.close();
});

test('the playground shows a verification over all roles and a derivation apart from the trace', playground, async () => {
  const { context, page, problems } = await opened({ path: 'playground.html#diffie-hellman' });
  await page.click('label[for=c-run]');
  await page.click('#go');
  await page.waitForSelector('.answer .says', { timeout: 120_000 });
  assert.equal(await page.locator('.answer .says').textContent(), 'verify: PASS');
  await page.selectOption('#start', 'schnorr');
  await page.click('#go');
  await page.waitForSelector('.goal.is-violated', { timeout: 240_000 });
  const violated = page.locator('.goal.is-violated');
  assert.match(await violated.locator('.derived').innerText(), /^The tool also printed an attacker derivation, which the messages above do not show: /);
  assert.ok(
    await violated.evaluate((goal) => Boolean(goal.querySelector('.wires').compareDocumentPosition(goal.querySelector('.derived')) & Node.DOCUMENT_POSITION_FOLLOWING)),
    'the derivation follows the messages',
  );
  assert.deepEqual(problems, []);
  await context.close();
});

test('a run in the playground can be stopped and then decides nothing', playground, async () => {
  const { context, page } = await opened({ path: 'playground.html#schnorr' });
  await page.click('#go');
  await page.waitForFunction(() => /is running/.test(document.getElementById('progress-text').textContent));
  await page.focus('#stop');
  await page.keyboard.press('Enter');
  await page.waitForSelector('.ended');
  assert.equal(await page.locator('.ended').innerText(), 'You stopped the run. It decided nothing.');
  assert.equal(await page.locator('.goal').count(), 0);
  assert.equal(await page.evaluate(() => document.activeElement.id), 'go', 'the focus moves from Stop to Ask');
  await context.close();
});

test('Stop works while the tool is still on its way', playground, async () => {
  const context = await browser.newContext({ viewport: { width: 390, height: 844 } });
  const page = await context.newPage();
  let release;
  const held = new Promise((resolve) => {
    release = resolve;
  });
  await page.route(/milkybar\.wasm\.gz/, async (route) => {
    await held;
    await route.continue();
  });
  await page.goto(`${origin}${PREFIX}playground.html`);
  await page.click('#go');
  await page.click('#stop');
  await page.waitForFunction(() => document.getElementById('stop').hidden);
  assert.equal(await page.locator('#status').innerText(), 'You stopped before the tool had loaded. Nothing ran.');
  assert.equal(await page.getAttribute('#go', 'aria-disabled'), null);
  release();
  await ready(page);
  assert.equal(await page.locator('.answer-h').count(), 0, 'nothing runs after the stop');
  await context.close();
});

test('a tool that cannot be loaded is reported beside the button, and Ask tries again', playground, async () => {
  const context = await browser.newContext({ viewport: { width: 390, height: 844 } });
  const page = await context.newPage();
  let broken = true;
  await page.route(/engine\/(milkybar\.wasm\.gz|parts\/)/, (route) => (broken ? route.fulfill({ status: 503, body: 'no' }) : route.continue()));
  await page.goto(`${origin}${PREFIX}playground.html`);
  await page.waitForSelector('#refused:not([hidden])');
  await page.click('#go');
  await page.waitForFunction(() => document.getElementById('stop').hidden && !document.getElementById('refused').hidden);
  assert.match(await page.locator('#refused p').first().innerText(), /^The tool could not be downloaded\. Press Ask to try again\.$/);
  const seen = await page.evaluate(() => {
    const { top, bottom } = document.getElementById('refused').getBoundingClientRect();
    return top >= 0 && bottom <= window.innerHeight;
  });
  assert.ok(seen, 'the message is on the screen of a phone after Ask');
  broken = false;
  await page.click('#go');
  await page.waitForSelector('.goal', { timeout: 120_000 });
  assert.ok(await page.locator('#refused').isHidden());
  await context.close();
});

test('the editor keeps its text under the caret with scrollbars that take room', playground, async () => {
  const { chromium } = createRequire(import.meta.url)('playwright');
  const other = await chromium.launch({ ignoreDefaultArgs: ['--hide-scrollbars'] });
  try {
    const page = await other.newPage({ viewport: { width: 1366, height: 500 } });
    await page.goto(`${origin}${PREFIX}playground.html#schnorr`);
    await page.focus('#source');
    await page.keyboard.press('Control+End');
    const lines = await page.evaluate(() => {
      const area = document.getElementById('source');
      area.scrollLeft = 40;
      area.dispatchEvent(new Event('scroll'));
      const top = (node) => node.getBoundingClientRect().top;
      const style = getComputedStyle(area);
      const last = document.getElementById('gutter').lastElementChild;
      const count = area.value.split('\n').length;
      const paint = document.getElementById('paint').getBoundingClientRect();
      return {
        scrolled: area.scrollTop,
        number: top(last),
        text: top(area) + parseFloat(style.paddingTop) + (count - 1) * parseFloat(style.lineHeight) - area.scrollTop,
        painted: paint.bottom - parseFloat(style.paddingBottom) - parseFloat(style.lineHeight),
        left: paint.left - area.getBoundingClientRect().left + area.scrollLeft,
      };
    });
    assert.ok(lines.scrolled > 0);
    assert.ok(Math.abs(lines.number - lines.text) < 1, `the number of the last line is ${lines.number - lines.text} px off`);
    assert.ok(Math.abs(lines.painted - lines.text) < 1, `the paint of the last line is ${lines.painted - lines.text} px off`);
    assert.equal(lines.left, 0, 'the paint follows the text sideways');
  } finally {
    await other.close();
  }
});

const FRAMED = "default-src 'none'; script-src 'self' 'unsafe-inline' 'wasm-unsafe-eval'; style-src 'self'; img-src 'self' data: blob:; font-src 'self'; connect-src 'self'; worker-src 'self' blob:";

async function framed(policy, path) {
  const started = await serve({ folder, prefix: PREFIX, policy });
  const context = await browser.newContext({ viewport: { width: 1200, height: 900 } });
  const page = await context.newPage();
  const errors = [];
  page.on('pageerror', (error) => errors.push(error.message));
  await page.route('**/outer.html', (route) =>
    route.fulfill({
      contentType: 'text/html',
      body: `<!doctype html><title>outer</title><iframe sandbox="allow-scripts" width="1100" height="800" src="http://127.0.0.1:${started.port}${PREFIX}${path}"></iframe>`,
    }),
  );
  await page.goto(`http://127.0.0.1:${started.port}/outer.html`);
  const frame = page.frames().find((entry) => entry !== page.mainFrame());
  await frame.waitForLoadState('load');
  return { frame, errors, close: () => context.close().then(() => started.server.close()) };
}

for (const [name, policy] of [['the policy of the README', POLICY], ['a policy with inline scripts and blob workers', FRAMED]]) {
  test(`the playground scans in a sandboxed frame without an origin under ${name}`, playground, async () => {
    const { frame, errors, close } = await framed(policy, 'playground.html');
    assert.equal(await frame.evaluate(() => window.origin), 'null');
    await frame.click('#go');
    await frame.waitForSelector('.goal', { timeout: 180_000 });
    assert.equal(await frame.locator('.goal .word').innerText(), 'VIOLATED');
    assert.ok(await frame.locator('#refused').isHidden());
    assert.deepEqual(errors, []);
    await close();
  });
}

test('a frame whose policy forbids WebAssembly says so in a sentence', playground, async () => {
  const { frame, close } = await framed(FRAMED.replace(" 'wasm-unsafe-eval'", ''), 'playground.html');
  await frame.waitForSelector('#refused:not([hidden])', { timeout: 120_000 });
  assert.match(await frame.locator('#refused p').first().innerText(), /^The browser refused to run the tool on this page\. .* Open the playground in a tab of its own\.$/);
  assert.match(await frame.locator('.said-more p').textContent(), /[a-z0-9)'"]\.$/);
  assert.doesNotMatch(await frame.locator('.said-more p').textContent(), /\.\.$|\., /);
  assert.ok((await frame.inputValue('#source')).length > 100, 'the programs can still be read');
  await close();
});

test('the pages read in a sandboxed frame without an origin', { skip: !built }, async () => {
  for (const path of ['index.html', 'docs/tutorials/first-program.html']) {
    const { frame, errors, close } = await framed(FRAMED, path);
    assert.ok(await frame.locator('h1').isVisible());
    assert.deepEqual(errors, []);
    await close();
  }
});
