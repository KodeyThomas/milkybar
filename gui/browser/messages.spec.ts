import { readFileSync } from 'node:fs';
import { expect, test, type Page } from '@playwright/test';
import { given, make, names, open } from './pages.ts';

/** Values that are not where the page shows their role: under its name, or with its name in them. */
const misplaced = (tab: Page) => tab.locator('.grid').evaluate(grid => {
  const box = (el: Element) => { const r = document.createRange(); r.selectNodeContents(el); return r.getBoundingClientRect(); }, middle = (el: Element) => (box(el).left + box(el).right) / 2;
  const { left, right } = grid.getBoundingClientRect(), half = (x: number) => x < (left + right) / 2 ? 'left' : 'right', lanes = [...grid.querySelectorAll('.lane:not(.mid)')].filter(l => l.textContent);
  return [...grid.querySelectorAll<HTMLElement>('.val')].flatMap(v => {
    const [role, name] = v.dataset['value']!.split(' '), who = v.querySelector('.who'), hex = v.querySelector('.hex')!;
    const near = lanes.reduce((a, b) => Math.abs(middle(a) - middle(v)) <= Math.abs(middle(b) - middle(v)) ? a : b), at = who ? box(who).width > 0 && who.textContent : grid.classList.contains('columns') ? near.textContent : lanes.find(l => half(middle(l)) === half(middle(v)))!.textContent;
    return [...at === role ? [] : [`${role} ${name} is with ${at}`], ...hex.scrollWidth > hex.clientWidth || box(v).right > right || box(v).left < left || (name!.length < 4 && v.querySelector('b')!.scrollWidth > v.querySelector('b')!.clientWidth + 1) ? [`${role} ${name} is cut`] : []];
  });
});

for (const name of names) test(`${name}: each value stands with its role at every width`, async ({ page }) => {
  await open(page, name);
  for (let width = 390; width <= 1500; width += 20) {
    await page.setViewportSize({ width, height: 900 });
    await expect.soft.poll(() => misplaced(page), { message: `at ${width}`, timeout: 1000 }).toEqual([]);
  }
});

test('with four roles each row names them', async ({ page }) => {
  test.skip(!!given, 'needs a trace made for it');
  const trace = JSON.parse(readFileSync('fixtures/musig_2of2.json', 'utf8'));
  trace.roles.push('Auditor');
  for (const run of trace.runs) for (const session of run.sessions) session.outcomes.push({ result: 'finished', message: null, span: null, reason: null });
  make('hostile_four', JSON.stringify(trace));
  await open(page, 'hostile_four');
  await expect(page.locator('.grid')).toHaveClass(/rows/);
  for (const width of [1440, 1100, 390]) {
    await page.setViewportSize({ width, height: 900 });
    await expect.poll(() => misplaced(page), `at ${width}`).toEqual([]);
  }
});

/** The part of a box that can be seen, from 0 to 1. A box larger than its view counts as seen if it fills that. */
const seen = (tab: Page, selector: string) => tab.locator(selector).first().evaluate(el => {
  const r = el.getBoundingClientRect(), dock = document.querySelector('.dock')!;
  let top = 0, bottom = innerHeight;
  for (let up = el.parentElement; up && up !== document.body; up = up.parentElement) if (getComputedStyle(up).overflowY !== 'visible') { const b = up.getBoundingClientRect(); top = Math.max(top, b.top); bottom = Math.min(bottom, b.bottom); }
  if (getComputedStyle(dock).position === 'sticky') bottom = Math.min(bottom, dock.getBoundingClientRect().top);
  return Math.max(0, Math.min(r.bottom, bottom) - Math.max(r.top, top)) / Math.min(r.height, bottom - top);
});

for (const name of names) test(`${name}: what a step does is in sight`, async ({ page }) => {
  await open(page, name);
  for (const [width, height] of [[1440, 900], [1280, 640], [390, 844]] as const) {
    await page.setViewportSize({ width, height });
    for (let n = 0, all = await page.locator('.side .row').count(); n < all; n++) {
      await page.keyboard.press('j');
      for (const key of ['f', 'Home', ...Array(12).fill('ArrowRight')]) {
        await page.keyboard.press(key);
        const where = await page.locator('.where').innerText(), check = /checks? .*line (\d+)/.exec(where)?.[1], message = /(?:receives|has) (\S+)$/.exec(where)?.[1] ?? /^(\S+) never arrives/.exec(where)?.[1];
        const what = check ? `[data-check="${check}"]` : message ? `[data-wire="${message}"]` : key === 'Home' ? '.lane:nth-child(2)' : null;
        if (what) expect.soft(await seen(page, what), `${await page.locator('.casename').innerText()}, ${where}, at ${width}`).toBeGreaterThan(.95);
      }
    }
  }
});

const titled = async (page: Page, title: string) => { await page.keyboard.press('/'); await page.keyboard.type(title); await page.keyboard.press('Enter'); await expect(page.locator('.casename')).toHaveText(title); };

test('a session that nobody touched is not shown as the attack', async ({ page }) => {
  await open(page, 'schnorr');
  const check = page.locator('.check'), session = (n: number) => page.getByRole('button', { name: `Session ${n}` }).click();
  await session(0);
  await expect(check.locator('.verdict')).toHaveClass(/bad/);
  await session(1);
  await expect(check.locator('.verdict')).toHaveClass(/ok/);
  await expect(check.locator('.because')).toHaveText('Nothing was changed in this session. The attack is in session 0.');
  await expect(check.locator('.chip')).toHaveCount(0);
  await expect(page.locator('.insp')).toContainText('Nothing in this session. The attack is in session 0.');
});

test('a phone opens the page at its top, and a larger window at the check that decides', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await open(page, 'schnorr');
  await expect(page.locator('.oc')).toBeInViewport();
  expect(await page.evaluate(() => scrollY)).toBe(0);
  await page.setViewportSize({ width: 1440, height: 700 });
  await page.reload();
  await expect.poll(() => seen(page, '.check')).toBeGreaterThan(.95);
});

test('an attack is compared with the same run without the attacker, and says if its values are its own', async ({ page }) => {
  await open(page, 'diffie_hellman');
  await titled(page, 'No message changed');
  await expect(page.locator('.insp')).toContainText('random values of its own');
  await expect(page.locator('.app')).not.toContainText(/(same as in|differs from) the honest run/);
  await titled(page, 'Add G to A');
  await expect(page.locator('.chip.differs').first()).toHaveText('different without the attacker');
  await expect(page.locator('.insp')).not.toContainText('random values of its own');
});

test('a value that is left out is not compared', async ({ page }) => {
  test.skip(!!given, 'needs a trace made for it');
  const trace = JSON.parse(readFileSync('fixtures/schnorr.json', 'utf8')), gone = { left_out: 'other_run' };
  for (const run of trace.runs.slice(1)) for (const session of run.sessions) {
    for (const x of session.transfers) { x.sent &&= gone; x.delivered &&= gone; }
    for (const e of [...run.setup, ...session.entries]) for (const b of e.binds) b.value = gone;
  }
  make('hostile_left_out', JSON.stringify(trace));
  await open(page, 'hostile_left_out');
  await expect(page.locator('.chip')).toHaveText(Array(4).fill('not compared'));
  await titled(page, 'Add 1 to s');
  await expect(page.locator('.because')).toHaveText('The values of this run are left out, so they are not compared.');
});
