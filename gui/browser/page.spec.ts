import { execFileSync } from 'node:child_process';
import { mkdirSync, readdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { expect, test, type Page } from '@playwright/test';

/** Pages that `milkybar debug` wrote, if PAGES names their directory, or else pages with the fixtures. */
const given = process.env['PAGES'], pages = resolve(given ?? `../target/gui/test-${process.env['TEST_WORKER_INDEX'] ?? 'list'}`);
const page = (name: string) => join(pages, `${name}.html`);
const make = (name: string, trace: string) => {
  mkdirSync(pages, { recursive: true });
  const json = join(pages, `${name}.json`);
  writeFileSync(json, trace);
  execFileSync(process.execPath, ['build.mjs', json, page(name)]);
};
if (!given) for (const name of ['schnorr', 'signed_dh']) make(name, readFileSync(`fixtures/${name}.json`, 'utf8'));
const names = readdirSync(pages).flatMap(f => f.endsWith('.html') && !f.startsWith('hostile') ? [f.slice(0, -5)] : []);

async function open(tab: Page, name: string) {
  const wrong: string[] = [], file = pathToFileURL(page(name)).href;
  tab.on('request', r => { if (r.url() !== file && !r.url().startsWith('data:')) wrong.push(r.url()); });
  tab.on('pageerror', e => wrong.push(e.message));
  tab.on('console', m => { if (m.type() === 'error' || m.type() === 'warning') wrong.push(m.text()); });
  await tab.goto(file);
  await expect(tab.locator('.msgs')).toBeVisible();
  return wrong;
}

for (const name of names) {
  test(`${name}: every case and step shows without an error or a request`, async ({ page: tab }) => {
    const wrong = await open(tab, name), cases = await tab.locator('.side .row').count();
    for (let n = 0; n < cases; n++) {
      await tab.locator('.side .row').nth(n).click();
      await expect(tab.locator('.casename')).toHaveText(await tab.locator('.side .row .grow').nth(n).innerText());
      await tab.keyboard.press('Home');
      await expect(tab.locator('.where')).toHaveText('Nothing has run yet');
      for (let step = 0; step < 40 && await tab.locator('.insp .cmd').count() === 0; step++) await tab.keyboard.press('ArrowRight');
      await expect(tab.locator('.insp .cmd')).toBeVisible();
      expect(await tab.locator('.app').innerText()).not.toMatch(/undefined|NaN|\[object/);
    }
    expect(wrong).toEqual([]);
  });

  test(`${name}: the plate of each switch fits its button`, async ({ page: tab }) => {
    await open(tab, name);
    const misfits = () => tab.locator('.seg').evaluateAll(all => all.flatMap(seg => {
      const button = seg.querySelector<HTMLElement>('[aria-pressed=true]')!, plate = getComputedStyle(seg, '::before');
      const off = [parseFloat(plate.width) - button.offsetWidth, new DOMMatrix(plate.transform).m41 - button.offsetLeft];
      return off.some(by => Math.abs(by) > 1) ? [`${button.textContent}: ${off.join(', ')}`] : [];
    }));
    await tab.evaluate(() => document.fonts.ready);
    await expect.poll(misfits, 'when the page opens').toEqual([]);
    for (let n = 0; n < await tab.locator('.side .row').count(); n++) {
      await tab.locator('.side .row').nth(n).click();
      await expect.poll(misfits, `case ${n}`).toEqual([]);
    }
    await tab.setViewportSize({ width: 390, height: 844 });
    await expect.poll(misfits, 'on a phone').toEqual([]);
  });

  for (const theme of ['dark', 'light']) test(`${name}: fits every width, ${theme}`, async ({ page: tab }) => {
    await open(tab, name);
    if (theme === 'light') await tab.keyboard.press('t');
    await expect(tab.locator('html')).toHaveAttribute('data-theme', theme);
    for (const [width, height] of [[1440, 900], [1100, 760], [900, 800], [760, 860], [390, 844]] as const) {
      await tab.setViewportSize({ width, height });
      await expect.poll(() => tab.evaluate(() => document.documentElement.scrollWidth - innerWidth), `at ${width}`).toBeLessThanOrEqual(0);
      const overlaps = await tab.locator('.grid .val:not(.off), .grid .mid').evaluateAll(all => {
        const boxes = all.map(el => el.getBoundingClientRect()).filter(b => b.width > 0);
        return boxes.some((a, i) => boxes.some((b, k) => k > i && a.left < b.right - 1 && b.left < a.right - 1 && a.top < b.bottom - 1 && b.top < a.bottom - 1));
      });
      expect(overlaps, `overlap at ${width}`).toBe(false);
    }
  });
}

test('the page works with the keyboard alone', async ({ page: tab }) => {
  await open(tab, 'schnorr');
  await tab.keyboard.press('/');
  await expect(tab.getByRole('combobox')).toBeFocused();
  await tab.keyboard.type('drop s');
  await tab.keyboard.press('Enter');
  await expect(tab.locator('.casename')).toHaveText('Drop s');
  await tab.keyboard.press('s');
  await expect(tab.locator('.casename')).toHaveText('Honest run');
  await tab.keyboard.press('r');
  await expect(tab.locator('.oc')).toHaveText('Change rejected');
  await tab.keyboard.press('?');
  await expect(tab.getByRole('dialog')).toBeFocused();
  await tab.keyboard.press('Escape');
  await expect(tab.getByRole('dialog')).toHaveCount(0);
});

test('space presses a button that was reached with Tab, and plays otherwise', async ({ page: tab }) => {
  await open(tab, 'schnorr');
  await tab.keyboard.press('Space');
  await expect(tab.locator('.prism .lb')).toHaveText('Pause');
  await tab.keyboard.press('Space');
  await tab.keyboard.press('Tab');
  await tab.keyboard.press('Space');
  await expect(tab.locator('.app')).toHaveClass(/noside/);
  await expect(tab.locator('.prism .lb')).toHaveText('Play');
});

test('nothing moves with reduced motion', async ({ page: tab }) => {
  await tab.emulateMedia({ reducedMotion: 'reduce' });
  await open(tab, 'schnorr');
  await tab.keyboard.press('Home');
  await tab.keyboard.press('ArrowRight');
  expect(await tab.evaluate(() => document.getAnimations().filter(a => a.playState === 'running').length)).toBe(0);
});

test('a secret is shown but not copied', async ({ page: tab }) => {
  await open(tab, 'schnorr');
  await expect(tab.locator('.secrets')).toContainText('This page holds the secrets of this run.');
  const secret = tab.locator('[data-value="Prover x"]');
  await expect(secret.locator('.hex')).toHaveText(/^[0-9a-f]{6}…[0-9a-f]{4}$/);
  await secret.click();
  await expect(tab.getByRole('status')).toHaveText('x is secret, so it is not copied');
});

test('text of a trace never becomes HTML', async ({ page: tab }) => {
  test.skip(!!given, 'needs a trace made for it');
  const trace = JSON.parse(readFileSync('fixtures/schnorr.json', 'utf8')), evil = '<img src=x onerror=alert(1)>', close = '</script><script>alert(1)</script><!--';
  trace.protocol = evil; trace.roles[0] = evil; trace.files[0].path = close; trace.goals[2].reason = `${evil}${close}`; trace.bindings[0].name = evil;
  make('hostile', JSON.stringify(trace));
  let asked = false;
  tab.on('dialog', d => { asked = true; void d.dismiss(); });
  expect(await open(tab, 'hostile')).toEqual([]);
  await expect(tab.locator('.insp')).toContainText(evil);
  expect([asked, await tab.locator('img').count(), await tab.locator('script').count()]).toEqual([false, 0, 2]);
});

test('a broken trace says so', async ({ page: tab }) => {
  test.skip(!!given, 'needs a trace made for it');
  make('hostile_broken', '{"version":"milkybar-debug-1"}');
  await tab.goto(pathToFileURL(page('hostile_broken')).href);
  await expect(tab.getByRole('alert')).toContainText('This page cannot show its trace.');
});
