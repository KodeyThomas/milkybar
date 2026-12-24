import { readFileSync } from 'node:fs';
import { expect, test, type Page } from '@playwright/test';
import { given, make, names, open } from './pages.ts';

/** Values that are not where the page shows their role. */
const misplaced = (tab: Page) => tab.locator('.grid').evaluate(grid => {
  const middle = (el: Element) => { const r = document.createRange(); r.selectNodeContents(el); const b = r.getBoundingClientRect(); return (b.left + b.right) / 2; };
  const { left, right } = grid.getBoundingClientRect(), half = (x: number) => x < (left + right) / 2 ? 'left' : 'right', lanes = [...grid.querySelectorAll('.lane:not(.mid)')].filter(l => l.textContent);
  const wanted = new Map(lanes.map(l => [l.textContent, half(middle(l))]));
  return [...grid.querySelectorAll<HTMLElement>('.val')].flatMap(v => { const [role] = v.dataset['value']!.split(' '); return half(middle(v)) === wanted.get(role!) ? [] : [`${v.dataset['value']} is on the ${half(middle(v))}`]; });
});

for (const name of names.filter(n => n !== 'musig_2of2')) test(`${name}: each value stands under its role at every width`, async ({ page }) => {
  await open(page, name);
  for (let width = 390; width <= 1500; width += 20) {
    await page.setViewportSize({ width, height: 900 });
    expect.soft(await misplaced(page), `at ${width}`).toEqual([]);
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
