import { execFileSync } from 'node:child_process';
import { mkdirSync } from 'node:fs';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { expect, test, type Page } from '@playwright/test';

async function open(tab: Page) {
  const dir = resolve(`../target/gui/test-speed-${process.env['TEST_WORKER_INDEX'] ?? 'list'}`), html = `${dir}/schnorr.html`;
  mkdirSync(dir, { recursive: true });
  execFileSync(process.execPath, ['build.mjs', 'fixtures/schnorr_path.json', html]);
  await tab.goto(pathToFileURL(html).href);
  await expect(tab.locator('.msgs')).toBeVisible();
}
const at = async (tab: Page) => Number((await tab.locator('.pos').innerText()).match(/[\d,]+/)![0].replaceAll(',', ''));

test('a step by key moves nothing but the keys', async ({ page: tab }) => {
  await open(tab);
  await tab.keyboard.press('Home');
  // The plates of the switches settle when the font arrives.
  await expect.poll(() => tab.evaluate(() => document.getAnimations().length)).toBe(0);
  for (let n = 0; n < 4; n++) {
    await tab.keyboard.press('ArrowRight');
    const moving = await tab.evaluate(() => document.getAnimations().filter(a => a.playState === 'running').map(a => ({ what: ((a.effect as KeyframeEffect).target as Element).tagName, ms: Number(a.effect!.getComputedTiming().duration) })));
    expect(moving.filter(m => !['KBD', 'BUTTON'].includes(m.what) || m.ms > 120)).toEqual([]);
  }
});

test('a held arrow speeds up, and stops when it is let go', async ({ page: tab }) => {
  await open(tab);
  await tab.keyboard.press('2');
  await tab.getByRole('button', { name: 'Instruction', exact: true }).click();
  await tab.keyboard.press('ArrowLeft');
  const start = await at(tab), down = () => tab.keyboard.down('ArrowLeft');
  await down();
  await down();
  await expect.poll(async () => start - await at(tab)).toBeGreaterThan(1_000);
  await tab.keyboard.up('ArrowLeft');
  const end = await at(tab);
  await tab.waitForTimeout(200);
  expect(await at(tab)).toBe(end);
});

test('x changes the speed of Play, and Play reaches the end faster', async ({ page: tab }) => {
  await open(tab);
  await tab.keyboard.press('x');
  await tab.keyboard.press('x');
  await expect(tab.locator('.speed')).toHaveText('4×');
  await tab.keyboard.press('Space');
  await expect(tab.locator('.prism .lb')).toHaveText('Pause');
  await expect(tab.locator('.prism .lb')).toHaveText('Play', { timeout: 3_000 });
  await tab.keyboard.press('x');
  await expect(tab.locator('.speed')).toHaveText('0.5×');
});
