import { execFileSync } from 'node:child_process';
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { expect, test, type Page } from '@playwright/test';

const dir = resolve(`../target/gui/test-code-${process.env['TEST_WORKER_INDEX'] ?? 'list'}`), fixture = () => JSON.parse(readFileSync('fixtures/schnorr_path.json', 'utf8'));
async function open(tab: Page, name: string, trace: unknown) {
  mkdirSync(dir, { recursive: true });
  const json = join(dir, `${name}.json`), html = join(dir, `${name}.html`), wrong: string[] = [];
  writeFileSync(json, JSON.stringify(trace));
  execFileSync(process.execPath, ['build.mjs', json, html]);
  tab.on('pageerror', e => wrong.push(e.message));
  tab.on('console', m => { if (m.type() === 'error') wrong.push(m.text()); });
  await tab.goto(pathToFileURL(html).href);
  await expect(tab.locator('.msgs')).toBeVisible();
  await tab.keyboard.press('2');
  await expect(tab.locator('.code')).toBeVisible();
  return wrong;
}
const seen = (tab: Page, inner: string, outer: string) => tab.evaluate(([a, b]) => {
  const el = document.querySelector(a!), box = document.querySelector(b!)!.getBoundingClientRect(), r = el?.getBoundingClientRect();
  return !!r && r.top >= box.top - 1 && r.bottom <= box.bottom + 1;
}, [inner, outer]);

for (const height of [900, 700]) test(`the line and the instruction of every step are in view, ${height} px high`, async ({ page: tab }) => {
  await tab.setViewportSize({ width: 1440, height });
  const wrong = await open(tab, 'steps', fixture());
  await tab.keyboard.press('Home');
  await tab.getByRole('button', { name: 'Operation', exact: true }).click();
  let steps = 0;
  for (; steps < 60; steps++) {
    await tab.keyboard.press('ArrowRight');
    if ((await tab.locator('.pos').innerText()).includes('instructions')) break;
    expect(await seen(tab, '.sl.cur', '.src'), `line at step ${steps}`).toBe(true);
    expect(await seen(tab, '.ir.cur', '.list'), `instruction at step ${steps}`).toBe(true);
  }
  expect(steps).toBeGreaterThan(8);
  expect(wrong).toEqual([]);
});

test('the stack, its names and its differences show at a point multiplication', async ({ page: tab }) => {
  await open(tab, 'stack', fixture());
  await tab.keyboard.press('g');
  await tab.keyboard.type('ec_smul');
  await tab.keyboard.press('Enter');
  await expect(tab.locator('.find [role=status]')).toHaveText('1 of 2');
  await expect(tab.locator('.insp .opname')).toContainText('EC_SMUL');
  await expect(tab.locator('.insp .sw.take')).toHaveCount(4);
  await expect(tab.locator('.insp .sw.take').nth(1)).toContainText('→ s′');
  await expect(tab.locator('.insp .sw.take').nth(3)).toContainText('Ristretto255 field');
  await expect(tab.locator('.tseg.on .lb')).toHaveText('verify');
  await expect(tab.locator('.blk.on')).toHaveText('s′·G');
  await expect(tab.locator('.insp .sw.take').nth(1)).toContainText('≠');
  // The call before it, whose last argument is s.
  await tab.locator('#find').fill('622e');
  await tab.keyboard.press('Enter');
  await expect(tab.locator('.insp .opname')).toContainText('CALL');
  await expect(tab.locator('.insp .sw').filter({ has: tab.locator('.ink-s') })).toContainText('≠');
});

test('the instructions speak to a reader', async ({ page: tab }) => {
  await open(tab, 'words', fixture());
  const list = tab.locator('.list');
  await expect(list).toContainText('all ones');
  await expect(list).toContainText('→ true');
  await expect(list).toContainText('back to the entry');
  await expect(tab.locator('.code')).not.toContainText('<entry');
  await tab.keyboard.press('3');
  await expect(tab.locator('.view table')).toBeVisible();
});

test('on a phone the panes keep their height, so only visible rows exist', async ({ page: tab }) => {
  await open(tab, 'phone', fixture());
  await tab.setViewportSize({ width: 390, height: 844 });
  await expect.poll(() => tab.locator('.list').evaluate(el => el.clientHeight)).toBeLessThan(400);
  expect(await tab.locator('.list .ir').count()).toBeLessThan(60);
  await expect.poll(() => seen(tab, '.ir.cur', '.list')).toBe(true);
  await expect.poll(() => tab.evaluate(() => document.documentElement.scrollWidth - innerWidth)).toBeLessThanOrEqual(0);
});

test('100,000 instructions step, play, search and scroll without a stutter', async ({ page: tab, browserName }) => {
  const trace = fixture(), SIZE = 100_000, detail = trace.runs[trace.cases.at(-1).run].sessions[0].entries.at(-1).detail, code = trace.codes[detail.code], path = JSON.parse(trace.paths[detail.path]);
  // A loop: push, push, add, pop.
  const op = (name: string, kind: string, pops: number, gives: number) => code.operations.push({ name, kind, pops, gives, gas: 3 }) - 1, first = code.pc.length;
  [op('PUSH1', 'push', 0, 0), op('PUSH1', 'push', 0, 0), op('XADD', 'arithmetic', 2, 1), op('POP', 'other', 1, 0)].forEach((o, n) => { code.pc.push(90_000 + n); code.op.push(o); code.arg.push(n < 2 ? n : 0); code.of.push(0); code.at.push(0); });
  path.runs = Array.from({ length: SIZE / 4 }, () => [first, 4]).flat();
  path.results = Array(SIZE / 4).fill(1);
  path.marks = Array.from({ length: Math.ceil(SIZE / 4096) }, (_, n) => ({ at: n * 4096, results: n * 1024, frames: [[]] }));
  path.blocks = [{ ...path.blocks.find((b: { kind: string }) => b.kind === 'compute'), ran: SIZE, kept: SIZE }];
  path.writes = []; path.extra = [];
  trace.paths[detail.path] = JSON.stringify(path);
  detail.against = null;
  const frames = async (name: string, data: unknown, found: string) => {
    await open(tab, name, data);
    await tab.getByRole('button', { name: 'Instruction', exact: true }).click();
    expect(await tab.locator('.list .ir').count()).toBeLessThan(80);
    await tab.evaluate(() => {
      const w = window as unknown as { slow: number[] };
      w.slow = [];
      let last = performance.now();
      const frame = (now: number) => { w.slow.push(now - last); last = now; requestAnimationFrame(frame); };
      requestAnimationFrame(frame);
    });
    for (let n = 0; n < 60; n++) await tab.keyboard.press(n % 3 ? 'ArrowRight' : 'ArrowLeft');
    await tab.locator('.list').evaluate(async el => { for (let n = 0; n < 60; n++) { el.scrollTop = el.scrollHeight * n / 60; await new Promise(requestAnimationFrame); } });
    await tab.keyboard.press('g');
    await tab.keyboard.type('add');
    for (let n = 0; n < 10; n++) await tab.keyboard.press('Enter');
    await expect(tab.locator('.find [role=status]')).toContainText(found);
    const all = await tab.evaluate(() => (window as unknown as { slow: number[] }).slow.toSorted((a, b) => a - b)), usual = all[Math.floor(all.length * .95)]!, worst = all.at(-1)!;
    console.log(`${browserName}, ${name}: 95% of ${all.length} frames within ${usual.toFixed(0)} ms, the slowest ${worst.toFixed(0)} ms`);
    return { usual, worst };
  };
  // Size must not cost anything in any browser. How fast the page is by itself, Chromium tells: WebKit draws in software on CI.
  const small = await frames('small', fixture(), 'of'), large = await frames('large', trace, 'of 25,000');
  expect(large.usual).toBeLessThan(Math.max(34, small.usual * 1.5));
  expect(large.worst).toBeLessThan(Math.max(200, small.worst * 2));
  if (browserName === 'chromium') {
    expect(large.usual).toBeLessThan(34);
    expect(large.worst).toBeLessThan(200);
  }
});

test('an export without paths says so in the code view', async ({ page: tab }) => {
  const wrong = await open(tab, 'left-out', JSON.parse(readFileSync('fixtures/signed_dh.json', 'utf8')));
  await expect(tab.locator('.list')).toContainText('This file leaves out what ran.');
  await expect(tab.getByRole('button', { name: 'Instruction', exact: true })).toBeDisabled();
  expect(wrong).toEqual([]);
});
