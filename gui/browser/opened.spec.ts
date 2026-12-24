import { execFileSync } from 'node:child_process';
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { expect, test, type Page } from '@playwright/test';
import type { Trace } from '../src/trace/format.ts';

const pages = resolve(`../target/gui/opened-${process.env['TEST_WORKER_INDEX'] ?? 'list'}`);
async function open(tab: Page, name: string, trace: Trace, from: 'run' | 'file') {
  mkdirSync(pages, { recursive: true });
  const json = join(pages, `${name}.json`), html = join(pages, `${name}.html`);
  writeFileSync(json, JSON.stringify(trace));
  execFileSync(process.execPath, ['build.mjs', json, html, from]);
  await tab.goto(pathToFileURL(html).href);
  await expect(tab.locator('.msgs')).toBeVisible();
}
const schnorr = () => JSON.parse(readFileSync('fixtures/schnorr.json', 'utf8')) as Trace;

/** What `--out` leaves of a trace: only the values that the honest run sent. */
function exported(): Trace {
  const t = schnorr();
  t.secrets = false;
  for (const file of t.files) file.text = null;
  for (const goal of t.goals) { goal.reason = null; goal.derivation = []; }
  t.runs.forEach((run, n) => {
    for (const session of run.sessions) for (const x of session.transfers) {
      const why = { left_out: n ? 'other_run' : 'not_sent' } as const;
      if (n || !t.messages[x.message]!.alter) { x.sent &&= why; x.delivered &&= why; }
    }
    for (const entry of [...run.setup, ...run.sessions.flatMap(s => s.entries)]) {
      entry.instructions = entry.gas = null;
      for (const bind of entry.binds) bind.value = { left_out: t.bindings[bind.binding]!.secret ? 'secret' : 'not_sent' };
    }
  });
  return t;
}

const UNCHECKED = 'Milkybar did not check this file. To check a protocol, run milkybar scan on its source.';

for (const [width, height] of [[1440, 900], [900, 600], [390, 844]] as const) for (const [kind, trace, note] of [
  ['with', schnorr, 'This file holds the secrets of its runs.'], ['without', exported, 'This file leaves out secrets'],
] as const) test(`a file ${kind} secrets says on top what it is, at ${width}`, async ({ page: tab }) => {
  await tab.setViewportSize({ width, height });
  await open(tab, `${kind}_secrets`, trace(), 'file');
  await expect(tab.locator('.secrets')).toHaveCount(1);
  await expect(tab.locator('.secrets')).toContainText(UNCHECKED);
  await expect(tab.locator('.secrets')).toContainText(note);
  const [banner, app] = await Promise.all(['.secrets', '.app'].map(async part => (await tab.locator(part).boundingBox())!));
  expect(banner!.y).toBe(0);
  expect(app!.y).toBeGreaterThanOrEqual(banner!.height);
  if (width > 640 && height > 640) expect(app!.y + app!.height).toBeLessThanOrEqual(height + 1);
});

test('a run of this command keeps its note at the bottom, and is not called unchecked', async ({ page: tab }) => {
  await open(tab, 'run', schnorr(), 'run');
  await expect(tab.getByText('did not check')).toHaveCount(0);
  await expect(tab.locator('.secrets')).toContainText('This page holds the secrets of this run.');
  expect((await tab.locator('.secrets').boundingBox())!.y).toBeGreaterThan(800);
});

test('a file without secrets says once that they are left out', async ({ page: tab }) => {
  await open(tab, 'left_out', exported(), 'file');
  await expect(tab.getByText('This file leaves out secrets')).toHaveCount(1);
  await tab.locator('.side .row', { hasText: 'Honest run' }).click();
  await expect(tab.locator('[data-value="Prover x"] .hex')).toHaveText('secret, left out');
  await expect(tab.locator('[data-value="Prover R"] .hex')).toHaveText(/^[0-9a-f]{6}…[0-9a-f]{4}$/);
  await tab.locator('.side .row', { hasText: 'Drop s' }).click();
  await expect(tab.locator('[data-value="Prover R"] .hex')).toHaveText('left out');
});
