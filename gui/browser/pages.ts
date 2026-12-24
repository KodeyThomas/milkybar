import { execFileSync } from 'node:child_process';
import { mkdirSync, readdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { expect, type Page } from '@playwright/test';

/** Pages that `milkybar debug` wrote, if PAGES names their directory, or else pages with the fixtures. */
export const given = process.env['PAGES'], pages = resolve(given ?? `../target/gui/test-${process.env['TEST_WORKER_INDEX'] ?? 'list'}`);
export const page = (name: string) => join(pages, `${name}.html`);
export const make = (name: string, trace: string) => {
  mkdirSync(pages, { recursive: true });
  const json = join(pages, `${name}.json`);
  writeFileSync(json, trace);
  execFileSync(process.execPath, ['build.mjs', json, page(name)]);
};
if (!given) for (const name of ['schnorr', 'signed_dh', 'dh_mac_hash', 'musig_2of2', 'diffie_hellman']) make(name, readFileSync(`fixtures/${name}.json`, 'utf8'));
export const names = readdirSync(pages).flatMap(f => f.endsWith('.html') && !f.startsWith('hostile') ? [f.slice(0, -5)] : []);

export async function open(tab: Page, name: string) {
  const wrong: string[] = [], file = pathToFileURL(page(name)).href;
  tab.on('request', r => { if (r.url() !== file && !r.url().startsWith('data:')) wrong.push(r.url()); });
  tab.on('pageerror', e => wrong.push(e.message));
  tab.on('console', m => { if (m.type() === 'error' || m.type() === 'warning') wrong.push(m.text()); });
  await tab.goto(file);
  await expect(tab.locator('.msgs')).toBeVisible();
  return wrong;
}
