import { expect, test } from '@playwright/test';
import { names, open } from './pages.ts';

test('y copies the command on screen', async ({ page }) => {
  await page.addInitScript(() => Object.defineProperty(navigator, 'clipboard', { value: { writeText: async (text: string) => { document.documentElement.dataset['copied'] = text; } } }));
  for (const [name, ...keys] of [['schnorr'], ['schnorr', 'j'], ['dh_mac_hash', 'e', 'a'], ['musig_2of2', 'j']].filter(([name]) => names.includes(name!))) {
    await open(page, name!);
    for (const key of ['f', ...keys, 'y']) await page.keyboard.press(key);
    await expect(page.getByRole('status')).toHaveText('Command copied');
    await expect(page.locator('html'), `${name} ${keys}`).toHaveAttribute('data-copied', await page.locator('.insp .cmd').innerText());
  }
});
