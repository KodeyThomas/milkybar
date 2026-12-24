import { expect, test, type Page } from '@playwright/test';
import { names, open } from './pages.ts';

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
