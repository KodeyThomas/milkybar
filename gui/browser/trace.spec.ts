import { existsSync, readdirSync } from 'node:fs';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { test } from '@playwright/test';

const root = resolve('../target/gui'), page = (name: string) => readdirSync(root).filter(d => d.startsWith('test-code-')).map(d => `${root}/${d}/${name}.html`).find(existsSync)!;
const all = '*,*::before,*::after', OFF: { [name: string]: string } = {
  'as it is': '', 'no filter': '.halo{filter:none!important}', 'no mask': `${all}{mask:none!important;-webkit-mask:none!important}`, 'no shadow': `${all}{box-shadow:none!important}`,
  'no shadow on panes': '.panel,.insp,.pane,.phead,.dock{box-shadow:none!important}', 'no shadow on switches and keys': '.seg,.seg::before,kbd,.prism{box-shadow:none!important}', 'no shadow on rows': '.sl,.ir,.row,.goal,.blk{box-shadow:none!important}',
  'layers for the parts': '.side,.pane,.insp,.dock{will-change:transform}', 'no round corner on the panel': '.panel{border-radius:0!important}', 'flat': `${all}{box-shadow:none!important;mask:none!important;filter:none!important;border-radius:0!important}`,
};
test('where the time goes', async ({ context, browserName }) => {
  test.setTimeout(400_000);
  for (const size of ['large']) for (const [name, css] of Object.entries(OFF)) {
    const tab = await context.newPage();
    await tab.addInitScript(() => {
      const w = window as unknown as { script: number }, real = requestAnimationFrame;
      w.script = 0;
      window.requestAnimationFrame = f => real(t => { const s = performance.now(); f(t); w.script += performance.now() - s; });
    });
    await tab.goto(pathToFileURL(page(size)).href);
    await tab.locator('.msgs').waitFor();
    await tab.keyboard.press('2');
    await tab.getByRole('button', { name: 'Instruction', exact: true }).click();
    await tab.evaluate(text => { const s = document.createElement('style'); s.textContent = text; document.head.append(s); }, css);
    await tab.waitForTimeout(4000);
    const said = await tab.evaluate(async () => {
      const w = window as unknown as { script: number }, raf = () => new Promise(requestAnimationFrame), key = (k: string) => document.body.dispatchEvent(new KeyboardEvent('keydown', { key: k, bubbles: true }));
      const run = async (n: number, f: (i: number) => void) => {
        const all: number[] = [];
        let handler = 0, last = performance.now();
        w.script = 0;
        for (let i = 0; i < n; i++) { const s = performance.now(); f(i); handler += performance.now() - s; await raf(); const now = performance.now(); all.push(now - last); last = now; }
        all.sort((a, b) => a - b);
        return `p50 ${all[n >> 1]!.toFixed(0)} p95 ${all[Math.floor(n * .95)]!.toFixed(0)} (handlers ${(handler / n).toFixed(1)}, frames' script ${(w.script / n).toFixed(1)})`;
      };
      const pos = () => document.querySelector('.dock')!.textContent!.match(/Instruction [\d,]+/)?.[0] ?? 'none';
      const idle = await run(30, () => {}), light = await run(30, () => { dispatchEvent(new Event('pointermove')); }), step = await run(30, () => key('ArrowLeft')), end = pos();
      await new Promise(r => setTimeout(r, 3500));
      const list = document.querySelector('.list')!, scroll = await run(30, i => { list.scrollTop = list.scrollHeight * i / 30; });
      return { idle, light, step, scroll, end };
    });
    console.log(`TRACE ${browserName} | ${size} | ${name} | idle ${said.idle} | light only ${said.light} | step ${said.step} | scroll only ${said.scroll} | at ${said.end}`);
    await tab.close();
  }
});
