import { createRequire } from 'node:module';
import { dirname, join } from 'node:path';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { TAGLINE } from './shell.js';

const assets = join(dirname(fileURLToPath(import.meta.url)), '../assets');
const font = (name) => `url(data:font/woff2;base64,${readFileSync(join(assets, 'fonts', name)).toString('base64')})`;

const CARD = `<!doctype html>
<style>
@font-face { font-family: Geist; src: ${font('geist-latin.woff2')}; font-weight: 100 900; }
@font-face { font-family: Mono; src: ${font('ioskeley-mono-500.woff2')}; }
body { margin: 0; width: 1200px; height: 630px; background: oklch(95.5% .012 275); color: oklch(21% .045 275); font-family: Geist; display: grid; grid-template-rows: 340px auto 1fr; }
h1 { margin: 0; padding: 0 80px 44px; align-self: end; font-size: 80px; font-weight: 600; letter-spacing: -.035em; line-height: 1.02; max-width: 900px; }
.wire { display: grid; grid-template-columns: 1fr 64px 1fr; align-items: center; }
.wire i { height: 12px; background: oklch(21% .045 275); }
.wire i:last-child { background: oklch(51% .21 27); }
.wire b { height: 64px; border: 10px solid oklch(21% .045 275); box-sizing: border-box; }
p { margin: 0; padding: 44px 80px 0; display: flex; justify-content: space-between; align-items: baseline; font-size: 40px; font-weight: 600; letter-spacing: -.02em; }
p span { font-family: Mono; font-size: 30px; font-weight: 500; letter-spacing: 0; color: oklch(51% .21 27); }
</style>
<h1>${TAGLINE}</h1>
<div class="wire"><i></i><b></b><i></i></div>
<p>Milkybar<span>R'</span></p>`;

const { chromium } = createRequire(import.meta.url)('playwright');
const browser = await chromium.launch();
const page = await browser.newPage({ viewport: { width: 1200, height: 630 }, deviceScaleFactor: 1 });
await page.setContent(CARD);
await page.evaluate(() => document.fonts.ready);
await page.screenshot({ path: join(assets, 'card.png') });
await browser.close();
