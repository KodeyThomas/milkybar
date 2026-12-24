// usage: node build.mjs            writes dist/debugger.html, the page that the CLI embeds
//        node build.mjs TRACE OUT [file]  also writes a page with a trace in it, as the CLI does
//                                         for a run, or for a file that it opens
import { createHash } from 'node:crypto';
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { build } from 'esbuild';

const text = name => readFileSync(name, 'utf8');
const { outputFiles } = await build({
  entryPoints: { page: 'src/page.ts' }, outdir: 'out', bundle: true, minify: true, write: false, format: 'iife', target: 'es2022', jsx: 'automatic', charset: 'utf8',
  define: { 'process.env.NODE_ENV': '"production"' }, loader: { '.woff2': 'dataurl' }, legalComments: 'inline',
});
const [script, style] = ['js', 'css'].map(kind => outputFiles.find(f => f.path.endsWith(kind)).text.trim());
if (/<\/(script|style)/i.test(script + style)) throw new Error('The bundle must not close its own element.');
const hash = createHash('sha256').update(script).digest('base64');
const licences = ['Geist-OFL.txt', 'IoskeleyMono-OFL.txt', 'node_modules/react/LICENSE'].map(text).join('\n\n').replaceAll('--', '- -').trim();
const page = `<!doctype html>
<html lang="en" data-theme="dark">
<head>
<meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; script-src 'sha256-${hash}'; style-src 'unsafe-inline'; font-src data:; img-src data:; base-uri 'none'; form-action 'none'">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="referrer" content="no-referrer">
<title>Milkybar debugger</title>
<!--
${licences}
-->
<style>${style}</style>
</head>
<body>
<div id="root"></div>
<script type="application/json" id="trace" data-from="run">/*TRACE*/</script>
<script>${script}</script>
</body>
</html>
`;
if (page.split('/*TRACE*/').length !== 2) throw new Error('The page must have one place for the trace.');
mkdirSync('dist', { recursive: true });
writeFileSync('dist/debugger.html', page);
console.log(`dist/debugger.html ${Buffer.byteLength(page)} bytes`);

const [trace, out, from = 'run'] = process.argv.slice(2);
if (trace && out) writeFileSync(out, page.replace('data-from="run">/*TRACE*/', () => `data-from="${from}">${text(trace).trim().replaceAll('<', '\\u003c')}`));
