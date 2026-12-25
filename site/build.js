import { cpSync, existsSync, mkdirSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { argv, exit } from 'node:process';
import { fileURLToPath } from 'node:url';
import { parseArgs } from 'node:util';
import { build as buildDocs } from './docs/build.js';
import { BuildError } from './docs/site.js';
import { docsTemplate } from './pages/docs.js';
import { home } from './pages/home.js';
import { notFound } from './pages/notfound.js';
import { playground, programsScript } from './pages/playground.js';
import { RECORDED } from './pages/record.js';

const here = dirname(fileURLToPath(import.meta.url));
const root = resolve(here, '..');
const MARKER = 'site.json';
const EARLIER = [MARKER, 'engine/build.json', 'docs/links.json'];
const OWN = ['index.html', 'playground.html', '404.html', 'assets', 'docs', MARKER];

function address(url) {
  if (!url) return undefined;
  const { protocol, href } = new URL(url);
  if (protocol !== 'https:' && protocol !== 'http:') throw new BuildError([`--url ${url} is no web address`]);
  return href.endsWith('/') ? href : `${href}/`;
}

/** Writes the site to `out`. `engine` is 'build', 'keep' or a folder with a built engine. */
export async function build({ out = join(root, 'target/site'), url, engine = 'build' } = {}) {
  const base = address(url);
  if (existsSync(out) && readdirSync(out).length && !EARLIER.some((name) => existsSync(join(out, name)))) {
    throw new BuildError([`${out} is not empty and holds no earlier site`]);
  }
  for (const name of OWN) rmSync(join(out, name), { recursive: true, force: true });
  mkdirSync(out, { recursive: true });

  const built = join(out, 'engine');
  if (engine === 'build') {
    const { build: buildEngine } = await import('./engine/build.js');
    buildEngine({ out: built });
  } else if (engine !== 'keep' && resolve(engine) !== resolve(built)) {
    if (!existsSync(join(engine, 'build.json'))) {
      throw new BuildError([`${engine} holds no engine: it has no build.json. Build one with 'node site/engine/build.js --out ${engine}'`]);
    }
    rmSync(built, { recursive: true, force: true });
    cpSync(engine, built, { recursive: true });
  }
  const record = join(built, 'build.json');
  if (existsSync(record) && !existsSync(join(built, 'licences.txt'))) {
    throw new BuildError([`${built} has a tool without its licences.txt. Build it again with 'node site/engine/build.js'`]);
  }

  const recorded = JSON.parse(readFileSync(RECORDED, 'utf8'));
  const pages = {
    'index.html': home({ recorded, url: base }),
    'playground.html': playground({ url: base, engine: existsSync(record) }),
    '404.html': notFound({ url: base }),
    'assets/programs.js': programsScript(root),
  };
  cpSync(join(here, 'assets'), join(out, 'assets'), { recursive: true });
  for (const [path, content] of Object.entries(pages)) writeFileSync(join(out, path), content);
  const docs = buildDocs({ out: join(out, 'docs'), template: docsTemplate({ url: base }) });
  const site = {
    url: base ?? null,
    engine: existsSync(record) ? JSON.parse(readFileSync(record, 'utf8')).commit : null,
    pages: [...Object.keys(pages).filter((path) => path.endsWith('.html')), ...[...docs.keys()].filter((path) => path.endsWith('.html')).map((path) => `docs/${path}`)],
  };
  writeFileSync(join(out, MARKER), `${JSON.stringify(site, null, 1)}\n`);
  return site;
}

if (argv[1] && resolve(argv[1]) === fileURLToPath(import.meta.url)) {
  const { values } = parseArgs({
    options: {
      out: { type: 'string' },
      url: { type: 'string' },
      engine: { type: 'string' },
      'skip-engine': { type: 'boolean' },
    },
  });
  try {
    const site = await build({
      out: values.out && resolve(values.out),
      url: values.url,
      engine: values['skip-engine'] ? 'keep' : (values.engine && resolve(values.engine)) || 'build',
    });
    console.log(`${site.pages.length} pages`);
    if (!site.engine) console.log('no engine: the playground will say that the tool is missing');
  } catch (error) {
    if (!(error instanceof BuildError)) throw error;
    console.error(error.message);
    exit(1);
  }
}
