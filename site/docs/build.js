import { execFileSync } from 'node:child_process';
import { existsSync, mkdirSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { argv, exit } from 'node:process';
import { fileURLToPath } from 'node:url';
import { parseArgs } from 'node:util';
import { classicScript } from './classic.js';
import { groups, site } from './pages.js';
import { BuildError, generate } from './site.js';
import { page } from './template.js';

const here = dirname(fileURLToPath(import.meta.url));
const root = resolve(here, '../..');
const MARKER = 'links.json';

export function gitRepository(directory) {
  const listed = execFileSync('git', ['-C', directory, 'ls-files', '-z'], { encoding: 'utf8' });
  return {
    files: new Set(listed.split('\0').filter(Boolean)),
    read: (path) => readFileSync(join(directory, path)),
  };
}

/** Makes every file of the documentation, as a map from its path to its content. */
export function documentation({ template = page } = {}) {
  const files = generate({ repository: gitRepository(root), site, groups, template });
  const module = (name) => readFileSync(join(here, name), 'utf8');
  files.set('highlight.js', classicScript(module('highlight.js'), 'milkybarHighlight'));
  files.set(
    'search.js',
    `${classicScript(module('search.js'), 'milkybarSearch')}` +
      `globalThis.milkybarSearch.search = globalThis.milkybarSearch.createSearch(\n` +
      `${files.get('search.json').trim()}\n);\n`,
  );
  return files;
}

/** Writes the documentation to `out`, in place of an earlier one. */
export function build({ out = join(root, 'target/site/docs'), template } = {}) {
  const files = documentation({ template });
  if (existsSync(out) && readdirSync(out).length && !existsSync(join(out, MARKER))) {
    throw new BuildError([`${out} is not empty and holds no earlier documentation`]);
  }
  rmSync(out, { recursive: true, force: true });
  for (const [path, content] of files) {
    mkdirSync(dirname(join(out, path)), { recursive: true });
    writeFileSync(join(out, path), content);
  }
  return files;
}

if (argv[1] && resolve(argv[1]) === fileURLToPath(import.meta.url)) {
  const { values } = parseArgs({ options: { out: { type: 'string' } } });
  try {
    const files = build({ out: values.out && resolve(values.out) });
    console.log(`${files.size} files`);
  } catch (error) {
    if (!(error instanceof BuildError)) throw error;
    console.error(error.message);
    exit(1);
  }
}
