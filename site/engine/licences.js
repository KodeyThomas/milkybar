import { execFileSync } from 'node:child_process';
import { existsSync, readFileSync, readdirSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const root = resolve(here, '../..');
const LICENCE_FILE = /^(licen[sc]e|copying|copyright|notice|unlicense|authors)/i;
const STANDARD = 'share/doc/rust/COPYRIGHT-library.html';
const LIBC = join(here, 'notices/wasi-libc');
const LIBC_FILES = ['LICENSE', 'LICENSE-APACHE-LLVM', 'LICENSE-APACHE', 'LICENSE-MIT', 'musl-COPYRIGHT', 'cloudlibc-LICENSE'];

const command = (program, args) => execFileSync(program, args, { cwd: root, encoding: 'utf8', maxBuffer: 1 << 28 }).trim();
const rule = (title) => `\n${'='.repeat(78)}\n${title}\n${'='.repeat(78)}\n\n`;

/** The crates that `cargo build -p milkybar-cli --target target` links: no build scripts, macros or tests. */
export function linkedCrates(target) {
  const { packages, resolve: graph } = JSON.parse(command('cargo', ['metadata', '--format-version=1', '--locked', '--filter-platform', target]));
  const nodes = new Map(graph.nodes.map((node) => [node.id, node]));
  const start = packages.find(({ name }) => name === 'milkybar-cli').id;
  const linked = new Set([start]);
  const queue = [start];
  while (queue.length) {
    for (const { pkg, dep_kinds: kinds } of nodes.get(queue.pop()).deps) {
      if (!kinds.some(({ kind }) => kind === null) || linked.has(pkg)) continue;
      linked.add(pkg);
      queue.push(pkg);
    }
  }
  return packages
    .filter(({ id }) => linked.has(id))
    .map(({ name, version, license, source, manifest_path: manifest, targets }) => ({
      name,
      version,
      licence: license ?? '',
      own: source === null,
      macro: targets.some(({ kind }) => kind.includes('proc-macro')),
      folder: dirname(manifest),
    }))
    .filter(({ macro }) => !macro)
    .sort((a, b) => (a.name < b.name ? -1 : 1));
}

function textOf(html) {
  const entities = { lt: '<', gt: '>', amp: '&', quot: '"', apos: "'", nbsp: ' ' };
  return html
    .replace(/<head>[\s\S]*?<\/head>/, '')
    .replace(/<(\/?)(p|div|h\d|li|ul|pre|details|summary|br)\b[^>]*>/g, '\n')
    .replace(/<[^>]*>/g, '')
    .replace(/&#x([0-9a-f]+);/gi, (_, hex) => String.fromCodePoint(parseInt(hex, 16)))
    .replace(/&#(\d+);/g, (_, decimal) => String.fromCodePoint(Number(decimal)))
    .replace(/&(\w+);/g, (whole, name) => entities[name] ?? whole)
    .replace(/[ \t]+$/gm, '')
    .replace(/\n{3,}/g, '\n\n')
    .trim();
}

function standardLibrary() {
  const path = join(command('rustc', ['--print', 'sysroot']), STANDARD);
  if (!existsSync(path)) throw new Error(`${path} is missing: the toolchain has no copyright notices for the standard library`);
  return textOf(readFileSync(path, 'utf8'));
}

/**
 * The copyright notices and licence texts of everything in the compiled tool, as one text.
 * Throws if a crate from the registry has no licence file.
 */
export function licences(target) {
  const crates = linkedCrates(target);
  const others = crates.filter(({ own }) => !own);
  const printed = new Map();
  const sections = others.map(({ name, version, licence, folder }) => {
    const files = readdirSync(folder).filter((file) => LICENCE_FILE.test(file)).sort();
    if (!files.length) throw new Error(`${name} ${version} has no licence file in ${folder}`);
    const texts = files.map((file) => {
      const text = readFileSync(join(folder, file), 'utf8').trim();
      const first = printed.get(text);
      if (first) return `--- ${file}: the same text as ${first}\n`;
      printed.set(text, `${file} of ${name} ${version}`);
      return `--- ${file}\n\n${text}\n`;
    });
    return `${rule(`${name} ${version}, under ${licence}`)}${texts.join('\n')}`;
  });
  const own = crates.filter((crate) => crate.own).map(({ name }) => name);
  const libc = LIBC_FILES.map((file) => `--- ${file}\n\n${readFileSync(join(LIBC, file), 'utf8').trim()}\n`);
  return [
    'Licences of the tool in this folder\n\n',
    'milkybar.wasm.gz, and the same bytes in parts/, are the milkybar tool compiled for a browser.\n',
    `The program holds Milkybar's own crates (${own.join(', ')}),\n`,
    `the ${others.length} crates listed below, the Rust standard library and wasi-libc.\n`,
    'This file has the copyright notice and the licence text of each.\n',
    rule('Milkybar, under MIT'),
    `${readFileSync(join(root, 'LICENSE'), 'utf8').trim()}\n`,
    ...sections,
    rule('The Rust standard library'),
    'The notices that the Rust toolchain ships for its standard library, as plain text.\n\n',
    `${standardLibrary()}\n`,
    rule('wasi-libc, which the standard library for this target is linked with'),
    libc.join('\n'),
  ].join('');
}
