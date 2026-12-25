import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseArgs } from 'node:util';
import { gzipSync } from 'node:zlib';
import { classicScript } from '../docs/classic.js';
import { licences } from './licences.js';

const here = dirname(fileURLToPath(import.meta.url));
const root = resolve(here, '../..');
export const TARGET = 'wasm32-wasip1';
const FILE = 'milkybar.wasm.gz';
const RECORD = 'build.json';
const LICENCES = 'licences.txt';
const PART_SIZE = 384 * 1024;
const MEMORY_LIMIT = 1 << 30;
const STACK_SIZE = 4 << 20;
export const SOURCES = ['Cargo.toml', 'Cargo.lock', 'rust-toolchain.toml', 'crates', 'gui', 'lib'];

const FAST = ['curve25519-dalek', 'k256', 'crypto-bigint', 'sha2', 'milkybar-core', 'milkybar-vm'];

const PROFILE = {
  'profile.engine.inherits': 'release',
  'profile.engine.opt-level': 's',
  'profile.engine.lto': 'fat',
  'profile.engine.codegen-units': 1,
  'profile.engine.strip': 'symbols',
  ...Object.fromEntries(FAST.map((name) => [`profile.engine.package.${name}.opt-level`, 3])),
  [`target.${TARGET}.rustflags`]: [
    `-Clink-arg=--max-memory=${MEMORY_LIMIT}`,
    `-Clink-arg=-zstack-size=${STACK_SIZE}`,
    `--remap-path-prefix=${process.env.CARGO_HOME ?? join(homedir(), '.cargo')}=cargo`,
    `--remap-path-prefix=${root}=milkybar`,
  ],
};

const command = (program, args) =>
  execFileSync(program, args, { cwd: root, encoding: 'utf8', maxBuffer: 1 << 28 }).trim();

function compiled() {
  const settings = Object.entries(PROFILE).flatMap(([key, value]) => [
    '--config',
    `${key}=${JSON.stringify(value)}`,
  ]);
  const args = ['--locked', '-p', 'milkybar-cli', '--target', TARGET, '--profile', 'engine'];
  const { RUSTFLAGS, CARGO_ENCODED_RUSTFLAGS, ...env } = process.env;
  execFileSync('cargo', ['build', ...args, ...settings], { cwd: root, env, stdio: 'inherit' });
  const target = JSON.parse(command('cargo', ['metadata', '--format-version=1', '--no-deps']));
  return join(target.target_directory, TARGET, 'engine', 'milkybar.wasm');
}

function commit() {
  const id = command('git', ['rev-parse', 'HEAD']);
  const changed = command('git', ['status', '--porcelain', '--', ...SOURCES]) !== '';
  return { id, changed };
}

/** Joins the modules of the worker into one script without imports. */
function workerScript() {
  const [wasi, worker] = ['wasi.js', 'worker.js'].map((name) =>
    readFileSync(join(here, name), 'utf8')
      .replace(/^import .*\n/gm, '')
      .replace(/^export /gm, ''),
  );
  return `(() => {\n${wasi}\n${worker}})();\n`;
}

/** The scripts that a page loads when it cannot fetch the compressed engine. */
function partScripts(gzip) {
  const count = Math.ceil(gzip.length / PART_SIZE);
  return Array.from({ length: count }, (_, index) => {
    const name = `parts/${index}.js`;
    const part = gzip.subarray(index * PART_SIZE, (index + 1) * PART_SIZE).toString('base64');
    return [name, `milkybarEnginePart["${name}"] = "${part}";\n`];
  });
}

/** Writes the engine of the working tree to `out`, in place of an earlier one. */
export function build({ out = join(root, 'target/site/engine') } = {}) {
  const source = commit();
  const notices = licences(TARGET);
  const wasm = readFileSync(compiled());
  const gzip = gzipSync(wasm, { level: 9 });
  const parts = partScripts(gzip);
  const record = {
    commit: source.id,
    changed: source.changed,
    compiler: command('rustc', ['--version']),
    file: FILE,
    size: wasm.length,
    gzipSize: gzip.length,
    sha256: createHash('sha256').update(wasm).digest('hex'),
    parts: parts.map(([name]) => name),
    licences: LICENCES,
  };
  const worker = workerScript();
  const defaults = `{
  base: document.currentScript?.src ?? document.baseURI,
  build: ${JSON.stringify(record)},
  worker: ${JSON.stringify(worker)},
}`;
  const engine =
    classicScript(readFileSync(join(here, 'engine.js'), 'utf8'), 'milkybarEngine') +
    `globalThis.milkybarEngine.createEngine = ((create, built) => (options) => ` +
    `create({ ...built, ...options }))(globalThis.milkybarEngine.createEngine, ${defaults});\n`;

  if (existsSync(out) && readdirSync(out).length && !existsSync(join(out, RECORD))) {
    throw new Error(`${out} is not empty and holds no earlier engine`);
  }
  rmSync(out, { recursive: true, force: true });
  mkdirSync(join(out, 'parts'), { recursive: true });
  const files = [
    [FILE, gzip],
    ['engine.js', engine],
    ['worker.js', worker],
    [RECORD, `${JSON.stringify(record, null, 2)}\n`],
    [LICENCES, notices],
    ...parts,
  ];
  for (const [name, content] of files) writeFileSync(join(out, name), content);
  return record;
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const { values } = parseArgs({ options: { out: { type: 'string' } } });
  const { commit, changed, size, gzipSize } = build({ out: values.out && resolve(values.out) });
  console.log(
    `${size} bytes, ${gzipSize} compressed, from ${commit}${changed ? ' with changes' : ''}`,
  );
}
