import { spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, relative, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

export const root = resolve(dirname(fileURLToPath(import.meta.url)), '../../..');
export const engineFolder = resolve(root, process.env.MILKYBAR_ENGINE ?? 'target/site/engine');
export const binary = resolve(root, process.env.MILKYBAR_BIN ?? 'target/release/milkybar');
export const SEED = `0x${'5a'.repeat(32)}`;

export const SYNTAX_ERROR = 'protocol Broken {\n    role A { let x = ; }\n}\n';
export const ENDLESS = `test "spins" {
    let mut i = 0u64;
    for turn in 0u64..18446744073709551615u64 { i = i ^ turn; }
    assert i == 0u64;
}
`;
export const NESTED = `test "nested" { assert ${'('.repeat(240)}1u8${')'.repeat(240)} == 1u8; }\n`;

const example = (command, path, ...flags) => ({ args: [command, `examples/${path}`, ...flags] });
const seeded = (...parts) => example(...parts, '--seed', SEED);
const written = (path, text, ...args) => ({ args, written: { [path]: text } });

export const cases = [
  example('check', 'goals/unsound_no_challenge.mb'),
  seeded('run', 'goals/unsound_no_challenge.mb'),
  seeded('run', 'goals/unsound_no_challenge.mb', '--tamper', 's'),
  seeded('scan', 'goals/unsound_no_challenge.mb'),
  seeded('scan', 'goals/unsound_no_challenge.mb', '--json'),
  seeded('scan', 'goals/bad_nonce_reuse.mb', '--engine', 'both'),
  seeded('scan', 'goals/schnorr_fiat_shamir.mb'),
  seeded('scan', 'goals/schnorr.mb', '--budget', '5'),
  seeded('scan', 'goals/diffie_hellman.mb', '--budget', '7', '--json'),
  example('build', 'goals/unsound_no_challenge.mb', '--out', 'out'),
  example('audit', 'goals/unsound_no_challenge.mb'),
  example(
    'fuzz',
    'goals/unsound_no_challenge.mb',
    '--role',
    'Verifier',
    '--seed',
    '7',
    '--iterations',
    '60',
  ),
  example('fmt', 'goals/unsound_no_challenge.mb', '--check'),
  { args: ['fmt', '-'], stdin: 'test   "t"{assert   1u8==1u8;}\n' },
  seeded('scan', 'primitives/psk_channel.mb'),
  seeded('scan', 'primitives/nonce_reuse.mb'),
  seeded('scan', 'primitives/hash_commit.mb', '--json'),
  seeded('scan', 'primitives/signed_kem.mb', '--budget', '40', '--json'),
  seeded('run', 'primitives/signed_kem.mb', '--json'),
  example('check', 'primitives/signed_dh.mb', '--json'),
  example('check', 'unified/approval.mb', '--all', '--json'),
  example('test', 'unified/approval.mb'),
  { ...example('check', 'unified/approval_imported.mb'), files: ['examples/unified/rules.mb'] },
  example('test', 'unified/small_cap.mb', '--json'),
  seeded('test', 'unified/small_cap.mb', '--samples', '4'),
  seeded('run', 'unified/transfer.mb', '--json'),
  seeded('run', 'unified/raffle.mb', '--trace'),
  {
    ...seeded('run', 'unified/jobs.mb', '--events', 'examples/unified/jobs.events.json'),
    files: ['examples/unified/jobs.events.json'],
  },
  example('test', 'unified/ring_lwe.mb'),
  seeded('scan', 'corpus/vacuous_corrupt_goal.mb'),
  seeded('scan', 'corpus/nonce_reuse.mb'),
  seeded('scan', 'corpus/dh_unauth.mb', '--json'),
  seeded('scan', 'corpus/commit_reveal.mb'),
  seeded('scan', 'corpus/product_row_single.mb'),
  seeded('scan', 'corpus/reflection_symmetric.mb', '--budget', '40'),
  { args: ['explain', 'L0203'] },
  written('broken.mb', SYNTAX_ERROR, 'check', 'broken.mb'),
  written('broken.mb', SYNTAX_ERROR, 'check', 'broken.mb', '--json'),
  written('broken.mb', SYNTAX_ERROR, 'scan', 'broken.mb', '--json', '--seed', SEED),
  written(
    'endless.mb',
    ENDLESS,
    'test',
    'endless.mb',
    '--profile',
    'researcher',
    '--gas',
    '20000000',
  ),
  written('endless.mb', ENDLESS, 'test', 'endless.mb', '--interpreter', '--fuel', '3000000'),
  written('nested.mb', NESTED, 'test', 'nested.mb'),
];

export const nameOf = ({ args }) => args.map((arg) => (arg === SEED ? '0x5a…' : arg)).join(' ');

/** The input files of a case, as text by their path from the root of the repository. */
export function filesOf({ args, files = [], written = {} }) {
  const read = [args[1], ...files].filter((path) => path?.startsWith('examples/'));
  const entries = read.map((path) => [path, readFileSync(join(root, path), 'utf8')]);
  return { ...Object.fromEntries(entries), ...written };
}

function* everyFile(folder) {
  for (const entry of readdirSync(folder, { withFileTypes: true })) {
    const path = join(folder, entry.name);
    if (entry.isDirectory()) yield* everyFile(path);
    else yield path;
  }
}

/** Runs the native tool on a case in a folder of its own. */
export function native(given) {
  const folder = mkdtempSync(join(tmpdir(), 'milkybar-engine-'));
  try {
    const files = filesOf(given);
    for (const [path, text] of Object.entries(files)) {
      mkdirSync(dirname(join(folder, path)), { recursive: true });
      writeFileSync(join(folder, path), text);
    }
    const ran = spawnSync(binary, given.args, {
      cwd: folder,
      input: given.stdin ?? '',
      env: {},
      maxBuffer: 1 << 26,
    });
    if (ran.error) throw ran.error;
    const written = Array.from(everyFile(folder), (path) => [
      relative(folder, path),
      readFileSync(path),
    ])
      .filter(([path]) => !Object.hasOwn(files, path))
      .sort(([a], [b]) => (a < b ? -1 : 1));
    return {
      code: ran.status,
      stdout: ran.stdout.toString(),
      stderr: ran.stderr.toString(),
      files: written.map(([path, bytes]) => [path, bytes.toString('base64')]),
    };
  } finally {
    rmSync(folder, { recursive: true, force: true });
  }
}
