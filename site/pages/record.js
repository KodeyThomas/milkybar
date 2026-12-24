import { spawnSync } from 'node:child_process';
import { cpSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { argv } from 'node:process';
import { fileURLToPath } from 'node:url';
import { parseArgs } from 'node:util';

const here = dirname(fileURLToPath(import.meta.url));
const root = resolve(here, '../..');

export const RECORDED = join(here, 'recorded.json');
export const SEED = '0xa017dd1e657b5d8587fd74e6248992aeaa10406b5f7390fa11c4f30d83a7e31b';
export const PROOF = 'examples/goals/unsound_no_challenge.mb';
export const SCHNORR = 'examples/goals/schnorr.mb';
const TESTED = 'lib/lang/sha256.mb';

const FAULTS = { d: [], a: ['--tamper'], x: ['--drop'] };

/** Runs every command that the home page shows and returns what each printed. */
export function record(binary) {
  const tool = resolve(binary);
  const folder = mkdtempSync(join(tmpdir(), 'milkybar-site-'));
  const ran = (args, cwd = root) => {
    const shell = 'exec "$0" "$@" 2>&1';
    const { stdout, status, error } = spawnSync('sh', ['-c', shell, tool, ...args], {
      cwd,
      encoding: 'utf8',
      env: { ...process.env, NO_COLOR: '1' },
      maxBuffer: 1 << 26,
    });
    if (error) throw error;
    return { args, text: stdout, exit: status };
  };
  const seeded = (...args) => ran([...args, '--seed', SEED]);
  try {
    const runs = {};
    for (const [r, onR] of Object.entries(FAULTS)) {
      for (const [s, onS] of Object.entries(FAULTS)) {
        const faults = [...onR.flatMap((flag) => [flag, 'R']), ...onS.flatMap((flag) => [flag, 's'])];
        runs[r + s] = seeded('run', PROOF, ...faults);
      }
    }
    const json = spawnSync(tool, ['scan', PROOF, '--seed', SEED, '--json'], {
      cwd: root,
      encoding: 'utf8',
    });
    mkdirSync(join(folder, dirname(PROOF)), { recursive: true });
    cpSync(join(root, PROOF), join(folder, PROOF));
    const build = ran(['build', PROOF, '--out', 'out'], folder);
    return {
      version: ran(['--version']).text.trim().split('\n'),
      seed: SEED,
      proof: { path: PROOF, source: readFileSync(join(root, PROOF), 'utf8') },
      schnorr: { path: SCHNORR, source: readFileSync(join(root, SCHNORR), 'utf8') },
      runs,
      scan: seeded('scan', PROOF),
      goal: JSON.parse(json.stdout),
      check: ran(['check', PROOF]),
      test: ran(['test', TESTED]),
      build,
      built: ran(['run', 'out/NoChallenge', '--seed', SEED], folder),
      scanSchnorr: seeded('scan', SCHNORR),
      unknown: seeded('scan', 'examples/goals/blind_schnorr.mb'),
      vacuous: seeded('scan', 'examples/corpus/vacuous_corrupt_goal.mb'),
      unsupported: seeded('scan', 'examples/corpus/or_proof_hvzk_inexpressible.mb'),
    };
  } finally {
    rmSync(folder, { recursive: true, force: true });
  }
}

export const serialized = (recorded) => `${JSON.stringify(recorded, null, 1)}\n`;

if (argv[1] && resolve(argv[1]) === fileURLToPath(import.meta.url)) {
  const { values } = parseArgs({
    options: { bin: { type: 'string', default: join(root, 'target/release/milkybar') }, check: { type: 'boolean' } },
  });
  const now = serialized(record(values.bin));
  if (!values.check) {
    writeFileSync(RECORDED, now);
  } else if (now !== readFileSync(RECORDED, 'utf8')) {
    const before = JSON.parse(readFileSync(RECORDED, 'utf8'));
    const after = JSON.parse(now);
    const changed = Object.keys(after).filter((key) => JSON.stringify(after[key]) !== JSON.stringify(before[key]));
    console.error(`the tool no longer prints what the home page shows: ${changed.join(', ')}`);
    console.error('run `node site/pages/record.js`, read the difference and commit it');
    process.exit(1);
  }
}
