import { existsSync, readFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { argv, exit } from 'node:process';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const json = (path) => JSON.parse(readFileSync(path, 'utf8'));

/** What differs between the lock file of `folder` and the packages installed there. Empty when `npm ci` has nothing to do. */
export function outdated(folder = here) {
  const lock = json(join(folder, 'package-lock.json')).packages;
  const wanted = json(join(folder, 'package.json')).dependencies ?? {};
  const record = join(folder, 'node_modules/.package-lock.json');
  if (!existsSync(record)) return ['nothing is installed'];
  const installed = json(record).packages;
  const locked = lock[''].dependencies ?? {};
  const names = new Set([...Object.keys(wanted), ...Object.keys(locked)]);
  const unlocked = [...names].filter((name) => wanted[name] !== locked[name]).map((name) => `package.json asks for ${name} ${wanted[name] ?? 'not at all'}, the lock file for ${locked[name] ?? 'nothing'}`);
  const stale = Object.entries(lock)
    .filter(([path, entry]) => path !== '' && installed[path]?.version !== entry.version)
    .map(([path, entry]) => `${path} is ${installed[path]?.version ?? 'missing'}, the lock file has ${entry.version}`);
  return [...unlocked, ...stale];
}

if (argv[1] && resolve(argv[1]) === fileURLToPath(import.meta.url)) {
  const found = outdated();
  for (const line of found) console.error(line);
  exit(found.length ? 1 : 0);
}
