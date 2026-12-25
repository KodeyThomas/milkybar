import assert from 'node:assert/strict';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { outdated } from '../installed.js';

function folderWith({ wanted, locked, installed }) {
  const folder = mkdtempSync(join(tmpdir(), 'milkybar-installed-'));
  const packages = (versions) => Object.fromEntries(Object.entries(versions).map(([name, version]) => [`node_modules/${name}`, { version }]));
  writeFileSync(join(folder, 'package.json'), JSON.stringify({ dependencies: wanted }));
  writeFileSync(join(folder, 'package-lock.json'), JSON.stringify({ packages: { '': { dependencies: locked }, ...packages(locked) } }));
  if (installed) {
    mkdirSync(join(folder, 'node_modules'));
    writeFileSync(join(folder, 'node_modules/.package-lock.json'), JSON.stringify({ packages: packages(installed) }));
  }
  return folder;
}

function differences(versions) {
  const folder = folderWith(versions);
  try {
    return outdated(folder);
  } finally {
    rmSync(folder, { recursive: true, force: true });
  }
}

test('the packages of this folder are the ones of its lock file', () => {
  assert.deepEqual(outdated(), []);
});

test('a package that differs from the lock file is named', () => {
  const pinned = { 'markdown-it': '15.1.0' };
  assert.deepEqual(differences({ wanted: pinned, locked: pinned, installed: pinned }), []);
  assert.deepEqual(differences({ wanted: pinned, locked: pinned }), ['nothing is installed']);
  assert.deepEqual(differences({ wanted: pinned, locked: pinned, installed: { 'markdown-it': '14.1.0' } }), ['node_modules/markdown-it is 14.1.0, the lock file has 15.1.0']);
  assert.deepEqual(differences({ wanted: pinned, locked: pinned, installed: {} }), ['node_modules/markdown-it is missing, the lock file has 15.1.0']);
  assert.deepEqual(differences({ wanted: { 'markdown-it': '14.1.0' }, locked: pinned, installed: pinned }), ['package.json asks for markdown-it 14.1.0, the lock file for 15.1.0']);
});
