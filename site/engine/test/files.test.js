import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { test } from 'node:test';
import { gunzipSync } from 'node:zlib';
import { SOURCES } from '../build.js';
import { engineFolder, root } from './cases.js';

const record = JSON.parse(readFileSync(join(engineFolder, 'build.json'), 'utf8'));
const git = (...args) => spawnSync('git', args, { cwd: root, encoding: 'utf8' });

test('the compressed tool is the one that build.json describes', () => {
  const gzip = readFileSync(join(engineFolder, record.file));
  assert.equal(gzip.length, record.gzipSize);
  const wasm = gunzipSync(gzip);
  assert.equal(wasm.length, record.size);
  assert.equal(createHash('sha256').update(wasm).digest('hex'), record.sha256);
});

test('the parts hold the same bytes as the compressed tool', () => {
  const gzip = readFileSync(join(engineFolder, record.file));
  assert.ok(record.parts.length >= 1);
  const pieces = record.parts.map((name) => {
    const path = join(engineFolder, name);
    assert.ok(existsSync(path), `${name} is missing`);
    const [, key, text] = readFileSync(path, 'utf8').match(/^milkybarEnginePart\["([^"]+)"\] = "([A-Za-z0-9+/=]*)";\n$/) ?? [];
    assert.equal(key, name);
    return Buffer.from(text, 'base64');
  });
  assert.ok(Buffer.concat(pieces).equals(gzip));
});

test('the scripts carry the record and the worker of this build', () => {
  const script = readFileSync(join(engineFolder, 'engine.js'), 'utf8');
  assert.ok(script.includes(`build: ${JSON.stringify(record)},`), 'engine.js names another build');
  const worker = readFileSync(join(engineFolder, 'worker.js'), 'utf8');
  assert.ok(script.includes(`worker: ${JSON.stringify(worker)},`), 'engine.js holds another worker');
});

test('the tool was built from the sources of this commit', () => {
  assert.equal(record.changed, false, 'the tool was built from sources with changes that no commit has');
  assert.equal(git('cat-file', '-e', `${record.commit}^{commit}`).status, 0, `${record.commit} is no commit of this repository`);
  const since = git('diff', '--name-only', record.commit, 'HEAD', '--', ...SOURCES);
  assert.equal(since.status, 0, since.stderr);
  assert.equal(since.stdout, '', `sources of the tool changed after ${record.commit}`);
  assert.equal(git('status', '--porcelain', '--', ...SOURCES).stdout, '', 'sources of the tool have changes that no commit has');
});

test('the licences beside the tool name everything in it', () => {
  assert.equal(record.licences, 'licences.txt');
  const text = readFileSync(join(engineFolder, record.licences), 'utf8');
  const wasm = gunzipSync(readFileSync(join(engineFolder, record.file))).toString('latin1');
  const crates = new Set([...wasm.matchAll(/registry\/src\/[^/]+\/([A-Za-z0-9_-]+)-(\d+\.\d+\.\d+[A-Za-z0-9.+-]*)\//g)].map(([, name, version]) => `${name} ${version}`));
  assert.ok(crates.size >= 5, 'the tool names too few of its crates to compare');
  for (const crate of crates) assert.ok(text.includes(`\n${crate}, under `), `${crate} is in the tool but not in licences.txt`);
  assert.ok(text.includes(readFileSync(join(root, 'LICENSE'), 'utf8').trim()), "Milkybar's own licence is not in licences.txt");
  for (const holder of ['Copyright (c) 2016-2021 isis agora lovecruft', 'Copyright (c) 2016-2017 Isis Agora Lovecruft, Henry de Valence', 'Copyright (c) 2015 Bartłomiej Kamiński', 'Copyright © 2005-2020 Rich Felker, et al.']) {
    assert.ok(text.includes(holder), `${holder} is not in licences.txt`);
  }
  assert.match(text, /Redistributions in binary form must reproduce the above copyright\s+notice/);
  assert.match(text, /Copyright notices for The Rust Standard Library/);
  assert.match(text, /wasi-libc as a whole is multi-licensed/);
  assert.doesNotMatch(text, /<\/?(p|div|pre|a|h\d)\b/);
});
