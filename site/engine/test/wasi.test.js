import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { before, test } from 'node:test';
import { gunzipSync } from 'node:zlib';
import { run } from '../wasi.js';
import { cases, engineFolder, filesOf, nameOf, native } from './cases.js';

let module;

before(() => {
  module = new WebAssembly.Module(gunzipSync(readFileSync(join(engineFolder, 'milkybar.wasm.gz'))));
});

function ran({ args, stdin, files = {} }) {
  const printed = { stdout: [], stderr: [] };
  const write = (stream, bytes) => printed[stream].push(bytes);
  const ended = run(module, { args, stdin, files: Object.entries(files), write });
  const text = (stream) => Buffer.concat(printed[stream]).toString();
  return { ...ended, stdout: text('stdout'), stderr: text('stderr') };
}

for (const given of cases) {
  test(`${nameOf(given)} gives what the native tool gives`, () => {
    const { end, fault, code, stdout, stderr, files } = ran({ ...given, files: filesOf(given) });
    assert.deepEqual({ end, fault }, { end: 'exited', fault: null });
    const written = files.map(([path, bytes]) => [path, Buffer.from(bytes).toString('base64')]);
    written.sort(([a], [b]) => (a < b ? -1 : 1));
    assert.deepEqual({ code, stdout, stderr, files: written }, native(given));
  });
}

test('a build runs from the files that `build` wrote', () => {
  const [path] = Object.keys(filesOf(cases[0]));
  const built = ran({ args: ['build', path, '--out', 'out'], files: filesOf(cases[0]) });
  const again = ran({ args: ['run', 'out/NoChallenge'], files: Object.fromEntries(built.files) });
  assert.equal(again.code, 0);
  assert.match(again.stdout, /verify Verifier: PASS/);
});

test('a path cannot leave the folder of the run', () => {
  const files = { 'a/main.mb': 'import "../../secret.mb" as secret;\n' };
  const { code, stderr } = ran({ args: ['check', 'a/main.mb'], files });
  assert.equal(code, 1);
  assert.match(stderr, /error/);
  for (const path of ['/a.mb', '../a.mb', 'a//b.mb', './a.mb', '']) {
    assert.throws(() => ran({ args: ['check', 'a.mb'], files: { [path]: '' } }), TypeError);
  }
  assert.throws(() => ran({ args: [], files: { a: '', 'a/b': '' } }), TypeError);
});

test('a flood of output ends the run', () => {
  const stdin = `${`// ${'x'.repeat(77)}\n`.repeat(230_000)}test "t" { assert true; }\n`;
  assert.deepEqual((({ end, code }) => ({ end, code }))(ran({ args: ['fmt', '-'], stdin })), {
    end: 'flooded',
    code: null,
  });
});
