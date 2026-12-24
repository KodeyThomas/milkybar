import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import { parse } from './format.ts';
import { schemaFile } from './write-schema.ts';

test('the schema file is the one that the format describes', () => {
  assert.equal(readFileSync('trace.schema.json', 'utf8'), schemaFile());
});

test('an error names the place and never quotes the trace', () => {
  for (const json of ['5e1f', '{"version":"5e1f"}']) assert.throws(() => parse(json), (e: Error) => /^(The )?trace/.test(e.message) && !e.message.includes('5e1f'));
});

const fixture = (name: string) => readFileSync(`fixtures/${name}.json`, 'utf8');

test('the fixtures are traces', () => {
  assert.equal(parse(fixture('schnorr')).protocol, 'Schnorr');
  assert.equal(parse(fixture('signed_dh')).protocol, 'SignedDh');
});

test('a reference to something that is not in the trace is refused', () => {
  const broken = JSON.parse(fixture('schnorr'));
  broken.cases[1].run = broken.runs.length;
  assert.throws(() => parse(JSON.stringify(broken)), /^Error: trace\.cases\[1\] must refer to something in the trace\.$/);
});
