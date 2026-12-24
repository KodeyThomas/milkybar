import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { classicScript } from '../classic.js';
import { highlight, supports, tokenize } from '../highlight.js';

const root = fileURLToPath(new URL('../../..', import.meta.url));
const read = (path) => readFileSync(join(root, path), 'utf8');
const programs = execFileSync('git', ['-C', root, 'ls-files', '-z', '*.mb'], { encoding: 'utf8' })
  .split('\0')
  .filter(Boolean);

const LANGUAGES = [
  ...['milkybar', 'mb', 'diff', 'diff-milkybar', 'console'],
  ...['sh', 'bash', 'json', 'jsonl', 'ebnf', 'text'],
];

const textOf = (html) =>
  html
    .replace(/<\/?span[^>]*>/g, '')
    .replace(
      /&(lt|gt|quot|#39|amp);/g,
      (_, name) => ({ lt: '<', gt: '>', quot: '"', '#39': "'", amp: '&' })[name],
    );
const significant = (source) =>
  tokenize(source).filter(({ kind }) => kind !== 'space' && kind !== 'comment');
const kindsIn = (source) =>
  Object.fromEntries(significant(source).map(({ kind, text }) => [text, kind]));

const TOKEN_KINDS = {
  Ident: ['x_1', 'name'],
  Int: ['1_000u64', 'number'],
  Hex: ['0xFF_00', 'number'],
  Bytes: [String.raw`b"a\"\x00"`, 'bytes'],
  Str: [String.raw`"a\\"`, 'string'],
  LParen: ['(', 'punctuation'],
  RParen: [')', 'punctuation'],
  LBrace: ['{', 'punctuation'],
  RBrace: ['}', 'punctuation'],
  LBracket: ['[', 'punctuation'],
  RBracket: [']', 'punctuation'],
  Comma: [',', 'punctuation'],
  Colon: [':', 'punctuation'],
  ColonColon: ['::', 'punctuation'],
  Semicolon: [';', 'punctuation'],
  Dot: ['.', 'punctuation'],
  Range: ['..', 'operator'],
  Assign: ['=', 'operator'],
  Eq: ['==', 'operator'],
  Ne: ['!=', 'operator'],
  Lt: ['<', 'operator'],
  Le: ['<=', 'operator'],
  Gt: ['>', 'operator'],
  Ge: ['>=', 'operator'],
  Plus: ['+', 'operator'],
  PlusPlus: ['++', 'operator'],
  Minus: ['-', 'operator'],
  Star: ['*', 'operator'],
  Slash: ['/', 'operator'],
  Percent: ['%', 'operator'],
  PlusPercent: ['+%', 'operator'],
  MinusPercent: ['-%', 'operator'],
  StarPercent: ['*%', 'operator'],
  Shl: ['<<', 'operator'],
  Shr: ['>>', 'operator'],
  And: ['&', 'operator'],
  Or: ['|', 'operator'],
  Xor: ['^', 'operator'],
  Not: ['~', 'operator'],
  Bang: ['!', 'operator'],
  AndAnd: ['&&', 'operator'],
  OrOr: ['||', 'operator'],
  Arrow: ['->', 'operator'],
  FatArrow: ['=>', 'operator'],
  Eof: ['', undefined],
};

test('every token kind of the scanner is one token here', () => {
  const [, variants] = /pub enum TokenKind \{([^]*?)\n\}/.exec(
    read('crates/milkybar-source/src/scan.rs'),
  );
  const names = Array.from(variants.matchAll(/^ {4}(\w+)/gm), ([, name]) => name);
  assert.deepEqual(names, Object.keys(TOKEN_KINDS));
  for (const [name, [text, kind]] of Object.entries(TOKEN_KINDS)) {
    assert.deepEqual(tokenize(text), kind ? [{ kind, text }] : [], name);
  }
});

test('the text of every tracked program is unchanged and holds no unknown character', () => {
  assert.ok(programs.length > 400);
  for (const path of programs) {
    const source = read(path);
    assert.equal(textOf(highlight(source)), source, path);
    assert.ok(!tokenize(source).some(({ kind }) => kind === 'error'), path);
  }
});

test('every language keeps the text of whole, cut and foreign input', () => {
  const sources = [
    read('examples/unified/commit_reveal.mb'),
    read('crates/milkybar-cli/README.md').slice(0, 6000),
    '$ milkybar run a.mb --seed 0x1 # "x\nout <b>\n$ ',
    '{"a": [1, -2.5e3, true, "\\"", null]}',
    ' \r\n\t\u2028é🍫\\',
  ];
  for (const language of LANGUAGES) {
    assert.ok(supports(language), language);
    for (const source of sources) {
      for (let end = 0; end <= source.length; end += end < 80 ? 1 : 97) {
        const cut = source.slice(0, end);
        assert.equal(textOf(highlight(cut, language)), cut, language);
      }
    }
  }
});

test('markup in the source is escaped', () => {
  const hostile = '</code><script>alert("x")</script>&amp;\'';
  for (const language of [...LANGUAGES, 'unknown', 'constructor']) {
    const html = highlight(hostile, language);
    assert.ok(!/<(?!\/?span)/.test(html), language);
    assert.equal(textOf(html), hostile, language);
  }
});

test('a word is a keyword only in its place', () => {
  const role = kindsIn(
    'protocol P { role A { state secret n: u8 = 0u8; on timeout { send n to B; } } }',
  );
  for (const word of ['protocol', 'role', 'state', 'on', 'timeout', 'send', 'to']) {
    assert.equal(role[word], 'keyword', word);
  }
  assert.equal(role.secret, 'label');
  for (const word of ['role', 'step', 'on', 'match', 'goal', 'state', 'secret', 'nonce', 'hash']) {
    const source = `fn f() { let ${word} = 1; ${word} = ${word} + a.${word}; }`;
    const kinds = tokenize(source).filter(({ text }) => text === word);
    assert.deepEqual(new Set(kinds.map(({ kind }) => kind)), new Set(['name']), word);
  }
});

test('every quoted word of the grammar reference is known in some program or here', () => {
  const grammar = read('docs/single-language/12-grammar-reference.md');
  const blocks = Array.from(grammar.matchAll(/```ebnf\n([^]*?)```/g), ([, block]) => block);
  const expected = new Set(
    blocks.flatMap((block) => Array.from(block.matchAll(/"([A-Za-z]\w*)"/g), ([, word]) => word)),
  );
  const others = [
    'const N: usize = 6 by { 2, 3 };',
    'fn f(n: u8) -> u8 requires n < 3 effects(state, time) {}',
    'type A = distinct [u8; 4] encoding big_endian;',
  ];
  const known = new Set();
  for (const source of [...programs.map(read), ...others]) {
    for (const { kind, text } of tokenize(source)) if (kind !== 'name') known.add(text);
  }
  assert.ok(expected.size > 50);
  assert.deepEqual(
    [...expected].filter((word) => !known.has(word)),
    [],
  );
});

test('names have the kind of what they stand for', () => {
  const kinds = kindsIn(
    'struct Pair { a: u8 } role A { secret k = random(Scalar); } A -> B: k; fn double(x: Pair) {} double(p);',
  );
  assert.deepEqual(
    [kinds.Pair, kinds.u8, kinds.A, kinds.B, kinds.random, kinds.Scalar, kinds.double, kinds.p],
    ['type', 'type', 'role', 'role', 'builtin', 'type', 'function', 'name'],
  );
});

test('a diff marks each changed line and highlights the code in it', () => {
  assert.equal(
    highlight('-let x = 1;\n+/* a\n+b */\n y\n', 'diff-milkybar'),
    '<span class="tok-deleted">-<span class="tok-keyword">let</span> x ' +
      '<span class="tok-operator">=</span> <span class="tok-number">1</span>;</span>\n' +
      '<span class="tok-inserted">+<span class="tok-comment">/* a</span></span>\n' +
      '<span class="tok-inserted">+<span class="tok-comment">b */</span></span>\n y\n',
  );
});

test('a session separates commands from their output', () => {
  const kinds = tokenize('$ milkybar scan --json a.mb | wc\nok: "a"\n', 'console');
  assert.deepEqual(
    kinds
      .filter(({ kind }) => kind !== 'space' && kind !== 'text')
      .map(({ kind, text }) => [kind, text]),
    [
      ['prompt', '$ '],
      ['option', '--json'],
      ['operator', '|'],
      ['output', 'ok: "a"\n'],
    ],
  );
});

test('long unfinished input takes linear time', () => {
  const pieces = [
    '"' + 'a'.repeat(50_000),
    '"a\\'.repeat(20_000),
    '/*'.repeat(30_000),
    '{'.repeat(30_000),
  ];
  const started = performance.now();
  for (const language of LANGUAGES) for (const source of pieces) tokenize(source, language);
  assert.ok(performance.now() - started < 20_000);
});

test('the browser script defines the same functions', () => {
  const scope = {};
  new Function('globalThis', classicScript(read('site/docs/highlight.js'), 'code'))(scope);
  const source = read('examples/goals/schnorr.mb');
  assert.equal(scope.code.highlight(source), highlight(source));
  assert.ok(scope.code.supports('milkybar'));
});
