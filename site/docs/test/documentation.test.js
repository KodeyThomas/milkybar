import assert from 'node:assert/strict';
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, posix } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { build, documentation } from '../build.js';
import { parse } from '../markdown.js';
import { groups } from '../pages.js';
import { BuildError } from '../site.js';

const SPEC = 'docs/single-language/SPEC.md';
const root = fileURLToPath(new URL('../../..', import.meta.url));
const read = (path) => readFileSync(join(root, path), 'utf8');
const files = documentation();
const pagesOf = (made) => [...made].filter(([path]) => path.endsWith('.html'));
const pages = pagesOf(files);
const articles = pagesOf(documentation({ template: ({ html }) => html }));

test('the same sources give the same bytes', () => {
  const again = documentation();
  assert.deepEqual([...again.keys()], [...files.keys()]);
  for (const [path, content] of files) {
    assert.ok(Buffer.from(content).equals(Buffer.from(again.get(path))), path);
  }
});

test('each page has a title, a description and an outline without gaps', () => {
  const titles = new Set();
  for (const [path, html] of pages) {
    const levels = Array.from(html.matchAll(/<h([1-6])[ >]/g), ([, level]) => Number(level));
    assert.equal(levels[0], 1, path);
    assert.equal(levels.filter((level) => level === 1).length, 1, path);
    levels.reduce((above, level) => {
      assert.ok(level <= above + 1, `${path}: h${level} after h${above}`);
      return level;
    });
    const title = /<title>(.+)<\/title>/.exec(html)[1];
    assert.match(html, /<meta name="description" content="[^"]{10,160}">/, path);
    titles.add(title + posix.dirname(path));
  }
  assert.equal(titles.size, pages.length);
});

test('every anchor of the specification is on its first page and leads to its new place', () => {
  const index = files.get('specification/index.html');
  const links = JSON.parse(files.get('links.json'))[SPEC];
  const { ids } = parse(read(SPEC));
  assert.ok(ids.size > 200);
  for (const id of ids) {
    const [path, anchor = id] = links[id].split('#');
    assert.ok(files.get(path).includes(` id="${anchor}"`), id);
    const isRule = /^[A-Z]\d+$/.test(id);
    assert.ok(isRule || index.includes(` id="${id}"`), id);
  }
});

test('all of the specification is on some page', () => {
  const headings = [...parse(read(SPEC)).blocks].filter(({ heading }) => heading?.level === 2);
  const shown = groups.flatMap(({ pages: members }) =>
    members.filter(({ source }) => source === SPEC).flatMap(({ sections }) => sections),
  );
  assert.deepEqual(
    shown,
    headings.map(({ heading }) => heading.id),
  );
});

test('an article holds no script, no inline style and no handler', () => {
  for (const [path, html] of articles) {
    assert.ok(!/<(?:script|iframe|style|link)|\sstyle=|\son\w+=/i.test(html), path);
  }
});

test('every page works from any directory and loads nothing from another host', () => {
  for (const [path, html] of pages) {
    const loaded = html.matchAll(/\ssrc="([^"]*)"|<link[^>]*\shref="([^"]*)"/g);
    for (const [tag, src, href] of loaded) {
      assert.ok(!/^(?:[a-z]+:|\/)/i.test(src ?? href), `${path}: ${tag}`);
    }
    assert.ok(!/\s(?:href|src)="\//.test(html), path);
  }
});

test('every diagram is drawn, and no code holds an unknown character', () => {
  const html = pages.map(([, content]) => content).join('');
  const sources = new Set(
    groups.flatMap(({ pages: members }) => members.map(({ source }) => source)),
  );
  const diagrams = [...sources]
    .map(read)
    .join('')
    .match(/^```mermaid$/gm).length;
  assert.equal(html.match(/<figure class="diagram">/g).length, diagrams);
  assert.ok(!html.includes('tok-error'));
});

test('README.md documents every class of an article', () => {
  const readme = read('site/docs/README.md');
  const used = new Set();
  for (const [, html] of articles) {
    for (const [, names] of html.matchAll(/\sclass="([^"]*)"/g)) {
      for (const name of names.split(' ')) used.add(name.replace(/^language-.*/, 'language-…'));
    }
  }
  const missing = [...used].filter((name) => !new RegExp(`[\`"]${name}[\`"]`).test(readme));
  assert.deepEqual(missing, []);
});

test('no page is large', () => {
  for (const [path, html] of pages) assert.ok(html.length < 200_000, `${path}: ${html.length}`);
  assert.ok(files.get('search.json').length < 150_000);
});

test('the search script finds a rule', () => {
  const scope = {};
  new Function('globalThis', files.get('search.js'))(scope);
  const [first] = scope.milkybarSearch.search('E11');
  assert.equal(first.href, 'specification/effects.html#E11');
  assert.ok(files.has(first.href.split('#')[0]));
});

test('a build replaces an earlier one and no other directory', () => {
  const out = mkdtempSync(join(tmpdir(), 'milkybar-docs-'));
  try {
    const target = join(out, 'docs');
    build({ out: target });
    writeFileSync(join(target, 'stale.html'), '');
    build({ out: target, template: ({ title }) => `<h1>${title}</h1>` });
    assert.ok(!existsSync(join(target, 'stale.html')));
    assert.equal(readFileSync(join(target, 'grammar.html'), 'utf8'), '<h1>Grammar reference</h1>');
    writeFileSync(join(out, 'mine.txt'), '');
    assert.throws(() => build({ out }), BuildError);
    assert.ok(existsSync(join(out, 'mine.txt')));
  } finally {
    rmSync(out, { recursive: true });
  }
});
