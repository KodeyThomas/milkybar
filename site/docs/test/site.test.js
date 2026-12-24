import assert from 'node:assert/strict';
import { test } from 'node:test';
import { BuildError, generate } from '../site.js';

const SVG =
  '<svg xmlns="http://www.w3.org/2000/svg" width="36" height="52" viewBox="0 0 36 52"></svg>';
const FILES = {
  'README.md': '# Root\n\nIntro.\n\n## Use\n\nRun.\n\n## Build\n\n### Deep\n\nText.\n',
  'docs/a.md':
    '# 1 · First page\n\n[Index](../README.md) / Next: [B](spec.md)\n\n## One\n\n' +
    '[same](#one) [page](spec.md) [part](spec.md#deep-rule) [old](spec.md#old) [rule](spec.md#R2) ' +
    '[top](spec.md#rules) [use](../README.md#use) [left out](../README.md#deep) [code](../src/x.rs) ' +
    '[line](../src/x.rs#L4) [folder](../src/) [web](https://example.com/a#b)\n\n![Draws](x.svg)\n',
  'docs/spec.md':
    '# Spec\n\n## Start\n\nHello [rules](#rules).\n\n## Rules\n\n**R2.** Text.\n\n' +
    '<a id="old"></a>\n### Deep rule\n\n[up](#rules) [here](#deep-rule) [start](#start)\n',
  'docs/x.svg': SVG,
  'src/x.rs': 'fn main() {}\n',
};
const GROUPS = [
  {
    title: 'Learn it',
    summary: 'S.',
    pages: [{ path: 'a.html', source: 'docs/a.md', description: 'A.' }],
  },
  {
    title: 'Look up',
    summary: 'T.',
    pages: [
      { path: 'use.html', source: 'README.md', title: 'Use', sections: ['use'], description: 'U.' },
      {
        path: 'spec/index.html',
        source: 'docs/spec.md',
        intro: true,
        sections: ['start'],
        contents: true,
        description: 'I.',
      },
      { path: 'spec/rules.html', source: 'docs/spec.md', sections: ['rules'], description: 'R.' },
    ],
  },
];

function make(changes = {}, groups = GROUPS, seen = []) {
  const contents = { ...FILES, ...changes };
  return generate({
    repository: {
      files: new Set(Object.keys(contents)),
      read: (path) => Buffer.from(contents[path]),
    },
    site: { title: 'Docs', description: 'D.' },
    groups,
    template: (page) => {
      seen.push(page);
      return page.html;
    },
  });
}

function problemsOf(changes, groups) {
  try {
    make(changes, groups);
  } catch (error) {
    assert.ok(error instanceof BuildError, error.stack);
    return error.problems;
  }
  return [];
}

test('links lead to pages, to parts of pages and to GitHub', () => {
  const html = make().get('a.html');
  const links = Object.fromEntries(
    Array.from(html.matchAll(/<a href="([^"]*)"[^>]*>([^<]*)<\/a>/g), ([, href, text]) => [
      text,
      href,
    ]),
  );
  const github = 'https://github.com/KodeyThomas/milkybar';
  assert.deepEqual(links, {
    same: '#one',
    page: 'spec/index.html',
    part: 'spec/rules.html#deep-rule',
    old: 'spec/rules.html#old',
    rule: 'spec/rules.html#R2',
    top: 'spec/rules.html',
    use: 'use.html',
    'left out': `${github}/blob/main/README.md#deep`,
    code: `${github}/blob/main/src/x.rs`,
    line: `${github}/blob/main/src/x.rs#L4`,
    folder: `${github}/tree/main/src`,
    web: 'https://example.com/a#b',
  });
});

test('a page of one section has it as its title, and the others keep every old anchor', () => {
  const files = make();
  const rules = files.get('spec/rules.html');
  assert.match(rules, /^<h1 id="rules">Rules<\/h1>/);
  assert.match(rules, /<a id="old"><\/a><div class="heading"><h2 id="deep-rule">/);
  assert.match(
    rules,
    /<a href="#rules">up<\/a> <a href="#deep-rule">here<\/a> <a href="index\.html#start">/,
  );
  const index = files.get('spec/index.html');
  for (const id of ['spec', 'start', 'rules', 'old', 'deep-rule']) {
    assert.ok(index.includes(` id="${id}"`), id);
  }
  const links = JSON.parse(files.get('links.json'));
  assert.deepEqual(links['docs/spec.md'], {
    '': 'spec/index.html',
    spec: 'spec/index.html',
    start: 'spec/index.html#start',
    rules: 'spec/rules.html',
    R2: 'spec/rules.html#R2',
    old: 'spec/rules.html#old',
    'deep-rule': 'spec/rules.html#deep-rule',
  });
});

test('the template receives the place of a page', () => {
  const seen = [];
  make({}, GROUPS, seen);
  const page = seen.find(({ path }) => path === 'spec/rules.html');
  assert.equal(page.title, 'Rules');
  assert.equal(page.description, 'R.');
  assert.equal(page.group, 'Look up');
  assert.equal(page.root, '../../');
  assert.deepEqual(page.prev, { title: 'Spec', href: 'index.html' });
  assert.equal(page.next, undefined);
  assert.equal(page.edit, 'https://github.com/KodeyThomas/milkybar/edit/main/docs/spec.md');
  assert.deepEqual(page.toc, [
    { id: 'deep-rule', text: 'Deep rule', html: 'Deep rule', children: [] },
  ]);
  assert.deepEqual(page.nav, [
    { title: 'Learn it', pages: [{ title: 'First page', href: '../a.html', current: false }] },
    {
      title: 'Look up',
      pages: [
        { title: 'Use', href: '../use.html', current: false },
        { title: 'Spec', href: 'index.html', current: false },
        { title: 'Rules', href: 'rules.html', current: true },
      ],
    },
  ]);
  const index = seen.find(({ path }) => path === 'index.html');
  assert.equal(index.root, '../');
  assert.deepEqual(index.next, { title: 'First page', href: 'a.html' });
});

test('an image is copied with its size, and a trail of links is left out', () => {
  const files = make();
  assert.equal(files.get('images/x.svg').toString(), SVG);
  const html = files.get('a.html');
  assert.match(
    html,
    /<img src="images\/x\.svg" alt="Draws" width="36" height="52" loading="lazy">/,
  );
  assert.match(
    html,
    /^<h1 id="1--first-page">First page<\/h1>\n<div class="heading"><h2 id="one">/,
  );
});

test('the search index has a section for each heading and rule', () => {
  const { pages, sections } = JSON.parse(make().get('search.json'));
  const rules = pages.findIndex(({ path }) => path === 'spec/rules.html');
  assert.deepEqual(
    sections.filter(([page]) => page === rules),
    [
      [rules, '', '', 'Text.', ''],
      [rules, 'deep-rule', 'Deep rule', 'up here start', ''],
      [rules, 'R2', 'R2', 'Text.', ''],
    ],
  );
});

test('a broken link, anchor, image or section stops the build', () => {
  const a = FILES['docs/a.md'];
  for (const [text, problem] of [
    ['[x](gone.md)', 'docs/a.md: broken link gone.md'],
    ['[x](spec.md#gone)', 'docs/a.md: broken link spec.md#gone: docs/spec.md has no #gone'],
    ['[x](#gone)', 'docs/a.md: broken link #gone: docs/a.md has no #gone'],
    ['[x](../README.md#gone)', 'docs/a.md: broken link ../README.md#gone: README.md has no #gone'],
    ['[x](../../out.md)', 'docs/a.md: broken link ../../out.md'],
    ['[x](ftp://example.com)', 'docs/a.md: broken link ftp://example.com'],
    ['![x](gone.svg)', 'docs/a.md: broken image gone.svg'],
    ['![x](https://example.com/x.svg)', 'docs/a.md: broken image https://example.com/x.svg'],
    ['a <b>c</b>', 'docs/a.md: raw HTML is not supported: <b>'],
  ]) {
    assert.ok(problemsOf({ 'docs/a.md': `${a}\n${text}\n` }).includes(problem), problem);
  }
  const page = { path: 'x.html', source: 'README.md', title: 'X', description: 'X.' };
  const only = (more) => [{ title: 'X', summary: '', pages: [{ ...page, ...more }] }];
  assert.deepEqual(problemsOf({}, only({ omit: ['gone'] })), ['README.md: has no section #gone']);
  assert.ok(
    problemsOf({}, only({ sections: ['gone'] })).includes('README.md: has no section #gone'),
  );
  assert.deepEqual(problemsOf({}, only({ until: 'Gone' })), [
    'README.md: has no paragraph that starts with “Gone”',
  ]);
});

test('a template with a broken link or a repeated id stops the build', () => {
  const files = { files: new Set(['a.md']), read: () => Buffer.from('# A\n') };
  const groups = [
    { title: 'X', summary: '', pages: [{ path: 'a.html', source: 'a.md', description: '' }] },
  ];
  const template = ({ html }) => `${html}<i id="x"></i><i id="x"></i><a href="b.html">b</a>`;
  assert.throws(
    () => generate({ repository: files, site: { title: '', description: '' }, groups, template }),
    ({ problems }) =>
      problems.includes('a.html: broken link b.html') &&
      problems.includes('a.html: two elements have the id x'),
  );
});
