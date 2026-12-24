import assert from 'node:assert/strict';
import { test } from 'node:test';
import { isTrail, parse, render, slug, titleOf } from '../markdown.js';

function convert(source, page = {}) {
  const problems = [];
  const html = render(parse(source).blocks, {
    promote: 0,
    link: (href) => href,
    image: (src) => ({ src }),
    report: (problem) => problems.push(problem),
    ...page,
  });
  return { html, problems };
}

test('anchors follow the rules of GitHub', () => {
  for (const [heading, anchor] of [
    ['What `scan` reads', 'what-scan-reads'],
    ['`milkybar scan --json`', 'milkybar-scan---json'],
    ['`milkybar scan --engine ast|vm|both`', 'milkybar-scan---engine-astvmboth'],
    ['1 · Write a first program', '1--write-a-first-program'],
    ["When `scan` can't decide", 'when-scan-cant-decide'],
    ['4.7 When the WS13.8 guard lifts', '47-when-the-ws138-guard-lifts'],
    ['`std/algebra.mb`', 'stdalgebramb'],
    ['snake_case Ünïcode 日本', 'snake_case-ünïcode-日本'],
    ['🍫 Milkybar', '-milkybar'],
  ]) {
    assert.deepEqual([...parse(`## ${heading}`).ids], [anchor]);
  }
  assert.equal(slug('A  B'), 'a--b');
});

test('equal headings get numbers in document order', () => {
  const { ids } = parse('# A\n## A\n## A-1\n### A\n```\n# A\n```\n');
  assert.deepEqual([...ids], ['a', 'a-1', 'a-1-1', 'a-2']);
});

test('an explicit anchor before a heading stays with it, and one in a text stays there', () => {
  const { blocks } = parse('One.\n\n<a id="old"></a>\n### New name\n\nText <a name="here"></a>.');
  assert.deepEqual(
    blocks.map(({ ids }) => ids),
    [[], ['old', 'new-name'], ['here']],
  );
  const { html, problems } = convert('<a id="old"></a>\n### New name\n\nText <a name="here"></a>.');
  assert.match(html, /^<a id="old"><\/a><div class="heading"><h3 id="new-name">New name<\/h3>/);
  assert.match(html, /<p>Text <a id="here"><\/a>\.<\/p>/);
  assert.deepEqual(problems, []);
});

test('a paragraph that states a rule has the name of the rule as its id', () => {
  const { html } = convert('**E11. Target.** Text.\n\n**T1.** Text.\n\n**Note.** See **T1.**');
  assert.deepEqual(html.match(/<p[^>]*>/g), ['<p id="E11">', '<p id="T1">', '<p>']);
});

test('a heading has its permalink beside it and moves up with the page', () => {
  const { html } = convert('## A\n\n### B `c` & "d"', { promote: 1 });
  assert.equal(
    html,
    '<h1 id="a">A</h1>\n<div class="heading"><h2 id="b-c--d">B <code>c</code> &amp; &quot;d&quot;</h2>' +
      '<a class="heading-link" href="#b-c--d" aria-label="Link to “B c &amp; &quot;d&quot;”">#</a></div>\n',
  );
});

test('raw HTML is reported and never reaches the page', () => {
  for (const source of [
    '<script>alert(1)</script>',
    'Text <img src=x onerror=alert(1)> more',
    '<a id="x" onclick="alert(1)">x</a>',
    '<a id="x&quot;onclick=">x</a>',
    '<details>\n\nText\n\n</details>',
    '| a |\n|---|\n| <b onclick=x>b</b> |',
  ]) {
    const { html, problems } = convert(source);
    assert.ok(problems.length > 0, source);
    assert.ok(!/<(?:script|img|b|details|a [^>]*on)/.test(html), html);
  }
  assert.deepEqual(convert('<!-- a note -->'), { html: '', problems: [] });
});

test('hostile text, links, titles and code information are escaped', () => {
  const bad = '"><script>alert(1)</script>';
  for (const source of [
    `[a](<x.md${bad}>)`,
    `[a](x.md '${bad}')`,
    `![${bad}](x.png)`,
    `# ${bad.replaceAll('<', '\\<')}`,
    `\`${bad}\``,
    `\`\`\`${bad}\n${bad}\n\`\`\``,
    `\`\`\`milkybar a${bad}.mb\n${bad}\n\`\`\``,
    `\`\`\`mermaid\nflowchart TB\n  a["${bad}"] -. ${bad} .-> b\n\`\`\``,
    `    ${bad}`,
  ]) {
    assert.ok(!convert(source).html.includes('<script'), source);
  }
  assert.ok(!convert('[a](javascript:alert(1)) ![b](javascript:x)').html.includes('href'));
});

test('code has its language, its file and its escaped text', () => {
  const { html } = convert('```milkybar a.mb\nlet x = 1 < 2;\n```\n\n```console fails\n$ x\n```');
  assert.match(
    html,
    /^<figure class="code" data-language="milkybar" data-file="a\.mb"><figcaption>a\.mb<\/figcaption><pre><code class="language-milkybar"><span class="tok-keyword">let<\/span> x /,
  );
  assert.match(html, /<figure class="code" data-language="console" data-fails><pre>/);
});

test('a program without a language is recognised, and other text is not', () => {
  const language = (text) =>
    /data-language="(\w+)"/.exec(convert(`\`\`\`\n${text}\n\`\`\``).html)[1];
  assert.equal(language('protocol P {\n}'), 'milkybar');
  assert.equal(language('$ milkybar run a.mb'), 'console');
  assert.equal(language('protocol Schnorr\n  model: one session'), 'text');
  assert.equal(language('import json\nprint()'), 'text');
});

test('a table scrolls in its own box and has header cells', () => {
  const { html } = convert('| a | b |\n|---|---:|\n| `x \\| y` | 1 |');
  assert.match(html, /^<div class="table"><table>/);
  assert.match(html, /<th scope="col">a<\/th>\s*<th scope="col" class="align-right">b<\/th>/);
  assert.match(html, /<td><code>x \| y<\/code><\/td>\s*<td class="align-right">1<\/td>/);
});

test('the links between files of a set are recognised', () => {
  const first = (source) => isTrail(parse(source).blocks[0]);
  assert.ok(first('[Tutorials](a.md) / Previous: [A](b.md) / Next: [B](c.md)'));
  assert.ok(first('[Plan](a.md)'));
  assert.ok(!first('See [Plan](a.md) / [B](b.md)'));
  assert.ok(!first('Text'));
  assert.equal(titleOf('12a · Known limitations'), 'Known limitations');
  assert.equal(titleOf('2 rings'), '2 rings');
});
