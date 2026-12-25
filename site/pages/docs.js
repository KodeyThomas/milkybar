import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { escapeHtml } from '../docs/highlight.js';
import { PROGRAMS } from './playground.js';
import { foot, head, mark, top } from './shell.js';

const repository = join(dirname(fileURLToPath(import.meta.url)), '../..');
const laidOut = (source) => source.replace(/\/\/.*$/gm, '').replace(/\s+/g, '');
const STARTS = new Map(PROGRAMS.map(({ id, path }) => [laidOut(readFileSync(join(repository, path), 'utf8')), id]));

const LANGUAGES = {
  milkybar: 'Milkybar',
  mb: 'Milkybar',
  console: 'Terminal',
  sh: 'Shell',
  bash: 'Shell',
  json: 'JSON',
  jsonl: 'JSON Lines',
  ebnf: 'EBNF',
  diff: 'Change',
  'diff-milkybar': 'Change',
  rust: 'Rust',
  toml: 'TOML',
  yaml: 'YAML',
};

const FIGURE = /<figure class="code"([^>]*)>(?:<figcaption>([\s\S]*?)<\/figcaption>)?([\s\S]*?)<\/figure>/g;
const VERDICT = new RegExp(`<code>(${Object.keys(mark).join('|')})</code>`, 'g');
const ATTACKER = /\b(TAMPERED|DROPPED|VIOLATED|DERIVED|ATTACKER-CHOSEN)\b(?![^<]*>)/g;
const PRINTED = ['console', 'text', ''];

const textOf = (html) =>
  html
    .replace(/<[^>]*>/g, '')
    .replace(/&(lt|gt|quot|#39|amp);/g, (_, name) => ({ lt: '<', gt: '>', quot: '"', '#39': "'", amp: '&' })[name]);

function caption(attributes, file) {
  const [, language = ''] = attributes.match(/data-language="([^"]*)"/) ?? [];
  const fails = / data-fails/.test(attributes);
  if (file) return `<span class="name">${file}</span>`;
  if (fails) return '<span>Terminal. Each command exits with 1.</span>';
  return `<span>${LANGUAGES[language] ?? 'Text'}</span>`;
}

/** The article with a bar on each code block, the mark of each verdict and the attacker's words in the attacker's colour. */
function dressed(html, root) {
  const figures = [];
  const kept = html.replace(FIGURE, (_, attributes, file, inside) => {
    const [, language = ''] = attributes.match(/data-language="([^"]*)"/) ?? [];
    const start = language === 'milkybar' ? STARTS.get(laidOut(textOf(inside))) : undefined;
    const link = start ? `<a href="${root}playground.html#${start}">Open in the playground</a>` : '';
    const body = PRINTED.includes(language) ? inside.replace(ATTACKER, '<span class="alt">$1</span>') : inside;
    figures.push(`<figure class="code"${attributes}><figcaption class="code-h">${caption(attributes, file)}<span class="acts">${link}</span></figcaption>${body}</figure>`);
    return `<figure data-kept="${figures.length - 1}"></figure>`;
  });
  return kept
    .replace(VERDICT, (_, word) => `<code class="word">${mark[word]}${word}</code>`)
    .replace(/<figure data-kept="(\d+)"><\/figure>/g, (_, index) => figures[Number(index)]);
}

function links(pages) {
  const items = pages.map(({ title, href, current }) => {
    const here = current ? ' aria-current="page"' : '';
    return `<li><a href="${href}"${here}>${escapeHtml(title)}</a></li>`;
  });
  return `<ul>${items.join('')}</ul>`;
}

function outline(entries) {
  const items = entries.map(({ id, html, children }) => {
    const nested = children.length ? outline(children) : '';
    return `<li><a href="#${id}">${html}</a>${nested}</li>`;
  });
  return `<ul>${items.join('')}</ul>`;
}

function neighbour(page, rel, label) {
  if (!page) return '<span></span>';
  return `<a class="pager-${rel}" rel="${rel}" href="${page.href}"><span>${label}</span>${escapeHtml(page.title)}</a>`;
}

/** The template of the documentation. With `url`, pages name their own address. */
export function docsTemplate({ url } = {}) {
  return ({ title, description, nav, toc, html, prev, next, root, path, edit }) => {
    const groups = nav.map(({ title: name, pages }) => {
      const open = pages.some(({ current }) => current);
      return `<details class="nav-group"${open || nav.length < 3 ? ' open' : ''}><summary>${escapeHtml(name)}</summary>${links(pages)}</details>`;
    });
    const contents = toc.length
      ? `<nav class="toc" id="on-this-page" aria-labelledby="toc-title"><h2 id="toc-title">On this page</h2>${outline(toc)}</nav>`
      : '';
    const jump = toc.length ? '<a href="#on-this-page">On this page</a>' : '';
    const source = edit ? `<p class="edit"><a href="${edit}">Edit this page on GitHub</a></p>` : '';
    const here = path.startsWith('tutorials/') ? 'tutorials' : 'docs';
    return `${head({
      title: `${title} · Milkybar`,
      description,
      root,
      path: `docs/${path}`,
      url,
      styles: ['docs.css'],
    })}
${top({ root, here })}
<div class="wrap doc">
  <div class="doc-bar">
    <div class="search" data-script="${root}docs/search.js" data-base="${root}docs/" hidden>
      <input id="q" type="search" role="combobox" aria-label="Search the documentation" aria-expanded="false" aria-controls="q-list" aria-autocomplete="list" autocomplete="off" spellcheck="false" placeholder="Search the documentation">
      <ul id="q-list" role="listbox" aria-label="Results" tabindex="-1" hidden></ul>
      <p class="vh" role="status" id="q-status"></p>
    </div>
    <p class="jump"><a href="#all-pages">All pages</a>${jump}</p>
  </div>
  <main id="content" class="prose">
<article>
${dressed(html, root)}</article>
${source}
<nav class="pager" aria-label="Previous and next page">${neighbour(prev, 'prev', 'Previous')}${neighbour(next, 'next', 'Next')}</nav>
  </main>
  ${contents}
  <nav class="doc-nav" id="all-pages" aria-label="Documentation">${groups.join('')}</nav>
</div>
${foot({ root, scripts: ['assets/docs.js'] })}`;
  };
}
