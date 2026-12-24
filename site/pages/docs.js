import { escapeHtml } from '../docs/highlight.js';
import { foot, head, top } from './shell.js';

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

const FIGURE = /<figure class="code"([^>]*)>(?:<figcaption>([\s\S]*?)<\/figcaption>)?/g;

function caption(attributes, file) {
  const [, language = ''] = attributes.match(/data-language="([^"]*)"/) ?? [];
  const fails = / data-fails/.test(attributes);
  if (file) return `<span class="name">${file}</span>`;
  if (fails) return '<span>Terminal. Each command exits with 1.</span>';
  return `<span>${LANGUAGES[language] ?? 'Text'}</span>`;
}

const withBars = (html) =>
  html.replace(
    FIGURE,
    (_, attributes, file) =>
      `<figure class="code"${attributes}><figcaption class="code-h">${caption(attributes, file)}<span class="acts"></span></figcaption>`,
  );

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
      <kbd aria-hidden="true">/</kbd>
      <ul id="q-list" role="listbox" aria-label="Results" hidden></ul>
      <p class="vh" role="status" id="q-status"></p>
    </div>
    <p class="jump"><a href="#all-pages">All pages</a>${jump}</p>
  </div>
  <main id="content" class="prose">
<article>
${withBars(html)}</article>
${source}
<nav class="pager" aria-label="Previous and next page">${neighbour(prev, 'prev', 'Previous')}${neighbour(next, 'next', 'Next')}</nav>
  </main>
  ${contents}
  <nav class="doc-nav" id="all-pages" aria-label="Documentation">${groups.join('')}</nav>
</div>
${foot({ root, scripts: ['assets/docs.js'] })}`;
  };
}
