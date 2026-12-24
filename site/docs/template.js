import { escapeHtml } from './highlight.js';

function links(pages) {
  const items = pages.map(({ title, href, current }) => {
    const here = current ? ' aria-current="page"' : '';
    return `<li><a href="${href}"${here}>${escapeHtml(title)}</a></li>`;
  });
  return `<ul>${items.join('')}</ul>`;
}

function contents(entries) {
  const items = entries.map(({ id, html, children }) => {
    const nested = children.length ? contents(children) : '';
    return `<li><a href="#${id}">${html}</a>${nested}</li>`;
  });
  return `<ul>${items.join('')}</ul>`;
}

function neighbour(page, rel, label) {
  if (!page) return '';
  return `<a class="pager-${rel}" rel="${rel}" href="${page.href}">${label}: ${escapeHtml(page.title)}</a>`;
}

/** The HTML of one page, without a design. README.md documents what it receives. */
export function page({ title, description, nav, toc, html, prev, next, root, edit }) {
  const groups = nav.map(
    ({ title: name, pages }) =>
      `<div class="nav-group"><p class="nav-title">${escapeHtml(name)}</p>${links(pages)}</div>`,
  );
  const outline = toc.length
    ? `<nav class="toc" aria-label="On this page"><p class="nav-title">On this page</p>${contents(toc)}</nav>`
    : '';
  const source = edit ? `<p class="edit"><a href="${edit}">Edit this page on GitHub</a></p>` : '';
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="light dark">
<title>${escapeHtml(title)} · Milkybar</title>
<meta name="description" content="${escapeHtml(description)}">
</head>
<body>
<a class="skip" href="#content">Skip to the content</a>
<header class="site"><a href="${root}index.html">Milkybar</a></header>
<nav class="nav" aria-label="Documentation">${groups.join('')}</nav>
<main id="content">
<article>
${html}</article>
${source}
<nav class="pager" aria-label="Previous and next page">${neighbour(prev, 'prev', 'Previous')}${neighbour(next, 'next', 'Next')}</nav>
</main>
${outline}
</body>
</html>
`;
}
