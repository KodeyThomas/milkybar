import { escapeHtml } from '../docs/highlight.js';

export const GITHUB = 'https://github.com/KodeyThomas/milkybar';
export const blob = (path) => `${GITHUB}/blob/main/${path}`;
export const REVISION = 'milkybar-0.1';

const TAGLINE = 'Write a cryptographic protocol. Find out how it breaks.';

function grain() {
  const squares = [];
  for (let y = 1; y < 18; y += 3) {
    for (let x = 1; x < 18; x += 3) {
      if (Math.hypot(x + 1 - 9, y + 1 - 9) <= 7.6) squares.push(`M${x} ${y}h2v2h-2z`);
    }
  }
  return squares.join('');
}

const shape = (name, body) =>
  `<svg class="mk mk-${name}" viewBox="0 0 18 18" width="18" height="18" aria-hidden="true">${body}</svg>`;

export const mark = {
  HOLDS: shape('holds', '<circle cx="9" cy="9" r="7" fill="currentColor"/>'),
  VIOLATED: shape('violated', `<path d="${grain()}" fill="currentColor"/>`),
  UNKNOWN: shape('unknown', '<circle cx="9" cy="9" r="6" fill="none" stroke="currentColor" stroke-width="2"/>'),
  VACUOUS: shape('vacuous', '<rect x="2" y="8" width="14" height="2" fill="currentColor"/>'),
  UNSUPPORTED: shape(
    'unsupported',
    '<rect x="3" y="3" width="12" height="12" fill="none" stroke="currentColor" stroke-width="2" stroke-dasharray="2 2"/>',
  ),
};

const WIRE =
  '<svg viewBox="0 0 46 14" width="46" height="14" aria-hidden="true" fill="none" stroke-width="3">' +
  '<path class="w0" d="M0 7h18"/><path class="w1" d="M28 7h18"/>' +
  '<rect class="n" x="18" y="2" width="10" height="10" stroke-width="2.4"/></svg>';

/** The start of a page. `root` leads from the page to the top of the site, `url` is the address of that top. */
export function head({ title, description, root = '', path = '', url, styles = [] }) {
  const absolute = url
    ? [
        `<link rel="canonical" href="${url}${path === 'index.html' ? '' : path}">`,
        `<meta property="og:url" content="${url}${path === 'index.html' ? '' : path}">`,
        `<meta property="og:image" content="${url}assets/card.png">`,
        '<meta property="og:image:width" content="1200">',
        '<meta property="og:image:height" content="630">',
        '<meta property="og:image:alt" content="A wire runs from a prover to a verifier. Past the attacker in the middle it is red.">',
        '<meta name="twitter:card" content="summary_large_image">',
      ]
    : [];
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="light dark">
<title>${escapeHtml(title)}</title>
<meta name="description" content="${escapeHtml(description)}">
<meta property="og:type" content="website">
<meta property="og:site_name" content="Milkybar">
<meta property="og:title" content="${escapeHtml(title)}">
<meta property="og:description" content="${escapeHtml(description)}">
${absolute.join('\n')}${absolute.length ? '\n' : ''}<link rel="icon" href="${root}assets/favicon.svg" type="image/svg+xml">
${['site.css', ...styles].map((name) => `<link rel="stylesheet" href="${root}assets/${name}">`).join('\n')}
</head>
<body>
<a class="skip" href="#content">Skip to the content</a>`;
}

export function top({ root = '', here, extra = '' }) {
  const item = (href, text, key) =>
    `<li><a href="${href}"${key && key === here ? ' aria-current="page"' : ''}>${text}</a></li>`;
  return `<header class="wrap top">
  <a class="brand" href="${root}index.html">${WIRE}Milkybar</a>
  <nav aria-label="Site">
    <ul>
      ${item(`${root}docs/tutorials/index.html`, 'Tutorials', 'tutorials')}
      ${item(`${root}docs/index.html`, 'Documentation', 'docs')}
      ${item(`${root}playground.html`, 'Playground', 'playground')}
      ${item(GITHUB, 'GitHub')}
    </ul>
  </nav>${extra}
</header>`;
}

export function foot({ root = '', scripts = [] }) {
  return `<footer class="foot">
  <div class="wrap">
    <div>
      <p>Milkybar is open source under the MIT licence. The language revision is <code>${REVISION}</code>. Its specification is signed off, and later 0.x revisions may change the language.</p>
      <p>This project is not connected with any product or company of the same name.</p>
    </div>
    <ul>
      <li><a href="${GITHUB}">Source</a></li>
      <li><a href="${root}docs/changelog.html">Changelog</a></li>
      <li><a href="${blob('LICENSE')}">Licence</a></li>
      <li><a href="${root}docs/known-limitations.html">Known limitations</a></li>
    </ul>
  </div>
</footer>
${['assets/site.js', ...scripts].map((name) => `<script src="${root}${name}" defer></script>`).join('\n')}
</body>
</html>
`;
}

export { TAGLINE };
