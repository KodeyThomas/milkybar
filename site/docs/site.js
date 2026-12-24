import { posix } from 'node:path';
import { escapeHtml } from './highlight.js';
import {
  codeOf,
  isTrail,
  parse,
  render,
  renderLabel,
  retitle,
  slug,
  textOf,
  titleOf,
} from './markdown.js';

const GITHUB = 'https://github.com/KodeyThomas/milkybar';
const EXCERPT = 160;
const IDENTIFIER = /[\p{L}\p{N}_]+/gu;
const RULE_OR_CODE = /\b[A-Z]\d{1,4}\b/g;
const RULE_LABEL = /^[A-Z]\d+\.(?: Target\.)? /;

export class BuildError extends Error {
  constructor(problems) {
    super(problems.join('\n'));
    this.problems = problems;
  }
}

function relative(from, to) {
  return posix.relative(posix.dirname(from), to);
}

function directoriesOf(files) {
  const directories = new Set();
  for (const file of files) {
    let directory = posix.dirname(file);
    while (directory !== '.' && !directories.has(directory)) {
      directories.add(directory);
      directory = posix.dirname(directory);
    }
  }
  return directories;
}

function excerpt(text) {
  if (text.length <= EXCERPT) return text;
  const cut = text.slice(0, EXCERPT);
  return `${cut.slice(0, cut.lastIndexOf(' '))} …`;
}

/** Splits blocks at each heading of level 2. The text before the first one is section ''. */
function sectionsOf(blocks) {
  const sections = new Map([['', []]]);
  let current = '';
  for (const block of blocks) {
    if (block.heading?.level === 2) {
      current = block.heading.id;
      sections.set(current, []);
    }
    sections.get(current).push(block);
  }
  return sections;
}

function select(page, document, report) {
  const all = sectionsOf(document.blocks);
  const wanted = page.sections
    ? [...(page.intro ? [''] : []), ...page.sections]
    : [...all.keys()].filter((id) => !page.omit?.includes(id));
  for (const id of [...wanted, ...(page.omit ?? [])]) {
    if (!all.has(id)) report(`has no section #${id}`);
  }
  let blocks = wanted.flatMap((id) => all.get(id) ?? []);
  const promote = page.sections?.length === 1 && !page.intro ? 1 : 0;
  const isTop = ({ heading }) => heading?.level === 1 + promote;
  const top = (promote ? blocks : document.blocks).find(isTop);
  if (!top) {
    report('has no heading for its title');
    return { title: '', promote, blocks: [] };
  }
  const title = page.title ?? titleOf(top.heading.text);
  blocks = blocks.filter((block) => block !== top);
  if (blocks.length && isTrail(blocks[0])) blocks = blocks.slice(1);
  if (page.until) {
    const end = blocks.findIndex((block) => textOf(block).startsWith(page.until));
    if (end < 0) report(`has no paragraph that starts with “${page.until}”`);
    else blocks = blocks.slice(0, end);
  }
  return { title, promote, blocks: [retitle(top, title), ...blocks] };
}

function tableOfContents(blocks, promote) {
  const toc = [];
  for (const block of blocks) {
    if (!block.heading) continue;
    const { id, level, text } = block.heading;
    const entry = { id, text, html: renderLabel(block), children: [] };
    if (level - promote === 2) toc.push(entry);
    if (level - promote === 3) (toc.at(-1)?.children ?? toc).push(entry);
  }
  return toc;
}

function searchSections(page, index) {
  const found = [{ anchor: '', heading: '', blocks: [] }];
  const rules = [];
  for (const block of page.blocks.slice(1)) {
    if (block.heading) {
      found.push({ anchor: block.heading.id, heading: block.heading.text, blocks: [] });
      continue;
    }
    found.at(-1).blocks.push(block);
    if (block.rule) rules.push({ anchor: block.rule, heading: block.rule, blocks: [block] });
  }
  return [...found, ...rules].map(({ anchor, heading, blocks }) => {
    const whole = blocks.map(textOf).filter(Boolean).join(' ').replace(RULE_LABEL, '');
    const text = excerpt(whole || (anchor ? '' : page.description));
    const shown = new Set(`${heading} ${text}`.match(IDENTIFIER));
    const code = blocks.flatMap(codeOf).join(' ').match(IDENTIFIER) ?? [];
    const words = new Set([...code, ...(whole.match(RULE_OR_CODE) ?? [])]);
    const rest = [...words].filter((word) => word.length > 1 && !shown.has(word));
    return [index, anchor, heading, text, rest.join(' ')];
  });
}

function contentsOf(pages, from) {
  const items = pages.map((page) => {
    const [top, ...rest] = page.blocks.filter(({ heading }) => heading);
    const item = (block, href, nested = '') => {
      const [id, ...others] = [block.heading.id, ...block.aliases];
      const marks = others.map((other) => `<a id="${escapeHtml(other)}"></a>`).join('');
      return `<li id="${id}">${marks}<a href="${href}">${renderLabel(block)}</a>${nested}</li>`;
    };
    const href = relative(from, page.path);
    const nested = rest.map((block) => item(block, `${href}#${block.heading.id}`)).join('');
    return item(top, href, nested && `<ol>${nested}</ol>`);
  });
  return `<div class="contents"><ol>${items.join('')}</ol></div>\n`;
}

function indexHtml({ title, description }, groups) {
  const sections = groups.map(({ id, title: name, summary, pages }) => {
    const items = pages.map(
      (page) =>
        `<li><a href="${page.path}">${escapeHtml(page.title)}</a> ` +
        `<p>${escapeHtml(page.description)}</p></li>`,
    );
    return (
      `<section class="group" aria-labelledby="${id}"><h2 id="${id}">${escapeHtml(name)}</h2>` +
      `<p>${escapeHtml(summary)}</p><ul class="pages">${items.join('')}</ul></section>\n`
    );
  });
  return `<h1>${escapeHtml(title)}</h1>\n<p>${escapeHtml(description)}</p>\n${sections.join('')}`;
}

function sizeOf(path, content) {
  if (!path.endsWith('.svg')) return {};
  const [root] = /<svg[^>]*>/.exec(content.toString()) ?? [''];
  const read = (name) => Number(new RegExp(`\\s${name}="(\\d+)(?:px)?"`).exec(root)?.[1]);
  return { width: read('width') || undefined, height: read('height') || undefined };
}

/** Reports each link in the pages that leads to no page, file or id of the output. */
export function brokenLinks(files) {
  const ids = new Map();
  const problems = [];
  for (const [path, content] of files) {
    if (!path.endsWith('.html')) continue;
    const found = Array.from(content.matchAll(/\sid="([^"]*)"/g), ([, id]) => id);
    ids.set(path, new Set(found));
    const twice = found.filter((id, at) => found.indexOf(id) !== at);
    problems.push(...twice.map((id) => `${path}: two elements have the id ${id}`));
  }
  for (const [path, known] of ids) {
    for (const [, target] of files.get(path).matchAll(/\s(?:href|src)="([^"]*)"/g)) {
      if (/^[a-z]+:/i.test(target)) continue;
      const [file, anchor] = target.split('#');
      const to = file ? posix.join(posix.dirname(path), file) : path;
      if (to.startsWith('../')) continue;
      const reached = file ? files.has(to) : true;
      const anchors = file ? ids.get(to) : known;
      if (!reached || (anchor && !anchors?.has(anchor))) {
        problems.push(`${path}: broken link ${target}`);
      }
    }
  }
  return problems;
}

/** Where a link or an image in a source leads from its page. */
class Targets {
  constructor(repository, load) {
    this.repository = repository;
    this.load = load;
    this.directories = directoriesOf(repository.files);
    this.homes = new Map();
    this.images = new Map();
  }

  add({ path, source, blocks }) {
    if (!this.homes.has(source)) this.homes.set(source, { '': path });
    const home = this.homes.get(source);
    for (const id of blocks.flatMap(({ ids }) => ids)) home[id] = `${path}#${id}`;
    if (blocks.length) home[blocks[0].heading.id] = path;
  }

  link(page, href, report) {
    if (/^(?:https?|mailto):/i.test(href)) return href;
    const [target, anchor = ''] = decodeURIComponent(href).split('#');
    const from = target.startsWith('/') ? '.' : posix.dirname(page.source);
    const to = target ? posix.join(from, target).replace(/\/$/, '') : page.source;
    const isFile = this.repository.files.has(to);
    if (!isFile && !this.directories.has(to)) {
      report(`broken link ${href}`);
      return '#';
    }
    if (anchor && to.endsWith('.md') && !this.load(to).ids.has(anchor)) {
      report(`broken link ${href}: ${to} has no #${anchor}`);
    }
    const home = this.homes.get(to)?.[anchor];
    if (anchor && home?.split('#')[0] === page.path) return `#${anchor}`;
    if (home) return relative(page.path, home);
    const kind = isFile ? 'blob' : 'tree';
    return `${GITHUB}/${kind}/main/${encodeURI(to)}${anchor && `#${anchor}`}`;
  }

  image(page, src, report) {
    const from = posix.join(posix.dirname(page.source), decodeURIComponent(src));
    if (/^[a-z]+:|^\//i.test(src) || !this.repository.files.has(from)) {
      report(`broken image ${src}`);
      return { src: '' };
    }
    const to = `images/${posix.basename(from)}`;
    const content = this.repository.read(from);
    const other = this.images.get(to);
    if (other && !other.equals(content)) report(`two images are named ${to}`);
    this.images.set(to, content);
    return { src: relative(page.path, to), ...sizeOf(from, content) };
  }
}

function bodyOf(page, pages, targets, report) {
  const { blocks, promote, path, source } = page;
  const toc = tableOfContents(blocks, promote);
  const html = render(blocks, {
    promote,
    link: (href) => targets.link(page, href, report),
    image: (src) => targets.image(page, src, report),
    report,
  });
  if (!page.contents) return { toc, html };
  const [id, text] = ['all-sections', 'All sections'];
  const others = pages.filter((other) => other !== page && other.source === source);
  return {
    toc: [...toc, { id, text, html: text, children: [] }],
    html: `${html}<h2 id="${id}">${text}</h2>\n${contentsOf(others, path)}`,
  };
}

/**
 * Makes the documentation as a map from a path to its content. `repository` has `files`, the set of
 * tracked paths, and `read(path)`. A problem in a source or in a page throws a `BuildError`.
 */
export function generate({ repository, site, groups: configured, template }) {
  const problems = [];
  const reporter =
    ({ source }) =>
    (problem) =>
      problems.push(`${source}: ${problem}`);
  const documents = new Map();
  const load = (source) => {
    if (!documents.has(source)) documents.set(source, parse(repository.read(source).toString()));
    return documents.get(source);
  };

  const groups = configured.map((group) => ({
    ...group,
    id: slug(group.title),
    pages: group.pages.map((page) => ({
      ...page,
      group: group.title,
      ...select(page, load(page.source), reporter(page)),
    })),
  }));
  const pages = groups.flatMap((group) => group.pages);
  const targets = new Targets(repository, load);
  for (const page of pages) targets.add(page);

  const place = (path) => ({
    path,
    root: '../'.repeat(path.split('/').length),
    nav: groups.map(({ title, pages: members }) => ({
      title,
      pages: members.map((page) => ({
        title: page.title,
        href: relative(path, page.path),
        current: page.path === path,
      })),
    })),
  });
  const neighbour = (path, other) =>
    other && { title: other.title, href: relative(path, other.path) };

  const files = new Map();
  files.set(
    'index.html',
    template({
      ...site,
      ...place('index.html'),
      toc: [],
      html: indexHtml(site, groups),
      next: neighbour('index.html', pages[0]),
    }),
  );
  for (const [at, page] of pages.entries()) {
    const { path, source, title, description, group } = page;
    const content = template({
      title,
      description,
      group,
      ...place(path),
      ...bodyOf(page, pages, targets, reporter(page)),
      prev: neighbour(path, pages[at - 1]),
      next: neighbour(path, pages[at + 1]),
      edit: `${GITHUB}/edit/main/${source}`,
    });
    files.set(path, content);
  }
  for (const [path, content] of targets.images) files.set(path, content);

  const search = {
    pages: pages.map(({ title, group, path }) => ({ title, group, path })),
    sections: pages.flatMap(searchSections),
  };
  files.set('search.json', `${JSON.stringify(search)}\n`);
  files.set('links.json', `${JSON.stringify(Object.fromEntries(targets.homes), null, 1)}\n`);
  problems.push(...brokenLinks(files));
  if (problems.length) throw new BuildError(problems);
  return files;
}
