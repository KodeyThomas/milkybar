import MarkdownIt from 'markdown-it';
import { diagram } from './diagram.js';
import { escapeHtml, highlight, supports } from './highlight.js';

const ANCHOR = /^<a (?:id|name)="([^"<>&\s]+)">(?:<\/a>)?$/;
const RULE = /^([A-Z]\d+)\.(?: Target\.)?$/;
const LEADS = /^(?:\s*\/\s*)?(?:(?:Previous|Next): )?$/;
const PLAN_NUMBER = /^\d+[a-z]? · /;
const DECLARATION = new RegExp(
  '^(?:import|pub|fn|test|property|protocol|role|step|verify|goal|threat|type|struct|enum|trait|' +
    'impl|const|field|opaque|let|group|mac|kdf|aead|sig|kem|psk|reveal) ?[\\w"{<]',
);
const ALIGNMENT = /^text-align:(left|center|right)$/;

const markdown = new MarkdownIt({ html: true, linkify: true });
markdown.linkify.set({ fuzzyLink: false, fuzzyEmail: false });

function plainText(tokens) {
  return tokens
    .map(({ type, content, children }) => {
      if (type === 'softbreak' || type === 'hardbreak') return ' ';
      if (type === 'text' || type === 'code_inline') return content;
      return children ? plainText(children) : '';
    })
    .join('');
}

/** GitHub's anchor for a heading, before a number that keeps equal headings apart. */
export function slug(heading) {
  return heading
    .toLowerCase()
    .replace(/[^\p{L}\p{M}\p{N}\p{Pc}\- ]/gu, '')
    .replaceAll(' ', '-');
}

function slugger() {
  const used = new Map();
  return (heading) => {
    const base = slug(heading);
    let id = base;
    while (used.has(id)) {
      used.set(base, used.get(base) + 1);
      id = `${base}-${used.get(base)}`;
    }
    used.set(id, 0);
    return id;
  };
}

function anchorsOnly(tokens) {
  const ids = tokens
    .filter(({ type, content }) => type !== 'softbreak' && content !== '</a>')
    .map(({ type, content }) => type === 'html_inline' && ANCHOR.exec(content)?.[1]);
  return ids.length > 0 && ids.every(Boolean) ? ids : [];
}

function ruleOf([empty, open, label]) {
  const starts = empty?.content === '' && open?.type === 'strong_open';
  return starts ? RULE.exec(label.content)?.[1] : undefined;
}

function splitBlocks(tokens) {
  const blocks = [];
  let block = [];
  for (const token of tokens) {
    block.push(token);
    if (token.level === 0 && token.nesting <= 0) {
      blocks.push({ tokens: block });
      block = [];
    }
  }
  return blocks;
}

/**
 * Reads one Markdown file as `blocks`, the elements of its top level. A block that is a heading has
 * `heading: {id, level, text}`, one that states a rule has `rule`, and `ids` are its anchors.
 */
export function parse(source) {
  const next = slugger();
  const blocks = [];
  let aliases = [];
  for (const block of splitBlocks(markdown.parse(source, {}))) {
    const [first, inline] = block.tokens;
    const waiting = first.type === 'paragraph_open' ? anchorsOnly(inline.children) : [];
    if (waiting.length) {
      aliases.push(...waiting);
      continue;
    }
    block.aliases = aliases;
    block.ids = [...aliases];
    aliases = [];
    block.tokens.forEach((token, at) => {
      if (token.type === 'heading_open') {
        const text = plainText(block.tokens[at + 1].children);
        token.meta = { id: next(text), level: Number(token.tag.slice(1)), text };
        block.ids.push(token.meta.id);
        if (at === 0) block.heading = token.meta;
      }
      for (const { type, content } of token.children ?? []) {
        const id = type === 'html_inline' && ANCHOR.exec(content)?.[1];
        if (id) block.ids.push(id);
      }
    });
    if (first.type === 'paragraph_open') {
      block.rule = ruleOf(inline.children);
      if (block.rule) block.ids.push(block.rule);
    }
    blocks.push(block);
  }
  return { blocks, ids: new Set(blocks.flatMap(({ ids }) => ids)) };
}

/** Whether a block has only links between the files of a set, such as `Previous: … / Next: …`. */
export function isTrail({ tokens: [first, inline] }) {
  if (first.type !== 'paragraph_open') return false;
  let depth = 0;
  let links = 0;
  for (const { type, content } of inline.children) {
    if (type === 'link_open') links++;
    if (type === 'link_open' || type === 'link_close') depth = type === 'link_open' ? 1 : 0;
    else if (depth === 0 && !(type === 'text' && LEADS.test(content))) return false;
  }
  return links > 0;
}

export function titleOf(heading) {
  return heading.replace(PLAN_NUMBER, '');
}

/** The same heading with other text. */
export function retitle(block, title) {
  const [open, , close] = block.tokens;
  const label = { type: 'inline', children: [{ type: 'text', content: title }] };
  return { ...block, tokens: [open, label, close] };
}

/** The text of a block, for a search index or to find a block. */
export function textOf({ tokens }) {
  return tokens
    .filter(({ type }) => type === 'inline')
    .map(({ children }) => plainText(children))
    .join(' ')
    .replace(/\s+/g, ' ')
    .trim();
}

/** The contents of the inline code in a block. */
export function codeOf({ tokens }) {
  return tokens
    .flatMap(({ children }) => children ?? [])
    .filter(({ type }) => type === 'code_inline')
    .map(({ content }) => content);
}

function guessLanguage(source) {
  if (source.startsWith('$ ')) return 'console';
  return DECLARATION.test(source) && /[;}]$/.test(source.trimEnd()) ? 'milkybar' : 'text';
}

function codeBlock(info, source) {
  const [tag, name = ''] = info.trim().split(/\s+/);
  const language = ['', 'text'].includes(tag) ? guessLanguage(source) : tag;
  const shown = supports(language) ? language : 'text';
  const grammar = shown === 'diff' && name.endsWith('.mb') ? 'diff-milkybar' : shown;
  const file = name.includes('.') ? name : '';
  const attributes = [
    `data-language="${shown}"`,
    file && `data-file="${escapeHtml(file)}"`,
    name === 'fails' && 'data-fails',
  ];
  const caption = file && `<figcaption>${escapeHtml(file)}</figcaption>`;
  const code = `<pre><code class="language-${shown}">${highlight(source, grammar)}</code></pre>`;
  return `<figure class="code" ${attributes.filter(Boolean).join(' ')}>${caption}${code}</figure>\n`;
}

function alignment(token) {
  const side = ALIGNMENT.exec(token.attrGet('style') ?? '')?.[1];
  return side ? ` class="align-${side}"` : '';
}

function html(content, page) {
  const id = ANCHOR.exec(content.trim())?.[1];
  if (id) return `<a id="${id}"></a>`;
  if (content === '</a>' || /^<!--[^]*-->\s*$/.test(content)) return '';
  page.report(`raw HTML is not supported: ${content.trim().split('\n')[0]}`);
  return escapeHtml(content);
}

Object.assign(markdown.renderer.rules, {
  heading_open(tokens, at, _, page) {
    const { id, level } = tokens[at].meta;
    const shown = Math.max(1, level - page.promote);
    return `${shown > 1 ? '<div class="heading">' : ''}<h${shown} id="${id}">`;
  },
  heading_close(tokens, at, _, page) {
    const { id, level, text } = tokens[at - 2].meta;
    const shown = Math.max(1, level - page.promote);
    const label = escapeHtml(`Link to “${text}”`);
    const link = `<a class="heading-link" href="#${id}" aria-label="${label}">#</a></div>`;
    return `</h${shown}>${shown > 1 ? link : ''}\n`;
  },
  link_open(tokens, at, _, page) {
    const href = page.link(tokens[at].attrGet('href'));
    const external = /^[a-z]+:/i.test(href) ? ' class="external"' : '';
    return `<a href="${escapeHtml(href)}"${external}>`;
  },
  image(tokens, at, _, page) {
    const { src, width, height } = page.image(tokens[at].attrGet('src'));
    const size = width && height ? ` width="${width}" height="${height}"` : '';
    const alt = escapeHtml(plainText(tokens[at].children));
    return `<img src="${escapeHtml(src)}" alt="${alt}"${size} loading="lazy">`;
  },
  fence(tokens, at, _, page) {
    const { info, content } = tokens[at];
    if (info.trim() !== 'mermaid') return codeBlock(info, content);
    const drawn = diagram(content, `diagram-${++page.diagrams}`);
    return drawn ?? codeBlock('text', content);
  },
  code_block: (tokens, at) => codeBlock('text', tokens[at].content),
  table_open: () => '<div class="table"><table>\n',
  table_close: () => '</table></div>\n',
  th_open: (tokens, at) => `<th scope="col"${alignment(tokens[at])}>`,
  td_open: (tokens, at) => `<td${alignment(tokens[at])}>`,
  html_block: (tokens, at, _, page) => html(tokens[at].content, page),
  html_inline: (tokens, at, _, page) => html(tokens[at].content, page),
});

/**
 * The HTML of blocks. `page` has `promote`, the levels that each heading moves up, `link(href)` and
 * `image(src)`, which map a target, and `report(problem)`.
 */
export function render(blocks, page) {
  const state = { diagrams: 0, ...page };
  return blocks
    .map(({ tokens, aliases, rule }) => {
      if (rule) tokens[0].attrSet('id', rule);
      const before = aliases.map((id) => `<a id="${escapeHtml(id)}"></a>`).join('');
      return before + markdown.renderer.render(tokens, markdown.options, state);
    })
    .join('');
}

/** The HTML of a heading without its links, for a table of contents. */
export function renderLabel({ tokens }) {
  return tokens[1].children
    .filter(({ type }) => ['text', 'code_inline'].includes(type))
    .map(({ type, content }) =>
      type === 'text' ? escapeHtml(content) : `<code>${escapeHtml(content)}</code>`,
    )
    .join('');
}
