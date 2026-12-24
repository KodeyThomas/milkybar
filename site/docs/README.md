# Documentation generator

Builds the documentation of the site from the Markdown files of the repository, which stay its only
source. The output is static HTML that needs no JavaScript, with relative links, in
`target/site/docs`.

```sh
cd site/docs
npm ci --ignore-scripts
npm run build    # or node build.js --out DIR
npm test
```

It needs Node 20.19 or newer and `git`. Equal sources give equal bytes. `build.js` replaces the output
of an earlier build and refuses any other directory that isn't empty.

## Choose the pages

[pages.js](pages.js) lists the groups and their pages in reading order. Every other Markdown file stays
on GitHub.

| Field | Meaning |
|---|---|
| `path` | Output file, relative to the documentation |
| `source` | Markdown file, relative to the repository |
| `description` | For the index, the search and `<meta name="description">` |
| `title` | Replaces the first heading. Without it, a number such as `14a · ` is removed. |
| `sections` | Anchors of the `##` sections to show. A single one becomes the page, and its heading the `<h1>`. |
| `omit` | Anchors of the `##` sections to leave out |
| `intro` | With `sections`, also show the text before the first `##` |
| `until` | Leave out everything from the paragraph that starts with this text |
| `contents` | End with a list of the other pages from the same source |

`SPEC.md` becomes one page for each `##` section. Its first page lists all sections, and each entry has
the id of its heading. An old link such as `SPEC.md#verdicts` therefore still works as
`specification/index.html#verdicts`, one step from the text. `links.json` has the exact place of every
anchor.

## What the build checks

The build prints every problem and fails on:

- a link to a file, a directory or an anchor that doesn't exist, also in a file that has no page
- a missing image, or one from another host
- raw HTML other than a comment, `<a id="…"></a>` and `<a name="…"></a>`
- a section or a paragraph that `pages.js` names and the source doesn't have
- in the finished pages, a broken link within the documentation or two equal ids

Anchors follow GitHub's rules. A paragraph that starts with a rule, such as `**E11. Target.**`, also
has the anchor `#E11`. Links to other files go to `blob/main` or `tree/main` on GitHub.

## Replace the template

`page` in [template.js](template.js) returns the HTML of one page. Edit it, or pass another function:
`build({ out, template })` in [build.js](build.js). `documentation({ template })` returns the files as a
`Map` from a path to its content and writes nothing.

| Field | Value |
|---|---|
| `title`, `description` | Plain text. Escape it. |
| `html` | The article, with its `<h1>` |
| `toc` | `[{ id, text, html, children }]`, headings of level 2 with those of level 3 in them |
| `nav` | `[{ title, pages: [{ title, href, current }] }]` |
| `prev`, `next` | `{ title, href }`, or `undefined` |
| `root` | Path from the page to the root of the site, such as `../../`. The documentation is in `${root}docs/`. |
| `path`, `group` | The page's own path, and the title of its group. The index has no group. |
| `edit` | The source on GitHub. The index has none. |

Every `href` is relative to the page.

## Style the HTML

| Class | Element |
|---|---|
| `heading`, `heading-link` | A box around a heading below the title, and its permalink |
| `code` | `<figure>` with `<pre><code class="language-…">`. A file name is in `<figcaption>`. It has `data-language`, `data-file`, and `data-fails` for commands that exit with 1. |
| `table` | A box around a `<table>` that scrolls on its own |
| `align-left`, `align-center`, `align-right` | Cells of a column with an alignment |
| `external` | A link to another host |
| `contents` | The list of sections on the first page of the specification |
| `group`, `pages` | On the index, a group and its list of pages |
| `diagram`, `diagram-text` | `<figure>` with an `<svg>`, and a `<details>` that lists its arrows |
| `skip`, `site`, `nav`, `nav-group`, `nav-title`, `toc`, `pager`, `pager-prev`, `pager-next`, `edit` | Parts of the template |

Give `code` and `table` boxes `overflow-x: auto`. Browsers that don't focus a scrolling box need
`tabindex="0"` on those that overflow, which only a script can know.

### Diagrams

A Mermaid flowchart is drawn during the build. Its lines and text have the colour of the text around it
until CSS changes them.

| Class | Element |
|---|---|
| `node`, `node-rectangle`, `node-stadium`, `node-hexagon`, `node-subroutine` | `<g>` with a `shape`, for a subroutine also `shape-bars`, and a `<text>` |
| `kind-general`, `kind-low`, `kind-support` | Modules. The text of the page calls them teal, amber and dashed. |
| `kind-action`, `kind-supported`, `kind-amber`, `kind-red`, `kind-error` | Steps and outcomes of a command |
| `edge`, `edge-solid`, `edge-dashed` | `<g>` with a `<path>`, an arrowhead and an optional `<text>` |

Boxes are measured for a font whose characters are 0.6 em wide, so use a monospaced font or a narrower
one. A flowchart with syntax that [diagram.js](diagram.js) doesn't know is shown as text.

### Code

| Class | In | Meaning |
|---|---|---|
| `tok-comment`, `tok-string`, `tok-number`, `tok-operator` | several | |
| `tok-keyword` | `.mb` | Also a word that is a keyword only in this place, such as `step` |
| `tok-label` | `.mb` | `secret`, `public` and `nonce` as a label |
| `tok-type`, `tok-role`, `tok-function`, `tok-builtin` | `.mb` | A name, by what it stands for |
| `tok-bytes` | `.mb` | `b"…"` |
| `tok-constant` | `.mb`, `json` | `true`, `false` and `null` |
| `tok-error` | `.mb` | A character that the scanner rejects |
| `tok-inserted`, `tok-deleted` | `diff` | A changed line, with its other spans in it |
| `tok-prompt`, `tok-output` | `console` | The `$` before a command, and what the command printed |
| `tok-option`, `tok-variable` | `sh`, `console` | |
| `tok-property` | `json` | |
| `tok-definition` | `ebnf` | The name that a rule defines |

## Highlight in the browser

[highlight.js](highlight.js) has no imports. Use it as a module, or load the copy in the output,
`docs/highlight.js`, with a plain `<script src>`. That works from a file and in a sandboxed frame too,
where a module doesn't load. The copy sets `globalThis.milkybarHighlight`.

- `highlight(source, language = 'milkybar')` returns escaped HTML for the inside of a `<code>`.
- `tokenize(source, language)` returns `[{ kind, text }]`. The texts, joined, are the source.
- `supports(language)` tells whether there is a highlighter: `milkybar` or `mb`, `diff`,
  `diff-milkybar`, `console`, `sh`, `bash`, `json`, `jsonl`, `ebnf` and `text`.

It follows the scanner of `crates/milkybar-source` and the places in which the parser of
`crates/milkybar-lang` reads a word as a keyword. A test compares its token kinds with the scanner's.
It checks nothing: a program without `tok-error` can still be invalid.

## Search

`docs/search.js` is a plain script with the index in it. Load it when someone opens the search, by
adding a `<script src>`. Then `milkybarSearch.search(query, limit = 20)` returns the best results first:
`[{ title, group, heading, href, text }]`. `href` is relative to `docs/`, `heading` is empty for the top
of a page, and all fields are plain text. Every word of the query must match a word of the section's
heading, title, code or first sentences, whole or in part.

`docs/search.json` is the same index for [search.js](search.js) as a module:
`createSearch(index)(query, limit)`. It holds `pages`, `[{ title, group, path }]`, and `sections`,
`[[page, anchor, heading, text, code]]`, where `page` is a position in `pages` and `code` has the
identifiers of the section that `text` leaves out.
