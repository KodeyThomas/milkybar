# Milkybar documentation site

This folder is a self-contained static documentation site built with [VitePress](https://vitepress.dev) and `vitepress-plugin-mermaid` (Mermaid 11). It is deployed as a static site on Vercel with Root Directory set to `docs/`; see [DEPLOY.md](DEPLOY.md).

## Generator choice

VitePress was chosen over Astro Starlight for this repository because:

- It is a single mainstream static-site generator built on Vite: `npm ci && npm run build` produces plain HTML/CSS/JS in `.vitepress/dist` with no server or runtime needed. All fonts, styles, search index and Mermaid code are emitted into the build; there are no CDN script or font links, so the built site works offline after serving the output folder.
- It supports Shiki syntax highlighting with custom TextMate grammars directly through `markdown.languages`. `docs/.vitepress/milkybar-grammar.ts` defines the `milkybar` language for `<pre>` fences tagged `milkybar` (keywords, contextual goal/threat words, types, builtins, strings, comments, operators, numbers), so `.mb` snippets are highlighted without a separate highlighter.
- `vitepress-plugin-mermaid` renders every fenced `mermaid` block with a locally bundled Mermaid 11 and switches theme with VitePress's dark/light mode. The dependency set is minimal: `vitepress`, `vitepress-plugin-mermaid` and `mermaid` (plus their transitive packages), pinned in `package.json` and locked in `package-lock.json`.
- Astro Starlight would require Astro + Starlight + a Mermaid integration and remark/rehype plugins for the same result, with more moving parts and no benefit for these seven doc sections.

## Commands

Node.js 20 or newer is required (developed with Node 24 / npm 11).

```sh
cd docs
npm ci          # install exact locked dependencies
npm run dev     # local dev server with hot reload
npm run build   # static build into docs/.vitepress/dist
npm run preview # serve the built static site locally
```

The build is fully static: `docs/.vitepress/dist/` contains `index.html`, `how-it-works.html`, `language.html`, `examples/*.html`, assets and `hashmap.json`; it can be served by any static file server (`npm run preview` or `python3 -m http.server` from the dist folder). No API routes, server functions or environment variables are used.

## Structure

```text
docs/
  .vitepress/config.mts          site config: nav, sidebar, Shiki grammar, Mermaid options
  .vitepress/milkybar-grammar.ts TextMate grammar for the `milkybar` code fence language
  .vitepress/theme/              default VitePress theme + custom.css (warm light/dark palette)
  public/logo.svg, favicon.svg   site mark
  index.md                       Introduction (what it is / is NOT, install, 5-minute tour)
  how-it-works.md                diagrams: pipeline, anatomy, Schnorr sequence, labels,
                                 attack engine, verdicts, commands/exit codes
  language.md                    every construct, syntax, minimal example, check/run/attack behavior
  functions.md                   reusable idioms today + "Coming: fn macros" box (not on main)
  results.md                     verdicts, bounds, attacker model, known limits
  project.md                     Rust crates, ADJUDICATION_LOG gates, contributing/tests
  examples/                      overview table of 22 runnable examples with captured outputs
                                 (19 on example pages, plus the intro tour and 2 results
                                 protocols) and a guide to reading ATTACK transcripts
  DEPLOY.md                      exact Vercel import steps
  vercel.json                    static deployment settings (framework vitepress, output .vitepress/dist)
```

## Truthfulness checking

`scripts/check-docs.sh` keeps the site honest against the real binary:

1. Build the CLI first: `cargo build --release --locked` (the script uses `MILKYBAR_BIN`, default `target/release/milkybar`).
2. Run `scripts/check-docs.sh` from the repository root.

It parses every `.md` file under `docs/`:

- **Complete protocol blocks** — a fence starting with `milkybar` and containing the token `complete` must contain a full protocol. The script writes it to a temporary `.mb` file and runs `milkybar check`; it must exit 0, unless the fence has the token `check-fail` (used for the deliberately broken `bad_*` protocols), in which case `check` must exit non-zero. Fragments tagged only `milkybar` are highlighted but not checked.
- **Expected output blocks** — a `text` fence whose meta has `expected command="..." exit="N"` is a captured binary run. The script runs the command (with the binary, from the repository root), checks the exit status equals `N`, normalises 64-character hex values to `<hex>` in both the actual output and the page text (stdout and stderr are combined as displayed), and diffs the two. Any mismatch fails the run. Repeated commands are cached so the same attack is not run twice.

The GitHub Actions `docs` job builds the binary once, runs `npm ci && npm run build` in `docs/`, and then runs `scripts/check-docs.sh`; it is a separate job so the existing fmt/clippy/test jobs are not slowed down. See `docs/DEPLOY.md` for deployment.
