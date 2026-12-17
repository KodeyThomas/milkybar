# Documentation site

This folder is a static documentation site built with VitePress 1.6.4 and `vitepress-plugin-mermaid` (Mermaid 11). Vercel deploys it with Root Directory set to `docs/`; [DEPLOY.md](DEPLOY.md) gives the exact steps.

## Commands

Node.js 20 or newer is required. The lockfile pins VitePress, the Mermaid plugin and Mermaid. Mermaid stays on 11 because `vitepress-plugin-mermaid@2.0.17` declares `mermaid` 10 or 11; the latest plugin has no release for Mermaid 13. The `overrides` entry pins `katex` 0.19.1, past the prototype-pollution advisory that Mermaid 11's own `^0.16.47` range would leave unresolved. Revisit both pins when the plugin supports Mermaid 13.

```sh
cd docs
npm ci          # install locked dependencies
npm run dev     # local dev server with hot reload
npm run build   # prebuild generates RFC pages, then builds .vitepress/dist
npm run preview # serve the built site locally
```

`predev`, `prebuild` and `prepreview` run `node scripts/gen-rfcs.mjs`. The build output is plain HTML, CSS and JavaScript in `.vitepress/dist`, with fonts, search index and Mermaid code bundled locally. The site has no API routes, server functions or environment variables.

## Pages

```text
docs/
  index.md                     introduction, limits, install and 5-minute tour
  execution-layer.md           what runs on main (native Ristretto255/SHA-256) versus the VM design
  roadmap.md                   R0-R4 milestones, status and default-deny UNKNOWN
  how-it-works.md              seven Mermaid diagrams: pipeline, anatomy, Schnorr sequence,
                               labels, attack engine, verdicts, exit codes
  language.md                  grammar, constructs, builtins, types and check coverage
  functions.md                 Stage S1 fn macros and four protocol idioms
  results.md                   verdicts, bounds, attacker model and known limits
  project.md                   repository layout, gates and contributing
  architecture/                target architecture, staged evolution, verdict honesty, decision log
  rfcs/                        process.md, template.md, generated index.md and records/*.md
  examples/                    overview table of 22 examples and seven example pages
  DEPLOY.md                    Vercel import steps
  vercel.json                  framework vitepress, npm ci, npm run build, output .vitepress/dist
  scripts/gen-rfcs.mjs         build-time RFC generator
  .vitepress/config.mts        nav, sidebar, Shiki grammar and Mermaid options
  .vitepress/milkybar-grammar.ts TextMate grammar for the milkybar fence language
  .vitepress/theme/            default theme plus custom.css
  public/                      logo and favicon
```

## RFC pages

`design/*.md` is the source of truth for design documents. `design/rfcs.json` supplies each document's number, title, short title, status, owner thread, Linear issue, PR, date and optional superseder. `scripts/gen-rfcs.mjs` reads both at build time and writes:

- `docs/rfcs/records/<slug>.md` for every `design/*.md`, with front matter and the document body;
- `docs/rfcs/index.md`, a table generated from the same scan;
- `docs/rfcs/.generated.json`, the sidebar list read by the VitePress config.

Those three outputs are ignored by git; the design documents are not copied into the repository. A new `design/*.md` file appears in the build automatically with draft placeholder metadata and a warning. `scripts/check-docs.sh` fails until the file has an entry in `design/rfcs.json`. Relative links from a design document to another design document point at its RFC page; links to other repository files point at GitHub `main`.

## Truthfulness checking

`scripts/check-docs.sh` checks the docs against the binary and the RFC manifest. Build the CLI first with `cargo build --release --locked`, then run the script from the repository root.

- `milkybar complete` fences contain a full protocol and are run through `milkybar check`. A `check-fail` fence must fail `check`.
- `text expected command="..." exit="N"` fences are captured command runs. The script runs the command from the repository root, checks the exit code, replaces 64-character hex strings with `<hex>` on both sides and diffs the output. Repeated commands are cached.
- `design/rfcs.json` must list every `design/*.md` file, every listed file must exist, numbers must be unique and statuses must be one of `draft`, `accepted`, `merged` or `superseded`.

The GitHub Actions `docs` job builds the binary once, runs `npm ci && npm run build` in `docs/`, then runs `scripts/check-docs.sh`. It is a separate job so the Rust test jobs keep their timing.
