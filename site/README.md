# The site

A static site for Milkybar: a home page, a playground that runs the tool in the browser, and the documentation. It is a folder of files with relative links, so it works below any path and on any static host. It sets no cookie, counts no visit and asks no other host for anything.

Nothing links to it from the root README yet, because it has no address.

## What is where

| Path | Holds |
|---|---|
| [build.sh](build.sh), [build.js](build.js) | The one command that builds everything |
| [pages/](pages) | The generators: [home.js](pages/home.js), [playground.js](pages/playground.js), [docs.js](pages/docs.js) (the template of the documentation), [notfound.js](pages/notfound.js) and the parts they share in [shell.js](pages/shell.js) and [code.js](pages/code.js) |
| [pages/record.js](pages/record.js), [pages/recorded.json](pages/recorded.json) | What the tool prints for every command on the home page, and the script that records it |
| [assets/](assets) | Stylesheets, scripts, fonts with their licences, the icon and the card for link previews. Copied as they are. |
| [docs/](docs) | The generator of the documentation, from the Markdown of the repository. It has [its own README](docs/README.md). |
| [engine/](engine) | The tool as WebAssembly and the scripts that run it in a tab. It has [its own README](engine/README.md). |
| [serve.js](serve.js) | A preview server that sends the headers below |
| [test/](test) | Unit tests, and a pass in Chromium over each kind of page |

## Build

```sh
cargo build --release --locked -p milkybar-cli
rustup target add wasm32-wasip1
site/build.sh                       # writes target/site
```

It needs Node 20.19 or newer. The build installs the two packages of the documentation generator with `npm ci --ignore-scripts`, the first time and whenever the installed ones differ from the lock file.

| Option | Effect |
|---|---|
| `--skip-engine` | Keep the tool of an earlier build. Compiling it to WebAssembly is the slow step. Without any tool, the playground shows its programs and says that it cannot run them. |
| `--engine DIR` | Copy a tool that `node site/engine/build.js --out DIR` built. A folder without one is refused. |
| `--url URL` | The address that the site will have, such as `https://example.org/milkybar/`. Pages then name their own address and the card for link previews, and `404.html` uses absolute links. Without it, no page names an address. |
| `--out DIR` | Another folder. The build replaces an earlier site there and refuses a folder that holds anything else. |

`site.json` in the output lists the pages and the commit that the tool was built from.

## What the home page shows

Every command and every line of output on the home page was printed by the tool. `pages/recorded.json` holds them, with one fixed seed, and the build only lays them out.

```sh
node site/pages/record.js           # record again, after the tool changed what it prints
node site/pages/record.js --check   # fail if the tool prints something else now
```

Read the difference before you commit a new recording: the text around the output may no longer be true.

The home page shows the output in a pipe and says so, because a terminal draws the same answers differently.

The programs of the playground are files of the repository, listed in `pages/playground.js`. Choose ones whose scan ends in seconds. A code block of the documentation that holds one of these programs, whatever its layout, gets a link to the playground.

## Check

```sh
scripts/check-site.sh               # or --skip-engine
```

Run it before you publish. It compares the recording with the tool, builds the site, runs [scripts/check-site-engine.sh](../scripts/check-site-engine.sh) on the tool of the playground, and runs the tests of `site/docs` and `site/test`.

The tool of the playground must be the one that `build.json` describes: the same size and SHA-256, every part, its `licences.txt`, and no change to a source of the tool between the recorded commit and the present one. It must also print what the native tool prints. With `--skip-engine` a kept tool that fails any of this fails the check, so build it again. A site without any tool fails too, unless `--no-engine` says that it is meant to have none.

 The tests follow every link and anchor, compare the output on the home page with the recording, and open each kind of page in Chromium: at 320, 390, 768, 1024 and 1440 px in both themes, without JavaScript, and under the content security policy below. They fail on an error in the console, a request to another host, a page that scrolls sideways, a control without a name, a target under 44 px, text under the AA contrast or dimmed by opacity, a focused control without an outline, or parts of the chart that overlap. The playground is also tried in a sandboxed frame, with scrollbars that take room, and with a tool that arrives late or not at all. No script of the site may read text as HTML, the fonts must have their licences beside them, and the policy below must be the one that the preview server sends. They need Playwright with Chromium.

## Preview

```sh
node site/serve.js                  # http://127.0.0.1:8000/
node site/serve.js --prefix /some/path/ --port 8080 --dir target/site
```

The pages also open from disk. The search and the playground work there too.

## Host it

Upload `target/site` as it is. Any host of static files will do. Build with `--url` once the address is known.

- **Not found.** Make the host answer a missing address with `404.html` and status 404. That page finds its stylesheet from any depth only if the site was built with `--url`.
- **Types.** `.wasm.gz` needs no special type: the engine reads the bytes. The usual types for `.html`, `.css`, `.js`, `.json`, `.svg`, `.png` and `.woff2` are enough.
- **Compression.** Compress `.html`, `.css`, `.js`, `.json` and `.svg`. The files in `engine/parts/` are large scripts and gain from it too. Leave `milkybar.wasm.gz` and `.woff2` alone: they are compressed already. A host that sends `milkybar.wasm.gz` with `Content-Encoding: gzip` does no harm.
- **Caching.** File names carry no hash, so let the browser ask again: `Cache-Control: no-cache` with an `ETag` is safe for everything.

**Policy.** The site needs exactly this:

```text
Content-Security-Policy: default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; img-src 'self'; font-src 'self'; connect-src 'self'; worker-src 'self' blob:; base-uri 'none'; form-action 'none'
X-Content-Type-Options: nosniff
Referrer-Policy: no-referrer
```

`'wasm-unsafe-eval'` lets the playground compile the tool, `connect-src` lets it download the tool, and `worker-src` lets it run the tool off the page. `blob:` in `worker-src` is needed only in a frame without an origin, which cannot start a worker from a file. The pages have no inline script and no inline style. Add `frame-ancestors` to say who may put the site in a frame.

**Frames.** The pages also work in a frame with `sandbox="allow-scripts"`, with this policy or with a wider one. Such a frame has no origin, so the browser refuses it the fonts and the download of the tool unless the host sends `Access-Control-Allow-Origin: *` for `.woff2` and `.wasm.gz`. Without that header the text falls back to the fonts of the system, the playground loads the tool from `engine/parts/` instead, and the console names each refusal. A policy without `'wasm-unsafe-eval'`, or without `blob:` for the workers of such a frame, stops the playground: it then shows its programs and says that the browser refused to run the tool. The tests open the playground in such a frame under the policy above, under one with inline scripts, and under one without WebAssembly.

## Design rules

The home page puts the reader in the attacker's seat on a wire between a prover and a verifier. The rest of the site is quiet. The debugger has the same rules in [gui/DESIGN.md](../gui/DESIGN.md).

1. **Colour belongs to the wire.** `R` is teal (`--commit`), `s` is magenta (`--response`), and nothing else has a hue: links, buttons and headings are ink on an indigo-tinted ground. The documentation leaves `R` and `s` uncoloured, because in another program the same letters name other values.
2. **Red is the attacker's hand.** `--altered` marks a changed message, a primed value such as `R'`, and the words `TAMPERED`, `DROPPED` and `VIOLATED`. It is never an error colour: a diagnostic is ink. The one exception is a flowchart of the documentation whose text names its colours, which also uses `--caution`.
3. **Two typefaces.** Geist for what a person reads, Ioskeley Mono for what the machine reads or prints. Ligatures are off, so `->` and `==` look as they are typed. A printed verdict is the only large mono text.
4. **Everything shown was printed.** No output is typed by hand, shortened or tidied. Text from the tool reaches a page as text, never as HTML.
5. **A verdict comes with its reason.** `HOLDS` is shown with its bounds or its rule, and `UNKNOWN`, `VACUOUS` and `UNSUPPORTED` with the words "no assurance". A verdict has a shape as well as a word: disc, grain, ring, dash, dashed square. The documentation puts the shape before each verdict word that stands alone in code. What a command leaves unchecked is shown where the answer is, never only in the raw output.
6. **Flat.** No shadows and no gradients except the hard stop that cuts a dropped wire. Panels 12 px, switches 10 px, plates 7 px. A 1 px line only between rows of one kind. No label above a heading. Nothing is dimmed with opacity. A code block that is cut at its right edge has a dotted line there until it is scrolled to its end.
7. **Nothing moves under the pointer.** The chart keeps the height of its tallest state, so a switch stays where it was pressed.
8. **A document first.** Reading works without JavaScript, the chart included, since its switches are radio buttons and CSS. Every control is at least 44 px high, focus is a 2 px ink outline, and the one moving dot stops under `prefers-reduced-motion`.
9. **Both themes.** The system decides. A host can set `data-theme="light"` or `"dark"` on the root element. The pages have no switch of their own.

The name is shared with a chocolate bar of an unrelated company. Nothing on the site may borrow from that product.

## Fonts

`assets/fonts` holds Geist (the Latin and Latin Extended files of `@fontsource-variable/geist` 5.3.1, and the arrows and the prime from the subset in `gui/`) and Ioskeley Mono 400 and 500 (`@fontsource/ioskeley-mono` 5.2.1, cut down with `pyftsubset` to Latin, punctuation, arrows, mathematical operators and box drawing). Both are under the SIL Open Font License, and the licence files are beside them. Other characters fall back to the fonts of the system.
