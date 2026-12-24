# Milkybar debugger

Run one session and open it directly in your browser:

```sh
milkybar debug examples/goals/schnorr.mb
```

The CLI includes the viewer. It prints the local page path, starts no server and needs no separate GUI build. The page stays in temporary storage so it can be reopened.

## Export a run or use the demo

The standalone demo includes 22 recorded runs of [`examples/goals/schnorr.mb`](../examples/goals/schnorr.mb) in which an attacker delivers, alters or drops each message.

From the repository root, with `milkybar` on your path, choose an output file that doesn't already exist:

```sh
milkybar debug examples/goals/schnorr.mb --out trace.json
gui/build.sh
```

Open `target/gui/debugger.html` in a browser, choose **Open trace**, then select `trace.json`. The browser reads the file locally. Close the trace to return to the demo.

A trace describes one execution, not a security verdict. It includes instruction names, file locations and message sizes, but no source text, message contents, seeds or stack values. File names and execution paths can still be sensitive. See the [CLI reference](../crates/milkybar-cli/README.md) for capture limits.

The design rules are in [DESIGN.md](DESIGN.md).

## Build

```sh
gui/build.sh
```

This needs Python 3 and writes two self-contained pages to `target/gui/`:

- `debugger.html` is the debugger. Press `?` in it for the keys.
- `components.html` shows every component in all its states, with a place to leave feedback on each.

## The page in React

`src/` is the page that replaces the demo. It is built with Node, whose version is in `.nvmrc`:

```sh
cd gui
npm ci --ignore-scripts
npm run check      # types, of the page and of the tests
npm test           # the format and the state, without a browser
npm run build      # writes dist/debugger.html
npm run browser    # Playwright
```

`dist/debugger.html` is committed, because the CLI embeds it and `cargo build` needs neither Node nor a network. CI builds it again and fails if a byte differs, so commit it with every change of `src/`, `gui.css`, a font or a package.

`src/trace/format.ts` describes the trace. After a change, write `trace.schema.json` again with `schemaFile()` in `write-schema.ts`; a test compares them.

| Package | For | Licence |
|---|---|---|
| `react`, `react-dom`, with `scheduler` | the page, and the only packages in it | MIT |
| `esbuild` | the build | MIT |
| `typescript` | the type check | Apache-2.0 |
| `@types/react`, `@types/react-dom`, with `csstype` | types of React | MIT |
| `@types/node`, with `undici-types` | types for the tests, which the page's code cannot see | MIT |
| `@playwright/test`, with `playwright` and `playwright-core` | the tests in browsers | Apache-2.0 |

## Files

| File | Contents |
|---|---|
| `gui.css` | Design tokens and components, shared by both pages |
| `light.js` | Everything that glows or slides: the Play rim, the wires, the timeline, the switches |
| `icons.js` | Icons |
| `shell.html`, `gui.js` | The debugger shell, trace picker and recorded demo |
| `trace.js`, `trace.css` | Trace validation and playback |
| `components.html`, `sheet.css`, `sheet.js` | The component page |
| `data.b64` | The recorded runs, as gzipped JSON in base64 |
| `fix.patch` | The change the debugger suggests for `schnorr.mb` |

A case is named by one letter for each of `R`, `c` and `s`: `d` delivered, `s` one step added (`G` or 1), `X` the public key added, `x` dropped. `sds` adds `G` to `R` and 1 to `s`.

## Limits

- The demo uses a different recorder, not included here. `milkybar debug` does not regenerate `data.b64`. If `schnorr.mb` changes, the recording no longer matches it.
- In the demo, long stretches that pack or unpack saved state keep only their first 14 instructions.

## Fonts

Geist and Ioskeley Mono are subsets, under the SIL Open Font License: [Geist](Geist-OFL.txt), [Ioskeley Mono](IoskeleyMono-OFL.txt).
