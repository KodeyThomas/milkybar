# The engine of the site

The `milkybar` tool, compiled to WebAssembly, and the scripts that run it in a browser tab. Nothing is sent anywhere: a program is checked, run and scanned on the machine of the reader. The engine has no visual design. A page calls it and shows what it gives.

## Build

```sh
rustup target add wasm32-wasip1
node site/engine/build.js            # writes target/site/engine, or --out DIR
```

The build uses its own Cargo profile, which it gives on the command line, so the release profile of the workspace stays as it is. The profile prefers a small program, except in the crates that a scan spends its time in. `wasm-opt` would save only another 2% of the download, so the build does without it.

| File | Holds |
|---|---|
| `engine.js` | The interface below, as a classic script |
| `milkybar.wasm.gz` | The tool |
| `parts/*.js` | The same bytes as scripts, for a page that cannot fetch them |
| `worker.js` | The worker. A page that cannot load it, such as one in a sandboxed frame, starts the same script from a `blob:` |
| `build.json` | The commit, whether the sources had changes that are not in it, the compiler, the sizes and the SHA-256 of the program |
| `licences.txt` | The copyright notices and licence texts of everything in the program |

The files find each other through relative URLs. A page needs only the script:

```html
<script src="engine/engine.js"></script>
```

## Licences

The program holds code of other projects, and several of their licences ask that a copy of the notice goes with a binary. [licences.js](licences.js) writes `licences.txt` from four sources: the `LICENSE` of this repository, the licence files of each crate that Cargo links for this target, the notices that the Rust toolchain ships for its standard library, and the licence files of wasi-libc in [notices/wasi-libc](notices/wasi-libc). The build stops if a crate has no licence file or the toolchain has no notices.

The toolchain links wasi-libc into the program but ships no notice for it. The files in `notices/wasi-libc` are copies from the main branch of `WebAssembly/wasi-libc`: its `LICENSE`, the three licence texts that it names, the `COPYRIGHT` of musl and the `LICENSE` of cloudlibc. Compare them with the release that the toolchain used when the toolchain changes.

## Interface

```js
const engine = milkybarEngine.createEngine({
  onprogress: ({ loaded, total }) => {},
});
const result = await engine.run({
  args: ['scan', 'p.mb'],
  files: { 'p.mb': source },
});
output.textContent = result.stdout;
```

**All text and every file that the engine gives is untrusted.** A program chooses the names, strings and bytes in it, and nothing is escaped. Set it as `textContent`, never as HTML. This holds for `stdout`, `stderr`, `output`, `files`, `fault`, `records` and the message of an error.

| Call | Does |
|---|---|
| `createEngine({ base, onprogress })` | Makes an engine. It loads nothing yet. `base` is the URL of `engine.js`, needed only if a module imports it. `onprogress` gets the bytes downloaded so far and their total. |
| `engine.build` | The content of `build.json` |
| `engine.load()` | Downloads and compiles the tool. `run` and `report` do this too, so a page calls it only to do it early. |
| `engine.run(request)` | Runs one command and gives its [result](#a-result) |
| `engine.report(request)` | Runs one command for a page that shows its [records](#a-report) |
| `engine.stop()` | Ends the present request at once. Its promise gives what was printed until then. |
| `engine.close()` | Ends the present request and the workers. A later request starts them again. |
| `milkybarEngine.randomSeed()` | 32 random bytes in the form that `--seed` takes |

An engine does one request at a time. Two engines on a page share one download and one compiled program. Each run gets a new instance and sees only its own files.

`run` takes:

| Field | |
|---|---|
| `args` | The arguments after `milkybar` |
| `files` | An object or a `Map` from a relative path to its text or its bytes. The current folder of the run holds these files and nothing else. |
| `stdin` | Text or bytes, by default none |
| `limit` | The most milliseconds of the run. By default there is no limit. |

### A result

| Field | |
|---|---|
| `end` | How the run ended, see below |
| `code` | The [exit code](../../crates/milkybar-cli/README.md) if `end` is `exited`, else null |
| `stdout`, `stderr` | What the tool printed, in its plain form without colour |
| `output` | The same text in the order of printing, as a list of `{ stream, text }` |
| `files` | An object from the path to the bytes of each file that the run wrote |
| `fault` | What the browser said about a crash, else null |
| `ms` | The duration of the run |

| `end` | Meaning |
|---|---|
| `exited` | The tool ended by itself. Only then is there an answer. |
| `stopped` | `stop()` or `close()` ended it |
| `timeout` | It reached `limit` |
| `flooded` | It printed more than 16 MiB |
| `crashed` | It failed inside, for example because it ran out of memory |
| `refused` | The command [does not work here](#limits). `stderr` says why. |

A run that did not end as `exited` decides nothing. Never show a verdict for it, not even for a goal whose line was already printed as `HOLDS`: say how the run ended.

### A report

`report` takes `command`, which is `check`, `run`, `test` or `scan`, the path `file`, `flags`, `seed` and the fields `files`, `stdin` and `limit` of `run`. It runs the command twice at the same time, once for text and once with `--json`, and gives:

| Field | |
|---|---|
| `args` | The arguments of the run for text, to show as a command |
| `seed` | The seed of both runs, or null if the command takes none. `run` and `scan` get a random one if you give none. |
| `records` | The parsed lines of `--json`: [JSON Lines v2](../../docs/single-language/schemas/unified-jsonl-v2.schema.json) for `check`, `run` and `test`, and the [goals](../../crates/milkybar-cli/README.md#milkybar-scan---json) for `scan` |
| `text`, `json` | The two results |

`scan --json` prints the errors of a file that does not check only as text, so `records` is then empty and `text.stderr` has them.

### Errors

A call that cannot run the tool rejects with an `EngineError`, whose `code` says why and whose `message` is a sentence for the reader.

| `code` | Meaning |
|---|---|
| `unsupported` | The browser has no WebAssembly, no web workers or no `DecompressionStream` |
| `download` | The tool could not be downloaded, or the server sent something else, such as a page of its own. The next request tries again. |
| `blocked` | The browser refused the program or the worker, for example by a content security policy |
| `busy` | The engine has a request already |
| `usage` | The request is wrong, for example a path that starts with `/` |

## Where it works

- On any static file server, below any path, and from a file on disk. The type that the server gives to the tool does not matter, because the engine looks at the bytes.
- In a frame with `sandbox="allow-scripts"`. Such a frame cannot fetch, so the engine loads `parts/*.js` instead.
- Under a content security policy with `script-src 'self' 'wasm-unsafe-eval'`. It needs no `unsafe-eval`. In a sandboxed frame the worker starts from a `blob:`, so the policy must then have `worker-src 'self' blob:`.

The browser must have `DecompressionStream`. The tests use Chromium only.

## Limits

- The same file, flags and seed give the same bytes and exit code as the tool on a 64-bit machine. The known exceptions are the number in a message of the system, such as `os error 44` for a missing file, a flag with a number that needs more than 32 bits, which some commands refuse here, and a run that needs more than 1 GiB of memory, which fails here.
- A verdict means what it means in the native tool. `HOLDS` covers only the printed bounds or the named proof rule, and `UNKNOWN`, `VACUOUS` and `UNSUPPORTED` give no assurance.
- `debug` and `lsp` are refused, because they need a browser or an editor beside the tool. `fmt` cannot replace a file. Use `fmt -` with the text as `stdin`, or `fmt --check`.
- A scan is slower than with the native tool, and `fuzz` more so, because it has one thread here.
- `stop()` ends the worker, so the next request starts a new one. The compiled program is kept.
- Only `args`, `files` and `stdin` reach the tool. It has no environment, no network and no files of the reader.

## Tests

```sh
cargo build --release --locked -p milkybar-cli
node site/engine/build.js
scripts/check-site-engine.sh
```

The tests first compare the files with `build.json`: the size and SHA-256 of the program, the parts, the scripts, `licences.txt`, and that no source of the tool changed after the recorded commit.

[cases.js](test/cases.js) lists programs and commands. Each must give the same bytes, exit code and files in Node, in Chromium and by the native tool. The tests in Chromium need `playwright`. They also cover `stop()`, a sandboxed frame, a policy, a page from disk, wrong answers of a server and a browser without WebAssembly or workers.
