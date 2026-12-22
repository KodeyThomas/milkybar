# 11 · Work on a whole project

[Plan](README.md) / [Commands](09d-cli.md) / [Outcomes](SPEC.md#outcomes)

**Owner** — CLI and frontend. **Depends on** — the [preview commands](09d-cli.md) (P9, P10). **Status** — D4 to D9 are implemented.

At first every unified command took one file. An author with several roots repeated their options by hand, kept the layout by eye and left the editor to see an error. D6 to D9 cover that gap. D4 and D5 complete what the commands report when a program fails, from source and from a build.

| Stage | Design | First observable result | Needs |
|---|---|---|---|
| D4 | [Diagnostics](11e-diagnostics.md) | A failure in an imported function names the calls that led to it | P3, P9 |
| D5 | [Manifests](11f-manifests.md) | A failure in a build has the same site as in a run from source | P9. D4 for the calls |
| D6 | [Project file](11a-project.md) | One command checks every root with the options it is built with | P9 |
| D7 | [Formatter](11b-formatter.md) | `milkybar fmt` changes the layout of a file and none of its tokens | P4 |
| D8 | [Language server (LSP)](11c-language-server.md) | An editor shows what `check` reports, before the file is saved | P3, P5. D6 and D7 for the parts that use them |
| D9 | [Incremental builds](11d-incremental.md) | A program with 1,600 functions checks in 0.2 s instead of 1.6 s | R4 for the work counts |

D6, D7 and D9 can proceed in any order. In the decision tables of the designs, — marks a choice about the tool itself, which no rule of the specification governs.

### Delivered before the design

D4 and D5 had no design until most of their work was done by other stages. Each page lists the commits and tests for its part. D4 then added the calls that led to a failure and the declarations of mismatched types, and D5 the sites of failures in a build. In short:

| Stage | Delivered | By | Open |
|---|---|---|---|
| D4 | Source sites, the JSONL v2 stream, registered codes, limits, property failures | P3, P9, C6, C7, A11 | Nothing in D4. Other stages own [the rest](11e-diagnostics.md#what-is-open). |
| D5 | `build.json`, its validation and publication, shared source maps, contract mode, goals, the library manifest, `unsupported` for an unknown entry manifest or map | P9, R4, C3, R1 Goals, D1, D5 | Nothing in D5 |

## What all of them share

| Decision | Rules |
|---|---|
| No tool changes what a program means. Without its tool, a program has the same types, values, bytecode and outcomes. | [S2](SPEC.md#status), [O1](SPEC.md#outcomes) |
| No tool gives a protocol verdict, and none shows or stores one. | [O2](SPEC.md#outcomes) |
| Each tool reads source through the parser and the checks of the commands. None has a grammar or a list of names of its own. | [G2](SPEC.md#grammar), [N4](SPEC.md#names) |
| No tool needs a new dependency. | — |
| The legacy syntax gets none of them. During the preview each needs `--unified`. | [G2](SPEC.md#grammar) |

## Approved choices

| Stage | Question | Decision | Rejected alternative |
|---|---|---|---|
| D4 | Which open calls are related? | All. Recursion is rejected (N4), so the list is no longer than the deepest chain of functions. | Only the last call in the root module. This hides which of two calls inside a library stopped. |
| D5 | Extend the formats of entry manifests and maps or replace them? | New versions. An older compiler then refuses the build. | Add fields to map 1. An older compiler ignores them, and every line is recorded twice. |
| D5 | Does the build contain the source text? | No. A build runs without its sources. | Copy the sources, so that the terminal can show the line. A build would then publish code that its author may not want to give away. |
| D5 | Is a file that `build.json` does not list an error? | No. `run` never reads it. | Refuse the build. A hidden file from a file manager would then break an immutable build. |
| D6 | Does a command look for a project file by itself? | No, only `--project` selects one | Search the parent directories. A command then depends on files that it does not name. |
| D6 | Which syntax does the file use? | JSON, like the build manifest | TOML allows comments, but needs a parser or a dependency |
| D7 | Does the formatter wrap long lines? | No, the author chooses line breaks inside a statement | Wrap at a fixed width. This needs a break rule for every construct and rewrites the tables of the library. |
| D7 | Can the layout be configured? | No | Options, which every example and review then has to state |
| D8 | Is the protocol code written here? | Yes, on the JSON reader of the CLI | Add `lsp-types` and `serde_json` |
| D9 | Is there a cache on disk? | Not now. Remove the repeated work first. | Add one under the [conditions](11d-incremental.md#when-to-add-a-cache) stated there |

## When a stage lands

These designs add no rule to the specification. The project file is an interchange format like the build manifest, so the change that implemented D6 added its rules to [Outcomes](SPEC.md#outcomes). D4 needed no new rule and added C170 and C171. D5 changed the formats that [O9](SPEC.md#persistent-artifact-compatibility) names, so its change updated that rule and added C172 to C176. A stage that adds rules or cases gives the cases the next free C numbers and lists them with their tests on the [conformance page](10a-conformance.md). Until then, names such as D6-1 are local to these documents.

## Line breaks

[L2](SPEC.md#source) rejects a carriage return that no line feed follows, so an editor that ends a line there cannot show code where the compiler reads a comment.
