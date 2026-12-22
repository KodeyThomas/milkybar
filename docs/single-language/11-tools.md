# 11 · Work on a whole project

[Plan](README.md) / [Commands](09d-cli.md) / [Outcomes](SPEC.md#outcomes)

**Owner** — CLI and frontend. **Depends on** — the [preview commands](09d-cli.md) (P9, P10). **Status** — proposed. A maintainer approves each public interface before its stage starts.

Every unified command takes one file. An author with several roots repeats their options by hand, keeps the layout by eye and leaves the editor to see an error. These four designs cover that gap.

| Stage | Design | First observable result | Needs |
|---|---|---|---|
| D6 | [Project file](11a-project.md) | One command checks every root with the options it is built with | P9 |
| D7 | [Formatter](11b-formatter.md) | `milkybar fmt` changes the layout of a file and none of its tokens | P4 |
| D8 | [Language server (LSP)](11c-language-server.md) | An editor shows what `check` reports, before the file is saved | P3, P5. D6 and D7 for the parts that use them |
| D9 | [Incremental builds](11d-incremental.md) | A program with 1,600 functions checks in 0.2 s instead of 1.6 s | R4 for the work counts |

D6, D7 and D9 can proceed in any order. In the decision tables of the four designs, — marks a choice about the tool itself, which no rule of the specification governs.

## What all four share

| Decision | Rules |
|---|---|
| No tool changes what a program means. Without its tool, a program has the same types, values, bytecode and outcomes. | [S2](SPEC.md#status), [O1](SPEC.md#outcomes) |
| No tool gives a protocol verdict, and none shows or stores one. | [O2](SPEC.md#outcomes) |
| Each tool reads source through the parser and the checks of the commands. None has a grammar or a list of names of its own. | [G2](SPEC.md#grammar), [N4](SPEC.md#names) |
| No tool needs a new dependency. | — |
| The legacy syntax gets none of them. During the preview each needs `--unified`. | [G2](SPEC.md#grammar) |

## Approve before implementation

| Stage | Question | Recommendation | Alternative |
|---|---|---|---|
| D6 | Does a command look for a project file by itself? | No, only `--project` selects one | Search the parent directories. A command then depends on files that it does not name. |
| D6 | Which syntax does the file use? | JSON, like the build manifest | TOML allows comments, but needs a parser or a dependency |
| D7 | Does the formatter wrap long lines? | No, the author chooses line breaks inside a statement | Wrap at a fixed width. This needs a break rule for every construct and rewrites the tables of the library. |
| D7 | Can the layout be configured? | No | Options, which every example and review then has to state |
| D8 | Is the protocol code written here? | Yes, on the JSON reader of the CLI | Add `lsp-types` and `serde_json` |
| D9 | Is there a cache on disk? | Not now. Remove the repeated work first. | Add one under the [conditions](11d-incremental.md#when-to-add-a-cache) stated there |

## When a stage lands

These designs add no rule to the specification. The project file is an interchange format like the build manifest, so the change that implements D6 adds its rules to [Outcomes](SPEC.md#outcomes). A stage that adds rules gives its cases the next free C numbers and lists them with their tests on the [conformance page](10a-conformance.md). Until then, names such as D6-1 are local to these documents.

## One question for the specification

[L1](SPEC.md#source) ends a comment at "the next line ending", and [L2](SPEC.md#source) says only that CRLF is one line break. The scanner ends a comment at LF. A carriage return alone therefore does not end one, but the Language Server Protocol and some editors count it as a line break:

```text
// note␍fn g() -> bool { return x; }␊
```

Such an editor shows a function `g` on a line of its own. The compiler reads one comment, and the file passes `check`. Rejecting a carriage return without a line feed closes this gap. That is a change to the language, so it needs its own rule, case and change.
