# 11c · Show diagnostics in the editor with an LSP server

[Plan](README.md) / [Tools](11-tools.md)

**Stage** — D8. **Owner** — frontend and CLI. **Depends on** — [source locations](09a-diagnostics.md) (P3) and [name resolution](04-modules.md) (P5). Formatting needs [D7](11b-formatter.md), and projects need [D6](11a-project.md). **Status** — [implemented](../../crates/milkybar-cli/README.md#language-server), except formatting, which waits for D7, and the targets of `milkybar.json`, which wait for D6.

## Approach

`milkybar lsp --unified` speaks the [Language Server Protocol (LSP) 3.17](https://microsoft.github.io/language-server-protocol/specifications/lsp/3.17/specification/) on standard input and output. It is a second front end to `check`, not a second checker: for the text on screen it shows the diagnostics that `check` would print for that text.

`preview::check` already takes its sources from a function. The server passes one that returns the open document if there is one, and the file on disk otherwise. Checking the slowest library module takes [about 40 ms](11d-incremental.md#measurements), a new process included, so each change can be answered with a full check. The server needs no incremental analysis.

## First version

| Request | Answer | Source |
|---|---|---|
| Open, change, save, close | Diagnostics of the affected files | The five stages of a plain `check` |
| `textDocument/formatting` | One edit, or none if nothing changes | [D7](11b-formatter.md) |
| `textDocument/documentSymbol` | Functions, types, constants, tests, properties, the protocol, its roles and steps | Parsed module |
| `textDocument/definition` | The declaration of a called function | `CallEdge` in the [checked program](../../crates/milkybar-lang/src/preview.rs) |
| `textDocument/references` | Every call of a function in the roots the server has checked | The same edges |

Hover, completion, rename and definitions of types, constants and locals come later. They need uses that the checker resolves but does not record. A rename that misses one use breaks a program, so it waits until all are recorded.

## Which roots are checked

A diagnostic belongs to a root: the same module can be correct alone and break one of its callers (C03). The server therefore checks:

- each target of `milkybar.json` in the workspace folder, if that file exists. The editor names the folder, so this is not a search.
- each open document that no target reaches, as a root of its own.

After a change it checks again the roots that loaded the changed file and those with an import that was not found. A finding that several roots share is shown once.

## Positions

[L2](SPEC.md#source) stores byte offsets and shows Unicode scalar columns. The protocol counts UTF-16 units unless both sides agree on another encoding. For `test "𝄞" { assert missing; }`, the name `missing` starts here:

| Convention | Value | Counted from |
|---|---:|---:|
| Byte offset (L2) | 21 | 0 |
| Column in `check` (L2) | 19 | 1 |
| `character` in UTF-8 | 21 | 0 |
| `character` in UTF-16 | 19 | 0 |

The server selects `utf-8` if the client offers it, because this is the byte offset in the line, and `utf-16` otherwise. It converts only when it reads or writes a message. The protocol also ends a line at a carriage return without a line feed, which L2 does not, so the server counts lines for positions by the protocol's rule.

## Decisions

| Decision | Rule | Cases |
|---|---|---|
| For each root, the diagnostics equal those of `check --unified --json` on the same text: code, severity, message, site and related sites. Help is added to the message, because the protocol has no field for it. | [O3, O4](SPEC.md#outcomes), C03, C42 | D8-1 |
| Related sites keep their own file. A failure in an imported module is shown in that module and relates the caller. | [L2](SPEC.md#source), [O3](SPEC.md#required-diagnostics), C03 | D8-2 |
| Positions follow the negotiated encoding. | [L2](SPEC.md#source), C06 | D8-3 |
| The server never runs a test, a property, a session or `scan`, and shows no verdict. A root without errors passes `check`, and no message says more. | [O1, O2](SPEC.md#outcomes) | D8-4 |
| It writes no file. Formatting returns an edit, and the editor applies it. | — ([01a](01a-outputs.md)) | D8-5 |
| A document that does not parse gives the errors of `parse`, no symbols and no formatting edit. The server never answers from an older version of the text. | [O5](SPEC.md#unified-diagnostic-stream), [G2](SPEC.md#grammar) | D8-5 |
| Documents are synchronized in full. One thread answers in order. It first reads all waiting messages, so a burst of changes is checked once, and it names the document version in its diagnostics. | — | D8-6 |
| A definition in `std/` gives no location, because the module is embedded and has no file. | [N1](SPEC.md#names) | D8-2 |
| Calls are resolved before types are checked, so a type error hides no definition. | [N4](SPEC.md#names), [O5](SPEC.md#unified-diagnostic-stream) | D8-8 |
| It reads standard input and the source files of its roots only. It opens no network connection. | — | D8-1 |
| A request before `initialize`, an unknown request and a cancelled one get the protocol's error codes. A malformed header ends the process with a nonzero status. | — | D8-7 |

## Changes the server needs

1. **Names after an error.** `Loaded::checked` is an error as soon as one diagnostic exists, so one wrong type hides every definition in the program. Keep the items of each parsed module, and the resolved functions and call edges whenever all modules parsed and their names resolved.
2. **One analysis.** The findings of a plain `check` are assembled in [unified.rs](../../crates/milkybar-cli/src/unified.rs), including the secrecy of role entries. Move that into a function that returns findings, and call it from both. A server with only `preview::check` would show no error where `check` reports a leak.
3. **All of JSON.** The [reader of the CLI](../../crates/milkybar-cli/src/json.rs) accepts only unsigned integers and refuses the escape `\ud83d\ude00`, because manifests need neither. A client may send both. Add them for the server alone, so that the accepted manifests stay the same.

## Implementation

1. Make the first two changes above. The output of every command stays unchanged.
2. Add the message loop, positions and diagnostics.
3. Add symbols, definitions and references.
4. Add formatting after D7 and projects after D6.
5. Document how to start the server from an editor. An editor extension is a separate deliverable.

Test the server in process with recorded messages, and once as a real process. Use no sleeps: a test ends when the answer to its last request arrives.

## Acceptance

| Case | Input | Expected observation |
|---|---|---|
| D8-1 | Open every tracked unified root, valid and invalid. Compare with `check --unified --json`. | The same findings for each |
| D8-2 | Open the two files of C02 and ask for the definition of `accepted`. Remove `pub` in the unsaved `rules.mb`. In `quorum.mb`, ask for the definition of `count::count_true`. | The definition is in `rules.mb`. Both callers are then reported as in C03, with the declaration as a related site, while the file on disk still has `pub`. The last answer is empty. |
| D8-3 | Send the line above, `é`, a tab, CRLF, a lone carriage return and a missing final line break, in both encodings | Each range covers the same characters in the editor |
| D8-4 | Open a root with a failing test, a false property and a protocol whose verification fails | No diagnostic for any of them, and no verdict |
| D8-5 | Format a valid document, a formatted one and one that does not parse | One edit, no edit, no edit. No file on disk changes. |
| D8-6 | Send 50 changes without waiting, then a request | Diagnostics for the last version only, then the answer |
| D8-7 | Send a request before `initialize`, an unknown method, a cancelled request, `shutdown` with `exit`, `exit` alone and a header without a length | The protocol's error codes, then exit status 0, 1 and nonzero |
| D8-8 | Put a type error in one function of a file and ask for the definition of another | The definition is found |
