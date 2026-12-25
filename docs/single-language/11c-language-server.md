# 11c · Show diagnostics in the editor with an LSP server

[Plan](README.md) / [Tools](11-tools.md)

**Stage** — D8. **Owner** — frontend and CLI. **Depends on** — [source locations](09a-diagnostics.md) (P3) and [name resolution](04-modules.md) (P5). Formatting needs [D7](11b-formatter.md), and projects need [D6](11a-project.md). **Status** — [implemented](../../crates/milkybar-cli/README.md#language-server).

## Approach

`milkybar lsp` speaks the [Language Server Protocol (LSP) 3.17](https://microsoft.github.io/language-server-protocol/specifications/lsp/3.17/specification/) on standard input and output. It is a second front end to `check`, not a second checker: for the text on screen it shows the diagnostics that `check` would print for that text.

`preview::check` already takes its sources from a function. The server passes one that returns the open document if there is one, and the file on disk otherwise. Checking the slowest library module takes [about 40 ms](11d-incremental.md#measurements), a new process included, so each change can be answered with a full check. The server needs no incremental analysis.

## First version

| Request | Answer | Source |
|---|---|---|
| Open, change, save, close | Diagnostics of the affected files | The five stages of a plain `check` |
| `textDocument/formatting` | One edit, or none if nothing changes | [D7](11b-formatter.md) |
| `textDocument/documentSymbol` | Functions, types, constants, tests, properties, the protocol, its roles and steps | Parsed module |
| `textDocument/definition` | The declaration of a name | The [uses](../../crates/milkybar-lang/src/preview/uses.rs) that the linker and the checker resolve |
| `textDocument/references` | Every use of a declared name in the roots the server has checked | The same uses |
| `textDocument/hover` | The declaration of a name as its source writes it, with the type of a local and the value of a computed constant | The same uses and the checker's types |
| `textDocument/completion` | The names in scope at the position, the public items of a module after its alias, or the fields of a value after a dot | What the linker looks for there, and the names that it can read |

A name is that of a type, constant, function, trait, item of a trait or an `impl`, field, variant, parameter, local, import, role, step, message, state field or line of a protocol.

Rename comes later. A rename that misses one use breaks a program, and a root that the server has not checked can have one.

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

The server selects `utf-8` if the client offers it, because this is the byte offset in the line, and `utf-16` otherwise. It converts only when it reads or writes a message. The protocol also ends a line at a carriage return without a line feed. L2 rejects a file with one, and the server places that error by the protocol's rule.

## Decisions

| Decision | Rule | Cases |
|---|---|---|
| For each root, the diagnostics equal those of `check --json` on the same text: code, severity, message, site and related sites. Help is added to the message, because the protocol has no field for it. | [O3, O4](SPEC.md#outcomes), C03, C42 | D8-1 |
| Related sites keep their own file. A failure in an imported module is shown in that module and relates the caller. | [L2](SPEC.md#source), [O3](SPEC.md#required-diagnostics), C03 | D8-2 |
| Positions follow the negotiated encoding. | [L2](SPEC.md#source), C06 | D8-3 |
| The server never runs a test, a property, a session or `scan`, and shows no verdict. A root without errors passes `check`, and no message says more. | [O1, O2](SPEC.md#outcomes) | D8-4 |
| It writes no file. Formatting returns an edit, and the editor applies it. | — ([01a](01a-outputs.md)) | D8-5 |
| A document that does not parse gives the errors of `parse`, no symbols and no formatting edit. The server never answers from an older version of the text. | [O5](SPEC.md#unified-diagnostic-stream), [G2](SPEC.md#grammar) | D8-5 |
| Documents are synchronized in full. One thread answers in order. It first reads all waiting messages, so a burst of changes is checked once, and it names the document version in its diagnostics. | — | D8-6 |
| A definition in `std/` gives no location, because the module is embedded and has no file. | [N1](SPEC.md#names) | D8-2 |
| Calls are resolved before types are checked, so a type error hides no definition. | [N4](SPEC.md#names), [O5](SPEC.md#unified-diagnostic-stream) | D8-8 |
| A name is recorded where it is resolved, as the place of its construct. Its own place is found in the text when the server asks, so `check` does no extra work for it. | [N1–N4](SPEC.md#names) | D8-9 |
| Each name that resolves has a definition, whatever is wrong elsewhere. Types resolve a field and an item of a type, so these have one only in a program whose other names resolve. | [N4](SPEC.md#names), [O5](SPEC.md#unified-diagnostic-stream) | D8-8, D8-9 |
| The alias in a path leads where the path does. The name after `as` lists the uses of the alias. | [N1](SPEC.md#names) | D8-2, D8-9 |
| A message that a role receives and a value that it imports are declared where the first role declares them. An item of an `impl` is a use of the one in its trait. | [N4](SPEC.md#names) | D8-9 |
| A parameter or a local that is the first operand of an operator that calls a function has no definition, which `an_operator_names_no_function` fixes. Its references are listed. | [N4](SPEC.md#names) | — |
| A hover is the text of the declaration, up to the body of a function or a role. A local with no written type shows the one that the checker finds, or none if a generic program gives it several. That type has no label, because secrecy is checked after types. | [N4](SPEC.md#names), [E3](SPEC.md#effects) | D8-10 |
| A hover shows no value of a local, secret or not. A constant shows its initializer, unless that is long, and the value if it is computed. | [E3](SPEC.md#effects), [M12](SPEC.md#constant-parameters) | D8-10 |
| Completion answers for the text as it was last checked. A text that does not parse offers no name, and neither does a place where a name is declared. The empty list is marked incomplete, so that the editor asks again. | [N3](SPEC.md#names) | D8-5, D8-11 |
| It offers only a name that the linker would resolve there: a type for a type, a function for a call, a constant for a length, a role or a step in a threat. A role that the same line names already is left out. A local hides a constant of its name. With no word at the position, it offers names where a statement starts, for the first argument of a call, and after another `(`, `[` or `,` only what the linker looks for at the next name. | [N2, N3](SPEC.md#names), [N5](SPEC.md#names) | D8-11 |
| It offers no name that the language gives, no label, no item of a type and no value after a role. | — | D8-11 |
| Only a client that announces hovers or completion is offered them. | — | D8-10, D8-11 |
| It reads standard input and the source files of its roots only. It opens no network connection. | — | D8-1 |
| A request before `initialize`, an unknown request and a cancelled one get the protocol's error codes. A malformed header ends the process with a nonzero status. | — | D8-7 |

## Changes the server needs

1. **Names after an error.** `Loaded::checked` is an error as soon as one diagnostic exists, so one wrong type hides every definition in the program. Keep the items of each parsed module, and the resolved functions and call edges whenever all modules parsed and their names resolved.
2. **One analysis.** The findings of a plain `check` are assembled in [unified.rs](../../crates/milkybar-cli/src/unified.rs), including the secrecy of role entries. Move that into a function that returns findings, and call it from both. A server with only `preview::check` would show no error where `check` reports a leak.
3. **All of JSON.** The [reader of the host](../../crates/milkybar-host/src/json.rs) accepts only unsigned integers and refuses the escape `\ud83d\ude00`, because manifests need neither. A client may send both. Add them for the server alone, so that the accepted manifests stay the same.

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
| D8-1 | Open every tracked unified root, valid and invalid. Compare with `check --json`. | The same findings for each |
| D8-2 | Open the two files of C02 and ask for the definition of `accepted`. Remove `pub` in the unsaved `rules.mb`. In `quorum.mb`, ask for the definition of `count::count_true`. | The definition is in `rules.mb`. Both callers are then reported as in C03, with the declaration as a related site, while the file on disk still has `pub`. The last answer is empty. |
| D8-3 | Send the line above, `é`, a tab, CRLF, a lone carriage return and a missing final line break, in both encodings | Each range covers the same characters in the editor |
| D8-4 | Open a root with a failing test, a false property and a protocol whose verification fails | No diagnostic for any of them, and no verdict |
| D8-5 | Format a valid document, a formatted one and one that does not parse | One edit, no edit, no edit. No file on disk changes. |
| D8-6 | Send 50 changes without waiting, then a request | Diagnostics for the last version only, then the answer |
| D8-7 | Send a request before `initialize`, an unknown method, a cancelled request, `shutdown` with `exit`, `exit` alone and a header without a length | The protocol's error codes, then exit status 0, 1 and nonzero |
| D8-8 | Put a type error in one function of a file and ask for the definition of another | The definition is found |
| D8-9 | Rename every declared name and its recorded uses at once, in every tracked root. Ask for the definition and the references of each kind of name across two files, after a character of two UTF-16 units, in both encodings. | Each root gives the same findings as before. Every definition and reference covers the name. |
| D8-10 | Hover over each kind of name, a secret local set from a literal and a constant that is computed. Ask for every declaration in every tracked root. | The declaration of each, in the format that the client reads first. No local shows what it is set to. |
| D8-11 | In every tracked root, ask for completion at each recorded use. In three programs, put each offered name in the place of the word. Ask after an alias, after a dot, after the bracket of a call, an array, a type, a pattern and a message, in a comment, at a declaration and in a text that does not parse, in both encodings. | The name in use is offered, except for what the decisions leave out. Each offered name resolves to its declaration. A type offers types only. A pattern, a message and the last three offer nothing. |
