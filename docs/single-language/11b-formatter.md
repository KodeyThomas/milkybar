# 11b · Format source without changing it

[Plan](README.md) / [Tools](11-tools.md)

**Stage** — D7. **Owner** — frontend. **Depends on** — the [shared scanner](03-grammar.md) (P4). **Status** — implemented.

## Approach

`milkybar fmt` moves tokens and never edits them. The output has the tokens and comments of the input, in the same order and with the same spelling. [L1](SPEC.md#source) lets whitespace and comments only separate tokens, so equal tokens give an equal program, and a comparison of the two token lists checks every run.

The formatter therefore does not print the syntax tree. The tree has already lost parentheses, literal spellings and comments.

| Before | After |
|---|---|
| `fn  fee( amount:u64,rate : u16 )->u64` | `fn fee(amount: u64, rate: u16) -> u64` |
| `return amount*( rate as u64 )/10_000 ;` | `return amount * (rate as u64) / 10_000;` |
| `Payer->Bank :ok ;` | `Payer -> Bank: ok;` |
| `assert( ok ) ;` | `assert(ok);` |

`assert(ok);` and `assert ok;` are one statement ([G2](SPEC.md#grammar)), but the formatter keeps the one the author wrote.

## Layout

| Part | Rule |
|---|---|
| Statements | Each starts a line. A statement keeps the line breaks that the author put inside it. |
| Indentation | Four spaces for each open block. A line that continues a statement has four more. |
| Lists | If `(`, `[` or a literal's `{` ends its line, the lines inside have four more spaces, and the closing bracket returns to the indentation of the line that opened it. |
| Blocks | `{` ends the line of its header. If the header itself continues over lines, as with `requires`, `{` has its own line. An empty block is `{}`. |
| One-line blocks | A block that the author wrote on one line stays there if it has no comment and the line has at most 100 characters. |
| Structure and enum declarations | A block whose fields or variants are laid out like statements, one after each `,`. |
| Traits and implementations | A block whose items are laid out like statements. Bounds follow the rules for spaces, as in `T: Ring + Equal` and `Module<Scalar = F>`. |
| Contracts and constraints | `where`, `requires` and `ensures` are part of the header and keep the author's line breaks. |
| Certificates | The `{` of a `by { }` is laid out like that of a literal. The `^` before an exponent has no spaces, as in `2^32: 5`. |
| Match arms | Each arm starts a line, unless the `match` is a one-line block. |
| Blank lines | At most one in a row. None after `{`, before `}` or at the start of the file. The formatter adds none. |
| Spaces | One around a binary operator, `=`, `->`, `=>` and `as`, after `,` and `:`, and inside the braces of a literal or a one-line block. None inside `()` and `[]`, around `::`, `.` and `..`, after a unary operator, or between a name and `(`, `[` or the `<` of a type or constant argument. |
| Assertions | `assert(` has no space if the parentheses hold the whole condition, as in `assert(ok);`. Otherwise it has one, as in `assert (a \| b) == c;`. |
| Comments | One on its own line has the indentation of the next token. One behind code stays there, after one space. The text changes only by the spaces at its end. |
| File | Line feeds and one line break at the end. CRLF becomes LF. |

A long line is never wrapped, and there are no options. The width of 100 only decides whether a one-line block may stay.

### What the parser must tell

Tokens alone do not separate `Vector<u8, 2>` from `a < b`, a block from a structure literal, or `-x` from `a - x`. The [preview parser](../../crates/milkybar-lang/src/preview/parse.rs) decides all three, so it records the role of each such token while it parses. The formatter has no second grammar. If a new construct lacks a role, its layout can be poor, but its tokens are still compared.

## Commands

```sh
milkybar fmt src/approval.mb                      # rewrite the file
milkybar fmt src/*.mb --check                     # list the files that would change
milkybar fmt - < approval.mb                      # standard input to standard output
milkybar fmt --project milkybar.json              # every root and its imports
```

## Decisions

| Decision | Rule | Cases |
|---|---|---|
| Input and output have the same tokens and comments. The formatter compares them before it writes, and a difference is an internal error that leaves the file unchanged. | [L1](SPEC.md#source), [G2](SPEC.md#grammar), C05 | D7-1, D7-2 |
| Formatting twice gives the result of formatting once. | — | D7-2 |
| The layout is the table above, for every file and without options. A line break is that of L2, and the width counts characters as L2 does. | [L2](SPEC.md#source) | D7-7, D7-8 |
| Only `parse` has to pass. Imports are not read, so a file with a type error can be formatted. | [O5](SPEC.md#unified-diagnostic-stream) | D7-3 |
| A file that does not parse stays unchanged and is reported as `check` reports it. A form that is not available yet is unsupported, not invalid. | [S2](SPEC.md#status), [G2](SPEC.md#grammar) | D7-3 |
| Bytecode, gas, tests and outcomes stay the same. A build gets another name, because `build.json` records the digest of the source and the sidecars record positions. | [O8](SPEC.md#persistent-artifact-compatibility), C01, C02 | D7-4 |
| `--check` writes nothing. It prints the path of each file that would change and exits with 1 if there is one. | [O1](SPEC.md#outcomes) | D7-5 |
| A changed file is replaced through a temporary file in the same directory. A symlink keeps pointing to its target, permissions stay, and an unchanged file is not written. | — ([01a](01a-outputs.md)) | D7-5 |
| With several files, each is formatted or reported on its own. The exit status is 0 only if all succeeded. | [O1](SPEC.md#outcomes) | D7-3 |
| `--project` selects the roots and the modules they import from the project directory. It never writes to `std/` or outside that directory. | [N1](SPEC.md#names) | D7-6 |
| `--json` is refused. O4 defines no stream for `fmt`. | [O4](SPEC.md#unified-diagnostic-stream) | D7-5 |

## Evidence

A prototype of these rules, with a heuristic in place of the parser's roles, ran on the sources in this repository. It is not part of this change.

| Input | Already in this layout | Otherwise |
|---|---|---|
| 9 roots in `examples/unified` | 9 | |
| 22 modules in `lib/lang` | 20 | 2 lose one of two consecutive blank lines |
| 4 files in `examples/lang` | 4 | |
| 177 legacy roots, printed by [milkybar-convert](../../crates/milkybar-convert/README.md) | 177 | |
| 55 programs in the [specification](SPEC.md) | 50 | 5 contain `match` arms, which the prototype does not know |

On 1,280 variants with random line breaks, spaces and comments, no token or comment changed, and a second run changed nothing. After random indentation, all 35 unified and implementation files got their layout back. For `raffle.mb`, `checkout.mb` and `quorum.mb`, a change of layout and comments left every bytecode file identical.

The limit is 100 because 88 would break up one-line blocks in three converted roots and in two programs of the specification.

## Implementation

1. Expose the parser for one module without loading its imports. Record the token roles. Existing results stay unchanged.
2. Add the formatter as a function from text to text in `milkybar-lang`, next to the parser, with the comparison of tokens inside it.
3. Add `milkybar fmt` for files, `--check` and standard input. Add `--project` once D6 has landed.
4. Format `lib/lang` and `examples/unified` in a separate commit, then check them in CI. Leave invalid examples and embedded test sources alone.

A later stage that adds syntax adds its line to the layout table and a formatting test in the same change.

## Acceptance

| Case | Input | Expected observation |
|---|---|---|
| D7-1 | Format `a - -1`, `a >> 1`, `[[u8; 2]; 2]`, `g::<N + 1>(x)`, `0x0Au8`, `1_000`, `((x))`, `assert (a \| b) == c;` and `"a//b.mb"`. Once B3 has landed, add `Option<Pair<2>>`. | Every token keeps its spelling, `>>` is never split or joined, and no parenthesis goes |
| D7-2 | Format every tracked unified root and library module, and seeded random variants of them | Equal tokens and comments. A second run changes nothing. |
| D7-3 | Format a file with a type error, one with a missing import, one with `fn f(` and one with an `enum` before B3, in one command | The first two are formatted. The other two keep their bytes, one invalid and one unsupported. The exit status is 1. |
| D7-4 | Build, test and run C01, C02 and `raffle.mb` before and after a change of layout, with one seed | Equal bytecode digests, gas, deliveries and outcomes. Different build names. |
| D7-5 | Run `--check` on one changed and one unchanged file. Format a file through a symlink, a read-only file and an already formatted one. Add `--json`. | One path and exit status 1. The link stays a link, the read-only file is reported, the last keeps its modification time. Usage error. |
| D7-6 | Format a project whose root imports `std/collections/count.mb`, a local module and `../shared.mb` | Only the root and the local module can change |
| D7-7 | Format a file with CRLF, no final line break, a comment behind `{`, a comment inside an argument list and `é` in a comment | Line feeds, one final line break, both comments in place and the text unchanged |
| D7-8 | Format a one-line block of 100 characters, then of 101 | The first stays. The second is broken after each statement. |
