# Tutorials

Write programs in the [unified language](../single-language/SPEC.md), one small step at a time. Start with the first page. After that, take them in any order.

| Tutorial | What you do |
|---|---|
| [1 · Write a first program](01-first-program.md) | Use one rule in a test and in a protocol, then break it |
| [2 · Share code between files](02-modules.md) | Import your own module and one from the standard library |
| [3 · Send structured messages](03-messages.md) | Send integers, arrays and structures, and read their bytes |
| [4 · Check every input](04-properties.md) | Find an overflow that a test misses |
| [5 · Protect a secret](05-secrets.md) | Compare a secret without leaking it, and list what you release |
| [6 · Build a program](06-builds.md) | Run a protocol without its source, and keep a good build when the next one fails |

## Set up

Run this in a checkout of the repository. It builds `milkybar`, puts it on your path and moves to an empty directory.

```sh
cargo build --release --locked -p milkybar-cli
export PATH="$PWD/target/release:$PATH"
cd "$(mktemp -d)"
```

Use an empty directory for each page.

## Read a page

- The text names the file that each program belongs to. Where a page shows a change, `-` marks a line to remove and `+` a line to add.
- `…` stands for text that can differ on your machine or in another release, such as an amount of gas.
- The pages show output as it looks in a pipe. A terminal draws the same errors with slightly different spacing and one more note.

## What the preview cannot do

The language is a preview. Every command that reads a program needs `--unified`, and only a part of the specification works so far. A construct that is not available yet is reported as `unsupported`, never ignored.

No command on these pages gives a security verdict. `check` finds mistakes in a program and `run` plays one honest session. The search for attacks, `milkybar scan`, reads only the older [protocol syntax](../../README.md#example) so far.

The [CLI reference](../../crates/milkybar-cli/README.md#unified-language-preview---unified) lists every option, type and stage.

## Edit a page

[tutorials.rs](../../crates/milkybar-cli/tests/tutorials.rs) follows every page in an empty directory and compares the output of each command. The word after the opening fence says what a block does.

| Block | Effect |
|---|---|
| `milkybar FILE` | Writes the file |
| `diff FILE` | Changes the file. The old lines must occur in it exactly once. |
| `console` | Runs each line that starts with `$`. Every command must exit with 0 and print the lines below it. |
| `console fails` | The same, but every command must exit with 1 |
| `text` | Nothing |

```sh
cargo test --release --locked -p milkybar-cli --test tutorials
```
