# Reference programs

Small, complete programs that do something useful. Each one follows a published technique, and its page says what is known about the program and what isn't.

| Program | What it does | Shows |
|---|---|---|
| [Release log](release-log.md) | A user checks that a download is listed in a public log | Merkle trees, signatures, exact bytes, properties |
| [Shared expenses](shared-expenses.md) | Flatmates split bills and settle up without losing a cent | Fractions, distinct types, properties, messages |

New to the language? Start with the [tutorials](../tutorials/README.md).

## Set up

Run this in a checkout of the repository. It builds `milkybar`, puts it on your path and copies the programs to an empty directory, where you can change them.

```sh
cargo build --release --locked -p milkybar-cli
export PATH="$PWD/target/release:$PATH"
work=$(mktemp -d)
cp examples/unified/*.mb "$work"
cd "$work"
```

In the output on the pages, `…` stands for text that can differ on your machine or in another release. On a line of its own it stands for any number of lines.

## Edit a page

[tutorials.rs](../../crates/milkybar-cli/tests/tutorials.rs) follows each page from start to end with a fresh copy of the programs, and compares the output of each command. The [blocks of the tutorials](../tutorials/README.md#edit-a-page) work here too. A block `milkybar from FILE` quotes lines that must be in the file.
