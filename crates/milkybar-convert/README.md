# milkybar-convert

Prints a legacy protocol as unified source text. Tests use it to feed the
legacy examples to the unified frontend, and it converts the examples
themselves:

```sh
cargo run --release -p milkybar-convert -- examples/corpus/schnorr_interactive.mb
```

The crate is not published and `milkybar` does not link it. It depends only on
`milkybar-core`, whose lexer and parser it reads with, and goes when they go.

## Rules

`convert` follows the table in
[Convert an example](../../docs/single-language/01c-legacy-retirement.md#convert-an-example).
Where the table and the specification leave a choice, it takes the one that
cannot change the meaning:

- A `group` line is added only to a protocol that has none and uses a group,
  and never to one with a `hash`, primitive or `psk` line. Such a protocol has
  no legacy group, and a `group` line would change every digest.
- The added line has no generator name if the protocol mentions `G` anywhere.
  A name that was unknown stays unknown.
- A binding without a type whose value holds only integer literals gets
  `: Scalar`. Without it, SPEC X3 would give `u64`.
- Printable byte literals become text, and all others `\xNN` throughout.
- Parentheses are added where the two grammars rank comparisons differently.
- Comments move with the declaration or statement they stand before. A comment
  behind a statement moves in front of it.

A construct without a unified form is an `Unconvertible` error that names it
and its position: an empty step or role block, a reserved word used as a name, a
comparison between integer literals, a second session count for one role. Every
`match` on a syntax tree lists all variants, so a new one does not compile until
it has a form or an error.

## Evidence

`tests/faithful.rs` does not use the unified frontend. It reads the old text of
an example that was converted in place from
`crates/milkybar-cli/tests/conversion/`. For every legacy root:

1. **Same protocol.** The printed text is lexed with the legacy lexer, and the
   renamed types and the moved helpers are undone on the tokens. The legacy
   parser then gives the original syntax tree, apart from positions. The only
   other differences allowed are split sends, `: Scalar` on a binding of
   literals, and an added `group` line that leaves the profile unchanged. The
   comparison covers the whole debug output, so it includes fields added later.
2. **Same analysis.** Both trees expand to the same analyzer findings.
3. **Same expressions.** The unified expression parser of `milkybar-source`
   reads every printed expression as the original tree. A generated set of
   nested operators covers combinations that no example has.
4. **Same comments.** No comment is lost or repeated.

`crates/milkybar-cli/tests/unified_roots.rs` gives the output for every other
legacy root to the unified frontend. `conversion.rs` beside it compares each
example that was converted in place with its old text. Both report every root
and stage that differs. The stages are `check`, `secrecy`, `run` on the
interpreter, `vm` and `scan`, which is the engine input.
