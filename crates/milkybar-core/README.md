# milkybar-core

The protocol language: lexer, parser, static analyzer (`milkybar check`),
concrete runtime (`milkybar run`) and the bounded attack engine
(`milkybar attack`). The root README introduces the syntax. This file covers
details the syntax leaves implicit.
`src/attack/README.md` holds the WS15 design for a general equational engine,
interleaved sessions and time-based corruption.

## Ill-formed and discipline errors

The analyzer's errors come in two kinds (`Diagnostic::discipline`):

- **ill-formed**: parse, types, scoping, unbound names, and what the generator
  needs of each role (an acting role holds state; no two roles generate the
  same entry name). Nothing compiles.
- **discipline**: an unsafe flow in a well-formed protocol: a secret or nonce
  sent without `reveal`, nonce reuse, a bare `random(...)` inside an
  expression, a constant `inv(0)`. `check`, `run` and `compile` refuse it like
  any error, but `attack` still compiles the protocol to replay its ATTACKs on
  the VM.

`proto/tests/examples.rs` requires every example without an ill-formed error
to generate source that type-checks.

## `Bytes` is a 32-byte digest or draw

`Bytes` has no width. Every `Bytes` value is either the 32-byte SHA-256 output
of `hash(tag, ...)` or a 32-byte `random(Bytes)` draw. The language has no byte
literals, concatenation, slicing or length. The runtime, the attack engine and
the generated code (`[u8; 32]`, sent raw; see `crates/milkybar-proto`) all
treat `Bytes` as 32 bytes.

A protocol value of another width therefore cannot be written. Examples are a
16-byte nonce, a 64-byte SHA-512 digest or a variable-length message. Modelled
as `Bytes`, such a value silently becomes 32 bytes, which can change what the
attacker learns from it or how it collides. `check` does not warn about this,
because nothing in the source says another width was meant. A declared width
(`Bytes<N>`) is not implemented.
