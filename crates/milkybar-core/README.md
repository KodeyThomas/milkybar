# milkybar-core

The protocol language: lexer, parser, static analyzer (`milkybar check`),
concrete runtime (`milkybar run`) and the bounded attack engine
(`milkybar attack`). The root README introduces the syntax. This file covers
details the syntax leaves implicit.
`src/attack/README.md` holds the WS15 design for a general equational engine,
interleaved sessions and time-based corruption.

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
