# 13b · Phase 2 standard library

[Plan](README.md) / [Phase 2 proposal](13-phase-two.md) / [Work items](13a-phase-two-work.md) / [Library design](08-library.md)

**Status** — proposal for workstream K, baseline `27b284b8`. Not normative before R8. It extends the [library design](08-library.md) and its [extension contract](08-library.md#extension-contract). It does not replace them, and the [library reference](../../lib/lang/README.md) describes what exists.

**Owner** — standard library, with a cryptography reviewer for 2K6. **Depends on** — R8 and the [decisions](13-phase-two.md#decisions-for-the-maintainer) 11 to 13.

## Goal

An author should find an ordinary operation in `std/`, see its errors and cost, and use it without reading its source. Helpers, error handling, module classes and one interface for the cryptography are in place. Every item still needs a description with an example.

**Library first.** If Milkybar code can do it, do not change the compiler. What Milkybar code cannot do is listed under [language blockers](#language-blockers) and decided there, not inside a library change.

## What exists today

The [manifest](../../lib/lang/manifest.txt) lists every module. About half of their exported items are in five low-level curve modules. The manifest gives each one a class, which the [library policy](14b-library-reference.md#library-policy) explains.

| Modules in `std/` | What they offer | Class |
|---|---|---|
| `algebra` | `Equal`, the ring, field, group and pairing traits, `Codec`, `ArithmeticError`, `sum`, `multiply`, `power` | Public |
| `rational`, `residue`, `linear`, `polynomial`, `quotient`, `binary`, `curve` | Exact fractions, modular values, vectors, matrices, polynomials, extension and binary fields, curves | Public |
| `groups/ristretto255`, `groups/secp256k1` | `Scalar` and `Point` with operators and canonical bytes | Public |
| `encoding` | `BigEndian`, `LittleEndian`, `decode_bytes` | Public |
| `collections/array`, `collections/vec`, `collections/slots` | Helpers for arrays, `Vec` and option slots, added by 2K3 | Public |
| `bytes` | Conversions between `bytes`, arrays and integers, length-prefixed fields and a checked reader, added by 2K4 | Public |
| `collections/count` | `count_true` and nothing else | Public |
| `merkle` | The Merkle tree hash of RFC 9162 with inclusion proofs, added by 2K6 | Public |
| `testing/laws` | The laws of the traits in `algebra`, to call in a property, added by 2K9 | Public |
| `option`, `result` | Helpers for `Option` and `Result`, added by 2K2 | Public |
| `crypto/hash` and `crypto/{mac,kdf,aead,exchange,kem,signature}/…` | One typed interface for each kind of scheme, added by 2K6 | Public |
| `protocol/envelope`, `protocol/transcript` | Message headers and the bytes to hash or sign, added by 2K7 | Public |
| `protocol/vote` | A voting role for a family, added by 2K7 | Advanced |
| `sha256`, `sha512`, `keccak` | One-shot and streaming SHA-2. SHA3-256, Keccak-256, SHAKE256. | Advanced |
| `hmac_sha256`, `hkdf_sha256`, `chacha20_poly1305`, `x25519`, `dhkem_x25519_hkdf_sha256` | Schemes over `bytes` and arrays | Advanced |
| `ed25519_sig`, `bip340`, `ecdsa_secp256k1`, `ecdh_secp256k1` | Signatures and key agreement, each with its own result types | Advanced |
| `ed25519`, `secp256k1`, `ristretto255` | Field, scalar and point arithmetic on `u256`, with constant-time and variable-time versions | Advanced |
| `prims` | The operations that the VM runs as precompiles | Internal |
| `mb_wire`, `mb_sealed`, `mb_ristretto255`, `mb_secp256k1`, `mbs_ed25519`, `mbs_bip340` | Formats and adapters for compiled protocols | Internal |
| `counter`, `groups/none` | Support for `Counter` and for `hash` without a group | Internal. The [loader](../../crates/milkybar-lang/src/preview.rs) already refuses to import them from outside `std/`. |

`Option`, `Result`, `Vec`, `CapacityError`, `push` and `get` belong to the language and need no import.

**What this shows**

- **Internals are open.** Except for the last row, an author can import every internal module. No tutorial, no example of the specification and no program in `examples/unified` does.
- **Errors take five forms:** `Option`, `Result`, `Checked`, structures with an `ok` field, and an empty buffer.
- **One form is ambiguous.** `dec` of `chacha20_poly1305` returns an empty buffer for a failed check and also for a valid empty message. `crypto/aead/chacha20_poly1305` tells them apart. The declared `aead` is not affected, since its plaintext always starts with a type byte ([Y8](SPEC.md#declared-primitives)).
- **Small helpers are copied.** Conversion from `[u8; 32]` to `bytes` exists in `hmac_sha256` and in `mb_wire`. `eq32` exists in `ed25519` and in `keccak`.
- **Evidence is uneven.** See the [table](14b-library-reference.md#what-the-tests-show) and its [gaps](#gaps-in-the-evidence).

## Possible layout

Illustration only. These paths are not reserved. Existing paths [stay](14b-library-reference.md#library-policy).

```text
std/option.mb   std/result.mb                    2K2
std/collections/{count,array,vec,slots}.mb       2K3
std/bytes.mb    std/encoding.mb                  2K4
std/algebra.mb  std/rational.mb  ...             2K5, paths unchanged
std/crypto/hash.mb                               2K6
std/crypto/{mac,kdf,aead,exchange}/...           2K6
std/crypto/{kem,signature}/...                   2K6
std/merkle.mb   std/protocol/...                 2K6, 2K7
std/state/...   std/testing/...                  2K8, 2K9
```

## Work items

P0 comes first because the rest builds on it. P1 follows the reference programs. P2 needs proof that it is wanted.

| Item | Priority | Gap | Result | Needs |
|---|---|---|---|---|
| **2K1** Inventory and API policy | P0 | Done: every manifest entry has a class, the [policy](14b-library-reference.md#library-policy) applies, and a [test](../../crates/milkybar-lang/tests/stdlib_manifest/docs.rs) keeps internal modules out of the examples | None, it's done | — |
| **2K2** `Option` and `Result` | P0 | Done: [`std/option.mb` and `std/result.mb`](14b-library-reference.md#options-and-results) have the helpers, and examples no longer define `is_some` | None, it's done | — |
| **2K3** Arrays and bounded collections | P0 | None, it's done | Done: `std/collections/array.mb`, `vec.mb` and `slots.mb`. [Library reference](14b-library-reference.md#collections), [sign_up.mb](../../examples/unified/sign_up.mb), [collections.rs](../../crates/milkybar-proto/tests/collections.rs). [reconstruct.mb](../../examples/unified/reconstruct.mb) and [commit_reveal.mb](../../examples/unified/commit_reveal.mb) count their slots with `count_filled`. | — |
| **2K4** Bytes and serialization | P0 | None, it's done | Done in [`std/bytes.mb`](../../lib/lang/unified/bytes.mb): exact conversions, integers in both byte orders, length-prefixed fields and a checked reader. [parcel.mb](../../examples/unified/parcel.mb) reads a record with it. Tests are in [library_bytes.rs](../../crates/milkybar-proto/tests/library_bytes.rs) and [records.rs](../../crates/milkybar-cli/tests/unified/records.rs). | — |
| **2K5** Mathematics | P1 | None, it's done | Done: the [library reference](14b-library-reference.md#mathematics) has the domain, errors and secret parameters of every function, and a [test](../../crates/milkybar-proto/tests/mathematics.rs) checks them. Interpolation is new in `std/polynomial.mb`, `scale` and `is_less` in `std/rational.mb`. [recipe.mb](../../examples/unified/recipe.mb), [safe.mb](../../examples/unified/safe.mb) | — |
| **2K6** Cryptographic interfaces | P1 | A review by a cryptographer | Done: [`std/crypto/`](14b-library-reference.md#cryptography) over the existing code, used by [download.mb](../../examples/unified/download.mb), with tests in [library_crypto.rs](../../crates/milkybar-proto/tests/library_crypto.rs), and [`std/merkle.mb`](14b-library-reference.md#merkle-trees), with tests in [merkle.rs](../../crates/milkybar-proto/tests/merkle.rs). The tree has no consistency proofs. | 2K2, 2K4, 2K12 |
| **2K7** Protocols and sessions | P1 | Templates that sign or encrypt | Done without primitives: [`std/protocol/`](14b-library-reference.md#messages-and-votes) has message envelopes, transcripts and a voting role that [club_date.mb](../../examples/unified/club_date.mb) and [club_budget.mb](../../examples/unified/club_budget.mb) share. Tests are in [library_protocol.rs](../../crates/milkybar-proto/tests/library_protocol.rs) and [votes.rs](../../crates/milkybar-cli/tests/unified/votes.rs). | 2F2 for the rest |
| **2K8** Persistent state | P1 | None, it's done | Done: [`std/state/counter.mb`, `quota.mb` and `window.mb`](14b-library-reference.md#persistent-state). [thermometer.mb](../../examples/unified/thermometer.mb) uses the counter. Tests are in [library_state.rs](../../crates/milkybar-proto/tests/library_state.rs) and [state.rs](../../crates/milkybar-proto/tests/state.rs). | — |
| **2K9** Testing | P1 | None, it's done | Done: [`std/testing/laws.mb`](14b-library-reference.md#laws-for-your-own-types) states the laws of each trait, and [laws.rs](../../crates/milkybar-cli/tests/unified/laws.rs) tests the library's types with them. It has no fixed test inputs, since no two tests shared any. | — |
| **2K10** Iterators | P2 | Loops use an index | Perhaps a bounded iterator trait, if it beats `for` in two real programs | 2K3, [blockers](#language-blockers) |
| **2K11** API reference | P1 | None, it's done | Done: the [library API](14d-library-api.md) is generated from the source and from [`lib/lang/api/`](../../lib/lang/api). Every public item has its meaning, errors and secret parameters there, and an example that CI runs [on both engines](../../crates/milkybar-cli/tests/tutorials.rs). A missing or unknown item [fails a test](../../crates/milkybar-lang/tests/stdlib_manifest/entries.rs). | 2K1 |
| **2K12** Conformance suite | P0 | None, it's done | Done: [check-lower-libs.sh](../../scripts/check-lower-libs.sh) runs every module of the manifest on both engines, prints one row for each and fails for one without a complete run. A [test](../../crates/milkybar-lang/tests/stdlib_manifest/docs.rs) checks that each link of the [table](14b-library-reference.md#what-the-tests-show) names a test that exists, in a file that uses the module. For `scan`, the file only has to contain the name. Whether the named test uses the module, or shows what the cell claims, is left to review. | 2K1 |

### Examples and acceptance

| Item | Example | Accept when |
|---|---|---|
| 2K1 | An author looks up whether `std/prims.mb` is meant for them | Every manifest entry has a class. CI fails for a module without one. No specification example or tutorial imports an internal module. |
| 2K2 | A booking takes the requested table, or table 1 if there was none | [commit_reveal.mb](../../examples/unified/commit_reveal.mb) and [reconstruct.mb](../../examples/unified/reconstruct.mb) use the module with the same results and wire bytes. No helper traps. Both variants are tested. |
| 2K3 | A sign-up sheet with twelve places refuses the thirteenth name | Lengths 0, 1, N − 1 and N are tested. A full collection returns `CapacityError` and is unchanged. |
| 2K4 | A label printer reads a parcel record from bytes | Every value round-trips. Short, long and non-canonical input gives an error, not a trap or a shortened value. The bytes match an independent encoder. |
| 2K5 | A recipe is scaled by 3/4 with exact amounts | Existing imports and encodings still work. Each function states its domain, its errors and whether it accepts a secret. Laws hold for every value of a small domain. |
| 2K6 | A download is compared with its published SHA-256 digest | A failed decryption and an empty message differ. Published vectors pass, including invalid ones. Bytes equal those of the present modules. |
| 2K7 | Three club members use the same voting role in two protocols | Two protocols import one template. A repeated or misdirected message is refused in both. The page states what the template does not authenticate. |
| 2K8 | A thermometer reading with an old counter is refused after a restart | Lowest, highest, repeated and skipped counters are tested. A rejected entry leaves the field as it was. |
| 2K9 | A new money type is checked for `a + b == b + a` | A planted wrong implementation fails with its input. The result says exhaustive or sampled. Nothing calls it a proof. |
| 2K10 | Adding up the readings of a day | The bound is known before execution. Cost and clarity are compared with the `for` version. Otherwise the item is dropped. |
| 2K11 | A reader finds the errors of `Rational::div` without opening the source | The page is regenerated in CI and differs in nothing. Every public item has a description and an example. |
| 2K12 | A maintainer sees which evidence supports `hkdf_sha256` | Each public module has a filled row. A missing result reads "none" and is never left out. |

## Gaps in the evidence

The [library policy](14b-library-reference.md#library-policy) and the [evidence for each module](14b-library-reference.md#what-the-tests-show) are in the library reference. 2K12 closed the gaps listed here before:

- `algebra`, `linear`, `encoding` and `collections/count` have [expected values](../../crates/milkybar-proto/tests/mathematics/vectors.txt) from exact arithmetic in Python, printed by [gen-math-vectors.py](../../scripts/gen-math-vectors.py).
- The modules in `unified/` have [pinned gas](../../lib/lang/test-gas-isa2.txt) like the others.

What has no evidence reads "none" in the table.

Two limits belong next to any example:

- **Interpreter budget.** The curve modules exceed the [default budget](12a-known-limitations.md#interpreter-budget) of the interpreter. Such a result is `limited`, not a disagreement.
- **Analysis.** A declared `sig`, `mac` or `aead` is known to `scan`. The same scheme imported from `std/` is ordinary code, so goals become `UNSUPPORTED` ([K2](SPEC.md#values-outside-the-engine-input)). In a protocol with goals, use the declaration. Library interfaces serve tests, tools and families until 2F2 lands.

## Language blockers

The library cannot solve these. Each needs its own rule and decision. "Meanwhile" is what a library change does until then.

| Blocker | Affects | Meanwhile | Decided in |
|---|---|---|---|
| No early return for an error | 2K2, 2K5 | Helpers shorten the common cases | 2E2 |
| Functions cannot be passed as values | 2K2, 2K3, 2K10. There is no `map` with a function argument. | Specific functions, or a trait with one function | New decision, only with evidence from 2K10 |
| Traits have no type parameters, and their functions no generics or default bodies ([M13](SPEC.md#traits-and-associated-items)) | 2K9, 2K10 | Free generic functions with bounds | Stays excluded unless 2K10 shows a need |
| Only the owner of a type can add functions to it ([M14](SPEC.md#implementations-and-coherence)). `Option` and `Vec` belong to the language. | 2K2, 2K3 | Free functions, as in `option::is_some(x)` | No change proposed |
| The VM does not support `bytes` inside a structure or an array, and a message cannot hold one ([X10](SPEC.md#byte-buffers)) | 2K4, 2K6 | Fixed sizes, as in `Option<[u8; N]>` | Later, if a reference program needs open lengths |
| An alias takes no parameters, and a module cannot pass on another module's functions | 2K1. A generic type cannot get a second path. | Keep the paths | 2K1, if a path has to move |
| Refusing an import of an internal module needs a new language revision ([S4](SPEC.md#status)) | 2K6 | The class says that nothing is promised | Decision 12 |
| A test cannot call the protocol's `hash` | 2K6, 2K7, 2K9 | Test the parts around it | 2E3 |
| Templates cannot use declared primitives. Protocols with steps cannot use templates ([H17](SPEC.md#steps-and-families)). | 2K7 | Library functions for the shared computation | 2F2. H17 stays. |
| A module cannot own a field of a role | 2K8 | The role keeps the field and calls a pure update function | No change proposed |
| Properties cannot sample `Vec`, distinct or opaque types ([limits](12a-known-limitations.md#commands)) | 2K9 | Build the value from sampled parts inside the property | 2G6 |

## Who owns what

One item owns each piece of work. The others use it.

| Topic | Owner | Relation to other items |
|---|---|---|
| `Option`, `Result` and slot helpers | 2K2, 2K3 | Replace the former 2E1 |
| Early return | 2E2 | Uses the experience from 2K2 |
| Hash in tests | 2E3 | 2K9 builds on it |
| Merkle functions | 2K6 | [2J1](13a-phase-two-work.md#j-reference-implementations) is the program that proves them useful |
| Decryption that reports failure as a value | 2F3 for the declared `aead`. 2K6 did the library function, without an `Option`, for a [reason](14b-library-reference.md#cryptography). | Same meaning and same silence about the cause |
| Primitives in templates | 2F2 | 2K7 waits for it where a template signs or encrypts |
| Analysis of persistent state | 2G5 | 2K8 offers functions and claims no verdict |
| Wider property inputs | 2G6 | 2K9 offers laws, not generators |
| ML-KEM | 2H4 | Uses the interface of 2K6 if it is accepted |
| Transport, storage and randomness of a service | 2H2 | Not in `std/` |
| Counts of flags, encodings and mathematics delivered so far | [08](08-library.md) | 2K3 to 2K5 extend them |

## Acceptance for every library change

The [common criteria](13a-phase-two-work.md#acceptance-for-every-item) and the [extension contract](08-library.md#extension-contract) apply. In addition:

1. The change follows the [policy](14b-library-reference.md#library-policy), and at least one reference program or tutorial uses it.
2. Accepted input, refused input and size limits are tested, including size 0 where it is legal.
3. The interpreter and the VM agree wherever both support it. Where one does not, the table says so.
4. Cryptography and encodings match a pinned external vector or an independent implementation. A test written from the library's own output does not count.
5. The checker finds no secret at a sink. Code that handles keys has a trace test, as in [constant_time.rs](../../crates/milkybar-lower/tests/constant_time.rs).
6. Gas for a small and a large input is recorded, and a change is explained.
7. No verdict changes. A library function gains no trusted status.

## Not goals

- A package manager, a registry or versions per module
- Input, output, clocks, networks or randomness inside `std/`. Roles draw, and the host supplies the rest.
- New cryptographic designs, or more schemes for completeness. A scheme needs a reference program and a published standard.
- Unbounded collections, maps that need an allocator, or text processing
- Rust code for something that Milkybar can express
