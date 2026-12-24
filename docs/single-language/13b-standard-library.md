# 13b · Phase 2 standard library

[Plan](README.md) / [Phase 2 proposal](13-phase-two.md) / [Work items](13a-phase-two-work.md) / [Library design](08-library.md)

**Status** — proposal for workstream K, baseline `27b284b8`. Not normative before R8. It extends the [library design](08-library.md) and its [extension contract](08-library.md#extension-contract). It does not replace them, and the [library reference](../../lib/lang/README.md) describes what exists.

**Owner** — standard library, with a cryptography reviewer for 2K6. **Depends on** — R8 and the [decisions](13-phase-two.md#decisions-for-the-maintainer) 11 to 13.

## Goal

An author should find an ordinary operation in `std/`, see its errors and cost, and use it without reading its source. The library already has strong mathematics and cryptography. It lacks everyday helpers, one way to report errors, and a line between what authors may use and what only the compiler needs.

**Library first.** If Milkybar code can do it, do not change the compiler. What Milkybar code cannot do is listed under [language blockers](#language-blockers) and decided there, not inside a library change.

## What exists today

At the baseline the [manifest](../../lib/lang/manifest.txt) listed 36 modules. They export about 330 items, and half of those are in five low-level curve modules. "Suggested use" is this proposal's reading. No such classification exists yet.

| Modules in `std/` | What they offer | Suggested use |
|---|---|---|
| `algebra` | `Equal`, the ring, field, group and pairing traits, `Codec`, `ArithmeticError`, `sum`, `multiply`, `power` | Public |
| `rational`, `residue`, `linear`, `polynomial`, `quotient`, `binary`, `curve` | Exact fractions, modular values, vectors, matrices, polynomials, extension and binary fields, curves | Public |
| `groups/ristretto255`, `groups/secp256k1` | `Scalar` and `Point` with operators and canonical bytes | Public |
| `encoding` | `BigEndian`, `LittleEndian`, `decode_bytes` | Public |
| `collections/array`, `collections/vec`, `collections/slots` | Helpers for arrays, `Vec` and option slots, added by 2K3 | Public |
| `bytes` | Conversions between `bytes`, arrays and integers, length-prefixed fields and a checked reader, added by 2K4 | Public |
| `collections/count` | `count_true` and nothing else | Public |
| `option`, `result` | Helpers for `Option` and `Result`, added by 2K2 | Public |
| `sha256`, `sha512`, `keccak` | One-shot and streaming SHA-2. SHA3-256, Keccak-256, SHAKE256. | Public after 2K6 |
| `hmac_sha256`, `hkdf_sha256`, `chacha20_poly1305`, `x25519`, `dhkem_x25519_hkdf_sha256` | Schemes over `bytes` and arrays | Public after 2K6 |
| `ed25519_sig`, `bip340`, `ecdsa_secp256k1`, `ecdh_secp256k1` | Signatures and key agreement, each with its own result types | Public after 2K6 |
| `ed25519`, `secp256k1`, `ristretto255` | Field, scalar and point arithmetic on `u256`, with constant-time and variable-time versions | Advanced or internal |
| `prims` | The operations that the VM runs as precompiles | Internal |
| `mb_wire`, `mb_sealed`, `mb_ristretto255`, `mb_secp256k1`, `mbs_ed25519`, `mbs_bip340` | Formats and adapters for compiled protocols | Internal |
| `counter`, `groups/none` | Support for `Counter` and for `hash` without a group | Internal. The [loader](../../crates/milkybar-lang/src/preview.rs) already refuses to import them from outside `std/`. |

`Option`, `Result`, `Vec`, `CapacityError`, `push` and `get` belong to the language and need no import.

**What this shows**

- **Internals are open.** Except for the last row, an author can import every internal module. The specification itself does so: the signed shares of [H11](SPEC.md#which-participant-is-this) use `mbs_ed25519`, and `bytes32` from `hmac_sha256`.
- **Errors take five forms:** `Option`, `Result`, `Checked`, structures with an `ok` field, and an empty buffer.
- **One form is ambiguous.** `dec` of `chacha20_poly1305` returns an empty buffer for a failed check and also for a valid empty message. The declared `aead` is not affected, since its plaintext always starts with a type byte ([Y8](SPEC.md#declared-primitives)).
- **Small helpers are copied.** Conversion from `[u8; 32]` to `bytes` exists in `hmac_sha256` and in `mb_wire`. `eq32` exists in `ed25519` and in `keccak`.
- **Evidence is uneven.** See [below](#what-is-known-about-a-module).

## Possible layout

Illustration only. These paths are not reserved, and 2K1 decides whether any existing path changes.

```text
std/option.mb   std/result.mb                    2K2
std/collections/{count,array,vec,slots}.mb       2K3
std/bytes.mb    std/encoding.mb                  2K4
std/algebra.mb  std/rational.mb  ...             2K5, paths unchanged
std/crypto/{hash,mac,kdf,aead,signature}.mb      2K6
std/merkle.mb   std/protocol/...                 2K6, 2K7
std/state/...   std/testing/...                  2K8, 2K9
```

## Work items

P0 comes first because the rest builds on it. P1 follows the reference programs. P2 needs proof that it is wanted.

| Item | Priority | Gap | Result | Needs |
|---|---|---|---|---|
| **2K1** Inventory and API policy | P0 | No line between public and internal, no promise about changes | A generated inventory and a short [policy](#proposed-policy) | Decisions 11 to 13 |
| **2K2** `Option` and `Result` | P0 | Done: [`std/option.mb` and `std/result.mb`](14b-library-reference.md#options-and-results) have the helpers, and examples no longer define `is_some` | None, it's done | — |
| **2K3** Arrays and bounded collections | P0 | [reconstruct.mb](../../examples/unified/reconstruct.mb) and [commit_reveal.mb](../../examples/unified/commit_reveal.mb) still define `filled`. `slots::count_filled` replaces it once 2K2 has changed the same lines. | Done: `std/collections/array.mb`, `vec.mb` and `slots.mb`. [Library reference](14b-library-reference.md#collections), [sign_up.mb](../../examples/unified/sign_up.mb), [collections.rs](../../crates/milkybar-proto/tests/collections.rs) | 2K2, for `filled` only |
| **2K4** Bytes and serialization | P0 | None, it's done | Done in [`std/bytes.mb`](../../lib/lang/unified/bytes.mb): exact conversions, integers in both byte orders, length-prefixed fields and a checked reader. [parcel.mb](../../examples/unified/parcel.mb) reads a record with it. Tests are in [library_bytes.rs](../../crates/milkybar-proto/tests/library_bytes.rs) and [records.rs](../../crates/milkybar-cli/tests/unified/records.rs). | — |
| **2K5** Mathematics | P1 | Error handling and secret support differ from module to module | One documented contract for the existing modules, plus missing common operations such as interpolation | 2K1, 2K12 |
| **2K6** Cryptographic interfaces | P1 | Names, sizes and errors differ by scheme | Thin, typed interfaces over the existing code. A Merkle module after [RFC 9162](https://www.rfc-editor.org/rfc/rfc9162#section-2.1). | 2K2, 2K4, 2K12 |
| **2K7** Protocols and sessions | P1 | Message envelopes and common roles are rewritten each time | Session and sequence fields, transcript helpers, a few role templates | 2K3, 2K4. 2F2 for templates with primitives. |
| **2K8** Persistent state | P1 | Quotas and replay checks are rewritten each time | Pure update functions for counters, quotas and replay windows | 2K2. 2H1 to show them. |
| **2K9** Testing | P1 | No shared laws or fixtures | Functions that state the laws of each trait, and fixed test inputs | 2K1. 2G6 for wider inputs. |
| **2K10** Iterators | P2 | Loops use an index | Perhaps a bounded iterator trait, if it beats `for` in two real programs | 2K3, [blockers](#language-blockers) |
| **2K11** API reference | P1 | Signatures and limits are prose in one long file | A page generated from the exported items, each with an example that CI runs | 2K1 |
| **2K12** Conformance suite | P0 | Modules are checked by different scripts and tests, or by their own tests only | One table and one run for every public module | 2K1 |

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

## Proposed policy

**Classes**

| Class | Who may import it | Promise |
|---|---|---|
| Public | Everyone | Signatures, types, errors, canonical bytes and secrecy labels stay. A change needs a new name or a new language revision. |
| Advanced | Everyone, with a warning in the documentation | Correct, but easy to misuse, such as variable-time arithmetic. May change with a note. |
| Internal | Only `std/` and the compiler | None |

Gas may change, but every change is reviewed. Which bytecode a module gives is not promised.

**Every public item documents**

| Topic | Rule |
|---|---|
| Meaning | One sentence, the domain of each input and one example that CI runs |
| Errors | `Option` for one obvious reason, such as not found. `Result` with a named `enum` for several. A trap only for a broken precondition that the page names. Never an empty or zero value that looks like success. |
| Secrecy | For each parameter, whether it accepts a secret. For each result, its label. Each `declassify` with its reason ([E11](SPEC.md#secrecy-labels)). |
| Cost | How gas and frame size grow with each size parameter, a measured example, and the largest size that the `default` profile runs |
| Encoding | Exact bytes and what is refused, if it has any ([M25](SPEC.md#canonical-encodings)) |

**Cryptographic items also state** the standard they follow, which parameters must be fresh or secret, and what stays the caller's duty. An error never says why a decryption or signature check failed.

**Moving a module is a breaking change.** Each file is its own module ([N1](SPEC.md#names)), so the path is part of a type's identity. Two files with the same text are still [two modules](12a-known-limitations.md#unused-imports-and-items), and values from an old and a new path would not mix. Keep the existing paths unless a real problem outweighs this.

## What is known about a module

These are separate facts. None of them follows from another, and no library module is formally verified.

| Status | Means | Does not mean |
|---|---|---|
| **Executable** | It runs on the interpreter, on the VM or on both, within a stated budget | Its results are right |
| **Engines agree** | Both give the same results, errors and traps on the tested inputs ([V3](SPEC.md#execution)) | Both are right |
| **Checked against a reference** | It matches published vectors or an independent implementation | Every input was tried |
| **Exhaustive** | A property ran on every input of the named finite domain | It holds for larger domains |
| **Secret-safe** | No secret reaches a branch or an address, as the checker reports or as traces show | The hardware leaks nothing |
| **Known to `scan`** | The engine has a model of it | A protocol that uses it is secure |

Evidence today, read from the repository:

| Modules | Reference | Gap for 2K12 |
|---|---|---|
| `keccak`, `ristretto255`, `ed25519`, `secp256k1`, the protocol adapters | [Pinned vectors](../../conformance/README.md) from NIST, XKCP and RFC 9496, and generated ones from independent crates | — |
| `ed25519_sig`, `bip340`, `ecdsa_secp256k1`, `ecdh_secp256k1` | RFC 8032, BIP 340 and Wycheproof files | — |
| `sha256`, `sha512`, `hmac_sha256`, `hkdf_sha256`, `chacha20_poly1305`, `x25519`, `dhkem_x25519_hkdf_sha256` | Published examples inside each module's own tests | No pinned external file. Add larger sets with invalid inputs. |
| `linear`, `polynomial`, `quotient`, `binary`, `rational`, `residue`, `curve`, `encoding` | [Rust tests](../../crates/milkybar-proto/tests) on both engines, many against separately computed results | [check-lower-libs.sh](../../scripts/check-lower-libs.sh) leaves out `unified/`, so they have no pinned gas |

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
| Hiding an internal module needs an entry in the loader | 2K1 | Mark it in the documentation | Decision 12 |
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
| Decryption that returns an `Option` | 2F3 for the declared `aead`, 2K6 for the library function | Same meaning and same silence about the cause |
| Primitives in templates | 2F2 | 2K7 waits for it where a template signs or encrypts |
| Analysis of persistent state | 2G5 | 2K8 offers functions and claims no verdict |
| Wider property inputs | 2G6 | 2K9 offers laws, not generators |
| ML-KEM | 2H4 | Uses the interface of 2K6 if it is accepted |
| Transport, storage and randomness of a service | 2H2 | Not in `std/` |
| Counts of flags, encodings and mathematics delivered so far | [08](08-library.md) | 2K3 to 2K5 extend them |

## Acceptance for every library change

The [common criteria](13a-phase-two-work.md#acceptance-for-every-item) and the [extension contract](08-library.md#extension-contract) apply. In addition:

1. The change follows the [policy](#proposed-policy), and at least one reference program or tutorial uses it.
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
