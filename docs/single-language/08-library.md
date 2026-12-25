# 08 · Make extensions possible in Milkybar

[Plan](README.md) / [Algebra](02-algebra.md)

**Owner** — standard library and module loader. **Depends on** — [imports](04-modules.md). Generic collections additionally depend on [generic functions](02-algebra.md).

## Scope

The compiler owns type identity, resource accounting, effects and layout validation. Use ordinary exported functions and data types for reusable operations. The first test of extensibility is adding a small module without editing compiler source.

[stdlib.rs](../../crates/milkybar-lang/src/stdlib.rs) embeds the modules listed in the [library manifest](../../lib/lang/manifest.txt); [adding a module](../../lib/lang/README.md#adding-a-module) needs no Rust edit. The [loader](../../crates/milkybar-lang/src/module.rs) resolves `std/` paths and [library tests](../../crates/milkybar-lang/tests/audit_libs.rs) check existing bundles. Preserve current paths, pinned inputs and import visibility.

## Pull requests

1. Demonstrate a project-local `collections/count.mb` exporting a boolean count over four values. Import it into a role and a test. Verify identical results under the interpreter and VM.
2. Introduce a checked-in standard library manifest with logical paths and source locations. Generate the embedded list deterministically from that manifest at build time. Reject duplicate, escaping and nonexistent paths. Track all changed inputs in Cargo and preserve offline builds.
3. Package the counting example through the manifest. Test a local file with a conflicting name and retain explicit `std/` resolution. Preserve root-only test selection and existing legacy bundles.
4. Once generics ship, generalize the collection length. Add vector, matrix and encoding modules only against concrete examples with specified dimensions, resource bounds and malformed-input behaviour.
5. Add the mathematics library modules below. Use the [three complete programs](SPEC.md#three-complete-programs) as their importing programs. They are roots of the project in `examples/unified`, and a test compares them with the specification.

| Module | Contents | Rules | Stage |
|---|---|---|---|
| `std/algebra.mb` | Interfaces, `Codec`, `sum`, `multiply`, `power` | [M13](SPEC.md#traits-and-associated-items), [M19](SPEC.md#groups-and-curves), [M25](SPEC.md#canonical-encodings) | Traits (A6), extended by groups and pairings (A13) and structured messages (B2) |
| `std/collections/array.mb`, `vec.mb`, `slots.mb` | Counting, searching and copying in `[T; N]`, `Vec<T, N>` and `[Option<T>; N]` | [T5](SPEC.md#constructing-and-inspecting-values), [E10](SPEC.md#secrecy-labels) | Phase 2 ([2K3](13b-standard-library.md#work-items)) |
| `std/protocol/envelope.mb`, `transcript.mb`, `vote.mb` | Message headers, bytes to hash or sign, and a voting role | [H5](SPEC.md#role-families-and-composition), [H10](SPEC.md#which-participant-is-this), [H12](SPEC.md#sending-to-a-family) | Phase 2 ([2K7](13b-standard-library.md#work-items)) |
| `std/linear.mb` | `Vector<T, N>`, `Matrix<T, R, C>` | [M8](SPEC.md#vectors-and-matrices), [M16](SPEC.md#operators-on-user-types) | Vectors and matrices (A9) |
| `std/rational.mb` | `SignedInteger`, `Rational<I>` | [M6](SPEC.md#rings-and-fractions) | Rational numbers (A8) |
| `std/encoding.mb` | `BigEndian<F>`, `LittleEndian<F>`, `decode_bytes` | [M25](SPEC.md#canonical-encodings) | Collections and codecs (D3) |
| `std/polynomial.mb` | `Polynomial<T, N>` | [M9](SPEC.md#polynomials) | Polynomials (A10) |
| `std/residue.mb` | `Residue<M>`, `Modular<B>` | [M5](SPEC.md#rings-and-fractions), [M22](SPEC.md#wide-moduli), [M23](SPEC.md#runtime-moduli) | Residues (A7) |
| `std/quotient.mb` | `Modulus`, `Quotient<P>` | [M18](SPEC.md#quotient-rings-and-extension-fields) | Quotient rings and binary fields (A12) |
| `std/binary.mb` | `Binary<F>` | [M24](SPEC.md#binary-fields) | Quotient rings and binary fields (A12) |
| `std/curve.mb` | `Curve`, `Coordinates<T>`, `Point<C>` | [M19](SPEC.md#groups-and-curves) | Groups and pairings (A13) |
| `std/testing/laws.mb` | The laws of the interfaces, as functions for a property | [M7](SPEC.md#which-laws-may-a-generic-function-assume), [F5](SPEC.md#properties) | Phase 2 ([2K9](13b-standard-library.md#work-items)) |
| `std/groups/ristretto255.mb`, `std/groups/secp256k1.mb` | The catalog types behind the legacy `group` clause | [M21](SPEC.md#legacy-group-declarations) | Groups and pairings (A13) |
| `std/state/counter.mb`, `quota.mb`, `window.mb` | The next value of a counter, a quota or a replay window that a role keeps | [R4](SPEC.md#protocols), [V1](SPEC.md#execution) | Phase 2 ([2K8](13b-standard-library.md#work-items)) |

The group modules wrap the existing [Ristretto255](../../lib/lang/ristretto255.mb) and [secp256k1](../../lib/lang/secp256k1.mb) code. Existing paths keep their exports. A curve or pairing with real parameters is an ordinary module that implements these interfaces.

## Extension contract

A library type whose fields can hold invalid values is [opaque](SPEC.md#opaque-types-and-equality), checks its invariant in every constructor and supplies its own equality and encoding. The compiler implements only the built-in cases of the interfaces. Properties state the laws. A library contribution includes an exported signature, documentation, positive and negative tests, expected resource limits and a small importing program. Treat execution, ABI availability and support for a given analysis as separate capabilities. Library code cannot assign itself trusted proof status.

**Done when** adding a second ordinary operation requires only Milkybar source, a manifest entry if it is a new module, documentation and tests. Existing imports still resolve to the same library bodies. Run [module tests](../../crates/milkybar-lower/tests/modules.rs) and [body-hash comparisons](../../crates/milkybar-proto/tests/body_hash.rs).
