# 02 · Write mathematical functions once

[Plan](README.md) / [Algebra rules M1–M26](SPEC.md#algebra) / [Numeric representation](02a-numbers.md) / [Properties](02b-properties.md)

**Owner** — type checker and library. **Depends on** — [shared types](07-types.md) and the [mixed-file example](04-modules.md). This work can ship after the first language preview.

## Design boundary

[Named fields](../../crates/milkybar-lang/src/types.rs) already distinguish declarations. Preserve that identity when introducing generic functions. Start with fixed arrays, compile-time sizes and a small interface for additive operations. A declaration of operations supplies no evidence that a mathematical law holds.

### Proposed interface and function

```text
trait Additive {
    fn zero() -> Self;
    fn add(a: Self, b: Self) -> Self;
}

fn sum<T: Additive, const N: usize>(xs: [T; N]) -> T {
    let mut acc = T::zero();
    for i in 0..N {
        acc = T::add(acc, xs[i]);
    }
    return acc;
}
```

## Implementation order

1. Introduce compile-time length parameters for fixed arrays. Define `usize` here as a target-independent compile-time size with checked bounds. Convert to existing loop-bound types before lowering. Reject expressions that exceed layout limits.
2. Implement generic identity and array functions. Resolve types and sizes at call sites. Cache each concrete instance by definition identity, types, constant values and target. Emit instances in stable order.
3. Add explicit interface implementations, associated items and generic `impl` blocks under [M13–M15](SPEC.md#traits-and-associated-items). Require the interface or the implementing type to be declared locally. Reject overlapping implementations and ambiguous calls. Start with static dispatch and no implicit numeric conversions.
4. Write `sum` in the [standard library](08-library.md). Exercise it with two distinct small named fields and lengths 0, 1 and 4. Report both the definition and the call site on a failed bound.
5. Implement [residues and exact fractions](SPEC.md#rings-and-fractions) independently. Test domain mismatch, canonical form and range errors before adding aggregate types.
6. Add [dimension-checked vectors and matrices](SPEC.md#vectors-and-matrices), then [bounded polynomials](SPEC.md#polynomials). Use [C27–C36](SPEC.md#mathematical-domains) as the cross-backend acceptance cases.
7. Connect [operators](SPEC.md#operators-on-user-types) to the interfaces once named calls work. An operator must produce the same calls, in the same order, as its written-out form.
8. Add [quotient rings](SPEC.md#quotient-rings-and-extension-fields), [binary fields](SPEC.md#binary-fields), then [groups](SPEC.md#groups-and-curves) and [pairings](SPEC.md#pairings) as library modules. None of them needs a new compiler type.

## Rules and stages

The maintainer has approved constant generics, generic functions and traits. Traits needed structured messages and variants (B2, B3) and wide integers (A3), because `Field` returns an `Option` and `PrimeField` returns a `UInt`. The [checker design](../../crates/milkybar-lang/README.md#traits-and-implementations) records how A6 resolves them. `std/algebra.mb` has the interfaces of M13, `Group` and `Pairing` of M19, `Codec` of M25, and `sum`, `multiply` and `power`. The same design note covers operators (A11), which include `==` through `Equal`. Two stages are new: quotient rings and binary fields (A12), and groups and pairings (A13).

| Rule | Subject | Stage | Needs first | Cases |
|---|---|---|---|---|
| M1, M9 and G4 amendments, M12 | Constant parameters, expression equality, `where` | Constant generics (A4) | Numeric layout (A1) | C63, C64 |
| M15, instance limits in M14 | Inference, explicit arguments, name lookup | Generic functions (A5) | Constant generics | C67 |
| M2, M3 and M7 amendments, M13, M14, M17 | Associated items, coherence, opaque types, equality | Traits (A6) | Generic functions, structured messages (B2), variants (B3), wide integers (A3) | C65, C66, C69 |
| M11 amendment, M16 | Operators | Operators (A11) | Traits | C68, C69 |
| M5 amendment, M22 for residues, M23 | Wide and runtime moduli | Residues (A7) | Wide integers (A3), operators | C63, C74, C75 |
| M22 for named fields | Field moduli above 256 bits, byte order clause, draws. `F::new` returns an `Option`. | Wide integers (A3), variants (B3) | Numeric layout | C74, C77, C148, C149, C166 |
| M25, `Rational` row | Fraction encoding | Rational numbers (A8) | Signed integers (A2), M25 codecs | C77 |
| M16, M25 rows for vectors and matrices | Element-wise operators and encoding | Vectors and matrices (A9) | Operators, M25 codecs | C77 |
| M12 product type, M25 row for polynomials | Product capacity and encoding | Polynomials (A10) | Operators, M25 codecs | C64, C77 |
| M18, M24 | Extension fields and GF(2ᵏ) | Quotient rings and binary fields (A12) | Polynomials, residues | C70, C76, C79 |
| M19, M20, M21 | Groups, curves, pairings, legacy `group` | Groups and pairings (A13) | Quotient rings, M25 codecs | C71–C73 |
| M25 | Canonical encodings | Structured messages (B2) | See below | C77, C78 |
| M26 | Complete programs | Mathematics library (D2) | All of the above | C68, C72, C79 |

Structured messages can start with named fields. The named-field row of M25, the receive steps and the composition with arrays and structures need no generics or traits. The `encoding` clause may land with them. The remaining rows and `Codec` follow the types they describe. The first change should pass the named-field, array and structure lines of the M25 table.

The `Residue` row landed with residues (A7) and the `Binary` row with binary fields (A12), as encodings that the compiler gives to these library types. The trait `Codec` and every other opaque type in a message landed with groups and pairings (A13).

`std/rational.mb` states that I is a bounded signed integer with a trait of its own, `SignedInteger`, as [M6](SPEC.md#rings-and-fractions) describes. It implements `Codec` for the `Rational` row of M25.

The mathematics library (D2) added `sum` and the [three complete programs](SPEC.md#three-complete-programs) as roots in `examples/unified`.

## Acceptance

- The same source function serves both fields. Combining values from different fields fails before lowering, even when their moduli match.
- Repeated calls with identical arguments reuse one compiled instance. A recursive expansion or excessive number of instances produces a bounded diagnostic at the M14 limits.
- A generic definition is accepted or rejected before any use. Only constant ranges, `where` predicates and resource limits are checked again at a use.
- The [three complete programs](SPEC.md#three-complete-programs) run unchanged on both backends. They contain no construct that lacks a rule.
- Interpreter and VM agree on the empty and nonempty cases. Existing [field tests](../../crates/milkybar-lang/tests/fields.rs) remain unchanged.

Dynamically dispatched interfaces, trait type parameters, default bodies and implementations for every type at once are outside M12–M26. Each would weaken a termination or coherence condition in [M14](SPEC.md#implementations-and-coherence).
