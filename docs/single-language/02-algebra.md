# 02 · Write mathematical functions once

[Plan](README.md) / [Algebra rules M1–M11](SPEC.md#algebra) / [Numeric representation](02a-numbers.md) / [Properties](02b-properties.md)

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
3. Add explicit interface implementations. Require the interface or the implementing type to be declared locally. Reject overlapping implementations and ambiguous calls. Start with static dispatch and no implicit numeric conversions.
4. Write `sum` in the [standard library](08-library.md). Exercise it with two distinct small named fields and lengths 0, 1 and 4. Report both the definition and the call site on a failed bound.
5. Implement [residues and exact fractions](SPEC.md#rings-and-fractions) independently. Test domain mismatch, canonical form and range errors before adding aggregate types.
6. Add [dimension-checked vectors and matrices](SPEC.md#vectors-and-matrices), then [bounded polynomials](SPEC.md#polynomials). Use [C27–C36](SPEC.md#mathematical-domains) as the cross-backend acceptance cases.

## Acceptance

- The same source function serves both fields. Combining values from different fields fails before lowering, even when their moduli match.
- Repeated calls with identical arguments reuse one compiled instance. A recursive expansion or excessive number of instances produces a bounded diagnostic.
- Interpreter and VM agree on the empty and nonempty cases. Existing [field tests](../../crates/milkybar-lang/tests/fields.rs) remain unchanged.

Defer operator overloading, dynamically dispatched interfaces and inference across modules until these examples are stable. Keep the first implementation readable with named operations.
