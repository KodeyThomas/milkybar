# 02a · Separate numbers from machine storage

[Plan](README.md) / [Algebra](02-algebra.md)

**Owner** — language and lowering. **Depends on** — [typed program](09b-program.md). Independent of the first protocol preview.

## Current constraint

[Bits and Type](../../crates/milkybar-lang/src/types.rs) model unsigned integers through 256 bits. The [lowering ABI](../../crates/milkybar-lower/src/abi.rs) describes their physical layout. Larger values and signed values need explicit language rules before selecting a representation.

## Delivery order

| Change | Decision to settle | Evidence to ship |
|---|---|---|
| Separate type and layout | Width belongs to the source type. Word count, alignment and encoding belong to the target. | Existing unsigned examples retain bytes, gas and outcomes. |
| Signed integers | Specify literal ranges, comparison, sign extension, division rounding, shifts and overflow. | Boundary tests for minimum, maximum, zero and narrowing. |
| Bounded fractions | Use the [M6 canonical rational contract](SPEC.md#rings-and-fractions) for signed components. | Show sign normalization, unique zero, denominator errors and exact results with wide temporaries. |
| Fixed wide values | Implement [T6–T8](SPEC.md#wide-integers) with `UInt<B>` and `Int<B>` and profile-checked widths. | Run C43–C46 and report allocation, gas and serialized size for 512 and 1,024 bits. |

Use the existing [bounds analysis](../../crates/milkybar-lang/src/bounds.rs) for widths it understands. Fall back to checked operations for any case outside those rules. Audit existing numeric helpers before adding arithmetic. Follow the [repository arithmetic and assembly rules](../../AGENTS.md).

## Decisions to keep separate

Source-level width, arithmetic overflow policy and wire encoding are independent. Never silently truncate to the VM word size. A target can reject a legal source type with an explicit capacity diagnostic. Reject a public entry without a stable ABI before writing artifacts.

## Acceptance

The first change is a behaviour-preserving refactor. Each new numeric family gets its own interpreter tests and VM comparison. Require the original source span, requested capacity and profile limit in a size error. Unbounded runtime integers and a separately budgeted precision library are excluded.
