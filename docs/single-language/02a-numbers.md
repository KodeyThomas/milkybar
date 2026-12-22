# 02a · Separate numbers from machine storage

[Plan](README.md) / [Algebra](02-algebra.md)

**Owner** — language and lowering. **Depends on** — [typed program](09b-program.md). Independent of the first protocol preview.

## Current constraint

[Bits and Type](../../crates/milkybar-lang/src/types.rs) model unsigned and signed integers through 256 bits, and [WideInt](../../crates/milkybar-lang/src/wide.rs) those of every larger multiple of 256 that the profile allows. A named field may have a modulus of the same size. The [lowering ABI](../../crates/milkybar-lower/src/abi.rs) describes their physical layout. [Residues and runtime moduli](../../lib/lang/unified/residue.mb) are library types over the unsigned integers. [Exact fractions](../../lib/lang/unified/rational.mb) are one over the signed integers.

## Delivery order

| Change | Decision to settle | Evidence to ship |
|---|---|---|
| Separate type and layout | Width belongs to the source type. Word count, alignment and encoding belong to the target. | Existing unsigned examples retain bytes, gas and outcomes. |
| Signed integers | Specify literal ranges, comparison, sign extension, division rounding, shifts and overflow. | Boundary tests for minimum, maximum, zero and narrowing. |
| Bounded fractions | Use the [M6 canonical rational contract](SPEC.md#rings-and-fractions) for signed components. | Show sign normalization, unique zero, denominator errors and exact results with wide temporaries. |
| Fixed wide values | Implement [T6–T8](SPEC.md#wide-integers) with `UInt<B>` and `Int<B>` and profile-checked widths. | Run C43–C46 and report allocation, gas and serialized size for 512 and 1,024 bits. |
| Wide field moduli | Extend named fields under [M22](SPEC.md#wide-moduli). Storage is a multiple of 256 bits and the wire size follows the modulus. Primality evidence is required at every width. | Existing fields keep their bytes and gas. A 381-bit modulus has a 48-byte encoding. |
| Residue and runtime moduli | [M22](SPEC.md#wide-moduli) puts the modulus in the type. [M23](SPEC.md#runtime-moduli) keeps it in the value and rejects mixing. | Run C74 and C75. Show that products need no wider declared type. |

Use the existing [bounds analysis](../../crates/milkybar-lang/src/bounds.rs) for widths it understands. Fall back to checked operations for any case outside those rules. Audit existing numeric helpers before adding arithmetic. Follow the [repository arithmetic and assembly rules](../../AGENTS.md).

## Decisions to keep separate

Source-level width, arithmetic overflow policy and wire encoding are independent. In particular a field modulus sets the [encoded size](SPEC.md#canonical-encodings), while its storage width is a layout choice. Never silently truncate to the VM word size. A target can reject a legal source type with an explicit capacity diagnostic. Reject a public entry without a stable ABI before writing artifacts.

## Acceptance

The first change is a behaviour-preserving refactor. Each new numeric family gets its own interpreter tests and VM comparison. Require the original source span, requested capacity and profile limit in a size error. Unbounded runtime integers and a separately budgeted precision library are excluded.
