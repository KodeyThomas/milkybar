# milkybar-lower

The first typed-IR-to-bytecode lowering slice: it connects the
VM-independent front end (`milkybar-lang`) to the reference `vm-isa-1` VM
(`milkybar-vm`). Neither crate is modified. The crate depends on both,
validates the typed IR, emits bytecode through the VM's host-side assembler,
and returns a verified artifact plus the metadata a harness needs.

This is an intermediate R2 step, not the M5 compiler. It covers the scalar and
local-array slice so the contract in `design/lang-subset.md` §7.3 is exercised
end to end before bytes, structs, aggregate ABI and the Keccak-256 path are
attempted.

## Supported slice

- Parameters and results of `u8`, `u16`, `u32`, `u64`, `u128`, `u256` or
  `bool`; a result may also be `()`.
- Direct calls between functions (the front end already rejects recursion).
- `let` and `let mut` scalar locals with block scoping and shadowing,
  assignment to a local, `return`, `assert`, `if`/`else`, nested blocks, and
  bounded `for i in a..b` loops (bounds evaluated once, counter immutable).
- Fixed-size arrays whose elements are scalars (`[u8; 4]`, `[u64; 25]`,
  `[u256; 2]`, `[bool; 3]`, ...) as locals and temporaries:
  - array literals `[e₁, ..., eₙ]`, evaluated left to right;
  - repeats `[e; N]`, with `e` evaluated exactly once and copied `N` times,
    including `N = 0`;
  - whole-array initialization (`let b = a`) and assignment (`b = a`) with
    value semantics;
  - indexed reads `a[i]` and writes `a[i] = e`;
  - `len(a)` and `len([...])`;
  - traversal by bounded `for` loops, including nested and callee-local
    arrays.
- Integer `+ - * / % << >> & | ^ ~`, truncating casts, unsigned comparisons,
  equality, and short-circuit `&&`/`||`.
- Scalar `const`/`table` values folded by the front end.

Everything else is rejected with a span before any bytecode is emitted:
aggregate parameters and results (there is no aggregate ABI in this slice;
entries and calls stay scalar), `bytes`, structs, field/slice/`len(bytes)`,
aggregate constants, arrays whose elements are themselves aggregates, indexed
assignment through a non-local base, and unit-valued expressions other than a
unit-returning call used as a discarded statement or as the value of a unit
function's `return`.
The rule is width-typed: every narrower integer result is masked with `PUSH` +
`AND`; `u256` is not. Division by zero is left to the VM's total `DIV`/`MOD`
semantics. `&&`/`||` use `JUMPI` so the right operand is not evaluated when
the result is decided.

Only the transitive call graph of the selected entry is lowered. An unused
function or `test` block cannot block a supported entry, and is not lowered
either.

## Array layout and bounds

An array local reserves `N` consecutive 32-byte words in its frame; each
scalar element occupies one word. An array-valued expression leaves its base
byte address on the stack, but that address never crosses a call boundary,
a return, or a whole-array copy: those paths copy the words, so no reference
aliases a source array. Temporaries for literals and repeats are separate
regions per expression site.

An index is compared with the static length using the VM's unsigned `LT`
before any memory access, and an out-of-bounds index executes
`TRAP TRAP_INDEX_OUT_OF_BOUNDS` (reason `2`). That is a sticky execution-wide
failure — never a `REVERT`, never convertible to a rejection (language spec
§4.3). The trap's `pc` is recorded in the source map against the exact index
span, so `Lowered::span_at(pc)` resolves it. A repeat fill runs as a small
runtime loop; the emitted code does not grow with `N`.

The static frame layout must fit in `MAX_LAYOUT_WORDS` (`u64::MAX / 32`)
words so every byte offset fits in a `u64`. Any admissible profile caps memory
far below that; a larger layout is a pre-emission `LayoutTooLarge` diagnostic,
not a panic.

## Entry convention

`vm-isa-1` requires the top-level entry to declare `nrets == 0`, but a source
function returns a value. The compiler appends a wrapper function: it takes the
entry function's parameters, calls the source entry, re-raises a `REVERT`
unchanged, and returns the single scalar result as one 32-byte big-endian word
(or empty output for `()`). `Lowered::entry` is the wrapper index and
`Lowered::source_entry` is the source function index. `Lowered::functions`
lists every VM function in table order; the wrapper is the final entry with
`is_wrapper = true`, so every `source_map` function index resolves. This
wrapper is a harness convention, not part of the ISA. A caller must supply
arguments whose values already inhabit the declared parameter types; the VM
has no typed argument check, so passing an out-of-range word for `u8` or `bool`
is outside this ABI, just as it is outside `call_function`.

## Rejections and source map

`assert` lowers to `REVERT` with a unique 32-byte tag, never `TRAP`. The tag
counter starts at 1 in deterministic function and statement order;
`Lowered::rejection_tags` maps it to the function name and source span, and
`Lowered::rejection_tag` decodes a returned word. A `REVERT` from a callee is
re-emitted by the caller from `RETURNDATA*` bytes, so tags survive any call
depth. Sticky traps are never converted.

`Lowered::source_map` records statement-granular bytecode `pc` values against
source spans, plus the exact `TRAP` pc of every bounds check.
`SourcePos::function` indexes `Lowered::functions`, and `pc` is derived from
the function's `entry_pc` plus the emitter's offset and is checked to fall
inside the function region. `Lowered::span_at(pc)` resolves a trap to its
recorded span, or to the nearest preceding entry in the same function;
expression-granular mapping beyond trap sites is future work.

## Costs

Lowering verifies against the caller's `Profile`; there is no default. Locals
and array temporaries occupy compiler-assigned 32-byte slots in per-frame
linear memory, so gas and memory are deterministic but not comparable to the
reference interpreter's reference schedule (language spec §5.4). The compiler
does not emit `MEXPAND`; accesses and copies expand memory as needed. The
interpreter remains the semantic oracle, not a gas oracle.

## Remaining R2 lowering steps

1. The rest of the aggregates: `bytes`, structs, nested aggregates, slices,
   and the copy-in/copy-out rules that need a typed aggregate ABI.
2. `test` drivers: lower each `test` block to a zero-argument entry and add a
   `run_tests`-versus-VM differential, so existing `.mb` test suites run
   compiled.
3. A manifest/ABI: select an entry, type and encode arguments, and encode the
   result beyond the single-word wrapper convention; decide how a rejection
   tag and a bounds trap code are reported to the verdict layer.
4. Expression-granular source maps beyond the recorded trap sites.
5. A compiled cost model and profile selection policy once compiled and
   interpreted gas need to be reported side by side.
6. The rest of R2: a user-written Keccak-256, one game with a replayable
   `ATTACK` certificate, and one model-relative protocol check. None of that
   is in this slice, and the Keccak path and ISA freeze remain owner
   decisions.

## Missing interfaces

- `ir::FuncDef` keeps the function span but not parameter spans, so an
  unsupported parameter type is reported at the function. `Stmt::Let` and
  expression nodes keep exact spans.
- `ir::Expr::Local` carries a name, not a resolved binding id. Lowering
  reproduces the checker's block scoping; a future IR change that resolves
  bindings would remove that duplication.
- `VerifiedArtifact` exposes code and entry/region bounds but not the raw
  container or an assembler offset hook. This crate mirrors the assembler's
  item lengths to build the source map; a compiler-owned encoder or an
  offset callback would be safer as the emitter grows.
- The VM has no manifest type; the wrapper convention has to live in the
  caller or in a future composition layer.
- No CLI command is added. `milkybar lang lower` (or a new binary) is the
  natural next surface, but it was outside this slice's brief.

## Tests

```
cargo test -p milkybar-lower
```

`tests/arrays.rs` differential-checks array construction, repeats, whole-array
copies, value semantics, indexed reads and writes, `len`, evaluation order,
sticky bounds traps (including their exact source span), callee-local arrays
and a benign 25-lane traversal against the reference interpreter.
`tests/differential.rs` covers the scalar slice, `tests/rejections.rs` every
unsupported class and the layout guard, and `tests/artifact.rs` determinism,
function-list/source-map coherence, the wrapper shape and re-verification of
the exposed bytes.
