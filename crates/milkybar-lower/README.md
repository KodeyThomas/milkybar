# milkybar-lower

The first typed-IR-to-bytecode lowering slice: it connects the
VM-independent front end (`milkybar-lang`) to the reference `vm-isa-1` VM
(`milkybar-vm`). Neither crate is modified. The crate depends on both,
validates the typed IR, emits bytecode through the VM's host-side assembler,
and returns a verified artifact plus the metadata a harness needs.

This is an intermediate R2 step, not the M5 compiler. It deliberately covers a
scalar, control-flow slice so the contract in `design/lang-subset.md` §7.3 is
exercised end to end before aggregates and the Keccak-256 path are attempted.

## Supported slice

- Parameters and results of `u8`, `u16`, `u32`, `u64`, `u128`, `u256` or
  `bool`; a result may also be `()`.
- Direct calls between functions (the front end already rejects recursion).
- `let` and `let mut` scalar locals with block scoping and shadowing,
  assignment to a local, `return`, `assert`, `if`/`else`, nested blocks, and
  bounded `for i in a..b` loops (bounds evaluated once, counter immutable).
- Integer `+ - * / % << >> & | ^ ~`, truncating casts, unsigned comparisons,
  equality, and short-circuit `&&`/`||`.
- Scalar `const`/`table` values folded by the front end.

Everything else is rejected with a span before any bytecode is emitted:
`bytes`, arrays, structs, `field`/index/slice/`len`, aggregate literals and
constants, indexed or field assignment targets, and unit-valued expressions
other than a unit-returning call used as a discarded statement or as the value
of a unit function's `return`.
The rule is width-typed: every narrower integer result is masked with `PUSH` +
`AND`; `u256` is not. Division by zero is left to the VM's total `DIV`/`MOD`
semantics. `&&`/`||` use `JUMPI` so the right operand is not evaluated when
the result is decided.

Only the transitive call graph of the selected entry is lowered. An unused
function or `test` block cannot block a supported entry, and is not lowered
either.

## Entry convention

`vm-isa-1` requires the top-level entry to declare `nrets == 0`, but a source
function returns a value. The compiler appends a wrapper function: it takes the
entry function's parameters, calls the source entry, re-raises a `REVERT`
unchanged, and returns the single scalar result as one 32-byte big-endian word
(or empty output for `()`). `Lowered::entry` is the wrapper index and
`Lowered::source_entry` is the source function index. `Lowered::functions`
lists every VM function in table order; the wrapper is the final entry with
`is_wrapper = true`, so every `source_map` function index resolves. This
wrapper is a harness convention, not part of the ISA. A caller must supply arguments whose
values already inhabit the declared parameter types; the VM has no typed
argument check, so passing an out-of-range word for `u8` or `bool` is outside
this ABI, just as it is outside `call_function`.

## Rejections and source map

`assert` lowers to `REVERT` with a unique 32-byte tag, never `TRAP`. The tag
counter starts at 1 in deterministic function and statement order;
`Lowered::rejection_tags` maps it to the function name and source span, and
`Lowered::rejection_tag` decodes a returned word. A `REVERT` from a callee is
re-emitted by the caller from `RETURNDATA*` bytes, so tags survive any call
depth. Sticky traps are never converted.

`Lowered::source_map` records statement-granular bytecode `pc` values against
source spans; `SourcePos::function` indexes `Lowered::functions`, and `pc` is
derived from the function's `entry_pc` plus the emitter's offset and is
checked to fall inside the function region. Traps with an interior `pc` map to
the enclosing statement, which is sufficient for this slice;
expression-granular mapping is future work.

## Costs

Lowering verifies against the caller's `Profile`; there is no default. Locals
occupy compiler-assigned 32-byte slots in per-frame linear memory, so gas and
memory are deterministic but not comparable to the reference interpreter's
reference schedule (language spec §5.4). The interpreter remains the semantic
oracle, not a gas oracle. An `assert` tag occupies 32 bytes of frame memory,
so a profile that cannot expand even that much reports a sticky
`MemoryLimit`, never an accept and never a fabricated rejection.

## Remaining R2 lowering steps

1. Aggregate values: per-frame static layouts, `MEXPAND`/`MCOPY` copy-in and
   copy-out, field/index reads and writes, array/struct/bytes literals, repeat,
   slice and `len`; bounds checks lower to sticky `TRAP`, never `REVERT`.
2. `test` drivers: lower each `test` block to a zero-argument entry and add a
   `run_tests`-versus-VM differential, so existing `.mb` test suites run
   compiled.
3. A manifest/ABI: select an entry, type and encode arguments, and encode the
   result beyond the single-word wrapper convention; decide how a rejection
   tag is reported to the verdict layer.
4. Expression-granular source maps and a trap-pc-to-span path that does not
   depend on the current statement-level approximation.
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

`tests/differential.rs` compares compiled results, normal rejections and
rejection spans against the reference interpreter over edge and deterministic
grids: narrow arithmetic and casts, comparisons, short-circuit booleans,
calls and argument order, assert tags through nested calls, bounded and nested
loops, unit entries and unit-call positions, scalar constants, and `u256`.
`tests/rejections.rs` covers each unsupported construct, unit-valued calls in
operand position, the missing entry and the profile failure path;
`tests/artifact.rs` covers determinism, the function-list coverage of the VM
table, source-map bounds and the wrapper's top-entry shape.
