# milkybar-lower

The typed-IR-to-bytecode lowering slice: it connects the VM-independent front
end (`milkybar-lang`) to the reference `vm-isa-1` VM (`milkybar-vm`). Neither
crate is modified. The crate depends on both, validates the typed IR, emits
bytecode through the VM's host-side assembler, and returns a verified artifact
plus the metadata a harness needs.

This is an intermediate R2 step, not the M5 compiler. It covers scalars, local
scalar arrays and structs, aggregate parameters and results across internal
calls (flat aggregates and `bytes` over the stack with value-copy semantics), `bytes`
locals and copies, scalar and flat scalar-array constants, and the entry
aggregate ABI with a manifest. `lib/lang/keccak.mb` `keccak_256` lowers
unchanged and runs through the compiled acceptance arm.

## Supported slice

- Parameters and results of `u8`, `u16`, `u32`, `u64`, `u128`, `u256` or
  `bool`; a result may also be `()`.
- Non-entry functions may take and return flat aggregates (scalar arrays
  `[T; N]` and structs, see "Structs") and `bytes`, using the internal calling
  convention described below. Entry
  functions use scalars plus the manifest ABI types: `bytes` and fixed byte
  arrays `[u8; N]` (see "Entry ABI and manifest"); `[u64; 4]` and other
  non-byte arrays are not entry types. Struct entry parameters, structs with a
  `bytes` field, nested arrays, and arrays whose elements are aggregates are
  rejected.
- `bytes` entry parameters and results need an `EntryShape` with a declared
  word capacity; `lower_program` uses an empty shape and rejects them with
  `MissingEntryCapacity`.
- Direct calls between functions (the front end already rejects recursion),
  with scalar, flat scalar-array, `bytes`, or unit results, including
  array-typed and `bytes` call arguments.
- `let` and `let mut` scalar locals with block scoping and shadowing,
  assignment to a local, `return`, `assert`, `if`/`else`, nested blocks, and
  bounded `for i in a..b` loops (bounds evaluated once, counter immutable).
- Fixed-size arrays whose elements are scalars (`[u8; 4]`, `[u64; 25]`,
  `[u256; 2]`, `[bool; 3]`, ...) as locals, parameters, results, call
  arguments and temporaries:
  - array literals `[e₁, ..., eₙ]`, evaluated left to right;
  - repeats `[e; N]`, with `e` evaluated once and copied `N` times,
    including `N = 0`;
  - whole-array initialization (`let b = a`) and assignment (`b = a`) with
    value semantics;
  - indexed reads `a[i]` and writes `a[i] = e`;
  - `len(a)` and `len([...])`;
  - traversal by bounded `for` loops, including nested and callee-local
    arrays.
- `bytes` expressions: entry and internal `bytes` parameters and results,
  `bytes` locals, `bytes` literals, `len(b)` and read-only indexing `b[i]`
  with the same sticky bounds trap as arrays. `bytes` local initialization and
  assignment copy the length and packed data into the destination's static
  slot; slices, concatenation, equality, and indexed writes are rejected with
  spans.
- Integer `+ - * / % << >> & | ^ ~`, truncating casts, unsigned comparisons,
  equality, and short-circuit `&&`/`||`.
- Scalar `const`/`table` values and flat scalar-array constants (`[u64; 24]`,
  `[u32; 25]`, ...) folded by the front end. A constant array seen as a value
  is materialized on read, so assigning it to a mutable local does not alias
  the constant.

Everything else is rejected with a span before any bytecode is emitted:
structs with a `bytes` field, nested arrays and arrays of aggregates, `bytes`
slices, concatenation, equality and indexed writes, struct and nested aggregate
constants, `len` of unsupported types, and
unit-valued expressions other than a unit-returning call used as a discarded
statement or as the value of a unit function's `return`.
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
failure — never a `REVERT`, never convertible to a rejection. The trap's `pc` is recorded in the source map against the exact
expression span, so `Lowered::span_at(pc)` resolves it. A repeat fill runs as
a small runtime loop; the emitted code does not grow with `N`.

A `bytes` value in frame memory is a length word followed by packed data
bytes in memory order, with a static capacity of `K` message words
(`32 * K` bytes). `len(b)` loads the length word; `b[i]` compares `i` with
that dynamic length and reads one byte with `MLOAD8`. Entry `bytes` arguments
are copied into this layout by the entry prologue. `bytes` locals and every
`bytes` parameter or result slot reserve the same `1 + K` words. `K` is the
maximum of the entry `bytes` parameter/result capacities and every `bytes`
literal's `ceil(len / 32)` across the reachable functions, so a lowered
program's static frame layout does not depend on runtime input lengths. A
`bytes` copy copies the length and `len` data bytes, then stores the length; a
value longer than `K` words cannot arise from the supported operations, and
the defensive overflow path is a sticky `TRAP TRAP_ENTRY_BYTES_OVERFLOW`
(reason `3`).

## Structs

A struct whose fields are scalars, scalar arrays or such structs has a flat
layout: the concatenation of its fields' words in declaration order, so
`struct Key { ok: bool, b: [u8; 32] }` is 33 words. Like an array, a struct
value is carried as the byte address of its words and copied on every
initialization, assignment, call and return. Supported: literals (fields
evaluated in source order into their declared slots), field reads through any
base (`f().p.x`), field and indexed writes through field chains
(`s.p.x = e`, `s.k.b[i] = e`), whole-struct copies, struct parameters and
results across internal calls, and `==`/`!=` on structs and scalar arrays,
which compare word by word (every scalar word is stored masked, so equal values
have equal words). An assignment evaluates the value, then the place's index
expressions from the outermost in, and bounds-checks innermost first, matching
the interpreter.

## Internal calling convention

Internal functions keep the VM's stack argument and result channels without a
new opcode. Arguments and results travel as flat words, `arg_0` deepest, and a
callee prologue copies them into its own frame; a return pushes result words
that the caller materializes in its own frame. No frame address crosses a call
boundary, so the copy rules give value semantics.

- A scalar is one word.
- A flat aggregate is its words in layout order: `N` for `[T; N]`, the
  concatenated fields for a struct. The caller pushes the words; the callee
  stores them into its own slot. Returning one pushes its words, and the caller
  stores them into a fresh temporary or local.
- A `bytes` value is `K` packed data words followed by its byte length word on
  top, where `K` is the program-wide capacity above. The callee stores the
  length and packed words into its own `1 + K`-word slot. Returning `bytes`
  packs the value into `K` words plus a length word; the caller copies that
  into its frame before using it.

A program-wide `K` keeps one static signature for every internal function
regardless of which entry capacity is selected, at the cost of passing zero
padding words for shorter values. A function signature that would exceed
`u16::MAX` stack words is rejected with `FunctionWordsTooLarge`.

The static frame layout must fit in `MAX_LAYOUT_WORDS` (`u64::MAX / 32`)
words so every byte offset fits in a `u64`. Any admissible profile caps memory
far below that; a larger layout is a pre-emission `LayoutTooLarge` diagnostic,
not a panic.

## Entry convention

`vm-isa-1` requires the top-level entry to declare `nrets == 0`, and the
initial stack carries only words. The compiler appends a wrapper function
whose `nargs` equals the entry ABI's total word count and whose `nrets` is 0.
The wrapper calls the source entry using its own initial stack words (the
source entry consumes the same ABI words in its prologue), re-raises a
`REVERT` unchanged, and encodes the result with `RETURN`. `Lowered::entry` is
the wrapper index and `Lowered::source_entry` is the source function index.
`Lowered::functions` lists every VM function in table order; the wrapper is
the final entry with `is_wrapper = true`, so every `source_map` function index
resolves. This wrapper is a harness convention, not part of the ISA.

## Entry ABI and manifest

`Lowered::manifest` binds the source symbol to its wrapper and source VM
function indices and records the argument and result layouts and rejection
tags:

- `symbol`, `function_index` (the top-level wrapper), `source_function`,
  `nargs`, `nrets` (always 0 for the wrapper), and `artifact_hash`.
- `args`: per parameter, `name`, `ty`, `layout`, `first_word`, and `words`.
- `result`: `ty`, `layout`, and `stack_words` (the words the source entry
  returns to the wrapper over `RET`; the wrapper still declares `nrets == 0`).
- `rejection_tags`: the same `RejectTag` list as `Lowered::rejection_tags`.
  `Manifest::rejection_tag` resolves a 32-byte word and
  `Manifest::rejection_tag_from_output` resolves `REVERT` output bytes.

Argument encoding in initial stack words, `arg_0` deepest, in parameter order:

- scalar (`u8..u256`, `bool`): one word.
- fixed byte array `[u8; N]`: `ceil(N / 32)` packed words in memory order,
  each a 32-byte big-endian word, zero padded in the final word's low bytes.
- `bytes`: `ceil(len / 32)` packed message words in memory order, followed by
  one length word (the byte length) on top.

Result encoding over `RETURN`:

- unit: `STOP`, empty output.
- scalar: the value as one 32-byte big-endian word, `RETURN(0, 32)`.
- fixed byte array `[u8; N]`: the source entry packs its `N` element words
  into `ceil(N / 32)` packed words; the wrapper stores them in memory order
  and emits `RETURN(0, N)`. For `[u8; 32]` this is `RETURN(offset, 32)`.
- `bytes`: the source entry returns `capacity_words` packed words followed by
  a length word; if the value is longer than `32 * capacity_words`, the source
  entry executes a sticky `TRAP TRAP_ENTRY_BYTES_OVERFLOW` (reason `3`) before
  copying, never a silent truncation. The wrapper stores the words and emits
  `RETURN(0, length)`.

`Manifest::encode_args(&[Value])` validates typed values against the declared
types (widths, `bool`, array element counts, `u8` elements, `bytes`), packs
them, and rejects a `bytes` input whose `ceil(len / 32)` differs from the
declared message words. `Manifest::decode_result(&[u8])` checks the exact
output length for unit/scalar/fixed arrays, checks width/bool ranges, and
returns a `Value`. Out-of-range words passed directly to
`Artifact::execute` remain outside this ABI, as in the interpreter contract.

### Static `nargs` conflict and proposal

The acceptance README's contract says an entry with a `bytes` parameter takes
`nargs = ceil(len / 32) + 1` words, which varies with the input length. A
`vm-isa-1` function table entry has one static `nargs`, verified against the
entry stack height and checked by `execute` against `args.len()`. One artifact
therefore cannot accept every message length without changing the VM/ISA.

This lowering keeps the per-invocation formula by specializing the artifact to
a declared message-word capacity:

- `EntryShape::with_bytes_arg("msg", k)` lowers the entry with `k` message
  words plus the length word for that parameter. For every input with
  `ceil(len / 32) == k`, `manifest.nargs == ceil(len / 32) + 1` holds; lengths
  in one word-count class share an artifact (for example, `k = 1` serves
  lengths `1..=32`, and `k = 0` serves length `0`).
- A `bytes` result uses `EntryShape::with_bytes_result(r)` for `r` packed
  capacity words.
- `Manifest::encode_args` rejects a `bytes` input whose word count does not
  match `k`, so a mismatched length cannot silently enter the wrong artifact.

The alternative without per-shape artifacts would be a fixed maximum-word
wrapper with a padded encoding (not the contract's exact `nargs` formula) or a
VM change. The per-word-count artifact scheme needs no VM or ISA change and
leaves the acceptance contract's per-invocation formula intact; it is the
recorded decision for the Keccak acceptance slice.

Only non-entry functions are planned with the internal stack-word convention.
The source entry's `nargs` and result words come from the entry plan and its
result conversion, so a fixed byte array entry larger than `u16::MAX` elements
is valid while its packed word count `ceil(N / 32)` fits `u16::MAX`
(`EntryWordsTooLarge` guards entry words; `FunctionWordsTooLarge` guards
internal signature words).

## Rejections and source map

`assert` lowers to `REVERT` with a unique 32-byte tag, never `TRAP`. The tag
counter starts at 1 in deterministic function and statement order;
`Lowered::rejection_tags` maps it to the function name and source span, and
`Lowered::rejection_tag` decodes a returned word. A `REVERT` from a callee is
re-emitted by the caller from `RETURNDATA*` bytes, so tags survive any call
depth. Sticky traps are never converted.

`Lowered::source_map` records statement-granular bytecode `pc` values against
source spans, plus the exact `TRAP` pc of every bounds check and the
`TRAP_ENTRY_BYTES_OVERFLOW` site. `SourcePos::function` indexes
`Lowered::functions`, and `pc` is derived from the function's `entry_pc` plus
the emitter's offset and is checked to fall inside the function region.
`Lowered::span_at(pc)` resolves a trap to its recorded span, or to the nearest
preceding entry in the same function; expression-granular mapping beyond trap
sites is future work.

## Costs

Lowering verifies against the caller's `Profile`; there is no default. Locals
and array temporaries occupy compiler-assigned 32-byte slots in per-frame
linear memory, so gas and memory are deterministic but not comparable to the
reference interpreter's fuel and memory accounting. The compiler
does not emit `MEXPAND`; accesses and copies expand memory as needed. The
interpreter remains the semantic oracle, not a gas oracle.

## Remaining R2 lowering steps

1. Structs and nested aggregates, including aggregate constants beyond flat
   scalar arrays.
2. `bytes` slices, concatenation, equality and mutation (`b[i] = e`).
3. Expression-granular source maps beyond the recorded trap sites.
4. A compiled cost model and profile selection policy once compiled and
   interpreted gas need to be reported side by side. `lib/lang/keccak.mb`
   lowers and runs, and the compiled acceptance arm records gas under the VM
   default profile, but those units are kept separate from interpreter fuel and
   no performance claim is made.
5. The rest of R2: one game with a replayable `ATTACK` certificate and one
   model-relative protocol check. None of that is in this slice, and the
   Keccak path and ISA freeze remain owner decisions.

## Test drivers and CLI

`lower_test_drivers` lowers each `test` block as its own zero-argument,
unit-returning entry behind the standard entry wrapper, in an augmented copy
of the program with a synthetic function name that cannot collide with source
identifiers. Only that block's reachable call graph is emitted, so blocks stay
isolated and an unsupported block does not block the others.
`run_tests_differential` runs the interpreter's `run_tests` under its separate
`InterpOptions` and each compiled driver under the declared VM `Profile`,
comparing outcome classes: `Ok`
against `RETURN`, `Reject` against `REVERT` with the tag resolving to the same
assert span, `IndexOutOfBounds` against `TRAP User(2)` with the same source
span, `MemoryLimit` and `CallDepth` traps by kind, and `OutOfGas` against
`OutOfGas`. Fuel and gas are stored separately and never compared. A block
outside the slice returns its lowering errors and never counts as agreement or
pass.

The CLI surface lives in `crates/milkybar-cli` as `milkybar lower compile`,
`lower run`, `lower exec` and `lower run-tests`: `compile` writes the verified
`MBVM` container plus a sidecar `<artifact>.manifest.json` (entry index, typed
argument and result layout, rejection tags with source lines, function regions
and a pc-to-line source map), `run` lowers and executes a named entry on typed
arguments under an explicit `--profile` (printing the profile record, outcome
class and gas), `exec` runs a compiled artifact from its sidecar without the
source and prints the same outcome block as `run` (it re-verifies the artifact
under the given profile and refuses a sidecar whose `artifact_sha256` differs),
and `run-tests` prints the per-block differential. The `milkybar lang run`
interpreter path is unchanged.

`milkybar lower ct <file.mb> --entry NAME --profile P --secret-arg NAME...
[--arg NAME=VALUE]... [--samples N] [--seed N]` is a dynamic leak checker. It
fixes the public arguments, runs the entry on edge-case then seeded-random
secret values, and compares three channels through the VM observer: the
executed `(function, pc, opcode)` sequence with every branch direction, the
frame-memory access sequence,
and total gas. The first divergence is reported with its source line and the
secret values that caused it (`LEAK`, exit 1). Agreement over all samples is
`NO LEAK OBSERVED` (exit 0); that is evidence, not a proof. A sample that traps
or runs out of gas makes the result `UNKNOWN` (exit 3). Channels are hashed in
1024-event blocks, so a run keeps one word per block rather than its trace. A
divergence is located by re-running the two inputs and capturing only the first
differing block.
`examples/lang/modmul256_ct.mb` is the constant-time counterpart of
`modmul256.mb`: the branchy version leaks at its `if bit == 1u256` line, and the
masked one shows no leak.

## Missing interfaces

- `ir::FuncDef` keeps the function span but not parameter spans, so an
  unsupported parameter type or missing `bytes` capacity is reported at the
  function. `Stmt::Let` and expression nodes keep exact spans.
- `ir::Expr::Local` carries a name, not a resolved binding id. Lowering
  reproduces the checker's block scoping; a future IR change that resolves
  bindings would remove that duplication.
- `VerifiedArtifact` exposes code and entry/region bounds but not the raw
  container or an assembler offset hook. This crate mirrors the assembler's
  item lengths to build the source map; a compiler-owned encoder or an
  offset callback would be safer as the emitter grows.
- The VM has no manifest type; the manifest lives in this crate and the
  wrapper convention in the caller or a future composition layer.
- The `bytes` entry ABI requires per-message-word-count artifact shapes at the
  CLI (`--bytes-arg NAME=K`); automatic shape selection is the caller's job.

## Tests

```
cargo test -p milkybar-lower
```

`tests/arrays.rs` differential-checks array construction, repeats, whole-array
copies, value semantics, indexed reads and writes, `len`, evaluation order,
sticky bounds traps (including their exact source span), callee-local arrays
and a benign 25-lane traversal against the reference interpreter.
`tests/internal.rs` differential-checks internal flat scalar-array arguments
and returns, `bytes` locals and internal `bytes` calls (including value-copy
selection), flat scalar-array constants, the unchanged `lib/lang/keccak.mb`
`keccak_256` at lengths 0..272 against the interpreter, and the internal
`FunctionWordsTooLarge` guard. `tests/abi.rs` covers entry `bytes`/fixed-byte
arrays, argument/result encoding, manifest layout and rejection-tag reporting,
capacity traps, `bytes` literal `len`/index traps, missing shapes, and entry
fixed-byte arrays over `u16::MAX` elements with packed words plus the
`EntryWordsTooLarge` guard. Unit tests in `abi.rs` and `emit.rs` exercise the
exact `u16::MAX` stack-word boundary for entry and internal signatures.
`tests/differential.rs` covers the scalar slice, `tests/rejections.rs` every
unsupported class and the layout guard, `tests/artifact.rs` determinism,
function-list/source-map coherence, the wrapper shape and re-verification of
the exposed bytes, and `tests/drivers.rs` test-block drivers: zero-argument
artifacts, passing/failing/trapping agreement, exhaustion disagreement when
only one side exhausts, unsupported-block reporting, per-block function
isolation and the flat Keccak example. CLI checks in
`crates/milkybar-cli/tests/lower_cli.rs` cover `compile`, `run`, `run-tests`,
profiles, arguments, outcome classes and artifact determinism.
