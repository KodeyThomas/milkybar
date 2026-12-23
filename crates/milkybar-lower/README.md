# milkybar-lower

The typed-IR-to-bytecode lowering slice: it connects the VM-independent front
end (`milkybar-lang`) to the `vm-isa-2` VM (`milkybar-vm`, gas schedule 2;
see "Target ISA"). The crate
depends on both, validates the typed IR, emits bytecode through the VM's
host-side assembler, and returns a verified artifact plus the metadata a
harness needs.

It lowers a slice of the language, not all of it. It covers scalars, flat
aggregates (arrays and structs nested to any depth, see "Aggregates") as
locals, constants, parameters and results with value-copy semantics, `bytes`
locals and copies, and the entry aggregate ABI with a manifest. `lib/lang/keccak.mb` `keccak_256` lowers
unchanged and runs through the compiled acceptance arm.

## Supported slice

- Parameters and results of `u8`, `u16`, `u32`, `u64`, `u128`, `u256`, their
  signed counterparts `i8` to `i256` or `bool`; a result may also be `()`.
- Non-entry functions may take and return flat aggregates and `bytes`, using
  the internal calling convention described below. Entry functions use scalars
  plus the manifest ABI types: `bytes` and fixed byte arrays `[u8; N]`, and as
  a result a struct whose fields are all fixed byte arrays (see "Entry ABI and
  manifest"); other arrays and structs are not entry types.
- `bytes` entry parameters and results need an `EntryShape` with a declared
  word capacity; `lower_program` uses an empty shape and rejects them with
  `MissingEntryCapacity`.
- Direct calls between functions (the front end already rejects recursion),
  with scalar, aggregate, `bytes`, or unit results and arguments.
- `let` and `let mut` scalar locals with block scoping and shadowing,
  assignment to a local, `return`, `assert`, `if`/`else`, nested blocks, and
  bounded `for i in a..b` loops (bounds evaluated once, counter immutable).
- Fixed-size arrays (`[u8; 4]`, `[u64; 25]`, `[[u8; 2]; 2]`, `[Point; 3]`,
  ..., with any constant length: `milkybar-lang`'s README, "Array lengths")
  as locals, parameters, results, call arguments and temporaries:
  - array literals `[e₁, ..., eₙ]`, evaluated left to right;
  - repeats `[e; N]`, with `e` evaluated once and copied `N` times,
    including `N = 0`;
  - whole-array initialization (`let b = a`) and assignment (`b = a`) with
    value semantics;
  - indexed reads `a[i]`, `a[i][j]`, `ps[i].x` and writes through any place
    (`a[i][j] = e`, `ps[i].x = e`, `s.f[i] = e`);
  - `len(a)` and `len([...])`;
  - traversal by bounded `for` loops, including nested and callee-local
    arrays.
- `bytes` expressions: entry and internal `bytes` parameters and results,
  `bytes` locals and literals, `len(b)`, indexing `b[i]` and indexed writes
  `b[i] = e` with the same sticky bounds trap as arrays, concatenation `a + b`,
  slices `b[lo..hi]`, and `==`/`!=`. Initialization, assignment and every
  operation copy into the destination's static slot, so `bytes` values have
  value semantics.
- Integer `+ - * +% -% *% / % << >> & | ^ ~`, casts, comparisons,
  equality, and short-circuit `&&`/`||`. A `/` or `%` whose divisor is not a
  nonzero constant first checks it and, for zero, executes the sticky
  `TRAP TRAP_DIVISION_BY_ZERO` (reason `5`) at the operator, as the
  interpreter traps `DivisionByZero` (`lib/lang/README.md`, "Integer semantics").
  A checked `+ - *` or narrowing `as` that the front end's bit-length bounds do
  not prove jumps on overflow to an out-of-line sticky
  `TRAP TRAP_ARITHMETIC_OVERFLOW` (reason `6`) recorded against the operator,
  as the interpreter traps `ArithmeticOverflow`; a proven one has no check.
- Scalar and aggregate `const`/`table` values (`[u64; 24]`, a struct
  generator point, `[[u8; 2]; 2]`, ...) folded by the front end. An aggregate
  constant seen as a value is materialized on read, so assigning it to a
  mutable local does not alias the constant.
- Variants whose payloads are flat, and `match` on them with scalar, aggregate or
  `bytes` arms (see "Aggregates").

Everything else is rejected with a span before any bytecode is emitted:
aggregates containing `bytes`, `len` of unsupported types, and unit-valued expressions other than a unit-returning call used as a discarded
statement or as the value of a unit function's `return`.
The rule is width-typed: every narrower integer result is masked with `PUSH` +
`AND`; `u256` is not. Division by zero is left to the VM's total `DIV`/`MOD`
semantics. `&&`/`||` use `JUMPI` so the right operand is not evaluated when
the result is decided.

Only the transitive call graph of the selected entry is lowered. An unused
function or `test` block cannot block a supported entry, and is not lowered
either.

## Source types and word layout

A width belongs to the source type and storage belongs to this crate:

- `milkybar_lang::IntType` owns an integer type's sign, width and range, and its
  arithmetic. `milkybar_lang::bounds` decides whether a cast or an operation
  can leave that range; lowering emits a check exactly when the bound is not
  proved.
- `src/layout.rs` owns the word size, which types are one stack word
  (`is_scalar`), how many words any other flat type takes, struct field
  offsets, and how an integer or packed bytes become words.
- `src/abi.rs` decides which layouts an entry accepts: one stack word, the
  words of a wide integer, or bytes. A type with another layout is rejected.

An `iN` value is its two's complement sign-extended to the whole word, in the
interpreter's `Value::Int` as on the stack. Equality, storage and widening then need no
code, and `SLT`, `SDIV` and `SMOD` apply directly. `src/emit/signed.rs` holds the rest:

- Below 256 bits `+ - *` cannot leave the word, so one range check follows. At 256 bits
  the check compares signs, or divides the product by both factors.
- `+% -% *%` sign-extend with `AND`, `XOR` and `SUB`, since a secret may reach them. `SAR`
  is not one of the opcodes that the secrecy check trusts to take equal time.
- `SDIV` returns the minimum for the minimum over `-1`, so a divisor that may be `-1`
  is checked first.

### Values of several words

A `UInt<B>` or `Int<B>` above 256 bits takes `B / 256` words, and a value of a
field whose modulus is above 256 bits takes as many words as the modulus. In
memory and in internal calls the least significant word comes first. An `Int<B>`
is in two's complement and a field value is canonical, so equal values have
equal words and `==` is the comparison of aggregates.

An entry takes and returns wide integers with the most significant word first:
`arg_0` is the top word, and the result is `B / 8` big-endian bytes in two's
complement. A field is not an entry type at any width: pass `F::value(x)`.

Bit operators, casts and `select` are emitted in place. The other operators call
the functions of `src/runtime`, which are written in the implementation language:

| Module | Linked for each | Contents |
|---|---|---|
| `uint.mb` | number of words | arithmetic, comparison and shifts |
| `field.mb` | wide field | Montgomery arithmetic, inverse, square root, powers and reduction |
| `word.mb` | program with one of the others | `mul_hi`, which is emitted as `MULHI` |

`src/runtime.rs` puts the constants of a width or a modulus into the module text,
compiles it and adds its functions to the program before lowering. Only the
functions that an entry reaches are emitted. A program without these types is
lowered as it is, with the same bytes.

A runtime function never traps for its caller. One that can fail returns
`[ok, words...]`, and `src/emit/wide.rs` tests `ok` after the call and traps at
the span of the operator. A result that cannot be wrong, such as that of a
proven addition or of `+%`, leaves `ok` unread, and a product then uses
`mul_low`, which has no such word. For `checked_*` and `try_inv` the array is
already the layout of the `Checked` result. The zero test of a divisor comes
before the call.

A narrowing cast traps unless the words that it drops only repeat the sign of the
rest. A reduction starts from the top words of its operand, one fewer than the modulus
has, which are reduced already, and shifts in the others one at a time. A power with an
exponent of several words also takes the most significant one first.

Runtime functions have no entries in the source map, because their positions are
in a text that the user has not written. A `pc` inside one, for instance where the
gas ran out, resolves to no span.

Operands that may be secret are `secret` parameters of these functions, and a unit
test runs the secrecy check on the compiled modules. Division, comparison and the
checked signed product take public operands only, which is what the check requires of
the operators.

The interpreter's memory budget also counts words (`Value::words` in
`milkybar-lang`). That is its own cost model, not this layout.

## Array layout and bounds

An array local reserves `N` element layouts of consecutive 32-byte words in
its frame; a scalar element occupies one word, an aggregate element its own
flat layout. An array-valued expression leaves its base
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
`bytes` parameter or result slot reserve the same `1 + K` words, so a lowered
program's static frame layout does not depend on runtime input lengths. `K` is
the largest of:

- the entry `bytes` parameter and result capacities;
- every `bytes` literal's `ceil(len / 32)`;
- when the reachable code concatenates, `ceil(T / 32)`, where `T` sums every
  literal's length times the trip counts of the constant-bound loops around
  it and around each call site on the way to it from the entry (each function
  is summarized once), so a value built from literals (`m = m + b"a"` 135
  times, or a helper returning `b + b"x"` called in a loop) fits;
- a declared floor, `EntryShape::with_bytes_capacity`, for programs that
  concatenate computed values (hash outputs, entry messages).

A concatenation whose result exceeds `32 * K` bytes executes the sticky
`TRAP TRAP_ENTRY_BYTES_OVERFLOW` (reason `3`) at the `+`; it never truncates,
so an undersized `K` shows up as a disagreement, never as a wrong value. A
slice checks `lo <= hi <= len(b)` and otherwise executes
`TRAP TRAP_SLICE_OUT_OF_BOUNDS` (reason `4`) at the slice. Equality compares
lengths, then bytes one at a time; nothing reads past a value's length, so the
bytes of a slot beyond it are never observable.

### `bytes` at `vm-isa-2`: a heap, no `K`

At `vm-isa-2` (`milkybar-vm` README, rework R5) no body depends on `K`, so a
library function compiles to the same bytes in every artifact, and
`Lowered::bytes_capacity` is 0. A `bytes` value is still a length word
followed by its data, and an expression of type `bytes` still leaves that
block's address, so `len`, indexing, slices and equality read it as above.
The blocks live in a per-frame **heap**:

- A function that uses `bytes` reserves static slot 0 for the heap top and
  starts the heap at its static layout's end `32 * S`, a function constant.
- A `bytes` local is a two-word descriptor `(ptr, cap)` in the static layout;
  the length stays in the block's first word. A parameter whose block is the
  first in the argument buffer and that is never reassigned has no descriptor:
  its block sits at the heap base.
- `let` and assignment copy the value into the local's block when it fits
  (`len <= cap`), else into a new block of capacity `len + cap`, more than
  double the old. `x = x + e` appends in place when it fits and `e` makes no
  temporaries. A value grown in a loop therefore uses linear memory; a block
  left behind is never reused.
- A concatenation, a slice, a `bytes` call result and a packed argument
  buffer are heap temporaries. The heap top is saved before a statement that
  makes any and restored after it, so they never outlive the statement.
- There is no capacity check: a value grows until the profile's
  `MemoryLimit`. `TRAP_ENTRY_BYTES_OVERFLOW` (reason `3`) is left only for an
  entry `bytes` result longer than its declared shape.

Heap addresses depend only on lengths, which are public throughout
`lib/lang`; `lower ct` compares memory-access sequences, so a length that
depended on a secret would show up as a leak.

## Aggregates

Arrays and structs built from scalars, arrays and structs have a flat layout:
a scalar is one word, `[T; N]` is `N` layouts of `T`, and a struct is its
fields' layouts concatenated in declaration order, so `struct Key { ok: bool,
b: [u8; 32] }` is 33 words and `[[u8; 2]; 3]` is 6. An aggregate value is
carried as the byte address of its words and copied on every initialization,
assignment, call and return; indexing scales by the element's word count.
A literal inside a literal is written straight into the words of the outer one,
which no expression can read before it is complete. The outermost literal has
words of its own, so `a = P { x: a.y, y: a.x }` reads the old `a`.
Supported: struct literals (fields evaluated in source order into their
declared slots), field reads and indexing through any base (`f().p.x`,
`t[i].x`), writes through any place (`s.p.x = e`, `a[i][j] = e`), whole-value
copies, aggregate parameters and results across internal calls, aggregate
constants written word by word on read, and `==`/`!=` on aggregates,
which compare word by word (every scalar word is stored masked, so equal values
have equal words). An assignment evaluates the value, then the place's index
expressions from the outermost in, and bounds-checks innermost first, matching
the interpreter.

An `enum` is laid out as the structure that represents it (`milkybar-lang`'s README,
"Variants in the typed IR"): the index of the variant, then the payloads of all
variants. The zeros in the unused payloads make word-by-word equality right. A
payload that contains `bytes` has no flat layout and is rejected by type.

A `Vec<T, N>` is its length word, then N elements. An index is checked against that word.

`match` copies its subject to a region of its own and compares the first word with
the variant of each arm but the last, which is the default. A binding is a local at
its payload's offset in that copy. Each arm leaves one word, the scalar or
the address of the aggregate or `bytes` block, and arms never share a temporary.
The dispatch branches are recorded at the span of the subject and the code after the
arms at the span of the `match`, so that `lower ct` accepts a branch on a
`declassify` subject without also accepting later branches on the result.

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

At `vm-isa-2` a `bytes` argument or result goes through the call buffers
instead (`FuncMeta::MARGS`, `FuncMeta::MRETS`), and takes no stack words:

- the caller passes one `bytes` argument as its block, `(ptr, 32 + len)` on
  top of the other arguments' words; several are packed, in parameter order,
  into one heap temporary of such blocks;
- the callee's prologue copies the buffer to its heap base with one
  `ARGDATACOPY` and points each parameter at its block;
- a callee returns `bytes` as `(ptr, 32 + len)` under `RET`, and the caller
  copies the return data to its heap top with `RETURNDATACOPY`.

Entries keep the stack-word ABI below (decision 9 of the rework), because the
VM refuses an entry with buffer flags; an entry's `bytes` parameter is a
static block with a descriptor pointing at it.

The static frame layout must fit in `MAX_LAYOUT_WORDS` (`u64::MAX / 32`)
words so every byte offset fits in a `u64`. Any admissible profile caps memory
far below that; a larger layout is a pre-emission `LayoutTooLarge` diagnostic,
not a panic.

## Entry convention

The top-level entry must declare `nrets == 0`, and the
initial stack carries only words. The compiler appends a wrapper function
whose `nargs` equals the entry ABI's total word count and whose `nrets` is 0.
The wrapper calls the source entry using its own initial stack words (the
source entry consumes the same ABI words in its prologue), and encodes the
result with `RETURN` (a `REVERT` in the callee ends execution directly on
`vm-isa-2`). `Lowered::entry` is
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
  `Manifest::rejection_tag_from_output` resolves `REVERT` output bytes, each
  at the revert's `RevertOrigin`.

Argument encoding in initial stack words, `arg_0` deepest, in parameter order:

- scalar (`u8..u256`, `i8..i256`, `bool`): one word, sign-extended for `iN`.
  `encode_args` and `decode_result` refuse a word that is not a value of the type.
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
- struct of fixed byte arrays, `struct S { a: [u8; A], b: [u8; B], .. }`
  (WS14 M7): its flat layout is the element words of its fields in order, so
  it is returned exactly as a `[u8; A + B + ..]`, with the same wrapper,
  output bytes and gas. Only the manifest differs: layout `ByteStruct` names
  the struct and its fields, `decode_result` splits the output into a
  `Value::Struct` of byte arrays, and `ResultSpec::wire_type` is the
  `[u8; A + B + ..]` the bytes encode. The `lower compile` sidecar records
  that wire type, so `lower exec` prints the bytes unsplit. This lets a role's
  result be `RoleOut { state: secret [u8; S], outbox: [u8; O] }`, with a label
  per field, while the host and manifest offsets keep the `[u8; S + O]` ABI
  (`milkybar-lang` README, "Secrets (WS14 design)", decision 9). A struct
  with any other field, and a struct parameter, stay unsupported; the
  vm-isa-2 rework keeps per-shape stack words for entries (`milkybar-vm`
  README, decision 9), so this needs no VM change.
- `bytes`: the source entry returns `capacity_words` packed words followed by
  a length word; if the value is longer than `32 * capacity_words`, the source
  entry executes a sticky `TRAP TRAP_ENTRY_BYTES_OVERFLOW` (reason `3`) before
  copying, never a silent truncation. The wrapper stores the words and emits
  `RETURN(0, length)`.

A field element, a struct or an array of anything but `u8` cannot be an entry parameter.
`flat_entry` gives a function with such parameters an equivalent entry: each one is taken
apart into scalars and byte arrays, and the entry first puts it together again, a field
element with `F::reduce`, which keeps a canonical value. `flat_args` takes the arguments
apart in the same way. Properties run on the VM through these. The caller says which parameters
to take apart, so that an error names only an input that has no cases. The entry ABI itself is
unchanged.

`Manifest::encode_args(&[Value])` validates typed values against the declared
types (widths, `bool`, array element counts, `u8` elements, `bytes`), packs
them, and rejects a `bytes` input whose `ceil(len / 32)` differs from the
declared message words. `Manifest::decode_result(&[u8])` checks the exact
output length for unit/scalar/fixed arrays, checks width/bool ranges, and
returns a `Value`. Out-of-range words passed directly to
`Artifact::execute` remain outside this ABI, as in the interpreter contract.

### Static `nargs` conflict and proposal

The Keccak acceptance contract (`crates/milkybar-keccak-acceptance`) expects
an entry with a `bytes` parameter to take `nargs = ceil(len / 32) + 1` words,
which varies with the input length. A
function table entry has one static `nargs`, verified against the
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

## Several entries per artifact

`lower_entries(program, &[(name, shape), ..], profile)` lowers several entries
into one artifact: the union of their call graphs, each function once, then
one wrapper per entry in request order (named `<entry NAME>`). The VM selects
an entry by function index, so no dispatcher is emitted; each returned
`Manifest` names its wrapper and carries the shared artifact hash. Entries
share rejection tags, the source map and one `bytes` capacity `K` (the
largest any entry needs). An entry reachable from another entry is rejected
(`EntryCalled`), since it would need both calling conventions, and so is an
entry listed twice. `lower_program_with_shape` is the one-entry case and
produces the same bytes as before.

`Lowerer::new(program)` lowers any number of artifacts and test drivers of one
program. It resolves the target ISA, links the runtime and looks for primitives
once, where each call of a free function does all of it again.

## Rejections and source map

`assert` lowers to `REVERT` with a 32-byte tag, never `TRAP`.
`Lowered::rejection_tags` maps each tag to the function name and source span,
and `Lowered::rejection_tag` decodes a returned word at the VM's
`RevertOrigin`. Sticky traps are never converted.

On `vm-isa-2`, a tag is the assert's ordinal in its function (1, 2, ...), so
a function's tags do not depend on the rest of the artifact, and `scope` is
the function's VM index. Any `REVERT` ends the execution, and the VM reports
the function and entry-relative pc as `Outcome::Revert`'s `origin`. A tag
resolves only at an origin in its scope. Call sites carry no re-raise: 11
gas less per call on the success path.

`Lowered::source_map` records statement-granular bytecode `pc` values against
source spans, plus the exact `TRAP` pc of every bounds check and the
`TRAP_ENTRY_BYTES_OVERFLOW` site. `SourcePos::function` indexes
`Lowered::functions`, and `pc` is derived from the function's `entry_pc` plus
the emitter's offset and is checked to fall inside the function region.
`Lowered::span_at(pc)` resolves a trap to its recorded span, or to the nearest
preceding entry in the same function; expression-granular mapping beyond trap
sites is future work.

## Target ISA

Lowering targets `vm-isa-2` on gas schedule 2, the only pair the verifier
accepts; the protocol manifest records `isa` and `gas_schedule`. Three things depend on it:

- The built-in `target_isa()` lowers to the constant `2`.
  `run_tests_differential` gives the interpreter the same value
  (`InterpOptions::isa`).
- Before validation and emission, `if target_isa() == K` (or `!=`, either
  side, under `!`) is resolved: the taken branch replaces the `if`, and when
  it always returns, the statements after it go too. The other branch's
  calls never reach the artifact, so the `vm-isa-2` guards in `ed25519.mb`
  and `secp256k1.mb` cost nothing on the branch not taken.
- On `vm-isa-2` a call to one of the `PRIMS` (`lib/lang/prims.mb`: the
  field ops `prim_fadd` to `prim_fsqrt` and the curve ops `prim_sw_*` and
  `prim_te_*`) copies each operand to its own slots in source order (a
  `u256`, or a point or descriptor struct of `u256` fields, with one
  `MCOPY`; an `EC_MSM*` prim's `[u256; N]` scalars and `[<point>; N]`
  points likewise, with `N` from 1 to 256 pushed as its term count), runs
  `XOP op mode` on their addresses, and writes the output just
  after the result struct's `ok` word, which takes the status; `EC_EQ` and
  `EC_ON_CURVE` have no output and return the status as their `bool`. The
  hash prims (`prim_sha256_block` in `sha256.mb`, `prim_sha512_block` in
  `sha512.mb`, `prim_keccak_f1600` in `keccak.mb`) take the state and the
  block as `[u32; N]` (SHA-256) or `[u64; N]` arrays, one word per slot; the
  call copies them likewise, runs `XOP` with no status, and its result is the
  state's copy, which the op overwrote. The body is not emitted.
- Only the `lib/lang` definition is a precompile (WS17 decision 14). The
  program is one source string, so where a function came from is not known;
  `src/contract.rs` checks what it is instead. A `prim_*` lowers to `XOP` only
  when it, and every function, struct and constant it reaches, matches the
  definition in `prims.mb`, `sha256.mb`, `sha512.mb` or `keccak.mb` (embedded
  with `include_str!`), compared as IR with spans, struct numbering and
  secrecy qualifiers left out. Anything else, such as a program's own
  `prim_fadd` or a library copy with a changed helper, is an ordinary
  function whose body runs on both ISAs. The precompile thus only ever
  replaces the body it is checked against in `tests/prims.rs`. Every library
  bundle and protocol lowers to the same bytes as before.

`scripts/check-lower-libs.sh` runs the library check on `vm-isa-2`, in CI
too. `tests/prims.rs` checks every prim three ways (interpreter,
`vm-isa-2`, `precompile::run` or `run_hash`): the field ops on prime, composite and invalid
moduli, the curve ops on secp256k1, edwards25519 and small curves (singular,
composite, a square `d`) with points at random projective scales, the
identity, off-curve and non-canonical points. The scalar multiplications take
a test of their own, on threads, because each reference call is 256 masked
steps: edge scalars (0, the group order, all ones) on both curves and every
point of order 2 on small even-order and composite curves, where the
Weierstrass fallback matters. The two-term `EC_MSM*` prims run the same
cases, each paired with the next point and scalar. The hash prims run on
zero, all-ones and random states and blocks.
`tests/constant_time.rs` checks the scalar multiplications on `vm-isa-2`.

### Field types (WS16 M7)

Field types (`crates/milkybar-lang/README.md` §4) lower on `vm-isa-2`
(`src/emit/field.rs`). A field value is one canonical word, a
scalar for locals, internal parameters and results, struct fields (such as
`Checked<F>`) and array elements. The entry ABI carries integers and `bool`
only, so a field crosses it as `F::from_u256(x)` and `to_u256(v)`: a field
parameter would need a canonical check at the boundary.

- `+`, `-`, `*` (`F_SQR` when both operands are the same local), unary `-`
  and `pow` are one inline `XOP` each, with the modulus written to a slot as
  the descriptor and a local operand read in place. Their status is always 1
  for canonical operands and a declared modulus, so it is dropped.
- `inv(a)` and `a / b` run `F_INV` and trap `TRAP_DIVISION_BY_ZERO` (5) on its
  status, at the expression's span, as the interpreter does; `/` then runs
  `F_MUL`. This status test is the only branch any field operation emits, and
  the reason L0427 flags a secret divisor.
- `try_inv` and `sqrt` (with the declaration's non-residue `z`) store the
  status as the `ok` of their `Checked` result, with no branch.
- `F::from_u256`, `from_le_bytes` and `from_be_bytes` compute `ok = x < m` as
  the borrow out of `x - m` (`borrow_mask`), and `v = x & -ok`.
- `F::reduce`, `reduce_wide`, `reduce_le_bytes` and `reduce_be_bytes` use
  Horner's rule over chunks of `w = bits(m) - 1` bits: each chunk is below
  `2^w < m`, so `acc = acc * 2^w + chunk` is one `F_MUL` and one `F_ADD` on
  canonical operands, with no precompile ever seeing a non-canonical one. The
  chunk boundaries depend on `m` only: two chunks for a 253- to 256-bit
  modulus and a 256-bit input, 24 for `q = 3329`.
- `to_le_bytes` and `to_be_bytes` are shifts and masks; `select(c, a, b)` is
  `b ^ (-c & (a ^ b))` on any one-word type, on both ISAs.

`tests/fields.rs` runs every operator and built-in against the interpreter on
nine fields (3, 7, 3329, 8380417, the Ed25519 and secp256k1 primes and group
orders, and the BLS12-381 scalar order) with the edge values 0, 1, 2, `m - 1`,
`m - 2`, `(m - 1) / 2`, `m`, `m + 1`, `2^255 - 1` and `2^256 - 1`, every
pair of them for the binary forms, random words, and byte arrays of both
encodings. A zero divisor must trap at the same span on both sides. The same
file checks that the branch-free forms have one trace for any secret operand,
0 included, and that each operation costs no more gas than the `prim_*` call
or library routine it replaces (difference of two entries that differ only in
the operation, Ed25519 field, `vm-isa-2`):

| Operation | Field type | `prim_*` or library | Saved |
|---|---:|---:|---:|
| `a + b` (`prim_fadd(P, a, b).v`) | 40 | 80 | 40 |
| `a - b` (`prim_fsub`) | 40 | 80 | 40 |
| `a * b` (`prim_fmul`) | 88 | 128 | 40 |
| `a * a` (`prim_fsqr`) | 85 | 110 | 25 |
| `-a` (`prim_fneg`) | 37 | 62 | 25 |
| `inv(a)` (`prim_finv`, no zero trap) | 3,338 | 3,354 | 16 |
| `a / b` (`prim_fmul(P, a, prim_finv(P, b).v)`, no zero trap) | 3,426 | 3,482 | 56 |
| `pow(a, e)` (`prim_fpow`) | 3,332 | 3,372 | 40 |
| `sqrt(a).v` (`prim_fsqrt`) | 6,718 | 6,733 | 15 |
| `Fe::reduce(a)` (`ct_reduce(a, P, 1)`) | 173 | 778 | 605 |
| `Scalar::reduce(a)` (`ct_reduce(a, L, 3)`) | 173 | 1,368 | 1,195 |
| `Scalar::reduce_wide(lo, hi)` (`mb_scalar_wide`'s formula) | 319 | 2,956 | 2,637 |
| `Fe::from_u256(a).v` (`a & borrow_mask(a, P)`) | 107 | 164 | 57 |

## Costs

Lowering verifies against the caller's `Profile`; there is no default. Locals
and array temporaries occupy compiler-assigned 32-byte slots in per-frame
linear memory, so gas and memory are deterministic but not comparable to the
reference interpreter's fuel and memory accounting. The compiler
does not emit `MEXPAND`; accesses and copies expand memory as needed. The
interpreter remains the semantic oracle, not a gas oracle.

Measured under `vm-isa-1` and `mb-vm-gas-v1` with no precompiles
(`scripts/check-lower-libs.sh --gas-report`): one Ed25519 scalar
multiplication `emul(k, B)` by the base point's fixed-base table costs
3,665,123 gas for every scalar (constant-time; `emul(k, P)` for another point
takes the generic window, about 19M), and SHA-256 of a 64-byte message costs
522,204 gas. A full Ed25519 key, sign and verify test costs about 121M gas.

## Library coverage

`scripts/check-lower-libs.sh` lowers every standalone `lib/lang` library,
every `examples/lang` program and every bundle of `lib/lang/bundles.txt`
(its last file with `--bundle NAME`, which loads the line's files as modules
and keeps only the last file's tests), runs each `test` block on the
interpreter and on the VM, and fails on
any disagreement or lowering error. CI runs it on every pull request and every
push to `main`.

`tests/fuzz.rs` generates 256 seeded programs (four test blocks each) over
structs, nested arrays, `bytes` concatenation, slices, indexed writes and
aggregate equality, with occasional out-of-range indices, and requires every
block to agree with the interpreter. Return, rejection and trap outcomes must
each occur, so the generator cannot drift into exercising only one path. A
flipped `bytes` bounds check or a wrong slice length is caught within the
first ten seeds.

## Remaining lowering work

1. Expression-granular source maps beyond the recorded trap sites.
2. A compiled cost model and profile selection policy once compiled and
   interpreted gas need to be reported side by side. `lib/lang/keccak.mb`
   lowers and runs, and the compiled acceptance arm records gas under the VM
   default profile, but those units are kept separate from interpreter fuel and
   no performance claim is made.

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
under the given profile and refuses a sidecar whose `artifact_sha256` differs;
for an artifact with several entries, `exec --entry NAME` reads the per-entry
sidecar `<artifact>.NAME.manifest.json` and refuses one for another entry),
and `run-tests` prints the per-block differential. The `milkybar lang run`
interpreter path is unchanged.

`milkybar lower ct <file.mb> --entry NAME --profile P [--secret-arg NAME]...
[--arg NAME=VALUE]... [--samples N] [--seed N]` is a dynamic leak checker.
Without `--secret-arg`, the secret arguments are the entry's `secret`
parameters (WS14 M6), and an entry with none is a usage error. It
fixes the public arguments, runs the entry on edge-case then seeded-random
secret values, and compares three channels through the VM observer: the
executed `(function, pc, opcode)` sequence with every branch direction and
every precompile's operand digest (non-zero only for the `*_VT` ops, so a
secret reaching `EC_SMUL_VT` is a control-flow leak at its call), the
frame-memory access sequence,
and total gas. The first divergence is reported with its source line and the
secret values that caused it (`LEAK`, exit 2). Agreement over all samples is
`NO LEAK OBSERVED` (exit 0); that is evidence, not a proof. A sample that traps
or runs out of gas makes the result `UNKNOWN` (exit 3). Channels are hashed in
1024-event blocks, so a run keeps one word per block rather than its trace. A
divergence is located by re-running the two inputs and capturing only the first
differing block. A sample is compared with the first sample of its class:
samples whose control flow first parts at a branch on `declassify(..)` or
`!declassify(..)`, or at a `match` on `declassify(..)`, agree on different declassified values, which the secrecy
guarantee does not cover, so they form separate classes (reported when there
is more than one) unless a memory access differed before that branch.
`scripts/check-lower-libs.sh` runs `lower ct` on every `secret`-annotated
`lib/lang` function.
`examples/lang/modmul256_ct.mb` is the constant-time counterpart of
`modmul256.mb`: the branchy version leaks at its `if bit == 1u256` line, and the
masked one shows no leak.

### Sidecar formats

|Format|Written by|Function regions and pc-to-line table|
|---|---|---|
|`milkybar-lower-manifest-2`|`lower compile`, `compile --legacy-sidecars`|In the sidecar|
|`milkybar-lower-manifest-3`|`compile`|In `<artifact>.map.json`, one per artifact|
|`milkybar-lower-manifest-4`|`build --unified`|In `<artifact>.map.json`, one per artifact|

The tables describe the whole artifact, so with one sidecar per entry a copy in
each makes their total size grow with entries times code. A
`milkybar-lower-manifest-3` sidecar holds `map_sha256` instead, the SHA-256 of
the exact bytes of the map (`format` `milkybar-lower-map-1`, `artifact_sha256`,
`functions` and `lines`). A `milkybar-lower-manifest-4` links a
`milkybar-lower-map-2` in the same way. It records whole sites, in every file, instead
of lines of the root ([11f](../../docs/single-language/11f-manifests.md#the-formats)).
The map's path follows from the artifact's, so the
artifact, its map and its sidecars move together. `lower exec` reads all
formats and never rewrites them. Before executing, it refuses a map that is
missing, whose bytes do not match `map_sha256`, whose format is unknown, that
names another artifact or whose tables do not fit the artifact.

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
`tests/variants.rs` differential-checks `match` with every result shape, nested, in
loops and beside other operands, and the traps of selected and skipped arms.
`tests/differential.rs` covers the scalar slice, `tests/rejections.rs` every
unsupported class and the layout guard, `tests/artifact.rs` determinism,
function-list/source-map coherence, the wrapper shape and re-verification of
the exposed bytes, and `tests/drivers.rs` test-block drivers: zero-argument
artifacts, passing/failing/trapping agreement, exhaustion disagreement when
only one side exhausts, unsupported-block reporting, per-block function
isolation and the flat Keccak example. CLI checks in
`crates/milkybar-cli/tests/lower_cli.rs` cover `compile`, `run`, `run-tests`,
profiles, arguments, outcome classes and artifact determinism.
