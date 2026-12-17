# S2b locked-down VM specification (prototype)

Status: **spike specification** for the MILK-15 sizing experiment, not the final
Milkybar yellow paper. It describes the exact VM implemented in
`src/s2b_vm.rs` and the compiler in `src/s2b_compiler.rs` so that every measured
number in `design/compile-vs-interpret-analysis.md` is traceable. Where the
prototype differs from the EVM or from the recommended production shape in
`design/north-star-user-defined-curves-and-slh-dsa.md`, the difference is stated
explicitly.

## 1. Words, stack, memory, calls

- **Words:** 256-bit unsigned integers, little-endian limbs internally. All
  arithmetic wraps modulo 2^256 unless an opcode specifies otherwise.
- **Resource profile.** Stack depth, call depth, memory cap and gas limit are
  parameters of a named resource profile, not VM constants. The built-in
  conservative profile (`default`) used for every measurement in this spike is
  **1024 words per operand stack, 256 call frames, 64 MiB linear memory, and
  10^15 gas**. A researcher-selectable larger profile
  (`researcher-large`, the API equivalent of `--mem 4GiB --stack 64K
  --frames 1024 --gas ...`) raises these to **65,536 words (2 MiB) per stack,
  1024 frames, 4 GiB memory and 10^15 gas**. The trusted core enforces absolute
  hard ceilings no profile may exceed: **65,536 stack words, 1024 call frames,
  4 GiB memory**; selecting a larger profile is an explicit flag/argument, never
  a silent default bump. The profile name and every limit must be recorded in
  every verdict and certificate, and the checker must replay under the same
  profile; exceeding any limit is a trap mapped to `UNKNOWN`, never `HOLDS`.
- **Operand stack:** per call frame, maximum `profile.max_stack_words` words.
  Push beyond the limit returns `StackOverflow`; popping an empty stack returns
  `StackUnderflow`. The validator statically rejects statically reachable
  underflow/overflow and inconsistent merge heights using the selected
  profile's `max_stack_words` as the static bound; the runtime also checks on
  every push/pop. Because the compiler spills source locals/arrays to linear
  memory, measured operand-stack high-water marks are small (4-6 words in the
  workloads below) and need not grow with source complexity.
- **Linear memory:** one per execution, byte-addressed, zero-initialized,
  little-endian, backed by sparse 4 KiB zero pages. Logical memory expands only
  when an opcode accesses a range beyond the current logical size, in 32-byte
  words covering the accessed end offset, and is charged gas. The maximum size is
  `profile.max_memory_bytes` (default 64 MiB; researcher profile 4 GiB); accessing
  an end offset beyond it returns `MemoryOutOfBounds`. A 256-bit address is valid
  only when its upper 192 bits are zero; otherwise `MemoryOutOfBounds`. Logical
  expansion does not allocate untouched address space; a page is allocated
  fallibly when written, and allocation failure returns a resource trap (no
  host abort, no paging/swapping). Profiles whose memory cap exceeds available
  host RAM must be refused/UNKNOWN by the driver; this prototype has no paging.
- **No general heap, no pointers into host memory, no program-readable gas/step
  counter, no ambient IO.** Host parameter bytes are prewritten into memory
  before execution without charging gas or declaring memory size; they become
  visible once expansion covers them.
- **Calls:** addressed by a static `u16` function index immediate in `CALL`.
  Parameters and return values live in statically laid-out linear-memory
  regions described by module metadata (the toy compiler uses one static frame
  region per function, valid because source functions are non-recursive). There
  are no stack-passed arguments. `CALL` pushes one scalar return onto the
  caller stack if the callee returns a scalar; array returns are copied from the
  callee's static return region by the caller. The active frame count, including
  the entry frame, is capped at `profile.max_call_depth` (default **256**;
  researcher profile 1024; hard ceiling 1024); attempting another `CALL` returns
  `CallDepth`. `RET` returns the top stack word for a scalar-returning function
  (stack height must be exactly 1) or nothing for an array-returning function
  (stack height exactly 0).
- **Determinism:** execution depends only on module bytes, entry function,
  argument values, the named resource profile (limits and gas limit) and (for
  evidence-only precompiles) host arithmetic. There are no clocks, randomness,
  host pointers or ambient reads. A verdict/certificate must carry the complete
  profile (not just its name if profiles are custom) and be replayed under the
  identical profile.

## 2. Bytecode format

A module contains:

- `funcs`: a list of functions, each with `name`, `code: byte[]`, `params`
  (`offset: u32` plus kind `scalar(Ty)` or `array(elem, len)`), and `ret`
  (`scalar(Ty)` or `array(elem, len, offset: u32)`);
- `by_name`: name to function index map used by tests and the host entry point;
- `memory_size: u32`: static-memory high-water mark from compilation (the
  runtime starts with zero bytes and expands on demand, so this is metadata for
  sizing/reporting, not a preallocation requirement);
- `precompiles_allowed: bool`: opt-in switch; when false (the default and the
  only mode for design-relevant code), opcodes `0xF0` and `0xF1` are rejected by
  the validator.

Each function's bytecode is an instruction stream starting at offset 0; there
are no data sections inside code. `PUSH1..PUSH32` carry immediate bytes;
`JUMP`/`JUMPI` carry a big-endian `u32` absolute byte offset within the current
function; `CALL` carries a big-endian `u16` function index. All other opcodes are
one byte. Instruction boundaries are determined by decoding; execution may not
enter the middle of an immediate.

## 3. Opcode set and gas schedule

Gas is checked and deducted before each instruction executes. If remaining gas is
less than `base_gas(op)`, execution returns `OutOfGas`. Memory expansion is an
additional charge on the memory-accessing opcodes (Section 4). Precompile
opcodes have `base_gas = 0` in the table because their gas is charged explicitly
inside the opcode (Section 7).

| Byte | Mnemonic | Gas | Stack (before -> after) | Semantics |
|---:|---|---:|---|---|
| 0x01 | ADD | 3 | a b -> a+b | wrapping 256-bit addition |
| 0x02 | SUB | 3 | a b -> a-b | wrapping 256-bit subtraction |
| 0x03 | MUL | 5 | a b -> a*b | wrapping 256-bit multiplication |
| 0x04 | DIV | 5 | a b -> a/b | unsigned 256-bit division; `b=0` yields 0 (compiler inserts explicit traps for source `/`) |
| 0x05 | MOD | 5 | a b -> a%b | unsigned 256-bit remainder; `b=0` yields 0 (compiler inserts explicit traps for source `%`) |
| 0x06 | ADDMOD | 8 | a b n -> (a+b) mod n | exact 257-bit intermediate reduced modulo n; `n=0` yields 0 |
| 0x07 | MULMOD | 8 | a b n -> (a*b) mod n | exact 512-bit intermediate reduced modulo n; `n=0` yields 0 |
| 0x10 | AND | 3 | a b -> a & b | bitwise |
| 0x11 | OR | 3 | a b -> a \| b | bitwise |
| 0x12 | XOR | 3 | a b -> a ^ b | bitwise |
| 0x13 | NOT | 3 | a -> !a | 256-bit bitwise complement |
| 0x14 | SHL | 3 | a b -> a << b | if full 256-bit `b >= 256`, result 0; otherwise left shift |
| 0x15 | SHR | 3 | a b -> a >> b | if full 256-bit `b >= 256`, result 0; otherwise logical right shift |
| 0x16 | ROTL | 3 | a b -> rotl(a, b) | rotate left by `b mod 256` (low 8 bits of b) |
| 0x17 | ROTR | 3 | a b -> rotr(a, b) | rotate right by `b mod 256` (low 8 bits of b) |
| 0x20 | LT | 3 | a b -> a<b | unsigned comparison, 0/1 |
| 0x21 | GT | 3 | a b -> a>b | unsigned comparison, 0/1 |
| 0x22 | EQ | 3 | a b -> a==b | equality, 0/1 |
| 0x23 | ISZERO | 3 | a -> a==0 | 0/1 |
| 0x30 | MLOAD | 3 + mem | addr -> word | load 32 bytes little-endian, zero-extended to 256 bits |
| 0x31 | MSTORE | 3 + mem | addr val -> | store low 32 bytes little-endian |
| 0x32 | MLOAD8 | 3 + mem | addr -> byte | load 1 byte, zero-extended |
| 0x33 | MSTORE8 | 3 + mem | addr val -> | store low 8 bits |
| 0x34 | MLOAD32 | 3 + mem | addr -> u32 | load 4 bytes little-endian, zero-extended |
| 0x35 | MSTORE32 | 3 + mem | addr val -> | store low 32 bits little-endian |
| 0x36 | MLOAD64 | 3 + mem | addr -> u64 | load 8 bytes little-endian, zero-extended |
| 0x37 | MSTORE64 | 3 + mem | addr val -> | store low 64 bits little-endian |
| 0x40 | JUMPDEST | 1 | - | valid jump target marker; no-op |
| 0x41 | JUMP | 8 | - -> | jump to validated immediate offset |
| 0x42 | JUMPI | 10 | cond -> | jump to validated immediate offset if cond != 0, else fall through |
| 0x43 | CALL | 10 | - -> [ret] | call immediate function; pushes scalar return if any; depth capped by resource profile (default 256) |
| 0x44 | RET | 5 | [ret] -> | return from current frame |
| 0x50 | POP | 2 | a -> | discard top |
| 0x5F | PUSH0 | 2 | -> 0 | push zero |
| 0x60..0x7F | PUSH1..PUSH32 | 3 | -> n-byte immediate | big-endian immediate interpreted as a 256-bit word (left-padded with zeros) |
| 0x80..0x8F | DUP1..DUP16 | 3 | -> x | duplicate the n-th stack item (DUP1 = top) |
| 0x90..0x9F | SWAP1..SWAP16 | 3 | -> | swap top with the (n+1)-th item (SWAP1 = swap top two) |
| 0xFE | TRAP | 0 | - | abort with `TrapOpcode` |
| 0xF0 | PRECOMPILE_KECCAK_F | 200 + mem + expansion | ptr -> | **evidence only, opt-in**: in-place Keccak-f over 200 bytes at `ptr`; not in base design |
| 0xF1 | PRECOMPILE_SECP256K1_MULMOD | 60 | a b -> a*b mod p | **evidence only, opt-in**: secp256k1 field multiply mod `p = 2^256 - 2^32 - 977`; not in base design |

The gas values are prototype weights chosen to make metering meaningful in the
spike; they are **not** derived from host cycle counts and are not a proposal
for the final yellow paper. `ADDMOD`/`MULMOD` are present as ordinary word
arithmetic opcodes (as in the EVM), not as crypto precompiles. The compiler for
the toy language does not yet emit them; they exist in the VM and are covered by
unit tests.

### Toy-language lowering conventions (compiler, not VM)

The toy source language has widths `u8/u32/u64/u256` and wrapping semantics with
shift/rotate amounts masked to the width (`u256` masks the low 8 bits). The
compiler implements this with masking around the 256-bit VM operations:

- scalar locals are 32-byte memory slots; array slots are packed little-endian
  elements; function argument staging buffers are allocated per call site when
  an argument contains a nested call;
- array assignment and parameter passing copy bytes (copy-by-value);
- `u8`/`u32` arithmetic results are masked with `0xff`/`0xffffffff`; shifts mask
  the amount with `width-1` (and `0xff` for `u256`) before `SHL`/`SHR`, and left
  shifts mask the result for narrow widths;
- rotates for narrow widths are lowered to `SHL`/`SHR`/`OR` plus masking;
  `u256` rotates use `ROTL`/`ROTR`;
- source division/remainder is `u8/u32/u64` only and emits an explicit
  `ISZERO`/`JUMPI`/`TRAP` zero-divisor check; array indexing emits bounds checks
  against the statically known length and traps out of bounds;
- `for i in a..b` evaluates `a` and `b` once, then loops while `i < b`,
  incrementing with wrapping 256-bit `ADD 1`; `while` re-evaluates its condition;
- non-returning fallthrough emits `TRAP`.

## 4. Memory gas

Let `words = ceil(end / 32)` where `end = addr + size` for an access of `size`
bytes (1, 4, 8 or 32; or 200 for `KECCAK_F`). When `words` exceeds the current
`mem_words`, the expansion charge is

```
mem_cost(words) = 3*words + floor(words*words / 512)
charge = mem_cost(words) - mem_cost(mem_words)
```

and `mem_words` is updated. If `GAS` metering is disabled (const generic
`GAS=false`), no gas is charged and gas limit is ignored. Memory expansion
checks bounds before charging and traps on `MemoryOutOfBounds` (including
`addr + size` overflow or an end offset above the selected profile's
`max_memory_bytes`; default 64 MiB, researcher profile 4 GiB).

## 5. Bytecode validator

`validate_module_with_profile(module, profile)` rejects a module before
execution if the profile violates the hard ceilings or any function violates:

1. non-empty code; complete instruction decoding; unknown opcodes rejected;
2. truncated `PUSHn`, `JUMP`/`JUMPI` immediate, or `CALL` immediate rejected;
3. precompile opcodes present while `precompiles_allowed == false` rejected;
4. `JUMP`/`JUMPI` target must be an instruction boundary whose opcode is
   `JUMPDEST` (no dynamic jumps, no jumps into immediates or data);
5. `CALL` function index must be in range;
6. control-flow graph from offset 0 is analysed with stack height 0 at entry:
   every reachable instruction must be reached at a unique stack height (merges
   with different heights rejected); per-instruction stack requirements and
   effects are checked; underflow rejected; heights above
   `profile.max_stack_words` rejected (the static stack-height bound is computed
   against the selected profile, not a fixed VM constant);
7. `RET` must have stack height exactly 1 for scalar-returning functions and
   exactly 0 for array-returning functions;
8. fallthrough off the end of a function is rejected; `JUMPI`'s fallthrough must
   be a valid next instruction;
9. instructions not reachable from entry are rejected (no dead code).

The validator is a static trusted-core component in the design; `run` assumes a
validated module (the compiler validates its own output; the harness validates
before running). Call depth and runtime stack/memory bounds are enforced
dynamically against the same profile. There is no bytecode hash/version/manifest
check in this prototype; the north-star design requires those in M5.

## 6. Runtime errors and results

Trap classes produced by the VM: `OutOfGas`, `StackUnderflow`, `StackOverflow`,
`CallDepth`, `MemoryOutOfBounds` (including profile memory cap and page
allocation failure), `TrapOpcode`, `BadJump` (reserved; validated modules do not
produce it), `InvalidBytecode` (malformed metadata/runtime pc; host contract
violation), `NoReturn`, and host argument type/count mismatch. `ExecResult`
reports `val`, `gas_used = gas_limit - remaining` (0 when `GAS=false`), `steps`
(executed instructions; incremented only when `GAS=true` in the prototype, so
step counts are metered-run counts), and — in `run_with_profile` — the
high-water marks `peak_stack_words`, `peak_call_frames`, `peak_memory_bytes`
(logical memory plus prewritten argument bytes). Out-of-gas and traps are
distinct from normal values and never coerce to booleans/false in Milkybar's
verdict model.

## 7. Evidence-only precompile opcodes (not initial design)

The initial design has **zero precompiles**. The two opcodes above exist only so
the spike can produce measured evidence for a future one-precompile-per-PR
proposal under `spec/precompile-proposal-template.md`:

- `0xF0 PRECOMPILE_KECCAK_F`: pops a byte address `ptr`; requires the 200-byte
  range `[ptr, ptr+200)` to be in bounds (expanding memory is charged normally);
  reads 25 little-endian `u64` lanes, runs the native Keccak-f[1600] permutation
  and writes the 25 lanes back in place. Gas = 200 + expansion. No alignment
  restriction; input/output overlap is in-place by definition. Native code is
  host-dependent and therefore outside the pure-bytecode trusted core; this is
  exactly the cost the precompile proposal process must weigh.
- `0xF1 PRECOMPILE_SECP256K1_MULMOD`: pops `b`, then `a`; pushes
  `a*b mod p`. Gas = 60. No memory accesses. Inputs are arbitrary 256-bit words;
  the measured evidence and differential tests use canonical field elements
  `0 <= a,b < p` and edge values. The implementation uses the same
  `secp256k1_mulmod` routine as the prototype's S2b compiler's reference
  `fp_mul` only when the precompile substitution is explicitly enabled; pure
  bytecode never uses it.

The compiler substitutes these opcodes for functions named `keccak_f` (signature
`(u64[25]) -> u64[25]`) and `fp_mul` (`(u32[8], u32[8]) -> u32[8]`) only when
`compile_s2b(..., precompiles=true)` is called. A default compile sets
`precompiles_allowed=false`; the validator then rejects any module containing
`0xF0`/`0xF1`. The precompile variant is labeled
`precompiles_evidence` in results and is excluded from the recommendation.

## 8. Explicit deviations from EVM / production gaps

- **Little-endian memory words.** EVM `MLOAD`/`MSTORE` are big-endian; this
  prototype stores/loads 32-byte words little-endian to match the host U256
  representation and the toy program's byte layout. A production spec must pick
  one convention and test it across platforms.
- **Static validated jumps.** Jumps carry immediate `u32` targets validated to
  `JUMPDEST` (EOF-style, no dynamic jump destination from the stack). Legacy EVM
  `JUMP` pops the destination from the stack and checks `JUMPDEST` at runtime.
- **Extra basic opcodes:** `ROTL`/`ROTR`, width-specific loads/stores
  (`MLOAD8/32/64`, `MSTORE8/32/64`), `CALL` with function-index immediate and
  typed parameter/return metadata, `RET`, `TRAP`. These are included as basic
  word/memory/control operations, not crypto operations.
- **Missing EVM opcodes:** no signed arithmetic (`SDIV/SREM/SMOD/SIGNEXTEND`),
  no `EXP`, no `KECCAK256` (Keccak is pure library bytecode in the base design),
  no `BLOCKHASH/COINBASE/...` environment, no storage/code/calldata/call-data
  copy opcodes, no `LOG`, no `RETURNDATA`, no `GAS`/`PC` (program cannot read
  gas). The base set here is sized to the toy language's needs, not yet a full
  EVM replacement; the north-star list includes `EXP`, signed ops and wide
  low/high product for production.
- **Resource profiles replace VM constants.** The built-in `default` profile
  matches the north-star recommendation (1024-word stack, 256 call depth, 64
  MiB memory); `researcher-large` and custom profiles are explicit and bounded
  by trusted-core hard ceilings (65,536 stack words, 1024 call depth, 4 GiB
  memory). The prototype exposes profiles through the Rust API and records the
  profile in every CSV row / `ExecResult`; a production CLI must surface
  `--mem/--stack/--frames/--gas`, print the profile in every verdict/certificate
  and replay under it. Gas limits for individual benchmark runs use the profile's
  `gas_limit` (10^15 in both built-in profiles).
- **Static per-function frame layout** assumes non-recursive source functions.
  Supporting general recursion or re-entrant calls requires per-frame memory
  allocation/stack discipline, which this compiler does not implement.
- **No manifest/version/hash/gas-schedule gate** in module metadata yet; the
  design document requires artifact/cache/compiler/VM/gas hashes and rejection
  on mismatch in production.
- **Gas weights are placeholders.** The spike measures both gas and wall-clock
  time; gas is intended as deterministic metering, not a cycle-accurate cost
  model. `steps` is incremented only in gas-enabled runs.
- **Precompiles are not production.** `0xF0`/`0xF1` use host native code and
  arbitrary gas constants; they are evidence only and must go through the
  proposal template and independent adversarial review before any adoption.
