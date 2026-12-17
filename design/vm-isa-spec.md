# Milkybar VM ISA Specification ("yellow paper")

Specification version: `vm-isa-1` (draft, design-only)
Date: 2026-12-17
Status: Design-only specification for the locked-down compiled VM. No implementation code accompanies this document.
Normative vocabulary: **MUST**, **MUST NOT**, **SHOULD** are requirements on the bytecode format, verifier, VM, compiler output, host admission, verdict layer, and certificate replay. Anything not fixed here is an unmeasured default to be refined against MILK-15 and the conformance suite (§10).

This document is the yellow-paper companion to `design/north-star-user-defined-curves-and-slh-dsa.md` on branch `design-north-star` (PR #8). Where this document is more specific it refines that memo; where it deviates, the deviation is named in §1.4. All verdicts whose semantics depend on user-declared models or empirical runs remain labelled model-relative/empirical; any gas exhaustion, memory/stack/call-depth exhaustion, invalid jump, trap, or unavailable resource maps to non-accept/`UNKNOWN`, never to `HOLDS`.

---

## 1. Status, scope, and North Star alignment

### 1.1 Scope

This specification defines the complete semantic surface of the Milkybar compiled virtual machine (the "VM"):

- the 256-bit word machine, stack, per-frame linear memory, gas counter, call stack, and outcome taxonomy (§2);
- bytecode encoding, function table, code-size limits, and control-flow/call discipline (§3);
- every opcode's exact semantics, stack effect, gas cost, and trap conditions (§4);
- the gas schedule and the rule that gas is not program-introspectable (§5);
- named resource profiles, hard ceilings, admission, and override recording (§6);
- verifier rules, including static stack-height verification against the selected profile, validated jump destinations, no data execution, and malformed-bytecode rejection (§7);
- determinism, versioning, and artifact identity requirements (§8);
- the `ATTACK` certificate concrete-replay format and verifier procedure (§9);
- the conformance test plan, including differential testing against a simple reference interpreter (§10);
- unresolved unmeasured defaults, open questions, and change policy (§11).

Out of scope here (owned by other design/implementation threads): the surface language grammar, type/label checker, canonical IR, protocol-layer controller/transaction lowering, compiler correctness proof/assumption, concrete threat search algorithms, model declarations (curves, hashes, signatures), and the pre-M5 AST reference evaluator. The existing `crates/milkybar-core/src/attack.rs`, `analyzer.rs`, and `zk.rs` are not modified by this design.

### 1.2 Owner-decided constraints carried into this specification

1. **Compiled language:** post-M5 production/verdict-authority execution is ahead-of-time compiled to bytecode for this VM. No interpreter, transpile-to-Rust, ambient JIT, or runtime code generation is verdict-authoritative.
2. **Stack machine:** the VM is a pure 256-bit stack machine with **no program-addressable registers**. Hidden VM state is limited to `pc`, operand-stack pointer/height per frame, frame pointer/call stack, linear-memory base/size per frame, and the gas counter. A register-VM revision is permitted only if MILK-15 measurements demand it and the owner approves a versioned ISA revision; it is not part of `vm-isa-1`.
3. **256-bit words:** all stack values are exactly 256 bits. Smaller fixed-width source integers are masked/checked by emitted code; wider integers/bignums are multi-word values in user code, so 256-bit words do not bound curve or hash computation sizes.
4. **Zero initial precompiles:** no precompile, no native crypto opcode, no keccak/SHA/curve/signature special case exists. Every primitive is ordinary compiled bytecode. Future precompiles are one-PR-each under the North Star §1.5 proposal template; `ADDMOD`, `MULMOD`, `MULHI`, `EXP`, etc. are ordinary opcodes, not precompiles.
5. **No ambient IO:** the VM exposes no network, filesystem, clock, OS randomness, host pointers, environment, host calldata/host returndata, logs, or host syscall opcode. Inputs arrive only as entry-function arguments on the initial stack; outputs leave only through `RETURN`/`REVERT` data buffers; deterministic seeded randomness, if any, is compiled user code or supplied as explicit input values by the host/controller. A per-frame `returndata` byte string is local deterministic call-protocol state (§3.4), not ambient host IO.
6. **Gas-metered and deterministic:** every instruction has a deterministic gas cost; execution consumes gas from a single invocation-wide counter; results are deterministic functions of artifact, inputs, profile, and gas schedule (§8).
7. **Limits are named resource profiles:** operand-stack depth per frame, call depth, total live memory, and gas limit belong to a named/effective resource profile recorded in every verdict and certificate, with hard ceilings enforced by the core unless an explicit recorded override flag is set (§6).
8. **Two outcome classes (merged North Star §1.2/§1.5/M5):** explicit declared rejection (`false`/declared partial `None`/invalid-decode/wrong-length, carried by `REVERT` under §3.4) is an ordinary non-accept and the goal stays decidable (not `UNKNOWN`); sticky execution-wide failure (`OutOfGas`, `Trap`, exceeding any profile limit or hard ceiling, invalid jump/opcode) aborts the whole invocation with no catch and makes any verdict path that depends on it `UNKNOWN` (or rejects an `ATTACK` certificate), never `HOLDS`/accept. Normal rejection can never be synthesized from a sticky failure.

### 1.3 Alignment with the North Star (PR #8)

This specification implements and does not contradict the following North Star positions:

- §1.2/§1.5/M5 (merged): Turing-complete implementation tier under deterministic gas; normal declared rejection (`false`/declared partial `None`/normal-rejection `REVERT`) is ordinary non-accept with a decidable goal; sticky `OutOfGas`/`Trap`/resource exhaustion maps to `UNKNOWN` with no catch/stipend/conversion; no heuristic "could affect a goal" filter; every report/verdict/certificate records the resource profile name and effective limits; profile mismatch in replay rejects the certificate or yields `UNKNOWN`.
- §1.5: pure stack machine, no program-addressable registers, per-frame zero-initialized bounded linear byte memory, no general-purpose/GC heap, no ambient host pointers; gas-metered word-granular memory growth; compiler spills excess operand values to linear memory.
- §1.5: protocol layer lowers to a total finite host-mediated controller; library/evaluator bodies lower to bytecode; concrete artifacts are verified before execution; bytecode verifier checks format/version, allowed opcodes/immediates, valid jump destinations, static stack bounds against the selected profile, code size, declared interfaces, manifest, and known gas schedules.
- §1.5: default profile limits (1,024 words/frame, 256 call frames, 64 MiB total live memory, host-configured gas), researcher-selectable larger profiles (e.g. `--mem 4GiB`, `--stack 64K`), hard ceilings (4 GiB total live memory, 2^20 stack words/frame, 2^16 call frames) with explicit recorded `--allow-over-hard-cap`, admission refusal as `Unknown { reason: MemoryUnavailable }`, and optional `--paged` mode where gas/outcomes are unchanged and page I/O affects only wall clock.
- §1.5: library code cannot read gas/remaining budget/charge counters; host/VM metering reports gas outside program semantics. There are zero precompiles; compiled pure-bytecode sizing targets remain ≥10^5 Keccak-f perms/s and ≥10^6 modmuls/s. MILK-15 spike measurements are now available (§1.4.8/§11.1) and show the first stack-VM prototype far below target; a fair stack-vs-register comparison is running and the machine model may change only through an owner-approved versioned ISA revision.
- §1.4/§2.2/§8: deterministic execution keyed to source/library hashes, compiler/VM-spec version, gas schedule, profile, fuel, and seed; wall-clock aborts are operational `UNKNOWN` and never semantic certificate fields; sticky trap/OOG on concrete paths blocks `HOLDS`, while an expected normal rejection keeps malformed-input/tamper obligations decidable.

### 1.4 Deliberate deviations, clarifications, and notes

These are intentional refinements, each consistent with the North Star; none changes the owner-decided direction.

1. **`EXP` is wrapping 256-bit exponentiation, not modular exponentiation.** `EXP` computes `base^exp mod 2^256` and is a VM word-arithmetic opcode. Modular exponentiation (`MODEXP`-style) remains ordinary user-code bytecode (M7's `invert`/`sqrt`/`exp` algorithms are user/library code, not a VM opcode).
2. **Wide multiply is explicit:** `MUL` returns the low 256 bits and `MULHI` returns the high 256 bits of the exact unsigned 256×256-bit product. Together `(MULHI, MUL)` are the wide product "or equivalent" required by North Star §1.5. `ADDMOD`/`MULMOD` use an exact mathematical 512-bit intermediate and a 256-bit modulus. None is a precompile.
3. **Validated jumps are static immediate-target jumps.** `JUMP`/`JUMPI` carry a `u32` target immediate that the verifier checks against instruction boundaries and the `JUMPDEST` marker inside the same function region. There is no EVM-style dynamic `JUMP` that pops an arbitrary destination and no program-computed jump table. `switch`/closures/indirect calls are lowered by the compiler to validated `JUMPI` chains and internal `CALL` function indices.
4. **Gas introspection is host-side only; `GAS` is not a program-visible opcode.** This is a deliberate deviation from the EVM. The task brief asks for gas introspection to be covered; the North Star §1.5 explicitly forbids library code reading gas or any charge counter. To satisfy both without a covert channel, opcode slot `0x5A` (`GAS`, EVM-compatible position) is **reserved and rejected by the verifier**, and gas introspection is defined as host/verifier metering exposed to reports, verdicts, diagnostics, and certificate replay fields (§5.4). Any future program-visible gas opcode requires a North Star revision, label/capability rules, and a new ISA version; silently enabling `0x5A` is forbidden.
5. **One frame has one private linear memory; cross-frame references copy in/out.** Each call frame has fresh zero-initialized linear memory. No pointer/reference into one frame's memory can be used by another frame. Aggregate arguments/results crossing a call are passed as stack words or copied through compiler-generated explicit transfers; mutable state needing sharing is host/controller state or explicit copy-in/copy-out, preserving the label/alias rules. This resolves the North Star review's cross-frame alias question without introducing a shared heap.
6. **Spill gas is ordinary bytecode gas.** Operand spills emitted by the compiler are ordinary `MSTORE`/`MLOAD`/`MEXPAND` instructions and are metered exactly like any bytecode. Therefore VM-level differential/replay compares identical bytecode and identical gas; source-level compiler-vs-AST differential tests compare outputs, trap/revert status, and semantic acceptance but do **not** require compiled bytecode gas to equal the pre-M5 AST evaluator's internal accounting. This resolves the North Star round-8 spill-gas replay finding.
7. **Paged-mode admission is scoped separately from in-memory admission.** The `MemoryUnavailable` admission check before execution applies to the in-memory mode. `--paged` mode admission checks named resident-page and disk budgets (unmeasured defaults in §6.5); paging never changes logical memory, gas, or outcomes. An I/O failure or operational time abort yields `UNKNOWN`.
8. **MILK-15 evidence and defaults.** The initial draft (`9d3b002`, 12:29Z) predated MILK-15; the spike (PR #14 / `reports/MILK-15.md` / `design/compile-vs-interpret-analysis.md`) now measures the naive pure-bytecode stack prototype at **927 Keccak-f permutations/s** (≈108× below the ≥10^5 target), **19.9k 256-bit modmuls/s** (≈50× below the ≥10^6 target), 150.5 ms per scalar mult, and 4.1–5.3× slower than the S1 AST interpreter; its high-water marks are 4–6 stack words, 2–4 call frames, and 2,624–10,752 B memory across W1/W2/W3/SLH-proxy workloads. These are spike-prototype measurements, not production claims, and a fair stack-vs-register comparison is running; the machine model may change only via an owner-approved versioned revision (`vm-isa-2`). Every gas constant, code-size cap, default gas quota (recalibrated in §6.2), frame overhead, paged budget, and conformance count remains an **unmeasured default to refine**; no placeholder is presented as fact.
9. **Normal-rejection `REVERT` and local returndata transport (aligned with merged North Star).** Per merged North Star §1.2/§1.5/M5, `REVERT` returns an ordinary declared rejection to its library caller; it is not `UNKNOWN` and cannot catch resource failure. `vm-isa-1` carries that rejection through the call protocol (`CALL` status word `0`, `nrets` zero placeholders, caller-visible `returndata` buffer, `RETURNDATASIZE`/`RETURNDATACOPY` at EVM slots `0x3D`/`0x3E`); a top-level `REVERT` yields decidable non-accept `Revert { output }`. Only `OutOfGas`/`Trap` (including resource-limit traps during `REVERT` copying) are sticky execution-wide failures with no catch/stipend/conversion. This replaces the pre-review draft's invocation-terminal `Revert -> UNKNOWN` mapping, which contradicted the merged North Star; no deviation remains.
10. **No EVM wire compatibility.** Opcode numbers follow the EVM for equivalent operations where convenient, but EVM ambient/state/crypto/precompile opcodes are removed or reserved, and non-EVM/local-call ops (`MULHI`, `ROL`, `ROR`, `MLOAD8`, `MEXPAND`, `MCOPY`, `RETURNDATASIZE`, `RETURNDATACOPY`, immediate-target `JUMP`/`JUMPI`, `CALL imm32`, `RET`, `TRAP imm8`) use designated slots. Bytecode is Milkybar VM bytecode, not EVM bytecode.

### 1.5 Adversarial review attacks (10)

1. **Owner-decision violation (register/interpreted fallback):** claim the spec assumes registers, an interpreter, transpile-to-Rust, or JIT as verdict authority; requirement is pure stack with no program-addressable registers for `vm-isa-1` and compiled bytecode only except labelled pre-M5 exception.
2. **Precompile leakage:** claim `ADDMOD`/`MULMOD`/`MULHI`/`EXP` or a hash/curve opcode is a hidden precompile or future precompile without the one-PR template; they are ordinary opcodes and `vm-isa-1` has zero precompiles, with future approval process cited.
3. **North Star contradiction:** claim any rule (gas visibility, per-frame memory, profile limits/ceilings, OOG/trap->`UNKNOWN`, certificate profile recording) contradicts PR #8; compare §1.3/§1.4 against the exact North Star lines and require explicit deviation notes.
4. **Gas-introspection task clash:** claim the spec omits gas introspection or silently allows `GAS`; confirm `0x5A` is reserved/rejected and host/verifier metering is fully specified as the only introspection path consistent with North Star §1.5.
5. **MILK-15 conflation/fabrication:** claim placeholder gas/limits/conformance numbers are validated measurements, or cite spike-prototype throughput/high-water marks (927 perms/s, 19.9k modmuls/s, 4–6 stack words) as production results; require unmeasured defaults labelled and the running stack-vs-register comparison disclosed, with `vm-isa-2` only via owner approval.
6. **Ambient IO/state hidden in opcode set:** claim a memory/bit opcode can read host state, code, environment, or another frame's memory, or that `RETURN` output can be unbounded; verify no ambient IO/state opcodes, private frame memory, bounded output/total memory, and explicit inputs only.
7. **Verdict-labeling omission:** claim the spec allows bare `HOLDS` from user-declared models/empirical runs or treats limit exhaustion as success; verify intro/§1.3/§2.5/§5.4/§6.4/§9 require model-relative/empirical labels and `UNKNOWN`/rejection for OOG/traps.
8. **Deviation hidden in normative table:** claim a refinement (static jumps, `EXP` wrapping, `MULHI`, per-frame copy, spill gas) silently contradicts North Star or was not flagged; verify each appears in §1.4 with rationale and no contradictory requirement remains elsewhere.
9. **EVM-compat overclaim/collision:** claim bytecode can run unchanged on EVM or that EVM mnemonics at reused slots (e.g. `0x54`/`0x55`) are rejected; verify §1.4 states no EVM compatibility, valid reassigned slots (`MLOAD8`/`MEXPAND`) are accepted, and reject vectors use only actually unassigned bytes (`0x0C–0x0F`, `0x1A`, `0x20–0x3C`, `0x3F–0x4F`, `0x58–0x59`, `0x5A`, `0x5C–0x5D`, `0xA0–0xEF`, `0xF2`, `0xF4–0xFC`, `0xFF`).
10. **Scope creep into owned files/threads:** claim this design edits `attack.rs`, `analyzer.rs`, `zk.rs`, grammar/IR/compiler/north-star memo beyond mandate; verify document is design-only `design/vm-isa-spec.md` with implementation surfaces clearly owned/out-of-scope.

---

## 2. Machine model, words, memory, and outcomes

### 2.1 Words, integers, and signedness

- A **word** is an unsigned 256-bit integer in `[0, 2^256 - 1]`. Arithmetic results wrap modulo `2^256` unless a row says otherwise.
- **Signed interpretation** uses two's-complement: bit 255 is the sign bit; signed value is `w` if `w < 2^255`, else `w - 2^256`, in `[-2^255, 2^255 - 1]`.
- All arithmetic, bitwise, comparison, memory, stack, and control values are one word. There are no sub-word registers, no floating point, no host-width integers affecting semantics, and no NaN/undefined values.
- A **byte** is 8 bits. Byte order for words in memory, bytecode immediates, function-table fields, and certificate encodings is **big-endian** (most-significant byte first) unless an explicit field says otherwise. Signed quantities are not used in encoding except `SDIV`/`SMOD`/`SLT`/`SGT`/`SAR` semantics.
- All arithmetic in this specification is mathematical integer arithmetic. Implementations MUST use checked/saturating logic where fixed-width host integers could overflow; overflow in a gas/memory calculation is a deterministic trap/`OutOfGas` as specified, never wrap or host UB.

### 2.2 Operand stack and stack conventions

- Each call frame owns a private operand stack of 256-bit words, growing upward. The **top** is the most recently pushed word.
- A stack effect `[-p, +q]` means the instruction requires at least `p` words, pops `p`, then pushes `q`. The **first operand** named in an opcode's semantics is the top word before the pop; the second operand is the next word below it, and so on. For example, `SUB` pops `a` (top) and `b` (next) and pushes `a - b`; `MSTORE` pops `offset` (top) and `value` (next).
- Function entry initializes the callee stack with exactly `nargs` argument words copied in order from the caller's popped argument segment: `arg_0` is deepest and `arg_{nargs-1}` is on top. The caller's top `nargs` words are `[arg_0, ..., arg_{nargs-1}]` with `arg_{nargs-1}` on top.
- Call result convention (normal rejection vs sticky failure; §3.4): `CALL` has static stack effect `-nargs + nrets + 1` on every normal return path. On a callee `RET` with `nrets` return values, the callee stack MUST contain exactly `nrets` words (`ret_0` deepest, `ret_{nrets-1}` top); the frame is destroyed, those `nrets` words are pushed onto the caller's stack in order, and then status word `0x01` is pushed on top (`status = 1`). On a callee `REVERT` (normal declared rejection), the callee returns with `nrets` words set to `0` followed by status word `0x00` on top (`status = 0`); caller continues after `CALL`; rejection bytes are available in the caller's `returndata` buffer (§3.4). A sticky `OutOfGas`/`Trap` in the callee never returns to the caller and produces no status word or returndata.
- Per-frame stack limit and static stack discipline are specified in §6 and §7. A verified program never underflows or overflows; runtime MUST still defensively check and trap `StackUnderflow`/`StackOverflow` if a verifier bug or malformed execution reaches it.

### 2.3 Linear memory model

- Each call frame has a private, zero-initialized, byte-addressed **linear memory** plus a separate private **returndata byte buffer** (last completed child call's normal-rejection bytes; empty initially, reset empty when a `CALL` starts and on successful `RET`, set to copied bytes on a returned `REVERT`; readable only by the owning frame through `RETURNDATASIZE`/`RETURNDATACOPY`, §3.4). Linear memory logical size starts at 0 bytes and grows only through memory-access instructions (`MLOAD`, `MSTORE`, `MSTORE8`, `MLOAD8`, `MEXPAND`, `MCOPY`, `RETURN`, `REVERT`, `RETURNDATACOPY`). Logical memory size is always a multiple of 32 bytes (word-granular): after any access requiring end offset `E` bytes, `new_words = ceil(max(old_bytes, E) / 32)` and `new_bytes = 32 * new_words`. Newly added bytes are zero.
- Untouched bytes are zero. Reads are zero-filled within the current expanded size; any read beyond current size expands memory first (charging expansion gas and subject to limits). Memory never shrinks during a frame; `RET`, returned `REVERT`, top-level rejection/success output, `RETURN`/`STOP`, or trap destroys the frame's memory. The returndata buffer is not addressable as linear memory and never aliases another frame; it is copied out with `RETURNDATACOPY` and counted in total live memory (§2.4).
- `MLOAD`/`MSTORE` access 32 bytes at an arbitrary byte offset (unaligned offsets allowed) as a big-endian word: `MLOAD(offset)` returns `sum(mem[offset+i] << (8*(31-i)))` for `i=0..31`. `MSTORE(offset, value)` writes the 32-byte big-endian encoding of `value` to `mem[offset..offset+32]`. `MSTORE8(offset, value)` writes `value & 0xFF` to `mem[offset]`; `MLOAD8(offset)` returns `mem[offset]` zero-extended to 256 bits.
- `MCOPY(dst, src, len)` copies `len` bytes from `mem[src..src+len]` to `mem[dst..dst+len]` with `memmove` semantics (as if via a temporary buffer; overlapping forward/backward ranges produce the same result as non-overlapping copy of the original bytes). Required expansion covers the maximum of current size, `src+len`, and `dst+len`; if `len = 0`, no bytes are read/written and no memory is expanded (offset values are ignored).
- There is **no** shared memory across frames, no heap allocator inside the VM, no memory-mapped code, no code modification (`CODECOPY`/`CODESIZE`/`EXTCODECOPY` do not exist), and no ambient memory. A user/library allocator is ordinary compiled code managing a reserved region within a frame's linear memory.
- Memory cap checks use exact mathematical addition: `offset + length` MUST NOT wrap at 256 bits. If an access's required end or resulting total live memory exceeds the profile's `memory_bytes` cap (or the representability bound of the implementation), the instruction traps `MemoryLimit` (after its base gas is charged, per §5.2) and never partially expands or corrupts memory.

### 2.4 Call frames and live memory accounting

- A top-level invocation starts with one frame at depth 1, with `nargs` input words on its stack and zero-initialized memory of logical size 0. Every `CALL` creates a new frame at depth `current_depth + 1`; when a frame is active its depth is at least 1. Maximum live frames is the profile's `call_depth` (so default 256 means top-level plus at most 255 nested calls); exceeding it traps `CallDepth`.
- Frame state is: `pc`, private operand stack (height `h`, `h * 32` bytes), private linear memory (logical size `m` bytes), private `returndata` buffer (`r` bytes), and a fixed VM frame overhead `FRAME_OVERHEAD_BYTES = 64` (unmeasured default to refine) accounting for hidden frame metadata.
- **Total live memory at any instant** is:
  `L = sum over live frames (FRAME_OVERHEAD_BYTES + 32 * stack_height(frame) + linear_memory_bytes(frame) + returndata_bytes(frame))`.
  Stack shrinkage and clearing/replacing a returndata buffer free accounted bytes; linear memory growth and a returned `REVERT`'s rejection bytes add to it. A push/pop updates its frame's stack term; a `CALL` clears the caller's returndata buffer and adds a new frame's overhead, returndata buffer (empty), and initial argument stack; `RET`/function end removes the callee frame's entire term; a returned `REVERT` removes the callee frame and installs its rejection bytes in the caller's returndata buffer. Any operation that would make `L > profile.memory_bytes` or `L > hard ceiling` traps `MemoryLimit` (sticky) before committing the growth; a `REVERT` whose output/rejection copy would exceed the cap does not return a normal rejection—it traps `MemoryLimit` execution-wide. `RETURN`/`REVERT` output copying counts the destination output/returndata bytes as live memory while copying, so `L + size <= profile.memory_bytes` is required (with the callee frame removed for a returned `REVERT`); otherwise `MemoryLimit`.
- Host memory admission uses `profile.memory_bytes` as the logical VM reservation (stacks, frames, linear memory, returndata buffers, and output buffer are all bounded by it). Code/artifact metadata overhead is separate and bounded by code-size limits.

### 2.5 Outcomes and mapping to verdicts

Every top-level VM invocation terminates with exactly one of these outcomes, carrying `gas_used` (and `pc`/kind where applicable):

| Outcome | Meaning | Gas consumed | Verdict-layer mapping |
|---|---|---|---|
| `Success { output }` | `STOP`, `RETURN`, or top-level return via `RET` (entry function returns normally). `output` is empty for `STOP`/top-level `RET` and the copied byte string for `RETURN`. | gas charged so far | Only successful concrete executions can confirm an `ATTACK` carrier or satisfy a concrete acceptance check; they do not by themselves produce `HOLDS`. |
| `Revert { output }` | Top-level `REVERT` executed with explicit rejection bytes (normal declared rejection, merged North Star §1.2/§1.5). | gas charged so far (no refund) | **Ordinary decidable non-accept** for that call/verify path: goal remains decidable, not `UNKNOWN`; expected by malformed-input/tamper/wrong-length obligations; not an accept, cannot by itself confirm `ATTACK`, and a top-level Revert is invalid as a required-success `ATTACK` certificate invocation. Never synthesised from a sticky failure. |
| `Trap { kind, pc }` | Sticky execution-wide structural/resource failure: `StackUnderflow`, `StackOverflow`, `CallDepth`, `MemoryLimit`, `InvalidJump`, `InvalidOpcode`, `InvalidCallTarget`, `InvalidReturn`, `ReturndataOutOfBounds`, or `User(reason)` from `TRAP`. | gas charged so far (no extra except instruction base rules) | Sticky non-accept/`UNKNOWN`, never `HOLDS`; no catch; certificate replay requiring success is rejected. |
| `OutOfGas` | Next instruction's required gas (base + dynamic) exceeds remaining gas. | all `gas_limit` consumed (`gas_used = gas_limit`) | Sticky non-accept/`UNKNOWN`, never `HOLDS`; no catch; `ATTACK` certificate requiring this run is rejected. |

- **Normal rejection vs sticky failure:** `REVERT` inside a callee returns an ordinary declared rejection to its immediate caller (`status = 0`, `nrets` zero placeholders, rejection bytes in caller's returndata buffer); the caller continues normally and may propagate/return a declared rejection or take any ordinary compiled decision. A top-level `REVERT` yields `Revert { output }`, ordinary decidable non-accept. Neither is `OutOfGas`/`Trap`, neither blocks goal decidability, and neither is a catch of resource failure. By contrast, `OutOfGas`, every `Trap` kind, every profile/limit exhaustion (including `MemoryLimit` during a `REVERT` copy or `RETURNDATASIZE`/`RETURNDATACOPY` bounds failure), invalid jump/opcode, and call-depth/stack exhaustion are **sticky execution-wide** failures: no sub-call stipend/forwarding, try/catch, `REVERT` path, status word, or caller continuation can catch, inspect, convert, retry, or turn them into a normal rejection/false/true; the whole invocation aborts immediately with all frame state discarded. `NORMAL-REJECTION` is produced only by an actual `REVERT` executing; it can never be synthesized from sticky failure.
- `AbortedByTime` / host wall-clock cancellation and admission `MemoryUnavailable` are operational aborts outside this semantic outcome set; they yield `UNKNOWN` and MUST NOT appear in a semantic certificate as a semantic outcome or gas count (§8.4), and are distinct from deterministic sticky `OutOfGas`/`Trap`.

### 2.6 Adversarial review attacks (10)

1. **Signed/unsigned confusion:** claim `SDIV(-2^255, -1)` wraps incorrectly or `SREM` sign differs from source semantics; test all sign combinations including `-2^255/-1`, `-2^255%-1`, zero divisor, and compare to trunc-toward-zero reference.
2. **`ADDMOD`/`MULMOD` intermediate truncation:** claim intermediate is only 256 or 257 bits; test `a=b=2^256-1`, modulus near `2^255`, modulus 1, modulus 0, and compare against exact big-int reference.
3. **`EXP` confusion with modular exponentiation:** claim `EXP` should reduce modulo a scalar/field prime or that `EXP` is `MODEXP`; test `0^0=1`, `2^255^2` wrapping `mod 2^256`, huge exponent gas (dynamic byte length), and that field exponentiation is library code.
4. **Unchecked 256-bit offset addition:** claim `offset + length` wraps at 256 bits to a small memory offset and bypasses the memory cap; test offsets near `2^256-1`, `length=0`, `offset=2^256-32`, and ensure mathematical end/cap check traps `MemoryLimit`.
5. **Memory expansion off-by-one/rounding:** claim unaligned 1-byte access at offset 32 expands only 1 word or `MSTORE` at offset 31 needs 2 words; test every boundary offset `0,1,31,32,33`, and exact `C_mem` incremental gas including quadratic term.
6. **Overlapping `MCOPY` corruption:** claim forward byte loop overwrites source before reading; test overlapping `dst<src`, `dst>src`, `dst==src`, `len=0`, and ranges touching the memory cap.
7. **Per-frame memory aliasing/leak:** claim callee can forge a pointer to caller memory or read nonzero initial bytes; test fresh frame zero-init, cross-frame copy-in/copy-out, callee growth not visible to caller, and total live memory accounting on nested frames.
8. **Stack convention ambiguity:** claim operand order differs across opcodes or `DUP`/`SWAP` indexing is off by one; test top-first convention on non-commutative ops (`SUB`, `DIV`, `SHL`, `MSTORE`, `MCOPY`, `RETURN`) and explicit `DUP1/DUP16/SWAP1/SWAP16` boundaries.
9. **Output buffer exclusion from memory cap:** claim a frame near the memory cap can `RETURN` a huge output and OOM the host; test `L + size <= memory_bytes` check, zero-size return with huge offset, and admission reservation.
10. **Outcome/gas-on-trap ambiguity:** claim trap/normal-rejection gas accounting or verdict mapping is underspecified, allowing an OOG path to look like normal rejection/accept/`HOLDS`; test exact `gas_used` on success/normal reject/trap/OOG, sticky traps/OOG mapping to `UNKNOWN` while top-level `Revert` stays decidable non-accept, no refunds, and abort of all frames on callee sticky failure.

### 2.7 Adversarial review attacks: normal-rejection conversion path (10)

1. **Callee OOG/Trap converted to rejection:** claim a callee running out of gas or hitting MemoryLimit/InvalidJump returns status `0`/normal rejection so the caller can turn it into `false` and keep the goal decidable/HOLDS. Require whole-invocation sticky abort before any `CALL` continuation; test OOG at every CALL/return boundary and deep recursion; replay must never observe a status word.
2. **Catch-like lowering of resource failure:** compiled code or an opcode tries to catch callee `OutOfGas`/`Trap` (status branch, revert-on-failure, retry loop, gas stipend/63-64 forwarding). `vm-isa-1` has no such opcode, `CALL` has no stipend argument and never returns on sticky failure; compiler/label rules forbid converting resource failure; add negative tests.
3. **`REVERT` copy trap turned into rejection:** callee `REVERT` with huge/overflowing offset+size or memory cap exceeded during rejection copy; must trap `MemoryLimit` execution-wide (sticky), not return status `0` with truncated/empty bytes. Test boundary sizes, 256-bit offset wrap, and callee frame near cap.
4. **Returndata leak/alias across calls/frames:** caller or callee reads stale rejection bytes from an earlier call, or callee accesses caller's buffer; `CALL` must clear caller buffer, success `RET` clears/sets empty, `REVERT` installs exact bytes, callee initial buffer empty, buffers private and counted in live memory. Test stale reads and nested calls.
5. **`RETURNDATACOPY` out-of-bounds/wrap/zero:** claim bad source offset yields zero-fill or normal rejection; `len>0` with `src+len > returndatasize` must trap `ReturndataOutOfBounds` sticky after base gas; `len=0` must be a true no-op without bounds/expansion/trap; destination overlap/cap checked; test huge `src`/`len` and `src+len` wrap.
6. **Status word / placeholder confusion:** caller treats `nrets` zero placeholders from a returned `REVERT` as successful return values, or assumes `CALL` pushes only `nrets` words; verifier must enforce `-nargs+nrets+1` at every call site and uniform continuation; test `nrets=0,1,2`, status top, correct pop order, and malformed bytecode stack-height rejection.
7. **Top-level/callee `REVERT` role swap:** claim top-level `REVERT` is sticky `UNKNOWN`/Trap, or nested `REVERT` aborts the whole invocation instead of returning status `0` to caller; top-level `Revert` is decidable non-accept, nested `REVERT` returns to caller, caller continuation can propagate declared rejection normally.
8. **Rejection path used to confirm `ATTACK`:** treat a normal declared rejection (top-level or returned status `0`) as attack evidence or as a failure that makes `HOLDS` unknown; a top-level Revert cannot satisfy the required-success invocation rule of an `ATTACK` certificate; negative/malformed-input obligations may expect it.
9. **Resource-limit trap during protocol rejection:** a verify/helper path intended as normal rejection exhausts gas/stack/memory before reaching `REVERT`; result is sticky `UNKNOWN`, never a normal rejection/HOLDS; test near-limit malformed inputs and ensure no threshold silently reclassifies OOG as reject.
10. **Verifier/VM/compiler differential conversion bug:** verifier accepts a call site assuming one return layout while VM/compiler emits another, or VM resumes caller after sticky failure in an edge path; differential corpus/fuzz must cover CALL/RET/REVERT/RETURNDATA combinations, gas/trap kinds, and assert no path exists from `OutOfGas`/`Trap` to `Revert`/`Success`/`status=0`.

---

## 3. Bytecode format, control flow, calls, and code-size limits

### 3.1 Canonical bytecode container

A bytecode artifact is a single canonical byte string with big-endian fixed-width fields and no trailing bytes:

```
Offset  Size  Field
0       4     magic = 0x4D 0x42 0x56 0x4D ("MBVM")
4       2     isa_version = 0x0001 (u16 big-endian)
6       2     flags = 0x0000 (reserved; any set bit rejected)
8       4     gas_schedule_id = 0x00000001 ("mb-vm-gas-v1"; unknown IDs rejected)
12      4     code_len (u32, bytes in code section; 1 <= code_len <= MAX_CODE_BYTES)
16      4     func_count (u32; 1 <= func_count <= MAX_FUNC_COUNT)
20      4     reserved = 0x00000000
24      16*func_count  function table (entries sorted by strictly increasing entry_pc)
24+16*func_count  code_len  code bytes
```

Function-table entry (16 bytes, big-endian):

```
Offset  Size  Field
0       4     entry_pc (u32; must be 0 for function 0; strictly increasing)
4       2     nargs (u16; 0..=65535, must also be <= profile.stack_words_per_frame)
6       2     nrets (u16; 0..=65535, must also be <= profile.stack_words_per_frame)
8       4     declared_max_stack (u32; must equal verifier-computed maximum stack height for this function and be <= profile.stack_words_per_frame)
12      4     reserved = 0x00000000
```

Canonical requirements and limits (all unmeasured defaults to refine after final MILK-15/conformance calibration):

- `MAX_CODE_BYTES = 16,777,216` (16 MiB).
- `MAX_FUNC_COUNT = 65,536`.
- `MAX_ARTIFACT_BYTES = 33,554,432` (32 MiB; with the code/function limits above the artifact is at most `24 + 16*65536 + 16MiB < 18 MiB`, so this is a defensive outer bound).
- Function 0 MUST start at `entry_pc = 0`; all `entry_pc` values MUST be strictly increasing, point to an instruction boundary, and lie in `[0, code_len)`. Function regions are `[entry_pc_i, entry_pc_{i+1})`, with the last region ending at `code_len`. There is no unreferenced prefix/suffix code.
- `nargs` and `nrets` are part of the artifact's declared signature; the verifier enforces them against stack analysis and call sites. Artifact manifests additionally bind function indices to source/interface symbols and content hashes (§8).
- There is no separate data section, no writable code, no code-copy opcode, and no symbol table in the executable container. Large constants are materialized by `PUSH` instructions or initialized into frame memory by ordinary stores; debug metadata, if any, lives outside the executable bytes and is not semantically trusted.

### 3.2 Instruction encoding and boundaries

- Every instruction begins at a byte offset in `[0, code_len)`. The verifier linearly decodes the code section from offset 0 using the opcode table lengths: `PUSH1..PUSH32` occupy `1+n` bytes; `JUMP`, `JUMPI`, `CALL` occupy 5 bytes (`opcode` + `u32` target big-endian immediate); `TRAP` occupies 2 bytes (`opcode` + `u8` reason); every other valid instruction occupies 1 byte.
- Immediates are part of the instruction: the immediate bytes of `PUSHn`, `JUMP`, `JUMPI`, `CALL`, and `TRAP` are **not** instruction boundaries and MUST NOT be jump or function-entry targets. A truncated instruction (for example `PUSH4` with fewer than 4 following bytes, or `JUMP` with fewer than 4 immediate bytes) is rejected by the verifier. There is no implicit zero padding and no NOP byte; a trailing `STOP` is a real instruction.
- An opcode byte not assigned in §4 (including `0x5A GAS`, all EVM state/environment/log/crypto/selfdestruct slots, and all reserved ranges) is invalid: the verifier MUST reject the artifact. If malformed/unverified bytecode is somehow executed, it traps `InvalidOpcode` at that `pc`.

### 3.3 Control-flow and jump validation

- `JUMP imm32` and `JUMPI imm32` encode an absolute byte offset `target` into the code section (`0 <= target < code_len`). The target MUST:
  1. be inside the **same function region** as the jump instruction (no cross-function jumps),
  2. be an instruction boundary (not inside any `PUSH`/immediate), and
  3. point to an opcode byte equal to `JUMPDEST`.
  Failure of any condition is a verifier rejection. A runtime defensive `InvalidJump` trap exists if an unverified artifact is executed.
- `JUMP` transfers unconditionally to `target`. `JUMPI` pops `condition` (top); if `condition != 0` transfers to `target`, otherwise falls through to the next instruction (`pc + 5`).
- Function regions are contiguous instruction streams. Control flow MUST NOT fall through past the end of a function region (into the next function or past `code_len`): every possible fallthrough path must end in a terminal instruction (`STOP`, `RETURN`, `REVERT`, `TRAP`, `RET`) or a jump within the region. The verifier's CFG reachability and stack analysis enforce this.
- There is no `PC`, no `JUMPDEST` opcode effect other than marking a valid target (it is a no-op when executed), no computed jump, and no way to jump into another function's body. Internal calls use `CALL imm32` with a `u32` function-table index, not code offsets.

### 3.4 Calls and returns

- `CALL imm32` takes a function index `idx` (`0 <= idx < func_count`); the verifier rejects out-of-range indices. It pops the callee's declared `nargs` words, clears the caller's `returndata` buffer, creates a new frame at depth+1 with those words as its initial stack (order per §2.2), empty `returndata` buffer, sets the callee's `pc` to `entry_pc[idx]`, and starts with fresh zero-initialized linear memory. There is no gas stipend/forwarding argument and no value transfer: all frames share the single invocation gas counter, and no instruction can catch a callee `OutOfGas`/`Trap`.
- Static caller stack effect for `CALL idx` is always `-nargs + nrets + 1` (nret words plus status word on top), whether the callee returns via `RET` or `REVERT`.
- **`RET` (success return to caller):** the callee stack MUST contain exactly its declared `nrets` words (static rule §7.5; a wrong-height `RET` in verified code is impossible, and unverified execution defensively traps `InvalidReturn`). The callee frame, its linear memory, and its returndata buffer vanish; its top `nrets` words are pushed onto the caller stack in order, then status word `0x01` is pushed on top; the caller's returndata buffer is empty; caller continues at the instruction after `CALL`.
- **`REVERT` (normal declared rejection; merged North Star §1.2/§1.5/M5):** the current frame copies rejection bytes from its own linear memory (`offset`, `size` per §4.2) and terminates as a normal rejection. If it has a caller, the frame is destroyed and the caller receives `nrets` zero placeholder words followed by status word `0x00` on top; the copied rejection bytes replace the caller's `returndata` buffer (size `size`, bounded by `memory_bytes` and counted in total live memory §2.4); the caller continues at the instruction after `CALL`. The caller can therefore observe exactly: status word `0` (top), `nrets` zero words beneath it, and the rejection bytes through `RETURNDATASIZE`/`RETURNDATACOPY` (§4.2); it may then return its own declared rejection or take any ordinary compiled decision. A callee `REVERT` does **not** abort the invocation. If `REVERT` executes in the top-level frame, it yields outcome `Revert { output }` (ordinary decidable non-accept, §2.5).
- **No catch of sticky failure:** an `OutOfGas` or any `Trap` in a callee (including `MemoryLimit` while expanding/copying a `REVERT` rejection, `ReturndataOutOfBounds` in `RETURNDATACOPY`, or `InvalidReturn`) never returns to the caller, never produces status `0`/placeholders/returndata, and aborts the entire invocation with all frames discarded. There is no try/catch, `REVERT`-on-failure, retry, gas stipend/63-64 forwarding, or status conversion for sticky failure; only an actually executing `REVERT` produces a normal rejection. A top-level `REVERT` cannot be used as a successful `ATTACK` certificate invocation (§9).
- `RETURNDATASIZE` pops nothing and pushes the byte length of the current frame's `returndata` buffer (0 initially and after `CALL` start/successful `RET`). `RETURNDATACOPY` copies bytes from that buffer into the frame's linear memory with bounds checking (§4.2); these reads are local call-protocol state, not ambient IO.
- A function may recursively call itself or mutually recurse; there is no static acyclicity requirement. Runtime `call_depth` and global gas meter bound recursion. The top-level entry function is selected by the manifest/host; if it executes `RET`, that is a normal top-level `Success { output: [] }` (no caller to receive return words; top-level function SHOULD declare `nrets = 0`, and verifier requires top-level entry selected by a manifest to have `nrets = 0`; library callable functions may have any `nrets` bounded by profile stack).
- `STOP` terminates the whole invocation successfully with empty output, even inside a callee (it does not return to caller). `RETURN` (success output), top-level `RET`, and `TRAP` likewise terminate the whole invocation. `REVERT` terminates the current frame normally—returning a declared rejection to its caller when nested, or producing top-level `Revert { output }` when top-level. Only `RET` and nested `REVERT` return control to the immediate caller.

### 3.5 Code-size and artifact limits

- The verifier rejects artifacts exceeding `MAX_CODE_BYTES`, `MAX_FUNC_COUNT`, `MAX_ARTIFACT_BYTES`, `nargs/nrets > 65535`, unrepresentable field values, nonzero reserved/flags, unknown `isa_version`/`gas_schedule_id`, or function-table/code-length mismatch.
- Code-size limits are verifier/core constants, not resource-profile parameters in v1; they bound preprocessing/verification work and prevent code-size DoS. Changing them requires a new ISA version/verifier version. A future version may make them profile fields, but v1 records the constants in every verifier/compiler identity.
- Bytecode verification itself MUST be bounded by these limits and MUST reject before execution; an artifact failing any check never runs. Code-size limits are unmeasured defaults (§11).

### 3.6 Adversarial review attacks (10)

1. **Jump into push immediate / data execution:** craft `JUMP` to a byte inside a `PUSH32` immediate that happens to equal `JUMPDEST`; verifier must reject because target is not an instruction boundary. Test all instruction-length encodings and truncated pushes.
2. **Cross-function jump/entry overlap:** craft function 0 jumping into function 1's body at a valid `JUMPDEST` with matching stack; verifier must reject cross-region targets. Also test duplicate/unsorted `entry_pc` and nonzero-prefix code.
3. **Fallthrough past region end:** remove terminal instruction and let PC walk into next function or `code_len`; verifier must reject fallthrough out of region, including last byte not terminal.
4. **Reserved opcode smuggling / mnemonic collision:** place `0x5A` (reserved `GAS`) or actually unassigned bytes (e.g. `0x1A`, `0x20`, `0x30`, `0x58`, `0x5C`, `0xA0`, `0xF2`, `0xFF`) in reachable/unreachable code; verifier must reject all, including unreachable instructions, and runtime traps defensively. Negative vectors MUST NOT use EVM mnemonics whose slots are valid here (`0x54` is `MLOAD8`, `0x55` is `MEXPAND`, `0x3D`/`0x3E` are `RETURNDATASIZE`/`RETURNDATACOPY`); EVM `CALLDATALOAD`/`SLOAD` names at `0x54`/`0x55` are not reject vectors for this ISA.
5. **Header/table lies:** craft nonzero flags/reserved fields, unknown `gas_schedule_id`, trailing bytes, `code_len` mismatch, huge `func_count`, `declared_max_stack` smaller than computed, or `nargs/nrets` > profile stack; verifier must reject before allocating unbounded memory.
6. **Top-level return confusion:** claim top-level `RET` can leak stack words or behave differently from `RETURN`; verifier rejects manifest top-level entry with `nrets != 0`, and runtime top-level `RET` yields `Success { output: [] }` only after stack height check.
7. **Call target/signature mismatch:** claim `CALL` index points outside function table or caller/callee argument counts disagree; verifier validates index and stack heights using callee metadata; runtime traps `InvalidCallTarget` defensively.
8. **Code-size DoS/overflow:** claim `MAX_CODE_BYTES`/`func_count` arithmetic overflows u32 or verifier allocates before size check; test exact boundary sizes, table-size overflow, artifact outer bound, and pre-execution rejection.
9. **Truncated immediate/instruction:** test EOF immediately after `PUSH32`, `JUMP` immediate missing 1–3 bytes, `TRAP` without reason byte; verifier must reject and never read out of bounds.
10. **Non-canonical encoding/caching confusion:** same semantics with different bytecode bytes or padding could bypass hash/cache equality; verifier rejects trailing bytes/flags/reserved, and artifact identity hashes the exact bytes plus compiler/verifier/schedule versions (§8).

---

## 4. Opcode semantics

### 4.1 Conventions and common rules

- **Stack effect notation:** `[pops, pushes]`; e.g. `[-2, +1]` pops 2 words and pushes 1. `DUPn`/`SWAPn` require listed minimum height. Operand order is top-first per §2.2.
- **Gas column:** class symbols refer to §5.1; `memexp(...)` is the incremental memory expansion gas defined in §5.1; `3*ceil(len/32)` is copy gas (`G_copy_word = 3`).
- **Common traps applying to every instruction** (not repeated in each row): `OutOfGas` when remaining gas is less than required gas; defensive `StackUnderflow`/`StackOverflow` if runtime stack pre/post-conditions fail (verified code cannot hit these); defensive `InvalidOpcode` only for unverified bytes. Specific rows list additional traps beyond these.
- **Exact step order** (normative, see §5.2): (0) defensive stack-height precondition check; (1) if remaining gas < base cost, `OutOfGas`; deduct base; (2) check row-specific limit/structural preconditions (`CallDepth`, `MemoryLimit`, `InvalidCallTarget`, `InvalidJump`, `ReturndataOutOfBounds`) -> sticky `Trap` with base charged; (3) compute dynamic gas (EXP/bytes, memory expansion, copy words); if remaining < dynamic gas -> `OutOfGas`; deduct dynamic; (4) check stack post-height/total-live-memory/limits that depend on push/memory growth/returndata installation -> sticky `Trap` if exceeded; (5) execute result/state effect. Any sticky trap aborts the whole invocation; no partial effect is observable outside the aborted invocation. Only an actually executing `REVERT` produces a normal declared rejection; it never arises from a sticky failure.
- All arithmetic operations are total (never trap for value reasons), including division/modulus by zero (result 0). Traps are structural/resource only and sticky: `StackUnderflow`, `StackOverflow`, `CallDepth`, `MemoryLimit`, `InvalidJump`, `InvalidOpcode`, `InvalidCallTarget`, `InvalidReturn`, `ReturndataOutOfBounds`, `User(reason)`.

### 4.2 Opcode table

#### Stack and control

| Opcode | Mnemonic | Encoding | Stack | Semantics | Gas | Additional traps |
|---|---|---|---|---|---|---|
| `0x00` | `STOP` | 1 | `[]` | Terminal; whole invocation `Success { output: [] }`. | `0` | none |
| `0x50` | `POP` | 1 | `[-1, +0]` | Discard top word. | `2` (`G_base`) | none |
| `0x5B` | `JUMPDEST` | 1 | `[0,0]` | No-op marker; valid jump target. Verifier requires it as target of `JUMP`/`JUMPI`; executing it has no effect. | `1` (`G_jumpdest`) | none |
| `0x5F` | `PUSH0` | 1 | `[0, +1]` | Push `0`. | `2` (`G_base`) | none |
| `0x60..0x7F` | `PUSH1..PUSH32` | `1+n` bytes, `n=1..32` | `[0, +1]` | Read `n` immediate bytes big-endian, zero-extend on the left to 256 bits, push value. | `3` (`G_verylow`) | truncated immediate rejected by verifier |
| `0x80..0x8F` | `DUP1..DUP16` | 1 (`n=1..16`) | `[0, +1]` (requires height `>= n`) | Duplicate the `n`-th word from top (n=1 duplicates top) and push it. | `3` (`G_verylow`) | StackUnderflow if height < n (defensive) |
| `0x90..0x9F` | `SWAP1..SWAP16` | 1 (`n=1..16`) | `[0, 0]` (requires height `>= n+1`) | Exchange top word with the `(n+1)`-th word from top (n=1 swaps top two). | `3` (`G_verylow`) | StackUnderflow if height < n+1 (defensive) |
| `0x56` | `JUMP` | `opcode + u32 target` | `[0,0]` | Set `pc = target`; verifier requires target in same function region, instruction boundary, opcode `JUMPDEST`. | `8` (`G_mid`) | InvalidJump (defensive) |
| `0x57` | `JUMPI` | `opcode + u32 target` | `[-1, 0]` | Pop `cond`; if `cond != 0`, set `pc = target`; else `pc += 5`. Target validation as `JUMP`. | `10` (`G_jumpi`) | InvalidJump (defensive) |
| `0x5A` | `GAS` (reserved) | — | — | **Not executable.** Reserved for EVM familiarity; program-visible gas forbidden (North Star §1.5, §5.4). Verifier rejects; if reached, `InvalidOpcode`. | — | InvalidOpcode |
| `0xF0` | `CALL` | `opcode + u32 func_idx` | `[-nargs, +nrets+1]` (status word on top) | Pop callee `nargs` words, clear caller returndata, create frame at depth+1 with fresh zero memory/empty returndata and `pc=entry_pc[func_idx]`, stack initialized to args; callee runs; normal `RET` pushes `nrets` words then status `1`; normal `REVERT` pushes `nrets` zero placeholders then status `0` and installs caller returndata; sticky `OutOfGas`/`Trap` never returns to caller. Shares invocation gas; no stipend/catch. | `40` (`G_call`) + callee execution | CallDepth if frame count would exceed profile; MemoryLimit if new frame/post-return live memory exceeds cap; InvalidCallTarget (defensive) |
| `0xF1` | `RET` | 1 | terminal (callee height MUST equal `nrets`) | Success return from current frame to immediate caller: pop `nrets` words, push them to caller in order then status `1`; caller returndata empty; continue after caller's `CALL`. Top-level `RET` yields `Success { output: [] }` (entry `nrets=0`). | `5` (`G_low`) | InvalidReturn if height != `nrets` (defensive, sticky) |
| `0xF3` | `RETURN` | 1 | `[-2, 0]` | Pop `offset` (top), `size` (next); if `size=0`, output empty and no memory access/expansion; else expand memory to cover `[offset, offset+size)`, copy `size` bytes to output (binary bytes unchanged), terminate whole invocation `Success { output }` (does not return to caller). | `5` if `size=0`; else `5 + memexp(offset+size) + 3*ceil(size/32)` | MemoryLimit if range/total live/output exceeds cap (sticky) |
| `0xFD` | `REVERT` | 1 | `[-2, 0]` | Normal declared rejection of current frame: pop `offset` (top), `size` (next); if `size=0`, rejection bytes empty/no memory access; else expand memory to cover `[offset, offset+size)` and copy `size` bytes (binary unchanged). Nested: destroy callee frame, push `nrets` zero placeholders then status `0` to caller, install bytes in caller returndata, continue caller after `CALL`. Top-level: outcome `Revert { output }`. No gas refund; cannot catch sticky `OutOfGas`/`Trap`; a trap during copying is sticky. | `5` if `size=0`; else `5 + memexp(offset+size) + 3*ceil(size/32)` | MemoryLimit if range/total live/output/returndata exceeds cap (sticky, not normal rejection) |
| `0x3D` | `RETURNDATASIZE` | 1 | `[0, +1]` | Push byte length of current frame's `returndata` buffer (0 initially, after `CALL`, or after success `RET`; rejection length after returned `REVERT`). Local call state, not ambient IO. | `2` (`G_base`) | none |
| `0x3E` | `RETURNDATACOPY` | 1 | `[-3, 0]` | Pop `dest` (top), `src` (next), `len` (third); if `len=0`, true no-op (ignore offsets; no bounds/expansion); else require exact `src+len <= returndatasize` (else sticky `ReturndataOutOfBounds`), expand frame memory to cover `dest+len` (cap checked combined), copy `len` bytes `returndata[src..src+len]` to `mem[dest..dest+len]`; source buffer is not linear memory. | `3` if `len=0`; else `3 + 3*ceil(len/32) + memexp(dest+len)` | `ReturndataOutOfBounds` (sticky, `len>0` source out of range); `MemoryLimit` (sticky) |
| `0xFE` | `TRAP` | `opcode + u8 reason` | `[0,0]` | Sticky terminal; whole invocation `Trap { kind: User(reason), pc }`; cannot be caught/converted. `reason=0` reserved for generic user trap; 1..255 compiler/user trap codes. | `0` | none (always traps) |

#### Arithmetic (all results mod `2^256` unless stated)

| Opcode | Mnemonic | Stack | Semantics | Gas | Additional traps |
|---|---|---|---|---|---|
| `0x01` | `ADD` | `[-2,+1]` | Pop `a,b`; push `(a+b) mod 2^256`. | `3` (`G_verylow`) | none |
| `0x03` | `SUB` | `[-2,+1]` | Pop `a,b`; push `(a-b) mod 2^256`. | `3` (`G_verylow`) | none |
| `0x02` | `MUL` | `[-2,+1]` | Pop `a,b`; push low 256 bits of `a*b` (`(a*b) mod 2^256`). | `5` (`G_low`) | none |
| `0x0B` | `MULHI` | `[-2,+1]` | Pop `a,b`; push `floor(a*b / 2^256)` (high 256 bits of exact unsigned 512-bit product). | `5` (`G_low`) | none |
| `0x04` | `DIV` | `[-2,+1]` | Pop `a,b`; unsigned integer division; if `b=0` push `0`, else `floor(a/b)`. | `5` (`G_low`) | none |
| `0x06` | `MOD` | `[-2,+1]` | Pop `a,b`; if `b=0` push `0`, else `a mod b` (unsigned remainder). | `5` (`G_low`) | none |
| `0x05` | `SDIV` | `[-2,+1]` | Pop `a,b`; signed two's-complement division truncating toward zero; if `b=0` push `0`; if `a=-2^255` and `b=-1` push bit pattern `-2^255` (`0x80..00`, wrapped mod `2^256`). | `5` (`G_low`) | none |
| `0x07` | `SMOD` | `[-2,+1]` | Pop `a,b`; signed remainder with sign of dividend `a` (truncating toward zero); if `b=0` push `0`; result `a - trunc_div(a,b)*b`. | `5` (`G_low`) | none |
| `0x08` | `ADDMOD` | `[-3,+1]` | Pop `a,b,n`; if `n=0` push `0`, else push `(a+b) mod n` using exact mathematical `a+b` (up to 257 bits). | `8` (`G_mid`) | none |
| `0x09` | `MULMOD` | `[-3,+1]` | Pop `a,b,n`; if `n=0` push `0`, else push `(a*b) mod n` using exact unsigned 512-bit product. | `8` (`G_mid`) | none |
| `0x0A` | `EXP` | `[-2,+1]` | Pop `base` (top), `exp` (next); push `base^exp mod 2^256`; `0^0=1`. | `10 + 50 * byte_len(exp)` (`G_exp_base + G_exp_byte * ceil(bit_length(exp)/8)`, `byte_len(0)=0`) | none |

#### Comparisons and bit operations

| Opcode | Mnemonic | Stack | Semantics | Gas | Additional traps |
|---|---|---|---|---|---|
| `0x10` | `LT` | `[-2,+1]` | Pop `a,b`; push `1` if unsigned `a < b`, else `0`. | `3` (`G_verylow`) | none |
| `0x11` | `GT` | `[-2,+1]` | Pop `a,b`; push `1` if unsigned `a > b`, else `0`. | `3` (`G_verylow`) | none |
| `0x12` | `SLT` | `[-2,+1]` | Pop `a,b`; interpret signed two's-complement; push `1` if `signed(a) < signed(b)`, else `0`. | `3` (`G_verylow`) | none |
| `0x13` | `SGT` | `[-2,+1]` | Pop `a,b`; push `1` if `signed(a) > signed(b)`, else `0`. | `3` (`G_verylow`) | none |
| `0x14` | `EQ` | `[-2,+1]` | Pop `a,b`; push `1` if `a == b`, else `0`. | `3` (`G_verylow`) | none |
| `0x15` | `ISZERO` | `[-1,+1]` | Pop `a`; push `1` if `a == 0`, else `0`. | `3` (`G_verylow`) | none |
| `0x16` | `AND` | `[-2,+1]` | Pop `a,b`; push bitwise `a AND b`. | `3` (`G_verylow`) | none |
| `0x17` | `OR` | `[-2,+1]` | Pop `a,b`; push bitwise `a OR b`. | `3` (`G_verylow`) | none |
| `0x18` | `XOR` | `[-2,+1]` | Pop `a,b`; push bitwise `a XOR b`. | `3` (`G_verylow`) | none |
| `0x19` | `NOT` | `[-1,+1]` | Pop `a`; push bitwise complement `(~a) mod 2^256`. | `3` (`G_verylow`) | none |
| `0x1B` | `SHL` | `[-2,+1]` | Pop `shift` (top), `value` (next); if `shift < 256` push `(value << shift) mod 2^256`, else push `0`. | `3` (`G_verylow`) | none |
| `0x1C` | `SHR` | `[-2,+1]` | Pop `shift` (top), `value` (next); if `shift < 256` push `value >> shift` (logical), else push `0`. | `3` (`G_verylow`) | none |
| `0x1D` | `SAR` | `[-2,+1]` | Pop `shift` (top), `value` (next); if `shift < 256` push `floor(signed(value) / 2^shift) mod 2^256` (sign-fill), else push `2^256-1` if sign bit set else `0`. | `3` (`G_verylow`) | none |
| `0x1E` | `ROL` | `[-2,+1]` | Pop `shift` (top), `value` (next); let `r = shift mod 256` (256-bit rotation; shift>=256 wraps modulo 256); push `((value << r) mod 2^256) OR (value >> ((256-r) mod 256))` with `r=0` giving `value`. | `3` (`G_verylow`) | none |
| `0x1F` | `ROR` | `[-2,+1]` | Pop `shift` (top), `value` (next); let `r = shift mod 256`; push `(value >> r) OR ((value << ((256-r) mod 256)) mod 2^256)` with `r=0` giving `value`. | `3` (`G_verylow`) | none |

#### Memory

All memory ops use big-endian word layout (§2.3). `memexp(E)` is the incremental expansion cost to cover required end offset `E` bytes (rounded to words) from current size, defined in §5.1.

| Opcode | Mnemonic | Stack | Semantics | Gas | Additional traps |
|---|---|---|---|---|---|
| `0x51` | `MLOAD` | `[-1,+1]` | Pop `offset`; expand memory to cover `offset+32`; push 32-byte big-endian word at `mem[offset..offset+32]`. | `3` + `memexp(offset+32)` | MemoryLimit if end/total live exceeds cap |
| `0x52` | `MSTORE` | `[-2,0]` | Pop `offset` (top), `value` (next); expand to cover `offset+32`; write `value` big-endian to `mem[offset..offset+32]`. | `3` + `memexp(offset+32)` | MemoryLimit if end/total live exceeds cap |
| `0x53` | `MSTORE8` | `[-2,0]` | Pop `offset` (top), `value` (next); expand to cover `offset+1`; write `value & 0xFF` to `mem[offset]`. | `3` + `memexp(offset+1)` | MemoryLimit if end/total live exceeds cap |
| `0x54` | `MLOAD8` | `[-1,+1]` | Pop `offset`; expand to cover `offset+1`; push `mem[offset]` zero-extended. | `3` + `memexp(offset+1)` | MemoryLimit if end/total live exceeds cap |
| `0x55` | `MEXPAND` | `[-1,0]` | Pop `size`; if `size > 0`, expand memory to cover `size` bytes (word-rounded), else no change. Does not read/write values. | `3` + `memexp(size)` | MemoryLimit if end/total live exceeds cap |
| `0x5E` | `MCOPY` | `[-3,0]` | Pop `dst` (top), `src` (next), `len` (third); if `len=0` do nothing (ignore offsets; no expansion/copy); else expand to cover both `src+len` and `dst+len` (`memexp(max(src+len,dst+len))` from old size), then `memmove` `len` bytes `src -> dst`. | `3` if `len=0`; else `3 + 3*ceil(len/32) + memexp(max(src+len,dst+len))` | MemoryLimit if either range/total live exceeds cap; truncated offsets/len wrapped in 256-bit rejected by exact check |

### 4.3 Adversarial review attacks (10)

1. **Arithmetic wrap/wide-product identity:** claim `MUL`/`MULHI` lose carry/borrow or `ADDMOD`/`MULMOD` truncate intermediates; test `a=b=2^256-1`, `(MULHI<<256)+MUL = a*b`, `ADDMOD` with 257-bit sum, `MULMOD` with 512-bit product, modulus 0/1/max.
2. **Signed division/remainder edge:** test `SDIV`/`SMOD` on `-2^255`, `-1`, `0`, `1`, `2^255-1`; verify truncation toward zero, sign-of-dividend remainder, overflow `-2^255 / -1`, zero divisor -> 0.
3. **Shift/rotate boundary and signed fill:** test `SHL`/`SHR`/`SAR` at shift `0,1,255,256,257,2^256-1` (saturation vs sign fill) and `ROL`/`ROR` at `0,1,255,256,257,2^256-1` (mod 256) for values with bit 255 set/clear; ensure host shift-width behavior never leaks.
4. **Comparison signedness:** test `LT/GT` unsigned and `SLT/SGT` signed at `0`, `1`, `2^255-1`, `2^255`, `2^256-1`, `-1`; ensure truth values exactly `0`/`1` and order matches two's-complement reference.
5. **EXP semantics/order/gas:** test base/exponent operand order, `0^0=1`, `1^max`, `2^256` -> 0, `base^exp mod 2^256` not modular prime reduction, dynamic gas `10 + 50*byte_len(exp)` with `exp=0/255/256/2^256-1`, OOG before compute.
6. **Memory op operand order/unaligned endianness:** test `MSTORE` offset/value top-first, `MLOAD`/`MSTORE` at offsets `0,1,31,32`, big-endian byte layout, `MSTORE8` low-byte truncation, `MLOAD8` zero extension, and `MEXPAND(0)`/growth without value access.
7. **Memory expansion/cap edge in every memory row:** test `MLOAD/MSTORE/MSTORE8/MLOAD8/MEXPAND/MCOPY` at exact cap boundary, offset `2^256-1` with length 0 vs nonzero, rounding `ceil(bytes/32)`, and ensure no expansion happens when `size=0` or memory already sufficient.
8. **MCOPY operand order/overlap/zero:** test `dst` top, `src` next, `len` third, overlapping both directions, `len=0` with huge offsets, expansion covering both ranges (including `src+len > dst+len`), and copy gas rounding.
9. **CALL/RET frame semantics:** test argument order (arg0 deepest, last top), callee initial stack/memory/returndata zero state, return-word order plus status `1`, callee stack must equal `nrets` at `RET`, caller continuation after `CALL`, stack effect `-nargs+nrets+1`, `STOP` inside callee terminating whole invocation (no caller continuation), and top-level `RET` with `nrets=0`.
10. **REVERT/RETURN/TRAP/returndata semantics:** test top-level `RETURN` success output vs top-level `REVERT` decidable rejection bytes, nested `REVERT` returning `nrets` zeros + status `0` with caller returndata then continuing, `RETURNDATASIZE`/`RETURNDATACOPY` bounds/len=0/overlap, `size=0` no expansion, `TRAP reason` immediate parsing, `STOP` empty output success; sticky Trap/OOG never returns status/returndata and maps to `UNKNOWN`, never `HOLDS`.

---

## 5. Gas schedule and gas introspection

### 5.1 Schedule `mb-vm-gas-v1` (`gas_schedule_id = 1`)

All constants are **unmeasured defaults to be refined** after MILK-15 and the conformance suite. The gas schedule is versioned and identified by `gas_schedule_id` in the bytecode header and artifact identity; an unknown ID is rejected by the verifier. Changing any constant or formula requires a new schedule ID and artifact/verifier identity.

| Symbol | Value | Used by |
|---|---|---|
| `G_zero` | `0` | `STOP`, `TRAP` |
| `G_jumpdest` | `1` | `JUMPDEST` |
| `G_base` | `2` | `POP`, `PUSH0`, `RETURNDATASIZE` |
| `G_verylow` | `3` | `PUSH1..PUSH32`, `DUP1..16`, `SWAP1..16`, `ADD`, `SUB`, `LT`, `GT`, `SLT`, `SGT`, `EQ`, `ISZERO`, `AND`, `OR`, `XOR`, `NOT`, `SHL`, `SHR`, `SAR`, `ROL`, `ROR`, `RETURNDATACOPY` base, plus base cost of memory ops |
| `G_low` | `5` | `MUL`, `MULHI`, `DIV`, `MOD`, `SDIV`, `SMOD`, `RET` |
| `G_mid` | `8` | `ADDMOD`, `MULMOD`, `JUMP` |
| `G_jumpi` | `10` | `JUMPI` |
| `G_exp_base` | `10` | base of `EXP` |
| `G_exp_byte` | `50` | per byte of `EXP` exponent |
| `G_mem_word` | `3` | linear coefficient of `C_mem` |
| `G_mem_quad_div` | `512` | quadratic divisor of `C_mem` |
| `G_copy_word` | `3` | per 32-byte word (rounded up) of copied output/`MCOPY`/`RETURNDATACOPY` |
| `G_call` | `40` | `CALL` |
| `G_return_base` | `5` | base of `RETURN`, `REVERT` |

**Memory expansion gas.** Let `words(bytes) = ceil(bytes / 32)` for `bytes > 0`, and `words(0) = 0`. Define

```
C_mem(w) = G_mem_word * w + floor(w * w / G_mem_quad_div)   # 3*w + floor(w^2 / 512)
memexp(old_bytes -> new_bytes) = C_mem(words(new_bytes)) - C_mem(words(old_bytes))
```

Only growth is charged; once expanded, repeated accesses within current size charge no expansion gas. A memory instruction that requires end offset `E` computes `new_bytes = max(old_bytes, 32 * words(E))`. If `new_bytes` requires total live memory beyond the profile/cap it traps `MemoryLimit` (base gas retained, sticky); otherwise it charges `memexp(old_bytes -> new_bytes)`. For `MCOPY` (when `len > 0`) the required end is `max(src+len, dst+len)`; for `RETURNDATACOPY` (when `len > 0`) it is `dest+len` (the returndata source is a separate buffer, not expanded as linear memory); for `RETURN`/`REVERT` it is `offset+size` (when `size > 0`); for `MEXPAND(size)` it is `size`. `MEXPAND(0)`, `MCOPY` with `len=0`, `RETURNDATACOPY` with `len=0`, and `RETURN`/`REVERT` with `size=0` are true no-ops for memory bounds/expansion with zero expansion and zero copy gas, ignoring their offset operands completely.

**Dynamic `EXP` gas.** Let `byte_len(exp) = 0` if `exp = 0`, else `ceil(bit_length(exp) / 8)` for the unsigned 256-bit exponent. `EXP` costs `G_exp_base + G_exp_byte * byte_len(exp)` (10 + 50 × bytes), charged before computing the result. `EXP` is `base^exp mod 2^256`; it is not modular exponentiation (`MODEXP`).

**Copy gas.** `copy_gas(len) = G_copy_word * ceil(len / 32)`, with `copy_gas(0) = 0`. It applies to `MCOPY`, `RETURN`, `REVERT`, and `RETURNDATACOPY`. `RETURN`/`REVERT` cost `G_return_base + memexp(offset+size) + copy_gas(size)` when `size > 0`, and exactly `G_return_base` when `size = 0`. `MCOPY` costs `G_verylow` when `len=0`, else `G_verylow + copy_gas(len) + memexp(max(src+len,dst+len))`. `RETURNDATACOPY` costs `G_verylow` when `len=0`, else `G_verylow + copy_gas(len) + memexp(dest+len)` after the source-bounds check.

**Gas arithmetic.** Gas is a single non-negative integer counter initialized to `profile.gas_limit` (at most `GAS_ABS_MAX = 2^63 - 1`), shared by all frames of the invocation. All cost computations are exact mathematical integers using checked arithmetic; if a computed cost exceeds the representable range or remaining gas, the outcome is `OutOfGas` (never wrap, never negative, never panic). There are no gas refunds, no gas stipends, no gas forwarding, and no program-set gas limit.

### 5.2 Exact charge/trap ordering per instruction

For verified bytecode, the runtime order MUST be:

0. **Defensive stack check:** verify the required pre-pop height (and `DUPn`/`SWAPn` minimum height). On failure, trap `StackUnderflow` with gas unchanged from prior instructions (this cannot occur for verified bytecode).
1. **Base gas:** compute base cost for the opcode (including any fixed component, e.g. 3 for memory ops, 40 for `CALL`). If `remaining < base`, outcome `OutOfGas` with `gas_used = gas_limit`; otherwise deduct base.
2. **Structural/limit preconditions:** check opcode-specific hard conditions that do not require dynamic gas, in this deterministic precedence order: (a) for `JUMP`/`JUMPI`, target valid and `JUMPDEST` (defensive `InvalidJump`); (b) for `CALL`, function index valid (defensive `InvalidCallTarget`), then depth after call `<= profile.call_depth` (else `CallDepth`), then new frame's overhead + `nargs*32` and caller stack after return (`height - nargs + nrets + 1`) within per-frame/total memory caps (else `StackOverflow`/`MemoryLimit`); (c) for memory ops/`RETURN`/`REVERT`, when `size`/`len > 0` exact `offset+len` without 256-bit wrap and required new memory size within profile total live memory and representability, then for `RETURN`/`REVERT` temporary output size (or, for nested `REVERT`, new caller returndata size with callee frame removed) within total live cap (else sticky `MemoryLimit`); for `RETURNDATACOPY` when `len > 0`, exact `src+len <= returndatasize` (else sticky `ReturndataOutOfBounds`) before destination memory check; (d) for `RET`, callee stack height equals `nrets` (defensive sticky `InvalidReturn`); (e) for any instruction that grows the operand stack (`PUSH*`, `DUP*`, arithmetic/bit/memory-producing ops, `RETURNDATASIZE`, or a normal return installing `nrets+1` words), per-frame height after push `<= profile.stack_words_per_frame` (else `StackOverflow`), then total live memory including `32*(height_after)`, any expanded memory, any installed returndata bytes, and any new frame fits the profile cap (else `MemoryLimit`). A trap here records `gas_used` including the base gas just charged and is sticky. All total-live-memory checks in (b), (c), and (e) are evaluated on the combined post-instruction state (post-push stack height, expanded memory size, returndata buffer bytes, new frame if `CALL`, and output temporary if `RETURN`/`REVERT`), so an instruction that grows both stack and memory cannot pass each check separately and exceed the cap combined.
3. **Dynamic gas:** compute EXP byte cost / memory expansion gas / copy gas as applicable. If `remaining < dynamic`, outcome `OutOfGas` (sticky) with `gas_used = gas_limit`; otherwise deduct dynamic.
4. **Post-growth checks / state commit:** update stack, memory size/content, gas, `pc`, or frame state atomically. If a later defensive check fails (should be impossible after step 2), sticky trap with gas charged through step 3.
5. **Terminal/frame transition:** terminal opcodes produce the defined outcome: `STOP`/`RETURN`/top-level `RET` => `Success`; top-level `REVERT` => normal rejection `Revert { output }`; `TRAP` => sticky `Trap(User(reason))`; nested `RET` => destroy frame, push `nrets` words + status `1`, clear caller returndata, continue after caller `CALL`; nested `REVERT` => copy rejection bytes, destroy frame, install caller returndata and push `nrets` zeros + status `0`, continue after caller `CALL`; `CALL` creates the new frame and continues at `entry_pc[idx]`. Sticky `OutOfGas`/`Trap` in any frame abort the whole invocation with no caller continuation, status word, or returndata.

`gas_used` is always `gas_limit - remaining` for `Success`, `Revert`, and `Trap`. For `OutOfGas`, all remaining gas is consumed and `gas_used = gas_limit`. Gas is charged for the trapping instruction's base (and dynamic gas only if the trap occurs after step 3; by construction memory-limit traps occur at step 2 before dynamic gas). There is no refund on `Revert` or trap.

### 5.3 Per-opcode gas summary

The per-row gas column in §4.2 plus §5.1 is authoritative. In condensed form:

- **Zero/cheap:** `STOP` 0; `TRAP` 0; `JUMPDEST` 1; `POP`/`PUSH0` 2; all other stack/bit/compare/shift/rotate/add/sub/logical ops 3; `JUMP` 8; `JUMPI` 10.
- **Arithmetic:** `MUL`/`MULHI`/`DIV`/`MOD`/`SDIV`/`SMOD` 5; `ADDMOD`/`MULMOD` 8; `EXP` `10 + 50*byte_len(exp)`.
- **Memory:** `MLOAD`/`MSTORE`/`MSTORE8`/`MLOAD8`/`MEXPAND` `3 + memexp(...)`; `MCOPY` `3` when `len=0`, else `3 + copy_gas(len) + memexp(max(src+len,dst+len))`; `RETURNDATACOPY` `3` when `len=0`, else `3 + copy_gas(len) + memexp(dest+len)` (plus source-bounds trap for `len>0`); `RETURNDATASIZE` `2`.
- **Calls/returns:** `CALL` `40` plus callee execution from the same counter; `RET` 5; `RETURN`/`REVERT` `5` when `size=0`, else `5 + memexp(offset+size) + copy_gas(size)`.

### 5.4 Gas introspection (host-only; no program-visible gas)

- **No opcode returns gas, remaining gas, gas price, or any charge counter.** Opcode `0x5A` (`GAS`), EVM's `GASPRICE`/`BASEFEE`/`GASLIMIT` equivalents, and any other metering-introspection slot do not exist; `0x5A` is reserved and rejected by the verifier (§3.2, §7). `MLOAD`/`MLOAD8` can only read frame linear memory, never the gas counter or host state.
- **Host/verifier introspection:** the host and verdict/report layer record `gas_limit`, `gas_used`, outcome, trap kind/`pc`, and optionally a host-side per-instruction diagnostic trace. These are metering/reporting outputs outside program semantics: they MUST NOT be readable or writable by bytecode, MUST NOT change output, gas_used, trap classification, or profile admission, and a diagnostic trace is not required for certificate replay validity beyond the semantic fields defined in §9.
- **Why:** this implements North Star §1.5 ("Library code cannot read gas/remaining budget or any charge counter ... prevents fuel-dependent branching/non-monotonic verdicts/covert channels"). Gas-dependent program behavior is rejected at the source/label layer (secret-tainted or fuel-dependent branching) or absent because the value is unavailable; the verifier rejection of `0x5A` makes the property structural, not a compiler convention.
- **Mapping to verdicts:** `OutOfGas`, `Trap`, or a profile-limit refusal is sticky `UNKNOWN` (non-accept) at the verdict layer and blocks `HOLDS`. A top-level `Revert` is normal declared rejection, an ordinary decidable non-accept that does not make the goal `UNKNOWN` by itself and can satisfy expected malformed-input/tamper rejection obligations; it cannot confirm an `ATTACK`. An `ATTACK` certificate whose required replay invocation does not return `Success` is rejected (§9), including a top-level `Revert`. A gas value printed in a report is labelled model-relative/empirical context, not a proof claim.

### 5.5 Adversarial review attacks (10)

1. **EXP undercharging:** use exponent with 1 vs 256 vs `2^256-1` bits; verify `byte_len` formula, charge before compute, OOG before result, and `0^0` gas 10.
2. **Gas arithmetic overflow:** pass huge `gas_limit`/costs or many frames so `remaining - cost` underflows/overflows; verify u64/checked bounds, `OutOfGas` at `GAS_ABS_MAX`, no wrapping to cheap cost.
3. **Quadratic memory formula error:** compare `3w + floor(w²/512)` incremental gas across word boundaries (31/32/33 bytes, 512+ words, 1M words), ensure floor is applied mathematically and only on growth, no double charge.
4. **Zero-length copy/return expansion bug:** test `size=0`/`len=0` with `offset=2^256-1` or `2^255` for `MCOPY`, `RETURN`, `REVERT`, `RETURNDATACOPY` — must not expand/trap on offset, must charge only base; test `RETURNDATACOPY len=0` also skips source bounds check.
5. **Copy gas rounding:** test `len=0,1,31,32,33,64` and unaligned ranges for `MCOPY`/`RETURN`/`REVERT`; ensure `ceil(len/32)` and copy gas charged after cap checks.
6. **Trap-vs-OOG ordering/gas_used:** craft memory-cap trap with exactly enough base but not expansion gas, or `CallDepth` with low remaining gas; verify step ordering, `gas_used` for Trap vs full `gas_limit` for OOG, and no dynamic charge when trap occurs at step 2.
7. **CALL gas-sharing exploit:** claim callee has separate/reset gas or caller can continue after callee OOG; verify single counter across frames, no refunds, callee OOG aborts entire invocation with `gas_used=gas_limit`.
8. **Gas introspection covert channel:** attempt `0x5A GAS`, memory-mapped gas, host trace mutation, or gas-dependent branch; verifier rejects `0x5A`, host metering not addressable, and labels reject gas-dependent branching; test `0x5A` in reachable and unreachable code rejected.
9. **Host trace side-channel affecting verdict:** run with/without diagnostic tracing and compare outputs, gas_used, traps, and certificate replay; tracing must be observationally neutral, and a trace cannot substitute for re-execution.
10. **OOG boundary off-by-one:** test `remaining == base`, `remaining == base + dynamic`, `remaining == cost - 1` for every cost class; equality succeeds, one less is `OutOfGas` with full gas consumed, and verdict maps to `UNKNOWN`.

---

## 6. Resource profiles and hard ceilings

### 6.1 Profile record

A **resource profile record** is the canonical identity of the execution limits and MUST be present in every report, verdict, and certificate. It contains:

```
profile_version = 1
name                  # "default", "researcher", or "custom" (plus base_profile for overrides)
base_profile          # "default" | "researcher" | "custom" | null
stack_words_per_frame # positive integer, operand-stack words per call frame
call_depth            # positive integer, maximum live call frames including top-level
memory_bytes          # positive integer, maximum total live memory in bytes
gas_limit             # positive integer, invocation gas quota
gas_schedule_id       # 1 ("mb-vm-gas-v1")
hard_cap_override     # boolean; true only with explicit recorded host-operator --allow-over-hard-cap
overridden_caps       # list of cap names exceeded when hard_cap_override is true
```

The record also implicitly carries the verifier constants `MAX_CODE_BYTES`, `MAX_FUNC_COUNT`, `MAX_ARTIFACT_BYTES` and VM/verifier version in artifact identity (§8). Profile limits are parameters, not constants in the VM; the hard ceilings in §6.3 are enforced by the trusted core/admission regardless of profile name.

### 6.2 Named profiles and CLI selection

Built-in profiles (all limits except hard ceilings are **unmeasured defaults to be refined**, especially after MILK-15 high-water measurements):

| Profile | `stack_words_per_frame` | `call_depth` | `memory_bytes` | `gas_limit` |
|---|---|---|---|---|
| `default` | `1,024` words (32 KiB) | `256` live frames | `67,108,864` (64 MiB) | `DEFAULT_GAS_LIMIT = 10,000,000,000` (10^10) unless host `--gas <n>` is supplied; effective value recorded |
| `researcher` | `65,536` words (2 MiB) | `2,048` live frames | `4,294,967,296` (4 GiB) | host-supplied `--gas <n>` (if omitted, `DEFAULT_GAS_LIMIT` recorded) |

- `DEFAULT_GAS_LIMIT` is recalibrated from the earlier 10^7 placeholder against MILK-15 measurements and remains an **unmeasured default pending final calibration**: one spike Keccak-f permutation emits ≈216k VM instructions, on the order of 10^6 gas under this schedule, so 10^7 would allow only roughly ten permutations; 10^10 allows on the order of 10^4 permutations or small curve proofs on the spike, while a full ~2×10^6-hash-call signing workload is estimated around 10^12 gas and needs a host-chosen researcher gas quota. No workload is asserted to complete under the default without measurement.
- Researchers MAY select a named profile and override individual limits, e.g. `--profile researcher --stack 65536 --call-depth 2048 --mem 4GiB --gas <n>`. Overrides produce a `custom` effective record with `base_profile` naming the base and the effective fields above; the command-line override values are themselves recorded. `--mem`/`--stack`/`--call-depth`/`--gas` accept exact integer limits with explicit byte/word units; ambiguous or overflowing values are rejected before execution.
- A profile is valid only if all four limits are positive integers within representable bounds and no hard ceiling is exceeded unless `hard_cap_override` is true (§6.3). The verifier uses `stack_words_per_frame` for static stack bounds; the VM uses all limits at runtime.
- A profile change (`stack_words_per_frame`, `call_depth`, `memory_bytes`, `gas_limit`, or `gas_schedule_id`) changes the conditional semantics/observations; runs under differing profiles are **not comparable**, and a certificate replay with a different profile record MUST reject the certificate or yield `UNKNOWN` (§9).

### 6.3 Hard ceilings and `--allow-over-hard-cap`

The core MUST enforce these hard ceilings for every execution unless an explicit host-operator flag `--allow-over-hard-cap` is given and recorded:

| Ceiling | Hard default value | Rationale |
|---|---|---|
| `stack_words_per_frame` | `1,048,576` words (`2^20`, 32 MiB per frame) | North Star §1.5 hard ceiling |
| `call_depth` | `65,536` live frames (`2^16`) | North Star §1.5 hard ceiling |
| `memory_bytes` (total live) | `4,294,967,296` bytes (4 GiB) | North Star §1.5 hard ceiling |
| `gas_limit` | `9,223,372,036,854,775,807` (`2^63 - 1`) | Absolute representability/semantic gas ceiling; a profile or `--gas` above this is always refused, even with override (no wraparound) |

- Without `--allow-over-hard-cap`, a request exceeding any of the first three ceilings is refused **before verification/execution** (no silent clamping, no partial run, no `HOLDS`). The refusal is reported as an admission/usage error or `UNKNOWN` as appropriate; it is never an accept.
- `--allow-over-hard-cap` is a host-operator flag only. When set, the effective profile record MUST set `hard_cap_override = true` and list `overridden_caps`; the flag and effective limits MUST be printed in the report/verdict and recorded in every certificate. The host admission check (§6.5) still runs; the flag is not a bypass of admission or representability limits. Replay MUST require the same recorded override and profile; if the replay host does not permit/record it, the certificate is rejected or yields `UNKNOWN`.
- The core/verifier MUST enforce ceilings independently of compiler/CLI validation: compile-time/CLI validation is convenience; runtime checks on stack/call/memory/gas remain authoritative. `--allow-over-hard-cap` cannot disable runtime limit checks; it only raises the configured profile ceilings above the hard defaults up to representability/admission bounds.

### 6.4 Exceeding a limit during execution

- Operand stack exceeds `stack_words_per_frame` or total live memory exceeds `memory_bytes`/hard ceiling: `Trap(StackOverflow)` or `Trap(MemoryLimit)`.
- Call would create more than `call_depth` live frames: `Trap(CallDepth)`.
- Any gas charge exceeds remaining gas: `OutOfGas` (all gas consumed).
- Every limit exhaustion/trap/OOG here is sticky execution-wide and maps to non-accept/`UNKNOWN` at the verdict layer, never `HOLDS`; an `ATTACK` certificate requiring that run is rejected. A normal `REVERT` is not a limit exhaustion: top-level `Revert` is a decidable non-accept, nested `REVERT` returns status `0` to its caller; only an actual `REVERT` produces it, and a limit trap during `REVERT` copying remains sticky `UNKNOWN`. There is no heuristic "could affect goal" filter (North Star §1.2).
- Static verifier rejection for a profile (e.g., code's required stack depth exceeds `stack_words_per_frame`) rejects the artifact before execution; treating it as an inconclusive `UNKNOWN` is acceptable for verdict mapping, but it must never execute or produce `HOLDS`.

### 6.5 Host admission, in-memory and `--paged` modes

- **In-memory mode (default):** before starting an invocation, the host MUST check that the effective profile's `memory_bytes` plus bounded VM/artifact/host overhead fits available committed memory. If it does not fit, the run is refused **before execution** as `Unknown { reason: MemoryUnavailable }`; the host MUST NOT start partial execution and MUST NOT rely on the OS OOM killer. The admission check uses the profile's logical reservation (`memory_bytes`), the artifact/verification memory (bounded by code-size limits), and a recorded host overhead constant (unmeasured default).
- **Paged mode (`--paged`):** explicitly requested by the host operator. Logical linear memory and gas accounting are unchanged and deterministic; disk page I/O affects only wall clock. Admission checks named budgets instead of requiring the whole linear memory to be resident: `PAGED_RESIDENT_BYTES` (unmeasured default 256 MiB) and `PAGED_DISK_BYTES` (unmeasured default 8 GiB). If the profile cannot fit within these budgets, refuse before execution as `Unknown { reason: MemoryUnavailable }` (diagnostic names the paged budget). Any page I/O failure or `AbortedByTime` yields `UNKNOWN`; no page fault, cache state, or swap behavior may change outputs, gas, traps, or certificate replay. Paged mode is an operational option, never a semantic distinction in certificates except that replay must use the same profile; the certificate records logical profile limits, not host page state.
- **Output/result buffer:** included in the profile memory bound via the temporary-live-memory rule (§2.4); host admission reserves for it within `memory_bytes`, so no extra unbounded allocation occurs on `RETURN`/`REVERT`.

### 6.6 Adversarial review attacks (10)

1. **Stack-limit verifier bypass:** compile code whose static stack is 1025 under `default` (1024) using a branch/push or dynamic-looking sequence; verifier must compute exact max stack per function and reject, and runtime must trap if unverified bytecode exceeds profile.
2. **Profile override unrecorded:** use `--stack`/`--mem`/`--call-depth`/`--gas` to raise limits and check that every report/verdict/certificate records effective limits and `base_profile`; any default assumption discarded on override must not leak into replay.
3. **Hard-cap bypass without flag:** request `--mem 4GiB`+1, `--stack 2^20+1`, or `--call-depth 2^16+1`; must refuse pre-execution unless `--allow-over-hard-cap` is recorded, and check `gas_limit > 2^63-1` always refused.
4. **Memory cap accounting hole:** test many frames, stack growth/shrink reuse, frame overhead, linear memory + output buffer, and `total live` check at exact `memory_bytes` boundary; cap must be sum of all terms, not per-frame only.
5. **Call-depth off-by-one/recursion:** test depth 1, 2, `call_depth-1`, `call_depth`, `call_depth+1` with recursive/mutual calls; top-level counts as frame 1 and over-depth traps `CallDepth` with deterministic gas.
6. **Admission TOCTOU/OOM:** request a profile larger than available committed memory in in-memory mode; host must refuse before starting as `Unknown { reason: MemoryUnavailable }`, not start and get OOM-killed or report `HOLDS`.
7. **Paged-mode semantic drift:** run identical artifact/inputs in-memory and `--paged` with constrained resident/disk budgets, inject page I/O failure/timeout; outputs/gas/traps must match on success and failure must map to `UNKNOWN`, never accept.
8. **Paged admission scope confusion:** claim `--paged` bypasses in-memory admission without checking resident/disk budgets; test budget refusal before execution and recording of named budgets.
9. **Profile/client mismatch replay:** replay a certificate under a profile with different stack/call/mem/gas/schedule or without recorded override; verifier must reject or yield `UNKNOWN`, never accept under substitute limits.
10. **Limit exhaustion mapped to success/normal rejection/HOLDS:** force every limit boundary (stack, call, memory, returndata, gas) and verify outcome is sticky Trap/OutOfGas -> non-accept/`UNKNOWN`, never normal `Revert`/status `0`/accept, never `HOLDS`; verify certificate requiring success is rejected, while a genuine top-level `Revert` stays decidable non-accept.

---

## 7. Bytecode verifier

### 7.1 Verifier inputs and trusted output

The verifier is part of the trusted core. Inputs: artifact bytes, `vm-isa-1` Ops/verifier version, selected resource profile (at least `stack_words_per_frame`), gas schedule id (from header), and artifact manifest/identity where applicable. Output: either `Reject(reason)` (no execution) or `Verified { functions, computed_max_stack per function, entrypoints, artifact_hash, verifier_version, profile_stack_limit, gas_schedule_id }`.

Verification MUST terminate within bounds derived from `MAX_ARTIFACT_BYTES`/`MAX_CODE_BYTES`/`MAX_FUNC_COUNT` and MUST NOT execute any instruction or trust metadata inside the artifact without checking it. Malformed bytecode is always rejected, never run. Verification is deterministic and caching is keyed by artifact hash + verifier version + ISA version + gas schedule ID + effective profile stack limit (or a required-stack invariant if caching across larger stacks, which must be justified).

### 7.2 Format and header rules

1. Reject if artifact length `< 24`, not exact `24 + 16*func_count + code_len`, trailing bytes present, magic mismatch, `isa_version != 1`, `flags != 0`, `gas_schedule_id` unknown, reserved header field nonzero, `code_len == 0` or `> MAX_CODE_BYTES`, `func_count == 0` or `> MAX_FUNC_COUNT`, or artifact `> MAX_ARTIFACT_BYTES`.
2. Each function-table entry: `reserved == 0`; `entry_pc` in `[0, code_len)`; function 0 `entry_pc == 0`; `entry_pc` strictly increasing; `entry_pc` is an instruction boundary (not inside a `PUSH`/immediate); `nargs <= 65535`, `nrets <= 65535`; `nargs <= profile.stack_words_per_frame`, `nrets <= profile.stack_words_per_frame`; `declared_max_stack <= profile.stack_words_per_frame`.
3. Manifest/interface binding (where present): every declared external entrypoint maps to a valid function index; top-level entry selected for protocol/library invocation has `nrets == 0`; no declared capability target is an unknown/host/precompile address. The executable container has no external-call opcode; all calls are internal function indices. (Protocol/controller host dispatch happens outside this VM artifact.)

### 7.3 Linear decode and opcode validity

4. Decode the code section linearly from offset 0 to `code_len` using exact instruction lengths (§3.2), producing the instruction-boundary set and immediate ranges. Reject any truncated `PUSHn`, `JUMP`, `JUMPI`, `CALL`, or `TRAP`; reject if the final byte is in the middle of an instruction.
5. Every opcode byte at an instruction boundary MUST be in the assigned set of §4.2 (including `STOP`, arithmetic, comparison/bit, memory, stack, jumps/JUMPDEST, calls/returns/revert/trap). Reject `0x5A GAS` and every unassigned/reserved/EVM-removed opcode. There is no runtime-only valid opcode.
6. Validate immediates: `PUSHn` has exactly `n` immediate bytes in bounds; `JUMP`/`JUMPI` immediate target rules in §7.4; `CALL` immediate index `< func_count`; `TRAP` immediate present. Immediates MUST NOT be treated as instructions.

### 7.4 Validated jump destinations and no data execution

7. For every `JUMP`/`JUMPI` instruction at `pc`, decode its `u32 target`: reject if `target >= code_len`, if `target` is not an instruction boundary, if `target` lies outside the instruction's function region `[entry_pc_i, entry_pc_{i+1})`, if the opcode at `target` is not `JUMPDEST`, or if the jump could fall through outside its region after execution.
8. Jump targets are only ever explicit immediate `JUMPDEST` instructions in the same function; there is no data section in the executable container, no code-copy/modify opcode, and no self-modifying execution. Data executed as code is impossible because only code bytes exist and only validated `JUMPDEST` boundaries are reachable; reject any artifact that tries to hide instructions in immediates or unreachable regions.
9. Function regions MUST be completely covered by decoded instructions with no gaps; control flow MUST NOT fall through a region's end into the next function or beyond `code_len`. A region's last decoded instruction must be a terminal (`STOP`, `RETURN`, `REVERT`, `TRAP`, `RET`) or an unconditional `JUMP`; otherwise reject. (`REVERT` is terminal for the current frame and, when nested, returns status `0` to caller; sticky traps/`OutOfGas` never return.)

### 7.5 Static stack-height verification against the profile

10. For each function `f` independently, build the CFG over all instruction boundaries in its region using fallthrough edges (unless the instruction is terminal/`JUMP`) and jump edges (`JUMP` target; `JUMPI` target and fallthrough; `CALL` fallthrough). Require every instruction boundary in the region to be reachable from `f`'s entry (reject unreachable/dead bytes; prevents hidden gadgets). Require every edge to stay in the function region and target an instruction boundary with `JUMPDEST` for jump edges.
11. Dataflow stack heights: entry height is `nargs`. Each instruction transforms height by its table stack effect with minimum-height requirements (`DUPn` needs `>= n`; `SWAPn` needs `>= n+1`; binary/ternary ops need their pop counts; `RET` requires current function height `== nrets` and no fallthrough; terminal ops require their pop counts). At every join point, all incoming heights MUST be equal (no polymorphic/unbounded stack; if two paths reach a `JUMPDEST` with different heights, reject). Height MUST satisfy `0 <= height <= profile.stack_words_per_frame` at every program point (entry, before/after each instruction) and `32*height + FRAME_OVERHEAD_BYTES + linear_memory` live accounting is runtime-checked because linear memory size is dynamic.
12. For `CALL idx`, require caller height `>= nargs(idx)`, resulting height `height - nargs(idx) + nrets(idx) + 1` (nrets words/placeholders plus top status word on both `RET` and `REVERT` normal return paths) within `[0, profile.stack_words_per_frame]`, and record the call edge; callee's entry height is `nargs(idx)` by construction. For `RET`, require current function height `== nrets` and no fallthrough; for `REVERT`, require height `>= 2` and no fallthrough (does not require `nrets`; callee frame is terminal and caller continuation uses `CALL`'s static effect above); for `RETURNDATASIZE`, require height after `+1` within limits; for `RETURNDATACOPY`, require height `>= 3`; for `RETURN`, require height `>= 2`; for `STOP`/`TRAP`, height `>= 0`; for `CALL` index, require `idx < func_count`.
13. Compute `computed_max_stack(f)` as the maximum stack height over all program points of `f` (including entry height and post-instruction heights). Require `declared_max_stack(f) == computed_max_stack(f)` and `computed_max_stack(f) <= profile.stack_words_per_frame`; otherwise reject. If the selected profile stack limit is smaller than a previously verified artifact's requirements, re-verification rejects (bytecode cannot silently run under smaller stack).

### 7.6 Verification of other limits and manifest

14. Verifier checks that `nargs`/`nrets`/`declared_max_stack` are representable and consistent; runtime remains responsible for enforcing call depth, total live memory (including returndata buffers), code size at load, returndata source bounds, and gas, since these depend on dynamic call/recursion/memory behavior and cannot be bounded statically in general (recursion and dynamic memory addresses are undecidable). The verifier validates that this split is sound: static limits are checked against the selected profile, and runtime checks are mandatory for verified artifacts.
15. **Verifier obligations for the normal-rejection conversion path:** every `CALL` site MUST be verified with the uniform `-nargs+nrets+1` stack protocol (status word top, placeholders/returns beneath); every `RET` MUST have exact `nrets` and `REVERT`/`RETURN`/`RETURNDATACOPY`/`RETURNDATASIZE` stack preconditions; `RETURNDATASIZE`/`RETURNDATACOPY` must be verified as local call-protocol reads only (no ambient IO); the verifier MUST reject malformed stack protocols and out-of-range `CALL` indices before execution. The ISA has no opcode to catch/convert `OutOfGas`/`Trap` and no way to synthesize status `0`/returndata without executing `REVERT`; runtime MUST abort execution-wide on sticky failure before any caller stack/status commit. Compiler/label obligations (tested, not proved by the bytecode verifier) forbid lowering a catch of resource failure into caller code and must map source-level declared rejection to `REVERT`/returned rejection without converting sticky failure.
16. Verifier/compiler/VM disagreement: if the VM detects an opcode/stack/jump/call/return condition that the verifier should have rejected, it traps (defensive) and the artifact/compiler/verifier identity is recorded as a mismatch; any verdict relying on the run is `UNKNOWN`, never `HOLDS`. Manifests bind source/IR/bytecode/compiler/VM/gas hashes; any mismatch, unmodeled call, or missing hash rejects execution or yields `UNKNOWN`.

### 7.7 Adversarial review attacks (10)

1. **Static stack join mismatch:** craft diamond CFG where one branch pushes and the other doesn't before a `JUMPDEST`; verifier must reject (heights must be equal at every join), preventing runtime height confusion.
2. **Underflow/overflow at profile boundary:** craft `DUP16` at height 15, `SWAP16` at height 16, or push resulting in height 1025 under `default`; verifier must reject before execution, not rely on runtime traps.
3. **`RET`/`REVERT`/status stack protocol:** craft function with height `nrets+1` at `RET`, `REVERT` with height <2, `CALL` continuation missing/extra status word (must use `-nargs+nrets+1`), or `RETURNDATASIZE`/`RETURNDATACOPY` wrong stack effects; verifier must reject exact-height violations and inconsistent joins.
4. **Cross-function/fallthrough attack:** jump to `JUMPDEST` in another function or fall through last instruction into next function; verifier must enforce same-region targets and terminal ends for every path.
5. **Unreachable code smuggling:** hide valid-format malicious instructions after unconditional `STOP`/`JUMP`; verifier must reject unreachable instruction boundaries in regions, and linear decode must still validate opcodes/immediates.
6. **Jump into immediate bytes:** target a byte in `PUSH32` data equal to `JUMPDEST` or a `JUMP` target outside code; verifier must reject non-boundary targets and out-of-range immediates.
7. **Declared max stack lie / profile downgrade:** set `declared_max_stack` below computed max or re-run bytecode under smaller profile; verifier must compare exact computed max and profile limit and reject.
8. **Malformed header/table DoS:** huge `func_count`, `code_len` overflow or mismatch, `entry_pc` unsorted/duplicate past EOF, reserved fields/flags nonzero; verifier must reject using bounded checks before allocations.
9. **Reserved/EVM opcode acceptance / mnemonic collision:** include `0x5A` or actually unassigned bytes (e.g. `0x1A`, `0x20`, `0x30`, `0x58`, `0x5C`, `0xA0`, `0xF2`, `0xFF`) in unreachable/reachable code; must be rejected, not ignored as no-op or passed to runtime. Do not use EVM names whose slots are valid ISA bytes (`0x54`=`MLOAD8`, `0x55`=`MEXPAND`, `0x3D`/`0x3E`=`RETURNDATASIZE`/`RETURNDATACOPY`).
10. **Verifier cache identity bug:** reuse verification cache across different profile stack limits, verifier versions, gas schedules, or artifact bytes; cache key must include all identity inputs or reject on mismatch, never execute unverified/mismatched artifact.

---

## 8. Determinism, versioning, and artifact identity

### 8.1 Determinism guarantees

For a fixed tuple `(artifact bytes, entrypoint, input words, resource profile record, gas schedule, ISA version, verifier version, VM version, manifest)` the VM's outcome (`Success`/`Revert`/`Trap`/`OutOfGas`), output bytes, `gas_used`, trap kind/`pc`, and every intermediate word/memory byte/gas step are uniquely determined across hosts, operating systems, CPU architectures, word widths, and optimization levels.

The VM MUST have no source of nondeterminism:

- no ambient IO, clock, OS randomness, environment variables, filesystem state, network state, or host pointers;
- no program-visible gas/remaining-gas counter (§5.4);
- no floating point, NaN, host-width integer semantics, endianness-dependent byte interpretation, or uninitialized memory;
- no hash-map/iteration order dependence, allocator address dependence, or thread/interleaving dependence in semantics;
- no precompiles or native primitives whose implementation could vary across platforms;
- no optimization, memoization, JIT, or trace cache that changes outputs, gas, trap classification, or admission outcome.

Every input to execution is explicit: bytecode artifact, function index, initial stack words (bounded by the profile and by a recorded maximum input count), and the profile/schedule identities. Randomness used by a protocol or test is either supplied as explicit input words or generated outside the VM from a recorded master seed/trial index and included in the certificate/record; the VM never generates ambient randomness. `MLOAD` on untouched memory returns zero; `MSTORE` byte order is big-endian; signed operations are defined on 256-bit two's complement.

### 8.2 Artifact identity and recorded execution context

Every artifact and every verdict/report/certificate records at least:

- `isa_version` (`vm-isa-1`), `verifier_version`, `vm_version`, `compiler_version`;
- `gas_schedule_id` (`1`) and `gas_schedule_hash` (hash of the canonical schedule table incl. expression formulas/constants);
- exact `bytecode_hash` (hash of every byte of the artifact container; SHA-256 with lowercase `0x` hex notation for identity), artifact byte length, and artifact manifest hash;
- source file content hashes and order, imported library content hashes, canonical IR hash, macro-expansion identity (per North Star), protocol/controller hash where applicable;
- resource profile record (§6.1), effective limits, and `hard_cap_override`/`overridden_caps`;
- entrypoint function index/symbol, input word hash/hex, seed/master seed and derivation record (if any), and result/output/gas/trap fields.

Hash algorithm policy: host/identity hashing uses a fixed, versioned host hash (SHA-256 for artifact/manifest identity in v1) distinct from any user-declared hash model; changing it requires an identity/version update and invalidates caches. Hashes are integrity/identity/caching conveniences, not user-facing cryptographic claims; verdicts remain labelled model-relative/empirical. Artifacts/caches hit only when all identity components match; any mismatch, missing hash, unmodeled call, or verifier/compiler/VM disagreement rejects execution or yields `UNKNOWN`, never `HOLDS`.

Memoization of repeated trees/vectors/programs is outside verdict-authoritative semantics or MUST charge/store gas, memory, and outcomes identically to fresh execution; any memoization that could alter gas/outcome is forbidden in verdict authority.

### 8.3 Versioning and change policy

- `isa_version` identifies opcode semantics/encoding. Any semantic or encoding change (new/removed/renumbered opcode, changed trap rule, changed stack/call convention, changed bytecode header/table layout) bumps `isa_version`; old artifacts are rejected by newer verifiers rather than reinterpreted.
- `gas_schedule_id` identifies the cost table and dynamic formulas independently. Changing any constant/formula bumps the ID and `gas_schedule_hash`; an artifact compiled for schedule 1 cannot be verified/run under another schedule without recompilation/reverification and recorded identity.
- `verifier_version`, `vm_version`, `compiler_version` identify implementation revisions; behaviorally relevant fixes increment them and invalidate caches/certificates as defined by replay policy.
- Resource-profile record and profile version are recorded with every result; changing built-in profile presets does not retroactively change old records. New presets are additive; old records remain interpretable by their explicit limits.
- Hard ceilings and verifier constants (`MAX_CODE_BYTES`, `MAX_FUNC_COUNT`, `MAX_ARTIFACT_BYTES`, `FRAME_OVERHEAD_BYTES`, `DEFAULT_GAS_LIMIT`, `GAS_ABS_MAX`, paged budgets) are versioned trusted-core constants; changes require a documented spec revision/version bump, conformance update, and compatibility note.
- Precompiles: `vm-isa-1` has none. A future precompile MUST be a separate approved PR following North Star §1.5's eight-point template (baselines, exact semantics/domain/traps, differential/KAT, gas equal to reference bytecode on fixed domain by default, trusted-core impact, determinism/memory aliasing, independent adversarial review, CI speedup), with its own manifest/core listing and versioning. No precompile is enabled by a profile flag, compiler flag, or hidden opcode.
- Register VM: only if MILK-15/follow-up measurements demand it and the owner approves; a fair stack-vs-register comparison is running after the MILK-15 spike measured the first pure stack VM at 927 perms/s / 19.9k modmuls/s (≈108×/50× below target), so the machine model may change. It would be a versioned ISA revision (`vm-isa-2`), not a hidden execution mode of `vm-isa-1`.

### 8.4 Operational aborts, paging, and non-semantic context

- Wall-clock caps/timeouts, user cancellation, page I/O failures, and host resource errors are operational events, not VM semantic outcomes. They yield `UNKNOWN` (e.g. `AbortedByTime` / I/O error) and MUST NOT be recorded as semantic certificate outcomes, proof obligations passed, or `HOLDS`. A certificate replay that is aborted operationally is inconclusive/rejected, never accepted.
- `--paged` changes only where linear-memory pages reside; logical memory size/content, gas arithmetic, traps, outputs, and outcome are identical to in-memory execution. Host page cache state, resident page count, and disk timing are not semantic inputs.
- Diagnostic host tracing, logging, profiling, and CLI formatting MUST NOT affect execution results, gas, admission decisions (beyond reading the same profile fields), or replay validity.

### 8.5 Adversarial review attacks (10)

1. **Platform width/endianness:** run same artifact on 64-bit ARM/x86 and any big-endian emulation; verify big-endian memory/immediate/certificate encoding, 256-bit arithmetic without host-limb leakage, and identical outputs/gas/traps.
2. **Host integer overflow/UB:** try shifts by 256+, `EXP` with huge exponent, memory offsets near `2^256`, gas cost overflow, `CALL` depth at `2^16`; checked mathematical semantics must match reference, no wrap/panic.
3. **Signed arithmetic host differences:** verify `SDIV`/`SMOD`/`SLT`/`SGT`/`SAR` on `-2^255`, `-1`, zero, `2^255-1` across platforms; no C/Rust `%` vs truncation ambiguity.
4. **Uninitialized/aliasing memory nondeterminism:** ensure fresh frames zero, untouched loads zero, no host pointer values leak into words, and memory growth content deterministic regardless of allocator/page state.
5. **Iteration/order dependence:** check that no VM operation depends on hash-map order, symbol ordering, or parallel scheduling; compiler emission order and manifest ordering are deterministic and hashed.
6. **Memoization/gas cache mutation:** run same program repeated/memoized and with different cache states; verify identical gas/outcome and that no cached verdict bypasses replay or changes resource profile.
7. **Seed/randomness omission:** run protocols with concrete randomness/seeds and verify certificate/record includes master seed/derivation and every VM input; replay without seed must not silently choose new randomness.
8. **Version identity conflation:** reuse bytecode compiled for schedule 1 under schedule 2, change verifier/VM version, or edit constants without bumping ISA/schedule/verifier identity; verifier/cache/replay must reject or report mismatch.
9. **Operational abort recorded as semantic:** force wall-clock timeout/page I/O failure and ensure report is `UNKNOWN` with no semantic certificate field and never `HOLDS`; ensure timeout doesn't look like VM `Trap`/`OutOfGas`.
10. **Paging/tracing observability leak:** compare in-memory vs paged vs traced runs outputs/gas/outcomes and certificate replay; no semantic divergence, and page/trace state cannot be read by program or influence admission result except budget refusal.

---

## 9. ATTACK certificate replay format

### 9.1 Purpose and replay contract

An `ATTACK` certificate is concrete, replayable evidence that a declared protocol/threat/goal is violated by a concrete execution path under the stated model and resource profile. The verifier MUST NOT trust any recorded result/booleans in the certificate: it re-verifies the artifact, re-executes every listed VM invocation under the same profile/gas schedule, compares actual outcomes/outputs/gas bit-for-bit, and re-evaluates the goal violation/confirmation predicate using only replayed values and the declared goal. Certificates are labelled relative to the declared models and empirical inputs (model-relative/empirical); they are not bare proofs, and sticky gas/trap exhaustion remains non-accept/`UNKNOWN`.

Replay contract:

1. A certificate is **accepted as `ATTACK`** only if parsing/identity/profile/verification all pass, **every** required top-level VM invocation returns `Success`, recorded outputs and `gas_used` match replay exactly, and the confirmation predicate (goal violation) evaluates true from replayed data. A required top-level `Revert` is an ordinary declared rejection (decidable, not `UNKNOWN` as a call outcome) but is **invalid as `ATTACK` evidence** and rejects the certificate; nested `REVERT` inside a top-level `Success` invocation is allowed and is replayed normally (status `0`/returndata are ordinary replayable results).
2. Any top-level `Revert`, sticky `Trap`, `OutOfGas`, profile mismatch, verifier failure, missing/unmodeled call, hash mismatch, admission refusal, or replay divergence rejects the certificate (invalid evidence or `UNKNOWN` for sticky/operational failure); it MUST NOT yield `ATTACK`, and it MUST NOT yield `HOLDS`. Sticky `OutOfGas`/`Trap` are never converted into a normal rejection/status `0`.
3. Replay MUST run under the post-M5 verified bytecode VM (reference execution engine) with the same ISA/gas schedule/profile. The pre-M5 labelled AST reference evaluator may be used only as an explicitly labelled interim development exception; certificates record the engine identity/version and cannot mix engines. A test-only reference interpreter (§10) is for differential testing, not verdict-authoritative replay.
4. Wall-clock/timeout/page I/O abort during replay is inconclusive (`UNKNOWN`/invalid replay), never accepted.

### 9.2 Canonical certificate encoding

- Encoding: canonical JSON (UTF-8, no BOM, no comments, no NaN/Infinity), object keys sorted lexicographically by Unicode code point, no insignificant whitespace, arrays in defined order, integers as decimal strings or JSON numbers within safe range (define: all integer fields that can exceed 2^53 MUST be decimal strings; gas/counters may be decimal strings), byte strings as lowercase hex with `0x` prefix, 256-bit words as exactly `0x` + 64 lowercase hex digits (big-endian numeric value; leading zeros preserved).
- Unknown fields, duplicate keys, wrong types, wrong hex length/case, trailing bytes, non-canonical key order (receiver MUST enforce canonical parse or canonicalize-then-reject ambiguity), or unknown `certificate_version`/`confirmation.goal_evaluator_version` are rejected.
- Certificate size is bounded by a trusted constant (unmeasured default `MAX_CERT_BYTES = 16 MiB`); input words per invocation and number of invocations MUST be bounded by trusted limits (unmeasured defaults) independent of profile as a DoS guard; exceeding limits rejects.

### 9.3 Schema (`certificate_version = "mb-attack-cert-v1"`)

Top-level object:

| Field | Type | Meaning / requirement |
|---|---|---|
| `certificate_version` | string | Exactly `"mb-attack-cert-v1"`. |
| `claim` | string | Exactly `"ATTACK"`; certificate never claims `HOLDS`/`UNKNOWN`. |
| `protocol` | object | `source_hashes` (ordered list of `{path, sha256}`), `protocol_ir_hash`, `model_declarations` (closed model text/hash), `goal` object with `kind`, canonical declaration text, `goal_hash`, `threat`/bounds metadata for context (not trusted for replay acceptance). |
| `artifact` | object | `bytecode_hash` (exact artifact bytes hash), `bytecode_len`, `manifest_hash`, `compiler_version`, `source_hashes`, `entrypoints` mapping symbol → function index. |
| `vm` | object | `isa_version` (`"vm-isa-1"`), `verifier_version`, `vm_version`, `gas_schedule_id` (`1`), `gas_schedule_hash`. |
| `profile` | object | Exact resource profile record from §6.1 (`profile_version`, `name`, `base_profile`, `stack_words_per_frame`, `call_depth`, `memory_bytes`, `gas_limit`, `gas_schedule_id`, `hard_cap_override`, `overridden_caps`). Replay must match selected profile exactly. |
| `seed` | object | `master_seed` (hex or explicit "none"), `derivations` list/record of any seed-derived values used as inputs; all values that enter VM execution are also in invocations. |
| `invocations` | array | Ordered list of required VM executions (below); order is semantically significant. At least one invocation. |
| `total_gas_used` | decimal string | Sum of recorded invocation gas_used; verifier recomputes and compares. |
| `confirmation` | object | `goal_evaluator_version`, `goal_hash` (must match `protocol.goal.goal_hash`), `witness`/`predicate` data (e.g. derived secrets/linear combination coefficients, accepted messages, verifier outputs), `claimed_violation` description. All witness values must be derivable/checkable from replayed inputs/outputs and protocol declarations; verifier recomputes the violation. |
| `notes` | optional object | Non-semantic human metadata; ignored for acceptance, must not contain unverified claims used by confirmation. |

Each `invocations[i]` object:

| Field | Type | Meaning / requirement |
|---|---|---|
| `index` | integer | `0..n-1`, contiguous order matching `invocations` array. |
| `phase` | string | Protocol role/step/obligation/test context label (for diagnosis; not a semantic input beyond controller ordering). |
| `entrypoint` | object | `symbol` and `function_index`; function index must match artifact table/entrypoints mapping; every certificate invocation is a top-level host-mediated invocation, so the entrypoint function MUST have `nrets == 0` (manifest/verifier rule). |
| `args` | array of 256-bit words | Initial argument words in order `arg_0..arg_{nargs-1}`; must match callee `nargs`; each exactly 64 lowercase hex digits with `0x`. |
| `gas_limit` | decimal string | Must equal `profile.gas_limit` (single invocation-wide counter policy). |
| `expected` | object | `status` (must be `"success"` for every listed invocation in a valid ATTACK certificate), `output_hex` (exact bytes returned by top-level `RETURN` or empty for `STOP`/top-level `RET`), `gas_used` decimal string, `output_len`. No top-level revert/trap/OOG allowed in required invocations; nested `REVERT` inside a successful invocation is an ordinary replayable call return (status `0`, returndata) and may occur only where the top-level invocation still reaches `Success`. |
| `input_seed_ref` | optional string | Reference into `seed.derivations` if args were seed-derived; seed values MUST also appear explicitly in args; no hidden randomness. |

`confirmation.witness` examples (schema is goal-kind-specific but always data-checkable): for secrecy, the linear combination/derivation expression and concrete values; for agreement/soundness, the concrete accepting transcript values, malformed encodings, and the verifier outputs proving acceptance of an invalid/forged transcript; for empirical goals, trial list/seed/statistics with aborted_trials and gas counted (North Star labels empirical results separately and never bare HOLDS). The confirmation evaluator MUST reject if required evidence is missing, is not derivable from replayed outputs, or contains a trap/revert/OOG-dependent assumption.

### 9.4 Replay procedure

1. Parse strictly according to §9.2; reject non-canonical/oversized/unknown fields/duplicate keys.
2. Validate `claim == "ATTACK"`, version/field types, hex encodings, index ordering, profile record validity, size/count bounds.
3. Recompute hashes: source files, protocol IR, model declarations, goal hash, artifact bytes/manifest, compiler/VM/verifier identities, gas schedule ID/hash. Reject on any mismatch or missing hash. Confirm host/VM/verifier implementation matches recorded identities.
4. Validate profile: all limits positive/representable; hard ceilings respected or recorded override flag present and consistent; compare the entire profile record with the selected replay profile (name/base/limits/gas_schedule_id/hard_cap_override/overridden_caps): mismatch rejects the certificate or yields `UNKNOWN`. Run admission check (§6.5); refusal yields `UNKNOWN`/rejected replay.
5. Extract bytecode, recompute `bytecode_hash`/length, run verifier under selected profile logical limits and schedule; reject if verification fails or verifier version/identity differs.
6. Check each invocation's entrypoint exists, `function_index` matches artifact `entrypoints`, the entrypoint's `nrets == 0`, `len(args) == nargs`, `gas_limit == profile.gas_limit`, and all args fit 256-bit words. Any mismatch rejects.
7. Execute each invocation **fresh** (fresh top-level frame/memory/stack/returndata, shared profile gas limit, exact artifact, exact gas schedule) in listed order; record actual `{status, output, gas_used, trap_kind, pc}`. Do not reuse mutable state across invocations unless the protocol controller explicitly models it as replayable invocations with copied inputs; VM state itself resets per invocation. Any top-level non-`Success` outcome rejects the certificate immediately: a top-level `Revert` is normal declared rejection (decidable non-accept, still invalid as ATTACK evidence), while `Trap`/`OutOfGas` are sticky execution-wide failures and must never be treated as a normal rejection or resumable call result.
8. Compare actual output bytes, output length, and `gas_used` exactly with `expected` for every invocation; any difference rejects. Recompute total gas and compare `total_gas_used`.
9. Re-evaluate the declared goal/confirmation predicate using the replayed protocol inputs/outputs, the closed model declarations/goal hash, and `confirmation.witness`. Reject if `goal_hash` mismatches, predicate false/undecidable, evidence references unrecorded/sticky trap/OOG paths, or the claimed violation is not established by replayed data. Normal `REVERT`/returned status `0` values inside a successful invocation may be used only as replayed concrete values (never to hide a sticky failure or convert it into rejection); confirmation must not rely on trusting any recorded boolean or on host wall-clock/seed outside `seed`.
10. If all steps pass, record replay success (`ATTACK` confirmed with certificate hash, replay profile, engine/verifier/gas identities). If any step fails, report certificate rejected/invalid (`UNKNOWN` at verdict layer); never report `HOLDS` as fallback. Acceptance is deterministic/repeatable across hosts.

### 9.5 Adversarial review attacks (10)

1. **Trusting recorded outcome/gas:** tamper `expected.output_hex` or `expected.gas_used` while leaving witness valid; replayer must re-execute and reject mismatch, never accept recorded fields.
2. **Hidden failing invocation:** omit a VM invocation that traps/OOGs or include a top-level `Revert`/`Trap` expected status; schema/requirements allow only successful required invocations and reject any non-success/OOG path; a top-level normal `Revert` is decidable non-accept but still invalid as ATTACK evidence, while an internal nested `Revert` inside a top-level `Success` must be replayed as status `0`/returndata.
3. **Profile swap/mismatch:** replay under smaller/default profile or change `mem`/`stack`/`gas_limit`/`hard_cap_override` fields; replayer must compare full profile record and reject or yield `UNKNOWN`, never accept substituted limits.
4. **Artifact/compiler/VM hash confusion:** swap bytecode with same output on tested inputs, relabel compiler/verifier version, or omit manifest/source hash; identity checks must reject mismatch/missing hashes.
5. **Trap/OOG as ATTACK or HOLDS:** craft certificate whose replay hits gas/memory trap and claimed attack relies on it; replayer must reject certificate, not treat trap as witness and never return `HOLDS`.
6. **Witness not tied to replay:** provide confirmation witness values (secret/derived combination) that make predicate true independently but do not come from replayed outputs/inputs; evaluator must derive/check witness from replayed concrete values and reject unsupported claims.
7. **Non-canonical/duplicate-key JSON:** include duplicate fields, sorted-order violation, alternate hex case/length, huge integer, or unknown field to smuggle conflicting values; strict parser must reject non-canonical/duplicate/unknown input.
8. **Certificate/input bomb:** gigantic args list, many invocations, huge output, deeply nested JSON, or repeated profile override fields causing memory/CPU DoS; size/count limits and canonical parsing must reject before allocation/execution.
9. **Seed/randomness ambiguity:** omit seed while claiming randomized signing/attack inputs, or rely on host RNG not in certificate; all VM inputs explicit in `args`, seed derivations recorded/verifiable, replay must not draw new randomness.
10. **Engine mismatch/pre-M5 mixing:** replay certificate via AST reference evaluator instead of verified VM or mix engine versions; certificate must record engine identity and replay must use matching verified engine/profile, else reject; goal hash not bound to protocol/goal declarations must reject.

---

## 10. Conformance test plan and reference interpreter

### 10.1 Reference interpreter and differential harness

- Maintain a **simple reference interpreter** for `vm-isa-1` in the repo as test-only code. It MUST be implemented independently of the production VM/compiler (separate source module, direct mathematical `bigint`-style arithmetic or equivalent exact 256/512-bit operations, straightforward byte-vector memory, explicit gas counter, direct decoder/interpreter, no optimization, no shared arithmetic/memory/gas helper code with production). It is not verdict-authoritative and is not shipped as a user execution path.
- A differential runner executes every test program/vector on (a) the production VM/verifier and (b) the reference interpreter, comparing: verifier accept/reject, outcome kind (`Success`/`Revert`/`Trap` kind/`OutOfGas`), output bytes, `gas_used`, trap `pc`, stack/memory high-water marks where instrumented (test-only), and total live memory accounting trace. Any divergence is a test failure; no known-divergence allowlist except documented spec-version differences.
- A second independent implementation/portability check (e.g., a small independent Python or alternate-limb implementation in test harness, optional but recommended) SHOULD be added for arithmetic/memory/gas cross-checking; it remains test-only.
- The pre-M5 AST tree-walking evaluator remains a labelled interim reference/verdict authority only before M5 and a source-level differential oracle for compiler outputs/traps (not compiled-bytecode gas equality, because spills and opcode choices are bytecode-specific; this resolves the spill-gas comparison issue).

### 10.2 Conformance test layers

1. **Opcode unit vectors:** for every row of §4.2, vectors covering normal values and boundaries: `0, 1, 2, 2^255-1, 2^255, 2^256-1`, signed min/max, zero divisors/moduli, `ADDMOD`/`MULMOD` 512-bit carry edges, `MULHI`/`MUL` split identity `(a*b) = (MULHI<<256)+MUL`, `EXP` base/exponent 0/1/max and dynamic gas, shifts/rotates `shift=0,1,255,256,257,2^256-1`, comparisons signed/unsigned, `DUP1/16`, `SWAP1/16`, `PUSH0/1/32` boundaries, unaligned/word-boundary memory, `MSTORE8`/`MLOAD8`, `MEXPAND`, `MCOPY` overlap/zero-len, `RETURNDATASIZE`/`RETURNDATACOPY` bounds/zero/stale-returndata, nested `RET`/`REVERT` status and placeholder layouts.
2. **Gas exactness vectors:** per-instruction gas, memory expansion formula across word boundaries and large word counts, incremental expansion (no double-charge), `EXP` byte-length formula, copy rounding, `MCOPY`/`RETURN`/`REVERT`/`RETURNDATACOPY` zero-length base-only carve-outs, `RETURNDATASIZE` base cost, call/return gas, trap-vs-OOG ordering/gas_used, OOG at `remaining == cost` vs `cost-1` for every class, no refunds, gas limit max bounds.
3. **Verifier conformance corpus:** valid artifacts accepted; malformed corpus rejected with reason class: bad magic/version/flags/reserved/gas schedule/trailing bytes/truncated instructions/bad opcodes using actually unassigned bytes including `0x5A` (never valid reassigned slots `0x54`/`0x55` or new `0x3D`/`0x3E`)/jump out of range/into immediate/cross-function/fallthrough past region/unreachable code/stack underflow/overflow/height join mismatch/`RET` height mismatch/`REVERT` underflow/`CALL` bad index/wrong `nargs+nrets+1` status stack effect/`RETURNDATASIZE`/`RETURNDATACOPY` stack effects/`declared_max_stack` mismatch/nargs-nrets limits/table-order/entry-pc errors/code-size boundaries.
4. **Differential program generation:** generated/randomized well-typed bytecode and hand-written programs (arithmetic loops, memory copies, recursive/mutual calls, switches lowered to `JUMPI`, spill-heavy sequences, nested `REVERT` + caller status branching + `RETURNDATASIZE`/`RETURNDATACOPY`) run on production vs reference interpreter; compare outcomes/output/gas/high-water; property tests for every arithmetic opcode against exact big-integer oracle and for total live memory conservation including returndata buffers.
5. **Resource profile and admission tests:** run identical programs under `default`, `researcher`, custom overrides, overrides exceeding hard caps with/without `--allow-over-hard-cap`, exact boundary values (stack `1/1024/1025`, call depth `1/2/256/257`, memory/output/returndata near cap, gas boundary), profile recording in every report/verdict, admission refusal `Unknown { reason: MemoryUnavailable }` before execution, `--paged` equivalence and I/O failure `UNKNOWN`.
6. **Certificate replay tests:** positive certificates replay to `ATTACK`; tamper matrix for every field (outputs, gas, args, seed, profile limits/name, bytecode/source/IR/manifest hashes, compiler/VM/verifier/schedule versions, goal hash, witness/predicate, noncanonical JSON, duplicate keys, unknown fields, size/count bombs); all tamper/non-success/mismatch cases reject or `UNKNOWN`, never `HOLDS`/`ATTACK`; top-level `Revert` is invalid attack evidence (decidable rejection), nested `Revert` inside a successful invocation replays, sticky Trap/OOG never accepted.
7. **Compiler differential:** compile representative library/protocol bodies (arithmetic/limbs, Keccak-f/Keccak-256, P-256 modular multiply/scalar multiply, SLH-DSA-like hash loops, loops/recursion, structs/arrays/closures, spill-heavy code under small profile) and compare compiled VM outputs/status/traps against source/AST semantics; compare VM vs reference interpreter bit-exact incl. gas; do not compare compiled gas to AST evaluator gas.
8. **MILK-15/workload sizing:** MILK-15 spike measurements now exist (PR #14 / `reports/MILK-15.md` / `design/compile-vs-interpret-analysis.md`: pure stack prototype 927 perms/s, 19.9k modmuls/s, high-water 4–6 stack words/2–4 frames/2,624–10,752 B memory); reproduce/expand them in the conformance harness, including clean measured gas per workload, bytecode size, compile time, metering overhead, and per-profile high-water marks; feed profile/gas defaults only from measured, labelled runs. No production target/speedup is fabricated here; a fair stack-vs-register comparison is running.
9. **Determinism/cross-platform tests:** repeated runs/seeds, host architectures/OSes, optimization levels, paged vs in-memory, traced vs untraced; compare canonical outputs/gas/traps/hashes; randomized program fuzzing with fixed seeds in CI and longer bounded fuzzing outside; memory/stack/trap boundary fuzzing.
10. **External vectors/evidence (optional, scope per North Star):** no leanSPHINCS dependency/target; FIPS 205 only an optional public-vector/worked-example workload if desired; conformance evidence options A/B/C from North Star §9 remain open. VM internal differential suite is mandatory regardless; external/public vectors add evidence when available/claimed, not proof.
11. **Normal-rejection vs sticky-failure conversion tests:** required independent cases proving (a) nested `REVERT` returns status `0` + `nrets` zeros + returndata and caller continues, (b) top-level `Revert` is decidable non-accept (expected rejection obligations stay decidable), (c) `RET` success returns status `1` and clears returndata, (d) `CALL` clears stale returndata; (e) `OutOfGas` and every sticky `Trap` (including `MemoryLimit` during `REVERT` copy, `ReturndataOutOfBounds`, `InvalidReturn`, stack/call/memory/gas limits) abort whole invocation, never produce status `0`/returndata or resume caller, and map to `UNKNOWN`; (f) fuzzing/random bytecode never turns sticky failure into `Revert`/`Success`/normal rejection; (g) compiler lowering never catches resource failure and maps declared rejection to `REVERT`/returned rejection; (h) `ATTACK` replay rejects top-level `Revert` as evidence and any sticky failure, while nested `Revert` inside successful replay is exact.

### 10.3 CI and vector format

- Golden vectors live in the repo as canonical JSON/hex with schema `{vector_version, isa_version, gas_schedule_id, profile? , bytecode_hex, entrypoint, args[], expected {status, output_hex, gas_used, trap_kind?, pc?}, reference_hash}`; vectors are generated from the reference interpreter/spec, cross-checked by the differential runner (never generated solely from the production VM, to avoid circular expectations). Bytecode/verifier reject vectors include `expected_reject_reason_class`.
- CI runs the differential suite in release mode with locked dependencies (matching repo practice), with deterministic seeds and bounded fuzz cases; failures block merge. Any intended spec/behavior change updates vectors only with a version/schedule/ISA change and review; goldens must not be loosened to mask false `HOLDS` or accept invalid bytecode.
- Coverage/reporting: every opcode row (including `RETURNDATASIZE`/`RETURNDATACOPY`), trap kind, normal-rejection conversion path, profile limit, and certificate tamper class has at least one vector; report counts and unmeasured coverage targets. An implementation is conformant only if production and reference agree bit-for-bit on all vectors and no unexplained skip exists.

### 10.4 Adversarial review attacks (10)

1. **Shared-code differential bug:** reference interpreter reuses production arithmetic/memory/gas code so same bug passes both; require independent implementation and review, plus optional second independent port/bigint oracle.
2. **Output-only differential / rejection conflation:** tests compare only final output, missing gas/trap/pc/high-water differences, or collapse normal `Revert` with sticky `Trap`/`OutOfGas`; differential runner must compare full outcome kind, gas_used, trap kind/pc, memory/stack/returndata accounting and conversion paths.
3. **Test harness truncation:** vector parser truncates 256-bit values, uses host ints, or swaps endianness; add boundary vectors `2^255/2^256-1` and big-endian serialization checks cross-platform.
4. **Flaky/nondeterministic tests:** tests rely on wall-clock, hash iteration order, random seeds not fixed, or timing-dependent concurrency; fix seeds/order/timeouts, quarantine flaky tests rather than weakening assertions.
5. **Missing boundary/negative vectors:** suite omits zero divisor/modulus, shift>=256, out-of-range jump, underflow/overflow, memory cap boundary, OOG boundary, or malformed PUSH; coverage matrix must include every row/trap/limit boundary.
6. **Compiler-vs-AST gas confusion:** treat gas difference due to spills/bytecode as bug or ignore semantic output difference; separate VM-level exact gas differential from source-level outputs/traps differential explicitly.
7. **Circular/golden-from-production:** expected outputs generated by production VM instead of independent reference; require reference-derived vectors and independent cross-checks; CI fails on divergence, not auto-updates goldens to production.
8. **Verifier only happy-path:** tests accept valid artifacts but don't fuzz malformed headers/opcodes/jumps/stack joins/unreachable code; add reject corpus with expected reason classes and verifier never-executes tests.
9. **Profile/certificate coverage gaps:** tests only `default` profile and only positive certificates; add all profiles/overrides/paged/admission and full tamper matrix including profile/hash/seed/noncanonical JSON.
10. **Scope/external dependency creep:** require leanSPHINCS vectors/spec as mandatory target or treat passing vectors as proof/`HOLDS`; keep VM conformance internal, align external options A/B/C with North Star, label empirical evidence and never convert vector pass to `HOLDS`.

---

## 11. Unmeasured defaults, open questions, and change policy

### 11.1 Unmeasured defaults to refine

Every number below is a **default to be refined**, not a measurement or performance claim. MILK-15 spike measurements now exist (§1.4.8: pure stack prototype 927 perms/s ≈108× below target, 19.9k modmuls/s ≈50× below target; 4–6 stack words, 2–4 frames, 2,624–10,752 B memory high-water) and a fair stack-vs-register comparison is running; subsequent implementation benchmarks MUST replace/justify the placeholders through a spec/gas-schedule/version update. The `DEFAULT_GAS_LIMIT` below was recalibrated from 10^7 to 10^10 against the spike instruction/gas scale but remains unmeasured pending final calibration.

| Item | Draft default | Refine with |
|---|---|---|
| Gas constants `G_*` (§5.1) | Values in table (0/1/2/3/5/8/10/40/50 etc.) | MILK-15 opcode/workload gas measurements, metering overhead, optimization |
| Memory expansion formula (`3w + w²/512`) | EVM-like placeholder | MILK-15 memory high-water/workloads and DoS analysis |
| `DEFAULT_GAS_LIMIT` | `10,000,000,000` gas (recalibrated from 10^7 placeholder; unmeasured default) | Host default/host resource policy and measured gas/workload runs (10^7 ≈ only ~10 spike Keccak-f perms; signing-scale ≈10^12 estimated; pending final calibration) |
| `FRAME_OVERHEAD_BYTES` | `64` bytes per frame | MILK-15 frame memory measurements / implementation layout |
| `MAX_CODE_BYTES` | `16 MiB` | MILK-15 bytecode-size measurements (Keccak/curve/SLH-DSA-like code sizes) |
| `MAX_FUNC_COUNT` | `65,536` | compiler/function usage and review surface |
| `MAX_ARTIFACT_BYTES` | `32 MiB` | artifact/table/code limits |
| `default` profile | 1,024 words/frame, 256 frames, 64 MiB, default gas above | MILK-15 stack/call/memory high-water marks; North Star default limits preserved unless revised |
| `researcher` profile | 65,536 words/frame, 2,048 frames, 4 GiB, host `--gas` | MILK-15 high-water and researcher workloads; stays within hard ceilings |
| Hard ceilings | 2^20 words/frame, 2^16 frames, 4 GiB total live, gas 2^63-1 representability | North Star §1.5 fixed ceilings; changes require owner/spec revision |
| Paged budgets | resident 256 MiB, disk 8 GiB | host paging measurements/admission analysis |
| Admission host overhead | placeholder constant (to be measured) | implementation/admission implementation |
| `MAX_CERT_BYTES`, max invocations/args | 16 MiB / bounded constants | certificate format/certifier usage and DoS review |
| Conformance counts/coverage targets | at least one per opcode/trap/limit/tamper class; no fixed counts yet | MILK-15 and implementation test plan review |

### 11.2 Open questions / dependencies

1. **MILK-15 sizing outputs and machine-model comparison:** initial drafting predated MILK-15; the spike now measures the naive pure-bytecode stack prototype at 927 perms/s (≈108× below ≥10^5) and 19.9k modmuls/s (≈50× below ≥10^6), 4.1–5.3× slower than S1 AST, with high-water marks 4–6 stack words / 2–4 frames / 2,624–10,752 B. A fair stack-vs-register comparison is running and the machine model may change; `vm-isa-1` remains owner-decided stack pending that result and any register VM would be an owner-approved versioned `vm-isa-2` revision, not a silent change.
2. **Final gas schedule and code-size limits:** await MILK-15/follow-up measured opcode/workload/gas/bytecode-size numbers and adversarial DoS review; current constants (including recalibrated `DEFAULT_GAS_LIMIT = 10^10`) are unmeasured placeholders pending calibration.
3. **Built-in profile presets/default gas:** confirm `default`/`researcher` presets and host default gas policy; North Star default limits (1,024/256/64 MiB) and hard ceilings are carried verbatim, `DEFAULT_GAS_LIMIT = 10^10` is a recalibrated unmeasured default pending host policy and final calibration.
4. **Paged budgets and admission details:** confirm resident/disk defaults and host overhead constants; admission must precede execution and return `Unknown { reason: MemoryUnavailable }`.
5. **Conformance evidence scope:** North Star's Options A/B/C remain open; VM conformance requires the internal differential suite + independent reference interpreter regardless.
6. **Future precompile proposals:** none initial; any later proposal follows North Star §1.5 one-PR process with pure-bytecode baseline and exact gas-equivalence template.

### 11.3 Change policy

- This document is `vm-isa-1` draft; normative changes require an update here plus corresponding `isa_version`/`gas_schedule_id`/verifier/VM/compiler version bump as applicable and conformance-vector updates.
- No implementation may silently: enable `0x5A` or any gas-introspection opcode, add a precompile/native crypto opcode, add ambient IO/state/syscall opcode, accept a gas/memory/stack/call limit exceeding profile/hard caps without recorded override, treat sticky limits/traps/OOG as normal rejection/accept/`HOLDS`, catch/convert sticky failure into `Revert`/status `0`, replay ATTACK certificates under mismatched profiles/identities, or change gas outcomes without a schedule ID bump. Normal `REVERT` must return declared rejection (§3.4) and top-level `Revert` stays decidable non-accept; sticky `OutOfGas`/`Trap` always abort execution-wide to `UNKNOWN`.
- Unmeasured defaults are explicitly labelled; no report or PR may cite placeholder numbers as measurements. Deviations from the merged North Star (`design/north-star-user-defined-curves-and-slh-dsa.md` on `main` @ `b86a537`) require an explicit deviation note and owner review; this revision aligns with merged North Star's normal-rejection vs sticky-failure taxonomy and claims no contradicting deviation (§1.4.9).
- The trusted core review surface is: opcode semantics/gas schedule, bytecode format/decoder, verifier, VM runtime/limits/admission, determinism/identity hashing, certificate parser/replayer, and host metering/reporting. Changes to these require independent adversarial review using at least the attack classes in this document plus any precompile template requirements.

### 11.4 Adversarial review attacks (10)

1. **Placeholder numbers cited as measured:** use a draft default (gas cost, code cap, profile limit) in a report/PR as a measured performance or soundness fact; require explicit "unmeasured default" labelling and MILK-15 measurement citation before claiming results.
2. **Silent gas-schedule drift:** implementation changes a `G_*` constant/formula without bumping `gas_schedule_id`/hash; artifacts/certificates could replay with different gas. Tests must catch schedule hash mismatch and review must require bump.
3. **Precompile/opcode smuggling via version-1:** introduce hash/curve/keccak opcode or "temporary" precompile without following one-PR template/versioning; verifier must reject any non-table opcode and change policy requires separate approved PR/version.
4. **Register/ambient IO creep behind flag:** add hidden register/memory/IO behavior or execution mode not in `vm-isa-1`; spec/verifier/bytecode format forbid, and any extension requires version bump and owner decision per §1.2/§8.3.
5. **Hard-ceiling overrides hidden or defaulted:** change hard ceilings/presets or make `--allow-over-hard-cap` implicit; require recorded flag/profile fields, versioning, and admission tests; hard ceilings stay North Star values unless revised.
6. **MILK-15 contradiction handled silently:** new measurements conflict with draft defaults/stack choice and implementer updates spec without version bump/review; require documented deviation/versioned revision and updated conformance vectors.
7. **Gas introspection loophole:** add "diagnostic" opcode/profile flag exposing remaining gas or host counter, or expose gas through trap/output timing; `0x5A`/metering rules and adversarial review must block, requiring North Star revision if ever proposed.
8. **Certificate/profile compatibility drift:** change certificate schema/profile record/verifier without version bump or legacy handling; old certificates could be accepted under new semantics or new under old; require versioned `certificate_version`/engine/profile checks and reject mismatches.
9. **Ambiguous normative language/undefined behavior:** leave trap/OOG ordering, operand order, rounding, signed division, memory expansion, or profile override semantics ambiguous enough for two implementations to diverge; require concrete wording + differential vectors for each row/edge (this document's ambiguity attacks are living checks).
10. **Open questions falsely closed or ignored:** treat MILK-15/recalibrated defaults or the running stack-vs-register comparison and precompile/conformance option questions as resolved by silence; report must state unmeasured defaults/open items, and owner-required decisions (machine model/register VM, precompiles, hard ceilings) stay open/versioned rather than assumed.

---

## Appendix A. Quick invariant checklist for reviewers

- [ ] Every verdict/certificate includes the exact profile record (name, base, stack, call depth, memory, gas, gas schedule, hard-cap override) and artifact/compiler/VM/verifier/gas hashes.
- [ ] Normal declared rejection (`REVERT` returned status `0` + returndata; top-level `Revert`) is decidable non-accept; sticky gas/memory/stack/call-depth exhaustion, any trap, or rollback/abort never becomes normal rejection and maps to `UNKNOWN`/rejected, never `HOLDS`/accept.
- [ ] No precompile, no ambient IO, no program-visible gas (`0x5A` rejected), no program-addressable registers, no dynamic jumps into data.
- [ ] Bytecode is verified (format, opcodes, immediates, jump destinations/JUMPDEST/same-region, static stack height against profile, no unreachable bytes) before any execution.
- [ ] Exact per-op gas ordering and `gas_used` recorded; memory cap includes all live frames/stacks/linear memory/returndata buffers/output temporary; admission precedes execution; zero-length `MCOPY`/`RETURN`/`REVERT`/`RETURNDATACOPY` are base-only no-ops.
- [ ] `ATTACK` certificates re-execute every required invocation under the same verified engine/profile/hashes and reject any divergence/non-success/profile mismatch; replay never trusts recorded outcomes.
- [ ] Conformance differential (production VM vs independent reference interpreter) agrees bit-for-bit on outputs, gas, traps, boundaries; vectors are reference-generated; unmeasured defaults are labelled.

