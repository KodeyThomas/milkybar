# North Star: User-Defined Curves, Hash-Based Signatures, and Evaluations

**Status: DESIGN DOCUMENT ONLY — no implementation commitment and no new soundness claim.** Baseline is `origin/main` at `4fd4c8ad6`; code citations are to that tree. Everything below is a proposal to be split into
reviewed stage amendments. Inherited S1/Part A rules (hygienic non-recursive `fn` macros, the S1 gate) and unresolved Part B soundness items remain in force; where this document conflicts with an earlier sketch,
the reviewer must treat the stricter reading as binding.

## 0. What was verified, and scope of scheme examples
- **Current code (verified).** Value types are `Scalar`/`Point`/`Bytes`/`Bool` plus `String` tags (`crates/milkybar-core/src/runtime.rs:13-20`, `analyzer.rs:39-44`); scalars/points are
  `curve25519_dalek::Scalar`/`RistrettoPoint` (`runtime.rs:4-5`). `hash_values` is the only concrete hash: Milkybar's `"milkybar-v1"` encoding with SHA-256 (`runtime.rs:427-450`); `hash_scalar` reduces 64 bytes mod
  the Ristretto order (`runtime.rs:448`). Only `Ristretto255` is accepted (`runtime.rs:144-149`, `analyzer.rs:23-24`); group syntax `group IDENT = IDENT;` (`parser.rs:330-341`) has no model/implementation slot.
  Symbolic scalars are polynomials over `curve25519_dalek::Scalar` (`attack.rs:35-36`); points are `Poly * G` (`attack.rs:89`); bytes/bools/strings are opaque with no words/bitvectors (`attack.rs:87-93`). Per-slot
  attacker options are only `Honest | Replay | Chosen | Offset | Identity` (`attack.rs:605-612,671-681,875-935`): `Chosen` sends a fresh point or 32 random bytes, `Identity` zero/identity/empty
  (`attack.rs:928-933`). No signature, encryption, MAC, pairing, array, struct, loop, module, or evaluated-program facility exists; README limits (`README.md:101-112`) are accurate.
- **FIPS 205 facts used here (verified from NIST FIPS 205 §11/Table 2).** 12 parameter sets: n∈{16,24,32}, h∈{63,66,64,68}, d∈{7,22,8,17}, a∈{6..14}, k∈{14..35}, lgw=4, m∈{30..49}, signatures 7,856–49,856 B, public
  keys 32–64 B; SHAKE instances use SHAKE256 for `H_msg/PRF_msg/F/H/T_l`; SHA-2 instances use SHA-256 (128-bit sets) or SHA-512 (192/256-bit sets) with MGF1/HMAC. Byte layouts/edge cases come from the FIPS text and
  ACVP vectors during implementation.
- **leanSPHINCS is framing, not a concrete target:** the local research snapshot (`/Users/kodey/personal/research/leanSPHINCS/lean-sphincs` at `164608fb`) is evidence only that a different user-implemented
  hash-signature design (a parameterised variant with pruning profiles and its own spec, `formal/Scheme/Spec.lean`) can be framed as an ordinary Milkybar library. We do not commit to its parameters, spec, vectors,
  conformance, or port; they are not dependencies or open questions. **Consequence:** nothing scheme-specific (WOTS/FORS/ADRS, SHAKE/SHA-2, parameters, vectors) enters Milkybar core or stdlib. FIPS 205 is only an
  optional public-vector reference/worked example, not a mandatory conformance target; any user-defined scheme must fit the same library interfaces with zero core changes.

## 1. What the current design cannot do and must gain

### 1.1 Integers, bytes, and feature justification for both schemes

Curves need 255–448-bit fields/scalars, modular inversion/sqrt, constant tables, and fixed-width encoding/decoding. Example hash-signature schemes (SLH-DSA and the illustrative lean-style variant) need byte
strings, word arrays, 64-bit lane arithmetic for Keccak/SHA-2, slices/indexing/bounds checks, bounded loops over tree heights/chains/FORS, parameter constants, and (SLH-DSA h up to 68) index/bit arithmetic wider
than 64 bits or byte helpers. `u8/u32/u64` alone cannot express a 255-bit field; we need fixed-width ints (at least u8..u256/u512 or u64 + bignum), a bignum/modular-integer facility or library (M7; justified by
curves, **not** required for example hash-signature schemes), bytes/arrays/slices, structs/enums, constant tables, bounded loops, and the Turing-complete tier below. Fixed-width overflow, out-of-range shifts,
aliasing, and bounds failures must have defined deterministic semantics; none may be undefined behaviour.

| Feature | FIPS 205 (optional reference) | User variant (framing) | Curves | Notes / avoid over-building |
|---|---|---|---|---|
| bytes/slices/fixed arrays `[T; N]` | yes (ADRS, sigs, trees) | yes | yes (encodings, limbs) | core |
| u8/u32/u64 wrapping + shifts/rotates | yes (Keccak/SHAKE, SHA-2) | yes (Keccak-256/SHAKE256) | encode only | core |
| bounded loops + constant tables | yes (rounds, heights, k/a/d) | yes (+ counter grind) | yes (bits, limbs) | core |
| >64-bit ints / bignum | h=68 indices only | no (h=28; N=18-byte R counter) | **yes** (255+ bit fields) | bignum for curves; example hash schemes need u128/bytes; variant R = 144-bit byte counter |
| structs/enums/records | convenient | convenient | convenient | byte offsets suffice; defer to M4, no special-casing |
| parameterised hash via module/generic params | 12 sets, SHAKE/SHA-2 | different n/K/A/V/W/T/FRAME | field/curve params | module/const params suffice; closures mainly games |
| closures/function values | not required | not required | not required | M6 games/oracles; not crypto core |
| mutable state/stateful signatures | stateless | stateless (bounded) | local state | explicit state values for future XMSS/LMS; unseen variant |
| unbounded loops/recursion | not required | counter grind to 2^32 wants while/break | fixed loops suffice | "like Rust" programs/evaluations need it; fuel covers it |
| sandboxed vector IO + seeded RNG | yes (KATs) | yes | yes (Wycheproof) | no ambient IO/network/clock/OS RNG |

### 1.2 Layered language, Turing-complete tier, fuel, and conservative discipline

Three layers with one-way containment:
1. **Protocol layer** (roles, steps, sends, `verify`, `threat`, `goals`; S1 `fn` macros) stays total, finite, and statically analysable; it compiles to a finite controller/IR (§1.5), never to Turing-complete
   library code. S1 macros remain non-recursive, hygienic, AST-to-AST, bounded by `MAX_EXPAND_DEPTH=32` and `MAX_EXPAND_NODES=8192`. No loops, unbounded recursion, or mutable heap here.
2. **Declaration/model layer**: closed user models for hashes, groups, signatures, interfaces, vector/test blocks, obligations, assumption records. A library function's abstract meaning is **its declaration, never
   inferred from its body**.
3. **Implementation tier** (library bodies, helpers, evaluators/games): general-purpose, Turing-complete, systems-flavoured code executed under explicit **gas/fuel**. Only here do `while`, general recursion,
   mutable arrays/structs, and arbitrary algorithms live. Protocol expressions may call implementation functions only through a declared model/interface; model-less helpers are unreachable from protocol expressions
   (S2 confinement extended to the Turing tier).

**Fuel and outcomes.** Steps, memory expansion, stack/call depth, and (when later approved) precompile costs are charged deterministic gas. Out-of-gas, memory/depth exhaustion, invalid jumps, and traps produce a
distinct `OutOfGas`/`Trap` outcome — not `false` and not `true`. A verifier that does not terminate is **not an accept**. Any explored path exhausting gas/trapping makes its goal `UNKNOWN`, never `HOLDS`, and an
`ATTACK` certificate whose replay exhausts gas is rejected; this is unconditional, with no heuristic "could affect a goal" filter (undecidable under Turing completeness). An
obligation/KAT/test/vector/differential/fuzzer/game trial that exhausts gas or traps is inconclusive (never pass/a win/witness), blocking `HOLDS` as `UNKNOWN`. Baseline currently aborts the whole run on `Ev::Fatal`
(`attack.rs:737,790,801,858`), so U2.3's role-local stuck semantics must land before implementation code is callable from protocols. Wall-clock caps are optional operational aborts (`AbortedByTime`, UNKNOWN) and
must never appear in a semantic certificate; only deterministic gas/memory counts are normative. Stack depth, call depth, memory cap, and gas come from a named **resource profile** (default plus larger
researcher-selectable profiles) whose name and effective limits are recorded in every report, verdict, and certificate; replay uses the same profile and a mismatch rejects the certificate or yields `UNKNOWN`.

**Conservative static discipline over Turing-complete code.** Termination is undecidable, so the label checker (trusted core) proves an over-approximation and refuses what it cannot check: (a) taint/secret labels
flow over-approximated through locals, closures, mutable arrays/structs, aliases, and calls; (b) secret-tainted values may not influence branch conditions, loop bounds, array indices, shift/rotate amounts,
allocation sizes, RNG draw counts, or observable gas unless an explicit annotated `declassify(...)`/leaky model acknowledges it (printed as an assumption); (c) declassification is never inferred from a body or
vector pass; (d) mutable containers carry labels at field/element-region or whole-object granularity (joined on write, returned on read; allocation-site labels when aliasing cannot be disambiguated), so writing a
secret through an alias taints the region and no alias launders Secret→Public; (e) unsupported features are impossible and anything unlabelable/unboundable is rejected, never assumed public.

**What is given up vs the total fragment:** termination guarantees for implementation calls; exhaustive concrete enumeration over implementation input spaces; expansion-time complete reduction of implementation
code; claims that concrete verifiers always terminate. **What remains guaranteed:** protocol layer total and finite; search finite/exhaustive-or-UNKNOWN; conservative static types/labels; deterministic execution
relative to source/VM hashes, seed, and gas; every verdict relative to printed models, obligations, bounds, gas, seed; `ATTACK` replays under reference semantics; abstract library models stay declarations. **Loops
+ recursion vs a totality checker (recommendation):** allow bounded `for`, `while`, and general recursion uniformly under gas. A termination checker plus an "unbounded" escape hatch adds a large trusted analysis
(termination metrics, mutual recursion, closures), remains conditional when the hatch is used, and splits the semantics; gas is one uniform story and keeps the protocol layer total. Optional structural-recursion
lints are fine, not soundness-bearing.

### 1.3 General-purpose features, minimum set, and deliberate omissions

For writing primitives and evaluations "like I'd write in Rust" (M4/M6), the implementation tier provides: typed structs/enums + pattern matching (no inheritance), fixed-width ints + byte arrays/slices with bounds
checks, mutable locals/arrays/structs with checked indexing, modules/`use` imports (sandboxed relative paths, content hashes), module type/const parameters and generics, closures/function values (deterministic, for
hash parameters and adversaries), explicit seeded `Rng` streams, and declarative sandboxed vector IO. Deliberately omitted: `unsafe`/raw pointers/FFI, threads/shared concurrent state, ambient IO/network/clock/OS
randomness, runtime code generation/reflection, unbounded macro expansion, and user-supplied native code. These would enlarge the trusted core, break reproducibility of gas/certificates, or open label-laundering
and supply-chain paths. Closures capturing mutable secrets are rejected by the label checker or carry the captured labels.

### 1.4 Determinism and the conformance-vector harness

Pure library functions are deterministic; randomness is an explicit capability/stream. Tests, games, and evaluators receive deterministic streams derived from a recorded master seed and trial index; protocol
`random` remains harness-managed with recorded concrete seeds for replay. Implementation-tier code has no ambient RNG/clock/network. Hash-map iteration, alias order, and optimizations must not affect outputs, gas,
or diagnostics; results are keyed to source/library content hashes, compiler/VM-spec version, gas schedule, fuel, and seed. **Vector harness as part of the library format (sketch):** `vectors
"vectors/keccak256.txt" format = hex_in_out;` or `vectors "vectors/slhdsa128s.rsp" format = nist_rsp(parameter_set = "SLH-DSA-SHAKE-128s");` plus Wycheproof JSON adapters. Adapters parse sandboxed relative files
into typed records `Vector { parameters, inputs, expected, negative/policy flags }`; content hash is printed on assumptions. Rules: declared parameters must match the library's configuration; positive vectors
require exact expected output where deterministic, or verify-expected + sign-verify round-trip with explicit seeded randomness for randomized paths; negative/Wycheproof vectors must observe the declared rejection
("acceptable" needs an explicit policy annotation, never silently passes); vacuity checks mirror S2 (tested side is a direct call on constant inputs, at least one vector, no constant-equals-constant or length-only
tests); parsing is bounded/resource-accounted. Passing vectors is evidence about tested inputs, not proof of a model.

### 1.5 Performance and execution: locked-down EVM-style VM (no initial precompiles)

**Decided direction (owner, 2026-12-17): a compiled language targeting a locked-down EVM-style VM.** Both protocol and implementation code compile ahead-of-time to bytecode for a Solidity/EVM-style **deterministic
stack machine** whose writable yellow-paper spec (opcode results, trap/overflow rules, gas, memory, stack, calls, bytecode format) is part of the small trusted core (M5). Post-M5 production programs are not
interpreted, not transpiled to Rust, and not run on an ambient JIT; there are **zero initial precompiles**. (The pre-M5 existing AST reference evaluator is an interim development/verification exception only,
pending the M5 compiled pipeline; the owner's compiled direction governs the post-M5 semantics.) Words are 256-bit: smaller fixed ints mask/check per source semantics; bytes live in bounded linear byte memory;
wider integers/bignum are multi-word limbs in user code, so 256-bit words do not cap curve sizes. There is no ambient IO, jumps are restricted to validated destinations, calls are depth-limited, memory grows only
with gas, and every opcode has explicit gas as the fuel mechanism.

**Recommended VM shape and resource profiles (owner questions: stack size, registers, heap).** Pure stack machine with **no program-addressable registers** (only hidden VM `pc`, stack pointer, frame pointer, gas
counter). Stack depth, call depth, total live memory (operand stacks + call frames + linear byte memory), and gas are parameters of a named **resource profile**, not VM constants. The conservative `default` profile
sets **1,024 × 256-bit-word operand stack per frame (32 KiB), 256 call frames, 64 MiB total live memory, and host-configured default gas**; researchers may select larger named/CLI profiles per run or evaluation,
e.g. `--profile researcher --stack 65536 --call-depth 2048 --mem 4GiB --gas <n>` (illustrative values, not measurements). Every report, verdict, and certificate records the profile name and effective limits; the
checker replays under the same profile, and differing profiles are not comparable (a replay profile mismatch rejects the certificate or yields `UNKNOWN`). The bytecode verifier computes its static
stack-height/underflow/overflow bound against the selected profile; the compiler spills values to linear memory when code needs deeper stacks, so stack depth need not grow unboundedly. There is **no general-purpose
or GC heap**: only per-frame zero-initialized, bounded **linear byte memory** (EVM-style, word-granular growth charged as gas and counted against the profile's total memory cap). Arrays/structs/locals, closure
environments, and dynamic buffers use static frame layout or explicit bounded allocations in that memory (a user/library deterministic allocator may manage a reserved region, metered and label-tracked; never
ambient host heap/pointers).

**Hard ceilings and host memory.** The trusted core enforces hard default ceilings per execution: **4 GiB total live memory, 2^20 operand-stack words/frame, and 2^16 call frames** (plus host-configured gas quota).
A profile cannot exceed them without an explicit host-operator flag `--allow-over-hard-cap`, which is recorded and printed and remains admission-checked. Before execution the host checks that the requested profile
fits available committed memory; if not, the run is refused before starting as `Unknown { reason: MemoryUnavailable }`, never left to the OS OOM killer, partial execution, or `HOLDS`. An optional explicit `--paged`
mode may back linear memory with bounded disk pages for larger profiles; gas still charges logical memory deterministically and values stay unchanged, while page I/O affects only wall clock (I/O failure or
`AbortedByTime` yields `UNKNOWN`). Exceeding any profile limit or ceiling during execution is `OutOfGas`/`Trap` -> non-accept/`UNKNOWN`, never accept/`HOLDS`.

**Basic opcode set must express every primitive with no precompile.** Arithmetic includes ordinary 256-bit word arithmetic plus ordinary modular/wide arithmetic opcodes justified as the VM word's own arithmetic (as
in the EVM): `ADD/SUB/MUL/DIV/REM/SDIV/SREM`, `ADDMOD/MULMOD` with mathematically exact 512-bit intermediate modulo a 256-bit modulus, wide low/high product (or equivalent), `EXP` (gas-priced), comparisons, bitwise
ops, shifts/rotates, memory load/store/expansion, stack ops, validated jumps/control flow, calls/return/revert/trap. These are **basic opcodes, not precompiles**, intended to make 256-bit field/scalar arithmetic
code (curve fields, scalar fields, limb bignum) feasible; measured benefit is a spike question. Library code cannot read gas/remaining budget or any charge counter (host/VM metering reports gas only outside program
semantics; prevents fuel-dependent branching/non-monotonic verdicts/covert channels). Keccak-f, SHA-2, bignum, curves, signatures and every other primitive are ordinary library code compiled to this bytecode; **no
precompile and no hardcoded crypto opcode exists initially, including no keccak-f.** A baseline benchmark must honestly measure and publish pure-bytecode speed/gas/size on named workloads (Keccak-256/SLH-DSA-like
sign, P-256 modular multiplication/scalar multiplication); these numbers are the evidence future precompile proposals cite. Compiled pure-bytecode sizing targets for this no-precompile baseline remain ≥10^5
Keccak-f permutations/s and ≥10^6 256-bit modular multiplications/s on one core if interactive signing is desired; if pure bytecode misses them, that is an honest finding, not a reason to sneak in an opcode.

**Compile pipeline, protocol lowering, and analysis soundness.** Pipeline: parse + hygienic bounded S1 macro expansion -> type/label/capability check -> canonical IR -> bytecode -> bytecode verifier -> VM execution
under gas. The **protocol layer lowers** to a total, finite, host-mediated controller/transition IR (roles, steps, sends, asserts, goals, capability calls); implementation calls must resolve to declared
models/interfaces. Abstract analysis consumes the closed declarations + canonical protocol IR, never library bodies; concrete `run`, obligations, tests, and certificates lower protocol controller and
library/evaluator bodies to bytecode and dispatch calls through the capability table. **Analysis remains sound on compiled code** by reading source/canonical IR for abstract claims, while every concrete artifact is
verified before execution: the bytecode verifier checks format/version, allowed opcodes/immediates, valid control-flow/jump destinations (structured/table-validated; no jump into data), statically bounded
stack/underflow/overflow computed against the selected resource profile, code size, call-depth/memory ceilings, declared-interface/capability call targets, artifact manifest, and known gas schedules; malformed
bytecode is rejected, never run. The compiler spills excess operand values to linear memory when code would exceed the profile's stack bound, so deeper computation does not require unbounded stack. The verifier
cannot prove semantic lowering, so compiler correctness stays a printed trusted-core assumption (reviewed, differential-tested against a simple reference evaluator; a verified/certifying compiler is future work).
Artifacts/caches record source/IR/bytecode/compiler/VM/gas hashes; any mismatch, unmodeled call, or verifier/compiler/VM disagreement rejects execution or yields `UNKNOWN`, never `HOLDS`. Gas exhaustion on any
compiled run maps to non-accept/`UNKNOWN` (or rejected certificate), never false/true/`HOLDS`.

**Precompile proposal process (later, one at a time, each its own PR).** Initial design has zero precompiles. A future PR proposes one fixed-domain pure operation and must include: (1) named workloads and measured
pure-bytecode baseline (current VM/compiler, no precompile), plus prototype speedup per-op/end-to-end including gas-counter overhead; (2) canonical reference bytecode in repo, exact input/output byte ranges, domain
constraints, and trap behavior outside it; (3) bit-exact differential tests + KAT vectors (official, boundary, randomized/seeded, cross-platform) against reference bytecode; (4) proposed gas formula/constant
derived from reference bytecode gas (default: equal gas on the fixed domain so outputs/out-of-gas verdicts cannot change; deviations need semantic/soundness analysis), with under-pricing/DoS analysis; (5)
trusted-core impact: native kernel, manifest/spec version, dependencies, review surface, versioning/gating, core listing; (6) cross-platform determinism/reproducibility, exact memory-range rules, input/output range
aliasing semantics; (7) independent adversarial review gate — attack classes: non-equivalence on edge/domain inputs; gas under-pricing DoS or formula mismatch/overflow; out-of-bounds memory reads/writes/ranges;
overlapping/aliased input/output ranges; cross-platform nondeterminism (integer width, endianness, host library); version/cache/manifest mismatch; invalid-input trap divergence; interaction with
compiler/verifier/stack typing; gas undercount in metering; bytecode-vs-precompile disagreement on certificates/replays; (8) CI passing differential tests and measured speedup on named workloads; acceptance only by
independent review.

**Post-M5 direction; pre-M5 reference path.** AST tree-walking interpretation, interpreter-only execution, register-VM substitution, transpile-to-Rust + `cargo`, and ambient JIT/Cranelift are ruled out for the
post-M5 production/verdict-authority path. Until the compiled pipeline lands in M5, the existing AST tree-walking evaluator/attack engine remains the explicit M2–M4 reference/verdict authority (M3's `HOLDS`
therefore comes only from that labelled pre-M5 reference path), and a simple tree-walking evaluator stays test-only for compiler differential checks after M5. Any response to missed performance targets stays within
this compiled stack-VM design: compiler/opcode/gas-schedule optimization, later precompiles under the process below, or batch-only workloads. All performance numbers remain unmeasured until MILK-15 reports.
Memoisation helps repeated trees/vectors but must not change gas/outcomes: charge stored gas and account memory identically, or keep it outside verdict-authoritative semantics.

**MILK-15 sizing spike and criteria.** Companion spike MILK-15 sizes the decided compiled stack VM (opcode-set cost, compiled pure-bytecode Keccak/curve baselines, gas/metering overhead, compiler/code size, and
stack/memory/call-depth high-water needs from Keccak/curve/SLH-DSA-scale workloads); it no longer decides whether to compile. Its numbers had not landed when this was written, so these are assumptions/targets to be
settled by it. Structural order-of-magnitude estimates, not measurements: a Keccak-f permutation is ~24 rounds × ~25 lanes × a few ops (order 4×10^3 lane ops); FIPS 205 128s signing structurally hashes FORS
(k=14,a=12: ~14·2^12 leaves plus trees, ~1.1×10^5 F calls) and rebuilds d=7 subtrees of h'=9 (512 WOTS+ leaves × 35 chains × 15 steps ≈2.7×10^5 hashes/layer, ≈1.9×10^6 total), i.e. ~2×10^6 hash calls/signature
(FIPS 205 is an optional public-vector reference workload, not a mandatory target). Unmeasured sizing targets: compiled stack VM ≥10^5 Keccak-f permutations/s and ≥10^6 256-bit modular multiplications/s on one
core. Arithmetic lower bounds only: FIPS 128s's ~2×10^6 hash calls are ≥20s at 10^5/s before multi-block calls/overhead; P-256 scalar mult (a few thousand modmuls) is milliseconds at 10^6/s before overhead.
Reaching 10^5/10^6 is the production-VM target; 10^4–10^5 perms/s (below target) leaves hash-heavy signing batch-only; below 10^4/s is a project-level risk (§8) addressed by compiled-VM/compiler/gas optimization,
later precompiles, or batch-only semantics, not by changing the compiled direction. Attack search never runs a user signing body per symbolic configuration: symbolic models search; bounded concrete passes
(mutation/verify-bypass, honest signing-oracle queries for a witness, and certificate instantiation) may execute user sign/verify once per candidate/witness with fuel/seed recorded; uninstantiable symbolic attacks
yield `UNKNOWN`, never `HOLDS`.

## 2. Two levels of analysis and how they connect

### 2.1 Abstract level: a declared group model

A curve library declares a **group model**; the engine checks concrete obligations and prints the declared model. Non-normative sketch:
```milkybar
curve P256 {
  model prime_order_group(order = <q>, cofactor = 1, generator = G_enc,
                          scalar_encoding = canonical, point_encoding = <name>);
  fn add(a: Point, b: Point) -> Point; fn neg(a: Point) -> Point;
  fn mul(s: Scalar, p: Point) -> Point; fn encode(p: Point) -> Bytes;
  fn valid_encoding(b: Bytes) -> Bool; // canonical, on-curve, in <G>
  fn decode(b: Bytes) -> Point;        // partial: invalid -> Stuck/non-accept/UNKNOWN; Option stays implementation-tier
  fn scalar_add(...) ...
  obligations group_laws, encoding_roundtrip, generator_order, canonical_decode, ...;
  vectors "vectors/p256.json" format = wycheproof;
}
```
**Closed encoding deduction and subgroup discipline.** Under the declared canonical bijection (an obligation, printed assumption), symbolic `encode(P)` is a structured `Enc(P)` byte term, not opaque random bytes
and not a hash; `Enc` is injective symbolically (`Enc(P) == Enc(Q)` iff `P == Q`). Known `Enc(P)` yields `P` in `Know` (reverse deduction), known/derivable `P` yields `Enc(P)` (synthesis for encoded-Point wire
slots), and `decode(Enc(P)) = P`. Arbitrary non-`Enc` bytes decode only via a concrete mutation candidate; they never become a symbolic Point or silently deps-opaque secret, and an invalid decode is
`Stuck`→non-accept/UNKNOWN, never an arbitrary Point; symbolic reasoning depending on an unrepresentable concrete-only decode yields `UNKNOWN`, never `HOLDS`. Protocol expressions have no `Option` type:
helpers/keystore code may return `Option` inside the implementation tier, wrapped by `valid_encoding` and partial `decode`; only `encode`/`decode`/`valid_encoding` have these rules (scalar
`encode`/`compress`/`frame`/`try_reduce` remain excluded, §2.3). `Enc(P)` carries fixed `encoded_bytes` length and concrete bytes from the user library; wire options act on group elements then encode (`Chosen:
Enc(s*G)`, `Offset: Enc(P+G)`, `Identity: Enc(0)`), while malformed/non-canonical bytes are a separate concrete decode-execution pass. **Cofactor > 1:** `prime_order_group` symbolic `Point(Poly)` always denotes an
element of the prime-order subgroup `<G>`; F_q algebra (including cancelling cofactor h) is valid only under the declared, printed assumption that `decode`/`valid_encoding` reject every non-subgroup point.
Obligations sample full-curve points, pure torsion candidates `q*P` (order dividing h) and mixed `P+T` (P in `<G>`, T order dividing h), require non-subgroup encodings be rejected, and require `q*decode(b) ==
identity` for every accepted decode; cofactor clearing must be explicit. These `q*decode`/`q*T` probes require `gcd(q,h) == 1` (q prime > 2): `prime_order_group` declares and checks that coprimality, and
fixtures/models with `gcd(q,h) > 1` are rejected (no `HOLDS`) because `[q]` cannot separate an order-q torsion component from `<G>`; such curves need an explicit subgroup-membership rule/torsion-aware model. A
protocol admitting full-curve/torsion points cannot use `prime_order_group` and gets `UNKNOWN` (never `HOLDS`) until a torsion-aware model exists. A protocol keeps `group G = P256;` (or Ristretto255); one group per
protocol this phase (current code silently treats all generators as the same Ristretto base point and `Sym::Point` assumes one G, `attack.rs:89,119,147-150`; multiple groups must be rejected until a tagged
multi-group design exists). `Point`/`Scalar` operator semantics delegate to the selected group's declarations. **Symbolic-field parameterisation is mandatory:** `Poly` coefficients and `Echelon`/`Space` inverses
are hardcoded to ℓ (`attack.rs:35-36,271-359,396-433`) and `hash_scalar` reduces mod ℓ (`runtime.rs:445-448`); a group of order q needs coefficients in F_q (host big-integer modular arithmetic, fast path for
Ristretto ℓ), concrete `Value::Point` becoming a curve-tagged handle dispatched to the library, and scalar reduction mod q specified for `hash_scalar`/any conversion. Existing Ristretto255 protocols keep baseline
semantics; protocols using `Scalar` without a group remain on legacy implicit ℓ with a printed compatibility note.

The model is a **printed assumption**: every report states q, cofactor, primality-check method (e.g., declared prime + Miller-Rabin bases passed; not a proof), generator/encoding, obligation results, vector
counts/hashes, library content hash. `--strict` refuses positive user-model verdicts (`ModelRelativeHolds`/`ModelRelativeSimulatable`) unless explicit `--allow-user-model-holds` opt-in is passed; any `check` error
blocks both. **Concrete obligations (checked; failure blocks HOLDS/gates `check`):** sampled identity/closure and associativity/commutativity/inverse properties on special edges (identity, G, random multiples,
known small-order points); on-curve membership; generator non-identity and `q*G == identity`; scalar-mul consistency `(a+b)*P == a*P+b*P`, `a*(b*P) == (a*b)*P`; encoding injectivity/round-trip `decode(encode(P)) ==
P` and forward/reverse encoding rules; canonical decode rejects wrong lengths, out-of-field x≥p (when encoding metadata declares p), invalid y/off-curve, non-canonical sign/compression, identity encodings per
policy, and (h>1) checked `gcd(q,h) == 1` plus every derived pure/mixed torsion candidate (`valid_encoding` false; `q*decode(b) == identity` for every accepted point; fixtures with `gcd(q,h)>1` rejected); scalar
canonicality/range `[0,q)`. Sampling/vectors are spot checks, not proofs: a curve with a rare bug or a false declaration that passes obligations can still yield a model-relative `HOLDS`; hence assumptions are
printed and `--strict`/review exist.

### 2.2 Concrete level: the attacker runs the user's code

Because the curve is executed, attacks cross the abstraction boundary whenever protocols pass/decode raw bytes or use signature encodings. Extend the five current per-slot options (`attack.rs:605-612,875-935`) with
type/message-aware concrete mutations and solver-guided candidates, always executed through user code. Attack classes this finds when present:
- **Invalid-curve points:** decoder misses on-curve/subgroup validation or checks a wrong equation; attacker supplies a point on a twist/another curve with small order (or malformed coords); verifier multiplies by
  a secret and accepts/leaks. Generation uses model metadata where declared (field p, curve equation/twist info), else structured encoding mutations + bounded seeded fuzzing.
- **Cofactor/small-subgroup, missing subgroup checks:** if cofactor h>1, derive pure torsion `q*P` (order divides h) and mixed `P+T` from full-curve points, plus identity/known low-order vectors; protocols
  accepting raw encodings/signatures with a torsion component without subgroup checks are found. `q*T != identity` (q odd and `gcd(q,h) == 1`) probes the subgroup (`q*(P+T) = q*T`); fixtures/models with `gcd(q,h) >
  1` are rejected/no `HOLDS` (they need explicit membership testing). A decoder accepting T or P+T violates the `prime_order_group` obligation/model, and only a concretely violated protocol goal yields `ATTACK`
  (otherwise obligation failure blocks `HOLDS`: `UNKNOWN`). On cofactor-1 P-256 this is mainly a model/obligation check plus a composite-order toy fixture.
- **Non-canonical encodings:** x≥p, `x+p`, non-canonical sign/compression bits, wrong length, truncated/extended bytes, identity/infinity encodings, scalar encodings ≥q or `s+q`, zero scalar; accepted variants
  break binding/agreement/Fiat–Shamir injectivity or enable malleability even when algebra looks valid.
- **Malleability/identity:** `+1/+G` offsets, re-encodings, identity public keys (accept-all/trivial shared secret), low-order signature components; Schnorr `(R+G,s+1)` remains the baseline example;
  attacker-generated valid keypairs substitute for wire public keys to find authentication/agreement failures.
- **Verification bypass via malformed inputs:** mutation corpus/fuzzers call the user's verifier/decode on wrong lengths, bit flips, field-boundary bytes, off-curve points, cross-message/context substitutions; any
  acceptance on a message/context not honestly signed is an `ATTACK` with replay certificate.

**What concrete search cannot do:** prove absence of invalid-input acceptance (bounded/sampled, not exhaustive); find deep arithmetic bugs inside a correct-looking routine not exposed by behavior or vectors;
symbolically reason about invalid-curve relations unless lifted to concrete enumeration per configuration; model interleaving beyond existing session limits, side channels/timing, or multi-group/pairing algebra.
Fuel exhaustion/stuck on a path downgrades to `UNKNOWN`, never `HOLDS`.

### 2.3 Connection: buggy curve vs protocol using a correct curve

Two independent gates: (1) **model/obligation gate** — a curve whose declared model is violated by a concrete obligation (bad group law, wrong order, non-canonical decode accepted, encoding non-injective, composite
q caught, KAT mismatch) is `Error`/invalid and protocols using it cannot print `HOLDS`; (2) **protocol attack gate** — a correct curve with passing obligations may still have a vulnerable protocol (missing
decode-validity check, identity public key, signature malleability, missing domain separation), which concrete strategies find and replay. Reports distinguish “curve obligation failed” from “protocol accepted
malformed/attacker-substituted input”; neither hides the other. If a buggy curve passes sampled obligations, the abstract engine may print model-relative `HOLDS`; we state this honestly.

**Inherited traps that must not be re-opened:** (a) false HOLDS from opaque atoms/aliases (`README:111`; review B1-R2/B1-R3: `inv` opaque at `attack.rs:226-235`, `d*inv(d)` ≠ 1 symbolically, `Know::reduce` cannot
divide by `val=None` scalars) → closed models only, explicit concrete-value keys, no generic abstract scalar-valued symbols until U3.1/U3.2 site enumeration is closed; undecided comparisons/acceptance yield
UNKNOWN; (b) **oracle programming** for Bytes-valued modelled oracles (U2.1, B2-R2/B1-R3, both-session acceptance since `attack.rs:1386` only checks `accepted[0]`) → M3 gate: table keyed by structured concrete
arguments + symbolic consistency, frozen longterm answers, commitment-nonce set scoped to actual commitment bindings, no reprogramming of constant/commitment-independent queries; (c) **`try_reduce`/conversion
invertibility** (U2.2/B3-R2: `try_reduce(encode(x))=x`, `try_reduce(frame(x))=(8193+2^72 x) mod ℓ`; forward-only is false) → `try_reduce`, scalar `encode`, `compress`, `frame` absent from M2; any exposure needs
explicit reverse-deduction rules for every constructor it may receive and challenge reduction restricted to a direct modelled `random_oracle` call with a proven rule (`one_way` outputs have no collision-free
opaque-term rule: equality/verify/agreement checks relying on injectivity admit collisions or return `UNKNOWN`, never `HOLDS`); curve point `encode`/`decode` use only the closed bijection/subgroup rules of §2.1;
(d) **key blinders** (U3.3/B4-R2: no Revealed state, alias leak via `secret_deps`, simultaneous nonce+key) → no keyed-MAC/AEAD model until redesigned; (e) **confluence** (U4.2/B5-R2: disjoint-head pairs
order-dependent) → S4 equations deferred/unused; closed models avoid rewrite systems; (f) **repeat/len declassification** (review B7, U2.4: `len(repeat(...secret...))` public) → no `len`/repeat in protocol layer,
helpers confined, modelled fn has fixed `output_bytes`, secret-dependent loops/indices/allocation rejected; (g) `Sym::Bool` has no payload (`attack.rs:91`), so oracle tables use concrete structured values, not
`Sym` alone; (h) partial/trap functions must not abort/kill the attack (U2.3), and session abort must not skip delivery (MILK-11 corpus).

## 3. Signatures

### 3.1 User-declared abstract model and deduction rules

Milkybar ships **no signature scheme and no scheme-specific attack rules**. A user library declares a signature interface and assumed security model; concrete bodies (`keygen`/`sign`/`verify`) run for `run`, tests,
obligations, certificate confirmation, and are never unfolded symbolically. Sketch:
```milkybar
signature S {
  model unforgeable(security = euf_cma,          // euf_cma | suf_cma (required)
                    state = stateless,          // stateless | stateful; default stateless
                    unique_signatures = false,  // Bool; default false; legal extra assertion; true requires deterministic = true
                    alternate_encodings = [],   // closed list of named byte-alternative forms; default []
                    deterministic = false, pk_bytes = 32, sig_bytes = 7856,
                    domain_separation_tag = "...", lifetime = optional(u64),
                    hash_assumptions = [keccak256_model, shake256_model]);
  fn keygen(rng: Rng) -> (pk: Bytes, sk: Bytes);
  fn sign(sk: Bytes, msg: Bytes, rng: Option<Rng>) -> Option<Bytes>; // implementation-tier body: None -> Stuck/non-accept/UNKNOWN; or explicit state
  fn verify(pk: Bytes, msg: Bytes, sig: Bytes) -> Bool;
  tests roundtrip, tamper_reject, determinism_declared, length_checks, cross_context;
  vectors "...";
}
```
Bodies may be fallible (`Option` is an implementation-tier enum; `None`, trap, or invalid length maps to `Stuck`/non-accept and `UNKNOWN`, never arbitrary accept/HOLDS); a deterministic scheme passes no `Rng` (lean
`sign` is deterministic and `Option`/fallible, `Spec.lean:263-272`), and `deterministic = true` declares this (required by `unique_signatures`). Protocol expressions invoke the closed model, never carrying `Option`
values. The abstract engine gives the attacker exactly these closed rules (not a generic opaque `deps` atom that would imply a signature from its message or leak a key):
1. **Honest terms:** honest signer has `sk` secret, `pk` public; `sign(sk,m,ctx)` yields `Sig(sk,m,ctx,session/provenance)`, revealing neither `sk` nor signatures on other messages/contexts. A **verify oracle** on
   any `(pk,msg,sig)` accepts a valid honest-signer signature for the same key/message/context (or attacker-produced) and rejects mismatches. `euf_cma` forbids forging on unsigned `(m,ctx)`; `suf_cma` additionally
   forbids attacker-derived new valid signatures on already-signed `(m,ctx)`. Neither implies unique honest bytes: when `deterministic = false`, repeated honest signing-oracle calls on the same `(m,ctx)` return
   distinct valid `session/provenance` terms and bytes (e.g., hedged FIPS 205); each is an oracle output replayed by exact bytes. When `deterministic = true`, repeated honest signing repeats the same bytes;
   distinct valid encodings may still exist unless `unique_signatures = true`. Only `unique_signatures = true` asserts at most one valid byte string per `(pk,m,ctx)` (a user assertion, requires `deterministic =
   true`, printed).
2. **Signing oracle:** attacker may obtain honest signatures on chosen messages up to threat/session/query bounds, receiving signatures that can be replayed or sent on the wire; using a signature on another
   message/context/role/key triggers an explicit reuse check, not assumed success.
3. **Forgery rule:** attacker cannot derive a valid signature for an unsigned `(key,message,context)` unless `sk` leaks/is corrupted or a signing oracle exposes that `(m,ctx)`, provided the state/lifetime
   invariants of rule 6 hold (their violation invalidates this rule). Signatures do not compose on new messages and hash properties imply no forgery rules unless declared. Symbolic verification of unsigned-message
   terms rejects; undecided evaluation is `UNKNOWN`, not accept. EUF-CMA asserts neither byte uniqueness nor non-malleability on already-signed messages (rule 4).
4. **Same-message re-encoding/malleability (`euf_cma`):** `suf_cma` or `unique_signatures = true` disables attacker `AltSig` derivation: no distinct attacker-derived valid signature is derivable on an observed
   `(m,ctx)`, and obligation (8) tests declared transforms. `suf_cma` disables only adversarial derivation, not repeated honest randomized signatures (rule 1). `unique_signatures = true` is a printed user assertion
   legal with `euf_cma` or `suf_cma`, requiring `deterministic = true`; it asserts at most one valid byte string per `(pk,m,ctx)`. Otherwise (`euf_cma`, `unique_signatures = false`), observing `Sig(sk,m,ctx,p)`
   derives `AltSig(sk,m,ctx,p')`: one generic opaque symbolic witness is always admitted, plus a concrete transform for each declared `alternate_encodings` form (e.g., ECDSA `(r,s)->(r,q-s)`). The declared list is
   never exhaustive; concrete search instantiates declared forms, while the generic witness keeps any non-refuted signature-byte agreement goal `UNKNOWN`, never `HOLDS`, empty or non-empty.
5. **Attacker keys:** attacker may generate its own keypair and sign arbitrary messages under it; a public-key wire slot may be replaced by a valid attacker public key (attacker knows its sk), finding
   rogue-key/accept-any-key bugs without forging the honest key.
6. **State:** `stateless` permits re-signing identical messages/contexts; bounded `lifetime=N` (declared per-scheme caps) makes usage beyond N a signature-model violation. `stateful` requires explicit/linear state
   in the API: one-time state/leaf/counter is consumed once. Any reuse, rollback, or cap exhaustion is a model violation, not a synthesizable forgery: it invalidates unforgeability for that key and forces every
   goal relying on that model/key to `UNKNOWN`, never `HOLDS` (independent concrete goal violations can still be `ATTACK` with a confirmed certificate). Hidden mutable state is forbidden in library signatures; if
   state cannot be observed, the stateful model/claim cannot be used, and generic internal-OTS-reuse detection is not claimed without explicit state/hooks.
7. **Domain separation:** `ctx`/tag is part of the signed term and must be an explicit argument or declared framing; signatures for `ctx1` do not verify under `ctx2`. Concrete obligations sign under context A and
   require rejection under B/message/key/role variants; protocol-level reuse of one context for two purposes remains a provenance question the search checks. Missing tags/body bugs fail obligation or leave reuse
   attacks visible.
8. **Hash dependence:** scheme declarations reference assumed hash models with mandatory `output_bytes = n` for Bytes-valued functions (bits = 8n, e.g., `random_oracle(output_bytes=32)`,
   `collision_resistant(output_bytes=32)`, `one_way(output_bytes=32)`), printed with the signature assumption along with declared level (`euf_cma`/`suf_cma`), state, lengths, domain tag, lifetime,
   `unique_signatures`, `alternate_encodings`, and hash models. `collision_resistant` permits collision-free opaque-term equality (no attacker collision) but is not hiding/random-oracle and allows no
   programming/reverse deduction; `one_way` is a printed scheme assumption only, granting neither collision-free/injective equality nor hiding/programming (equality/verify/agreement/soundness checks relying on its
   injectivity admit a collision candidate or return `UNKNOWN`, never `HOLDS`; §6 M3); challenge reduction is `random_oracle`-only; the reduction from hashes to EUF-CMA/SUF-CMA is the **user's claim**, not checked
   or proved by Milkybar.

**Signing does not hide the message.** `euf_cma`/`suf_cma` are unforgeability assumptions only, never message secrecy: `sign(sk,m,ctx)` masks only `sk` and internal signer state/nonce, not `m` or `ctx`. Taint of
`m`/`ctx` propagates to the returned signature in `check` (sending a signature over a secret message needs explicit declassification or a declared hiding model, else rejected), and observing `Sig(sk,m,ctx,p)` in
the abstract attacker exposes `m`/`ctx` in `Know`, not concealing them; `sk`/state/nonce stay hidden.

**Why the engine does not symbolically unfold hypertrees:** `Sym` has only linear scalar polynomials, points-times-G, and opaque Bytes/Bool/Str (`attack.rs:87-93`), with no bitvectors/words; user byte-level code is
never symbolically executed. Hypertree structure is concrete library code for tests/obligations and concrete verifier behavior; abstractly a signature is one unforgeable term with declared provenance/context.
Symbolic tree unfolding is intractable and unnecessary, and opaque-atom approximations re-create the false-HOLDS traps of §2.3.

### 3.2 Concrete obligations, KATs, and what they do not prove

Before a signature model is used: (1) positive KAT/ACVP vectors pass exact byte equality (deterministic path) or verify-expected + sign-verify round-trip with declared seeded randomness; (2) sign-then-verify
succeeds over declared parameter sets, edge messages/lengths, and random seeds within gas; (3) declared determinism holds or randomized signing consumes only the provided stream; (4) tamper-rejection corpus (bit
flips, truncation/extension, zero/max signatures, wrong message/context/key/length) all observe `false`/declared rejection, and verifier never accepts another message; (5) public-key/signature/secret-key length
checks enforced; (6) cross-context/cross-key rejection when a domain tag is declared; (7) stateful consumption/rollback tests (same serialized state signed twice) must fail/reject—success invalidates the model and
makes affected goals `UNKNOWN`, never `HOLDS`; (8) `suf_cma` requires rejecting attacker-derived transforms on already-signed messages while still accepting distinct honest randomized signing outputs as oracle
outputs (not demanding equal bytes); `unique_signatures = true` (requires `deterministic = true`) asserts rejection of declared transforms and at most one accepted byte string per `(pk,m,ctx)`; under `euf_cma` with
`unique_signatures = false`, rule-4 alternatives are admitted (declared concrete forms plus the always-present generic opaque witness), and any non-refuted signature-byte agreement goal is `UNKNOWN`, never `HOLDS`,
whether `alternate_encodings` is empty or non-empty; this does not apply when `suf_cma`/`unique_signatures = true` disables rule 4. Message secrecy is never implied by `euf_cma`/`suf_cma`: signing masks only
`sk`/state/nonce and propagates `m`/`ctx` taint. All runs are under gas and a recorded resource profile; failures/gas exhaustion/traps make the run inconclusive/failed and block `HOLDS` as `UNKNOWN` (outcome/limit
reported, never a passing assumption or `HOLDS`); tests never prove EUF-CMA/SUF-CMA, non-malleability, parameter soundness, or body/model agreement.

**Conformance evidence: options and recommendation (owner is unsure).**
- **Option A — minimal library suite (recommended minimum when no public vectors exist):** declared author-supplied test vectors for each parameter set and edge cases, sign-verify round-trips over seeded inputs,
  declared determinism/hedging checks, tamper/wrong-length/cross-context rejection, and obligation reports; counts/content hashes printed. No public-vector dependency.
- **Option B — public-vector suite (recommended whenever an official vector set exists and is claimed, e.g. FIPS 205 if used as the optional reference):** all official ACVP/KAT positive vectors for every declared
  parameter set plus Option A's behavioral suite; required for a "conforms to public vectors" label, not for generic `run`/attack use.
- **Option C — extended assurance (optional):** seeded differential/fuzz campaigns, statistical/game reports, and cross-implementation checks; still empirical, never a proof. Recommendation: use **A as the minimum
  gate** for user-implemented schemes and **B when public vectors are available or claimed**; keep C optional. Neither FIPS 205 nor leanSPHINCS is a mandatory conformance dependency, and tests never prove a model.

### 3.3 Attacks in scope vs out of scope

**In scope (abstract + concrete):** signature replay/reuse across sessions, roles, messages, keys, contexts; missing domain separation (one key for two purposes); stateful state/leaf/nonce reuse/rollback when state
is explicit; malformed-signature bypass (mutation/fuzz executing `verify`, wrong lengths, non-canonical encodings, malformed public keys); rogue-key/public-key substitution/identity key; malleability affecting
agreement (same-message `AltSig` under `euf_cma`); signing-oracle misuse (attacker-chosen challenges/cross-context authentication) and accidental key/state leakage; lifetime exhaustion past a declared cap;
deterministic/hedged randomness misuse. **Out of scope:** breaking the declared hash/permutation (random-oracle/collision-resistance are axioms); cryptanalysis of WOTS/FORS/hypertrees or a scheme's proof;
side-channel/timing/fault guarantees (fault harnesses in §4 are empirical); quantum attacks; proving model declarations true; deriving security from a body; unbounded exhaustive malformed-input verification.

## 4. Evaluations as programs

Users must run their own evaluations, not only the built-in attack engine. The implementation tier hosts `experiment`/`game` programs parameterised by an adversary module and oracle capability handles. Sketch:
```milkybar
game euf_cma(S: Signature, A: Adversary, cfg: Config) -> ExperimentResult {
  // challenger: seeded keygen; give A only pk and capability handles:
  // oracles sign(msg, ctx) -> sig; verify(pk, msg, sig) -> Bool; count queries.
  // A implements Adversary, runs A.run(pk, oracles) -> forgery.
  // win := verify(pk, m*, sig*) && m* not among queried (m, ctx) && cfg bounds respected.
  report empirical(wins, trials, ci = 0.95); // estimate + CI, never "HOLDS"
}
```
- **Games/experiments:** IND-CPA/IND-CCA, EUF-CMA, key recovery, robustness as user challenger + adversary modules with typed oracle capabilities. The runtime enforces capability isolation (opaque handles; no
  reflection/unsafe/ambient access to challenger secrets; static typing prevents hidden-state capture). Trials use deterministic per-trial seeds and explicit gas/memory/query budgets; results use the canonical
  `Empirical` schema below. Provide statistics helpers (Wilson/Clopper–Pearson intervals, bias/distinguisher/collision search with bounded budgets) as ordinary implementation-tier library code. Exhausting
  gas/trapping aborts a trial. Report `aborted_trials`: if all trials abort, the result is `Unknown { reason: OutOfGas | Trap }`; if some abort, include them in conservative CI bounds (aborted counted as a loss for
  the lower bound and as a win for the upper bound, or reported as explicit partial-identification bounds), never silently counted as wins/losses or dropped.
- **Differential/vector and statistical tests:** compare libraries against vectors, randomized cross-implementation/version differentials, bounded distinguisher/bias/collision experiments; failures yield replayable
  input/seed/certificate. Gas exhaustion/trap in a vector or differential comparison is an aborted/inconclusive observation (never pass), blocking model validation/`HOLDS`; record the vector/test, seed, fuel, and
  outcome.
- **Fault-injection harnesses and cost counters:** perturb wire values/state/library results at declared points and report empirical success rates/CIs; deterministic cost counters count evaluator
  operations/gas/opcodes (a cost model, not wall-clock side channels).
- **Fuzzers with user mutators:** mutator modules `Bytes -> Bytes` (seeded, deterministic, bounded iterations/gas); a violating input produces a certificate with seed, iteration, input bytes, and goal predicate,
  replayable by the trusted checker. Exhausting gas/trapping aborts one fuzz iteration without yielding a witness; report aborted iterations/fuel and never treat an aborted campaign as a pass or a witness (campaign
  remains inconclusive for `HOLDS`).
- **Common evaluator interface and verdict labels:** the built-in symbolic+concrete attack engine becomes one `Evaluator` beside `run`, test/vector runners, games, fuzzers, and user evaluators. All return one
  `Verdict` record with explicit kind: `Attack { certificate }`, `ModelRelativeHolds { assumptions, bounds, gas, seed }`, `ModelRelativeSimulatable { simulator, assumptions, bounds, gas, seed }`, `Empirical {
  estimate, ci, trials, aborted_trials, seed, gas, game_definition_hash }`, `Unknown { reason }`, or `Error`. Every verdict/certificate records the named resource profile and effective stack/call/memory/gas limits;
  replay uses the same profile; a mismatch rejects the certificate or yields `UNKNOWN`. Verdict construction/reporting rules live in the trusted core; user code cannot mint `HOLDS`/`ATTACK`/`Simulatable` tokens.
  User evaluations are labelled empirical/model-relative — never `HOLDS`-as-proof — with trial count, aborted count, CI, seed, game hash, assumptions, and bounds. `ATTACK` requires a concrete replayable certificate
  validated by the trusted checker (§7); `OutOfGas`/`Trap` map to non-accept in verification, aborted/inconclusive evaluations, or rejected certificates, and any goal whose analysis aborts is `UNKNOWN`, never
  `HOLDS`.

### 4.1 ZK simulator: symbolic recipe matching on the protocol layer

On baseline `origin/main`, `zero_knowledge` parses but is not checked (`README.md:69`, `attack.rs:1308`). The `zk-simulator` branch (`crates/milkybar-core/src/zk.rs` at `ff85536`) prototypes a deliberately narrow,
default-deny honest-verifier ZK checker for the textbook 3-move sigma shape: two roles, one group, secret witness and fresh nonce, commitment/challenge/response, and a linear verify equation. It symbolically solves
the verify equation for the commitment, rewrites a simulator, and runs 128 honest and simulated executions checking wire/verify structure, correlation and nonce reuse (`zk.rs:1-102,66-72`). It returns
`Simulatable`/`NotSimulatable`/`NotApplicable` and explicitly disclaims computational indistinguishability, simulation soundness, extractability, malicious-verifier ZK, and Fiat-Shamir security (`zk.rs:44-52`).

**Under this design the symbolic simulator stays on the total protocol layer.** Recipe matching and simulator construction read canonical protocol IR and closed model declarations in the trusted checker, never
Turing-complete library code; after M5 the AST walker is not a verdict-authority path (the §1.5 pre-M5 reference exception applies until M5). For a user-defined curve it relies on that curve's declared group model
and encoding/subgroup assumptions (§2.1): a printed, model-relative assumption, never hardcoded Ristretto or textbook parameters. Missing/failed curve obligations, undeclared shapes or unsupported recipes give
`UNKNOWN`/`NotApplicable`, never a pass. The symbolic result is `ModelRelativeSimulatable { simulator, assumptions, bounds, gas, seed }` with printed model/hash/gas/profile; it is not proof of zero knowledge. As a
positive verdict it requires a passing `check` and passing model/curve obligations: a `check` error or failed/aborted obligation yields `UNKNOWN`/`NotApplicable`, never a pass; under `--strict`, user-declared
models require `--allow-user-model-holds` opt-in (same gate as `ModelRelativeHolds`) or are refused. The 128-trial concrete check is **not** part of this verdict's basis: only symbolic recipe matching and declared
obligations support `ModelRelativeSimulatable`; concrete trials are separate `Empirical` diagnostics (§4).

**Simulators/distinguishers as evaluation programs.** Concrete simulator/distinguisher trials, statistical checks, and adversarial experiments are ordinary `game`/`experiment` programs in the implementation tier
compiled to bytecode, with deterministic seeds, printed `aborted_trials`, confidence intervals, and `Empirical` verdicts — never `Simulatable` or `HOLDS`. `TRIALS = 128` is a finite sanity check, not proof. **Gas
exhaustion or a trap on any compiled concrete simulation/verification path yields `Unknown { reason: OutOfGas | Trap }` — never `Simulatable`, `HOLDS`, or a pass.** Out of scope: computational
indistinguishability/simulation-soundness/extractability proofs, soundness, malicious/aborting-verifier ZK, Fiat-Shamir/non-interactive transforms, arbitrary protocol shapes outside explicit closed model rules,
side channels/fault/timing attacks, and universal security claims. This matches §4's evaluator contract; fuel exhaustion is `UNKNOWN`.

## 5. "And more": next primitives, what each needs, ranked by cost

1. **Ed25519/Ed448 (cheap–moderate, after M8/M9):** reuses bignum, curve hooks, signature model, KATs (RFC 8032/libsodium); adds Edwards coordinates/cofactor 8 under the §2.1 subgroup-enforced decode obligation
   (full-curve/torsion acceptance requires a future torsion-aware model and is `UNKNOWN`), clamping/cofactor clearing, deterministic nonce via SHA-512, canonical encoding/context/prehash obligations. Early
   curve/scheme genericity test.
2. **HKDF/HMAC (cheap, needs byte ops/loops only):** HMAC from library SHA-2 code, length-prefixed block iteration, extract/expand, PRF/random-oracle model + RFC 5869 KATs; no bignum. Tests parameterised hash
   functions and multi-block loops.
3. **ChaCha20-Poly1305 (moderate):** 32-bit ARX, fixed loops, Poly1305 modular arithmetic (256-bit words/bignum), AEAD declaration; needs confidentiality+integrity model properties, unique-nonce enforcement, AAD
   binding, KATs/Wycheproof. Touches the unresolved **key-blinder** state (U3.3) for keyed sealing/opening — do not claim key-blinders until designed.
4. **AES-GCM (moderate–high):** S-box/tables or bitsliced arithmetic, GHASH field arithmetic, AEAD/nonce-misuse model, KATs/Wycheproof; similar key/nonce work plus larger tables/performance; table lookups raise
   data-dependent indexing label questions (reject secret indices unless fixed public schedule).
5. **ML-DSA / ML-KEM (high, research):** large small-int arrays, NTT over q=8380417, sampling/rejection loops, SHAKE/SHA-3, huge keys/sigs, ACVP vectors; lattice assumptions declared, decapsulation/CCA oracle
   semantics for KEM, rejection sampling/variable control flow under gas and side-channel discipline, big tables, performance. Needs M4 Turing tier and careful game design; rejection sampling uses secret/random
   data in control flow — label/leak rules need review or explicit leaky declarations.
6. **Pairings (very high, beyond current engine):** two/three group sorts, extension fields, Miller loop/final exponentiation, KATs; requires replacing single-`Poly*G` linear algebra with multi-group/bilinear
   deduction rules and new hardness/model declarations. Off the critical path; revisit only after M9.

## 6. Milestone plan (reorders S1–S6 into small reviewed slices)

**Stage mapping:** S1→M1 (done). S2→M2 (total core + Keccak), M3 (models/libraries/assumptions/hash attack soundness + S6 minimal), M4 (Turing tier), M5 (locked-down VM/perf), M7 (bignum), M8 (group
model/parameterised field). S3 narrows to closed model declarations (M3 hash, M8 group, M10 signature); generic abstract-primitive symbols/U3.1–U3.2 stay unexposed until a resolved amendment. S4 equations are
**deferred/withdrawn from the north-star path** (closed models replace rewrite systems; U4.1–U4.5 must close before any revisit). S5 native re-expression/differential gates land in M3/M5/M8; automatic vector-match
substitution stays withdrawn, and precompiles are future per-PR proposals (§1.5), not in M5's initial set. S6 library files start in M3; modules/imports continue in M4. Every construct joins the guarded set:
protocols using it cannot print `HOLDS` or `ModelRelativeSimulatable` while `check` reports an Error, and existing no-new-construct examples stay byte-identical in diagnostics/verdicts. Each milestone is gated by
an independent adversarial review; listed 10 attack classes are a minimum checklist, not an upper bound.

**M1 — S1 hygienic non-recursive `fn` macro (built; size S).** Deliverable: S1 spec/implementation branch. Obligations: Part A/S1 checks, no downstream semantic change, expansion bounds, gate. **Review attacks
(10):** (1) bypass expansion via raw parser/entrypoint; (2) macro duplication of `hash_scalar`/assert oracle programming; (3) `random` smuggling through args; (4) secret/nonce laundering via `fn`; (5) unused-param
type-check bypass; (6) shadowing/capture/hygiene collision; (7) recursion/expansion DoS; (8) oracle-programming difference between step bindings and asserts; (9) leak of hoisted `$fn` bindings via
`public_names`/trace; (10) verify/goal-never call-site bypass.

**M2 — S2-core: total word/byte body sublanguage + Keccak-256 + vector blocks (size S/M).** Deliverable: pure bodies over Bytes, u8/u32/u64 wrapping ops, bitwise/shifts/rotates, fixed arrays, constant tables,
structurally bounded `for` loops and helper calls (no recursion/while/mutation yet); `test`/minimal `vectors` blocks; Bytes length/byte/slice/concat and fixed-width endian helpers confined to implementation bodies;
Keccak-256 as a user library checked by `eval`/tests against published vectors. Bodies are not callable from protocol expressions yet; `attack` refuses/reports unsupported. Obligations: type/array-bounds/overflow
semantics; deterministic loop budget; test isolation/non-vacuity; sandboxed vector files with content hash. **Review attacks:** (1) out-of-bounds/negative index wrap; (2) integer overflow/shift mismatch vs defined
semantics; (3) nontermination/loop or stack blowup in total fragment; (4) uninitialized/aliasing array holes; (5) type confusion/zero-length arrays; (6) vacuous vectors (`f(0)==f(0)`, length-only asserts, ignored
expected); (7) vector parser traversal/trailing garbage/parameter mismatch; (8) nondeterminism or fuel-accounting mismatch; (9) test mutating harness/fuel/global state; (10) panic/unwrap on malformed program/input.

**M3 — S2/S6: model declarations, assumptions, libraries, external vectors, modelled hash in attack (size L).** Deliverable: closed `model` clause for pure hashes with mandatory `output_bytes = n` for Bytes-valued
functions (bits = 8n): `random_oracle` only has oracle/programming rules (U2.1); `collision_resistant` has closed non-hiding, non-programmable rules for obligations/assumption printing and collision-free opaque
terms, no reverse deduction, no `try_reduce`/cross-type conversions, and never masks secret payloads in `check`; `one_way` is printed for scheme assumptions only, grants no collision-free/injective equality or
opaque-term rule, and a protocol hash used in equality/verify/agreement must declare `collision_resistant` or `random_oracle` (a `one_way`-only use yields `UNKNOWN`, never `HOLDS`); challenge reduction is
`random_oracle`-only. M3 immediately emits `HOLDS (model-relative: assuming <models>, bounds <bounds>, obligations/KATs <n/n>, ...)` (and assumption lines), not bare `HOLDS`; this precedes M6's common evaluator
interface but must use the final model-relative wording. M3 verdicts come from the explicitly labelled existing AST reference attack engine (pre-M5 authority); M5 replaces it with canonical-IR/verified-bytecode
analysis, and no M3 verdict claims compiled-code execution. Also: assumption records/lines, `use` library files (sandboxed relative paths, cycle/name-collision rejection, content hash), ACVP/KAT `.rsp`/JSON and
Wycheproof adapters, attack integration for modelled Bytes-valued hashes. Must close U2.1 (oracle-as-function table keyed by structured concrete argument values, frozen longterm, commitment-scoped fork nonces, no
constant/commitment-independent reprogramming, both sessions accepted), U2.3 (role-local stuck/trap → UNKNOWN), U2.4/U2.5 label/length rules and `--strict`/assumption printing, plus S1 review's session-1 acceptance
and `Sym::Bool` issues. **Review attacks:** (1) symbolic oracle key (`d*inv(d)` vs 1) splitting equal concrete inputs; (2) reprogramming constant/commitment-independent queries or longterm answers; (3) session-1
acceptance unchecked; (4) body declassifying secret via `len`/repeat/slice/loop bound, or `collision_resistant`/`one_way` treated as hiding/random oracle or `one_way` as collision-free; (5) helper called directly
from protocol expression; (6) library swap/path traversal/cycle/name collision; (7) vacuous/mismatched/ignored negative vectors; (8) trap/out-of-gas aborting or falsely accepting; (9) `check`-error protocol still
printing HOLDS or ModelRelativeSimulatable; (10) assumption hidden/not printed/`--strict` or `check`-error gate bypass or bare HOLDS without model-relative marker.

**M4 — Turing-complete implementation tier + systems features (size L; may split M4a fuel/aliasing, M4b structs/enums/generics/closures).** Deliverable: `while`, general recursion, mutable arrays/structs/enums,
pattern matching, checked bounds, module/type/const parameters, closures, deterministic seeded `Rng`, sandboxed vector IO, gas/memory/depth accounting/report diagnostics (host-reported, not library-readable); label
checker extended to aliases/closures/control flow/indices/allocation/RNG/gas and rejecting unlabelable code. Obligations: defined trap/out-of-gas outcomes; alias-label over-approximation tests/proof sketch; no
secret control-flow/index/allocation leaks without explicit printed declassification; deterministic seeds/IO sandbox; termination given up/guarantees retained (§1.2). **Review attacks:** (1) fuel exhaustion as
covert/acceptance signal; (2) secret-dependent loop count/gas/branch; (3) secret-dependent array index/allocation/shift; (4) aliasing through mutable arrays/structs laundering labels; (5) closure capture leaking
hidden secret; (6) stack/call-depth/memory overflow oracle or crash-vs-accept confusion; (7) analyzer resource-exhaustion DoS; (8) nondeterminism/ambient randomness/clock/IO escape; (9)
uninitialized/moved/double-use state confusion; (10) out-of-gas on attacker path treated as rejection/HOLDS instead of UNKNOWN.

**M5 — Compiled pipeline: locked-down EVM-style bytecode VM, verifier, compiler, resource profiles, benchmarks; NO initial precompiles (size L).** Deliverable: writable VM spec/yellow paper; deterministic stack VM
with 256-bit words and named resource profiles (default: 1,024-word per-frame operand stack, 256 call frames, 64 MiB total live memory, host gas; researcher-selectable overrides e.g. `--mem 4GiB --stack 64K
--call-depth 2048 --gas <n>`; hard default ceilings 4 GiB total live memory, 2^20 stack words/frame, 2^16 call frames with explicit recorded `--allow-over-hard-cap` override, host admission check and optional
`--paged` mode), no GC heap, no user registers; validated jump destinations and the full basic opcode set (arithmetic incl. ordinary ADDMOD/MULMOD/wide-multiply opcodes, bit ops, shifts/rotates, memory, jumps,
calls, host-only metering with no gas-reading opcode); canonical IR + compile pipeline, protocol-layer lowering to finite controller/transition IR + capability dispatch, bytecode verifier (structural/profile-bound
stack/memory/jump/interface/manifest checks), compiler from checked source to bytecode with profile-aware spilling (content-hash cache), reference differential suite; benchmark suite publishing compiled
pure-bytecode baseline throughput/gas/size on named workloads (Keccak/SLH-DSA-like signing, P-256 modmul/scalar mult) and MILK-15 sizing/high-water results; gas as normative fuel and
source/IR/bytecode/compiler/VM/gas/profile hashes printed. Every primitive is expressible without any precompile; precompiles are later one-at-a-time PRs under §1.5's template. Obligations: verifier rejects invalid
bytecode/jumps/stack/memory/interface targets/manifests and profile violations; compiler preserves semantics/gas including spilling on differential suite; abstract analysis uses canonical IR + closed models and
concrete replay/obligations use matching verified bytecode/profile; profile recorded in every verdict/certificate and replay profile mismatch rejected; hard ceilings/admission/paging enforced; protocol lowering
preserves total finite controller/capability isolation/model-only calls; gas exhaustion maps to non-accept/UNKNOWN/rejected certificate; wall-clock separate; baseline measured honestly. **Review attacks:** (1) jump
into data/invalid destination/control-flow bypass; (2) stack underflow/overflow or unbounded memory; (3) verifier/compiler/VM/IR semantic mismatch; (4) overflow/shift/div/mod and wide/modular opcode differences vs
source spec; (5) malformed bytecode/code-hash/cache poisoning; (6) depth-limit/recursion gas bypass or trap-to-accept; (7) counter/gas undercount, gas over/underflow, gas-introspection branching, or
nondeterministic host effects; (8) certificate replay differing across VM/compiler versions or artifact hashes; (9) compiler/protocol lowering mis-compiles calls/closures/arrays/capability isolation or source-vs-VM
bounds; (10) hidden native shortcut/precompile creeping into the basic set; (11) protocol analysis using unverified/mismatched lowered artifact or library body where closed model required; (12) resource-profile
escalation/hard-ceiling bypass, host OOM or admission failure ignored, paged-I/O changing results, or verifier stack bound computed against the wrong profile/spill miscompile.

**M6 — Evaluations as programs, common evaluator interface, certificates, fuzzers (size M/L).** Deliverable: `game`/`experiment` construct with typed adversary module and isolated oracle capabilities; deterministic
trials/seeds/gas; empirical result schema with CI/trials/aborted accounting; statistical/differential/fault/cost-counter/fuzzer libraries with user mutators; built-in attack engine behind common `Evaluator` (pre-M5
reference walker until M5; post-M5 canonical-IR/verified-bytecode path); trusted verdict reporter and replayable `ATTACK`/derivation certificate checker (schema/hash/replay under reference semantics; no user-minted
HOLDS). Obligations: capability isolation; empirical never labelled HOLDS; aborted trials never counted as wins (all-aborted `Unknown`, partial aborted included in conservative bounds); certificate replay rejects
wrong seed/gas/assumption/resource profile or mismatched limits; evaluation/proof separation. **Review attacks:** (1) adversary inspecting challenger hidden state through captures/types/oracles; (2) oracle handle
forgery/replay across trials; (3) game counting errors/optional stopping/aborted trials inflating advantage; (4) CI/statistics miscalculation/ignored trials; (5) empirical result labelled proof/HOLDS; (6)
certificate missing/wrong seed/gas assumption or accepted without replay; (7) user code minting/altering verdict records; (8) fuzzer/mutator nondeterminism or resource DoS; (9) fault/cost harness measuring wall
clock or nondeterministic counters; (10) evaluator interface mismatch leaking bounds across evaluators.

**M7 — Bignum/modular integers and canonical encodings (size S/M).** Deliverable: source-level wider fixed ints + limb bignum/modular arithmetic (`mod p/q`, add/sub/mul with defined wrap, compare, bit ops/shifts);
canonical fixed-width big-endian encode/decode, range checks, vectors/edge tests. `invert`/`sqrt`/`exp` are ordinary user-code algorithms over those operations, not hidden host primitives; any future native
acceleration must follow §1.5's precompile proposal process. Justified by curves; larger-than-64-bit helpers beyond index widths are not required for FIPS-style examples. Obligations: defined
overflow/wrapping/division/canonicality; no limb/dependency bugs; performance baseline; label propagation of secret limbs. **Review attacks:** (1) carry/borrow/limb-order bugs; (2) non-canonical encodings
(>modulus, leading zeros, wrong length); (3) division-by-zero/inverse-of-zero trap or wrong result; (4) negative/underflow wrap; (5) modulus edge values 0,1,p-1,p,p+1; (6) secret-dependent reduction loop
timing/index label leak; (7) label laundering via limbs/aliases; (8) aliasing mutation of encoded buffers; (9) DoS via huge limb allocation/exponent; (10) mismatch between constant and limb arithmetic paths.

**M8 — Group-model declaration, parameterised symbolic field, obligations/gate (size L).** Deliverable: closed `prime_order_group` model declaration (q, cofactor, generator, encoding metadata, optional hints),
F_q-parameterised `Poly`/`Echelon`/`Space` symbolic engine with fast Ristretto ℓ path, concrete curve-handle `Value`/operator dispatch, single-group-per-protocol enforcement, obligation runner and assumption lines,
`--strict`; Ristretto255 re-expressed through interface and passing differential gate on existing examples; multiple groups rejected. Obligations: field arithmetic mod q works for declared prime q; encoding
forward/reverse, declared `gcd(q,h)=1` for cofactor>1, and cofactor subgroup-inclusion rules and checks; symbolic results unchanged for Ristretto baselines; obligation failures gate HOLDS; assumptions printed;
U3.1/U3.2 remain closed (no generic abstract-scalar primitives); key-blinders untouched. **Review attacks:** (1) symbolic linear algebra mod q mismatch/division when q not prime; (2) obligation self-grading/forged
pass or missing vector hash; (3) HOLDS with failed/missing obligations; (4) multi-group generator confusion; (5) concrete botched `Chosen`/`Offset`/`Identity` symbolic-concrete mismatch; (6) scalar reduction mod ℓ
vs q leak/error; (7) concrete confirmation using different curve ops than symbolic model; (8) assumption line hiding model/hash/paths; (9) huge q/degree/monomial-growth DoS budget returning HOLDS; (10)
compatibility regression on existing examples.

**M9 — First user-defined curve: P-256 short-Weierstrass library + concrete adversarial attacks (size M/L).** Deliverable: Milkybar library implementing a short-Weierstrass prime-order curve from spec — target
**NIST P-256**: p=2^256−2^224+2^192+2^96−1, y²=x³−3x+b, point add/double/negate, scalar multiplication, compressed/encoding/decode with canonical checks, on-curve/subgroup/identity checks, scalar mod q; `model
prime_order_group(order=q, cofactor=1, generator=...)`; Wycheproof/NIST vectors; protocol examples (ECDH/Schnorr; P-256 signature wrapper once M10 exists). Extend attacker with concrete mutation strategies (§2.2)
and a composite-order toy fixture for cofactor/subgroup tests (`gcd(q,h)=1` required). Obligations: all M8 obligations/vectors pass; invalid encoding/off-curve/identity/non-canonical rejection; scalar range;
protocols gate on decode-validity checks; no byte-level group bypass hidden from model. **Review attacks:** (1) off-curve/twist point accepted by buggy decode or missing on-curve check; (2) non-canonical x≥p, wrong
sign/compression, infinity/zero-length encodings; (3) torsion/small-subgroup accepted (toy fixture; P-256 cofactor-1 property tested); (4) missing identity/zero public-key check in protocol; (5) addition special
cases (P+P, P+(-P), P+0); (6) scalar-mul edges (0,1,q−1,q,q+1) and reduction mismatch; (7) attacker key substitution/rogue key; (8) signature/point malleability re-encoding; (9) false model claim passing sampled
obligations with rare bug; (10) obligation/vectors ignored or wrong curve/parameters.

**M10 — User-declared signature model and abstract attack rules (size M/L).** Deliverable: closed `signature` model state machine/declaration (`euf_cma`/`suf_cma`, `unique_signatures` (requires
`deterministic=true`), `alternate_encodings`, stateless/stateful, deterministic, lengths, context tag, optional lifetime, hash assumptions), message-secrecy taint (sign masks only `sk`/state/nonce; `m`/`ctx` labels
propagate), abstract rules (honest terms/provenance, signing oracle including distinct randomized outputs, no forgery, same-message AltSig with always-present generic witness plus declared forms, attacker keys,
reuse checks, state linearity, domain), obligation/tamper/length/roundtrip/determinism runner, assumption/model-relative printing, `--strict`/`check`-error gate for both model-relative verdicts; validated on a tiny
fixture and generic protocol tests. No scheme-specific stdlib code. Obligations: rules not derivable from opaque-deps atoms; undecided → UNKNOWN; observing a signature never leaks key (exposes message/context;
signing a secret message taints it unless declassified); attacker keys don't forge honest signatures; `suf_cma` vs `unique_signatures` vs randomized honest signing distinguished per §3.1/§3.2 (under `euf_cma` with
`unique_signatures = false`, signature-byte agreement is UNKNOWN, never HOLDS, empty or non-empty `alternate_encodings`); verify-oracle decoding invalid/unknown → Stuck/UNKNOWN; state reuse/rollback/cap exhaustion
invalidates unforgeability and forces affected goals UNKNOWN, never HOLDS; tests gate. **Review attacks:** (1) signature term derives sk/new sigs or treats unforgeability as message-hiding/ignores `m`/`ctx` taint;
(2) deps-style forward rule makes signature from message alone; (3) replay/AltSig malleability unmodeled or declared `alternate_encodings` treated as exhaustive; (4) signing oracle unlimited/out-of-bounds or query
replay mis-scoped; (5) stateful reuse/rollback hidden or double-consumed (and mistakenly HOLDS); (6) attacker key substitution treated as honest; (7) domain tag omitted/ignored or cross-context test vacuous; (8)
malformed-sig bypass confirmation accepts without concrete verify replay; (9) determinism/length test skipped, randomized sign uses ambient randomness, or honest randomized signatures wrongly collapsed/required
equal; (10) HOLDS printed without assumption/hash/KAT count, `suf_cma` conflated with `unique_signatures`, or `--strict`/check gate bypassed for `ModelRelativeSimulatable`.

**M11 (optional) — FIPS 205 example library (optional public-vector reference; size L/XL; may split into parameter-set slices).** Deliverable: a pure Milkybar user library for FIPS 205 SHAKE instances (extend
Keccak to SHAKE256, ADRS byte helpers, WOTS+, FORS, hypertree, sign/verify/keygen, parameterised generic/module params, constant tables, bounded loops, explicit deterministic/hedged RNG stream), optional ACVP/KAT
vectors, `model signature(...)` declaration, protocol examples using the signature model under check/run/attack, concrete tamper/malformed tests; SHA-2 parameter sets only if useful. This is an optional worked
example and public-vector reference, not a required conformance target; no scheme-specific code in core/stdlib, and no leanSPHINCS port, spec, parameters, or vectors are dependencies. Any future user-supplied
scheme (including a lean-style variant) is a separate library that must fit the same interfaces with zero language changes; any needed language feature is a reviewed amendment. Obligations: declared vectors pass
exact/round-trip/tamper/determinism/length/cross-context; fallible `None`/trap/invalid length maps to non-accept/UNKNOWN, never HOLDS; model gate/assumptions print hash + scheme assumptions; gas/perf per M5
baseline; concrete verifier mutations; no tree unfolding. **Review attacks:** (1) KAT parameter-set mismatch/truncated vectors/vacuous tests; (2) signature replay across contexts/messages/keys/roles; (3) missing
domain separation/frame bytes; (4) malformed sig length/zero/extended/wrong WOTS checksum/FORS index encoding accepted; (5) attacker public-key substitution/rogue key/identity; (6) deterministic/hedged RNG
misuse/ambient randomness; (7) lifetime/profile cap bypass or rollback where declared; (8) concrete verification runs out of gas and is treated as accept/HOLDS; (9) scheme-specific shortcut leaks into stdlib/model
or hides assumption; (10) optional library requires unapproved language feature or changes existing verdicts. **Optional future M12** (not on critical path): machine-checked security statements/proof certificates
(§7).

## 7. Lessons from the Lean 4 architecture

(Architectural analogies from public knowledge of Lean 4's small kernel, elaboration, macros, and `#eval`/`#check` commands; we did not inspect Lean 4 internals, and exact claims about its implementation are marked
uncertain.)

1. **Small trusted core, everything else in the language.** Recommended smallest core, listed/versioned with hashes in every verdict/certificate: (T1) lexer/parser/elaborator + hygienic bounded macro-expander +
   type/label/capability checker + compile pipeline/lowering (protocol controller/IR and canonical IR -> bytecode; manifest) and compiler (macro/elaboration deterministic and total; outputs re-checked); (T2)
   written VM semantics, bytecode verifier, reference execution engine, resource-profile hard ceilings and host-memory admission (no initial precompiles; any future approved precompile kernel joins here); (T3)
   conservative label/taint checker enforcing declassification and alias safety; (T4) closed symbolic model semantics and built-in attack search accounting rules (needed for HOLDS bounds/completeness), plus
   verdict-reporting rules and concrete certificate checker; (T5) sandboxed library/vector loader + content hashes and oracle-capability/RNG isolation runtime; (T6) host dependencies whose behaviour is relied on
   directly (Rust std/arithmetic, `curve25519-dalek`/`sha2` while used). Everything user-facing — curves, hashes, signature schemes, games, statistics, fuzzers, vectors — is ordinary Milkybar library code. Keep the
   core small by avoiding reflection/unsafe/metaprogramming/dependent types and putting optimizations behind reviewed manifests.
2. **Hygienic macros and elaboration before evaluation.** S1's non-recursive `fn` macros are the seed: expansion precedes analysis, generates fresh hygienic names, is bounded, and every expanded AST is re-checked
   by the same analyzer. Future syntax extension/macros follow the same discipline (expand to AST, re-check types/labels, bounded fuel/node budgets, never splice unchecked code or bypass labels);
   implementation-tier functions are runtime code, not macros.
3. **Evaluation vs verification commands.** Separate `eval`/`#eval`/tests/games (execute under gas; print value/trace/fuel/seed/empirical estimate) from `check` (static analysis), `run` (concrete protocol
   execution), and `attack`/goal verification (model-relative verdicts with bounds/assumptions). Evaluating a program never proves a security claim; failed asserts/tests are failures/errors, not HOLDS; every
   command prints evaluator kind, version hashes, fuel, seed, and assumptions.
4. **Certificates/proof-carrying results.** `ATTACK` becomes trustworthy through a replayable certificate checked by a small independent checker in the trusted core, not by trusting the search heuristic:
   protocol/library/VM/compiler/gas-schedule hashes, goal, threat/config, delivered transcript, witness/raw input bytes (including malformed signatures/points), violated assert/accept predicate, and a replay script
   under the reference evaluator with the same seed/gas/resource-profile bounds. For symbolic derivations include coefficients/valuations/transcript pairs; verify the linear/group combination and concrete
   confirmation; for extractor failures include two accepted transcripts and the witness equation. Reject certificates whose replay exhausts gas or differs. `HOLDS`/security claims remain
   model-relative/bounds-relative (no proof certificate of security); user evaluations remain empirical.
5. **What we do not take from Lean (unless the owner asks).** No full dependent types, theorem-proving kernel, tactics/metaprogramming, universe/typeclass machinery, or proof-carrying security claims in core. Our
   type system is a practical layered language; certificates cover counterexamples (ATTACK), not universal security. A separate optional future milestone (M12) could add machine-checked statements or export
   protocol-level proof obligations to an external prover, without blocking the north-star path.

## 8. What could make this goal infeasible, and the cheapest early experiment

**Performance is the main risk.** SLH-DSA signing is hash-heavy: structural estimate for FIPS 205 128s is ~2×10^6 hash calls/signature (FORS k=14/a=12 leaves plus d=7 trees of h'=9, each 512 WOTS+ leaves × 35
chains × 15 steps), and a Keccak-f permutation is order 4×10^3 lane ops (example workload only; FIPS 205 is an optional public-vector reference, not a mandatory target). The decided compiled stack VM's
pure-bytecode speed is unmeasured (FIPS's ~2×10^6 hash calls are ≥20s at 10^5/s before multi-block/overhead), so it may miss interactive targets; the initial design deliberately has **no precompiles** (including no
keccak-f) — every primitive is ordinary bytecode over the basic opcode set (256-bit words with ordinary modular/wide opcodes). Honest compiled pure-bytecode baseline numbers are a deliverable of M5 and the evidence
future precompile PRs cite (§1.5); we must not assume precompiles will rescue the target. **Cheapest experiment (one/two-day throwaway spike outside the trusted repo; companion MILK-15 was in progress with no
numbers landed at writing):** implement a minimal deterministic stack VM (~300–500 LOC) with 256-bit words, gas counter, bounded memory, validated jumps and the basic opcode set (including ADDMOD/MULMOD/wide
multiply as ordinary opcodes), a minimal assembler/compiler front end for tiny IR/source, and a minimal Rust baseline; compile Keccak-f[1600]/Keccak-256 short inputs and a 4-limb 256-bit modular multiplication loop
to bytecode; measure (a) compiled Keccak-f permutations/s and short-message hashes/s pure bytecode (no precompiles), (b) compiled 256-bit modular multiplications/s pure bytecode and with the modular/wide opcodes,
(c) per-opcode-set/workload gas, bytecode size, gas-counter/metering and compiler/compile-cost overhead, (d) operand-stack, call-depth and linear-memory high-water marks on Keccak-f/Keccak-256 and 4-limb
modular-multiplication workloads against each profile (MILK-15 sizes these needs). This sizes the compiled VM/opcode set; it does not decide whether to compile. Sizing thresholds (unmeasured): if compiled
pure-bytecode reaches ≥10^5 perms/s and ≥10^6 modmuls/s, proceed as designed; if 10^4–10^5/10^4–10^6, hash-heavy signing has an arithmetic permutations-only lower bound of ≥20s for FIPS 205 128s (plus VM/overhead)
and batching/obligations are plausible, with compiler/VM/gas optimization and future precompile proposals (§1.5) evaluated on measured evidence; if below 10^4 perms/s, performance is a project-level risk requiring
owner choice among compiled-VM/compiler optimization, later precompiles, or batch-only concrete semantics (the compiled direction remains). **Other infeasibility risks:** (i) the label checker for a general
Turing-complete language may reject too much realistic code (data-dependent loops/indices in naive scalar mult) or have subtle alias/closure holes — test on real library code; (ii) declared models are trusted
claims, not proofs; a backdoored scheme passing KATs/obligations gets model-relative HOLDS; (iii) the "like Rust" surface is large; scope creep/trusted-core growth could outrun review capacity — keep omissions and
milestones small; (iv) changing `Poly`/`Echelon`/`Space` from ℓ to arbitrary q with bignum coefficients may hit symbolic blowup/performance budgets; (v) third-party scheme specs/vectors may be unavailable or move;
FIPS 205 stays optional and no external scheme is a conformance dependency; (vi) pairings/multi-group and proof-carrying security need new theory far beyond the current engine.

## 9. Open questions for the owner (four, each with recommendation)

1. **How should verdicts resting on user declarations and empirical experiments read?** *Recommendation:* always print `HOLDS (model-relative: assuming <models>, bounds <bounds>, gas <gas>, profile <profile>, seed
   <seed>, obligations <n/n>, KATs <n/n>, library <hash>)` and label games/fuzzers/statistics `EMPIRICAL (estimate, CI, trials, aborted_trials, seed, gas, game_definition_hash; exact §4 schema)` — never bare HOLDS;
   make `--strict` default in CI: only vetted/built-in models may print positive model-relative verdicts (`ModelRelativeHolds`/`ModelRelativeSimulatable`), user-model positives require `--allow-user-model-holds`
   opt-in (else refused), and any `check` error blocks both.
2. **Confirm the Turing-complete tier semantics and recursion approach.** *Recommendation:* accept loops + general recursion uniformly in the implementation tier under deterministic gas (no totality checker/escape
   hatch), with total protocol/macro layers, conservative label rejection of secret-dependent control/index/gas/allocation, and `OutOfGas`/`Trap` mapping to non-accept/UNKNOWN/rejected certificate. (Ask because it
   gives up implementation termination/exhaustive-input guarantees for generality and one uniform fuel story.)
3. **What compiled-VM performance target is acceptable without precompiles, and which future precompile proposals would you prioritise?** *Recommendation:* the compiled stack-VM direction is decided (no
   interpretation/transpile fallback); keep zero initial precompiles, publish compiled pure-bytecode baseline/sizing numbers and stack/memory high-water marks (M5), and target ≥10^5 Keccak-f perms/s and ≥10^6 basic
   `MULMOD` ops/s. If the baseline misses it, decide whether interactive signing is required and, only then, approve one future precompile PR at a time using §1.5's template. Basic 256-bit
   `ADDMOD`/`MULMOD`/wide-multiply are already ordinary opcodes; Keccak-f/SHA-2 compression or multi-limb (>256-bit) modular arithmetic are examples of future proposals, never an initial precompile set. Is
   interactive signing required, or are batch/obligation-only concrete runs enough?
4. **How far should Lean-style proof/certificate machinery go?** *Recommendation:* keep replayable `ATTACK` certificates and derivation checks in the trusted core now; do not take dependent types/theorem proving
   into the core; keep machine-checked security statements as a separately scoped optional future milestone (M12) only if you want formal security claims beyond model-relative HOLDS and empirical game results.
