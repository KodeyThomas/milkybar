# milkybar-symvm

Status: **M7, the concrete step loop** (plan workstream WS18). The owner signed
off this design on 2026-12-19. The crate holds a concrete-only step loop
(`src/step.rs`) whose outcome and event trace equal `VerifiedArtifact::execute`'s,
and `lockstep`, the cross-check of §4.9 rule 3. Tags, lifting and the search
(M8 onwards) are still design.

Owner direction (2026-12-19): "I'd like the VM to do attacks as well. It should
be a general purpose compiled language for security protocols. Everything
should go through the VM."

Target: the single artifact is the protocol compiled to bytecode plus its
manifest. `run`, replay, confirm, fuzz and the attack search all work on that
artifact. The Rust protocol runtime and the AST attack engine become oracles
that only the tests use. This crate holds the symbolic VM: it lifts each
compiled entry into terms, and the existing solver then searches over those
terms.

**Why a new crate.**
- `milkybar-vm` must stay zero-dependency, and its behaviour, ISA and gas must not change.
- `milkybar-core` cannot depend on `milkybar-proto` (proto depends on core).
- `milkybar-host` runs concrete sessions only.

The symbolic VM needs three things:
- the verifier, decoder, opcode table and precompile backends, all of which are already `pub` in `milkybar-vm`;
- the manifest from `milkybar-proto`;
- the solver in `milkybar-core::attack`.

Only a crate above all three can hold it.

## 1. Measurements

`scripts/measure-vm-coverage.sh [threads [isa]]` builds a throwaway crate
against the workspace and takes every protocol under `examples/` (142 files;
`examples/lang` is excluded) through these stages:

- parse, then `check`;
- `generate`, type-check, and lower at the chosen ISA;
- one honest session on the VM (`milkybar-host`) and one with `milkybar run`;
- the AST attack engine;
- the VM replay of every ATTACK trace (`ScriptedNetwork` + `TraceDraws`).

It prints one TSV row per protocol. All figures below come from `origin/main`
193da210 on an Apple M5 Pro, using 4 worker threads while other jobs held the
load average at 20–36. The times are wall-clock per protocol, so treat them as
upper bounds.

```sh
scripts/measure-vm-coverage.sh 4 2 > cov2.tsv   # 22.9 s wall
scripts/measure-vm-coverage.sh 4 1 > cov1.tsv   # 27.3 s wall
```

### 1.1 Coverage: what compiles

| Stage reached | Files | Notes |
|---|---:|---|
| parse error | 5 | `examples/bad_fn_*` (arity, capture, hash_scalar, random, recursion) |
| `check` error, generator also rejects | 2 | `bad_fn_type_mismatch` (`$fn_0` declared Scalar but is Point), `bad_unknown_var` |
| `check` error, **compiles anyway** | 35 | discipline errors only: `secret .. cannot be sent without reveal` ×21, nonce use ×12, `bare random(...)` ×1, a constant `inv(0)` ×1. `attack` analyses all of them; 15 are in `examples/heldout` |
| `check` passes, compiles at isa 1 and 2 | **100 / 100** | no generator gap, no group without a backend (Ristretto255 and secp256k1 both have one) |

Both ISAs give identical stages. Today `milkybar compile` refuses the 35
discipline-error protocols, while `attack` and `attack --confirm-vm` analyse
them anyway. That is the one real gap for "everything through the VM" (§3, C3).

Of the 13 rejection cases in `crates/milkybar-proto/tests/rejections.rs`, 11
are also `check` errors. Two constructs pass `check` and fail generation. No
example uses either, and both were reproduced by hand:

- a role that acts but holds no state: `role A { } step s { A { assert G == G; } }`;
- a generated-name collision: a role `A_step_x` acting in step `y` next to a role `A` acting in step `x_step_y`.

### 1.2 Cost of the concrete paths

These are sums over the 135 protocols that generate (100 checked, 35 unchecked):

| | isa 1 | **isa 2** |
|---|---:|---:|
| compile: generate, type-check and lower (sum; median, max per protocol) | 7.5 s | **4.8 s** (31 ms, 151 ms) |
| one honest VM session at the threat's session count (sum; median, max) | 14.5 s | **0.85 s** (5 ms, 35 ms) |
| VM replay of all 94 ATTACK traces | 11.2 s | **0.60 s** |
| gas of the honest sessions | 4.70 G | 0.39 G |
| `milkybar run` (dalek runtime), for scale | 0.01 s | |
| AST attack engine (217 goals: 92 HOLDS, 94 ATTACK, 24 UNKNOWN, 4 UNSUPPORTED, 3 VACUOUS) | 46 s | |

All 94 ATTACK traces replay wire-identically at isa 2, with no divergence and
no UNKNOWN. (The script checks the wire and not the claim. The claim check
lives in `milkybar attack --confirm-vm`, which covers goals and heldout today.)
The honest runs agree with `milkybar run` on 134 protocols. In the 135th,
`bad_fn_inv_zero_param.mb`, both sides fail: the runtime reports "inverse of
zero" and the VM traps `User(2)` at pc 2068. The VM reports only the line of
the generated program, so C2 below adds the map from there to the protocol
span.

### 1.3 Cost of the search, and why re-executing the VM per run is too slow

I added a counter to `attack/sim.rs::simulate` for this measurement only and
did not commit it. It shows that the AST engine runs **59,782** symbolic runs
over all files, in 53.4 s on one thread. The top four protocols account for
76% of those runs:

| Protocol | Runs |
|---|---:|
| `corpus/interleaving_dual_confirmation.mb` | 20,146 |
| `corpus/replay_fs_verifier_nonce_ok.mb` | 9,156 |
| `goals/schnorr.mb` | 8,193 |
| `corpus/reflection_symmetric.mb` | 8,065 |

Replacing each run with a VM execution of the whole session would cost the sum
over protocols of runs × honest VM session time. That is **1,189 s** of
concrete VM time alone, 22× today's engine before any symbolic overhead. So
the VM engine lifts each entry once (§4.1) and searches over the lifted terms.
Re-execution is kept for the differential harness only.

### 1.4 What a symbolic VM has to track (throwaway prototype)

A second throwaway observer, not in this PR, splits the honest sessions of the
100 checked protocols at isa 2 into two regions:

- **glue:** generated code plus `mbg_add`/`mbg_neg`/`mbg_mul` down to their precompiles;
- **intrinsic bodies:** calls whose meaning would be declared (§4.4).

Findings:

- Glue executes 38.6 M instructions and intrinsic bodies 36.7 M. Glue has 1.86 M `JUMPI` and 1.04 M back-edge steps, all from the constant-bound byte-copy loops that load and store state (`for i in 0..32u64 { st_w[i] = state[o + i]; }`). Their counters derive only from constants.
- The generated code of every protocol calls 30 distinct library functions:
  - group: `mbg_add`, `mbg_neg`, `mbg_mul`, `mbg_eq`;
  - codecs: `to_le32`, `from_le32`, `to_be32`, `from_be32`, `mbg_scalar_encode`, `mbg_scalar_from32`, `mbg_encode`, `mbg_decode`, `mbg_encodable`, `mbg_wire_bytes`, `mb_scalar_decode`, `mbp_point_wire`, `mbp_first32`, `identity`;
  - hashing: `mb_hash_bytes`, `mb_hash_scalar`, `mb_item_scalar`, `mb_item_bytes`, `mbg_item_point`, `mb_bytes32`;
  - draws: `mb_scalar_from_wide`;
  - scalar arithmetic: `addmod`, `submod`, `mulmod`, `powmod`, `mbp_inv`.
- Precompiles reached outside intrinsic bodies: `EC_SMUL` ×299, `EC_ADD` ×63 and `EC_NEG` ×6, each behind a thin wrapper (`emul` → `prim_te_smul`). That makes symbolic `EC_SMUL` easy: if its operand slots carry a scalar term and the four coordinates of one point term, and its descriptor is the group's, the result is the product polynomial.
- Two gaps:
  - **Scalar arithmetic does not use precompiles at isa 2.** `addmod`/`submod` are bytecode with `borrow_mask`, and `mulmod` runs `mulmod_mont`/`mont_mul`.
  - **secp256k1 `padd` is still affine field code** (`F_SUB` ×6, `F_MUL` ×3, `F_INV` ×1), and it branches on coordinates (`if a.x == b.x`).

  Both need a `lib/lang` change (M6) or declared meanings.

## 2. Dependency audit: what reads the AST or `runtime`

Each entry gives the file and line, what it reads today, and what it reads under WS18. "Summary" means a lifted entry summary (§4.1). "Manifest" means `milkybar-proto-manifest-5` (§5).

**Attack engine, `crates/milkybar-core/src/attack/`:**

- `sim.rs:360` `simulate`:
  - Today: walks role items (420–480), step statements (501–590), sends (591–735), `verify` (747–770) and the marker-run asserts (776–811). Calls `runtime::generator` at 381 and `runtime::Setup`.
  - Under WS18: `simulate_vm` builds the same `RunData` from the manifest schedule and the entry summaries. Generators come from the manifest's `group.generators`.
- `sim.rs:72` `send_slots`, `:156` `expr_value_type`, `:230` `aborted_sender_template`, `:324` `derived_terms_allowed`:
  - Today: AST sends, types and generator count.
  - Under WS18: manifest `messages` (`type`, `wire` index) and `group.generators`.
- `eval.rs:125–306` `Ctx::eval`:
  - Today: interprets `Expr`. Uses `runtime::apply_binary` (170) and `runtime::hash` (290).
  - Under WS18: summary node evaluation, with the same `Dual`, `intern` and marker code. `apply_binary`, `hash`, `generator` and `Value` move to `milkybar-core::term`, because they are the reference meanings.
- `delivery.rs:58` `delivery_facts`:
  - Today: a generic marker run of `simulate` (74).
  - Under WS18: the same run over summaries.
- `oracle.rs:67` `slots`:
  - Today: the verifier's assert expressions, to find which wire value each assert compares with. Runs `simulate` at 137 and 228.
  - Under WS18: the summary's assert constraints (`Eq(node, input)`), plus manifest `inbox` slots.
- `bind.rs:63` `definitions`, `:94` `network_independent`, `:121` `encoded_var`, `:145` `tag_binding`:
  - Today: hash labels and definitions in the AST.
  - Under WS18: summary hash nodes (tag and item list), manifest `knows` channels and binding counts per state variable.
- `special.rs:220` `special_soundness` (with 172 `positions`, 182 `step_binding`, 194 `long_term`, 211 `is_random_scalar`):
  - Today: the syntactic sigma shape of the verify asserts, plus binding positions.
  - Under WS18: summary constraints, already polynomials, which is simpler than `Expr`. Draw and `knows` facts come from the manifest `draws`/`messages`, and order from `schedule`.
- `soundness.rs:631` `analyze_soundness` (94–216 expression normal forms, 722 `two_session_facts`, 804 `forge_soundness`):
  - Today: `Expr` shape analysis.
  - Under WS18: the same predicates over summary polynomials. `forge_soundness` simulates over summaries.
- `declared.rs:31` `Declared::of` and `:159` `runtime::replay`:
  - Today: the threat counts, and an agreement re-check by AST replay.
  - Under WS18: manifest `threat`, and the re-check by host replay on the VM, reading state at manifest offsets as `confirm_vm.rs::Lowered::value` already does.
- `report.rs:22` `describe(GoalDecl)`:
  - Today: AST goals.
  - Under WS18: manifest `goals`. `trace_of` and `attack_trace` (68, 97) read only `RunData` and need no change.
- `driver.rs:48–140` (settings and role checks), `:280` coverage gap, `:611` `in_fragment`, and the HOLDS sites at `:836`, `:1017` and `:1090`:
  - Today: AST threat, goals and the fragment whitelist.
  - Under WS18: manifest `threat`/`goals`. The fragment and coverage whitelists move from expression constructs to summary node kinds.
- `fragment.rs:157`, `coverage.rs:212` and `:385`, `syntax.rs` (27 `protocol_literals`, 60 `wire_sent_names`, 75 `public_decl`, 92 `role_binding`, 140 `bindings_with_owner`, 174 `shadowed_generator_binding`):
  - Today: syntactic facts.
  - Under WS18: manifest `labels`, `messages` and `group`; literals become summary constants.
- `deriv.rs:354` `runtime::hash` and `:412` `secrecy_constants`:
  - Today: the concrete hash, and literals.
  - Under WS18: `core::term::hash` and summary constants.
- `search.rs:392`, `:557`, `:583`, `:1090`:
  - Today: `simulate`, leak timing, step-level `public`, generator name.
  - Under WS18: `simulate_vm`, manifest `threat.leaks`, `labels` and `group`.
- `know.rs`, `linalg.rs`, `algebra.rs`, `goals.rs`, `budget.rs`:
  - Today: `Value` only.
  - Under WS18: unchanged. This is the solver.

**Outside the attack engine:**

- `milkybar-host`:
  - `lib.rs:93` `threat_sessions(&Protocol)` becomes manifest `threat`.
  - `network.rs:8` uses `runtime::{Fault, Value}`: `Fault` moves to host and `Value` to `core::term`.
  - `report.rs:31` `checks(&Protocol)` becomes the manifest's `rejections` and `goals`. `report.rs:94` `runtime_output` moves to the oracle crate, which only the tests use.
- `milkybar-fuzz`:
  - `lib.rs:218` and `:393` use `runtime::replay` as the oracle. This becomes a dev-only differential against the oracle crate; at run time the summaries (§4) are the oracle.
  - `timing.rs:12` `secret_lines(&Protocol)` becomes manifest `labels` (WS14 qualifiers).
- `milkybar-cli`:
  - `main.rs:154` `runtime::generator_points` becomes manifest `group.generators`.
  - `main.rs:220–273` `run` on the runtime becomes `vm-run` (C2).
  - `main.rs:374` `attack(&ast)` becomes `--engine` (§7).
  - `vm_run.rs:8` uses `Fault` and `OsRng`, which move to host.
  - `confirm_vm.rs:9–11` and `attack_json.rs:5` use `Value`, which moves to `core::term`.
- `milkybar-record`: `lib.rs:20–21` and `385–402` run the AST engine for certificates. They stay on it (decision 7).
- `milkybar-cert`: no dependency on core. Unaffected.

## 3. Concrete paths first

- **C1. Every ATTACK replayed on the VM by default.**
  - `milkybar attack` compiles at isa 2 and runs the existing `--confirm-vm` replay for each ATTACK. `--no-confirm-vm` opts out.
  - Cost across all files: about 4.8 s of compile plus 0.6 s of replay, against 46 s for the search. At isa 1 it would be 7.5 + 11.2 s, so C1 waits for isa 2 to become the default (#171) and for the `--isa` CLI follow-up.
  - `NoExtractor` claims stay `vm replay UNKNOWN`, because they rely on a programmed oracle.
  - Heldout, corpus and goals expectations add "confirmed".
- **C2. `run` on the VM.**
  - `milkybar run` becomes today's `milkybar vm-run`, whose output is already byte-identical for one seed. The runtime is hidden behind `run --engine runtime` for one release.
  - Traps map to the source: the VM pc goes through `LoweredSet::source_map` (which exists) to the generated line, then through a new manifest `source_map` to the protocol span. Every generated statement records the span `emit.rs` already holds.
  - Cost: median 31 ms compile plus 5 ms VM per protocol (max 151 + 35 ms), against 0.1 ms for the runtime.
- **C3. Everything that passes `check` compiles.**
  - Today 100 / 100 compile, and the two hand-made gaps in §1.1 become analyzer errors.
  - The analyzer splits its errors into two kinds:
    - **ill-formed** (parse, types, unbound names): nothing compiles;
    - **discipline** (labels, nonce use): `compile` still refuses by default, but `attack` compiles for analysis, as `--confirm-vm` already does for 35 protocols.
  - A test enumerates every protocol the analyzer accepts and requires that it generates (`proto/tests/examples.rs` already does this for the runnable ones). WS13.1 adds a parser fuzz that extends it.
  - Cost: the compile sweep, about 4.8 s.
- **C4. Runtime demoted.**
  - `runtime.rs` (`run`, `replay`, `RunReport`), `host::report::runtime_output` and the AST engine's `sim.rs`/`eval.rs` move to a new `crates/milkybar-oracle`. It is a dev-dependency everywhere except `milkybar-record` (decision 7).
  - The pieces the solver needs (`Value`, `hash`, `apply_binary`, `generator`) move to `milkybar-core::term`.
  - The differential sweeps keep their cost: about 85 s on ten cores for `proto/tests/differential.rs`, and 40–80 s for the `--ignored` sweep in `host/tests/differential.rs`.

## 4. Symbolic VM

### 4.1 Shape: lift once, search on summaries

Each entry is executed once, concolically. Every word carries two halves:

- a concrete value, run on the real semantics;
- a tag naming a term.

The output is an **entry summary**: an SSA list of term nodes over the entry's inputs, with these inputs and parts:

- inputs: state variables, inbox messages and draws;
- assert constraints: conditions that must hold or the entry `REVERT`s;
- guards: non-assert branches;
- outputs: the new state and outbox, as nodes at manifest offsets.

The lifting inputs are those of one honest VM run. The node set equals today's expression set:

- scalar `+ - * neg inv`;
- point `+ neg smul msm`;
- `hash`/`hash_scalar` over a tag and a list of items;
- encode and decode;
- equality, constants and generators.

`simulate_vm` then runs the manifest schedule: setup once, then sessions, then `verify`. It evaluates the summaries with the `Dual` arithmetic of `eval.rs`:
- `Poly` for the symbolic half;
- `core::group` for the concrete half;
- hash and `inv` atoms interned exactly as today.

It produces the same `RunData` (`envs`, `wires`, `accepted`, `aborted`, `solve`) that the solver already consumes.

**How this avoids the 1,189 s of §1.3:**

- **Lift once.** Each role entry is lifted to a guarded term summary once per artifact. The search's 59,782 runs substitute each run's deliveries (honest, replayed, chosen, offset, derived or marker atoms) into the summaries' input nodes and evaluate them. They never re-run the VM. The only VM executions are the lifts, the lazy lifts of new guard paths (§4.5), and the concrete replay of each ATTACK.
- **Cache.** Summaries are cached by `(artifact sha256, entry function index, ISA, lifter version)`, in memory for one `attack` run and on disk under `target/` across runs. A changed library or generator changes the hash, which invalidates the summary.
- **Validate against the concrete VM.** At lift time, each summary leaf is checked on the lifting inputs and on 16 random concrete inputs that satisfy its guards. For a scalar or draw, a random value; for a point, a random multiple of a generator; for a wire, random bytes, which also exercise the decode-reject path. On each input:
  - evaluate the summary;
  - execute the real bytecode with the same arguments;
  - require the same accept or reject, the same rejection tag, and byte-identical state and outbox.

  Any mismatch makes the whole protocol `UNKNOWN`. CI runs the same check on every corpus entry with 256 random inputs (`cargo test -p milkybar-symvm --release`).

The search therefore costs what the AST engine costs, plus the lift. Today's compile sweep (4.8 s) and honest VM sweep (0.85 s) suggest the lift adds seconds, not minutes, for the whole corpus. M2b measures this before anything builds on it. Every ATTACK is still replayed concretely on the VM.

This is still "through the VM": the terms come from executing the bytecode, so a generated or library bug is visible to the search. For example, a role that skips an assert loses that constraint. Hand-written `milkybar-lang` roles go through the same path once WS14 supplies their labels.

### 4.2 Term domain and memory model

- **Node arena.** Each node is a `Dual`: `sym` is `Sym::{Scalar(Poly), Point(Poly), Bytes(atom), Bool}`, and `val` is concrete. A knowledge row is unchanged: a polynomial over secret, nonce and draw atoms, hash and `inv` atoms, and the generator atoms.
- **Tags.** A tag is one of:
  - `Clear`: derived only from immediates and other `Clear` words;
  - `Part(node, part)`, with `part = Whole`, `Coord(k)` (the k-th projective slot of a point, 4 on Edwards, 3 on Weierstrass), or `Byte(enc, i)` (byte i of an encoding, one word per byte as the lowering stores `[u8; N]`);
  - `Opaque(pc)`.

  A point term occupies its consecutive coordinate slots. The codec intrinsics turn a `Whole` or `Coord` value into `Byte(enc, 0..n)` parts and back.
- **Shadow state.** The shadow stack has one tag per word, and each frame's memory has one tag per byte, stored run-length. Data movement keeps tags:
  - `DUP`/`SWAP`/`POP`;
  - `MLOAD`/`MSTORE`/`MCOPY`/`RETURNDATACOPY`;
  - argument and return passing.

  `MLOAD` of 32 bytes with consecutive tags of one word gives back that word's tag. Stack effects come from `milkybar_vm::opcode::Isa::info` and frames from `FuncMeta`, so no table is duplicated.
- **Inputs are always tagged.** State bytes carry the parts of the summary outputs that produced them, because the host threads tags between entries. Inbox and draw bytes carry fresh input nodes. Nothing derived from an input is ever `Clear`.
- **Opaque.** Any opcode with a non-`Clear` input that §4.3 does not model produces `Opaque`. An `Opaque` word that reaches any of the following makes the lift `UNKNOWN`:
  - a branch condition, memory address, jump target or call argument;
  - an XOP operand;
  - an intrinsic argument;
  - the returned state or outbox.

### 4.3 Opcodes on terms

`q` is the manifest's group order, and the descriptors are the manifest's `group.descriptor`. Any other modulus or descriptor applied to a tagged operand gives `Opaque`.

- **Scalar arithmetic.**
  - `F_ADD`, `F_SUB`, `F_NEG`, `F_MUL` and `F_SQR` mod `q`, and `ADDMOD`/`MULMOD` mod `q`: `Poly` add, sub, neg and mul (`poly_mul_bounded`; over budget gives `UNKNOWN`).
  - `F_INV` mod `q`, or `F_POW` mod `q` with a `Clear` exponent `q - 2`: an interned `inv` atom, with the status `ok` as the guard `x != 0`.
  - `F_POW` with another `Clear` exponent: a bounded power.
  - `F_POW` with a symbolic exponent, and `F_SQRT`: `Opaque`.
- **Group operations.**
  - `EC_ADD`, `EC_DBL` and `EC_NEG` with the group descriptor and point operands: point `Poly` add, `2·` and neg. Each operand must cover all slots of one node.
  - `EC_SMUL`, `EC_SMUL_VT`, `EC_MSM` and `EC_MSM_VT`: `Σ kᵢ·Pᵢ` via `poly_mul_bounded`. A `Clear` scalar becomes a coefficient. A `Clear` point is accepted only if its coordinates are the manifest coordinates of a declared generator; any other constant point gives `UNKNOWN`, because no discrete log is known for it.
  - `EC_EQ`: on Weierstrass (prime order), the Bool node `Eq(P, Q)`. On Edwards it gives `Opaque`, because Ristretto elements are cosets and two equal elements may have unequal representatives. Only the intrinsic `mbg_eq` decides equality there.
  - `EC_ON_CURVE`: on a lifted point, a Bool node that is true. Attacker points enter only through `mbg_decode`.
  - `EC_TO_AFFINE`: `Opaque`.
- **Hash compressions.** `SHA256_BLOCK`, `SHA512_BLOCK` and `KECCAK_F1600`: `Opaque`. Hashes exist only as whole `mb_hash_*` intrinsics.
- **Equality.** `EQ` of two `Whole` parts of the same type gives `Eq(a, b)`. `EQ` of `Byte(e, i)` parts of two nodes gives the i-th part of `Eq(a, b)`. An `AND` chain over all n parts gives `Eq(a, b)`, which is how `[u8; 32] ==` lowers. A partial chain gives `Opaque`.
- **Everything else on a tagged word is `Opaque`.** That covers the other arithmetic, bit, shift, comparison and `EXP` opcodes.

Each XOP is also checked concretely: the term's concrete value must equal the precompile's output, or the lift is `UNKNOWN`.

### 4.4 Intrinsics: declared meanings, checked against bytecode

The intrinsic table is closed and lives in this crate. Each row has:

- the function name and the meaning id with its version, for example `codec.scalar-le32/1`, `hash.mb-v1-bytes/1`, `hash.mb-v1-scalar/1`, `group.ristretto255-eq/1`, `draw.scalar-wide-le64/1`, `codec.point-ristretto255/1`;
- the argument and result layout in slots;
- the reference meaning in `milkybar-core::term`.

The rows cover the 21 library functions of §1.4, minus the group ops (which go to §4.3) and minus scalar arithmetic once M6 lands.

When the lifter reaches a `CALL` to an intrinsic:

1. **Binding check.** The manifest's intrinsic entry names the function index, and the sha256 of the function's code region must match the hash pinned for this ISA. If either fails, the lift is `UNKNOWN`. A changed library never inherits an old meaning.
2. **Concrete run.** The body runs concretely, so the VM semantics decide every output byte. The arguments' tags must be whole nodes of the declared kinds; for example, `mb_hash_bytes` needs a sequence of complete item parts.
3. **Symbolic result.** The result node is the meaning applied to the argument nodes.
4. **Dynamic check.** The meaning, evaluated on the concrete arguments, must equal the body's concrete result, or the lift is `UNKNOWN`. Every lifted call is checked this way.
5. **Static check.** In CI, each meaning is tested differentially against its body on pinned vectors, random vectors and invalid inputs (non-canonical scalars, invalid encodings, the secp256k1 identity), at both ISAs.

**Pins (vm-isa-2 rework M5).** Step 1 is `pin::bind`. It takes the artifact, the manifest-named function index, the manifest's `body_sha256` for it, the meaning `(id, version)` and the group. It returns the pin only when the VM's `function_hash` (`milkybar-vm` README, R7), the manifest value and the pinned hash are equal. Anything missing fails closed with a `BindError`: no pin, an index out of range, or no manifest hash. The `PINS` table has one row per (meaning, group). Each row names the `lib/lang` file and function that implement the meaning, and a meaning has one body per group, because `mb_protocol.mb` reads the group's constants. The rows are the library functions of §1.4 that the generated code calls, less the group operations, scalar arithmetic and the generated `mbp_*` helpers. Until M8b gives each row its layout and reference meaning, an id is the row's family and function name, for example `hash.mb_hash_bytes/1`. `tests/pins.rs` checks every row against the bodies of every protocol artifact at isa 2. A row that no artifact contains, or that has two bodies, fails. After a deliberate library change, `cargo test --release -p milkybar-symvm --test pins -- --ignored --nocapture` prints the regenerated table.

Decode-style intrinsics return the validity bit as a Bool node. The generated `assert(d.ok)` turns it into a constraint, exactly as the AST engine aborts a receiver that gets an undecodable delivery.

### 4.5 Branches, paths and loops

These rules apply to `JUMPI`:

- **`Clear` condition:** follow the concrete direction.
- **Bool node condition, with a reject-only branch not taken.** The lifter classifies, from the artifact's CFG (this crate, not the VM verifier), a successor that reaches a tagged `REVERT` without writing the output as reject-only. In that case:
  - the condition becomes an assert constraint of the entry;
  - in `simulate_vm`, a false constraint aborts the role, as `sim.rs` does.

  Every protocol assert, decode check and `inv(0)` guard is of this form; there are 271 `assert(dN.ok)` sites, plus every `assert(...)`.
- **Any other Bool condition** (for example the secp256k1 `if st.v.inf` encodings): a **path split**.
  - The summary becomes a decision tree with guarded leaves.
  - Evaluation that reaches an unlifted leaf lifts it on demand, concolically with that run's concrete inputs.
  - Each entry is capped at 16 leaves. Beyond that the result is `UNKNOWN`.
- **`Opaque` condition, or a back-edge whose condition is not `Clear`:** `UNKNOWN`, with the reason "branch on unmodelled value" or "loop on symbolic data". Loops over symbolic data are therefore refused. The constant-bound copy loops of §1.4 stay `Clear` and cost only shadow bookkeeping.

### 4.6 Where the existing solver plugs in

`RunData` is the seam, and the crates connect as follows:

- **The seam trait.** `milkybar-core::attack` gets a trait `RunSource` with one method, `run(sessions, config, rewind, markers) -> RunData`. `driver.rs` is generic over it.
- **The two implementations.** The AST `simulate` implements it; that implementation lives in the oracle crate after C4. `milkybar-symvm` implements `simulate_vm`.
- **Unchanged solver code.** `know.rs` and `linalg.rs` (knowledge closure, echelon form), `goals.rs` (secrecy, agreement and matching), `deriv.rs` and `search.rs` (derivation search over the marker runs' `SolveTrace`), and `delivery.rs` (generic markers) are unchanged.
- **Code that moves to summaries and the manifest.** The syntactic HOLDS rules (`special.rs`, `bind.rs`, `soundness.rs`, `fragment.rs`, `coverage.rs`) are rewritten over summary nodes and manifest facts, as listed in §2.
- **Rewinding.** It uses the same `random_cache`, and `program_oracle` replaces `hash_scalar` nodes as `eval.rs` does.

### 4.7 Crate boundaries

`milkybar-symvm` depends on:

- `milkybar-vm`: `verify`, `opcode`, `precompile::run_op`, `u256`, `gas`;
- `milkybar-lower`: `LoweredSet`, `source_map`;
- `milkybar-proto`: manifest and `Generated`;
- `milkybar-core`: the solver and `term`.

It contains its own step loop. That loop is a second implementation of the concrete semantics, so every lifted call is cross-checked against `VerifiedArtifact::execute` with the same arguments: output, status and gas must be equal, or the result is `UNKNOWN`. `milkybar-vm` gains no dependency and no mode, and its ISA, gas and behaviour do not change. Its only change is the API-only export of the `Op`/`XopOp` enums (§4.9).

This crate engine supports isa 2, the only ISA since the vm-isa-2 rework removed isa 1 (M6); the verifier refuses an isa 1 container.

### 4.8 Beyond groups: other theories (WS15, WS20)

WS20 makes the group optional and adds hash, KEM, signature, AEAD, XOR, pairing
and weak-secret primitives, each with an equational theory. WS15 builds the
engine for those theories. The design above holds group algebra in exactly
three places, and each one generalises:

- **Terms.** `Sym` gains `App { theory, f, args }`: a constructor applied to
  nodes, such as `encaps(pk(sk), r)`, `sign(sk, m)` or `aenc(k, n, ad, m)`.
  - Today's `Bytes(atom)` hash node is the case of the free theory.
  - `Scalar`/`Point` polynomials remain the specialised group theory.
  - A `Bytes<N>` value carries its length in the node, and its byte parts tag as in §4.2.
- **Intrinsics.** Each row of the table names a primitive kind, the meaning id and the theory, and it is either a constructor or a destructor. For example:
  - `kem.ml-kem-768.encaps/1` is a constructor;
  - `kem.ml-kem-768.decaps/1` and `sig.slh-dsa-sha2-128s.verify/1` are destructors.

  A destructor's result is the theory's normal form when an equation applies (`decaps(sk, encaps(pk(sk), r)) = key(r)`), else a fresh `App`.

  The dynamic check of §4.4 then compares two values: the body's bytes, and the concrete value of the normal form. That catches an implementation that breaks a declared equation. A destructor's failure status, such as a rejected signature, is a Bool node and follows the branch rules of §4.5.

  Primitives with no precompile run their bodies concretely: Keccak is already `KECCAK_F1600`, and an NTT waits for a future isa 3 (decision W1).
- **Solver interface.** `RunData` keeps the knowledge as nodes. The solver reaches them through one trait, `Theory`, with these methods:
  - `normalise(node)`;
  - `derivable(knowledge, target) -> Yes(recipe) | No(proof kind) | Unknown`;
  - `solve(constraints, unknowns)`, for the marker runs.

  The group engine (`know.rs`, `linalg.rs`, `deriv.rs`) is one implementation, and WS15's equational engine adds the others. A protocol that mixes theories is purified into separate sorts. A `No` stands only from a theory that declares itself complete for its fragment; otherwise the answer is `Unknown`, which fails closed.

  WS15's interleaving and time-based corruption change the schedule `simulate_vm` runs, not the summaries. Entries are pure, so any interleaving is just another order of summary evaluations.

### 4.9 Keeping symvm and the VM in step

The symbolic VM has its own step loop, so there are two implementations of
the VM's semantics. The following rules keep the second one from drifting.

1. **No wildcard arm.** symvm's rules for each opcode are one exhaustive `match`, so adding or changing an opcode fails to compile symvm.
   - Before M7 `milkybar-vm` had no opcode enum. Opcodes are `pub const` bytes produced by the `isa!` macro in `opcode.rs` (43 table rows, plus the `PUSH`/`DUP`/`SWAP` ranges), and the precompile ops are `pub const` bytes in `precompile/mod.rs`. A `match` on `u8` must have a wildcard.
   - So `milkybar-vm` must export two enums, `Op` and `XopOp`, generated by the same macro and table, with `Op::decode(u8) -> Option<Op>`.
   - Landed at M7: `opcode::Op` (one variant per table row, plus `Push(n)`, `Dup(n)`, `Swap(n)` and `Xop`) and `precompile::XopOp`, each with `decode` and `byte`. A `milkybar-vm` test checks that they name exactly the assigned bytes. `Op::decode` is ISA-independent; `Isa::info` still decides validity.
   - That export is **`milkybar-vm`'s only change for WS18**. It adds API only: no behaviour, ISA or gas change, and no new dependency.
   - symvm also matches exhaustively on `Isa`.
2. **Shared tables.** These all come from `milkybar-vm`, never from a copy:
   - stack effects (`Isa::info`);
   - static gas (`gas`), and the dynamic gas through the same functions the VM calls (`precompile::dynamic_gas`);
   - operand layouts (`precompile::operands`, `Layout`) and precompile signatures (`precompile::info`);
   - concrete precompile results (`precompile::run_op`, `run_hash`).

   symvm owns only the tag rules of §4.2–4.3.
3. **Lockstep.** Every lifted call also runs `VerifiedArtifact::execute` on the same concrete arguments and compares output, status and gas, as §4.7 describes. A mismatch is `UNKNOWN` for the protocol. The summary validation of §4.1 compares again on random inputs. CI runs both across the corpus (M7 for the step loop, M8 for summaries).
4. **Frozen ISAs.** `vm-isa-2` never changes meaning (`vm-isa-1` was removed by the owner's decision while nobody used the VM). New semantics arrive only as a new ISA version, which symvm refuses (`UNKNOWN`) until its rules cover that version.
5. **Checkpoint at M7.** Two triggers:
   - symvm's per-opcode rule code exceeds **1,200 lines**, counting the `match` arms and their helpers but not the solver, intrinsics or tag storage;
   - lockstep catches any real drift (a mismatch caused by symvm and not by a test fixture).

   **Why 1,200.** §4.3 needs about 20 rule families: data movement, `ADDMOD`/`MULMOD`, `EQ`/`AND`, frames and calls, the branch rules, and one family per XOP group. At about 30 lines each that is roughly 600 lines, and the trigger sits at twice that estimate. The throwaway observer of §1.4 tracked regions only, so it gives no line count; M7 records the real count.

   **At M7:** 750 lines, and no drift (M7 in §8).

   **The response.** Hitting either trigger reopens a different design: a generic-word interpreter inside `milkybar-vm`, with one dispatch loop over a `Word` trait that has a concrete and a symbolic instance.
   - **For:** one source of semantics, so drift is impossible by construction, and the lockstep checks and most of this section go away.
   - **Against: performance.** The hot loop is monomorphised over `Word`, so the concrete instance can match today's speed. That has to be proved with gas-for-gas and wall-time benchmarks, and any regression lands on every user of the VM.
   - **Against: a frozen ISA.** Rewriting the loop of a frozen ISA reopens its review: `TraceDigest` and the isa 1/2 stability tests must stay bit-identical.
   - **Against: a zero-dependency crate.** `milkybar-vm` stays dependency-free only if the trait carries no term or solver types. The symbolic instance has to live outside the crate and see the trait alone, which pulls VM internals (frames, memory expansion) into public API.

   Until a trigger fires, the separate crate is cheaper.

## 5. Manifest `milkybar-proto-manifest-5`

The manifest keeps everything in version 4 and adds the following:

- **`labels`:** per role state variable, `secret`, `nonce`, `public`, `let`, `received` or `knows`, and per message the `reveal` flag (already present). A missing label is treated as `public`, which over-approximates the attacker.
- **`goals`:** `kind`, roles, variables (state names), `injective`, protocol `line`.
- **`threat`:** `sessions` per role, `passive`, `corrupt` and `leaks` (`owner`, `var`, `after_step`).
- **Wire layout:** already in `messages` and in the entries' `inbox`/`outbox`. Added: `authenticated: true` on the `knows` channel, and the `decode` intrinsic of each received message.
- **`group`:** `order`, `descriptor` (`shape`, `[p, a, b|d]`) and `generators` (`name`, `index`, affine coordinates). These replace `runtime::generator_points`.
- **`intrinsics`:** per artifact, `function_index`, `name`, `meaning` (id/version), `body_sha256`, and for WS20 primitives `primitive` (the declared name), `kind` (`hash`, `kem`, `sig`, `aead`, `group`) and `theory` (id/version).
- **`primitives`:** the WS20 declarations (`hash H = sha3_256; kem K = ml_kem_768; …`) with their theory ids. With no `group`, the `group` key is absent and the engine has no Scalar/Point sort.
- **`source_map`:** per generated line range, the protocol span (C2).

**Versioning.** The manifest id is bumped to `-5`. Meaning ids are versioned by themselves, and the crate accepts only `(meaning, version, ISA, body hash)` tuples it pins. Version 4 manifests still run concretely; the symbolic engine refuses them.

**Relation to WS14.** One function in `milkybar-proto` derives the labels from the protocol. It feeds both outputs:
- the manifest `labels`;
- the `secret` qualifiers that WS14 has the generator emit, with `declassify` at every `reveal` send and every `public` binding.

So the two views cannot drift, and a test asserts that they agree. For a hand-written `milkybar-lang` role, the labels come from its WS14 qualifiers on entry parameters. The symbolic VM's taint (a node that depends on a `secret` input) also recomputes the analyzer's "secret sent without reveal" as a cross-check.

## 6. Soundness: no false HOLDS where the AST engine has none

**What is reused.** The VM engine changes only how `RunData` is built. It reuses unchanged:

- the work budgets (`budget.rs`);
- the fail-closed gate in `driver.rs` (about lines 990–1090: product cut, fragment, coverage, derivation state, secrecy coverage, constant cap, exhaustiveness);
- the declared-count provenance check (`declared.rs`), which reads the `AttackTrace`; its agreement re-check moves to the VM replay;
- concrete VM replay of every ATTACK, with `NOT reproduced` exiting 4.

**New ways a false HOLDS could arise, and how each is closed:**

1. **A tag is lost, so the attacker misses a value.** Closed by: inputs are always tagged; unmodelled ops give `Opaque`; and `Opaque` at a sink, or a state byte without its producer's tag, is `UNKNOWN`.
2. **A wrong intrinsic meaning.** Closed by: the pinned body hash; the per-call dynamic check; CI vectors at both ISAs.
3. **Representative equality on Ristretto.** Closed by: `EC_EQ` on Edwards gives `Opaque`; only `mbg_eq` gives `Eq`.
4. **Modulus or descriptor confusion** (`p` against `q`, or the other group). Closed by: only the manifest's `q` and descriptor are modelled.
5. **An unexplored path.** Closed by: non-reject branches split lazily, the leaf cap gives `UNKNOWN`, and evaluation never takes an unlifted leaf.
6. **A constant point that is not a generator,** which would look like a known multiple. Closed by: `UNKNOWN`.
7. **A wrong state or wire layout.** Closed by: the tags at every manifest offset must be exactly the parts of one node of the declared type.
8. **Mislabelling** (a public value marked secret shrinks the attacker's knowledge). Closed by: one labelling function, a default of `public`, and an oracle-crate test comparing it with the analyzer's view.
9. **A wrong summary** (drift from the bytecode on inputs other than the lifting ones). The search trusts summaries for all 59,782 runs, so this is the main new false-HOLDS source. Closed by:
    - the lifter's step loop must match `execute` (output, status, gas) on every lifted call;
    - per-call checks of intrinsic meanings and XOP terms;
    - the §4.1 validation: the lifting inputs plus 16 random guard-satisfying inputs at lift time, and 256 in CI, compared with real bytecode execution on accept/reject, rejection tag, state and outbox;
    - evaluation never takes an unlifted guard path;
    - the cache key includes the artifact hash, so a stale summary is never used.
10. **Syntactic HOLDS rules rebased onto summaries** (`special_soundness`, `tag_binding`) could match more loosely. Closed by:
    - each premise is computed from the manifest and summary dataflow, with a unit test per premise;
    - during migration, a VM HOLDS from either rule that the AST engine does not also produce is a harness failure.
11. **New budgets** (leaf cap, term size, lift instruction budget). Each gives `UNKNOWN`, never a verdict.
12. **A missing equation in a WS20 theory.** For example, implicit rejection in a KEM, or a malleable signature, would let the bytecode satisfy an equation the theory omits, so the attacker would miss a derivation. Closed by three measures:
    - a theory may answer `No` only if it is marked complete after review;
    - the per-call check compares normal forms with the bytes;
    - every unreviewed primitive answers `Unknown`.

## 7. Migration and gate

- **Both engines side by side.** `milkybar attack --engine ast|vm|both`, with `ast` as the default until the gate passes. Under `both`, any disagreement is printed and the more conservative verdict is reported.
- **Differential harness.** `scripts/check-engines.sh` runs both engines on `examples/goals`, `heldout`, `corpus` and `docs`, and classifies each goal as one of:
  - same;
  - VM stronger (AST `UNKNOWN`, VM decided and matching the ground truth);
  - VM weaker;
  - conflict, a P0.

  A CI job runs it in soundness-only mode. A Rust test additionally compares, for every protocol, the honest and marker-run `RunData` of both engines up to atom renaming by label: `envs`, `wires`, `accepted` and `aborted`.
- **Gate to become the default:**
  - 0 false HOLDS and 0 false ATTACK on heldout and corpus, with every ATTACK confirmed on the VM;
  - verdict for verdict at least as good as the AST engine (no goal weaker);
  - a **performance gate** next to the verdict gate: total `attack` wall time on goals, heldout and corpus, lifts and the default replays included, at most 1.5× the AST engine's, measured in CI by `scripts/check-engines.sh --time` on one runner, with both engines in the same job (decision 8).
- **Rollback.** The default flips in a single commit. `--engine ast` stays for one release, and the AST engine moves into `milkybar-oracle` only after that release. Rollback means reverting the flip commit.

## 8. Milestones

Each milestone is a small PR or PR series with its own tests. The concrete paths come first.

- **M0, this PR:** the design and `scripts/measure-vm-coverage.sh`.
- **M1, replay by default (C1):** confirm every ATTACK at isa 2; `--no-confirm-vm`; check scripts expect "confirmed". Needs #171 and the `--isa` CLI follow-up.
- **M2, `run` on the VM (C2):** the manifest `source_map` and trap-to-span mapping; `run --engine runtime` hidden; a CLI test that the inv(0) trap names the protocol line. Landed: the source map also covers `inv`, which the generator now emits as one helper copy per call site, because a trap reports only its pc and a shared helper cannot name the call.
- **M2b, lift-cost spike (throwaway, before M3):** a minimal tag-propagating step loop over the isa 2 corpus entries. It only propagates tags and does not search. It reports the lift time per role entry (median, p90, max) and the lift time of the whole corpus against the honest VM session. **Stop rule:** if a full-corpus lift exceeds 10% of the AST engine's time (about 5 s today), the design returns to the owner before M7.

  **Measured** with `scripts/measure-lift-cost.sh 1` on `origin/main` 5f0ac25d, Apple M5 Pro, one thread, load average 6–20 from other jobs; two runs agree within 5%, figures from the first. The script patches a hook into `milkybar-host` in a throwaway worktree (`milkybar-vm` is unchanged) and lifts each entry through `execute_observed` with an observer that keeps a shadow stack (one tag per word) and shadow memory (one tag per byte) per frame, from `Isa::info`, `precompile::info` and `FuncMeta`. Any op with a tagged input allocates an arena node. It tags inside intrinsic bodies too, which §4.4 does not, so it over-counts. A lift is the first run of each distinct entry, timed as the minimum of 3. The shadow state never drifted from the VM (stack height at every `CALL`/`RET`, frame depth at every memory event), and every observed outcome equals the plain `execute`.

  | 138 protocols at isa 2 (844 entries) | corpus (57) | heldout (30) | other examples (51) | **all** |
  |---|---:|---:|---:|---:|
  | lift: one tagged run per entry | 0.84 s | 0.25 s | 0.65 s | **1.74 s** |
  | per entry: median, p90, max | 2.1, 4.0, 7.8 ms | 1.6, 3.0, 5.5 ms | 1.8, 3.9, 8.4 ms | 1.9, 3.8, 8.4 ms |
  | honest VM session (plain) | 0.42 s | 0.12 s | 0.30 s | 0.85 s |
  | AST engine | 40.8 s | 0.20 s | 8.0 s | 49.0 s |
  | **lift / AST** | **2.1%** | 124% | 8.1% | **3.5%** |
  | lift + lockstep + 16 validation runs (est. lift + 17 × plain run) | 7.3 s | 2.1 s | 5.6 s | 15.0 s |
  | that / AST | 17.9% | 1,059% | 70% | 30.7% |

  **Verdict: the lift is under the stop rule** (3.5% of the AST engine on all examples, 2.1% on the corpus). Tags cost 2.2× a plain run (1.74 s against 0.78 s for the same entries), and 2.29 M arena nodes and 1,408 tagged branch conditions across all lifts. The heldout set is cheap for the AST engine (0.2 s in total), so the lift dominates there; the total is what the rule and the 1.5× gate of §7 measure. The §4.1 validation is the larger cost: 16 random-input runs plus the lockstep `execute` per entry would add about 13 s cold (an upper bound: rejected random inputs stop early), 31% of the AST engine. It is paid once per artifact and then cached (§4.1); cold, the §7 gate still holds (49 + 15 + 4.8 compile + 0.6 replay = 69 s, 1.42×), with little margin. M8 reports both again on the real lifter.
- **M3, compile coverage (C3):** the analyzer's ill-formed/discipline split; analyzer errors for a stateless acting role and for name collisions; the "every checked protocol generates" test. Landed: `Diagnostic::discipline` marks the 25 label and nonce error sites; `attack` skips the VM replay of an ill-formed protocol without generating it. The name-collision check over-approximates the generator's entry names (every role-level item may open a setup entry, every step item one entry per role), and `proto/tests/rejections.rs` checks that no library name has a generated shape. No example's diagnostics change.
- **M4, manifest 5 (§5):** host, fuzz and CLI read threat, labels and generators from the manifest instead of the AST. Landed: `labels`, `goals`, `threat`, the `group` order, descriptor and generators, `authenticated` and `decode` on messages, and the `files` table; the shared labelling function is `milkybar-proto`'s `labels.rs`. `intrinsics` waits for M8's meaning ids and `primitives` for WS20.
- **M5, oracle crate (C4):** `runtime.rs`, `runtime_output` and the AST `sim`/`eval` move to `milkybar-oracle` as a dev-dependency; `core::term`.
- **M6, `lib/lang` prerequisites, no ISA change:** scalar `addmod`/`submod`/`mulmod`/`inv` mod `q` on `F_*`, and secp256k1 `padd` on `EC_ADD`, at isa 2. Gas is reported before and after; conformance and the WS3 leak checker pass.
- **M7, `milkybar-symvm` skeleton:** a concrete-only step loop over `VerifiedArtifact`, equal to `execute` in output, status and gas on every entry of every corpus run, honest and replayed. Landed:
  - `src/step.rs`, the per-opcode rules: one exhaustive `match` on `Op`, with nested exhaustive matches on `Isa` and `XopOp`, and no wildcard arm. It is **750 lines** including its helpers and frame storage, below the 1,200-line trigger of §4.9 rule 5. `src/lib.rs` adds `execute`, `execute_observed` and `lockstep`, which returns a `Drift` on any mismatch.
  - The crate depends on `milkybar-vm` only; `lower`, `proto` and `core` arrive with M8 and M9.
  - `tests/lockstep.rs` compares the outcome (output, status, trap kind and pc, gas) and the full event trace of both loops (at isa 1 and 2 until M6 removed isa 1): every `test` block of the 19 programs `scripts/check-lower-libs.sh` runs, each also under an out-of-gas limit, a 4 KiB memory bound and a call depth of 2 (1,088 calls), and every entry of an honest and a bit-flipped session of every protocol under `examples/` that generates, plus the secp256k1 twins (5,842 calls over 275 protocols). No drift: 0 mismatches. It takes 25 s on ten cores (238 CPU-s) and runs in CI sweep shard A.
- **M8, tags and lifting (§4.2–4.5):** intrinsics with dynamic checks, XOP terms, branch and loop rules. Tests: summaries reproduce the VM bytes on all corpus runs and on 16 random inputs per entry; a fixture for each `UNKNOWN` rule.
- **M9, `simulate_vm`:** the `RunSource` seam and the `RunData` isomorphism test against the AST engine.
- **M10, rebase the syntactic rules (§2):** one PR per module (`bind`, `special`, `soundness`, `fragment`/`coverage`, `oracle`, `declared`), each with the engines' differential.
- **M11, `--engine both`:** the harness script and the CI job.
- **M12, gate and default flip:** then the AST engine moves into `milkybar-oracle` after one release.

## 9. Risks and open owner decisions

**Risks.**

- Tag propagation through the lowering's struct and array copies: M2b measured 2.2× a plain run, 3.5% of the AST engine; the 16-input validation (about 31% cold) is the larger cost. M8 reports both again on the real lifter.
- The rebased syntactic rules (M10) are the likeliest source of verdict drift.
- Path splits on secp256k1 identity encodings could hit the leaf cap on many-session protocols.

**Decisions, each with a recommendation.**

The owner approved all 11 recommendations below on 2026-12-19, and asked for §4.9 because two implementations of the VM cost upkeep. Decision W1 (wide words for multi-limb precompiles or `vm-isa-3`) is deferred until WS20.

1. **Attack check-rejected protocols on the VM.** Recommended: yes. Split analyzer errors into ill-formed and discipline errors; compile discipline-error protocols for analysis only. This affects 35 files today, 15 of them heldout.
2. **Lift once and search on summaries, rather than re-executing the VM per symbolic run.** Recommended: lift. Re-execution would cost about 1,189 s of VM time against 53 s today, so it stays in the harness only.
3. **A separate crate rather than a mode of `milkybar-vm`.** Recommended: the separate crate. Its concrete half is cross-checked against `execute`, and the only VM change is the API-only enum export of §4.9.
4. **Put scalar arithmetic and secp256k1 addition on precompiles in `lib/lang` at isa 2 (M6),** rather than declaring them as intrinsics. Recommended: change the library. It means fewer declared meanings, and the gas changes are reported.
5. **Concrete half of a `Dual`.** Recommended: `core::group`/`core::term` (dalek, k256) as the reference meanings, checked against the bytecode on every lifted call.
6. **Symbolic engine at isa 2 only.** Recommended: yes; isa 1 artifacts give `UNKNOWN` (use `--engine ast`).
7. **Certificates.** Recommended: `milkybar-record` keeps the AST engine as a normal dependency on `milkybar-oracle` until a certificate schema v2 binds manifest digests. This follows D5.
8. **Performance gate for the default flip.** Recommended: at most 1.5× the AST engine's corpus time, measured in CI. Lifting is a one-time cost per artifact and is cached, and the search itself runs at AST speed. 1.5× leaves room for the default ATTACK replays (0.6 s) and compile (4.8 s at isa 2, about 10% of today's 46 s).
9. **`milkybar run` defaults to the VM at M2,** with the runtime behind `--engine runtime` for one release. Recommended: yes.
10. **Hand-written `milkybar-lang` roles.** Recommended: supported only after WS14 qualifiers provide their labels. Until then the VM engine covers generated roles only.
11. **When the `Theory` trait and `App` nodes land (§4.8).** Recommended: define both at M9, with the group theory as their only implementation, so WS15 and WS20 plug in without reshaping `RunData` again. Non-group intrinsic rows come with each WS20 primitive.
