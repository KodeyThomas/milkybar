# milkybar-symvm

Status: **M11 in progress: `milkybar scan --engine ast|vm|both`; M10 done (rebased rules `bind`, `special`, `soundness`, `fragment`/`coverage`, `oracle` and `declared`)** (plan workstream WS18). The owner signed
off this design on 2026-12-19. The crate holds its own step loop
(`src/step.rs`) whose outcome and event trace equal `VerifiedArtifact::execute`'s,
`lockstep` (the cross-check of §4.9 rule 3), and `lift`: one tagged run of an
entry with the rules of §4.2, §4.3 and §4.5 (`src/lift.rs`, `src/cfg.rs`,
`src/term.rs`, `src/group.rs`), which lifts a call of a pinned library function
to its declared meaning's node (§4.4, `src/lift/intrinsic.rs`, `src/pin.rs`,
`src/meaning.rs`). `summarize` (`src/summary.rs`) lifts every entry of a protocol
once, validates it on random inputs and resolves it into the entry summaries the
attack engine evaluates (§4.6, "As built (M9b)"). M10 rebases the syntactic
HOLDS rules onto summaries one module per PR; `bind`'s tag rule, special
soundness, the soundness gate, the fragment and coverage checks, the oracle's slots and the declared counts' re-check are done (§8). The CLI has the engine column (M11); the differential script, its CI job and the default flip (M12) are still to come. §4.9 rule 5's line trigger fired at
M8a; see there.

The design and the measurements below name a generator that wrote implementation text for each
protocol. It is deleted. [Direct lowering](../milkybar-proto/README.md#direct-lowering-unified-language-p8)
does its work. The commands `milkybar compile` and `vm-run` and the flag `run --engine` there are
[retired](../../docs/single-language/10-release.md#retired-commands), and `milkybar attack` is `scan` now.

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
- the VM replay of every VIOLATED trace (`ScriptedNetwork` + `TraceDraws`).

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
| VM replay of all 94 VIOLATED traces | 11.2 s | **0.60 s** |
| gas of the honest sessions | 4.70 G | 0.39 G |
| `milkybar run` (dalek runtime), for scale | 0.01 s | |
| AST attack engine (217 goals: 92 HOLDS, 94 VIOLATED, 24 UNKNOWN, 4 UNSUPPORTED, 3 VACUOUS) | 46 s | |

All 94 VIOLATED traces replay wire-identically at isa 2, with no divergence and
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

- **C1. Every VIOLATED replayed on the VM by default.**
  - `milkybar attack` compiles at `vm-isa-2` and runs the replay for each
    VIOLATED. `--no-confirm-vm` opts out.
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

- **Lift once.** Each role entry is lifted to a guarded term summary once per artifact. The search's 59,782 runs substitute each run's deliveries (honest, replayed, chosen, offset, derived or marker atoms) into the summaries' input nodes and evaluate them. They never re-run the VM. The only VM executions are the lifts, the lazy lifts of new guard paths (§4.5), and the concrete replay of each VIOLATED.
- **Cache.** Summaries are cached by `(artifact sha256, entry function index, ISA, lifter version)`, in memory for one `attack` run and on disk under `target/` across runs. A changed library or generator changes the hash, which invalidates the summary.
- **Validate against the concrete VM.** At lift time, each summary leaf is checked on the lifting inputs and on 16 random concrete inputs that satisfy its guards. For a scalar or draw, a random value; for a point, a random multiple of a generator; for a wire, random bytes, which also exercise the decode-reject path. On each input:
  - evaluate the summary;
  - execute the real bytecode with the same arguments;
  - require the same accept or reject, the same rejection tag, and byte-identical state and outbox.

  Any mismatch makes the whole protocol `UNKNOWN`. CI runs the same check on every corpus entry with 256 random inputs (`cargo test -p milkybar-symvm --release`).

The search therefore costs what the AST engine costs, plus the lift. Today's compile sweep (4.8 s) and honest VM sweep (0.85 s) suggest the lift adds seconds, not minutes, for the whole corpus. M2b measures this before anything builds on it. Every VIOLATED is still replayed concretely on the VM.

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
  - `EC_ON_CURVE`: on a lifted point, a `Clear` status of 1 (a Bool node that is always true). Attacker points enter only through `mbg_decode`.
  - `EC_TO_AFFINE`: on a lifted point, the identity on its term: the output slots are the same node's coordinates, and the concrete check compares the point they represent with the node's value. Since #201 secp256k1 `padd` reaches it on a lifted point.
  - The status word of every modelled group or field op is `Clear` and must be 1 on the run, except `F_INV`'s (`NonZero(x)`) and Weierstrass `EC_EQ`'s (the `Eq` node).
  - A `Clear` point operand is accepted as a declared generator or the identity (its discrete log is 0); any other gives `UNKNOWN`.
- **Hash compressions.** `SHA256_BLOCK`, `SHA512_BLOCK` and `KECCAK_F1600`: `Opaque`. Hashes exist only as whole `mb_hash_*` intrinsics.
- **Equality.** `EQ` of two `Whole` parts of the same type gives `Eq(a, b)`. `EQ` of `Byte(a, i)` and `Byte(b, j)` parts gives the part of `Eq` at byte `j` of the shorter node (`b` if equally long) and byte `i = off + j` of the longer one. A scalar node against a canonical constant word gives `Eq(a, Const(w))`, and `MOD` of a scalar node by the group order gives the node (M11). An `AND` chain over every byte of the shorter node at one offset gives `Eq` of it and that window of the longer node (`Slice(n, off, len)`, or the node itself when the window is all of it), in source order: `[u8; 32] ==` lowers so, and a role compares a `Bytes` field it copied out of its state against a hash this way (M10). A partial chain, or chains at different offsets, give `Opaque`.
- **Bool plumbing.** `ISZERO` of a Bool node gives `Not`, and `AND` with a `Clear` 1 keeps a Bool node or a partial chain (the `acc = 1` that `[u8; N] ==` starts from).
- **Everything else on a tagged word is `Opaque`.** That covers the other arithmetic, bit, shift, comparison and `EXP` opcodes.

Each XOP is also checked concretely: the term's concrete value must equal the precompile's output, or the lift is `UNKNOWN`.

**As built (M8a).** The concrete half of a node is computed independently of the precompiles: scalars mod `q` on `U256` arithmetic, Edwards points as `curve25519-dalek` `EdwardsPoint`s and secp256k1 points as `k256` `ProjectivePoint`s. Edwards points stay exact representatives, not Ristretto cosets, because the precompiles act on representatives; `EC_SMUL` multiplies by the integer word, so the reference does too (`k = qℓ + r`, which differs from `r·P` on a torsion part). A precompile's output point is mapped back through its affine coordinates (and, on Edwards, `T = XY/Z`) before the comparison. A tagged word's tags are:

- `Clear`, `Opaque(pc)`;
- `Whole(n)` for a scalar or Bool node, `Coord(n, k)`, and `Byte(n, i)` for byte `i` of a bytes node held as a word (one word per byte);
- `Chain(c)`, a partial `EQ`/`AND` chain over the byte parts of two bytes nodes;
- `Mixed(m)`, a word whose 32 bytes carry different tags, as `MLOAD` reads packed bytes; storing it writes those bytes' tags back.

Shadow memory holds one `ByteTag` (a word's tag and the byte's index in it) per byte. A group whose order and descriptor are not Ristretto255's Edwards curve or secp256k1 has no reference meanings, and `Group::new` refuses it.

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

**Pins (vm-isa-2 rework M5).** Step 1 is `pin::bind`. It takes the artifact, the manifest-named function index, the manifest's `body_sha256` for it, the meaning `(id, version)` and the group. It returns the pin only when the VM's `function_hash` (`milkybar-vm` README, R7), the manifest value and the pinned hash are equal. Anything missing fails closed with a `BindError`: no pin, an index out of range, no function hash (isa 1) or no manifest hash. The `PINS` table has one row per (meaning, group). Each row names the `lib/lang` file and function that implement the meaning, and a meaning has one body per group, because the group adapter (`mb_ristretto255.mb`, `mb_secp256k1.mb`) reads the group's constants; a row matches the function by its module path (`std/<file>::<name>`). The rows are the library functions of §1.4 that the generated code calls, less the group operations, scalar arithmetic and the generated `mbp_*` helpers, and the functions of `std/groups/` that only the entries of a unified program call. An id is the row's family and function name, for example `hash.mb_hash_bytes/1`; M8b keeps them. `tests/pins.rs` checks every row against the bodies of every protocol artifact at isa 2. Only the legacy generator called the functions of seven rows, so the test takes their bodies from `tests/common/adapter.rs`, which calls them. A row that no artifact contains, or that has two bodies, fails. After a deliberate library change, `cargo test --release -p milkybar-symvm --test pins -- --ignored --nocapture` prints the regenerated table.

Decode-style intrinsics return the validity bit as a Bool node. The generated `assert(d.ok)` turns it into a constraint, exactly as the AST engine aborts a receiver that gets an undecodable delivery.

**As built (M8b).** `lift` takes the manifest's intrinsics, `Intrinsic { function, meaning, body_sha256 }` (the manifest names each function and its `body_sha256`; the caller maps the `PINS` rows of the protocol's group to them by name). At a `CALL` of a named function the lifter runs `pin::bind` once per function; any `BindError` (no pin, a body or manifest hash that differs, no function hash at isa 1) is `UNKNOWN` (`Reason::Unbound`). The meaning ids stay the M5 ids (`family.function`). A bound body then runs concretely with the hook switched off, and at its `RET` the results are tagged by its rule, after the rule's reference meaning on the concrete arguments is compared with what the body returned (a difference is `Mismatch`). Arguments that are all `Clear` give `Clear` results, since the pinned body is a function of them alone. An argument that is not a whole node of the declared kind is `UNKNOWN` (`Reason::IntrinsicArgument`), and so is a bound body that ends the execution instead of returning. The rows and their nodes:

| Rows | Arguments | Node of the result |
|---|---|---|
| `to_le32`, `to_be32`, `mbg_scalar_encode`, `store_scalar` | a scalar or word node, or a coordinate of a point node | `Encode(Word(e) \| Scalar, n, k)`, 32 bytes one a word |
| `from_le32`, `from_be32`, `mbg_scalar_from32`, `load_scalar` | 32 bytes one a word | the encoded node itself when the bytes are an `Encode` in the same byte order (`from(to(x)) = x`); else `Decode(Scalar, b)` with the guard `Valid(Scalar, b)` when the value is below `q`, else `Decode(Word(e), b)` |
| `mb_scalar_decode`, `decode_scalar` | `bytes`; 32 bytes one a word | `{ Valid(Scalar, b), Decode(Scalar, b) }`, 0 when not valid |
| `mbg_encode` | a point | `Encode(Point, P, 0)` |
| `mbg_decode` | `bytes` | `{ Valid(Point, b), Decode(Point, b) }`; the coordinates are `Opaque` when not valid |
| `mb_bytes32`, `mbg_wire_bytes` | `[u8; N]` | no node: the bytes keep their tags |
| `mb_item_scalar`, `mbg_item_point`, `mb_item_bytes` | a scalar, a point, `bytes` | `Item(1 \| 2 \| 3, n)` |
| `mb_hash_bytes`, `mb_hash_scalar`, `digest_scalar` | a constant tag, a payload | `Hash(tag, parts)`, `HashScalar(tag, parts)` |
| `sha256_msg` | one buffer: a constant frame head, then items | `Hash(tag, parts)` |
| `mb_scalar_from_wide`, `draw` | 64 bytes | `Wide(b)` |
| `mbg_eq` | two points | `Eq(P, Q)`, group equality |
| `mbg_mul`, `scale` of secp256k1 | a scalar and a point | `Msm([(k, P)])` |

`digest_scalar` reduces what `mb_hash_scalar` returns, which is below `q` already, so both have one meaning. `load_scalar` gives 0 for bytes that are no canonical scalar, where `mbg_scalar_from32` gives their integer. Its rule keeps the meaning of the latter, so such a state is `Mismatch`. `store` of a secp256k1 point writes the infinity flag as a byte instead of branching on it: a flag stored from a comparison with constant bytes is the `Eq` node of that comparison, and `summarize` reads the 65 bytes as `P` only if the flag is `Eq(P, Identity)`, or as a copied field only if it compares the flag of that field with 1.

A `bytes` argument is the `MARGS` buffer's block: its length word must be `Clear` and its data one node, or a slice of one (`Slice(n, off, len)`), or a constant (`Bytes`). A hash payload may be several such parts in order. A point argument is the coordinates of one point node, a declared generator or the identity, or a point read from the role's state: coordinates each `Decode(Word(e), ·)` of the next 32 bytes of one bytes node give `Decode(Coords(e), slice)` with the point they represent (`Lifter::stored`; the `XOP` operand rule uses it too). The reference meanings are in this crate (it depends on `milkybar-vm` only): the scalar and word codecs, the wide reductions and the hash framing with `mbg_domain`'s bytes per group in `src/group.rs`, and SHA-256 and the Ristretto255 encoding (checked against `curve25519-dalek`'s) in `src/meaning.rs`; validity of a Ristretto255 encoding is `curve25519-dalek`'s decoding. `codec.identity` has no arguments, so its results are `Clear`. The secp256k1 point rows (`mbg_encode`, `mbg_decode`, `mbg_encodable`, `mbg_item_point`, `mbg_eq`, `mbg_add`, `mbg_neg`, `mbg_mul`) validate library affine-with-`inf` `[x, y, inf]` coordinates via `Group::lib_point` and 33-byte compressed SEC1 encodings (`None` for identity). `mbg_add`, `mbg_neg` and `mbg_mul` tag the `inf` slot as `p == Identity` so `if p.inf` branches remain modelled. `tests/intrinsics.rs` lifts every entry of an honest Schnorr Fiat-Shamir session whole and checks the nodes, and shows that a body that is not the pinned one, or a row named with another meaning, is `UNKNOWN`; `src/lift/intrinsic.rs` has unit tests for `Mismatch`, the round trip and `IntrinsicArgument`.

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

**As built (M8a).** A successor is reject-only when every path from it within its function reaches `REVERT` through no `CALL`, `RET`, `RETURN`, `STOP`, `TRAP` or backward jump, in at most 256 instructions, and, in a callee, when each caller's return address is the `JUMPI` on the call's status whose fall-through is reject-only too (the lowering's `CALL; JUMPI ok; revert_with_returndata`). Since vm-isa-2 rework M3 a `REVERT` ends the execution from any frame and a call has no status word, so M8b drops the caller condition. Either side of the branch may be the reject-only one: a run that takes it rejects with its constraint false. A non-assert Bool condition on a cycle of its function's graph gives "loop on symbolic data"; any other is recorded as a guard with the direction taken. A lift is one path: the decision tree, lazy leaves and the 16-leaf cap come with summaries (M9). A callee's status word is `Clear`: on the path taken, any data it depends on is already a constraint or a guard.

### 4.6 Where the existing solver plugs in

`RunData` is the seam, and the crates connect as follows:

- **The seam trait.** `milkybar-core::attack` gets a trait `RunSource` with one method, `run(sessions, config, rewind, markers) -> RunData`. `driver.rs` is generic over it.
- **The two implementations.** The AST `simulate` implements it; that implementation lives in the oracle crate after C4. `milkybar-symvm` implements `simulate_vm`.
- **Unchanged solver code.** `know.rs` and `linalg.rs` (knowledge closure, echelon form), `goals.rs` (secrecy, agreement and matching), `deriv.rs` and `search.rs` (derivation search over the marker runs' `SolveTrace`), and `delivery.rs` (generic markers) are unchanged.
- **Code that moves to summaries and the manifest.** The syntactic HOLDS rules (`special.rs`, `bind.rs`, `soundness.rs`, `fragment.rs`, `coverage.rs`) are rewritten over summary nodes and manifest facts, as listed in §2.
- **Rewinding.** It uses the same `random_cache`, and `program_oracle` replaces `hash_scalar` nodes as `eval.rs` does.

**As built (M9b).** The seam's public form is the summary, not `RunData`: `milkybar-core::attack::summary` defines `Summary`, `Entry` and `Node`, and the engine evaluates them itself (`VmRun`, called from `sim.rs` in place of `ctx.eval`). `RunData` holds the evaluator's atoms, interning, markers, rewinding cache and programmed oracle; a public builder would expose all of them and make `milkybar-symvm` re-implement them, a second copy that could drift. Evaluating summaries in core with the same `Ctx` methods (`fresh_scalar`, `intern`, `hash`, `generator`) gives the same atoms in the same order, so the two engines' `RunData` can be compared field by field. The pieces:

- **Summaries** (`milkybar-symvm::summary::summarize`). Each entry of the honest session (driven by `milkybar-proto::drive` on the VM) is lifted once with the pinned intrinsics. Its byte inputs are resolved against the manifest: a state field is `Field(var)`, an inbox slot `Inbox(var)`, a draw `Draw { var }` (the `random` of the binding that consumes it), a scalar read back from state or a decoded delivery's validity `True`. The outputs become `writes`: per state field, the node it now holds, a field read back unchanged being no write, a copy of another field that field, and a constant point the identity or a declared generator. Each outbox slot must be the encoding of the variable it names, and the `n` constraints must match the entry's `n` generated `assert`s in line order, each tagged with its `AssertKind` (a protocol assert by its span). A constant scalar field is `Const` when its bytes are a canonical scalar: the lifter makes a literal, and an inverse of constants, `Clear`, so the summary holds the value where the AST engine keeps `inv` as an atom. A hash of constants is not `Clear`: `mb_item_*` and `mb_hash_*` keep their nodes whatever their arguments, so it stays the atom the AST engine has. Anything else is a gap for the whole protocol, including a constant point that is no small combination of the generators and a constant outbox slot.
- **State threading.** Tags are not carried across calls: an entry's state input is resolved by the layout to the variables earlier entries wrote, which the engine holds in the role's environment. This is §4.2's "the host threads tags between entries", done by name.
- **Validation** (§4.1). Each entry is lifted again on 16 random inputs: the honest state, a fresh valid value in each inbox slot (a canonical scalar, `x·G` encoded, random bytes) and fresh draws. Each lift checks every node against the concrete VM and runs `execute` in lockstep, so a lift with the same nodes, constraints, guards and output tags shows that the summary computes the VM's bytes on that input; a lift that rejects must be a prefix of the honest one ending in one of its constraints with the other value. Any other result is a gap. This replaces evaluating the summary next to the bytecode: the lift is that comparison.
- **Evaluation** (`milkybar-core::attack::summary::VmRun`). The statement skeleton (which names a role block binds, in which order, where it asserts) still comes from the AST until M10; every bound value and every assertion's outcome come from the summary. A binding takes the node of the one entry of its step (or role level) that writes it; an assert takes its constraint by span. Fields read the role's variables as the entry received them. An entry's guards, and the constraints no statement asked for (decode and encode checks), are checked when the role leaves the entry. Deliveries, attacker options and the type template for an aborted sender stay the shared code of `sim.rs`.
- **Fail closed.** Any binding with no unique writing entry, a draw read outside its binding, a guard that takes the other direction, an unasked constraint that rejects, `inv(0)` (the protocol tier traps), a hash item of the wrong kind, or an ill-typed node is a gap: the run fails and `RunSource::gap` is set, so `driver.rs` reports no `HOLDS` or `VACUOUS`. When the gap stops a run the AST engine would stop on with an error (the honest run, a menu run), `attack_with_summary` reports every goal `UNKNOWN`. Receive-only entries no statement reaches must have only trivial checks.
- **`Eq` operand order.** The `EQ` rule's operands were the stack's (top first); they are now the source's (left first), as the lowering evaluates the left operand first. The acceptance condition the derivation search solves is `l - r`, so the order shows in `RunData`.

`scan` keeps the AST engine by default; `milkybar scan --engine vm|both` (M11) runs `attack_with_summary`, and `compare` is for the differential's tests.

### 4.7 Crate boundaries

`milkybar-symvm` depends on:

- `milkybar-vm`: `verify`, `opcode`, `precompile::run_op`, `u256`, `gas`;
- `milkybar-lower`: `LoweredSet`, `source_map`;
- `milkybar-proto`: manifest and `Generated`;
- `milkybar-core`: the solver and `term`.

It contains its own step loop. That loop is a second implementation of the concrete semantics, so every lifted call is cross-checked against `VerifiedArtifact::execute` with the same arguments: output, status and gas must be equal, or the result is `UNKNOWN`. `milkybar-vm` gains no dependency and no mode, and its ISA, gas and behaviour do not change. Its only change is the API-only export of the `Op`/`XopOp` enums (§4.9).

This crate engine supports isa 2 only. An isa 1 artifact is refused with `UNKNOWN`, because its group ops are thousands of field instructions.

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
4. **Frozen ISAs.** `vm-isa-2` does not change meaning silently. New semantics arrive only as a new ISA version, which symvm refuses (`UNKNOWN`) until its rules cover that version.
5. **Checkpoint at M7.** Two triggers:
   - symvm's per-opcode rule code exceeds **1,200 lines**, counting the `match` arms and their helpers but not the solver, intrinsics or tag storage;
   - lockstep catches any real drift (a mismatch caused by symvm and not by a test fixture).

   **Why 1,200.** §4.3 needs about 20 rule families: data movement, `ADDMOD`/`MULMOD`, `EQ`/`AND`, frames and calls, the branch rules, and one family per XOP group. At about 30 lines each that is roughly 600 lines, and the trigger sits at twice that estimate. The throwaway observer of §1.4 tracked regions only, so it gives no line count; M7 records the real count.

   **At M7:** 750 lines, and no drift (M7 in §8).

   **At M8a: the line trigger has fired.** `src/step.rs` is 768 lines (the M7 rules plus the hook), and the tag rules add about 690 lines in `src/lift.rs` (the per-opcode `match`, `EQ`/`AND`/`ADDMOD` rules, the `XOP` rules and checks, frames and memory movement; not counting tag storage, the node types or the reference group) and about 110 in `src/cfg.rs` (the branch rules): about 1,570 against 1,200. The §4.3 rules alone are close to the estimate above; the trigger was set against the rules plus `step.rs`. Lockstep still finds no drift. Whether to keep the separate crate or move to the generic-word interpreter is an owner decision before M8b builds on this.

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
- concrete VM replay of every VIOLATED, with `NOT reproduced` exiting 4.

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
- **Differential harness.** `scripts/check-engines.sh` runs both engines on every protocol under `examples/` except `lang` and `unified`, and classifies each goal as one of:
  - same;
  - VM stronger (AST `UNKNOWN`, VM decided and matching the ground truth);
  - VM weaker;
  - conflict, a P0.

  A CI job runs it in soundness-only mode. A Rust test additionally compares, for every protocol, the honest and marker-run `RunData` of both engines up to atom renaming by label: `envs`, `wires`, `accepted` and `aborted`. A unified role in which an inlined helper adds a `$fn_` binding has no such run, since direct lowering keeps no state for it, so `--engine vm` leaves its goals `UNKNOWN`. No example with goals has one.
- **Gate to become the default:**
  - 0 false HOLDS and 0 false VIOLATED on heldout and corpus, with every VIOLATED confirmed on the VM;
  - verdict for verdict at least as good as the AST engine (no goal weaker);
  - a **performance gate** next to the verdict gate: total `attack` wall time on goals, heldout and corpus, lifts and the default replays included, at most 1.5× the AST engine's, measured in CI by `scripts/check-engines.sh --time` on one runner, with both engines in the same job (decision 8).
- **Rollback.** The default flips in a single commit. `--engine ast` stays for one release, and the AST engine moves into `milkybar-oracle` only after that release. Rollback means reverting the flip commit.

## 8. Milestones

Each milestone is a small PR or PR series with its own tests. The concrete paths come first.

- **M0, this PR:** the design and `scripts/measure-vm-coverage.sh`.
- **M1, replay by default (C1):** confirm every VIOLATED at `vm-isa-2`; `--no-confirm-vm`; check scripts expect "confirmed".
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
- **M5, oracle crate (C4):** `runtime.rs`, `runtime_output` and the AST `sim`/`eval` move to `milkybar-oracle` as a dev-dependency; `core::term`. Landed: `Value`, `hash`, `apply_binary` and `generator` are in `core::term`; `run` is behind core's `oracle` feature, which only `milkybar-oracle` enables, and `milkybar-oracle` (`run`, `runtime_output`, `generator_points`) is a dev-dependency only. `milkybar run --engine runtime` is gone. `replay` and `Fault` stay in core: the AST engine (`declared.rs`, `sim.rs`) and the fuzzer's honest-run check use `replay` at run time, so it moves with `sim`/`eval` at M12; `Fault` is shared by the host and `run`.
- **M6, `lib/lang` prerequisites, no ISA change:** scalar `addmod`/`submod`/`mulmod`/`inv` mod `q` on `F_*`, and secp256k1 `padd` on `EC_ADD`, at isa 2. Gas is reported before and after; conformance and the WS3 leak checker pass.
- **M7, `milkybar-symvm` skeleton:** a concrete-only step loop over `VerifiedArtifact`, equal to `execute` in output, status and gas on every entry of every corpus run, honest and replayed. Landed:
  - `src/step.rs`, the per-opcode rules: one exhaustive `match` on `Op`, with nested exhaustive matches on `Isa` and `XopOp`, and no wildcard arm. It is **750 lines** including its helpers and frame storage, below the 1,200-line trigger of §4.9 rule 5. `src/lib.rs` adds `execute`, `execute_observed` and `lockstep`, which returns a `Drift` on any mismatch.
  - The crate depends on `milkybar-vm` only; `lower`, `proto` and `core` arrive with M8 and M9.
  - `tests/lockstep.rs` compares the outcome (output, status, trap kind and pc, gas) and the full event trace of both loops at isa 1 and 2: every `test` block of the 19 programs `scripts/check-lower-libs.sh` runs, each also under an out-of-gas limit, a 4 KiB memory bound and a call depth of 2 (1,088 calls), and every entry of an honest and a bit-flipped session of every protocol under `examples/` that generates, plus the secp256k1 twins (5,842 calls over 275 protocols). No drift: 0 mismatches. It takes 25 s on ten cores (238 CPU-s) and runs in CI sweep shard A.
- **M8, tags and lifting (§4.2–4.5):** intrinsics with dynamic checks, XOP terms, branch and loop rules. Tests: summaries reproduce the VM bytes on all corpus runs and on 16 random inputs per entry; a fixture for each `UNKNOWN` rule.
  - **M8a, this PR:** `lift`, without the intrinsic binding: a `Hook` in the step loop (monomorphised to nothing for `execute`, so lockstep is unchanged at 0 mismatches), tags and shadow stack and memory, the §4.3 rules with a concrete check on every node they make, and the branch and loop rules of §4.5. Library calls are stepped through; no summary, no hash binding. Every lift also runs `VerifiedArtifact::execute` and compares (`Reason::Drift`). `tests/lift.rs` lifts each rule (scalar ops, `F_INV` with its `NonZero` constraint, `EC_ADD`/`DBL`/`NEG`/`SMUL`/`TO_AFFINE` on Edwards, `EC_SMUL`/`TO_AFFINE`/`EQ` on secp256k1, asserts, guards, the `[u8; N] ==` chain) and has a fixture for each `UNKNOWN` reason: loop on symbolic data, branch on an unmodelled value, symbolic address, `Opaque` call argument, `Opaque` `XOP` operand, split point, constant point, `Opaque` output, bad input, isa 1, and (a unit test) a concrete mismatch. `Shadow` and `Drift` guard internal invariants and have no fixture.
  - **M8a on the corpus** (`tests/lift_corpus.rs`): every entry call of an honest session of the 139 protocols that generate at isa 2 (845 calls), all arguments as byte inputs. 22 lift whole; 540 stop at an `Opaque` call argument and 283 at a branch on an unmodelled value, all inside codec bodies (`from_le32`, `mbg_decode`, ...) that do byte arithmetic on input bytes, which M8b replaces with declared meanings. None mismatches, loses its shadow or drifts. Cost, one thread, Apple M5 Pro under load from other jobs, two runs: lift 2.4–3.1 s (the tagged run plus its lockstep `execute`) against 0.74–0.93 s of plain runs; the tagged run alone is about 1.7–2.2 s, 3.5–4.5% of M2b's 49.0 s AST engine (M2b: 1.74 s, 3.5%), 5–6% with the lockstep run. This is a lower bound for a full lift: most lifts stop tagging at their first unmodelled sink and run the rest concretely. M8b measures again once the codecs lift.
  - **M8b, this PR:** the §4.4 binding of library bodies to declared meanings (§4.4, "As built (M8b)"), on the vm-isa-2 rework through M5. The M8a lifter first follows the rework: `MARGS` and `MRETS` buffers (length on top of offset) carry their bytes' tags into and out of a call, `ARGDATASIZE` is `Clear` and `ARGDATACOPY` copies tags, `CSELECT` with a `Clear` condition keeps the chosen word's tag (else `Opaque`), a call pushes no status word, and a `REVERT` ends the execution from any frame, so a successor is reject-only by its own function's graph alone.
  - **M8b on the corpus** (`tests/lift_corpus.rs`, 141 protocols, 870 entry calls): **805 lift whole**, against 22 before the binding on the same tree (9 branches on an unmodelled value, 553 `Opaque` call arguments and 286 symbolic addresses, all in codec bodies). The 65 left: 57 branches on an unmodelled value (in entries and `verify` bodies, in `mbp_inv_*`, and in secp256k1 `decode`, whose row has no rule), 7 `Opaque` call arguments and 1 constant point. None mismatches, loses its shadow, drifts or meets an unpinned body; the test now requires that, and at least 85% whole. Cost, summed over threads on a heavily loaded machine (load average 34–47), two runs: lift 8.3–8.7 s (the tagged run plus its lockstep `execute`) against 2.1–2.2 s of plain runs, about 4×; a single-thread measure belongs with the summaries.
  - **Summaries over the corpus and the 16-input validation of §4.1** landed with M9b (below).
- **M9, `simulate_vm`:** the `RunSource` seam and the `RunData` isomorphism test against the AST engine.
  - **M9a, this PR: the seam.** `milkybar-core::attack::source` holds `RunSource` (`run_on` over an explicit schedule, `run` over the sequential one, and `gap`) and `Ast`, the AST engine's implementation over `sim.rs`. `driver.rs` is generic over it (`attack_in<R, F, S>`), and every run the engine builds (the menu, the derivation probes and replays, the delivery and secrecy-extra runs, the agreement oracle, the forger, the extractor's rewinding, and `shield::certify`) goes through it; `simulate` is test-only, so no engine path can bypass the seam. No verdict changes. **Fail closed:** the engine skips a configuration whose run fails, which is sound for the AST engine (an evaluation error is the protocol's) but not for a source that cannot tell, such as a lift that is `UNKNOWN`. Such a source reports it through `gap`, and the driver then turns every `HOLDS` and `VACUOUS` into `UNKNOWN` and the report is not exhaustive; `VIOLATED`s stay, each confirmed by the VM replay of M1. `attack/source_tests.rs` checks that every run goes through the source with the AST engine's verdicts, and that a gap leaves no `HOLDS`. The seam is crate-private: `RunData` holds the evaluator's `Dual`s, so its public form comes with the summaries.
  - **M9b, this PR:** `summarize`, the VM `RunSource` (`milkybar-core::attack::source::Vm`) and the `RunData` isomorphism test (§4.6, "As built (M9b)"). `tests/runs.rs` builds, for each of the 141 protocols that generate at isa 2, the same runs from the AST and from the summaries with the same randomness: the honest run, one run per delivery option of each slot, a rewinding run per role and a generic marker run. **104 are built by both and agree on all 1,301 runs; 37 are gaps; none differs.** Of the 30 held-out protocols, 21 agree and 9 are gaps. The 37 gaps: 28 with an entry that does not lift whole (M8b's `UNKNOWN`s: branches on unmodelled values in `verify` bodies and `mbp_inv_*`, secp256k1 point rows, one constant point, `Opaque` call arguments), 6 with a constant a summary does not name (a scalar constant, `G - H`), 2 with an assert on constants (folded away, so no constraint), and 1 whose honest setup traps (`bad_fn_inv_zero_param`). The second test runs `attack_with_summary` on every protocol: the 104 without a gap get the AST engine's verdicts on every goal, the others no `HOLDS` or `VACUOUS` and a non-exhaustive report, and every VM `VIOLATED` is also an AST `VIOLATED` (which `milkybar attack` replays on the VM). A third flips one guard of the Schnorr summary and gets no `HOLDS`. Not done: summaries are not cached (§4.1), a guard split is a gap rather than a lazily lifted leaf (§4.5), and the secp256k1 point rows still have no rule (WS14 M8 follow-up (b)).
- **M10, rebase the syntactic rules (§2):** one PR per module (`bind`, `special`, `soundness`, `fragment`/`coverage`, `oracle`, `declared`), each with the engines' differential.
  - **`bind`, this PR.** `RunSource::tag_binding` answers the tag rule from the source's view: the AST engine from the syntax (`bind::tag_binding`, unchanged), the VM source from the summaries (`bind::summary_tag_binding`). `Summary` gains the manifest's `messages` (sender, receiver, variable, and whether it is a `knows` import). Each premise reads dataflow: the verifier's `verify` constraint is `Eq` of the field `tag` and a hash node (either operand order); the peer's one write of `tag` (no other write, delivery or import) is a hash node with the same flag, tag and item count; the tag labels no other hash that a write of any entry reaches; every agreed value is, at one item position on both sides, the role's value of it (the entry's write, else its field) or that times one declared generator, with the same item kind; `knows`-pinned and from-the-peer-only use the messages; a key is a verifier field it writes, never sent, and whose single value reaches no delivered value (through fields and inbox slots). A summary with a gap answers nothing. `compare_rules` sets both answers side by side, and `tests/runs.rs` requires the VM's to conclude only where the AST's does (§6.10): of the 49 agreement goals of the 141 protocols, both settle 9 for the same reason, neither settles 40, and none is settled by one only. `summary_tags_that_do_not_bind_are_not_holds` and `summary_overwritable_imports_are_not_pinned` repeat `bind_tests.rs`'s guards on summaries.
  - **`special`** (stacked on `bind`). `RunSource::special_soundness` answers the rule from the source's view: `special::special_soundness` (unchanged) on the AST, `special::summary_special_soundness` on the summaries. The shared dataflow facts (writers, definitions, deliveries, a node's variable) move to `attack/facts.rs`. Each premise: every protocol constraint of the verifier's one `verify` entry is an `Eq` whose sides flatten (through `PointAdd`, `PointNeg` and one-pair-per-term `Msm`) to `s1*B1 + .. + sn*Bn == R + c*Y` with distinct response fields and distinct declared generators, one bare field `R` and one field `Y` times the same challenge node in every constraint; `R` and each response arrive on one wire, from the owner, as the verifier's only value of that name; `Y` is imported from the owner, defined once on both sides, and the owner's one setup write of it sums its secrets times the same generators, each secret its single setup `Draw`; the challenge is the verifier's single step write after the entry that received the last commitment (a scalar `Draw`: reset lemma; a `hash_scalar` node: forking lemma), or a `hash_scalar` node in the `verify` entry, whose items are constants or verifier values defined once and drawn, delivered, imported or bound at setup, covering every commitment and no response. The threat block (no corruption, no leak) is still read from the protocol, like every other driver setting. Differential: of the 36 soundness goals, both settle 15 for the same reason, neither 21, none one only. `special_tests.rs`'s interactive, Okamoto and Fiat-Shamir mutant tables run on summaries (`summary_special_soundness_*`): every mutant that generates fails the rule on its summary and gets no `HOLDS` from `attack_with_summary`. Run counts unchanged (121 agree, 20 gaps, 0 differ).
  - **`soundness`** (stacked on `special`). `RunSource::analyze_soundness` gives the soundness goal's proof structure and gate (`SoundnessShape`): `soundness::analyze_soundness` (unchanged) on the AST, `soundness::summary_analyze_soundness` on the summaries. The gate logic after the challenge is read (`challenge_gate`) is shared, a hash payload is carried as forger arguments plus the names it reads (`Payload`) instead of expressions, and `two_session_facts` takes the nonce and challenge names from the shape instead of re-reading the AST. `Summary` gains `publics`, the manifest's `public` labels. On summaries: the `verify` block is vacuous when the verifier's `verify` entry has no protocol constraint or one whose sides have the same integer polynomial normal form over non-arithmetic nodes; the statement candidates are the owner's setup writes labelled `public` that read the witness; the response is the one write of the owner's first step entry that reads the witness (two such writes in that entry are `NoSummary`, a new gate that never passes), split as `nonce + c * witness`; the commitment is the first owner step write, in execution and state order, that reads the nonce and a generator; the `verify` constraints must read the response and the commitment through the verifier's bindings; the challenge resolves through the owner's first binding of a name (step before setup), and is interactive when the owner receives it, else read as a linear form over one `hash_scalar` node, else as the one such node it contains, whose payload names each item by the variable it is (a field, delivery, draw or write of the entry) or else by the names of its parts. A summary with a gap is `NoSummary`. Differential: of the 36 soundness goals, the gate passes on both for 20 and on neither for 16; the gate is the same on all 33 without a gap, and the names it read differ only where one value has two names (`let c = c0`). `summary_soundness_gate_classifies_challenges` checks three Fiat-Shamir classes and that the VM source forges the same attacks. Run counts unchanged; `attack_with_summary` keeps the AST verdicts on all 121.
  - **`fragment`/`coverage`** (stacked on `soundness`). `RunSource` gains `in_fragment`, `agreement_coverage_gap` and `secrecy_coverage_gap`; the driver asks the source, the AST engine answers from the syntax (unchanged), the VM source from the summaries. `Summary.publics` becomes `origins`, every manifest label of a role's state variable (`secret`, `nonce`, `public`, `let`, received, `knows`). The structural fragment checks (threat, `verify` blocks, step asserts, generator shadowing, derived terms) stay on the protocol (`fragment_structure`), and the whitelist and degree move onto node kinds (`summary_in_fragment`): every write and both sides of every `verify` constraint (each an `Eq` that must hold) may use fields, deliveries, scalar draws, generators, constants, `+ - *`, point sums and negations, `Msm` and hashes; an inverse, power, comparison, byte draw, doubling or identity is outside it, and no term may exceed degree 2, where a written name has at least its value's degree. Agreement coverage (`summary_agreement_coverage_gap`) reports a plain copy of a delivered value; a wire-sent agreed value that reaches a hash or `inv` whose parts the attacker computes (a draw or a `secret`/`nonce` name counts as hidden only while no wire carries it, and an unlabelled name counts as computable); two roles' wire tags whose first hash has the same label without differing constants at one position; and the unknown-key-share pattern. Secrecy coverage (`summary_secrecy_coverage_gap`) reports any product in a non-`verify` entry of a delivered value and a hidden one, an unlabelled name counting as hidden. A summary with a gap is a coverage gap and outside the fragment. Differential, with `compare_rules` failing on any VM-only outcome: of the 49 agreement goals, the fragment holds on both for 25 and neither for 24; coverage settles on both for 41, neither for 6, and the AST only for 2 (summary gaps); of the 148 secrecy goals, both 72, neither 67, the AST only 9 (summary gaps). `summary_fragment_and_coverage_gaps` checks each kind of gap on MAC mutants. Run counts unchanged.
  - **`oracle`** (stacked on `fragment`/`coverage`). The oracle search delivers on a wire to the verifier exactly the value its `verify` compares that wire with. `RunSource::oracle_slots` gives the send slots and what each is compared with (`oracle::Expected`): on the AST, the other side of the first `verify` assert `var == E` (`slots`, unchanged), evaluated after the run; on the VM source, the other side of the first protocol `Eq` constraint of the verifier's `verify` entry, in line order, with `var`'s field or delivery on one side (`summary_slots`). A VM run records, per session, both sides' values of each `verify` equality it checked (`RunData::verify_sides`, read from the entry's memo after the assertion, so nothing new is evaluated and the runs stay equal field by field), and the search reads the expected value there. A summary with no such constraint offers no oracle delivery, so the search finds fewer attacks, never more. The send slots themselves still come from the protocol's statements, like the rest of the run skeleton. Differential: of the 49 agreement goals, the expected wires are the same on all 46 without a summary gap (the test requires it) and the 3 others are summary gaps. `summary_oracle_forges_recomputed_tags` forges held-out r07 and r08 from the summaries, as `oracle_tests.rs` does on the AST. Run counts unchanged; `attack_with_summary` keeps the AST verdicts on all 121. The fragment module doc now states that tagged hashes are in the fragment, as the whitelist has them.
  - **`declared`** (stacked on `oracle`). Under per-role session counts that differ, an agreement `VIOLATED` found in the collapsed run is re-checked by replaying its draws and deliveries. `RunSource::replay` gives the replay (`declared::Replayed`: sessions, acceptance, and whether two roles hold the same value of a variable): the AST runtime's `replay` on the AST engine, unchanged, and on the VM source the caller's `TraceReplay`, which runs the trace on the compiled protocol and reads the roles' states at manifest offsets (`milkybar-host::replay::StateReplay`, values compared in their wire encoding). `attack_with_summary` takes the replayer as an `Option`; without one, an agreement attack that needs the re-check is `UNKNOWN`. A replay that diverges from the trace, traps or cannot decode a state point is an error, so the attack is `UNKNOWN`. The declared counts themselves are still read from the protocol, like the other driver settings. `summary_declared_counts` runs `tests.rs`'s three declared-count cases on summaries: q11's attack stands with the replay and is `UNKNOWN` without it, a peer running fewer sessions never holds agreement, and an attack that needs an out-of-count session is `UNKNOWN`. `milkybar-symvm` gains `milkybar-host` as a dev-dependency for this. Run counts unchanged; `attack_with_summary` with the replay keeps the AST verdicts on all 121.
  - **The lifter's byte windows** (§4.3, "Equality"). The 9 protocols the tag rule settles were all gaps at M9b: a `verify` body compares the `Bytes` field it copies out of the state (bytes `off..off + 32` of the state input) with a hash, and the chain rule required the same byte index in two equally long nodes. With windows, `tests/lift_corpus.rs` lifts **837 of 870** entry calls whole (805 at M8b), and `tests/runs.rs` gets **121 protocols built by both that agree on all 1,572 runs; 20 gaps; none differs** (104, 37 and 0 at M9b). All 121 get the AST engine's verdicts on every goal from `attack_with_summary`. Of the 30 held-out protocols, 24 agree (21 at M9b). The 20 gaps: 11 with an entry that does not lift whole, 6 constants a summary does not name, 2 asserts on constants and `bad_fn_inv_zero_param`'s trap.
- **M11, `--engine both`:** the harness script and the CI job.
  - **The CLI engine column, this PR.** `milkybar attack --engine ast|vm|both` (`crates/milkybar-cli/src/engine.rs`), `ast` by default. `vm` generates and lowers for the replay profile, summarizes every entry (16 validation runs) and runs `attack_with_summary` with `milkybar-host`'s `StateReplay` for the declared counts; at an ISA other than 2, or without a summary, every goal is `UNKNOWN`. `both` runs both with one seed and merges each goal conservatively: equal verdicts stand, a `VIOLATED` against an undecided verdict stands (and is replayed on the VM), a `VIOLATED` against `HOLDS` or `VACUOUS` is a conflict (`UNKNOWN`, exit 5), anything else is `UNKNOWN`; a disagreement is printed under the goal and carried in `--json` as `engines`. `milkybar-cli` gains `milkybar-symvm` as a dependency. The differential script and its CI job come next, on #275's `scripts/check-engines.sh`.
  - **Inverses lift (gap follow-up 1).** The generated `mbp_inv_i` helper checks `a == 0u256` (to trap on `inv(0)`) and then calls `powmod(a, q - 2, q)`, whose vm-isa-2 path is `prim_fpow(m, a % m, e)`. Two lifter rules close it (§4.3): `EQ` of a scalar node and a canonical constant word is `Eq(a, Const(w))` in source order, so the zero check is a guard (its other side traps, so it is no constraint); and `MOD` of a scalar node by the group order is the node itself, checked against the word like every rule's result. `tests/lift.rs` (`branch_rules`) covers both. `tests/lift_corpus.rs` lifts **845 of 870** entry calls whole (837 before), and `tests/runs.rs` gets **127 protocols that agree on all 1,633 runs; 14 gaps; none differs**; `attack_with_summary` gives the AST verdicts on all 127. Closed: held-out p01, p10, q01, q02 and q03, and `corpus/blinding_inv`. Held-out r06 now has a whole summary but stops at a run: the attacker's `m' = 0` reaches `inv` in B's `verify`, where the AST engine aborts B and the summary evaluation stops the run as inconclusive (`inv(0)` traps, M9b's choice), so its goal stays `UNKNOWN` on the VM.
  - **Constant scalars (gap follow-up 2).** `summary::constant` resolves a `Clear` scalar field to `Const` (canonical words only), and the lifter binds `mb_item_*` and `mb_hash_*` on all-`Clear` arguments too, so a hash of constants is a `Hash` node with `Const` items instead of a number. Closed: `corpus/nonce_fixed_zero`, `corpus/weak_fs_constant_challenge` and `docs/constant_challenge`, five goals that were `UNKNOWN` on the VM and now carry the AST verdicts. `tests/runs.rs` (`summary_scalar_constants`) covers a zero nonce, a literal, `inv` of a literal, a hash of constants and the secp256k1 byte order.
  - **The group-less hash (theories, 1).** A protocol without a group hashes through `sha256::sha256_msg` on a frame it builds inline (the `milkybar-v2` domain with `none` ids, counter 0, the tag, then the items). `hash.sha256_msg` is pinned (Ristretto255 rows serve the group-less profile, whose curve is the default one) and its rule, `Digest`, reads the frame off the buffer's constant head and makes the `Hash` node the grouped `mb_hash_bytes` makes; a constant buffer that is no frame stays `Clear`, and any other buffer is `UNKNOWN`. Closed: `primitives/hash_commit` (2 goals). `tests/pins.rs` now observes group-less protocols too. Still open in `examples/primitives`: MAC and KDF, AEAD, KEM and signatures, each of which needs a summary node the engine evaluates as `symmetric.rs` and `asym.rs` do (§4.8).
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
8. **Performance gate for the default flip.** Recommended: at most 1.5× the AST engine's corpus time, measured in CI. Lifting is a one-time cost per artifact and is cached, and the search itself runs at AST speed. 1.5× leaves room for the default VIOLATED replays (0.6 s) and compile (4.8 s at isa 2, about 10% of today's 46 s).
9. **`milkybar run` defaults to the VM at M2,** with the runtime behind `--engine runtime` for one release. Recommended: yes.
10. **Hand-written `milkybar-lang` roles.** Recommended: supported only after WS14 qualifiers provide their labels. Until then the VM engine covers generated roles only.
11. **When the `Theory` trait and `App` nodes land (§4.8).** Recommended: define both at M9, with the group theory as their only implementation, so WS15 and WS20 plug in without reshaping `RunData` again. Non-group intrinsic rows come with each WS20 primitive.
