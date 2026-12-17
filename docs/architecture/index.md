# Target architecture

Most of the target architecture is design. The protocol front end, analyzer, runtime, attack engine and Stage S1 `fn` macros are built on `main`, along with the implementation-tier front end and typed IR (`milkybar-lang`), the `vm-isa-1` reference VM (`milkybar-vm`), a lowering slice with entry and internal aggregate calls, bytes locals and an empirical compiled Keccak-256 arm on the reference VM (`milkybar-lower`, `milkybar-keccak-acceptance`), a formal semantic core specification (`formal/`, fsc-1.1.0) and library code in `lib/lang/` with partial conformance. The protocol-to-bytecode compiler, verdict integration, declared models, games and certificate replay are not on `main`. The merged records are the north-star design (`design/north-star-user-defined-curves-and-slh-dsa.md`) and the VM ISA specification (`design/vm-isa-spec.md`). Lineage and status by stage are on [Staged evolution](/architecture/evolution).

```mermaid
flowchart TB
  subgraph AUTHOR["Author input"]
    P["protocols and goals<br/>built today in .mb"]
    L["user libraries<br/>curves, hashes, signatures<br/>design"]
    E["games, experiments, adversaries<br/>design"]
  end
  P --> IR["canonical typed IR<br/>design"]
  L --> IR
  E --> IR
  IR --> COMP["compiler + bytecode verifier<br/>design"]
  COMP --> VM["locked-down 256-bit stack VM<br/>gas, resource profiles<br/>vm-isa-1 spec merged, zero precompiles<br/>reviewed precompile path"]
  CONF["conformance floor merged in PR #25<br/>tier=B reference-oracle run, 16 suites<br/>pinned vectors and reference oracles"] --> MODEL["declared models<br/>assumptions and concrete obligations<br/>design"]
  MODEL --> VERD["verdict layer and certificate checker<br/>trusted core, design"]
  SEARCH["attack search, simulators, fuzzers<br/>untrusted search, design"] --> VERD
  VM --> VERD
  VERD --> OUT["model-relative verdicts<br/>ATTACK certificates, UNKNOWN"]
```

## Protocol layer

The protocol layer is the part that exists. A `.mb` file declares roles, messages, secrets, nonces, `verify` blocks, a `threat` block and goals. It has no loops, conditionals, imports or user-defined types. That finiteness is deliberate: the analyzer, runtime and attack search reason about a small, total program.

`check` runs local dataflow over labels, masking and nonce lifecycles. `run` executes one session over native Ristretto255 and SHA-256. `attack` searches a bounded attacker model with a symbolic twin and a concrete twin, checks secrecy, agreement and soundness goals, and reports `HOLDS`, `ATTACK`, `UNKNOWN`, `VACUOUS` or `UNSUPPORTED`. The current limits of those verdicts are on [Understanding results](/results#known-limits). `fn` helper macros expand before analysis and stay inside the expression language; they are not user code in an implementation tier.

In the target design the protocol layer stays finite and analysable. It lowers to a total, host-mediated controller IR, and abstract analysis reads protocol declarations and canonical IR rather than library bodies. Concrete runs and certificates compile protocol controllers and library code to bytecode. The lower-level implementation tier is where Turing-complete code lives.

## Implementation tier

The implementation tier is a gas-bounded language for libraries and evaluations. It adds fixed-width integers, bytes and arrays, structs, bounded loops, functions and explicit seeded random streams. It has no ambient I/O, clock, network, threads, reflection, runtime code generation, unsafe pointers or FFI. Secret labels propagate through the type and label checker; secret values cannot become loop bounds, array indices or shift amounts without a declared rule.

The tier is split across milestones. M2 is the total word and byte subset with Keccak-256 and vector blocks. M3 adds closed model declarations, assumptions and modelled hashes in attack. M4 adds the Turing-complete subset under gas. R2a is the first front-end slice: fixed-width ints, bytes, arrays, structs, bounded loops and typed IR, merged on `main` as KOD-47 (MILK-32, PR #27) with a reference interpreter. `milkybar-lower` lowers scalars and control flow, fixed-size scalar arrays, entry and internal flat scalar-array/`bytes` aggregate parameters and results, `bytes` locals and copies, and flat scalar-array constants to verified `vm-isa-1` bytecode (PR #40/#41/#53/#56). The compiled Keccak-256 arm lowers unchanged `lib/lang/keccak.mb` `keccak_256` through `milkybar-lower` and runs it on the reference `vm-isa-1` VM against 256 KAT vectors and 8 multi-block rows (`crates/milkybar-keccak-acceptance`); this is empirical arithmetic evidence on the reference VM, not a protocol verdict, and makes no performance or Keccak-path claim. Structs, nested aggregates, `bytes` slices/concatenation/equality/mutation, non-scalar aggregate constants, a CLI lowering command, `test` block drivers and verdict integration are not implemented yet.

## Compiler and bytecode verifier

The target pipeline is parse and `fn` expansion, type and label checking, canonical IR, bytecode, bytecode verification, then execution under gas. The bytecode verifier checks the container format and version, allowed opcodes and immediates, validated jump destinations with no data execution, static stack height and underflow against the selected resource profile, code-size limits, call targets and manifest, and known gas schedules. Malformed bytecode is rejected before it runs.

The verifier does not prove that source semantics were lowered correctly. Compiler correctness stays a printed trusted-core assumption, backed by differential tests against a simple reference interpreter under the same profile and gas schedule. Artifacts and caches record source, IR, bytecode, compiler, VM, gas-schedule and profile hashes. The reference bytecode verifier in `milkybar-vm` and a lowering slice in `milkybar-lower` (scalars, control flow, fixed-size scalar arrays, entry and internal flat scalar-array/`bytes` aggregates, `bytes` locals and copies, flat scalar-array constants) are on `main`; the full compiler from the protocol and implementation language, structs and nested aggregates, and integration with verdicts or certificates are not. The formal semantic core specification (`formal/`, fsc-1.1.0, PR #51) describes the VM, `fn` expansion and lowering contract with code and test anchors and recorded gaps; it is not a mechanized proof or audit.

## Locked-down VM and resource profiles

`vm-isa-1` specifies a pure 256-bit stack machine with no program-addressable registers. Hidden state is limited to the program counter, stack pointer, frame pointer, call stack and gas counter. Values are 256-bit words; bytes live in per-frame, zero-initialised linear memory with no general heap. There is no ambient I/O, and program code cannot read gas or remaining budget.

The spec has 110 opcode slots: 109 valid opcodes and one reserved slot (`0x5A`, `GAS`, rejected by the verifier). Basic arithmetic includes 256-bit modular and wide arithmetic as ordinary opcodes. `vm-isa-1` has no curve opcode, no hash opcode and zero precompiles. The owner's R1 path keeps this stack VM and evaluates reviewed precompiles one at a time, ideally very low-level primitives. The candidate study merged in PR #24 and measured the modmul bar reached by exposing the existing wide `MULMOD` opcode with gas repricing, and the best low-level Keccak combination 1.5× short of the bar; no candidate is adopted yet. Gas follows schedule `mb-vm-gas-v1`. Named profiles bound operand stack, call depth, total live memory and gas: the `default` profile is 1,024 words per frame, 256 frames, 64 MiB live memory and a default gas limit of 10^10; `researcher` allows 65,536 words per frame, 2,048 frames and 4 GiB with host gas. Hard ceilings are 2^20 words per frame, 2^16 frames, 4 GiB live memory and 2^63−1 gas, with a recorded override for exceeding them. Admission checks memory before starting; optional `--paged` mode fails as `UNKNOWN` rather than relying on the OS.

Every top-level invocation ends as `Success`, `Revert`, `Trap` or `OutOfGas`. A top-level `REVERT` is an ordinary declared non-accept and keeps a goal decidable. `OutOfGas` and every `Trap` kind are sticky execution-wide failures: no call stipend, catch or revert path can convert them into acceptance or a normal rejection. They map to `UNKNOWN` in a goal and reject a replay that required success. A different resource profile is not comparable; certificate replay under a mismatched profile is rejected.

The VM spec is merged as `bcc157c2`; the reference implementation and verifier are in `crates/milkybar-vm` (MILK-39, PR #34). The VM is not wired into the protocol attack or verdict engine, there is no full compiler, and certificate replay is not implemented.

## Trusted core and everything else

The north-star keeps a small trusted core. It owns the written VM semantics, bytecode verifier, gas accounting and profile ceilings, verdict reporting, certificate checking, the label and capability checker, closed model rules, and the library/vector loader with content hashes. Legacy `curve25519-dalek` and `sha2` are trusted host dependencies only in the pre-M5 AST reference path. They are not VM opcodes, not precompiles, and not reachable from compiled post-M5 bytecode.

Compilers, attack search, simulators, fuzzers, statistics, cost counters and user libraries sit outside that core as untrusted search or author code. They can find a candidate `ATTACK`, evaluate a game or produce a test report. They cannot mint `HOLDS`. Any future native accelerator or precompile joins the trusted core only through its own reviewed proposal, with measured pure-bytecode baseline, exact domain and trap behaviour, bit-exact differential tests, gas derivation, manifest versioning and an independent adversarial review. `vm-isa-1` has zero precompiles; the R1 path opens reviewed precompile proposals one at a time, and none is approved yet. The merged candidate study (PR #24) is evidence for that review, not an adoption.

## Certificates

`ATTACK` becomes trustworthy through a replayable certificate checked independently of the search that found it. The VM spec defines `mb-attack-cert-v1` in section 9. A certificate records the protocol, library, compiler, VM, gas-schedule and profile identity, the threat and configuration, the delivered transcript, the violated assertion or acceptance predicate, the witness or raw input bytes, and a replay procedure.

Replay runs under the normative engine for that artifact. Pre-M5 it is the labelled AST reference with its own recorded fuel; post-M5 it is the verified-bytecode VM under the recorded seed, gas schedule and profile. A certificate whose replay exhausts gas, traps, differs, or uses the wrong profile or engine is rejected. Post-M5 certificates are never accepted from a gasless AST walker. Certificates cover counterexamples (`ATTACK`), not universal security; there is no `HOLDS` proof certificate. Today `milkybar attack` prints a human-readable trace, not a certificate.

## Model declarations

User libraries need declared semantics before the symbolic engine can reason about them. The target declares closed models for groups, hashes and signatures. A `prime_order_group` declaration states the order, cofactor, generator and encodings; a hash model states `random_oracle` or `collision_resistant` rules; a signature model states EUF-CMA or SUF-CMA and the narrower properties a protocol depends on, with those properties printed and never inferred from test vectors.

The model is part of the result. Every verdict that relies on one prints the assumptions, obligation and KAT counts, library content hash, bounds, profile and seed, and is labelled model-relative. Concrete obligations check field arithmetic, group laws, encoding and cofactor rules; failing an obligation blocks a positive verdict. Vetted built-in models live in the trusted core; user models are unvetted and under `--strict` do not produce a positive model-relative verdict without an explicit opt-in. A protocol that admits torsion points or uses more than one group needs a model that handles it, or reports `UNKNOWN`.

On `main` there are no user model declarations and no model-relative verdicts. Ristretto255 and SHA-256 are fixed built-ins, described on [Execution layer](/execution-layer).

## Evaluations as programs

Games and experiments are library programs with a challenger, an adversary module and typed oracle handles. IND-CPA, EUF-CMA, key recovery and robustness fit this shape. Runs use deterministic per-trial seeds and explicit gas, memory and query budgets; the runtime checks capability isolation so an adversary cannot read challenger state through reflection or ambient access.

Statistical output is labelled empirical, with trial and abort counts and confidence intervals. Exhausting gas or trapping aborts a trial. If every trial aborts the result is `UNKNOWN`; if some abort, they enter conservative interval bounds rather than being dropped or counted as wins. Empirical results never become `HOLDS`. Fuzzers, differential tests, fault harnesses and deterministic cost counters use the same evaluator interface. None of this exists on `main`.

## Libraries

Curves, hashes and signature schemes are libraries written in the implementation tier and compiled to VM bytecode. The core has no scheme-specific code. The roadmap's first targets are Keccak, secp256k1 and Ed25519: a Keccak-256 slice in R2, then all three as user libraries in R3. Public vectors and independent reference oracles merged in PR #25 (KOD-48).

Ristretto255 and SHA-256 remain native built-ins only on the pre-M5 reference path. M5 replaces `hash` and `hash_scalar` with compiled bytecode libraries and M8 replaces Ristretto255 with a compiled curve library. Both replacements must be byte-identical to the native baseline on existing examples and vectors. The native implementation stays only as a test oracle. A compiled program that uses an unported primitive gets `UNKNOWN`, never a host fallback.

## Conformance tiers

The owner selected tier A conformance now and tier B for curves and hashes, and the floor merged in PR #25 (KOD-48). It lives in `conformance/`, a standalone Cargo workspace that does not depend on the Milkybar language or runtime. Tier A is a minimal suite of declared vectors and behavioural checks with printed counts and content hashes, used when no public vector set exists; tier A obligations belong to a library adapter. Tier B adds pinned public suites: NIST CAVP SHA3/SHAKE, Keccak-f and Keccak-256 KATs, Wycheproof secp256k1 and Ed25519, BIP-340 and RFC 8032. The harness reports 16 suites, 4,237 vectors and 4,269 checks with 0 mismatches, with independent reference oracles kept in dev-dependencies only. Its record prints `tier=B` because it checks the reference oracle, not a library; an adapter that also passes tier A prints `tier=A+B`, and tier B is required for hashes and curves. `scripts/check-conformance.sh` verifies the vector manifest offline and runs the checks in CI. Passing vectors is evidence for tested inputs; it does not prove the model.

## Assurance

Assurance comes from several independent checks, not one. The differential corpus has 57 files and 220 expectations with hand-derived ground truth across two original rounds and later R0 fixtures. R0 is accepted on the bounded corpus, with advisories: the R0 acceptance run at `fbf78a33` records 15 conservative `UNKNOWN`/mismatch rows and 0 P0 false `HOLDS` (0 false `ATTACK`s) on the 57-file / 220-expectation corpus, with `design/spec-conformance.sh` passing 90/90 checks. At `3f9f2cb5` the same corpus had 15 mismatches including 3 P0 false `HOLDS` (`commit_reveal`, `reflection_tag_confirmation`, `key_confusion_unknown_key_share`; MILK-31/KOD-37, #36 held) and R0 was not accepted at that baseline; the agreement hash-tag coverage gate reports those three rows as `UNKNOWN` against unchanged ground truth at `fbf78a33`, and #60 extends the gate to wire-computable inverse values. Every `UNKNOWN` and out-of-model row with its printed reason, the gate counts and the diff against `3f9f2cb5` are in `examples/corpus/RESULTS.md`. Open advisories: #36 is held, KOD-39/40/41 are backlog, and the ZK simulator checker is not wired into `attack`. Outside the corpus, `ProverInvHidesForgery` reported menu `HOLDS` at `fbf78a33` and reports `UNKNOWN` as of #60 (`9c4c3405`). Zero P0 on the corpus is evidence over the recorded corpus, not absence of false `HOLDS` elsewhere. The ProVerif cross-check in `design/crosscheck-results.md` covers 75 Milkybar goals across 31 protocol files from the first round; at `fbf78a33`, 69 rows with faithful, faithful-destructor or soundness-proxy queries agree with ground truth, 6 rows are modelling gaps, 10 rows are `Milkybar≠GT` against the committed table (including `commit_reveal` now `UNKNOWN`), and no P0 false `HOLDS` appears in that manifest. The table matches `main`. The original two rounds recorded ten false `HOLDS` findings; seven no longer print false `HOLDS` (five fixed to `ATTACK`, two now `UNKNOWN` mismatches).

Every merge needs green checks and independent review. The ProVerif advisory cross-check job merged in PR #21 (KOD-49) and runs on engine pull requests and nightly. None of this makes a `HOLDS` verdict a proof. See [How verdicts stay honest](/architecture/verdicts) for the verdict rules and the default-deny `UNKNOWN` direction.
