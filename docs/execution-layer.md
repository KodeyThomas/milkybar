# Execution layer: what runs today and where it is going

Two different things share the Milkybar name: the tool on `main` and the execution layer described in the merged design records. Only the first runs today. This page separates them so a `HOLDS` verdict is not read as a statement about a curve or hash Milkybar cannot execute.

## What runs today

`milkybar run` and `milkybar attack` evaluate the protocol AST in native Rust. Values are `Scalar`, `Point`, `Bytes`, `Bool` and hash-tag `String`; scalars and points come from `curve25519-dalek` on Ristretto255. `hash` and `hash_scalar` use SHA-256 over the `"milkybar-v1"` encoding, and `hash_scalar` reduces 64 bytes modulo the Ristretto255 scalar order. `random` uses the operating system RNG. `Ristretto255` is the only accepted group name: `check` rejects any other name and `run` refuses to execute it.

The symbolic twin in `attack` assumes one prime-order group, with every declared generator holding its own symbolic atom and concrete point. The first declared `group` is the Ristretto255 basepoint; each further generator is an independent point derived from its declaration by hash-to-group, with its discrete log unknown. Points are polynomials over generator atoms, so `G - H` is nonzero and values over `H` never equal values over `G`. The A1 attacker still declines derived terms on multi-generator protocols: the strategy menu still runs, while the secrecy constant-delivery pass and the agreement derivation search are skipped with a note, because the derivation search's linear span assumes a single generator.

No implementation tier is wired into the protocol commands: `check`, `run` and `attack` operate on the AST only, with no protocol-to-bytecode compiler, gas counter or certificate replay. Separate crates on `main` hold the implementation-tier front end (`milkybar-lang`), the `vm-isa-1` reference VM with gas and profiles (`milkybar-vm`), and a lowering slice (`milkybar-lower`) covering scalars, fixed-size scalar arrays, entry and internal aggregate calls, bytes locals and copies, and flat scalar-array constants (PR #40/#41/#53/#56). The compiled Keccak-256 acceptance arm in `crates/milkybar-keccak-acceptance` lowers unchanged `lib/lang/keccak.mb` `keccak_256` through `milkybar-lower` and runs it on the reference `vm-isa-1` VM against 256 KAT vectors and 8 multi-block rows; this is empirical arithmetic evidence on the reference VM, not a protocol verdict, and makes no performance or Keccak-path claim. These crates are not reachable from the protocol language, and there is no user-primitive syntax or model declaration. The formal semantic core specification (`formal/`, fsc-1.1.0, PR #51) describes the implemented core, VM and lowering contract with recorded gaps; it is not a mechanized proof or audit. `fn` helper macros (Stage S1) are AST macros over the existing expression language. They expand before analysis and add no types, loops, byte-level operations or way to define a primitive. `zero_knowledge` and `never` goals parse and report `UNSUPPORTED`.

## What HOLDS covers

On `main`, `HOLDS` is evidence about this fixed built-in model: Ristretto255 scalars and points, SHA-256 under the Milkybar encoding, the declared threat block and the bounds printed with the verdict. It says nothing about a user-written curve, hash, signature scheme or other primitive, because the language cannot declare or execute one. Protocols can model ElGamal, Pedersen commitments, DLEQ proofs and MAC-like tags from group operations and hashes; those are uses of the built-in primitives, not new primitives.

The design direction changes that relationship. When user libraries and declared models land, a verdict that depends on them will carry the model as a printed assumption and be labelled model-relative. That path does not exist on `main` yet.

## Direction: design only

The merged north-star design (`design/north-star-user-defined-curves-and-slh-dsa.md`) and VM ISA specification (`design/vm-isa-spec.md`) set the direction. Both are design records; the VM specification says no implementation accompanies it.

The target is a compiled language. Protocol code and library code compile ahead of time to bytecode for a locked-down EVM-style 256-bit stack VM. `vm-isa-1` has no built-in curve and zero precompiles; its opcodes are arithmetic, memory, control flow and calls, so every primitive starts as ordinary bytecode. The owner's R1 path keeps the stack VM and opens reviewed precompiles one at a time, ideally very low-level primitives. The merged candidate study in `design/precompile-candidates.md` (PR #24) measured low-level candidates and an algorithm-sized evidence precompile; no candidate is adopted, and the decision between lane-vector optimisation, a reviewed Keccak-f precompile and a target revision is open. Any precompile must pass the adversarial proposal template, preserve outputs and out-of-gas behaviour on its domain, and get independent review. Gas, stack depth, call depth and memory are bounded by named resource profiles. Gas exhaustion, resource-limit exhaustion or a trap maps to `UNKNOWN`; an explicit `REVERT` is an ordinary declared non-accept, not `UNKNOWN`.

Curves and hashes become user libraries. The roadmap's first library targets are Keccak, secp256k1 and Ed25519: a Keccak-256 slice in R2, then Keccak, secp256k1 and Ed25519 together in R3. Library code for those three, plus SHA-2 and ECDSA secp256k1, BIP-340 and Ed25519 signature libraries (PR #52), is on `main` under `lib/lang/` with partial conformance coverage; the conformance floor is already on `main`: a standalone `conformance/` workspace with pinned public vectors, generated vectors and independent reference oracles, run offline by `scripts/check-conformance.sh`, reporting `tier=B` across 16 suites (4,237 vectors, 4,269 checks). The floor checks the reference oracle against the vectors; tier A obligations belong to a library adapter, which also needs tier B for hashes and curves. The nine declared tier A law suites in `scripts/check-lang-libs.sh --tier-a` cover the base libraries (PR #50), while signature tier A obligations remain outstanding. `scripts/check-lang-signatures.py --tier-b` runs the full pinned public signature suites (PR #57), but the 752-row Wycheproof ECDH secp256k1 suite is skipped for lack of an SPKI/ECDH adapter, so tier B remains incomplete. It is not reachable from the current runtime. Ristretto255 and SHA-256 stay as legacy native built-ins outside the VM until their compiled replacements land (M5 for hash, M8 for the curve). They are then re-expressed as compiled libraries held byte-identical to the native baseline on existing examples and vectors. The native versions remain only as a differential test oracle. Compiled execution has no native fallback: if a library is not ported yet, the result is `UNKNOWN`, not a call into `curve25519-dalek` or `sha2`.

Group properties come from a declared model. The model states the group order, cofactor, generator and encoding. The system prints it as an assumption and runs concrete obligations and vector checks. A verdict that relies on the model is model-relative; an unvetted user model does not produce a bare `HOLDS`.

```mermaid
flowchart LR
  subgraph BUILT["Built today on main: native Rust"]
    direction TB
    SRC[".mb source"] --> AST["AST after fn macro expansion"]
    AST --> RUN["runtime.rs<br/>Ristretto255 + SHA-256"]
    AST --> ATTACK["attack.rs<br/>symbolic twin: one prime-order group, per-generator identities<br/>concrete twin: Ristretto255 + SHA-256"]
    RUN --> OUT["run output, PASS or FAIL"]
    ATTACK --> VERDICT["HOLDS within printed bounds<br/>ATTACK, UNKNOWN, VACUOUS, UNSUPPORTED"]
  end

  subgraph DESIGN["Design only, not on main"]
    direction TB
    MSRC["protocol + library source"] --> COMP["compiler + bytecode verifier"]
    COMP --> VM["locked-down 256-bit stack VM<br/>no curve; reviewed precompiles only<br/>vm-isa-1 has zero precompiles"]
    LIB["user libraries compiled to bytecode<br/>Keccak, secp256k1, Ed25519 first<br/>later Ristretto255 and SHA-256, byte-identical"] --> VM
    VM --> LIMIT["gas and resource profiles<br/>exhaustion gives UNKNOWN"]
    MODEL["declared model printed as assumption"] --> MVERDICT["model-relative verdicts<br/>and replayable ATTACK certificates"]
    LIMIT --> MVERDICT
  end
```

Next: [Target architecture](/architecture/) for the layers in detail, [Roadmap](/roadmap) for R0–R4 status, and [Understanding results](/results#known-limits) for current limits.
