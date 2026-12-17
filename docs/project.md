# Project layout and contributing

Milkybar is a Cargo workspace with six members: the protocol crate (`milkybar-core`), implementation-tier front end (`milkybar-lang`), CLI, reference VM (`milkybar-vm`), partial lowering slice (`milkybar-lower`) and Keccak-256 acceptance gate (`milkybar-keccak-acceptance`). It also holds a protocol corpus, a language-independent conformance floor, design records, a measurement spike and this VitePress site. The protocol front end, analyzer, runtime and attack engine are written in Rust. The protocol-to-bytecode compiler, full target architecture integration, declared models, evaluations and certificate replay are design work, not in this tree.

## What is in the repository

```text
crates/milkybar-core/src/       library crate (edition 2024)
  token.rs lexer.rs ast.rs parser.rs expand.rs   front end and Stage S1 fn macro expansion
  analyzer.rs                   check: labels, masking, nonce lifecycle
  runtime.rs                    run: native Ristretto255, SHA-256, faults, assertions
  attack.rs                     attack: symbolic and concrete twin, goals, budgets
  attack_deriv_tests.rs         derivation-search tests
  attack_linalg_tests.rs        linear-algebra tests for the symbolic span
  zk.rs                         honest-verifier simulator checker (not wired into attack yet)
  lib.rs                        module exports
crates/milkybar-cli/src/main.rs the milkybar binary: lex, parse, check, run, attack
crates/milkybar-lang/          implementation-tier language: lexer, parser, checker, typed IR,
                               reference interpreter (spec: design/lang-subset.md)
crates/milkybar-vm/            vm-isa-1 reference VM, verifier, profiles and gas (MILK-39)
crates/milkybar-lower/         typed-IR to vm-isa-1 bytecode lowering slice (entry/internal aggregates, bytes locals)
crates/milkybar-keccak-acceptance/ Keccak-256 acceptance gate: interpreter and compiled reference-VM arms
examples/                       tutorial protocols and bad_* analyzer examples
examples/goals/                 protocols with threat/goal blocks and golden verdicts
examples/corpus/                57-file differential corpus with RESULTS.md and ground truth
examples/docs/                  protocols used by this documentation site
examples/lang/                  implementation-tier programs (Keccak-f, 256-bit modmul)
examples/checks/                model-check example fixture (PairedEcho)
examples/crosscheck/            ProVerif translations of corpus and goal protocols
formal/                         formal semantic core specification (fsc-1.1.0) and rule checker
conformance/                    standalone conformance floor: pinned vectors, reference oracles,
                                records tier=B (own Cargo workspace and lockfile)
experiments/compile-spike/      standalone stack/register VM and compiler measurement spike
scripts/check-corpus.sh         advisory corpus-vs-ground-truth check
scripts/check-examples.sh       check/run/attack example suite
scripts/check-docs.sh           docs truthfulness and RFC manifest checker
scripts/check-conformance.sh    offline vector manifest and oracle-vs-vector checks
scripts/fetch-conformance-vectors.sh  re-fetch pinned public vector sources
scripts/check-lang-examples.sh  type-check and run examples/lang/*.mb
scripts/check-lang-libs.sh      library conformance run over conformance/vectors/generated/
scripts/check-lang-signatures.py signature library vectors (ECDSA, BIP-340, Ed25519)
scripts/gen-lang-vectors.py     generate one test per vector for the libraries
lib/lang/                       implementation-tier libraries (Keccak sponge, secp256k1,
                                Ed25519, SHA-2, signatures; costs and gaps: design/lang-library-costs.md)
scripts/crosscheck.sh           advisory ProVerif comparison
design/*.md                     merged design documents rendered under docs/rfcs/
design/rfcs.json                RFC metadata manifest
design/spec-conformance.sh      replays the normative claims in SPEC.md
design/gate1-*.txt              Gate 1 review transcripts
ADJUDICATION_LOG.md             review-gate log
docs/                           VitePress site (see docs/README.md and docs/DEPLOY.md)
SPEC.md                         v1 language specification (threat, goals, runtime, attack semantics)
```

The library depends on `curve25519-dalek`, `sha2`, and `rand_core` with `getrandom`; the CLI depends only on `milkybar-core`. The spike under `experiments/compile-spike/` and the conformance floor under `conformance/` are separate workspaces outside the root package graph. They have their own lockfiles and neither is part of the shipped binary.

## How the crates fit together

The front end (`token`, `lexer`, `ast`, `parser`, `span`) produces spans and diagnostics with `file:line:col`, the source line and carets. `expand.rs` validates every protocol-scoped `fn` declaration and call site, checks types, closed bodies, arity, acyclicity and depth/node limits, then lowers calls into hygienic `$fn_N` `let` bindings. `milkybar lex` and `milkybar parse` expose the token stream and expanded AST for debugging.

`analyzer.rs` builds a per-role symbol table and tracks a flow for each binding: base label, affine nonce coefficients, residual nonce dependencies, hash-blinding nonces, secret-term flag and generator provenance. It tracks nonce states (`Unused`, `LinearlyConsumed`, `HashBlinded`, `Revealed`) across sends and emits warnings or errors. It does not execute code.

`runtime.rs` maps the first declared group generator to the Ristretto255 basepoint and each further declared generator to an independent point derived from its declaration by hash-to-group, resolves `knows` and role bindings, executes steps in order, copies sent values into receiver environments, applies `--tamper` and `--drop`, evaluates local and global `verify` assertions, and returns a `RunReport`. `hash_values` implements the `"milkybar-v1"` SHA-256 encoding. There is one group and one hash; see [Execution layer](/execution-layer).

`attack.rs` evaluates expressions twice in lockstep into `Dual { sym, val }` values, symbolic polynomials or opaque atoms alongside concrete `Value`s. It simulates sequential sessions with per-slot attacker options, runs the secrecy constant-delivery pass and agreement derivation search under per-goal work budgets, computes secrecy with a linear-span and product closure over `Echelon` and `Space`, matches agreement sessions with injective matching, and runs the two-session rewind extractor for soundness. Verdicts are `Holds`, `Attack { summary, trace }`, `Unknown`, `Unsupported` and `Vacuous`.

`milkybar-cli` parses flags and maps library results to stdout, stderr and exit codes. The exit-code diagrams are in [How the language works](/how-it-works#g-the-three-commands-and-their-exit-codes).

## Verification gates and design records

`ADJUDICATION_LOG.md` records the adversarial review gates. Gate 1 covered the analyzer design and implementation. The design was rejected and revised before `design/gate1-approval-2026-12-16.txt`; the implementation was approved on attempt 3 (`design/gate1-implementation-attempt3-approval-2026-12-16.txt`). A gate approval covers the named artifact at that date. It is not a proof of protocol soundness and does not approve later changes.

Design documents in `design/*.md` are rendered as RFCs under `/rfcs/`. Metadata comes from `design/rfcs.json`; the [RFC process](/rfcs/process) gives the status values, review requirement and template. Closed PR #3 sketches are kept as superseded RFCs. New design documents appear in the RFC index when the site builds, and `scripts/check-docs.sh` fails until they have a manifest entry.

## Contributing and tests

Use a stable Rust toolchain (edition 2024) from the repository root:

```sh
cargo build --workspace --all-targets --release --locked
cargo test --workspace --release --locked
scripts/check-examples.sh
scripts/check-docs.sh
scripts/check-conformance.sh
shellcheck scripts/*.sh
```

Use release builds. Attack tests are much slower in a debug build.

`scripts/check-examples.sh` runs `check` on `examples/*.mb` and `examples/goals/*.mb`, expecting every `bad_*` to be rejected and every other protocol accepted. It runs `run` on every non-`bad_*` protocol and `attack` on every file in `examples/goals/`, comparing the `line N:` goal and verdict rows with `examples/goals/expected.txt`. If a verdict change is intentional, record it with `UPDATE_GOLDEN=1 scripts/check-examples.sh` and inspect the diff.

`scripts/check-docs.sh` scans `docs/**/*.md`. Every `milkybar complete` fence is run through `milkybar check`; `check-fail` blocks must fail. Every `text expected command="..." exit="N"` block is run and diffed against the page after replacing 64-character hex values with `<hex>`, and the exit code must match. The script also checks that `design/rfcs.json` lists every `design/*.md` file and every listed file exists. Run it after building `target/release/milkybar`.

`scripts/check-conformance.sh` verifies `conformance/vectors/MANIFEST.sha256` offline and runs the oracle-versus-vector checks in the separate `conformance` workspace. It reports 16 suites, 4,237 vectors and 4,269 checks with 0 mismatches on `main`, and its record prints `tier=B` because it checks the reference oracle, not a library; tier A is the library adapter's obligation and tier B is required for hashes and curves. `scripts/check-lang-libs.sh --tier-a` adds nine opt-in tier A law suites for the base libraries. `scripts/check-lang-signatures.py` has a bounded default run (RFC 8032 section 7.1, all 19 BIP-340 rows including all eight secret-key sign/key rows, focused subsets of the pinned Wycheproof and generated signature vectors) and an opt-in `--tier-b` that runs the full pinned public signature suites (476 Wycheproof ECDSA, 210 Wycheproof Ed25519, 19 BIP-340, 5 RFC 8032). The 752-row Wycheproof ECDH secp256k1 suite is skipped for lack of an SPKI/ECDH adapter, generated signature files remain sampled, and signature tier A obligations are not run, so tier B remains incomplete; curve public suites outside the hash/arithmetic paths are outstanding.

The lowering slice in `crates/milkybar-lower` covers scalars and control flow, fixed-size scalar arrays, entry and internal flat scalar-array/`bytes` aggregate parameters and results, `bytes` locals and copies, and flat scalar-array constants. The compiled Keccak-256 acceptance arm in `crates/milkybar-keccak-acceptance` lowers unchanged `lib/lang/keccak.mb` `keccak_256` and runs it on the reference `vm-isa-1` VM against 256 KAT vectors and 8 multi-block rows; this is empirical arithmetic evidence on the reference VM, not a protocol verdict, and makes no performance or Keccak-path claim. Structs, nested aggregates, `bytes` slices/concatenation/equality/mutation, a CLI lowering command, `test` block drivers and verdict integration are not on `main`.

`.github/workflows/ci.yml` runs the release build, release tests, `shellcheck`, `scripts/check-examples.sh`, `scripts/check-lang-examples.sh`, the language-library vectors in `scripts/check-lang-libs.sh` and the conformance job. A separate docs job builds the binary once, runs `npm ci` and `npm run build` in `docs/`, then runs `scripts/check-docs.sh`. `rustfmt` and `clippy` are advisory while the tree is cleaned up; KOD-42 tracks making them blocking. The formal semantic core specification in `formal/` has a local rule checker (`python3 formal/check-rules.py`), not wired into CI; it is a specification, not a proof or audit.

## Documentation site

The site uses VitePress, `vitepress-plugin-mermaid`, Mermaid and a custom Shiki grammar for `.mb`. `docs/scripts/gen-rfcs.mjs` runs before dev and build, reads `design/*.md` and `design/rfcs.json`, and writes the generated RFC pages plus `docs/rfcs/index.md` into ignored files. [docs/README.md](https://github.com/KodeyThomas/milkybar/blob/main/docs/README.md) covers the site layout and generator; [docs/DEPLOY.md](https://github.com/KodeyThomas/milkybar/blob/main/docs/DEPLOY.md) gives the Vercel steps (`Root Directory = docs`).
