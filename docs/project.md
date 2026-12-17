# Project: architecture and contributing

Milkybar is a Cargo workspace with two crates, a small example suite, a differential corpus, design/review records, and this documentation site.

## Repository layout

```text
crates/milkybar-core/          library crate (edition 2024)
  src/token.rs                 TokenKind: keywords, identifiers, literals, punctuation, operators
  src/lexer.rs                 source -> tokens with byte spans; `//` comments, strings, u64 ints
  src/ast.rs                   Protocol, GroupDecl, RoleDecl, StepDecl, VerifyDecl, ThreatDecl, GoalDecl, Expr
  src/parser.rs                recursive-descent parser (`parse_str`), diagnostics
  src/expand.rs                Stage S1 hygienic call-by-value `fn` macro validation and AST expansion
  src/span.rs                  byte-offset Span, Severity, Diagnostic with source render
  src/analyzer.rs              static dataflow analysis (`check`): labels, masking, nonce lifecycle
  src/runtime.rs               evaluator (`run`): Ristretto255, SHA-256, OsRng, faults, checks
  src/attack.rs                attack engine (`attack`): symbolic/concrete twin, sessions, goals
  src/attack_linalg_tests.rs   linear-algebra tests for the symbolic span
  src/lib.rs                   module exports
crates/milkybar-cli/
  src/main.rs                  the `milkybar` binary: lex, parse, check, run, attack
examples/                      tutorial/basic protocols and `bad_*` analyzer examples
examples/goals/                protocols with goals, threats and golden verdicts
examples/corpus/               differential protocol corpus with RESULTS.md and ground truth
scripts/check-corpus.sh        advisory corpus-vs-ground-truth comparison (not in CI)
examples/docs/                 protocols used by the docs site (adapted from examples/corpus/)
scripts/check-examples.sh      example suite: check/run/attack against expected.txt
scripts/check-docs.sh          documentation truthfulness checker
design/                        Gate 1 design/review transcripts and S1 fn-macro spec/notes
ADJUDICATION_LOG.md            review-gate log for the analyzer and later gates
docs/                          this VitePress site (see docs/README.md and docs/DEPLOY.md)
```

The only library dependencies are `curve25519-dalek` (Ristretto255), `sha2` (SHA-256) and `rand_core` with `getrandom`; the CLI depends only on `milkybar-core`.

### How the crates fit together

- **Front end** (`token`, `lexer`, `ast`, `parser`, `span`): plain data structures with spans; errors are rendered with `file:line:col`, source line and carets. `milkybar lex` and `milkybar parse` expose the token stream and debug-formatted AST (after macro expansion) for debugging.
- **`expand.rs`**: validates every protocol-scoped `fn` declaration and call site (typed parameters/return, closed pure bodies, acyclicity, arity, forbidden call-site constructs, depth/node limits) and lowers calls by hoisting hygienic `$fn_N` `let` bindings before the enclosing binding or step assert, then clears the `fn` list.
- **`analyzer.rs`**: builds a per-role symbol table and a `Flow` for each binding (base label `Public`/`Nonce`/`Secret`, affine nonce coefficients, residue nonce dependencies, hash-blinding set, secret-term flag, generator provenance). It tracks nonce states (`Unused`, `LinearlyConsumed`, `HashBlinded`, `Revealed`) across sends and emits only warnings or errors — it never executes a protocol. Expansion-generated `$fn_*` bindings are handled transparently for direct-nonce `hash` blinding, `inv(0)` literal detection, assert DLog-warning suppression, committed-secret roots and generator flow.
- **`runtime.rs`**: maps each group generator to the Ristretto255 basepoint, initialises roles (resolving `knows`/role bindings), executes steps in order, updates environments on sends, applies `--tamper`/`--drop` faults, evaluates local and global `verify` assertions, and returns a `RunReport` (wire messages, checks, role environments for `--trace`). `hash_values` implements the domain-separated SHA-256 encoding (`milkybar-v1`, tag length/tag, type-tagged length-prefixed arguments).
- **`attack.rs`**: evaluates expressions twice in lockstep into `Dual { sym, val }` values — symbolic polynomials/opaque atoms and concrete `Value`s — simulates sequential sessions with per-slot attacker options, computes secrecy via a linear-span/closure `Know` structure over `Echelon`/`Space`, checks agreement with matching/injective matching, and runs the two-session rewind extractor for soundness. Verdicts are `Holds`, `Attack { summary, trace }`, `Unknown`, `Unsupported`, `Vacuous`.
- **`milkybar-cli`**: parses flags, maps library results to stdout/stderr and exit codes (see [the command diagram](/how-it-works#g-the-three-commands-and-their-exit-codes)).

## Verification gates

`ADJUDICATION_LOG.md` records the adversarial review gates. The stated rule is: gates run in order — Gate 1 = analyzer design/implementation (Phase 1), Gate 2 = runtime, Gate 3 = threshold/Fiat-Shamir, Gate 4 = playground — and every gate must return `VERDICT: APPROVE` before the project advances.

For Gate 1, the log preserves the sequence of rejections and re-submissions (the full review transcripts are in `design/`). The design went through rejected attempts before `design/gate1-approval-2026-12-16.txt`; the implementation went through rejections on attempt 1 (`IMP-1`..`IMP-7`), attempt 2 (`NEW-1`), and was **approved on attempt 3** (`design/gate1-implementation-attempt3-approval-2026-12-16.txt`). The log records thematic fixes (affine/hash masking, residue nonce dependencies, `public` strictness, receiver collision handling, poison propagation, lazy flows) and non-blocking advisories; the top-level README says the analyzer went through the review gate and the attack engine is being put through the same process. Do not read a gate approval as a proof of protocol soundness or as approval of later gates — check the log for the specific gate and date.

## Contributing and tests

Run from the repository root with a stable Rust toolchain (edition 2024):

```sh
cargo build --workspace --all-targets --release --locked
cargo test --workspace --release --locked
scripts/check-examples.sh
shellcheck scripts/*.sh
```

- **Examples suite** — `scripts/check-examples.sh` runs `check` on `examples/*.mb` and `examples/goals/*.mb` (every `bad_*` must be rejected, every other protocol accepted), `run` on every non-`bad_*` protocol (must succeed), and `attack` on every file in `examples/goals/`, comparing the `line N:` goal/verdict rows with `examples/goals/expected.txt`. If a verdict change is intentional, record it with `UPDATE_GOLDEN=1 scripts/check-examples.sh` and inspect the diff. Use release builds; debug attack tests are much slower.
- **CI** — `.github/workflows/ci.yml` has advisory `rustfmt` and `clippy` jobs (`continue-on-error: true`), a `test` job running the release build, release tests, `shellcheck scripts/*.sh` and `scripts/check-examples.sh`, and a separate `docs` job that builds the binary once, runs `npm ci` and `npm run build` in `docs/`, and runs `scripts/check-docs.sh`. The docs job does not change the existing jobs' timing.
- **Docs truthfulness** — after building `target/release/milkybar`, run `scripts/check-docs.sh`. It scans `docs/**/*.md`, extracts every fenced `milkybar complete` block (running `milkybar check` on it, expecting pass, or fail when the fence is tagged `check-fail`), and for every `text expected command="..." exit="N"` block runs the command, normalises 64-character hex strings to `<hex>` on both sides, compares the output and checks the exit code. Any divergence fails the script with a diff. Docs code examples are generated from the repository files and real binary output; if you edit an example file, update the page (or regenerate its output block) and rerun the checker.
- **Adding a protocol** — put tutorial/basic examples in `examples/` and goal-bearing examples in `examples/goals/`, add expected rows to `examples/goals/expected.txt` (or use `UPDATE_GOLDEN=1`), and run the full suite. Do not weaken existing tests or expected verdicts to make a change pass; investigate verdict changes instead.
- **Design records** — significant analyzer/attack-engine changes should keep `design/` and `ADJUDICATION_LOG.md` consistent with the new review gate; the log is the audit trail of rejections and approvals.

## Documentation site

The site is built with VitePress + `vitepress-plugin-mermaid` + Mermaid and a custom Shiki/TextMate grammar for `.mb` files. See `docs/README.md` for the generator rationale and commands, and `docs/DEPLOY.md` for the exact Vercel steps (`Root Directory = docs`, zero other settings).
