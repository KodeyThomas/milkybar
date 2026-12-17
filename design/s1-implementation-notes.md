# Stage S1 (`fn` Macro) — Implementation Notes

## 1. Files Changed

### Modified (6 code files, plus `README.md`, `SPEC.md` and `docs/*`)
- `crates/milkybar-core/src/token.rs`: added `TokenKind::Fn`.
- `crates/milkybar-core/src/lexer.rs`: mapped `"fn"` to `TokenKind::Fn`.
- `crates/milkybar-core/src/ast.rs`: added `FnDecl`, `FnParam`, `FnLetStmt`, and `Protocol.fns: Vec<FnDecl>`. No new `ExprKind` or statement variants were added.
- `crates/milkybar-core/src/parser.rs`: added `parse_fn_decl` (with explicit parse-time rejections of `secret`, `public`, `nonce`, `reveal`, and `assert` inside `fn` bodies), added private `parse_raw` / `parse_str_raw` helpers, and wired `expand::expand` into both `parse` and `parse_str`.
- `crates/milkybar-core/src/lib.rs`: exported `pub mod expand;`.
- `crates/milkybar-core/src/analyzer.rs`: narrow, expansion-aware handling of generated `$fn_*` bindings (see Section 6) plus `inv` zero-alias detection, assert DLog-flag save/restore, generator-flow carve-out lookup, and type-annotation mismatch poisoning.

### Added
- `crates/milkybar-core/src/expand.rs`: declaration checks (name/shadowing checks, cycle detection via 3-color DFS, static scope and type checking of every `fn` body including uncalled ones) + hygienic call-by-value AST expansion (`$fn_0`, `$fn_1`, ...) with incremental `MAX_EXPAND_DEPTH = 32` and `MAX_EXPAND_NODES = 8192` bounds + 20 unit tests.
- `design/phase3-s1-fn-macro.md`: simplified S1 specification.
- `examples/fn_macro.mb`: valid Schnorr-style protocol exercising `fn`s in `role`, `step` bindings, step `assert`, nested `fn` calls, local `let`s, generators, and `hash`.
- `examples/bad_fn_*.mb` negative examples: `bad_fn_recursion`, `bad_fn_random`, `bad_fn_hash_scalar`, `bad_fn_arity`, `bad_fn_type_mismatch`, `bad_fn_capture`, `bad_fn_nonce_reuse`, plus review-repro regressions `bad_fn_nonce_hash_linear`, `bad_fn_nonce_hash_blinded`, `bad_fn_nonce_hash_revealed`, `bad_fn_nonce_hash_double`, and `bad_fn_inv_zero_param`.
- Positive review regression examples: `fn_macro_assert_dlog.mb`, `fn_macro_hash_secret_tweak.mb`, `fn_macro_hash_dlog_gen.mb`, `fn_macro_nonce_hash_blind.mb`, `fn_macro_named_result_reveal.mb`, `fn_macro_named_result_unrevealed.mb`, `fn_macro_commit_named_arg.mb`, and `fn_macro_combine_alias.mb`.

### Untouched (verified via `git diff --stat`)
- `crates/milkybar-core/src/runtime.rs`
- `crates/milkybar-core/src/attack.rs`
- `crates/milkybar-core/src/attack_linalg_tests.rs`
- `crates/milkybar-cli/src/main.rs`
- `examples/goals/expected.txt`

---

## 2. Conservative Design Decisions and Review Fixes

The original S1 prototype kept `analyzer.rs`, `runtime.rs`, and `attack.rs`
untouched; review fixes added only narrow analyzer handling for generated
`$fn_*` bindings (Section 6) while keeping every S1 invariant sound:

1. **Statement-level `let`-hoisting instead of `ExprKind::Let`:** Arguments, body locals, and return values lower to standard `BindingStmt`s with `BindingKind::Let` and explicit `: Type` annotations, using `$fn_k` names that `lexer.rs` cannot produce. Because `BindingKind::Let` is never `BindingKind::Public`, `attack.rs` (`public_names`) never leaks hoisted secret arguments of `public` bindings.
2. **`hash_scalar` forbidden inside `fn` bodies:** Prompt 1(e) and Task 3 both specify rejecting `hash_scalar` inside `fn` bodies so no oracle-programming changes in `attack.rs` are needed. `hash(...)` (`Bytes`, never oracle-programmed in `attack.rs`) is allowed inside `fn` bodies over pure arguments (parameters, local `let`s, generators, literals). Passing `hash_scalar(...)` as a *caller argument* to a `fn` in a binding is allowed and evaluated **once** (preventing Round 1 B1 macro duplication).
3. **No `fn` calls in `verify` or `goal never`:** `VerifyDecl` and `GoalKind::Never` carry only `AssertStmt`/`Expr` (no `BindingStmt` list). Inline substitution there would break call-by-value and bypass parameter/return type checks without modifying `ExprKind` and every downstream consumer. Calls there are rejected with a diagnostic and a `help` hint instructing the author to bind the result in a step block first.
4. **No `random(...)` in `fn` arguments, and no `hash_scalar(...)` in `fn` arguments inside `LocalStmt::Assert`:**
   - Hoisting `let $fn_0 = random(Scalar);` from `id(random(Scalar))` would turn a non-direct `random` into a direct binding RHS, bypassing the `analyzer.rs` bare-random and assertion checks.
   - In `attack.rs` (step bindings vs asserts), step bindings run with `program_oracle = rewinding && s > 0` while step asserts run with `program_oracle = false`; banning `hash_scalar` inside `fn` arguments of a step `assert` ensures hoisting cannot enable oracle programming inside an assert.
5. **Direct-nonce `hash` blinding through `fn`:** `flow_hash` resolves expansion-generated bare-identifier aliases (`let $fn_N = <ident>`) back to their root binding, including `fn` body local `let` copies, and treats a root `BindingKind::Nonce` binding as a direct nonce blinder. Passing a nonce through a `fn` into `hash(...)` therefore has the same lifecycle checks as hand expansion and is rejected as nonce reuse on conflict; user-written aliases (`let r2 = r; hash("t", x, r2)`) remain conservative as in baseline Milkybar.

---

## 3. What Was Verified

- **`cargo test --release --offline`**: 130 passed, 0 failed, 1 pre-existing ignored test (`attack::linalg_tests::quadratic_derivations_survive_a_long_transcript`) after rebasing onto `origin/main` `e3cd973`. Includes 20 new tests in `expand::tests` (including hand-expansion equivalence regressions for B1–B4, round-3 named macro results, and advisories) covering:
  - basic expansion, 0-arg and nested `fn`s, forward `group` reference, `proto.fns.is_empty()` invariant, and `parser::parse` entrypoint coverage;
  - call-by-value structural single-occurrence of `hash_scalar` argument + end-to-end `attack::attack` verification that `zero(hash_scalar("t", X, R))` reports soundness `ATTACK` (never false `HOLDS`);
  - hygiene (caller variables with same names as params/locals unaffected; free-ident capture rejected);
  - unused parameter still evaluated and type-checked by both `analyzer` and `runtime` (`--unchecked`);
  - direct and mutual recursion cycles;
  - forbidden body constructs (`random`, `hash_scalar`, `secret`, `public`, `nonce`, `reveal`, `assert`, `Role.var`, `inv(0)`, uncalled body type mismatch);
  - forbidden call-site constructs (`random` in `fn` arg, `hash_scalar` in step-`assert` `fn` arg, `fn` in `verify` and `goal never`);
  - incremental `MAX_EXPAND_NODES` (20-level doubling DAG aborts promptly with 1 error) and `MAX_EXPAND_DEPTH` (35-level chain);
  - name collision and binding/`knows` shadowing rejections;
  - label preservation (no secret-to-public laundering, doubled nonce rejected, direct-nonce `hash` blinding through `fn` enforced like hand expansion, low-entropy DLog A-2 warning preserved);
  - hand-expansion diagnostic equivalence for blocking findings B1–B4: nonce reuse through `fn` into `hash` (linear, blinded, revealed, double-hash/reveal, and local-alias cases), `inv(0)` through a `fn` parameter, DLog-warning suppression for `fn` calls inside step asserts, committed-secret root collection through `fn` transformations and `x * gen()` DLog carve-out, plus fresh nonce blinding through `fn`;
  - round-3 post-rebase named-derived-result equivalence: `let y = tweak(x)` committed as `y` (reveal `y` closes, reveal `x` warns), `combine(x, v)` bound to `z`, user alias `y2 = y`, `commit_msg(y, r)` and inline `commit_msg(tweak(x), r)` all matching hand-expanded diagnostics;
  - advisory regressions: single type-annotation error with no body cascade, `goal never` help hint, and preserved conservative behavior for user-written aliases;
  - full Schnorr protocol with `fn` helpers passing `check`, `run`, and `attack` (`secrecy` and `soundness` both `HOLDS`);
  - all 21 new `.mb` example files matching their expected pass/fail stages.
- **`cargo build --release --locked --offline`**: succeeded cleanly.
- **`python3`/bash `scripts/check-docs.sh`**: `check-docs: 29 complete protocol block(s), 37 expected output block(s)` followed by `docs ok` after updating the docs site for Stage S1 `fn` macros.
- **`bash scripts/check-examples.sh`**: printed `examples ok` — every existing and new `examples/*.mb` and `examples/goals/*.mb` matched its expected `check`/`run` status, and `examples/goals/expected.txt` diffed empty. Before/after diagnostic capture across existing examples showed only the intended `bad_fn_type_mismatch.mb` change (secondary body type error eliminated, now 1 error at the caller argument span).
- **Rendered CLI diagnostics**: inspected `target/release/milkybar check` on `examples/fn_macro.mb`, the new `fn_macro_*` and `bad_fn_*` examples, plus `target/release/milkybar run examples/fn_macro.mb`; spans point cleanly at the offending token/expression.
- **Entrypoint coverage**: grepped `crates/` for `parse_str` and `parser::parse`; all 4 CLI paths (`parse`, `check`, `run`, `attack`) go through `parser::parse_str`, and `parser::parse` also invokes `expand::expand`.

---

## 4. What Could Not Be Verified / Known Limits

- **Baseline `attack.rs` oracle-programming bugs outside `fn`:** Because `attack.rs` was not modified (being rewritten in another thread), non-macro duplicate `hash_scalar` calls or commitment-independent `hash_scalar` calls remain subject to baseline `attack.rs` behavior. S1 ensures `fn` neither introduces `hash_scalar` calls nor duplicates caller `hash_scalar` arguments.
- **`milkybar run --trace` output:** Hoisted `$fn_k` bindings live in role environments and therefore appear in `run --trace` output. Filtering them would require touching `runtime.rs` or `main.rs`, which was intentionally avoided.
- **Internal hygienic names in some diagnostics:** A few diagnostics still mention `$fn_N` (e.g. role-level self-reference cycles, `random(fn(...))` argument text, or `run --unchecked` runtime diagnostics); these are advisory presentation issues, not feasibility or soundness bypasses.
- **User-written aliases stay conservative:** `let z = 0; inv(z)` and `let r2 = r; hash("t", x, r2)` are not resolved through alias roots; only expansion-generated `$fn_*` bindings are followed, preserving baseline user-code behavior.
- **Linting/formatting:** `cargo clippy` and `cargo fmt --check` were not run offline.

---

## 5. Adversarial Checks a Fresh Reviewer Should Try

1. **Bypass `expand::expand`:** `parse_raw` / `parse_str_raw` are private; verify no new public library or CLI path reaches `analyzer::analyze`, `runtime::run`, or `attack::attack` without going through `parse` / `parse_str`.
2. **Oracle duplication via `fn`:** Run `milkybar attack` on `fn zero(c: Scalar) -> Scalar { c - c }` with `let s = k + zero(hash_scalar("t", X, R)) * x; assert s * G == R;` and nested `fn`s (`zero(id(hash_scalar(...)))`); verify `soundness` is `ATTACK`, never `HOLDS`.
3. **Assert oracle-programming escalation:** Try `step s { Prover { assert eq(hash_scalar("t", X, R), c); } }` and `assert outer(inner(hash_scalar("t", X, R)))` to verify expansion rejects `hash_scalar` in any nested `fn` argument inside a step `assert`.
4. **`random` smuggling:** Try `secret x = id(random(Scalar));`, `nonce k = id(random(Scalar));`, `let a = 1 + id(random(Scalar));`, and `step s { A { assert eq(id(random(Scalar)), 0); } }`; verify all are rejected.
5. **Secret/nonce laundering:**
   - Pass a `secret` through `fn id`, `fn add0(x) { x + 0 }`, and nested `fn`s into a `public` binding or unrevealed send — verify `check` rejects.
   - Pass a `nonce` through a `fn` into: (a) two separate sent outputs, (b) `n + n + x`, (c) `n - n + x`, (d) `inv(n)`, and (e) `hash("t", x, n)` — verify `check` rejects all five.
   - Pass a non-random `secret x = 7;` through `fn pubkey(s) { s * G }` — verify `check` still emits the A-2 low-entropy DLog warning.
6. **Public-key intermediate leak in `attack.rs`:** In a protocol with `secret x = random(Scalar); public X = pubkey(x); goal secrecy Prover.x;`, verify hoisted `let $fn_0: Scalar = x;` is NOT placed in `public_names` (secrecy must `HOLDS`, not spuriously leak `x`).
7. **Hygiene & shadowing:**
   - Caller declares `x` and `t` with the same names as `fn` param `x` and local `let t`; verify caller's `x`/`t` are untouched and cannot be captured by the `fn`.
   - Try naming a `fn` after a `role`, `step`, `group` generator, or `RESERVED_NAMES`, or naming a `binding` / `knows` target after a `fn`; verify rejection.
   - Try referencing `$fn_0` in source; verify lexer rejects `$`.
8. **Termination & DoS bounds:**
   - Try a 30-level doubling DAG (`f_{i}(x) = f_{i-1}(x) + f_{i-1}(x)`); verify prompt error near `MAX_EXPAND_NODES = 8192` with no hang.
   - Try a 33-level linear call chain and a 33-level nested argument call `f(f(...f(1)...))`; verify `MAX_EXPAND_DEPTH = 32` error.
   - Try a 3-cycle (`a -> b -> c -> a`) and a self-loop (`a -> a`) even when `a` is never called; verify cycle error.
9. **Uncalled & unused edge cases:**
   - Declare an uncalled `fn bad(x: Scalar) -> Scalar { true }` or `fn bad2(x: Scalar) -> Bytes { hash("", x) }` — verify declaration-time rejection.
   - Call `fn ignore(a: Scalar, b: Point) -> Scalar { a }` as `ignore(1, 2)` and `ignore(1, unknown_var)` — verify both `check` and `run --unchecked` reject the unused bad argument.
10. **Role-level `knows` ordering:** Declare `role B { knows A.X; public Y = add_g(X); }` *before* `role A { secret x = random(Scalar); public X = pubkey(x); }`; verify `check` and `run` both succeed without dependency deadlocks.

---

## 6. Review Follow-up Fixes (agy REJECT B1–B4)

- **B1 — nonce laundering through `fn` into `hash(...)`:** `flow_hash` now resolves expansion-generated bare-identifier aliases (`$fn_N = <ident>`) to the originating binding before applying the direct `BindingKind::Nonce` rule, so a nonce passed through a `fn` (including nested calls and body-local `let` copies) is blinded and its lifecycle state transitions are enforced; reuse is rejected with the same diagnostics as hand expansion.
- **B2 — `inv(0)` through a `fn` parameter:** `flow_inv`'s literal-zero check follows expansion aliases (and unary `-` layers), so `my_inv(0)` and `my_inv` with `inv(-x)` reject like hand-expanded `inv(0)` / `inv(-0)`; user-written aliases remain conservative.
- **B3 — assert-hoisted DLog warnings:** `process_role_block` evaluates a contiguous run of expansion `$fn_*` bindings immediately preceding a `LocalStmt::Assert` with `dlog_warnings_disabled = true`, and `check_local_assert` saves/restores the previous flag instead of forcing `false`.
- **B4 — committed secret roots / generator flow:** `collect_secret_binding_ids` recurses through expansion bindings to underlying user secret bindings rather than recording unnameable temporaries, and generator carve-out detection uses evaluated `flow.generator` (so `x * gen()` works like `x * G`). This also resolves advisory 5 (nonce through a `fn` into `hash` is now recognized rather than conservatively rejected).
- **Advisories:** raw parser helpers made private; `goal never` rejection now carries the step-block help hint; type-annotation mismatch poisons the binding flow to avoid secondary errors inside `fn` bodies. Advisory 6 (branch lag) is resolved by rebasing onto `origin/main` `e3cd973`; the three `bad_fn_*` examples that fail during expansion required `every_bad_example_is_still_rejected` to accept either parse/expand-stage or analyzer-stage rejection. The docs site was updated to document Stage S1 `fn` macros accurately (`scripts/check-docs.sh` -> `docs ok`).
- **Round-3 post-rebase B1 (named derived macro results):** `identity_alias_root` now tracks the last non-expansion binding on an identifier chain, so user-bound `let y = tweak(x)` stays rooted at `y` instead of walking into `$fn_*`; inline expansion temporaries still unwrap through `collect_secret_binding_ids`. This makes named-result commit/reveal tracking match hand expansion (both warning and spurious-warning cases, including `combine`, user alias, and `fn commit_msg` variants), with tests and examples added.
