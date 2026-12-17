# Adjudication Log

Gates are in order: Gate 1 = analyzer design/implementation (Phase 1), Gate 2 = runtime, Gate 3 = threshold/Fiat-Shamir, Gate 4 = playground.
Every gate must return VERDICT: APPROVE before we advance.

## Gate 1 — analyzer design (Phase 1, pre-implementation)
Date: 2026-12-16
Target: `design/phase1-analyzer-design.md` (Ty + SecLabel design draft)
Status: **BLOCKED — adjudication not yet returned**

Attempt log:
- 2026-12-16: `agy -p --effort high --mode plan --disable-slash-commands "<prompt>"` failed — `agy` consumed `--effort` as the prompt (print mode requires the prompt attached: `-p='...'`).
- 2026-12-16: `agy -p='...' --effort high --mode plan --disable-slash-commands` ran headless and produced NO output: `jetski: no output produced — a tool required the "command" permission that headless mode cannot prompt for, so it was auto-denied.`
- The handoff command uses no `--dangerously-skip-permissions` flag; adding a permissions.allow rule to agy settings.json is a user-settings change. Neither was authorized. User was asked (clarify, timed out).

Blocker: no independent verdict available until agy can be run with appropriate permissions (user decision pending).
Held: implementation of `analyzer.rs` and `milkybar check`.
Next action: on user's answer, run the adjudication (exact command + prompt), record verdict here, and only then implement Phase 1.

## Gate 1 — design review attempt 2 — 2026-12-16 — VERDICT: REJECT
Adjudicator: agy (same fresh-context charter). Full rejection (R-1..R-4) saved at `design/gate1-attempt2-rejection-2026-12-16.txt`.
R-1: Flow lacked residue_nonce_deps; '-' did not negate RHS affine; i8 overflow → i64 + checked ops + residue-nonce bookkeeping.
R-2: has_secret_term contradiction → nonce decl initializes false; join_base commutative; section 4.1 dispatches on Flow (not BindingKind).
R-3: Flow lacked hash_blinding; operators kill hash-masking; Affine-Masked vs Hash-Masked predicates; reveal of Nonce allows Unused|HashBlinded|Revealed (reject LinearlyConsumed); HashBlinded records committed_secrets.
R-4: uniqueness scope — global (group/role/step names) vs per-role binding names; distinct roles may declare identical binding names.

## Gate 1 — design review attempt 3 — 2026-12-16 — VERDICT: APPROVE
Adjudicator: agy (fresh-context charter, --effort high --mode plan --dangerously-skip-permissions).
Full approval saved at `design/gate1-approval-2026-12-16.txt`.
All R-1..R-4 (closing all original B-1..B-12) verified CLOSED and the v3 design is sound against the adversarial battery.
Non-blocking errata to apply during implementation:
 1. Local `verify Role { ... }` lookup = RoleScope with global-groups fallback (resolve `G` in `assert s * G == R + c * X`).
 2. Fix truncated `has_unblinded_secret_hash` else-branch clause: in non-Hash-Masked Else branch, the flag = any payload arg has has_secret_term == true.
 3. Section 4.1(5)(b) aside corrected: raw `k` HAS affine = {id: 1}, fails Affine-Masked via has_secret_term == false, dispatches to Nonce case (c) — ignore stale draft prose.
 4. Qualified(A.v) resolution timing = target role's final post-step scope (not Pass 1b binding time).
 5. Binary `-`: compute left_coeff.checked_sub(right_coeff) on shared keys (checked_neg for right-only keys); zero/overflowed keys dropped from affine → residue_nonce_deps. Pass numbers: Ty::String in SendStmt = Pass 2 error; public RHS security-label violation = Pass 3 error.

Gate 1 design: PASSED. Next: implement Phase 1 (analyzer.rs + milkybar check), then re-submit analyzer.rs + SPEC.md + examples for the Gate 1 post-implementation audit.
Adjudicator: agy (Google Antigravity CLI, --effort high --mode plan --dangerously-skip-permissions, read-only charter enforced in prompt).

Re-submission: rewritten `design/phase1-analyzer-design.md` (v2, 12/12 blocking findings addressed: B-1..B-12 + advisories A-1..A-6). Full original rejection saved at `design/gate1-rejection-2026-12-16.txt`.

Status: PENDING VERDICT.

## Gate 1 — design review — 2026-12-16 — VERDICT: REJECT
Adjudicator: agy (Google Antigravity CLI, --effort high --mode plan --dangerously-skip-permissions, read-only charter enforced in prompt).
Full review saved at design/gate1-rejection-2026-12-16.txt (55KB).

Blocking findings (must fix + regression tests, then re-submit):
B-1 nonce RHS must be a direct random(...) call; unique NonceId per declaration.
B-2 Masked ⊔ Masked = Masked leaks raw secrets via cancellation (m1 - m2); restructure Scalar values as exact affine form over NonceIds, only ±1 coefficient single-nonce non-residue-dep = Masked.
B-3 public accepts Masked and erases provenance/consumption; public RHS must be strictly Public (never Masked); nonce consumed at the public binding (or forbidden).
B-4 Nonce join-lattice preservation (0*k, k-k, inv(k), |-k|, 2*k) → nonce never survives arithmetic; nonces tracked by NonceId (RoleId, BindingId), never var name; Affine coeff bookkeeping.
B-5 Transitive nonce_deps via Secret/Masked bindings (secret y = x - k; m - r) → propagate nonce_deps through ALL operators/bindings; affine rule requires id ∉ nonce_deps(residue).
B-6 inv/*1/-/+0 wrapping Masked bypasses consumption; Masked must carry blinding NonceIds; consume ALL at send; nonces keyed by NonceId not var name (cross-role collisions).
B-7 scalar*Point ignores Point taint (1*(a*B) launders DH secret); symbol identity for generator carve-out (GroupSymbol), not string match; forbid shadowing the generator; Point*scalar commutative.
B-8 ==/!= unconditionally Public → secret bit/oracle exfiltration; noninterference: label = join_base(taint(e1), taint(e2)); assert accepts Bool any label.
B-9 Qualified(Role.var) forbidden except global verify; generator symbols allowed as plain idents in global verify; knows resolved in two-phase.
B-10 random() labelled Secret falsely rejects schnorr/bad_nonce_reuse (public challenges via let/public are legit); random() must be bound-context-resolved: secret->Secret, nonce->Nonce, public->Public, let->Public; bare random forbidden in compound subexpressions.
B-11 Blanket Nonce reveal prohibition + hash nonce-blinding unsound; per-NonceId lifecycle (Unused → HashBlinded/LinearlyConsumed → Revealed); reveal of Nonce allowed iff Unused or HashBlinded, hard error if LinearlyConsumed; hash-masked only with direct Nonce arg (state Unused).
B-12 Receiver Name Collision Clobbering (SendStmt receiver must error on collision; knowns collisions; assert: Bool; random() in asserts/verify forbidden).

Advisory notes (A-1..A-6): Fiat-Shamir provenance (Phase 3); low-entropy DLog warning; diffie_hellman KDF warning noise; static inv(0) rejection; Int->u64 encoding rules (Phase 2); chained equality/duplicate sends/duplicate declarations; receiver re-send idempotence; global declaration uniqueness rules.

Next: rewrite design/phase1-analyzer-design.md to incorporate all fixes, then re-submit to agy.

## Gate 1 — post-implementation audit — 2026-12-16 — REJECT (attempt 1)
Implementation: `crates/milkybar-core/src/analyzer.rs` + CLI `milkybar check`.
Full rejection saved at `design/gate1-implementation-attempt1-rejection-2026-12-16.txt`.
7 BLOCKING findings (IMP-1..IMP-7) — all addressed + regression tests added (commit 2026-12-16):
IMP-1 secret-binding absorption dropped affine/hash_blinding → capture all_nonce_deps first.
IMP-2 inv(k) panic — Nonce→Secret upgrade + defensive unwrap.
IMP-3 hash-masked fallback for `hash(tag, k)` treated as Public, bypassing Secret branch → base = Secret when any payload arg is Secret or has nonce_deps.
IMP-4 Hash-Masked requires has_secret_payload from arg_flows (not committed_secrets) → fixed.
IMP-5 type annotations checked on nonce/random bindings; String excluded from Ty::from_name.
IMP-6 unary - type-checks Scalar/Point (expr_flow + expr_flow_global).
IMP-7 failed bindings register poison → no cascade unknown-identifiers.
Advisories addressed: ADV-1 (hashBlinded warning deferred to finish), ADV-2 (double warning removed), ADV-3 (validate-then-mutate + nonce_binding_name in hash-send errors), ADV-4 (transitive knows rejected + registered-role iteration), ADV-5 (reveal-mode match on idempotent re-send), ADV-6 (inv(--0) + local assert message).
25 analyzer tests pass (9 original + 8 IMP regressions + 2 ADV regression tests + 1 existing extra). All 11 lexer/parser tests pass. All 9 examples pass/fail as expected.

## Gate 1 — post-implementation audit — 2026-12-16 — REJECT (attempt 2, NEW-1)
Adjudicator: fresh agy context. All IMP-1..IMP-7 verified FIXED; all ADV-1..ADV-6 addressed.
NEW finding (CRITICAL): NEW-1 — hash-masked commitment with LinearlyConsumed/Unused non-blinding nonce bypassed nonce-dep checks (reveal de-blinds).
Fixed: Branch-4 residual-nonce check + flow_hash direct-nonce args no longer silently skipped (validated at send).
Advisories addressed: NEW-2 (recursive committed_secrets), NEW-3 (generator=None on BindingKind::Secret + UnaryOp::Neg), NEW-4 (reveal-mode match only for Secret/Nonce), NEW-5 (lazy flow computation), NEW-6 (fallback reveal nonce-dep check; DLog warning suppressed in verify context; HashBlinded via Secret reveal transitions to Revealed; binding-name diagnostics).
Regression tests added: new1_hash_with_linearly_consumed_direct_nonce_errors, new1_hash_with_residual_nonce_reveal_errors, new2_recursive_committed_secrets_warnings, new4_public_resend_different_reveal_mode_allowed, new5_role_level_binding_references_knows_import (30 analyzer tests pass).

## Gate 1 — post-implementation audit — 2026-12-16 — VERDICT: APPROVE (attempt 3)
Adjudicator: fresh agy context (Google Antigravity CLI 1.5.32, `--effort high --mode plan --disable-slash-commands --dangerously-skip-permissions`, prompt attached as `-p='...'`, read-only charter enforced in prompt).
Full review saved at `design/gate1-implementation-attempt3-approval-2026-12-16.txt` (24,684 bytes, verbatim).

Verified CLOSED by construction and by executed reproducers: all IMP-1..IMP-7 (attempt 1) and NEW-1 (attempt 2) — including every send/reveal ordering of both attempt-2 counterexamples (1A, 1B) and both Branch 4 and Branch 5 reveal paths. Advisories ADV-1..ADV-6 addressed; NEW-2, NEW-3, NEW-5 fixed; NEW-4 partially fixed for Public, NEW-6 mostly fixed.
Attack-class matrix (a)–(n): 14/14 PASS. 30/30 analyzer tests pass; `schnorr.mb`, `commit_reveal.mb`, `diffie_hellman.mb` accepted and all six `bad_*.mb` rejected as intended. No BLOCKING findings.

Non-blocking advisories noted for later cleanup (no soundness impact):
 1. `requires_reveal` also matches Affine-/Hash-Masked flows, so `Alice -> Bob: m; reveal Alice -> Bob: m;` still errors (ADV-5/NEW-4 tail); Public re-send with flipped reveal mode returns early without the redundant-reveal warning.
 2. `check_local_assert` resets `dlog_warnings_disabled = false` instead of restoring the previous value, so a global `verify` after a local `verify Role` re-emits the A-2 DLog warning.
 3. Lazy Phase 1a/1c accepts same-role forward references (`public X = x * G;` before `secret x = ...`) that `milkybar run` rejects — check/run discrepancy, not a soundness hole.
 4. `collect_secret_binding_ids` records aliases (`let y = x`) rather than the underlying secret, and keys the DLog skip by identifier name rather than `flow.generator`, giving occasional spurious warnings.
 5. Polish: dead test helper `example_passes`; `random()` arity falls through to a placement error instead of an arity error; failed `SendStmt` leaves no poisoned receiver binding, so `verify` can cascade `unknown identifier`.

Gate 1 post-implementation audit: PASSED (attempt 3). Phase 1 analyzer is approved; Gate 2 (runtime) can proceed.
