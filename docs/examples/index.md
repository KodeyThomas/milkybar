# Examples

Every protocol below is a complete `.mb` file in this repository. Each example page shows the full file, the exact command to run from the repository root after `cargo build --release --locked`, and the real output captured from `target/release/milkybar`. Hex values are freshly randomised on every run; the docs checker normalises 64-character hex strings before comparing outputs.

## What is in the repository

`examples/` holds the basic protocols used by the test suite and the original tutorial files; `examples/goals/` adds `goal` declarations and (where needed) `threat` blocks; `examples/corpus/` is the full differential corpus (57 files at `3f9f2cb5`, with 220 hand-derived expectations across the two original rounds and later R0 fixtures, recorded in `RESULTS.md`); `examples/docs/` holds the subset adapted for these pages plus small goal examples, with protocol bodies unchanged from the corpus copies. The advisory `scripts/check-corpus.sh` compares the corpus with its ground truth and is not wired into CI.

| Example | File | Goals and verdicts | Page |
|---|---|---|---|
| Interactive Schnorr | `examples/schnorr.mb` | no goals; `check` ok, `run` PASS | [Schnorr proofs](/examples/schnorr) |
| Schnorr with goals | `examples/goals/schnorr.mb` | secrecy HOLDS, soundness UNKNOWN, agreement ATTACK | [Schnorr proofs](/examples/schnorr) |
| Fiat-Shamir Schnorr | `examples/goals/schnorr_fiat_shamir.mb` | secrecy HOLDS, soundness UNKNOWN | [Schnorr proofs](/examples/schnorr) |
| Replayable Fiat-Shamir | `examples/docs/replay_fiat_shamir.mb` | secrecy HOLDS, soundness UNKNOWN, agreement ATTACK | [Schnorr proofs](/examples/schnorr) |
| Commit-reveal | `examples/goals/commit_reveal.mb` | secrecy ATTACK (opening reveals choice) | [Commit-reveal](/examples/commit-reveal) |
| Salted hash commitment | `examples/docs/trap_salted_commit.mb` | secrecy choice HOLDS, salt HOLDS | [Commit-reveal](/examples/commit-reveal) |
| Unauthenticated DH | `examples/goals/diffie_hellman.mb` | secrecy shared_a ATTACK, forward ATTACK | [Diffie-Hellman](/examples/diffie-hellman) |
| ECDH shared-point leak | `examples/goals/bad_ecdh_leak.mb` | `check` rejects; secrecy a HOLDS, shared ATTACK | [Diffie-Hellman](/examples/diffie-hellman) |
| DH with hash binding | `examples/docs/dh_mac_hash.mb` | six secrecy HOLDS, two agreement HOLDS; `check` warns twice | [Diffie-Hellman](/examples/diffie-hellman) |
| Nonce reuse | `examples/goals/bad_nonce_reuse.mb` | `check` rejects; secrecy ATTACK | [Nonce reuse and masks](/examples/nonce-reuse) |
| Masks that cancel | `examples/goals/bad_mask_cancel.mb` | `check` rejects; secrecy ATTACK | [Nonce reuse and masks](/examples/nonce-reuse) |
| Weak Fiat-Shamir | `examples/docs/weak_fiat_shamir.mb` | secrecy HOLDS, soundness ATTACK — the structural gate catches the statement omission | [Weak Fiat-Shamir and soundness](/examples/fiat-shamir-limits) |
| Proof with no challenge | `examples/goals/unsound_no_challenge.mb` | soundness ATTACK | [Weak Fiat-Shamir and soundness](/examples/fiat-shamir-limits) |
| Vacuous verifier | `examples/docs/vacuous_verify.mb` | soundness ATTACK — `assert true` does not constrain the proof | [Weak Fiat-Shamir and soundness](/examples/fiat-shamir-limits) |
| Constant challenge | `examples/docs/constant_challenge.mb` | secrecy HOLDS, soundness ATTACK — a constant challenge is forgeable | [Weak Fiat-Shamir and soundness](/examples/fiat-shamir-limits) |
| ElGamal exchange | `examples/docs/elgamal_exchange.mb` | three secrecy HOLDS, agreement ATTACK — rerandomisation found by derivation search | [ElGamal, Pedersen, DLEQ](/examples/elgamal-pedersen-dleq) |
| Pedersen hiding | `examples/docs/pedersen_hiding.mb` | secrecy x HOLDS, r HOLDS | [ElGamal, Pedersen, DLEQ](/examples/elgamal-pedersen-dleq) |
| Pedersen opening | `examples/docs/pedersen_opening.mb` | secrecy x ATTACK, r ATTACK, agreement HOLDS | [ElGamal, Pedersen, DLEQ](/examples/elgamal-pedersen-dleq) |
| Chaum-Pedersen DLEQ | `examples/docs/chaum_pedersen.mb` | secrecy HOLDS, soundness UNKNOWN, agreement ATTACK | [ElGamal, Pedersen, DLEQ](/examples/elgamal-pedersen-dleq) |
| Unbound echo | `examples/goals/unbound_echo.mb` | agreement ATTACK | [Reading an ATTACK transcript](/examples/attack-transcript) |
| Unsupported goals | `examples/docs/unsupported_goals.mb` | zero_knowledge UNSUPPORTED, never UNSUPPORTED | [Understanding results](/results#unsupported-and-vacuous-goals) |
| Corrupt goal | `examples/docs/corrupt_goal.mb` | secrecy VACUOUS | [Understanding results](/results#unsupported-and-vacuous-goals) |

The unmodified repo also contains `examples/bad_secret_leak.mb`, `examples/bad_unblinded_hash.mb` and `examples/bad_unknown_var.mb` (all rejected by `check`, used by `scripts/check-examples.sh`) and goal-less copies of commit-reveal, Diffie-Hellman, Schnorr and the `bad_*` protocols under `examples/`.

## How to run any example

```sh
cargo build --release --locked
target/release/milkybar check examples/goals/schnorr.mb
target/release/milkybar run   examples/goals/schnorr.mb
target/release/milkybar attack examples/goals/schnorr.mb
```

`attack` exits 1 when it finds an `ATTACK` verdict, so an exit code of 1 means "the tool did its job and found a break", not a crash. See [Reading an ATTACK transcript](/examples/attack-transcript) for a line-by-line tour of a trace.
