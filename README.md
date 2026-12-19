# Milkybar

[![CI](https://github.com/KodeyThomas/milkybar/actions/workflows/ci.yml/badge.svg)](https://github.com/KodeyThomas/milkybar/actions/workflows/ci.yml)

Write a cryptographic protocol down; Milkybar checks it, runs it, then attacks it.

```sh
cargo build --release --locked   # Rust 1.88+
target/release/milkybar check  examples/schnorr.mb        # static label / nonce analysis
target/release/milkybar run    examples/schnorr.mb        # one session over Ristretto255 + SHA-256
target/release/milkybar attack examples/goals/schnorr.mb  # bounded attacker search
```

## Language

```milkybar
protocol Schnorr {
    group G = Ristretto255 encoding ristretto255 hash sha256;
    role Prover   { secret x = random(Scalar); public X = x * G; }
    role Verifier { knows Prover.X; }

    step commit    { Prover { nonce k = random(Scalar); let R = k * G; } Prover -> Verifier: R; }
    step challenge { Verifier { let c = random(Scalar); } Verifier -> Prover: c; }
    step respond   { Prover { let s = k + c * x; } Prover -> Verifier: s; }

    verify Verifier { assert s * G == R + c * X; }

    threat { sessions Prover = 2, Verifier = 2; network active; }
    goal secrecy Prover.x;
    goal agreement Verifier accepts with Prover on { X, R, c, s };
}
```

- **Group.** `group G = <group> encoding <id> hash <id>;` names the generator and the profile; `group G = Ristretto255;` is a permanent alias of the line above.
- **Values and labels.** `Scalar` and `Point` values with `+ - *`, plus `random`, `hash`, `hash_scalar` and `inv`. `secret`, `nonce`, `public`, `knows` and `reveal A -> B: v` label values.
- **Helpers.** `fn` helpers are pure, hygienic macros.
- **Goals.** `secrecy [forward]`, `agreement`, `soundness`, `zero_knowledge` and `never { ... }`; `secrecy R.v forward after step s` and `secrecy R.v healing after step s` place the compromise in time, as `corrupt R after step s;` does in `threat` (`examples/timed/`).

## Verdicts

```text
$ milkybar attack examples/goals/bad_nonce_reuse.mb
  line 40: secrecy Prover.x  ATTACK
      adversary derives Prover.x: linear combination of {s1, s2} (confirmed against concrete values)
```

| Verdict | Meaning |
|---|---|
| `ATTACK` | A breaking run was found and confirmed on concrete values. Exit codes: `crates/milkybar-cli/README.md`. |
| `HOLDS` | No attack within the printed bounds. Not a proof; see Limits for what the search does not cover. |
| `UNKNOWN` | The search was cut short or does not cover the goal. Never read it as `HOLDS`. |
| `UNSUPPORTED` | The goal is parsed but not checked (`zero_knowledge`, `never`). |
| `VACUOUS` | The goal involves a corrupted role. |

The engine finds attacks; it does not prove protocols correct. A `HOLDS` found by search holds only within the bounds the `threat:` line above the verdicts prints. Without a `threat` block that is one session, so declare `threat { sessions A = N, B = N; }` to search more. A `HOLDS` by a proof rule, such as special soundness, says so in its reason and has no session bound. `UNKNOWN` is common for correct designs built on MACs or Fiat-Shamir hashes: hashes are opaque to the engine, so it cannot rule out every attack through them.

## Limits

- **Model.** One group per protocol (Ristretto255, or `Secp256k1 encoding sec1_compressed hash sha256`; the engine is monomorphised per group) and a random-oracle hash. `hash` and `inv` are opaque atoms. Sessions run sequentially. Every delivery goes through the group's wire codec: over secp256k1 the identity point has no encoding, so a role that would send or hash it aborts, and an attacker's identity delivery is bytes that do not decode, which aborts the receiver.
- **Concurrency.** Because sessions run one after another, ROS-style attacks that interleave signing sessions (MuSig, FROST, blind Schnorr) are out of reach. An agreement or soundness `HOLDS` becomes `UNKNOWN` when a role sums two signers' nonce terms, sums one signer's responses to different nonces under the same secrets, or unblinds a signer's response with a draw it already sent that signer. A signer is a role that sends a value depending, other than through a hash, on its own secret and its own fresh draw. Secrecy verdicts are unaffected.
- **Search.** The attacker is a per-slot menu (honest, replay, chosen, offset, identity) plus a linear derivation search for single-generator protocols. Outside that fragment an agreement goal gets an oracle search: a wire to the verifier carries a copy of an earlier wire, or the value the verifier's assert expects when the attacker can derive it before that slot. A miss there, or a derivation search that stopped early (for example on a product of delivered values), reports `UNKNOWN`.
- **Algebra.** The attacker's scalar knowledge is the span of what it observed, one round of pairwise products, inverses of derivable `inv(..)` values and up to 16 exact quotients of one observed row by another (`x*x*x / (x*x)`). Square roots and other non-rational steps are not modelled, so a degree-2 row keeps secrecy `UNKNOWN`.
- **Secrecy deliveries.** Besides the menu, a generic run leaves every delivery unknown. Constant deliveries that zero, in one observed value, every coefficient hiding the target (`u = 2*v + 3` cancelling `k*(u - 2*v - 3)`, `P = 2*H`) are solved for and reported once a concrete run derives the target; deliveries that depend on observed values are not solved for. When a delivered value multiplies one the attacker cannot compute, secrecy reports `HOLDS` only for a scalar target over honest draws when every scalar the attacker observes has no honest draw or is `a*m + r` with a fresh draw `m` of its own (Schnorr's `k + c*x`; Diffie-Hellman scalars, which no scalar reveals). Then no choice of deliveries reveals the target. Otherwise, including hashed targets such as `hash_scalar(a * B)`, it reports `UNKNOWN`.
- **Soundness.** `HOLDS` only by special soundness: every verifier assert reads `s1*B1 + .. + sn*Bn == R + c*Y` over distinct generators, with `R` and the `sj` from the prover, `Y` its long-term statement imported with `knows`, and `c` the verifier's fresh random drawn after `R` arrives or its own `hash_scalar` over every `R` (random-oracle model). Several generators assume no one knows a discrete-log relation between them. Anything else is a forged-transcript `ATTACK` or `UNKNOWN`.
- **Language.** No loops, conditionals or imports, and one protocol per file.

## Implementation tier

`milkybar lang` type-checks and interprets a 256-bit implementation language. `milkybar lower` compiles a slice of it to bytecode for the `vm-isa-2` stack VM (`--isa 1` for `vm-isa-1`, with no precompiles), and `milkybar compile` turns a protocol into bytecode artifacts, one per role entry. Library code (Keccak, SHA-2, secp256k1, Ed25519, Ristretto255, ECDSA, ECDH, BIP-340) lives in `lib/lang/`. `scripts/check-lang-libs.sh` and `scripts/check-lang-signatures.py` run it against the pinned public and generated vectors in `conformance/vectors/`; `conformance/` checks the same vectors against independent reference crates.

| Path | Contents |
|---|---|
| `crates/milkybar-core` | Protocol front end, analyzer, runtime, attack engine |
| `crates/milkybar-lang` | Implementation language and reference interpreter |
| `crates/milkybar-lower`, `crates/milkybar-vm` | Typed IR to bytecode, and the VM |
| `crates/milkybar-proto` | Protocol to implementation-language source and bytecode |
| `crates/milkybar-cert`, `crates/milkybar-record` | Offline model-check certificates |
| `examples/` | Protocols. `goals/`, `corpus/` and `heldout/` carry expected verdicts. |

## Tests

```sh
cargo test --workspace --release --locked
scripts/check-examples.sh && scripts/check-heldout.sh && scripts/check-corpus.sh --soundness-only
scripts/check-lang-examples.sh && scripts/check-lang-libs.sh && scripts/check-conformance.sh
```

`scripts/crosscheck.sh` compares verdicts against ProVerif 2.05 and `examples/crosscheck/results.md`.

MIT licensed.
