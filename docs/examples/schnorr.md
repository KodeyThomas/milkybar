# Schnorr proofs

Schnorr is the running example: a prover convinces a verifier that it knows the discrete log `x` of public key `X = x*G` without sending `x`.

## Interactive Schnorr

`examples/goals/schnorr.mb` adds a threat model (two sessions, active network) and three goals to the basic `examples/schnorr.mb`:

```milkybar complete
// Interactive Schnorr Proof of Knowledge
protocol Schnorr {
    group G = Ristretto255;

    role Prover {
        secret x = random(Scalar);
        public X = x * G;
    }

    role Verifier {
        knows Prover.X;
    }

    step commit {
        Prover {
            nonce k = random(Scalar);
            let R = k * G;
        }
        Prover -> Verifier: R;
    }

    step challenge {
        Verifier {
            let c = random(Scalar);
        }
        Verifier -> Prover: c;
    }

    step respond {
        Prover {
            let s = k + c * x;
        }
        Prover -> Verifier: s;
    }

    verify Verifier {
        assert s * G == R + c * X;
    }

    threat { sessions Prover = 2, Verifier = 2; network active; }

    goal secrecy Prover.x;
    goal soundness Verifier accepts => knows Prover.x;
    goal agreement Verifier accepts with Prover on { X, R, c, s };
}
```

`check` accepts it, `run` prints three wire messages and `verify Verifier line 37: PASS`. `attack` reports:

```text expected command="attack examples/goals/schnorr.mb" exit="1"
protocol Schnorr
  line 42: secrecy Prover.x  HOLDS
      no attack found within bounds: 2 session(s), active network, 5 input strategies/slot, 8000 configuration(s) (exhaustive), plus constant-delivery strategies for secrecy tried one slot at a time (constants from small integers, unit fractions and up to 16 protocol literals)
  line 43: soundness Verifier accepts => knows Prover.x  UNKNOWN
      soundness declined: the attacker-programmed session is not accepted by Verifier, so there is no second accepting transcript
  line 44: agreement Verifier accepts with Prover on {X, R, c, s}  ATTACK
      Verifier (session 0) accepted with {X = Point(8ced7fb2a3ba9332205ad796f794bbef3ede025ba7c9760d825a57922571d861), R = Point(e656cd5cf8065e79c278487b69e185d84e327cea8bea7b9a2f63055e68d0673d), c = Scalar(f4279149c92d4e25291860ad5ea636a8006665c76e6f82bf9dc1b9b946d06500), s = Scalar(863fd4bf62355852df80821596845bbff5e25c68e5020c3c0f3a995b6da83207)} but no Prover session ran with those values; a derivation search independently confirmed a forgery for the same goal: R' = R + Prover.X, c' = c + 1
        attacker derivation: R' = R + Prover.X
        attacker derivation: c' = c + 1
        session 0 [commit] Prover -> Verifier: R  <TAMPERED (+1 / +G)>
        session 0 [challenge] Verifier -> Prover: c  <honest>
        session 0 [respond] Prover -> Verifier: s  <TAMPERED (+1 / +G)>
        session 1 [commit] Prover -> Verifier: R  <honest>
        session 1 [challenge] Verifier -> Prover: c  <honest>
        session 1 [respond] Prover -> Verifier: s  <honest>
```

- `secrecy Prover.x  HOLDS` — the active search over 2 sessions (5 strategies per slot, 8000 configurations, exhaustive) could not derive `x` from `R`, `c`, `s`.
- `soundness Verifier accepts => knows Prover.x  UNKNOWN` — the rewind extractor would recover `x` as a linear combination of the two `s` responses (same nonce, two challenges), but it only reports `HOLDS` when both sessions are accepted by the verifier with different challenges and a shared response nonce. The current rewind model does not accept its second session, so this is `UNKNOWN`.
- `agreement Verifier accepts with Prover on {X, R, c, s}  ATTACK` — the transcript is malleable. The hand-written `verify` assertion is linear, so delivering `R + G` and `s + 1` instead of `R` and `s` still satisfies `s*G == R + c*X`; the verifier accepts values no prover session sent. The trace marks both tampered slots `<TAMPERED (+1 / +G)>`; one configuration applies the `Offset` option to both slots in the same session (each slot's option is chosen independently and applied together), which is why this pair is found.
- The secrecy `HOLDS` is a bounded-search result and the soundness `UNKNOWN` comes from the two-session rewind check not establishing its second accepting transcript; neither is a proof.

## Fiat-Shamir (non-interactive) Schnorr

`examples/goals/schnorr_fiat_shamir.mb` replaces the verifier's challenge with `hash_scalar("schnorr-fs", X, R)`, binding both the statement `X` and the commitment `R`:

```milkybar complete
// Non-interactive Schnorr: the challenge is a hash of the statement and commitment.
protocol SchnorrFS {
    group G = Ristretto255;

    role Prover {
        secret x = random(Scalar);
        public X = x * G;
    }

    role Verifier {
        knows Prover.X;
    }

    step prove {
        Prover {
            nonce k = random(Scalar);
            let R = k * G;
            let c = hash_scalar("schnorr-fs", X, R);
            let s = k + c * x;
        }
        Prover -> Verifier: R, s;
    }

    verify Verifier {
        assert s * G == R + hash_scalar("schnorr-fs", X, R) * X;
    }

    goal secrecy Prover.x;
    goal soundness Verifier accepts => knows Prover.x;
}
```

`attack examples/goals/schnorr_fiat_shamir.mb` exits 0:

```text expected command="attack examples/goals/schnorr_fiat_shamir.mb" exit="0"
protocol SchnorrFS
  line 28: secrecy Prover.x  HOLDS
      no attack found within bounds: 1 session(s), active network, 4 input strategies/slot, 16 configuration(s) (exhaustive), plus constant-delivery strategies for secrecy tried one slot at a time (constants from small integers, unit fractions and up to 16 protocol literals)
  line 29: soundness Verifier accepts => knows Prover.x  UNKNOWN
      soundness declined: the attacker-programmed session is not accepted by Verifier, so there is no second accepting transcript
```

Secrecy holds within the printed 1-session, active, 16-configuration exhaustive bounds. Soundness is `UNKNOWN`: the rewind extractor would recover `x` from `{s, s}` with `hash_scalar` programmed as a fresh challenge in the second transcript, but the second session is not accepted by the verifier, so the rewind facts are not established and the goal does not reach `HOLDS`. Because there is no verifier role randomness and only one session, agreement is not a goal here; with two sessions the same proof can be replayed — see the next example.

## Replayable Fiat-Shamir

`examples/docs/replay_fiat_shamir.mb` declares two sessions and asks for injective agreement on `{X, R, s}`:

```milkybar complete
// Fiat-Shamir authentication across two sessions.
// Adapted from examples/corpus/replay_fiat_shamir.mb; protocol body unchanged.
// Fiat-Shamir transcripts are publicly replayable: session 0's (R, s) is accepted
// again in session 1, so injective agreement fails.
protocol ReplayFiatShamir {
    group G = Ristretto255;

    role Prover {
        secret x = random(Scalar);
        public X = x * G;
    }

    role Verifier {
        knows Prover.X;
    }

    step auth {
        Prover {
            nonce k = random(Scalar);
            let R = k * G;
            let c = hash_scalar("auth-fs-login-corpus", X, R);
            let s = k + c * x;
        }
        Prover -> Verifier: R, s;
    }

    verify Verifier {
        assert s * G == R + hash_scalar("auth-fs-login-corpus", X, R) * X;
    }

    threat { sessions Prover = 2, Verifier = 2; network active; }

    goal secrecy Prover.x;
    goal soundness Verifier accepts => knows Prover.x;
    goal agreement Verifier accepts with Prover on { X, R, s };
}
```

```text expected command="attack examples/docs/replay_fiat_shamir.mb" exit="1"
protocol ReplayFiatShamir
  note: derivation search not applied for `agreement Verifier accepts with Prover on {X, R, s}`: in verify: hash_scalar appears in a protocol expression
  line 33: secrecy Prover.x  HOLDS
      no attack found within bounds: 2 session(s), active network, 5 input strategies/slot, 400 configuration(s) (exhaustive), plus constant-delivery strategies for secrecy tried one slot at a time (constants from small integers, unit fractions and up to 16 protocol literals)
  line 34: soundness Verifier accepts => knows Prover.x  UNKNOWN
      soundness declined: the attacker-programmed session is not accepted by Verifier, so there is no second accepting transcript
  line 35: agreement Verifier accepts with Prover on {X, R, s}  ATTACK
      Verifier (session 0) accepted with {X = Point(903032d51c2d9746c8c4308d0f8df39e95532be561b3b4532475a6ef41bd0409), R = Point(887b6b7ff9d2d3ae9e86ec0045f94fb275766f1d88609b6a90b80fd9d9c14314), s = Scalar(5cd12df258ea3daa397d41021b3f9ff28ae1f0807ff47a73222138a4a17daa09)} but no distinct Prover session ran with those values
        session 0 [auth] Prover -> Verifier: R  <honest>
        session 0 [auth] Prover -> Verifier: s  <honest>
        session 1 [auth] Prover -> Verifier: R  <REPLAYED from session 0>
        session 1 [auth] Prover -> Verifier: s  <REPLAYED from session 0>
```

Secrecy still `HOLDS` within the printed bounds and soundness `UNKNOWN` under the separate rewind check, but agreement fails: session 0's honest `(R, s)` is replayed into session 1 (`<REPLAYED from session 0>`), so the verifier accepts twice while only one prover session ran with those values. The injective matching check notices there is no distinct prover session for the second acceptance (`no distinct Prover session ran with those values`). This is why Fiat-Shamir proofs need freshness (a nonce or session transcript) when used for authentication.
