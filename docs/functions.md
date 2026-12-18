# Writing helper "functions"

Milkybar has protocol-scoped, hygienic, call-by-value `fn` helper macros (Stage S1) for reusable pure expressions. It has no imports, procedures or user-defined types; a `.mb` file is one flat protocol. All group operations use Ristretto255 and both hash built-ins use SHA-256 on `main`; see [Execution layer](/execution-layer) for what is built and what is only design. The four idiom sections below use the built-in group and hash operations.

## `fn` helper macros (Stage S1)

Declare a named macro at protocol level. It takes typed value parameters (`Scalar`, `Point`, `Bytes` or `Bool`), may contain local `let` bindings, and returns one final expression. Calls expand before analysis, so labels, type checks and nonce lifecycle checks apply as if inlined:

```milkybar complete
protocol FnMacroHelpers {
    group G = Ristretto255;

    fn pubkey(s: Scalar) -> Point {
        s * G
    }

    fn tweak(m: Scalar) -> Scalar {
        m + 1
    }

    role Alice {
        secret x = random(Scalar);
        public X = pubkey(x);
        nonce r = random(Scalar);
        let commitment = hash("fn-demo-v1", tweak(x), r);
    }

    role Bob {
        knows Alice.X;
    }

    step publish {
        Alice -> Bob: commitment;
    }
}
```

- **Declaration and calls:** `fn name(p: Type, ...) -> Type { let ...; result_expr }`. Parameter, local and return types must be `Scalar`, `Point`, `Bytes` or `Bool`. A `fn` name must be unique and cannot share a name with a `step` (or a role, group generator, protocol binding, `knows` target, reserved word or another `fn`); parameters and locals cannot shadow a `fn`, generator or earlier parameter/local. Calls are allowed in role-level and step bindings, step `assert` expressions, and other `fn` bodies, but not in `verify` blocks or `goal never`.
- **Pure, closed bodies:** A body may use its parameters, earlier local `let`s, group generators, other `fn`s, `hash` and `inv`. It may not use `random`, `hash_scalar`, `secret`, `public`, `nonce`, `reveal`, `assert` or qualified `Role.var` references; free identifiers cannot capture caller bindings; recursion (direct or mutual) is rejected.
- **Call-by-value and hygiene:** Arguments evaluate once in caller order and every parameter (even an unused one) is bound and type-checked. Hoisted locals use fresh unnameable `$fn_N` names, so caller and callee names cannot collide. `random(...)` is rejected anywhere in a `fn` argument, and `hash_scalar(...)` is rejected in a `fn` argument inside a step `assert` (a `hash_scalar` argument in a binding is allowed and evaluated once).
- **Security behavior:** Passing a `nonce` through a `fn` into `hash(...)` is still a direct nonce blinder subject to the normal reuse checks; a literal `inv(0)` passed through a parameter such as `my_inv(0)` is rejected statically. Hoisted bindings immediately around a step `assert` keep the assertion's DLog-warning suppression.
- **Bounds and trace:** Expansion is capped at call nesting depth 32 and 8192 emitted AST nodes across a protocol. Expanded `$fn_N` bindings appear in `run --trace` output.

## Fiat-Shamir challenge

A non-interactive proof replaces the verifier's random challenge with a hash of the statement and the commitment. Both the prover and the verifier compute the same `hash_scalar` expression with the same non-empty domain tag; if the tag, statement or commitment differs, the verification equation fails. Use a fresh tag per context (here `"schnorr-fs"`) and include every value the verifier must bind — in `examples/goals/schnorr_fiat_shamir.mb` that is `X` and `R`:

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

`check` accepts it; `attack` reports secrecy `HOLDS` within the printed 1-session, active, 16-configuration exhaustive bounds, and soundness `UNKNOWN` under the separate two-session rewind check (soundness verdicts do not print a bounds line; the rewind model does not establish a second accepting transcript):

```text expected command="attack examples/goals/schnorr_fiat_shamir.mb" exit="0"
protocol SchnorrFS
  line 28: secrecy Prover.x  HOLDS
      no attack found within bounds: 1 session(s), active network, 4 input strategies/slot, 16 configuration(s) (exhaustive), plus constant-delivery strategies for secrecy tried one slot at a time (constants from small integers, unit fractions and up to 16 protocol literals)
  line 29: soundness Verifier accepts => knows Prover.x  UNKNOWN
      soundness declined: the attacker-programmed session is not accepted by Verifier, so there is no second accepting transcript
```

The same pattern is used for login-style replay authentication in `examples/docs/replay_fiat_shamir.mb`, where two sessions expose that a Fiat-Shamir transcript can be replayed: `agreement` is `ATTACK`. If the challenge omits the statement (`hash_scalar("weak-fs", R)`), the proof is forgeable and the soundness gate now reports `ATTACK` (or `UNKNOWN` when no forger can be built), never `HOLDS` — see [Weak Fiat-Shamir and soundness](/examples/fiat-shamir-limits). Omitting a domain tag separation or reusing one tag across protocols is not checked by `check`; pick a distinct string literal.

## Hash-binding challenge (commit-reveal)

A hash commitment binds a secret choice and a fresh blinding nonce before opening. Commit with `hash(tag, value, nonce)`, send the commitment, later open with `reveal` and let the verifier recompute the hash. The nonce must be declared `nonce` (not `let`) so the analyzer's hash-masking rule sees a direct fresh nonce and permits sending the commitment without `reveal`; opening both values with `reveal` is what makes the secrecy goal fail in `examples/goals/commit_reveal.mb`:

```milkybar complete
// Hash-based Commit-Reveal with explicit `reveal`
protocol CommitReveal {
    role Alice {
        secret choice = random(Scalar);
        nonce blind = random(Scalar);
    }

    role Bob {}

    step commit {
        Alice {
            let commitment = hash("commit-v1", choice, blind);
        }
        Alice -> Bob: commitment;
    }

    step open {
        reveal Alice -> Bob: choice, blind;
    }

    verify Bob {
        assert hash("commit-v1", choice, blind) == commitment;
    }

    goal secrecy Alice.choice;
}
```

`check` accepts it (exit 0). `attack` reports secrecy `ATTACK` because the opening explicitly reveals `choice` (the trace shows `choice (reveal)`):

```text expected command="attack examples/goals/commit_reveal.mb" exit="1"
protocol CommitReveal
  line 25: secrecy Alice.choice  ATTACK
      adversary derives Alice.choice: linear combination of {choice} (confirmed against concrete values)
        session 0 [commit] Alice -> Bob: commitment  <honest>
        session 0 [open] Alice -> Bob: choice (reveal)  <honest>
        session 0 [open] Alice -> Bob: blind (reveal)  <honest>
```

Compare `examples/docs/trap_salted_commit.mb` for a hiding-only commitment whose salt is never revealed: both secrecy goals `HOLDS`. If the hash has no direct nonce argument (`hash("commit-v1", choice)`), `check` rejects the send and warns `sending a deterministic hash of a secret without nonce blinding — dictionary/brute-force risk (A-2)`.

## Commitment (Pedersen, group-based)

A Pedersen commitment multiplies two secrets by two generators and publishes only the point `C = x*G + r*H`; opening reveals the witnesses. Built from the language's group and scalar operators, with no builtin needed. Real file `examples/docs/pedersen_hiding.mb`:

```milkybar complete
// Pedersen commitment C = x*G + r*H; both witnesses stay secret.
// Adapted from examples/corpus/pedersen_hiding.mb; protocol body unchanged.
// Note: the first declared group is the Ristretto255 basepoint and the second is an
// independent derived point, so concretely H != G.
protocol PedersenHiding {
    group G = Ristretto255;
    group H = Ristretto255;

    role Alice {
        secret x = random(Scalar);
        nonce r = random(Scalar);
        public C = x * G + r * H;
    }

    role Bob {}

    step commit {
        Alice -> Bob: C;
    }

    goal secrecy Alice.x;
    goal secrecy Alice.r;
}
```

`check` accepts it and `attack` reports both secrecy goals `HOLDS` (it is a hiding commitment; both secrets stay unobserved on the wire and inside the point):

```text expected command="attack examples/docs/pedersen_hiding.mb" exit="0"
protocol PedersenHiding
  line 21: secrecy Alice.x  HOLDS
      no attack found within bounds: 1 session(s), active network, 4 input strategies/slot, 4 configuration(s) (exhaustive)
  line 22: secrecy Alice.r  HOLDS
      no attack found within bounds: 1 session(s), active network, 4 input strategies/slot, 4 configuration(s) (exhaustive)
```

The full opening version is `examples/docs/pedersen_opening.mb`, which adds `knows Alice.C`, `reveal Alice -> Bob: x, r;` and a Bob assertion `C == x*G + r*H`; there both secrecy goals are `ATTACK` because of the reveal, while agreement `HOLDS`. `group G` is the Ristretto255 basepoint and `group H` an independent derived point, so the two-generator binding is exercised rather than collapsed into one generator.

## MAC-like tag

A MAC-like tag is a hash over a shared key and the transcript values, checked by the receiver with the same expression. `examples/docs/dh_mac_hash.mb` derives a static-static DH key `K = hash_scalar("static-key", a*B)` on each side, binds two ephemeral public points and tags in sequence with domain-separated `hash("mac-a", ...)` / `hash("mac-b", ...)`, and derives a session key only after the tags check:

```milkybar complete
// Diffie-Hellman with hash binding: static-static DH key plus sequential
// MAC-style hash tags over ephemeral public values.
// Adapted from examples/corpus/dh_mac_hash.mb; protocol body unchanged.
// `check` emits two deterministic-hash warnings for the revealed tags.
protocol DHMacHash {
    group G = Ristretto255;

    role Alice {
        secret a = random(Scalar);
        public A = a * G;
        knows Bob.B;
    }

    role Bob {
        secret b = random(Scalar);
        public B = b * G;
        knows Alice.A;
    }

    step static_key {
        Alice { let K_a = hash_scalar("static-key", a * B); }
        Bob { let K_b = hash_scalar("static-key", b * A); }
    }

    step exchange {
        Alice {
            nonce ea = random(Scalar);
            let EA = ea * G;
        }
        Bob {
            nonce eb = random(Scalar);
            let EB = eb * G;
        }
        Alice -> Bob: EA;
        Bob -> Alice: EB;
    }

    step mac_a {
        Alice { let tag_a = hash("mac-a", EA, EB, K_a); }
        reveal Alice -> Bob: tag_a;
    }

    step mac_b {
        Bob {
            assert tag_a == hash("mac-a", EA, EB, K_b);
            let tag_b = hash("mac-b", EA, EB, tag_a, K_b);
        }
        reveal Bob -> Alice: tag_b;
    }

    step finish {
        Alice {
            assert tag_b == hash("mac-b", EA, EB, tag_a, K_a);
            let S_a = hash_scalar("session-key", ea * EB, K_a);
        }
        Bob {
            let S_b = hash_scalar("session-key", eb * EA, K_b);
        }
    }

    verify Alice {
        assert tag_b == hash("mac-b", EA, EB, tag_a, K_a);
    }

    verify Bob {
        assert tag_a == hash("mac-a", EA, EB, K_b);
    }

    verify {
        assert Alice.S_a == Bob.S_b;
    }

    threat { sessions Alice = 1, Bob = 1; network active; }

    goal secrecy Alice.a;
    goal secrecy Bob.b;
    goal secrecy Alice.K_a;
    goal secrecy Bob.K_b;
    goal secrecy Alice.S_a;
    goal secrecy Bob.S_b;
    goal agreement Alice accepts with Bob on { EA, EB, tag_a, tag_b };
    goal agreement Bob accepts with Alice on { EA, EB, tag_a };
}
```

`check` accepts it with two A-2 warnings because the `reveal`ed tags are deterministic hashes of secret-derived values (`0 error(s), 2 warning(s)`, exit 0):

```text expected command="check examples/docs/dh_mac_hash.mb" exit="0"
warning: sending a deterministic hash of a secret without nonce blinding — dictionary/brute-force risk (A-2)
  --> examples/docs/dh_mac_hash.mb:40:30
   |
40 |         reveal Alice -> Bob: tag_a;
   |                              ^^^^^
warning: sending a deterministic hash of a secret without nonce blinding — dictionary/brute-force risk (A-2)
  --> examples/docs/dh_mac_hash.mb:48:30
   |
48 |         reveal Bob -> Alice: tag_b;
   |                              ^^^^^

0 error(s), 2 warning(s)
```

`attack` reports all six secrecy goals and both agreement goals `HOLDS` within the 1-session, active, 256-configuration exhaustive bounds:

```text expected command="attack examples/docs/dh_mac_hash.mb" exit="0"
protocol DHMacHash
  note: derivation search not applied for `agreement Alice accepts with Bob on {EA, EB, tag_a, tag_b}`: another role `Bob` has a verify block
  note: derivation search not applied for `agreement Bob accepts with Alice on {EA, EB, tag_a}`: another role `Alice` has a verify block
  line 75: secrecy Alice.a  HOLDS
      no attack found within bounds: 1 session(s), active network, 4 input strategies/slot, 256 configuration(s) (exhaustive), plus constant-delivery strategies for secrecy tried one slot at a time (constants from small integers, unit fractions and up to 16 protocol literals)
  line 76: secrecy Bob.b  HOLDS
      no attack found within bounds: 1 session(s), active network, 4 input strategies/slot, 256 configuration(s) (exhaustive), plus constant-delivery strategies for secrecy tried one slot at a time (constants from small integers, unit fractions and up to 16 protocol literals)
  line 77: secrecy Alice.K_a  HOLDS
      no attack found within bounds: 1 session(s), active network, 4 input strategies/slot, 256 configuration(s) (exhaustive), plus constant-delivery strategies for secrecy tried one slot at a time (constants from small integers, unit fractions and up to 16 protocol literals)
  line 78: secrecy Bob.K_b  HOLDS
      no attack found within bounds: 1 session(s), active network, 4 input strategies/slot, 256 configuration(s) (exhaustive), plus constant-delivery strategies for secrecy tried one slot at a time (constants from small integers, unit fractions and up to 16 protocol literals)
  line 79: secrecy Alice.S_a  HOLDS
      no attack found within bounds: 1 session(s), active network, 4 input strategies/slot, 256 configuration(s) (exhaustive), plus constant-delivery strategies for secrecy tried one slot at a time (constants from small integers, unit fractions and up to 16 protocol literals)
  line 80: secrecy Bob.S_b  HOLDS
      no attack found within bounds: 1 session(s), active network, 4 input strategies/slot, 256 configuration(s) (exhaustive), plus constant-delivery strategies for secrecy tried one slot at a time (constants from small integers, unit fractions and up to 16 protocol literals)
  line 81: agreement Alice accepts with Bob on {EA, EB, tag_a, tag_b}  UNKNOWN
      no attack found, but the derivation search does not cover this protocol (another role `Bob` has a verify block) and the per-slot menu cannot synthesise an attacker-computed delivery: 1 session(s), active network, 4 input strategies/slot, 256 configuration(s) (exhaustive)
  line 82: agreement Bob accepts with Alice on {EA, EB, tag_a}  UNKNOWN
      no attack found, but the derivation search does not cover this protocol (another role `Alice` has a verify block) and the per-slot menu cannot synthesise an attacker-computed delivery: 1 session(s), active network, 4 input strategies/slot, 256 configuration(s) (exhaustive)
```

The `reveal` keyword is needed only to satisfy the static analyzer's send rule for deterministic hashes of secrets; every wire value is visible to the attacker anyway, and the tags stay unlinkable to the keys in the symbolic model because `hash`/`hash_scalar` are opaque atoms whose payloads (including `K_a`/`K_b`) are not derivable.
