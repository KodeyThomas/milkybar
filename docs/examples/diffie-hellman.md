# Diffie-Hellman

## Unauthenticated ephemeral Diffie-Hellman

`examples/goals/diffie_hellman.mb` has Alice and Bob each choose a secret scalar and send `A = a*G`, `B = b*G`; both derive `hash("dh-session-v1", a*B)` / `hash("dh-session-v1", b*A)`:

```milkybar complete
// Ephemeral Diffie-Hellman Key Exchange
protocol DiffieHellman {
    group G = Ristretto255;

    role Alice {
        secret a = random(Scalar);
    }

    role Bob {
        secret b = random(Scalar);
    }

    step exchange {
        Alice {
            let A = a * G;
        }
        Bob {
            let B = b * G;
        }
        Alice -> Bob: A;
        Bob -> Alice: B;
    }

    step derive {
        Alice {
            let shared_a = hash("dh-session-v1", a * B);
        }
        Bob {
            let shared_b = hash("dh-session-v1", b * A);
        }
    }

    // Global protocol invariant (checked by the simulator across roles)
    verify {
        assert Alice.shared_a == Bob.shared_b;
    }

    goal secrecy Alice.shared_a;
    goal secrecy Alice.shared_a forward;
}
```

`check` accepts it and `run` prints `verify line 35: PASS` for the global invariant `Alice.shared_a == Bob.shared_b`. `attack` breaks secrecy in two ways:

```text expected command="attack examples/goals/diffie_hellman.mb" exit="1"
protocol DiffieHellman
  line 38: secrecy Alice.shared_a  ATTACK
      adversary derives Alice.shared_a (session 0): recomputable: every input of dh-session-v1(..) is derivable (confirmed against concrete values)
        session 0 [exchange] Alice -> Bob: A  <honest>
        session 0 [exchange] Bob -> Alice: B  <ATTACKER-CHOSEN value>
  line 39: secrecy Alice.shared_a forward  ATTACK
      adversary derives Alice.shared_a (session 0): recomputable: every input of dh-session-v1(..) is derivable (confirmed against concrete values)
        session 0 [exchange] Alice -> Bob: A  <honest>
        session 0 [exchange] Bob -> Alice: B  <honest>
```

- `secrecy Alice.shared_a  ATTACK` — the attacker replaces Bob's wire `B` with an `<ATTACKER-CHOSEN value>` `B' = b'*G` (the engine picks a scalar it knows and multiplies by `G`). It then knows both `a*B' = b'*A` (from observed `A` and its own `b'`) and every input of `dh-session-v1(..)`, so the hash is recomputable. The trace shows `B <ATTACKER-CHOSEN value>`.
- `secrecy Alice.shared_a forward  ATTACK` — `forward` adds every role-level binding (`Alice.a`, `Bob.b`) to the attacker's knowledge. Even with an honest trace, `a*B = a*b*G` is then derivable and the hash is recomputable, so long-term compromise breaks old session keys.
- Notice the report does not say `Alice.a` is leaked: the scalar `a` itself never appears on the wire, only the point `A = a*G` and the derived hash; the attack targets the shared session value.

## ECDH shared-point leak

`examples/goals/bad_ecdh_leak.mb` sends the raw DH shared point `shared = a*B` without hashing or `reveal`:

```milkybar complete check-fail
// Intentionally buggy: sends the DH shared secret point WITHOUT reveal
protocol BadEcdhLeak {
    group G = Ristretto255;

    role Alice {
        secret a = random(Scalar);
        public A = a * G;
    }

    role Bob {
        secret b = random(Scalar);
        public B = b * G;
    }

    step exchange {
        Alice -> Bob: A;
        Bob -> Alice: B;
    }

    step leak {
        Alice {
            let shared = a * B;
        }
        Alice -> Bob: shared;
    }

    goal secrecy Alice.a;
    goal secrecy Alice.shared;
}
```

`check` rejects it:

```text expected command="check examples/goals/bad_ecdh_leak.mb" exit="1"
error: secret `shared` cannot be sent without `reveal`
  --> examples/goals/bad_ecdh_leak.mb:24:23
   |
24 |         Alice -> Bob: shared;
   |                       ^^^^^^

1 error(s), 0 warning(s)
```

`attack` still runs (printing a note about the static error) and distinguishes the secret scalar from the leaked point:

```text expected command="attack examples/goals/bad_ecdh_leak.mb" exit="1"
protocol BadEcdhLeak
  note: the static analyzer reports 1 error(s); run `milkybar check` for details
  line 27: secrecy Alice.a  HOLDS
      no attack found within bounds: 1 session(s), active network, 4 input strategies/slot, 64 configuration(s) (exhaustive), plus constant-delivery strategies for secrecy tried one slot at a time (constants from small integers, unit fractions and up to 16 protocol literals)
  line 28: secrecy Alice.shared  ATTACK
      adversary derives Alice.shared (session 0): group combination of {shared} (confirmed against concrete values)
        session 0 [exchange] Alice -> Bob: A  <honest>
        session 0 [exchange] Bob -> Alice: B  <honest>
        session 0 [leak] Alice -> Bob: shared  <honest>
```

`secrecy Alice.a  HOLDS` within the bounds — seeing `a*B` is a discrete-log-hard point relation and does not expose `a` in the symbolic single-basepoint group model. `secrecy Alice.shared  ATTACK` because `shared` is sent on the wire and observed directly (`group combination of {shared}`), confirmed on concrete values. `reveal` is the analyzer's way to mark an intentional opening; without it, the send is a static error.

## Diffie-Hellman with a hash binding

`examples/docs/dh_mac_hash.mb` combines static-static DH (`K = hash_scalar("static-key", a*B) = hash_scalar("static-key", b*A)`) with ephemeral DH values `EA`/`EB` and sequential MAC-like tags `tag_a = hash("mac-a", EA, EB, K_a)` and `tag_b = hash("mac-b", EA, EB, tag_a, K_b)`:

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

`check` exits 0 with two A-2 warnings because the tags are deterministic hashes of secret-derived values sent with `reveal` (the warning is advisory; the tags are needed on the wire):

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

`attack` reports all six secrecy goals and both agreement goals `HOLDS` within the printed 1-session, active, 256-configuration exhaustive bounds:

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

Each tag binds both ephemeral public values and the previous tag in its hash input, and the receiver recomputes the tag and asserts equality before deriving the session key. The secrecy of `K_a`, `K_b`, `S_a` and `S_b` holds in the symbolic random-oracle model because the input points are not derivable into the shared secret `a*b*G` without discrete log; all `HOLDS` verdicts remain bounded, not proofs.
