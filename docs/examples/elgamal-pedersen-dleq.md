# ElGamal, Pedersen, DLEQ

These three examples use group arithmetic built from `Scalar`, `Point`, `*`, `+` and `-`. Remember that every declared `group` generator aliases the same Ristretto255 basepoint in concrete runs, so `group G` and `group H` below produce `H == G` at runtime and `1 * G` symbolically; the analyzer still checks the protocols as written.

## ElGamal exchange

`examples/docs/elgamal_exchange.mb` encrypts `M = m*G` under Bob's public key `B = b*G`: Alice sends `C1 = r*G` and `C2 = M + r*B`, and Bob decrypts `M_dec = C2 - b*C1` and asserts `M_dec == M`:

```milkybar complete
// ElGamal-style encryption of M = m*G under Bob's public key B = b*G.
// Adapted from examples/corpus/elgamal_exchange.mb; protocol body unchanged.
// Engine note: agreement reads HOLDS because point Offset only adds G (not B) and
// Chosen gives an independent fresh point, so (C1 + G, C2 + B) is never formed.
protocol ElGamalExchange {
    group G = Ristretto255;

    role Alice {
        secret m = random(Scalar);
        public M = m * G;
        let r = random(Scalar);
        knows Bob.B;
    }

    role Bob {
        secret b = random(Scalar);
        public B = b * G;
        knows Alice.M;
    }

    step encrypt {
        Alice {
            let C1 = r * G;
            let C2 = M + r * B;
        }
        Alice -> Bob: C1, C2;
    }

    step decrypt {
        Bob {
            let M_dec = C2 - b * C1;
        }
    }

    verify Bob {
        assert M_dec == M;
    }

    threat { sessions Alice = 1, Bob = 1; network active; }

    goal secrecy Alice.m;
    goal secrecy Alice.r;
    goal secrecy Bob.b;
    goal agreement Bob accepts with Alice on { M, C1, C2 };
}
```

`check` accepts it. `attack` reports all secrecy goals `HOLDS` and — importantly — agreement `HOLDS` as well:

```text expected command="attack examples/docs/elgamal_exchange.mb" exit="0"
protocol ElGamalExchange
  line 41: secrecy Alice.m  HOLDS
      no attack found within bounds: 1 session(s), active network, 4 input strategies/slot, 16 configuration(s) (exhaustive)
  line 42: secrecy Alice.r  HOLDS
      no attack found within bounds: 1 session(s), active network, 4 input strategies/slot, 16 configuration(s) (exhaustive)
  line 43: secrecy Bob.b  HOLDS
      no attack found within bounds: 1 session(s), active network, 4 input strategies/slot, 16 configuration(s) (exhaustive)
  line 44: agreement Bob accepts with Alice on {M, C1, C2}  HOLDS
      no attack found within bounds: 1 session(s), active network, 4 input strategies/slot, 16 configuration(s) (exhaustive)
```

**This agreement `HOLDS` is a known engine limit, not a security guarantee.** ElGamal ciphertexts are rerandomisable: an active attacker can replace `C1` with `C1 + G` and `C2` with `C2 + B` (both group combinations of values it has seen or that are public), and Bob then computes `(C2 + B) - b*(C1 + G) = C2 - b*C1 + B - b*G = M`, so he accepts values that differ from Alice's session. The engine applies one option to every wire slot together in each run, so it can change several messages at once; the gap is the point option set. `Offset` adds only `G` (so it can form `C1 + G` but not `C2 + B`), `Identity` sends the identity point (not `M`), and `Chosen` invents an independent fresh point rather than `C2 + B` or `M`, so neither `(C1 + G, C2 + B)` nor the simpler `(C1' = 0, C2' = M)` is ever delivered. See [Known limits](/results#known-limits) and the source header.

## Pedersen hiding

`examples/docs/pedersen_hiding.mb` forms `C = x*G + r*H` and sends only the commitment point:

```milkybar complete
// Pedersen commitment C = x*G + r*H; both witnesses stay secret.
// Adapted from examples/corpus/pedersen_hiding.mb; protocol body unchanged.
// Note: Milkybar maps both declared generators G and H to the same Ristretto255
// basepoint, so concretely H == G.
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

`check` accepts it and `attack` reports both witnesses secret:

```text expected command="attack examples/docs/pedersen_hiding.mb" exit="0"
protocol PedersenHiding
  line 21: secrecy Alice.x  HOLDS
      no attack found within bounds: 1 session(s), active network, 4 input strategies/slot, 4 configuration(s) (exhaustive)
  line 22: secrecy Alice.r  HOLDS
      no attack found within bounds: 1 session(s), active network, 4 input strategies/slot, 4 configuration(s) (exhaustive)
```

`secrecy Alice.x` and `secrecy Alice.r` are `HOLDS` in the symbolic generic-group model; the wire only carries `C`. In concrete runs `H` is mapped to the same basepoint as `G`, so a real Pedersen binding proof over independent generators is not exercised by `run` or `attack`; hiding of the scalar witnesses is still what the secrecy check asks.

## Pedersen opening

`examples/docs/pedersen_opening.mb` adds `knows Alice.C` for Bob, reveals the opening `x, r`, and has Bob verify `C == x*G + r*H`:

```milkybar complete
// Pedersen commitment opening: Alice reveals x and r, Bob checks C == x*G + r*H.
// Adapted from examples/corpus/pedersen_opening.mb; protocol body unchanged.
// Note: Milkybar maps both declared generators G and H to the same Ristretto255
// basepoint at runtime.
// Expected milkybar: check accepts; secrecy ATTACK, secrecy ATTACK, agreement HOLDS.
protocol PedersenOpening {
    group G = Ristretto255;
    group H = Ristretto255;

    role Alice {
        secret x = random(Scalar);
        nonce r = random(Scalar);
        public C = x * G + r * H;
    }

    role Bob {
        knows Alice.C;
    }

    step open {
        reveal Alice -> Bob: x, r;
    }

    verify Bob {
        assert C == x * G + r * H;
    }

    goal secrecy Alice.x;
    goal secrecy Alice.r;
    goal agreement Bob accepts with Alice on { C, x, r };
}
```

`check` accepts it. `attack` reports both secrecy goals `ATTACK` because the opening reveals both witnesses, while agreement `HOLDS` in the per-wire search:

```text expected command="attack examples/docs/pedersen_opening.mb" exit="1"
protocol PedersenOpening
  line 28: secrecy Alice.x  ATTACK
      adversary derives Alice.x: linear combination of {x} (confirmed against concrete values)
        session 0 [open] Alice -> Bob: x (reveal)  <honest>
        session 0 [open] Alice -> Bob: r (reveal)  <honest>
  line 29: secrecy Alice.r  ATTACK
      adversary derives Alice.r: linear combination of {r} (confirmed against concrete values)
        session 0 [open] Alice -> Bob: x (reveal)  <honest>
        session 0 [open] Alice -> Bob: r (reveal)  <honest>
  line 30: agreement Bob accepts with Alice on {C, x, r}  HOLDS
      no attack found within bounds: 1 session(s), active network, 4 input strategies/slot, 16 configuration(s) (exhaustive)
```

The agreement `HOLDS` verdict is bounded by the same generator-aliasing and option-set limits: because `G` and `H` alias the same basepoint in concrete runs, the alternative opening `(x+1, r-1)` would also satisfy `C == x*G + r*H`. The engine can change both `x` and `r` in one configuration, but scalar `Offset` only adds `+1` (there is no `-1` offset), `Identity` sends `0`, and `Chosen` picks independent fresh scalars, so `(x+1, r-1)` is never formed. Treat the agreement result as "no break found within 1 session, active network, 16 exhaustive configurations", not as a proof of binding.

## Chaum-Pedersen DLEQ

`examples/docs/chaum_pedersen.mb` proves that `X = x*G` and `Y = x*H` share the same secret `x` without revealing it. The prover sends `R1 = k*G`, `R2 = k*H`, receives challenge `c`, sends `s = k + c*x`, and the verifier checks both `s*G == R1 + c*X` and `s*H == R2 + c*Y`:

```milkybar complete
// Chaum-Pedersen DLEQ proof: proves X = x*G and Y = x*H share the same secret x.
// Adapted from examples/corpus/chaum_pedersen.mb; protocol body unchanged.
// Note: Milkybar maps both declared generators G and H to the same Ristretto255
// basepoint, so concretely X == Y and R1 == R2.
// Expected milkybar: check accepts; secrecy HOLDS, soundness HOLDS, agreement ATTACK.
protocol ChaumPedersen {
    group G = Ristretto255;
    group H = Ristretto255;

    role Prover {
        secret x = random(Scalar);
        public X = x * G;
        public Y = x * H;
    }

    role Verifier {
        knows Prover.X;
        knows Prover.Y;
    }

    step commit {
        Prover {
            nonce k = random(Scalar);
            let R1 = k * G;
            let R2 = k * H;
        }
        Prover -> Verifier: R1, R2;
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
        assert s * G == R1 + c * X;
        assert s * H == R2 + c * Y;
    }

    threat { sessions Prover = 1, Verifier = 1; network active; }

    goal secrecy Prover.x;
    goal soundness Verifier accepts => knows Prover.x;
    goal agreement Verifier accepts with Prover on { X, Y, R1, R2, c, s };
}
```

`check` accepts it. `attack` reports secrecy `HOLDS` (bounded search), soundness `HOLDS` (rewind check) and agreement `ATTACK`:

```text expected command="attack examples/docs/chaum_pedersen.mb" exit="1"
protocol ChaumPedersen
  line 51: secrecy Prover.x  HOLDS
      no attack found within bounds: 1 session(s), active network, 4 input strategies/slot, 256 configuration(s) (exhaustive)
  line 52: soundness Verifier accepts => knows Prover.x  HOLDS
      rewinding extractor recovers Prover.x: linear combination of {s, s} (confirmed against concrete values)
  line 53: agreement Verifier accepts with Prover on {X, Y, R1, R2, c, s}  ATTACK
      Verifier (session 0) accepted with {X = Point(2a55e3afcacb63c9141cfc609b3812781284cb443cd15f1088ab9504c21bd646), Y = Point(2a55e3afcacb63c9141cfc609b3812781284cb443cd15f1088ab9504c21bd646), R1 = Point(7e748d938d314791086718ca22e22221fabf45e30bb7219ce1ab5bccf02e4b74), R2 = Point(7e748d938d314791086718ca22e22221fabf45e30bb7219ce1ab5bccf02e4b74), c = Scalar(a453d307a86e00378d2e3b7f62c11192c65f5edb4eae6d11821c9f988b6a3605), s = Scalar(faab2294f19bb22a21001b202130b7b416f38659ec4c97686481ef0dabef3409)} but no Prover session ran with those values
        session 0 [commit] Prover -> Verifier: R1  <TAMPERED (+1 / +G)>
        session 0 [commit] Prover -> Verifier: R2  <TAMPERED (+1 / +G)>
        session 0 [challenge] Verifier -> Prover: c  <honest>
        session 0 [respond] Prover -> Verifier: s  <TAMPERED (+1 / +G)>
```

The rewind extractor recovers `x` from the two responses (`linear combination of {s, s}`), so soundness `HOLDS`. Agreement fails on transcript malleability: tampering `R1` to `R1 + G`, `R2` to `R2 + H` (the engine uses `+G` for each; with aliased generators this is the same offset) and `s` to `s + 1` keeps both verification equations true, so the verifier accepts a tuple no prover session produced. The printed trace shows `X` and `Y` with the same concrete point value (as do `R1` and `R2`), illustrating the generator-aliasing limit directly.
