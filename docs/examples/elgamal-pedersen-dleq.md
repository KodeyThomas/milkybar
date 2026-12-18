# ElGamal, Pedersen, DLEQ

These three examples use group arithmetic built from `Scalar`, `Point`, `*`, `+` and `-`. The first declared `group` is the Ristretto255 basepoint and each further generator is an independent point derived from its declaration, so `group G` and `group H` below are genuinely distinct (`H != G`) both in concrete runs and symbolically.

## ElGamal exchange

`examples/docs/elgamal_exchange.mb` encrypts `M = m*G` under Bob's public key `B = b*G`: Alice sends `C1 = r*G` and `C2 = M + r*B`, and Bob decrypts `M_dec = C2 - b*C1` and asserts `M_dec == M`:

```milkybar complete
// ElGamal-style encryption of M = m*G under Bob's public key B = b*G.
// Adapted from examples/corpus/elgamal_exchange.mb; protocol body unchanged.
// The derivation search finds the rerandomisation attack:
// C1' = C1 + G and C2' = C2 + Bob.B.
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

`check` accepts it. `attack` reports all secrecy goals `HOLDS` and finds the agreement `ATTACK` by rerandomisation:

```text expected command="attack examples/docs/elgamal_exchange.mb" exit="1"
protocol ElGamalExchange
  line 41: secrecy Alice.m  HOLDS
      no attack found within bounds: 1 session(s), active network, 4 input strategies/slot, 16 configuration(s) (exhaustive), plus constant-delivery strategies for secrecy tried one slot at a time (constants from small integers, unit fractions and up to 16 protocol literals)
  line 42: secrecy Alice.r  HOLDS
      no attack found within bounds: 1 session(s), active network, 4 input strategies/slot, 16 configuration(s) (exhaustive), plus constant-delivery strategies for secrecy tried one slot at a time (constants from small integers, unit fractions and up to 16 protocol literals)
  line 43: secrecy Bob.b  HOLDS
      no attack found within bounds: 1 session(s), active network, 4 input strategies/slot, 16 configuration(s) (exhaustive), plus constant-delivery strategies for secrecy tried one slot at a time (constants from small integers, unit fractions and up to 16 protocol literals)
  line 44: agreement Bob accepts with Alice on {M, C1, C2}  ATTACK
      Bob (session 0) accepted with {M = Point(<hex>), C1 = Point(<hex>), C2 = Point(<hex>)} but no Alice session ran with those values
        attacker derivation: C1' = C1 + G
        attacker derivation: C2' = C2 + Bob.B
        session 0 [encrypt] Alice -> Bob: C1  <DERIVED C1' = C1 + G>
        session 0 [encrypt] Alice -> Bob: C2  <DERIVED C2' = C2 + Bob.B>
```

The agreement `ATTACK` is the textbook ElGamal rerandomisation: the derivation search rewrites `C1` as `C1 + G` and `C2` as `C2 + Bob.B`, so Bob computes `(C2 + Bob.B) - b*(C1 + G) = C2 - b*C1 + Bob.B - b*G = M` and accepts values that differ from Alice's session. The concrete run confirms the same group combination, and the trace marks both wires as `<DERIVED ...>`. The fixed per-slot menu options alone still miss this transformation (`Offset` only adds `G`, never another public point such as `B`, and `Chosen` is independent), so the best-effort derivation search is what finds it. See [Known limits](/results#known-limits).

## Pedersen hiding

`examples/docs/pedersen_hiding.mb` forms `C = x*G + r*H` and sends only the commitment point:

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

`check` accepts it and `attack` reports both witnesses secret:

```text expected command="attack examples/docs/pedersen_hiding.mb" exit="0"
protocol PedersenHiding
  line 21: secrecy Alice.x  HOLDS
      no attack found within bounds: 1 session(s), active network, 4 input strategies/slot, 4 configuration(s) (exhaustive)
  line 22: secrecy Alice.r  HOLDS
      no attack found within bounds: 1 session(s), active network, 4 input strategies/slot, 4 configuration(s) (exhaustive)
```

`secrecy Alice.x` and `secrecy Alice.r` are `HOLDS`; the wire only carries `C`. `group G` is the Ristretto255 basepoint and `group H` an independent derived point, so the two-generator commitment is exercised with distinct generators in both `run` and `attack`; hiding of the scalar witnesses is what the secrecy check asks.

## Pedersen opening

`examples/docs/pedersen_opening.mb` adds `knows Alice.C` for Bob, reveals the opening `x, r`, and has Bob verify `C == x*G + r*H`:

```milkybar complete
// Pedersen commitment opening: Alice reveals x and r, Bob checks C == x*G + r*H.
// Adapted from examples/corpus/pedersen_opening.mb; protocol body unchanged.
// Note: the first declared group is the Ristretto255 basepoint and the second is an
// independent derived point, so at runtime H != G.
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
  note: derivation search not applied for `agreement Bob accepts with Alice on {C, x, r}`: the protocol declares multiple generators (2); they are not distinguished by the single-basepoint symbolic model
  line 28: secrecy Alice.x  ATTACK
      adversary derives Alice.x: linear combination of {x} (confirmed against concrete values)
        session 0 [open] Alice -> Bob: x (reveal)  <honest>
        session 0 [open] Alice -> Bob: r (reveal)  <honest>
  line 29: secrecy Alice.r  ATTACK
      adversary derives Alice.r: linear combination of {r} (confirmed against concrete values)
        session 0 [open] Alice -> Bob: x (reveal)  <honest>
        session 0 [open] Alice -> Bob: r (reveal)  <honest>
  line 30: agreement Bob accepts with Alice on {C, x, r}  UNKNOWN
      no attack found, but the derivation search does not cover this protocol (the protocol declares multiple generators (2); they are not distinguished by the single-basepoint symbolic model) and the per-slot menu cannot synthesise an attacker-computed delivery: 1 session(s), active network, 4 input strategies/slot, 16 configuration(s) (exhaustive)
```

The agreement `HOLDS` verdict is bounded by the option-set limits: the alternative opening `(x+1, r-1)` would also satisfy `C == x*G + r*H`. The engine can change both `x` and `r` in one configuration, but scalar `Offset` only adds `+1` (there is no `-1` offset), `Identity` sends `0`, and `Chosen` picks independent fresh scalars, so `(x+1, r-1)` is never formed. Treat the agreement result as "no break found within 1 session, active network, 16 exhaustive configurations", not as a proof of binding.

## Chaum-Pedersen DLEQ

`examples/docs/chaum_pedersen.mb` proves that `X = x*G` and `Y = x*H` share the same secret `x` without revealing it. The prover sends `R1 = k*G`, `R2 = k*H`, receives challenge `c`, sends `s = k + c*x`, and the verifier checks both `s*G == R1 + c*X` and `s*H == R2 + c*Y`:

```milkybar complete
// Chaum-Pedersen DLEQ proof: proves X = x*G and Y = x*H share the same secret x.
// Adapted from examples/corpus/chaum_pedersen.mb; protocol body unchanged.
// Note: the first declared group is the Ristretto255 basepoint and the second is an
// independent derived point, so X and Y (and R1 and R2) are distinct concrete points.
// Expected milkybar: check accepts; secrecy HOLDS, soundness UNKNOWN, agreement ATTACK.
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

`check` accepts it. `attack` reports secrecy `HOLDS` (bounded search), soundness `UNKNOWN` (the rewind check does not establish a second accepting transcript) and agreement `ATTACK`:

```text expected command="attack examples/docs/chaum_pedersen.mb" exit="1"
protocol ChaumPedersen
  note: derivation search not applied for `agreement Verifier accepts with Prover on {X, Y, R1, R2, c, s}`: the protocol declares multiple generators (2); they are not distinguished by the single-basepoint symbolic model
  line 51: secrecy Prover.x  HOLDS
      no attack found within bounds: 1 session(s), active network, 4 input strategies/slot, 256 configuration(s) (exhaustive)
  line 52: soundness Verifier accepts => knows Prover.x  UNKNOWN
      soundness declined: the attacker-programmed session is not accepted by Verifier, so there is no second accepting transcript
  line 53: agreement Verifier accepts with Prover on {X, Y, R1, R2, c, s}  ATTACK
      Verifier (session 0) accepted with {X = Point(0e27c6ac0cc6939fba001d63fca04c1bf75aeafaa92786e302a78775bb001370), Y = Point(3eee420fa7c97a45d76b2d46f40f7498198b416454e8cacf53345d18fc16944d), R1 = Point(0eba0e35cd3029644f902aa2f50d82f9e886d6b570bcc8d2c639de85f69e5540), R2 = Point(30b073c7fa59720e10c517043e6816eb6590df726ad3d03bec566b2a8bb32319), c = Scalar(605e6fce960dfd2c8de807881b8e22f16250469648e93f4056a12beca53a720e), s = Scalar(d3e4d355038dcd68d97fd950593075e624930c5a38bc44d11a6696457499ce06)} but no Prover session ran with those values
        session 0 [commit] Prover -> Verifier: R1  <TAMPERED (+1 / +G)>
        session 0 [commit] Prover -> Verifier: R2  <TAMPERED (+1 / +G)>
        session 0 [challenge] Verifier -> Prover: c  <honest>
        session 0 [respond] Prover -> Verifier: s  <TAMPERED (+1 / +G)>
```

The rewind extractor would recover `x` from the two responses (`linear combination of {s, s}`), but the rewind model does not accept its second session, so soundness is `UNKNOWN` rather than `HOLDS`. Agreement fails on transcript malleability: tampering `R1` to `R1 + G`, `R2` to `R2 + H` (the engine adds the generator each value is expressed over) and `s` to `s + 1` keeps both verification equations true, so the verifier accepts a tuple no prover session produced.
