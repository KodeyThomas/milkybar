# Nonce reuse and masks

Nonces are single-use randomness in Milkybar. Two classic Schnorr-family mistakes are caught both statically and dynamically: reusing one nonce in two responses, and combining masks over the same nonce so the nonce cancels out.

## Nonce reuse leaks the secret key

`examples/goals/bad_nonce_reuse.mb` answers two different challenges `c1`, `c2` using the same nonce `k`: `s1 = k + c1*x` and `s2 = k + c2*x`:

```milkybar complete check-fail
// Intentionally buggy: reuses `nonce k` across two challenges (enables key recovery!)
protocol BadNonceReuse {
    group G = Ristretto255;

    role Prover {
        secret x = random(Scalar);
        public X = x * G;
    }

    role Verifier {
        knows Prover.X;
    }

    step round_one {
        Prover {
            nonce k = random(Scalar);
            let R = k * G;
        }
        Verifier {
            let c1 = random(Scalar);
            let c2 = random(Scalar);
        }
        Prover -> Verifier: R;
        Verifier -> Prover: c1, c2;
    }

    step respond_twice {
        Prover {
            let s1 = k + c1 * x;
            let s2 = k + c2 * x;
        }
        Prover -> Verifier: s1, s2;
    }

    verify Verifier {
        assert s1 * G == R + c1 * X;
        assert s2 * G == R + c2 * X;
    }

    goal secrecy Prover.x;
}
```

`check` rejects it at the second response because nonce `k` is already linearly consumed by a different binding:

```text expected command="check examples/goals/bad_nonce_reuse.mb" exit="1"
error: nonce `k` is already linearly consumed by a different binding (key-recovery risk)
  --> examples/goals/bad_nonce_reuse.mb:32:33
   |
32 |         Prover -> Verifier: s1, s2;
   |                                 ^^

1 error(s), 0 warning(s)
```

`attack` (which still runs and prints a note about the static error) confirms the key-recovery attack against the concrete Ristretto255 values:

```text expected command="attack examples/goals/bad_nonce_reuse.mb" exit="1"
protocol BadNonceReuse
  note: the static analyzer reports 1 error(s); run `milkybar check` for details
  line 40: secrecy Prover.x  ATTACK
      adversary derives Prover.x: linear combination of {s1, s2} (confirmed against concrete values)
        session 0 [round_one] Prover -> Verifier: R  <honest>
        session 0 [round_one] Verifier -> Prover: c1  <honest>
        session 0 [round_one] Verifier -> Prover: c2  <honest>
        session 0 [respond_twice] Prover -> Verifier: s1  <honest>
        session 0 [respond_twice] Prover -> Verifier: s2  <honest>
```

The summary `adversary derives Prover.x: linear combination of {s1, s2}` is the linear elimination `x = (s1 - s2) / (c1 - c2)` applied to the observed responses; the concrete twin confirms the recovered combination equals the real secret scalar. The trace shows all five wire values observed by the attacker, all marked `<honest>` because no tampering is needed.

## Masks that cancel

`examples/goals/bad_mask_cancel.mb` builds two masked values from one nonce `k` and sends their difference `leaked = m1 - m2`:

```milkybar complete check-fail
// Intentionally buggy: cancellation attack — m1 - m2 over the same nonce cancels k
protocol BadMaskCancel {
    group G = Ristretto255;

    role Alice {
        secret x = random(Scalar);
    }

    role Bob {}

    step leak {
        Alice {
            nonce k = random(Scalar);
            let m1 = k + x;
            let m2 = k + 0;
            let leaked = m1 - m2;
        }
        Alice -> Bob: leaked;
    }

    goal secrecy Alice.x;
}
```

`m1 = k + x` and `m2 = k + 0` each look masked in isolation, but `m1 - m2` cancels `x`'s mask and leaves `x` itself. The analyzer tracks the affine coefficient of `k`: it cancels to zero in `leaked`, so `leaked` is treated as a secret and cannot be sent without `reveal`:

```text expected command="check examples/goals/bad_mask_cancel.mb" exit="1"
error: secret `leaked` cannot be sent without `reveal`
  --> examples/goals/bad_mask_cancel.mb:18:23
   |
18 |         Alice -> Bob: leaked;
   |                       ^^^^^^

1 error(s), 0 warning(s)
```

`attack` demonstrates the leak on concrete values:

```text expected command="attack examples/goals/bad_mask_cancel.mb" exit="1"
protocol BadMaskCancel
  note: the static analyzer reports 1 error(s); run `milkybar check` for details
  line 21: secrecy Alice.x  ATTACK
      adversary derives Alice.x: linear combination of {leaked} (confirmed against concrete values)
        session 0 [leak] Alice -> Bob: leaked  <honest>
```

`adversary derives Alice.x: linear combination of {leaked}` uses a single observed value because `leaked` is exactly `x` in the run. Together, these two examples show the two static hygiene rules: a nonce may linearly mask at most one sent binding, and only a single nonce with coefficient `±1` around a secret counts as masking.
