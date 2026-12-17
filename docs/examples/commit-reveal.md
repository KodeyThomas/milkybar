# Commit-reveal

A commit-reveal scheme hashes a secret choice with a blinding nonce, publishes the commitment, and later opens it by revealing the opening values so the verifier can recompute the hash.

## Commit-reveal with explicit reveal

`examples/goals/commit_reveal.mb` uses `nonce blind` so the analyzer recognises `hash("commit-v1", choice, blind)` as a Hash-Masked value that can be sent without `reveal`:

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

`check` accepts it, and `run` prints the three wire messages with the opening marked `reveal` and Bob's verification passing:

```text expected command="run examples/goals/commit_reveal.mb" exit="0"
protocol CommitReveal
  [commit] Alice -> Bob send commitment: Bytes(e2d5082538c92f54ae85c92a9f64f106f051d1a821c5303e4b387e992b840f7c)
  [open] Alice -> Bob reveal choice: Scalar(1c600e80d34e9738cfe968d65f918af9d7df7ad60d433002ed3609b61a5ff604)
  [open] Alice -> Bob reveal blind: Scalar(8675a4c071cd66931cf856d304ca018d466960064017542c2e223f2b013ee507)
  verify Bob line 22: PASS
```

The secrecy goal is `ATTACK` — not because the hash is weak, but because the `open` step is an explicit `reveal` of `choice` (and `blind`):

```text expected command="attack examples/goals/commit_reveal.mb" exit="1"
protocol CommitReveal
  line 25: secrecy Alice.choice  ATTACK
      adversary derives Alice.choice: linear combination of {choice} (confirmed against concrete values)
        session 0 [commit] Alice -> Bob: commitment  <honest>
        session 0 [open] Alice -> Bob: choice (reveal)  <honest>
        session 0 [open] Alice -> Bob: blind (reveal)  <honest>
```

The trace shows both `choice (reveal)` and `blind (reveal)` on the wire, and the summary says `adversary derives Alice.choice: linear combination of {choice} (confirmed against concrete values)`. Commit-reveal gives *binding and hiding before opening*; once opened, the choice is public by design, so a secrecy goal over the opened value can only fail.

## Hiding without opening

If the salt is never revealed, the commitment hides the choice in the model. `examples/docs/trap_salted_commit.mb` commits to `hash("trap-commit", choice, salt)` and keeps both values:

```milkybar complete
// Salted hash commitment: H("trap-commit", choice, salt) hides choice because
// salt is a fresh nonce that is never revealed.
// Adapted from examples/corpus/trap_salted_commit.mb; protocol body unchanged.
protocol TrapSaltedCommit {
    role Alice {
        secret choice = random(Scalar);
        nonce salt = random(Scalar);
    }

    role Bob {}

    step commit {
        Alice {
            let com = hash("trap-commit", choice, salt);
        }
        Alice -> Bob: com;
    }

    goal secrecy Alice.choice;
    goal secrecy Alice.salt;
}
```

`check` accepts it and `attack` reports both secrecy goals `HOLDS`:

```text expected command="attack examples/docs/trap_salted_commit.mb" exit="0"
protocol TrapSaltedCommit
  line 19: secrecy Alice.choice  HOLDS
      no attack found within bounds: 1 session(s), active network, 4 input strategies/slot, 4 configuration(s) (exhaustive)
  line 20: secrecy Alice.salt  HOLDS
      no attack found within bounds: 1 session(s), active network, 4 input strategies/slot, 4 configuration(s) (exhaustive)
```

The direct `nonce salt` argument in `hash` is what makes the commitment Hash-Masked in `check`; without that nonce, sending `hash("...", choice)` is rejected without `reveal` and triggers the A-2 dictionary/brute-force warning.
