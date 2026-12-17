# Reading an ATTACK transcript

This page walks through what `milkybar attack` prints. The output always starts with `protocol <Name>`, followed by optional `note:` lines, then one result block per goal, indented by two spaces.

## Anatomy of a result

Take the nonce-reuse example (`examples/goals/bad_nonce_reuse.mb`, shown in full on [Nonce reuse and masks](/examples/nonce-reuse)):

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

Reading it line by line:

- `protocol BadNonceReuse` is the protocol name from the source.
- ``note: the static analyzer reports 1 error(s); run `milkybar check` for details`` appears because `check` rejects this file. `attack` still runs: it counts static errors as a note, then searches the protocol anyway. A protocol can have zero static errors and still be attacked (see Schnorr agreement), or have static errors and hold some goals (`secrecy Alice.a` in the ECDH leak example).
- `line 40: secrecy Prover.x  ATTACK` is the goal declaration from the source (`line 40` is its line number), the normalized goal text, and the verdict. Every goal gets one of these blocks; the exit status is 1 if any block says `ATTACK`.
- The six-space-indented line under the verdict is the **summary**: here `adversary derives Prover.x: linear combination of {s1, s2}` names the observed inputs used in the derivation, and `(confirmed against concrete values)` means the same linear combination was evaluated on the real Ristretto255 values and equals the target. If a symbolic derivation disagreed with the concrete run, the summary would say `(CONCRETE CHECK FAILED)` instead.
- The eight-space-indented lines are the **wire trace**, one line per send slot in every simulated session: `session <i> [<step>] <from> -> <to>: <var>[(reveal)]  <option>`. Here all five observed values are `<honest>`, meaning the attacker did not need to modify any wire; the two responses `s1`, `s2` alone determine `x` because they reuse the same nonce.
- Option labels tell you what the attacker did on that slot: `<honest>` delivered the sent value unchanged; `<TAMPERED (+1 / +G)>` applied the `Offset` option (add 1 for a scalar, add `G` for a point, XOR 1 with the first byte for bytes or push single byte `1` if empty); `<ATTACKER-CHOSEN value>` invented a fresh scalar/point/bytes; `<ATTACKER-CHOSEN zero/identity>` sent zero/identity/empty bytes; `<REPLAYED from session j>` copied the same slot's sent value from earlier session `j`. `(reveal)` marks a send that used the `reveal` keyword; it only affects the analyzer, not the attacker's visibility.
- `HOLDS` and `UNKNOWN` blocks have the bounds line instead of a trace, for example `no attack found within bounds: 2 session(s), active network, 5 input strategies/slot, 8000 configuration(s) (exhaustive)`. `UNKNOWN` says the configuration count was a random sample; `HOLDS` says it was exhaustive. Soundness blocks show the extractor message instead of bounds.

## Agreement transcripts

Agreement failures print the offending concrete tuple in the summary, so you can see which values the verifier accepted and why no peer session matched. `examples/goals/unbound_echo.mb` has Bob verify `m == m`, which accepts any message:

```milkybar complete
// The verifier accepts any message, so nothing ties its view to the sender's.
protocol Echo {
    role Alice {
        let m = random(Scalar);
    }

    role Bob {}

    step send {
        Alice -> Bob: m;
    }

    verify Bob {
        assert m == m;
    }

    goal agreement Bob accepts with Alice on { m };
}
```

`check` accepts it; `attack` reports:

```text expected command="attack examples/goals/unbound_echo.mb" exit="1"
protocol Echo
  line 17: agreement Bob accepts with Alice on {m}  ATTACK
      Bob (session 0) accepted with {m = Scalar(<hex>)} but no Alice session ran with those values; a derivation search independently confirmed a forgery for the same goal: m' = m + 1
        attacker derivation: m' = m + 1
        session 0 [send] Alice -> Bob: m  <ATTACKER-CHOSEN value>
```

The summary `Bob (session 0) accepted with {m = Scalar(...)} but no Alice session ran with those values` points at the single value Bob accepted; the trace line `session 0 [send] Alice -> Bob: m  <ATTACKER-CHOSEN value>` shows the attacker replaced Alice's message with a fresh scalar of its own choosing. The verifier's assertion `m == m` is true for the attacker's value, and no Alice session ever held it, so agreement fails. Compare `examples/goals/schnorr.mb`, where the summary includes the full tuple `{X, R, c, s}` and the trace marks the two `<TAMPERED (+1 / +G)>` slots: that is the same acceptance-without-matching-peer pattern, caused by transcript malleability rather than an unbound assertion.

## At a glance

| Output | Meaning |
|---|---|
| `protocol Name` | Protocol under test |
| `note: the static analyzer reports N error(s)...` | `check` found static errors; `attack` ran anyway |
| `note: no goals declared...` | Nothing to check; add `goal ...;` |
| `line N: <goal>  HOLDS` | Exhaustive bounded search found no attack (or, for soundness, both sessions accepted, challenges differ, nonce shared and the extractor recovered the witness); not a proof |
| `line N: <goal>  UNKNOWN` | Sampled search found nothing, or a soundness rewind fact was not established (second session not accepted, challenges not shown to differ, or response nonce not shown to be shared); not a proof |
| `line N: <goal>  ATTACK` | Breaking run found; summary + wire trace; process exits 1 |
| `line N: <goal>  VACUOUS` | Goal involves a corrupted role; not tested; exits 0 if no ATTACK |
| `line N: <goal>  UNSUPPORTED` | Parsed-only goal (`zero_knowledge`, `never`); not tested; exits 0 if no ATTACK |
| `session s [step] A -> B: var  <option>` | What was delivered on that wire slot in that session |
