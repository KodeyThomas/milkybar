# Understanding results

`milkybar attack` prints one `line N: <goal>  <VERDICT>` entry per goal. The verdict is the only thing you should compare against the claim you wanted to make; the indented lines below it are the reason, and the lines starting with `session` are the wire trace.

## Verdicts

| Verdict | Printed meaning | What it does and does not say | Exit |
|---|---|---|---|
| `HOLDS` | No attack found within bounds, or the rewind extractor recovered the witness | **Not a proof.** For secrecy and agreement it means the bounded search enumerated every configuration printed in the bounds note and none broke the goal. For soundness it means the proof's structure passed the extractor's preconditions — the `verify` block constrains the proof, and any Fiat-Shamir challenge binds the commitment and (unless the verifier holds it) the statement — and the two-session rewind extractor then derived the named witness. A weak challenge or a vacuous verifier is `ATTACK` (or `UNKNOWN` when no forger can be built), never `HOLDS`. A change to the threat block, the protocol or the budget can change the result. | 0 unless another goal is `ATTACK` |
| `ATTACK` | A breaking run was found, followed by a summary and a wire trace | The summary names the derivation or the accepting transcript, and the trace lists every wire slot in every session with the attacker option chosen `<honest>`, `<TAMPERED (+1 / +G)>`, `<ATTACKER-CHOSEN value>`, `<ATTACKER-CHOSEN zero/identity>`, or `<REPLAYED from session j>`. Secrecy summaries normally end with `(confirmed against concrete values)`; if the symbolic derivation does not match the concrete run the summary says `(CONCRETE CHECK FAILED)`. | 1 |
| `UNKNOWN` | `no attack found, but the search was sampled: ...` or, for soundness, `the honest run is not accepted by ...; nothing to extract from` | The budget was smaller than the total number of configurations, so the engine sampled `budget` configurations at random and found nothing (or the soundness baseline run did not accept, so there was nothing to rewind). Never treat `UNKNOWN` as `HOLDS`. | 0 unless another goal is `ATTACK` |
| `UNSUPPORTED` | `simulator construction is not implemented yet...` or `trace predicates are not implemented yet...` | `goal zero_knowledge` and `goal never` parse and are reported, but they are not checked on `main`. | 0 unless another goal is `ATTACK` |
| `VACUOUS` | `X is corrupted by the threat model` or `a corrupted role takes part in the goal` | The threat block declares a corrupted role whose participation makes the goal meaningless (secrecy owner; agreement verifier or peer; soundness verifier). The goal was not tested. | 0 unless another goal is `ATTACK` |

`attack` exits 1 if at least one goal is `ATTACK` (and also on a parse error or unreadable file), exits 2 on a validation error or bad `--budget` flag, and exits 0 when every goal is `HOLDS`, `UNKNOWN`, `UNSUPPORTED` or `VACUOUS`. The full decision flow is diagrammed in [How the language works](/how-it-works#f-verdict-flow-holds-attack-unknown-unsupported-vacuous).

## Reading the bounds

Secrecy and agreement `HOLDS` and `UNKNOWN` verdicts carry a bounds note of the form:

```text
2 session(s), active network, 5 input strategies/slot, 8000 configuration(s) (exhaustive)
```

- **session(s)** — the maximum count given in any `sessions Role = N` entry of the `threat` block, or 1 when no threat block or no sessions entry is present. Sessions are sequential replicates of the whole protocol.
- **network** — `active` or `passive` from the threat block (`active` is the default). For a passive network each send slot has only the `Honest` strategy (1 input strategy/slot); for an active network session `i` (counting from 0) has `4 + i` strategies per slot, so the printed per-slot number is `4 + (sessions - 1)`: 4 for one session, 5 for two, and so on.
- **configuration(s)** — the number of configurations actually simulated. Each configuration chooses one input strategy for every send slot in every session, so the full Cartesian product is the product of the per-slot counts over all slots. The default `--budget` is 20000. If the product is at most the budget, the search is `(exhaustive)` and every configuration is enumerated; if it is larger, the engine takes `budget` random configurations instead and the note says `(random sample)`. The loop stops early if every secrecy and agreement goal is already resolved; whenever a bounds note is printed, at least one such goal remained unresolved, so the loop ran all `configs` configurations and the printed count equals the smaller of the full product and the budget. Soundness is checked separately afterwards.
- **Soundness** verdicts never print a bounds note: soundness uses a fixed two-session rewind run, independent of `sessions` and `network`, and is deterministic up to the sampled random values. The extractor runs only after a structural gate accepts the proof: the `verify` block must constrain the proof, and a Fiat-Shamir challenge must bind the commitment and (unless the verifier holds it) the statement. A weak challenge or a vacuous verifier is `ATTACK` (confirmed forgery) or `UNKNOWN` (no forger constructible), never `HOLDS`. Like the rest of the engine, the gate and the extractor are soundness evidence within the model, not a proof.

Raise the budget with `milkybar attack file.mb --budget N` to turn a sampled search exhaustive (or at least give it more samples). A sampled search that finds no attack prints `UNKNOWN`, never `HOLDS`.

Example with a deliberately tiny budget on `examples/docs/weak_fiat_shamir.mb` (its secrecy search has no breaking configuration, so the sampled secrecy result is always `UNKNOWN`):

```text expected command="attack examples/docs/weak_fiat_shamir.mb --budget 5" exit="1"
protocol WeakFiatShamir
  note: the secrecy constant-delivery search hit its budget (5 deliveries); unresolved secrecy goals are reported UNKNOWN rather than HOLDS
  line 31: secrecy Prover.x  UNKNOWN
      no attack found, but the secrecy constant-delivery search hit its budget (5 deliveries): 1 session(s), active network, 4 input strategies/slot, 5 configuration(s) (random sample)
  line 32: soundness Verifier accepts => knows Prover.x  ATTACK
      the Fiat-Shamir challenge does not bind the statement and Verifier does not hold it, so a forger substitutes its own statement and is accepted without knowing Prover.x (confirmed against concrete values)
        session 0 [prove] Prover -> Verifier: X  <ATTACKER-CHOSEN zero/identity>
        session 0 [prove] Prover -> Verifier: R  <ATTACKER-CHOSEN zero/identity>
        session 0 [prove] Prover -> Verifier: s  <ATTACKER-CHOSEN zero/identity>
```

## Unsupported and vacuous goals

`examples/docs/unsupported_goals.mb`:

```milkybar complete
// Goals that parse but are not checked on main: zero_knowledge and never.
protocol UnsupportedGoals {
    role Prover {
        secret x = random(Scalar);
    }

    goal zero_knowledge Prover.x;
    goal never { Prover.x == 0 };
}
```

```text expected command="attack examples/docs/unsupported_goals.mb" exit="0"
protocol UnsupportedGoals
  line 7: zero_knowledge Prover.x  UNSUPPORTED
      simulator construction is not implemented yet; the goal parses but is not checked
  line 8: never { .. }  UNSUPPORTED
      trace predicates are not implemented yet; the goal parses but is not checked
```

`examples/docs/corrupt_goal.mb`:

```milkybar complete
// A corrupted secrecy owner makes the goal vacuous.
protocol CorruptGoal {
    role Alice {
        secret x = random(Scalar);
    }

    goal secrecy Alice.x;

    threat { corrupt Alice; }
}
```

```text expected command="attack examples/docs/corrupt_goal.mb" exit="0"
protocol CorruptGoal
  line 7: secrecy Alice.x  VACUOUS
      Alice is corrupted by the threat model
```

## What the attacker can and cannot do

The attack model is a Dolev-Yao-style active network layered over a symbolic group/random-oracle model, with one concrete twin run for confirmation. On every wire slot (`from -> to: var` in a step, per session) the engine picks one option, and one configuration combines choices for all slots (so several wires can be modified together):

1. `Honest` — deliver the sent value unchanged.
2. `Replay(j)` — deliver the value that the same slot sent in an earlier session `j`.
3. `Chosen` — invent a fresh attacker-known value of the same type: a fresh scalar, a fresh scalar times the generator for a `Point`, or 32 random bytes.
4. `Offset` — add `1` to a scalar, add `G` to a point, or XOR 1 with the first byte of bytes (pushing single byte `1` if the bytes value is empty).
5. `Identity` — send `0` for a scalar, the identity point for a point, or empty bytes.

The attacker also knows every wire value (sent and delivered, because the network is readable), every `public` binding, every value of a `corrupt` role, every value named by `leak`, and every role-level binding when the secrecy goal has `forward`. In the symbolic twin, scalars are polynomials over fresh random atoms, points are polynomials multiplied by `G`, and `hash`/`hash_scalar`/`inv` results are opaque atoms that record their inputs; the attacker's knowledge is closed under linear combinations of known scalars and points, pair products of small scalar bases, and recomputing an opaque hash or `inv` atom when all of its inputs are derivable. A secrecy attack then reports how the target was derived (a linear or group combination of named values, a recomputable hash, or observed on the wire) and checks the same combination against the concrete values. For agreement, every accepting verifier session is matched against peer sessions holding equal concrete values on the goal variables; by default the matching must be injective, and `non_injective` drops that requirement. Soundness reruns the owner with cached nonces, attacker-chosen messages delivered to the owner and every `hash_scalar` call in the owner's session-1 bindings unconditionally replaced by a fresh scalar; it requires only that honest session 0 is accepted and asks whether the witness is derivable from both sessions' wires and public bindings (see the soundness limit below).

It cannot break SHA-256 or discrete log, interleave steps of two sessions, or search arbitrary attacker programs. Every configuration applies one option to every send slot together, so multiple wires can change in the same run; what limits coverage is the option set itself (`Honest`, same-slot `Replay`, independent fresh `Chosen`, `+1`/`+G` `Offset`, zero/identity), not a restriction to one wire at a time — see the search gaps below.

## Known limits

Read these before you trust a result. The first five are the limits stated in `README.md`; the rest are behaviours of the current code that matter in practice.

- **`HOLDS` is not a proof.** It means no attack was found within the bounds printed under it: sessions, attacker strategies and configurations tried. If a search budget cuts the work short, the result is `UNKNOWN`, never `HOLDS`.
- **The model is a generic group plus a random oracle.** It cannot find attacks that break SHA-256 or discrete log.
- **Sessions run one after another.** Interleaving inside a session is not modelled; the simulator runs session 0 to completion and then session 1, and `Replay` can only copy the same slot from an earlier session.
- **`inv` and hashes are opaque.** Identities like `a * inv(a) = 1` are not seen by the symbolic engine (the runtime does evaluate the real inverse, so `run` can pass an assertion the symbolic engine would not simplify).
- **One curve, Ristretto255, with distinct generators.** The first declared `group` is the Ristretto255 basepoint and each further generator is an independent point derived from its declaration by hash-to-group, so `G != H` holds in concrete runs and `G - H` is nonzero symbolically. The derivation search still declines multi-generator protocols because its linear span assumes a single generator, so their agreement and secrecy verdicts come from the per-slot menu alone. There are no signature, encryption, MAC or pairing primitives; only group operations, `hash`, `hash_scalar`, `inv` and `random`.
- **Per-slot options are limited and have gaps.** Every send slot gets one option per configuration and all slots' options are applied together, so multiple wires can change whenever each slot has an option that expresses the change (the Schnorr malleability trace offsets both `R` and `s`). What is missing from the fixed menu is transformations outside the five options: `Offset` on a point only adds `G` (never another public point such as `B`), scalar `Offset` only adds `+1` (never `-1`), and `Chosen` is an independent fresh value rather than a combination of observed or public values. The best-effort derivation search on single-generator linear acceptance conditions finds some of these — such as ElGamal rerandomisation `(C1 + G, C2 + B)` in `examples/docs/elgamal_exchange.mb` — but it is not exhaustive: the Pedersen opening `(x+1, r-1)` in `examples/docs/pedersen_opening.mb` is missed because `r` would need a `-1` scalar offset, and a commit-reveal agreement attack that needs an attacker-computed hash `H(u, v)` together with the matching opening `(u, v)` is not synthesized by the bytes options. A per-slot option also cannot copy an earlier wire value into a different later wire slot (only same-slot replay from an earlier session), and `simulate` does not deliver a send whose nominal sender aborted in that session — protocols relying on cross-wire reflection or replay after an abort can therefore be missed.
- **Soundness gates the extractor on the proof's structure, then rewinds.** A soundness goal first runs a structural gate: the verifier's `verify` block must contain an assertion that actually constrains the proof (an empty block or `assert true` fails), and when the prover derives the challenge with `hash_scalar(...)` the hash must bind the commitment and — unless the verifier learns the statement through `knows` — the statement. When a precondition fails the engine searches for a forger and reports `ATTACK` if a concrete forgery is confirmed, else `UNKNOWN`; it never reports `HOLDS` on a weak challenge or a vacuous verifier. When the gate passes, the extractor reruns the protocol's own prover role over two sessions: owner `random(...)` draws in role blocks are cached, messages delivered to the owner are attacker-chosen in session 1, and every `hash_scalar(...)` call in the owner's session-1 bindings is replaced by a fresh attacker-known scalar, while the verifier's own `hash_scalar` calls and `hash` (Bytes) are not. The extractor requires that honest session 0 is accepted and asks whether the witness is derivable; it does not model an alternative prover strategy, so a protocol whose soundness needs one (an OR-proof's disjunction) is outside it. See [Weak Fiat-Shamir and soundness](/examples/fiat-shamir-limits).
- **OR-proofs are inexpressible.** The goal syntax has only single-owner `soundness Verifier accepts => knows Owner.var`; there is no disjunction (`knows A.x OR knows B.y`) and the extractor only rewinds the declared prover role, so an OR-proof's disjunctive soundness statement cannot be stated or checked.
- **`zero_knowledge` and `never` are parsed only.** They always report `UNSUPPORTED` and are never checked.
- **Static analysis is local dataflow, not a theorem prover.** `check` tracks labels, affine/hash masking and nonce lifecycle across statements; it does not prove cryptographic properties, does not check Fiat-Shamir domain separation, and warns rather than rejects for deterministic hashes of secrets. `verify { ... }` global blocks are evaluated by `run` but ignored by `attack`'s acceptance check.
- **Threat and language limits.** `leak ... after step Name` parses but the step timing is ignored (the leak applies to the whole run). Protocol-scoped `fn` helper macros are Stage S1 only: pure expressions with typed `Scalar`/`Point`/`Bytes`/`Bool` parameters, no `random`/`hash_scalar`/`secret`/`public`/`nonce`/`reveal`/`assert` in bodies, no recursion or capture, no calls in `verify`/`goal never`, expansion capped at depth 32 / 8192 nodes, and expanded `$fn_N` bindings appear in `run --trace`. There are no loops, conditionals, imports or user-defined types, each file is one protocol, integer literals are unsigned 64-bit values mapped to `Scalar`, and `String` values can only be hash tags.
