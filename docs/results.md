# Understanding results

`milkybar attack` prints one `line N: <goal>  <VERDICT>` entry per goal. Compare the verdict with the claim you want to make. The indented lines give the reason, and lines starting with `session` are the wire trace.

## Verdicts

| Verdict | Printed meaning | What it does and does not say | Exit |
|---|---|---|---|
| `HOLDS` | No attack found within bounds, or the rewind extractor recovered the witness | **Not a proof.** For secrecy and agreement it means the bounded search enumerated every configuration printed in the bounds note and none broke the goal. For soundness it means the proof's structure passed the extractor's preconditions — the `verify` block constrains the proof, and any Fiat-Shamir challenge binds the commitment and (unless the verifier holds it) the statement — both rewind sessions were accepted by the verifier with different challenges and a shared response nonce, and the two-session rewind extractor then derived the named witness. The current rewind model does not produce an accepting second session, so gate-pass soundness goals report `UNKNOWN`. A weak challenge or a vacuous verifier is `ATTACK` (or `UNKNOWN` when no forger can be built), never `HOLDS`. A change to the threat block, the protocol or the budget can change the result. | 0 unless another goal is `ATTACK` |
| `ATTACK` | A breaking run was found, followed by a summary and a wire trace | The summary names the derivation or the accepting transcript, and the trace lists every wire slot in every session with the attacker option chosen `<honest>`, `<TAMPERED (+1 / +G)>`, `<ATTACKER-CHOSEN value>`, `<ATTACKER-CHOSEN zero/identity>`, or `<REPLAYED from session j>`. Secrecy summaries normally end with `(confirmed against concrete values)`; if the symbolic derivation does not match the concrete run the summary says `(CONCRETE CHECK FAILED)`. | 1 |
| `UNKNOWN` | `no attack found, but the search was sampled: ...`; `no attack found, but the search does not cover this goal: ...`; a constant-delivery or closure note; or, for soundness, `soundness declined: the attacker-programmed session is not accepted by ...` or `the honest run is not accepted by ...; nothing to extract from` | The configuration search sampled because the budget was below the full space; an agreement tuple contains a wire copy or a wire-computable hash tag or inverse that the delivery menu cannot cover; a per-goal work-budget or closure cap cut a goal short; the secrecy constant-delivery pass hit its cap; or a soundness rewind fact was missing: the second session was not accepted by the verifier, the two challenges were not shown to differ, or the response's nonce was not shown to be the one the second session replayed. None of these is evidence of absence. Never treat `UNKNOWN` as `HOLDS`. | 0 unless another goal is `ATTACK` |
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
- **Soundness** verdicts never print a bounds note: soundness uses a fixed two-session rewind run, independent of `sessions` and `network`, and is deterministic up to the sampled random values. The extractor runs only after a structural gate accepts the proof: the `verify` block must constrain the proof, and a Fiat-Shamir challenge must bind the commitment and (unless the verifier holds it) the statement. A weak challenge or a vacuous verifier is `ATTACK` (confirmed forgery) or `UNKNOWN` (no forger constructible), never `HOLDS`. After the gate, `HOLDS` additionally requires three facts of the rewind run to hold — both sessions accepted by the verifier, the two challenges different, and the response's nonce the one the second session replayed — and the current rewind model does not accept its second session, so gate-pass soundness goals report `UNKNOWN`. Like the rest of the engine, the gate and the extractor are soundness evidence within the model, not a proof.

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

The attack model is a Dolev-Yao-style active network over a symbolic prime-order group and random oracle, with one concrete twin run for confirmation. On `main` that model is fixed to Ristretto255 and SHA-256; user primitives and model-relative verdicts are design only ([Execution layer](/execution-layer)).

Each wire slot is one `from -> to: var` send in a step, per session. One configuration picks one option for every slot, so several wires can be changed in the same run:

1. `Honest` — deliver the sent value unchanged.
2. `Replay(j)` — deliver the value that the same slot sent in an earlier session `j`.
3. `Chosen` — invent a fresh attacker-known value of the same type: a fresh scalar, a fresh scalar times the generator for a `Point`, or 32 random bytes.
4. `Offset` — add `1` to a scalar, add `G` to a point, or XOR 1 with the first byte of bytes (pushing single byte `1` if the bytes value is empty).
5. `Identity` — send `0` for a scalar, the identity point for a point, or empty bytes.

The attacker also knows every wire value, sent and delivered, because the network is readable. It knows every `public` binding, every value of a corrupt role, every value named by `leak`, and every role-level binding when the secrecy goal has `forward`. In the symbolic twin, scalars are polynomials over fresh random atoms, points are polynomials multiplied by `G`, and `hash`, `hash_scalar` and `inv` results are opaque atoms that record their inputs. Knowledge closes under linear combinations of known scalars and points, pair products of small scalar bases, and recomputing an opaque hash or `inv` atom when all inputs are derivable.

For secrecy, an attack reports how the target was derived, as a linear or group combination of named values, a recomputable hash, or observation on the wire, and checks the same combination against concrete values. For agreement, each accepting verifier session is matched against peer sessions holding equal concrete values on the goal variables. Matching must be injective by default; `non_injective` drops that requirement. For soundness, the engine reruns the owner with cached nonces, attacker-chosen messages delivered to the owner, and every `hash_scalar` call in the owner's session-1 bindings replaced by a fresh scalar. Before it reports `HOLDS`, it requires from that run that both sessions are accepted by the verifier, that the two challenges differ, and that the response's nonce is the one the second session replayed; any missing fact is `UNKNOWN`. The rewind model does not currently accept its second session, so gate-pass soundness goals report `UNKNOWN`; see the soundness limit below.

The model cannot break SHA-256 or discrete log, interleave steps of two sessions, or search arbitrary attacker programs. Every configuration applies one option to every slot, so several wires can change together. Coverage is limited by the option set (`Honest`, same-slot `Replay`, independent fresh `Chosen`, `+1`/`+G` `Offset`, zero/identity), not by a one-wire-at-a-time restriction. The gaps are listed below.

R0 is accepted on the bounded corpus, with advisories: the acceptance run at `fbf78a33` records 0 P0 false `HOLDS` and 0 false `ATTACK`s on the 57-file / 220-expectation corpus, with 15 conservative `UNKNOWN`/mismatch rows listed in `examples/corpus/RESULTS.md`. Open advisories: #36 is held, KOD-39/40/41 are backlog, and the ZK simulator checker is not wired into `attack`. Outside the corpus, `ProverInvHidesForgery` reported menu `HOLDS` at `fbf78a33` and reports `UNKNOWN` as of #60 (`9c4c3405`) under the agreement hash-tag and inverse coverage gate. This is evidence over the recorded corpus, not absence of false `HOLDS` elsewhere.

## Known limits

These limits matter before you trust a result. The first five also appear in `README.md`; the rest are current code behaviours that matter in practice.

- **`HOLDS` is not a proof.** It means no attack was found within the bounds printed under it: sessions, attacker strategies and configurations tried. If a search budget cuts the work short, the result is `UNKNOWN`, never `HOLDS`.
- **The model is a fixed prime-order group plus a random oracle.** On `main` the concrete group is Ristretto255 and the hash is Milkybar's SHA-256 encoding. It cannot find attacks that break SHA-256 or discrete log.
- **Sessions run one after another.** Interleaving inside a session is not modelled; the simulator runs session 0 to completion and then session 1, and `Replay` can only copy the same slot from an earlier session.
- **`inv` and hashes are opaque.** Identities like `a * inv(a) = 1` are not seen by the symbolic engine (the runtime does evaluate the real inverse, so `run` can pass an assertion the symbolic engine would not simplify).
- **One curve, Ristretto255; no user primitives.** The first declared `group` is the Ristretto255 basepoint and each further generator is an independent point derived from its declaration by hash-to-group, so `G != H` holds in concrete runs and `G - H` is nonzero symbolically. The derivation search still declines multi-generator protocols because its linear span assumes a single generator, so their agreement and secrecy verdicts come from the per-slot menu alone. The only group is Ristretto255 and the only hash is Milkybar's SHA-256 encoding; `HOLDS` says nothing about a user-written curve or hash, because none can be declared or executed yet. See [Execution layer](/execution-layer). There are no signature, encryption, MAC or pairing primitives; protocols use group operations, `hash`, `hash_scalar`, `inv` and `random`.
- **Per-slot options are limited and have gaps.** Every send slot gets one option per configuration and all slots' options are applied together, so multiple wires can change whenever each slot has an option that expresses the change (the Schnorr malleability trace offsets both `R` and `s`). What is missing from the fixed menu is transformations outside the five options: `Offset` on a point only adds `G` (never another public point such as `B`), scalar `Offset` only adds `+1` (never `-1`), and `Chosen` is an independent fresh value rather than a combination of observed or public values. The best-effort derivation search on single-generator linear acceptance conditions finds some of these — such as ElGamal rerandomisation `(C1 + G, C2 + B)` in `examples/docs/elgamal_exchange.mb` — but it is not exhaustive: the Pedersen opening `(x+1, r-1)` in `examples/docs/pedersen_opening.mb` is missed because `r` would need a `-1` scalar offset, and a commit-reveal agreement attack that needs an attacker-computed hash `H(u, v)` together with the matching opening `(u, v)` is not synthesized by the bytes options; the agreement goal in `examples/corpus/commit_reveal.mb` reports `UNKNOWN` under the agreement coverage gate because of this gap. A per-slot option also cannot copy an earlier wire value into a different later wire slot (only same-slot replay from an earlier session), and `simulate` does not deliver a send whose nominal sender aborted in that session — protocols relying on cross-wire reflection or replay after an abort can therefore be missed.
- **Soundness gates the extractor on the proof's structure, then rewinds.** A soundness goal first runs a structural gate: the verifier's `verify` block must contain an assertion that actually constrains the proof (an empty block or `assert true` fails), and when the prover derives the challenge with `hash_scalar(...)` the hash must bind the commitment and — unless the verifier learns the statement through `knows` — the statement. When a precondition fails the engine searches for a forger and reports `ATTACK` if a concrete forgery is confirmed, else `UNKNOWN`; it never reports `HOLDS` on a weak challenge or a vacuous verifier. When the gate passes, the extractor reruns the protocol's own prover role over two sessions: owner `random(...)` draws in role blocks are cached, messages delivered to the owner are attacker-chosen in session 1, and every `hash_scalar(...)` call in the owner's session-1 bindings is replaced by a fresh attacker-known scalar, while the verifier's own `hash_scalar` calls and `hash` (Bytes) are not. Before reporting `HOLDS`, the extractor requires three facts of that run: both sessions are accepted by the verifier, the two challenges differ, and the response's nonce is the one the second session replayed; any missing fact is `UNKNOWN`. The current rewind model does not accept its second session (the programmed challenge never reaches the verifier's `verify` block), so gate-pass soundness goals report `UNKNOWN` today. It does not model an alternative prover strategy, so a protocol whose soundness needs one (an OR-proof's disjunction) is outside it. See [Weak Fiat-Shamir and soundness](/examples/fiat-shamir-limits).
- **OR-proofs are inexpressible.** The goal syntax has only single-owner `soundness Verifier accepts => knows Owner.var`; there is no disjunction (`knows A.x OR knows B.y`) and the extractor only rewinds the declared prover role, so an OR-proof's disjunctive soundness statement cannot be stated or checked.
- **`zero_knowledge` and `never` are parsed only.** They always report `UNSUPPORTED` and are never checked.
- **Static analysis is local dataflow, not a theorem prover.** `check` tracks labels, affine/hash masking and nonce lifecycle across statements; it does not prove cryptographic properties, does not check Fiat-Shamir domain separation, and warns rather than rejects for deterministic hashes of secrets. `verify { ... }` global blocks are evaluated by `run` but ignored by `attack`'s acceptance check.
- **Threat and language limits.** `leak ... after step Name` parses but the step timing is ignored (the leak applies to the whole run). Protocol-scoped `fn` helper macros are Stage S1 only: pure expressions with typed `Scalar`/`Point`/`Bytes`/`Bool` parameters, no `random`/`hash_scalar`/`secret`/`public`/`nonce`/`reveal`/`assert` in bodies, no recursion or capture, no calls in `verify`/`goal never`, expansion capped at depth 32 / 8192 nodes, and expanded `$fn_N` bindings appear in `run --trace`. There are no loops, conditionals, imports or user-defined types, each file is one protocol, integer literals are unsigned 64-bit values mapped to `Scalar`, and `String` values can only be hash tags.
