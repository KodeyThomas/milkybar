# How the language works

Everything here describes the code on `main`. The runtime is native Rust over Ristretto255 and SHA-256; the compiled VM and user libraries are design only. [Execution layer](/execution-layer) draws that boundary.

## (a) Pipeline: lex → parse → expand `fn` macros → check / run / attack

```mermaid
flowchart LR
  SRC[".mb source"] --> LEX["lexer.rs<br/>tokens + byte spans"]
  LEX --> PARSE["parser.rs<br/>AST"]
  PARSE --> EXPAND["expand.rs<br/>hygienic fn macro expansion"]
  EXPAND --> CHECK["check<br/>analyzer.rs"]
  EXPAND --> RUN["run<br/>runtime.rs"]
  EXPAND --> ATTACK["attack<br/>attack.rs"]
  CHECK -.->|"errors stop run unless --unchecked"| RUN
  CHECK -.->|"static error count printed as a note"| ATTACK
```

The lexer turns source into tokens with byte spans. The parser builds the protocol AST. `expand.rs` validates and expands protocol-scoped `fn` helper macros hygienically before any consumer sees the AST.

Every command parses and expands from scratch. `check` runs the analyzer; `run` runs the analyzer and then the runtime unless you pass `--unchecked`; `attack` counts analyzer errors only to print a note before running the attack engine. Parse, expansion and read errors exit 1 in all three commands.

`lex` and `parse` dump tokens and the debug-formatted AST for debugging. An `attack` validation problem, such as an unknown role in a goal, a missing `verify` block or an unknown goal variable, exits 2 rather than 1.

## (b) Anatomy of a protocol

```mermaid
flowchart TB
  P["protocol Name { ... }"]
  P --> G["group G = Ristretto255 (optional)"]
  P --> F["fn helper macros (optional)"]
  P --> R["role Prover"]
  P --> S["step commit"]
  P --> V["verify Verifier / verify"]
  P --> T["threat (optional)"]
  P --> O["goal ..."]
  R --> RK["knows Other.Var"]
  R --> RB["secret / public / nonce / let"]
  S --> SB["Role { bindings; assert; }"]
  S --> SM["A -> B: vars; / reveal ..."]
  V --> VL["role-scoped: acceptance"]
  V --> VG["global: checked by run, skipped by attack"]
```

A protocol contains zero or more groups, optional `fn` helper macros, roles, steps, `verify` blocks, one optional `threat` block and any number of goals. Role-level `knows` imports and bindings are evaluated before any step; a `knows` target must be a direct `public` binding of another declared role.

Steps run in the order written. Role blocks bind or assert for one role, and send statements copy a value from the sender's environment into the receiver's environment under the same name. A role accepts when every assertion in its role-scoped `verify Role { ... }` block holds. Agreement and soundness goals require such a block for the named verifier. Global `verify { ... }` blocks may reference `Role.var` across roles and are evaluated by `run`; the attack simulator evaluates only role-scoped verify blocks when deciding acceptance.

## (c) Message sequence of Schnorr

```mermaid
sequenceDiagram
  autonumber
  participant P as Prover
  participant V as Verifier
  Note over P: secret x = random(Scalar)<br/>public X = x*G
  Note over V: knows Prover.X
  P->>P: nonce k = random(Scalar)<br/>let R = k*G
  P->>V: R
  V->>V: let c = random(Scalar)
  V->>P: c
  P->>P: let s = k + c*x
  P->>V: s
  V->>V: verify assert s*G == R + c*X
  alt assertion holds
    V->>V: accepts (run prints PASS)
  else assertion fails
    V->>V: rejects (run prints FAIL and exits 1)
  end
```

Schnorr is a three-move proof of knowledge: the prover commits to `R = k*G` with a fresh nonce, the verifier sends a random challenge `c`, and the prover answers `s = k + c*x`. In `milkybar run`, each arrow is a wire line with a concrete `Point(...)` or `Scalar(...)` value, and the verifier's assertion prints as `PASS` or `FAIL`.

In `milkybar attack` on `examples/goals/schnorr.mb`, secrecy is `HOLDS` within the printed bounds (2 sessions, active network, 5 strategies per slot, 8000 configurations, exhaustive), soundness is `UNKNOWN` under the separate two-session rewind check (the rewind model does not establish a second accepting transcript), and agreement is `ATTACK`: tampering `R` to `R + G` and `s` to `s + 1` still satisfies `s*G == R + c*X`.

The rewind extractor is meant to recover `x` by rewinding the prover with the same nonce and a fresh attacker-chosen challenge delivered on the verifier's wire; for a Fiat-Shamir proof it reprogrammes the prover's `hash_scalar` call instead. It reports `HOLDS` only when both sessions are accepted by the verifier, the two challenges differ, and the response's nonce is the one the second session replayed. The current rewind model does not accept its second session, so soundness is `UNKNOWN` rather than `HOLDS`. These are bounded or rewind-check results, not proofs; see [Understanding results](/results).

## (d) Security labels: secret, nonce, public, let

```mermaid
flowchart TB
  PUB["public<br/>strictly public RHS"] --> PLAIN["Public flow<br/>send freely"]
  LET["let<br/>inherits RHS<br/>bare random = Public"] --> PLAIN
  GEN["scalar * G<br/>public point"] --> PLAIN
  SEC["secret"] --> AFF["Affine-Masked<br/>k + c*x"]
  SEC --> HASH["Hash-Masked<br/>hash(tag, secret, nonce)"]
  SEC --> REV["Reveal<br/>reveal A -> B: v"]
  NONCE["nonce<br/>random(...) only<br/>single use"] -->|"consumed once"| AFF
  NONCE -->|"blinded once"| HASH
  PLAIN --> SEND["sendable<br/>without reveal"]
  AFF --> SEND
  HASH --> SEND
  SEND --> WIRE["wire value<br/>attacker sees it"]
  REV --> WIRE
```

The analyzer tracks a flow for every expression: a base label (`Public`, `Nonce` or `Secret`), affine nonce coefficients, residual nonce dependencies, hash-blinding nonces and whether a genuine secret term is present. Joining two labels yields `Public` only when both are `Public`; any mix with `Nonce` or `Secret` becomes `Secret`, and error flows poison downstream checks. A `public` binding needs a strictly public right-hand side, with one carve-out: `secret_scalar * G` is a `Public` point, while multiplying by a non-generator point such as `a * B` stays secret-tainted.

A `nonce` binding must be a direct `random(Scalar)` or `random(Bytes)` call and gets a unique nonce id. It can be linearly consumed by at most one affine-masked binding, or hash-blind at most one commitment through a direct nonce argument. It cannot do both and cannot be reused across bindings. A `let` binding inherits its right-hand-side flow, except that `let r = random(Scalar)` alone is labelled `Public` and is not tracked as a single-use nonce; protocols that cannot use `nonce` use that form.

Sending an unmasked `Secret` or `Nonce` is an error unless the statement is `reveal A -> B: v;`. The analyzer rejects unsafe reveals such as a secret containing an unused nonce or a nonce already linearly consumed. Hashing a secret with a direct fresh nonce is Hash-Masked and sendable; a deterministic hash of a secret without nonce blinding emits the A-2 dictionary and brute-force warning. `inv(k)` and hashes of nonces are nonce-tainted. `reveal` is an analyzer permission and transcript annotation: the attack engine treats every wire value as observed, so opening a secret makes a secrecy goal fail.

## (e) The attack engine: symbolic and concrete twin run

```mermaid
flowchart TB
  A["Parse protocol and threat settings<br/>sessions = max listed count or 1<br/>network active or passive"] --> B["Enumerate configurations over all send slots<br/>total = product of per-slot option counts"]
  B --> C{"total <= budget?<br/>default budget 20000"}
  C -->|"yes"| D["exhaustive enumeration"]
  C -->|"no"| E["random sample of budget configurations"]
  D --> F["simulate one run per configuration"]
  E --> F
  F --> S1["Symbolic twin<br/>scalars: polynomials over random atoms<br/>points: polynomial * G<br/>hashes and inv: opaque atoms with deps"]
  F --> S2["Concrete twin<br/>real Ristretto255 Scalar / Point<br/>real SHA-256 bytes / scalars"]
  S1 --> OPT["Per-wire attacker options<br/>Honest<br/>Replay earlier session's value<br/>Chosen fresh scalar/point/bytes<br/>Offset +1, +G, first byte XOR 1<br/>Identity zero / identity / empty"]
  S2 --> OPT
  OPT --> CHK["Check goals per configuration<br/>secrecy: linear span + recomputable hashes<br/>agreement: accepting session matches a peer session"]
  CHK --> CONF["Explain derivation with named inputs<br/>confirm combination on concrete values"]
  REW["Soundness separately:<br/>2 sessions, owner nonces cached,<br/>owner hash_scalar calls reprogrammed,<br/>messages to owner chosen,<br/>requires both sessions accepted,<br/>challenges differ, nonce shared"] --> EXT["Extractor: is witness derivable from the run?<br/>HOLDS if all facts hold and yes,<br/>ATTACK if no, UNKNOWN otherwise"]
  CONF --> V["Verdicts per goal"]
  EXT --> V
```

Each simulated value pairs a symbolic expression with a concrete value from the same random draws. Symbolic scalars are polynomials over fresh random atoms. Symbolic points are polynomials over a generator atom; the first declared `group` is the basepoint and each further generator is its own atom, so `G` and `H` stay distinct. Hashes and `inv` become opaque atoms that remember their input dependencies. The concrete twin uses native Ristretto255 and SHA-256; the first generator is the Ristretto255 basepoint and each further one is derived from its declaration by hash-to-group ([Execution layer](/execution-layer)).

The attacker knows every wire value in sent and delivered form, every `public` binding, all values of a corrupt role, leaked values, and, for a `forward` secrecy goal, every role-level binding. Knowledge closes under linear span, pair products of small scalar bases, and recomputing a hash atom when all its payloads are derivable.

For each configuration the active network picks one option per send slot and applies all slots together: `Honest`, `Replay` of the same slot from an earlier session, an attacker-`Chosen` fresh value, an `Offset` (`+1` scalar, `+G` point, first byte XOR 1 for bytes), or `Identity` (`0`, identity point, empty bytes). A passive network tries only `Honest`.

Secrecy reports `ATTACK` when the target's symbolic value is in the attacker's span or recomputable set. The summary names the observed inputs and checks the same combination against concrete values (`confirmed against concrete values`, or `CONCRETE CHECK FAILED` if they disagree). Agreement checks each accepting verifier session for a peer session with equal concrete values on the goal variables, using bipartite matching by default; `non_injective` drops the distinctness requirement.

Soundness runs separately, in two stages. A structural gate first requires that the verifier's `verify` block actually constrains the proof, and that a shipped `hash_scalar` challenge binds the commitment and — unless the verifier learns the statement through `knows` — the statement. When the gate fails the engine searches for a forger and reports `ATTACK` only for a concretely confirmed transcript, else `UNKNOWN`; it never reports `HOLDS` on a weak challenge or a vacuous verifier. When the gate passes, a two-session rewind runs: the owner's `random(...)` draws are cached across sessions, messages delivered to the owner are attacker-chosen, and every `hash_scalar` call in the owner's session-1 bindings is replaced by a fresh attacker-known scalar. Before reporting `HOLDS`, the extractor requires three facts of that run: both sessions are accepted by the verifier, the two challenges differ, and the response's nonce is the one the second session replayed. Any missing fact is `UNKNOWN`; the current rewind model does not accept its second session, so gate-pass soundness goals report `UNKNOWN` today. The extractor asks whether the witness is derivable from both sessions' wires and public values. It does not model an alternative prover strategy, so soundness that needs one — an OR-proof's disjunction — is outside it; see [Known limits](/results#known-limits).

## (f) Verdict flow: HOLDS, ATTACK, UNKNOWN, UNSUPPORTED, VACUOUS

```mermaid
flowchart TD
  START["Goal in attack report"] --> KIND{"goal kind?"}
  KIND -->|"zero_knowledge or never"| UNSUP["UNSUPPORTED<br/>parsed but not checked<br/>exit 0"]
  KIND -->|"secrecy, agreement or soundness"| COR{"goal made vacuous by corrupt?<br/>secrecy: owner; agreement: verifier or peer;<br/>soundness: verifier"}
  COR -->|"yes"| VAC["VACUOUS<br/>goal is meaningless under corrupt<br/>exit 0"]
  COR -->|"no"| K2{"secrecy or agreement?"}
  K2 -->|"yes"| CFG["Try configurations<br/>exhaustive or sampled"]
  CFG --> FOUND{"attack found?"}
  FOUND -->|"yes"| ATT["ATTACK<br/>summary + trace<br/>exit 1"]
  FOUND -->|"no, exhaustive"| HOLDS["HOLDS<br/>no attack within printed bounds<br/>exit 0"]
  FOUND -->|"no, sampled"| UNK["UNKNOWN<br/>search sampled and found nothing<br/>exit 0"]
  K2 -->|"soundness"| SND{"both sessions accepted, challenges differ,<br/>response nonce shared by the rewind?"}
  SND -->|"no"| UNK2["UNKNOWN<br/>rewind fact missing<br/>exit 0"]
  SND -->|"yes"| EXT{"rewind extractor derives<br/>the witness?"}
  EXT -->|"yes"| HOLDS2["HOLDS<br/>extractor recovers witness<br/>exit 0"]
  EXT -->|"no"| ATT2["ATTACK<br/>no extractor<br/>exit 1"]
```

`HOLDS` means no attack was found. For secrecy and agreement, every configuration was enumerated (`exhaustive`) and none broke the goal. For soundness, both sessions were accepted by the verifier, their challenges differ, the response's nonce is the one the second session replayed, and the rewind extractor recovered the witness; the current rewind model does not accept its second session, so gate-pass soundness goals report `UNKNOWN`. It does not mean the protocol is secure.

`ATTACK` means a breaking run was found and is printed with a summary and a session-by-session trace; it exits 1. `UNKNOWN` covers a search cut short by the budget and sampled without finding an attack, a closure or work-budget cut, the secrecy constant-delivery cap, or a soundness rewind fact that was not established (the second session was not accepted, the challenges were not shown to differ, or the response's nonce was not shown to be the one the second session replayed). It is never promoted to `HOLDS`. `VACUOUS` marks a goal involving a corrupt role (secrecy owner; agreement verifier or peer; soundness verifier). `UNSUPPORTED` marks `zero_knowledge` and `never`, which parse but are not implemented.

The configuration loop stops early once every secrecy and agreement goal has a result. Whenever a bounds note is printed, at least one such goal stayed unresolved, so the loop ran all `configs` configurations and the printed count is the smaller of the full product and the budget. `milkybar attack` exits 1 if any goal is `ATTACK` or on a parse error, 2 on validation or flag errors, and 0 otherwise, including when every goal is `HOLDS`, `UNKNOWN`, `VACUOUS` or `UNSUPPORTED`.

## (g) The three commands and their exit codes

```mermaid
flowchart LR
  subgraph CHECK["milkybar check file.mb"]
    C1["parse"] --> C2["analyze"]
    C2 --> C0["exit 0<br/>no errors (warnings allowed)"]
    C2 --> C1F["exit 1<br/>parse or static error"]
  end
  subgraph RUN["milkybar run file.mb [flags]"]
    R0["parse flags"] -->|"bad or missing flag"| R2F["exit 2"]
    R0 --> R1["parse source"]
    R1 -->|"parse error"| R1F["exit 1<br/>refusal, runtime error, or FAIL"]
    R1 --> R2["analyze unless --unchecked"]
    R2 -->|"static error"| R1F
    R2 --> R3["execute steps and verify blocks"]
    R3 --> R0K["exit 0<br/>all assertions PASS"]
    R3 -->|"runtime error or FAIL"| R1F
  end
  subgraph ATTACK["milkybar attack file.mb [--budget N]"]
    A0["parse --budget flag"] -->|"bad flag"| A2F["exit 2"]
    A0 --> A1["parse source"]
    A1 -->|"parse error"| A1F["exit 1<br/>ATTACK present or parse error"]
    A1 --> A2["validate roles, goals, verify blocks"]
    A2 -->|"validation/setup error"| A2F
    A2 --> A3["configuration search + soundness rewind"]
    A3 --> A0K["exit 0<br/>no ATTACK verdicts"]
    A3 -->|"ATTACK verdict"| A1F
  end
```

`check` takes one file and no flags. It exits 0 when there are no errors; warnings still print and leave the exit code at 0. It exits 1 on a parse or static-analysis error.

`run` accepts `--tamper VAR`, `--drop VAR`, `--unchecked` and `--trace`. It parses flags first, so an unknown flag or a missing flag argument exits 2 before parsing. It exits 1 on a parse error, on refusing to run a protocol with static errors unless `--unchecked` is given, on a runtime error, or on a failed assertion. A failed assertion prints `<n> assertion(s) failed` to stderr.

`attack` accepts `--budget N` (a positive integer, default 20000) and parses that flag before the source. It exits 2 for an invalid `--budget` or a validation/setup error, such as an unknown role in a goal or a missing `verify` block for an agreement or soundness goal. It exits 1 when parsing fails or any goal returns `ATTACK`, and 0 otherwise.

All three commands exit 1 when the file cannot be read or no file is given. `lex` and `parse` exit 1 on token or syntax errors and 0 otherwise.
