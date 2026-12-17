# How the language works

This page explains the moving parts with diagrams. Each diagram describes the current code on `main`; the prose below it says what the diagram means.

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

The lexer turns source text into tokens carrying byte spans, the parser turns tokens into the protocol AST, and `expand.rs` validates and expands protocol-scoped `fn` helper macros hygienically before any consumer sees the AST. Every command parses and expands from scratch: `check` runs only the analyzer, `run` runs the analyzer and then the runtime unless you pass `--unchecked`, and `attack` counts analyzer errors only to print a note before running the attack engine. Parse, expansion and read errors exit 1 in all three commands. `lex` and `parse` are also available as debugging commands that dump tokens and the debug-formatted AST. An `attack` validation problem (an unknown role in a goal, a missing `verify` block, an unknown goal variable) exits 2 rather than 1.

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

A protocol contains zero or more groups, optional `fn` helper macros, roles, steps, `verify` blocks, one optional `threat` block and any number of goals. Role-level `knows` imports and bindings are evaluated before any step, and a `knows` target must be a direct `public` binding of another declared role. Steps run in the order written: role blocks bind or assert for one role, and send statements copy a value from the sender's environment into the receiver's environment under the same name. A role **accepts** when every assertion in its role-scoped `verify Role { ... }` block holds; `agreement` and `soundness` goals require such a block for the named verifier. Global `verify { ... }` blocks may reference `Role.var` across roles and are evaluated by `run`, but the attack simulator only evaluates role-scoped verify blocks when deciding whether a role accepts.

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

Schnorr is a three-move proof of knowledge: the prover commits to `R = k*G` with a fresh nonce, the verifier sends a random challenge `c`, and the prover answers `s = k + c*x`. In `milkybar run`, each arrow is a wire line with a concrete `Point(...)` or `Scalar(...)` value, and the verifier's assertion is printed as `PASS` or `FAIL`. In `milkybar attack` on `examples/goals/schnorr.mb`, secrecy is `HOLDS` within the printed bounds (2 sessions, active network, 5 strategies per slot, 8000 configurations, exhaustive), soundness is `HOLDS` under the separate two-session rewind check, and agreement is `ATTACK`: tampering `R` to `R + G` and `s` to `s + 1` still satisfies `s*G == R + c*X`. Soundness holds because the extractor rewinds the prover with the same nonce and a fresh attacker-chosen challenge delivered on the verifier's wire (for a Fiat-Shamir proof, it reprogrammes the prover's `hash_scalar` call instead), then recovers `x` from the two responses. Those verdicts are bounded or rewind-check results, not proofs — see [Understanding results](/results).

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

The analyzer tracks a flow for every expression: a base label (`Public`, `Nonce` or `Secret`), affine nonce coefficients, residual nonce dependencies, hash-blinding nonces and whether a genuine secret term is present. Joining two labels yields `Public` only when both are `Public`, and any mix with `Nonce` or `Secret` becomes `Secret` (error flows poison downstream checks); a `public` binding requires a strictly public right-hand side, with an explicit carve-out that turns `secret_scalar * G` into a `Public` point while multiplying by a non-generator point such as `a * B` stays secret-tainted. A `nonce` binding must be a direct `random(Scalar)` or `random(Bytes)` call and carries a unique nonce id with a lifecycle: it can be linearly consumed by at most one affine-masked binding, or hash-blind at most one commitment with a direct nonce argument, and cannot be both or reused across two bindings. A `let` binding inherits the right-hand-side flow, except that a bare `let r = random(Scalar)` is labelled `Public` and is not tracked as a single-use nonce, which is why protocols that cannot use `nonce` use `let r = random(Scalar)`. Sending an unmasked `Secret` or `Nonce` is an error unless the statement is `reveal A -> B: v;`, the analyzer rejects unsafe reveals such as a secret containing an unused nonce or a nonce already linearly consumed, hashing a secret together with a direct fresh nonce is Hash-Masked and sendable, and sending a deterministic hash of a secret without nonce blinding produces the A-2 dictionary/brute-force warning (`inv(k)` and hashes of nonces are nonce-tainted). Note that `reveal` is an analyzer permission and transcript annotation: the attack engine treats every wire value as observed by the attacker, so explicitly opening a secret makes a secrecy goal fail.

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
  REW["Soundness separately:<br/>2 sessions, owner nonces cached,<br/>owner hash_scalar calls reprogrammed,<br/>messages to owner chosen,<br/>only honest session 0 acceptance checked"] --> EXT["Extractor: is witness derivable from the run?<br/>HOLDS if yes, ATTACK if no"]
  CONF --> V["Verdicts per goal"]
  EXT --> V
```

Each simulated value is a dual pair: a symbolic value and a concrete value produced by evaluating the same expression twice from the same random draws. In the symbolic twin, scalars are polynomials over fresh random atoms, points are polynomials times a generator (the first declared `group` is the basepoint and each further generator is its own atom, so `G` and `H` stay distinct), and hashes and `inv` calls become opaque atoms that remember their input dependencies. The attacker knows every wire value in both sent and delivered form, every `public` binding, all values of a corrupted role, leaked values, and — for a `forward` secrecy goal — every role-level binding; knowledge is closed under linear span, pair products of small scalar bases, and recomputing a hash atom whose payloads are all derivable. The active network picks one of five options for every send slot and applies the chosen options for all slots together in one configuration — `Honest`, `Replay` of the same slot from an earlier session, an attacker-`Chosen` fresh value, an `Offset` (`+1` scalar, `+G` point, first byte XOR 1 for bytes), or the `Identity` value (`0`, identity point, empty bytes) — while a passive network only tries `Honest`. Secrecy succeeds as an `ATTACK` when the target's symbolic value is in the attacker's span or recomputable set, with the derivation explained by naming observed inputs and applied to the concrete values (`confirmed against concrete values`, or explicitly `CONCRETE CHECK FAILED` if they disagree), while agreement checks each accepting verifier session for a peer session with equal concrete values on the goal variables using a bipartite matching by default (`non_injective` drops the distinctness requirement). Soundness is checked separately by a two-session rewind run: the owner's `random(...)` draws are cached across sessions, messages delivered to the owner are attacker-chosen, every `hash_scalar` call in the owner's session-1 bindings is unconditionally replaced by a fresh attacker-known scalar, and the extractor checks whether the witness is derivable from both sessions' wires and public values after requiring only that the honest session 0 is accepted (it never checks session 1 acceptance or whether the verifier's assertions constrain a cheating prover; see [Known limits](/results#known-limits)).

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
  K2 -->|"soundness"| SND{"honest session 0 accepted<br/>by the verifier?"}
  SND -->|"no"| UNK2["UNKNOWN<br/>nothing to extract from<br/>exit 0"]
  SND -->|"yes"| EXT{"rewind extractor derives<br/>the witness?"}
  EXT -->|"yes"| HOLDS2["HOLDS<br/>extractor recovers witness<br/>(session 1 acceptance not checked)<br/>exit 0"]
  EXT -->|"no"| ATT2["ATTACK<br/>no extractor<br/>exit 1"]
```

`HOLDS` means no attack was found — for secrecy and agreement, every configuration was enumerated (`exhaustive`) and none broke the goal; for soundness, the honest session 0 was accepted and the rewind extractor recovered the witness (session 1 acceptance and the strength of the verifier's assertions are not checked) — and it does not mean the protocol is secure. `ATTACK` means a breaking run was found and is printed with a summary and a session-by-session trace; its exit status is 1. `UNKNOWN` means the search was cut short by the budget and sampled randomly without finding an attack, or that the honest soundness run was not accepted so there is nothing to extract from; it is never promoted to `HOLDS`. `VACUOUS` marks a goal that involves a role declared `corrupt` (secrecy owner; agreement verifier or peer; soundness verifier), and `UNSUPPORTED` marks `zero_knowledge` and `never` goals, which parse but are not implemented. The configuration loop stops early once every secrecy and agreement goal has a result; whenever a bounds note is printed, at least one such goal stayed unresolved, so the loop ran all `configs` configurations and the printed count equals the smaller of the full product and the budget. `milkybar attack` exits 1 if any goal has an `ATTACK` verdict (or on a parse error), 2 on validation or flag errors, and 0 otherwise — including when every goal is `HOLDS`, `UNKNOWN`, `VACUOUS` or `UNSUPPORTED`.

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

`check` takes one file and no flags: it exits 0 when there are no errors (warnings still print their diagnostics but leave the exit code at 0) and 1 on a parse or static-analysis error. `run` accepts `--tamper VAR`, `--drop VAR`, `--unchecked` and `--trace`; it parses its flags first, so an unknown flag or missing flag argument exits 2 before parsing, then exits 1 on a parse error, on refusing to execute a protocol with static errors unless `--unchecked` is given, on a runtime error, or on a failed assertion (printing `<n> assertion(s) failed` to stderr). `attack` accepts `--budget N` (a positive integer, default 20000), parsing that flag before the source; it exits 2 for an invalid `--budget` or a validation/setup error (such as an unknown role in a goal or a missing `verify` block for an agreement or soundness goal), exits 1 if parsing fails or any goal returns `ATTACK`, and exits 0 otherwise. All three commands also exit 1 when the file cannot be read or no file is given, while `lex` and `parse` exit 1 on token or syntax errors and 0 otherwise.
