# 13a · Phase 2 work items

[Plan](README.md) / [Phase 2 proposal](13-phase-two.md) / [Standard library](13b-standard-library.md) / [Known limitations](12a-known-limitations.md)

**Status** — proposal, not normative. Syntax marked *proposed* is not accepted by any version and is not in the [specification](SPEC.md).

## How to read an item

Names such as 2E2 combine the phase, the area and a number. They are not rules of the specification, where E2 and F2 mean something else. Areas E to J are on this page. Area K, the standard library, has [its own](13b-standard-library.md).

| Evidence | Meaning |
|---|---|
| Source | Read in the code or documentation at the baseline of the [proposal](13-phase-two.md) |
| Golden | A recorded result that the repository checks, such as [expected.txt](../../examples/primitives/expected.txt) |
| Audit | Seen in one of two audits of earlier commits. Confirm it before starting. |

No program was built or run for this proposal. Every item also has to meet the [common criteria](#acceptance-for-every-item).

## E. Language and mathematics

Integers, fields, residues, fractions, vectors, matrices, polynomials, quotient rings, curves and pairings [already exist](08-library.md). The gaps are in everyday use, not in the list of domains. The library closes most of them. This section has only what needs a compiler change.

| Item | Gap today | Evidence | Proposal | Needs |
|---|---|---|---|---|
| **2E2** Shorter error handling | Each fallible step needs another nested `match`. Its arms are single expressions. | Source, [grammar](12-grammar-reference.md#expressions) | One way to return early from a function with an error. Compare a postfix operator with a `let ... else` statement before choosing. | [2K2](13b-standard-library.md#work-items), to see what a library alone solves |
| **2E3** Protocol hash in tests | A test, property or contract cannot reach `hash`, because the hash belongs to the protocol ([Y2](SPEC.md#hashes)) | Source, [hash.rs](../../crates/milkybar-lang/src/preview/hash.rs) | Let a test name the suite. The digest is the one that the role computes. | — |

**Example for 2E2.** Three friends split a bill. Adding 1/2 and 1/3 exactly takes three nested `match` blocks today: one for each fraction and one for the sum.

**Accept when**

- 2E2: the bill example has no nested `match`. An early return keeps the label of a secret condition, so [E10](SPEC.md#secrecy-labels) still refuses it. Both engines agree.
- 2E3: a tagged digest from a test equals the one from a role. Another suite gives another digest. A test without a suite is still refused.

The former 2E1, small library helpers, is now 2K2 and 2K3. Other gaps in the [language table](12a-known-limitations.md#language) wait until a reference program needs them. The [language blockers](13b-standard-library.md#language-blockers) of the library are listed with it.

## F. Composition and many parties

[Role families](SPEC.md#role-families-and-composition), sender indices, thresholds and `fifo-v1` delivery are delivered. What is missing are statements about the group and cryptography inside it.

| Item | Gap today | Evidence | Proposal | Needs |
|---|---|---|---|---|
| **2F1** Checks across members | `verify` reads one member at a time ([H16](SPEC.md#accepting-runs)) | Source | An unnamed `verify` after a complete event run. It reads the committed fields of all members. | Decision 2 |
| **2F2** Primitives in families | A template cannot name the `sig`, `mac` or `aead` of its protocol ([H6](SPEC.md#role-families-and-composition)). Authors import a library version, which `scan` does not know. | Source | Bind a declared primitive to an instance explicitly, like a peer. `psk` in event protocols is part of this design. | — |
| **2F3** Contained rejection | One rejected entry ends the whole run ([H9](SPEC.md#delivery-policies)). A failed `E.dec` always rejects ([Y8](SPEC.md#declared-primitives)). | Source | A recorded run policy that stops only the rejecting member, and a decryption that returns an `Option` | Decision 4 |
| **2F4** Private inputs | A role with steps gets values only from constants, draws, computation, `knows` and messages. A received payload is public. | Source, [grammar](12-grammar-reference.md#protocols) | A typed, secret input that the caller supplies to `run` | Decision 6 |

**Example for 2F1 and 2F2.** Five committee members vote on opening a community fund. Each signs its vote. Afterwards every member must have recorded the same outcome.

```text
// Proposed, not accepted by any version
protocol FundVote {
    sig S = ed25519;
    role Member[5] = Voter<5>(group = Member, scheme = S);

    verify Member { assert decided; }
    verify { assert all_equal(Member[*].outcome); }
}
```

Today the last line needs an observer role, which adds messages that the real vote does not have.

**Accept when**

- 2F1: an event list leaves two members with different outcomes while each `verify Member` passes. The new check fails and names a differing pair. It is skipped, and never passes, after a stopped or incomplete run. It reads no uncommitted or secret value into its report.
- 2F2: the same template works with two schemes. A missing or wrong binding is an error at the instance. A family of one gives the bytes and the results of the equivalent single role.
- 2F3: with four members and one malformed vote, the other three finish under the new policy, and the run reports the rejection. Under the default policy the output does not change. A failed decryption gives the same result whatever the cause, and nothing of the plaintext.
- 2F4: a leaked input is refused like any other secret. Its value appears in no build, log or diagnostic. A missing or badly typed input fails before setup.

A named confidential channel, for example to hand out shares, may follow 2F2. It would have to appear in `audit` and in the assumptions of every verdict.

## G. Verification

There are two kinds of evidence, and they stay separate. Properties check functions over finite inputs. `scan` looks for attacks on a protocol within bounds.

| Item | Gap today | Evidence | Proposal | Needs |
|---|---|---|---|---|
| **2G1** Passive network | If the attacker learns a decryption or MAC key, the engine gives up because it cannot build a forged message. It does so without looking at the network mode, although a [passive network](SPEC.md#what-the-attacker-can-do) delivers only what was sent. | Source, `run_gap` in [symmetric.rs](../../crates/milkybar-core/src/attack/symmetric.rs) | Skip that reason for a passive network. Keep every other reason. | Decision 10 |
| **2G2** Goals beside ordinary code | One integer, `if` or array anywhere makes every goal `UNSUPPORTED` ([K2](SPEC.md#values-outside-the-engine-input)) | Source, [scan.rs](../../crates/milkybar-cli/src/unified/scan.rs) | Pass such a value to the engine as an opaque one with its dependencies. Decide the goals that it provably cannot affect. | Decision 3 |
| **2G3** Authenticated exchange | Agreement with a MAC or a signature is never `HOLDS`. A key made from a received point is `UNKNOWN`. | Golden and source, [engine notes](../../crates/milkybar-core/src/attack/README.md#26-as-landed-m158-mac-kdf-aead-psk) | Model messages that the attacker can build with keys it holds, then agreement over MACs and signatures, then the signed exchange | 2G2 |
| **2G4** Bounded event orders | No analysis exists for handlers. One run shows one order. | Source, [limitations](12a-known-limitations.md#protocols-with-handlers) | Run a small event list in every order that a stated rule allows, and evaluate the checks of `verify`. Goals about an attacker come later, with a design of their own. | 2F1, decision 5 |
| **2G5** Persistent state | Every goal of a protocol with a `state` field is `UNKNOWN` | Golden, [state examples](../../examples/state/expected.txt) | Implement the approved [state analysis](../../crates/milkybar-core/README.md#4-attack-engine) | Decision 9 |
| **2G6** Wider properties | An exhaustive property cannot take an array or a structure | Source, [limitations](12a-known-limitations.md#commands) | List small ones, and count the cases before starting | — |
| **2G7** Timing on hardware | Nothing establishes that running time is independent of secrets on a processor. The probe on shared CI runners fails its own control. | [Workflow](../../.github/workflows/tier-h.yml) | Run the probe on a dedicated machine until its controls behave as designed, then report each operation | — |

**Example for 2G2.** A shop protocol authenticates an order and also checks `total <= limit`. Today that comparison removes the verdict on the order's key, even if the total has nothing to do with the key.

**Accept when**

- 2G1: a two-party exchange with one observed party and a passive network reaches a decision that a hand-written ground truth supports. The same file with an active network keeps its `UNKNOWN`. Every changed verdict is listed and reviewed.
- 2G2: adding an unrelated public counter and comparison to [Login](SPEC.md#verdicts) keeps its three verdicts. If the new value reaches a message, an assertion, a nonce or a goal in a way the engine cannot follow, the goal does not become `HOLDS`. The reason names the construct.
- 2G3: `Client.k` in [signed_dh.mb](../../examples/primitives/signed_dh.mb) agrees with the ground truth in that file. [unbound_dh.mb](../../examples/primitives/unbound_dh.mb), whose signature does not cover the key share, stays `VIOLATED`. The ECDSA variants stay below `HOLDS`.
- 2G4: a planted fault that only one order shows is found, and the report is an event list that `run --events` replays. The number of orders and the bounds are printed. A search that was cut short is never reported as complete.
- 2G5: the verdicts of [sequence.mb](../../examples/state/sequence.mb) and [sequence_unchecked.mb](../../examples/state/sequence_unchecked.mb) agree with the ground truth in those files, and the second one shows the repeated message.
- 2G6: `[bool; 4]` has 16 cases, each run once in an order that extends [F3](SPEC.md#choose-the-scope-of-a-claim). A type with too many cases is reported as incomplete, never sampled instead.
- 2G7: on the dedicated machine the control that must leak does, and the controls that must not stay quiet, in repeated runs. Each operation is reported with its samples and the machine. A quiet result isn't a proof.

`zero_knowledge` and `never` stay `UNSUPPORTED` unless a reference program needs one of them.

### Evidence for a stronger verdict

A false `HOLDS` is the worst fault this project can have. A change that can turn any verdict into `HOLDS` therefore needs all of these:

1. A written reason why the new rule is sound, with its assumptions, before the code.
2. A ground truth derived by hand for each new example, including a flawed twin that must not get `HOLDS`.
3. New shapes in the generator of `false_holds_gen.rs` that would catch the obvious mistakes.
4. A comparison with ProVerif or Tamarin where the model can be expressed there, and a note where it cannot.
5. A list of every tracked verdict that changed. If in doubt, the answer is `UNKNOWN`.

## H. Execution and runtime

| Item | Gap today | Evidence | Proposal | Needs |
|---|---|---|---|---|
| **2H1** Several sessions | `run` plays one session. The host library already takes a session count. | Source, [host](../../crates/milkybar-host/README.md#sessions) | `run --sessions N`, with the state kept from one session to the next | — |
| **2H2** One role in a service | Only the CLI reads a build ([bundle.rs](../../crates/milkybar-cli/src/unified/bundle.rs)) | Source | A small library that loads and checks a build and runs one entry. The caller supplies transport, storage and randomness. | Decision 7. 2H3 for handlers. |
| **2H3** Event builds | A build with handlers refuses a `threat`, a `goal` or a declared primitive ([Builds](12a-known-limitations.md#builds)) | Source | Add them to the next version of the event manifest, under [O9](SPEC.md#persistent-artifact-compatibility) | — |
| **2H4** ML-KEM | No executable implementation ([Y11](SPEC.md#declared-primitives)) | Source | Write ML-KEM-768 as a library, check it and measure it. Decide about an instruction afterwards. | Decision 8 |

**Example for 2H1.** *Proposed:* `milkybar run quota.mb --sessions 3`. The first two sessions are granted. The third is refused and exits with a failure, which is the correct outcome for this program.

**Example for 2H2.** A greenhouse service runs the `Server` role of a sensor protocol. It stores the state in its own database and uses its own network code.

**Accept when**

- 2H1: one seed gives the same three sessions from source and from a build. A rejected entry keeps the last committed state. Without the option nothing changes.
- 2H2: a program outside the CLI exchanges messages with a role run by the CLI, and the bytes match. A changed build is refused before anything runs. The caller cannot commit the state or send the messages of a rejected entry. The documentation says who is responsible for randomness, storage and replay across restarts.
- 2H3: a build of a protocol with handlers and a goal records the goal, and `run` gives the same result as from source. An older compiler refuses the new version.
- 2H4: the published test vectors pass on both engines, including rejected ciphertexts. Secret-dependent branches and addresses are checked with the existing tools. Gas, memory and code size are reported against the limit fixed before.

## I. Diagnostics and developer experience

Call chains, build sites, the formatter, projects and the language server are [delivered](11-tools.md).

| Item | Gap today | Evidence | Proposal | Needs |
|---|---|---|---|---|
| **2I1** Undecided goals | `check`, `build` and `run` print `unchecked:` for properties and contracts but nothing for goals | Source, [unified.rs](../../crates/milkybar-cli/src/unified.rs) | The same notice for each goal, on the terminal and in the JSON stream, with a pointer to `scan` | Decision 1 |
| **2I2** Explain a failure | A secrecy error does not show where the secret came from, or where a nonce was first used. A failing sample is not made smaller. | Audit | Relate those places. After a sampled failure, try smaller inputs within a fixed budget and report both. | — |
| **2I3** Editing | No hover, completion or rename ([11c](11c-language-server.md#first-version)) | Source | Record every resolved use first. Then hover and completion, and rename last. | — |

**Example for 2I1.** *Proposed output* of `milkybar check login.mb`, after the five stages:

```text
unchecked: goal secrecy Prover.x
unchecked: goal soundness Verifier accepts => knows Prover.x
note: `milkybar scan login.mb` looks for attacks on these goals
```

**Accept when**

- 2I1: a protocol that reveals the value of its own secrecy goal shows the notice in all three commands. Exit codes stay the same, and a protocol without goals prints nothing new. If the JSON stream needs a new record, its version follows [O4–O6](SPEC.md#unified-diagnostic-stream).
- 2I2: an error for `y = x + 1` relates the declaration of `x` and shows no value. A smaller failing input is run again and fails at the same site.
- 2I3: rename changes every use across modules and projects or refuses. A test compares it with the checker's own list of uses.

## J. Reference implementations

A reference program is a small, complete and useful application of a published technique. It is a root in the project of [examples/unified](../../examples/unified), so CI checks it. Each one states its source, its assumptions and what it leaves out.

| Item | Program | Shows | Blocked by |
|---|---|---|---|
| **2J1** Release log | A user checks that a software release is in a public log, with the Merkle tree hash of [RFC 9162](https://www.rfc-editor.org/rfc/rfc9162#section-2.1) | Generic functions, hashes, exact bytes | [2K6](13b-standard-library.md#work-items), which owns the Merkle module |
| **2J2** Shared expenses | Flatmates split bills and settle up without losing a cent | Fractions, distinct types, properties, messages | Nothing. 2K2 and 2E2 make it shorter. |
| **2J3** Sensor channel | A thermometer sends readings with a counter under a shared key. The server refuses altered and repeated ones. | Declared primitives, state, several sessions, goals | 2H1 to show it, 2E3 to test it, 2K8 for the counter check, 2G2 and 2G3 for the verdicts. 2G5 for repeated readings. |
| **2J4** Committee vote | Five members sign votes, and three approvals open a fund | Families, signatures, timeouts, agreement of members | 2F1 to 2F3. 2G4 for more than one order. |
| **2J5** Post-quantum handshake | The signed KEM exchange with ML-KEM | An unavailable scheme becoming available | 2H4 |

2J2 can start first. 2J1 follows with the Merkle part of 2K6. Their obstacles should reorder the other items.

**What each page reports**

| Question | Example for 2J1 |
|---|---|
| Can it be written? | Yes, without a compiler change |
| Can it be run? | On both engines, up to a stated number of entries |
| What is checked for all inputs? | For four entries, a proof is accepted for its own entry only |
| What is only tested? | Published or independently computed roots and proofs |
| What has no evidence? | That the log shows everyone the same root |

**Accept when**

- The program runs in CI from source and, if builds support it, from a build, with one seeded transcript.
- Results are compared with published vectors or an independent implementation, and the source of each vector is recorded.
- At least one altered input is refused for each check in the program.
- The table above is filled in. A stronger claim than the evidence gives is a review failure.
- Gas, frame size and running time are recorded, so that limits show up before users meet them.

## Acceptance for every item

- The rule, the grammar, the conformance case and the known limitation change together ([S3](SPEC.md#status), [12a](12a-known-limitations.md#change-a-limitation)).
- One success, one meaningful failure and one boundary are tested, on the interpreter and the VM where both apply.
- Programs that do not use the feature keep their bytes, results and verdicts. An intended difference has its own review.
- An unsupported combination is reported at its place and never ignored.
- A reference program uses the feature, or a listed user task needs it. Otherwise the item waits.
