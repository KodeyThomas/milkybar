# 13 · What to build after the migration

[Plan](README.md) / [Work items](13a-phase-two-work.md) / [Standard library](13b-standard-library.md) / [Known limitations](12a-known-limitations.md) / [Release criteria](10-release.md)

**Status** — proposal, baseline `27b284b8`. This page, [13a](13a-phase-two-work.md) and [13b](13b-standard-library.md) are not normative. They change no rule, schedule nothing and block no release. They can become a plan only after R8 (stable reference) and the maintainer's [decisions](#decisions-for-the-maintainer). Until then the [specification](SPEC.md) decides what a program means.

**Owner** — release maintainer. **Depends on** — R7 (removal of duplicate internals) and R8.

## Proposed direction

Milkybar can already write and run much more than it can analyse. Phase 2 should close that gap for a few complete programs, not add syntax for its own sake.

1. **Say what was not checked.** Report undecided goals, show several sessions, and compare the members of a finished run.
2. **Finish one authenticated channel.** Write it, run it, test its parts and get a useful verdict.
3. **Then many parties.** Declared primitives in families, tolerated bad messages, and bounded analysis of event orders.
4. **Then deployment.** Run one role of a build inside another program.

The [standard library](13b-standard-library.md) runs through all four. Its foundations come in stage 1, and each later stage adds what its reference program needs. A gap that a library can close does not become a language change.

## Start from what people want to do

*Write*, *run* and *verify* are separate questions. A program can be expressible without being executable, and executable without any evidence that it is secure.

| Task | Write | Run | Verify | Workaround today | Work |
|---|---|---|---|---|---|
| Split a bill exactly and check that no cent is lost | Yes | Yes | Yes, over finite inputs or samples | Nested `match` for each fallible step | [2K2](13b-standard-library.md#work-items), [2E2](13a-phase-two-work.md#e-language-and-mathematics) |
| Limit a client to two requests, as [quota.mb](../../examples/unified/quota.mb) does | Yes | Yes, with `run --sessions 3` | The rule: yes. The limit across sessions: only by a run. | — | [2H1](13a-phase-two-work.md#h-execution-and-runtime) (done) |
| Prove that a release is in a public log (Merkle inclusion) | Yes | Yes | Functions: finite inputs. Protocol goals: `UNSUPPORTED`. | None needed since [2J1](13a-phase-two-work.md#j-reference-implementations) | — |
| Turn a received record into numbers and names, and refuse a damaged one | Yes | Yes | Yes, over finite inputs or samples | None needed since [2K4](13b-standard-library.md#work-items) | — |
| Send a sensor reading over a channel with a shared key | Yes | Yes | Secrecy `HOLDS` in [psk_channel.mb](../../examples/primitives/psk_channel.mb). Agreement that relies on a MAC or signature is never `HOLDS`. | None for agreement | [2G3](13a-phase-two-work.md#g-verification) |
| Agree on a key with a signed exchange | Yes | Yes | Both goals of [signed_dh.mb](../../examples/primitives/signed_dh.mb) are `UNKNOWN` | [signed_kem.mb](../../examples/primitives/signed_kem.mb), whose client key `HOLDS` | [2G3](13a-phase-two-work.md#g-verification) |
| Add a price limit to a protocol that has goals | Yes | Yes | Every goal becomes `UNSUPPORTED` | Remove the integer code from the scanned file | [2G2](13a-phase-two-work.md#g-verification) |
| Process jobs with timeouts, as [jobs.mb](../../examples/unified/jobs.mb) does | Yes | Yes, for a supplied event list | Goals are `UNSUPPORTED` | Try event lists one by one | [2G4](13a-phase-two-work.md#g-verification) |
| Check that all committee members recorded the same result | **No** | — | — | Send every result to an extra observer role | [2F1](13a-phase-two-work.md#f-composition-and-many-parties) |
| Keep a vote going after one malformed ballot | **No** | The run stops | — | Leave the ballot out of the event list | [2F3](13a-phase-two-work.md#f-composition-and-many-parties) |
| Give a role of a protocol with steps its own private input | **No** | — | — | A constant or a random draw | [2F4](13a-phase-two-work.md#f-composition-and-many-parties) |
| Use a post-quantum key exchange (ML-KEM) | Yes | **No**, `M1001` | Partly, by `scan` | `dhkem_x25519_hkdf_sha256`, which is not post-quantum | [2H4](13a-phase-two-work.md#h-execution-and-runtime) |
| Run one built role inside a service | Yes | Yes, with [milkybar-role](../../crates/milkybar-role/README.md), for a protocol with steps | — | None for steps | [2H2](13a-phase-two-work.md#h-execution-and-runtime) (done) |

`HOLDS` always means within the printed bounds and assumptions. See [Analysis](12a-known-limitations.md#analysis) for what each verdict covers.

## Finish Phase 1 first

These belong to R7 or R8. None is a Phase 2 feature.

| Work | Stage |
|---|---|
| Close the open boxes of the [release criteria](10-release.md) | R8 |

[#488](https://github.com/KodeyThomas/milkybar/pull/488) has restored the warnings for [unused imports and items](12a-known-limitations.md#unused-imports-and-items). [#564](https://github.com/KodeyThomas/milkybar/pull/564) has added the notice about undecided goals (2I1).

A regression found on the way is a Phase 1 fix, even if a Phase 2 item would hide it.

## Priorities

Sizes are estimates: S is about one reviewable change, M a few, L a project with its own design. Within a stage, the order is the priority.

| Stage | Items | Size | Result for a user |
|---|---|---|---|
| **1 · Honest and visible** | 2I1 undecided goals (done) | S | A clean `check` no longer looks like a security result |
| | 2H1 several sessions (done) | S | `quota.mb` shows its third request being refused |
| | 2F1 checks across members | S–M | "All members agree" can be written and checked after a run |
| | 2G7 timing on hardware | S | Which operations keep their timing on a real processor is measured, not assumed |
| | 2K1 library policy (done), 2K12 library evidence (done) | S + M | An author knows which modules to use and what supports them |
| | 2K2 `Option` and `Result`, 2K3 collections, 2K4 bytes (done) | S + M + M | Examples stop defining `is_some`, `filled` and byte loops again |
| | 2J2 expenses, 2J1 inclusion proof with its part of 2K6 (done) | M each | Two complete programs show the language at its strongest |
| **2 · One real channel** | 2G1 passive network | S | Honest-network goals are not given up for forged messages |
| | 2G2 goals beside ordinary code | L | A price limit does not remove every verdict |
| | 2G3 agreement and signed exchange | L | The two channel tasks above can get a verdict |
| | 2K6 cryptographic interfaces, 2K8 state helpers (done) | M each | Failures are unmistakable, and replay checks are not rewritten |
| | 2E3 hash in tests, 2J3 sensor channel | S + M | One program covers writing, running, testing and analysis |
| | 2K5 mathematics, 2K9 testing (done), 2K11 API reference (done) | M each | Every public function has a contract, an example and laws to test |
| **3 · Many parties** | 2F2 primitives in families | M | A committee can use `sig` and `mac` as two parties do |
| | 2F3 contained rejection | M | A vote survives a bad ballot, and the run says so |
| | 2G4 bounded event orders | L | More than one order is checked, with stated bounds |
| | 2G5 persistent state | L | The sensor channel gets a verdict on repeated readings |
| | 2K7 protocol and session helpers (done without primitives) | M | Two protocols share one voting role |
| | 2J4 committee vote | M | The complete many-party program |
| **4 · Use elsewhere** | 2H2 one role in a service (done for steps), 2H3 event builds (done) | L + M | A build is usable without the command line tool |
| | 2H4 ML-KEM measurement | M | A decision based on cost |
| | 2E2, 2F4, 2G6, 2I2, 2I3 | M each | Shorter error handling, private inputs, wider properties, better editing |
| | 2K10 iterators | M | Only if two real programs show that they help |

Priorities P0, P1 and P2 of the library match these stages: P0 is stage 1, P1 is stages 2 and 3, and P2 is stage 4.

Stage 1 needs no new analysis, so it cannot create a false `HOLDS`. Stage 2 can, which is why it comes with [stricter evidence](13a-phase-two-work.md#evidence-for-a-stronger-verdict).

## Dependencies

Everything waits for R7, R8 and the decisions below. 2I1 was a release fix and is done.

```text
2H1 sessions ────────────────┐
2E3 hash in tests ───────────┼─► 2J3 sensor channel ─► its verdict on repeats
2G2 ordinary code ─► 2G3 ────┘                              ▲
                                  2G5 persistent state ─────┘

2F1 members ───────┬─► 2G4 event orders
2F2 primitives ────┼─► 2J4 committee vote
2F3 rejection ─────┘

2H3 event builds ──► 2H2 one role in a service, for handlers
2H4 ML-KEM ────────► 2J5 post-quantum handshake

2K1 policy ─┬─► 2K2 Option ─┬─► 2K3 collections ─┬─► 2K7 protocols
            │               ├─► 2K4 bytes ───────┤
            │               │                    └─► 2K6 crypto ─► 2J1 log
            │               └─► 2K8 state helpers ─► 2J3
            ├─► 2K12 evidence ─► 2K5 mathematics, 2K6 crypto
            └─► 2K9 testing, 2K11 API reference
```

- **No predecessor:** 2E3, 2G1, 2G6, 2G7, 2H4, 2K1 and 2J2.
- **2K1 before other library work.** Names and errors are hard to change once people import them.
- **2F2 before templates that sign or encrypt** in 2K7. The rest of 2K7 can go first.
- **2G2 before 2G3.** Both change what the engine reads, and a real channel has ordinary code in it.
- **2F1 before 2G4.** The claim worth checking over many orders is usually about several members.
- **2H2** can start with protocols that have steps.

## Not goals

- **Universal expressibility.** Some protocols will stay awkward or impossible. Each reference program lists what it leaves out.
- **A general prover.** `scan` stays a bounded search with a few proof rules. Use Tamarin or ProVerif for an unbounded proof.
- **Finding weaknesses in cryptographic schemes.** Schemes are used through established interfaces and tested against published vectors.
- **Our own cryptographic designs.** Reference programs follow published constructions and are examples, not audited products.
- **Relaxing bounds.** Recursion, unbounded loops, roles created at run time and shared storage stay [excluded](12a-known-limitations.md#outside-this-version).
- **Hidden trust.** A sender index is not an identity ([H10](SPEC.md#which-participant-is-this)), a family send is not an agreed broadcast ([H12](SPEC.md#sending-to-a-family)), and a missing scheme is never replaced ([Y11](SPEC.md#declared-primitives)).
- **Wire compatibility with TLS or Signal.** Declared primitives frame their inputs ([Y5](SPEC.md#declared-primitives)), so their bytes differ.

## Decisions for the maintainer

| # | Question | Recommendation | Affects |
|---|---|---|---|
| 1 | Is the missing notice about undecided goals a release fix? [S2](SPEC.md#status) says a goal is never silently discarded, but [O1](SPEC.md#outcomes) listed only properties as unchecked. | **Decided: yes, before signoff.** Done in [#564](https://github.com/KodeyThomas/milkybar/pull/564). | 2I1 |
| 2 | May an event protocol have an unnamed `verify`? [H16](SPEC.md#accepting-runs) forbids it. | Yes, after a complete run only, reading committed fields | 2F1 |
| 3 | May `scan` decide a goal that an unsupported construct cannot affect? [K2](SPEC.md#values-outside-the-engine-input) makes every goal `UNSUPPORTED`. | Yes, if the independence is computed and every doubt keeps `UNSUPPORTED` | 2G2 |
| 4 | May a run continue after a rejected entry? [H9](SPEC.md#delivery-policies) stops it. | Only under a new, recorded policy. Today's behaviour stays the default. | 2F3 |
| 5 | What does a completed search of all orders of an event list report? | A result of its own that names the list and the bounds. Do not reuse `HOLDS` until its meaning for events is specified. | 2G4 |
| 6 | Where do private inputs come from, and does a build record them? | A file given to `run`. The build records names and types, never values. | 2F4 |
| 7 | Is there a supported Rust interface for running a role? | Yes, one small crate with its own version. The other crates stay internal. | 2H2 |
| 8 | Which cost makes ML-KEM in ordinary bytecode acceptable? | Fix the limit before measuring. Propose a new instruction only if it is missed. | 2H4 |
| 9 | Do the approved engine designs without specification rules (XOR, hash to group, low-entropy secrets, state rollback) belong to this language version? | Take persistent state only, as part of 2G5. Give the others a rule or a clear no. | G |
| 10 | Who reviews changes that can make a verdict stronger? | A named second reviewer for every such change | 2G1–2G5 |
| 11 | What does a public library item promise? | Signature, errors, bytes and secrecy labels stay. Gas may change after review. Existing paths stay. The [library policy](14b-library-reference.md#library-policy) says so since 2K1. | 2K1 |
| 12 | May an author import internal modules such as `std/prims.mb`? | No, once public interfaces replace them. The example of [H11](SPEC.md#which-participant-is-this) no longer needs them. This is a breaking change and needs a rule. | 2K1, 2K6 |
| 13 | How does the library report an error? | `Option` for one reason, `Result` with a named `enum` for several. Keep the old functions until nothing uses them. | 2K1–2K6 |
| 14 | Should the parser go on after a syntax error? It stops at the first one in a file, so `check` and the editor show one at a time. | Yes, at the next item, if no error is shown that only follows from an earlier one | I |

## Before this becomes a plan

- [ ] R7 and R8 are complete, and the [release criteria](10-release.md) are signed off.
- [ ] Every gap in [13a](13a-phase-two-work.md) and [13b](13b-standard-library.md) is checked again with the release binary. Rows that no longer hold are removed.
- [ ] The decisions above are recorded. Accepted ones become numbered rules and cases in the specification, in the change that implements them.
- [ ] Each accepted item has an owner and a reviewer.
