# 09 · Execute the migration in reviewable changes

[Plan](README.md) / [Release criteria](10-release.md)

**Proposed sequence.** Owners below refer to code areas. Assign a named reviewer when opening each change. The identifiers below are local to this plan. Each row describes a reviewable outcome, which can be split into smaller behaviour-preserving changes as needed.

## Start here

Open P1 and P2 independently. P1 captures the current behaviour before touching the parser. P2 prevents accidental loss of source files. The benchmark work can run alongside both. Do not wait for generics, a new VM or an event scheduler to ship the first mixed file.

| Change | Owner | Needs | Deliverable and merge evidence |
|---|---|---|---|
| P1 | CLI tests | — | [Inventory](01-baseline.md) with named expected failures and no skipped roots |
| P2 | CLI output | — | [Collision protection](01a-outputs.md) with unchanged input bytes and previous build on failure |
| P3 | Frontend | P1 | [Source registry](09a-diagnostics.md) with byte-for-byte legacy JSON tests |
| P4 | Parser | P3 | [Shared scanner and expressions](03-grammar.md) with precedence, literal and recovery comparisons |
| P5 | Modules | P4 | [Mixed declarations](04-modules.md) resolve one function ID in two callers and expose direct call edges |
| P6 | Checker | P5 | [Boolean types and role scope](07-types.md), [pure call rules](05-effects.md) and negative tests |
| P7 | Protocol compiler | P6 | [Typed program](09b-program.md) and [sequential plan](06-transitions.md) preserve entry boundaries and ownership |
| P8 | Lowering | P7 | [Direct lowering](09c-lowering.md) for the first fixture, VM and interpreter agree |
| P9 | CLI | P2, P8 | [Preview commands](09d-cli.md) check, test, build and run both versions of Approval |
| P10 | Integration | P9 | [Preview gate](10-release.md) passes on a fresh checkout with legacy commands unchanged |
| P11 | Types and lowering | P9 | [Existing language types](07-types.md) in functions, roles and messages, one family per change: integers, then arrays and structures, then fields. [Wire bytes](SPEC.md#message-and-storage-lifetimes), rejections and traps agree on the VM and interpreter, legacy output unchanged. Fields in messages need an approved encoding first |

## Parallel work and later releases

| Track | Start after | Finish condition |
|---|---|---|
| Performance | P1 | [Compiler work counts](01b-scaling.md) and reproducible benchmark report |
| Legacy retirement | P11 | [One feature family per change](01c-legacy-retirement.md). Convert the examples each family unlocks, keep their meaning and verdicts, then delete the old frontends. |
| Mathematics | P10, P11 | [Static generics](02-algebra.md), then [library extensions](08-library.md). Develop [numeric layout](02a-numbers.md) independently. |
| Specifications | P10, P11 | [Bounded functional properties](02b-properties.md) report precise coverage and failures |
| Protocol authoring | P10, P11 | [Distinct types and variants](07-types.md), then [events and composition](06-transitions.md) |
| Default switch | Legacy retirement and performance gates | [Release checklist](10-release.md) signed off |

## How to back out

Until the default switch, `--unified` selects the new frontend once per invocation. Never retry rejected input through the other one. A converted example is [compared](01c-legacy-retirement.md#convert-an-example) with its old version for as long as the old frontend exists.

If a converted example loses its meaning or a verdict gets weaker, revert its conversion, keep the failing pair as a test and report the construct as unsupported until it is fixed. Delete old internals in a separate change, after everything that uses them has moved, so that a revert restores them whole. After the switch, the way back is to revert the change. No old path is kept as a fallback.

## Review discipline

A refactor must preserve semantics. A new behaviour needs its own tests and documented compatibility decision. Keep [repository checks](../../AGENTS.md) blocking. Do not change conformance vectors or expected verdicts to conceal a migration difference.
