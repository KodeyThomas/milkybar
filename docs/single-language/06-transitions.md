# 06 · Represent protocols as typed transitions

[Plan](README.md) / [Effects](05-effects.md)

**Owner** — protocol compiler and host. **Depends on** — [typed program](09b-program.md). Sequential translation is required for the preview. Event syntax comes later.

## Preserve current semantics first

The [host](../../crates/milkybar-host/src/lib.rs) already runs setup once and carries selected persistent fields between sessions. An entry that fails must leave persistent state unchanged. The [protocol driver](../../crates/milkybar-proto/src/drive.rs) provides a second execution path for comparison.

Represent each transition with an owner, source span, activation condition, required inputs, allowed state fields, computation reference, outputs and permitted successors. Keep message identities and original declaration order. A computation cannot reach into another role's storage.

## Sequence of changes

1. Translate existing setup, steps and verification into a plan. Preserve entry boundaries, draw order, message order and the point where a state update becomes visible. Compare the resulting ordered calls against the current schedule.
2. Execute that plan on the existing host. Stage changes until an entry completes. A rejection drops its pending changes and outgoing messages. Compare successful, rejected, blocked and exhausted runs separately.
3. Add local conditionals and bounded iteration with the existing language rules. Enforce initialization on all paths. Keep sends inside loops out of this change.
4. Add explicit receive and logical-timeout handlers. For the first version, replay a supplied finite event list ordered by logical time and input position. Record the selected transition and the reason for termination. No wall-clock input.

   The event list is a public interface. `run --events FILE` reads one JSON object whose `format` is `milkybar-events-1`, as the [closed schema](schemas/events-v1.schema.json) defines it. Reject any other `format` and any unknown member. A change to the members or their meaning needs a new version of the format. `--event-limit N` sets the event limit of [H8](SPEC.md#delivery-policies). Refuse `--tamper`, `--drop` and `--trace` with `--events`, since they act on the steps of a protocol.
5. Implement [H5–H7](SPEC.md#role-families-and-composition). Bind role templates to named peers, expand bounded families and validate every route. Check isolation and invalid endpoints with Pool.
6. Keep replay as the default and add [opt-in FIFO](SPEC.md#delivery-policies). Test tie order, event limits and queued replies under C47–C52. Never switch schedules based on the inputs. `--policy fifo-v1` selects it and `--policy replay-v1` names the default.
7. Run verification blocks after a complete event run and report [acceptance](SPEC.md#accepting-runs) per instance and per run. Stopped and incomplete runs skip verification.
8. Add [participant indices, setup imports, family sends and size parameters](SPEC.md#which-participant-is-this). A wildcard route may stay a single plan entry. Do not expand it into one record per pair of instances.
9. Store [one optional value per sender](SPEC.md#one-slot-per-sender) in an ordinary array field. Treat an indexed `set` as one update to the whole field.

## Rules for many participants

Each rule belongs to the stage that can first observe it. No new stage is needed.

| Rule | Implementing stage | Needs first |
|---|---|---|
| H1, amended for verification blocks | Events | Sequential verification entries |
| H5–H7, amended for indices, peer families and sizes | Role families | Events, constant generics |
| H10, own and sender index | Role families | Events |
| H11, setup imports | Role families | Structures and messages |
| H12, staging and atomicity | Role families | Control flow, for sends in branches and loops |
| H12, queue order and dispatch cost | Scheduling | Role families |
| H13, sizes and `where` | Role families | Constant generics |
| H14, option arrays | Bounded collections | Variants and matching |
| H14, indexed `set` | Effects | Persistent fields (R4), bounded collections |
| E6, E7 and H15 | Effects, then events | See [draws in handlers](05-effects.md#draws-in-handlers) |
| H16, complete runs and acceptance | Events | Sequential verification entries |
| H16, incomplete runs | Scheduling | Events |
| H17, no families in sequential protocols | Role families | — |
| H18, constant bounds for loops with sends or draws | Control flow | — |
| H18, entry limits | Effects | Control flow |
| O9, nested event format with the entry limits | Events | — |
| H18, dispatch and queue bounds | Scheduling | Role families |

The case for each rule is in [C80–C89 and C100](SPEC.md#draft-03-acceptance-cases). C80 and C81 close role families, C83 role families and the indexed `set`, C84 and C100 effects and C87 scheduling. C88 and C89 are the end-to-end checks and need every stage in the table.

## First event fixture

A worker starts idle. A job event increments its completed count once and emits a receipt. A timeout emits status without changing the count. A failed job changes neither count nor receipt queue. Test simultaneous events in both supplied orders and repeat each run byte-for-byte.

## First many-party fixtures

Use the two complete programs in the specification, [threshold reconstruction](SPEC.md#worked-program-threshold-reconstruction) and [commit then reveal](SPEC.md#worked-program-commit-then-reveal). Run the honest trace and every adversarial trace shown there. The forged share that yields a wrong secret is an expected result. Do not hide it by treating the sender index as authenticated.

## Acceptance

Run the existing [state](../../crates/milkybar-host/tests/state.rs), [aborted-session](../../crates/milkybar-host/tests/aborted_session.rs) and [scripted-network](../../crates/milkybar-host/tests/scripted.rs) suites unchanged. Add explicit results for no enabled handler, event limit and exhausted gas. A completed schedule describes that execution only. Keep any broader unsupported analysis unresolved.
