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
5. Implement [H5–H7](SPEC.md#role-families-and-composition). Bind role templates to named peers, expand bounded families and validate every route. Check isolation and invalid endpoints with Pool.
6. Keep replay as the default and add [opt-in FIFO](SPEC.md#delivery-policies). Test tie order, event limits and queued replies under C47–C52. Never switch schedules based on the inputs.

## First event fixture

A worker starts idle. A job event increments its completed count once and emits a receipt. A timeout emits status without changing the count. A failed job changes neither count nor receipt queue. Test simultaneous events in both supplied orders and repeat each run byte-for-byte.

## Acceptance

Run the existing [state](../../crates/milkybar-host/tests/state.rs), [aborted-session](../../crates/milkybar-host/tests/aborted_session.rs) and [scripted-network](../../crates/milkybar-host/tests/scripted.rs) suites unchanged. Add explicit results for no enabled handler, event limit and exhausted gas. A completed schedule describes that execution only. Keep any broader unsupported analysis unresolved.
