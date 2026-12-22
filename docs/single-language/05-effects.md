# 05 · Make permissions visible at the call site

[Plan](README.md) / [Effect rules E1–E8](SPEC.md#effects) / [Protocol execution](06-transitions.md)

**Owner** — type checker. **Depends on** — [resolved declarations](04-modules.md) from P5. Produce summaries in P6 for the [typed program](09b-program.md) in P7.

## First release

Permit a role to call an ordinary function only when its behaviour is understood. Begin with pure local computation, including local mutation, and separately record whether it may reject or trap. An ordinary function cannot gain access to a role's state by virtue of its caller.

| Operation | Pure function | Role entry | Property |
|---|---|---|---|
| Read parameters, compute, update locals | Yes | Yes | Yes |
| Assert a condition | Record possible failure | Reject according to entry rules | Report the failed condition |
| Draw randomness | No | Explicit draw | No |
| Read or write role state | No | Own declared fields | No |
| Send or receive | No | Explicit protocol operation | No |
| Observe logical time | No | Later event model only | No |

## Implementation

1. Add a summary to each resolved function. Record effects with their source sites, then propagate through direct calls in dependency order. Keep existing recursion rejection. Unknown imported effects are an error in a restricted context.
2. Check summaries where a function is used. A disallowed call points to the call site and the first operation requiring permission, including across an import.
3. Preserve separate [secrecy checks](../../crates/milkybar-lang/src/secrecy.rs). Pure computation can still depend on a secret. Public visibility of a function never makes its result public. Keep the existing [analyzer](../../crates/milkybar-core/src/analyzer.rs) for the [label checks of sequential protocols](SPEC.md#labels-in-sequential-protocols), as the [Secrecy family](01c-legacy-retirement.md#protocols) plans.
4. After the pure subset ships, add private role helpers with `effects(state)` and `effects(time)`. Bind the current instance when entering the helper. Keep transport, draws and scheduling explicit in protocol code. The [Tickets example](SPEC.md#stateful-helpers) defines the rollback boundary.

Role helpers with `effects(state)` are available in sequential protocols. A call that changes a field is the whole value of a `let`, an assignment, a `set` or a `return`, or a statement of its own. A field that a helper uses is declared with its type. `effects(time)` waits for handlers, and a helper takes no `<..>` parameters and no contract yet.

## Draws in handlers

Implement with the first event handlers. The rules are the amended [E6 and E7](SPEC.md#stateful-helpers) and [H15](SPEC.md#draws-in-handlers).

| Rule | Implementing stage | Work |
|---|---|---|
| E6, amended | Effects | Permit an explicit draw in a handler body. Keep rejecting one in a helper. |
| E7, amended | Effects | Record each draw site with its type and its place in evaluation order. |
| H15, checking | Effects | Reject unsupported draw types and positions. Label drawn values secret. |
| H15, execution | Events | Supply 64-byte slots in dispatch order and record how many each entry consumed. |
| H18, `max_entry_sends` and `max_entry_draws` | Effects | Compute static maxima over branches and loops and compare them with the profile. |

The host may pass an entry its static maximum of slots, but only executed draws count as consumed. A rejected VM entry must therefore report its consumed count. Do not infer it from the failing source line, since a draw can sit in a loop. Legacy and sequential draws keep their current order and derivation. A named field uses [M22](SPEC.md#wide-moduli) in sequential and event protocols.

## Tests

In the first release, call a pure validator from a test and a role. A helper referencing an unbound role field must fail resolution. A pure helper with a failing assertion must preserve the assertion's location. Check that a secret-dependent public return is still rejected by [qualifier tests](../../crates/milkybar-lang/tests/qualifiers.rs).

For the Target extension run [C19–C26](SPEC.md#permissions-and-messages). Also reject a module helper trying to capture the caller's state and a helper naming another role's field. Preserve the distinction between an inferred read set and the declared state permission.

For handler draws run [C84 and C100](SPEC.md#draft-03-acceptance-cases) in the interpreter and the VM. Compare the consumed count of the rejected entry as well as the final state. Add a draw in a loop with a runtime bound and expect a static rejection.
