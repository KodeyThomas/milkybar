# 09d · Give users one command vocabulary

[Plan](README.md) / [P9 in the migration](09-migration.md)

**Owner** — CLI. **Depends on** — [safe publication](01a-outputs.md) and [mixed-root lowering](09c-lowering.md).

## Proposed command contract

During preview, expose the new behaviour behind an explicit `--unified` option. The table shows the target interface after the default switch. Keep old invocations and their output contracts covered by integration tests.

| Proposed command | Behaviour | Existing interface retained |
|---|---|---|
| `milkybar check FILE` | Resolve and check the complete root | `check` and `lang check` |
| `milkybar check FILE --all --profile default` | Report every requested stage without publishing artifacts | New capability |
| `milkybar test FILE` | Run root tests in source order | `lang test` |
| `milkybar build FILE --out DIR` | Build the selected protocol with the default profile | `compile` with its existing explicit profile rules |
| `milkybar build FILE --entry NAME --out DIR` | Build an exported root entry | `lower compile` |
| `milkybar run FILE` | Run the sole protocol, require selection if ambiguous | `run` |
| `milkybar run FILE --events EVENTS` | Replay a supplied event list, in the format [`milkybar-events-1`](schemas/events-v1.schema.json), on a protocol with handlers. `--event-limit N` limits the dispatches, 10,000 by default. `--policy fifo-v1` also delivers what the handlers send, see [H8](SPEC.md#delivery-policies). `--tamper`, `--drop` and `--trace` are refused | New capability |
| `milkybar scan FILE` | Report one verdict per goal in the text, JSON and exit codes of today's `scan` | `scan` |
| `milkybar audit FILE` | Show flow diagnostics and explicit releases | `lang audit` |
| `milkybar inspect FILE --ir` | Display typed definitions and the protocol plan | `lang ir` |
| `milkybar fmt FILE...` | [Lay out source](11b-formatter.md) without changing a token, or list the files that would change with `--check` | New capability |
| Any of these but `scan` with `--project PROJECT [TARGET]...` instead of `FILE` | The same request for each selected target of a [project file](11a-project.md) | New capability |
| `milkybar lsp` | Show in an editor what `check` reports, see [D8](11c-language-server.md) | New capability |

## Implementation

1. Extend [flags.rs](../../crates/milkybar-cli/src/flags.rs) and [dispatch](../../crates/milkybar-cli/src/main.rs) with a shared compilation request. Validate operands before file I/O. Select results by item identity, never by retrying parsers.
2. Implement check, test, build and run for the first fixture. Require an explicit selection when there is no unique entry. Reject a test invocation with no root tests. Preserve stdin filenames and module resolution.
3. Emit [JSONL v2](SPEC.md#unified-diagnostic-stream) on unified paths. Check every record against the [record schema](schemas/unified-jsonl-v2.schema.json) and enforce the stream invariants separately. Keep legacy output unchanged. Follow [O7–O9](SPEC.md#persistent-artifact-compatibility) and the [build schema](schemas/build-v1.schema.json) for publication and loading.
4. Add help, usage errors, audit and inspection. Verify old command aliases with the [existing CLI suite](../../crates/milkybar-cli/tests). Keep existing verdict and exit-code semantics.

## Acceptance

The user can run all four preview commands on one unchanged file. `check --all` explains why a previously executable file may fail the generated secrecy check. A failed build leaves the previous build usable. The help text states which checks each command performs. Legacy outputs remain stable in terminals, pipes and JSON consumers.
