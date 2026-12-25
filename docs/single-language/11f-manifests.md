# 11f · Keep failure sites in a build

[Plan](README.md) / [Tools](11-tools.md) / [Persistent artifacts](SPEC.md#persistent-artifact-compatibility)

**Stage** — D5. **Owner** — CLI and lowering. **Depends on** — the [preview commands](09d-cli.md) (P9). Related calls need [D4](11e-diagnostics.md). **Status** — implemented.

## Problem

This section describes builds before D5.

A protocol that runs from source and from its build should fail in the same way. Take `rates.mb` and `share` from [D4](11e-diagnostics.md#problem) and call `share(heads)` in a step with zero heads:

| Command | Output |
|---|---|
| `milkybar run split.mb` | ``error[V0001]: `Group_step_bill_0` trapped: DivisionByZero`` at `rates.mb:2:12` |
| `milkybar run o/Split` | ``error[V0001]: `Group_step_bill_0` trapped: DivisionByZero`` without a file, function or line |

[V2](SPEC.md#execution) asks for the original site of an executed failure, also in a called function. The build cannot give one, because its manifests record too little:

| Failure in a build | Reported then | Missing in |
|---|---|---|
| Trap in the root | No place, although the map has the line | `run`. The map has no column or byte range. |
| Trap in an imported module | No place | `milkybar-lower-map-1`, which records line 0 for every other file |
| False assertion in the root | The line, inside the message | `rejection_tags` in `milkybar-lower-manifest-3` |
| False assertion in an imported module | The function | The same |
| False contract | "assertion" instead of "precondition", without the call | The same |
| Failure in an implementation of an operator | The implementation, not the operator that [M16](SPEC.md#operators-on-user-types) names | The map |
| Blocked role | No place, instead of the send | The entry manifest |

## What is delivered

| Part | Rules and cases | Commit | Tests |
|---|---|---|---|
| `build.json` with its inventories, checked before execution | [O7, O8](SPEC.md#persistent-artifact-compatibility), C61, C62 | `68bfbd65` | [unified_cli.rs](../../crates/milkybar-cli/tests/unified_cli.rs) `a_build_records_its_inputs_and_repeats_exactly`, `c61_a_changed_payload_is_rejected_before_execution`, `c62_an_unknown_or_inconsistent_build_never_runs`, `a_build_does_not_follow_symlinks` |
| Safe publication | [O9](SPEC.md#persistent-artifact-compatibility), [01a](01a-outputs.md) | `68bfbd65` | [bundle.rs](../../crates/milkybar-cli/src/unified/bundle.rs) `a_failure_after_the_first_artifact_keeps_the_selected_build` |
| One source map per artifact | [O9](SPEC.md#persistent-artifact-compatibility) | `6de137b0` | [unified_cli.rs](../../crates/milkybar-cli/tests/unified_cli.rs) `a_build_shares_one_source_map_per_artifact` |
| The contract mode | [O7](SPEC.md#persistent-artifact-compatibility), [F2](SPEC.md#properties) | `0630c20c` | The same file, `a_false_contract_rejects_an_entry_of_a_run_and_of_its_build` |
| Threats and goals. What the format cannot record is unsupported. | [O9](SPEC.md#persistent-artifact-compatibility), C124 | `a495c637` | The same file, `c124_goals_change_no_run_and_a_build_records_them`, `a_build_refuses_a_declaration_that_its_manifest_cannot_record` |
| An unknown format of an entry manifest or a map is `unsupported` | [O7](SPEC.md#persistent-artifact-compatibility), [S2](SPEC.md#status), C62, D5-5 | [#441](https://github.com/KodeyThomas/milkybar/pull/441) | The same file, `d5_5_an_unknown_entry_manifest_format_is_unsupported`, `d5_5_an_unknown_source_map_format_is_unsupported` |
| Readers for legacy artifacts | [O7](SPEC.md#persistent-artifact-compatibility), C60 | `68bfbd65` | [builds.rs](../../crates/milkybar-cli/tests/unified/builds.rs) `c60_entries_from_earlier_compilers_run_outside_a_build` |
| The [library manifest](08-library.md#scope), from which the compiler embeds `std/` | [N1](SPEC.md#names) | `840ba7de`, `b5ebc2b4` | [stdlib_manifest.rs](../../crates/milkybar-lang/tests/stdlib_manifest.rs) `the_manifest_lists_every_library_file`, `a_bad_entry_is_rejected_by_name` |
| The [project file](11a-project.md), stage D6 | [O10–O12](SPEC.md#project-files), C151–C159 | `ce7158ba` | [project.rs](../../crates/milkybar-cli/tests/unified/project.rs) |
| Sites of failures in a build, with the calls that led to them | [V2, V3](SPEC.md#execution), [O7–O9](SPEC.md#persistent-artifact-compatibility), C172–C176 | [#449](https://github.com/KodeyThomas/milkybar/pull/449) | [builds.rs](../../crates/milkybar-cli/tests/unified/builds.rs) `d5_1_…` to `d5_8_…` |

## The formats

`build.json` stays `milkybar-build-1`: it already lists source maps, and none of its fields changes. The two files below it get a new version, for protocol and function builds alike.

`milkybar-lower-map-2` replaces the root lines of version 1 with sites:

```json
{
  "format": "milkybar-lower-map-2",
  "artifact_sha256": "27032a61…",
  "sources": ["rates.mb", "split.mb"],
  "sites": [[0, 7, 15, 1, 8], [0, 60, 73, 2, 12], [1, 32, 37, 3, 4], [1, 70, 100, 4, 12]],
  "functions": [["rates.mb::per_head", 0, 38, 0], ["share", 38, 56, 2]],
  "positions": [[5, 1], [44, 3]],
  "operators": []
}
```

The byte ranges, lines and columns are those of the example. The digest is cut, and the lists are shortened.

| Field | Meaning |
|---|---|
| `sources` | Logical paths, each also in `sources` of `build.json` |
| `sites` | Distinct sites as source, first byte, end, line and column ([L2](SPEC.md#source)) |
| `functions` | Name, first position, end and site of the declaration. The site is null for code that no source declares, such as the wrapper of an entry. |
| `positions` | Position in the bytecode and its site. If several have one position, the last is the one that a run from source reports. |
| `operators` | The sites that are calls of an operator's implementation |

`milkybar-lower-manifest-4` is version 3 with two changes:

| Field | Meaning |
|---|---|
| `rejection_tags` | Tag, function, site, scope and blame. The blame is null, `["precondition", site]` with the call or null for the host, or `["postcondition", site]` with the return. |
| `inbox` | For each message that the entry receives, in the order of the protocol manifest, the site where it is sent. Empty for a handler, because several statements can send what it receives. |

## Decisions

D5 implements every row, with the related sites of calls that [D4](11e-diagnostics.md) gives a run from source. The user approved the new formats, a build without source text and unlisted files that are ignored. The [approved choices](11-tools.md#approved-choices) have the rejected alternatives.

| Decision | Rule | Cases |
|---|---|---|
| A build that fails reports the code, status, message, site and related sites of a run from source with the same seed. | [V2, V3](SPEC.md#execution), [O1, O3](SPEC.md#outcomes), C08 | D5-1, D5-2 |
| A path in a site is the one in `sources`, relative to the directory of the root. A run from source names the same file as the command found it. | [L2](SPEC.md#source), [O8](SPEC.md#persistent-artifact-compatibility) | D5-2 |
| A build records positions and no source text. `run` does not look for the sources, which can be absent or changed. The terminal shows path, line and column without the line of code. | [O8](SPEC.md#persistent-artifact-compatibility) | D5-3 |
| Builds write the new formats. No command writes the older ones, and `run` and `lower exec` read both. | [O7, O9](SPEC.md#persistent-artifact-compatibility), C60 | D5-4 |
| A build with versions 2 or 3 and map 1 still runs and reports what it records. It is never rewritten. | [O7](SPEC.md#persistent-artifact-compatibility), C60 | D5-4 |
| An unknown format of an entry manifest or a map is `unsupported`, as it is for the other two manifests. | [O7](SPEC.md#persistent-artifact-compatibility), [S2](SPEC.md#status), C62 | D5-5 |
| A map that contradicts itself or the build is rejected before execution: a source that `build.json` does not list, an index outside its list, an end before its start, a line or column 0, or a position out of order or outside its function. | [O8, O9](SPEC.md#persistent-artifact-compatibility), C61 | D5-6 |
| Sites explain a failure and never decide one. Bytecode, gas, deliveries and outcomes stay the same. The build gets another name once, because its manifests change. | [O1](SPEC.md#outcomes), [O7](SPEC.md#persistent-artifact-compatibility), C01, C02 | D5-7 |
| Equal inputs give equal bytes. Sites are sorted by source, start and end. | [O8](SPEC.md#persistent-artifact-compatibility), [V3](SPEC.md#execution) | D5-7 |

## Implementation

1. [exec.rs](../../crates/milkybar-cli/src/exec.rs) writes the entry manifests and maps, and [sidecar.rs](../../crates/milkybar-host/src/build/sidecar.rs) reads every format. One reader turns all versions into the same value. The older ones have no sites, only lines of the root.
2. A [source map without text](../../crates/milkybar-lang/src/span.rs) holds the files of a build and the lines and columns of their recorded sites. The code that prints a diagnostic takes it like the sources of a run.
3. [session.rs](../../crates/milkybar-cli/src/unified/session.rs) turns the cause of a failure into a finding, for a run from source and for a build. Both find the open calls through [`Sites`](../../crates/milkybar-lower/src/lib.rs), by the second execution of D4.
4. The [scaling baseline](01b-scaling.md#gate) records the new sizes. The line tables and the passes over an artifact stay the same in number. A function build has one more file, its map.

[O9](SPEC.md#persistent-artifact-compatibility) names the formats and the commands that write them. The [retirement plan](01c-legacy-retirement.md#what-can-be-deleted) lists the ones that stay.

## Not in this stage

| Part | Where it belongs |
|---|---|
| A nested format for event protocols, with the entry limits of H18 | [B7](06-transitions.md#rules-for-many-participants) adds `milkybar-event-manifest-1`, and [2H3](13a-phase-two-work.md#h-execution-and-runtime) adds version 2 with threats, goals and declared primitives, as O9 says |
| Timed goals, `interleave` and `rom` in the manifest of a protocol with steps | Unsupported in a build until a format can record them ([01c](01c-legacy-retirement.md#goals-and-timed), C129) |
| A digest of the compiler in `compiler` | Not planned. Two development builds of one version that produce the same files would give one program two build names, and O7 does not decide compatibility by compiler. |
| A command that prints a manifest | Not planned. The files are JSON. |

## Acceptance

C172 covers D5-1 and D5-2, C173 D5-3, C174 D5-4, C62 D5-5, C175 D5-6, and C176 D5-7 and D5-8.

| Case | Input | Expected observation |
|---|---|---|
| D5-1 | Build and run a protocol with a trap in a step, a trap in `verify` without a role, a false assertion, a value without an encoding and a role that is blocked. Run each from source too. | Equal codes, statuses, messages and sites, down to the byte |
| D5-2 | Repeat with failures in an imported module, in `std/`, in an operator's implementation and, with `--contracts`, in a precondition and a postcondition. Put the root in a subdirectory and import `../rates.mb`. | Equal again, with the related sites and their order. The paths are those in `sources`. |
| D5-3 | Delete the sources, then change them, and run the build | The same output both times, without a line of code |
| D5-4 | Run a tracked build with map 1, one with version 2 manifests and a legacy artifact. Run `lower exec` on an entry of a new build. | Outcomes and lines as before, and no file changes. The entry runs. |
| D5-5 | Change the format of an entry manifest to version 5, then of a map to version 3, and update every digest above it | Stage `verify` is `unsupported` and `execute` is skipped, both times |
| D5-6 | With valid digests, name an unlisted source, use a site index past the end, swap a start and an end, use line 0 and put two positions out of order | `verify` is `failed` in each case. Nothing runs. |
| D5-7 | Build every tracked root with the compiler before and after the change, and twice after it | Equal bytecode, gas and transcripts. The two later builds have the same name. |
| D5-8 | Add a file to a build that `build.json` does not list | The build runs as before |
