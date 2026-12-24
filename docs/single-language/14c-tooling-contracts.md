# 14c · Use Milkybar from another tool

[Plan](README.md) / [Developer tools](11-tools.md) / [Outcomes](SPEC.md#outcomes)

To gate a script or CI job on `check`, `test`, `build` or `run`, add `--json` and accept the result only when the process exits 0 and the last record is a `summary` with `"ok": true`. `scan` is different: it has its own [output](#read-scan-results) and [exit statuses](#exit-statuses). None of the first four commands gives a protocol verdict ([O2](SPEC.md#outcomes)).

| You need | Go to |
|---|---|
| A command or flag | [Commands](#commands-and-flags) |
| What an exit status means | [Exit statuses](#exit-statuses) |
| To parse results | [Diagnostics](#diagnostics), [JSONL records](#jsonl-v2-records), [worked example](#worked-example-gate-on-a-test-run), [`scan`](#read-scan-results) |
| To publish or run a build | [Builds](#publish-and-load-a-build) |
| To know whether an old file still works | [Old artifacts](#old-artifacts), [certificates](#model-check-certificates) |
| To plan for upgrades | [Proposed breaking-change policy](#proposed-breaking-change-policy) |

## Commands and flags

`milkybar <command> --help` prints the same list with a description of each flag. Flags and operands can come in any order, and a flag's value is the next argument. `--color auto|always|never` works on every command.

No flag chooses a language revision for a single source file. The compiler reads the file with the rules it implements.

`milkybar --version` prints `milkybar` and the compiler version on the first line. The second line starts with `language: ` and lists the names of the [language revision](SPEC.md#language-revision) that the binary accepts, separated by commas.

| Command | Flags | Machine-readable output |
|---|---|---|
| `check FILE` | `--all`, `--contracts`, `--profile P`, `--gas N`, `--json`, `--stdin-filename PATH`, `--project FILE` | [JSONL v2](#jsonl-v2-records) |
| `test FILE` | `--interpreter`, `--fuel N`, `--mem N`, `--depth N`, `--max-cases N`, `--samples N`, `--sampler ID`, `--seed HEX`, `--contracts`, `--profile P`, `--gas N`, `--json`, `--stdin-filename PATH`, `--project FILE` | JSONL v2 |
| `build FILE --out DIR` | `--entry NAME`, `--contracts`, `--profile P`, `--gas N`, `--json`, `--stdin-filename PATH`, `--project FILE` | JSONL v2 and a [build directory](#publish-and-load-a-build) |
| `run FILE` or `run BUILD` | `--seed HEX`, `--tamper VAR`, `--drop VAR`, `--trace`, `--dangerously-allow-secrets`, `--full-values`, `--events FILE`, `--event-limit N`, `--policy P`, `--contracts`, `--profile P`, `--gas N`, `--json`, `--stdin-filename PATH`, `--project FILE` | JSONL v2 |
| `debug FILE` | None | Local debugger page opened in the default browser |
| `debug FILE --out TRACE.json` | None | [`milkybar-debug-1`](../../crates/milkybar-cli/README.md#milkybar-debug) in `TRACE.json` |
| `scan FILE` | `--json`, `--engine ast\|vm\|both`, `--budget N`, `--seed HEX`, `--no-confirm-vm`, `--dangerously-allow-secrets`, `--full-values`, `--gas-detail`, `--profile P`, `--gas N` | [One object for each goal](#read-scan-results) |
| `audit FILE` | `--stdin-filename PATH`, `--project FILE` | None |
| `inspect FILE --ir` | `--stdin-filename PATH`, `--project FILE` | None |
| `fuzz FILE` | `--role R`, `--iterations N`, `--seed HEX` (64 bits), `--replay SCRIPT`, `--unchecked`, `--profile P`, `--gas N` | None |
| `fmt FILE...` | `--check`, `--project FILE` | With `--check`, one path per line |
| `lsp` | None | [Language Server Protocol](11c-language-server.md) |
| `lower exec ARTIFACT` | `--entry NAME`, `--arg VALUE`, `--profile P` (required), `--gas N`, `--mem N`, `--stack N`, `--depth N`, `--allow-over-hard-cap` | Lines such as `outcome: RETURN` |
| `lower ct FILE` | `--entry NAME`, `--secret-arg NAME`, `--arg NAME=VALUE`, `--samples N`, `--seed N`, `--bytes-arg NAME=K`, `--bytes-result K`, and the profile flags of `lower exec` | None |
| `explain CODE` | None | None |

The command definitions are in [flags.rs](../../crates/milkybar-cli/src/flags.rs). Some flags depend on others: `check` takes `--profile`, `--gas` and `--contracts` only with `--all`, `--event-limit` and `--policy` need `--events`, `run --dangerously-allow-secrets` needs `--trace`, and a finished build refuses `--profile`, `--gas`, `--contracts` and `--trace`.

A [project file](11a-project.md) sets the root, entry, profile and output directory, so `--project` refuses those options. `--json` needs exactly one target ([O10–O12](SPEC.md#project-files)).

## Exit statuses

A usage error always exits 1 for `milkybar`, prints `error: ...` to stderr and writes no records. An unknown flag, a missing operand, an invalid events file and an invalid project file are usage errors.

| Command | 0 | Other statuses |
|---|---|---|
| `check`, `test`, `build`, `audit`, `inspect` | Every required stage passed | 1 |
| `run` | Every required stage passed | 3 if the `execute` stage is `limited`, for example out of gas. 1 for anything else. |
| Any command with `--project` | Every target passed | The highest status of any target |
| `debug` | The trace was written, even if an entry in it failed | 1, without a new file |
| `scan` | Every goal is `HOLDS` or `VACUOUS` | 1 no verdicts, 2 a goal is `VIOLATED`, 3 `UNKNOWN`, `UNSUPPORTED` or no goals, 4 the VM could not reproduce an attack, 5 the two engines conflict |
| `fuzz` | No finding | 1 error, 2 finding, 3 the protocol cannot be fuzzed |
| `lower exec` | The entry returned | 1 for a rejection, a trap, out of gas or any error |
| `lower ct` | No leak observed, which is not a proof | 1 error, 2 leak, 3 a sample trapped or ran out of gas |
| `fmt` | Formatted, or nothing to change | 1 |
| `lsp` | `shutdown` then `exit` | 1 `shutdown` missing, 2 malformed header |
| `explain` | Printed | 1 unregistered code |

A `scan` exit of 0 can mean that every goal is `VACUOUS`, so nothing was claimed. If your gate needs `HOLDS`, read the verdicts.

## Diagnostics

Each diagnostic has a registered code: `M` for protocol rules, `L` for the language and `V` for execution and artifacts, followed by four digits. `milkybar explain CODE` describes one. Match on the code and stage status, not on the message: [O3](SPEC.md#required-diagnostics) keeps codes stable and leaves wording open.

Without `--json`, diagnostics go to stderr as `error[CODE]: message`, followed by the location. In a pipe the format is plain whatever `--color` says.

A JSON site has `path`, `start`, `end`, `line` and `column`. `start` and `end` are 0-based, half-open UTF-8 byte offsets in that file. `line` and `column` start at 1, and `column` counts characters. `site` is `null` when a finding has no place in source, such as an unreadable root. Each entry of `related` is a site with a `message`, and it can point into another file. Reports show `<secret>` instead of a secret input.

## JSONL v2 records

`check`, `test`, `build` and `run` print one JSON object per line on stdout with `--json`. The [record schema](schemas/unified-jsonl-v2.schema.json) gives the shape of each object, and [O4–O6](SPEC.md#unified-diagnostic-stream) say what makes a stream valid. Key order carries no meaning.

| `kind` | How many | Fields besides `v` and `kind` |
|---|---|---|
| `begin` | One, first | `command`, `root`, `stages` |
| `diagnostic` | Any, before the result of its stage | `stage`, `severity`, `code`, `message`, `site`, `related`. The CLI also writes `discipline` and, sometimes, `help`. |
| `property` | One per evaluated property, before the `property` stage result | `name`, `mode`, `outcome`, `attempted`, `excluded`, `completed`, `contracts`, `reason`, and where they apply `failure_attempt`, `domain`, `sampling` |
| `stage` | One for each listed stage, in order | `stage`, `status`, `reason` |
| `summary` | One, last | `ok`, `errors`, `warnings`. If `check`, `build` or `run` left goals unchecked, also `unchecked_goals`, which names each in source order, and `help`, which says how to check them. |

The stages that `begin` lists depend on the request ([O5](SPEC.md#unified-diagnostic-stream)):

| Request | Stages after `parse`, `resolve`, `type`, `effects`, `secrecy` |
|---|---|
| `check` | None |
| `check --all` | `lower`, `verify` |
| `test` | `lower`, `verify`, then `test`, `property` or both, as the root has them |
| `test --interpreter` | `test`, `property` or both |
| `build` | `lower`, `verify`, `publish` |
| `run FILE` | `lower`, `verify`, `execute` |
| `run BUILD` | Only `verify`, `execute` |

A stage `status` is `passed`, `failed`, `unsupported`, `limited`, `incomplete` or `skipped`. `reason` is `null` only for `passed`. A failed test does not skip the `property` stage.

A `property` record has `mode` `enumerate` or `sample`. Its `outcome` is `unchecked`, `empty_domain`, `sampled`, `exhaustive`, `failed` or `incomplete`, and only `sampled` and `exhaustive` pass. The counts are decimal strings, so read them with an integer type that can hold them.

Your reader must refuse, per [O6](SPEC.md#unified-diagnostic-stream), a duplicate key, another `v`, an unknown `kind` or `status`, inconsistent counts and a stream without a `summary`. It may ignore extra fields.

`ok` says nothing about a goal, because only `scan` gives verdicts. The names in `unchecked_goals` are those in the `goal` field of `scan --json`. The field is absent if the protocol has no goals or its analysis failed.

The records don't carry everything that the command prints:

| Not in the records | Where it is |
|---|---|
| The transcript and values of a `run` | stderr, as text |
| The name and gas of a passing test | stderr, as text |
| The directory that `build` wrote | stderr, and `DIR/NAME/current` |

### Worked example: gate on a test run

[small_cap.mb](../../examples/unified/small_cap.mb) has a test and a property over every `u8`. Break its limit in a copy, as the test `c16_a_false_assertion_reports_its_input_and_site` in [unified_cli.rs](../../crates/milkybar-cli/tests/unified_cli.rs) does:

```sh
sed 's/x > 10u8/x > 11u8/' examples/unified/small_cap.mb > p.mb
python3 gate.py p.mb
```

`gate.py` runs the tests, prints each diagnostic at its site and exits 0 only for a passing stream. It calls `milkybar`, so put the binary on your `PATH`:

```python
import json
import subprocess
import sys


def unique(pairs):
    record = dict(pairs)
    if len(record) != len(pairs):
        sys.exit("duplicate key in a record")
    return record


run = subprocess.run(
    ["milkybar", "test", sys.argv[1], "--json"], capture_output=True, text=True
)
records = [json.loads(line, object_pairs_hook=unique) for line in run.stdout.splitlines()]
if len(records) < 2 or any(r["v"] != 2 for r in records):
    sys.exit(f"no v2 stream (exit {run.returncode}): {run.stderr.strip()}")
begin, *body, summary = records
if (begin["kind"], summary["kind"]) != ("begin", "summary"):
    sys.exit("truncated stream")

pending = list(begin["stages"])
statuses = []
count = {"error": 0, "warning": 0, "note": 0}
for r in body:
    if r["kind"] == "stage":
        if not pending or r["stage"] != pending.pop(0):
            sys.exit("stage out of order")
        if r["status"] not in {"passed", "failed", "unsupported", "limited", "incomplete", "skipped"}:
            sys.exit(f"unknown status {r['status']}")
        statuses.append(r["status"])
    elif r["kind"] == "diagnostic":
        count[r["severity"]] += 1
        at = r["site"]
        where = f"{at['path']}:{at['line']}:{at['column']}" if at else "-"
        print(f"{where}: {r['severity']}[{r['code']}] {r['message']}")
    elif r["kind"] != "property":
        sys.exit(f"unknown record kind {r['kind']}")

if pending or (summary["errors"], summary["warnings"]) != (count["error"], count["warning"]):
    sys.exit("incomplete or miscounted stream")
passed = all(s == "passed" for s in statuses) and count["error"] == 0
if not summary["ok"] == passed == (run.returncode == 0):
    sys.exit("stages, summary and exit status disagree")
sys.exit(0 if passed else 1)
```

For `p.mb` it exits 1 and prints:

```text
p.mb:7:5: error[V0002] property `small_cap` failed: for x = 11, the assertion is false; 11 of 256 case(s) completed
```

The `property` record behind that line, taken from the stream, says which input failed and how far the run got:

```json
{"attempted":"12","completed":"11","contracts":false,"domain":[{"first":"0","last":"255","name":"x","type":"u8"}],"excluded":"0","failure_attempt":"12","kind":"property","mode":"enumerate","name":"small_cap","outcome":"failed","reason":"for x = 11, the assertion is false; 11 of 256 case(s) completed","v":2}
```

The script is short on purpose. It doesn't validate each record against the schema or check the property counts. The repository's own [stream reader](../../crates/milkybar-cli/tests/common/stream.rs) does both, so follow it if you write a complete reader.

## Read `scan` results

`scan --json` is not the JSONL v2 stream. It has no `v`, `begin` or `summary`: it prints one object per goal, in goal order, and notes go to stderr. These two lines are from the [saved output](../../crates/milkybar-cli/tests/snapshots/attack_json/vacuous_corrupt_goal.jsonl) for [vacuous_corrupt_goal.mb](../../examples/corpus/vacuous_corrupt_goal.mb), and that run exits 0:

```jsonl
{"goal":"secrecy Prover.x","line":37,"reason":"Prover is corrupted by the threat model","verdict":"VACUOUS"}
{"goal":"agreement Verifier accepts with Prover on {R, s}","line":38,"reason":"a corrupted role takes part in the goal","verdict":"VACUOUS"}
```

To list every goal that is not `HOLDS`:

```sh
milkybar scan --json examples/corpus/vacuous_corrupt_goal.mb | jq -r 'select(.verdict != "HOLDS") | "\(.line): \(.verdict) \(.goal)"'
```

Check the exit status too. No lines can mean that the root did not check (1) or that the protocol has no goals (3), and a pipeline like this one reports the status of `jq` unless you set `pipefail`.

The [field tables](../../crates/milkybar-cli/README.md#milkybar-scan---json) list every field, including attack traces and VM replays. A verdict holds only within the [model and bounds](SPEC.md#verdicts) that the run states.

## Publish and load a build

`build FILE --out DIR` writes a directory that `run` can load without your source:

```text
DIR/Approval/current             the digest of the selected build
DIR/Approval/builds/<digest>/    one build
    build.json                   milkybar-build-1
    Approval.manifest.json       protocol manifest
    *.mbvm                       bytecode
    *.manifest.json, *.map.json  entry manifests and source maps
```

`Approval` is the name of the protocol, or of the `pub fn` given with `--entry`. The digest is the SHA-256 of `build.json`, so equal inputs give the same name.

```mermaid
flowchart TD
    accTitle: How build publishes a directory
    accDescr: Each step runs in order. The selected build changes only in the last step, when a new current file replaces the old one. A failure in any earlier step leaves it unchanged.
    check["1. Check, lower and verify the source"] --> stage["2. Write a staging directory"]
    stage --> load["3. Load and verify what was written"]
    load --> move["4. Rename it to builds/digest"]
    move --> select["5. Rename a new current file over the old one"]
    select --> done(["Selected: the new build"])
    check -. failure .-> kept(["Unchanged: the previous build stays selected"])
    stage -. failure .-> kept
    load -. failure .-> kept
    move -. failure .-> kept
    select -. failure .-> kept

    classDef action fill:#dbeafe,stroke:#1d4ed8,color:#111827
    classDef supported fill:#ccfbf1,stroke:#0f766e,color:#111827
    classDef error fill:#fee2e2,stroke:#b91c1c,color:#111827
    class check,stage,load,move,select action
    class done supported
    class kept error
```

`build` also refuses to overwrite one of its inputs, or the selected build of another root, entry or kind. It never deletes older builds. To go back, run `DIR/Approval/builds/<digest>` directly.

Before `run` executes anything, it checks the `format`, `language`, `isa` and `gas_schedule` values, the profile, every digest, paths and symlinks, agreement between the manifests and the bytecode itself ([O7, O8](SPEC.md#persistent-artifact-compatibility), C61, C62). A file that `build.json` does not list is ignored (C176).

Know the limits of those checks:

- Digests detect damage and mistakes. They are not signatures, so anyone who can rewrite the whole directory can rewrite `build.json` too.
- `run DIR/Approval` also checks that `build.json` matches the name in `current`. `run` on a build directory that holds `build.json` has no name to check it against.
- The publisher renames files into place but does not call `fsync`. Don't count on a build surviving a power loss.

A build cannot record everything that source can say. If the manifest has no field for a threat, goal or declared primitive, `build` reports `unsupported` and publishes nothing ([O9](SPEC.md#persistent-artifact-compatibility), C129). [Known limitations](12a-known-limitations.md#builds) lists the cases.

## Old artifacts

[O7 and O9](SPEC.md#persistent-artifact-compatibility) decide this by each file's `format`, never by the version of the compiler that wrote it.

| You have | Command | Result | Cases |
|---|---|---|---|
| A current build: `milkybar-build-1`, `milkybar-lower-manifest-4`, `milkybar-lower-map-2` | `run` | Runs | C172, C173 |
| A build with `milkybar-lower-manifest-3` and `-map-1`, or `-manifest-2` | `run` | Runs and reports only lines of the root. No file is rewritten. | C174 |
| A standalone entry from the former `compile` or `lower compile` | `lower exec` | Runs. No file is rewritten. | C60 |
| The whole directory that the former `compile` wrote | `run` | Refused: it has no `build.json` or `current`. Run its entries with `lower exec`, or build from source. | C60 |
| A handler build from before role families or `fifo-v1` | `run` | `unsupported`. Build again from source. | — |
| A build whose `language` is `unified-0.3` | `run` | Runs. New builds say `milkybar-0.1`, which names the same revision. No file is rewritten. | C174 |
| An unknown `format`, `language`, `isa` or `gas_schedule`, also in a nested manifest or map | `run` | `unsupported`, code `V0004`. No fallback to an older reader. | C62 |
| A missing or changed file, or manifests that contradict each other | `run` | `failed`, code `V0004`. Nothing runs. | C61, C175 |

An older compiler that meets a newer format refuses it in the same way. The tests are in [builds.rs](../../crates/milkybar-cli/tests/unified/builds.rs) and [unified_cli.rs](../../crates/milkybar-cli/tests/unified_cli.rs).

## Model-check certificates

A certificate records one `secrecy` goal that the engine found to hold within a stated model and bounds. `milkybar-cert` is a separate binary that checks the record without the engine:

```sh
cargo run --release --locked -p milkybar-cert -- check certs/paired_echo.cert.json \
  --root certs/paired_echo.inputs --expect-digest "$(cat certs/paired_echo.cert.json.sha256)"
```

It exits 0 when it accepts, 1 when it rejects and 2 for a usage error. With `--json` it prints one object: `accepted` is `true` with the goal, source, model and scope, or `false` with `code`, `pointer` and `message`.

Acceptance means that the record is well formed, matches the input files and is correctly scoped. It does not mean that the claim is true, and it says nothing about compiled code ([certs/README.md](../../certs/README.md)).

The checker accepts one combination of versions, pinned in [check.rs](../../crates/milkybar-cert/src/check.rs):

| Part | Accepted value |
|---|---|
| Certificate | `mb-model-check-cert-v1`, in canonical JSON, at most 1 MiB |
| Model | `legacy-v1`, with its pinned declaration |
| Engine | `milkybar-attack` `0.1.0`, evaluator `pre-m5-ast-reference` |
| Fragment | `scalar-point-single-group-v1` |
| Inputs | The exact bytes of the source, model, evidence and `Cargo.lock` files under `--root` |

`legacy-v1` names the model. It is not about the old source syntax. Because a certificate is bound to source bytes, any edit, including a `fmt` rewrite, needs a new record unless you keep the original inputs beside the certificate. The record names the engine commit and binary digest, but the checker does not have the binary to compare.

The recorder, `milkybar-record`, refuses a source with imports, handlers, secrecy errors, warnings or constructs that the engine cannot read, and a protocol outside the legacy group. See [record.rs](../../crates/milkybar-record/tests/record.rs).

## Proposed breaking-change policy

**Not in force yet.** The maintainer decided to adopt this policy as numbered rules after the specification is signed off. Nothing in this section changes a schema or a command. It collects the commitments that exist and suggests answers where there are none.

A change is breaking if a consumer that followed the current contract could now fail, or could read a weaker result as a stronger one. Choose the new version before you change the producer.

This covers formats and commands, not the language. The language isn't stable: a later 0.x [revision](SPEC.md#language-revision) may change what your program means or refuse it, under a new identifier.

| Surface | Compatible | Breaking | Basis |
|---|---|---|---|
| JSONL v2 | A new optional field or diagnostic code, new message wording | A removed or renamed field, or a new `kind`, `status`, stage, command, mode or outcome. Use a new `v`. | O6 and the closed lists in the schema |
| `build.json` | Nothing changes its fields | Any field change. Use a new `format`, and keep the old reader. | [O9](SPEC.md#persistent-artifact-compatibility) |
| Nested manifests and maps | A reader for a new version beside the old ones | A change in meaning under an existing `format`. Dropping an old reader needs its own rule, as the preview handler builds have. | O7, O9 |
| Project and events files | A new compiler that still reads the old `format` | A new field. Use a new `format`, because both files are closed. | [11a](11a-project.md), [events schema](schemas/events-v1.schema.json) |
| Certificates | — | Any change of a pinned value. Use a new certificate version and keep the v1 checker. | The strict checker |
| `scan --json` | A new field, documented first | A removed or renamed field, or a new `verdict` or `kind` value | [CLI README](../../crates/milkybar-cli/README.md#schema) |
| Commands, flags and exit statuses | A new command or flag | A removed or renamed one, or a status with a new meaning. Refuse the old spelling before reading a file. | [Retired commands](10-release.md#retired-commands) |

A diagnostic code should never be reused for a different failure. The crate version is not a compatibility signal for any of these.

The maintainer also decided two points that the table leaves open:

- Each object of `scan --json` gets a version field, `"v": 1`, after signoff. It has none today.
- Breaking changes are announced in the [changelog](../../CHANGELOG.md).
