# 11a · Describe a project once

[Plan](README.md) / [Tools](11-tools.md)

**Stage** — D6. **Owner** — CLI. **Depends on** — the [preview commands](09d-cli.md). **Status** — implemented.

## Problem

A build is described by its options. To build a function under the researcher profile, an author types this each time, and CI holds a second copy:

```sh
milkybar build src/small_cap.mb --entry cap --profile researcher --gas 50000000 --out build/cap
```

A `check` that leaves out the profile tests other limits than the build has. Two roots that select the same entry name also cannot share one `--out`: the second build is refused.

## The file

`milkybar.json` lists the roots of a project and the options each is built with:

<!-- lands-with-code: milkybar-0.1 -->
```json
{
  "format": "milkybar-project-1",
  "language": "unified-0.3",
  "out": "build",
  "targets": [
    { "name": "approval", "root": "src/approval.mb" },
    {
      "name": "cap",
      "root": "src/small_cap.mb",
      "entry": "cap",
      "profile": { "name": "researcher", "gas_limit": "50000000" }
    }
  ]
}
```

| Field | Meaning | If absent |
|---|---|---|
| `format` | Version of this file | Rejected |
| `language` | [Language revision](SPEC.md#language-revision) of every root, as in `build.json`. <!-- lands-with-code: milkybar-0.1 --> Write `unified-0.3` today. A coming compiler change will accept `milkybar-0.1`, the same revision under its new name, and keep accepting `unified-0.3`. | Rejected |
| `out` | Directory for builds | `build` |
| `targets` | At least one target, in the order they run | Rejected |
| `name` | Selects the target and names its directory in `out` | Rejected |
| `root` | Root module | Rejected |
| `entry` | What `--entry` selects | The root's protocol |
| `profile` | `default`, or `researcher` with a gas limit | `default` |

The [schema](schemas/project-v1.schema.json) gives the shape. The gas limit is a decimal string, as in the [build schema](schemas/build-v1.schema.json).

## Commands

```sh
milkybar check --project milkybar.json --all              # every target
milkybar test  --project milkybar.json cap                # one target
milkybar build --project milkybar.json
milkybar run   --project milkybar.json approval
```

With `--project`, the operands are target names instead of a file. Each selected target is the same request as an explicit command:

| Command | Without a name | Explicit request for target `cap` |
|---|---|---|
| `check` | Every target | `check src/small_cap.mb` |
| `check --all` | Every target | The same with `--all --profile researcher --gas 50000000` |
| `test` | Every target | `test src/small_cap.mb --profile researcher --gas 50000000` |
| `build` | Every target | The command at the top of this page |
| `run`, `audit`, `inspect` | The only target, otherwise a usage error | `run`, `audit` or `inspect --ir` with the target's root and profile, where the command takes one |

## Decisions

| Decision | Rule | Cases |
|---|---|---|
| Only `--project` selects a project file for a command. A command that names a source file never looks for one. The [language server](11c-language-server.md) reads `milkybar.json` in each workspace folder that the editor names, and no other. | [O1](SPEC.md#outcomes), [O10](SPEC.md#project-files), C167 | D6-1 |
| A target publishes the build of its explicit command, with the same name and bytes. `build.json` records the effective profile, not the project. | [O7, O8](SPEC.md#persistent-artifact-compatibility), C01, C02 | D6-2 |
| The file is closed: a missing or unknown field, a duplicate key and a wrong type are errors. Another `format` or `language` is unsupported. All of this is decided before any source file is read. | [O6](SPEC.md#unified-diagnostic-stream), [O7, O9](SPEC.md#persistent-artifact-compatibility), C62 | D6-3, D6-4 |
| A new field needs `milkybar-project-2`, so an older compiler refuses the file instead of ignoring an option. | [O9](SPEC.md#persistent-artifact-compatibility) | D6-3 |
| `root` and `out` are relative to the project file, with forward slashes and without `.`, `..`, an empty part, a backslash or a colon. An import inside a root still follows N1. | [N1](SPEC.md#names), [O8](SPEC.md#persistent-artifact-compatibility) | D6-5 |
| A target name consists of ASCII letters, digits, `-` and `_`. Two names must differ in more than case, because each names a directory. | [O8](SPEC.md#persistent-artifact-compatibility) | D6-6 |
| Target `T` is built in `<out>/T`, so two targets can have the same entry name. | [O7](SPEC.md#persistent-artifact-compatibility) | D6-2 |
| `--entry`, `--profile`, `--gas`, `--out` and `--stdin-filename` are usage errors with `--project`. Options that the file cannot set, such as `--samples`, `--seed` and `--interpreter`, apply to every selected target. | [T8](SPEC.md#wide-integers), [F6](SPEC.md#reproducible-sampling) | D6-7 |
| Every selected target runs, also after one failed. Each reports its own stages. The exit status is 0 only if all of them passed. | [O1, O5](SPEC.md#outcomes) | D6-8 |
| `--json` needs exactly one selected target, because a stream has one `begin` and one `summary`. | [O4](SPEC.md#unified-diagnostic-stream), C57 | D6-9 |
| A target without tests or properties fails `test`, as its root does alone. Name the targets to test if some have none. | [O5](SPEC.md#unified-diagnostic-stream) | D6-8 |

An invalid project file is a usage error: a message with the file, and the field or byte position, no stream and a nonzero exit status (O4). It needs no diagnostic code.

## Not in the file

- **Test options.** A sample count or a case limit decides what a result claims (F6). It stays visible in the command.
- **Contract mode.** Add it with the stage that implements it (C3), in a new format version.
- **Import paths, aliases and packages.** They would change what a name means (N1). A module then could not be checked alone.
- **`scan` options.** A bound belongs next to the verdict it limits (O2).

## Implementation

1. Read the file with the [JSON reader](../../crates/milkybar-cli/src/json.rs), which already refuses duplicate keys. Validate it completely, then build one request per target. Add no second reader.
2. Give [unified.rs](../../crates/milkybar-cli/src/unified.rs) a request value that both the flags and a target produce. Everything after it stays unchanged. Separate this refactor from the new option.
3. Add `--project` to `check`, `test` and `build`, then to `run`, `audit` and `inspect`. Refuse the option on legacy commands.
4. Add a project file for the roots in `examples/unified` and use it in [check-preview.sh](../../scripts/check-preview.sh).

## Acceptance

| Case | Input | Expected observation |
|---|---|---|
| D6-1 | Put an invalid `milkybar.json` next to a root. Run every command on the root without `--project`. | Output and exit status as without the file |
| D6-2 | Build both targets above, then run the two explicit commands with another `--out`. Repeat with two targets that select the same entry name. | The same build names and bytes. Both builds exist. |
| D6-3 | In turn add an unknown field at each level, repeat a key, omit each required field, use `[]` for `targets` and give a gas limit with the default profile | Each is refused with the field or position. No root is opened. |
| D6-4 | Use `milkybar-project-2`, then `unified-9` | Unsupported, distinct from an invalid file |
| D6-5 | Use the roots `/a.mb`, `../a.mb`, `src/../a.mb`, `src\a.mb` and `C:a.mb`. Run a valid project from another directory. | Five refusals. The result does not depend on the current directory. |
| D6-6 | Name two targets `cap` and `Cap`, then one `a/b` and one with an empty name | Refused in each case |
| D6-7 | Add `--profile default` to a project command, then `--samples 4 --seed` with a seed | Usage error. Then every selected property is sampled with that seed. |
| D6-8 | Put a type error in the first of three targets. Then test a target without tests. | The other two complete and the exit status is 1. The target fails with an empty `test` stage. |
| D6-9 | Pass `--json` with two selected targets, then with one | Usage error without a stream. Then one valid stream, equal to that of the explicit command. |
