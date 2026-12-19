# milkybar-cli

The `milkybar` binary. `milkybar --help` prints the usage of every subcommand and
`milkybar <command> --help` (or `-h`, or `milkybar help <command>`) explains one.

## Seeds

`attack` and `run` draw every honest `random(...)` value from a SHA-256
counter-mode DRBG (`Sha256CtrDrbg` in `milkybar-record`). `--seed HEX` (`0x`
plus 64 lowercase hex digits, the same format as `milkybar-record --seed`)
fixes it, so two runs with one seed print the same output. Without `--seed`
the seed comes from the OS. Either way it is printed to stderr as
`seed: 0x...`, so any run can be repeated. `vm-run --seed` takes the same hex
seed and draws the same values as `run`, so their outputs diff cleanly. It
also still takes a decimal seed for its older `SplitMix64` stream.

## `milkybar attack` header

Before the verdicts, `attack` prints the model it checked under, since that is
what a `HOLDS` means:

```
protocol Schnorr
  model: sessions run one after another, never interleaved; role-level values are long-term, drawn once and shared by every session; `knows` is an authenticated channel the attacker cannot tamper with
  threat: sessions 2, network active, corrupt none (default), leaks none (default)
```

The `model` line lists assumptions no `threat` setting changes yet. The
`threat` line gives the settings in effect and marks each one the protocol did
not declare `(default)`. Without a `threat` block the search runs one session,
and the line says that a `HOLDS` from the search covers only that session. Per-role session counts collapse to the largest one,
which every role then runs; when the declared counts differ, the line says so,
and `check` warns. The verdicts are then settled against the declared counts:
an ATTACK that needs a role session beyond its count, or a value derived from
one, becomes UNKNOWN, and an agreement whose peer runs fewer sessions than the
largest count is never HOLDS. Secrecy and soundness HOLDS stand, since removing
sessions only takes knowledge from the attacker.

## `milkybar attack --json`

Prints one JSON object per goal and line, in goal order; the seed, the header's
`model` and `threat` lines and the notes go to stderr, each note as
`note: ...`. Every object has `goal`, `line`, `verdict` (`HOLDS`, `ATTACK`,
`UNKNOWN`, `UNSUPPORTED` or `VACUOUS`) and `reason` (the text printed under the
verdict). An `ATTACK` also has `derivation` (strings) and `attack_trace`:
`sessions`, `draws` (`name`, `value`), `wires` (`session`, `slot`, `step`,
`from`, `to`, `var`, `reveal`, `action`, `sent`, `delivered`, which is `null`
for a dropped message) and `claim`. `action` and `claim` carry a `kind`
(`honest`, `replay`, `chosen`, `offset`, `identity`, `derived`;
`secrecy_derived`, `agreement_violated`, `soundness_forged`, `no_extractor`)
and that variant's fields. Values are strings in the text report's form, such
as `Scalar(<hex>)`. An `ATTACK` also has `vm_replay`, its replay on the VM
(see `crates/milkybar-host/README.md`): `status` is `confirmed` (with
`artifact_sha256` and `gas`), `not_reproduced`, `unknown`, `skipped` (the
protocol does not compile; each of these three with a `reason`) or `disabled`
(`--no-confirm-vm`); all but `disabled` name the `isa` (`vm-isa-N`). Exit codes
are the same as without `--json`.

## `milkybar attack` exit codes

| Code | Meaning |
|---|---|
| 0 | Every goal is `HOLDS` or `VACUOUS`. |
| 1 | Usage, read, parse or model error; no verdicts were reached. |
| 2 | At least one goal is `ATTACK`. |
| 3 | No goal is `ATTACK`, but at least one is `UNKNOWN` or `UNSUPPORTED`, or the protocol has no goals. |
| 4 | The VM replay could not reproduce a reported attack on the lowered roles (not with `--no-confirm-vm`). |

Test-only hook: with the environment variable `MILKYBAR_TEST_FORCE_VM_MISMATCH`
set, every VM replay reports "NOT reproduced", so tests can check that a
disagreement is never silent (exit 4, an error on stderr, the `ATTACK` kept). It
can only force a failure, never a confirmation; do not set it outside tests.

`ATTACK` takes precedence over `UNKNOWN`, so a CI gate can treat 2 as "broken"
and 3 as "not decided". `VACUOUS` exits 0: the protocol's own threat model
corrupts a role the goal depends on, so the goal claims nothing and there is
nothing left to decide; the verdict is still printed. A protocol with no goals
exits 3, because nothing was verified.

## `milkybar check`

Prints the analyzer's errors and warnings to stderr and exits 1 on any error.
It also prints informational `note:`s, such as the one saying a legacy
`group G = Ristretto255;` is an exact alias of
`Ristretto255 encoding ristretto255 hash sha256`. Notes never count toward the
warning total or the exit status.

It then prints each declared generator to stdout, with its point and how the
point is derived. The first `group` line is the group's standard generator.
Each later one hashes its line's index, under `milkybar/generator/v1` for the
legacy profile (frozen) and `milkybar/generator/v2` for the others, so moving a
`group` line changes the points, and these lines make such a change visible.
No diagnostic flags it, so `run`, `attack`, `compile` and `record` are
unaffected. Future work: a `milkybar/generator/v3` domain could derive each
point from an explicit label instead of the index, leaving v1 and v2 frozen.
