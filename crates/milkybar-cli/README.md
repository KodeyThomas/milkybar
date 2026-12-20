# milkybar-cli

The `milkybar` binary. `milkybar --help` prints the usage of every subcommand and
`milkybar <command> --help` (or `-h`, or `milkybar help <command>`) explains one.
`milkybar --version` prints the version.

Every command parses its arguments with one parser (`src/flags.rs`), before it
reads any file. Flags and operands may come in any order, and a flag's value
is always the next argument. An unknown command or flag, a flag without its
value, a missing or extra operand, and every other usage error print
`error: ...` and the command's usage lines to stderr, and exit 1.

## Diagnostics

Every diagnostic carries a code, and every code lives in one registry,
`milkybar_core::codes`. A code is a prefix and four digits: `M` for the
protocol language, `L` for the implementation language, `V` for the VM. The
`M` blocks are `M00xx` lexer, `M01xx` syntax, `M03xx` names, `M04xx` types,
`M05xx` secrets and nonces, `M06xx` sends, `M07xx` groups, `M08xx` threat
models and goals, `M09xx` the runtime and `M10xx` compiling for the VM; the
`L` blocks are `L00xx` lexer, `L01xx` syntax and `L02xx` the checker.
`M0200`–`M0299` are reserved for WS20, and `L0400`–`L0459` for WS14, WS16 and
WS17. Every `L04xx` code given out so far (WS14's secrecy codes, WS16's
arithmetic and field codes, WS17's module codes) is registered, though
`milkybar-lang`, which does not depend on `milkybar-core`, still defines their
constants. `milkybar explain CODE` prints a code's entry, and exits 1 for a
code with no entry.

One mistake gives one diagnostic: an unknown name is reported at its first
use only, and the protocol parser stops at the first syntax error. In the
implementation language a `let` that failed silences later uses of its name,
and the parser resumes at the next item, so a later syntax error is a new one.

When stderr is a terminal, diagnostics are drawn with `annotate-snippets`,
with the code in the title (`error[M0004]: ...`) and a pointer to
`milkybar explain`. `--color auto|always|never` (also `--color=WHEN`, accepted
anywhere on the command line) sets their color; under `auto`, the default, a
non-empty `NO_COLOR` turns color off. When stderr is not a terminal (a pipe, a
file, CI), the output is the plain format whatever `--color` says:
`error[M0004]: message`, then the location and the source line with carets.

### Terminal graphics

When stdout is a terminal, `attack` puts a badge before each goal instead of the
verdict after it: `HOLDS`, `ATTACK`, `UNKNOWN`, `UNSUPPORTED` or `VACUOUS` in
bold black on green, red, yellow or grey, or `[HOLDS]` and so on without color
(`--color never`, `NO_COLOR`). When stderr is a terminal (and `TERM` is not
`dumb`), a progress line shows what `attack` is doing (the search, each VM
replay) with a spinner and the time taken, redrawn at most ten times a second
and cleared when the step ends; stdout never carries it. The spinner is
Braille when the locale (`LC_ALL`, `LC_CTYPE`, `LANG`) is UTF-8, else ASCII
`|/-\`.

On a terminal, `attack` draws each `ATTACK`'s trace as a message sequence
chart in place of the trace lines: one lane per role and one for the
attacker, a row per session and step, an arrow per delivery and a marker on
the attacker's lane for each of its computations (`◆`: a replay, a chosen,
tampered or derived value; `✕`: a dropped message), ending with a `★` on the
lane of the claim (the attacker's for secrecy, the verifier's otherwise). A
tampered delivery is drawn as an interception to the attacker, the attacker's
computation, and the delivery of the new value (`R'`). The derivation lines
stay as text. Gas gets a bar per VM call or test, scaled to the largest:
under a confirmed replay's `vm:` line (one per call, with its session when
there are several), after `lower run-tests` (`compiled gas:`, one per test),
and on stderr for `vm-run --trace` and `run --trace` (one per call; the total
keeps its line). `lower run` and `lower exec` add one bar scaled to the gas
limit. Without UTF-8 the chart uses `|`, `-`, `+`, `>`, `<`, `*`, `x` and `!`,
and bars `#` and `.`; color is red for the attacker, bold red for the claim
and cyan for bar fill. Piped stdout and stderr keep the plain text, byte for byte, and
`--json` is the same on a terminal. Test-only hook: the environment variable
`MILKYBAR_TEST_FORCE_TTY` makes both streams count as terminals; do not set it
outside tests.

### ASCII fallback

On a terminal whose locale is not UTF-8, everything the CLI draws is ASCII:
badges are ASCII words, the spinner is `|/-\`, and `annotate-snippets` draws
with its ASCII decor. A diagnostic's message and help are folded to ASCII there
(`—` becomes `--`, `≥` becomes `>=`, anything else `?`); the quoted source line
is shown as written. Piped output is never folded, so it stays byte-stable.
`tests/ascii_cli.rs` checks that `check`, `attack` and `explain` print only
ASCII on such a terminal, colored or not.

Audit (M6): outside tests, the only non-ASCII strings the CLI prints are the
analyzer's messages in `milkybar-core` (em dashes), and they reach a terminal
through the folded snippet renderer; `explain`'s reserved-range error now uses
`-`. The badges, spinner and snippet decor were already ASCII. The M5 sequence
chart and gas bars must follow the same rule, using `tty::unicode()` to choose
their glyphs.

### Milestones (WS19)

- **M1:** the code registry in `milkybar-core`, `milkybar explain`, and the
  `annotate-snippets` renderer with `--color` and `NO_COLOR`. Piped output is
  byte-identical for every example, proven by a diff. Seeded with the lexer's
  codes, `M0001`–`M0004`.
- **M2:** every diagnostic gets a code, with no cascades; WS14's `L04xx` codes
  move into the registry.
- **M3:** one shared flag parser, including 13.7: `fuzz` appears in usage;
  unknown commands and flags are rejected before any file is read;
  `--version`; every usage error exits 1; `vm-run --seed` takes hex only.
- **M4:** TTY progress on stderr, and verdict badges.
- **M5:** a sequence chart for ATTACK traces, and gas bars.
- **M6:** a documented `--json` schema with snapshot tests, and an ASCII
  fallback audit.

## Seeds

`attack` and `run` draw every honest `random(...)` value from a SHA-256
counter-mode DRBG (`Sha256CtrDrbg` in `milkybar-record`). `--seed HEX` (`0x`
plus 64 lowercase hex digits, the same format as `milkybar-record --seed`)
fixes it, so two runs with one seed print the same output. Without `--seed`
the seed comes from the OS. Either way it is printed to stderr as
`seed: 0x...`, so any run can be repeated. `vm-run --seed` takes the same hex
seed and draws the same values as `run`, so their outputs diff cleanly; it
takes no other form of seed.

## `milkybar run`

`run` lowers the protocol under the default profile (`vm-isa-2`) and runs one
session on the VM: `vm-run --profile default`. Its stdout is byte-identical to
the AST runtime's on every honest run of `examples/`. With `--tamper` or
`--drop` a role stops at its first failed check, so its later checks print
`NOT RUN` where the runtime prints `FAIL`. A trap prints the protocol code it
maps to through the manifest `source_map` and exits 1; running out of gas
exits 3. The AST runtime is a test oracle only, in `milkybar-oracle`
(`crates/milkybar-host/tests/differential.rs` diffs the two outputs).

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

Prints one JSON object per goal and line, in goal order, on stdout; the seed,
the header's `model` and `threat` lines and the notes go to stderr, each note as
`note: ...`. Exit codes are the same as without `--json`, and the output is the
same on a terminal.

### Schema

Keys are printed in sorted order with no whitespace, so one seed gives the same
bytes. Every value written `value` below is a string in the text report's
form, such as `Scalar(<hex>)`. A goal object has:

| Field | Type | |
|---|---|---|
| `goal` | string | the goal as written |
| `line` | number | its line in the file |
| `verdict` | string | `HOLDS`, `ATTACK`, `UNKNOWN`, `UNSUPPORTED` or `VACUOUS` |
| `reason` | string | the text printed under the verdict |
| `derivation` | array of strings | `ATTACK` only: how the attacker derives the claim |
| `attack_trace` | object | `ATTACK` only, below |
| `vm_replay` | object | `ATTACK` only, below |

`attack_trace` has `sessions` (number), `draws` (array of `{name, value}`),
`wires` (array) and `claim`. A wire has `session` and `slot` (numbers), `step`,
`from`, `to` and `var` (strings), `reveal` (boolean), `action`, `sent` (value)
and `delivered` (value, or `null` for a dropped message).

`action` and `claim` each have a `kind` that fixes their other fields:

| Object | `kind` | Other fields |
|---|---|---|
| `action` | `honest`, `chosen`, `offset`, `identity` | none |
| `action` | `replay` | `from_session` (number) |
| `action` | `derived` | `description` (string) |
| `claim` | `secrecy_derived` | `owner`, `var` (strings), `session` (number or `null`), `value` |
| `claim` | `agreement_violated` | `verifier`, `peer` (strings), `session` (number), `injective` (boolean), `values` (array of `{name, value}`) |
| `claim` | `soundness_forged` | `verifier` (string), `session` (number) |
| `claim` | `no_extractor` | `verifier`, `owner`, `var` (strings) |

`vm_replay` is the attack's replay on the VM (see
`crates/milkybar-host/README.md`). Its `status` fixes its other fields:

| `status` | Other fields |
|---|---|
| `confirmed` | `isa` (`vm-isa-N`), `artifact_sha256` (64 hex digits), `gas` (number) |
| `not_reproduced`, `unknown` | `isa`, `reason` (string) |
| `skipped` (the protocol does not compile) | `isa`, `reason` |
| `disabled` (`--no-confirm-vm`) | none |

An object has exactly the fields listed for it. A change to the schema is a
change to this section: a new field or `kind` is added here first, and no field
is renamed or removed. `tests/json_cli.rs` checks every line it prints against
these tables, and compares the output for six examples, which cover every
verdict and every `claim` kind but `no_extractor`, with the snapshots in
`tests/snapshots/attack_json/`. A change to the attack search can change a
snapshot's values (a `reason`'s bounds, a trace); rerun with `MILKYBAR_BLESS=1`
to rewrite them, and check the diff.

With `--engine vm` or `--engine both`, every object also has `engine` (`vm` or
`both`). Under `both`, a goal on which the two engines' verdicts differ also
has `engines`: `ast` and `vm`, each with that engine's `verdict` and `reason`,
and `conflict` (`true` when one engine proves the goal and the other attacks
it); `verdict` and `reason` are then the merged ones.

## `milkybar attack --engine ast|vm|both`

Chooses the attack engine (symvm README §7, WS18 M11). `ast`, the default, is
the engine over the protocol's syntax. `vm` runs the same search over the
symbolic VM's entry summaries: the protocol is generated and lowered for the
replay profile (`--profile`, `--gas`, `--isa`; the default profile without
`--no-confirm-vm`), every entry is lifted and validated on 16 random inputs,
and an attack the declared session counts must re-check is replayed on the
lowered roles. It runs at vm-isa-2 only; at another ISA, or for a protocol
that does not compile or whose summary has a gap, every goal is `UNKNOWN`.
`both` runs the two with the same seed and reports, goal by goal, the more
conservative verdict:

- the same verdict: that verdict;
- `ATTACK` against `UNKNOWN` or `UNSUPPORTED`: the `ATTACK`, replayed on the VM
  as every `ATTACK` is;
- `ATTACK` against `HOLDS` or `VACUOUS`: a conflict, reported `UNKNOWN`, and
  the command exits 5;
- any other difference: `UNKNOWN`.

A goal whose verdicts differ gets an `engines differ: ast ..; vm ..` line
(`engines CONFLICT:` for a conflict) under its verdict. A non-default engine
is named on an `engine:` header line.

## `milkybar attack` exit codes

| Code | Meaning |
|---|---|
| 0 | Every goal is `HOLDS` or `VACUOUS`. |
| 1 | Usage, read, parse or model error; no verdicts were reached. |
| 2 | At least one goal is `ATTACK`. |
| 3 | No goal is `ATTACK`, but at least one is `UNKNOWN` or `UNSUPPORTED`, or the protocol has no goals. |
| 4 | The VM replay could not reproduce a reported attack on the lowered roles (not with `--no-confirm-vm`). |
| 5 | Under `--engine both`, the engines conflict on a goal: one proves it and the other attacks it. Checked after 4. |

Test-only hook: with the environment variable `MILKYBAR_TEST_FORCE_VM_MISMATCH`
set, every VM replay reports "NOT reproduced", so tests can check that a
disagreement is never silent (exit 4, an error on stderr, the `ATTACK` kept). It
can only force a failure, never a confirmation; do not set it outside tests.

`ATTACK` takes precedence over `UNKNOWN`, so a CI gate can treat 2 as "broken"
and 3 as "not decided". `VACUOUS` exits 0: the protocol's own threat model
corrupts a role the goal depends on, so the goal claims nothing and there is
nothing left to decide; the verdict is still printed. A protocol with no goals
exits 3, because nothing was verified.

## `milkybar lower ct` exit codes

| Code | Meaning |
|---|---|
| 0 | `NO LEAK OBSERVED`: every sample agrees (evidence, not a proof). |
| 1 | Usage, read or compile error; nothing ran. |
| 2 | `LEAK`: a sample's control flow, memory addresses or gas differ from the first. |
| 3 | `UNKNOWN`: a sample trapped or ran out of gas. |

A leak has its own code, as an `ATTACK` does, so a script can tell a leak from a
file that does not compile.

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
