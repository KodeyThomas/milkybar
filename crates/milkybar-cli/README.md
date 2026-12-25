# milkybar-cli

The `milkybar` binary. `milkybar --help` prints grouped commands, and
`milkybar <command> [action] --help` (or `-h`, or `milkybar help <command> [action]`)
explains one command or nested action (for example `milkybar help lower exec`).
An unknown help topic exits `1` with an error (and a suggestion when unambiguous)
on stderr and nothing on stdout. `milkybar --version` prints the compiler version, and on a
second line the names of the [language revision](../../docs/single-language/SPEC.md#language-revision)
that it accepts in a build or a project file.

Every command parses its arguments with one parser (`src/flags.rs`), before it
reads any file. Flags and operands may come in any order, and a flag's value
is always the next argument. An unknown command or flag, a flag without its
value, a missing or extra operand, and every other usage error print
`error: ...` and the command's usage lines to stderr, and exit 1.

If the reader of the output leaves, as in `milkybar test FILE | head -1`, the command ends without a
message and with status 141, as a shell reports SIGPIPE. That says nothing about the result.

## Diagnostics

Every diagnostic carries a code registered in [`crates/milkybar-core/src/codes.rs`](../milkybar-core/src/codes.rs):
`M` for the protocol language, `L` for the implementation language, and `V` for
the VM (followed by four digits). Inspect any code with:

```sh
milkybar explain L0203
```

`explain` exits `1` for an unregistered code. A code is never removed and never given another
meaning. If no command reports it any more, `explain` says so.

One mistake gives one diagnostic: an unknown name is reported at its first
use only, and a `let` that failed silences later uses of its name. The tokens
of a file are read first, and each unexpected character is reported. The parser
runs after that and stops at the first syntax error in a file, so a later one is
only reported once that one is fixed.

When stderr is a terminal, diagnostics are drawn with `annotate-snippets`,
with the code in the title (`error[L0203]: ...`) and a pointer to
`milkybar explain`. `--color auto|always|never` (also `--color=WHEN`, accepted
anywhere on the command line) sets their color; under `auto`, the default, a
non-empty `NO_COLOR` turns color off. When stderr is not a terminal (a pipe, a
file, CI), the output is the plain format whatever `--color` says:
`error[L0203]: message`, then the location and the source line with carets.

### Terminal output

On a terminal, `scan` renders verdict badges, a stderr progress spinner, a
message sequence chart for each `VIOLATED` goal, and per-call gas bars; color is controlled by
`--color auto|always|never` and `NO_COLOR`. On a non-UTF-8 locale, terminal
output and diagnostic messages fold to ASCII (`tests/ascii_cli.rs`). Piped
stdout and stderr always emit plain, byte-stable text. Use `scan --json`
when parsing results programmatically; its output is identical on a terminal or
a pipe. (`MILKYBAR_TEST_FORCE_TTY` is a test-only hook.)

## Seeds

`scan` and `run` draw every honest `random(...)` value from a SHA-256
counter-mode DRBG (`Sha256CtrDrbg` in `milkybar-record`). `--seed HEX` (`0x`
plus 64 lowercase hex digits, the same format as `milkybar-record --seed`)
fixes it, so two runs with one seed print the same output. Without `--seed`
the seed comes from the OS. Either way it is printed to stderr as
`seed: 0x...`, so any run can be repeated. `run` prints a seed only if the
protocol draws or `--seed` is given.

## `milkybar run`

`run` lowers the protocol under the default profile (`vm-isa-2`, or an explicit
`--profile` / `--gas`) and runs one session, or [several](#several-sessions), on
the VM. Its stdout has the values of the AST runtime on every honest run of
`examples/`. With `--tamper` or
`--drop` a role stops at its first failed check, so its later checks print
`NOT RUN` where the runtime prints `FAIL`. A trap prints the protocol code it
maps to through the manifest `source_map` and exits 1; running out of gas
exits 3. The AST runtime is a test oracle only, in `milkybar-oracle`
(`crates/milkybar-host/tests/differential.rs` diffs the two outputs).

## `milkybar scan` header

Before the verdicts, `scan` prints the model it checked under, since that is
what a `HOLDS` means:

```
protocol Schnorr
  model: sessions run one after another, never interleaved; role-level values are long-term, drawn once and shared by every session; `knows` is an authenticated channel the attacker cannot tamper with
  threat: sessions 2, network active, corrupt none (default), leaks none (default)
```

The `model` line reflects whether `threat { interleave; }` is set: by default
sessions run sequentially (`sessions run one after another, never interleaved`);
with `interleave;` the header says `sessions interleave, so a delivery may copy
what another session sent, earlier or later`. The other clauses on that line
are fixed by the current model. The
`threat` line gives the settings in effect and marks each one the protocol did
not declare `(default)`. Without a `threat` block the search runs one session,
and the line says that a `HOLDS` from the search covers only that session. Per-role session counts collapse to the largest one,
which every role then runs; when the declared counts differ, the line says so,
and `check` warns. The verdicts are then settled against the declared counts:
a VIOLATED that needs a role session beyond its count, or a value derived from
one, becomes UNKNOWN, and an agreement whose peer runs fewer sessions than the
largest count is never HOLDS. Secrecy and soundness HOLDS stand, since removing
sessions only takes knowledge from the attacker.

## `milkybar scan --json`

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
| `v` | number | `1`, the version of this schema |
| `goal` | string | the goal as written |
| `line` | number | its line in the file |
| `verdict` | string | `HOLDS`, `VIOLATED`, `UNKNOWN`, `UNSUPPORTED` or `VACUOUS` |
| `reason` | string | the text printed under the verdict |
| `assumption` | string | `HOLDS` only: independent random draws of at least 128 bits are uniform and unguessable |
| `derivation` | array of strings | `VIOLATED` only: how the attacker derives the claim |
| `attack_trace` | object | `VIOLATED` only, below |
| `vm_replay` | object | `VIOLATED` only, below |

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

An object has exactly the fields listed for it. A new field is added here first
and keeps `v`. [O14](../../docs/single-language/SPEC.md#changes-to-commands-and-formats)
says which changes need a new `v`, such as a renamed field or a new `kind`. A
reader refuses another `v` and may ignore a field that it does not know.

`tests/json_cli.rs` checks every line it prints against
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

## `milkybar scan --engine ast|vm|both`

Chooses the attack engine (symvm README §7). `ast`, the default, is
the engine over the protocol's syntax. `vm` runs the same search over the
symbolic VM's entry summaries: the protocol is generated and lowered for the
replay profile (`--profile`, `--gas`; the default profile without
`--no-confirm-vm`), every entry is lifted and validated on 16 random inputs,
and an attack the declared session counts must re-check is replayed on the
lowered roles. It targets `vm-isa-2` only (the only ISA the VM accepts); for a protocol
that does not compile or whose summary has a gap, every goal is `UNKNOWN`.
`both` runs the two with the same seed and reports, goal by goal, the more
conservative verdict:

- the same verdict: that verdict;
- `VIOLATED` against `UNKNOWN` or `UNSUPPORTED`: the `VIOLATED`, replayed on the VM
  as every `VIOLATED` is;
- `VIOLATED` against `HOLDS` or `VACUOUS`: a conflict, reported `UNKNOWN`, and
  the command exits 5;
- any other difference: `UNKNOWN`.

A goal whose verdicts differ gets an `engines differ: ast ..; vm ..` line
(`engines CONFLICT:` for a conflict) under its verdict. A non-default engine
is named on an `engine:` header line.

## `milkybar scan` exit codes

| Code | Meaning |
|---|---|
| 0 | Every goal is `HOLDS` or `VACUOUS`. |
| 1 | Usage, read, parse or model error; no verdicts were reached. |
| 2 | At least one goal is `VIOLATED`. |
| 3 | No goal is `VIOLATED`, but at least one is `UNKNOWN` or `UNSUPPORTED`, or the protocol has no goals. |
| 4 | The VM replay could not reproduce a reported attack on the lowered roles (not with `--no-confirm-vm`). |
| 5 | Under `--engine both`, the engines conflict on a goal: one proves it and the other attacks it. Checked after 4. |

Test-only hook: with the environment variable `MILKYBAR_TEST_FORCE_VM_MISMATCH`
set, every VM replay reports "NOT reproduced", so tests can check that a
disagreement is never silent (exit 4, an error on stderr, the `VIOLATED` kept). It
can only force a failure, never a confirmation; do not set it outside tests.

`VIOLATED` takes precedence over `UNKNOWN`, so a CI gate can treat 2 as "broken"
and 3 as "not decided". `VACUOUS` exits 0: the protocol's own threat model
corrupts a role the goal depends on, so the goal claims nothing and there is
nothing left to decide; the verdict is still printed. A protocol with no goals
exits 3, because nothing was verified.

`--budget N` sets the number of attacker configurations to search, 20,000 by default. On a terminal,
`--gas-detail` shows the gas of each entry of a replay instead of each session.

## `milkybar lower ct` exit codes

| Code | Meaning |
|---|---|
| 0 | `NO LEAK OBSERVED`: every sample agrees (evidence, not a proof). |
| 1 | Usage, read or compile error; nothing ran. |
| 2 | `LEAK`: a sample's control flow, memory addresses or gas differ from the first. |
| 3 | `UNKNOWN`: a sample trapped or ran out of gas. |

A leak has its own code, as `VIOLATED` does, so a script can tell a leak from a
file that does not compile.

`lower ct` samples any function of the root, `pub` or not, after every check of `check`.

## `milkybar fuzz`

`milkybar fuzz FILE --role R` delivers altered messages to one lowered role, 500 times unless
`--iterations N` says otherwise. `--seed HEX` (up to 64 bits) repeats a run, `--replay SCRIPT` runs a
saved finding, which names its role, and `--unchecked` fuzzes despite errors in the secrecy check.
`--profile` and `--gas` are as for `run`. It exits 0 with no finding, 1 on an error, 2 on a finding
and 3 if the protocol cannot be fuzzed. The [fuzzer](../milkybar-fuzz/README.md) describes what it
changes.

## Programs

`check`, `run`, `test`, `build`, `audit` and `inspect` read a root of the
[Milkybar language](../../docs/single-language/SPEC.md), as do `scan`, `fuzz`, `lower ct`,
[`debug`](#milkybar-debug), [`fmt`](#milkybar-fmt) and the [language server](#language-server). There is one frontend, so a
rejected root is never retried in another way. The
[release notes](../../docs/single-language/10-release.md#retired-commands) say what took the place
of each command and flag of the former protocol and implementation languages.

All of them but `scan`, `fuzz`, `debug`, `fmt`, `lsp` and `lower ct` accept `-` to read the root from
standard input (use `./-` for a file named `-`) and `--stdin-filename PATH`, valid only with `-`,
to name it. Imports are then read from the folder of PATH.

`check --json`, `test --json`, `build --json` and `run --json` print the records of the
[JSONL v2 schema](../../docs/single-language/schemas/unified-jsonl-v2.schema.json) without colour
on any output. A `diagnostic` has `v`, `kind`, `code`, `severity`, `stage`, `message`, `site` and
`related`, plus `discipline` and an optional `help`. `site` is null or has `path`, `start`, `end`,
`line` and `column`. Here `start`/`end` are 0-based half-open UTF-8 byte offsets within the named
file and `column` is a 1-based character column; each `related` entry is a site with a `message`,
and the list is empty if there are none, so a site in an imported file is reported under that file,
never mapped to the root. A trap or a false assertion relates every call that was open, innermost
first, and a type mismatch relates the declaration of each type that it names.

The first `group` line of a protocol is the group's standard generator. Each later one hashes its
line's index, under `milkybar/generator/v1` for `Ristretto255` (frozen) and `milkybar/generator/v2`
for the others, so moving a `group` line changes the points. No diagnostic flags it. To see the
points, bind each generator in a role and run `run --trace`:

```text
role A { let g = G; let h = H; }
```

`examples/unified` holds a one-file and a two-file root, `transfer.mb`, which sends
integers, `checkout.mb`, which sends structures and arrays, `shares.mb`, which computes
in a prime field, `small_cap.mb`, which states a property, `raffle.mb`, whose roles
draw random values and import each other's public ones, `quorum.mb`, whose role and
test call a function of the standard library, `booking.mb`, which answers with a value
or a reason, `quota.mb`, whose role keeps a count for
later sessions, `thermometer.mb`, whose display refuses a reading with an old counter,
`jobs.mb`, whose roles have [handlers](#handlers-and-events),
`packed.mb`, which sends field values in a byte order of its own, `parcel.mb`, which reads a
record of several parts from bytes, `download.mb`, which compares a file with its published
SHA-256 digest, and `reconstruct.mb`, `commit_reveal.mb`, `sign_up.mb`, `club_date.mb` and
`club_budget.mb`, whose roles are [families](#role-families). `recipe.mb` scales a recipe with
exact fractions, and `safe.mb` opens a safe by interpolating shares. `expenses.mb` splits bills with exact
fractions and has [its own page](../../docs/reference/shared-expenses.md), and so does
`release_log.mb`, which [looks a release up](../../docs/reference/release-log.md) in a Merkle tree.
Three roots import the mathematics library, with parameters far too small to be secure:
`schnorr.mb` over a declared group, `ring_lwe.mb` over a quotient ring and `pairing.mb`
over a declared curve.

```sh
milkybar check examples/unified/approval.mb --all --profile default
milkybar test  examples/unified/approval.mb
milkybar build examples/unified/approval.mb --out DIR
milkybar run   examples/unified/approval.mb
milkybar run   DIR/Approval                           # the build, without its sources
```

A root can declare properties of its functions next to its tests:

```text
property small_cap(x: u8) {
    assert cap(x) <= 10u8;
}
```

Every command type-checks them, and only `test` evaluates them. `check`, `build` and `run`
print `unchecked: property small_cap`. Properties of an imported module are type-checked
and never run.

A passing test shows its gas, which a terminal also draws as bars. `--interpreter` shows its fuel
instead and runs with the limits of `--fuel`, `--mem` and `--depth`, by default 10,000,000 units,
64 MiB and 256 calls. It takes the code for `vm-isa-2`, as the VM does.

`--library` tests a module of the standard library. The operand is its import path, and the source
is the one inside `milkybar`, so `milkybar test --library std/option.mb` reads no file.

A `where` filter restricts the inputs. It is a pure `bool` expression over them, evaluated
before the body, and a false one excludes the input:

```text
property bounded_square(x: u8) where x <= 15u8 {
    let y = x * x;
    assert y <= 225u8;
}
```

`test` runs a property on its inputs one at a time, each in a fresh machine: integers
upwards from the least value, `field` values upwards from 0, `false` before `true`, variants in
declaration order and then by payload, and the last input, array element or structure field
fastest. A property takes any number of `bool`, integer, `field` and `Bytes<N>` inputs, and
arrays, structures and `enum`s of them:

```text
property twice_reversed(xs: [bool; 4]) {
    assert reversed(reversed(xs)) == xs;
}
```

This completes 16 cases, from `[false, false, false, false]` and `[false, false, false, true]` to
`[true, true, true, true]`. Any other input type, such as `bytes`, `Vec`, `Checked<T>`, a `distinct`
type or an `opaque struct`, and a type of more than 65536 words are `unsupported`, also inside
another type. On the VM an input can also be too large for the stack of the profile, which is
`limited`. Every root property runs, even after a failed test.

An `impl` of a trait asserts no law. State each law as a property of the type that implements it:

```text
import "std/algebra.mb" as algebra;
field F = 17u256;
property additive_identity(x: F) {
    assert F::add(x, F::zero()) == x;
}
```

This completes 17 cases. The result covers this implementation for `F`, not the trait, another
field or another implementation.

| Outcome | When | Property reads |
|---|---|---|
| `exhaustive` | every input completed or was excluded, and at least one completed | ``ok: small_cap (all 256 case(s) of `x: u8`)`` or ``ok: bounded_square (all 16 admissible case(s) of `x: u8`, 240 excluded)`` |
| `empty_domain` | the filter excluded every input | the number of excluded inputs |
| `failed` | an assertion was false or an operation trapped, in the filter or the body | the input, the counts and the site; later inputs do not run |
| `incomplete` | the case limit, or a gas, memory, stack or call-depth limit, ended the run | the counts, such as 255 of 256 |

Without `--samples`, only `exhaustive` passes. `--max-cases N` sets the case limit of each property, 65536 by
default, which covers a `u16`, two `u8` inputs or a `[bool; 16]`. Excluded inputs count
towards it. A larger domain runs up to the limit and is `incomplete`, even if every input so far was
excluded; it is never sampled instead. The JSON `property` record gives the counts of
attempted, excluded and completed cases, the reason, and `failure_attempt`, the position
of the failing input counted from 1. Its `domain` holds the `name`, `type`, `first` and
`last` value of each input, such as `x`, `u8`, `0` and `255`, also for a part labelled `secret`,
and is absent if the inputs cannot be enumerated or are sampled. The VM and `--interpreter`
report the same outcome.

A report shows `<secret>` in place of the value of an input or a structure field labelled
`secret`, as in `for x = Key { k: <secret>, id: 52 }`. It also hides the whole value of an `enum`
that can hold such a field, since its variant is as secret as its payload (E10). `failure_attempt`
still identifies the case.

`--samples N` runs each property on `N` inputs drawn at random instead of on every input:

```text
$ milkybar test small_cap.mb --samples 4 --seed 0x0000…0000
ok: larger values become ten (gas 474)
seed: 0x0000…0000
ok: small_cap (4 sample(s) passed)
summary: 1 test(s) passed, 0 failed; 1 of 1 property(s) sampled by uniform-v1 with seed 0x0000…0000
```

`--sampler uniform-v1` names the only sampler, which is also the default. It draws `bool`,
integer and `field` inputs, an `enum` without payloads, and arrays and structs of them, uniformly
and with replacement.
`--seed` takes `0x` plus 64 lowercase hex digits. Without it, a seed is taken and reported,
and passing that seed repeats the run. Every property starts the byte stream of the seed
again, so its inputs do not depend on the other properties. A larger `N` only adds inputs.

A sampled property is `sampled` if at least one input completed and none failed, even if the
samples happen to cover the domain. Excluded samples count towards `N` and are not replaced;
if the filter excludes all of them, the property is `incomplete` with the reason
`no_admissible_sample`. A `bytes`, `Checked<T>` or `distinct` input, or one of more than 65536
words, cannot be sampled and is `unsupported`. A value of at most 256 bits counts as one word.
The JSON record has mode `sample` and a `sampling`
object with the sampler, the seed and `N`. `--max-cases` cannot be combined with `--samples`.

After a sample fails, the command looks for a smaller input that satisfies the filter and fails at
the same site through the same calls. It takes the numbers of the input in order: inputs and
structure fields as declared, array elements by index, a `bool` as 0 or 1 and a variant as its
position. For each number it tries 0, then steps towards 0 by falling powers of two down to 1, and
keeps each change that still fails. It repeats this until a round changes nothing or 512 inputs
have run. It also ends when these runs have used 1,000,000,000 gas, or 100,000,000 fuel with
`--interpreter`, so the engines can end at different inputs if a property does much work. The
failure is reported as it would be without the search, and the result follows in a note and in
`smaller_input` of the JSON record:

```text
FAIL p (for x = 3185397464471143308, the assertion is false; 0 of 4 case(s) completed)
error[V0002]: property `p` failed: for x = 3185397464471143308, the assertion is false; 0 of 4 case(s) completed
  --> p.mb:1:22
   |
 1 | property p(x: u64) { assert x < 1000; }
   |                      ^^^^^^^^^^^^^^^
   = note: `p` is declared here (p.mb:1:10)
   = note: a smaller input fails at the same site: x = 1000
```

If none is found, nothing is added. No count includes these runs. No search starts if the filter
itself failed, or if an input or a structure field in one is labelled `secret`: the smallest number
that fails next to a hidden value can give that value away.

A function can state what it needs and what it returns. Every `requires` clause goes before
every `ensures` clause, and only the latter can name `result`:

```text
fn square(x: u64) -> u64
    requires x <= 100u64
    ensures result <= 10000u64
{
    return x * x;
}
```

Every command type-checks these contracts and checks their secrecy, but nothing evaluates
them by default: `check`, `test`, `build` and `run` print `unchecked: contract of square`.
With `--contracts`, `test`, `run` and `build` evaluate them in every function that is
called, imported ones included. Preconditions run in order before the body, postconditions
in order at each return. A false one is a failure like a false assertion, never an excluded
input, and rejects a role entry. The site is the clause, and the first related site is the
call that broke a precondition or the return that broke a postcondition. Evaluating a
contract costs gas and call depth.

The JSON `property` record and `build.json` give the mode as `contracts`. A build evaluates
its contracts whenever it runs, so `run DIR` does not take the flag. Its manifests have no
place for the kind of a clause, so a false one is reported there as an assertion, with the
line of the clause. `check --all --contracts` lowers and verifies the program that way
without running it.

Functions, role computations and messages take `bool`, the integers `u8`, `u16`,
`u32`, `u64`, `u128` and `u256`, their signed counterparts `i8` to `i256`, the
[wider integers](#integers-above-256-bits) `UInt<B>` and `Int<B>`, arrays
`[T; N]`, `struct` and `enum` items and the types of `field` items. An integer is sent as
exactly its width, big-endian and in two's complement if it is signed, an array as its
elements, and a struct as its fields in declaration order. A value of `field F = M;` is sent as the
shortest whole number of bytes that holds `M - 1`, big-endian unless the item ends in
`encoding little_endian`. The build manifest records it as `field-0xM-be` or
`field-0xM-le`. A delivery that holds a value of `M` or more, at any depth, is rejected
and never reduced. A `Residue<M>` of `std/residue.mb` follows the same rules, always big-endian, and
the manifest records it as `residue-0xM-be`. A `Binary<F>` of `std/binary.mb` is an integer below 2ᵏ for
a polynomial F of degree k, and the manifest records it as `binary-0xF-be`.
Any other opaque structure needs an implementation of `Codec` from `std/algebra.mb` in its module, whose
bytes the manifest records as `codecN`, N being their number. A delivery is rejected if `decode` returns
`None` or if `encode` does not give the same bytes back. Functions, tests and the steps of a role can use `const` and `table`
items, `let mut`, assignment, `if`, `for` and blocks. `return` is only for functions, and
a `role` body cannot hold a `let mut`. An overflow, a zero divisor, an index out of bounds
or a narrowing `as` that does not fit traps, and stops a `run` or fails a `test` at the
operation. `Checked<T>`, the type of a `checked_add`, is for functions and tests; a role
reads its `.ok` and `.v`. `secret T`, `public T` and `declassify(e, "reason")` belong to
functions, tests, properties and structures, not to roles. `secrecy` checks them in every
module, and `build --entry` refuses a function whose result may be secret, because the
manifest cannot say so.

A value of an `enum` is sent as the number of its variant in declaration order, from zero, in
four big-endian bytes, followed by the payload of that variant alone. In
`enum Decision { Accepted(u64), Declined }` the value `Decision::Declined` is `00000001`. A
delivery with an unknown number, or a payload that is too short, too long or not valid, is
rejected. In a state and in the buffers of an entry a value takes the room of the payloads of all
its variants. The transcript shows the bytes sent. The build manifest records the encoding as
`enum(Accepted: u64-be, Declined)`, with parentheses around a payload of several values, and
gives the length in the buffers as `len`. A build whose manifest has an unknown encoding is
`unsupported`. An `enum` cannot be drawn.

A `Vec<T, N>` is sent as its number of elements in four big-endian bytes, followed by those
elements alone. A delivery with a number over N, or with too few or too many bytes, is rejected.
The manifest records it as `vec(E; N)`. A `Vec` cannot be drawn.

An entry of a role holds its state, its draws and the messages it receives or sends in the
stack words of one frame, 32 bytes to a word. If they do not fit the profile, `check --all`,
`build` and `run` stop at `verify` as `limited`. The error names the entry, the words it needs,
the limit and the largest value, at the binding or the message of that value.

A `type` item names a type. `type Count = u64;` is another name for `u64`.
`type OrderId = distinct u64;` is a new type that no other type can replace:

```text
type OrderId = distinct u64;
type CustomerId = distinct u64;

fn next(id: OrderId) -> OrderId { return OrderId(id.value + 1); }
```

`OrderId(7)` builds a value and `id.value` reads what is inside. `next(CustomerId(7))` and
`next(7)` are type errors. Two values of one distinct type can be compared with `==` and
`!=`; no other operator applies. A distinct type is sent and drawn like the type inside it, and
the manifest names it as the type of the message.

An `enum` item lists variants, each with or without a payload. A `match` evaluates its subject once
and then only the arm of its variant:

```text
enum Decision { Accepted(OrderId), Declined }

fn was_accepted(d: Decision) -> bool {
    return match d {
        Decision::Accepted(id) => true,
        Decision::Declined => false,
    };
}
```

Every variant has exactly one arm, there is no wildcard, and all arms have one type. A missing arm is
`L0216` and names the variant. A variant without a payload takes no parentheses. `Option<T>`, with
`Option::None` and `Option::Some(x)`, and `Result<T, E>`, with `Result::Ok(x)` and
`Result::Err(e)`, need no declaration or import. An `Err` rejects nothing by itself.
A variant value has one label for the whole, so a `match` on a secret is `L0401`.

`Vec<T, N>` holds from 0 to N values. `Vec::empty()` takes its type from the context.
`push(xs, value)` gives `Result::Ok` with the longer collection, or
`Result::Err(CapacityError::Full)`, and never changes `xs`. `get(xs, i)` gives an `Option<T>`:

```text
fn first_two(a: u8, b: u8) -> Vec<u8, 2> {
    let none: Vec<u8, 2> = Vec::empty();
    return match push(none, a) {
        Result::Ok(one) => match push(one, b) {
            Result::Ok(two) => two,
            Result::Err(full) => one,
        },
        Result::Err(full) => none,
    };
}
```

`xs[i]` and `xs[i] = v;` trap from the length on. A `Vec` and its length have one label, so a
secret one cannot be indexed (`L0403`) or passed to `push` or `get` (`L0402`). `len` takes no `Vec`.

`state public name: type = value;` or `state secret ..` in the body of a role declares a
persistent field, which keeps its value for the next session. `set name = value;` changes it in a
step, also inside an `if`, and `set name[i] = value;` changes one element. Later reads see the new
value, and it commits when the entry ends. An entry that rejects changes nothing. One entry can
`set` a field once on each path (`M0226`). A public field takes public values, another role cannot
import a field with `knows` (`M0225`), and no field keeps a nonce (`M0502`).
[`run --sessions N`](#several-sessions) shows what a field keeps.

A role can declare functions of its own, which only it can call. One with `effects(state)` after its
result type reads the persistent fields and changes them with `name = value;`:

```text
role Desk {
    state public counter: u64 = 0;
    fn increment() -> u64 effects(state) { counter = counter + 1; return counter; }
}
step issue { Desk { let ticket = increment(); } Desk -> Client: ticket; }
```

A helper without the list is pure, and cannot name a field or call a helper with the list (`L0464`).
A call that changes a field is the whole value of a `let`, an assignment or a `return`, or a
statement, and a `verify` block cannot make one. A field that a helper uses needs its type written.
Other bindings of the role are passed as arguments. A helper with `effects(time)` reads `now()`, and
only a handler or another such helper can call it. `effects(state, time)` gives both. A helper with a
contract or with `<..>` parameters is `unsupported`.

`Counter` is a number below 2^64 for such a field, and needs no `group` line. It has `c + 1`, which
rejects the entry at the maximum, the comparisons with another `Counter` and `be_bytes(c)`, its
eight bytes as a `Bytes<8>`. A literal beside a `Counter` is one, and any other operation is
`M0227`. A module function takes no `Counter`. An order such as `c < d` over a `state secret` one
is refused before it runs (`L0405`), because its time depends on the secret.

`bytes` is a buffer of any length, for functions, tests and constants: `b"\x01ab"`, `b[i]`,
`b[lo..hi]`, `a + b`, `len(b)`, `==` and `b[i] = v;`. An index or a slice out of bounds traps.
Write the type of a buffer that starts from a literal, `let b: bytes = b"ab";`, because a
literal can also be an array `[u8; 2]` and is a `Bytes<2>` where nothing says which. A role can use buffers in an expression or in a nested
block, but cannot bind one for later, send it or draw it. On the VM a structure or an array
cannot contain one.

`Bytes<N>` is a value of N bytes, from 1 to 65536, for functions and for roles, which can bind,
draw, send and store it:

```text
const MAGIC: Bytes<4> = b"MB01";
fn header(n: Bytes<16>) -> Bytes<20> { return MAGIC ++ n; }
step hello {
    A { let hdr = header(n); }
    A -> B: hdr;
    B { let back = hdr[4..20]; }
}
```

`x ++ y` joins two of any widths. The bounds of `x[lo..hi]` are constants, and an empty slice or
one that ends after N is an error before execution (`L0205`). `==` needs equal widths. There is no
index, no `len` and no conversion to or from `bytes` or `[u8; N]`. A message is its N bytes, and a
delivery of any other length is rejected.

Any other type is `unsupported` and named at its site. The parameters and result of a
`pub fn` that is built or checked with `--all` must also have an entry layout, which a field,
a `bytes`, a struct or `Bytes<N>` parameter and an array of anything but `u8` do not.

The body of a role holds `let`, `secret`, `public`, `nonce` and `state` bindings and
`knows Role.name;` imports, which run once before the steps. `random(T)` is the complete
initializer of such a binding, there or in a role's part of a step, and draws a `bool`, an
integer of at most 512 bits, a value of a `field`, a `Bytes<N>` or `[u8; N]` of 1 to 64 bytes or a distinct type of one of
these. A `let` inside an `if`, a `for` or a nested block of a step may draw as well. A draw that
is not executed takes nothing from the stream, and a loop that draws needs constant bounds
(`L0206`). `check --all` and `run` accept such a protocol, but `build` reports it as
`unsupported`, because the manifest cannot record these draws yet. A send stands directly in its
step, never inside a statement (`L0464`). `run` seeds the draws with `--seed HEX`, or a seed from the OS,
printed to stderr as `seed: 0x...`. A protocol without draws prints a seed only if `--seed` gives
one. The transcript lists the sends of the steps, not the imports.

A protocol that starts with `group G = Ristretto255;` has the types `Scalar` and `Point` and the
generator `G`:

```text
group G = Ristretto255;
role Alice { secret a = random(Scalar); }
step s { Alice { let A = a * G; } Alice -> Bob: A; }
```

The other forms are `group G = Ristretto255 encoding ristretto255
hash sha256;`, the same without `G =` for the types alone, and further lines for further
generators. A mistake in a line is `M0702` or `M0704`. Points have `+`, `-`, `==`, `!=` and the
product with a scalar, scalars are a field, and an integer literal beside either is a scalar.
Bind a literal alone as `let c: Scalar = 5;`. A delivery that is not a canonical encoding is
rejected. `inv(0)` is an error (`M0405`), and `inv` of a value that is zero at run time traps.
In a role, an array that holds one is `L0460`.

The names of a `group` line hold in its whole file, so its functions, tests and structures can use
them. A file without one imports the two types:

```text
import "std/groups/ristretto255.mb" as g;
pub fn respond(k: g::Scalar, c: g::Scalar, x: g::Scalar) -> g::Scalar {
    let cx = c * x;
    return k + cx;
}
```

`secrecy` judges a call in a role as if the body stood there. If the body has a `let`, the result is
public only if every argument is. A role can hold and send values of another curve, but `scan` decides
no goal then, and they never mix with those of its own. A `pub fn` with a `Scalar` or `Point`
parameter cannot be built or checked with `--all`.

The other curve is `group G = Secp256k1 encoding sec1_compressed hash sha256;`, where the
encoding and the hash are required. All lines of a protocol name the same curve.

| | `random(Scalar)` | Scalar in a message | Point in a message |
|---|---|---|---|
| `Ristretto255` | 64 bytes | 32 bytes, little-endian | 32 bytes |
| `Secp256k1` | 48 bytes | 32 bytes, big-endian | 33 bytes, `02` or `03` then x |

The identity of `Secp256k1` has no encoding. A role that would send it is rejected at the send
with `M0903`, and none of the messages in that entry is sent. Hashing it is rejected the same way,
at the operand.

`hash` gives a `Bytes<32>` and `hash_scalar` a `Scalar`:

```text
let c = hash("commit-v1", choice, blind);
let e = hash_scalar("challenge", R, X, m);
```

The first argument is the tag, a string that is not empty. The others are values of type `Scalar`,
`Point` or `Bytes<N>`, or of a declared primitive. Anything else is `M0404`: convert a value of another type first. The digest
is SHA-256 over the tag and the framed operands, and depends on the
`group` line. A protocol without a group writes `hash H = sha256;` in its place and has no
`hash_scalar` (`M0201`). With that line `H.hash(..)` is the same as `hash(..)`. A function can call
`hash` and uses the suite of the protocol that calls it. A test, a property or a contract that
reaches such a function is `L0464`, and a `pub fn` that does cannot be built by itself. A function that
hashes a `Scalar` or a `Point` can be called only from a protocol of the same group (`M0404`), and
`hash_scalar` only from a protocol.

A `sig` or `kem` line declares a signature scheme or a key encapsulation, with its own types:

```text
sig S = ed25519;
kem Q = dhkem_x25519_hkdf_sha256;
role Server { secret sk = random(S.Sk); public vk = S.pk(sk); secret d = random(Q.Sk); }
```

| Line | Schemes | Types | Operations |
|---|---|---|---|
| `sig` | `ed25519`, `bip340`, `ecdsa_secp256k1` | `Sk`, `Pk`, `Sig` | `S.pk(sk)`, `S.sign(sk, x, ..)`, `S.verify(pk, x, .., sig)` |
| `kem` | `dhkem_x25519_hkdf_sha256`, `ml_kem_512`, `ml_kem_768`, `ml_kem_1024` | `Sk`, `Pk`, `Coins`, `Ct`, `Key` | `Q.pk(sk)`, `Q.encaps(pk, r)`, `Q.key(pk, r)`, `Q.decaps(sk, c)` |

These types are not `Bytes<N>`, and those of two declarations differ. A wrong type is `M0206`, a
wrong operation or number of operands `M0208` and a wrong operand `M0209`. A signed value is
anything that `hash` takes or a string literal, and `"dh"` is another message than `b"dh"`.
`S.verify` returns false for a bad signature, so write `assert S.verify(..)`. `Q.key` and
`Q.decaps` are each the whole right side of a binding (`M0210`) and reject the role for a public key
or a ciphertext that gives no shared key. Only a role computes with a primitive, not a function or
a check over all roles.

Public keys, ciphertexts and the results of `S.verify` need no `reveal`. A signature needs one only
if something that it signs is secret. The time of `S.verify` depends on its operands, also when one
is secret, and `audit` lists each such operand.

The VM has no ECDSA and no ML-KEM. A protocol that declares one passes `check`. `check --all`,
`run` and `build` stop at the scheme with `M1001` and `lower` is `unsupported`.

A protocol can declare a MAC, a key derivation and authenticated encryption, and keys that its
roles share from the start:

```text
mac M = hmac_sha256;
kdf K = hkdf_sha256;
aead E = chacha20_poly1305;
psk k: E.Key shared Client, Server;
```

`setup` draws `k` once, before the draws of the roles. It is a secret of both roles and is on no
channel. An error in the line is `M0205`.

| Operation | Result |
|---|---|
| `M.mac(key, x, ..)` | `M.Tag`. Check a tag with `assert t == M.mac(key, x, ..);`. |
| `K.extract(salt, x, ..)` | `K.Prk`. The salt is a string, a `Bytes<N>` or a declared value. |
| `let k: E.Key = K.expand(prk, info);` | The type of the binding, a declared key, nonce or `Prk`, or `Bytes<32>` |
| `E.enc(key, nonce, ad, m)` | `E.Ct`, 17 bytes longer than `m` |
| `let m: Bytes<32> = E.dec(key, nonce, ad, c);` | The type of the binding |

`info` and `ad` are one value or a string. `"a"` and `b"a"` differ. A declared primitive takes no
`Counter`, so pass `be_bytes(c)`. If decryption fails, the role is
rejected at `E.dec`, as at a failed assertion: nothing is bound, and the role takes no further part.
Two `expand` calls with the same `info` give the same bytes, so use another `info` for each key. A
nonce comes from `random(E.Nonce)`, and one that encrypts twice in a block is the warning `M0502`.
`expand` or `dec` without the type of the binding, or into a type that it cannot give, is `M0210`,
and into a `Bytes<N>` of another width than 32 it is `L0460`.

Steps are optional, and `verify Role {}` accepts whenever the role reaches it. A `verify`
block without a role checks the final values of several roles, secrets included, after every
role verification:

```text
verify { assert Alice.left == Bob.right; }
```

All such blocks are one check. The transcript ends with `verify: PASS` or `verify: FAIL`, and
the check stops at its first false assertion. If a role it reads was rejected or blocked, it
does not run, and the transcript has `verify line N: NOT RUN` for each of its assertions.

A role sends a secret only with `reveal`:

```text
reveal Alice -> Bob: a;
```

`secrecy` decides for every sent value whether it needs that word, by
[rules E3, K1 and K2](../../docs/single-language/SPEC.md#labels-in-sequential-protocols). The
product of a scalar with a generator does not, and neither does the sum of a secret scalar and a
`nonce`, or a hash of a secret that also has a `nonce` as an operand, by its name. A nonce is one
draw and hides one value. Any other value depends on everything it was
computed from, the conditions around an assignment included. A leaked secret, a second use of a
nonce, a `reveal` that opens a hidden value and a misplaced draw are the errors `M0501` to
`M0504`. A product with a secret scalar that is not a draw (`M0506`), a hash of a secret without a
nonce (`M0507`), a commitment opened without its secret (`M0508`) and a needless `reveal`
(`M0509`) are warnings and stop nothing. `milkybar explain CODE` describes each one. In a role,
a branch, an index or a trap that depends on a secret is an error too, such as `L0427` for `inv`
of a secret that is not a draw. An `assert` may read a secret, since its outcome is public. This covers
the protocol of the root file. Check a file that it imports on its own to judge a protocol there.

After the verification blocks a protocol can state a threat model and goals
([rules J1 to J10](../../docs/single-language/SPEC.md#threats-and-goals)):

```text
threat { sessions Prover = 2, Verifier = 2; network active; }

goal secrecy Prover.x;
goal agreement Verifier accepts with Prover on { X, R, c, s };
```

`check` reports an unknown name, a goal that cannot be checked (`M0802`), different session counts
(`M0801`) and secrecy of a `public` value (`M0803`). It decides no goal; [`scan`](#what-scan-reads)
does. Goals change no run. The session counts do count for a `nonce` that a role
declares outside a step (`M0502`). `build` records the block and the goals. It refuses `never`, which
no manifest can hold. For a protocol with steps it also refuses `interleave` and `rom programmable`.

`check`, `build` and `run` name each goal that they leave unchecked, in source order and in the
words of `scan`:

```text
unchecked: goal secrecy Prover.x
unchecked: goal agreement Verifier accepts with Prover on {X, R, c, s}
note: `milkybar scan login.mb` looks for attacks on these goals
```

This changes no exit code. If no analysis covers the protocol, the note says that `scan` reports the
goals as `UNSUPPORTED`. A `run` of a build names the goals that the build recorded and the source that
`scan` needs, since a build does not hold it. With `--json` the lines go to stderr, and the `summary`
record has the goals in `unchecked_goals` and the note in `help`. Without goals, nothing is added.

A compromise can also start at a step:

```text
threat { network passive; corrupt Bob after step exchange; leak Alice.x after step exchange; }

goal secrecy Alice.k forward;
goal secrecy Alice.k forward after step exchange;
goal secrecy Alice.new healing after step exchange;
```

`forward` asks whether the value survives a later leak of everything declared in the roles, and
`healing` whether a role recovers after its corruption. `check` reports an unknown step (`M0304`)
and a `healing` goal for a value that the role already holds when the step ends (`M0802`). `build`
records `forward` and a timed `leak`. It refuses a timed `corrupt` and a goal that names a step.

`run --tamper VAR` changes each message that a step sends as `VAR`, and `--drop VAR` withholds
it. Both can be repeated, and work on a build as well:

```text
$ milkybar run examples/schnorr.mb --tamper s
  [respond] Prover -> Verifier send s: 224c…1205  (TAMPERED, sent 214c…1205)
  verify Verifier: FAIL
```

The receiver gets another value of the same type, so the checks of the protocol have to notice
it, not the decoder. The first component that has another value changes:

| Type | Delivered instead |
|---|---|
| `bool`, an integer | the other value; the lowest bit flipped |
| `Bytes<N>` | the lowest bit of the first byte flipped |
| `Scalar`, a `field`, a `Residue<M>`, a `Binary<F>` | the number that is sent plus one, or zero after the last |
| `Point` | the sum with the standard generator |
| an array, a structure | the same with its first component changed |
| an `enum` | a changed payload, or the next variant if the payload has no other value |
| `Vec<T, N>` | a changed element, or another length if no element has another value |
| another opaque type | nothing, since only its module knows its values |

A fault that would change nothing is an error
at `execute`, not a passing run: a name that no step sends, a type with a single value, or one whose only parts are opaque.

[`fuzz`](../milkybar-fuzz/README.md) delivers many such values, malformed ones included,
to one role and compares its decisions with those of the reference runtime.

`--trace` also prints the value of each binding at the end of its role, secrets included, in the
bytes of a message, and lists the gas of each entry on stderr. A binding that the role has not
reached is zero. A build does not record the types of the bindings, so `--trace` needs the source.
On a terminal, values are shortened unless `--full-values` is given.

If a role has stopped, the draws of its later entries are skipped and consume nothing.

| Command | Stages | Selects |
|---|---|---|
| `check` | `parse` `resolve` `type` `effects` `secrecy` | the whole root |
| `check --all` | the same, `lower` `verify` | the protocol and every `pub fn`, `test` and `property` of the root |
| `test` | the same, `lower` `verify` `test` (`--interpreter`: only `test`), then `property` if the root declares one | the root's tests, in source order, and its properties |
| `build --out DIR [--entry NAME]` | the same, `lower` `verify` `publish` | the protocol, or the root's `pub fn NAME` |
| `run FILE` | the same, `lower` `verify` `execute` | the protocol, one session or `--sessions N` |
| `run BUILD` | `verify` `execute` | the protocol of a build directory |
| `audit` | those of `check`, `lower` | prints the releases and secret flows of every module's functions, tests and properties and of the role entries, but only counts the releases in tests and properties of imported modules, also after an error in `secrecy` other than `M0501` to `M0509` |
| `inspect --ir` | those of `check` | prints the typed program and plan |

`secrecy` covers the messages and the code generated for role entries. If that code cannot be
generated, a plain `check` and `test` warn that it is unchecked, and the commands that
need it stop at `lower`. A stage is `passed`, `failed`,
`unsupported` (valid, but not available here), `limited` (over a profile limit),
`incomplete` (a property without a failure whose inputs did not all run, or whose filter
admits none) or `skipped` after an earlier stage stopped. The exit code is 0 only when
every stage passed, 3 when `run` exhausts a limit while executing, and 1 otherwise. No
stage gives a protocol verdict.

With `--json`, `check`, `run`, `test` and `build` write JSON Lines v2 to stdout
([rules O4 to O6](../../docs/single-language/SPEC.md#unified-diagnostic-stream)) and
progress to stderr. A usage error writes no stream. All six take `-` with
`--stdin-filename`; imports resolve relative to that name.

### Several sessions

`run --sessions N` plays up to 1,000 sessions of a protocol with steps, one after another, from
source or from a build. In [quota.mb](../../examples/unified/quota.mb) a desk grants two requests:

```text
$ milkybar run examples/unified/quota.mb --sessions 3
unchecked: property limit
unchecked: contract of available
protocol Quota
session 1 of 3
  [request] Desk -> Client send granted: 01
  verify Client: PASS
session 2 of 3
  [request] Desk -> Client send granted: 01
  verify Client: PASS
session 3 of 3
  [request] Desk -> Client send granted: 00
  verify Client: FAIL
error[V0002]: session 3: `Client_verify` rejected: the assertion is false
```

The setup runs once. Each session starts with its values and with the `state` fields as the last
session left them. An entry that rejects changes no field.

- Every session is played, also after one that fails, and the command fails if any of them did.
  Each failure names its session, also with `--json`, which has the stages and records of a single
  run. A role that rejects in the setup has stopped in every session.
- A nonce declared at role level is drawn once, so two sessions that mask a value with it give the
  value away. With N above 1 such a program is refused with `M0502`, as under a `threat` block with
  as many sessions. A build doesn't record what a nonce masks, so it is refused if the role sends
  any `let` value of the nonce's type that is not public, such as a `hash_scalar` commitment. Build
  with `sessions ROLE = 2` in the `threat` block to have the nonce checked and the build accepted.
- A trap or a lack of gas ends the run, and the later sessions are not played. The exit code is 3
  only if a limit was the one thing that went wrong.
- `--tamper` and `--drop` act on their message in every session. `--trace` lists the bindings and
  the gas after each session, and counts the setup to the first.
- All sessions draw from one stream, so one seed fixes them all. The first one is the session that
  a run without the option plays. A role that has stopped takes no more draws, so a fault can
  change the values of later sessions.

### Handlers and events

A protocol declares steps or handlers, not both (`L0464`). A handler runs when its role receives
a message or a timeout:

```text
role Worker {
    state public completed: u64 = 0u64;

    on receive(job: bool) from Coordinator {
        assert job;
        set completed = completed + 1u64;
        send completed to Coordinator;
    }

    on timeout {
        send completed to Coordinator;
    }
}
```

- A `state public` or `state secret` field keeps its value between the entries of its role. `set`
  updates it, at most once on each path through a handler (`M0226`).
- `now()` is the tick of the event. `send`, and a draw as the initializer of a `let`, may stand
  in an `if` or in a `for` with constant bounds. The profile limits the messages and the 64-byte
  draw slots of one entry to 4,096 and 256, or 262,144 and 4,096 under `researcher` (`L0214`).
- Each sent message needs a handler at its receiver with the same sender and type. Two handlers of
  one role cannot be for the same event (`L0201`).
- Every draw is secret. A sent value, a `public` field and the condition of an assertion must be
  public, or be released there with `declassify(value, "reason")`.
- `verify Role { .. }` reads the committed state of the role after the last event.

`psk` and `nonce` are not available with handlers yet.
`threat` and `goal` are checked, but no analysis decides them: `scan` reports every goal as
[`UNSUPPORTED`](../../docs/single-language/SPEC.md#threats-and-goals) and exits 3, also without goals.

`run` needs the events, in the shape of
[a closed schema](../../docs/single-language/schemas/events-v1.schema.json):

```sh
milkybar run examples/unified/jobs.mb --events examples/unified/jobs.events.json
```

```json
{
  "format": "milkybar-events-1",
  "events": [
    { "tick": 7, "to": "Worker", "on": "receive", "from": "Coordinator", "type": "bool", "payload": "01" },
    { "tick": 7, "to": "Worker", "on": "timeout" }
  ]
}
```

`format` names the version of the format. `run` refuses any other version and any unknown field.
`type` is the type as the handler writes it, with aliases expanded, and `payload` is its message
encoding in hexadecimal. Events run by tick, and at one tick in the order of the file. The
transcript names the policy and the limit, then lists every dispatch with its messages, the
committed public state, and the result of each role with a `verify` block.

`--policy` selects what happens to a sent message. The handlers are the same under both.

| `--policy` | A sent message |
|---|---|
| `replay-v1`, the default | Is printed. The events of the file are the whole run. |
| `fifo-v1` | Is printed, and delivered at the same tick. It waits behind the events of the file at that tick and the messages sent before it, and comes before later ticks. Its delivery counts against `--event-limit`. |

A complete `fifo-v1` run shows one order of delivery, that of an honest network without delay. It
is no evidence about any other order.

| Run | `execute` | Code |
|---|---|---|
| Every event succeeded, and every verified role accepts or none is declared | `passed` | |
| Every event succeeded, and a role rejects | `failed` | `V0002` |
| Events or deliveries are left at `--event-limit N`, 10,000 by default | `incomplete` | `V0009` |
| An event has no handler | `failed` | `V0008` |
| A payload is malformed, or an entry rejects or traps | `failed` | `V0002`, `V0001` |
| An entry runs out of gas, memory or stack | `limited` | `V0001` |

Only the first two runs are verified. Every run keeps what the entries before the failure
committed. With `--seed` a run repeats byte for byte. Slot k of its draws is bytes 64k to
64k + 63 of the stream, and a rejected entry gives none back. `--sessions`, `--tamper`, `--drop`
and `--trace` act on the steps of a protocol, so `--events` refuses them. To test a changed or lost
message, change the event list.

### Role families

A module can declare a role as a template. It has parameters instead of the names of other roles,
and a protocol gives it instances:

```text
pub role CounterWorker(peer desk) {
    state public count: u64 = 0u64;

    on receive(job: bool) from desk {
        assert job;
        set count = count + 1u64;
        send count to desk;
    }
}

protocol Pool {
    role Worker[2] = CounterWorker(desk = Desk);

    role Desk {
        on receive(value: u64) from Worker[*] as who {}
        on timeout { send true to Worker[0]; }
    }
}
```

- `peer p` is bound to one role or one member, as `Desk` or `Worker[0]`. `peer all[N]` is bound to a
  whole family of N members, also to the family of the template itself.
- `<const N: usize>` declares a size and `where` what the sizes must satisfy. Every instance is
  checked against it (`L0215`). `index me` names the position of a member, from zero.
  A helper of the template reads both without a permission. `verify` cannot call one.
- `from Worker[*] as who` handles a message of every other member, and `who` is the index in the source of the
  envelope. **It is a claim.** Whoever supplies the event wrote it. Sign the message to know the sender.
- `send e to Worker[*];` sends to every member but the sender, by ascending index.
  `send e to Worker[i];` traps if there is no such member or if it is the sender.
- `knows Worker[*].key as keys: [T; N];` holds the `public` setup binding `key` of every member, and
  `knows Desk.key as key: T;` that of one role. The declarations of a role cannot read an import.
- A protocol has at most 1,024 instances, or 65,536 under `researcher` (`L0214`). Each keeps its own
  state. `verify Worker { .. }` checks every member.

An event names a member as `Worker[0]`. `reconstruct.mb` opens a secret from three of five shares:

```sh
milkybar run examples/unified/reconstruct.mb --events examples/unified/reconstruct.events.json
```

Replace the last share by a forged zero and the run still accepts, with a wrong secret.

In `sign_up.mb` thirteen guests ask for a place on a sheet with twelve, and the desk refuses the last:

```sh
milkybar run examples/unified/sign_up.mb --events examples/unified/sign_up.events.json --policy fifo-v1
```

In `club_date.mb` and `club_budget.mb` three members vote with one role from the
[library](../../docs/single-language/14b-library-reference.md#messages-and-votes). A ballot that is repeated or
belongs to the other vote stops the run:

```sh
milkybar run examples/unified/club_date.mb --events examples/unified/club_date.events.json --policy fifo-v1
milkybar run examples/unified/club_budget.mb --events examples/unified/club_budget.events.json --policy fifo-v1
```

### What `scan` reads

`scan FILE` decides the goals of the root protocol. It takes no `--project`.

The errors `M0501` to `M0505`, and other secret flows in the generated code, do not stop a scan: the
header counts them, and the attack that they permit is found and replayed. After any other error
of `check`, `scan` prints the diagnostics, gives no verdict and exits 1. In a protocol with handlers
every error does so, because no analysis could show the attack.

The engines read scalars, points, `Bytes<N>`, `Counter`, `bool`, the operations on them, their hashes,
declared primitives and persistent fields of these types. If the protocol uses anything else, such as
an integer, `!`, `if` or a mutable variable, every goal is `UNSUPPORTED`
and the reason names the first such construct
([K2](../../docs/single-language/SPEC.md#codes-for-the-label-checks)):

```text
  line 19: secrecy Client.x  UNSUPPORTED
      no analysis exists for `!` at line 11
```

Every goal of a protocol with handlers is `UNSUPPORTED` too, as is every goal when the protocol holds
values of a group that no `group` line names.

The engines can read some constructs that they do not analyse yet. They search nothing and report
every goal as `UNKNOWN`, also `zero_knowledge`, `never` and a goal about a corrupted role, if the
protocol

- keeps persistent state: `state`, `set`, `Counter`, an ordering or `be_bytes`, or
- builds byte strings, with a literal, `++` or a slice, and also declares a primitive or a `psk`.

In any other protocol that the engines read:

| Goal | Verdict |
|---|---|
| `zero_knowledge`, `never` | `UNSUPPORTED` |
| Secrecy of `R.x` with `corrupt R;` | `VACUOUS` |
| Agreement of V with P with `corrupt` for V or P, also `after step` | `VACUOUS` |
| Soundness for V with `corrupt` for V, also `after step` | `VACUOUS` |

With a declared primitive or a `psk`, only secrecy can be `HOLDS`: an agreement or soundness goal
that would otherwise hold is `UNKNOWN`. A `VIOLATED` stands only if the VM replays the attack. With
`--no-confirm-vm`, or if the replay is skipped or does not confirm it, the goal is `UNKNOWN`.

### Integers above 256 bits

`UInt<B>` and `Int<B>` take every multiple of 256 as B, up to the `max_integer_bits` of the
profile. The same limit holds for the modulus of a `field`.

| Profile | `max_integer_bits` |
|---|---:|
| `default` | 4,096 |
| `researcher` | 65,536 |

A command without `--profile` uses the limit of `default`, and so does the `custom` profile of
`lower`. A program over the limit is rejected at the declaration with `L0214`, which gives the
bits it needs and the limit, and the stage is `limited`. A width that no profile has, such as
257, is an error (`L0205`). `build.json` records the limit of the profile of the build.

Results, the failing input of a property and the arguments that `lower ct` shows are decimal
above 256 bits. `lower exec` reads an integer argument as decimal or `0x`
hexadecimal and refuses a value that does not fit its type. A constant above 256
bits is written in decimal, because a hexadecimal literal needs a suffix and none exists there.

### Project files

A project file lists roots with the entry and profile each is built with, so a command and CI
need not repeat them. `examples/unified/milkybar.json` is one:

```json
{
  "format": "milkybar-project-1",
  "language": "milkybar-0.1",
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

```sh
milkybar check --project milkybar.json --all              # every target
milkybar test  --project milkybar.json cap                # one target
milkybar build --project milkybar.json                    # into build/approval and build/cap
milkybar run   --project milkybar.json approval
```

`--project` replaces the file operand of these commands and of [`fmt`](#milkybar-fmt), and the operands name targets.
Without one, `check`, `test`, `build` and `fmt` take every target, in the order of the file, and go on
after a failure. If several are selected, a line `target NAME: ROOT` precedes the output of each.
`run`, `audit`, `inspect` and `--json` need exactly one. The exit code is 0 only if every target
passed.

A target gives the output, the build and the exit code of the explicit command with its options.
`check` uses the profile only with `--all`, and `test --interpreter` ignores it. The file sets
`--entry`, `--profile`, `--gas` and `--out`, so these and `--stdin-filename` are refused next to
`--project`. Every other option applies to each selected target, `--contracts` included.

`root` and `out` are relative to the project file, use forward slashes and cannot leave its
directory. `out` defaults to `build`, `profile` to `default`, and `entry` to the protocol of the
root. The file follows a [closed schema](../../docs/single-language/schemas/project-v1.schema.json)
and is validated before any root is read. An invalid file is a usage error that
says what is wrong, and another `format` or `language` is reported as unsupported. `unified-0.3` is an
older name for the language `milkybar-0.1` and is still accepted. No command looks for a
project file by itself. The [language server](#language-server) reads the one in the folder
that the editor names. The rules are
[O10 to O12](../../docs/single-language/SPEC.md#project-files).

### `milkybar debug`

```sh
milkybar debug examples/goals/schnorr.mb
milkybar debug examples/goals/schnorr.mb --out trace.json
```

`debug` checks and lowers the protocol as `run` does, runs one honest session on the VM under the
default profile, and opens the [debugger](../../gui/README.md) in your default browser. It prints
the path to the local page. No server or separate GUI build is needed. The page and its fonts
stay in a temporary directory; remove that directory when done. If the browser cannot launch,
open the printed path manually. The command takes no seed, profile or fault.

`--out` writes JSON instead, prints `wrote trace.json` and opens no browser.
It names a file that does not exist yet. An existing file or symlink is an
error and stays as it is, and a missing directory is not created. The file is created only after
the session has been recorded, and is removed if it cannot be written in full. Neither the source
nor `--out` can be `-`.

| Code | Meaning |
|---|---|
| 0 | The browser launcher succeeded or the trace was exported. An entry can still have failed. |
| 1 | Usage, read, check, write or launch error, or nothing to record. |

A root without a protocol, a protocol with [handlers](#handlers-and-events), one that does not fit
the default profile and a build directory cannot be recorded.

The trace holds no values. It has no message contents, stack words, seed or source text, and no
flag adds them. It does show names, message sizes and the order of the instructions, so treat the
trace of an unpublished protocol like its source.

The file is one JSON object on one line. Every field is always present:

| Object | Field | Type | |
|---|---|---|---|
| trace | `version` | string | `milkybar-debug-1` |
| | `protocol` | string | its name |
| | `files` | array of strings | the file name of the root, then the modules, relative to its directory or as `std/..` |
| | `entries` | array | the entries that ran, in order |
| entry | `role` | string or `null` | `null` for a `verify` without a role |
| | `entry` | string | its symbol, such as `Prover_step_commit_0` |
| | `status` | string | `ok` or `failed` |
| | `failure` | object or `null` | not `null` exactly if `status` is `failed` |
| | `span` | span or `null` | its place in the source |
| | `messages` | array | the messages it receives and sends |
| | `instruction_count` | number | the instructions that ran |
| | `instructions` | array | the first of them, in order |
| failure | `kind` | string | `rejected`, `trapped` or `exhausted` |
| | `span` | span or `null` | where it stopped |
| message | `direction` | string | `receive` or `send` |
| | `name`, `peer` | string | the value sent and the other role |
| | `bytes` | number | its size |
| instruction | `pc` | number | its offset in the code |
| | `op` | string | its assembler name, such as `MSTORE`, without an operand |
| | `span` | span or `null` | the source it was generated from |
| span | `file` | number | an index into `files` |
| | `start`, `end` | number | 0-based half-open UTF-8 byte offsets in that file |

A trace has at most 4,096 entries and 8 MiB, and a longer one is an error. It keeps the first
65,536 instructions of the session. After that `instructions` is shorter than `instruction_count`.

### `milkybar fmt`

```sh
milkybar fmt src/*.mb                             # rewrite the files
milkybar fmt src/*.mb --check                     # list the files that would change
milkybar fmt - < approval.mb                      # standard input to standard output
milkybar fmt --project milkybar.json              # every root and its imports
```

`fmt` gives source the [one layout](../../docs/single-language/11b-formatter.md#layout) of the
unified language. It has no options and wraps no long line. Tokens and comments stay as they
are, so a formatted program has the same bytecode, gas and outcomes. A build gets another name,
because `build.json` records the digest of the source.

A file only has to parse. Its imports are not read, and a type error does not matter. A file that
does not parse stays unchanged and is reported on stderr as `check` reports it, followed by
`FILE: parse failed`, or `FILE: parse unsupported` for a form that is not available yet. The
other files are still formatted.

A changed file is replaced as a whole through a temporary file in its directory. A symlink keeps
pointing to its target, permissions stay, a read-only file is refused, and an unchanged file is not
written. The exit code is 0 if every file was formatted, and 1 otherwise. `--check` writes nothing,
prints the path of each file that would change and exits 1 if there is one. There is no `--json`.

With `--project` the files are the roots of the selected targets, by default of all, and the modules
that they import, directly or through each other, from the directory of the project file. A module of
`std/` or outside that directory is neither read nor written. A file inside it that is a symlink to a
place outside is reported and stays unchanged.

### Language server

`milkybar lsp` shows in an editor what `check` reports, for the text on
screen and before the file is saved. It speaks the
[Language Server Protocol 3.17](https://microsoft.github.io/language-server-protocol/specifications/lsp/3.17/specification/)
on stdin and stdout. The editor starts it and needs to know the command and the extension
`.mb`. In Neovim 0.11:

```lua
vim.filetype.add({ extension = { mb = "milkybar" } })
vim.lsp.config("milkybar", { cmd = { "milkybar", "lsp" }, filetypes = { "milkybar" } })
vim.lsp.enable("milkybar")
```

In Helix, in `languages.toml`:

```toml
[language-server.milkybar]
command = "milkybar"
args = ["lsp"]

[[language]]
name = "milkybar"
scope = "source.milkybar"
file-types = ["mb"]
language-servers = ["milkybar"]
```

An editor that adds an argument of its own, such as `--stdio`, has to be told not to.

| Message | Answer |
|---|---|
| open, change, save, close | the diagnostics of the files that the change affects |
| `textDocument/documentSymbol` | the items of the module, and the roles and steps of its protocol |
| `textDocument/definition` | the declaration of a name, or nothing if it is in `std/`, which has no file |
| `textDocument/references` | the uses of a name in the roots that are checked |
| `textDocument/hover` | the declaration of the name, as its source writes it |
| `textDocument/completion` | the names in scope at the position, the public items of a module after its alias, or the fields of a value after `.` |
| `textDocument/formatting` | one edit that gives the open document the layout of [`fmt`](#milkybar-fmt), or none if the layout is the same or the document does not parse |

- The roots are the targets of the [project file](#project-files) `milkybar.json` in each
  workspace folder, and each open document that no target loads. The editor names the folders,
  so the server searches for nothing. A target needs no open document. Its entry and profile
  play no part, because a plain `check` uses neither.
- A change checks again the roots that load the file and those with an import that was not
  found. A file that is not open is read from disk, again at each check, and so is the project
  file. The server does not watch files, so save or edit an open document after a change that
  another program made.
- A project file that `--project` would refuse gives no targets, and the editor shows why.
- A finding that several roots share is shown once. A type of an imported module is named with
  the path from the root, so two messages that differ only in such paths count as one.
- The protocol has no field for help, so it ends the message after `help:`. A related site in
  `std/` ends it after `note:`.
- Formatting takes the text on screen, ignores the editor's tab size, because the layout has no
  options, and returns the edit for the editor to apply.
- Definitions and references cover every declared name: types, constants, functions, traits and
  their items, fields, variants, parameters, locals, imports, roles, steps, messages and state.
  The alias in `rules::accepted` stands for `accepted`, and a message for the value that its
  sender declared. `x` in `x + y` has no definition if the operator calls a function of an `impl`.
- A hover shows the signature of a function, without its body, and the type of a local. If the
  source writes no type for the local, it is the one that `check` finds, without a label. A hover
  never shows what a local is set to, and adds the value of a constant that is computed.
- Completion offers what can stand at the position: types where a type stands, functions where
  one is called, roles after `corrupt`. It offers no word of the language, such as `u8` or
  `Option`, and nothing for a label, for the items of a type or for a value after the name of a
  role. It needs a text that parses, so `rules::` alone offers nothing, and `rules::a` in a
  whole statement does. An empty list is marked incomplete, and the editor then asks again.
- Only an editor that announces hovers or completion is offered them.
- A document that does not parse has no symbols, no names and no formatting edit. A name that does
  not resolve hides no other, except the fields and the items of types in that root. A type error
  hides only what depends on that type.
- One thread reads every message that has arrived, then answers them in order, each from the
  text at that point. A burst of changes is therefore checked once. A change that arrives during
  a check waits for the next one. Only a request that is still waiting can be cancelled.
- Positions are in UTF-8 if the client offers it and in UTF-16 otherwise. A lone carriage return
  ends a line, as the protocol says, although it does not end a comment.
- Messages may hold any JSON, unlike manifests, whose reader takes only unsigned integers and
  the escapes that manifests use. Half a surrogate pair is read as U+FFFD, which is one UTF-16
  unit as well, so that one bad character does not leave the server with old text.

The server runs no test, property or session, gives no protocol verdict, writes no file and
opens no connection. It exits 0 after `shutdown` and `exit`, 1 if `shutdown` is missing, and 2
if a message header is malformed.

### Builds

```text
DIR/Approval/current                 the selected build's name
DIR/Approval/builds/<sha256>/        one immutable build, named by its build.json
    build.json                       milkybar-build-1
    Approval.manifest.json           milkybar-proto-manifest-5
    Client.mbvm                      one artifact per acting role
    Client.mbvm.<entry>.manifest.json
    Client.mbvm.map.json             the source sites its entries share
    Approval.verify_global.mbvm      with its sidecar and map, for `verify { .. }` without a role
```

The protocol manifest of a protocol with [handlers](#handlers-and-events) is
`milkybar-event-manifest-1`, or `milkybar-event-manifest-2` if it has a `threat`, a `goal` or a
declared primitive. `run` then needs `--events`. A compiler that knows only version 1 refuses
version 2 as unsupported (`V0004`).

A build is staged in `DIR/Approval`, loaded and verified there, renamed into
`builds` and then selected by renaming a new `current` over the old one. Any failure
leaves `current` alone. The name is a digest, so an unchanged program gives the same
build. `build` refuses to write over an input, a file it does not own, or the
selected build of another root or entry.

`run` accepts `DIR/Approval` or one build directory. Before executing anything it
checks the format, language, ISA and gas schedule versions, the profile, every
digest, that no path is a symlink or leaves the directory, that both manifests agree,
that each entry takes and returns as many bytes as the protocol manifest gives its state,
messages and draws, and that each artifact passes the VM verifier. An unknown version,
also of a nested manifest or a map, is `unsupported`, never read as an older format.
A map that contradicts itself or the build is rejected.

Each entry has a `milkybar-lower-manifest-4`, and the entries of an artifact share one
`milkybar-lower-map-2`, also in a function build. They record where the code, the
rejections and the messages are in the source, so a failure in a build has the message, the
site and the related sites of a run from source. The paths are those in `sources` of
`build.json`, relative to the directory of the root. The sources themselves are neither
recorded nor read, so no line of code is shown. `milkybar lower exec` runs a single entry
of a build, and the crate [milkybar-role](../milkybar-role/README.md) runs one role of it in a Rust program.

`run` also reads builds with the older `milkybar-lower-manifest-3` and
`milkybar-lower-map-1`, or `milkybar-lower-manifest-2`. They record only lines of the root:
a rejection there names its line in the message, one in an imported function names the
function, and no failure has a site.

A directory that the former `compile` command wrote has no `build.json`, so it is not a build and `run` refuses it.
`milkybar lower exec` runs each of its entries.

A build of a protocol with handlers from a compiler without role families or without `fifo-v1` is
refused. Build it again from its source.
