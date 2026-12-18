# milkybar-cli

The `milkybar` binary. `milkybar` with no arguments prints the usage of every
subcommand.

## Seeds

`attack` and `run` draw every honest `random(...)` value from a SHA-256
counter-mode DRBG (`Sha256CtrDrbg` in `milkybar-record`). `--seed HEX` (`0x`
plus 64 lowercase hex digits, the same format as `milkybar-record --seed`)
fixes it, so two runs with one seed print the same output. Without `--seed`
the seed comes from the OS. Either way it is printed to stderr as
`seed: 0x...`, so any run can be repeated.

## `milkybar attack` exit codes

| Code | Meaning |
|---|---|
| 0 | Every goal is `HOLDS` or `VACUOUS`. |
| 1 | Usage, read, parse or model error; no verdicts were reached. |
| 2 | At least one goal is `ATTACK`. |
| 3 | No goal is `ATTACK`, but at least one is `UNKNOWN` or `UNSUPPORTED`, or the protocol has no goals. |

`ATTACK` takes precedence over `UNKNOWN`, so a CI gate can treat 2 as "broken"
and 3 as "not decided". `VACUOUS` exits 0: the protocol's own threat model
corrupts a role the goal depends on, so the goal claims nothing and there is
nothing left to decide; the verdict is still printed. A protocol with no goals
exits 3, because nothing was verified.
