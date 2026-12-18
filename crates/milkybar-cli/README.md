# milkybar-cli

The `milkybar` binary. `milkybar` with no arguments prints the usage of every
subcommand.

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
