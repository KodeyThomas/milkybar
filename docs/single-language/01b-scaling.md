# 01b · Remove repeated compiler work

[Plan](README.md) / [Release checks](10-release.md)

**Owner** — compiler and CLI. **Depends on** — reproducible fixtures. Can proceed alongside frontend work.

## Reproduce before optimising

Generate a protocol with `hash H = sha256;`, two empty roles A and B, and N steps. Step i binds a fresh `x_i` to the one-byte literal `b"a"` in A and sends it to B. The threat block has one session of each role and an active network. Use 5, 10, 20 and 40 steps. Measure release binaries with the default profile and record compiler revision, platform, startup, phase timings, peak memory and output sizes. Run once to warm up and report the median of at least five completed measurements for routine comparisons.

| Steps | Earlier local compile | Generated source | Entry sidecars |
|---:|---:|---:|---:|
| 5 | 49 ms | 14,694 B | 39,911 B |
| 10 | 136 ms | 51,747 B | 297,179 B |
| 20 | 2.16 s | 198,539 B | 2,417,589 B |
| 40 | 62.83 s | 783,643 B | 20,490,829 B |

The first three values are medians of seven runs on macOS arm64. The last is one completed run after a 30-second measurement timeout. Both roles had 40 copies of their own 17,918-row line table. Use deterministic work counts as CI gates and retain wall time for investigation.

## Reproduce

Build with `cargo build --release --locked -p milkybar-cli`, then run
[measure-scaling.sh](../../scripts/measure-scaling.sh). It runs three fixtures with the default
profile:

| Fixture | Sizes | Legacy command | Unified command |
|---|---|---|---|
| The protocol above | 5, 10, 20, 40 and 80 steps | `compile` | `build --unified` |
| One constant assertion per test | 100, 400 and 1,600 tests | `lang test` | `test --unified` |
| Exported functions with a test each | 100, 400 and 1,600 functions | — | `check --unified --all` |

Both frontends read the same text of a fixture. The report gives the median of five
runs after one warm-up run, peak memory, output sizes, and the phase times and work counts that
`MILKYBAR_TIMING=1` prints. The counts are line tables, reachability traversals, scans of a program
for primitives, and passes over a whole artifact to check it. Use `--steps`, `--assertions`,
`--functions`, `--runs` and `--warmup` for focused comparisons, and `--bin` to measure another build.

## Gate

CI runs `scripts/measure-scaling.sh --check`. It runs every fixture twice and fails if

- the two runs differ in a work count or an output byte
- a protocol of N steps does not build two line tables, perform 2N reachability traversals and write
  2N entry sidecars and one source map per role
- N tests do not perform N reachability traversals, or N functions with a test each 2N
- a program is scanned for primitives more than once
- the passes over an artifact are not two to lower it, one more to verify it in a unified command and
  one more to publish it with `build --unified`
- a work count or an output size differs from [scaling-baseline.txt](../../scripts/scaling-baseline.txt)

An improvement fails too, so that a later regression cannot hide behind an old figure. Record an
intended change with `--bless` and explain the new figures in the review. `--bless` refuses to record
a failure of any kind but the last. Wall time and memory are for investigation and never fail the gate.

The legacy rows are the pre-switch figures for the [default switch](10-release.md#default-switch).
When the legacy commands go, move their last rows into that review.

### For the default switch review

Both frontends now read the same protocol, so their rows compare directly. In these figures the
unified frontend is above the legacy one, and the release maintainer has to accept or reject each:

| Figure | Legacy | Unified |
|---|---:|---:|
| Artifact bytes, 5 steps | 7,037 | 7,227 |
| Artifact bytes, 20 steps | 38,464 | 45,164 |
| Artifact bytes, 80 steps | 302,308 | 425,048 |
| Entry sidecar bytes, 80 steps | 63,549 | 64,499 |
| Files, any number of steps N | 2N + 6 | 2N + 7 |
| Artifact passes, any number of steps | 4 | 8 |
| Artifact passes, N constant assertions | 2N | 3N |

The gap in artifact bytes grows with the number of steps. It comes from the `Bytes<1>` messages: the
same protocol with `u8` messages gives 123,472 bytes for 80 steps. The `hash` and `threat` lines do
not change the artifacts. Source maps and total output are smaller than the legacy ones at every size.

## Separate pull requests

1. Index line starts once per file. In [sidecar generation](../../crates/milkybar-cli/src/exec.rs), resolve and sort the shared line table once per artifact. Preserve existing serialized bytes initially.
2. In [lower_entries](../../crates/milkybar-lower/src/lib.rs), retain each validated reachability result. Check cross-entry calls against those results. Keep duplicate-entry and invalid-call diagnostics.
3. In [test driver construction](../../crates/milkybar-lower/src/driver.rs), reuse the program across tests. Benchmark 100, 400 and 1,600 constant assertions. Check failure isolation and test order.
4. Introduce a versioned shared sidecar table with a reader for the previous format. Measure disk savings separately from CPU savings. Reject missing or mismatched tables.
5. Profile repeated role-state copies and host byte conversion after the preceding changes. Require layout, rollback and gas comparisons before changing representation.

## Acceptance

The 40-step fixture builds two shared line tables and performs one initial reachability traversal per valid entry. Confirm those counts with instrumentation. New-format sidecars reference a shared table per artifact. Old readers remain supported through explicit legacy output. The same inputs produce deterministic builds. Explain any bytecode, gas or manifest change in its own review.
