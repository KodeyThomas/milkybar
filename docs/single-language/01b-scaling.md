# 01b · Remove repeated compiler work

[Plan](README.md) / [Release checks](10-release.md)

**Owner** — compiler and CLI. **Depends on** — reproducible fixtures. Can proceed alongside frontend work.

## Reproduce before optimising

Generate a protocol with `hash H = sha256;`, two empty roles A and B, and N steps. Step i binds a fresh `x_i` to the one-byte literal `b"a"` in A and sends it to B. Use 5, 10, 20 and 40 steps. Measure release binaries with the default profile and record compiler revision, platform, startup, phase timings, peak memory and output sizes. Run once to warm up and report the median of at least five completed measurements for routine comparisons.

| Steps | Earlier local compile | Generated source | Entry sidecars |
|---:|---:|---:|---:|
| 5 | 49 ms | 14,694 B | 39,911 B |
| 10 | 136 ms | 51,747 B | 297,179 B |
| 20 | 2.16 s | 198,539 B | 2,417,589 B |
| 40 | 62.83 s | 783,643 B | 20,490,829 B |

The first three values are medians of seven runs on macOS arm64. The last is one completed run after a 30-second measurement timeout. Both roles had 40 copies of their own 17,918-row line table. Use deterministic work counts as CI gates and retain wall time for investigation.

## Reproduce

`scripts/measure-scaling.sh` generates the fixtures above and compiles each
with the release binary and the default profile, one warm-up run excluded and
the median of at least five measured runs reported by default, with phase
medians from `MILKYBAR_TIMING`, peak RSS and output sizes. Build first with
`cargo build --release --locked -p milkybar-cli`, then run the script with no
arguments for 5, 10, 20 and 40 steps. Use `--steps`, `--runs` and `--warmup`
for focused comparisons; the 40-step fixture is the slow case, so a single run
is enough to confirm a change before re-measuring the median. The deterministic
gate is `--check`: 5 and 10 steps compiled twice, requiring byte-identical
outputs, exactly 2N entry sidecars, two source maps, one per role artifact, each
built from one line table, and 2N reachability traversals, one per entry. Wall time is
investigation data; output counts and bytes gate regressions.

## Separate pull requests

1. Index line starts once per file. In [sidecar generation](../../crates/milkybar-cli/src/exec.rs), resolve and sort the shared line table once per artifact. Preserve existing serialized bytes initially.
2. In [lower_entries](../../crates/milkybar-lower/src/lib.rs), retain each validated reachability result. Check cross-entry calls against those results. Keep duplicate-entry and invalid-call diagnostics.
3. In [test driver construction](../../crates/milkybar-lower/src/driver.rs), reuse the program across tests. Benchmark 100, 400 and 1,600 constant assertions. Check failure isolation and test order.
4. Introduce a versioned shared sidecar table with a reader for the previous format. Measure disk savings separately from CPU savings. Reject missing or mismatched tables.
5. Profile repeated role-state copies and host byte conversion after the preceding changes. Require layout, rollback and gas comparisons before changing representation.

## Acceptance

The 40-step fixture builds two shared line tables and performs one initial reachability traversal per valid entry. Confirm those counts with instrumentation. New-format sidecars reference a shared table per artifact. Old readers remain supported through explicit legacy output. The same inputs produce deterministic builds. Explain any bytecode, gas or manifest change in its own review.
