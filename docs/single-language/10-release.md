# 10 · Decide when one language is ready

[Plan](README.md) / [Migration order](09-migration.md)

**Owner** — release maintainer with frontend, protocol and VM reviewers. **Decision** — preview, default for existing roots, or retirement of old internals. Treat these as three independent decisions.

## Preview

Start from a clean checkout, build the locked release binary and create a temporary output directory. Add the [Approval fixture and its imported variant](04-modules.md) to the tracked examples in the implementation change. These commands are the proposed acceptance test for that future build.

```sh
cargo build --release --locked -p milkybar-cli
mb=target/release/milkybar
root=examples/unified/approval.mb
out=$(mktemp -d)
"$mb" check "$root" --unified --all --profile default
"$mb" test "$root" --unified
"$mb" build "$root" --unified --out "$out"
"$mb" run "$root" --unified
```

Repeat with the imported version. Save the successful output, change the helper in a temporary copy and verify the two failures described in the fixture. Rebuild with an intentional type error and verify the previous output remains usable.

| Gate | Evidence required |
|---|---|
| One definition | Stable program dump and references from both call sites |
| Correct execution | Matching interpreter and VM values, failure sites and state |
| Safe output | Collision, interrupted publication and rebuild tests |
| Honest reporting | Unsupported and incomplete work remain explicit |
| Compatibility | Existing commands and JSON snapshots unchanged under legacy routing |

## Default switch

- [ ] Every tracked legacy root has a reviewed comparison result against the [inventory](01-baseline.md). Include invalid examples and expected failures.
- [ ] No unexplained differences in supported outputs, type errors, secrecy checks, verdicts, gas, manifest layouts or artifact identities. Preserve a clear diagnostic for unsupported combinations.
- [ ] [Performance fixtures](01b-scaling.md) report phase times, output sizes and deterministic work counts. No unreviewed regressions against the pre-switch implementation.
- [ ] All checks in [AGENTS.md](../../AGENTS.md) pass, including the release assembly check on its supported CI target. Confirm the MSRV and certificate dependency guard in [CI](../../.github/workflows/ci.yml).
- [ ] Publish a grammar reference, compatibility table, migration examples and known limitations. Update the root quickstart only when the proposed commands work.
- [ ] Exercise rollback on a clean checkout. Older valid sources still run and published artifacts remain readable.

## Retire duplicate internals

Remove a legacy parser or generator only after all of its consumers have switched, compatibility wrappers have tests and independent reference coverage remains available. Keep public aliases until a separately announced compatibility decision. Avoid deleting a reference implementation just because it shares an input language.

## Longer-term measure of success

A contributor can add a mathematical library operation, use it in a role, write a functional property and run the program without modifying the Rust compiler. A second contributor can compose an event-driven example with bounded storage and see exactly which execution and checking capabilities apply. Track each example in CI as its feature ships. These are subsequent milestones, outside the preview gate.
