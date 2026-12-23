# 01 · Record what works today

[Plan](README.md) / [Next implementation step](09a-diagnostics.md)

**Owner** — CLI and integration tests. **Depends on** — current checkout only.

## Establish a reproducible baseline

At `1b6a3ca3` the local release CLI checked 177 protocol examples outside `examples/lang`. Of 135 accepted by `check --json`, 127 compiled with the default profile. Several rejected inputs are deliberate negative tests. These numbers describe a particular tree and should never become an aggregate pass threshold.

| Observed outcome among accepted inputs | Examples under `examples/primitives` |
|---|---|
| Run succeeded, generated secrecy check refused compilation | `kdf_confusion`, `kdf_labels`, `nonce_reuse`, `psk_channel`, `psk_corrupt`, `signed_dh_bip340` |
| Execution and compilation refused an unavailable VM implementation | `kem_static_mlkem`, `signed_kem_ecdsa` |

[Run](https://github.com/KodeyThomas/milkybar/blob/1b6a3ca36acc3452da830b0f59f5eb07f485e526/crates/milkybar-cli/src/vm_run.rs) and [compile](https://github.com/KodeyThomas/milkybar/blob/1b6a3ca36acc3452da830b0f59f5eb07f485e526/crates/milkybar-cli/src/compile.rs) have different checks. The [example script](../../scripts/check-examples.sh) exercises run without covering every compile outcome. A successful run alone cannot qualify a file for distribution.

## First pull request

1. Add a CLI integration test that enumerates tracked example roots in sorted order. Separate implementation roots, protocol roots and deliberate failures. Use an explicit list of exceptions reviewed alongside the tests.
2. For each root capture the relative path, stage, exit status, diagnostic code, primary source range and outcome. Distinguish rejected, unsupported, passed and skipped. Use a fixed seed for supported runs and a fresh temporary output directory for each compile.
3. Compare stable fields in CI. Keep timings in a separate report. Use an explicit temporary category for generated failures without codes. Never infer success from an empty diagnostics list.
4. Reproduce each of the six discrepancies with the smallest ordinary data-flow example possible. Decide individually whether the generator, the diagnostic or the source is wrong. Keep the stricter compiler check in force.

## Acceptance

A newly added example with no classification fails the inventory check. A changed diagnostic, a missing input and a stage that silently stops running are all visible separately. Compare the new frontend against this inventory before changing command dispatch.

Keep [output safety](01a-outputs.md) and [compilation scaling](01b-scaling.md) as separate changes so the migration has an attributable baseline.
