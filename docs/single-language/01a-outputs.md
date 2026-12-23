# 01a · Protect source and compiled output

[Plan](README.md) / [Migration order](09-migration.md)

**Owner** — CLI. **Depends on** — no frontend work. **Priority** — fix before distributing mixed-file builds.

## Failure to eliminate

[compile.rs](https://github.com/KodeyThomas/milkybar/blob/1b6a3ca36acc3452da830b0f59f5eb07f485e526/crates/milkybar-cli/src/compile.rs) writes `<Protocol>.mb` before full lowering finishes. A file named `Demo.mb` containing `protocol Demo` can be replaced by generated source when the destination is its parent. [Role artifact paths](../../crates/milkybar-proto/src/manifest.rs) also collide across protocols with the same role names.

## Changes

1. In [unified_build_cli.rs](../../crates/milkybar-cli/tests/unified_build_cli.rs) construct temporary fixtures for a source collision and two protocols with roles A and B. Preserve the original bytes for comparison.
2. Plan every destination before opening files. Check source and import identities, including aliases through symlinks or existing hard links. Reject a conflict with both paths in the diagnostic. Apply the same rule to source-only builds.
3. Preserve legacy filenames in a dedicated output directory. Refuse an unrelated existing build or unowned files that would be replaced. For the new build command, use a protocol-specific directory and a separate immutable directory per build.
4. Complete lowering and checks before publication. Stage on the destination filesystem, verify all manifest references and publish the completed directory by rename. Switch the selected build with an atomic pointer file. Clean up only temporary files owned by this invocation.

## Acceptance

- A conflicting destination fails without changing any input bytes.
- Two builds with identical role names coexist under the new command. Each original manifest still resolves to matching artifacts.
- An injected failure after the first artifact leaves the previously selected build usable. No success message appears before publication.
- Existing successful legacy builds in fresh output directories retain their documented names and layout.

Roll out collision refusal first. Keep the versioned directory layout confined to the new command until consumers have migrated.
