# 09c · Lower typed roles without reparsing text

[Plan](README.md) / [P8 in the migration](09-migration.md)

**Owner** — protocol compiler and lowering. **Depends on** — [checked program](09b-program.md) and a sequential transition plan.

## Remove the text round trip

[Artifact preparation](../../crates/milkybar-proto/src/artifact.rs) currently obtains generated source and compiles it with `compile_root`. The [reference driver](../../crates/milkybar-proto/src/drive.rs) also compiles generated text. Use direct construction of checked executable IR as the primary path for migrated entries. Keep textual output for inspection, existing source-only consumers and independent comparison.

## Pull requests

1. Add an internal comparison harness that accepts an existing supported protocol, a fixed input script and a profile. Capture entry names, inputs, outputs, failure sites, state after each entry, gas, artifact hashes and source mappings.
2. Build a boolean message entry with the same callable ABI as the existing generator. Validate all constructed nodes and run equivalent checks for typing, bounds, secrecy and target support. Direct construction cannot bypass the stricter compile policy.
3. Connect the [mixed-file example](04-modules.md) to the ordinary function body. Compare its interpreter and VM outcomes against explicit expected values. Use the old path only for inputs it already accepts.
4. Migrate additional families independently, starting with fixed byte arrays, structures and existing state. Keep the old textual path available to differential tests until the last legacy family has parity.
5. Generate display source on request. For existing formats requiring it, retain deterministic source and coordinate mappings. Introduce a versioned format before changing what a manifest references.

## Merge evidence

- Existing [differential](../../crates/milkybar-proto/tests/differential.rs), [rejection](../../crates/milkybar-proto/tests/rejections.rs), [secrecy](../../crates/milkybar-proto/tests/secrecy.rs) and [body-hash](../../crates/milkybar-proto/tests/body_hash.rs) tests pass unchanged.
- Instrument the preview path to demonstrate zero parses of generated role text during execution. User modules and imported library text still require parsing.
- Check the old and direct paths for behaviour, bytecode, gas, layouts and source attribution. Any difference blocks a parity refactor. Intentional changes require a separate specification and review.
- A forced malformed typed entry fails validation and publishes no files. New syntax with no legacy equivalent gets a clear diagnostic if direct lowering is unavailable.
