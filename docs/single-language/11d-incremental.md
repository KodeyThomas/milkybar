# 11d · Do each piece of work once

[Plan](README.md) / [Tools](11-tools.md) / [Compilation scaling](01b-scaling.md)

**Stage** — D9. **Owner** — compiler and CLI. **Depends on** — the work counts of the [scaling gate](01b-scaling.md#reproduce) for unified commands (R4). **Status** — implemented.

## Decision

Remove the work that one build repeats. Do not store results between builds.

A cache would help only where a build is slow. The builds that are slow today repeat the same work many times in one run. A cache would hide that on the second run and leave the first as slow as before.

## Measurements

Before the change. Medians of five warm runs of the release binary on macOS arm64, a new process each time. The last three programs are generated, and the one with steps has no tests.

| Program | `check` | `check --all` | `test` |
|---|---:|---:|---:|
| `approval.mb` | 4 ms | 9 ms | 9 ms |
| `std/mb_ristretto255.mb`, the slowest library module to check | 42 ms | 109 ms | 66 ms |
| `std/ed25519.mb`, the library module with the slowest tests | 37 ms | 204 ms | 161 ms |
| 80 steps, two roles | 42 ms | 602 ms | — |
| 400 functions with a test each | 11 ms | 111 ms | 64 ms |
| 1,600 functions with a test each | 33 ms | 1,575 ms | 815 ms |

No library module or unified example is slow. `check` stays fast on the generated programs too, but lowering and verification do not: four times the functions take fourteen times as long.

## Where the time went

| Site | Repeated work | Per |
|---|---|---|
| `Precompiles::of` in [contract.rs](../../crates/milkybar-lower/src/contract.rs) | Compares the name of every function with the primitives | Function, test or role that is lowered |
| `Lowering::verify_set` in [unified.rs](../../crates/milkybar-cli/src/unified.rs) | Verifies and hashes the whole artifact | Entry of a role |
| `Program::build_with_bytes` in [asm.rs](../../crates/milkybar-vm/src/asm.rs) | Assembles and verifies the whole artifact to learn the stack height of one function | Function of an artifact |

An experiment that removed only the first two gave the same output and exit status for every program above:

| Program | Before | After |
|---|---:|---:|
| 1,600 functions, `check --all` | 1,575 ms | 174 ms |
| 1,600 functions, `test` | 815 ms | 100 ms |
| 80 steps, `check --all` | 602 ms | 373 ms |
| `std/ed25519.mb`, `check --all` | 204 ms | 91 ms |
| `std/ed25519.mb`, `test` | 161 ms | 108 ms |

The rest of the step case was in the verifier and the assembler, which the third site calls.

## Result

Medians of five warm runs after each change, on one machine under other load. The runs of all versions alternated.

| Program | Before | Primitives once | Bytes verified once | Heights in one pass |
|---|---:|---:|---:|---:|
| `std/ed25519.mb`, `check --all` | 181 ms | 69 ms | 70 ms | 57 ms |
| `std/ed25519.mb`, `test` | 141 ms | 93 ms | 93 ms | 81 ms |
| 80 steps, `check --all` | 346 ms | 348 ms | 219 ms | 46 ms |
| 80 steps, `build` | 682 ms | 705 ms | 295 ms | 127 ms |
| 1,600 functions, `check --all` | 1,861 ms | 136 ms | 143 ms | 134 ms |
| 1,600 functions, `test` | 734 ms | 81 ms | 80 ms | 78 ms |

Lowering reads an artifact twice, once for the heights and once to verify the bytes. A unified command verifies it once more, and `build` again before it publishes. Opening a build also read each artifact once per entry, and now reads it once.

## Decisions

| Decision | Rule | Cases |
|---|---|---|
| Compute the primitives once for each program and pass them to every entry. | — | D9-1 |
| Verify the bytes of an artifact once, then check each entry against the verified artifact. The checks that depend on the entry stay for every entry. | [O8](SPEC.md#persistent-artifact-compatibility) | D9-1, D9-2 |
| Compute all stack heights of an artifact in one pass. The finished bytes still go through `verify`, which decides alone whether they are valid. | [O8](SPEC.md#persistent-artifact-compatibility) | D9-1, D9-2 |
| Output, diagnostics, gas and build names stay the same. | [O1, O7](SPEC.md#outcomes), C01, C02 | D9-3 |
| Every command analyses its whole root. No diagnostic, secrecy result, test, property, run or verdict is taken from an earlier command. | [O1, O2](SPEC.md#outcomes), [F8](SPEC.md#reproducible-sampling), C08 | D9-4 |
| Counts of work gate the result, not times. | — ([01b](01b-scaling.md)) | D9-1 |

An unchanged program already gets the same build: its name is the digest of its manifest, and `build` checks and selects the existing directory (O7, C61). The [language server](11c-language-server.md) checks again the roots that a change reaches, which takes milliseconds.

## Implementation

Each row of the table of sites is one change with its own measurement, in that order. Before the first, count whole-artifact verifications and primitive scans next to the reachability traversals, so that the scaling gate fails if they grow with the number of entries.

The third change touches the VM crate. Run `scripts/check-ct-asm.sh`, and compare every artifact of the examples and the library byte for byte.

## When to add a cache

Propose one only if, after these changes, a tracked program takes more than one second in `lower` and `verify`, and a prototype at least halves that time with the verification below included. The new proposal then has to keep these conditions:

| Condition | Reason |
|---|---|
| It stores lowered bytes with their source positions, and nothing that a stage concluded. | A stale verdict or secrecy result would be a false claim (O2). |
| A key covers the digest of the compiler executable, the language revision, ISA, gas schedule, effective profile, contract mode, entries, and the path and bytes of every module, embedded ones included. | `build.json` names the compiler `milkybar 0.1.0` for every build of this version. Two development builds would share entries. |
| Stored bytes pass the VM verifier before use, like the payloads of a build (O8, C61). | A cache is a file that anyone can change. |
| A damaged, unknown or missing entry is a miss. It is neither an error nor a success. | The source is present, so the result can be computed. |
| The files are in the project's `out` directory, and an option turns them off. | No state outside the project (D6). |
| Output, exit status and build name are the same with no cache, a full one and a damaged one. | O1 |

Verification is most of what remains in the step case, and a cached artifact has to be verified again. This is why a cache promises little here.

## Acceptance

| Case | Input | Expected observation |
|---|---|---|
| D9-1 | Check 5, 10, 20, 40 and 80 steps, and 100, 400 and 1,600 functions, and read the work counts | One scan for primitives per program. The number of whole-artifact passes per artifact does not depend on its size. |
| D9-2 | Verify an artifact with several entries in which one returns a value, one uses a buffer and one is out of range | The same rejection for each as from a verification of that entry alone |
| D9-3 | Build every tracked root before and after | The same bytes, build names, output and exit status |
| D9-4 | Test a root, change an imported function so that the test fails, test again, then undo the change | Pass, fail, pass. The site of the failure is the current one. |
