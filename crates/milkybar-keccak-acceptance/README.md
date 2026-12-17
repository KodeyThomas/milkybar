# milkybar-keccak-acceptance

The acceptance gate for end-to-end Keccak-256: the pinned upstream
known-answer vectors, the reference-interpreter arm that runs today, and the
contract the future compiled arm must satisfy.

It is not a protocol check and it produces no verdict. A pass says
`lib/lang/keccak.mb` computes Keccak-256 on these inputs at the declared
profile. Nothing in this crate executes compiled bytecode yet, and no test
claims otherwise.

## What runs today

```sh
cargo test -p milkybar-keccak-acceptance -- --nocapture
```

| Test | Checks |
|---|---|
| `kat_has_every_message_length_once_and_well_formed_digests` | the vector file is intact: 256 cases, one per message length 0..=255 bytes, 32-byte digests |
| `declared_profile_is_the_interpreter_default` | the declared fuel/memory/depth still equal `InterpOptions::default()`, so a silent default change fails the gate |
| `reference_interpreter_matches_every_short_msg_kat_vector` | all 256 vectors pass with every outcome `Ok` inside the declared profile, plus the library's own 8 self-tests |
| `repeated_calls_agree_and_match_the_kat` | lengths 0, 135, 136 and 255 agree with the KAT and with a second call (hash determinism, a tier A obligation `design/lang-library-costs.md` §2.1 lists as still missing) |
| `tampered_digest_is_reported_as_a_failure_not_a_pass` | flipping one expected digest byte makes exactly that case fail and no other |
| `mismatch_reports_the_first_differing_byte` | the comparator names the offset it found, so a pass is not a comparison of nothing |

Measured 2026-12-17 on `17c1a7639`, debug build, one machine:

```text
keccak-256 acceptance (interpreter): 256/256 vectors, self-tests 8, fuel total 223684152
max 1204661 at len 255, memory max 11109984 B; declared fuel 10000000 /
memory 67108864 B / depth 256
```

The 256-vector run takes about 39 s in a debug build on this machine; CI runs
the release profile. No wall-clock claim is made here.

## Vectors

`conformance/vectors/upstream/keccak/ShortMsgKAT_256.txt` is the Keccak team
known-answer file committed in this repository (header: `loader.py from
ShortMsgKAT_256.txt.old`). It holds 256 entries, `Len` in bits from 0 to 2040
in steps of 8 (one message per byte length 0..=255), the message in `Msg`, and
the 32-byte original-padding Keccak-256 digest in `MD`.

At the time of writing, both committed hash vector files were corroborated
against an independent FIPS 202 implementation kept outside the repository: all
256 KAT entries and all 36 `keccak_256` rows of
`conformance/vectors/generated/hashes.vec` matched, including the empty
message `c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470`.
That check is evidence about the data, not a test in this crate.

This suite is worth running because it is not covered anywhere else:
`design/lang-library-costs.md` §2.1 lists the Keccak team `ShortMsgKAT_256` as
uncovered tier B material, and the generated `hashes` suite samples 36 message
lengths. Every length 0..255 exercises each padding position up to two blocks.
The compiled arm must additionally run the `hashes.vec` rows above 255 bytes
(256, 271, 272, 273, 511, 512, 1000, 1024), because the KAT stops at 255 and
those rows are the only committed multi-block coverage.

Vectors are read from the committed files at test time; no copy of them and no
second Keccak implementation lives in the harness. The Rust side is hex
parsing, argument encoding, digest comparison and usage accounting.

## Source under test

`lib/lang/keccak.mb`, included verbatim, entry
`keccak_256(msg: bytes) -> [u8; 32]` (suffix `0x01`). Paths are resolved from
`CARGO_MANIFEST_DIR/../..`, so the gate runs the checked-out library and cannot
silently test a copy.

## Declared profile and actual usage

The declared profile is the reference interpreter's default: 10,000,000 fuel,
64 MiB charged allocation, 256 call frames (`design/lang-subset.md` §6.3),
named as `DECLARED_FUEL`, `DECLARED_MEM_BYTES`, `DECLARED_CALL_DEPTH` and
asserted equal to `InterpOptions::default()`.

Usage comes from `run_tests` over one generated `test` block per vector, with
the digest asserted inside the block. `run_tests` is the only public
interpreter entry point that reports per-invocation `fuel_used` / `mem_used`;
`call_function` returns a value but not its cost. A failing block is re-run
through `call_function` to produce the byte-level diff. Fuel is the reference
schedule of `design/lang-subset.md` §5.4: deterministic, model-relative, and
not gas. Memory is cumulative charged allocation, not a high-water mark.

## The compiled arm (not implemented)

Four things are missing, and none of them belongs to this crate:

- `milkybar-lower` rejects what `keccak_256` needs — `bytes` parameters and
  results, `[u8; 32]` results, indexing, `len`, slices, aggregates
  (`crates/milkybar-lower/tests/rejections.rs`, `crates/milkybar-lower/README.md`).
  Its supported slice is scalars and scalar locals; fixed local arrays are a
  later step.
- `milkybar-vm` has no manifest binding a source symbol to a function index,
  and no CLI command lowers a source file to an artifact.
- The VM has no aggregate argument channel. A top-level entry receives
  `nargs` words on its initial stack and nothing else; each frame's linear
  memory is private, zero-initialized and grown only by the frame's own
  instructions (`design/vm-isa-spec.md` §2.3, §1.4 deviation 5).
- The lowering contract's aggregate rule ("static layout, `MCOPY` for value
  semantics") is normative but unimplemented.

So the compiled arm's ABI is an assumption set until a lowering implements it:

1. **Entry and signature.** A manifest binds source `keccak_256` to the
   wrapper's function index with `nargs` / `nrets` read from the function
   table. The top-level entry keeps `nrets == 0`, as `vm-isa-1` requires.
2. **Argument encoding.** `nargs = ceil(len / 32) + 1`. Arguments are words,
   `arg_0` deepest. `arg_0 ..= arg_{ceil(len/32)-1}` are the message in
   `MSTORE` order — 32-byte big-endian words, so writing them at consecutive
   offsets leaves the message bytes in memory order — and the last word is the
   byte length. The wrapper writes those words into its own frame memory,
   because no caller memory crosses a frame boundary.
3. **Result encoding.** `RETURN(offset, 32)` with the digest packed as 32
   consecutive bytes. A `[u8; 32]` value occupies one 32-byte slot per
   element under the static layout, so the wrapper either gathers elements with
   `MSTORE8` or the lowering documents a packed array layout it can `MCOPY`.
   Which of the two is a lowering decision this harness records, not one it
   takes.
4. **Typed values.** The VM has no typed argument check. The harness supplies
   only words whose values inhabit the declared types (each `u8` in `0..=255`,
   the length exact); passing an out-of-range word is outside this ABI, exactly
   as it is outside `call_function`.
5. **Rejection and outcomes.** `assert` lowers to `REVERT` with a
   compiler-assigned tag; a top-level `REVERT` is a failed run, never a pass,
   and `OutOfGas` / `Trap` are `UNKNOWN`, never a pass and never a hash
   mismatch. No path from an exhausted profile to success exists.
6. **Comparability.** The two arms are compared on the 32 output bytes and the
   outcome class only. Interpreter fuel is the reference schedule; compiled
   execution charges `vm-isa-1` gas under a named `Profile`; they are different
   units and must never be compared, reported as equal, or used to infer
   performance. `design/lang-subset.md` §7.3 and `design/vm-isa-spec.md`
   §1.4.6 settle this.
7. **Profile record.** The compiled run records the profile name and every cap
   (gas, memory, stack words per frame, call depth) plus head SHA and artifact
   hash. A run at a profile too small for one vector is `UNKNOWN` with its
   reason, not a KAT failure.

When a lowering implements 1–3, the compiled arm adds: build the artifact at a
declared profile, execute the wrapper with the encoding above, decode `RETURN`
data as the digest, and run exactly the assertions in this crate over the same
256 vectors plus the multi-block rows. It must also keep the tamper control
(`tampered_digest_is_reported_as_a_failure_not_a_pass`) so the gate cannot pass
vacuously.

## Run success is not a protocol verdict

A passing KAT says the hash function is right on those inputs. It is not a
model-relative proof, and it is not a `HOLDS`, `ATTACK` or `UNKNOWN` for any
protocol goal — those come from the analyzer over a goal, and printed verdict
wording is not this crate's to choose. `OutcomeClass::Accept` at the VM level
means the run succeeded, no more. The record this harness prints must not be
quoted as a protocol result, and no verdict text is emitted here.

## Coverage and non-claims

This is a slice of tier B over one pinned public suite for one hash function,
run on the reference interpreter at one commit. It claims no tier A or tier B
completion (`design/conformance-tiers.md` owns that claim), no compiled
coverage, no gas or performance result, and nothing about a protocol. What it
does claim is repeatable: 256 exact digests and the usage numbers above at head
`17c1a7639`.
