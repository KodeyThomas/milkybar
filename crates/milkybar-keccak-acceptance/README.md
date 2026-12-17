# milkybar-keccak-acceptance

The acceptance gate for end-to-end Keccak-256: the pinned upstream
known-answer vectors and the generated multi-block rows, the
reference-interpreter arm, and the compiled arm over `milkybar-lower` and the
reference VM.

It is not a protocol check and it produces no verdict. A pass says
`lib/lang/keccak.mb` computes Keccak-256 on these inputs at the declared
profile. Interpreter fuel and compiled `vm-isa-1` gas are different units and
are recorded separately, never compared.

## What runs today

```sh
cargo test -p milkybar-keccak-acceptance -- --nocapture
```

| Test | Checks |
|---|---|
| `kat_has_every_message_length_once_and_well_formed_digests` | the vector file is intact: 256 cases, one per message length 0..=255 bytes, 32-byte digests |
| `declared_profile_is_the_interpreter_default` | the declared fuel/memory/depth still equal `InterpOptions::default()`, so a silent default change fails the gate |
| `reference_interpreter_matches_every_short_msg_kat_vector` | all 256 KAT vectors pass with every outcome `Ok` inside the declared profile, plus the library's own 8 self-tests |
| `multi_block_rows_from_generated_vectors_pass` | the 8 `keccak_256` rows of `hashes.vec` above 255 bytes (256, 271, 272, 273, 511, 512, 1000, 1024) pass inside the declared profile |
| `repeated_calls_agree_and_match_the_kat` | lengths 0, 135, 136 and 255 agree with the KAT and with a second call (hash determinism, a tier A obligation `design/lang-library-costs.md` §2.1 lists as still missing) |
| `tampered_digest_is_reported_as_a_failure_not_a_pass` | flipping one expected digest byte makes exactly that case fail and no other |
| `mismatch_reports_the_first_differing_byte` | the comparator names the offset it found, so a pass is not a comparison of nothing |
| `compiled_arm_matches_every_short_msg_kat_vector` | all 256 KAT vectors match under the compiled default profile with no `Reject`, `Malformed` or `Unknown` outcome; prints head, full profile and each artifact's shape, length and hash |
| `compiled_arm_matches_multi_block_rows` | the 8 generated multi-block rows match compiled under the same profile, with the same record |
| `compiled_tampered_digest_is_reported_as_a_failure_not_a_pass` | flipping one expected digest byte across lengths 0, 1, 135, 136 and 255 yields exactly one `Mismatch` whose `got` is the actual digest, and four `Match` outcomes |
| `compiled_arm_classifies_a_small_gas_profile_as_unknown` | at gas limit 1000 the empty-message vector is `Unknown` with its reason, not a match, mismatch or rejection |
| `compiled_reject_is_reported_as_a_failure_not_a_pass` | an assertion-failing source returns a 32-byte `REVERT` tag and is classified `Reject`, counted as a failure and never matched |
| `compiled_trap_is_reported_as_unknown_not_a_pass_or_mismatch` | an out-of-bounds array read traps sticky `User(2)` and is classified `Unknown`, counted neither as a match nor as a failure |

Measured 2026-12-17, debug build, one machine:

```text
keccak-256 acceptance (interpreter): 256/256 vectors, self-tests 8, fuel total 223684152
max 1204661 at len 255, memory max 11109984 B; declared fuel 10000000 /
memory 67108864 B / depth 256
keccak-256 acceptance (interpreter, multi-block): 8/8 vectors, fuel total 20530435
max 4867543 at len 1024, memory max 44989760 B; declared fuel 10000000 /
memory 67108864 B
```

The interpreter's 1024-byte message uses 48.7% of the declared fuel and 45.0 MB
of the 64 MiB charged-allocation budget, so the default memory cap is the
binding limit for multi-block inputs: an interpreter profile below about 45 MB
would abort that row rather than pass it. The 264-case interpreter run takes
about 37 s in a debug build on this machine; CI runs the release profile. No
wall-clock claim is made here.

Compiled measurements on the same machine, separate from the interpreter fuel
above:

```text
compiled KAT: 256/256 vectors, gas total 362472347, max 1947224 at len 255
compiled multi-block: 8/8 vectors, gas total 32872496, max 7736119 at len 1024
```

The compiled KAT uses nine artifacts, one per message-word count 0..=8, with
`nargs` 1..=9 and lengths 5928..6050 bytes; the multi-block run reuses the
8-word artifact and adds shapes for 9, 16 and 32 words (`nargs` 10, 17 and 33).
Each compiled test prints the exact head SHA, the full profile record and every
artifact hash; rollups are in `reports/MILK-62.md`. Gas numbers are recorded
under the default profile only and are not compared with fuel.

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

The suite fills a gap: `design/lang-library-costs.md` §2.1 lists the Keccak
team `ShortMsgKAT_256` as uncovered tier B material, and the generated `hashes`
suite samples 36 message lengths rather than all 256. Every length 0..255
exercises each padding position up to two blocks. The eight `keccak_256` rows of
`hashes.vec` above 255 bytes (256, 271, 272, 273, 511, 512, 1000, 1024) are the
only committed multi-block coverage; both arms run them here.

`scripts/check-lang-libs.sh --public` also runs the public files through the
CLI. This crate is the in-process acceptance harness with per-vector usage
records and the compiled arm, not a replacement for that script. Vectors are
read from the committed files at test time; no copy of them and no second Keccak
implementation lives in the harness. The Rust side is hex parsing, argument
encoding, digest comparison and usage accounting.

## Source under test

`lib/lang/keccak.mb`, included verbatim, entry
`keccak_256(msg: bytes) -> [u8; 32]` (suffix `0x01`). Paths are resolved from
`CARGO_MANIFEST_DIR/../..`, so the gate runs the checked-out library and cannot
silently test a copy.

## Reference interpreter: profile and usage

The declared interpreter profile is the default: 10,000,000 fuel, 64 MiB
charged allocation, 256 call frames (`design/lang-subset.md` §6.3), named as
`DECLARED_FUEL`, `DECLARED_MEM_BYTES`, `DECLARED_CALL_DEPTH` and asserted equal
to `InterpOptions::default()`.

Usage comes from `run_tests` over one generated `test` block per vector, with
the digest asserted inside the block. `run_tests` is the only public
interpreter entry point that reports per-invocation `fuel_used` / `mem_used`;
`call_function` returns a value but not its cost. A failing block is re-run
through `call_function` to produce the byte-level diff. Fuel is the reference
schedule of `design/lang-subset.md` §5.4: deterministic, model-relative, and
not gas. Memory is cumulative charged allocation, not a high-water mark.

## Compiled arm

`run_compiled_vectors(program, cases, profile)` lowers the unchanged
`lib/lang/keccak.mb` through `milkybar-lower`, executes each vector in the
reference VM and classifies the 32 result bytes against the expected digest.
The lowering now covers the entry aggregate ABI with its manifest, aggregate
parameters and results across internal calls, `bytes` locals with value-copy
rules, aggregate constants (`RC`/`RHO`), and array-typed call arguments; no VM
or ISA change was made. `milkybar-lower` still has no CLI command and no `test`
driver lowering.

`vm-isa-1` gives every function one static `nargs` while a `bytes` parameter's
contract word count is `ceil(len / 32) + 1`. The harness resolves this with
per-message-word-count artifacts through
`EntryShape::new().with_bytes_arg("msg", k)`. This per-word-count artifact
specialization needs no VM or ISA change and leaves the per-invocation `nargs`
formula intact. For each vector of length `len`, the runner uses the artifact
for `k = ceil(len / 32)` and encodes `ceil(len / 32) + 1` words.

The compiled arm uses `compiled_profile()`, which returns
`Profile::default_profile()`: stack words per frame 1024, call depth 256,
memory 67,108,864 bytes, gas limit 10,000,000,000, schedule `vm-isa-1`; the
profile record string carries the name and every cap. This is the existing
default cap set, not a new limit. Each compiled test prints the current head
SHA, that profile record, and every artifact's message-word shape, `nargs`,
byte length and hash. `CompiledRun` also exposes per-case and aggregate gas
separately from `AcceptanceRun`'s interpreter fuel; the two never share a field
or a comparison.

The entry ABI recorded by `milkybar-lower`'s manifest:

1. **Entry and signature.** The manifest binds source `keccak_256` to the
   wrapper's function index with `nargs` / `nrets` from the function table. The
   top-level wrapper keeps `nrets == 0`, as `vm-isa-1` requires.
2. **Argument encoding.** `nargs = ceil(len / 32) + 1`. Arguments are words,
   `arg_0` deepest. `arg_0 ..= arg_{ceil(len/32)-1}` are the message in
   `MSTORE` order — 32-byte big-endian words, so writing them at consecutive
   offsets leaves the message bytes in memory order — and the last word is the
   byte length. `Manifest::encode_args` rejects a length whose word count does
   not match the artifact shape.
3. **Result encoding.** `RETURN(offset, 32)` with the digest packed as 32
   consecutive bytes. The wrapper gathers the `[u8; 32]` element words into
   packed output bytes; `Manifest::decode_result` checks the exact output length
   and element ranges before producing a typed `Value`.
4. **Typed values.** The VM has no typed argument check. The harness supplies
   only words whose values inhabit the declared types (each `u8` in `0..=255`,
   the length exact); passing an out-of-range word is outside this ABI, exactly
   as it is outside `call_function`.
5. **Outcomes.** A successful VM execution is `Match` or `Mismatch` on the 32
   digest bytes; a malformed or undecodable output is `Malformed`, a failed
   assertion (`REVERT`) is `Reject`, and `OutOfGas` / `Trap` are `Unknown` with
   their reason. `Reject` is a failed run, never a pass; `Unknown` is neither a
   pass nor a KAT mismatch. No path from an exhausted profile to success exists.
6. **Comparability.** The two arms are compared on the 32 output bytes and the
   outcome class only. Interpreter fuel is the reference schedule; compiled
   execution charges `vm-isa-1` gas under a named `Profile`; they are different
   units and must never be compared, reported as equal, or used to infer
   performance. `design/lang-subset.md` §7.3 and `design/vm-isa-spec.md`
   §1.4.6 settle this.
7. **Profile record.** The compiled run records the head SHA, profile name and
   every cap (gas, memory, stack words per frame, call depth), plus each
   artifact hash. A run at a profile too small for one vector is `Unknown` with
   its reason, not a KAT failure; the small-gas test exercises this path.

The loaders and comparators (`load_kat`, `load_multi_block_keccak`,
`first_mismatch`) do not depend on the execution arm. The compiled tamper,
reject, trap and small-profile controls run over the same runner, so a passing
compiled arm cannot pass vacuously or misclassify a failed or trapped run.

### Remaining compiled gaps

- No CLI command lowers a source file to an artifact, and no `test` block driver
  exists; the runner calls the selected entry directly.
- `milkybar-lower` still rejects slices, concatenation, equality and indexed
  writes on `bytes`, structs, nested arrays, arrays of aggregates and
  non-scalar aggregate constants.
- The compiled arm records gas under the default profile but has no compiled
  cost model or profile-selection policy; the interpreter remains the semantic
  oracle, not a gas oracle. Memory, stack and call-depth depletion share the
  `Unknown` classification path with gas depletion, but only a gas-depleted
  profile is tested here.

## Run success is not a protocol verdict

A passing KAT says the hash function is right on those inputs. It is not a
model-relative proof, and it is not a `HOLDS`, `ATTACK` or `UNKNOWN` for any
protocol goal — those come from the analyzer over a goal, and printed verdict
wording is not this crate's to choose. `OutcomeClass::Accept` at the VM level
means the run succeeded, no more. The record this harness prints must not be
quoted as a protocol result, and no verdict text is emitted here.

## Coverage and non-claims

This is a slice of tier B over one pinned public suite and the generated
multi-block rows for one hash function, run on both the reference interpreter
and the compiled VM at the recorded head and profiles. It claims no tier A or
tier B completion (`design/conformance-tiers.md` owns that claim), no tier
completion, no gas or performance comparison, and nothing about a protocol. What
it does claim is repeatable: 264 exact digests per arm, the tamper and
small-profile controls, and the usage numbers above at the head printed by the
tests and in `reports/MILK-62.md`.
