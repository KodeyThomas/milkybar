# Conformance tiers for user libraries

**Status: design + implemented language-independent floor (KOD-48). Owner
decision 2026-12-17: tier A now; tier B for curves and hashes.** This document
specifies the minimal conformance harness contract, its exact pass criteria,
and how conformance results must be printed as assumptions/obligations in
verdicts. The implemented floor runs the tier B vector suites against the
independent reference oracle and records `tier=B`; the tier A obligations
(Section 2) are executed by a library adapter's harness, not by this reference
run — see the tier scope note below. The language-library harness
`scripts/check-lang-libs.sh --tier-a` is one adapter harness: it runs the
declared tier A law suites for `lib/lang/` against an independent Python oracle
and keeps `tier_b=incomplete`; the Ed25519 torsion obligation uses the strict
`decode_strict` entry (the arithmetic `decode` keeps its full-curve policy for
the existing vectors), so the harness can report `tier_a=complete` alongside
`tier_b=incomplete`. It does not add a security claim or a proof:
passing vectors and sampled obligations is evidence about the tested inputs
only (North Star §1.4/§3.2).

The floor lives in `conformance/` and is deliberately independent of the
Milkybar language and runtime:

- `conformance/src/lib.rs` defines the uniform byte-oriented trait
  `ConformanceOracle` (`keccak_f`, `sha3_256`, `keccak_256`, `shake256`,
  `field_op`, `scalar_op`, `point_add`, `point_mul`, `point_encode`,
  `point_decode`, `public_key`, `sign`, `verify`) and canonical encodings.
- `conformance/vectors/` holds pinned public vectors with provenance/licence
  notes (`vectors/PROVENANCE.md`, `vectors/LICENSES/`, `vectors/MANIFEST.sha256`)
  and fixed-seed generated differential vectors (`vectors/generated/`).
- `conformance/tests/support/` holds the independent reference oracle built
  from well-known crates declared as **dev-dependencies only** (`sha3`,
  `keccak`, `k256`, `ed25519-dalek`, `curve25519-dalek`, `crypto-bigint`,
  `sha2`; `serde_json` for Wycheproof JSON), the vector adapters and the
  deterministic generators (`examples/emit_generated_vectors.rs` emits the
  committed generated files).
- `scripts/check-conformance.sh` verifies the manifest offline and runs the
  oracle-vs-vector checks; `scripts/fetch-conformance-vectors.sh` downloads the
  pinned upstream sources, checks their SHA-256 and compares/refreshes the
  committed copies.
- The conformance crate is its own Cargo workspace (`conformance/Cargo.toml`
  has `[workspace]` and `conformance/Cargo.lock`), so it does not touch the
  root workspace manifests or lockfile.

A future Milkybar user library is tested by implementing an adapter for the
same `ConformanceOracle` trait (or a language-side equivalent exposing the
same canonical encodings) and running the same manifest/vector files. The
current oracle is the independent reference, not the library under test.

**Tier scope.** Tier A (Section 2) is an obligation on the *library adapter*:
its determinism, group/scalar laws, and signature tamper corpus are checked by
the adapter's harness against the library under test. The reference floor in
this repository does not execute tier A obligations, so its result record
prints `tier=B` with `tier_a=adapter-obligation`, `library_hash=unavailable`
and `model_hash=unavailable`. The language-library harness
`scripts/check-lang-libs.sh` is an adapter for `lib/lang/`: with `--tier-a` it
runs nine declared tier A law suites (hash determinism, group
commutativity/associativity, scalar composition `a(bP)=(ab)P` for both curves,
`(a+b)B` for Ed25519, Ed25519 torsion/cofactor checks including the Section 2
A.1.3 rejection requirement for pure torsion and mixed `P+T` encodings)
generated from an independent Python oracle, reports executed, skipped and
aborted distinctly, and prints `tier_a=complete` only when every declared
obligation passed every materialized test with 0 mismatches, 0 aborts and 0
skipped. Without the flag it prints `tier_a=incomplete` with the skipped
counts; `tier_b` stays `incomplete` in both cases. `ed25519.mb` provides
`decode_strict`, which rejects identity, small-order and mixed-order canonical
encodings per Section 2 A.1.3; the tier A torsion tests call it while the
arithmetic `decode` keeps its full-curve behaviour for the existing vectors.
A library adapter may print `tier=A+B` only when its own tier A obligations
ran and passed in the same result. Neither tier is a proof (Section 5).

## 1. Terms and outcome rules

- **Vector/KAT case:** a declared input and expected output (or expected
  declared rejection / verification boolean). Every case is checked directly
  against a direct call on the declared input; constant-equals-constant or
  length-only checks do not count (vacuity mirror of North Star §1.4).
- **Policy annotation:** where a public suite marks a vector
  `acceptable` (implementation-policy dependent) or where a library uses a
  variant of a standard, the exact policy is written down in the suite
  adapter and in the assumption output; an `acceptable` vector is never
  silently skipped or silently passed. The declared policy states whether the
  vector must be accepted or rejected.
- **Normal declared rejection:** malformed/non-canonical/wrong-length input
  returns `false`/declared error or partial `None`; it is decidable non-accept
  and a negative vector expects exactly that observation.
- **Inconclusive/resource failure:** a vector/test whose execution traps
  (arithmetic/resource/invalid op), exhausts gas/memory/stack, or is otherwise
  cut short is **aborted/inconclusive**, never a pass. In the language it
  maps to `OutOfGas`/`Trap` and goal `UNKNOWN`; in this Rust floor a panicking
  or non-terminating oracle is a harness failure. A mismatch, missing vector,
  manifest mismatch or aborted vector blocks positive model-relative verdicts
  (Section 4).
- **Manifest/content hash:** `conformance/vectors/MANIFEST.sha256` pins every
  committed public and generated data file. Results print the manifest hash
  (or equivalent content hash of the loaded vector files) and counts.

## 2. Tier A — minimal library suite (mandatory now for every user library)

Tier A is the minimum conformance gate for any user library, including
libraries for which no public vector suite exists. It combines the library's
author-supplied vectors/tests with internal-consistency obligations, and is
executed by the library adapter's harness against the library under test (not
by the reference floor; see the tier scope note). It does not require external
network access or a public-vector dependency.

### A.1 Required checks

1. **Declared vectors/tests that exist.** Every vector/test block the library
   declares is executed; positive deterministic outputs require exact
   equality. Randomized paths require verification of expected outputs plus a
   sign/verify round-trip with explicit recorded seeded randomness (no ambient
   RNG/clock). Vector adapters must reject malformed files, trailing garbage,
   parameter-set mismatches and vacuous vectors (no vectors, constant input
   tested against itself, ignored expected value, length-only assertion).
2. **Hash/permutation libraries.** Determinism (repeated calls on the same
   input agree), fixed declared output length, boundary input lengths around
   the block/rate (e.g. for a 136-byte-rate sponge: 0, 1, 135, 136, 137 and
   multi-block values, plus Short/Long message coverage where public vectors
   exist), and for permutations a nonzero state plus edge states (all-zero,
   all-one, structured) with exact output equality. For SHA-3 family
   libraries, SHA3-256, Keccak-256 and SHAKE256 domain separation/suffix
   behaviour must be tested distinctly.
3. **Curve/group libraries.** Sampled identity and closure; commutativity and
   associativity; inverse (`P + (-P) = identity`); scalar laws
   `(a+b)P = aP + bP`, `a(bP) = (ab)P`; zero/one scalar edges; generator
   order (`(q-1)*G = -G`, and `q*G = identity` only where the scalar interface
   accepts the non-canonical `q`, which the reference trait rejects by policy);
   canonical scalar range `[0,q)`;
   encode/decode round-trip; canonical decode rejects wrong lengths,
   out-of-field/off-curve encodings, non-canonical encodings, identity
   encodings where policy forbids public keys, and (when cofactor `h > 1`)
   subgroup/torsion candidates with `gcd(q,h)` and `q*decode(b)` checks from
   North Star §2.1. Sampled field/scalar operations cover zero, one,
   `p-1`/`q-1`, modulus boundary values and non-invertible zero. All sampled
   edges and fixed seeds are recorded.
4. **Signature libraries.** Public-key derivation from the secret; exact
   signature equality for deterministic schemes or explicit seeded randomness
   for randomized/hedged schemes (repeated honest signatures must not be
   required equal when randomized); verify accepts honest signatures over
   boundary message lengths and rejects bit-flipped signatures, wrong
   messages, wrong keys, wrong lengths, and cross-context/domain variants
   when a context tag is declared; declared determinism/hedging and state
   consumption rules are exercised. Signature tests never prove
   EUF-CMA/SUF-CMA and never imply message secrecy.
5. **Non-vacuity and accounting.** At least one vector/case per declared
   suite; tested calls are direct on declared inputs; counts, content hashes,
   fixed seeds and (in the language) resource profile/gas are recorded;
   negative vectors must observe the declared rejection; no vector may be
   skipped. An aborted or resource-failed case makes that suite inconclusive
   and blocks a passing claim.

### A.2 Tier A pass criteria

Tier A passes for a library only when:

- all of the above checks execute with **0 mismatches** and **0 skipped**
  vectors (at least one case per suite; no constant-equals-constant or
  length-only cases);
- the library's declared parameter/configuration matches the vector adapter's
  declared parameters (`n`, `q`, `h`, rate, scheme fields, output lengths);
- **0 aborted/inconclusive** cases from traps/resource exhaustion;
- the library content hash, vector/test content hashes, counts, fixed seeds
  and declared policies are recorded in the harness result.

A missing/failed check, mismatch, vacuity failure or aborted case is an
obligation failure: it blocks `HOLDS` and `ModelRelativeSimulatable` for
protocols relying on that library (Section 4). Tier A is evidence over the
sampled suite, not a proof of the library body or model.

## 3. Tier B — public vector suites for curves and hashes

Per the owner decision of 2026-12-17, tier B is required **now for hashes and
curves** in scope, in addition to tier A, for a library adapter. Signature
vectors ride with their curve families — secp256k1 ECDSA and BIP-340 with
secp256k1, Ed25519 with Ed25519 — so a curve library claiming tier B also
covers the signature suites for that curve. Other user library classes start
at tier A; if they claim public-vector conformance, tier B applies with the
same rules.

Tier B uses the pinned public suites and the fixed-seed differential vectors
in `conformance/vectors/`:

| Family | Public suites (pinned) | Generated differential suites |
|---|---|---|
| Keccak / hashes | NIST CAVP SHA3-256 ShortMsg+LongMsg (237 vectors), NIST CAVP SHAKE256 ShortMsg+LongMsg+VariableOut (1619), XKCP Keccak-f[1600] intermediate examples (2), Keccak team `ShortMsgKAT_256` Keccak-256 (256) | `keccak_f.vec` (64 permutations), `hashes.vec` (208) |
| secp256k1 | Wycheproof ECDSA SHA-256 (476), Wycheproof ECDH/point encoding (752), BIP-340 vectors (19 vectors; 8 sign/public-key checks) | `secp256k1_arith.vec` (115), `secp256k1_sign.vec` (89) |
| Ed25519 | RFC 8032 §7.1 Ed25519 sign/verify (5 vectors), Wycheproof Ed25519 (210 vectors incl. non-canonical/ small/mixed-order cases) | `ed25519_arith.vec` (109), `ed25519_sign.vec` (58) |

Current committed snapshot at this change: 18 manifest files verified; the
runner reports 16 suites totalling 4237 vectors and 4269 checks with 0
mismatches (18 manifest-hash entries plus 4219 public/generated vector cases),
via `scripts/check-conformance.sh`.

### B.1 Exact checks and declared policies

1. **Manifest and provenance.** Every committed file in
   `conformance/vectors/MANIFEST.sha256` matches its pinned SHA-256; upstream
   sources are reproducible via `scripts/fetch-conformance-vectors.sh`
   (source SHA-256 pins and pinned commit URLs). The set of files under
   `vectors/generated/` and `vectors/upstream/` must equal the manifest's
   path set; missing, extra/unpinned or modified vector data fails the gate.
2. **Positive hash vectors.** Every SHA3-256, Keccak-256, SHAKE256 and
   Keccak-f[1600] vector requires exact byte equality (including multi-block
   and boundary lengths, SHAKE variable output lengths, and permutation state
   lane order). Zero mismatches.
3. **secp256k1 ECDSA/Schnorr/ECDH.** Declared policies:
   - ECDSA: strict DER parsing; canonical SEC1 public keys; **signing emits
     low-S** (deterministic RFC 6979 with low-S normalisation, so a signer
     that emits high-S fails the exact-signature vectors); verification
     accepts both low-S and high-S valid signatures (high-S is normalised to
     low-S for verification). Every Wycheproof `valid`/`invalid` result must
     match.
   - BIP-340: 32-byte x-only keys, 64-byte `r || s` signatures, 32-byte
     auxiliary randomness for signing, variable-length messages as in the
     official CSV. Every CSV verify result and every sign/public-key row with
     a secret key must match exactly.
   - ECDH/point encoding: strict DER SubjectPublicKeyInfo with
     `id-ecPublicKey` + secp256k1 OID, canonical compressed or uncompressed
     SEC1 point, non-identity, canonical scalar, shared secret equals the
     32-byte big-endian x-coordinate of `[d]P`. Wycheproof `acceptable`
     vectors are accepted only when the flags are the canonical
     compressed-point pair and rejected otherwise (malformed ASN.1 and
     unnamed/modified-parameter cases are declared rejections). Every
     accepted case must match the expected shared secret; every rejected case
     must be rejected by the strict policy.
4. **Ed25519.** RFC 8032 §7.1 sign (exact signature), public-key derivation
   and verify; Wycheproof verification under the declared strict policy:
   canonical point encodings, `S < L`, prime-order (torsion-free,
   non-identity) public key and `R`, and the RFC 8032 verification equation.
   All 29 Wycheproof `acceptable` vectors (small-order/mixed-order public
   keys) are annotated expected-rejected under this policy; `valid`/`invalid`
   must match; zero mismatches.
5. **Fixed-seed generated differential vectors.** Re-running the generator
   from the recorded seeds must produce byte-identical files, and every
   committed `(input, expected)` line must agree with the reference oracle
   (0 mismatches). Field/scalar boundaries, invalid encodings, identity and
   inverse cases, point add/mul/encode/decode, sign/verify and tamper cases
   are included as emitted by `conformance/examples/emit_generated_vectors.rs`.
6. **No silent passes.** A vector marked `acceptable` must have an explicit
   policy annotation; skipped, unreadable, malformed or aborted vectors fail
   the gate. Any resource failure/trap during a vector check is inconclusive,
   never a pass.

### B.2 Tier B pass criteria

A library claiming tier B (required for hashes and curves) passes only when:

- tier A passes for the library under test (the adapter's harness; the
  reference floor does not run tier A);
- all required public suites for its family are present in the manifest and
  run through an adapter; **all** vectors match under the declared policies
  with **0 mismatches** and **0 skipped/aborted**;
- generated files are byte-reproducible from fixed seeds and agree with the
  oracle/library, 0 mismatches;
- the printed result records the manifest hash, suite names, vector/check
  counts, policies, fixed seeds and library content hash.

At the current snapshot `scripts/check-conformance.sh` verifies the reference
oracle against the vectors: manifest 18 files/0 mismatches; suite reports
(including generated reproducibility) total 4237 vectors/4269 checks/
0 mismatches (18 manifest entries + 4219 vector cases); result record with
`tier=B`, `tier_a=adapter-obligation`, `manifest_sha256`/`suites_sha256` and
`library_hash`/`model_hash` marked unavailable, with counts pinned to the
floor above; exit 0. A future Milkybar library adapter must produce the same
0 mismatches against the same files and additionally pass tier A. Passing is
evidence over tested inputs, not a proof of the library body, model or
security.

## 4. Printing conformance as assumptions and obligations in verdicts

Conformance never appears as a bare `HOLDS` or as a proof. Follow the North
Star §3.2/§6/§9 wording: every model-relative verdict prints its assumptions
(including conformance tier/results) and its resource profile/gas/seed; a
failed or missing obligation gates positive verdicts off.

### 4.1 Required result record

Each library/conformance result must carry:

```text
library_hash      content hash of the library source/bytecode
model_hash        hash of the declared model/configuration and parameters
tier              B for the reference floor (tier B vectors only), A+B for a
                  library adapter that ran and passed tier A too
manifest_sha256   hash of the loaded vector manifest/content set
suites            [(name, sha256, vectors_checked, checks, mismatches, policy)]
tier_a            passed/total obligations (internal consistency + declared vectors)
vectors           passed/total (public + generated; 0 mismatches, 0 skipped/aborted)
policies          declared policy annotations (incl. every Wycheproof acceptable mapping)
seed              fixed seed(s) for generated/differential vectors
profile/gas       resource profile and effective limits (verdict/replay context)
```

The reference floor prints this record now. `scripts/check-conformance.sh` emits
one `conformance: <suite> vectors=… checks=… mismatches=0 sha256=<content hash>`
line per suite with `policy:` and (for generated suites) `seed:` lines beneath
it, then the suite-independent record:

```text
conformance: result tier=B manifest_sha256=<sha256 of MANIFEST.sha256> suites_sha256=<sha256 over every suite name, hash, counts, policy and seed> suites=16 vectors=4237 checks=4269 mismatches=0
conformance: record tier=B tier_a=adapter-obligation library_hash=unavailable model_hash=unavailable note=reference-oracle-only
```

`manifest_sha256` is the SHA-256 of `conformance/vectors/MANIFEST.sha256` and
`suites_sha256` covers each suite's name, content hash, counts, declared policy
and fixed seed, so a vector, count, policy or seed change alters the printed
result. `library_hash` and `model_hash` print as `unavailable` because this run
exercises only the independent reference oracle; a library adapter must supply
them and print `tier=A+B`. The runner fails when the result line is missing,
when its `manifest_sha256` disagrees with the manifest on disk, when the
recorded counts or `suites_sha256` differ from the pinned floor and fingerprint
(`expected_vectors=4237`, `expected_checks=4269`,
`expected_suites_sha256=04b4bfec…` in the script, so an offsetting per-suite
change fails too), when a suite prints no policy, or when the six generated
seed lines are absent.

### 4.2 Verdict/assumption line behavior

- A passing protocol verdict relying on a library prints a model-relative
  line such as:

  ```text
  HOLDS (model-relative: assuming <models>, bounds <bounds>, gas <gas>, profile <profile>, seed <seed>, obligations <n>/<n>, KATs/vectors <p>/<p> tier A+B, manifest_sha256 <hash>, library <hash>)
  ```

  and the per-suite counts/policy annotations as assumption lines. The exact
  labels are finalized with the M3/M6 verdict schema; the required content
  and gates are normative here. Never a bare `HOLDS` (nor a bare
  `ModelRelativeSimulatable`; it carries the same assumptions/gates).
- **Any tier A/B failure blocks positive model-relative verdicts.** Missing
  vector file, manifest mismatch, policy mismatch, any mismatch, vacuity
  failure or required obligation failing makes the library/model invalid:
  protocols relying on it yield `Error`/`UNKNOWN`, never `HOLDS` or
  `ModelRelativeSimulatable` (§2.3 model/obligation gate). A concrete
  protocol-level violation found by the attack engine is reported separately
  as `ATTACK` (the two gates are distinct; neither hides the other).
- **Aborted/inconclusive vector or obligation** (trap, `OutOfGas`, resource
  limit, skipped vector) is `UNKNOWN`/aborted, never pass, and never silently
  counted as a win; a suite with any aborted required case cannot print a
  passing obligation count.
- **Normal declared rejection** expected by a negative vector is a pass when
  observed; a sticky failure is not a rejection and cannot satisfy a
  negative vector.
- **`--strict`/check gate:** an unvetted user-declared model still requires
  the existing `--strict`/`--allow-user-model-holds` gate; conformance
  results do not substitute for model vetting and do not relax it. Passing
  vectors never proves EUF-CMA/SUF-CMA, hiding, or a security model.
- **Randomized/empirical evaluations** remain `Empirical(...)`/labelled
  empirical and are never upgraded to `HOLDS` by conformance results.

### 4.3 Failure mapping summary

| Observation | Classification | Effect on verdict |
|---|---|---|
| All A/B vectors and obligations pass, 0 mismatches/0 aborted | Conformance obligation satisfied (printed) | Allowed in assumption lines; no proof claim |
| Vector mismatch / wrong rejection / wrong expected output | Obligation failure | Library/model invalid → `Error`/`UNKNOWN`, blocks `HOLDS`/`ModelRelativeSimulatable` |
| Missing file / manifest mismatch / wrong parameters / vacuous suite | Obligation failure | Same block; never silently skipped |
| `acceptable` vector without policy annotation / malformed JSON/RSP | Harness error/obligation failure | Same block |
| Trap/OutOfGas/resource cut during required vector | Inconclusive/aborted | `UNKNOWN`/aborted, never pass |
| Negative vector observes declared rejection (`false`/`None`) | Pass for that vector | Counts as a checked case |
| Concrete protocol attack found independently | `ATTACK` certificate | Reported as `ATTACK`; does not make failed curve obligations pass |

## 5. Scope and non-goals

Out of scope for this floor: proving library bodies or models; compiler/VM
correctness; gas/performance targets (MILK-15/M5 measure those separately);
Wycheproof-style suites not listed above unless added with provenance/licence
pins; cryptographic hardness assumptions.

Known coverage limits of the current vector set, to close when a library that
needs them is onboarded: Keccak-256 has only the ≤255-byte `ShortMsgKAT`
(no external 3+-block KAT), so a multi-block Keccak-256 bug could pass; ECDSA
signing is anchored by the reference oracle's RFC 6979 output rather than an
external RFC 6979 KAT; Ed25519ctx/ph, SHA-2/SHA-512, bit-oriented and Monte
Carlo suites are declared out of scope in `conformance/vectors/PROVENANCE.md`.
The Rust oracle is a reference implementation for vector agreement, not
trusted-core code and not a production dependency; it is confined to
`[dev-dependencies]` in the standalone `conformance/` workspace.
