# Conformance floor: vectors and reference oracles

This directory is the language-independent conformance floor for Milkybar's
first user libraries (Keccak/SHA-3/SHAKE, secp256k1, Ed25519). It contains:

- **Pinned public test vectors** under `vectors/upstream/`, with provenance,
  licence notes and SHA-256 pins (see
  [`vectors/PROVENANCE.md`](vectors/PROVENANCE.md) and
  [`vectors/LICENSES/`](vectors/LICENSES/)).
- **Fixed-seed generated differential vectors** under `vectors/generated/`,
  emitted by `examples/emit_generated_vectors.rs` from fixed SplitMix64 seeds
  and the reference oracle.
- **A uniform oracle trait** in `src/lib.rs`:
  `ConformanceOracle::{keccak_f, sha3_256, keccak_256, shake256, field_op,
  scalar_op, point_add, point_mul, point_encode, point_decode, public_key,
  sign, verify}`. Canonical byte encodings and verification policies are
  documented on the trait.
- **Independent reference oracles** in `tests/support/oracle.rs`, built only
  from audited crates declared under `[dev-dependencies]` in `Cargo.toml`
  (`sha3`, `keccak`, `k256`, `ed25519-dalek`, `curve25519-dalek`,
  `crypto-bigint`, `sha2`; `serde_json` parses Wycheproof JSON). The library
  crate itself has no dependencies, and these crates are not milkybar
  dependencies.
- **Vector adapters and checkers** in `tests/support/upstream.rs` and
  `tests/support/generated.rs`, exercised by `tests/conformance.rs`.
- **A standalone Cargo workspace** (`conformance/Cargo.toml` has its own
  `[workspace]` and `Cargo.lock`), so the root workspace manifest and
  `Cargo.lock` are untouched.

The harness contract (tier A and tier B definitions, exact pass criteria, and
how results print as assumptions/obligations in verdicts) is
[`design/conformance-tiers.md`](../design/conformance-tiers.md).

## Run

From the repository root:

```sh
scripts/check-conformance.sh
```

This verifies `vectors/MANIFEST.sha256` offline, runs the release conformance
test with `--locked`, and requires every suite and the total to report
`mismatches=0` (public vectors, generated vectors and manifest hashes are all
checked against the reference oracle and pinned hashes).

Refresh the emitted generated files after changing a generator or oracle:

```sh
cargo run --release --locked --manifest-path conformance/Cargo.toml \
  --example emit_generated_vectors
# then re-check and update conformance/vectors/MANIFEST.sha256 if hashes changed
scripts/check-conformance.sh
```

Re-fetch and verify the pinned upstream sources (requires network):

```sh
scripts/fetch-conformance-vectors.sh          # compare with committed copies
scripts/fetch-conformance-vectors.sh --write  # refresh committed copies
```

## Result record

Every run prints one line per suite with its content hash plus the policy it
exercised and, for generated suites, the fixed seed:

```text
conformance: wycheproof-secp256k1-ecdh          vectors=752   checks=752   mismatches=0 sha256=a294fc79...
  policy: strict SPKI (id-ecPublicKey + secp256k1); canonical SEC1;
          compressed flag pair acceptable only
  note: accepted=474, rejected=278 (incl. malformed ASN.1)
```

The closing record is what a verdict cites
(`design/conformance-tiers.md` §4):

```text
conformance: result tier=B manifest_sha256=<sha256 of MANIFEST.sha256> suites_sha256=<sha256 over every suite name, hash, counts, policy and seed> suites=16 vectors=4237 checks=4269 mismatches=0
conformance: record tier=B tier_a=adapter-obligation library_hash=unavailable model_hash=unavailable note=reference-oracle-only
```

The record prints `tier=B` because this floor checks the independent reference
oracle, not a library: tier A's determinism, group/scalar-law and signature
tamper obligations belong to a library adapter's harness
(`design/conformance-tiers.md` §2 and the tier scope note). `library_hash` and
`model_hash` are `unavailable` for the same reason; an adapter that also passes
tier A prints `tier=A+B` with real hashes. `scripts/check-conformance.sh` fails
if the record is missing, if its `manifest_sha256` disagrees with the manifest
on disk, if the counts or `suites_sha256` differ from the pinned floor and
fingerprint (`expected_vectors=4237`, `expected_checks=4269`,
`expected_suites_sha256`), if any suite prints no policy, or if the six
generated seeds are absent.

## Declared policies

- **ECDSA secp256k1/SHA-256** (`Secp256k1EcdsaSha256`): strict DER; canonical
  SEC1 public keys (33-byte compressed or 65-byte uncompressed on verify, 33
  byte compressed from `public_key`); signing is deterministic RFC 6979 and
  emits **low-S** (so the exact-signature vectors pin low-S); verification
  accepts both low-S and high-S valid signatures (high-S is normalised to
  low-S because `k256`'s verifier enforces low-S).
- **BIP-340 Schnorr** (`Secp256k1Bip340`): 32-byte x-only public keys,
  64-byte `r || s` signatures, arbitrary-length messages (the official vectors
  include 0/1/17/100-byte messages), 32-byte auxiliary randomness for signing.
- **ECDH secp256k1** (Wycheproof adapter): strict DER SubjectPublicKeyInfo with
  `id-ecPublicKey` + secp256k1 OID, canonical compressed or uncompressed SEC1
  point, non-identity, canonical scalar; `shared` is the 32-byte big-endian
  x-coordinate of `[d]P`. Wycheproof `acceptable` cases are accepted only for
  the compressed-point flag pair and rejected otherwise (all malformed ASN.1
  and unnamed/parameter-set cases are declared rejections).
- **Ed25519** (`Ed25519`): RFC 8032 deterministic signing and strict
  verification: canonical point encodings, `S < L`, prime-order (torsion-free,
  non-identity) public key and `R`, and the RFC 8032 verification equation.
  Wycheproof `acceptable` vectors (small-order and mixed-order public keys)
  are expected rejected under this policy.

All reference-oracle and policy checks are evidence over the pinned/emitted
inputs only; passing them does not prove a security model or any theorem.
