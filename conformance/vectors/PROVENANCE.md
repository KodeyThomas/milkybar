# Conformance vector provenance and licences

Everything under `conformance/vectors/` is pinned by
`MANIFEST.sha256` (path relative to this directory). `scripts/check-conformance.sh`
verifies the manifest offline; `scripts/fetch-conformance-vectors.sh` downloads
each pinned upstream source, verifies its source SHA-256, transforms/extracts
the committed data files and compares them byte-for-byte with the committed
copies (or refreshes them with `--write`).

## Public upstream data files

| Committed path | Pinned source | Upstream licence | Notes |
|---|---|---|---|
| `upstream/nist/SHA3_256ShortMsg.rsp` | NIST CAVP `sha-3bytetestvectors.zip`, SHA-256 `cd07701af2e47f5cc889d642528b4bf11f8b6eb55797c7307a96828ed8d8fc8c` | NIST public data; see `LICENSES/NIST-CAVP-NOTE.md` | Extracted unchanged. 137 tests, boundary/multi-block lengths (0–1088 bits short message set). |
| `upstream/nist/SHA3_256LongMsg.rsp` | same archive | same | Extracted unchanged. 100 long-message tests (multi-block). |
| `upstream/nist/SHAKE256ShortMsg.rsp` | NIST CAVP `shakebytetestvectors.zip`, SHA-256 `debfebc3157b3ceea002b84ca38476420389a3bf7e97dc5f53ea4689a16de4c7` | NIST public data; see `LICENSES/NIST-CAVP-NOTE.md` | Extracted unchanged. 273 tests, fixed 256-bit output. |
| `upstream/nist/SHAKE256LongMsg.rsp` | same archive | same | Extracted unchanged. 100 long-message tests, fixed 256-bit output. |
| `upstream/nist/SHAKE256VariableOut.rsp` | same archive | same | Extracted unchanged. 1246 tests with varying output lengths (16–2000 bits). |
| `upstream/xkcp/KeccakF-1600-IntermediateValues.txt` | `XKCP/XKCP` commit `79847d2922fff4470ca640dfa9de4fd9ea8be43a`, `tests/TestVectors/KeccakF-1600-IntermediateValues.txt` | XKCP LICENSE (`LICENSES/XKCP-LICENSE.txt`); predominantly CC0/public domain | Two chained round-by-round examples; the harness extracts the input and final state of each Keccak-f[1600] permutation. The full XKCP LICENSE is included because it lists exceptions to its otherwise public-domain/CC0 grant. |
| `upstream/keccak/ShortMsgKAT_256.txt` | Copy from `Legrandin/pycryptodome` commit `a43666b9e58adf0c2d6beb0102dbebd0eaf050c6` (`test_vectors/pycryptodome_test_vectors/Hash/keccak/ShortMsgKAT_256.txt`); original Keccak team `KeccakKAT-3.zip` (as recorded in PyCryptodome's bundled test-vector README) | PyCryptodome public-domain/BSD-2 data (`LICENSES/PYCRYPTODOME-LICENSE.rst`); original Keccak team KAT data | 256 Keccak-256 tests, lengths 0–2040 bits (rate 1088 bits; includes multi-block and boundary lengths). |
| `upstream/wycheproof/ecdsa_secp256k1_sha256_test.json` | `google/wycheproof` commit `cb2308fa39a7451e03405ef4796d62dc9924d82d`, `testvectors_v1/ecdsa_secp256k1_sha256_test.json` | Apache-2.0 (`LICENSES/WYCHEPROOF-APACHE-2.0.txt`) | 476 ECDSA verify vectors, unmodified. |
| `upstream/wycheproof/ecdh_secp256k1_test.json` | same commit, `testvectors_v1/ecdh_secp256k1_test.json` | Apache-2.0 | 752 ECDH/point-encoding vectors, unmodified. |
| `upstream/wycheproof/ed25519_test.json` | same commit, `testvectors_v1/ed25519_test.json` | Apache-2.0 | 210 Ed25519 verify vectors incl. non-canonical encodings and small/mixed-order points, unmodified. |
| `upstream/bip340/test-vectors.csv` | `bitcoin/bips` commit `01b72c1d9261c9c8fef2708387824180c217ee4f`, `bip-0340/test-vectors.csv` | BSD-2-Clause OR MIT OR CC0-1.0 (`LICENSES/BIP-0340-LICENSE.txt`) | 19 official BIP-340 vectors (verify, plus sign/public-key for the 8 rows carrying a secret key), unmodified. Wycheproof at the pinned commit has no secp256k1 Schnorr JSON, so BIP-340 supplies the Schnorr vectors. |
| `upstream/rfc8032/ed25519.json` | RFC 8032 section 7.1 from `https://www.rfc-editor.org/rfc/rfc8032.txt`, SHA-256 `ed63657ff389301282b169b0abde9b5dd2c7e4d524fdfa5da6ff3094fc93c4c3`, extracted by `conformance/tools/extract_rfc8032.py` | IETF RFC attribution; see `LICENSES/RFC-8032-NOTE.md` | 5 Ed25519 sign/verify vectors (TEST 1, 2, 3, 1024, SHA(abc)). |

## In-repo generated differential vectors

`generated/keccak_f.vec`, `generated/hashes.vec`,
`generated/secp256k1_arith.vec`, `generated/secp256k1_sign.vec`,
`generated/ed25519_arith.vec` and `generated/ed25519_sign.vec` are emitted by
`conformance/examples/emit_generated_vectors.rs` from fixed SplitMix64 seeds
recorded in each file header, using the reference oracle in
`conformance/tests/support/oracle.rs` (dev-dependencies pinned in
`conformance/Cargo.lock`). They are MIT-licensed repository data. The
conformance test re-runs the generator, requires byte-identical output, and
checks every committed `(input, expected)` line against the oracle.

## Deliberately out of scope in this floor

- NIST CAVP Monte Carlo `.rsp` vectors; SHA3/SHAKE bit-oriented files.
- Keccak `LongMsgKAT_256` / `ExtremelyLongMsgKAT_256` (ShortMsgKAT_256 plus the
  NIST long/variable-output files cover multi-block and boundary lengths).
- RFC 8032 Ed25519ctx and Ed25519ph vectors (separate variants from Ed25519).
- Wycheproof's Bitcoin low-S ECDSA suite (`ecdsa_secp256k1_sha256_bitcoin_test.json`)
  and other hash/KDF suites. The selected ECDSA suite's declared policy accepts
  both low-S and high-S valid ECDSA signatures.
