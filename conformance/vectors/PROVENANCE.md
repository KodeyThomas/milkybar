# Vector provenance

All files here are pinned by `MANIFEST.sha256`. `scripts/fetch-conformance-vectors.sh` re-downloads each source, checks its SHA-256 and compares (or, with `--write`, refreshes) the committed copies. Licences are in `LICENSES/`.

| Path | Source | Licence |
|---|---|---|
| `upstream/nist/SHA3_256{Short,Long}Msg.rsp` | NIST CAVP `sha-3bytetestvectors.zip`, SHA-256 `cd07701af2e47f5cc889d642528b4bf11f8b6eb55797c7307a96828ed8d8fc8c`, unchanged | `NIST-CAVP-NOTE.md` |
| `upstream/nist/SHAKE256{ShortMsg,LongMsg,VariableOut}.rsp` | NIST CAVP `shakebytetestvectors.zip`, SHA-256 `debfebc3157b3ceea002b84ca38476420389a3bf7e97dc5f53ea4689a16de4c7`, unchanged | `NIST-CAVP-NOTE.md` |
| `upstream/xkcp/KeccakF-1600-IntermediateValues.txt` | `XKCP/XKCP` commit `79847d2922fff4470ca640dfa9de4fd9ea8be43a`, `tests/TestVectors/KeccakF-1600-IntermediateValues.txt` | `XKCP-LICENSE.txt` (CC0 with listed exceptions) |
| `upstream/keccak/ShortMsgKAT_256.txt` | `Legrandin/pycryptodome` commit `a43666b9e58adf0c2d6beb0102dbebd0eaf050c6`, `test_vectors/pycryptodome_test_vectors/Hash/keccak/ShortMsgKAT_256.txt` (originally Keccak team `KeccakKAT-3.zip`) | `PYCRYPTODOME-LICENSE.rst` |
| `upstream/wycheproof/{ecdsa_secp256k1_sha256,ecdh_secp256k1,ed25519}_test.json` | `google/wycheproof` commit `cb2308fa39a7451e03405ef4796d62dc9924d82d`, `testvectors_v1/`, unmodified | `WYCHEPROOF-APACHE-2.0.txt` |
| `upstream/bip340/test-vectors.csv` | `bitcoin/bips` commit `01b72c1d9261c9c8fef2708387824180c217ee4f`, `bip-0340/test-vectors.csv`, unmodified | `BIP-0340-LICENSE.txt` |
| `upstream/rfc8032/ed25519.json` | RFC 8032 §7.1 from `https://www.rfc-editor.org/rfc/rfc8032.txt`, SHA-256 `ed63657ff389301282b169b0abde9b5dd2c7e4d524fdfa5da6ff3094fc93c4c3`, extracted by `conformance/tools/extract_rfc8032.py` | `RFC-8032-NOTE.md` |
| `upstream/rfc9496/ristretto255.json` | RFC 9496 appendix A.1-A.4 (ristretto255) from `https://www.rfc-editor.org/rfc/rfc9496.txt`, SHA-256 `d875c6e703827da487eae8f0656fd25e4a278f1dcb0f06041669adad27c03ff3`, extracted by `conformance/tools/extract_rfc9496.py` | `RFC-9496-NOTE.md` |

`generated/*.vec` are MIT-licensed repository data emitted by `conformance/examples/emit_generated_vectors.rs` from the fixed SplitMix64 seeds in each file header; the conformance test regenerates them and requires identical bytes.
