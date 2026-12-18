# Implementation-tier libraries

Library code in the implementation subset. There are no imports: a program includes library files verbatim, one curve library at a time (`secp256k1.mb` and `ed25519.mb` share names).

```text
ECDSA:    secp256k1.mb  sha256.mb  ecdsa_secp256k1.mb
ECDH:     secp256k1.mb  ecdh_secp256k1.mb
BIP-340:  secp256k1.mb  sha256.mb  bip340.mb
Ed25519:  ed25519.mb    sha512.mb  ed25519_sig.mb
Ristretto255: ed25519.mb  ristretto255.mb
Protocol:  ed25519.mb  sha256.mb  sha512.mb  ristretto255.mb  mb_protocol.mb
```

`mb_protocol.mb` reproduces the protocol runtime byte for byte: `mb_hash_bytes`/`mb_hash_scalar` (`hash`/`hash_scalar`; the payload is the concatenation of `mb_item_scalar`/`mb_item_point`/`mb_item_bytes` in argument order), `mb_generator` (declared generators), `mb_scalar_from_wide` (`random(Scalar)`) and `mb_scalar_decode` (canonical scalars).

Scalar multiplication runs in constant time in the scalar, both `emul` (Ed25519, and so Ristretto255) and `pmul` (secp256k1, with complete projective formulas): a fixed 4-bit window with a masked table scan over branch-free field arithmetic, so its control flow, memory addresses and gas do not depend on the scalar (`milkybar lower ct ... --secret-arg k` observes no leak; `crates/milkybar-lower/tests/constant_time.rs` pins equal traces). Multiples of the generator, `emul(k, B)` and `pmul(k, G)`, take `emul_base`/`pmul_base`: one addition per nibble of k from a 64 x 16 fixed-base table (`ED_BASE`, `SECP_BASE`, printed by `scripts/gen-base-tables.py` and checked entry by entry by the self-tests), with each row scanned under masks; about 5.9M and 16.1M gas against 33M and 46.7M for the generic window. `emul_vartime` and `pmul_vartime` branch on the scalar and are only for public scalars: a width-5 NAF over the odd multiples P, 3P, ..., 15P (about 256 doublings and 43 additions, 27M to 29M gas for Ed25519 and 38M to 41M for secp256k1), used for the `L*P` subgroup checks; on the generator they take the fixed-base path. Signature verification computes its `a*G + b*Q` in one pass with `emul_double_vartime`/`pmul_double_vartime` (Straus-Shamir): the two NAFs share their doublings, a runs in width 8 over the odd-multiples tables `ED_ODD_B`/`SECP_ODD_G`, and secp256k1 needs one inversion instead of three (about 31M against 34M for Ed25519, 45M against 62M for secp256k1). `pmul` skips its work only when the point itself is infinity. Ed25519 `encode` and `fsqrt` and Ristretto255 `rist_encode`, `rist_eq` and `rist_from_uniform` are branch-free too, so a secret point (a Diffie-Hellman share) can be encoded and hashed; `decode`, `rist_decode` and the other decoders branch on validity, as they parse public wire bytes. `ecdh_shared` is constant-time in the scalar and the shared point (an out-of-range scalar is multiplied and masked out). secp256k1 `encode` branches only on `p.inf`, which for `pmul(k, P)` means k = 0 mod N; the language has no bool-to-integer conversion, so a `bool` field cannot become a mask. `padd` and secp256k1 `fsqrt` still branch on their inputs and serve public points (verification, decoding).

Fallible operations return a struct with an `ok` flag. Each file has standalone self-tests (`milkybar lang run lib/lang/sha256.mb`; signature files need raised `--fuel`/`--mem`).

`scripts/check-lang-libs.sh [--public] [--tier-a] [--negative]` checks `keccak`, `secp256k1`, `ed25519`, `ristretto255` and `mb_protocol` against the conformance vectors (RFC 9496 appendix A included; `mb_protocol` vectors come from running the protocol runtime); `scripts/check-lang-signatures.py [--tier-b]` checks the signature libraries. `scripts/check-lower-libs.sh` runs every library and bundle above through the bytecode compiler against the interpreter.
