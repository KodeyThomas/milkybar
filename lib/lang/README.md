# Implementation-tier libraries

Library code in the implementation subset. There are no imports: a program includes library files verbatim, one curve library at a time (`secp256k1.mb` and `ed25519.mb` share names).

```text
ECDSA:    secp256k1.mb  sha256.mb  ecdsa_secp256k1.mb
ECDH:     secp256k1.mb  ecdh_secp256k1.mb
BIP-340:  secp256k1.mb  sha256.mb  bip340.mb
Ed25519:  ed25519.mb    sha512.mb  ed25519_sig.mb
Ristretto255: ed25519.mb  ristretto255.mb
Protocol:  ed25519.mb  sha256.mb  sha512.mb  ristretto255.mb  mb_ristretto255.mb  mb_protocol.mb
Protocol-ristretto255:  ed25519.mb  sha256.mb  sha512.mb  ristretto255.mb  mb_protocol.mb  mb_ristretto255.mb
Protocol-secp256k1:  secp256k1.mb  sha256.mb  mb_protocol.mb  mb_secp256k1.mb
```

`mb_protocol.mb` reproduces the protocol runtime byte for byte over a group adapter: `mb_hash_bytes`/`mb_hash_scalar` (`hash`/`hash_scalar`; the payload is the concatenation of `mb_item_scalar`/`mbg_item_point`/`mb_item_bytes` in argument order), `mb_scalar_from_wide` (`random(Scalar)`) and `mb_scalar_decode` (canonical scalars). The adapters `mb_ristretto255.mb` (the legacy `milkybar-v1` profile) and `mb_secp256k1.mb` (`Secp256k1 encoding sec1_compressed hash sha256`, the `milkybar-v2` domain) define the same names for everything group-specific:

- `MBG_Q`, the group order; `MBG_POINT_LEN` (32 or 33) and `MBG_WIDE_LEN` (64 or 48), the bytes of a wire point and of the RNG output reduced to a scalar;
- `mbg_domain`, the hash domain prefix; `mbg_scalar_encode`/`mbg_scalar_from32`, 32-byte scalars little-endian (Ristretto255) or big-endian (secp256k1); `mbg_scalar_from_wide`;
- `mbg_encode`/`mbg_point_bytes`/`mbg_item_point`, `mbg_decode` (`.ok`, `.p`), `mbg_wire_bytes` (a wire point's bytes, for `mbg_decode`) and `mbg_encodable`, the point codec: secp256k1 decodes only 33-byte `02|03 || x` and traps on encoding the identity, which has no encoding (a sender REVERT);
- `mbg_add`, `mbg_neg`, `mbg_mul`, `mbg_eq` and `mbg_generator(index, curve, name)`: derived generators under `milkybar/generator/v1` (hash to group) or `milkybar/generator/v2` (try and increment).

The point type stays the curve library's (`EPoint` or `Point`); the language has no type aliases.

Scalar multiplication runs in constant time in the scalar, both `emul` (Ed25519, and so Ristretto255) and `pmul` (secp256k1, with complete projective formulas): a fixed 4-bit window with a masked table scan over branch-free field arithmetic, so its control flow, memory addresses and gas do not depend on the scalar (`milkybar lower ct ... --secret-arg k` observes no leak; `crates/milkybar-lower/tests/constant_time.rs` pins equal traces). Field multiplication is Montgomery with limbs held in 256-bit words, so each round adds both partial products before propagating carries; inversion and the square-root exponentiations (`fe_inv`, `fe_pow_p58`, `fe_pow_sqrt`) are fixed addition chains (libsecp256k1's and ref10's) run in the Montgomery domain, one Montgomery multiplication per step, and the scalar inversions likewise stay in the Montgomery domain. Multiples of the generator, `emul(k, B)` and `pmul(k, G)`, take `emul_base`/`pmul_base`: one addition per nibble of k from a 64 x 16 fixed-base table (`ED_BASE`, `SECP_BASE`, printed by `scripts/gen-base-tables.py` and checked entry by entry by the self-tests), with each row scanned under masks; about 3.7M and 7.1M gas. `emul_vartime` and `pmul_vartime` branch on the scalar and are only for public scalars: a width-5 NAF over the odd multiples P, 3P, ..., 15P (about 256 doublings and 43 additions), used for the `L*P` subgroup checks; on the generator they take the fixed-base path. Signature verification computes its `a*G + b*Q` in one pass with `emul_double_vartime`/`pmul_double_vartime` (Straus-Shamir): the two NAFs share their doublings, a runs in width 8 over the odd-multiples tables `ED_ODD_B`/`SECP_ODD_G`, and secp256k1 needs one inversion instead of three. `pmul` skips its work only when the point itself is infinity. Ed25519 `encode` and `fsqrt` and Ristretto255 `rist_encode`, `rist_eq` and `rist_from_uniform` are branch-free too, so a secret point (a Diffie-Hellman share) can be encoded and hashed; `decode`, `rist_decode` and the other decoders branch on validity, as they parse public wire bytes. `ecdh_shared` is constant-time in the scalar and the shared point (an out-of-range scalar is multiplied and masked out). secp256k1 `encode` branches only on `p.inf`, which for `pmul(k, P)` means k = 0 mod N; the language has no bool-to-integer conversion, so a `bool` field cannot become a mask. `padd` and secp256k1 `fsqrt` still branch on their inputs and serve public points (verification, decoding).

Fallible operations return a struct with an `ok` flag. Each file has standalone self-tests (`milkybar lang run lib/lang/sha256.mb`; signature files need raised `--fuel`/`--mem`).

`scripts/check-lang-libs.sh [--public] [--tier-a] [--negative]` checks `keccak`, `secp256k1`, `ed25519`, `ristretto255` and `mb_protocol` over both adapters against the conformance vectors (RFC 9496 appendix A included; the `mb_protocol` and `mb_protocol_secp256k1` vectors come from running the protocol runtime); `scripts/check-lang-signatures.py [--tier-b]` checks the signature libraries. `scripts/check-lower-libs.sh` runs every library and bundle above through the bytecode compiler against the interpreter.
