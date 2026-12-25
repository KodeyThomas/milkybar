# Implementation-tier libraries

Library code in the implementation subset. Every library imports what it uses (WS17 M7(b)–(d)): `ed25519.mb` and `secp256k1.mb` import `prims.mb`, whose field and curve precompiles they call, `ristretto255.mb` imports `ed25519.mb`, `ed25519_sig.mb` imports `ed25519.mb` and `sha512.mb`, `ecdsa_secp256k1.mb` and `bip340.mb` import `secp256k1.mb` and `sha256.mb`, `ecdh_secp256k1.mb` imports `secp256k1.mb`, and the protocol adapters import their curve library, the hashes they use and `mb_wire.mb` (`mb_ristretto255.mb` also `ristretto255.mb`). A program uses them the same way, `import "std/ed25519.mb" as ed;` and `ed::emul(k, ed::B)`. The hashes, `prims.mb` and `mb_wire.mb` import nothing. Every item that another file, the code of a role or a vector suite uses is `pub` (WS17 M7(a), `crates/milkybar-lang/README.md`); the rest is private to its file. `pub` changes nothing in a bundle, and it lets a root import the file.

`milkybar_lang::stdlib` embeds the modules listed in `manifest.txt` (a test checks that it lists every `.mb` file here); "Adding a module" below explains how to extend it. A protocol uses the adapter of its group through `std/groups/` ("Groups" below).

The adapters `mb_ristretto255.mb` (the legacy `milkybar-v1` profile) and `mb_secp256k1.mb` (`Secp256k1 encoding sec1_compressed hash sha256`, the `milkybar-v2` domain) reproduce the protocol runtime byte for byte, and define the same names: `mb_hash_bytes`/`mb_hash_scalar` (`hash`/`hash_scalar`; the payload is the concatenation of `mb_item_scalar`/`mbg_item_point` and `mb_wire.mb`'s `mb_item_bytes` in argument order), `mb_scalar_from_wide` (`random(Scalar)`) and `mb_scalar_decode` (canonical scalars), over the group-specific names below. `mb_wire.mb` holds the group-independent framing (`mb_le`, `mb_bytes32`, `mb_item`, `mb_id`, `mb_item_bytes`); WS17 M7(d) split it from `mb_protocol.mb`, whose cycle with the adapters had kept them in one bundle. The group-specific names:

- `MBG_Q`, the group order; `MBG_POINT_LEN` (32 or 33) and `MBG_WIDE_LEN` (64 or 48), the bytes of a wire point and of the RNG output reduced to a scalar;
- `mbg_domain`, the hash domain prefix; `mbg_scalar_encode`/`mbg_scalar_from32`, 32-byte scalars little-endian (Ristretto255) or big-endian (secp256k1); `mbg_scalar_from_wide`;
- `mbg_encode`/`mbg_point_bytes`/`mbg_item_point`, `mbg_decode` (`.ok`, `.p`), `mbg_wire_bytes` (a wire point's bytes, for `mbg_decode`) and `mbg_encodable`, the point codec: secp256k1 decodes only 33-byte `02|03 || x` and traps on encoding the identity, which has no encoding (a sender REVERT);
- `mbg_add`, `mbg_neg`, `mbg_mul`, `mbg_eq` and `mbg_generator(index, curve, name)`: derived generators under `milkybar/generator/v1` (hash to group) or `milkybar/generator/v2` (try and increment).

The point type stays the curve library's (`ed::EPoint` or `secp::Point`); the language has no type aliases.

Scalar multiplication runs in constant time in the scalar, both `emul` (Ed25519, and so Ristretto255) and `pmul` (secp256k1, with complete projective formulas): a fixed 4-bit window with a masked table scan over branch-free field arithmetic, so its control flow, memory addresses and gas do not depend on the scalar (`milkybar lower ct ... --secret-arg k` observes no leak; `crates/milkybar-lower/tests/constant_time.rs` pins equal traces). Field multiplication is Montgomery with limbs held in 256-bit words, so each round adds both partial products before propagating carries; inversion and the square-root exponentiations (`fe_inv`, `fe_pow_p58`, `fe_pow_sqrt`) are fixed addition chains (libsecp256k1's and ref10's) run in the Montgomery domain, one Montgomery multiplication per step, and the scalar inversions likewise stay in the Montgomery domain. Multiples of the generator, `emul(k, B)` and `pmul(k, G)`, take `emul_base`/`pmul_base`: one addition per nibble of k from a 64 x 16 fixed-base table (`ED_BASE`, `SECP_BASE`, printed by `scripts/gen-base-tables.py` and checked entry by entry by the self-tests), with each row scanned under masks; about 3.7M and 7.1M gas. `emul_vartime` and `pmul_vartime` branch on the scalar and are only for public scalars: a width-5 NAF over the odd multiples P, 3P, ..., 15P (about 256 doublings and 43 additions), used for the `L*P` subgroup checks; on the generator they take the fixed-base path. Signature verification computes its `a*G + b*Q` in one pass with `emul_double_vartime`/`pmul_double_vartime` (Straus-Shamir): the two NAFs share their doublings, a runs in width 8 over the odd-multiples tables `ED_ODD_B`/`SECP_ODD_G`, and secp256k1 needs one inversion instead of three. `pmul` skips its work only when the point itself is infinity. Ed25519 `encode` and `fsqrt` and Ristretto255 `rist_encode`, `rist_eq` and `rist_from_uniform` are branch-free too, so a secret point (a Diffie-Hellman share) can be encoded and hashed; `decode`, `rist_decode` and the other decoders branch on validity, as they parse public wire bytes. `ecdh_shared` is constant-time in the scalar and the shared point (an out-of-range scalar is multiplied and masked out). Signing (`ed25519_sign`, `ecdsa_sign`, `bip340_sign`) and key derivation are constant-time in the key and the nonce: the reductions mod L and N, the key range checks, low S, the BIP-340 even-y negations and the DER encoding are masks, and an invalid key is rejected once after a branch-free check (ECDSA's RFC 6979 retry branches only with negligible probability). Verification is variable-time. secp256k1 `encode` branches only on `p.inf`, which for `pmul(k, P)` means k = 0 mod N; the encoding's length depends on it (1 byte for the identity), so the branch is a `declassify`. secp256k1's affine `padd`, `pdbl`, `pneg`, `point_eq` and `pto_prim` are branch-free (generated protocol code adds and compares secret points): `padd` takes the chord's or the tangent's slope by mask through one inversion, and each tests for the identity with `inf_mask`, `0u256 -% (p.inf as u256)`, a mask with no branch (`bool as u256`, WS14 decision 12). `INF` is (0, 0), no point on the curve is, and every point the library or the generator builds has `inf` set exactly when x | y == 0. secp256k1 `fsqrt` still branches on its input and serves decoding.

**Secrets (WS14 M4).** The secret inputs are annotated:

| Module | Secret parameters |
|---|---|
| `ed25519.mb`, `secp256k1.mb` | `k` of `emul` and `pmul`, and of the private `emul_base` and `pmul_base` |
| `ed25519_sig.mb` | `seed` of `ed25519_sign` and `ed25519_public_key` |
| `ecdsa_secp256k1.mb`, `bip340.mb` | `sk` of `ecdsa_sign`, `ecdsa_public_key`, `bip340_key` and `bip340_sign`; `aux` of `bip340_sign` |
| `ecdh_secp256k1.mb` | `scalar` of `ecdh_shared` |
| `x25519.mb` | `k` of `x25519` and `base` |
| `dhkem_x25519_hkdf_sha256.mb` | `sk` of `pk` and `decaps`, `r` of `encaps` and `key`, and `dh` of the private `dhkem_shared` |
| `mbs_ed25519.mb`, `mbs_bip340.mb` | `sk` of each `_pk` and `_sign` |
| `sha256.mb` | `key` of `sha256_hmac32_1`, `sha256_hmac32_2` and `sha256_hmac32_4` |
| `hmac_sha256.mb` | `key` of `mac` |
| `hkdf_sha256.mb` | `salt` and `ikm` of `extract`, `prk` of `expand` |
| `chacha20_poly1305.mb` | `key` of `enc` and `dec` |
| `mb_sealed.mb` | `key` of `seal` and `open` |

A `secret` parameter checks the body of the function and accepts a public argument. The functions of the last five rows also label their result `secret`, as `EcdhRes` does its field `b`, so what they return is secret even if the caller has not labelled the key. The field `k` that `key` and `decaps` of `dhkem_x25519_hkdf_sha256.mb` return is secret for the same reason. `dec` and `open` release one bit, whether they accepted the input, and the length of a `bytes` is always public. The result of any other function is secret only if a secret argument reaches it.

The self-tests release what they compare, with the reason `a test vector is public`. `milkybar audit` only counts these releases in a program that imports the library. To list them, audit the file of the module, such as `milkybar audit lib/lang/hmac_sha256.mb`.

Every other function is secrecy-polymorphic (crates/milkybar-lang/README.md, "Secrets"). `scripts/check-lang-libs.sh` runs `milkybar check` on every module outside `unified/` and fails if a secret reaches a sink. To get there, the scalar range checks (`sadd`, `smul_mont`, `sinv`) are masks (`fres_mask`), `fe_mul` and `sinv` call the Montgomery routines directly instead of the generic-modulus `mulmod`/`powmod`, and every reduction of a possibly secret value is `ct_reduce` or Montgomery instead of `%`. The signature and curve libraries are left with 12 `declassify` sites, each with its reason: an invalid key is rejected once (ECDSA, BIP-340); the RFC 6979 and BIP-340 retries happen with probability below 2^-128; r, s, R.x and the BIP-340 public key are published; and the secp256k1 identity, k = 0 mod N, is rejected by every protocol (`encode`, `mbg_encode`). `crates/milkybar-lang/tests/audit/` pins that list per bundle, and `tests/secrecy_libs.rs` requires the sink list to stay empty. The `p.inf` branch in `encode` stays, because the encoding's length depends on it. `chacha20_poly1305.mb`, `dhkem_x25519_hkdf_sha256.mb`, `mb_sealed.mb` and `counter.mb` have one site each outside their tests, for an abort that is observable.

`prims.mb` defines the `vm-isa-2` field precompiles as functions, `prim_fadd`, `prim_fsub`, `prim_fmul`, `prim_fpow(m, a, e)` and the rest down to `prim_fsqrt(m, a, z)`, each returning a `PrimRes { ok, v }`. The modulus comes first and is public; each body is the branch-free pure-bytecode reference with exactly the precompile's status and result (crates/milkybar-vm/README.md, section 4). The interpreter runs the bodies, and `vm-isa-2` lowering emits each call as one `XOP`. `crates/milkybar-lower/tests/prims.rs` requires the interpreter, `vm-isa-2` lowering, and the VM's precompile to agree on prime, composite and invalid moduli. It also defines the curve precompiles over a descriptor `PrimCurve { p, a, b }` (`b` is `d` for Edwards): `prim_sw_add`, `_dbl`, `_neg`, `_eq`, `_on_curve`, `_to_affine`, `_smul(c, k, p)` and `_smul_vt`, and the two-term `_msm2(c, ks, ps)` and `_msm_vt2` (`ks: [u256; 2]`, `ps` an array of two points) on projective `PrimSw { x, y, z }`, and the same `prim_te_*` on extended `PrimTe { x, y, z, t }`. The multiplication references double and add over all 256 bits of each scalar with the sum kept by mask, so they are constant-time in the scalar as the precompile contract requires (WS14 decision 7), and for Weierstrass every sum takes the chord formula where algorithm 1 fails (the VM README, section 6). Only tests run the references (the libraries call a prim only at isa 2, where it is one `XOP`); the longest self-test takes about 140M fuel, so `milkybar test lib/lang/prims.mb --interpreter` needs `--fuel 200000000` and `--mem 268435456` or more. The `_vt` prims share the constant-time references, since only the precompile's running time differs; the point results are `PrimSwRes`/`PrimTeRes { ok, p }`, and `_eq` and `_on_curve` return `bool`. `ed25519.mb` and `secp256k1.mb` dispatch on the built-in `target_isa()` (a `u16`: `2` when lowered for `vm-isa-2`) in `fe_add`, `fe_sub`, `fe_mul`, `fe_inv`, `addmod`, `submod`, `mulmod`, `powmod`, `fmul`, `smul`, `sadd`, `sinv`, Ed25519 `fe_pow_p58` and `fsqrt`, and secp256k1 `fe_pow_sqrt`, and in the projective group ops `eadd`, `edbl` and `eneg` (as `EC_ADD`, `EC_DBL`, `EC_NEG` on `ED_DESC`) and `ppadd`, `ppmadd` and `ppdbl` (on `SECP_DESC`), and in the scalar multiplications: `emul`, `emul_base`, `pmul` and `pmul_base` are `EC_SMUL`; `emul_vartime` and `pmul_vartime` are `EC_SMUL_VT`; `emul_double_vartime` and `pmul_double_vartime` are one two-term `EC_MSM_VT`. secp256k1 `padd` is `EC_ADD` then `EC_TO_AFFINE`, complete and branch-free. At isa 2 `addmod`, `submod` and `mulmod` are `F_ADD`, `F_SUB` and `F_MUL` on any modulus, so their operands must be reduced and the modulus odd (the result is 0 otherwise); every caller passes reduced operands, and generated protocol code always does, until scalars are typed directly (symvm M6, crates/milkybar-symvm/README.md). The scalar paths that may see an unreduced operand run on field types at isa 2 instead (`crates/milkybar-lang/README.md` §5.2): each curve library declares `field Scalar` (`L` or `N`); `sadd` and `sinv` take their operands through `Scalar::from_u256`, so an operand `>= q` gives `{ false, 0 }` and never reaches `F_ADD`, and `sinv` is `try_inv`, with no branch on its secret operand; `ed25519_mod_l_64`, `ed25519_mod_l_u256`, `mb_scalar_wide` and `mbg_scalar_from_wide` are `Scalar::reduce_le_bytes`, `Scalar::reduce` and `Scalar::reduce_wide`, through the curve library's `sreduce_le64`, `sreduce` and `sreduce_wide`, because a module path cannot yet name another module's field type (`alias::Scalar::reduce`). The `Scalar` modulus is written out, not `L` or `N`: as a module, a field whose modulus names a constant can fail to check when an imported module has constants (`check.rs` orders fields among constants by source offset, which modules do not share); a self-test ties it to `L` or `N`. `smul` keeps `F_MUL`, whose status already rejects an unreduced operand, and `ssub` and `sneg` keep their range checks. On those paths a point that is not on the curve gives a zero result rather than a meaningless multiple; every caller passes decoded, checked or computed points. Everything above them (encoding, decoding, square roots, signatures, Ristretto) runs on the precompiles at isa 2. The precompile formulas give the same points as the library's, in other projective coordinates, which nothing outside these functions observes: results leave through an inversion, a projective comparison or a homogeneous check. The libraries keep their own `on_curve`, `epoint_eq` and affine conversions: the group ops `EC_EQ`, `EC_ON_CURVE` and `EC_TO_AFFINE` validate the descriptor on every call (6,600 gas for Edwards), so on a constant curve whose descriptor the self-tests check they cost more than the library's few field operations, or, for Weierstrass `EC_TO_AFFINE` (2,300), about as much as the inversion it replaces, which is why only `padd`, whose result leaves affine, uses it. The lowering resolves `if target_isa() == K` before validation, so an artifact holds only the live arm. Those two files also keep each field modulus's least non-residue (`P_Z`, `L_Z`, `N_Z`), the `z` operand of `F_SQRT`, and their self-tests check by Miller-Rabin that every modulus is prime, including each curve descriptor's, and that the descriptor passes the group ops' validation with the base point on the curve, because the precompiles' guarantees hold for prime moduli only.

The hash libraries need no `prims.mb`: each names its own compression as a prim, so `vm-isa-2` lowering emits every call as one `XOP`: `prim_sha256_block(h: [u32; 8], w: [u32; 16])` in `sha256.mb` (`SHA256_BLOCK`), `prim_sha512_block(h: [u64; 8], w: [u64; 16])` in `sha512.mb` (`SHA512_BLOCK`) and `prim_keccak_f1600(a: [u64; 25])` in `keccak.mb` (`KECCAK_F1600`). Their bodies are the reference compressions; `keccak_f` remains as the public name of the permutation and calls the prim. Padding, HMAC and the sponges stay in the libraries (`crates/milkybar-proto/tests/differential.rs` checks the protocol sessions on `vm-isa-2` against the runtime).

**Symmetric schemes (WS20 part a, M3).** Three modules implement the schemes a protocol's `mac`, `kdf` and `aead` declarations name, and the compiler loads the one that a declaration names (design: crates/milkybar-core/README.md, *Primitives*, §3.4): `hmac_sha256.mb` (`mac(key, msg)`, RFC 2104 with any key length, over `sha256.mb`'s `pub` streaming functions), `hkdf_sha256.mb` (`extract(salt, ikm)` and `expand(prk, info, l)`, RFC 5869, over `hmac_sha256.mb`) and `chacha20_poly1305.mb` (`enc(key, nonce, ad, m)` and `dec`, RFC 8439; `dec` returns the empty string when the tag does not verify, since `bytes` cannot sit in a struct). ChaCha20 is wrapping `u32` arithmetic and Poly1305 is mod 2^130 - 5 on `u256` with the product below 2^255 and a masked final subtraction, so neither needs a precompile or `prims.mb`, and both are branch-free in the key and the message bytes; `dec`'s tag check is a branch-free OR of differences with one `declassify` (the receiver's abort is observable). Their self-tests are RFC 4231 test cases 1-4, 6 and 7, RFC 5869 test cases 1-3, RFC 8439 sections 2.3.2, 2.5.2 and 2.8.2 (with tampering), and lengths around the block sizes against an independent reference. `chacha20_poly1305.mb` imports nothing, so `tests/audit/chacha20_poly1305.txt` audits it with the key and the plaintext secret; the HMAC files import `sha256.mb`, which the concatenating audit cannot load, until WS17 M7. One file holds ChaCha20, Poly1305 and the AEAD for the same reason.

**Signature adapters (WS20 part a, M5a).** `mbs_ed25519.mb` and `mbs_bip340.mb` give a protocol's `sig S = ed25519;` and `sig S = bip340;` a fixed-size API: `mbs_<scheme>_pk(sk: [u8; 32]) -> [u8; 32]`, `mbs_<scheme>_sign(sk, msg) -> [u8; 64]` and `mbs_<scheme>_verify(pk, msg, sig) -> bool`, over `ed25519_sig.mb` and `bip340.mb` (BIP-340 signs with the all-zero aux, so deterministically). Each imports the module that it wraps. Their self-tests are RFC 8032 section 7.1 test 1 and BIP-340 vector 0.

**KEM (WS20 part a, M5b).** `x25519.mb` is RFC 7748's X25519 (`x25519(k, u)`, `base(k)`), self-contained so it imports as a module: on `vm-isa-2` the ladder runs on the field type `XFe` (the `F_*` precompiles, `select` for the swaps, `try_inv`), about 5 * 10^5 gas (the pure-bytecode fallback arm runs on five 51-bit limbs in `u256` with wrapping arithmetic, about 1.2 * 10^8 bytes of interpreter memory, so each self-test runs one ladder). `dhkem_x25519_hkdf_sha256.mb` is RFC 9180's DHKEM(X25519, HKDF-SHA256) over it and `hkdf_sha256.mb`: `pk`, `encaps(pk, r)`, and `key(pk, r)` and `decaps(sk, c)` returning `Shared { ok, k }`, with `ok` false for an all-zero Diffie-Hellman output (declassified: the role's abort is observable). Self-tests: RFC 7748 section 5.2 and 6.1, RFC 9180 A.1.1 and a small-order ciphertext.

**Groups.** `unified/groups/ristretto255.mb` holds the types `Scalar` and `Point` of a unified protocol with a `group` line for Ristretto255 (M21 of the [specification](../../docs/single-language/SPEC.md#legacy-group-declarations)), over `ed25519.mb`, `prims.mb` and `mb_ristretto255.mb`. The compiler loads it for the line, and a unified module can import `std/groups/ristretto255.mb` for the same two types. `Point` is opaque and implements `Group`, `Equal` and `Codec`. The other functions are private to the module and the compiler: `add`, `neg`, `scale` and `equal` are the group operations, `derive(index, name)` is a further generator, `encode` and `decode` convert the 32 wire bytes (`ok` is false for an invalid encoding), and `store` and `load` the 128 bytes of a point in a role's state. `scale` calls `prim_te_smul` directly, because `ed::emul` branches on its point outside `vm-isa-2` and the point may be secret here. No function traps or rejects. In the interpreter one `scale` takes about 11 million fuel, and `cargo test -p milkybar-proto --test curve` runs its self-tests on the interpreter and the VM. `unified/groups/secp256k1.mb` has the same functions for a line with `Secp256k1 encoding sec1_compressed hash sha256`, over `secp256k1.mb`, `prims.mb` and `mb_secp256k1.mb`, with these differences: a message has 33 bytes and a state 65 (`x`, `y`, then 1 for the identity), `encodable` is false for the identity, which has no encoding, `encode` rejects it and `Codec::encode` returns `None`, and `scale` calls `prim_sw_smul` because `secp::pmul` branches on its point.

**Hashes of a unified protocol.** The two group modules also hold the functions behind `hash` and `hash_scalar` (Y1–Y4 of the specification): `scalar_item` and `point_item` frame an operand, and `digest(tag, payload)` and `digest_scalar(tag, payload)` take the framed operands joined in order. `point_item` rejects the identity of Secp256k1. `groups/none.mb` has `digest` for a protocol with a `hash` line and no group, and `default_digest` for one with neither, which hashes in the domain of Ristretto255. The compiler frames a `Bytes<N>` with `mb_item_bytes` of `mb_wire.mb`. None of these functions traps, and their control flow depends only on the lengths.

**Sealed values of a unified protocol.** `mb_sealed.mb` is the plaintext format of a declared `aead` (Y8): one sort byte, then the wire form of a value. `seal(key, nonce, ad, item)` takes the framed value and gives the ciphertext with its tag. `open(key, nonce, ad, c, sort)` gives the sort byte and the wire form, or the empty string if `c` is not authentic or holds another sort. `opened_scalar` and `opened_point` of the two group modules decode such a plaintext (`ok` is false for an empty one, a wrong length or an invalid encoding). They declassify only `ok` and, unlike `decode`, do not branch on the bytes, because a plaintext is secret.

The [library API](../../docs/single-language/14d-library-api.md) has the errors, the secret parameters and an example of every function of the public modules below.

**Algebra.** `unified/algebra.mb` declares the traits `Equal`, `Additive`, `AdditiveGroup`, `Semiring`, `Ring`, `Field`, `PrimeField` and `Module` of M13 of the [specification](../../docs/single-language/SPEC.md#traits-and-associated-items) and implements them for the built-in types: `Semiring` for every unsigned integer, `Ring` for every signed one, both checked, and `PrimeField` for every named field. `Field::inverse` returns `None` for zero and branches on its argument, so a secret needs a release first. `PrimeField::MODULUS` is the modulus and `value` the canonical integer. `ArithmeticError` lists why an operation on a library number has no result. The operators `+ - * / == !=` on other types call these functions (M16). Only a unified module can import this file, and it runs only as `std/algebra.mb`, because `impl .. for field` has a meaning nowhere else.

`Group` and `Pairing` of M19 are the interfaces of prime-order groups and of pairings between them. `sum(xs)` adds the elements of an array of any length in index order, starting at `T::zero()`. It has no branch of its own, but a checked integer traps on overflow, so it refuses secret integers and accepts secret fields. `multiply(k, x)` and `power(x, k)` take one doubling or squaring and one combination for each bit of k, from the highest one, whatever k is. They then keep the combination by a branch, so a secret k needs a release first, and a checked integer can overflow in a combination that is not kept. `Codec` of M25 gives a type its bytes in a message. An opaque type implements it in its module. The language supplies it for `bool`, integers, named fields, `Bytes<N>`, and arrays, distinct types and transparent structures of such parts. `bytes_of(x)` gives the low N bytes of an unsigned integer, the highest first, and `integer_of(bytes)` reads them back.

**Curves.** `unified/curve.mb` declares `Point<C>`, the points of the short Weierstrass curve y² = x³ + ax + b that a structure C names by implementing `Curve` (M19 of the [specification](../../docs/single-language/SPEC.md#groups-and-curves)): the field `Base`, of a characteristic other than 2 and 3, the `Scalar` field, whose modulus is the order of the subgroup, the `COFACTOR`, `a()`, `b()` and the coordinates of the `generator()`. `new(x, y)` returns `None` for a pair off the curve and, unless the cofactor is 1, outside the subgroup. `coordinates(p)` is `None` for the identity. A point implements `Group` and `Equal`. `T::generator()` checks the coordinates like `new` at every call and traps if they are no point. If the base has a `Codec`, so has the point: the byte 4, x and y. The identity has none. Each addition takes one inversion and branches on its points, so a secret needs a release first. Only `coordinates` and `==` accept a secret point. Nothing checks that the scalar modulus is the order of the subgroup. The base may be a `Quotient`.

**Fractions.** `unified/rational.mb` declares the opaque type `Rational<I>` of M6 of the [specification](../../docs/single-language/SPEC.md#rings-and-fractions) for `I` any `Int<B>`: a numerator and a positive denominator in lowest terms, with zero as `0/1`. `new(n, d)`, `add`, `sub`, `mul`, `div` and `neg` return `Result<Rational<I>, algebra::ArithmeticError>`: `ZeroDenominator` from `new`, `DivisionByZero` from `div`, and `OutOfRange` exactly when the canonical result does not fit `I`. None of them traps. `numerator` and `denominator` read the parts, and `==` compares two fractions. A message may hold one, as its numerator and then its denominator, and refuses a denominator below 1, terms that are not lowest and a zero other than 0/1. No other operator applies, since each operation can fail. The functions `scale(k, a)`, the product of an integer and a fraction, and `is_less(a, b)` belong to the module and not to the type. `scale` refuses with `OutOfRange` like `mul`, and `is_less` cannot fail. Common factors are removed before a product, so `mul`, `div` and `scale` need no wider type. `add`, `sub` and `is_less` use `Int<2 * B>`, so their `B` is at most half of `max_integer_bits`. Every operation except the two readers branches on its operands or orders them, `==` and the encoding included, so a secret needs a release first. [`examples/unified/recipe.mb`](../../examples/unified/recipe.mb) scales a recipe by 3/4.

**Residues.** `unified/residue.mb` declares two opaque types over the unsigned integers.

- `Residue<M>` of M5 and M22 has its modulus in the type, for any M ≥ 2 that the profile allows. `reduce(x)` takes an unsigned integer of any width, `new(x)` returns `NotCanonical` for M or more, and `value(a)` is a `UInt<word_bits(M)>`. It implements `Ring` and `Equal`, so `+ - * ==` work, and nothing divides. A message may hold one. Everything but `new` and decoding has no branch on a value, so a secret may be reduced and computed with.
- `Modular<B>` of M23 carries its modulus, so `new(x, m)`, `reduce(x, m)`, `add`, `sub`, `mul`, `equal` and `inverse` return a `Result` with `InvalidModulus`, `NotCanonical`, `ModulusMismatch` or `NotInvertible`. `neg(a)` and `pow(a, e)` cannot fail, and `value` and `modulus` read the parts. It has no operators and no encoding. Only `value`, `modulus` and `neg` have no branch on a value, so a secret needs a release before the others.

No operation needs an integer wider than its operands. A product therefore takes two modular additions for each bit of the modulus, and a reduction into a `Residue` two for each bit of its operand. A `Modular` whose modulus has at most half of B bits multiplies and divides directly instead. Choose such a B for `pow`: with a modulus that fills 1,024 bits it can exceed the default gas limit. The interpreter needs more than its default memory for a product modulo a 4,096-bit M, which the default VM profile runs.

**Vectors and matrices.** `unified/linear.mb` declares `Vector<T, N>` with the field `coords: [T; N]` and `Matrix<T, R, C>` with the field `rows: [[T; C]; R]`, the types of M8 of the [specification](../../docs/single-language/SPEC.md#vectors-and-matrices). Import it as `std/linear.mb`. `Vector::from_array`, `Matrix::from_rows` and `Matrix::transpose` take any element type. `Vector::dot`, `Matrix::apply` and `Matrix::mul` need `T: Semiring`; each sum starts at `T::zero()` and adds in index order, and the cells of a product are computed row by row. Both types implement `Additive`, `AdditiveGroup` and `Module` with the scalar `T` where `T` is `Additive`, an `AdditiveGroup` or a `Ring`, so `+`, `-` and `k * x` work on fields and signed integers, and only `+` on unsigned ones. Shapes that do not fit are type errors. A dimension may be 0. Integer elements are checked, so a sum or product that does not fit traps. No function branches on an element, but the overflow check of a checked integer does, so sums and products refuse secret integers and accept secret fields and residues. In a message the elements follow each other, row by row for a matrix, without a length.

**Polynomials.** `unified/polynomial.mb` declares `Polynomial<T, N>`, N coefficients in ascending power order (M9 of the [specification](../../docs/single-language/SPEC.md#polynomials)). `from_coeffs` builds one from an array and `coeffs` reads it back. `evaluate(a, x)` and `mul(a, b)` need a `Semiring`, and a product of capacities N and M has capacity N + M - 1. `degree(a)` is `None` for zero. It branches on the coefficients, so a secret needs a release first; the other functions of the type do not branch, and refuse a secret only where checked coefficients can overflow. `+`, `-` and scaling by a coefficient work as far as T has them, so an unsigned integer gives `+` alone. A capacity of 0, different capacities in a sum and a product capacity above 2^64 - 1 are compile errors, and checked coefficients trap on overflow. A message holds all N coefficients, trailing zeros included.

Three functions of the module, over any `Field`, take N ≥ 1 points as arrays:

- `interpolate(xs, ys)` returns the only polynomial of capacity N with the value `ys[i]` at each `xs[i]`.
- `interpolate_at(xs, ys, x)` returns the value of that polynomial at `x`, for example the secret of a Shamir scheme at 0.
- `weights_at(xs, x)` returns the Lagrange weights for `x`. The value at `x` is the sum of each weight times its `ys[i]`.

They return `None` if a point is repeated, even with the same value. Over a ring that is no field they also do so if the difference of two points has no inverse. All of them branch on `xs`, so points are public. `ys` may be secret, but then so is the whole option. For secret values take the weights, which are public, and add up the products with `Vector::dot` of `std/linear.mb`, as [`examples/unified/safe.mb`](../../examples/unified/safe.mb) does.

Gas of one call on the VM, for a field of 253 bits and 3 or 40 points, and for `i32` fractions: 6 times 3/4 and 1,134,903,170 times 1/1,836,311,903, whose reduction takes many steps of Euclid's algorithm:

| Function | Small | Large |
|---|---:|---:|
| `poly::interpolate` | 40,641 | 4,385,152 |
| `poly::interpolate_at` | 22,321 | 1,831,383 |
| `poly::weights_at` | 20,240 | 1,808,862 |
| `rational::scale` | 2,660 | 9,583 |
| `rational::is_less` | 310 | 310 |

The cost of interpolation grows with the square of N. The default VM profile runs 250 points. The interpreter runs 40 in its default memory. The tests compare the results with the formula of Lagrange and with exact fractions in Rust, and check all points and values over the field of 5 elements for N up to 3.

**Quotient rings.** `unified/quotient.mb` declares `Quotient<P>`, the polynomials modulo a monic polynomial (M18 of the [specification](../../docs/single-language/SPEC.md#quotient-rings-and-extension-fields)). A structure P without fields names the modulus by implementing `Modulus`: the ring `Base` of the coefficients, the `DEGREE` D, at least 1, and `tail()`, the D coefficients below the leading one in ascending order. `from_coeffs` builds an element from its D coefficients and `coeffs` reads them back. `+ - *` work over any `Ring`, and so does scaling by a coefficient. Over a `Field` there is also `/`, and `inverse(a)` returns `None` if a shares a factor with the modulus. Only an irreducible modulus gives a field, which nothing checks. A quotient may be the base of another. A product takes 2D² products of coefficients at most. Everything but `inverse` and `/` has no branch on a coefficient, so a secret may be computed with if `Base` allows it.

**Binary fields.** `unified/binary.mb` declares the opaque `Binary<F>` of M24, the polynomials over GF(2) modulo the polynomial whose coefficients are the bits of F ≥ 2. For degree k, `reduce(x)` takes an unsigned integer of any width, `new(x)` returns `NotCanonical` for 2ᵏ or more, and `value(a)` is the stored integer. It implements `Field` and `Equal`, and a message may hold one. `inverse(a)` returns `None` if a shares a factor with F, so every nonzero element has one only for an irreducible F. A product takes k steps and a reduction one for each bit of its operand. Everything but `new`, `inverse`, `/` and decoding has no branch on a value. The interpreter needs more than its default memory for an inverse modulo a polynomial of degree 4,095, which the default VM profile runs.

**Encodings.** `unified/encoding.mb` (`std/encoding.mb`) adds to the `Codec` of `std/algebra.mb`:

- `BigEndian<F>` and `LittleEndian<F>`, a value of the named field `F` in a fixed byte order, whatever the `encoding` clause of the field says. `new(x)` wraps a value and `value(a)` reads it. They take as many bytes as the field and refuse an integer of its modulus or more. Encoding one has no branch on the value. Decoding branches on its bytes, so a secret needs a release first.
- `decode_bytes(wire: bytes) -> Option<T>`, for any `T` with a `Codec`. It refuses a wrong length, an invalid value and bytes that `T::encode` would not give back.

The compiled functions pass arrays on the stack, so on the default profile a payload is limited to about 1,000 bytes. A larger one is a compile error (V0004). [`examples/unified/packed.mb`](../../examples/unified/packed.mb) sends three wrapped values and refuses a malformed payload.

**Bytes.** `unified/bytes.mb` (`std/bytes.mb`) converts between `bytes`, arrays and unsigned integers, and reads a record one part at a time. Import it under a name other than `bytes`, which is a type. `B` is the width of an integer in bits and `N` a number of bytes.

| Function | Result | Refuses | Takes a secret |
|---|---|---|---|
| `from_array(a: [u8; N]) -> bytes` | The N bytes | Nothing | Yes |
| `to_array::<N>(b: bytes) -> Option<[u8; N]>` | The same bytes | `None` for another length | Not usefully: a `match` on the secret result is an error. Use `fixed`. |
| `fixed::<N>(b: bytes) -> [u8; N]` | The same bytes | Its precondition is `len(b) == N`. A false one fails an assertion, so use `to_array` for input that you have not checked. | Yes |
| `to_be(x: UInt<B>) -> [u8; B / 8]`, `to_le` | The integer in big-endian or little-endian order | Nothing | Yes |
| `from_be(wire: [u8; B / 8]) -> UInt<B>`, `from_le` | The integer | Nothing, since every value of the bytes is an integer | Yes |
| `encode_be(x: UInt<B>) -> bytes`, `encode_le` | As `to_be` and `to_le`, in a buffer | Nothing | Yes |
| `decode_be::<B>(b: bytes) -> Option<UInt<B>>`, `decode_le` | The integer in the whole buffer | `None` for another length | As `to_array`. Use `from_be(fixed(b))`. |
| `encode_prefixed_be::<B>(body: bytes) -> bytes`, `encode_prefixed_le` | The length of `body` as an integer of B bits, then `body`. B is at most 64. | Its precondition is `len(body) < 2^B`. A longer body is an arithmetic overflow. | Yes, `body` |
| `read::<T>(b: bytes, at: u64) -> Result<Read<T>, ReadError>` | The value at offset `at`, for any `T` with a `Codec`. Integers are big-endian. | `TooShort`, `NotCanonical` | No |
| `read_le::<B>(b, at) -> Result<Read<UInt<B>>, ReadError>` | A little-endian integer | `TooShort` | No |
| `read_array::<N>(b, at) -> Result<Read<[u8; N]>, ReadError>` | N bytes, for a tenth of the gas of `read` | `TooShort` | `b` not usefully, as for `to_array` |
| `read_prefixed_be::<B>(b, at) -> Result<Span, ReadError>`, `read_prefixed_le` | Where a field with a length prefix of B bits lies. B is at most 64. | `TooShort` if the prefix or the field ends after the buffer | No |
| `finish(b: bytes, at: u64, value: T) -> Result<T, ReadError>` | `value`, if `at` is the end of the buffer | `TrailingBytes` before the end, `TooShort` after it | `b` yes. `value` not usefully, as for `to_array`: pass a public one and keep the secret beside it. |

A reader keeps no state. `Read<T>` holds `value` and `next`, the offset of the next part. `Span` holds `start` and `next`, and the field is `b[start..next]`, which may be empty. Pass `next` to the next call and end with `finish`, so that no byte is left unread. A structure of fixed size is one `read`. The [library reference](../../docs/single-language/14b-library-reference.md#bytes-and-records) shows a short reader.

Any offset up to 2^64 - 1 and any length prefix gives a result, never a trap. The length of a buffer and every offset are public. The readers check the form of a record, not who wrote it: a changed digit is another valid number, so authenticate the record if that matters. To split a secret buffer, slice it at public offsets and use `fixed`.

[`examples/unified/parcel.mb`](../../examples/unified/parcel.mb) reads a parcel record with both byte orders and a length prefix, and refuses short, long and damaged ones.

Gas of one call on the VM, for a small and a large size:

| Call | Small | Large |
|---|---:|---:|
| `from_array` | 1,039 (1 byte) | 178,330 (900 bytes) |
| `fixed` | 436 (1 byte) | 268,508 (900 bytes) |
| `to_array` | 691 (1 byte) | 313,319 (900 bytes) |
| `read_array` | 1,274 (1 byte) | 314,792 (900 bytes) |
| `to_be`, `to_le` | 952, 705 (16 bits) | 11,837, 8,798 (256 bits) |
| `from_be`, `from_le` | 764, 532 (16 bits) | 8,754, 5,730 (256 bits) |
| `encode_be`, `encode_le` | 2,294, 2,047 (16 bits) | 19,004, 15,965 (256 bits) |
| `decode_be`, `decode_le` | 1,770, 1,538 (16 bits) | 18,082, 15,058 (256 bits) |
| `read` of an integer, `read_le` | 3,763, 2,539 (16 bits) | 31,352, 17,267 (256 bits) |
| `encode_prefixed_be::<16>` | 2,648 (empty body) | 3,344 (900 bytes) |
| `read_prefixed_be::<16>` | 4,722 (empty field) | 6,000 (900 bytes) |
| `finish` | 399 (empty buffer) | 666 (900 bytes) |

Cost grows linearly with the bytes moved. An array is limited to about 1,000 bytes on the default profile, as above. A buffer is not, so a prefixed field can be longer.

The expected bytes in the tests come from Python, not from this module. This prints the integers of the tests:

```sh
python3 -c '
for bits in (8, 16, 32, 64, 128, 256):
    size = bits // 8
    for x in (int.from_bytes(bytes(range(1, size + 1)), "big"), 2**bits - 2):
        print(bits, x, x.to_bytes(size, "big").hex(), x.to_bytes(size, "little").hex())'
```

And this the parcel record:

```sh
python3 -c '
import struct
head = struct.pack(">Q5s?", 1842, b"10115", True)
print((head + struct.pack("<I", 2350) + struct.pack(">B", 12) + b"Ada Lovelace").hex())'
```

**Merkle trees.** `merkle.mb` is the tree hash of [RFC 9162, section 2.1](https://www.rfc-editor.org/rfc/rfc9162#section-2.1) over `sha256.mb`. It imports as `std/merkle.mb`. None of its functions traps.

| Function | Result | Accepts a secret as |
|---|---|---|
| `leaf(entry: bytes) -> [u8; 32]` | SHA-256 of a zero byte and the entry | `entry` |
| `node(left: [u8; 32], right: [u8; 32]) -> [u8; 32]` | SHA-256 of a one byte and both hashes | `left`, `right` |
| `root(leaves: Vec<[u8; 32], N>) -> [u8; 32]` | The root of the list, SHA-256 of nothing if it is empty | — |
| `prove(leaves: Vec<[u8; 32], N>, index: u64) -> Option<Vec<[u8; 32], bit_len(N - 1)>>` | The inclusion proof, the lowest hash first. `None` for an index at or above the number of leaves. N = 0 is a compile error. | — |
| `verify(entry: bytes, index: u64, size: u64, proof: Vec<[u8; 32], D>, root_hash: [u8; 32]) -> bool` | Whether the proof is valid (section 2.1.3.2). False for a size of 0, an index at or above the size, and a proof with a hash too few or too many. | `entry`, `root_hash` |

A result is secret if a secret reaches it. `root` and `prove` take leaf hashes, because an array cannot hold a `bytes` on the VM. `verify` takes the entry itself and hashes it, so the hash of an inner node cannot pass for a leaf. The root does not contain the size: for some entries a proof is valid for two sizes. Whoever vouches for the root must vouch for the size as well.

Gas of one call on the VM, for a full list or proof:

| Call | Small | Large |
|---|---:|---:|
| `leaf` | 60,000 (1 byte) | 525,000 (900 bytes) |
| `node` | 110,000 | |
| `root`, `prove` | 17,000, 13,000 (1 entry) | 4,010,000, 4,020,000 (30 entries) |
| `verify` | 82,000 (no hash) | 4,130,000 (30 hashes) |

`root` and `prove` hash each node once, and `verify` one node for each hash of the proof. Reading one element copies the whole list, so for long lists the cost grows faster than their length. On the default profile 30 entries and a proof of 30 hashes, for 2^30 entries, are the most that fit a frame. A larger one is a compile error (V0004), and a caller that keeps other arrays has less room. In the default 64 MiB, one call on the interpreter takes up to 16 entries or a proof of 15 hashes.

There is no consistency proof between two sizes of a list (section 2.1.4).

The expected roots and proofs come from [gen-merkle-vectors.py](../../scripts/gen-merkle-vectors.py), which follows the recursive definitions in the text of the RFC, while the module works level by level. The RFC has no test vectors for them, and none from elsewhere was downloaded to compare. [merkle.rs](../../crates/milkybar-proto/tests/merkle.rs) has the same definitions in Rust, for trees of up to 30 entries and proofs for up to 2^63 + 2^20 + 1. Both were written for this repository.

**Cryptographic interfaces.** `crypto/`, and `unified/crypto/` for those that import `std/bytes.mb`, hold the modules `std/crypto/hash.mb` and `std/crypto/KIND/SCHEME.mb`. Each calls the scheme module of this directory, adds sizes to the types and gives every kind of scheme the same names. None has an algorithm of its own. `N` is a number of bytes. Gas is on the `default` profile, for a message of 0 and of 1,024 bytes unless the row says otherwise.

| Function | Refuses | Takes a secret | Gas |
|---|---|---|---|
| `hash::sha256(message: bytes) -> [u8; 32]` (FIPS 180-4) | Nothing | Yes, and the digest is then secret | 59,000, 588,000 |
| `hash::sha512(message) -> [u8; 64]` (FIPS 180-4) | Nothing | As `sha256` | 110,000, 607,000 |
| `hash::sha3_256(message)` (FIPS 202), `hash::keccak_256(message)` (original Keccak) | Nothing | As `sha256` | 17,000, 355,000 |
| `mac::tag(key: [u8; N], message: bytes) -> [u8; 32]` (RFC 2104) | N = 0, at compile time | Both. The tag is always secret. | 237,000, 766,000 |
| `mac::verify(key, message, expected: [u8; 32]) -> bool` | `false` for another tag | All. The answer is released. | 239,000, 769,000 |
| `kdf::extract(salt: bytes, input: bytes) -> [u8; 32]` (RFC 5869) | Nothing | Both. The key is always secret. | 245,000 for 32 bytes each |
| `kdf::expand::<N>(key: [u8; 32], info: bytes) -> [u8; N]` | N = 0 or N > 8,160, at compile time | Both. The output is always secret. | 256,000 for N = 32, 3,912,000 for 480 |
| `kdf::derive::<N>(salt, input, info) -> [u8; N]`, `extract` then `expand` | As `expand` | All. The output is always secret. | 502,000 for N = 32, 4,170,000 for 480 |
| `aead::seal(key: [u8; 32], nonce: [u8; 12], ad: bytes, message: bytes) -> bytes` (RFC 8439), the ciphertext and then a tag of 16 bytes | Nothing | All. The result is always secret, so release it to send it. | 315,000, 5,125,000 |
| `aead::can_open(key, nonce, ad, sealed: bytes) -> bool` | `false` if the tag is wrong or missing | All. The answer is released. | 638,000, 5,126,000 |
| `aead::open(key, nonce, ad, sealed) -> bytes` | A failed assertion where `can_open` is `false` | All. The message is always secret. | 638,000, 5,126,000 |
| `aead::open_array::<N>(key, nonce, ad, sealed) -> Opened<N>`, `opened(result) -> bool`, `message(result) -> [u8; N]` | `opened` is `false` as for `can_open`, and for a message that is not N bytes long. `message` then fails an assertion. | All. `opened` is public, `message` always secret. | 639,000 for N = 0, 2,865,000 for 480 |
| `exchange::public_key(secret_key: [u8; 32]) -> [u8; 32]` (RFC 7748) | Nothing | Yes, and the result is then secret | 398,000 |
| `exchange::agree(secret_key, public_key: [u8; 32]) -> Agreement`, `agreed(result) -> bool`, `shared_secret(result) -> [u8; 32]` | `agreed` is `false` for an all-zero shared secret. `shared_secret` then fails an assertion. | Both. `agreed` is released, `shared_secret` always secret. | 398,000 |
| `kem::public_key(secret_key: [u8; 32])`, `kem::ciphertext(public_key: [u8; 32], randomness: [u8; 32])`, both `-> [u8; 32]` (RFC 9180, 4.1) | Nothing | Yes, and the result is then secret | 400,000 |
| `kem::encapsulate(public_key, randomness) -> Agreement`, `kem::decapsulate(secret_key, ciphertext: [u8; 32]) -> Agreement`, `agreed(result)`, `key(result) -> [u8; 32]` | As the exchange, with `key` | Both. `agreed` is released, `key` always secret. | 1,373,000 |
| `ed25519::public_key(secret_key: [u8; 32]) -> [u8; 32]` (RFC 8032) | Nothing | Yes, and the result is then secret | 197,000 |
| `ed25519::sign(secret_key, message: bytes) -> [u8; 64]` | Nothing | Both, and the signature is then secret | 595,000, 1,589,000 |
| `bip340::public_key(secret_key: [u8; 32]) -> Option<[u8; 32]>` | `None` for a secret key of 0 or at least the group order | Yes. The key is released. | 90,000 |
| `bip340::sign(secret_key, message: bytes, aux: [u8; 32]) -> Option<[u8; 64]>` | As `public_key` | The key and `aux`, and the whole `Option` is then secret. Not the message. | 844,000, 1,902,000 |
| `ecdsa::public_key(secret_key: [u8; 32]) -> Option<[u8; 33]>`, a compressed point | As BIP 340 | Yes, and the whole `Option` is then secret | 109,000 |
| `ecdsa::sign(secret_key, message: bytes) -> Option<Signature>` (SHA-256, RFC 6979), `der(signature) -> bytes` | As BIP 340 | The key. The signature is released. Not the message. | 1,328,000, 1,858,000 |
| `verify(public_key, message: bytes, signature) -> bool` of the three signature modules. The key has 32 bytes, or 33 for ECDSA. The signature is `[u8; 64]`, or strict DER in `bytes` for ECDSA. | `false` for every malformed or wrong input | No | Ed25519 392,000, 890,000. BIP 340 357,000, 887,000. ECDSA 170,000, 700,000. |

An array of more than about 1,000 bytes does not fit in a call on the `default` profile (V0004), so N ends there and not at 8,160. An empty message differs from a refused one: when `dec` returns nothing for 16 bytes, `can_open`, `open` and `open_array` seal the empty message again and compare the tags in constant time. An ECDSA `Signature` is opaque: `der` gives its bytes, and its `Codec` is that DER followed by zeros, 72 bytes in all. Decoding refuses a length above 72 and any other padding, and leaves the rest to `verify`, which also accepts high S.

`tests/library_crypto.rs` of `milkybar-proto` compares each function with the module underneath and with vectors of other implementations. [`scripts/gen-crypto-vectors.py`](../../scripts/gen-crypto-vectors.py) prints its pinned file `tests/crypto/vectors.txt` with Python's `hashlib` and `hmac` and the `cryptography` package. [`examples/unified/download.mb`](../../examples/unified/download.mb) compares a file with its published digest. An import is ordinary code for `scan`, so a protocol with goals uses the [declared primitives](../../docs/single-language/14b-library-reference.md#declared-primitives-and-library-calls).

**Collections.** `collections/count.mb` exports `count_true<const N: usize>(flags: [bool; N]) -> u64`, the number of true flags in an array of any length, 0 for an empty one. It accepts every input, never traps, and has no branch on a flag, so its control flow depends only on N. The cost grows linearly with N, about 250 gas for each flag. The result is secret if a flag is. An array of `bool` has no entry layout, so call it from a role, a function or a test; it cannot be built as an entry. [`examples/unified/quorum.mb`](../../examples/unified/quorum.mb) imports it.

`collections/array.mb`, `collections/vec.mb` and `collections/slots.mb` hold the common loops over an array `[T; N]`, a `Vec<T, N>` ([T5](../../docs/single-language/SPEC.md#constructing-and-inspecting-values)) and an array of options. N may be 0 and an element may have any type, but elements that are or contain `bytes` run [only on the interpreter](../../docs/single-language/12a-known-limitations.md#language). `count`, `find` and `contains` need `T: algebra::Equal`, which every type with `==` has, and compare opaque elements with their own `equal`. No function traps by itself.

| `std/collections/array.mb` | Result | Accepts a secret as |
|---|---|---|
| `count(xs: [T; N], x: T) -> u64` | How many elements equal `x` | `xs`, `x` |
| `contains(xs: [T; N], x: T) -> bool` | Whether one does | `xs`, `x` |
| `find(xs: [T; N], x: T) -> Option<u64>` | The index of the first one, `None` without one | — |
| `fill(xs: [T; N], start: u64, end: u64, x: T) -> Option<[T; N]>` | `xs` with `x` from `start` up to but not including `end`, `None` if `start > end` or `end > N` | `xs`, `x` |
| `reverse(xs: [T; N]) -> [T; N]` | The last element first | `xs` |
| `copy_part(xs: [T; N], start: u64) -> Option<[T; M]>` | The M elements from `start` on, `None` if fewer are left. The expected type gives M. M = 0 is a compile error. | `xs` |

| `std/collections/vec.mb` | Result | Accepts a secret as |
|---|---|---|
| `length(xs: Vec<T, N>) -> u64` | The number of elements | — |
| `is_empty(xs: Vec<T, N>) -> bool` | Whether there are none | — |
| `last(xs: Vec<T, N>) -> Option<T>` | The element that `push` added last, `None` if there are none | — |
| `append(xs: Vec<T, N>, ys: Vec<T, M>) -> Result<Vec<T, N>, CapacityError>` | `xs`, then every element of `ys`. `CapacityError::Full` if not all of them fit, and then none is added. | — |
| `from_array(items: [T; M]) -> Vec<T, N>` | All M elements in order. The expected type gives N. M > N is a compile error. | — |
| `contains(xs: Vec<T, N>, x: T) -> bool` | Whether an element equals `x` | `x` |

| `std/collections/slots.mb` | Result | Accepts a secret as |
|---|---|---|
| `count_filled(slots: [Option<T>; N]) -> u64` | How many slots are `Some` | — |
| `first_free(slots: [Option<T>; N]) -> Option<u64>` | The index of the first `None`, `None` if every slot is filled | — |
| `all_filled(slots: [Option<T>; N]) -> bool` | Whether every slot is filled, true for no slots | — |

A secret in any other place is an error at the call (`L0402`), because the function branches on it. A result is secret if a secret reaches it. An option has one label for the whole, so nothing can `match` the result of `fill` or `copy_part` on secret elements without a release. `count` and both `contains` also refuse a secret where `==` does: on `bytes`, on a type that contains `bytes`, and with an `equal` that branches on its operands.

Gas for `u64` elements in a full collection, with nothing found by `find` and `vec::contains`, the whole range for `fill` and `copy_part`, and N elements added to an empty collection by `append`:

| Function | N = 12 | N = 300 |
|---|---:|---:|
| `array::count` | 2,147 | 50,140 |
| `array::contains` | 2,521 | 57,604 |
| `array::find` | 2,214 | 49,644 |
| `array::fill` | 2,566 | 60,821 |
| `array::reverse` | 3,485 | 86,083 |
| `array::copy_part` | 4,532 | 111,316 |
| `vec::from_array` | 19,306 | 7,045,720 |
| `vec::length` | 3,327 | 71,877 |
| `vec::is_empty` | 1,104 | 15,297 |
| `vec::last` | 4,410 | 87,162 |
| `vec::contains` | 5,521 | 122,925 |
| `vec::append` | 25,314 | 7,162,105 |
| `slots::count_filled` | 2,983 | 71,672 |
| `slots::first_free` | 3,030 | 70,595 |
| `slots::all_filled` | 3,629 | 86,846 |

The cost grows with N times the size of an element. `length`, and with it `last`, `contains` and `append`, also calls `get` once for each bit of N, and each call copies the collection. `from_array` and `append` copy it once for each element that they add, so theirs grows with the square of N. On the `default` profile one frame has 1,024 stack words, which is room for about 1,000 `u64` elements in an array or a `Vec`, 510 in each argument of `append` and 511 slots of `Option<u64>`. In the default 64 MiB, the interpreter runs `from_array` for up to 372 of them. [`examples/unified/sign_up.mb`](../../examples/unified/sign_up.mb) uses all three modules for a sign-up sheet with twelve places.

**Options and results.** `option.mb` and `result.mb` work on the built-in `Option<T>` and `Result<T, E>`, for any `T` and `E`. The VM doesn't support an option or a result that holds a `bytes`; the interpreter does. No function rejects an input or traps.

- `option.mb` exports `is_some<T>(value: Option<T>) -> bool`, `is_none<T>(value: Option<T>) -> bool`, `unwrap_or<T>(value: Option<T>, fallback: T) -> T`, `or<T>(first: Option<T>, second: Option<T>) -> Option<T>` and `ok_or<T, E>(value: Option<T>, error: E) -> Result<T, E>`.
- `result.mb` exports `is_ok<T, E>(value: Result<T, E>) -> bool`, `is_err<T, E>(value: Result<T, E>) -> bool`, `unwrap_or<T, E>(value: Result<T, E>, fallback: T) -> T`, `ok<T, E>(value: Result<T, E>) -> Option<T>` and `err<T, E>(value: Result<T, E>) -> Option<E>`.

Each function branches on its first argument, so a secret one needs a release first. `fallback`, `second` and `error` may be secret, and make the result secret. Both arguments are evaluated, whichever is returned. The cost grows linearly with the size of `T` and `E`. With 4 and 256 bytes in `T` and two in `E`, `is_some`, `is_none`, `is_ok`, `is_err` and `err` take about 260 to 410 and 8,300 to 8,500 gas, `ok_or` of `None` and `ok` of an error about 850 and 45,000, and the others about 510 to 570 and 23,000 to 28,000. With 256 bytes in both, `ok_or` is the dearest with about 75,000. Large values that the caller still holds add to this. On the default profile `unwrap_or` and `or` take an array of about 500 bytes and the others one of about 1,000. A larger one is a compile error (V0004). [`examples/unified/booking.mb`](../../examples/unified/booking.mb) imports both modules.

**Persistent state.** `state/counter.mb`, `state/quota.mb` and `state/window.mb` compute the next value of a `state` field that the role keeps. None of them traps.

| Function | Result |
|---|---|
| `counter::next(last: UInt<B>) -> Option<UInt<B>>` | `last + 1`, `None` at the highest value |
| `counter::accept(last: UInt<B>, value: UInt<B>) -> Option<UInt<B>>` | `value` if `value > last`, otherwise `None` |
| `quota::take(used: UInt<B>, amount: UInt<B>, limit: UInt<B>) -> Option<UInt<B>>` | `used + amount`, `None` if that is above `limit`. The sum is exact, so it never wraps. |
| `window::empty() -> Window<W>` | A window that has accepted nothing. The expected type gives W. |
| `window::accept(window: Window<W>, value: u64) -> Result<Window<W>, ReplayError>` | The window with `value` accepted. `TooOld` if `value + W` is at most the highest accepted number, `Repeated` if it was accepted before. |

W is the width of an unsigned integer, so 8, 16, 32, 64, 128 or a multiple of 256, up to 4,096 on the default profile. Any other value is a compile error. No parameter takes a secret, because each function branches on all of them. `Window<W>` is opaque and has no `Codec`, so no message can hold it. Gas for one call:

| Function | B = 8 or W = 64 | B = 512 or W = 4,096 |
|---|---:|---:|
| `counter::next` | 303 | 1,626 |
| `counter::accept` | 237 | 1,020 |
| `quota::take` | 343 | 4,291 |
| `window::accept`, newest | 427 | 4,400 |
| `window::accept`, inside | 586 | 13,959 |
| `window::accept`, too old | 442 | 1,876 |

[`examples/unified/thermometer.mb`](../../examples/unified/thermometer.mb) refuses a reading with an old counter after a restart.

**Laws.** `unified/testing/laws.mb`, imported as `std/testing/laws.mb`, has one function for each law of the traits in `algebra.mb`. The [library API](../../docs/single-language/14d-library-api.md#stdtestinglawsmb) lists them with the exact equation, and says which parameters accept a secret. Each is pure and returns whether the law holds for the values given. None traps by itself, but an operation of the type can, such as a checked addition. A `true` says nothing about other values.

The cost is that of the operations of the type and of comparing the results. In gas, with building the operands included:

| Law | Small | Large |
|---|---:|---:|
| `equal_is_transitive` | 3,018 (`Vector<F, 4>`) | 125,103 (`Vector<F, 200>`) |
| `add_is_commutative` | 5,716 | 254,507 |
| `add_is_associative` | 10,276 | 465,140 |
| `neg_is_inverse` | 8,934 | 400,975 |
| `scale_is_associative` | 6,563 | 284,094 |
| `encoding_returns` | 22,600 | 1,067,682 |
| `equal_matches_encoding` | 15,729 | 723,310 |
| `mul_is_commutative` | 17,027 (`Residue<12>`) | 331,019 (`Residue<2^256>`) |
| `mul_is_associative` | 28,361 | 656,345 |
| `mul_distributes` | 36,397 | 978,373 |

`order_cancels` takes two additions for each bit of the scalar's storage, 1,188,009 gas for the generator of Ristretto255. The self-tests cover a field, a toy group with a pairing, an addition that breaks two laws and a decoder that isn't canonical. `crates/milkybar-cli/tests/unified/laws.rs` plants a mistake for every law and tests the types of this library.

**Messages and votes.** `protocol/transcript.mb` builds the bytes to hash or sign, `protocol/envelope.mb` says which session, sender and position a message claims, and `protocol/vote.mb` is a voting role built on both. They need no declared primitive and authenticate nobody.

| `std/protocol/transcript.mb` | Result | Accepts a secret as |
|---|---|---|
| `begin(label: bytes) -> bytes` | A transcript with the domain label as its first part | `label` |
| `add(transcript: bytes, part: bytes) -> bytes` | The transcript with one more part | both |
| `add_array(transcript: bytes, part: [u8; N]) -> bytes` | The same for an array | both |
| `add_integer(transcript: bytes, x: UInt<B>) -> bytes` | The same for the B / 8 big-endian bytes of `x` | both |

Each part is its length in four big-endian bytes, then its bytes. So two lists of parts give the same bytes only if they are the same list, with the label as the first part. The kind of a part isn't recorded: the `u16` 258 and the array `[1, 2]` are the same part. Empty labels and parts are legal, but use a label of your own for each purpose, or a digest made for one can serve for another. A part of 2^32 bytes or more traps. The length of a part is public, even if its bytes are secret.

| `std/protocol/envelope.mb` | Result | Accepts a secret as |
|---|---|---|
| `Header { session: [u8; 32], sequence: u64, sender: u64 }` | What a message claims about itself, 48 bytes | — |
| `Envelope<T> { header: Header, body: T }` | A header with a payload, for `send` and `on receive` | — |
| `check(header, session: [u8; 32], sender: u64, last: Option<u64>) -> Result<u64, Refusal>` | The sequence number, if the header names this session and this sender and its number follows `last`. `None` expects 0. Keep the result as the next `last`. | — |
| `add_header(statement: bytes, header: Header) -> bytes` | A transcript with three more parts: the session, the number and the sender | both |

`Refusal` names the first thing that is wrong, in this order: `OtherSession`, `OtherMember`, `Repeat` for a number up to `last`, `Skipped` for one that leaves a gap. `check` never traps, also at 2^64 - 1. Pass the sender index of the handler as `sender`. The header doesn't name the receiver or the kind of message. Add them to what you sign if they can vary.

| `std/protocol/vote.mb` | Result | Accepts a secret as |
|---|---|---|
| `role Voter<N, OPTIONS>(index me, peer host, peer group[N])` | One of N members who each cast one ballot for an option below `OPTIONS` | — |
| `session_of(topic: bytes, fresh: [u8; 32]) -> [u8; 32]` | The SHA-256 digest of a transcript of the label `milkybar/std/vote/session/1`, the topic and `fresh` | both |
| `outcome(ballots: [Option<u64>; N]) -> Result<u64, Undecided>` | The option with the most ballots. `Open` while a ballot is missing, `Tie` if two options lead. | — |

`Voter` has the public field `ballots`, one slot for each member. It imports `host.session`, so the role bound to `host` declares `public session: [u8; 32]`. A `u64` from `host` is the member's own choice, which goes to the whole group as an `Envelope<u64>`. The role rejects a ballot of another session, one that names another member than its source, a second ballot of a member, any sequence number but 0 and an option that doesn't exist. A rejection stops the run ([H9](../../docs/single-language/SPEC.md#delivery-policies)). Give each run fresh random bytes and each vote its own topic, or a ballot of one vote is good in another. The session belongs to the host, so two votes in one protocol need two host roles, each with its own topic.

What `Voter` doesn't do:

- **It doesn't authenticate a ballot.** The sender index is a claim, not an identity ([H10](../../docs/single-language/SPEC.md#which-participant-is-this)). Whoever can deliver an event as `Member[2]` votes for that member, and the genuine ballot is then the repeat. The session is public, so it's no password.
- **It doesn't make the members agree.** A send to a family is separate messages, not an agreed broadcast ([H12](../../docs/single-language/SPEC.md#sending-to-a-family)). A dishonest member can send two ballots, and two honest ones can accept different results.
- **It doesn't hide a ballot,** and the last to vote sees the others. [`commit_reveal.mb`](../../examples/unified/commit_reveal.mb) shows how to hide a value until all are fixed.

To authenticate a ballot, write a role of your own that signs it, as [H11](../../docs/single-language/SPEC.md#which-participant-is-this) shows. [`club_date.mb`](../../examples/unified/club_date.mb) and [`club_budget.mb`](../../examples/unified/club_budget.mb) are two protocols with this role.

Gas of one call on the VM, for a small and a large size in bytes, or in members for `outcome`:

| Call | Small | Large |
|---|---:|---:|
| `transcript::begin` | 3,942 (1) | 4,602 (480) |
| `transcript::add` | 4,305 (1) | 5,186 (480) |
| `transcript::add_array` | 5,517 (1) | 111,837 (480) |
| `transcript::add_integer` | 6,152 (1) | 23,511 (32) |
| `vote::session_of` | 117,481 (1) | 365,263 (480) |
| `vote::outcome` | 6,335 (3) | 447,801 (40) |
| `envelope::check` | 6,082 | |
| `envelope::add_header` | 33,896 | |

The cost of `outcome` grows with the square of N, the others linearly. On the `default` profile a part from an array has at most about 1,000 bytes, and a club at most about 500 members. A vote of N members takes N² dispatches, so 100 members need all of the default event limit.

How a failure is reported depends on the module. Most fallible operations outside `unified/` return a struct with an `ok` flag, verification and comparison functions return `bool`, `chacha20_poly1305::dec` and `mb_sealed::open` return empty bytes, and the unified modules return `Option` or `Result`. The `mbs_` adapters return fixed arrays and drop `ok`. Each file has standalone self-tests, which `milkybar test lib/lang/sha256.mb` runs on the VM. On the reference interpreter (`--interpreter`) some tests of the curve, signature and `prims.mb` files need [more than its default fuel](../../docs/single-language/12a-known-limitations.md#interpreter-budget). CI runs these two with higher ceilings:

```sh
milkybar test lib/lang/secp256k1.mb --interpreter --fuel 2000000000 --mem 268435456
milkybar test lib/lang/ed25519.mb --interpreter --fuel 2000000000 --mem 268435456
```

`scripts/check-lang-libs.sh [--public] [--tier-a] [--negative]` checks `keccak`, `secp256k1`, `ed25519`, `ristretto255` and both protocol adapters (the `mb_protocol` suites) against the conformance vectors (RFC 9496 appendix A included; the `mb_protocol` and `mb_protocol_secp256k1` vectors come from running the protocol runtime); `scripts/check-lang-signatures.py [--tier-b]` checks the signature libraries. `scripts/check-lower-libs.sh` runs every library through the bytecode compiler against the interpreter.

**Counters.** `counter.mb` holds the type `Counter` of a unified protocol (Y12 of the specification): `next(c)` adds one and rejects at 2^64 - 1, `be_bytes(c)` gives the eight big-endian bytes, and `item(c)` frames them for a hash. The compiler loads it, and a unified module outside the library cannot import it. No function traps, and their control flow does not depend on the count, except that `next` rejects at the maximum.

## Adding a module

No Rust file changes.

1. Write the source file in this directory or a subdirectory. A file that declares a `trait`, or imports one that does, goes into `unified/`. `milkybar test` takes such a file only by its import path, as in `milkybar test --library std/algebra.mb`, which runs the copy inside the binary, so rebuild it first. Give a local that starts from a byte literal the type of a buffer, if it is one: `let b: bytes = b"..";`. Mark what other files use `pub`, and import other library modules relative to the import path from step 2 (`"../sha256.mb"` from `std/collections/count.mb`).
2. Add a line to `manifest.txt`: the path programs import, the source file relative to this directory and the class.

   ```text
   std/collections/count.mb          collections/count.mb              public
   ```

   Both paths use `/`, end in `.mb` and contain no `.` or `..` segment. The class is `public`, `advanced` or `internal`, and the [library policy](../../docs/single-language/14b-library-reference.md#library-policy) says what each promises. If in doubt, choose the weaker one: a class can rise later, but not fall. The build fails, naming the line, if an import path is listed twice, a path leaves this directory, the source file does not exist, or the class is missing or unknown. Moving a file changes only the second column, so its imports keep working.
3. Document the module in this file: what it rejects and any resource limits. Add it to the class table of the [library reference](../../docs/single-language/14b-library-reference.md). If it is public or advanced, also give it a row in the evidence table there, with "none" for evidence that is missing.
4. Put `test` blocks in the source file, covering accepted and rejected inputs, and run them with `milkybar test lib/lang/FILE.mb`. `scripts/check-lower-libs.sh` takes every module from the manifest, compares the interpreter with the VM on its default profile, prints one row for each and fails if a module has no test or a test did not run to the end. It pins each test's gas in `test-gas-isa2.txt`; add the new lines with `MILKYBAR_BLESS=1`. `scripts/check-lang-libs.sh` fails on a secrecy diagnostic.
5. Format it with `milkybar fmt lib/lang/FILE.mb`. CI checks the layout of every module here and of `examples/unified`.
6. If the module is public, describe it in `api/` under its import path, as in [`api/collections/count.md`](api/collections/count.md). The file has a table `| Item | Meaning |` for types, fields, variants, constants and traits, a table `| Function | Result | Errors | Accepts a secret as |`, and one program. The program needs a test for every item. Its tests are named after the items that they show, separated by commas, as in `test "Rational::add, Rational::sub"`. Write a function of a type as `Type::name`. An operator such as `a + b` may stand next to it. Add a case for each function to `crates/milkybar-proto/tests/library_page.rs`, or to `mathematics.rs` beside it, which compare the last column with the checker.
7. Run `MILKYBAR_BLESS=1 cargo test -p milkybar-lang --test stdlib_manifest`. It writes the [library API](../../docs/single-language/14d-library-api.md), and fails if a public item has no entry or no example, a `.mb` file here is missing from the manifest or a module from a table of step 3. CI runs it without `MILKYBAR_BLESS`.

## Integer semantics

Integers are unsigned `u8` to `u256` and signed `i8` to `i256`, and above 256 bits [`UInt<B>` and `Int<B>`](../../crates/milkybar-lang/README.md#wide-integers); both operands of an operator except a shift have the same type. The interpreter and lowered bytecode agree on every row. The first table is for `uN` and `UInt<B>`, the second lists what differs for `iN` and `Int<B>`.

| Operation | Result |
|---|---|
| `+ - *` | Checked: a result outside `0..2^N` is a sticky `ArithmeticOverflow` trap (lowered: `TRAP` reason `6`), never a value; in a constant expression it is a compile error (L0420). Lowering skips the check where the bit-length bounds prove it cannot fire (WS16 §2.3, `crates/milkybar-lang/README.md`). |
| `+% -% *%` | Wraps modulo `2^N`, with the precedence of `+ - *`. A `+%` or `*%` that the bounds prove can never wrap is a warning (L0428). |
| `checked_add(a, b)`, `checked_sub`, `checked_mul` | `Checked<uN> { ok, v }`: `v` wraps modulo `2^N` and `ok` is false on overflow. Branch-free, never a trap. |
| `saturating_add(a, b)`, `saturating_sub`, `saturating_mul` | Clamps to `0` or `2^N - 1`. Branch-free, never a trap. |
| `/ %` | Truncating quotient and remainder. A zero divisor is a sticky `DivisionByZero` trap (lowered: `TRAP` reason `5`), never a value; a zero divisor in a constant expression is a compile error. Lowering skips the check for a nonzero constant divisor. |
| `<< >>` | Logical shifts; bits shifted past the width are lost. A constant amount at or above the width is a compile error; a computed one gives `0`. The amount may have any width. |
| `as` | Zero-extends to a wider type. To a narrower one it is checked: a value that does not fit is an `ArithmeticOverflow` trap (a compile error, L0421, in a constant). `(x & 0xFFu256) as u8` truncates; the bounds prove the mask, so the cast costs nothing beyond the `AND`. A `bool` casts to any width as `1` or `0`, with no bytecode (WS14 decision 12). |
| `a[i]` | A constant index outside a fixed-size array is a compile error; any other out-of-range index is a sticky `IndexOutOfBounds` trap. |

| Operation on `iN` | Result |
|---|---|
| literal | `-128i8` is one literal, so the minimum can be written. |
| `+ - *`, unary `-` | Checked against `-2^(N-1)..2^(N-1)`. `-x` traps for the minimum. The bounds never prove one, so a secret operand is an error (L0422). |
| `+% -% *%` | Wraps to the two's-complement value. |
| `/ %` | Truncates toward zero; the remainder has the sign of the dividend. The minimum divided by `-1` is an `ArithmeticOverflow` trap, its remainder is `0`. |
| `< <= > >=` | Orders the values, so `-1 < 0`. |
| `as` | Keeps the value or traps. A negative value fits no `uN`; `iN` to a wider `iM` always fits. |
| `<< >> & \| ^ ~`, `checked_*`, `saturating_*`, `select` | Not defined. A shift amount, an index and an array length are unsigned too. |
