# milkybar-vm

The `vm-isa-1` reference VM: a deterministic, gas-metered 256-bit stack machine
with no precompiles, under gas schedule `mb-vm-gas-v1`. Artifacts are decoded
and statically checked by `verify`, the only way to obtain an executable
`VerifiedArtifact`. Any trap or limit exhaustion is `UNKNOWN`; `REVERT` is the
only normal rejection. An `Observer` sees every step, branch, memory access,
call and dynamic gas charge without changing the outcome. The crate has no
dependencies.

`vm-isa-2` is implemented through milestone M3b below: the verifier accepts
`(isa_version, gas_schedule_id)` pairs `(1, 1)` and `(2, 2)` only; `XOP`
(`0xC0`) stays `InvalidOpcode` in version 1; in version 2 it runs the 256-bit
field ops `F_ADD` to `F_SQRT` (`src/precompile/`),
and any other `(op, mode)` is `InvalidPrecompile`. `mb-vm-gas-v2` equals
`mb-vm-gas-v1` except `MULMOD` (52 gas instead of 8) and adds the precompile
prices of section 6. `crates/milkybar-precompile-oracle` checks the ops
against `crypto-bigint`. `lib/lang/prims.mb` and `milkybar lower --isa 2`
(`crates/milkybar-lower/README.md`, "Target ISA") make them callable from the
language.
`crates/milkybar-proto/tests/isa_stability.rs` runs every library test block
and example session under both versions and requires identical outcomes,
outputs and `TraceDigest`, and gas that differs only by the `MULMOD` repricing
(a sample by default, everything with `--ignored`).

## Design: general cryptographic precompiles (`vm-isa-2`)

Status: approved by the owner on 2026-12-18 (plan workstream WS11, decision
D6; section 12 lists the decisions). Implementation follows the milestones
in section 11.

The owner decided on 2026-12-18 that the VM gets precompiles for field and
group operations, and that they must be general: parameterised by modulus and
curve shape, never by scheme. There is no ECDSA, EdDSA, Schnorr, Ristretto or
protocol-role instruction. Those stay in `lib/lang`, built from the primitives
below, and `lib/lang` keeps its pure-bytecode paths for `vm-isa-1` targets.

### 1. Measurements

`scripts/profile-crypto-gas.sh` runs one honest session of
`examples/schnorr.mb` and `examples/diffie_hellman.mb` (compiled roles, seeded
draws) and every `test` block of the `lib/lang` suites (bundled as
`scripts/check-lower-libs.sh` does) on `vm-isa-1` at `origin/main` 93a2c272.
An observer charges the gas between consecutive `Step` events to the
function that executed the earlier instruction and attributes it to the
innermost classified `lib/lang` function on the call stack (`mulmod`,
`mont_mul`, `fe_mul`, `smul`, the wide reductions: field mul; `addmod`,
`submod`, `borrow_mask`, `fadd`, `fsub`, `fneg`: field add; `powmod`, `finv`,
`fsqrt`, `rist_sqrt_ratio`: inv/pow/sqrt; `eadd`, `edbl`, `ppadd`, `ppdbl`:
point ops; `emul`, `pmul`: scalar multiplication; encode, decode, equality and
curve checks; SHA-2 and Keccak; anything else).

Share of gas by the innermost classified function, so "scalar mult" is only
the ladder's own glue and "field mul" includes the multiplications inside
point operations:

| Workload | Gas | Field mul/sqr | Field add/sub | Field inv/pow/sqrt | Point add/dbl | Scalar mult | Enc/dec/eq | Hash | Other |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Schnorr Prover | 79,746,913 | 91.9% | 3.6% | 0.2% | 1.0% | 1.1% | 0.0% | 0.0% | 2.1% |
| Schnorr Verifier | 79,706,983 | 92.0% | 3.6% | 0.2% | 1.0% | 1.1% | 0.0% | 0.0% | 2.0% |
| DiffieHellman Alice | 85,907,396 | 92.1% | 3.5% | 0.2% | 0.9% | 1.0% | 0.0% | 0.6% | 1.6% |
| DiffieHellman Bob | 85,907,080 | 92.1% | 3.5% | 0.2% | 0.9% | 1.0% | 0.0% | 0.6% | 1.6% |
| DiffieHellman global verify | 293,976 | 0.0% | 0.0% | 0.0% | 0.2% | 0.0% | 0.0% | 0.0% | 99.8% |
| `ed25519.mb` tests | 587,959,879 | 91.6% | 6.5% | 0.2% | 0.9% | 0.7% | 0.1% | 0.0% | 0.0% |
| `ristretto255.mb` tests | 42,601,922 | 96.9% | 1.8% | 1.1% | 0.0% | 0.0% | 0.2% | 0.0% | 0.1% |
| Ed25519 signature bundle | 413,659,272 | 93.1% | 3.8% | 0.1% | 1.1% | 1.2% | 0.0% | 0.6% | 0.1% |
| `secp256k1.mb` tests | 477,091,366 | 88.9% | 9.2% | 0.2% | 0.9% | 0.7% | 0.0% | 0.0% | 0.1% |
| ECDSA bundle | 494,388,347 | 91.3% | 4.1% | 0.3% | 1.0% | 0.7% | 0.0% | 2.6% | 0.1% |
| BIP-340 bundle | 508,684,620 | 92.4% | 4.3% | 0.2% | 1.0% | 0.8% | 0.0% | 1.2% | 0.1% |
| ECDH bundle | 99,646,658 | 93.2% | 4.4% | 0.2% | 1.1% | 0.8% | 0.0% | 0.0% | 0.3% |
| `sha256.mb` / `sha512.mb` / `keccak.mb` tests | 6.5M / 6.3M / 7.2M | | | | | | | 99.1% / 98.9% / 97.7% | |

The same runs by the outermost classified function, which is what a
precompile at that level would replace: scalar multiplication is 82.6% of the
Schnorr Prover and Verifier and 76.7% of each Diffie-Hellman role; point
encoding and decoding (Ristretto, dominated by one square-root
exponentiation each) are 15.1% and 21.1%; hashing is 0.6% of a
Diffie-Hellman role and at most 2.6% of any suite; everything else is at most
2.1%. In the curve suites scalar multiplication is 55% to 94%
(`ristretto255.mb` has none).

Per call (inclusive gas): a field multiplication costs 11,353, two
`mont_mul` of 5,461; an addition (`addmod`) 260; `edbl` 94,041; `eadd`
106,689; `ppdbl` 106,717; `ppadd` 167,842; `emul` 32,952,956 and `pmul`
46,741,866, both for every scalar (both are constant time); `powmod`
(inversion, square root) 5.6M to 5.8M; one SHA-256 block 215,712; one SHA-512
block 285,155; one Keccak-f[1600] 929,798. `lib/lang` has no separate
squaring: from the code, 37% of the multiplications in `emul` and about half
of those in `powmod` are squarings.

Wall clock, from a one-off benchmark that the calibration harness of section
6 will replace (Apple M5 Pro, one core, measured under a load average of
about 40 on 18 cores, so absolute times are pessimistic): `vm-isa-1` bytecode
runs at 0.32 gas/ns on `emul`, `fe_mul`, `fe_inv`, `eadd` and `edbl` alike, so
a Schnorr session (159M gas) takes about 0.5 s. For comparison:

| Operation | Time |
|---|---:|
| `U256::mulmod` (the body of `MULMOD`, 8 gas) | 108 ns |
| `U256::addmod` (`ADDMOD`, 8 gas) | 23.5 ns |
| Generic 4x64-limb CIOS Montgomery multiplication, any odd modulus | 17.4 ns |
| Generic masked modular addition | 5.0 ns |
| Projected generic `edbl` / `eadd` (8M+6A / 9M+8A) | 169 / 196 ns |
| Projected generic constant-time 4-bit-window scalar mult | 59 µs |
| curve25519-dalek constant-time variable-base scalar mult | 18.1 µs |
| curve25519-dalek MSM, constant time, n = 2 / 16 / 64 | 26 / 126 / 473 µs |
| curve25519-dalek MSM, variable time, n = 2 / 16 / 64 | 17 / 75 / 251 µs |
| curve25519-dalek Ristretto compress / decompress | 2.5 / 2.4 µs |
| `sha2` SHA-256 of 64 bytes / SHA-512 of 128 bytes | 240 / 320 ns |

Two findings matter for the decisions below. First, `vm-isa-1` already has
`ADDMOD` and `MULMOD` (512-bit intermediate, 8 gas), but the language has no
intrinsic for them, so `lib/lang` spends about 11,000 gas per field
multiplication on limb arithmetic. Exposing them (scenario S0 below) needs no
ISA change and already removes 94% of the gas. Second, `MULMOD` is priced at
0.074 gas/ns, 4.3 times below the bytecode average, and its division is
variable time on the host (`divrem` in `u256.rs` branches on operand lengths).

### 2. ISA encoding and versioning

An artifact declares its ISA in the existing header: `isa_version` (bytes
4..6) and `gas_schedule_id` (bytes 8..12). The verifier accepts exactly the
pairs (1, 1) and (2, 2); anything else is `BadIsaVersion` or
`UnknownGasSchedule`. `Profile::validate` accepts schedule ids 1 and 2, and an
artifact verifies only under a profile with its own schedule id, so every
existing profile record, manifest and certificate is unchanged.

`vm-isa-2` is `vm-isa-1` plus one opcode:

```text
XOP  0xC0  op:u8  mode:u8          length 3
mode = width | shape << 2          bits 4..7 must be zero
width: 0 = 256 bits, 1 = 384, 2 = 512, 3 reserved
shape: 0 = field, 1 = short Weierstrass, 2 = twisted Edwards, 3 reserved
```

The verifier looks `(op, mode)` up in a static table that gives the stack
effect, the static gas and which widths and shapes the op accepts; an unknown
pair is `InvalidPrecompile { pc, op, mode }`. The stack effect is fixed per
entry, so the existing height analysis, `declared_max_stack` and join checks
cover `XOP` unchanged. One prefix opcode keeps the 255 other free bytes free,
makes the table the single source of truth for verification, execution and gas,
and lets a `vm-isa-1` artifact stay byte-identical in behaviour: in a version
1 artifact `0xC0` is still `InvalidOpcode`, the version 1 table and
`mb-vm-gas-v1` are untouched. `mb-vm-gas-v2` repeats every version 1 cost
except `MULMOD`, which it reprices (decision 6), and adds the `XOP` rows. A
differential test runs the existing programs under both versions and requires
identical outcomes, outputs and `TraceDigest`, and gas that differs only by the
`MULMOD` repricing.

### 3. Operand model

Operands live in frame memory; the stack carries byte offsets. Every op pops
its offsets, reads all inputs before writing (so outputs may alias inputs),
writes its result at `dst` and pushes one status word: 1 for success or
true, 0 for failure or false. `EC_EQ` and `EC_ON_CURVE` have no output and
pop no `dst`: the status is the answer, 0 also for an invalid operand. A
point operand is the offset of its 3 or 4 consecutive coordinate slots, a
curve descriptor the offset of its 3 slots, and an output point is written
the same way at `dst`. Hash ops have no failure and push nothing.
Memory is expanded and charged as for `MCOPY`.

- **Element slot:** `32 * ceil(w / 256)` bytes, big-endian, so a 256-bit
  element is one `MLOAD`-able word. A 384-bit element fills a 64-byte slot
  whose top 128 bits must be zero.
- **Field descriptor `F`:** one slot, the modulus `m`. Valid when `m` is odd,
  `m >= 3` and `m < 2^w`. Primality is not checked; every op is defined for
  any valid `m`, but the field and group guarantees hold only for a prime
  `m` (see the note on composite moduli in section 4). `F_SQRT` also takes
  a quadratic non-residue `z` as an operand; `lib/lang` keeps `z` as a
  constant next to each modulus it takes square roots in.
- **Curve descriptor `C`:** three slots `[p, a, b]` for short Weierstrass
  `y^2 = x^3 + ax + b`, or `[p, a, d]` for twisted Edwards
  `ax^2 + y^2 = 1 + dx^2y^2`; the shape is in `mode`, not in memory. Constants
  are operands, not names: there is no curve registry. Every op that needs a
  valid descriptor validates it on every call, and its price includes that
  validation (section 6); the VM keeps no record of validated descriptors.
- **Points:** projective. Weierstrass `[X, Y, Z]` (homogeneous, identity
  `(0:1:0)`); Edwards extended `[X, Y, Z, T]` with `XY = ZT` (identity
  `(0:1:1:0)`).
- **Scalars and exponents:** one slot read as an integer below `2^w`, any
  value; no reduction modulo a group order, which the VM does not know.
- **Representation:** canonical (`0 <= v < m`) at the boundary. Montgomery
  form, limb layout and caching of `-m^-1 mod 2^64` and `R^2 mod m` are
  internal and never observable.
- **Widths:** 256 is required and is the only width `lib/lang` uses. 384 and
  512 are reserved in `mode` and specified identically, but are implemented
  only when a use case and an oracle exist (decision 4).

Error behaviour is deterministic and never a trap: any invalid operand (a
non-canonical element, an invalid descriptor, an off-curve point for an op
that checks curve membership, a non-invertible element, a non-residue) gives
status 0 and an all-zero result at `dst`. The lowering turns status 0 into the
`ok == false` that `lib/lang`'s `FRes`/`ERes`/`PRes` already carry, so an
`assert` on it is the usual tagged `REVERT`. Only the generic failures (out of
gas, memory limit, stack) trap, as for any instruction.

### 4. The primitive set

Each row names what it replaces in today's measurements.

| `op` | Name | Stack (top first) | Semantics | Replaces |
|---|---|---|---|---|
| 0x01 | `F_ADD` | dst a b F | `a + b mod m` | `addmod`, `fadd` (1.8% to 9.2% innermost) |
| 0x02 | `F_SUB` | dst a b F | `a - b mod m` | `submod`, `fsub` |
| 0x03 | `F_NEG` | dst a F | `-a mod m` | `fneg`, `sneg` |
| 0x04 | `F_MUL` | dst a b F | `a * b mod m` | `mulmod`, `fe_mul`, `smul` (89% to 97% innermost) |
| 0x05 | `F_SQR` | dst a F | `a^2 mod m` | the squarings among them |
| 0x06 | `F_INV` | dst a F | `a^-1` if `gcd(a, m) = 1`, else status 0 | `finv`, `sinv`, `fe_inv` |
| 0x07 | `F_POW` | dst a e F | `a^e mod m`, `0^0 = 1` | `powmod` |
| 0x08 | `F_SQRT` | dst a z F | the even root `r` with `r^2 = a`; status 0 if none is found or `z^((m-1)/2) != m - 1` | `fsqrt`, the core of `rist_sqrt_ratio` |
| 0x10 | `EC_ADD` | dst P Q C | pinned complete addition formula | `eadd`, `ppadd` |
| 0x11 | `EC_DBL` | dst P C | pinned doubling formula | `edbl`, `ppdbl` |
| 0x12 | `EC_NEG` | dst P C | `-P` | `eneg`, `pneg` |
| 0x13 | `EC_EQ` | P Q C | 1 iff equal as group elements (cross-multiplied) | `epoint_eq`, `point_eq` |
| 0x14 | `EC_ON_CURVE` | P C | 1 iff canonical, on the curve, `Z != 0` (Edwards) and `XY = ZT` | `on_curve` |
| 0x15 | `EC_TO_AFFINE` | dst P C | normalised `Z = 1`, `T = XY`; identity as above | the inversions in `pmul`, `padd`, `encode` |
| 0x20 | `EC_SMUL` | dst k P C | `k * P` for any 256-bit `k`, constant time, normalised | `emul`, `pmul` (55% to 94% outermost) |
| 0x21 | `EC_SMUL_VT` | dst k P C | same result, variable time | `emul_vartime` |
| 0x22 | `EC_MSM` | dst ks Ps n C | `sum k_i * P_i`, constant time, normalised | `s*G - c*X` in verification, batch checks |
| 0x23 | `EC_MSM_VT` | dst ks Ps n C | same result, variable time | public-scalar verification |
| 0x30 | `SHA256_BLOCK` | st blk | FIPS 180-4 compression, state updated in place | `sha256_compress_words` |
| 0x31 | `SHA512_BLOCK` | st blk | FIPS 180-4 compression | `sha512_compress_words` |
| 0x32 | `KECCAK_F1600` | st | FIPS 202 permutation of a 200-byte state | `keccak_f` |

Field ops accept `shape = 0`; curve ops accept shapes 1 and 2; hash ops ignore
`width` and `shape`, which must be zero.

A hash op pops the offset of its state `st`, then that of its block `blk`
(none for `KECCAK_F1600`), and overwrites `st`. Each state word, block word
or lane fills one slot: 8 + 16 slots for SHA-256 (big-endian 32-bit words),
8 + 16 for SHA-512 (64-bit words), and 25 lanes `x + 5y` for Keccak, each the
little-endian load of its 8 state bytes. Only the low 32 or 64 bits of a slot
are read; the outputs are written with the rest zero. This is the layout of a
`lib/lang` `[u32; N]` or `[u64; N]` array, so the libraries pass their arrays
unchanged.

Notes on the semantics:

- `F_INV` is defined for any odd modulus, so it is specified by `gcd`, not by
  Fermat's little theorem; a constant-time safegcd (Bernstein-Yang) meets it.
  `F_SQRT` first checks Euler's criterion on the caller's `z`
  (`z^((m-1)/2) = m - 1`, else status 0), then computes a candidate with
  constant-time Tonelli-Shanks using `z` (its loop count depends only on the
  public 2-adicity `s` of `m - 1`), and returns status 1 only if `r^2 = a`.
  For a prime modulus that is exactly "a is a square". The caller supplies
  `z` because no search for one has a useful bound: a crafted prime can make
  the first few dozen small primes residues. The closed forms for `s <= 2`
  (secp256k1's `p`, `2^255 - 19`, the Ed25519 order) may serve as a fast path
  only if their result is bit-identical; they are charged the general price.
  The even root is the one Ed25519, Ristretto and BIP-340 normalise to;
  callers negate when they need the other.
- `EC_ADD`, `EC_DBL` and `EC_NEG` have **formula semantics**: the output is
  the projective triple or quadruple the pinned formula computes
  (Renes-Costello-Batina 2016, algorithms 1 and 3, for Weierstrass;
  `add-2008-hwcd`/`dbl-2008-hwcd` with general `a` for Edwards). Pinning
  them makes every backend bit-exact without an inversion per addition. They
  check canonical coordinates and a valid modulus, not curve membership, so
  garbage in gives deterministic garbage out. `lib/lang`'s `eadd` (the
  `a = -1` variant) and `ppadd` (algorithm 7, for `a = 0`) produce different
  projective representatives, so differential tests compare these results
  after `EC_TO_AFFINE`.
- The group ops (`EC_EQ`, `EC_ON_CURVE`, `EC_TO_AFFINE`, `EC_SMUL*`,
  `EC_MSM*`) have **group semantics** and validate the whole descriptor:
  Weierstrass `4a^3 + 27b^2 != 0`; Edwards `a != 0`, `d != 0`, `a != d`, `a`
  a square and `d` a non-square, the condition under which the unified
  formulas are complete. Each group op repeats this validation on every
  call and pays for it in its static price (section 6). Their inputs must
  pass `EC_ON_CURVE` or the status is 0. They return the group-law result for every valid input, including
  the exceptional cases the pinned formulas have on Weierstrass curves of
  even order, which the implementation handles with a constant-time
  fallback. Their outputs are normalised (`Z = 1`), so the result does not
  depend on the ladder, window or MSM algorithm, and a fast path for a known
  curve (section 8) gives the identical bytes.
- **Composite moduli:** the guarantees above (`F_SQRT` deciding squares,
  complete formulas, the group law) are stated for a prime `m` only. For a
  composite `m` every op stays deterministic, computes the same pinned
  formulas and algorithms, and never traps, but its result carries no
  field or group-law guarantee: an Edwards descriptor such as `[55, 0, 5]`
  can pass validation without describing a group. The VM does not test
  primality, which would add about 8,000 gas to every group op; the caller
  is responsible for the modulus. `lib/lang` descriptors are constants, and
  its own tests check that each modulus is prime (M3 for fields, M4 for
  curves).
- `EC_MSM` reads `n` scalars and `n` points from two arrays; `n` is a stack
  operand (a value, popped after the arrays' offsets and before the
  descriptor's) between 1 and 256 and the gas grows with it. Any other `n`
  gives status 0 and a zero result, reads neither array and costs one
  term's price, like any other invalid operand; one invalid point among the
  terms does the same.

Deliberately left out:

- **Scheme-shaped ops** (sign, verify, `s*G == R + c*X`, ECDH, Ristretto
  encode/decode, hash-to-scalar): the owner's requirement. Each is a few
  general ops in `lib/lang`; Ristretto `sqrt_ratio` is `F_INV`, `F_MUL` and
  `F_SQRT`.
- **Fixed-base tables and a generator op:** a fixed-base comb is a `lib/lang`
  optimisation (WS12) over `EC_ADD`, or simply `EC_SMUL` on the generator; a
  table in VM state would add state to a stateless ISA.
- **Pairings, extension fields, hash-to-curve (RFC 9380), Montgomery-form
  X25519 ladders, Elligator:** no workload measures them. Hash-to-curve is
  built from `F_SQRT`, `F_INV` and the hash ops; the rest can be added later
  as further `op` codes without a new opcode byte.
- **Field `F_EQ`, `F_IS_ZERO`, conversions:** `EQ` and `ISZERO` on the words
  already do this at 256 bits.
- **Full hash functions:** only the compression functions and the
  permutation are precompiles. Padding, length encoding, HMAC and the sponge
  stay in `lib/lang`, so SHA-224, SHA-384, SHA3, SHAKE and Keccak-256 all
  reuse them. Hashing is 0% to 3% of today's gas, but once scalar
  multiplication is a precompile it is 77% of what remains in the ECDSA
  bundle and 21% in a Diffie-Hellman role (section 9), so the hash ops are
  worth having, in a late milestone (M7).

### 5. Constant-time contract

There are two levels.

1. **VM level (every op, mandatory, deterministic test):** gas, control flow
   and memory accesses are functions of the opcode, `mode`, `n` and the public
   modulus only, never of an element, scalar or exponent. Every op emits a
   new `Event::Precompile { pc, op, mode, gas, digest }` plus `MemRead` and
   `MemWrite` events for its operand ranges (offsets are public by
   construction). The event has a new tag, so `vm-isa-1` trace digests do
   not change. For constant-time ops `digest` is 0. For `EC_SMUL_VT` and
   `EC_MSM_VT` it is a 64-bit hash of the scalars (the first 8 bytes of
   SHA-256 over the `n` 32-byte big-endian scalars, read before the event is
   emitted); `milkybar lower ct` adds
   the event to its control-flow channel and so reports a leak exactly when a
   secret reaches a variable-time op, which keeps WS3's checker sound
   without seeing inside the op.
2. **Host level (every op except `*_VT`):** the Rust implementation runs in
   time independent of secret operands: no secret-dependent branch, table
   index or early exit, masked selection for the window lookup, fixed
   iteration counts (all `w` bits of a scalar or exponent), constant-time
   inversion and square root. This matters because the WS6b session host runs
   roles with real secrets. Both levels hold for composite moduli too: the
   code path never depends on whether `m` is prime. `MULMOD` already fails it, which is one reason not
   to stop at scenario S0.

Tests: (a) a property test per op runs random secret operands under a fixed
public descriptor and requires identical gas and event streams; (b)
`milkybar lower ct --secret-arg k` on the `lib/lang` callers (`emul`,
signing, ECDH) at `vm-isa-2` observes no leak, and the same command flags a
secret scalar passed to `EC_SMUL_VT`; (c) a dudect-style harness (Welch
t-test, fixed versus random secret class, at least 10^6 samples per op,
fail at |t| > 4.5) runs on demand and in a non-gating CI job, since timing on
shared runners is noisy; (d) review: precompile code uses mask-based
selection only, and the PR template asks for it.

No dudect harness (c) exists yet. The constant-time evidence today is (a), a
gas and event property test for every op, `EC_SMUL` and `EC_MSM` included,
over edge and random secrets, and (b), `lower ct` on the library callers.
Neither measures host time, so the host level rests on (d) until the
harness lands.

### 6. Gas model

Gas is static per `(op, mode)` except for `EC_MSM*` (linear in `n`) and
`F_SQRT` (depends on the public 2-adicity `s`), whose dynamic part is charged
with a `DynamicGas` event. With `l = w / 64` limbs (4, 6, 8) and `c = l / 4`:

| Op | Gas at 256 bits | Scaling |
|---|---:|---|
| `F_ADD`, `F_SUB`, `F_NEG` | 8 | `2l` |
| `F_MUL`, `F_SQR` | 39 | `l^2` |
| `F_POW`, `F_INV` | 2,900 | `2,900 c^3` |
| `F_SQRT` | 6,000 + 16 s^2 | `6,000 c^3 + l^2 s^2` |
| `EC_ADD` / `EC_DBL` (Edwards) | 144 / 136 | `c^2` |
| `EC_ADD` / `EC_DBL` (Weierstrass) | 200 / 200 | `c^2` |
| `EC_NEG` | 16 | `c^2` |
| `EC_EQ` / `EC_ON_CURVE` (Edwards) | 5,778 / 5,778 | `c^3` |
| `EC_EQ` / `EC_ON_CURVE` (Weierstrass) | 228 / 228 | `c^2` |
| `EC_TO_AFFINE` (Edwards / Weierstrass) | 8,550 / 3,000 | `c^3` |
| `EC_SMUL` (Edwards / Weierstrass) | 25,750 / 45,300 | `c^3` |
| `EC_SMUL_VT` (Edwards / Weierstrass) | 24,050 / 40,900 | `c^3` |
| `EC_MSM` | `EC_SMUL + 5,600 (n - 1)` (Edwards), `+ 16,600 (n - 1)` (Weierstrass) | `c^3` |
| `EC_MSM_VT` | `EC_SMUL_VT + 4,200 (n - 1)` / `+ 12,200 (n - 1)` | `c^3` |
| `SHA256_BLOCK` / `SHA512_BLOCK` / `KECCAK_F1600` | 120 / 150 / 150 | none |

Multiplication is quadratic in limbs; anything that walks all `w` bits of an
exponent or scalar is cubic. `F_MUL` and `F_SQR` cost 39, not the 16 first
estimated, because each call works for an arbitrary modulus and so computes
`2^512 mod m` for its Montgomery form: about 80 ns measured at M2, against
4 ns for `F_ADD`. `F_POW` measured 5.9 µs, so the exponentiations cost
2,900 rather than 2,800. `F_SQRT` pays two exponentiations (Euler's
criterion on `z` and the Tonelli-Shanks start) and its loop: 12 µs for
`2^255 - 19`. The curve formulas measured at M4 cost more than first
estimated, for the same reason: each call computes `R^2 mod m` for its
descriptor, then runs about 12 (Edwards) or 17 (Weierstrass) Montgomery
products at 13 ns: `EC_ADD` 293 and 410 ns, `EC_DBL` 270 and 400 ns, so
144/136 and 200/200 instead of 96/80 and 128/104. Weierstrass `EC_EQ`
(458 ns, both points checked on the curve) takes `128 + V`; `EC_NEG` (10 ns),
`EC_ON_CURVE` and `EC_TO_AFFINE` are within their first estimates. These
times already include one saving: only the descriptor's constants enter
Montgomery form. A raw coordinate `x` is the Montgomery form of `x R^-1`, the
pinned formulas are homogeneous of degree 4 in the coordinates, so their raw
outputs are `R^-3` times the true ones and one product by `R^4` per output
restores them; the curve equation and `EC_EQ` compare homogeneous sides and
need no conversion, and `EC_NEG` none at all. Converting every coordinate in
and out cost about 60 ns more per `EC_ADD`.

Milestone M5 measured the scalar multiplications (validation included,
worst-case public scalar): `EC_SMUL` 53.4 µs on Edwards and 94.4 µs on Weierstrass,
`EC_SMUL_VT` 49.6 and 85.1 µs, against `F_MUL` at 75 ns in the same runs. Each
price is `V` plus the rest of `ceil(1.5 k t)`, rounded up to 100: 20,000 and
45,200 for `EC_SMUL`, 18,200 and 40,800 for `EC_SMUL_VT`. Edwards comes in
below the first estimate and Weierstrass above it. `EC_SMUL` works in
Montgomery form throughout: 256 doublings and 64 additions from a 16-entry
table chosen by a masked scan, then one inversion to normalise.
`EC_SMUL_VT` uses a width-5 NAF over 8 odd multiples, about 43 additions,
skips zero digits and indexes the table directly. The doublings dominate,
so it saves only about 8%. A Weierstrass addition inside them costs about 25
products, not 12: algorithm 1 is complete only on curves of odd order. When
`P - Q` has order 2 it returns `(0 : 0 : 0)`, so every addition also
computes the chord sum (`add-1998-cmo-2`) and selects it by mask. An
exhaustive check over every non-singular curve with `p <= 29` confirmed that
these are the only failures and that the fallback is right in every one.

M6 gave both ops `n` terms (`EC_MSM`, `EC_MSM_VT`), with `EC_SMUL` as the
one-term case of the same code. `EC_MSM` is Straus: one 16-entry table per
term, the 256 doublings shared, and each window adds every term's masked
choice. `EC_MSM_VT` is Straus over width-5 NAFs; Pippenger, which the plan
(section 8) named for it, would beat it only above about 30 terms, which no
`lib/lang` workload has. Measured at M6 (validation included, worst of three
runs on an idle machine; `EC_MSM_VT` with a non-zero NAF digit every 5 bits):

| terms | `EC_MSM` Edwards | Weierstrass | `EC_MSM_VT` Edwards | Weierstrass |
|---:|---:|---:|---:|---:|
| 1 | 53.5 µs | 93.9 µs | 49.9 µs | 84.9 µs |
| 2 | 64.6 | 127.5 | 58.4 | 110.0 |
| 16 | 224.2 | 596.7 | 176.7 | 462.5 |
| 64 | 776.3 | 2,251.2 | 582.9 | 1,666.2 |
| 256 | 2,963.1 | 8,913.0 | 2,232.5 | 6,521.9 |

The time is linear in `n`, so the price is the one-term price plus a
per-term price, the largest `(ceil(1.5 k t(n)) - base) / (n - 1)` over the
measured `n`, rounded up to 100: 5,600 and 16,600 for `EC_MSM`, 4,200 and
12,200 for `EC_MSM_VT`. Each term is validated (its point on the curve) and
then costs its table and 64 or about 43 additions, not doublings, so an
Edwards term costs about a fifth of a whole `EC_SMUL`. Because the
one-term price now prices the shared code, the Edwards `EC_SMUL` and
`EC_SMUL_VT` measured 53.5 and 49.9 µs and went up to 25,750 and 24,050; no
price went down. The static price is the one-term price, and the VM charges
`(n - 1)` per-term prices as `DynamicGas` once `n` is known, before running
the op.

M7 measured the hash ops (worst of three runs on an idle machine):
`SHA256_BLOCK` 145 ns, `SHA512_BLOCK` 287 ns and `KECCAK_F1600` 143 ns, which
need 70, 138 and 69 gas, within the first estimates of 120, 150 and 150, so
those stay. The code is straight-line: rounds, schedule and lane order are
fixed, so the time and the events depend only on the op. The VM's own
SHA-256 (for `TraceDigest`) and `SHA256_BLOCK` share one compression.

Descriptor validation is metered per call, never amortised. Each group op's
price is its own work plus the worst-case validation cost `V` for its shape:
`V = 5,650` for Edwards (two Euler-criterion exponentiations, for `a` square
and `d` non-square, plus the comparisons) and `V = 100` for Weierstrass (the
discriminant, about five multiplications). So `EC_EQ` is `128 + V`,
`EC_ON_CURVE` `128 + V`, `EC_TO_AFFINE` `2,900 + V`, and `V` is part of the
`EC_SMUL*` and `EC_MSM*` base prices. `EC_ADD`, `EC_DBL` and `EC_NEG` have
formula semantics and check only canonical inputs and an odd modulus, which
their price covers. No sequence of ops can make the host validate more than
it is charged for.

The alternative was a separate `EC_DESC_CHECK` op that validates once and
leaves a handle the later ops require. This design does not use it. A flag
in frame memory can be forged, so the handle would have to be new VM state:
a table of validated descriptors that lives across `CALL` frames, enters the
trace and the observer events, and that the verifier or the runtime must
check before every group op. Per-call validation keeps every op a pure
function of its operands, and the verifier stays a per-instruction table
lookup. It costs little: the ops that validate run a few times per role, the
hot ops (`EC_ADD`, `EC_DBL`, the field ops) do not validate, and validation
is 22% of an Edwards `EC_SMUL` (5,650 of 25,750). The projections in section 9 replace
none of `EC_EQ`, `EC_ON_CURVE` or `EC_TO_AFFINE`, so they do not change.

Calibration: `gas = ceil(1.5 * k * t)`, where `k` is the `vm-isa-1` bytecode
throughput in gas per ns (0.32 here, the median over the lowered `lib/lang`
suites) and `t` is the worst-case time of the op on the slowest permitted
backend (the generic one), with worst-case public parameters (all-ones
exponent, maximal `s`). The numbers above come from the measurements in
section 1 on a loaded machine and are placeholders until a calibration run on
an idle reference machine. A calibration harness in the precompile test crate
re-measures `k` and every `t`; a non-gating CI job fails if any op's gas falls
below `k * t`, which would let a program buy wall time below the bytecode
rate. `mb-vm-gas-v2` is frozen once published; changing a value needs schedule
3. Schedule 2 reprices `MULMOD` for version 2 artifacts (decision 6).

### 7. Verifier rules

In addition to every `vm-isa-1` rule, for a version 2 artifact:

- `isa_version = 2` requires `gas_schedule_id = 2` and the reverse.
- `XOP` has length 3; `(op, mode)` must be in the table and its reserved
  `mode` bits zero, else `InvalidPrecompile`.
- The table's `(needs, pushes)` feed the existing stack-height analysis; an
  op's offsets are ordinary words, so no type system is needed for them.
- Widths not yet implemented (384, 512 until decision 4) are rejected
  statically, so an artifact never depends on an unimplemented path.
- Operand values (offsets, `n`, descriptor contents) are runtime data: memory
  bounds and expansion are checked as for `MCOPY`, an `n` outside 1 to 256 is
  status 0, and descriptor validity is the status rules of section 3. A
  descriptor is validated by each op that uses it (section 6), so there is no
  validated-descriptor state and no data-flow check for the verifier. While
  the group catalog is closed (D11), the lowering emits descriptors only from
  `lib/lang` constants.
- The verifier does not check that a modulus is prime, statically or at run
  time; a composite modulus is defined behaviour without a group guarantee
  (section 4).

### 8. Implementation plan and backend

The precompiles live in `crates/milkybar-vm/src/precompile/` (`field.rs`,
`curve.rs`, `msm.rs`, `hash.rs`, `table.rs`), behind the opcode table. Three
backend options were considered; the owner chose A (decision 1):

- **A. In-tree, zero dependencies (recommended).** Const-generic limb arrays
  (`[u64; 4 | 6 | 8]`), CIOS Montgomery, constant-time safegcd inversion and
  fixed-window exponentiation, the pinned formulas, a 4-bit fixed-window
  ladder with a masked table scan (as `lib/lang` `emul` does today), Straus
  with masked table scans for constant-time MSM and Pippenger for the
  variable-time one (bucket indices depend on the scalars), and the hash
  compressions (the crate already has SHA-256 for `TraceDigest`). About 2,000
  to 2,500 lines plus tests. Keeps the no-new-dependency rule. Projected
  59 µs per 256-bit scalar multiplication, about 1/1,700 of the bytecode's
  wall time.
- **B. `crypto-bigint` for the bignum layer.** RustCrypto's constant-time
  `Uint`, Montgomery form, inversion and exponentiation, with our curve and
  MSM code on top. Removes the riskiest 800 lines and reuses audited code, but
  adds `crypto-bigint` and `subtle` to `milkybar-vm`, which needs an
  exception to the rule.
- **C. Known-curve fast paths behind the general interface.**
  curve25519-dalek (already a workspace dependency through `milkybar-core`)
  and k256 (new), selected when the descriptor equals a known curve byte for
  byte. Because group ops return normalised results the bytes are identical,
  and gas is the same as the generic path (priced for it), so the fast path
  only buys wall time: about 3.3 times for Ed25519 scalar multiplication. It
  adds two dependencies and a second path to test, so it is worth it only if
  the session host shows precompile time dominating. After S2 the remaining
  1.7M gas of protocol glue per Schnorr role (byte packing such as
  `from_le32`) takes longer than its two scalar multiplications, so not now.

Recommendation: A, with dalek and k256 used only as test oracles in a
separate test crate, so `milkybar-vm` keeps an empty `[dependencies]`.

Language and lowering, which own the selection by target ISA:

- `lib/lang/prims.mb` defines one function per op over 256-bit values
  (`prim_fmul(m, a, b) -> FRes`, `prim_te_smul(c, k, p) -> ERes`, ...). Each
  body is the pure-bytecode reference with exactly the precompile's
  semantics, including the status and normalisation rules. The interpreter
  runs the bodies, so it remains the semantic oracle.
- `milkybar lower --isa 1|2` (default 1 until the owner switches it). At
  `--isa 2` a call to a `prim_*` function lowers to the operand stores plus
  `XOP`; at `--isa 1` it lowers the body. A front-end constant
  `target_isa()`, folded by the lowering and settable in the interpreter's
  options, lets `ed25519.mb` and `secp256k1.mb` keep today's specialised
  bytecode on `vm-isa-1` and call the primitives on `vm-isa-2`.
  `milkybar compile` gains the same flag, and the manifest records the ISA.
- WS3 and WS7 keep running code under test as pure bytecode by compiling at
  `--isa 1`, as D6 requires; the observer events above cover `--isa 2` runs.

### 9. Expected gains

Projected by `scripts/profile-crypto-gas.sh` from the same runs: each call of a
replaced `lib/lang` function costs the op's gas plus 12 to 50 gas of operand
traffic instead of its measured inclusive gas, and everything else is
unchanged. S0 needs no new ISA: `mulmod` 28 and `addmod`/`submod` 20 through
`MULMOD`/`ADDMOD` intrinsics. S1 adds `F_POW`/`F_INV`/`F_SQRT` (2,812). S2
adds the curve ops (`eadd` 120, `edbl` 104, `ppadd` 152, `ppdbl` 128, the
affine `padd` and `pdbl` 3,050 with their inversion) and scalar
multiplication (`emul` 36,050, `pmul` 40,050, `emul_vartime` 27,050).
S3 adds the hash ops (144 per SHA-256 block, 174 per SHA-512 block or
Keccak-f). These columns keep 28 for a field multiplication and 2,812 for
an exponentiation, inversion or square root; with `F_MUL` at 39 and `F_SQRT` at 6,000 plus `16 s^2`
(section 6), each remaining field multiplication costs 31 more, each
exponentiation or inversion 100 more and each square root about 3,250 more,
which these projections, not re-run, leave out.

| Workload | Today | S0 | S1 | S2 | S3 |
|---|---:|---:|---:|---:|---:|
| Schnorr Prover | 79,746,913 | 4,823,035 (17x) | 4,672,669 (17x) | 1,834,327 (43x) | 1,834,327 (43x) |
| Schnorr Verifier | 79,706,983 | 4,691,070 (17x) | 4,540,704 (18x) | 1,698,906 (47x) | 1,698,906 (47x) |
| DiffieHellman Alice | 85,907,396 | 5,075,848 (17x) | 4,850,299 (18x) | 2,011,957 (43x) | 1,580,821 (54x) |
| DiffieHellman Bob | 85,907,080 | 5,075,745 (17x) | 4,850,196 (18x) | 2,011,854 (43x) | 1,580,718 (54x) |
| `ed25519.mb` tests | 587,959,879 | 35,590,115 (17x) | 33,877,034 (17x) | 17,084,775 (34x) | 17,084,775 (34x) |
| `ristretto255.mb` tests | 42,601,922 | 683,840 (62x) | 157,559 (270x) | 154,103 (276x) | 154,103 (276x) |
| Ed25519 signature bundle | 413,659,272 | 20,046,348 (21x) | 19,444,308 (21x) | 3,826,515 (108x) | 2,116,629 (195x) |
| `secp256k1.mb` tests | 477,091,366 | 37,700,246 (13x) | 36,356,072 (13x) | 22,372,797 (21x) | 22,372,797 (21x) |
| ECDSA bundle | 494,388,347 | 30,860,551 (16x) | 29,386,747 (17x) | 13,656,355 (36x) | 3,093,523 (160x) |
| BIP-340 bundle | 508,684,620 | 25,725,048 (20x) | 24,525,768 (21x) | 7,048,167 (72x) | 2,090,103 (243x) |
| ECDH bundle | 99,646,658 | 4,137,458 (24x) | 3,912,677 (25x) | 418,259 (238x) | 418,259 (238x) |
| SHA-256 / SHA-512 / Keccak tests | 6.5M / 6.3M / 7.2M | unchanged | unchanged | unchanged | 1.3M / 1.8M / 0.65M |

A Schnorr session goes from 159M gas (about 0.5 s) to 3.5M (about 11 ms of
bytecode); a Diffie-Hellman session from 172M to 3.5M. What remains in a role
is protocol glue, mostly packing state and wire bytes, which a lowering
improvement rather than a precompile addresses. The `ed25519.mb` and
`secp256k1.mb` suites keep more because their tests deliberately exercise the
reference and Montgomery bytecode paths. S0 alone gives 17x on the roles
without an ISA change, but keeps the variable-time, underpriced `MULMOD`, and
leaves `F_SQRT`, scalar multiplication and hashing in bytecode; S2 is where
the roles' cost stops being cryptography.

### 10. Test plan

- **Unit and vector tests** per op in `milkybar-vm`: pinned vectors for each
  width implemented and each shape, including the edge cases below.
- **Differential against `lib/lang`:** every `lib/lang` suite and both example
  protocols compiled at `--isa 1` and `--isa 2` must agree on results, `ok`
  flags, encodings and rejection tags, and the interpreter running the
  `prims.mb` bodies is a third arm. Random inputs from a seeded generator
  (10,000 per op) plus pinned ones.
- **Differential against dalek and k256** (Ed25519, Ristretto255, secp256k1)
  at the affine and encoding level, for every group op, random and pinned.
- **Invalid inputs**, each with the exact status and zeroed output required:
  `m = 0`, `m = 1`, even `m`, `m >= 2^w`; elements `= m` and `= 2^w - 1`;
  `F_INV(0)` and a non-unit modulo a composite `m`; a non-residue for
  `F_SQRT`, and a `z` that is a residue; singular Weierstrass and incomplete Edwards descriptors; points
  off the curve, with `Z = 0` (Edwards), with `XY != ZT`, and with
  non-canonical coordinates; Ed25519 small-order and mixed-order points;
  scalars 0, 1, `order - 1`, `order`, `order + 1` and `2^w - 1`; `n = 0` and
  `n = 257` for MSM; aliased `dst`.
- **Conformance:** Wycheproof, BIP-340, RFC 8032, RFC 9496 and the Keccak/SHA
  vectors (`scripts/check-conformance.sh`, `scripts/check-lang-libs.sh`) pass
  at `--isa 2`.
- **ISA stability:** every `lib/lang` test, example session and README
  bundle, run under `vm-isa-1` and under `vm-isa-2`, gives identical outcomes,
  outputs and trace digests, with gas differing only by the `MULMOD` delta of
  schedule 2; the examples, held-out set and corpus gates pass unchanged;
  verifier rejection tests for every new reason.
- **Constant time:** section 5.
- **Gas:** a table test pins every schedule entry; the calibration job of
  section 6.

### 11. Milestones

Each is one small PR from `main`.

1. **M0, this PR:** design and measurement script.
2. **M1, versioning skeleton:** `isa_version`/`gas_schedule_id` pairs,
   `mb-vm-gas-v2` equal to v1 except `MULMOD` (decision 6), `XOP` decoding
   with an empty table and `InvalidPrecompile`, the `vm-isa-1`/`vm-isa-2`
   differential stability test. No ops, and so no `Event::Precompile` yet.
3. **M2, field ops at 256 bits:** `F_ADD` to `F_SQRT`, `Event::Precompile`,
   unit, invalid-input and constant-time tests, calibration harness. Split
   in three: M2a adds `F_ADD` to `F_SQR` and the machinery, M2b `F_INV` and
   `F_POW`, M2c `F_SQRT`.
4. **M3, language and lowering:** `prims.mb` field bodies, `--isa` in
   `milkybar lower` and `milkybar compile`, `target_isa()`, the three-way
   differential; a test that every field modulus `lib/lang` passes as a
   descriptor is prime. M3b, a separate PR, switches the `ed25519.mb` and
   `secp256k1.mb` field and scalar ops at isa 2 (`--isa 1` bytecode
   unchanged). Measured at isa 2: the curve suites cost 5.6x (ECDSA) to 12x (ECDH)
   less gas, one honest session 3.3x (Schnorr prover) to 6.6x (verifier) less.
5. **M4, curve ops:** `EC_ADD` to `EC_TO_AFFINE` for both shapes, with the
   dalek/k256 oracle crate; the primality test extends to curve descriptors.
   M4b, a separate PR, adds the `prims.mb` curve bodies and switches the
   projective `eadd`, `edbl`, `eneg`, `ppadd`, `ppmadd` and `ppdbl` at isa 2.
   Measured at isa 2 against M3b: a doubling costs 593 gas (Edwards, was
   3,007) and 575 (secp256k1, was 3,730); the ECDH suite 2.8x less, the
   Ed25519 signature suite 1.5x, a Schnorr verifier session 1.3x. The
   libraries keep their own equality, curve checks and affine conversions,
   because the group ops pay the descriptor validation `V` on every call.
6. **M5, scalar multiplication:** `EC_SMUL`, `EC_SMUL_VT` for both shapes,
   with the oracle cross-check and a test that `EC_SMUL` gas and events do
   not depend on its operands. M5b, a separate PR, switches `emul`,
   `emul_base`, `pmul` and `pmul_base` to `EC_SMUL` and the public-scalar
   multiplications to `EC_SMUL_VT` at isa 2 (Ristretto goes through
   `emul`), and `lower ct` reads the `*_VT` digest. Measured at isa 2 against
   M4b: an `emul` costs 26,137 gas (was 767,852) and a `pmul` 46,186 (was
   599,907); the ECDH suite 5.0x less, the Ed25519 signature suite 2.3x, a
   Schnorr session 1.7x to 1.8x. `lower ct` shows no leak on Ed25519, ECDSA
   and BIP-340 signing, ECDH, `emul` and `pmul`. No dudect harness exists
   yet (section 5).
7. **M6, MSM:** `EC_MSM`, `EC_MSM_VT` for both shapes, 1 to 256 terms, with
   the oracle cross-check against dalek's and k256's multi-scalar arithmetic
   and the gas and event property test for `EC_MSM`. M6b, a separate PR,
   lowers `EC_MSM*` prims (arrays of scalars and points) and makes
   `emul_double_vartime` and `pmul_double_vartime` one two-term `EC_MSM_VT`
   at isa 2. Measured at isa 2 against M6a: the ECDSA and BIP-340 suites
   99,690 gas less each, the Ed25519 signature suite 40,402 less. No
   `lib/lang` verifier batches signatures, and the protocol sessions
   multiply through the generic `mbg_mul`, so they are unchanged.
8. **M7, hash ops:** `SHA256_BLOCK`, `SHA512_BLOCK` and `KECCAK_F1600`,
   checked in the oracle crate against the FIPS 180-4 and FIPS 202 known
   answers (hashed through the ops), every message length to 300 bytes and
   longer ones against the `sha2` and `sha3` crates, and random states and
   blocks against their raw compressions; a property test shows gas and
   events are the same for every input. M7b names the `lib/lang`
   compressions as prims (`prim_sha256_block`, `prim_sha512_block`,
   `prim_keccak_f1600`), so each is one `XOP` at isa 2 and unchanged at
   isa 1. Measured at isa 2 against M6b: the SHA-256, SHA-512 and Keccak
   suites 6.50M, 6.34M and 7.16M to 1.32M, 1.78M and 0.65M; ECDSA 14.86M to
   4.28M, BIP-340 6.98M to 2.01M, the Ed25519 signature suite 3.97M to
   2.26M, and each Diffie-Hellman role 2.02M to 1.59M (its key derivation
   hashes with SHA-256). The Schnorr roles hash nothing and are unchanged.
   Wire bytes are identical on both ISAs, so the v1 protocol hash holds.
9. **M8, calibration:** final gas values from an idle reference machine,
   schedule frozen, then the owner decides when `--isa 2` becomes the default.
10. **Later, by decision:** 384 and 512 bits, fast paths.

### 12. Decisions (2026-12-18)

The owner approved every recommendation:

1. **Backend:** A, in-tree with zero dependencies. dalek and k256 are used
   only as oracles, in a separate test crate.
2. **No `MULMOD` stopgap:** the roles go straight to `vm-isa-2`.
3. **Error model:** every invalid operand gives status 0 and a zeroed
   output; no op traps on its data.
4. **Widths:** 256 bits only. 384 and 512 stay reserved in `mode`.
5. **Hash ops:** in scope, at M7.
6. **`MULMOD`:** repriced in schedule 2 only; version 1 artifacts keep 8 gas.
7. **Language binding:** `prims.mb` reference bodies, `--isa 1|2` and
   `target_isa()`.
8. **Default ISA:** `--isa 2` becomes the default once the full differential
   and constant-time suites pass.

Later decisions, during M2:

9. **Composite moduli:** the guarantees hold for prime moduli only; the
   caller is responsible for the modulus (section 4).
10. **`F_SQRT` non-residue:** the caller passes `z` and the VM checks it
    (`dst a z F`, section 4).
11. **Pricing floor:** no op ships priced below `ceil(1.5 k t)` for its own
    measured time, even before calibration; `F_MUL` and `F_SQR` are 39
    (section 6).
