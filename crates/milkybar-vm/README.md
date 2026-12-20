# milkybar-vm

The `vm-isa-2` stack VM: a deterministic, gas-metered 256-bit stack machine
under gas schedule `mb-vm-gas-v2`. Artifacts are decoded and statically checked
by `verify`, the only way to obtain an executable `VerifiedArtifact`.
`verify` accepts `vm-isa-2` (gas schedule 2) only; `XOP` (`0xC0`) runs the
256-bit field, curve, scalar-multiplication, MSM, and hash precompiles
(`src/precompile/`), and any other `(op, mode)` is `InvalidPrecompile`.
Any trap or limit exhaustion is `UNKNOWN`; `REVERT` is the only normal
rejection. An `Observer` sees every step, branch, memory access, call,
precompile, and dynamic gas charge without changing the outcome. The crate has
no dependencies.

`crates/milkybar-precompile-oracle` checks the precompile ops against
reference crates (`crypto-bigint`, `dalek`, `k256`, `sha2`, `sha3`).
`lib/lang/prims.mb` and `milkybar lower`
(`crates/milkybar-lower/README.md`, "Target ISA") make them callable from the
language. `crates/milkybar-proto/tests/body_hash.rs` checks position-independent
function hash stability across artifacts.

## Design: general cryptographic precompiles (`vm-isa-2`)

The VM provides general precompiles parameterised by modulus and curve shape,
never by scheme. There is no ECDSA, EdDSA, Schnorr, Ristretto, or
protocol-role instruction; those stay in `lib/lang`, built from the primitives
below.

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

**Revised in place (rework M2a, 2026-12-19).** A version 2 container sets
header `flags` bit 0 (the position-independent format), so a version 2
artifact from before the revision fails with `BadFlags(0)`. Header bytes
20..24 are `import_count`, and function-table bytes 12..16 are `imports`
(u16), `fflags` (u8) and a reserved byte; `fflags` defines no bits
(`UnknownFuncFlags`) and the reserved byte is zero (`NonZeroReservedEntry`).
`JUMP`/`JUMPI` immediates count from the current function's `entry_pc`: the
target is `entry_pc + offset`, and an offset at or past the function's end is
`JumpOutOfFunction`.

**Import tables (rework M2b).** An import section of `4 * import_count`
bytes sits between the function table and the code: per function, in table
order, `imports` big-endian u32 global function indices. The table's
`imports` must sum to `import_count` (`ImportCountMismatch`), and every
entry names a function (`ImportOutOfRange`). `CALL k` calls entry `k` of the
caller's list (`CallIndexOutOfRange` past its end); the verifier resolves it
once and execution reads the resolved index (`Isa::call_target`). Each list
is canonical, so a body has exactly one encoding: no duplicates, every entry
called, and first uses in code order in increasing `k`
(`ImportNotCanonical`). A function may import itself, so direct recursion is
allowed, bounded by `CallDepth`, gas and memory; a cycle through two or more
functions is `CallCycle`. The assembler builds each list in first-use order,
so `FuncAsm::call` still takes a global index.

`VerifiedArtifact::function_hash(i)` is computed last, from verified code,
callees first with self-imports ignored:

```text
H(f) = SHA-256("milkybar.vm.fn/1\0" || be16(2) || be32(2)
    || be16(nargs) || be16(nrets) || u8(fflags) || be32(declared_max_stack)
    || be16(0)                                  (labels: reserved, empty)
    || be32(n) || code[entry_pc .. region_end]
    || be16(imports) || per slot: 0x00 (the function itself) | 0x01 || H(callee))
```

`0x02` (a recursive group) is reserved and never written. `entry_pc`, global
indices and everything outside the region and its callees are excluded, so a
function hashes the same in every artifact, and a changed callee changes
every caller's hash. The `milkybar-proto` manifest records it per function
as `body_sha256`. Encodings, gas and `Event` pcs (still absolute; `Call`
carries the resolved global index) are unchanged (`tests/pic.rs`). Version 1
is unchanged and has no function hash.

**Rejections end the execution (rework M3).** A `REVERT` in any frame ends
the execution with `Outcome::Revert { output, gas_used, origin }`, where
`origin` (`RevertOrigin { function, offset }`) is the reverting function's
global index and the `REVERT`'s pc relative to its `entry_pc`. No frame
returns, so no `Event::Ret` follows, and the version 1 nested-revert stack and
memory checks do not apply; the top-level `REVERT`'s memory check does.
`CALL` pushes no success word: its stack effect is `nargs` in, `nrets` out,
and `RET` pushes exactly `nrets` (`Isa::call_status_words`, which the
verifier, `vm.rs` and symvm's `step.rs` share). Prices are unchanged. In
version 1 a callee's `REVERT` still returns zero results and status 0, and
`origin` names the top-level `REVERT`.

**Buffers and `CSELECT` (rework M4a).** `fflags` defines bit 0, `MARGS`, and
bit 1, `MRETS` (`FuncMeta::MARGS`, `FuncMeta::MRETS`); any other bit is
`UnknownFuncFlags`, and `fflags` enters the function hash. A `CALL` of a
`MARGS` function pops `len` (top), then `offset`, then the `nargs` words,
and copies the caller's `mem[offset, offset + len)` into the new frame's
argument buffer, expanding the caller's memory over a range past its end, as
`RETURN` does. A `RET` of an `MRETS` function needs height `nrets + 2`, pops
`len` and `offset`, copies the callee's `mem[offset, offset + len)` into the
caller's return data and pushes the `nrets` words. An empty buffer reads no
memory, so its offset is unused. Three opcodes join version 2 only:

```text
CSELECT      0x0C  len 1  (3, 1)  gas 3   c a b -> c != 0 ? a : b, c on top
ARGDATASIZE  0x36  len 1  (0, 1)  gas 2   the argument buffer's length
ARGDATACOPY  0x37  len 1  (3, 0)  gas 3 + 3 * words(len) + memory expansion
```

`ARGDATASIZE` and `ARGDATACOPY` are `RETURNDATASIZE` and `RETURNDATACOPY` on
the argument buffer; a read past it is the trap `ArgdataOutOfBounds`. The
argument buffer counts toward live memory as return data does. A buffer
copy costs `3 * words(len)` plus the copying frame's memory expansion, one
`DynamicGas` charge at the `CALL` or `RET`, after every limit check and
followed by a `MemRead` of the source range in the copying frame. `CSELECT`
runs `U256::cselect`, a masked select with no branch on any operand
(section 5), so its gas and events never depend on its operands. Since
rework M4b the lowering passes every internal `bytes` argument and result
through these buffers (`milkybar-lower` README); it emits no `CSELECT` yet.
Version 1 has none of them, and every other price is unchanged.

**Body stability (rework M5).** Two tests hold R11 checks 1 and 3 on the
rework's result. `milkybar-proto`'s `tests/body_hash.rs` lowers every
`lib/lang` and `examples/lang` test block, every bundle and every protocol
under `examples/` that generates (with its secp256k1 twin) at version 2, and
requires one `function_hash` per library function, keyed by its defining
file and name. Only `mb_protocol.mb`, which reads the group's constants, is
keyed by the group module as well. `milkybar-symvm`'s `pin` module pins the
hash of every intrinsic row, and `pin::bind` is the binding check of R7: the
VM's hash, the manifest's `body_sha256` and the pin must agree.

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
   code path never depends on whether `m` is prime.

The `vm-isa-1` word ops follow the host level too, with stated exceptions
(WS14 decision 13, `src/u256.rs`). `ADDMOD`, `MULMOD`, `LT`, `GT`, `SLT`,
`SGT`, `SHL`, `SHR`, `SAR`, `ROL` and `ROR` run in time independent of their
operand values, bar two public-input checks: a shift amount of 256 or more,
and an `ADDMOD`/`MULMOD` modulus of zero, so the modulus must be public (as
every library modulus is). Comparisons go by borrow, shifts by masked limb
selection, and `ADDMOD`/`MULMOD` by a fixed-shape Knuth division with masked
corrections. `DIV`, `SDIV`, `MOD` and `SMOD` are **variable-time on the host
and for public operands only**: they keep the early-exit Knuth division, whose
time depends on the operand lengths, and a secret operand leaks through host
time. WS14 decision 3 makes both operands of `/` and `%` secret sinks:
since WS14 M5, `milkybar lang check`, `lower` and `compile` reject a `secret`
value reaching them (L0404). That covers values the source marks `secret`
(every `lib/lang` entry secret is); `lower ct` (VM traces) does not see host
time.

Tier H (`crates/milkybar-lang/README.md` §6; 10^5 samples per class, fixed
versus random secret, |t| > 4.5 fails; `ADDMOD`/`MULMOD` as `key op key mod
m` with a public `m`): **2 of 4 runs clean on a heavily loaded machine; the
failures are attributed to noise but not proven.** Timing stays advisory: the
Tier H job (`.github/workflows/tier-h.yml`, WS14 T2) reruns it on CI runners,
nightly and on demand (`gh workflow run tier-h.yml`), not on PRs, and each report carries a
random-versus-random null case per op as its own false-positive baseline.

The gating evidence for `ADDMOD`/`MULMOD` is `scripts/check-ct-asm.sh` (CI job
`ct-asm`, not a required check). It disassembles `U256::addmod`, `U256::mulmod` and the
`u256` functions they call out of line in the x86-64 release binary, confirms
the interpreter calls those copies, and fails on any conditional jump other
than the `n == 0` test and loop-counter branches, on any `div`/`idiv` or
`__udivti3`/`__umodti3` call, and on any other call. It passes: LLVM had
lowered the `r + (d & lt_mask(q0, r))` correction in `div_2by1`, inlined into
both functions, to `cmp; jb`, a branch on values derived from the secret
dividend, and the mask now passes through `black_box` at that use site, so the
correction stays `sbb; and; add`. **Timing does not yet confirm the claim:**
after the fix, three Tier H runs at 10^6 samples (2026-12-19) still flag
`MULMOD` at |t| 18.8, 32.7 and 24.0 (51.9 before) and `ADDMOD` at 3.4, 7.5 and
5.9 (10.0 before), with nulls at most 2.3 and the `*`, `^` controls clean in two
of the three. The remaining difference (about 0.3 ns of 380 ns, the fixed class
faster) is not a branch the check can see, and its source is open.

`U256::cselect` (`CSELECT`, rework M4a) is checked by the same script, more
strictly: it must be called out of line (it is `#[inline(never)]`), and it
and anything it calls may contain no conditional jump and no `cmov` at all.
Its mask passes through `black_box`. `tests/u256_ct.rs` checks it against a
branching select, and `tests/observer.rs` that gas and the event trace do
not depend on the condition. The x86-64 assembly at M4a is SSE2 masks
(`pcmpeqd`, `movmskps`, `sbb`, `pand`/`pandn`/`por`) with no branch.

**Scope (owner, 2026-12-19).** The VM is for analysis only for now: it runs
test secrets, not live keys. The host claim is therefore limited to no
secret-dependent branch in `ADDMOD`/`MULMOD` on x86-64, as `ct-asm` checks; host
timing is not claimed. Constant time stays the aim: the open timing work
resumes after the close-out workstreams, and before the VM holds live keys.

| Run | Load | `<` | `>>` | `*`, `^` (controls) | `ADDMOD` | `MULMOD` | `/`, `%` (must leak) |
|---|---|---|---|---|---|---|---|
| 1 | 9.5 | -0.6 | 0.2 | -1.5, -0.9 | 0.3 | -2.2 | -228, -103 |
| 2 | 16 | -0.4 | -0.5 | -0.7, 0.9 | **-11.8** | **-8.3** | -236, -187 |
| 3 | 34 | -0.9 | -0.9 | -1.4, -2.3 | -0.8 | -2.0 | -144, -135 |
| 4 | 34 | **-6.4** | 0.1 | 2.1, 2.0 | **-4.8** | **-5.5** | -271, -291 |

The failing differences are 0.1 to 0.2 ns of about 200 ns, the controls drift
the same way, and the `addmod`/`mulmod` aarch64 code has no data-dependent
branch.
`EXP` is variable-time in the exponent, whose byte length gas already prices.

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
| `F_MUL`, `F_SQR` | 56 | `l^2` |
| `F_POW`, `F_INV` | 3,300 | `3,300 c^3` |
| `F_SQRT` | 6,600 + 16 s^2 | `6,600 c^3 + l^2 s^2` |
| `EC_ADD` / `EC_DBL` (Edwards) | 184 / 168 | `c^2` |
| `EC_ADD` / `EC_DBL` (Weierstrass) | 256 / 240 | `c^2` |
| `EC_NEG` | 8 | `c^2` |
| `EC_EQ` / `EC_ON_CURVE` (Edwards) | 6,816 / 6,688 | `c^3` |
| `EC_EQ` / `EC_ON_CURVE` (Weierstrass) | 316 / 188 | `c^2` |
| `EC_TO_AFFINE` (Edwards / Weierstrass) | 8,800 / 2,300 | `c^3` |
| `EC_SMUL` (Edwards / Weierstrass) | 33,400 / 57,800 | `c^3` |
| `EC_SMUL_VT` (Edwards / Weierstrass) | 31,300 / 52,100 | `c^3` |
| `EC_MSM` | `EC_SMUL + 7,200 (n - 1)` (Edwards), `+ 20,700 (n - 1)` (Weierstrass) | `c^3` |
| `EC_MSM_VT` | `EC_SMUL_VT + 5,400 (n - 1)` / `+ 15,500 (n - 1)` | `c^3` |
| `SHA256_BLOCK` / `SHA512_BLOCK` / `KECCAK_F1600` | 96 / 216 / 112 | none |

These are the M8 calibrated values; schedule 2 is frozen at them. The
paragraphs below record how the earlier milestones arrived at their
provisional prices.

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
`V = 6,600` for Edwards (two Euler-criterion exponentiations, for `a` square
and `d` non-square, plus the comparisons) and `V = 100` for Weierstrass (the
discriminant, about five multiplications). So `EC_EQ` is `216 + V`,
`EC_ON_CURVE` `88 + V`, `EC_TO_AFFINE` `2,200 + V`, and `V` is part of the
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
is 20% of an Edwards `EC_SMUL` (6,600 of 33,400). The projections in section 9 replace
none of `EC_EQ`, `EC_ON_CURVE` or `EC_TO_AFFINE`, so they do not change.

Calibration: `gas = ceil(1.5 * k * t)`, where `k` is the `vm-isa-1` bytecode
throughput in gas per ns (the median over lowered `lib/lang` workloads:
`emul`, Ed25519 `fe_inv`, `pmul`, secp256k1 `fe_mul`, `sha256_msg` and
`keccak_256`) and `t` is the worst-case time of the op with worst-case public
parameters (all-ones exponent, the largest 2-adicity tried, a dense or
all-ones scalar, 256 terms). `scripts/calibrate-precompiles.sh` runs the
harness in `crates/milkybar-precompile-oracle/tests/calibration.rs`: before
each run it waits for the one-minute load average to fall below 1, keeps
each case's worst time over the runs and the largest `k`, prints
`ceil(1.5 k t)` beside every price with the constants derived from them, and
fails if any price is below its `ceil(1.5 k t)`. It runs locally, not in CI:
shared runners swing `k` by about 30% between runs, too much to flag drift. Each constant is rounded up to a
multiple of 8 below 1,000 gas and of 100 above. `V` for Weierstrass stays
100 (a discriminant); the Edwards `V` is what Edwards `EC_ON_CURVE` costs
beyond the shared `G_EC_ON_CURVE`. `F_SQRT` keeps `16 s^2`, above the
measured slope (about 4 s^2 gas) at every `s` up to 255.

**M8 calibration** (Apple M5 Pro, macOS, one core, 2026-12-19). Prices come
from two sessions on this machine, every run at a one-minute load average
below 1. The first (05:39 UTC) ran 5 runs and set the prices. The second
(07:01 UTC) verified them. Its later runs waited on the load: an unrelated
system process held a core for over 30 minutes, and the harness then kept
its report only at the end, so 2 runs were kept. Those 2 runs put four
Edwards `EC_SMUL` / `EC_SMUL_VT` cases 1 to 2% above their prices, so the
prices are the derivation over both sessions together (7 runs,
`--prior`), which raised only the Edwards `EC_SMUL` and `EC_SMUL_VT` bases,
by 600 each; the harness now prints a full report after every run. `k` was
0.397 to 0.409 gas/ns (0.4089 is used), well above the 0.32 measured under
load in section 1, so most prices rose: a precompile must not run faster
per gas than the bytecode it replaces.

Runs (session 1, then session 2):

```text
run 1: load 0.95 after 750 s, k = 0.4049 gas/ns (emul 0.405, ed25519 fe_inv 0.379, pmul 0.381, secp256k1 fe_mul 0.380, sha256_msg 0.476, keccak_256 0.490)
run 2: load 0.80 after 15 s, k = 0.4089 gas/ns (emul 0.409, ed25519 fe_inv 0.382, pmul 0.384, secp256k1 fe_mul 0.381, sha256_msg 0.481, keccak_256 0.484)
run 3: load 0.92 after 525 s, k = 0.4036 gas/ns (emul 0.404, ed25519 fe_inv 0.386, pmul 0.386, secp256k1 fe_mul 0.387, sha256_msg 0.480, keccak_256 0.495)
run 4: load 0.92 after 0 s, k = 0.4057 gas/ns (emul 0.406, ed25519 fe_inv 0.378, pmul 0.383, secp256k1 fe_mul 0.382, sha256_msg 0.472, keccak_256 0.486)
run 5: load 0.93 after 30 s, k = 0.4038 gas/ns (emul 0.404, ed25519 fe_inv 0.377, pmul 0.383, secp256k1 fe_mul 0.382, sha256_msg 0.472, keccak_256 0.489)
run 1: load 0.96 after 585 s, k = 0.3973 gas/ns (emul 0.397, ed25519 fe_inv 0.377, pmul 0.381, secp256k1 fe_mul 0.381, sha256_msg 0.476, keccak_256 0.491)
run 2: load 0.96 after 0 s, k = 0.4073 gas/ns (emul 0.407, ed25519 fe_inv 0.384, pmul 0.387, secp256k1 fe_mul 0.388, sha256_msg 0.481, keccak_256 0.498)
```

<details><summary>Every case: worst time over both sessions, `ceil(1.5 k t)` at k = 0.4089, and the frozen price</summary>

| op | shape | n | input | worst ns | `ceil(1.5 k t)` | price |
|---|---|---:|---|---:|---:|---:|
| `F_ADD` |  | 1 | 2^255-19 | 6 | 4 | 8 |
| `F_SUB` |  | 1 | 2^255-19 | 6 | 4 | 8 |
| `F_MUL` |  | 1 | 2^255-19 | 79 | 49 | 56 |
| `F_NEG` |  | 1 | 2^255-19 | 6 | 4 | 8 |
| `F_SQR` |  | 1 | 2^255-19 | 78 | 48 | 56 |
| `F_INV` |  | 1 | 2^255-19 | 3282 | 2014 | 3300 |
| `F_POW` |  | 1 | 2^255-19 | 5314 | 3260 | 3300 |
| `F_ADD` |  | 1 | secp256k1 p | 6 | 4 | 8 |
| `F_SUB` |  | 1 | secp256k1 p | 6 | 4 | 8 |
| `F_MUL` |  | 1 | secp256k1 p | 78 | 48 | 56 |
| `F_NEG` |  | 1 | secp256k1 p | 7 | 5 | 8 |
| `F_SQR` |  | 1 | secp256k1 p | 79 | 49 | 56 |
| `F_INV` |  | 1 | secp256k1 p | 3352 | 2056 | 3300 |
| `F_POW` |  | 1 | secp256k1 p | 5319 | 3263 | 3300 |
| `F_ADD` |  | 1 | 2^256-1 | 6 | 4 | 8 |
| `F_SUB` |  | 1 | 2^256-1 | 6 | 4 | 8 |
| `F_MUL` |  | 1 | 2^256-1 | 73 | 45 | 56 |
| `F_NEG` |  | 1 | 2^256-1 | 6 | 4 | 8 |
| `F_SQR` |  | 1 | 2^256-1 | 74 | 46 | 56 |
| `F_INV` |  | 1 | 2^256-1 | 3351 | 2056 | 3300 |
| `F_POW` |  | 1 | 2^256-1 | 5313 | 3259 | 3300 |
| `F_SQRT` |  | 1 | s = 1 | 10662 | 6540 | 6616 |
| `F_SQRT` |  | 1 | s = 2 | 10702 | 6565 | 6664 |
| `F_SQRT` |  | 1 | s = 32 | 18395 | 11283 | 22984 |
| `F_SQRT` |  | 1 | s = 64 | 42636 | 26151 | 72136 |
| `F_SQRT` |  | 1 | s = 128 | 124747 | 76514 | 268744 |
| `F_SQRT` |  | 1 | s = 192 | 263135 | 161394 | 596424 |
| `F_SQRT` |  | 1 | s = 224 | 353077 | 216560 | 809416 |
| `EC_ADD` | TE | 1 | edwards25519 | 294 | 181 | 184 |
| `EC_DBL` | TE | 1 | edwards25519 | 268 | 165 | 168 |
| `EC_NEG` | TE | 1 | edwards25519 | 9 | 6 | 8 |
| `EC_EQ` | TE | 1 | edwards25519 | 11102 | 6810 | 6816 |
| `EC_ON_CURVE` | TE | 1 | edwards25519 | 10841 | 6650 | 6688 |
| `EC_TO_AFFINE` | TE | 1 | edwards25519 | 14141 | 8674 | 8800 |
| `EC_SMUL` | TE | 1 | edwards25519, random | 53391 | 32748 | 33400 |
| `EC_SMUL_VT` | TE | 1 | edwards25519, random | 50419 | 30925 | 31300 |
| `EC_SMUL` | TE | 1 | edwards25519, dense | 54397 | 33365 | 33400 |
| `EC_SMUL_VT` | TE | 1 | edwards25519, dense | 51023 | 31295 | 31300 |
| `EC_SMUL` | TE | 1 | edwards25519, ones | 54379 | 33354 | 33400 |
| `EC_SMUL_VT` | TE | 1 | edwards25519, ones | 44202 | 27112 | 31300 |
| `EC_MSM` | TE | 1 | edwards25519 | 53317 | 32702 | 33400 |
| `EC_MSM_VT` | TE | 1 | edwards25519 | 50000 | 30668 | 31300 |
| `EC_MSM` | TE | 2 | edwards25519 | 64650 | 39654 | 40600 |
| `EC_MSM_VT` | TE | 2 | edwards25519 | 58379 | 35807 | 36700 |
| `EC_MSM` | TE | 3 | edwards25519 | 76277 | 46785 | 47800 |
| `EC_MSM_VT` | TE | 3 | edwards25519 | 66960 | 41070 | 42100 |
| `EC_MSM` | TE | 4 | edwards25519 | 87827 | 53869 | 55000 |
| `EC_MSM_VT` | TE | 4 | edwards25519 | 75431 | 46266 | 47500 |
| `EC_MSM` | TE | 8 | edwards25519 | 133193 | 81694 | 83800 |
| `EC_MSM_VT` | TE | 8 | edwards25519 | 109337 | 67062 | 69100 |
| `EC_MSM` | TE | 16 | edwards25519 | 224331 | 137594 | 141400 |
| `EC_MSM_VT` | TE | 16 | edwards25519 | 177419 | 108820 | 112300 |
| `EC_MSM` | TE | 32 | edwards25519 | 406426 | 249282 | 256600 |
| `EC_MSM_VT` | TE | 32 | edwards25519 | 319741 | 196114 | 198700 |
| `EC_MSM` | TE | 64 | edwards25519 | 792112 | 485842 | 487000 |
| `EC_MSM_VT` | TE | 64 | edwards25519 | 583582 | 357941 | 371500 |
| `EC_MSM` | TE | 128 | edwards25519 | 1504917 | 923041 | 947800 |
| `EC_MSM_VT` | TE | 128 | edwards25519 | 1145630 | 702673 | 717100 |
| `EC_MSM` | TE | 256 | edwards25519 | 3015576 | 1849604 | 1869400 |
| `EC_MSM_VT` | TE | 256 | edwards25519 | 2274531 | 1395084 | 1408300 |
| `EC_ADD` | SW | 1 | secp256k1 | 408 | 251 | 256 |
| `EC_DBL` | SW | 1 | secp256k1 | 389 | 239 | 240 |
| `EC_NEG` | SW | 1 | secp256k1 | 8 | 5 | 8 |
| `EC_EQ` | SW | 1 | secp256k1 | 453 | 278 | 316 |
| `EC_ON_CURVE` | SW | 1 | secp256k1 | 294 | 181 | 188 |
| `EC_TO_AFFINE` | SW | 1 | secp256k1 | 3707 | 2274 | 2300 |
| `EC_SMUL` | SW | 1 | secp256k1, random | 94128 | 57734 | 57800 |
| `EC_SMUL_VT` | SW | 1 | secp256k1, random | 82345 | 50507 | 52100 |
| `EC_SMUL` | SW | 1 | secp256k1, dense | 94167 | 57758 | 57800 |
| `EC_SMUL_VT` | SW | 1 | secp256k1, dense | 84918 | 52085 | 52100 |
| `EC_SMUL` | SW | 1 | secp256k1, ones | 94186 | 57769 | 57800 |
| `EC_SMUL_VT` | SW | 1 | secp256k1, ones | 64038 | 39278 | 52100 |
| `EC_MSM` | SW | 1 | secp256k1 | 94075 | 57701 | 57800 |
| `EC_MSM_VT` | SW | 1 | secp256k1 | 84838 | 52036 | 52100 |
| `EC_MSM` | SW | 2 | secp256k1 | 127847 | 78415 | 78500 |
| `EC_MSM_VT` | SW | 2 | secp256k1 | 110092 | 67525 | 67600 |
| `EC_MSM` | SW | 3 | secp256k1 | 161439 | 99019 | 99200 |
| `EC_MSM_VT` | SW | 3 | secp256k1 | 135471 | 83092 | 83100 |
| `EC_MSM` | SW | 4 | secp256k1 | 194758 | 119455 | 119900 |
| `EC_MSM_VT` | SW | 4 | secp256k1 | 160551 | 98474 | 98600 |
| `EC_MSM` | SW | 8 | secp256k1 | 329108 | 201859 | 202700 |
| `EC_MSM_VT` | SW | 8 | secp256k1 | 261196 | 160205 | 160600 |
| `EC_MSM` | SW | 16 | secp256k1 | 596960 | 366146 | 368300 |
| `EC_MSM_VT` | SW | 16 | secp256k1 | 462195 | 283488 | 284600 |
| `EC_MSM` | SW | 32 | secp256k1 | 1132412 | 694565 | 699500 |
| `EC_MSM_VT` | SW | 32 | secp256k1 | 865068 | 530590 | 532600 |
| `EC_MSM` | SW | 64 | secp256k1 | 2205028 | 1352454 | 1361900 |
| `EC_MSM_VT` | SW | 64 | secp256k1 | 1668383 | 1023303 | 1028600 |
| `EC_MSM` | SW | 128 | secp256k1 | 4344114 | 2664463 | 2686700 |
| `EC_MSM_VT` | SW | 128 | secp256k1 | 3285847 | 2015375 | 2020600 |
| `EC_MSM` | SW | 256 | secp256k1 | 8638361 | 5298339 | 5336300 |
| `EC_MSM_VT` | SW | 256 | secp256k1 | 6517847 | 3997722 | 4004600 |
| `SHA256_BLOCK` |  | 1 |  | 146 | 90 | 96 |
| `SHA512_BLOCK` |  | 1 |  | 288 | 177 | 216 |
| `KECCAK_F1600` |  | 1 |  | 138 | 85 | 112 |

</details>

**`F_SQRT` up to s = 255.** The descriptor takes any odd modulus, so `s` runs
to 255 (`2^255 + 1`), past the largest prime above (s = 224), and the price
charges the actual `s`. The harness now also times the composite moduli
`2^255 + 2^s + 1` for s = 232, 240, 248 and `2^255 + 1` (s = 255; any `z`,
since the loop is constant-time on every odd modulus). These were measured
under load, on the same machine on 2026-12-19 at 09:07 UTC: 3 runs at
one-minute loads 23.8, 24.8 and 23.3 (k 0.264, 0.358, 0.378). Load inflates
the times, so they are upper bounds, and they are checked against the idle
k = 0.4089, which makes the check conservative:

| s | worst ns (under load) | `ceil(1.5 k t)`, k = 0.4089 | price |
|---:|---:|---:|---:|
| 232 | 649956 | 398651 | 867784 |
| 240 | 505508 | 310054 | 928200 |
| 248 | 794935 | 487574 | 990664 |
| 255 | 563630 | 345703 | 1047000 |

Every price is at least twice its bound, so no constant changes. The other
cases in that loaded run took 1.1 to 2.4 times their idle times above. They are
not used, since a loaded run alone does not move a frozen price.

**Hash ops on x86.** The advisory CI job ran the harness on the GitHub x86
runners. On the faster class (k = 0.25 gas/ns), the bytecode is relatively
faster than the hash compressions, and two prices fell below
`ceil(1.5 k t)` twice:

| run | machine | k | `SHA256_BLOCK` need / price | `SHA512_BLOCK` need / price | `KECCAK_F1600` need / price |
|---|---|---:|---:|---:|---:|
| 50470527185, job 155730340584 | Intel Xeon 6973P-C | 0.2526 | 87 / 96 | 205 / 184 | 101 / 88 |
| job 155738445984 | AMD EPYC 9V45 | 0.2567 | 78 / 96 | 190 / 184 | 100 / 88 |

The slower runner class (k = 0.14) passed both times. So `SHA512_BLOCK`
rises to 216 and `KECCAK_F1600` to 112. Each is the next multiple of 8 at or
above 1.05 times the worst need (205 and 101), and both are above the
Apple M5 need. `SHA256_BLOCK` stays at 96, 10% above its worst need (87).

`mb-vm-gas-v2` is frozen at these values; changing one needs schedule 3.
`tests/isa.rs` pins every price. Schedule 2 also reprices `MULMOD` for
version 2 artifacts (decision 6). Rework M4a adds, in place (R9), `CSELECT`
(3), `ARGDATASIZE` (2), `ARGDATACOPY` (3 plus copy and expansion) and the
`MARGS`/`MRETS` buffer copies (`3 * words(len)` plus expansion, section 2);
no existing price moves.

### 7. Verifier rules

In addition to every `vm-isa-1` rule, for a version 2 artifact:

- `isa_version = 2` requires `gas_schedule_id = 2` and the reverse, and
  header `flags = 0x0001` (M2a, section 2).
- Jump offsets are entry-relative and stay inside the function
  (`JumpOutOfFunction`), so `JumpCrossesFunction` is version 1 only.
- `CALL k` indexes the caller's canonical import list; self-imports are
  allowed and longer cycles rejected (M2b, section 2).
- `CALL` pushes the callee's `nrets` and no success word (M3, section 2).
- `fflags` uses bits 0 (`MARGS`) and 1 (`MRETS`) only. A `CALL` of a
  `MARGS` function needs `nargs + 2` words, and an `MRETS` function's `RET`
  exactly `nrets + 2`. `ARGDATASIZE` and `ARGDATACOPY` appear only in a
  `MARGS` function (`ArgdataWithoutBuffer`), and the top-level entry has no
  buffer flag (`TopLevelEntryUsesBuffer`); `execute` refuses such an entry
  too (`HostError::EntryUsesBuffer`) (M4a, section 2).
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
`curve.rs`, `msm.rs`, `hash.rs`, `table.rs`), behind the opcode table. The
backend is in-tree with zero dependencies (decision 1): const-generic limb
arrays (`[u64; 4 | 6 | 8]`), CIOS Montgomery, constant-time safegcd inversion
and fixed-window exponentiation, the pinned formulas, a 4-bit fixed-window
ladder with a masked table scan, Straus with masked table scans for
constant-time MSM and Pippenger for the variable-time one (bucket indices
depend on the scalars), and the hash compressions. dalek and k256 are test
oracles only, in `crates/milkybar-precompile-oracle`, so `milkybar-vm` keeps
no dependencies.

Two backends were rejected. `crypto-bigint` for the bignum layer would add
`crypto-bigint` and `subtle` to `milkybar-vm`, against the no-dependency rule.
Known-curve fast paths (dalek, k256) behind the general interface, selected
when the descriptor equals a known curve byte for byte, give identical bytes
and gas and about 3.3 times the wall-time speed of Ed25519 scalar
multiplication, but add two dependencies and a second path to test; they are
worth it only if precompile time comes to dominate a session, which it does
not (protocol glue such as `from_le32` outweighs the scalar multiplications).

Language and lowering, which own the selection by target ISA:

- `lib/lang/prims.mb` defines one function per op over 256-bit values
  (`prim_fmul(m, a, b) -> FRes`, `prim_te_smul(c, k, p) -> ERes`, ...). Each
  body is the pure-bytecode reference with exactly the precompile's
  semantics, including the status and normalisation rules. The interpreter
  runs the bodies, so it remains the semantic oracle.
- `milkybar lower` and `milkybar compile` lower for `vm-isa-2`, where a call
  to a `prim_*` function lowers to the operand stores plus `XOP`; the
  manifest records the ISA. A front-end constant `target_isa()` still guards
  the pure-bytecode fallback arms in `ed25519.mb` and `secp256k1.mb`.
- The observer events above cover `vm-isa-2` runs.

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
- **Differential against `lib/lang`:** `crates/milkybar-lower/tests/prims.rs`
  checks the interpreter running the `prims.mb` reference bodies, `vm-isa-2`
  lowering, and `precompile::run` / `run_hash` agree on results, `ok` flags,
  encodings, and rejection tags.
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
  on `vm-isa-2`.
- **Body stability:** `crates/milkybar-proto/tests/body_hash.rs` verifies
  function hash stability across artifacts; verifier rejection tests cover
  every rejection reason including `BadIsaVersion(1)`.
- **Constant time:** section 5.
- **Gas:** a table test pins every schedule entry; the calibration run of
  section 6.

### 11. Decisions

Active design decisions (384- and 512-bit widths and fast paths remain out of scope):

1. **Backend:** in-tree with zero dependencies. dalek and k256 are used only
   as oracles, in a separate test crate.
2. **Error model:** every invalid operand gives status 0 and a zeroed output;
   no op traps on its data.
3. **Widths:** 256 bits only. 384 and 512 stay reserved in `mode`.
4. **ISA:** `vm-isa-2` and `mb-vm-gas-v2` only; `vm-isa-1`, `mb-vm-gas-v1`,
   and the `--isa` CLI flag have been removed.
5. **Composite moduli:** the guarantees hold for prime moduli only; the caller
   is responsible for the modulus (section 4).
6. **`F_SQRT` non-residue:** the caller passes `z` and the VM checks it
   (`dst a z F`, section 4).
7. **Pricing floor:** no op ships priced below `ceil(1.5 k t)` for its own
   measured time (`F_MUL` and `F_SQR` are 39; section 6).

## vm-isa-2 rework and isa-1 removal (design)

Status: design only, for owner review. Owner decision of 2026-12-19: nobody
uses the VM yet, so (1) `vm-isa-1` and `mb-vm-gas-v1` are removed
everywhere, and (2) `vm-isa-2` changes in place so that a `lib/lang`
function compiles to the same bytes in every artifact. `milkybar-symvm` can
then pin one SHA-256 per function body, as its §4.4 binding check intends.
The owner wants as much as possible enforced by the VM rather than by the
lowering. Where this section conflicts with the "frozen" statements of
sections 2, 6 and 12 above, or with `milkybar-symvm` §4.9 rule 4, this
section wins. Once the rework lands, `vm-isa-2` and `mb-vm-gas-v2` are frozen
again, and those sections are rewritten in the milestone that changes them.

Amended 2026-12-19: the owner adopted the research report "Milkybar VM
instruction set design" (`reports/`). The amendments are:

- the VM allows self-recursion, bounded by the existing `CallDepth` trap
  (R4);
- the hash reserves tags for recursion and an empty field for secrecy labels
  (R7);
- byte 15 of each function-table entry stays reserved (R2);
- `CSELECT` is added (R6a);
- operands that reach gas or addresses must be public (R6b);
- every instruction keeps an exact stack height (R8).

The language keeps forbidding recursion for now.

### R1. Why a library function's bytes differ today

A probe lowered every protocol under `examples/` at isa 2 and compared the
code region of 27 library functions (`mb_le`, `to_le32`, `mbg_encode`,
`mb_hash_bytes`, ...) across artifacts. With absolute jump targets made
function-relative and `CALL` immediates replaced by the callee's name, the
functions still had several variants. These are the sources:

| | Source | Where | Fixed by |
|---|---|---|---|
| a | `JUMP`/`JUMPI` immediates are absolute pcs | `verifier.rs`, `asm.rs` | R3: entry-relative offsets |
| b | `CALL` immediates are global function indices, which depend on the artifact's call graph | `emit.rs` `lower_call` | R4: per-function import tables |
| c | A `bytes` value travels as `K + 1` stack words, and every `bytes` slot reserves `1 + K` words, where `K` is the artifact-wide capacity: 1 to 13 across the examples. `nargs`, `nrets`, `declared_max_stack`, slot offsets and the `32 * K` overflow constants all move with it | `emit.rs` `internal_bytes_capacity`, `push_bytes_arg_words` | R5: `bytes` passed through memory buffers |
| d | Memory offsets pushed as constants | `emit.rs` `alloc_words` | nothing extra, see below |
| e | Rejection tags come from one artifact-wide counter (`EmitState::next_tag`), so a function's `PUSH` tag constants depend on how many asserts were emitted before it | `emit.rs` `Stmt::Assert` | R6: rejections end the execution and carry their origin |

**Memory offsets (d) are already function-relative.** Each `CALL` creates a
frame with its own empty memory (`vm.rs`, `Frame { mem: Vec::new(), .. }`),
and the lowering starts every function's slot allocator at 0
(`FuncEmitter::new_without_program`, `next_slot: 0`). An offset therefore
depends only on the slots the same function allocated before it. It varies
between artifacts only because some of those earlier slots are `bytes` slots
of `1 + K` words. Once R5 removes `K`, (d) disappears with it, and the
lowering needs no layout change.

Source (e) was not in the brief; it was found while reading the lowering for
this design. Labels (`.L{func}_ret`) and the precompile operand stores are
function-local and need nothing.

### R2. Container format

The header and function table keep their sizes; reserved bytes become
fields, and an import section is added between the table and the code.

```text
header (24 bytes)
  0..4    "MBVM"
  4..6    isa_version      = 2 (the only value)
  6..8    flags            = 0x0001 (bit 0: position-independent format; every other bit zero)
  8..12   gas_schedule_id  = 2 (the only value)
  12..16  code_len
  16..20  func_count
  20..24  import_count     total import entries (was reserved, zero)
function table entry (16 bytes)
  0..4    entry_pc         (absolute; container layout only, never hashed)
  4..6    nargs
  6..8    nrets
  8..12   declared_max_stack
  12..14  imports          entries in this function's import list (was reserved)
  14      fflags           bit 0 MARGS (takes an argument buffer), bit 1 MRETS (returns a result buffer)
  15      reserved, zero (kept for a later "has secrecy labels" bit)
import section (4 * import_count bytes)
  per function in table order, `imports` big-endian u32 global function indices
code (code_len bytes)
```

The required `flags` bit makes the verifier reject every artifact written
before the rework with `BadFlags(0)`, so an old isa 2 file on disk can never
be read under the new meaning (decision 2). `length = 24 + 16 * func_count +
4 * import_count + code_len`, as today plus the import section. The
verifier keeps rejecting a non-zero byte 15 (`NonZeroReservedEntry`). A later
revision can then define a labels bit there without changing any existing
artifact.

### R3. Relative jumps

- **Encoding:** unchanged. `JUMP`/`JUMPI` keep a 4-byte big-endian
  immediate, now an offset from the current function's `entry_pc`. The target
  is `entry_pc + rel`.
- **Gas:** unchanged (`JUMP` 8, `JUMPI` 10, `JUMPDEST` 1).
- **Verifier:** `rel < region_end - entry_pc`, else `JumpOutOfFunction`;
  the target is an instruction boundary (`BadJumpTarget`) and a `JUMPDEST`
  (`JumpTargetNotJumpdest`). A jump can no longer even name another function,
  so `JumpCrossesFunction` goes. The stack-height dataflow follows the
  resolved targets as today.
- **Execution:** `jump_valid` adds `entry_pc` and keeps its run-time checks as
  a defensive layer.
- **Observer:** `Event::Branch { pc }` keeps the absolute pc. Events, the
  source map and `TraceDigest` describe one artifact and may stay absolute.

### R4. Calls through import tables

- **Encoding:** `CALL k`, still 5 bytes. `k` (u32) indexes the calling
  function's import list. The verifier resolves `imports[f][k]` once and
  stores the resolved global index, so execution pays no extra indirection.
- **Gas:** `CALL` stays 40, plus the buffer copy of R5 for a MARGS callee.
- **Verifier:**
  - `k < imports(f)` (`CallIndexOutOfRange`); every import entry is below
    `func_count` (`ImportOutOfRange`).
  - **Canonical lists:** no duplicate entries, every entry is called at least
    once, and first uses in code order appear in increasing `k`
    (`ImportNotCanonical`). For a given body there is exactly one import list
    and one encoding, so the VM, not the lowering, guarantees the property the
    hash relies on (decision 4).
  - **Self-recursion only:** a function may import itself (a self-import),
    so the VM accepts direct recursion. A cycle through two or more functions
    is rejected (`CallCycle`), and mutual recursion is reserved for a later
    revision (decision 3).
    - Recursion is bounded by checks the VM already makes: the profile's call
      depth (`TrapKind::CallDepth`; 256 frames by default, 2,048 in the
      researcher profile), 40 gas per `CALL`, and each frame's memory counting
      toward the live-memory limit.
    - Self-edges are ignored when the call graph is ordered, so the
      topological order of R7 still exists.
    - The language keeps rejecting recursion for now. The VM's permission
      stays unused until the language allows it, and the ISA will not need a
      second in-place revision to add it.
  - The stack effect is the callee's: needs `nargs + 2 * MARGS`, pushes
    `nrets` (no success word, R6).
- **Assembler:** `FuncAsm::call(global)` keeps its signature. `Program`
  builds each import list in first-use order and writes the local index, so
  the lowering changes nothing for R3 and R4.
- **Observer:** `Event::Call { target }` keeps the resolved global index.

### R5. `bytes` through memory buffers

A `bytes` argument or result moves as a byte range copied by the VM between
frames, with its exact length. Neither `nargs`, `nrets` nor any body constant
depends on `K` any more.

**VM.**

- `fflags` bit 0 (MARGS): `CALL` pops `len` (top), then `offset`, then the
  callee's `nargs` words. It copies the caller's `mem[offset, offset + len)`
  into the new frame's **argument buffer**. A read past the caller's memory
  expands it, as `RETURN` does.
- **Public operands:** `len`, `offset` and every memory address must be
  public values (R6b).
- `fflags` bit 1 (MRETS): `RET` requires height `nrets + 2`. It pops `len` and
  `offset`, copies the callee's `mem[offset, offset + len)` into the caller's
  return-data buffer, and pushes the `nrets` words.
- Two new opcodes, at the EVM's `CALLDATA*` bytes, with the semantics of
  `RETURNDATASIZE`/`RETURNDATACOPY` on the argument buffer:

  ```text
  ARGDATASIZE  0x36  len 1  (0, 1)  gas 2
  ARGDATACOPY  0x37  len 1  (3, 0)  gas 3 + 3 * words(len) + memory expansion
  ```

  A read past the buffer is the trap `ArgdataOutOfBounds`, like
  `ReturndataOutOfBounds`.
- The argument buffer counts toward live memory as `returndata` does
  (`frame_total`). Every limit check comes before any dynamic gas, as today.
- **Gas:** a MARGS `CALL` adds `3 * words(len)` plus the caller's memory
  expansion; an MRETS `RET` adds the same on the callee's side. Every other
  price is unchanged.
- **Verifier:** `fflags` bits 2..7 are zero (`BadFunctionFlags`);
  `ARGDATA*` appear only in a MARGS function (`ArgdataWithoutBuffer`); the
  top-level entry has neither flag (`TopLevelEntryUsesBuffer`) and still
  `nrets == 0`.

**Lowering.**

- A `bytes` value is a 3-word descriptor slot `(ptr, len, cap)` in the
  static layout, plus data in a per-frame **heap** that starts at the end of
  the function's static layout `S`. `S` is a function constant with no `K` in
  it. The heap pointer lives in static slot 0, and the prologue sets it to
  `32 * S`.
- Allocation bumps the pointer. An assignment or concatenation reuses the
  destination's buffer when `cap` suffices. Otherwise it reallocates at the
  heap top with doubled capacity, so `m = m + b"a"` in a loop uses linear
  memory. Copies stay copies, so value semantics are unchanged. The frame's
  memory is freed when the function returns.
- An internal `bytes` parameter becomes MARGS: the caller pushes `(ptr, len)`.
  With several `bytes` parameters, the caller packs them into one temporary
  buffer of `(len_i, data_i)` records and passes that. The callee's prologue
  copies the buffer into its heap with one `ARGDATACOPY`.
- A `bytes` result becomes MRETS. The caller copies it with
  `RETURNDATACOPY` into its heap.
- Scalars and flat aggregates stay on the stack, as today (decision 8).
- The concatenation `TRAP_ENTRY_BYTES_OVERFLOW` (reason 3) goes. A value
  grows until the profile's memory limit (`MemoryLimit`, like the
  interpreter's memory bound). Reason 3 stays only for an entry `bytes`
  result longer than its declared shape.
- `internal_bytes_capacity` and `EntryShape::with_bytes_capacity` go. Entry
  shapes keep their per-word-count stack ABI (decision 9), because the entry
  wrapper is per-artifact and never hashed.

### R6. Rejections end the execution

Today a callee's `REVERT` returns to its caller with a success word of 0,
and every call site re-raises it (`JUMPI` past `RETURNDATASIZE`,
`RETURNDATACOPY` and `REVERT`). No language construct catches a rejection,
so this is always a re-raise. The change:

- A `REVERT` in any frame ends the execution with
  `Outcome::Revert { output, gas_used, origin }`, where
  `origin = RevertOrigin { function: u32, offset: u32 }` gives the function
  index and the entry-relative pc. The VM records where the rejection
  happened; no code has to carry it.
- `CALL` no longer pushes a success word, and `RET` pushes exactly `nrets`.
  The lowering drops the re-raise after every call: 11 gas and 13 bytes per
  call site.
- **Tags:** an `assert` pushes its function-local ordinal (1, 2, ...) as the
  `REVERT` word. `(origin.function, ordinal)`, or `(origin.function,
  origin.offset)` through the source map, names the assert. A function's
  tags no longer depend on the rest of the artifact (source e).
  `Manifest::rejection_tag` takes the origin. Decision 6 gives the
  alternative.
- Gas: `REVERT` keeps its price. The nested-revert memory checks in `vm.rs`
  go.

### R6a. `CSELECT`

A constant-time select, added in this revision because adding it after the
re-freeze would need another revision. CT-Wasm and FaCT turn a branch on a
secret into a select of this kind, with both arms always evaluated.

```text
CSELECT  0x0C  len 1  (3, 1)  gas 3 (G_VERYLOW)
```

- **Semantics:** pops `c` (top), then `a`, then `b`. Pushes `a` if `c != 0`,
  else `b`. `c` may be any word; there is no `bool` check.
- **Host handler:** `U256::cselect(c, a, b)` is computed with masks only:
  1. `nz` = the OR of `c`'s four limbs;
  2. `bit = (nz | nz.wrapping_neg()) >> 63`;
  3. `m = 0u64.wrapping_sub(bit)`, passed through `black_box`, as the existing
     masks in `u256.rs` are;
  4. each limb is `b ^ (m & (a ^ b))`.

  There is no Rust `if`, `match` or `bool` select, and no CMOV. Intel
  guarantees data-independent timing only for listed instructions under DOIT,
  so the masked form is the one to rely on.
- **Execution:** the handler has a single path. Gas, `Event`s and the trace do
  not depend on `c`, `a` or `b`.
- **Verifier and symvm:** the stack effect comes from the table. symvm gets
  one `Op::CSelect` arm, an ite term when `c` is a Bool node.
- **Lowering:** none in this rework. The `lib/lang` masked selects
  (`a ^ (m & (a ^ b))` written out in bytecode) can move to `CSELECT` in a
  later PR, measured.
- **Tests (M4a):**
  - `tests/opcodes.rs`: `CSELECT` on `c` = 0, 1, `2^255`, `2^256 - 1` and
    seeded random words, against a plain reference;
  - `tests/u256_ct.rs`: `cselect` equals the branching oracle bit for bit;
  - `tests/observer.rs`: gas and the event trace are identical for `c = 0`
    and `c != 0`;
  - `scripts/check-ct-asm.sh` adds `U256::cselect` to the functions it
    disassembles, and fails on any conditional jump or `cmov` in it.

### R6b. Public operands and gas

This rule is part of the ISA text, not only the lowering's convention:

- Every operand that decides gas, a memory address or a control transfer must
  be a public value. That covers:
  - `JUMPI` conditions;
  - every memory offset and length (`MLOAD`, `MSTORE*`, `MCOPY`, `RETURN`,
    `REVERT`, `RETURNDATACOPY`, `ARGDATACOPY`);
  - the `CALL` buffer `(offset, len)`;
  - the `EXP` exponent;
  - every precompile input that the gas tables of section 6 read (the `F_SQRT`
    2-adicity, the `EC_MSM*` term count) and every `*_VT` operand.
- The only operation on secrets that takes a decision is `CSELECT`, and the
  precompiles marked constant-time in section 5.
- Gas depends only on public sizes, never on values. Every future price must
  keep this rule, as EIP-2537 prices MSM by point count and EIP-6690 by limb
  count.
- Gas stays per instruction as programs see it. Out of gas happens at the
  exact instruction that cannot be paid for. A later interpreter may charge a
  whole basic block on entry and step one instruction at a time only when the
  remaining gas cannot cover the block. That sits behind the ISA and changes
  no outcome, gas figure or hash.
- Today `lower ct` checks the rule dynamically. A later revision can check it
  statically, using the reserved byte 15 and the labels field of R7.

### R7. Function hash

The VM computes the hash during `verify`, with its in-crate SHA-256. It
works through the functions in reverse topological order of the import
graph, with self-edges ignored (R4). It exposes the result as
`VerifiedArtifact::function_hash(i) -> [u8; 32]`:

```text
H(f) = SHA-256(
    "milkybar.vm.fn/1\0"
    || be16(isa_version = 2) || be32(gas_schedule_id = 2)
    || be16(nargs) || be16(nrets) || u8(fflags) || be32(declared_max_stack)
    || be16(labels_len = 0) || labels                  (reserved: secrecy labels, empty)
    || be32(n) || code[entry_pc .. region_end]         (n bytes)
    || be16(imports)
    || for each import slot k, in slot order:
         0x00                  the function itself (SELF)
       | 0x01 || H(callee)     an ordinary callee
       | 0x02 ...              reserved: member of a recursive group
)
```

- A self-import is encoded as the `SELF` tag, never as a hash, so the
  definition stays well founded.
- `0x02` is rejected until a revision defines recursive groups, which Unison
  hashes as one cycle with members in a canonical order.
- `labels_len` is 0 in this revision, and the verifier writes it
  unconditionally. If recursion groups or labels arrive later, every function
  that uses neither keeps its hash.
- `gas_schedule_id` is bound on purpose. Gas decides where a run stops, so a
  repricing is a change in behaviour, and a new schedule re-pins every
  function. The owner confirmed this trade-off on 2026-12-19.

- `entry_pc`, the global indices in the import section, the function's own
  index, names and everything outside its region are excluded. Callees are
  bound by their hashes, recursively, so a changed helper changes every caller's hash.
  A changed library therefore never inherits an old meaning (`milkybar-symvm`
  §4.4).
- The ISA and schedule are hashed, so a future ISA cannot match a pin made
  for this one.
- Names are not in the container. The lowering writes
  `functions[i].body_sha256 = function_hash(i)` into the manifest next to
  each function's name.
- symvm's binding check compares three values: the VM's `function_hash` of
  the manifest-named index, the manifest value, and the pin for
  `(meaning, version)`. Nothing outside `milkybar-vm` recomputes the hash.
- **Cost:** one SHA-256 pass over the code plus 32 bytes per import. That is
  linear in the artifact size and well below the stack dataflow the verifier
  already runs.

### R8. Verifier rules after the rework

Every current rule holds, except where these items replace it:

1. Header `isa_version == 2`, `gas_schedule_id == 2` and `flags == 0x0001`,
   else `BadIsaVersion`, `UnknownGasSchedule` or `BadFlags`.
2. The length includes the import section. A function table entry's byte 15
   is zero (`NonZeroReservedEntry`), and its `fflags` uses bits 0 and 1 only.
3. Import entries are in range and canonical (R4). They are acyclic except
   for self-imports.
4. `JUMP`/`JUMPI` offsets stay inside the function and land on a `JUMPDEST`
   (R3).
5. Stack effects: `CALL` needs the callee's `nargs + 2 * MARGS` and pushes
   its `nrets`. `RET` needs exactly `nrets + 2 * MRETS`. `ARGDATASIZE`,
   `ARGDATACOPY` and `CSELECT` come from the table.
   - Every instruction keeps one exact stack height, as today:
     `HeightJoinMismatch` at every join, with no ranges at forward joins
     (EIP-5450 allows them; this verifier does not), plus
     `UnreachableInstruction` and `StackUnderflow`.
   - A later register-style translation relies on this rule.
6. `ARGDATA*` appear only in MARGS functions. The top-level entry has no
   buffer flag and no results.
7. The function hashes are computed last, from verified code only.

`InvalidOpcode` keeps covering every unassigned byte. Each new reason gets a
rejection test in `tests/verifier.rs`, and `tests/pic.rs` (new) checks
position independence directly. It assembles the same functions in shuffled
global orders, with unrelated padding functions between them, and requires
equal `function_hash` values, equal outcomes, outputs and gas, and equal
event traces once each pc is mapped to `(function hash, offset)`. The set
includes a self-recursive function, run to a few depths, and run past the
profile's call depth to a `CallDepth` trap at the same place in every layout.

### R9. Gas

**Schedule 2 changes in place.** It gains `ARGDATASIZE`/`ARGDATACOPY`,
`CSELECT` (3) and the buffer copy charges, and `MULMOD` at 52 becomes the only `MULMOD` price.
No existing price moves, and every precompile price is untouched
(decision 1).

**Estimated impact, per event:**

| Event | Today (gas) | After (gas) |
|---|---:|---:|
| Internal call, success check | `JUMPI` 10 + `JUMPDEST` 1 | 0 |
| `bytes` argument (caller capacity check, `MCOPY` to a temporary, `K` loads; callee `K + 1` stores) | about 70 + 15K | about 60 + 9w (`w` = the value's actual words) |
| `bytes` result | about 20 + 12K | about 45 + 9w |
| Assert | `PUSH` 3 | `PUSH` 3 (the ordinal) |
| A `bytes` local or temporary | expansion of `1 + K` words | expansion of the actual size (up to 2x with doubling) |

At `K = 1` a short `bytes` argument costs about the same as today. At
`K >= 3` it is cheaper, at `K = 13` about 4x. Glue dominates a protocol
role once the precompiles land, and it is mostly byte codecs called with
`bytes`. So the expected change is a 1% to 5% decrease for roles at
`K >= 4`, under 1% for the rest, and about 0.5% less for the `lib/lang`
suites, from the call check alone. No case is expected to rise by more than
about 1%.

**How M1 measures it.** `scripts/measure-isa2-pic.sh` (M1) records on
`main`, at isa 2:

- the gas of every `lib/lang` test block (`check-lower-libs.sh
  --gas-report`) and of an honest session of every role under `examples/`;
- per artifact, `K`, the dynamic count of internal calls (`Event::Call`) and
  the dynamic count of calls with `bytes` parameters and results (from the
  manifest's function list);
- the per-function body-variant census of R1, with jumps and calls
  normalised.

From these it prints a projected delta per row, using the table above. Every
later milestone re-runs the script and reports measured against projected in
its PR. A row that rises by more than 2% blocks the milestone until it is
explained.

### R10. Effect on each crate

- **`milkybar-vm`:** R2 to R8. `Isa` keeps one variant, `V2`, so a future
  isa 3 is an added arm; symvm's exhaustive matches stay. `opcode::Op` gains
  `ArgDataSize`, `ArgDataCopy` and `CSelect`. `TrapKind` gains `ArgdataOutOfBounds`.
  `Outcome::Revert` gains `origin`. `asm.rs` writes import tables and
  relative offsets. The crate stays dependency-free.
- **`milkybar-lower`:** R5 and R6 as above. It drops `Isa::V1`, the re-raise,
  the program-wide tag counter and `K`. It writes `body_sha256` per function.
  Its source-map mirroring of item lengths is unchanged, because no
  instruction changes length. `tests/prims.rs` drops its isa 1 arm, which
  leaves three ways: interpreter, isa 2 and `precompile::run`.
  `tests/constant_time.rs` runs at isa 2 only.
- **`milkybar-proto`:** the manifest records per-function `body_sha256` and
  the format flag. `isa_stability.rs` is replaced (R11). The artifact sizes
  and costs table of its README is re-measured at isa 2.
- **`milkybar-host`:** rejection decoding uses `Outcome::Revert.origin`, and
  the confirm and replay output names the assert from it.
- **`milkybar-fuzz`:** finding files record the origin with the tag, and
  replay compares both.
- **`milkybar-symvm`:** `step.rs` follows R3 to R6: relative jumps, import
  resolution, `ARGDATA*`, MRETS `RET`, terminal `REVERT` and `CSELECT`. That
  is about 50 lines; the lockstep test catches any miss.
  - The lifter treats a self-call as a back-edge of the call graph and bounds
    it as it bounds loops. Past the bound the result is `UNKNOWN`.
  - No lifter work is needed while the language forbids recursion. A fixture
    with a hand-assembled self-recursive function checks the `UNKNOWN` path. Lockstep drops its isa 1 arm. The
  §4.4 binding check uses `function_hash` (R7), and §5's `intrinsics[]
  .body_sha256` is that value. §4.9 rule 4 gains: "isa 2 was revised once, by
  owner decision on 2026-12-19, before it had users".
- **Conformance:** `check-conformance.sh`, `check-lang-libs.sh` and
  `check-lang-signatures.py` run on `vm-isa-2`. The vectors are unchanged.
- **`milkybar-precompile-oracle`:** the op checks are unchanged. The
  calibration harness's `k` (bytecode gas per ns) is measured on isa 2
  bytecode workloads: `lib/lang` bodies lowered as ordinary functions, for
  example the `prims.mb` bodies under other names, so that no `XOP` is
  involved. The calibration is advisory, and schedule 2's frozen prices are
  not re-derived.
- **`milkybar-keccak-acceptance`:** moves to a schedule 2 profile. Its entry
  `nargs` contract is unchanged (decision 9).
- **`milkybar-cli`:** no `--isa` flag is accepted; `Profile` keeps its
  `gas_schedule_id` field, validated as `2`, so the profile record format
  (`profile_version=1`) is unchanged.

### R11. What replaces `isa_stability`

`crates/milkybar-proto/tests/isa_stability.rs` compared isa 1 with isa 2. It
goes, and three checks replace it:

1. **Body stability** (`crates/milkybar-proto/tests/body_hash.rs`, in CI): it
   lowers every `lib/lang` test driver, every signature bundle, every
   `examples/lang` program and every protocol under `examples/` (corpus and
   heldout included) that compiles. For each `lib/lang` function name it
   requires a single `function_hash` across all artifacts that contain it. A
   failure names the function and two artifacts that disagree. This is the
   probe of R1, kept as a test.
2. **Position independence** in `milkybar-vm` (`tests/pic.rs`, R8).
3. **Pins** in `milkybar-symvm`: one test pins the hash of every intrinsic
   row. After a deliberate library change, a regenerate command prints the
   new values, and the reviewer sees the pin diff.

The semantic oracle stays the interpreter differential: `run-tests`,
`check-lower-libs.sh`, `proto/tests/differential.rs` and the lowering fuzz.
That differential never depended on isa 1.

### R12. Removing isa 1

`vm-isa-1`, `mb-vm-gas-v1`, `Isa::V1`, `isa_stability.rs`, and the `--isa` CLI
flag have been removed; `verify` rejects a version-1 container with
`BadIsaVersion(1)`. `crates/milkybar-proto/tests/body_hash.rs` replaces
`isa_stability.rs` (see R11).

### R13. Milestones

Each item is one small PR from `main`, with its own acceptance. All of them
are gated on CI plus `check-heldout.sh` and `check-corpus.sh
--soundness-only`.

1. **M0, this design.**
2. **M1, measurement:** `scripts/measure-isa2-pic.sh` (R9). No behaviour
   change. Acceptance: it reproduces the probe's variant counts and the `K`
   histogram on `main`, and the baseline TSVs go in the PR body.
3. **M2a, format and relative jumps:** R2 and R3 for isa 2, the assembler and
   the matching symvm `step.rs` change (#241 lands first). Acceptance:
   rejection tests, `tests/pic.rs` for jumps, symvm lockstep with 0 drift,
   unchanged gas, and census source (a) gone.
4. **M2b, import tables and function hashes:** R4 and R7, plus
   `body_sha256` in the manifest. This milestone carries the self-import rule
   and the hash's `SELF` and reserved tags and its empty labels field.
   Acceptance:
   - canonical-form and cycle rejection tests: a two-function cycle is
     rejected, and a self-import is accepted;
   - a reserved `0x02` tag cannot be produced;
   - the full `tests/pic.rs`, with its self-recursive function;
   - unchanged gas, and source (b) gone.
5. **M3, rejections end the execution:** R6 in the VM, the lowering, host,
   fuzz and symvm. Acceptance: verdicts unchanged, measured gas against
   projected, and source (e) gone.
6. **M4a, VM buffers and `CSELECT`:** MARGS/MRETS, `ARGDATA*`, `CSELECT`
   (R6a, with its masked handler, its tests and the `check-ct-asm.sh`
   extension), the gas rows and VM tests only. The lowering does not use any
   of them yet.
7. **M4b, lowering `bytes` through buffers:** R5. This lands after the WS16
   and WS17 lowering PRs in flight (#237, #242, #233, #244). Acceptance: the
   census shows one variant for every library function, `keccak_256` matches
   the interpreter at lengths 0 to 272, the lowering fuzz passes, and gas is
   reported against M1.
8. **M5, body stability:** R11 checks 1 and 3, plus the symvm pin API.
   Acceptance: `body_hash.rs` passes in CI.
9. **M6, isa 1 removal (after the queue drains):** M6a covers the VM,
   assembler, profile defaults and VM tests. M6b covers the lowering, CLI,
   scripts, CI, proto, host, fuzz and oracle. M6c covers the `lib/lang`
   guards and fallbacks, the interpreter's `target_isa` and the docs.
   Acceptance: R12.

### R14. Risks

- **Rebase load.** M4b touches the same `emit.rs` paths as WS16 M4/M6 and
  WS17 M3/M4. It waits for them, and so does M6.
- **Verdict drift.** Concatenation overflow becomes `MemoryLimit` instead of
  `TRAP 3`, and the heap can raise peak memory up to 2x for growing values.
  A small-memory profile could move from success to `MemoryLimit`. M1
  records peak memory, and the heldout and corpus gates run at every step.
- **Lost differential.** Removing isa 1 loses the isa 1 against isa 2
  comparison. The interpreter differential remains the oracle, and it is
  kept until M6 so that M2 to M5 still run against isa 1.
- **Interpreter cost.** Without `target_isa()`, the interpreter runs the
  `prims.mb` reference bodies instead of the specialised isa 1 code.
  `check-lang-libs.sh` and the signature checks may slow down (decision 11
  sets a gate).
- **Constant time.** Heap addresses depend on `bytes` lengths. Lengths are
  public throughout `lib/lang`, and `lower ct` compares memory-access
  sequences, so a secret-dependent length shows up as a leak rather than
  passing silently.
- **Pin churn.** Recursive hashes mean any helper edit re-pins its callers.
  That is intended (§4.4); the regenerate command keeps it cheap.
- **Stale artifacts.** Any artifact or sidecar from before the rework is
  rejected (decision 2); none are pinned under `examples/`.
- **Self-recursion.**
  - **symvm bound:** a self-call gives symvm a new back-edge to bound, and
    its results are sound only up to that bound, as with loops.
  - **Profile-dependent depth:** a recursive function can succeed under the
    researcher profile (2,048 frames) and trap under the default (256). Depth
    is a profile limit, not part of the hash, as memory limits already are.
  - **Unused until the language allows it:** nothing emits recursion yet.
- **Compiler-introduced branches in `CSELECT`.** LLVM may turn the mask back
  into a branch or a `cmov`. `black_box` and the `check-ct-asm.sh` gate
  catch that on x86-64. AArch64 has no such gate yet.

### R15. Owner decisions, each with a recommendation

1. **Revise isa 2 and schedule 2 in place (no isa 3).** Schedule 2 gains rows
   and no existing price moves. Recommended: yes, as directed; both are
   frozen again after M5.
2. **Fail closed on old containers** with the required `flags` bit 0.
   Recommended: yes. The alternative, reusing the old header, lets a
   single-function old artifact verify under the new meaning.
3. **Recursion: option B, self-recursion only.** The verifier accepts
   self-imports and rejects cycles of two or more functions. Recursion is
   bounded by `CallDepth`, gas and memory, and the language keeps forbidding
   it for now. **Decided by the owner, 2026-12-19.**
4. **The verifier enforces a canonical import order** (first use, no
   duplicates, no unused entries). Recommended: yes. This makes "same body,
   same bytes" a VM guarantee.
5. **A `REVERT` ends the execution, and `CALL` drops its success word.**
   Recommended: yes. Nothing catches rejections, it saves 11 gas per call,
   and it lets the VM report the origin.
6. **Rejection tags:** a function-local ordinal plus the VM-reported origin,
   or a lowering-only tag `SHA-256(qualified name || ordinal)`. Recommended:
   the origin. It is VM-enforced and does not depend on module paths. The
   cost is an `Outcome::Revert` field that every consumer updates.
7. **`bytes` channel:** an argument buffer read with `ARGDATACOPY`, or
   `CALL` copying straight into the callee's memory at a declared base.
   Recommended: the buffer. It mirrors the existing return-data path and adds
   no layout field to signatures, at 3 gas per word of extra copy.
8. **Aggregates stay on the stack.** Moving them to buffers is a later,
   lowering-only PR if M1 shows a gain (a `[u64; 25]` state would move with
   one copy instead of 50 stack operations). Recommended: later.
9. **The entry ABI keeps per-shape stack words**, and argument buffers for
   top-level entries are deferred, so the Keccak acceptance contract stays
   unchanged. Recommended: defer.
10. **Hash definition as in R7,** computed only by the VM, with the ISA,
    schedule and callee hashes bound. Recommended: yes.
11. **Delete `target_isa()` and the isa 1 fallbacks in `lib/lang`.** The
    gate: `check-lang-libs.sh` plus the signature checks may take at most 2x
    their M1 time under the interpreter. Recommended: yes with that gate. If
    the gate fails, the owner chooses between the slowdown and keeping the
    specialised code as ordinary library functions.
12. **Retire D6's "code under test runs as pure bytecode at isa 1"** for
    WS3 and WS7. Bytecode constant time is checked at isa 2 by `lower ct`,
    and the precompiles by their own constant-time tests. Recommended:
    retire.
13. **`Profile` keeps `gas_schedule_id`,** validated as 2, so the profile
    record format is unchanged. Recommended: keep.
14. **Ordering:** rework M1 to M5 first, gated on isa 2, with the isa 1
    removal (M6) last, after the queue drains. Recommended: yes. Isa 1 stays
    a comparison arm during the rework.
15. **The `CALL` immediate stays 4 bytes,** although 2 would do.
    Recommended: keep. No instruction changes length, so the source map,
    symvm's decoder and the fuzzers are untouched.

Decided by the owner on 2026-12-19, with the research report:

16. **Hash format:** the `SELF` tag, the reserved recursive-group tag and the
    empty labels field (R7). `gas_schedule_id` stays bound, so a repricing
    re-pins every function.
17. **Function-table byte 15** stays reserved, and the verifier rejects any
    non-zero value.
18. **`CSELECT`** joins this revision (R6a), in M4a.
19. **Public operands** (R6b) are part of the ISA. Gas stays per instruction
    as programs see it; block-level charging comes later, behind the ISA.
20. **Exact stack heights** at every instruction stay a verifier rule.

## Execution engine (design)

Status: research and a recommended direction, for owner review. Nothing here
changes the VM: this section, `scripts/measure-vm-engine.sh` and the
prototype it runs (`crates/milkybar-proto/examples/measure_vm_engine/`) are
the whole change. The question was how the VM should execute compiled code in
the long run, now that every path is moving onto it and the `milkybar-lang`
interpreter and the AST simulator are to be retired: keep the stack machine,
give it registers, or rebuild it as a kernel that schedules roles.

**Recommendation.** Keep `vm-isa-2` as the one verified, hashed and analysed
form of a program. Put a register engine behind it: `verify` output is
translated once into register code, and that code runs every unobserved
execution with the identical `Outcome`. Keep today's loop as the reference
that defines the semantics and serves observers. Do not build a kernel into
the VM: the host stays the scheduler. Fix the compile path, which costs more
than execution. Revisit the ISA itself (frame locals, then widths) only as
`vm-isa-3`, on the measurements E8 names.

### E1. Measurements

`scripts/measure-vm-engine.sh 7` at `4934b1a`, on a 4-core cloud x86-64
machine (Intel Xeon 2.3 GHz, Linux, shared, so absolute times are pessimistic
and the short rows are noisy). Times are best of 7, or of 21 for the
single-library rows, with the two engines interleaved.

The workloads are one honest session of each of the 168 protocols under
`examples/` that generate and lower, and `test` blocks of `lib/lang` and
`examples/lang` chosen to cover byte-string glue, 32- and 64-bit arithmetic
and 256-bit limb arithmetic.

**Where the time goes today.** "Reference loop" is
`VerifiedArtifact::execute`. The precompile share is the wall time between
each `Event::Precompile` and the next step.

| Workload | Stack instructions | Gas | Reference loop | ns per instruction | Precompile share of time | of gas |
|---|---:|---:|---:|---:|---:|---:|
| 168 protocols, one honest session each (1,027 entry calls) | 124,523,493 | 485,200,082 | 1,565 ms | 12.0 | 4.6% | 4.8% |
| `examples/schnorr.mb` session (9 entry calls) | 938,614 | 3,610,612 | 11.5 ms | 11.7 | 4.5% | 4.2% |
| ChaCha20-Poly1305, lengths test | 3,205,964 | 12,104,024 | 42.4 ms | 13.2 | 0% | 0% |
| Keccak-f[1600] in bytecode (`examples/lang/keccak_f.mb`) | 591,331 | 2,116,475 | 6.7 ms | 11.4 | 0% | 0% |
| secp256k1 `fmul_mont` against `fmul_ref` | 3,864,463 | 16,323,150 | 60.3 ms | 13.8 | 11.8% | 2.7% |
| Ed25519 key, sign and verify | 311,838 | 1,545,297 | 7.5 ms | 20.3 | 16.0% | 20.6% |
| HKDF-SHA-256 vectors | 1,204,401 | 4,479,232 | 16.7 ms | 13.8 | 0.3% | 0.2% |

**What the instructions are** (share of executed instructions):

| Workload | `PUSH`/`DUP`/`SWAP`/`POP` | Memory ops | Jumps and `JUMPDEST` | `CALL` | `XOP` | `PUSH` then `MLOAD` | `PUSH` then `MSTORE` |
|---|---:|---:|---:|---:|---:|---:|---:|
| Protocol sessions | 44.3% | 21.8% | 11.3% | 0.1% | 0.1% | 12.5% | 4.3% |
| ChaCha20-Poly1305 | 46.8% | 22.7% | 8.8% | 0.5% | 0% | 10.1% | 5.6% |
| Keccak-f[1600] | 47.9% | 13.5% | 13.0% | 0.2% | 0% | 8.9% | 2.1% |
| secp256k1 `fmul` | 43.5% | 31.1% | 9.9% | 1.5% | 1.4% | 16.2% | 13.4% |
| Ed25519 | 44.9% | 23.5% | 9.8% | 0.1% | 0.1% | 11.2% | 5.7% |

**Compile against run**, for the same 168 protocols on one thread:

| Stage | Time |
|---|---:|
| `milkybar_proto::generate` (it type-checks the generated program) | 12.8 s |
| `artifact::prepare` (parse and type-check again, standard library included) | 3.5 s |
| lowering (emit, assemble, verify) | 13.2 s |
| of which `verify` | 0.44 s |
| one honest session of each | 1.6 s |

The 354 artifacts hold 13.6 MB of code in 12,858 functions, of which 1,418
are distinct by `function_hash`.

**One-off counts**, from an instrumented scratch copy of `vm.rs` that is not
in the tree: over the protocol sessions, the operands and result fit in 64
bits in 97.2% of the two-operand word operations, and 95.2% of the words
`MLOAD` and `MSTORE` move fit in 64 bits.

### E2. Findings

1. **The loop is the cost, not the cryptography.** After the precompiles
   landed, they are under 5% of a protocol session's time. The other 95% is
   bytecode at 11 to 14 ns per instruction, several times what a word
   interpreter needs for an `ADD` or a `PUSH`.
2. **Two thirds of the instructions move data and compute nothing.** 44% are
   `PUSH`/`DUP`/`SWAP`/`POP`. Another 17% are a constant address pushed for
   an `MLOAD` or `MSTORE`: the lowering keeps every local in frame memory, so
   the bytecode is already register code, with a memory slot as the register
   and a 32-byte big-endian conversion on each access.
3. **Part of the cost is the loop's bookkeeping.** `ensure_push` runs on
   every `PUSH` and `DUP` and sums every frame's size (`live_mem`), and each
   step runs `Isa::info`'s `match`. Keeping the total of the frames below the
   top one and reading a 256-entry table gave 1.14x to 1.27x on these
   workloads in the scratch copy, with every `milkybar-vm` and `milkybar-host`
   test passing.
4. **Calls and entries are not a cost.** `CALL` is 0.1% of instructions, and
   a session is 1,027 host-to-VM calls for 124 M instructions. Nothing about
   how the host invokes entries shows up in the time.
5. **Compiling costs 18 times what running does.** The same program is
   type-checked twice, and each role artifact lowers its own copy of every
   library function it reaches: nine in ten lowered functions are a copy of
   one that some other artifact also lowered.
6. **Values are narrow.** The word is 256 bits, the data mostly is not.

### E3. The register prototype

`reg.rs` translates a verified artifact into register code and runs it. It is
safe Rust with no dependencies, about 1,050 lines.

- **Slots are registers.** The verifier gives every instruction one exact
  stack height (R8 rule 5, which was kept for this), so stack slot `i` of a
  frame is register `i`. During translation a `PUSH` is a constant operand,
  `DUP` and `SWAP` rename operands, and `POP` drops one. No instruction is
  emitted for any of them. At the end of a basic block every slot is written
  back to its own register, so a block boundary has the same state as the
  stack machine.
- **Branches fuse.** `LT; JUMPI`, `LT; ISZERO; JUMPI` and `ISZERO; JUMPI`
  become one compare-and-branch when nothing else reads the flag.
- **Gas per block.** A block's static gas is charged on entry; dynamic gas
  (memory expansion, copies, `EXP`, `EC_MSM*`, `F_SQRT`) is charged where it
  arises. This is the block-level charging R6b allows behind the ISA.
- **Frames share one register array.** A callee's window starts at its
  arguments, so arguments and results are not copied.
- **Rare instructions run as they are.** `XOP`, the copies, `ADDMOD`,
  `MULMOD`, `CSELECT`, `RETURN` and `REVERT` read their operands from the
  registers at their stack positions and call the same `U256` and
  `precompile` functions as the reference loop.

Result, with `assert_eq!` on the whole `Outcome` (output, `gas_used` and
revert origin) against the reference loop for every call:

| Workload | Reference loop | Register prototype | Speedup | ns per stack instruction |
|---|---:|---:|---:|---:|
| Protocol sessions (1,027 calls) | 1,565 ms | 498 ms | 3.14x | 3.4 |
| Schnorr session | 11.5 ms | 3.6 ms | 3.22x | 3.3 |
| ChaCha20-Poly1305 | 42.4 ms | 11.0 ms | 3.87x | 3.4 |
| Keccak-f[1600] | 6.7 ms | 1.8 ms | 3.75x | 3.0 |
| secp256k1 `fmul` | 60.3 ms | 19.1 ms | 3.16x | 3.1 |
| Ed25519 | 7.5 ms | 2.6 ms | 2.89x | 4.5 |
| HKDF-SHA-256 | 16.7 ms | 4.2 ms | 3.97x | 3.4 |

The register code has 60% of the stack code's instructions, statically and as
executed. Of the register instructions executed in the protocol sessions, 28%
are still a load or store at a constant address (finding 2), 14% are moves
and 12% are block entries.

Three things the prototype shows beyond the speed:

- **Translation must be lazy and cached.** Translating every function of the
  354 artifacts took 630 ms, more than running them. Only the functions a
  run reaches should be translated, and the result cached by
  `function_hash`, which nine in ten functions share.
- **64-bit shortcuts are not worth having.** `ADD`, `SUB`, `MUL` and `SHR`
  with a 64-bit fast path gained at most 3%, and they branch on operand
  values, which section 5's host-level rule forbids. They are off.
- **It does not handle the edges.** It panics on a trap, on out-of-gas and at
  the profile's memory and call-depth limits, and it emits no events. E5
  says how the real engine handles each.

### E4. Options

| | Option | Verdict |
|---|---|---|
| A | Tune the stack loop (finding 3) | Do it first: a small, safe PR. It tops out near 1.2x, because the instruction count does not change. |
| B | Register engine behind `vm-isa-2` (E3) | **The direction.** 3x to 4x measured, no change to bytes, hashes, gas, the verifier, `milkybar-symvm` or any manifest. |
| C | A register ISA now (`vm-isa-3`) | No. It gains nothing B does not for stack shuffling, and it re-opens everything frozen on 2026-12-19: function hashes and symvm's pins, the lifter's opcode rules, lockstep, the assembler, the lowering and both fuzzers. What only an ISA change can give is in E8. |
| D | A kernel inside the VM: roles as processes, a scheduler, send and receive as system calls | No. See below. |
| E | One loop generic over a `Word` trait, concrete and symbolic (symvm §4.9 rule 5) | Not for speed, but B makes it possible. Once the register engine is the fast path, the reference loop no longer has to be fast, which was the objection to making it generic. Decide it with symvm, after B. |
| F | Native code (a JIT or ahead-of-time compiler) | No. It needs `unsafe` and dependencies, both ruled out for this crate, and it makes the constant-time evidence of section 5 a property of generated machine code. |

**Why not a kernel.** A role entry is a pure function
`(state, inbox, rand) -> (state, outbox)`, and three things rest on that:

- `milkybar-symvm` lifts each entry once into a summary and the search then
  never re-runs the VM (its §4.1). An entry that blocks in a `receive` is a
  continuation, not a function, and has no such summary.
- The host caches entry outcomes by their arguments (`Host::memoized`), and
  replay and claim checking read state at manifest offsets between entries.
- The attacker is the scheduler. Which message is delivered, dropped,
  replaced or interleaved is the search's choice, so scheduling has to stay
  outside the program under analysis, where the engine controls it.

A kernel would also add process tables and mailboxes to the VM's state, the
trace and the function hash, against the rule this ISA has kept throughout:
every op is a function of its operands (sections 4 and 6). And it would not
make anything faster (finding 4).

What the kernel idea is after can be had without it:

- **Roles written as loops.** When protocols and implementation code become
  one language, a role that loops over received messages is a compiler
  concern: the compiler cuts the role at each receive into entries and
  carries the live values in the state, as `milkybar-proto` does by
  construction today.
- **Many sessions at once.** Executions share nothing, so the host can run
  sessions, fuzz cases and replays on threads over one `VerifiedArtifact`.
- **Suspending a run.** If a use ever needs it, the register engine can stop
  at a block boundary and continue later, because its state there is exactly
  the reference loop's. That is an engine feature, not an ISA one.

### E5. Architecture

```text
source ──> lowering ──> vm-isa-2 artifact ──> verify ──> VerifiedArtifact
                        (the contract: hashed,            │
                         pinned, lifted, fuzzed)          ├─ decoded form: per function, the
                                                          │  instructions, heights, blocks, block gas
                                                          │
              ┌───────────────────────────────────────────┼──────────────────────────┐
              ▼                                           ▼                          ▼
      reference loop                              register engine              milkybar-symvm
      defines the semantics;                      every unobserved run;        lifts the same
      serves every Observer;                      same Outcome, checked        decoded form
      takes over at the edges                     against the reference loop
```

1. **The ISA is the contract and does not move.** Everything that names a
   program names `vm-isa-2` bytes: `function_hash`, the manifest's
   `body_sha256`, symvm's pins, the certificates. Register code is derived,
   never stored in an artifact, never hashed.
2. **The reference loop is the semantics.** With the `milkybar-lang`
   interpreter gone, `vm.rs` is the only executable definition of what a
   program means. It stays small and plain, it alone emits `Event`s, and
   `execute_observed` always runs it, so `lower ct`, `TraceDigest`, the
   fuzzers' coverage and symvm's lockstep see exactly what they see today.
3. **The register engine is the default for `execute`.** It lives in
   `milkybar-vm` (safe Rust, no dependencies), translates a function the
   first time it is called and caches the result by `function_hash`.
4. **`verify` exports what it already computes.** The verifier works out
   every instruction's height and the block structure and then discards
   them. A public decoded form (instruction, immediate, height, block, block
   gas) feeds the translator, and lets symvm drop its own decoder and
   `cfg.rs` for the VM's, which removes one of the two copies §4.9 worries
   about.
5. **The host is the kernel.** Scheduling, the network, randomness and state
   persistence stay in `milkybar-host`. Its job grows sideways: run
   independent executions in parallel, and keep translated code across them.
6. **Compilation is linked, not repeated.** See E7.

### E6. Exactness

The register engine is correct only if no caller can tell it from the
reference loop. The rules:

- **Same `Outcome`, always**: class, output, `gas_used`, revert origin, trap
  kind and trap pc.
- **Out of gas.** A block is entered on the fast path only if the remaining
  gas covers its static gas. `Outcome::OutOfGas` carries no pc and reports
  the whole limit, so a dynamic charge that fails mid-block needs no
  position, only the right decision: the charge is compared against the
  remaining gas plus the static gas of the block's instructions that have
  not run yet.
- **Memory and stack limits.** Each block records its highest stack. It is
  entered on the fast path only if live memory plus that stack fits the
  profile; every memory growth checks the limit with the instruction's own
  height, which is static.
- **Leaving for the reference loop.** When a block's entry check fails, the
  engine hands the frames to the reference loop at that block boundary,
  where slot `i` is register `i`, and the reference loop finishes the run.
  Every out-of-gas or limit outcome near the boundary is then produced by
  the code that defines it.
- **Traps inside a block** (a memory limit at a growth, `ArgdataOutOfBounds`,
  `TRAP`) report the reference pc, kept per register instruction, and
  refund the static gas of the block's instructions after the trapping one.
- **Constant time.** Translation depends only on code. The engine calls the
  same `U256` and precompile functions, adds no branch on a value that the
  reference loop does not have, and has no value-dependent fast path (E3).
  `scripts/check-ct-asm.sh` extends to the engine's handlers.
- **Gas schedule 2 is untouched.** Prices were set as `ceil(1.5 k t)` against
  bytecode at `k` = 0.409 gas/ns (section 6). Faster bytecode raises `k`
  for bytecode only; no precompile gets slower, so the longest a unit of gas
  can take is unchanged, and so is the time a gas limit bounds. Decision 7
  then reads as a rule about the reference loop. If the owner wants prices
  to track the fast engine, that is schedule 3.

The test is the one symvm already uses on its own step loop, lockstep:

- every protocol under `examples/`, every `lib/lang` and `examples/lang`
  test block and the lowering fuzz run on both engines and must give equal
  `Outcome`s;
- each is run again under gas limits swept across its own gas use, and
  under memory limits swept across its own peak, so every block boundary is
  an out-of-gas point and a hand-over point in some run;
- the hand-over is forced at random blocks in a test build, which must not
  change any `Outcome`.

### E7. The compile path

Execution at 3x leaves compilation at about 60 times a session (E1), so this
matters more for wall time than anything in the engine. None of it touches
the ISA.

1. **Type-check once.** `generate` and `artifact::prepare` each compile the
   generated program; carry the checked program from one to the other.
2. **Lower a library function once.** A function's code depends only on
   itself and its callees (the rework's R1 to R5 made it so, and
   `body_hash.rs` holds it). Lower each function to a relocatable body once
   per process, keyed by the function's identity in the checked program, and
   assemble each artifact from cached bodies and its import lists. The
   import table is already the relocation format.
3. **Keep it across processes** under `target/`, keyed by `function_hash` and
   the lowering's version, as symvm caches summaries.
4. **Translate lazily** (E3), with the same key.

### E8. What only a new ISA can give

Two costs survive the register engine because the bytes hide what the
lowering knew. Both belong to a later `vm-isa-3`, each on its own evidence.

- **Frame locals.** A scalar local lives in frame memory, so reading it is
  an address check and a 32-byte big-endian load, and 28% of the register
  instructions executed are these (E3). The translator cannot turn a memory
  slot into a register: memory is byte-addressed and an aggregate's address
  is a value, so it cannot rule out another access to the same bytes. The
  lowering can, for every scalar whose address is never taken. The smallest
  change that carries this is word-sized frame locals read and written by
  index (`LGET n`, `LSET n`, with a count per function in a new
  function-table field), which is a stack-ISA addition, not a register ISA.
  The verifier bounds the index, the translator maps a local straight to a
  register, and symvm tracks a local as it tracks a stack word, which is
  simpler than its per-byte memory tags. Gas would fall with it (a `PUSH`
  and an `MLOAD` cost 6 today).
- **Widths.** 97% of word operations fit in 64 bits (E1), and the language
  knows each value's type. Typed narrow locals and operations would let the
  engine use one limb instead of four. This is a larger change (the
  verifier gains types) and should wait for the measurement below.

**Gate for starting `vm-isa-3`:** the register engine is the default, and a
profile of it shows constant-address memory traffic above 20% of its time on
the protocol sessions. If it does not, the ISA stays.

### E9. Milestones

Each is one small PR with its own acceptance, gated on CI plus
`check-heldout.sh` and `check-corpus.sh --soundness-only`.

1. **X0, this design** and `scripts/measure-vm-engine.sh`.
2. **X1, reference loop bookkeeping** (finding 3). Acceptance: every
   `Outcome`, gas figure and `TraceDigest` unchanged; the script shows at
   least 1.1x.
3. **X2, decoded form.** `VerifiedArtifact` exposes per-function
   instructions, heights, blocks and block gas. API only. Acceptance: a test
   checks it against a second pass over the code; symvm's `cfg.rs` moves
   onto it in a follow-up with lockstep at 0 drift.
4. **X3, register engine, opt-in.** `execute_fast` beside `execute`, with
   all of E6 and its three tests. Acceptance: equal `Outcome`s everywhere,
   and at least 3x on the script's protocol row.
5. **X4, the default.** `execute` uses the engine; `execute_observed` and a
   `--reference` flag keep the reference loop. Lazy translation and the
   cache by `function_hash`. Acceptance: verdicts, outputs and gas of
   `check-examples.sh`, `check-lang-libs.sh` and `check-conformance.sh`
   unchanged.
6. **X5, compile path** (E7), in the order listed. Acceptance: identical
   artifact bytes and `body_sha256` values; the script's compile total at
   most a third of X0's.
7. **X6, parallel host.** Sessions, fuzz cases and replays on threads.
   Acceptance: identical reports for a given seed at any thread count.
8. **X7, the `vm-isa-3` decision** (E8), on the gate's measurement.

### E10. Risks

- **Two engines.** A divergence is a wrong verdict. E6's sweeps make every
  block boundary a tested edge, the reference loop stays one flag away, and
  an `ATTACK` confirmation can run on both for one release.
- **Translation cost.** Eager translation costs more than it saves on short
  runs (E3). X4 measures cold and warm runs separately.
- **Observed runs stay slow.** `lower ct`, tracing and symvm's lifts run the
  reference loop. They are per-entry or per-sample costs today, not the
  bulk; if that changes, the engine can emit events from the same
  per-instruction table it keeps for traps.
- **The 3x is a prototype's.** It skips E6's checks, which add a compare per
  block and a table per function. The acceptance of X3 is where the number
  is settled.
- **`vm-isa-3` pressure.** Frame locals are attractive and cheap to describe.
  They still re-pin every function and touch symvm, so they wait for the
  gate.

### E11. Owner decisions, each with a recommendation

1. **Keep `vm-isa-2` and add a register engine behind it** rather than a
   register ISA. Recommended: yes.
2. **No kernel or scheduler in the VM;** the host schedules. Recommended:
   yes.
3. **The reference loop stays, as the definition and for observers.**
   Recommended: yes. The alternative, events from the register engine, makes
   the fast path the specification.
4. **Schedule 2 stays as priced** when bytecode gets faster (E6).
   Recommended: yes.
5. **No value-dependent fast paths in the engine,** although the VM runs test
   secrets only for now. Recommended: yes; they gain 3%.
6. **Order:** X1 to X4, then the compile path. Recommended: if wall time of
   the test and example sweeps is what hurts today, do X5 first; it is
   independent of the engine and the larger saving.
7. **`vm-isa-3` waits for the gate in E8.** Recommended: yes.
