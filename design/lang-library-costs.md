# Library code costs and language-subset gaps (Keccak, secp256k1, Ed25519)

Status: measured evidence, 2026-12-17. This is not a security claim, not a
verdict, and not a VM gas schedule. It records what real library code costs on
the reference interpreter and which parts of `lang-subset-1` made that code
awkward to write, as input to the precompile decision.

Everything here is evidence over the four generated differential suites in
`conformance/vectors/generated/`, the opt-in tier A law suites (`--tier-a`),
the opt-in pinned public hash suites (`--public`), and single-operation probes
on one machine. That is **partial coverage of
[`conformance-tiers.md`](conformance-tiers.md)**: `tier_b` is incomplete even
when both opt-ins run, and `tier_a` currently remains incomplete because the
Ed25519 torsion/cofactor rejection obligation fails against the library's
declared full-curve decode policy; signature schemes are not implemented.
§2.1 states exactly what is missing. Nothing here proves a library body, and
no number here is a bound on a compiled backend.

## 1. What was built

`lib/lang/` holds three libraries in `lang-subset-1`, built on the Keccak-f
and 256-bit modmul programs in `examples/lang/`:

- `keccak.mb` — Keccak-f[1600] on a flat 25-lane state, byte load/store, and
  the sponge (SHA3-256, Keccak-256, SHAKE256).
- `secp256k1.mb` — field and scalar arithmetic, affine and Jacobian group
  arithmetic, SEC1 encoding and canonical-only decoding.
- `ed25519.mb` — field and scalar arithmetic, extended-coordinate Edwards
  arithmetic, RFC 8032 encoding and strict decoding.

`scripts/gen-lang-vectors.py` turns the committed vector files into one
`test` block per vector appended to the library source, and
`scripts/check-lang-libs.sh` runs the four suites plus the libraries' own
self-tests. The interface and the vector-to-call mapping are in
[`lib/lang/README.md`](../lib/lang/README.md).

## 2. Conformance result

Run on 2026-12-17 with `target/release/milkybar` (Apple M5 Pro, arm64, macOS
25.6, rustc 1.100.1), interpreter options `--fuel 2000000000 --mem 268435456`:

| Suite | Vectors | Result | Fuel (sum) | Content hash (sha256, first 12) |
|---|---|---|---|---|
| `keccak_f` | 64 | 64 passed, 0 failed | 53,700,160 | `2d1917ef7cf0` |
| `hashes` | 208 | 208 passed, 0 failed | 337,259,499 | `7c7fbc27984d` |
| `secp256k1_arith` | 115 | 115 passed, 0 failed | 33,246,949 | `7ff3c4cc41fc` |
| `ed25519_arith` | 109 | 109 passed, 0 failed | 87,092,056 | `2c279748696a` |

496 vectors, 0 mismatches, 0 aborted, wall clock about 4.5 s (suites run
concurrently). The runner prints the manifest hash
(`569ab91f5849b8b553a722c4e58570973bcab662b4eaf2ae49760cc5b0b7ca56`), a
library content hash, and an explicit coverage label (`coverage=partial
tier_a=incomplete tier_b=incomplete` by default; `--tier-a` makes the tier A
counts visible and prints `tier_a=complete` only if all nine law obligations
pass, while `tier_b` stays `incomplete`), so a default result record cannot be
mistaken for the tier A+B record of §4.1.

Non-vacuity was checked by flipping one expected value in each suite
(`LANG_LIBS_TAMPER=<suite>#<index>`): the run reports exactly that vector as
failed and exits 1. A library that always returned "invalid" fails the positive
vectors; one that ignored canonicality fails the `ERR` vectors.

The opt-in tier A run (`--tier-a`) on the same interpreter materialized all
nine declared law suites, 29 tests, in about 8.6 s wall clock: 25 tests passed
(`executed=25`), 0 aborted, 0 skipped, and 4 assertion mismatches, all in
`tier_a_ed_torsion_cofactor` (order-2/order-4/order-8 pure torsion and mixed
`P+T` encodings are accepted by the current full-curve decode policy instead
of rejected), so it printed `tier_a=incomplete tier_b=incomplete
tier_a_status=failed tier_a_obligations=8/9` and exited 1. The prime-order
`q*decode(b)=identity` and `gcd(L,8)=1` checks in that suite passed. The
tamper check and `--tier-a --negative` still require an assertion mismatch
(the hash negative control reports one named mismatch and 11 of 12 vectors
passing, with the overall run also exiting 1 while the torsion obligation
fails).

### 2.1 What this run covers, and what it does not

**Covered by the default run:** the four generated differential suites named
above, every vector in them, and the libraries' own self-tests. Within those:

- Keccak-f[1600] permutations on the zero, all-ones and pattern states plus 61
  generated states; SHA3-256, Keccak-256 and SHAKE256 tested as distinct
  domain-separated functions; message lengths that bracket the 136-byte rate
  (0, 1, 135, 136, 137, 271, 272, 273, 511, 512, 1024) and SHAKE output lengths
  from 0 to 512.
- Field and scalar arithmetic at zero, one, `p-1`/`n-1`, `p`/`n` (rejected),
  random values, and `2^64`/`2^128`/`2^192`/`2^255` limb boundaries through the
  Montgomery differential self-tests.
- Group operations on the generator, its multiples, the identity,
  cancellation (`P + (-P)`), doubling and random points; generator order
  (`n*G = identity`, `(n-1)*G = -G`, `L*B = identity`, `(L-1)*B = -B`); the
  scalar-addition law `(a+b)G = aG + bG`; canonical scalar range; encode/decode
  round-trips; and canonical decode rejecting wrong lengths, out-of-field and
  off-curve coordinates, hybrid prefixes, non-canonical encodings and the
  negative-zero encodings.
- Non-vacuity (one tampered expected value per suite must fail), counts,
  content hashes and the manifest hash in the printed record.

**Covered with opt-in flags:**

- `--public` runs every pinned public hash vector (2,114 vectors): NIST CAVP
  SHA3-256 and SHAKE256 ShortMsg/LongMsg/VariableOut, the XKCP Keccak-f[1600]
  examples, and the Keccak team `ShortMsgKAT_256`. Each suite line reports
  executed, skipped and aborted distinctly, and without the flag every suite
  is `status=skipped reason=not-requested` with its full declared count.
- `--tier-a` runs nine declared tier A law suites with 29 tests:
  `tier_a_hash_determinism` (12 tests; repeated SHA3-256, Keccak-256 and
  SHAKE256 calls on boundary lengths and repeated Keccak-f on edge states with
  exact independent expected values), commutativity, associativity and
  `a(bP) = (ab)P` for secp256k1 and Ed25519, `(a+b)B` for Ed25519 including a
  sum `>= L`, and `tier_a_ed_torsion_cofactor` (5 tests; `gcd(L, 8) = 1` and
  `(L & 7) = 5`, order 2/4/8 torsion candidates and mixed `P+T` rejected by
  `decode`, and prime-order `q*decode(b) = identity`). The expected values
  come from an independent Python oracle in `scripts/gen-lang-vectors.py`
  (hashlib, pure-Python Keccak-f[1600], secp256k1 and Ed25519 arithmetic) with
  the recorded fixed seed `milkybar-tier-a-laws-v1`; the library under test is
  not consulted. The record is `tier_a=complete` only when all nine
  obligations pass every materialized test with 0 mismatches, 0 aborts and 0
  skipped; without the flag it is `tier_a=incomplete tier_a_status=skipped`;
  `tier_b` stays `incomplete`. With the current Ed25519 decode policy the
  torsion rejection assertions fail (4 mismatches), so `--tier-a` reports
  `tier_a=incomplete tier_a_status=failed` and exits 1.
- `--negative` (also with a `tier_a_...` target via `LANG_LIBS_NEGATIVE`)
  requires exactly one named vector to fail an assertion, every other declared
  vector to pass, no trap or resource abort anywhere in the suite, and a
  non-zero exit. A resource abort on the selected vector is reported as not
  detected, not as a detection.

**Not covered / failing — tier A obligations:**

- Ed25519 subgroup rejection at decode is a declared tier A obligation and
  currently fails: the library accepts small-order and mixed-order canonical
  encodings by documented design and leaves subgroup rejection to signature
  verification, which is not implemented. The torsion suite asserts rejection
  per Section 2 A.1.3; changing the library policy needs a library/owner
  decision. A `prime_order_group` model needs that rejection (or explicit
  subgroup checking) at the verification layer.
- Signature library obligations (public-key derivation, deterministic or
  seeded-randomized signatures, tamper corpus, domain separation): no
  signature scheme is implemented here.
- Per-test resource breakdown in the record line: raw interpreter output has
  per-test fuel and allocated bytes; the record prints summed suite fuel and
  the seed, not an individual profile for each test.

**Not covered — tier B:**

- Without `--public`, all pinned public hash suites are skipped. Even with
  `--public`, the curve and signature public suites are not run: Wycheproof
  ECDSA/ECDH, BIP-340, RFC 8032 §7.1 and Wycheproof Ed25519.
- The two signature generated suites (`secp256k1_sign.vec`,
  `ed25519_sign.vec`): no signature scheme is implemented, and this slice was
  scoped to field and group arithmetic.
- Manifest re-verification: the runner prints the manifest hash; the generator
  checks each public source file against its per-file pin before parsing, but
  the runner does not re-hash every committed file. `scripts/check-conformance.sh`
  owns the full manifest check.

Full tier B remains the project target for hashes and curves. Meeting it needs
a signature implementation (or an explicit decision to scope signatures out)
and adapters for the pinned curve/signature public suites; this document does
not attempt that and does not claim it.

## 3. Per-operation cost

Fuel is the reference schedule of `design/lang-subset.md` §5.4: one unit per
executed IR node, ten per call, three per slice, and a charge per 32-byte word
allocated or copied. It is deterministic and model-relative. Wall clock is
empirical on the machine above; the interpreter is not the target machine.

| Operation | Fuel | Wall clock | Rate on the interpreter |
|---|---|---|---|
| `keccak_f` (one permutation) | 571,708 | 6.0 ms | 166 perms/s |
| `sha3_256`, 64-byte message | 588,540 | 6.3 ms | 159 hashes/s |
| `sha3_256`, 1024-byte message | 4,863,677 | 51 ms | 19.5 hashes/s |
| secp256k1 `fmul` (Montgomery) | 1,615 | 58 us | 1.7e4 mults/s |
| secp256k1 `fmul_ref` (double-and-add) | 12,738 | 0.39 ms | 2.6e3 mults/s |
| secp256k1 `finv` | 803,451 | 27.6 ms | 36 inversions/s |
| secp256k1 `fsqrt` | 801,879 | 33.6 ms | 30 roots/s |
| secp256k1 `padd` (affine, one inversion) | 808,710 | 31 ms | 32 adds/s |
| secp256k1 `pmul` | 6,257,712 | 0.34 s | 2.9 mults/s |
| secp256k1 `decode`, compressed 33-byte | 805,968 | ~28 ms | ~36 decodes/s |
| secp256k1 `decode`, uncompressed 65-byte | 6,765 | 0.21 ms | 4.8e3 decodes/s |
| Ed25519 `fmul` (Montgomery) | 1,615 | 55 us | 1.8e4 mults/s |
| Ed25519 `finv` | 809,966 | 21.2 ms | 47 inversions/s |
| Ed25519 `eadd` | 15,083 | 0.39 ms | 2.6e3 adds/s |
| Ed25519 `edbl` | 13,268 | 0.37 ms | 2.7e3 doublings/s |
| Ed25519 `emul` | 5,374,637 | 0.15 s | 6.6 mults/s |
| Ed25519 `decode` (32-byte, needs a square root) | 839,378 | 22.6 ms | 44 decodes/s |
| Ed25519 `encode` (one inversion) | 819,016 | 24.5 ms | 41 encodes/s |

The fuel column is the primary datum: it is deterministic and independent of
host speed. Wall clock follows from it at a rate that depends on the workload,
not on the library: about 9.5e7 fuel per second for the permutation (dense in
`u64` operations) and about 2.8e7 for the limb arithmetic (dense in function
calls and `u128` operations). Wall-clock ratios between two operations are
therefore not the same as their fuel ratios, and the fuel column is what to
compare with other fuel numbers.

Ratios worth carrying forward, all derived from the fuel column:

- One secp256k1 scalar multiplication is **3,377 field multiplications plus
  one inversion** (3,377 + 497 = 3,875 field-multiply equivalents, 6.26M
  fuel). Ed25519 `emul` stays in projective coordinates and is 3,328 field
  multiplications with no inversion (5.37M fuel); encoding the result adds
  the inversion (6.19M).
- One inversion or square root is **497 field multiplications** (Fermat by
  `powmod`). It dominates everything that touches affine coordinates: `padd`
  is 808k fuel against 1,615 for the multiply it uses, and a compressed decode
  is 806k fuel against 6.8k for an uncompressed one.
- One Keccak-f permutation is **354 field multiplications** of fuel, and the
  sponge pays one permutation per 136-byte block, so the permutation is
  essentially the whole hash cost.
- Montgomery multiplication is **7.9x cheaper than the double-and-add
  reference** (1,615 vs 12,738 fuel; 6.7x in wall clock) in the same language.
  The conformance vectors exercise the Montgomery path; the double-and-add
  path is checked against it on a 14x14 differential spread in the
  self-tests.

## 4. What this says about precompiles

These are source-level numbers on the reference interpreter, so they do not
compare directly with the R1 bars (5e4 Keccak-f/s, 5e5 modmuls/s) which are
measured on the optimized stack VM with gas on. Two things do carry over.

**The shape of the workload.** The cost of a curve operation is almost
entirely field multiplications and inversions, and the cost of a hash is
almost entirely the permutation. In a secp256k1 scalar multiplication, 87% of
the fuel is the field multiplications in the group loop and 13% is the single
inversion at the end; because that inversion is itself 505 modular
multiplications, a precompiled field multiply removes about 94% of the total.
A precompiled inversion on its own would remove 13% of a scalar
multiplication, but almost all of the cost of affine addition (808k fuel) and
compressed decoding (806k fuel), where it is 99% of the work. A Keccak-f
precompile removes essentially all of the sponge's cost, leaving byte
handling.

**The algorithm matters as much as the language.** Same language, same
vectors, same interpreter: the double-and-add form from
`examples/lang/modmul256.mb` runs at 2.6e3 mults/s, the Montgomery form at
1.7e4 — 6.6x in rate, 7.9x in fuel. A library author who writes the obvious
code lands 6.6x below what the subset can express. That argues for shipping reference algorithms in the
library layer and measuring them, not only for adding opcodes. It also puts
the R1 bars in perspective for source-level code: interpreted Montgomery is
29x below the 5e5 modmul bar, while interpreted Keccak-f is 300x below its
5e4 bar (166 perms/s). Neither is a statement about compiled bytecode, but the
gap between the two says which primitive a precompile buys the most.

The numbers here say nothing about compiled gas, and the interpreter's
per-node costs are not the VM's; `design/precompile-candidates.md` remains the
measured basis for opcode choices. What this document adds is the operation
counts a user library actually needs, which is the workload a precompile would
be paid for.

## 5. Language-subset gaps

Each item is something the library code had to work around, with the
workaround that was used and what it cost. None of these is a defect: the
subset was specified without them (`design/lang-subset.md` §1.3, §10.3). They
are the concrete instances of those absences.

1. **No 512-bit product or bignum.** The obvious 256x256 multiply does not
   fit. The double-and-add form from `examples/lang/modmul256.mb` works and is
   what `mulmod_ref` keeps, but it is 256 iterations. The shipped multiply is
   a CIOS Montgomery multiply on four 64-bit limbs whose partial products fit
   `u128`; expressing it needed precomputed `n0 = -m^-1 mod 2^64` and
   `R^2 mod m` constants from outside the language, because constant folding
   cannot call functions and the language cannot compute a modular inverse at
   compile time. Cost: about 80 lines of limb code, written twice (once per
   library file, covering two moduli each).

2. **No modules or imports.** A consumer must include the library text
   verbatim. The conformance generator concatenates the library with the
   generated tests, and two libraries cannot be combined in one file without
   renaming: both `secp256k1.mb` and `ed25519.mb` define `FRes`, `addmod`,
   `mulmod`, `fmul`, `finv`, `P`. Any future signature library that needs a
   curve and Keccak in one program has to resolve that by hand.

3. **No generics, traits, or function values.** The same field arithmetic is
   written four times (secp256k1 `p` and `n`, Ed25519 `p` and `L`) with only
   the modulus, `n0` and `R^2` changing. `mulmod` dispatches on `m == P` and
   otherwise assumes `L`/`n`, which is a latent trap: it silently uses the
   wrong Montgomery constants if a third modulus ever appears.

4. **No sum types, `Result`, or `?`.** Every fallible operation returns a
   struct with an `ok` flag and callers thread booleans by hand. `decode`
   becomes a chain of early returns with a shared `pres_bad()` constructor, and
   the failure reason is lost (one bool for "wrong length", "not on curve",
   "non-canonical coordinate", "non-residue"). A caller that wants to
   distinguish them cannot.

5. **No `break`, `continue`, or `while`.** Every loop runs its full range,
   and a nested loop cannot stop the outer one. The measured cost in this code
   is small: `jdbl`/`edbl` short-circuit on the identity, so the leading zero
   bits of a scalar cost almost nothing, and the byte-equality helpers can
   `return` early (they do not, but the language allows it). Recorded because
   it shaped the code: both scalar multiplications are fixed 256-iteration
   loops with a data-dependent branch.

6. **Aggregates are values and every element read is charged as a copy.** A
   four-limb array read costs about 20 fuel and 192 charged bytes more than a
   scalar local (measured: 4 reads from `[u128; 4]` = 115 fuel and 768 B, the
   same values in four locals = 30 fuel and 0 B). `mont_mul` therefore keeps
   its thirteen limb values in local variables and is unrolled by hand; the
   array version would add roughly 600 fuel and 5.5 kB per multiplication,
   about 40% on top of the multiply.

7. **No `[u8; N]` to `bytes` conversion and no endian helpers.** Every
   coordinate conversion is a shift-and-mask loop (`to_be32`, `from_be32`,
   `be_at`, `enc_put32`, `to_le32`, `from_le32`), and decoding reads bytes
   through `b[i]` after a length check. `design/lang-subset.md` §10.3 names
   this absence; the library is the first code to pay for it.

8. **No way to build a one-byte `bytes` value from a `u8`.** Concatenating
   bytes is the only construction, and each concatenation copies its left
   operand. The sponge therefore returns fixed-size arrays (`[u8; 32]`,
   `[u8; 200]`, `[u8; 512]` plus a length) rather than `bytes`, and the
   variable-length `shake256` output carries a 512-byte fixed buffer with a
   contract that the first `out_len` bytes are meaningful. A 256-entry table
   of one-byte literals sliced at run time is the alternative and costs a
   slice per byte.

9. **No recursion.** Not needed at 256 bits, but it rules out a
   limb-generic bignum written as divide-and-conquer; every width is a
   separate unrolled routine.

10. **No IO, RNG, or ambient input.** The conformance harness is a source
    generator: 496 tests with their literals inline, four generated files. Any
    library test against external data has to go through code generation.

11. **`for` bounds are runtime values, loops are not unrolled.** Every
    256-bit routine is a 256-iteration loop; nothing in the subset lets the
    author ask for a constant-trip-count loop that the front end could unroll.

12. **A literal's digit count is not checked, only its value.** A 65-digit hex
    literal with a leading zero is accepted because the value fits `u256`;
    during this work a hand-typed constant with one digit too many silently
    denoted a different value and only an assertion caught it. Vector-heavy
    code needs assertions on every pasted constant. The libraries assert `P`,
    `N`, the base point, `d`, `2d` and `sqrt(-1)` directly; the Montgomery
    constants `n0` and `R^2` are checked only indirectly, by the
    Montgomery-versus-double-and-add differential tests (a wrong `n0` or `R^2`
    changes every product).

## 6. What this does not establish

- No proof of any library body; the vectors are evidence over the tested
  inputs only, per §2 of the tiers document.
- No constant-time or side-channel claim. The scalar-multiplication loops
  branch on key bits and the Montgomery code is ordinary variable-time code.
- No VM gas numbers. Fuel is the reference schedule of `lang-subset.md` §5.4
  and the interpreter is explicitly not a gas oracle (§5.4, §7.3 rule 11).
- No signature conformance: ECDSA, BIP-340 and Ed25519 sign/verify are out of
  scope for this slice, and their vector suites are not run.
- One machine, one build, one run. The fuel numbers are deterministic; the
  wall-clock column would move on another host.
