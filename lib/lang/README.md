# Milkybar implementation-tier libraries: Keccak, secp256k1, Ed25519

Real library code in the implementation subset (`design/lang-subset.md`,
`lang-subset-1`), built on the two programs in `examples/lang/`, and checked
against the generated conformance vectors under
`conformance/vectors/generated/`. With `--public`, the Keccak library is also
checked against every pinned public hash vector under
`conformance/vectors/upstream/`: NIST CAVP SHA3-256 and SHAKE256, the Keccak
team `ShortMsgKAT_256`, and the XKCP Keccak-f[1600] examples. With `--tier-a`,
the harness also runs the nine declared tier A law suites from
`design/conformance-tiers.md` §2 (hash determinism, group commutativity and
associativity, scalar composition `a(bP) = (ab)P` for both curves, `(a+b)B` for
Ed25519, and Ed25519 torsion/cofactor checks), with every expected value
computed by an independent Python oracle from the fixed seed
`milkybar-tier-a-laws-v1`. The curve and signature public suites, the signature
generated suites, and signature tier A obligations are not run. That check is
**partial coverage** of `design/conformance-tiers.md`; `tier_b` stays
incomplete in all cases. `ed25519.mb` exposes both the arithmetic `decode`
(full-curve canonical encodings, used by the existing vector suite) and
`decode_strict` (identity, small-order and mixed-order encodings rejected per
Section 2 A.1.3); with `--tier-a` all nine law obligations can pass and the
record prints `tier_a=complete` while `tier_b` stays `incomplete`. What is and
is not covered is listed in `design/lang-library-costs.md` §2.1.

These files are libraries, not protocol files and not examples. The subset has
no modules or imports, so a consumer includes one of these files verbatim at
the top of its own program; the conformance runner does exactly that.

| File | Contents |
|---|---|
| `keccak.mb` | Keccak-f[1600] on a flat `[u64; 25]` state, byte-level load/store, and the sponge: `sha3_256`, `keccak_256`, `shake256` |
| `secp256k1.mb` | field and scalar arithmetic, affine and Jacobian group arithmetic, SEC1 encode/decode with canonical-only rules |
| `ed25519.mb` | field and scalar arithmetic, extended-coordinate Edwards arithmetic, RFC 8032 encode/decode with the strict rules, plus `decode_strict` for prime-order subgroup consumers |

Every file also has self-tests that run standalone, so
`milkybar lang run lib/lang/secp256k1.mb` is a quick smoke test. The vector
run is `scripts/check-lang-libs.sh`; it is the whole of the checking done here,
not a tier A+B gate. With `--tier-a` its record shows `tier_a=complete` only
when every declared law obligation passes all materialized tests with 0
mismatches, 0 aborts and 0 skipped; `tier_b` stays incomplete.

## Interface

Arithmetic that can reject returns a struct with an `ok` flag; the subset has
no sum types and no `?`, so a caller threads the flag itself.

```text
struct FRes { ok: bool, v: u256 }      // ok = inputs were canonical, op defined
```

`ok == false` is a declared rejection: an input outside `[0, m)`, an inverse of
zero, or a non-residue square root. It is never a wrapped result.

### keccak.mb

```text
const RATE: u64 = 136
fn keccak_f(a: [u64; 25]) -> [u64; 25]        // FIPS 202 lane order, i = x + 5*y
fn load_state(b: bytes) -> [u64; 25]          // 200 bytes, little-endian lanes; short input zero-extended
fn store_state(s: [u64; 25]) -> [u8; 200]
fn absorb(msg: bytes, suffix: u8) -> [u64; 25]
fn sha3_256(msg: bytes) -> [u8; 32]           // suffix 0x06
fn keccak_256(msg: bytes) -> [u8; 32]         // suffix 0x01
fn shake256(msg: bytes, out_len: u64) -> [u8; 512]   // suffix 0x1f; first out_len bytes are the output
```

`shake256` returns a fixed 512-byte array because the subset has no cheap way
to build a variable-length `bytes` value; `out_len > 512` is a rejection
(`assert`), not a truncation.

### secp256k1.mb

```text
struct Point { x: u256, y: u256, inf: bool }  // affine; inf = true is the point at infinity
struct PRes { ok: bool, p: Point }
struct Enc { len: u64, b: [u8; 65] }          // 1 (infinity), 33 (compressed), 65 (uncompressed)

const P, N: u256                              // field prime, group order
const G: Point

fn fadd, fsub, fmul, fneg, finv, fsqrt(a[, b]: u256) -> FRes
fn sadd, ssub, smul, sneg, sinv(a[, b]: u256) -> FRes
fn scalar_canonical(k: u256) -> bool
fn padd(a: Point, b: Point) -> Point
fn pdbl(a: Point) -> Point
fn pneg(a: Point) -> Point
fn pmul(k: u256, p: Point) -> Point           // k * p, any 256-bit k; k = 0 or inf gives inf
fn on_curve(p: Point) -> bool
fn from_be32(b: [u8; 32]) -> u256
fn to_be32(v: u256) -> [u8; 32]
fn encode(p: Point, compressed: bool) -> Enc
fn decode(b: bytes) -> PRes                   // 00, 02/03 || x (33), 04 || x || y (65)
fn pmul_checked(k: u256, b: bytes) -> PRes    // canonical k < N and decodable b, else ok = false
```

`decode` rejects wrong lengths, hybrid prefixes `06`/`07`, coordinates `>= P`,
non-residue `x` in a compressed encoding, and off-curve `04` encodings.

`pmul` and `emul` accept any 256-bit scalar and any point value in their own
representation; they do not look at encodings and cannot reject. A consumer
that takes a scalar and an encoded point should call `pmul_checked` or
`emul_checked`, which enforce the canonical-scalar and decodable-point rules
of the conformance interface and return the `ok` flag.

### ed25519.mb

```text
struct EPoint { x: u256, y: u256, z: u256, t: u256 }   // extended coordinates
struct ERes { ok: bool, p: EPoint }

const P, L: u256                              // field prime 2^255 - 19, group order
const B: EPoint                               // base point

fn fadd, fsub, fmul, fneg, finv, fsqrt(a[, b]: u256) -> FRes
fn sadd, ssub, smul, sneg, sinv(a[, b]: u256) -> FRes
fn scalar_canonical(k: u256) -> bool
fn identity() -> EPoint
fn eadd(a: EPoint, b: EPoint) -> EPoint       // RFC 8032 section 5.1.4, complete
fn edbl(a: EPoint) -> EPoint
fn eneg(a: EPoint) -> EPoint
fn emul(k: u256, p: EPoint) -> EPoint         // k * p, any 256-bit k
fn on_curve(p: EPoint) -> bool
fn epoint_eq(a: EPoint, b: EPoint) -> bool
fn from_le32(b: [u8; 32]) -> u256
fn to_le32(v: u256) -> [u8; 32]
fn encode(p: EPoint) -> [u8; 32]
fn decode(b: bytes) -> ERes                   // canonical arithmetic decode; full-curve points accepted
fn decode_strict(b: bytes) -> ERes            // canonical decode that rejects identity, torsion and mixed-order points
fn emul_checked(k: u256, b: bytes) -> ERes    // canonical k < L and decodable b, else ok = false
```

`decode` enforces the RFC 8032 canonical arithmetic rules: exactly 32 bytes,
`y < P` after clearing bit 255, a recovered `x` that satisfies the curve
equation, and a re-encoding that reproduces the input (which rejects a set
sign bit when `x = 0`). Small-order and mixed-order canonical points are
accepted by `decode`; the existing vector suite exercises that entry.

`decode_strict` applies `decode` and then rejects the identity and any point
outside the prime-order subgroup `<B>`: the curve group order is `8*L` with
`gcd(L, 8) = 1`, so `[L]P == identity` exactly when `P` has no torsion
component, and rejecting the identity as well leaves order `L`. It is the
entry for consumers that require prime-order canonical encodings per
`design/conformance-tiers.md` §2 A.1.3 (public keys and verification); the
tier A torsion/cofactor tests call `decode_strict`.

## Conformance run

```sh
scripts/check-lang-libs.sh                 # self-tests + four generated suites (~4 s)
scripts/check-lang-libs.sh --public        # also every pinned public hash vector (~24 s)
scripts/check-lang-libs.sh --tier-a        # also the nine declared tier A law suites (opt-in, ~9 s)
scripts/check-lang-libs.sh --tier-a --negative  # tier A negative control (assertion mismatch)
scripts/check-lang-libs.sh --public --negative  # public hash negative control
scripts/gen-lang-vectors.py                # only regenerate target/lang-vectors/*.mb
scripts/gen-lang-vectors.py --public       # also the public-suite files
scripts/gen-lang-vectors.py --tier-a       # also the tier A law suites
scripts/gen-lang-vectors.py --tamper secp256k1_arith#40   # non-vacuity check
```

The generator reads the committed vector files, appends one `test` block per
vector to the library source, and writes `target/lang-vectors/<suite>.mb`. One
test per vector means a failure names exactly one vector. A `ERR` vector
asserts the library reports `ok == false`; a positive vector asserts both
`ok == true` and the exact value, so an implementation that always returns
"invalid" fails as loudly as one that returns a wrong number.

The runner prints per suite `vectors / passed / failed / aborted / checks /
materialized / asserts / sha256 / policy / fuel`, a final record line with the
manifest hash, a library content hash, explicit `coverage=partial`,
`tier_a=<complete|incomplete>` and `tier_b=incomplete` labels, tier A counts
(declared / executed / skipped / aborted / mismatched / obligations / seed),
and the list of suites and obligations it did not run. Without `--tier-a`
every tier A law suite prints `status=skipped reason=not-requested` with its
full declared count and the record carries `tier_a=incomplete
tier_a_status=skipped`. With `--tier-a` the record shows `tier_a=complete`
only when all nine declared obligations executed every materialized test with
0 mismatches, 0 aborts and 0 skipped; otherwise `tier_a=incomplete` and
`tier_a_status=failed`. `tier_b` stays `incomplete` in every case.
`LANG_LIBS_TAMPER=<suite>#<index>` flips one expected value and the run must
fail; that is how the harness is shown not to be vacuous.

### Pinned public hash suites

`--public` reads the pinned upstream files in place, after verifying each one
against `conformance/vectors/MANIFEST.sha256`; no vector is copied into this
repository. The 2,114 hash vectors are the SHA3-256 ShortMsg+LongMsg set (237),
the SHAKE256 ShortMsg+LongMsg+VariableOut set (1,619), Keccak-256
`ShortMsgKAT_256` (256), and the two XKCP Keccak-f[1600] input/final-state
examples. Each suite line reports, distinctly:

```text
lang-vectors-public: <suite> status=ok|failed|skipped declared=N materialized=N
  asserts=N executed=N mismatched=N aborted=N skipped=N extra=N
  source=upstream/... source_sha256=<pin> policy=...
```

`materialized` counts the `test "<suite>#<n>"` blocks the generator emitted and
`asserts` counts the assertions in them; a run whose blocks or assertions fall
short of the declared vectors fails even if every executed block passed.
`executed` counts `ok:` lines, `mismatched` counts assertions that failed, and
`aborted` counts traps, resource exhaustion and vectors with no result line.
Without `--public` every public suite prints `status=skipped
reason=not-requested` with its full declared count, and the record line carries
`public_hash_vectors=skipped`. A complete `--public` run records
`public_hash_vectors=complete` and `public_vectors=2114`. `tier_b` stays
`incomplete` because the curve and signature public suites are not run;
`tier_a` is reported separately from the tier A law suites below and is not
affected by `--public`.

The charged-allocation budget for these suites is 2 GiB
(`LANG_LIBS_PUBLIC_MEM`): the charged footprint grows quadratically with
message size, and the largest NIST long message (13,836 bytes) charges 755 MB
while peak resident memory stays near 22 MiB. The byte counts are model
accounting, not host allocation.

`--negative` generates one suite with `--tamper <suite>#<index>` (default
`sha3_256_short#0`, or `tier_a_hash_determinism#0` when `--tier-a` is set;
`LANG_LIBS_NEGATIVE` accepts either a public hash suite or a `tier_a_...` law
suite) and requires exactly that vector to be reported as an assertion
mismatch, every other declared vector to pass, no trap or resource abort
anywhere in the suite, and a non-zero exit. It prints
`negative-control=detected` or fails the run. That is the control that the
generated assertions read the vector's expected value rather than passing
vacuously; a resource abort on the selected vector is reported as not
detected, not as a detection.

### Tier A law suites (opt-in `--tier-a`)

`--tier-a` generates and runs nine suites, one per declared obligation, with
29 tests total. Expected values and sampled inputs are produced by an
independent Python oracle in `scripts/gen-lang-vectors.py`: `hashlib` for
SHA3-256 and SHAKE256, a pure-Python Keccak-f[1600] sponge for Keccak-256 and
the permutation, and pure-Python affine secp256k1 and Ed25519 arithmetic. The
oracle self-checks known constants (Keccak-256 empty digest, `N*G = infinity`,
`L*B = identity`, the order-2/order-4 torsion encodings, `gcd(L, 8) = 1`)
before emitting a suite; the library under test supplies no expected value.
Inputs are derived deterministically by SHA-256 counter mode from the recorded
seed string `milkybar-tier-a-laws-v1`. Every suite line carries
`executed/mismatched/aborted/skipped/extra`, materialized block and assertion
counts, the seed, policy and summed fuel, and is reported as executed (with
count), skipped (with full declared count) or aborted (with count) distinctly.

| Suite | Tests | Obligation |
|---|---|---|
| `tier_a_hash_determinism` | 12 | Repeated `sha3_256`, `keccak_256` and 32-byte `shake256` calls on lengths 0, 1, 135, 136, 137, 271, 272, 273 agree with each other and with the independent expected digest; domain outputs are distinct; `keccak_f` repeated on all-zero, all-one, structured and seeded-nonzero 200-byte states matches exact expected state |
| `tier_a_secp_commutativity` | 2 | sampled `padd(P, Q) = padd(Q, P)` with independent expected point |
| `tier_a_secp_associativity` | 2 | sampled `padd(padd(P, Q), R) = padd(P, padd(Q, R))` |
| `tier_a_secp_scalar_composition` | 1 | sampled `a(bP) = (ab)P`; `smul(a, b)` matches the scalar product |
| `tier_a_ed_commutativity` | 2 | sampled `eadd(P, Q) = eadd(Q, P)` with independent expected point |
| `tier_a_ed_associativity` | 2 | sampled `eadd(eadd(P, Q), R) = eadd(P, eadd(Q, R))` |
| `tier_a_ed_scalar_composition` | 1 | sampled `a(bP) = (ab)P`; `smul(a, b)` matches the scalar product |
| `tier_a_ed_scalar_add` | 2 | sampled `(a+b)B = aB + bB` for `sadd(a, b)`, including a case where `a + b >= L` |
| `tier_a_ed_torsion_cofactor` | 5 | `h = 8`, `gcd(L, 8) = 1`; pure torsion candidates of order 2, 4 and 8 and a mixed `P+T` point must be rejected by `decode_strict` (`d.ok == false`); a prime-order `decode_strict` is accepted and has `q*decode(b) = identity`; `(L & 7) == 5` checks `L mod 8` and therefore `gcd(8, L mod 8) = 1` |

The Ed25519 torsion suite enforces the Section 2 A.1.3 requirement that
canonical decode reject subgroup/torsion candidates when cofactor `h > 1`,
using the `decode_strict` entry; the generator independently checks
`gcd(L, 8) = 1` before emitting. The arithmetic `decode` keeps its documented
full-curve behaviour and remains covered by the existing `ed25519_arith`
vectors and self-tests. With `decode_strict` all five torsion tests pass,
`--tier-a` reports 9/9 obligations and 29/29 tests with 0 mismatches, 0
aborts and 0 skipped, exits 0, and the record prints `tier_a=complete
tier_b=incomplete`.

The four default generated vector suites fit the interpreter's defaults: their
heaviest vector tests are 7.45M fuel (`secp256k1_arith#87`) and 53.0 MiB of
charged allocation (`hashes#207`) against the default 10M / 64 MiB. The tier A
law suites do not fit those defaults: their per-test maxima are 19,018,252 fuel
(`tier_a_secp_scalar_composition#0`) and 101,253,888 B of charged allocation,
96.6 MiB (`tier_a_hash_determinism#7`; tests `#3`..`#7` exceed 64 MiB, and the
composed scalar-law tests, `tier_a_ed_torsion_cofactor#4`, and hash `#6`/`#7`
exceed 10M fuel). Running a tier
A suite directly under the interpreter defaults hits `OutOfGas` or
`MemoryLimit`. The runner therefore raises the budget to `--fuel 2000000000
--mem 268435456` for all generated suites, including `--tier-a`, so a suite
that does several point operations per test, or a signature suite built on
these libraries, does not hit a limit for the wrong reason. Override with
`LANG_LIBS_FUEL`, `LANG_LIBS_MEM` and `LANG_LIBS_PUBLIC_MEM`.

## What is not here

No signature schemes (ECDSA, BIP-340, Ed25519 sign/verify), so the
`secp256k1_sign.vec` and `ed25519_sign.vec` suites and the Wycheproof,
BIP-340 and RFC 8032 public suites are not run. No signature tier A
obligations are run. The tier A law suites check Ed25519 subgroup rejection
through `decode_strict`; the arithmetic `decode` intentionally accepts
full-curve canonical points and stays covered by the existing vectors.
`tier_a=complete` covers the declared hash and group law obligations above,
not any signature-library obligation. There is no manifest re-verification
beyond the per-file pins the generator checks. No SHA-2, no SHAKE beyond 512
bytes per call, no field inversion by Fermat outside the exponentiation loop,
no constant-time claim of any kind: the double-and-add loops and the
Montgomery limb code are ordinary variable-time code, and nothing in this
directory is side-channel hardened.

Costs and the language gaps hit while writing this code are in
[`design/lang-library-costs.md`](../../design/lang-library-costs.md).
