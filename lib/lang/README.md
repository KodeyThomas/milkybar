# Milkybar implementation-tier libraries: Keccak, secp256k1, Ed25519, SHA-2 and signatures

Real library code in the implementation subset (`design/lang-subset.md`,
`lang-subset-1`), built on the two programs in `examples/lang/`. The original
three libraries are checked by `scripts/check-lang-libs.sh` against the
generated conformance vectors under `conformance/vectors/generated/`; with
`--public`, Keccak is also checked against the pinned public hash vectors
(NIST CAVP SHA3-256 and SHAKE256, the Keccak team `ShortMsgKAT_256`, and the
XKCP Keccak-f[1600] examples). With `--tier-a`, the harness also runs the nine
declared tier A law suites from `design/conformance-tiers.md` §2 (hash
determinism, group commutativity and associativity, scalar composition
`a(bP) = (ab)P` for both curves, `(a+b)B` for Ed25519, and Ed25519
torsion/cofactor checks), with every expected value computed by an independent
Python oracle from the fixed seed `milkybar-tier-a-laws-v1`. The curve public
suites outside the hash/arithmetic paths, the signature generated suites, and
signature tier A obligations are not run by the base runner. The signature
libraries added on top (`sha256.mb`, `sha512.mb`, `ecdsa_secp256k1.mb`,
`ecdh_secp256k1.mb`, `bip340.mb`, `ed25519_sig.mb`) are checked by
`scripts/check-lang-signatures.py`: its bounded default runs RFC 8032 section
7.1, all 19 BIP-340 rows (including all eight secret-key sign/key rows),
focused subsets of the pinned Wycheproof suites and generated signature
vectors; its opt-in `--tier-b` runs the full pinned public signature suites
(all 476 Wycheproof ECDSA rows, all 752 Wycheproof ECDH secp256k1 rows, all
210 Wycheproof Ed25519 rows, all 19 BIP-340 rows and the 5 RFC 8032
vectors). The signature runner does not execute signature tier A
obligations and still samples the full generated signature suites, both of
which tier B also requires, so `tier_b` stays incomplete on all current runs
with `remaining=signature-tier-a-obligations,generated-signature-suites-full`
(plus skipped suites when not requested).
`ed25519.mb` exposes both the arithmetic `decode` (full-curve
canonical encodings, used by the existing vector suite) and `decode_strict`
(identity, small-order and mixed-order encodings rejected per Section 2
A.1.3); with `--tier-a` all nine base-library law obligations can pass and the
record prints `tier_a=complete` while `tier_b` stays `incomplete`. What is and
is not covered is listed below and in `design/lang-library-costs.md` §2.1.

These files are libraries, not protocol files and not examples. The subset has
no modules or imports, so a consumer includes library files verbatim at the
top of its own program. Names are global across included files, so
`secp256k1.mb` and `ed25519.mb` cannot be concatenated together (they share
`FRes`, `P`, and field helpers); a signature program includes one curve
library and its SHA-2 file:

```text
ECDSA:    secp256k1.mb  sha256.mb  ecdsa_secp256k1.mb
ECDH:     secp256k1.mb  ecdh_secp256k1.mb
BIP-340:  secp256k1.mb  sha256.mb  bip340.mb
Ed25519:  ed25519.mb    sha512.mb  ed25519_sig.mb
```

| File | Contents |
|---|---|
| `keccak.mb` | Keccak-f[1600] on a flat `[u64; 25]` state, byte-level load/store, and the sponge: `sha3_256`, `keccak_256`, `shake256` |
| `secp256k1.mb` | field and scalar arithmetic, affine and Jacobian group arithmetic, SEC1 encode/decode with canonical-only rules |
| `ed25519.mb` | field and scalar arithmetic, extended-coordinate Edwards arithmetic, RFC 8032 encode/decode with the strict rules, plus `decode_strict` for prime-order subgroup consumers |
| `sha256.mb` | streaming SHA-256 and HMAC-SHA-256 with a 32-byte key (`sha256_msg`, `sha256_hmac32_1/2/4`) |
| `sha512.mb` | streaming SHA-512 (`sha512_msg`, state update/final) |
| `ecdsa_secp256k1.mb` | ECDSA secp256k1/SHA-256: public key, deterministic RFC 6979 low-S signing, strict DER parsing, low/high-S verification |
| `ecdh_secp256k1.mb` | ECDH secp256k1: strict DER SPKI parse, canonical SEC1 point, canonical scalar, shared x-coordinate |
| `bip340.mb` | BIP-340 Schnorr: x-only public key, sign with 32-byte aux, verify |
| `ed25519_sig.mb` | Ed25519 RFC 8032 key/sign/verify with the strict verification policy |

Every file also has self-tests that run standalone (`milkybar lang run`), so
`milkybar lang run lib/lang/sha256.mb` is a quick smoke test. The base curve
self-tests fit the interpreter default budget; the tier A law suites need a
raised budget (the runner sets it, see below), and the signature self-tests
need raised `--fuel`/`--mem` (an ECDSA verify is two scalar multiplications and
a strict Ed25519 verify is four `emul` calls), which the signature runner sets.
The base vector run is `scripts/check-lang-libs.sh` (with `--tier-a` for the
nine law suites) and the signature runner is `scripts/check-lang-signatures.py`;
neither is a tier A+B gate. With `--tier-a` the base harness record shows
`tier_a=complete` only when every declared law obligation passes all
materialized tests with 0 mismatches, 0 aborts and 0 skipped; `tier_b` stays
incomplete.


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
accepted by `decode`; the existing vector suite exercises that entry, and
`ed25519_sig.mb` verification applies its own subgroup check.

`decode_strict` applies `decode` and then rejects the identity and any point
outside the prime-order subgroup `<B>`: the curve group order is `8*L` with
`gcd(L, 8) = 1`, so `[L]P == identity` exactly when `P` has no torsion
component, and rejecting the identity as well leaves order `L`. It is the
entry for consumers that require prime-order canonical encodings per
`design/conformance-tiers.md` §2 A.1.3 (public keys and verification); the
tier A torsion/cofactor tests call `decode_strict`.

### sha256.mb / sha512.mb

```text
struct Sha256State { h: [u32; 8], buf: [u8; 64], n: u64, total: u64 }
struct Sha512State { h: [u64; 8], buf: [u8; 128], n: u64, total: u64 }
fn sha256_init/update_bytes/update_arr32/update_byte/final
fn sha256_msg(msg: bytes) -> [u8; 32]
fn sha256_hmac32_1(key: [u8; 32], a: [u8; 32]) -> [u8; 32]
fn sha256_hmac32_2(key: [u8; 32], a: [u8; 32], sep: u8) -> [u8; 32]
fn sha256_hmac32_4(key: [u8; 32], a: [u8; 32], sep: u8, b: [u8; 32], c: [u8; 32]) -> [u8; 32]
fn sha512_init/update_bytes/update_arr32/update_byte/final
fn sha512_msg(msg: bytes) -> [u8; 64]
```

SHA-256 and SHA-512 stream from `bytes` and also from `[u8; 32]` pieces,
because the subset cannot convert an array to `bytes`. HMAC-SHA-256 supports
only 32-byte keys: RFC 6979 uses fixed 32-byte `K`/`V` and BIP-340 uses tagged
hashes over 32-byte pieces. The HMAC `*_1/2/4` helpers hash the given array
pieces with an optional single separator byte (`sha256_hmac32_1(K, V)` is
`HMAC_K(V)`), avoiding bytes concatenation.

### ecdsa_secp256k1.mb

```text
struct EcdsaKeyRes { ok: bool, e: Enc }        // e is 33-byte compressed SEC1
struct EcdsaSig { ok: bool, len: u64, b: [u8; 72] }
fn ecdsa_public_key(sk: bytes) -> EcdsaKeyRes
fn ecdsa_sign(sk: bytes, msg: bytes) -> EcdsaSig
fn ecdsa_verify(pk: bytes, msg: bytes, sig: bytes) -> bool
```

Deterministic nonce policy: RFC 6979 section 3.2 with HMAC-SHA-256, `qlen =
hlen = 256`, `V = 0x01^32`, `K = 0x00^32`, `x = int2octets(d)`,
`h1 = bits2octets(SHA256(msg))` (one subtraction modulo `N`), and one
HMAC-SHA-256 output per `T` block. The retry loop is bounded at 256 attempts
because the subset has no `while`; exhausting it returns `ok = false`.
Signing normalises to low-S (`s <= N/2`) and emits strict DER.

Verification policy: strict DER parsed in-language by `ecdsa_parse_der`
(short-form lengths only, positive minimal integers, no unnecessary leading
zero, no negative integers, exact sequence length, no trailing bytes), `r` and
`s` in `[1, N-1]`; both low-S and high-S valid signatures are accepted.
Public keys are canonical SEC1 compressed (33) or uncompressed (65) via
`secp256k1.mb`'s `decode`; the point at infinity is rejected. The language has
bytes indexing and `len`, so strict DER parsing did not need an external
adapter; the subset gap is building output `bytes` from a `u8`, so signatures
leave the library as `len` plus a fixed `[u8; 72]` array (`ecdsa_der_eq`
compares against a bytes value).

### ecdh_secp256k1.mb

```text
struct EcdhRes { ok: bool, b: [u8; 32] }
fn ecdh_shared(public_der: bytes, scalar: bytes) -> EcdhRes
fn ecdh_eq(r: EcdhRes, want: bytes) -> bool
```

Policy: `public_der` must be strict DER SubjectPublicKeyInfo
`SEQUENCE { SEQUENCE { id-ecPublicKey, secp256k1 }, BIT STRING }` with
canonical lengths (short form, or minimal long form up to four bytes), exactly
the two named-curve OIDs and no extra algorithm parameters, BIT STRING
unused-bits octet `0`, no trailing bytes, and a canonical SEC1 compressed
(`02`/`03` + 33 bytes) or uncompressed (`04` + 65 bytes) point accepted by
`secp256k1.mb`'s `decode`; the identity point `00` is rejected. `scalar` must
be exactly 32 big-endian bytes in `[1, N-1]`. The result is the 32-byte
big-endian x-coordinate of `[scalar]P`. `ecdh_eq` compares a successful result
with a 32-byte `bytes` value. The runner's vector adapter normalizes
Wycheproof's hex private scalar (which may have leading zero bytes or omit
them) to canonical 32-byte form before calling the library; the library itself
rejects zero, `>= N` and wrong-length scalars. `ecdh_secp256k1.mb` has no
constant-time or security claims.

### bip340.mb

```text
struct Bip340Key { ok: bool, b: [u8; 32] }
struct Bip340Sig { ok: bool, b: [u8; 64] }
fn bip340_key(sk: bytes) -> Bip340Key
fn bip340_sign(sk: bytes, msg: bytes, aux: bytes) -> Bip340Sig
fn bip340_verify(pk: bytes, msg: bytes, sig: bytes) -> bool
```

BIP-340 policy: 32-byte x-only keys with even-y lift (`decode` of the
compressed `02 || x` encoding), 64-byte `r || s` signatures, arbitrary-length
messages, 32-byte auxiliary randomness on signing, tagged `aux`, `nonce`, and
`challenge` hashes, `r < P`, `s < N`, rejection of infinity, odd-y `R`, and
`R.x != r`.

### ed25519_sig.mb

```text
struct Ed25519Key { ok: bool, b: [u8; 32] }
struct Ed25519Sig { ok: bool, b: [u8; 64] }
fn ed25519_public_key(seed: bytes) -> Ed25519Key
fn ed25519_sign(seed: bytes, msg: bytes) -> Ed25519Sig
fn ed25519_verify(pk: bytes, msg: bytes, sig: bytes) -> bool
```

Ed25519 policy: RFC 8032 deterministic signing (`SHA-512(seed)` clamping,
`SHA-512(prefix || msg) mod L`, `SHA-512(R || A || msg) mod L`) and strict
verification: canonical 32-byte point encodings for the public key and `R`
(`ed25519.mb`'s `decode`), `S < L`, prime-order non-identity public key and
`R` (`P != identity` and `L*P == identity`; `L` is prime and the group order
is `8L`, so small-order and mixed-order points are rejected), and the RFC 8032
equation `S*B == R + k*A`.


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

## Signature conformance run

```sh
cargo build --release --locked -p milkybar-cli
scripts/check-lang-signatures.py                    # bounded default focused suites
scripts/check-lang-signatures.py --tier-b           # full pinned public signature suites (opt-in)
scripts/check-lang-signatures.py --tier-b --negative
scripts/check-lang-signatures.py --suite bip340_official
scripts/check-lang-signatures.py --suite ecdsa_wycheproof
```

The runner checks each vector file against
`conformance/vectors/MANIFEST.sha256`, reads the pinned file in place (no
vector is copied), strips the base libraries' self-tests from the generated
program (so they are not rerun per suite), appends one `test` block per vector
and runs `target/release/milkybar lang run` with `--fuel 2000000000 --mem
2147483648` (override with `LANG_SIG_FUEL`/`LANG_SIG_MEM`). It prints one
summary line per suite with `declared/executed/skipped/aborted/mismatched`
counts, policy and source path, and fails on a mismatch, trap, resource abort,
compile error or missing/extra test result. A vector policy mismatch is
reported as a finding on that vector; expected values come from the declared
conformance policy and are not tuned to the library. The suites are:

| Suite | Tests | What it runs |
|---|---|---|
| `self_hashes` | 7 | `sha256.mb` + `sha512.mb` self-tests (FIPS vectors, boundaries, streaming, HMAC) |
| `self_ecdsa` | 3 | `ecdsa_secp256k1.mb` self-tests (RFC 6979 vector, strict DER, verify) |
| `self_ecdh` | 3 | `ecdh_secp256k1.mb` self-tests (uncompressed and compressed SPKI shared secrets, strict SPKI/scalar rejections) |
| `self_bip340` | 2 | `bip340.mb` self-tests (official vector 0, bad input rejection) |
| `self_ed25519` | 2 | `ed25519_sig.mb` self-tests (RFC 8032 TEST 1, strict rejection) |
| `ed25519_rfc8032` | 5 | all RFC 8032 section 7.1 Ed25519 vectors: key, exact sign, strict verify |
| `ed25519_wycheproof_subset` | 18 | default: selected Wycheproof Ed25519 valid/invalid/acceptable rows; acceptable rows expected rejected |
| `ed25519_wycheproof` | 210 | `--tier-b`: all Wycheproof Ed25519 rows; strict policy (canonical encodings, S < L, prime-order non-identity pk and R); all 29 acceptable rows expected rejected |
| `ecdsa_wycheproof_subset` | 29 | default: selected Wycheproof ECDSA rows: valid low-S and high-S, malformed DER, out-of-range values, point duplication |
| `ecdsa_wycheproof` | 476 | `--tier-b`: all Wycheproof ECDSA secp256k1/SHA-256 rows; strict DER, canonical SEC1, valid low-S and high-S accepted (0 acceptable rows in the pinned file) |
| `bip340_official` | 19 | all 19 BIP-340 rows: verify result, plus key derivation and exact sign for every secret-key row 0, 1, 2, 3, 15, 16, 17, 18 (messages 0, 1, 17, 100 bytes included) |
| `generated_secp_sign_subset` | 16 | default: selected lines from generated `secp256k1_sign.vec`: ECDSA key/sign/verify and BIP-340 key/sign/verify |
| `generated_ed25519_sign_subset` | 7 | default: selected lines from generated `ed25519_sign.vec`: Ed25519 key/sign/verify |
| `ecdh_secp256k1` | 752 | `--tier-b`: all 752 Wycheproof ECDH secp256k1 rows; strict SPKI (`id-ecPublicKey` + secp256k1), canonical compressed/uncompressed SEC1 non-identity point, canonical scalar, shared secret equals the big-endian x-coordinate. `valid` rows (473) and the canonical compressed-point-pair `acceptable` row (1) accepted; `invalid` rows (49) and all other `acceptable` rows (229) declared rejections; 474 accepted, 278 rejected |

`--tier-b` runs the self-tests, `ed25519_rfc8032`, `ed25519_wycheproof`,
`ecdsa_wycheproof`, `bip340_official` and `ecdh_secp256k1`; it is opt-in
because the full Wycheproof suites take minutes, while the default focused
run is bounded and CI-friendly. No heavy signature CI job is added. Measured
locally on this checkout: the default focused run is 39.8 s, `--suite
ecdh_secp256k1` is 86.4 s, and `--tier-b --negative` is 4m50s (1,462 tier B
vectors executed, 0 skipped, 0 mismatched, 0 aborted; record
`tier_b=incomplete
remaining=signature-tier-a-obligations,generated-signature-suites-full`). The
default mode reports the full Wycheproof suites as `status=skipped
reason=not-requested` with their full declared counts. The selected Wycheproof
`tcId` and generated line subsets are listed in
`scripts/check-lang-signatures.py`.

The closing record line is:

```text
lang-signatures: record tier_b=complete|incomplete tier_a=not-run remaining=<list>
  not_run=<suite,...> incomplete_suites=<suite,...> declared_suites=5
  complete_suites=N executed=... skipped=... aborted=... mismatched=...
  suites_run=N manifest_sha256=<pin> library_sha256=<hash>
  negative_control=not-run|detected|failed
```

`tier_b=complete` only when every declared tier B suite ran fully with 0
mismatches, 0 aborts and 0 skipped and every other tier B obligation ran and
passed. The signature runner does not execute the tier A signature obligations
that `design/conformance-tiers.md` B.2 also requires, and the full generated
signature suites are still sampled rather than run in full, so with `--tier-b`
all five suites clean it prints `tier_b=incomplete
remaining=signature-tier-a-obligations,generated-signature-suites-full`. When
suites are skipped or fail, the record keeps `not_run`/`incomplete_suites` and
includes them in `remaining`.
With `--negative`, the RFC 8032 suite is generated with the verify assertion of
`rfc8032_2` inverted; the run must report exactly that named vector as an
assertion mismatch (`FAIL rfc8032_2 (assert failed ...)`) with the other four
passing, no abort and non-zero exit, printed as `status=detected`; anything
else fails the runner.

`scripts/check-lang-libs.sh` and `scripts/gen-lang-vectors.py` are the
base-runner path: they run the three base libraries (with `--public`, also the
pinned public hash vectors) and, with the opt-in `--tier-a`, the nine tier A
law suites; the base record reports `tier_a=complete` only when all nine
obligations pass with 0 mismatches, 0 aborts and 0 skipped, leaves `tier_a`
incomplete otherwise, and always keeps `tier_b=incomplete`. The signature
suites are run only by `scripts/check-lang-signatures.py`, not by the base
runner.

### Language-subset gaps hit by the signature libraries

These add to `design/lang-library-costs.md` §5:

1. **No modules/imports, global name collisions.** Signature files must be
   concatenated in a fixed order, and need SHA-2 that `keccak.mb` does not
   provide. `secp256k1.mb` and `ed25519.mb` cannot be combined (shared names).
2. **No `[u8; N] -> bytes` conversion or `u8 -> bytes` construction.** DER
   output is a fixed `[u8; 72]` array plus `len`; SHA-512 hashes 32-byte array
   pieces through `update_arr32`; equality helpers (`ecdsa_der_eq`,
   `ed25519_sig_eq`, `bip340_key_eq`) avoid comparing array to bytes.
3. **No `if` expressions, `break`, or `while`.** The RFC 6979 retry loop is a
   fixed 256-iteration `for` with a `found` flag; the mod-`L` reduction uses
   MSB-first bit loops; no early exit from nested loops.
4. **No 512-bit integers.** SHA-512 output is reduced modulo `L` bit by bit
   (remainder stays below `2^253`); the clamped Ed25519 scalar is reduced by
   at most seven subtractions (`a < 2^255 < 8L`).
5. **Value-semantics copies of large streaming states.** Each state update or
   finalisation copies the `[u8; 64]` / `[u8; 128]` buffer and hash words;
   per-byte updates are kept inside the update functions to avoid paying a
   state copy per byte. Signing/verification allocation is still tens of MB of
   charged memory per test, hence the raised runner budget.
6. **No generic functions.** SHA-256 streaming needs separate `update_bytes`
   and `update_arr32`; HMAC needs 1/2/4-piece variants; SHA-256 and SHA-512
   are separate files with duplicated round scaffolding.

## What is not here

The full pinned public signature suites are opt-in with
`scripts/check-lang-signatures.py --tier-b` (Wycheproof ECDSA 476, Wycheproof
ECDH 752, Wycheproof Ed25519 210, RFC 8032 5, BIP-340 all 19 rows including
every secret-key sign row). The complete generated signature suites are still
sampled, not run in full, by `scripts/check-lang-signatures.py`. No signature
tier A obligations are run, so `tier_b` remains incomplete with
`remaining=signature-tier-a-obligations,generated-signature-suites-full`. The
base tier A law suites check hash determinism, curve laws, and Ed25519 subgroup
rejection through `decode_strict`
(the arithmetic `decode` intentionally accepts full-curve canonical points and
stays covered by the existing vectors); `tier_a=complete` covers those declared
hash and group law obligations only, not signature-library obligations. There
is no full manifest re-verification beyond the per-file pins the runners check.
No SHA-2 CAVP vectors, no SHA-256 HMAC keys other than 32 bytes, no SHAKE
beyond 512 bytes per call, no Ed25519ctx/ph, no field
inversion by Fermat outside the exponentiation loop, and no constant-time
claim of any kind: the double-and-add loops, Montgomery limb code, RFC 6979
retry loop, and DER parser are ordinary variable-time code, and nothing in
this directory is side-channel hardened. Passing any vector here is not a
security claim or a proof about the library bodies.

Costs and the language gaps hit while writing the base libraries are in
[`design/lang-library-costs.md`](../../design/lang-library-costs.md).
