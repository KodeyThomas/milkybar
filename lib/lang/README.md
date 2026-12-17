# Milkybar implementation-tier libraries: Keccak, secp256k1, Ed25519

Real library code in the implementation subset (`design/lang-subset.md`,
`lang-subset-1`), built on the two programs in `examples/lang/`, and checked
against the generated conformance vectors under
`conformance/vectors/generated/`. With `--public`, the Keccak library is also
checked against every pinned public hash vector under
`conformance/vectors/upstream/`: NIST CAVP SHA3-256 and SHAKE256, the Keccak
team `ShortMsgKAT_256`, and the XKCP Keccak-f[1600] examples. The curve and
signature public suites, the signature generated suites, and several tier A
group/hash law obligations are not run. That check is **partial coverage** of
`design/conformance-tiers.md`; what is and is not covered is listed in
`design/lang-library-costs.md` §2.1 (which records the earlier default run).

These files are libraries, not protocol files and not examples. The subset has
no modules or imports, so a consumer includes one of these files verbatim at
the top of its own program; the conformance runner does exactly that.

| File | Contents |
|---|---|
| `keccak.mb` | Keccak-f[1600] on a flat `[u64; 25]` state, byte-level load/store, and the sponge: `sha3_256`, `keccak_256`, `shake256` |
| `secp256k1.mb` | field and scalar arithmetic, affine and Jacobian group arithmetic, SEC1 encode/decode with canonical-only rules |
| `ed25519.mb` | field and scalar arithmetic, extended-coordinate Edwards arithmetic, RFC 8032 encode/decode with the strict rules |

Every file also has self-tests that run standalone, so
`milkybar lang run lib/lang/secp256k1.mb` is a quick smoke test. The vector
run is `scripts/check-lang-libs.sh`; it is the whole of the checking done here,
not a tier A+B gate.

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
fn decode(b: bytes) -> ERes
fn emul_checked(k: u256, b: bytes) -> ERes    // canonical k < L and decodable b, else ok = false
```

`decode` enforces the strict rules: exactly 32 bytes, `y < P` after clearing
bit 255, a recovered `x` that satisfies the curve equation, and a re-encoding
that reproduces the input (which rejects a set sign bit when `x = 0`).
Small-order points are accepted by `decode`; torsion policy belongs to
signature verification, which is not implemented here.

## Conformance run

```sh
scripts/check-lang-libs.sh                 # self-tests + four generated suites (~4 s)
scripts/check-lang-libs.sh --public        # also every pinned public hash vector (~24 s)
scripts/check-lang-libs.sh --public --negative  # also the harness negative control
scripts/gen-lang-vectors.py                # only regenerate target/lang-vectors/*.mb
scripts/gen-lang-vectors.py --public       # also the public-suite files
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
manifest hash, a library content hash and an explicit `coverage=partial
tier_a=incomplete tier_b=incomplete` label, and the list of suites and
obligations it did not run. `LANG_LIBS_TAMPER=<suite>#<index>` flips one
expected value and the run must fail; that is how the harness is shown not to
be vacuous.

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
`public_hash_vectors=complete` and `public_vectors=2114`; `tier_b` stays
`incomplete` because the curve and signature suites are not run, and `tier_a`
stays `incomplete` because the hash determinism law is not run.

The charged-allocation budget for these suites is 2 GiB
(`LANG_LIBS_PUBLIC_MEM`): the charged footprint grows quadratically with
message size, and the largest NIST long message (13,836 bytes) charges 755 MB
while peak resident memory stays near 22 MiB. The byte counts are model
accounting, not host allocation.

`--negative` generates one public suite with `--tamper <suite>#<index>`
(default `sha3_256_short#0`) and requires exactly that vector to be reported
as an assertion mismatch, every other declared vector to pass, no trap or
resource abort anywhere in the suite, and a non-zero exit. It prints
`negative-control=detected` or fails the run. That is the control that the
generated assertions read the vector's expected value rather than passing
vacuously; a resource abort on the selected vector is reported as not
detected, not as a detection.

The generated suites fit the interpreter's defaults (the heaviest is 7.45M fuel
and 53 MiB of charged allocation against the default 10M / 64 MiB), but the
runner raises the budget to `--fuel 2000000000 --mem 268435456` anyway, so a
suite that does more than one point operation per test, or a signature suite
built on these libraries, does not hit a limit for the wrong reason. Override
with `LANG_LIBS_FUEL`, `LANG_LIBS_MEM` and `LANG_LIBS_PUBLIC_MEM`.

## What is not here

No signature schemes (ECDSA, BIP-340, Ed25519 sign/verify), so the
`secp256k1_sign.vec` and `ed25519_sign.vec` suites and the Wycheproof,
BIP-340 and RFC 8032 public suites are not run. No tier A hash law
(determinism of repeated calls on the same input), no curve law obligations,
and no manifest re-verification beyond the per-file pins the generator checks.
No SHA-2, no SHAKE beyond 512 bytes per call, no field inversion by Fermat
outside the exponentiation loop, no constant-time claim of any kind: the
double-and-add loops and the Montgomery limb code are ordinary variable-time
code, and nothing in this directory is side-channel hardened.

Costs and the language gaps hit while writing this code are in
[`design/lang-library-costs.md`](../../design/lang-library-costs.md).
