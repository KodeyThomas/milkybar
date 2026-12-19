# milkybar-lang

The VM-independent front end of the implementation tier: lexer, parser, type
checker, typed IR (`ir.rs`), pretty-printer and reference interpreter.
`milkybar-lower` compiles the typed IR to `milkybar-vm` bytecode. The libraries
written in the language are in `lib/lang/` (see its README). The crate has no
dependencies.

```sh
milkybar lang check FILE.mb       # lex, parse, type-check
milkybar lang check FILE.mb --secrecy  # also report every sink a secret reaches (warnings)
milkybar lang run FILE.mb         # run the `test` blocks in the interpreter
milkybar lang ir FILE.mb          # print the typed IR
```

## Secrets (WS14 design)

Status: M1 (syntax) and M2 (the report-only checker, `milkybar lang check
--secrecy`, in `secrecy.rs`) are implemented; M3 onwards are design. The
owner approved all 13 numbered decisions in §9 on 2026-12-19.

The design lives in this crate rather than in `lib/lang/README.md` because the
rules are part of the type checker. `lib/lang/README.md` will gain one
paragraph per library once its annotations land (M4).

### 1. The problem, measured

The Fable audit (finding H3) noted that constant-time checking today comes from
sampling, not types. `milkybar lower ct` runs an entry on sampled secrets and
compares control flow, memory addresses and gas. The VM-level results agree
with the audit (built at `193da210`):

```
$ cat h.mb
fn h(key: u256) -> u256 {
    if key == 12345u256 {
        return 1u256;
    }
    return 0u256;
}
$ milkybar lower ct h.mb --entry h --profile researcher --gas 100000 --secret-arg key --samples 1000
NO LEAK OBSERVED over 1000 samples (control flow, memory addresses and gas agree; not a proof)

$ cat div.mb
fn f(key: u256, m: u256) -> u256 { return key / m; }
$ milkybar lower ct div.mb --entry f --profile researcher --gas 100000 --secret-arg key
NO LEAK OBSERVED over 32 samples (control flow, memory addresses and gas agree; not a proof)
```

The first is a sampling miss: a branch on a secret that no sample hits. The
second is correct at the VM level, since `DIV` has static gas, but it misses a
host-level leak. The VM implements `DIV` and `MOD` with Knuth's algorithm D
(`crates/milkybar-vm/src/u256.rs`, `divrem`), which skips the dividend's
leading zero limbs and returns early when the dividend is shorter than the
divisor. Reading the rest of the interpreter turns up two more cases: `LT`/`GT`
compare limbs with an early exit (`impl Ord for U256`), and `SHL`/`SHR` loop
over `4 - s / 64` limbs. `scripts/measure-secret-taint.sh timing` runs a
lowered function on the host with a fixed class and a random class of `key`.
Each sample is the mean of 8 runs; inputs are precomputed and the classes
interleaved; the top 5% is cropped. With `m` fixed and public, 100,000
samples per class (run 2 of 4):

| function | fixed class | gas (fixed / random) | mean host ns (fixed / random) | Welch t, runs 1–4 |
|---|---|---|---|---|
| `key / m` | `key = 1` | 122 / 122 | 330.7 / 343.6 | -134.6, -303.2, -56.6, -301.4 |
| `key % m` | `key = 1` | 122 / 122 | 328.0 / 339.6 | -179.8, -272.9, -96.8, -359.2 |
| `m >> (key & 255)` | `key = 0` | 123 / 123 | 332.1 / 334.3 | -53.5, -49.7, -7.9, -37.7 |
| `key < m` | `key = m` | 120 / 120 | 325.5 / 324.5 | 15.1, 17.8, 1.2, 4.6 |
| `key == m` | `key = m` | 117 / 117 | 306.4 / 306.5 | 0.4, -1.3, -0.5, 1.6 |
| `key * m` (control) | `key = 1` | 119 / 119 | 305.4 / 305.4 | -0.5, -1.0, 2.3, -1.6 |
| `key ^ m` (control) | `key = 1` | 117 / 117 | 303.6 / 303.6 | -0.2, 1.6, -0.8, -0.1 |

Runs 3 and 4 were taken at a load average of about 50 (other builds on the
machine), and run 4 used 300,000 samples per class. Within each row the gas
is identical, so no VM-level check can see any of these. Division leaks about
10 ns per operation and is detected in every run. A secret shift amount leaks
about 2 ns and is detected in every run. `<` leaks about 1 ns and is detected
only on a quiet machine. The controls and `==` stay within |t| < 2.4. The
`_VT` precompiles are variable-time by design. The VM's implementation is out
of scope for this workstream (decision 13), so the language keeps secrets away
from both operands of `/` and `%`, from shift amounts, and from ordering
comparisons.

#174 (open) makes `/` and `%` trap on a zero divisor. Lowering adds
`DUP1; JUMPI ok; TRAP 5`, so a secret divisor becomes a secret-dependent branch
as well. Both reasons lead to the same rule (§3).

### 2. Syntax and semantics

**Qualifiers.** `secret T` and `public T` are type qualifiers. They are
allowed wherever a type is written: `let` annotations, parameters, results,
struct fields, array elements. A qualifier applies to every leaf of the value:
`secret EPoint` makes `x`, `y`, `z` and `t` secret. `secret bytes` makes the
content secret and keeps the length public (§3). Labels form a two-point
lattice, `public ≤ secret`. Flow from public to secret is implicit. Flow from
secret to public goes only through `declassify`. `secret` and `public` are
contextual: they qualify only when a type follows, so they remain usable as
names. A qualifier elsewhere, on a cast target or a `const` type, is L0411:
constants are public, and the IR has no slot to keep a cast's label.

```text
fn emul(k: secret u256, p: EPoint) -> EPoint { ... }       // result inferred: secret if k or p is
fn ed25519_sign(seed: secret bytes, msg: bytes) -> public Ed25519Sig { ... }
struct RoleOut { state: secret [u8; 96], outbox: [u8; 64] }
let d: secret u256 = be_at(sk, 0u64);
```

The interpreter and the lowering ignore qualifiers. They change no IR node
except `declassify`, so bytecode and gas are byte-identical with and without
annotations. That property is tested (M1).

**Inference, not mandatory annotation.** Every function without annotations is
secrecy-polymorphic. The checker computes a summary for it, bottom-up over the
call graph (recursion is already rejected, so this terminates). For each
parameter leaf the summary records two things: whether the leaf must be public
(it reaches a sink, §3, directly or through a callee), and which result leaves
it flows into. A call site instantiates the summary with its arguments'
labels. Annotations are optional contracts, and they are checked:

- A `secret` parameter is checked at the definition. If the body puts it in a
  sink, the error is reported at the library line, not at every caller. Public
  library APIs that take secrets (`emul`, `pmul`, the signing functions) carry
  `secret` annotations for this reason.
- A `public` result means that returning a secret-dependent value is an error
  unless it is declassified.
- **Entry points** (a lowered `--entry`, or a generated role entry): an
  unannotated parameter is `public` and an unannotated result must be
  `public`. This matches the manifest-5 rule "a missing label is treated as
  `public`" (#175, §5). An unannotated program has no secrets, so every
  existing program checks unchanged.

**Generics over secrecy.** There is no syntax for this; inference provides it.
In the seeded call graphs of §4, 21 functions are called with secret
arguments at one site and public arguments at another (`fe_mul`, `eadd`,
`mont_mul`, `to_be32`, `from_be32`, `encode`, four SHA-256 functions and
others). With monomorphic labels, each of them would need a second copy. A
`fn f<L>(a: L u256) -> L u256` syntax would only spell out what the summary
already records. It is left out unless a user-facing need appears (decision 1).

**Declassification.** `declassify(e, "reason")` is a built-in expression. Its
result is public, and it is the identity at run time (no bytecode). The reason
must be a non-empty string literal. `milkybar lang audit FILE...` lists every
`declassify` with its span, reason and enclosing function. The lists for
`lib/lang` are pinned by a test, so adding a declassification shows up in
review as a diff. The protocol tier keeps its own word, `reveal`. The language
uses `declassify` only, so that the two tiers do not share a keyword with
different meanings.

**Constants** (`const`, `table`), literals, `len(..)` and `target_isa()` are
public.

### 3. Taint rules

Values carry labels per leaf. Struct fields are tracked separately. An array
has one label for all its elements: array indices are public (see below), so
per-element labels would rarely help. Every operator joins the labels of its
operands. A **sink** demands a public operand:

| Sink | Why it leaks in the VM | Lowering today |
|---|---|---|
| `if` condition | `JUMPI`: control flow, gas | `emit.rs` `Stmt::If` |
| left operand of `&&`, `\|\|` | short-circuit `JUMPI` | `BinOp::And`/`Or` |
| `for` bounds | loop count | `Stmt::For` |
| `assert` condition | failure is a `REVERT` or a trap, visible | `Stmt::Assert` |
| array or `bytes` index, read or store | bounds-check `JUMPI` and the memory address | `bounds_check_read`/`_write` |
| slice bounds `b[lo..hi]` | bounds check and copy length | `TRAP_SLICE_OUT_OF_BOUNDS` |
| either operand of `/`, `%` | divisor: the #174 zero check; dividend: host time (§1) | `DIV`, `MOD` |
| shift amount of `<<`, `>>` | static gas, but host time depends on the amount (§1) | `SHL`, `SHR` |
| operands of `<`, `<=`, `>`, `>=` | static gas, but host `LT`/`GT` exit early (§1); `borrow_mask` is the branch-free form | `LT`, `GT` |
| `==`/`!=` on `bytes`, or on an array or struct that contains `bytes` | the comparison exits early at the first differing byte; aggregates holding `bytes` do not lower today, but the rule is by type so it holds once they do | `bytes_eq` |
| modulus or descriptor of a `prim_*` | the precompile's gas depends on the public `m` and descriptor | `XOP` |
| scalar operands of `prim_*_vt`, `prim_*_msm_vt2` (`EC_SMUL_VT`, `EC_MSM_VT`) | variable time by contract (VM README §5) | `XOP` |

`==` on integers, and on arrays and structs of fixed-word leaves (no `bytes`),
is constant-time: the lowering ANDs the words together, so secrets may be compared and the resulting `bool` is
secret. A secret `bool` can be stored, compared and returned, but it cannot be
branched on. The libraries use masks instead (`ct_select`, `borrow_mask`).
`bytes` lengths are public by definition. `len(b)` is public even for
`secret bytes`, and concatenation and `bytes` loops have public cost.

**Implicit flows.** Branches, loops and asserts on secrets are all rejected,
so no implicit flow can arise. Inside a declassified branch the condition is
public by fiat. The checker therefore needs only explicit data-flow taint plus
the sink table; it needs no program-counter label. **Early return** is an
`if` with a `return` inside, which is covered by the `if` rule. **Traps**:
the lowering's own traps (bounds, slices, #174 division, the entry `bytes`
overflow) are all guarded by a sink above. A user trap is an `assert`.

**`_VT` precompiles.** The `prim_*` functions are the precompile contracts.
At isa 2 their bodies are replaced by one `XOP`. Their summaries come from
the contract, not the body: every operand flows to the result; for the field
and curve prims the first operand (modulus or descriptor) is public; `_vt`
scalars are public; the hash compressions have no public operand. Their
bodies are still checked as ordinary functions, since they run at isa 1 and
in the interpreter. Only two sites fail: `pc_sw_mul` (`prims.mb:565`) and
`pc_te_mul` (`prims.mb:711`), the references that skip leading zero bits, as
`lib/lang/README.md` already notes (decision 7).

**What a well-typed entry guarantees.** Take two runs whose public inputs and
declassified values are equal. They have the same control flow, the same
memory-address trace and the same gas, at both ISAs (both `target_isa()`
arms are checked). This is the property `lower ct` samples, so it becomes a
cross-check (M6). The host-time guarantee adds one assumption about the
opcodes that can still see a secret operand: `ADD`, `SUB`, `MUL`, `AND`, `OR`,
`XOR`, `NOT`, `EQ`, `ISZERO`, the shifted value of `SHL`/`SHR`, stored values,
and the constant-time precompiles. They must take operand-independent host
time. Reading `u256.rs` supports this: the loops have fixed counts, and the
one possible early exit, the derived `==` behind `EQ`, measured flat in §1.
The timing harness (§6) tests it.

### 4. Impact on `lib/lang`, measured

`scripts/measure-secret-taint.sh` (taint mode) is a throwaway prototype of
exactly the rules in §3 over the typed IR. It is field-sensitive, and it
evaluates arrays as one element. It compiles each bundle of
`lib/lang/README.md`, computes the polymorphic summaries, and seeds the secret
parameters of the bundle's entry points:

- `emul`/`emul_base`/`pmul`/`pmul_base` `k`;
- `encode` and `rist_encode` `p`;
- `ed25519_sign`/`ed25519_public_key` `seed`;
- `ecdsa_sign`/`ecdsa_public_key` `sk`;
- `bip340_sign` `sk` and `aux`, `bip340_key` `sk`;
- `ecdh_shared` `scalar`;
- in both protocol adapters, `mbg_mul` `k`, `mbg_encode` `p`, `mb_hash_scalar`
  `payload`, `mbg_scalar_encode` and `mb_item_scalar` `k`.

At `193da210`, over 330 distinct non-test functions:

| | count |
|---|---|
| functions with an inferred public-only parameter leaf | 212 (444 leaves) |
| functions a seeded secret reaches | 124 (180 parameters, 124 results) |
| of those, also called with only public arguments | 21 |
| annotations needed with inference (§2) | 11 library signatures (`emul`, `emul_base`, `pmul`, `pmul_base`, the 6 signing and key functions, `ecdh_shared`), plus the `declassify` sites below |
| annotations needed if they were mandatory | 180 `secret` parameters, 124 results, 21 duplicated functions, and `public` on most of the 444 public-only leaves |

Per file (total functions / with a public-only leaf / reached by a secret /
mixed):

```
bip340.mb 12/8/5/0          ecdh_secp256k1.mb 7/5/1/0     ecdsa_secp256k1.mb 11/8/5/0
ed25519.mb 64/43/32/3       ed25519_sig.mb 13/7/6/0       mb_protocol.mb 11/4/5/1
mb_ristretto255.mb 16/10/5/0  mb_secp256k1.mb 15/10/4/0   prims.mb 73/46/0/0
ristretto255.mb 11/8/6/0    secp256k1.mb 69/49/37/13      sha256.mb 16/7/12/4
sha512.mb 12/7/6/0
```

**Every sink a seeded secret reaches: 30 lines in 22 functions.** Neither
ISA arm reaches a `_VT` op, a secret index, a secret loop bound or a `bytes`
comparison. Every secret ordering comparison is already inside a rejected
`if`, so that rule adds no site. The rejected lines fall into seven groups:

| # | Group | Sites | Proposed change |
|---|---|---|---|
| A | dead generic arm: `fe_mul(a, b)` → `mulmod(a, b, P)`, whose `m == P` dispatch is public, but whose fallback `mulmod_ref` branches on `b` (`ed25519.mb:82,84`, `secp256k1.mb:93,95`) | 4 | `fe_mul`/`smul` call `mulmod_mont` directly; `mulmod` becomes public-only (a summary cannot see that the arm is dead) |
| B | secret dividends `a % m` (`fm_in` ×2, `fe_pow_p58`, `powmod` ×2, `mont_pow`, `mb_scalar_wide`, `mbg_scalar_from_wide`) | 8 | a branch-free `ct_reduce` (conditional subtractions under masks; Montgomery reduction for the 512-bit wide inputs) |
| C | range checks on scalars that are always reduced: `a >= L \|\| b >= L` in `sadd`, `smul_mont` (both curves), `a >= N \|\| a == 0` in `sinv` | 5 | mask the `ok` flag; with WS16's `Scalar<Q>` the range becomes a type invariant and the check disappears |
| D | invalid key, rejected once after a branch-free check (`ecdsa_public_key:54`, `ecdsa_sign:122`, `bip340_prepare:75`) | 3 | `declassify(.., "invalid key is rejected")` |
| E | negligible-probability retries: RFC 6979 `kk`/`r`/`s0`/`found` (`ecdsa_sign:146,149,152,157`), BIP-340 `k' == 0` (`bip340_sign:137`) | 5 | `declassify(.., "probability < 2^-128")` |
| F | values the scheme publishes, still tainted: BIP-340's `R` reaches `bip340_challenge:112`; ECDSA's `r`, `s` reach the DER shifts `ecdsa_put_int:73,82` | 3 | declassify `R` and `(r, s)` once, where they are computed |
| G | secp256k1 identity: `encode:797` `if p.inf`, `mbg_encode:43` `assert(!p.inf)` | 2 | `declassify(p.inf, "k = 0 mod N; every protocol rejects it")`, or make `encode` mask-based |

The group sizes add up to 30; two of A's lines are dividends as well. In total: about 12 `declassify` calls (D, E, F, G), 2 refactors
(A), 1 helper with 8 call sites (B), and 5 masked checks (C). The prototype
re-run with `SKIP=` set to those lines reports no remaining sink, so nothing
is hidden behind a first error. With the `prim_*` contracts replaced by their
bodies, only the two references of §3 are added. Groups B and C change gas.
M4 reports both before and after with `scripts/check-lower-libs.sh
--gas-report`. Group B's `a % m` sits on both ISA arms, including the
operand of `prim_fpow` at isa 2.

**Estimated churn:** about 45 changed lines in `lib/lang` across 4 PRs (one per
group pair), 11 annotated signatures, and no change to any conformance
vector. Generated code (§5) is machine-written and adds no hand churn.

### 5. The protocol tier: one labelling function

#175 (§5, "Relation to WS14") fixes the contract: **one function in
`milkybar-proto` derives the labels from the protocol and feeds both the
manifest-5 `labels` and the qualifiers the generator emits**, so the two views
cannot drift. It also replaces `milkybar-fuzz`'s `timing::secret_lines`, which today
derives the same labels a second time.

Manifest-5 labels and their lang qualifiers:

| Protocol binding (manifest-5 label) | Qualifier on the state field and draw | Where the generator declassifies |
|---|---|---|
| `secret x = ...` (`secret`) | `secret` | never; a `reveal` send of `x` declassifies at the send, reason `reveal` |
| `nonce k = ...` (`nonce`) | `secret` (single use is the analyzer's and WS20's concern, not a qualifier) | at a `reveal` send |
| `public X = x * G` (`public`) | public | at the binding, reason `public binding` (the analyzer has already checked that the RHS is strictly public) |
| `let v = ...` (`let`) | inferred from the RHS, as in `secret_lines` | at each send the analyzer accepted: affine-masked by a nonce, hash-masked, or `reveal`, with the analyzer's flow class as the reason |
| received message (`received`) | public (inbox) | not needed |
| `knows Owner.v` (`knows`) | public | not needed |
| `verify` asserts over secrets | not applicable | **one** combined `declassify` over the AND of the block's conditions, not one per assert. Acceptance is public, but which check failed is not. That is exactly the gas signal `milkybar-fuzz`'s timing oracle finds today |

**Entry shapes.** A role entry is `(state: [u8; S], msgs: [u8; M], rand:
[u8; 64k]) -> [u8; S + O]` (`crates/milkybar-proto/README.md`, "Entries"). One
array-level label cannot separate the secret and public fields of `state`, or
the state from the outbox. The design:

- `state: secret [u8; S]` and `rand: secret [u8; 64k]`. Each public field and
  public draw is declassified right after its load, with reason
  `label:public` or `label:knows`. The load helpers then run under the secret
  label and are checked. The alternative, labelling the buffer public and
  raising labels after the load, would leave the helpers unchecked.
- `msgs: [u8; M]` is public.
- The result becomes `RoleOut { state: secret [u8; S], outbox: [u8; O] }`. The
  lowering's entry ABI flattens a struct of byte arrays to `S + O` bytes, so
  the host, the manifest offsets and every golden byte are unchanged
  (decision 9, milestone M7). Writing a secret-dependent byte into `outbox`
  without a `declassify` is then an ordinary L-error. That error is the
  language-level form of the analyzer's "secret cannot be sent without
  reveal".

**Cross-checks.** A test in `milkybar-proto` asserts that for every protocol in
`examples/`, the qualifiers of the generated program are exactly the manifest
labels (#175's agreement test). Under WS18, the symbolic VM's taint recomputes
the same labels a third time. A hand-written lang role gets its manifest
labels from its entry qualifiers (#175 decision 10).

**Protocols that fail `check` but compile for analysis** (#175 decision 1, 35
files): the generator emits no `declassify` for a send the analyzer
rejected. The secrecy check runs in report-only mode for that artifact, and
the manifest records the downgrade. `milkybar compile` still refuses such a
protocol (decision 10).

**WS16 and WS20.** WS16's checked-by-default arithmetic would trap on
overflow, and a trap on a secret operand is a secret-dependent exit. So on a
secret operand, checked `+ - *` is rejected and the code must use the
explicit wrapping ops or the field types `Fe<P>`/`Scalar<Q>`, whose arithmetic
cannot trap. Those field types also absorb group C. WS20 adds labels rather
than qualifiers: a `psk` and a weak secret (password) are both `secret` here
(entropy is the attacker model's concern), and a `state` value is `secret` if
its binding is. A MAC or AEAD tag check is the `bytes ==` sink, so WS20's
symmetric primitives need a `ct_eq` in `lib/lang`. The `verify` rule above
covers the accept bit.

### 6. Timing harness (dudect)

There are three tiers. Tier V uses VM traces, Tier H the host's wall clock,
and Tier N the precompiles called natively.

- **Tier V (deterministic, gating).** For each annotated entry, run a fixed
  class and a random class of the `secret` parameters. The fixed class cycles
  through edge values: 0, 1, all ones, the high bit, the modulus minus one.
  Public inputs are held equal. The harness compares gas and the
  `TraceDigest` of every run. The VM is deterministic, so any difference is a
  leak, with zero variance; a t-test adds nothing here, and the report is the
  first differing event, as in `lower ct`. This replaces `--secret-arg` with
  the qualifiers, and adds class structure to `lower ct`'s sampling.
- **Tier H (statistical, host time).** Run the lowered entry with
  `VerifiedArtifact::execute` in a release build. Inputs are precomputed and
  classes interleaved at random. Each sample is the mean of 8 runs, and
  results are cropped at several percentiles (dudect's crops). The test is
  Welch's t; a run fails at max |t| > 4.5 over the crops, the VM README's
  threshold, with at least 10^6 samples per class.
- **Tier N (native precompiles).** The same test calls each constant-time
  precompile's Rust implementation directly, per op and shape, with secret
  operands in the two classes and the modulus or descriptor fixed. This is
  test (c) of the VM README's constant-time contract, which does not exist
  yet. The `_VT` ops are run as positive controls and must fail.

**Harness pitfalls, measured.** In the first version of the probe, the random
class generated each input just before timing it. Both controls (`*`, `^`)
then showed |t| ≈ 21. With precomputed inputs they stay below 2.4 in every run
of §1. Precomputing
inputs is therefore required, not an optimisation. The harness's own controls
run in every job: a constant-time op must pass and `key / m` must fail, so a
silently broken harness is noticed.

**Cost.** The first probe ran 4 functions × 2 × 10^5 samples × 8 runs (6.4 M
VM executions of about 300 ns each) in 3.6 s wall. The 7-function probe of §1
took 20 s at a load average of about 50. Expected Tier H/N cost per job, as
an estimate:

- field ops (about 0.1 µs): about 1 s each at 10^6 samples per class;
- `EC_SMUL` (53 µs Edwards, 94 µs Weierstrass, VM README §6): about 110 and
  190 s;
- all of `vm-isa-2`'s constant-time ops plus the signing entries: 15–20
  minutes.

That is too slow and too noisy on shared runners to gate PRs. Tier V costs
about as much as `lower ct` and gates.

**How it complements the static check.** The checker proves the VM-level
property for well-typed code, but only modulo the sink table and the `prim_*`
contracts. Tier V cross-checks the checker; a leak in a well-typed entry is a
checker bug. Tier H checks the one assumption the types cannot reach, that
host time per opcode is operand-independent. That assumption is false for
`DIV`/`MOD`, shift amounts and `LT`/`GT` (§1), which is why those are sinks. Tier N checks the precompile contracts the checker trusts.

### 7. Diagnostics

The messages are rustc-style, using WS19's renderer and its error-code
registry in `milkybar-core`. This design reserves the block `L0400–L0419` for
secrecy; WS19's registry assigns the final numbers. Each error shows where the
secret came from as a secondary label, shows the call chain when the sink is
in a callee, and gives a concrete `help`:

```text
error[L0401]: branch on a secret value
   --> lib/lang/ecdsa_secp256k1.mb:122:8
    |
117 | fn ecdsa_sign(sk: secret bytes, msg: bytes) -> public EcdsaSig {
    |               -- `sk` is secret here
...
121 |     let d = be_at(sk, 0u64);
    |         - `d` depends on `sk`
122 |     if ecdsa_bad_key_mask(d) != 0u256 {
    |        ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ this condition depends on `sk`
    |
    = note: the branch makes control flow and gas depend on `sk`
    = help: select with masks, or, if this one bit may be public:
            `if declassify(ecdsa_bad_key_mask(d) != 0u256, "invalid key is rejected") {`

error[L0402]: a secret argument reaches a branch in `mulmod_ref`
   --> lib/lang/ed25519.mb:208:22
    |
208 |     return mulmod(a, b, P);
    |                      ^ `b` is secret (from `emul_base(k: secret u256)`)
    |
    = note: mulmod(b) -> mulmod_ref(b) -> `if ((b >> i) & 1u256) == 1u256` at ed25519.mb:84
    = help: `mulmod_ref` requires a public `b`; call `mulmod_mont(a, b, P, P_N0, P_R2)` instead
```

| Code | Error |
|---|---|
| L0401 | branch, loop bound or `&&`/`\|\|` on a secret |
| L0402 | a secret argument reaches a sink in a callee (with the chain) |
| L0403 | secret array or `bytes` index, or slice bound |
| L0404 | secret operand of `/` or `%` (the note says which side and why) |
| L0405 | secret shift amount, or a secret operand of `<`, `<=`, `>`, `>=` (help: `borrow_mask`) |
| L0406 | `==` on secret `bytes` (help: `ct_eq`) |
| L0407 | secret operand of a `_VT` precompile, or a secret modulus or descriptor |
| L0408 | `assert` on a secret |
| L0409 | secret value returned from a `public` result, or written to a `public` field or binding |
| L0410 | `declassify` without a string-literal reason |
| L0411 | qualifier on a type that cannot carry one (`()`) or a conflicting double qualifier |
| L0412 | (warning) `declassify` of a value that is already public |

Like WS13.3's cascade suppression, the checker reports one error per sink
site. It does not repeat the error for each secret leaf that reaches the
site, or at each caller once a callee has been reported.

As built in M2: until WS19's registry exists, the codes are defined in
`codes.rs`, and the renderer is `Diagnostic::render` with `= note:` lines in
place of secondary labels. A site is a statement; when several sinks on one
statement are secret, the report names the one in that statement before one
in a callee, and a branch before an operand. A `secret` parameter is reported
at the library line; its callers see it as an ordinary polymorphic
parameter. The `prim_*` reference bodies are checked against their contract,
which reports `pc_sw_mul` and `pc_te_mul` (decision 7).

### 8. Milestones

Each milestone is one small PR with its own tests. The timing track (T1–T3)
is independent of the language track.

- **M0** (this PR): the design and `scripts/measure-secret-taint.sh`.
- **M1, syntax:** the lexer, parser, AST, typed IR and pretty-printer accept
  qualifiers and `declassify(e, "..")`. The checker parses but does not
  enforce them. A test checks that the bytecode of every `lib/lang` bundle is
  byte-identical with and without annotations.
- **M2, the checker, report-only:** summaries, the sink table and the L04xx
  diagnostics as warnings behind `milkybar lang check --secrecy`. The tests
  include a fixture per sink and the prototype's 30 sites as a golden list.
- **M3, `milkybar lang audit`:** list every `declassify`, plus a golden test
  per bundle.
- **M4, `lib/lang` cleanup,** 4 PRs, each with gas before and after: A+C
  (the dispatch and range checks), B (`ct_reduce`), D+E+F+G (the
  `declassify` sites with reasons), and the entry annotations together with
  a `lib/lang/README.md` note. Conformance unchanged.
- **M5, enforce:** secrecy errors become hard errors in `lang check`,
  `lower` and `compile`; `scripts/check-lang-libs.sh` runs `--secrecy`.
- **M6, cross-check:** `lower ct` takes its secret arguments from the
  qualifiers when `--secret-arg` is absent. `scripts/check-lower-libs.sh` runs
  it on every annotated entry at both ISAs, and a leak in a well-typed entry
  fails the script.
- **M7, entry ABI:** a struct-of-byte-arrays result in `milkybar-lower`,
  flattened, with identical bytes and gas.
- **M8, the generator emits qualifiers** from the shared labelling function
  (built in WS18 M4), with the qualifier-equals-manifest test, the combined
  `verify` declassification, and `milkybar-fuzz`'s `secret_lines` replaced.
- **T1, Tier V:** `milkybar lower timing --tier v`, in its own CLI file, with
  fixed and random classes from the qualifiers; gating in
  `check-lower-libs.sh`.
- **T2, Tier H:** wall-clock and Welch's t, with crops, controls and JSON
  output; on demand, plus a non-gating nightly job.
- **T3, Tier N:** per-precompile timing (VM README test (c)), non-gating
  nightly, with the `_VT` ops as positive controls.

### 9. Owner decisions

Each decision has a recommendation. All 13 recommendations below were
approved by the owner on 2026-12-19. That includes decision 13: a separate
`milkybar-vm` item makes the host's `divrem`, `impl Ord for U256` and the
shifts constant-time, with no ISA or gas change and Tier H as its acceptance
test.

1. **Inference or mandatory annotations.** Recommended: inference with
   secrecy-polymorphic summaries, and optional checked annotations. Mandatory
   annotations would mean 180 `secret` parameters, 124 results and 21
   duplicated functions in the seeded graph alone (§4). No explicit
   secrecy-generic syntax until a need appears.
2. **Default label of an unannotated entry parameter.** Recommended: `public`,
   the same as manifest 5. The alternative, `secret` by default, would reject
   most existing programs and the verifier entries.
3. **Division.** Recommended: reject secrets in both operands of `/` and `%`
   (8 library sites, group B). Rejecting only the divisor (the #174 branch)
   would leave the dividend leak of §1, at about 10 ns per operation.
4. **Shift amounts and ordering comparisons.** Recommended: both are sinks.
   The plan already lists shifts; §1 measures a host leak for both. The two
   shift sites (group F) go away once the signature is declassified, and
   every secret `<`/`>` is already inside a rejected `if`, so neither rule
   adds a library change.
5. **`assert` on a secret.** Recommended: a sink (L0408). The generator
   combines each `verify` block into one declassified condition (§5), which
   also closes the which-check-failed gas signal.
6. **`declassify` form.** Recommended: an expression with a mandatory
   string-literal reason, `milkybar lang audit`, and golden lists for
   `lib/lang`. No `reveal` alias in the language.
7. **The two `prim_*` multiplication references** that skip leading zero
   bits. Recommended: scan all 256 bits, and raise test fuel where needed. The
   alternative is a `declassify` with reason "reference only", which makes
   the isa-1 path of a user's direct `prim_*_smul` call silently variable-time.
8. **Library groups D–G.** Recommended: `declassify` with reasons (about 12
   sites). For G, a mask-based secp256k1 `encode` instead is a small extra PR
   if the owner prefers no declassification there.
9. **Struct-of-byte-arrays entry result** (M7). Recommended: yes. It keeps
   the ABI bytes and lets state and outbox carry different labels without
   per-index labels.
10. **Analysis-only artifacts** (#175 decision 1). Recommended: secrecy runs
    in report-only mode, the manifest records it, and `compile` still
    refuses.
11. **The timing harness in CI.** Recommended: Tier V gates PRs; Tiers H and
    N run nightly and on demand, non-gating, with 10^6 samples per class and
    |t| > 4.5. Each job runs its controls.
12. **`bool as u256`.** Recommended: yes, as a separate small language PR.
    It lowers to nothing, since a `bool` is already a 0/1 word. It lets a
    secret comparison become a mask directly, where today the libraries go
    through `ct_eq_mask`. The `lib/lang` README notes the gap.
13. **The VM's host arithmetic** (a `milkybar-vm` change, but not an ISA or
    gas change, so it needs the owner). `divrem`, `impl Ord for U256` and the
    shifts are variable-time on the host (§1), and the WS6b session host runs
    roles with real secrets. Recommended: keep the language rules
    regardless, since they are also what a future native target needs, and
    open a separate VM item to make those four routines constant-time, with
    Tier H as its acceptance test. Until then, the guarantee of §3 is stated
    for VM traces and gas, and for host time only under the §3 assumption.
