# milkybar-record

Producer for `mb-model-check-cert-v1` records. This crate runs the AST attack
engine in `milkybar-core` with a recorder-owned deterministic RNG and writes the
canonical certificate. The offline checker (`crates/milkybar-cert`) never
depends on this crate, and this crate requires no engine file change.

## Usage

From the repository root, after building the engine CLI at the commit to be
recorded:

```text
cargo run --release --locked -p milkybar-record -- \
  --root . \
  --source examples/checks/paired_echo.mb \
  --out certs/paired_echo.cert.json \
  --engine-binary target/release/milkybar \
  --commit <40-lowercase-hex-engine-commit> \
  [--goal-index 0] [--budget 20000] \
  [--seed 0x000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f]
```

The recorder prints the goal identity, scope summary, and certificate digest. It
writes the certificate to `--out` and the detached digest (`0x` plus 64
lowercase hex digits, newline-terminated) to `<out>.sha256`. It refuses to write
either file when a gate fails.

## Deterministic RNG (`sha256-ctr-drbg-v1`)

The recorder owns the RNG; the engine keeps its existing `attack(proto,
options, rng)` interface and no `--seed` flag is added. Block `i` starting at
`0` is `SHA-256(master || i as u64 big-endian)`. Bytes are consumed
sequentially; `next_u32` and `next_u64` read big-endian values from that stream.
The default master is the fixed test vector `0x000102...1f`. Alternate-seed
gate runs use the master with its last byte flipped (`^ 0xff`).

## Producer gates

Before writing a certificate, the recorder requires:

1. Static analysis is clean (`analyzer::analyze` yields no diagnostics).
2. The target goal exists, is a `secrecy` goal, and has the single-line
   `goal secrecy ...;` slice shape; the engine result span matches the parsed
   goal span.
3. Two runs with the same master seed produce an identical report signature
   (goal text, span, verdicts, `configs`, `exhaustive`, `sessions`, notes).
4. A different master seed produces the same target verdict and scope. A
   seed-sensitive result refuses to record.
5. `report.notes` is empty, `report.has_attack()` is false, and the target
   verdict is `Verdict::Holds`.
6. Recomputed slots, radices (`1` per slot passive; `4 + session_index` active,
   session-major), product, and `exhaustive` match the engine report and the
   recorded budget.
7. The committed toolchain lock snapshot
   `certs/evidence/Cargo.lock.<first 8 of the recorded commit>` exists and is
   hashed into the certificate (never the live workspace `Cargo.lock`); the
   pinned model declaration matches its canonical `legacy-v1` bytes; the
   goal slice matches the strict `goal secrecy <Role>.<ident>;` grammar; and
   the evidence bundle is validated with the same shared rules as the checker
   (manifest hash, canonical files, sorted duplicate-free manifest paths and
   references, exact coverage of the manifest directory, clean passing counts,
   and a `model-review` record with references).

`result.work_exhausted` is recorded as `false` under these gates: the engine's
public `AttackReport` does not expose its internal work-budget flag, and a
positive `Holds` verdict with an exhaustive menu, empty notes, and no product or
constant-delivery cut is the clean path. This limitation is explicit here
rather than implied.

## Toolchain lock binding

The recorder records the SHA-256 of the committed snapshot
`certs/evidence/Cargo.lock.<first 8 of --commit>`, which holds the dependency
set the recorded engine commit was built with. It does not read or bind the
live workspace `Cargo.lock`, so later dependency changes do not stale the
certificate.

## Limits

The emitted record is model-relative AST evidence for one secrecy goal. It is
not a proof, covers no compiled bytecode or VM, and is not a real-world
assurance. See `crates/milkybar-cert/README.md` for what acceptance means and
the exact schema limits.
