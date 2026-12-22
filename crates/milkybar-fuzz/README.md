# milkybar-fuzz

The implementation-level attacker: a structure-aware fuzzer for one role of a
protocol's lowered code (`milkybar-proto` artifacts run by `milkybar-host`).
It looks for inputs the compiled role mishandles, independently of the
symbolic model.

```sh
milkybar fuzz examples/schnorr.mb --role Verifier [--profile default] [--iterations 500] [--seed 2a]
milkybar fuzz examples/schnorr.mb --replay finding.txt
```

As `milkybar vm-run`, it refuses a protocol with static errors unless
`--unchecked`; `--profile researcher --gas N` sets the gas limit. The seed is
hex and defaults to 0.

With `--unified` it reads a root of the unified language and fuzzes the roles as direct lowering
gives them. The cases, scripts, oracles and exit codes are the same, and a line is one of the
root, not of generated text. `--unchecked` allows a root whose messages leak, but no other error. If
the root also inverts zero behind a call (`M0405`), a role without a delivery exits 3 as in the legacy
language, and any other role is refused.
The reference runtime reads the [engine input](../milkybar-proto/README.md), so a protocol with
a construct that this input does not hold, such as an operator on `u64` or a handler, exits 3 with the
construct and its line. The fuzzer never runs without its reference.

Exit codes follow the CLI's: 0 no finding, 1 a usage, parse or static error
(or a malformed script), 2 findings (or a replayed case shows one), 3 the
protocol cannot be fuzzed (lowering fails, an honest session does not accept
or is UNKNOWN on the VM, or the reference runtime (`milkybar-core`, over dalek
or k256) sends other wire bytes than the VM).

## Reaching the target

`Fuzzer::new` runs a pool of honest sessions (`Config::sessions`, 4 by
default) and requires each to accept on the VM and to send the same wire bytes
as `runtime::replay` under the same draws. The role-level draws come from one
stream shared by the pool, each session's draws from its own stream, all from
the seed: the pool's sessions are sessions of the same parties, so a replayed
field comes from another session with the same long-term keys.

A case replaces some of the wire messages the role receives in one pool
session; everything before the mutated delivery runs as in the honest session,
so the role reaches each `recv` and its `verify` entry with valid state. The
host is memoized (`Host::memoized`): an entry with arguments it has seen
before is not run again, so a case costs only the entries its mutation
reaches. Cases run on every core; the result does not depend on the thread
count.

## Mutators

Per field type of the manifest (`mutate::fixed`, `mutate::random`), for
Ristretto255:

- scalar: 0, 1, order - 1, order, order + 1, 2^255, 2^256 - 1, the honest
  value with the high bit set, honest + order (a non-canonical encoding of the
  same value), and the `S` halves of Wycheproof's invalid Ed25519 signatures
  (`conformance/vectors/upstream/wycheproof/`; many are `>= order`);
- point: identity, honest + p (non-canonical field encoding), p - honest
  (negative sign), canonical non-negative field elements off the curve, the 29
  invalid encodings and the 15 nonzero base-point multiples of RFC 9496
  (`conformance/vectors/upstream/rfc9496/`), all ones;
- bytes: all zero, all ones, bit flips (the layout is a fixed 32 bytes, so
  there is no truncation or extension);
- bool: bytes 0, 1, 2, 0xff;
- any type: a random bit flip, a swap with another received field of the same
  type, a replay of the field from another pool session.

Over secp256k1, scalars and points have their own candidates instead:

- scalar (32 bytes big-endian): the same edges against the order n, without
  the Wycheproof Ed25519 values;
- point (33 bytes compressed): all zero (the identity has no encoding), the
  negation (prefix `02`/`03` swapped), prefixes `04`, `00` and `05` with the
  honest x, x + p (non-canonical), small x off the curve, all ones, and
  `k * G` for `k` in `1..16`.

`Fuzzer::cases(n)` is a sweep of every fixed candidate, swap and replay over
the targets in pool session 0, then random cases of one or two fields, all
drawn from the seed. Cases that deliver every field as sent are skipped.

## Oracles

Each case is one `Trial`; each oracle is its own finding class.

- **Crash on attacker input:** a run that is UNKNOWN other than by
  exhaustion (a trap, or a `REVERT` without a protocol `assert`) where a
  `REVERT` was due, with the role, entry and line.
- **Resource exhaustion:** out of gas or a profile-limit trap, or an entry
  using more than `k` (`Config::gas_factor`, 4) times its largest honest gas.
- **Malleability:** the role accepts and ends with the honest session's state
  although a delivered message differs. The state holds every received value,
  so the two messages decoded to the same values. A point keeps its decoded
  coordinates, so a decoder that gives one element two coordinate sets shows
  as a divergence instead.
- **Acceptance divergence:** the role accepts where the reference runtime
  rejects, or the reverse. The runtime rejects a field the group cannot decode
  (non-canonical scalar, invalid point encoding, bool other than 0/1); otherwise
  `runtime::replay` delivers the decoded values. The runtime reports
  acceptance only for a role with a `verify` block; for one without, only an
  undecodable field gives a reference verdict.
- **Timing signal:** gas of the role's `verify` rejections at a
  secret-dependent check (an `assert` reading a `secret` or `nonce` of the
  role, or a `let` computed from one, that the role never sends). Within one
  pool session (the secrets fixed), a finding is a check whose rejections cost
  different gas, or checks that cost different gas from each other, so the gas
  tells which failed. Gas alone cannot tell secret- from input-dependent
  cost; trace-level checks are `milkybar lower ct`.

A case shows at most one class, in the order crash or exhaustion, malleability,
divergence. Findings are distinct by class, site (entry and line, or the
direction of a divergence) and the fields mutated.

## Minimisation and replay

Each finding is shrunk by dropping mutated fields while the same class at the
same site still shows, and printed as a script `--replay` runs again:

```text
milkybar-fuzz-script 1
role Verifier
seed 0x7
session 0
deliver respond.s 0x0000000000000000000000000000000000000000000000000000000000000080  # 2^255
```

The seed and session fix every draw, so the script needs only the replaced
deliveries (as raw bytes: an invalid encoding has no protocol value, which is
why this is not an `AttackTrace` for `ScriptedNetwork`). A timing finding
lists the cases whose gas differs; replaying one prints its `verify` gas.

## Tests

`tests/planted.rs` plants bugs in the generated Schnorr code (test-only
edits of `Generated::source`, never the shipped libraries) and requires each
to be found within 120 cases: a scalar decode without the canonical check
(malleability), a point decode without validation (malleability), an array
indexed by an attacker byte (crash), a loop bounded by an attacker byte
(exhaustion). A two-check verifier shows the timing signal. The honest Schnorr
verifier and prover and the Fiat-Shamir verifier give no finding, and a run is
a function of its seed.
