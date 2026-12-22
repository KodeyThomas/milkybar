# milkybar-host

Runs a protocol's lowered roles (`milkybar-proto`: one verified `vm-isa-2`
artifact per role) as concrete sessions on the reference VM. The host owns the
schedule, the network and the randomness; each role entry is a pure
`(state, inbox, rand) -> (state, outbox)` call.

```rust
let g = milkybar_proto::generate(&proto)?;
let artifacts = milkybar_proto::artifact::lower(&g, &profile)?;
let mut host = Host::new(&g, &artifacts, profile);
host.sessions = g.sessions();
let run = host.run(&mut RngDraws(&mut rng), &mut HonestNetwork)?;
```

`Generated` is the in-memory protocol manifest (`milkybar-proto-manifest-5`
is its serialisation); `Artifacts` holds the lowered roles. For a unified
program both come from `Program::for_replay`, which lowers its roles directly.
Its record has no generated text, and its names are those of the engine input,
so that a trace of the attack engine finds its draws, messages and values.
`Generated::asserts` lists the assertions of an entry in the order in which it
evaluates them. A hashed point of Secp256k1 is checked in a function of its own,
so each site names the function and the tag with which it rejects.

## Sessions

The role-level setup entries run once. Each of `Host::sessions` sessions then
runs every step and `verify` entry in `Generated::schedule` order from the
post-setup states, and the global `verify` block over the roles' final states,
as `runtime::replay` and the attack engine do. `Generated::sessions` is the
largest per-role count of the manifest's `threat` (1 without one): the engine
runs every role in every session.

A `REVERT` ends that role for the rest of the session (`Abort::Rejected` with
the protocol span); a role whose entry needs an undelivered message stops
(`Abort::Blocked`). Each session's result is a `milkybar_proto::drive::Session`;
`Run::setup` keeps the state after the role-level setup.

The fields of a `state` binding (`Var::persistent`, WS20 part b) live in a
store per role, which starts as the post-setup state. Each entry gets them
from the store in its state input, and an entry that completes writes them
back from its result. One that reverts writes nothing, so session `s` sees
the state left by the last completed entry of session `s - 1`, as in
`runtime::replay`. `tests/state.rs` compares the two runtimes over persistence,
a replayed counter, an aborted entry, a `Counter` overflow and a secret
ratchet.

## Results and UNKNOWN

`Run::steps` keeps every VM call: session (`None` for setup), role, entry
symbol, the VM `Outcome` (hence gas) and, for a `REVERT`, the protocol
`assert`, resolved from the tag word and the VM's revert origin (at
`vm-isa-2` a tag is an ordinal within the function the origin names). A trap,
out-of-gas, a `REVERT` without a protocol tag at its origin or a harness
error ends the whole run as `Unknown`, naming the role, entry, session and, for
a trap, the line of the generated program (`<Protocol>.mb` from
`milkybar compile`). Never a pass, never a rejection.

## Networks and draws

`Network::deliver(session, message, sent)` returns `Delivery::Deliver(bytes)`
or `Delivery::Drop` for each wire message; `knows` imports never reach it.
Delivered or injected bytes of another length than the message's wire length
count as dropped, so the receiver stops, as a byte string of another width
aborts its receiver in `runtime::replay` and the engine (`Value::transmit`).

- `HonestNetwork` delivers as sent.
- `FaultNetwork` is `milkybar run --tamper VAR --drop VAR`, with the
  runtime's corruption in the protocol's group (scalar `+ 1`, point `+ G`,
  first byte `^ 1`, bool negated); a drop wins, and a corruption with no
  encoding (the secp256k1 identity) is lost, as the runtime's codec loses it.
- `ScriptedNetwork::new(&g, &AttackTrace)` delivers the trace's values by run
  slot (`session * wire messages per session + wire index`) and records each
  `Divergence`: a slot whose sent bytes differ from the trace's, that only one
  side sent, or that the trace never saw. `finish()` adds every scripted slot
  the run never reached.
- `RecordingNetwork` wraps any network and logs every decision.

A role that stops sends nothing, but the attacker may still send in its name
(the trace marks such a `WireEvent` `injected`). For every wire message of a
stopped role's entry, including the entry that reverted, the host asks
`Network::inject`; `ScriptedNetwork` delivers the trace's injected value, and
records a divergence if the trace has the role send it itself. The default
injects nothing.

`Draws` supplies each `random(...)` as a 64-byte slot, for the role-level
setup or a session. The two runtimes differ after a role stops, and each
source follows its own:

- `RngDraws` is eager (`Draws::whole_session`), like `milkybar run`, which
  never stops a role and draws for every binding. At the start of the setup
  and of each session it draws every binding in `Generated::draws` order,
  `Draw::len` bytes (a scalar takes the group's wide length, 64 bytes for
  Ristretto255 and 48 for secp256k1; bytes take 32), one `fill_bytes` call each. The same RNG
  therefore gives the runtime's values, and a stopped role shifts no other
  value. `SplitMix64` is a seeded, non-cryptographic RNG for reproducible
  runs.
- `TraceDraws` is lazy, like `runtime::replay`, which evaluates no binding of a
  stopped role. It takes an `AttackTrace`'s labelled draws (`Role.var`,
  `Role.var#s`) only when the entry holding them runs, a scalar placed where
  the draw's reduction gives it back (the front of the slot for little-endian
  Ristretto255, the end of the 48 bytes for big-endian secp256k1). An entry gets all its
  draws as an argument before it runs, so a missing draw reads as zeros. That
  is accepted only if the entry then stops at an `assert` that the source has
  before the binding of the draw. Otherwise the run is `Unknown`. A present
  draw is taken even if the entry stops before reading it, which matters only
  if a role binds the same name twice in one session.

`tests/aborted_session.rs` covers this: in session 0 a role stops at an
`assert` before drawing, and session 1 still matches `runtime::replay`.

## Mirroring `milkybar run`

```sh
milkybar vm-run examples/schnorr.mb --profile default --seed 5 --tamper s
milkybar vm-run FILE --profile researcher --gas N [--drop VAR]... [--trace] [--unchecked]
```

`milkybar vm-run` runs one session through `FaultNetwork` and prints
`host_output` on stdout; `--trace` also lists each entry's gas on stderr.
Roles lower for `vm-isa-2` on gas schedule 2, as in `milkybar compile`,
`lower`, `fuzz` and `scan` (its VM replay).
`--seed 0x<64 hex digits>` draws from the same DRBG as `milkybar run --seed`,
so the two print byte-for-byte the same output for one seed; it takes no
other seed. Without `--seed` it draws from the OS RNG.
Exit codes, as `milkybar run`'s: 0 every check passed, 1 a usage error, a
check failed, a role trapped or stopped, or a message was dropped, 3 the VM
ran out of gas or hit a profile limit (the reason on stderr).

`report::host_output` prints a host run as `milkybar run` does
(`milkybar_oracle::runtime_output` is the runtime's side): the wire values, with
`--trace` every role's final values, and one PASS/FAIL line per check. Where
the runtime evaluates every check, the host stops a role at its first failed
`assert`, so its later checks print `NOT RUN` and its unsent messages
`NOT SENT`. A role blocked on a dropped message is an error, as the runtime's
is when the receiver reads the dropped value; when the receiver never reads it
the runtime runs on and the host still refuses.

`tests/differential.rs` runs both under the same `SplitMix64` seed, honest
(with `--trace`), then `--tamper` and `--drop` of every wire variable. The
default test, Schnorr and Diffie-Hellman, demands identical output (about 4 s
in release). The full sweep, `cargo test -p milkybar-host --release --
--ignored`, covers the 97 runnable examples in 40 to 80 s on 18 cores: every
honest run is identical; of 458 faulted runs 373 are identical, 39 differ only
in `NOT RUN`/`NOT SENT` lines, and 46 are drops of a value the receiver never
reads. None accepts what the runtime rejects.

`tests/scripted.rs` replays every `VIOLATED` of `examples/goals/` through
`ScriptedNetwork` and `TraceDraws` with the trace's session count: the wire
bytes match the trace in every session. `tests/unknown.rs` covers a trap and
out-of-gas.

## Confirming attacks on the VM

```sh
milkybar scan FILE [--profile default | --profile researcher --gas N]
```

replays, by default at `vm-isa-2`, each `VIOLATED`'s trace (its draws, deliveries and injections, with
`Derived` deliveries taken as recorded, never re-derived) and then checks the
claim on the VM run:

- secrecy: the owner's serialised state, at the variable's manifest offset in
  the claimed session (or after setup for a role-level secret), holds the value
  the attacker derived;
- agreement: the verifier's `verify` entry accepted in the claimed session
  holding the claimed values, and, counted as the engine counts, no (distinct,
  for injective agreement) peer session's state holds them;
- soundness: the verifier's `verify` entry accepted in the forged session.

A `vm:` line under the verdict's summary says one of

- `confirmed on vm-isa-N (artifact sha256=..., gas=...)`: the ISA it ran on,
  the artifact of the claim's role (owner or verifier) and the gas of the
  whole run;
- `NOT reproduced on vm-isa-N: ...`: the first divergence (role, step, variable,
  session, expected and got, and why a stopped sender stopped) or the failed
  claim. The model and the implementation disagree; the command also says so
  on stderr and exits 4, ahead of `milkybar scan`'s other codes;
- `replay UNKNOWN: ...`: a trap, out-of-gas, or a no-extractor claim, whose
  programmed hash oracle the VM does not run;
- `replay skipped, the protocol does not compile (...)`: generation or lowering
  failed, so the `VIOLATED` stands unconfirmed. Protocols with only discipline
  errors from `milkybar check` still compile here.

`--no-confirm-vm` skips the replay and prints no `vm:` line; `--confirm-vm`,
the old opt-in, is accepted as a no-op. `--json` reports the replay as
`vm_replay` (`crates/milkybar-cli/README.md`). Every `VIOLATED` in `examples/`
is confirmed: `crates/milkybar-cli/tests/confirm_vm.rs` checks goals and
heldout at `vm-isa-2`, and `scripts/check-examples.sh`, `check-heldout.sh` and
`check-corpus.sh` fail otherwise. A role whose generated code skips the
`assert` the trace relies on is not confirmed
(`crates/milkybar-cli/src/confirm_vm_tests.rs`).

## Replaying traces for the attack engine

`replay::StateReplay` implements the attack engine's `TraceReplay` (WS18 M10): it runs a
trace's draws and deliveries on the role artifacts, as the confirmation above does, and
returns, per session, the roles whose `verify` accepted and every role's state variables at
their manifest offsets (points in their wire encoding). The engine's VM source uses it to
re-check an agreement attack under declared per-role session counts
(`milkybar-core::attack::declared`). A run that diverges from the trace's wires, traps or
runs out of gas replays nothing, and the attack is then `UNKNOWN`.
