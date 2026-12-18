# milkybar-proto

Turns a protocol (the `milkybar-core` language, after `fn` macro expansion) into
implementation-language source (`milkybar-lang`): one state struct and a set of
pure entry functions per role. The host owns scheduling, the network and the
RNG; an entry only maps `(state, inbox, randomness)` to `(state, outbox)`, so no
VM change is needed. `milkybar-core` does not depend on this crate.

```sh
milkybar compile examples/schnorr.mb --emit-source-only --out DIR
milkybar lang check DIR/Schnorr.mb
```

`generate(&Protocol) -> Generated` returns the generated code, the per-role
layouts, the messages, the draws and a call schedule. `Generated::program()` is
the self-contained program: the `lib/lang` bundle `ed25519.mb sha256.mb
sha512.mb ristretto255.mb mb_protocol.mb` with its `test` blocks removed,
followed by the generated code. `milkybar compile` refuses to write a program
that does not type-check.

## Values

| Protocol | Implementation | Wire (32 bytes unless noted) | State |
|---|---|---|---|
| `Scalar` | `u256`, always `< L` | canonical little-endian | as wire |
| `Point` | `EPoint` | Ristretto255 encoding | `x, y, z, t`, each 32 bytes LE (128 bytes) |
| `Bytes` | `[u8; 32]` | raw (every `Bytes` is a digest or a draw) | as wire |
| `Bool` | `bool` | 1 byte, `0` or `1` | as wire |

Arithmetic is `addmod`/`submod`/`mulmod` mod `L`, `eadd`/`eneg`/`emul`, point
equality `rist_eq`, `hash`/`hash_scalar` through `mb_hash_bytes`/`mb_hash_scalar`
with `mb_item_*` payloads, and `inv` through `mbp_inv`. The first declared
generator is `B`; each further one is an `EPoint` constant the generator
computes once with the reference interpreter from `mb_generator`, the runtime's
construction. Points stay in extended coordinates in state so loading a state
never re-decodes; `mbp_point_wire` turns a 128-byte state point into its wire
encoding.

## Entries

Each role has a struct `<Role>_State` with one field per variable it ever
binds or receives (`v_<name>`; macro temporaries `$fn_N` become `h_fn_N`), in
first-binding order, and `<Role>_load`/`<Role>_save` to and from `[u8; S]`.
A variable keeps one type for the whole run. Entries, all with `[u8; N]`
parameters as the lowering's entry ABI requires:

- `<Role>_setup`, `<Role>_setup_<n>`: role-level bindings and `knows` imports.
  The runtime resolves role-level items by a fixed point (`init_roles`): each
  pass runs every role's pending items until one waits for another role's
  value. The items one role runs in one pass form one setup entry, so
  `knows` cycles that the runtime resolves (Alice knows `Bob.B`, Bob knows
  `Alice.A`) still work. A `knows Owner.var` is a message from the owner's
  setup entry that bound `var` (exported at its end) to the importer's entry.
- `<Role>_step_<step>_<k>`: the role's part of a step, in item order, split
  so that an entry receives only before it computes or sends
  (`recv* (code | send)*`). A send encodes the value at that point.
- `<Role>_verify`: every `verify <Role>` assertion in declaration order.
- `verify_global`: a global `verify { ... }` block over the final states of
  the roles it names (`Role.var`), one `[u8; S]` parameter each.

Signature: `symbol(state: [u8; S]?, msgs: [u8; M]?, rand: [u8; 64k]?) ->
[u8; S + O]`, where the result is the new state followed by the outbox, each
parameter is present only when non-empty, the first setup entry starts from the
zero state, and verify entries return `()`. `Entry` records the inbox and
outbox slots (message index and byte offset) and `Role` the state offsets.

`Generated::schedule` lists every role entry in an order that delivers each
message before it is read: setup entries in resolution order, then each step's
entries by the position of their last receive (or their first item), senders
before receivers, then verify entries.

## Randomness

Each `random(...)` takes the next 64-byte slot of the entry's `rand`:
`random(Scalar)` is `mb_scalar_from_wide` of the slot (dalek's
`Scalar::random` reduces 64 bytes), `random(Bytes)` its first 32 bytes (the
runtime fills 32). `Generated::draws` lists every draw in the runtime's
evaluation order (role-level resolution, then steps, left to right within an
expression) with its runtime label `Role.var`, so a recorded RNG stream maps to
entries without changing the runtime.

## Rejections

Every protocol `assert` is a `milkybar-lang` `assert`, so a failed check is a
`REVERT`. A malformed incoming encoding (non-canonical scalar, invalid point,
bool byte above 1) is also an `assert`, never a trap. `Generated::asserts`
maps each generated `assert` line to its protocol span: the `assert`, or the
`send`/`knows` statement for a decode (`AssertKind::Decode(message)`);
`Generated::assert_at` resolves a line of the full program. `inv(0)`, a runtime
error in the protocol tier, traps instead.

The generator fails closed. It rejects, with the span of the construct:

- a group other than Ristretto255, duplicate roles or generators;
- a `Bool` hash item (type tag 4: not in `mb_protocol.mb`), a string anywhere
  but as the literal tag of `hash`/`hash_scalar`;
- `Role.var` outside a global `verify` block, an unbound name, a send of a
  value the sender does not hold, a send to oneself, an unknown role;
- `random` outside a binding (in an `assert` the runtime's draw label would be
  stale), or in a role-level binding that waits for another role's value (the
  runtime draws before it blocks and draws again on retry);
- a role variable rebound with another type, a role-level variable bound
  twice, a circular role-level dependency;
- a role that acts but holds no state.

## Driving a session

`drive::run(&Generated, &mut dyn Executor, draws, network)` runs every entry
once in `schedule` order: it feeds each entry its state, the delivered bytes of
its inbox and the 64-byte slots of its draws, records what each role sends,
and asks `network` what to deliver (`None` drops the message). A `REVERT`
aborts that role for the rest of the session (`Abort::Rejected` with the
protocol span), as `runtime::replay` aborts a role; a role whose entry needs an
undelivered message stops with `Abort::Blocked`. A trap or exhaustion is an
error for the whole run, never a rejection. `drive::Interp` is the reference
interpreter as an `Executor`.

## Coverage

`tests/examples.rs` enumerates every protocol under `examples/` that
`milkybar run` accepts (no static error, every check passes): all 97 generate
and type-check, none is rejected. `tests/rejections.rs` covers each rejection.

`tests/differential.rs` is the correctness gate. For each of those 97
examples it runs the dalek runtime under a deterministic RNG that records every
`fill_bytes` call, maps the recorded draws onto `Generated::draws` (count and
width must match, so a different evaluation order fails), and drives the
generated entries on the interpreter:

- honest: every wire message has the runtime's step, sender, receiver, name
  and bytes; every role's final state equals the runtime's environment (points
  through `mbp_point_wire`); every check passes on both sides;
- `--tamper VAR` for every sent variable: the runtime's corruption applied to
  the wire bytes gives the same overall accept/reject as `runtime::run` with
  `Fault::Tamper`, and every generated rejection is a check the runtime failed;
- a flipped low bit of each wire message's first byte: an invalid encoding is
  rejected by the receiver's decode check; a valid one gives the same set of
  accepting roles as `runtime::replay` with that delivery (a subset when a role
  blocked on a message its aborted peer never sent, which the replay skips
  until the value is read). Over the 97 examples: 83 malformed, 135 equal,
  11 subset.

No runtime change was needed: the runtime draws once per `random(...)` in a
stable order. The test takes about a minute on ten cores in release mode.
`inv(0)` is checked to trap on the generated side and to fail the runtime.

Lowering to `vm-isa-1` artifacts and the JSON manifest are not implemented yet;
`milkybar compile` without `--emit-source-only` fails with a usage error.
