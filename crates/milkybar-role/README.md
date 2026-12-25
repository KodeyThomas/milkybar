# milkybar-role

Runs one role of a Milkybar build inside your own Rust program. It is the supported Rust interface
for that and has a version of its own. The other crates of the workspace are internal and can change
at any time.

The crate checks the build, runs one entry at a time and keeps the order of the schedule. You supply
the network, the storage and the randomness.

This is no security audit. Running a role proves none of the goals of its protocol: use
`milkybar scan` for those, and read what it leaves open. Running time on hardware is
[not measured](../../docs/single-language/12a-known-limitations.md#timing-on-hardware), so an attacker
who can time your service might learn secrets.

## Run a role

```rust,no_run
use milkybar_role::{Build, Message};

fn random(buffer: &mut [u8]) -> Result<(), String> {
    use std::io::Read;
    let mut source = std::fs::File::open("/dev/urandom").map_err(|e| e.to_string())?;
    source.read_exact(buffer).map_err(|e| e.to_string())
}

fn receive(name: &str, most: usize) -> std::io::Result<Vec<u8>> {
    todo!("read the message `name` of at most `most` bytes")
}

fn send(message: &Message) -> std::io::Result<()> {
    todo!("send the bytes to `message.to`")
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let build = Build::open("out/Thermometer")?.expect_id("48e1b7aa…")?;
    let role = build.role("Display")?;
    let mut state = role.restore(&std::fs::read("display.state")?)?;
    state.next_session()?;
    while let Some(entry) = state.next_entry() {
        let mut messages = Vec::new();
        for expected in entry.receives {
            let bytes = receive(&expected.name, *expected.len.end())?;
            messages.push(expected.with_bytes(bytes));
        }
        let step = state.run(&messages, random)?;
        for message in step.commit(|bytes| std::fs::write("display.state", bytes))? {
            send(&message)?;
        }
    }
    Ok(())
}
```

| Step | What it does |
|---|---|
| `Build::open`, `Build::from_files` | Reads a build from a directory or from memory and checks all of it |
| `Build::expect_id` | Refuses any build but the one you deploy |
| `Role::start`, `Role::restore` | Gives a state before the setup, or one that you stored |
| `State::next_entry` | Names the next entry, its messages and its draws |
| `State::run` | Runs that entry and gives a `Step` |
| `Step::commit` | Hands the new state to your storage and then the messages to you |
| `State::next_session` | Starts another session |

[examples/greenhouse](examples/greenhouse/main.rs) is a complete service. It runs the `Display` role
of [thermometer.mb](../../examples/unified/thermometer.mb) with its own files and sockets, on Unix.

```sh
milkybar build examples/unified/thermometer.mb --out out
cargo run -p milkybar-role --example greenhouse -- provision out/Thermometer sensor.state display.state
cargo run -p milkybar-role --example greenhouse -- serve out/Thermometer display.state 127.0.0.1:7000
cargo run -p milkybar-role --example greenhouse -- report out/Thermometer sensor.state 127.0.0.1:7000
```

## What is refused

| Refused | When |
|---|---|
| A build with a changed or missing file, an unknown version or manifests that disagree | When you load it, before anything runs |
| A function, or a protocol with handlers | When you load it, as `Error::Unsupported` |
| A state of another build or role, or one that is truncated or damaged | In `restore` |
| A message with another sender, receiver, step or name than the next one, or of the wrong length | Before the entry starts. The state stays as it is. |
| An entry whose source of randomness fails | Before the entry starts. The state stays as it is. |
| An entry after the last one, or after the role has stopped | Before it starts |

A check inside an entry can also be false, for example of a tag or of a point's encoding. `run` then
gives `Error::Rejected` and no `Step`, so there is no state to store and nothing to send. The role has
stopped, as in `milkybar run`. Store `State::to_bytes` once more to keep it stopped after a restart, or call
`next_session`. The error names the place in the source. Keep that in your own log, since a peer can
learn from it which check failed.

An entry can also trap, for example when an addition overflows, or reach a limit such as that of its gas. A peer
can cause this with an ordinary message. `run` then gives `Error::Failed` with the cause and the place,
also without a `Step`, and the role has stopped in the same way.

## Setup and sessions

The setup runs once. Its messages have no `step`: they are the values that a role `knows` from another
one and the keys of a `psk` line. Carry them over a channel that is confidential and authentic, not
over the network of the protocol.

The first session follows the setup directly. `next_session` ends the current session, finished or not. The next one starts with the values of the
setup and with the `state` fields as the last committed entry left them, as in
`milkybar run --sessions`. It is refused if the build does not show that a nonce of the setup is safe in more
than one session.

A finished session means that every entry of this role succeeded, with its `verify` block if it has one.
One role cannot run a `verify` block over all roles. `Build::has_joint_verification` tells whether
there is one.

## What you are responsible for

- **Randomness.** Each buffer has to be filled by a secure random generator of the operating system.
  An entry asks for its draws in the order of the source and with the lengths in `Entry::draws`: 64 bytes
  for a `Scalar` of Ristretto255, 48 for one of Secp256k1, and
  [these for other types](../milkybar-proto/README.md#randomness). The crate cannot tell bad bytes from good ones.
  Bytes that repeat can give away a signing key.
- **Storage.** `commit` returns only after your closure has succeeded, so return from it when
  the state is durable. The stored state does not hold the messages of the step. If the process stops after the
  storage and before the sending, they are lost, since the stored state is past that entry. Give the session up with
  `next_session` or, where that is refused, start again with a new setup. To send a message again, keep what `commit` returns.
  Use the state in one place at a time: two copies that both run use the same secrets and counters.
- **Confidentiality.** A stored state holds the keys of the role in the clear. Encrypt it and restrict who
  can read it. Its checksum finds damage. It does not stop someone who changes the state on purpose.
  `Debug` and the errors show no values, but the memory of the process is not wiped.
- **Replay and rollback.** After you restore an old copy, the role repeats what it did since then. A counter
  goes back, and a one-time value can be used twice. The crate cannot see this. Keep a backup from
  being restored as if it were current. A message from an earlier session has the same names as a new
  one, so only a protocol that checks for freshness, as the thermometer does, refuses it.
- **Who sent a message.** The names in a `Message` say what your transport claims. They are compared with the
  schedule and prove nothing.
- **Which build.** The digests in a build find a change to a file. Someone who replaces the whole build can make new ones, so
  compare the name with `expect_id`.

## Design

- No type of another crate of the workspace is in a public signature.
- `Error` is one enum and can grow.
- The checks of a build and the call of an entry are those of `milkybar run`, in
  [milkybar-host](../milkybar-host/README.md#builds). There is no second copy.
- `State` changes only in `commit`, when an entry stops the role, and in `next_session`. A dropped `Step`
  leaves no trace.
- The bytes of a state start with `milkybar-role-state-1`. They hold the name of the build, the role, the
  position in the schedule, the values and a SHA-256 checksum. A change of the layout needs a new
  first line. A new build cannot read the states of an old one.
- A protocol with handlers would need events, timers and a queue as well. It is left out until
  that has a design of its own.

The tests are in [role.rs](../milkybar-cli/tests/role.rs) of the command line, which can build the programs.
They compare whole transcripts with `milkybar run`.
