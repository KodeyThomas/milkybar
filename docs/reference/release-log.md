# Release log

[Reference programs](README.md) / Program: [release_log.mb](../../examples/unified/release_log.mb)

A user downloads a small program from a mirror. Its author lists every release in a public log, so that nobody can quietly hand out a version of their own. The user asks the log whether this file is listed, and checks the answer without downloading the whole log.

The log is a Merkle tree as in Certificate Transparency, [RFC 9162](https://www.rfc-editor.org/rfc/rfc9162#section-2.1). One hash, the root, stands for all entries. A proof of a few hashes leads from an entry to the root.

[Set up](README.md#set-up) first. The commands on this page run in a directory with a copy of the program.

## Run it

```console
$ milkybar run release_log.mb --seed 0x0000000000000000000000000000000000000000000000000000000000000000
unchecked: property a_proof_is_for_one_entry_and_one_index
unchecked: property exactly_the_logged_entries_are_listed
seed: 0x0000000000000000000000000000000000000000000000000000000000000000
protocol ReleaseLog
  [publish] Log -> User send head: 00000000000000056fdec956dacb9ae521c28019d61d313c2d3af243fbb6cfd63e883c1c3f9dc838
  [publish] Log -> User send signature: f14a877cdd4d5d3e11e26d6fce49bfef52057a61e1b90a7f9bc12e5fc7250b2a3a91d99c55bf1d985402f5bd28331f200a3821f3a108916fe1e0f44e1e0ee20c
  [download] Mirror -> User send file: 7072696e74282768656c6c6f2c20776f726c6427290a
  [look_up] User -> Log send asked: 4f76895d2b34072eebb438194fda083fa59944051c1d513881cf458e728f71bb
  [look_up] Log -> User send answer: 000000010000000000000002000000038c5b160ef793d39d55044c83c6bd44a5ecbb94554f5910b63d5ce1a790f4e8e6cd870dd57a34b49b27659ccf4cef26d33d3d5cf691505a6ef6f3bec561045cb8799480f8904a2febba3e00dd0dcd65c27c8218e6e3883e55e42a3fe9c81fa112
  verify User: PASS
```

| Message | Bytes |
|---|---|
| `head` | The number of entries, 5, in eight bytes, then the root |
| `signature` | The log's Ed25519 signature of `head` |
| `file` | `print('hello, world')` and a line feed |
| `asked` | The hash of the entry that the user looks for |
| `answer` | Found (`00000001`), at index 2 in eight bytes, with 3 hashes (`00000003`) |

The seed fixes the key of the log. Another seed changes only the signature.

## How it works

### The user computes the entry

```milkybar from release_log.mb
fn record(name: [u8; 8], version: [u8; 3], file: bytes) -> bytes {
    return wire::from_array(name) + wire::from_array(version) + wire::from_array(sha::sha256_msg(file));
}
```

An entry has 43 bytes: a name, a version and the SHA-256 digest of the file. The user knows which name and version they want, and takes the digest from the file that arrived. No message says what the entry is, so a changed file gives an entry that isn't in the log.

### A proof leads to the root

The five entries form this tree. To prove entry 2, the log sends the three hashes marked with a star:

```text
              root
            /      \
        n0123       h4 *
       /     \
   n01 *      n23
   /  \      /   \
 h0    h1  h2    h3 *
```

The user hashes their entry to `h2` and computes `n23`, `n0123` and the root. The index and the size say on which side each hash goes and how many there must be. [`std/merkle.mb`](../single-language/14b-library-reference.md#merkle-trees) does this:

```milkybar from release_log.mb
fn is_listed(entry: bytes, head: TreeHead, answer: Option<Inclusion>) -> bool {
    return match answer {
        Option::Some(found) => merkle::verify(entry, found.index, head.size, found.proof, head.root),
        Option::None => false
    };
}
```

Entries and inner nodes are hashed with different first bytes. So two hashes that are joined to one entry never have the hash of the node above them.

### The log signs the root and the size

```milkybar from release_log.mb
    verify User {
        assert S.verify(log_key, "tree head", to_sign(head), signature);
        assert is_listed(wire::from_array(entry), head, answer);
    }
```

The root doesn't contain the number of entries, and some proofs are valid for two sizes. A test in the program shows one that fits both 3 and 4. The signature covers the two together.

## Build it

```console
$ milkybar build release_log.mb --out out
…
built ReleaseLog: out/ReleaseLog/builds/…
$ milkybar run out/ReleaseLog --seed 0x0000000000000000000000000000000000000000000000000000000000000000
…
  verify User: PASS
```

The build gives the same transcript as the source, which it no longer needs. A [test](../../crates/milkybar-cli/tests/unified/builds.rs) compares the two.

## Change a message

`--tamper file` changes the first byte of the file on its way to the user:

```console fails
$ milkybar run out/ReleaseLog --tamper file
…
  [download] Mirror -> User send file: 7172…  (TAMPERED, sent 7072…)
  [look_up] User -> Log send asked: …
  [look_up] Log -> User send answer: 00000000
  verify User: FAIL
error[V0002]: `User_verify` rejected: the assertion is false
  --> release_log.mb:109:9
execute failed
```

The user asks for an entry that the log doesn't have, and the answer is `None`. The other four messages are refused as well. The first two fail at the signature, and the last two at the proof:

```console fails
$ milkybar run out/ReleaseLog --tamper head
…
  --> release_log.mb:108:9
execute failed
$ milkybar run out/ReleaseLog --tamper signature
…
  --> release_log.mb:108:9
execute failed
$ milkybar run out/ReleaseLog --tamper asked
…
  --> release_log.mb:109:9
execute failed
$ milkybar run out/ReleaseLog --tamper answer
…
  --> release_log.mb:109:9
execute failed
```

In `answer` the change moves the index from 2 to 3.

## Test it

```console
$ milkybar test release_log.mb
ok: the messages have the bytes of another implementation (gas …)
ok: a release that is not in the log has no proof (gas …)
ok: another file and another version are refused (gas …)
ok: another index, size and root are refused (gas …)
ok: a root can fit two sizes, so the log signs both (gas …)
ok: a log that shows two users different releases goes unnoticed (gas …)
ok: a_proof_is_for_one_entry_and_one_index (all 128 admissible case(s) of `proved: Place, offered: Place, index: u8`, 3968 excluded)
ok: exactly_the_logged_entries_are_listed (all 48 admissible case(s) of `size: u8, entry: u8`, 65488 excluded)
summary: 6 test(s) passed, 0 failed; 2 of 2 property(s) exhaustive
$ milkybar test release_log.mb --interpreter
…
summary: 6 test(s) passed, 0 failed; 2 of 2 property(s) exhaustive
```

The expected entry, head and proof come from [gen-merkle-vectors.py](../../scripts/gen-merkle-vectors.py), a separate program in Python. It follows the recursive definitions in the text of the RFC, while the library works level by level. The values weren't compared with those of a real log. The refusals are worked out by hand.

## Offer a changed file

Let the mirror hand out a file with another greeting:

```diff release_log.mb
-    role Mirror { let file: [u8; 22] = wire::fixed(hello_file()); }
+    role Mirror { let file: [u8; 22] = b"print('hello, w0rld')\x0a"; }
```

```console fails
$ milkybar run release_log.mb
…
  [look_up] Log -> User send answer: 00000000
  verify User: FAIL
…
execute failed
```

Now let the log help the mirror, and answer with the proof of the real release:

```diff release_log.mb
-        Log { let answer = look_up(log, asked); }
+        Log { let answer = look_up(log, merkle::leaf(hello_record(hello_file()))); }
```

The user gets a valid proof, but for another entry:

```console fails
$ milkybar run release_log.mb
…
  [look_up] Log -> User send answer: 00000001000000000000000200000003…
  verify User: FAIL
…
  --> release_log.mb:109:9
…
execute failed
```

## What is known about it

| Question | Answer |
|---|---|
| Can it be written? | Yes, without a compiler change. Some of it is [longer than it should be](#what-was-awkward). |
| Can it be run? | Yes. The protocol runs on the VM, from source and from a build, with a log of five entries and room for eight. The most that fits the `default` profile is 30 entries. The tests and properties run on both engines, and in the interpreter's default memory one call builds a tree of [up to 16 entries](../../lib/lang/README.md). |
| What is checked for all inputs? | The two properties in the next table, each for its own small range and no further |
| What is only tested? | The five releases of the protocol, their bytes, and a change to the first number of each message. For the library, [trees of up to 30 entries and proofs of up to 30 hashes](../../crates/milkybar-proto/tests/merkle.rs). |
| What has no evidence? | **That the log shows everyone the same root.** Also the same claims outside those ranges, and everything in [What it leaves out](#what-it-leaves-out). |

| Property | Every case of | States |
|---|---|---|
| `a_proof_is_for_one_entry_and_one_index` | A log of four entries, the proof of each one, offered for each of the four at an index of 0 to 7 | It is accepted exactly for its own entry at its own index. |
| `exactly_the_logged_entries_are_listed` | A log of 0 to 5 entries, and 8 entries to look up | An entry is found and accepted exactly if it is in the log. |

Each check in the program refuses at least one altered input:

| Check | Altered input | Where |
|---|---|---|
| The log signed the head | The size, or the first byte of the signature | [This page](#change-a-message) |
| The log has the entry | Another file, or another hash on the way to the log | Test, [this page](#change-a-message) |
| The proof fits the entry | Another file or version, or the proof of another release | Test, [this page](#offer-a-changed-file) |
| The proof fits the index | 3 for 2. In a test, 1 for 2. | Test, [this page](#change-a-message) |
| The proof fits the size | 0, 2 and 4 for 3 | Test |
| The proof leads to the root | Another root | Test |

A proof with a hash too few or too many is refused in the [tests of the library](../../lib/lang/merkle.mb).

### What it leaves out

- **One log for everyone.** A dishonest log can sign two roots: one for you, with a changed release, and one for everybody else. Each user sees a valid signature and a valid proof. The last test of the program shows that nobody notices. To find out, users or independent watchers have to compare the signed heads they got. This program doesn't do that.
- **A log that only grows.** The log could drop an entry between two visits. RFC 9162 has consistency proofs against this, and the library doesn't have them.
- **Whether a release is good.** Being listed says that the log saw it. The author has to watch the log for releases that they didn't make.
- **Where the key comes from.** The user knows the key of the log from the start.
- **How old the head is.** It has no date, so somebody can send an old one that doesn't list the newest release.
- **Privacy.** The log learns which release the user asks for. The protocol states no [goal](../single-language/SPEC.md#threats-and-goals), and `scan` couldn't decide one because of the arrays and loops.

## What it costs

| Measured | Result | Limit of the `default` profile |
|---|---:|---:|
| Gas of the most expensive entry, in which the log computes and signs its head | 1,677,135 | 10,000,000,000 |
| Gas of the whole session | 6,116,533 | None, the limit is for one entry |
| Gas of the user's last check | 1,105,685 | 10,000,000,000 |
| Largest frame in the build, in stack words | 290 | 1,024 |
| `milkybar run release_log.mb` | 0.2 to 0.3 s | |
| `milkybar run out/ReleaseLog` | 0.03 to 0.1 s | |
| `milkybar test release_log.mb` | 1 s | |
| The same with `--interpreter` | 7 to 8 s | |

With a full log of 30 entries the session needs 19,242,934 gas, and the user's last check 1,366,691. The user's part grows with the length of the proof, 5 hashes instead of 3. The log's part grows with the number of entries, because it hashes all of them again for each answer.

The stack frame is the limit. A hash takes 32 stack words, so a list with room for 31 is refused with `V0004`. The user doesn't hold the list: `verify` takes a proof of 30 hashes, which is enough for a log of 2^30 entries.

`run --trace` and `test` print the gas. The frame size is the largest `declared_max_stack` in the [artifacts](../../crates/milkybar-vm/README.md#r2-container-format) of the build. The times come from a release build on a shared x86-64 machine with four cores. All of these change with the compiler, and the times with your machine.

## What was awkward

| In the program | Why | Would help |
|---|---|---|
| `to_sign` turns the head into `Bytes<40>` through an array, and needs a value for a failure that can't happen | A signature takes a `Bytes<N>` but no structure, and `Codec` returns an `Option` | No item yet |
| `entry` is an array that becomes `bytes` twice | A role can't keep a `bytes` ([X10](../single-language/SPEC.md#byte-buffers)) | No item yet |
| The log keeps hashes, not entries | On the VM an array can't hold a `bytes` ([X10](../single-language/SPEC.md#byte-buffers)) | No item yet |
| `look_up` turns one `Option` into another with a `match` | There is no shorter way to pass a missing value on | [2E2](../single-language/13a-phase-two-work.md#e-language-and-mathematics) |
