# 14a · Choose how to check a program

[Plan](README.md) / [CLI reference](../../crates/milkybar-cli/README.md) / [Known limitations](12a-known-limitations.md)

Which command answers your question? Start with `check`. Use `run` to watch one protocol session, `test` to try functions on inputs, `build` to keep the compiled program, and `scan` to search for attacks on a protocol's goals.

Only `scan` gives a security verdict. A successful `check`, `test`, `build` or `run` doesn't tell you a protocol is secure ([O2](SPEC.md#outcomes)).

## Pick a command

![Decision diagram: run check first, then scan to look for attacks, run to watch one session, test to try functions on inputs, or build to keep a compiled program.](14a-capabilities.svg)

| Your question | Command | A success tells you | It doesn't tell you |
|---|---|---|---|
| Is this a valid program? | `check` | Names, types, effects and secrecy labels pass | That it can be compiled for a profile, or that it behaves as intended |
| Will it compile for this profile? | `check --all` | Every entry, `pub fn`, `test` and `property` lowers and passes the VM verifier. Nothing runs. | What happens when it runs, or that the protocol is secure |
| What happens in one session, or in N of them? | `run`, `run --sessions N` | This execution passed its assertions | What another input, message or order of delivery does |
| Do my functions behave as intended? | `test` | Each test passed. Each property passed on the inputs it reports. | Anything about inputs that didn't run, or about the protocol |
| Can I run it without the source? | `build`, then `run DIR` | A program that passes the VM verifier was written, and `run DIR` can load it | That tests passed, or that the protocol is secure. The VM verifier checks the compiled code, not your goals. |
| Can an attacker break a goal? | `scan` | A [verdict](#read-a-verdict) for each goal, with its bounds or rule | Anything outside those bounds, or about goals you didn't state |
| Does a function's run depend on a secret argument? | `lower ct` | Sampled runs had the same control flow, memory addresses and gas | That no input can leak. `NO LEAK OBSERVED` is evidence, not proof. |
| How does a compiled role take bad input? | `fuzz` | No finding in the cases it tried | That no such input exists |

`check --json`, `test --json`, `run --json` and `build --json` print [JSON records](SPEC.md#unified-diagnostic-stream). The [CLI reference](../../crates/milkybar-cli/README.md) lists every flag.

## Try it on tracked examples

Run these from a checkout of the repository.

```sh
cargo build --release --locked -p milkybar-cli
mb=target/release/milkybar
out=$(mktemp -d)

$mb check examples/unified/approval.mb
$mb test  examples/unified/small_cap.mb
$mb run   examples/unified/approval.mb
$mb build examples/unified/approval.mb --out "$out"
$mb run   "$out/Approval"
$mb scan  examples/goals/schnorr.mb
```

| Command | What to look for |
|---|---|
| `check` | Five stages end in `passed`, from `parse` to `secrecy` |
| `test` | ``ok: small_cap (all 256 case(s) of `x: u8`)`` |
| `run`, both times | `verify Server: PASS` |
| `scan` | Secrecy and soundness are `HOLDS`, agreement is `VIOLATED`, and the exit status is 2 |

The last row is why a passing run isn't a proof. An honest run of [schnorr.mb](../../examples/goals/schnorr.mb) passes its verification. An attacker on the network can add `r * G` to `R` and `r` to `s`, and the verifier still accepts, with values the prover never held. `scan` finds that.

To see a run fail, change the message in transit:

```sh
$mb run examples/unified/approval.mb --tamper enabled
```

```text
  [submit] Client -> Server send enabled: 00  (TAMPERED, sent 01)
  verify Server: FAIL
```

The command exits 1 and points to the assertion that rejected. If the failure isn't one you injected, start at that site.

## Check what your program supports

A program can be valid and still have no analysis or no build format. This table is the short version.

| Command | Functions only | Protocol with `step` | Protocol with `on` handlers |
|---|---|---|---|
| `check` | Yes | Yes | Yes |
| `test` | Yes | Runs the file's tests and properties, not the protocol | Same as with steps |
| `run` | No. There is no session. | Yes, one session or `--sessions N` | Yes, with `--events` |
| `build` | With `--entry NAME` for a `pub fn`, run by `lower exec` | Yes, with the [exceptions below](#when-build-refuses) | Yes, unless it has a `threat`, a goal or a declared primitive |
| `scan` | No. There is no goal. | Yes, with the [limits below](#when-scan-cant-decide) | Every goal is `UNSUPPORTED` |
| `fuzz` | No | Within the engine input | No, exits 3 |

With handlers, `run` takes an event list and refuses `--sessions`, `--tamper`, `--drop` and `--trace`:

```sh
$mb run examples/unified/jobs.mb --events examples/unified/jobs.events.json
```

The default `replay-v1` policy only prints sent messages. `--policy fifo-v1` also delivers them, in one order. Neither says anything about other events or orders ([H8](SPEC.md#delivery-policies), [H16](SPEC.md#accepting-runs)).

### When `scan` can't decide

A secrecy error that stops `run` doesn't stop `scan` for a protocol with steps: it searches for the attack the leak permits. Any other `check` error stops it with no verdict.

For a protocol with steps, the search reads scalars, points, `Bytes<N>`, booleans, the operations on them, declared primitives and hashes. If the protocol uses something else, such as an integer, an array, `!`, `&&`, `if`, a loop or a mutable variable, every goal is `UNSUPPORTED`. The reason names the first such construct and its line ([K2](SPEC.md#values-outside-the-engine-input)). `run` and `test` still work.

| Also restricted | What you get |
|---|---|
| `state` or `set`, a `Counter`, an ordering such as `<`, or `be_bytes` | Nothing is searched. Every goal is `UNKNOWN`. `run` still keeps the state. |
| Byte strings built with a literal, `++` or a slice, in a protocol that declares a primitive or a `psk` | Nothing is searched. Every goal is `UNKNOWN`. |
| A declared primitive (`sig`, `kem`, `mac`, `kdf`, `aead`) or a `psk` | Only secrecy can be `HOLDS`. An agreement or soundness goal that would otherwise hold is `UNKNOWN`. A `VIOLATED` stands only if the VM replays it. |
| A group that's imported instead of named by the `group` line | Every goal is `UNSUPPORTED` |
| `zero_knowledge` and `never` goals | `UNSUPPORTED` for that goal. Other goals keep their verdicts. |
| A goal that depends on ECDSA, or on an ML-KEM decapsulation failure | Never `HOLDS` ([Y11](SPEC.md#declared-primitives)) |
| `interleave` together with `after step` | `healing` is `UNKNOWN`, and no secrecy goal is `HOLDS` |

`ecdsa_secp256k1` and the ML-KEM schemes have no VM implementation. A plain `check` passes, but `check --all`, `build` and `run` stop with `M1001`.

### When `build` refuses

A build never drops what its format can't record. It reports the declaration as unsupported and publishes nothing ([O9](SPEC.md#persistent-artifact-compatibility)).

- With steps, `build` refuses `interleave`, `rom programmable`, `corrupt R after step s`, `forward after step s`, `healing after step s` and `never`. With handlers, it refuses only `never`.
- It also refuses a draw inside an `if`, a `for` or a nested block.
- `build --entry` refuses a generic function, a result that may be secret, and a parameter or result without an entry layout. Fields, `Scalar`, `Point`, `bytes`, `Bytes<N>`, structures and arrays of anything but `u8` can't be parameters.

`run` from source and `scan` aren't affected.

### Profiles and test engines

| Choice | Where it works | What changes |
|---|---|---|
| `--profile default` | The default for `check --all`, `test`, `build`, `run` and `fuzz` | Limits in the [table below](#when-you-hit-a-limit) |
| `--profile researcher --gas N` | The same commands. `--gas` is required. | Higher limits. A program that needs them is still subject to them. |
| `--profile custom` | `lower` commands only | You set each limit |
| `test --interpreter` | `test` | Runs on the reference interpreter instead of the VM. It takes `--fuel`, `--mem` and `--depth`. |

A property runs on every input by default. That works for `bool`, integers, fields and `Bytes<N>`, and for arrays, structures and `enum`s of them. `--samples N` draws inputs instead, but not of an `enum` with a payload. A result then reads `sampled`, not `exhaustive` ([F3, F6](SPEC.md#properties)). If a sample fails, the report also gives a smaller input that fails at the same site, if a short search finds one. Contracts are only type-checked unless you pass `--contracts`.

## When you hit a limit

A limit isn't an error in your logic, and it isn't a pass. `unsupported` means the construct isn't available here. `limited` means the program needs more than the profile gives. `incomplete` means the work stopped before it covered what you asked for.

| Limit | `default` | `researcher` or flag | What you see | What to try |
|---|---:|---:|---|---|
| Bits of an integer or field modulus | 4,096 | 65,536 | `limited`, `L0214` | Use `researcher` |
| Stack words for one role entry | 1,024 | 65,536 | `limited` at `verify` | Shrink the named value, or use `researcher` |
| Role instances | 1,024 | 65,536 | `L0214` | Use `researcher`, or fewer members |
| Messages and draws per handler entry | 4,096 and 256 | 262,144 and 4,096 | `L0214` | Split the entry, or use `researcher` |
| Cases of one property | 65,536 | `--max-cases N` | `incomplete` | Raise it, or sample |
| Dispatched events | 10,000 | `--event-limit N` | `incomplete` | Raise it. Check that handlers stop sending. |
| Attacker configurations per scan | 20,000 | `--budget N` | `UNKNOWN` | Raise it and read the new reason |
| Interpreter fuel and memory | 10,000,000 and 64 MiB | `--fuel`, `--mem` | `limited` | Raise them |

When `run` exhausts a limit while executing, such as gas, it exits 3. A `threat` block allows at most 8 sessions for each role, and `run --sessions` 1,000.

## Read a verdict

Read the reason under every verdict. It names the bounds, the proof rule or the thing that stopped the search.

| Verdict | Meaning | What to do |
|---|---|---|
| `VIOLATED` | A concrete counterexample was found and confirmed | Follow the attack trace. Fix the protocol or the claim. |
| `HOLDS` | A search that covers the goal found none, or a proof rule applies | Read the bounds, rule and assumption about random draws. It isn't a general proof. |
| `UNKNOWN` | The search didn't decide the goal | Treat it as no assurance. The reason may point to a budget or a construct. |
| `UNSUPPORTED` | No analysis exists for this goal or construct | Treat it as no assurance. Simplify the model only if it still means what you need. |
| `VACUOUS` | Your threat model gives away what the goal claims | Check `corrupt`. The goal tested nothing. |

A threat model is part of the claim. Without a `threat` block the search covers one session, and a protocol without goals gets no verdict.

| `scan` exit | Meaning |
|---:|---|
| 0 | Every goal is `HOLDS` or `VACUOUS` |
| 1 | Usage, read, parse or model error, with no verdict |
| 2 | A goal is `VIOLATED` |
| 3 | A goal is `UNKNOWN` or `UNSUPPORTED`, or there are no goals |
| 4 | The VM couldn't reproduce a reported attack |
| 5 | With `--engine both`, the engines conflict on a goal |

Exit 0 includes `VACUOUS`. If a CI job must require `HOLDS`, read the verdicts from `scan --json` instead of relying on the exit status.

## Check a result a second way

A second check can catch a mistake in one part of the tool. None of these turns a result into a proof.

| Result | Second check | Its limit |
|---|---|---|
| A `VIOLATED` verdict | `scan` replays the attack on the VM by default. Look for `confirmed on vm-isa-2`. | If the protocol doesn't compile, the replay is skipped and the verdict stands unconfirmed. `--no-confirm-vm` turns replay off. With a declared primitive or a `psk`, an attack that isn't confirmed is reported as `UNKNOWN` instead. |
| Any verdict | `scan --engine both` also searches the compiled bytecode. A disagreement is reported conservatively. | The two engines share the solver, so they aren't independent proofs. |
| Test results | `test --interpreter` runs the reference interpreter. `scripts/lang_tests.py test target/release/milkybar FILE --gas N` compares it with the VM. | Both run the same source, so a wrong expectation passes twice. |
| A build | `run DIR` checks digests, formats and the VM verifier before it runs | These check that the files are intact and the code is well-formed. They don't show that the program does what you intended, or that the protocol is secure. |
| A recorded secrecy check | [`milkybar-cert`](../../certs/README.md) checks a certificate without depending on the attack engine | Acceptance means the record is well-formed and correctly scoped, never that the claim is true. |

Milkybar doesn't export your protocol to another prover. The repository compares some of its own examples with [hand-written ProVerif models](../../examples/crosscheck/results.md). For an important claim about your protocol, write and review a separate model or proof.
