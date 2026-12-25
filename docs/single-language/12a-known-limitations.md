# 12a · Known limitations

[Plan](README.md) / [Grammar reference](12-grammar-reference.md) / [Release criteria](10-release.md)

This page lists what a valid program, or one that the [specification](SPEC.md) describes, cannot do yet. Ordinary errors are not listed. Every [conformance case](10a-conformance.md#covered) has a test, but some rules allow an implementation to report a construct as unsupported, and those are here too.

| Kind | What it means |
|---|---|
| [Language](#language), [Commands](#commands), [Builds](#builds) | Gaps in the implementation. No stage is scheduled for them unless the row names one. |
| [Analysis](#analysis) | Programs that check and run, but get no verdict or a weaker one |
| [Limits](#limits) | Fixed bounds of a profile or of the compiler |
| [Outside this version](#outside-this-version) | Excluded on purpose |

## How a limitation is reported

| Report | Meaning |
|---|---|
| Stage `unsupported`, often with `L0460` | The construct is not available. The program is not run or published in part ([S2](SPEC.md#status)). |
| Stage `limited`, often with `L0214` | The program needs more than its profile allows ([T3](SPEC.md#types)) |
| Verdict `UNSUPPORTED` | No analysis exists for the goal or for a construct in the protocol ([J7](SPEC.md#verdicts)) |
| Verdict `UNKNOWN` | The goal was not decided. A search may have run without settling it, or the engine may not search this shape at all. The printed reason says which. |

None of these is evidence that a protocol is secure, and neither is a successful `check`, `test`, `build` or `run` ([O2](SPEC.md#outcomes)).

## Language

| Not available | Write instead | Rules |
|---|---|---|
| Parameters of an alias, as in `type A<const N: usize> = [u8; N];` | The full type, or a `struct` with parameters | [M13](SPEC.md#traits-and-associated-items) |
| `()` as a written type or value | Leave out the result of the function | [T2](SPEC.md#types), [G4](SPEC.md#target-declaration-order) |
| An imported type after `as`, as in `x as m::Total`, which is a syntax error | A local `type Total = m::Total;` | [X3](SPEC.md#expressions) |
| A role helper with a contract or with `<..>` parameters | A module function | [G4](SPEC.md#target-declaration-order), [N5](SPEC.md#who-owns-a-name) |
| A call of a helper that changes a field inside a larger expression | Bind its result with `let` first | [E5](SPEC.md#stateful-helpers) |
| A helper that uses a field declared without its type | `state public n: u64 = 0;` | E5 |
| A `Checked<T>`, a `bytes`, or a value that contains one, kept by a role | Read `.ok` and `.v` in the same expression. Convert bytes to `[u8; N]` or `Bytes<N>`. | [X7](SPEC.md#built-in-functions), [X10](SPEC.md#byte-buffers) |
| A `bytes` in a structure, an array, a `Vec` or an `enum` such as `Option`, on the VM | Separate values. The interpreter accepts it. | X10 |
| A `Point` of the `group` line in an array, a structure or a variant that a role holds | A binding for each point | [M21](SPEC.md#legacy-group-declarations) |
| `random(T)` for an array other than `[u8; N]`, a structure, an `enum`, a `Vec`, a `Point`, more than 64 bytes or an integer above 512 bits | Draw the components separately | [H15](SPEC.md#draws-in-handlers) |
| `K.expand` and `E.dec` into a `Bytes<N>` other than `Bytes<32>` | For `expand`, take 32 bytes and slice them | [Y7, Y8](SPEC.md#declared-primitives), C138 |
| An operation of a declared primitive, or `c + 1` on a `Counter`, in `verify { .. }` over all roles | Compute it in a role | [Y5](SPEC.md#declared-primitives), [Y12](SPEC.md#counters) |
| A `psk` in a protocol with handlers | — | [Y6](SPEC.md#declared-primitives) |
| A module item whose name the compiler needs for an entry, such as a function `Server_verify` for a role `Server`, or a constant `state`, `msgs` or `rand` | Another name | [N3](SPEC.md#names) |
| A secrecy label for every part of a function's parameters. A scalar is a part, and so is a whole array, `Vec`, `bytes` or enum value. With more than 127 parts, those from the 127th on share one, so a public part can be refused: with `L0402` at a call, or with the sink's own code, such as `L0401`, inside the function. Only the `L0402` finding says the flow is a possible one. Nothing secret is treated as public. | Put the parameters you branch or index on, and the `secret` ones, before any structure with many fields | [E10](SPEC.md#secrecy-labels) |
| A secret result of `x25519::x25519`, of a signing function or of one that makes a public key, if the key you pass has no label. `check` then accepts a branch on the result. | Label the scalar or the key, as in `k: secret [u8; 32]`. The functions for MACs, key derivation and encryption [need no label](14b-library-reference.md#secrets-and-results). | [E10](SPEC.md#secrecy-labels) |

**Schemes without an implementation.** `ecdsa_secp256k1`, `ml_kem_512`, `ml_kem_768` and `ml_kem_1024` pass a plain `check`. `check --all`, `build` and `run` stop at the scheme with `M1001`, and nothing replaces it ([Y11](SPEC.md#declared-primitives), C143).

## Commands

| Command | Limitation | Rules |
|---|---|---|
| `run --sessions` | Plays the sessions of a protocol with steps one after another and never overlapping. `--tamper` and `--drop` act on all of them, not on a chosen one. A build doesn't record what a nonce masks. It is refused if a nonce declared at role level might mask a value and was checked for one session only, even where the source runs. | [R4](SPEC.md#protocols) |
| `run --events` | Takes no `--sessions`, `--tamper`, `--drop` or `--trace`. Change the event list instead. A `fifo-v1` run shows one order of delivery and no other. | [H8](SPEC.md#delivery-policies) |
| `test`, every input of a property | Takes `bool`, integers, fields and `Bytes<N>`, and arrays, structures and `enum`s of what it takes, up to 65,536 words. `bytes`, `Checked<T>`, `Vec`, a `distinct` type and an `opaque struct` are unsupported. | [F3](SPEC.md#properties) |
| `test --samples` | Takes the same types, except an `enum` with a payload | [F6](SPEC.md#reproducible-sampling) |
| `check`, `test`, `run`, `build` | Contracts are not evaluated without `--contracts`, and are then reported as unchecked | [F2](SPEC.md#properties) |
| `check`, `run`, `build` | Decide no goal. They name each one as unchecked and point to `scan`. | [S2](SPEC.md#status), [O2](SPEC.md#outcomes) |
| `fuzz` | Refuses a protocol with handlers or with a construct outside the [engine input](#analysis), and exits 3 | [K2](SPEC.md#values-outside-the-engine-input) |
| `check --all`, `test`, `build`, `run` | `--profile` takes `default` and `researcher`, but no custom profile | [T8](SPEC.md#wide-integers), [H18](SPEC.md#bounds) |
| `lsp` | Runs no test, property or session, and shows no verdict | [D8](11c-language-server.md) |

## Builds

A build refuses what its manifest has no field for, because dropping it would change the meaning ([O9](SPEC.md#persistent-artifact-compatibility)). Nothing is published. `check --all`, `run` from source and `scan` are not affected.

| Protocol | `build` refuses | Cases |
|---|---|---|
| With steps | `interleave`, `rom programmable`, `corrupt R after step s`, `forward after step s`, `healing after step s` and `never` | C129 |
| With steps | A draw inside an `if`, a `for` or a nested block | C168 |
| With handlers | `never` | |

For a function, `build --entry` also refuses a result that may be secret, a generic function, and a parameter or result without an entry layout. Parameters without one are fields, `Scalar`, `Point`, `bytes`, `Bytes<N>`, structures and arrays of anything but `u8`. `check --all` reports the same types for every `pub fn` of the root.

A function build has no session, so `run` refuses it. `lower exec` runs its entry.

The crate [milkybar-role](../../crates/milkybar-role/README.md) runs one role of a build in a Rust program. It refuses a protocol with handlers and a function. It doesn't run a `verify { .. }` over all roles, and says so with `Build::has_joint_verification`.

### Unused imports and items

`check` warns about an import that nothing uses (L0450), a private structure, enum, `distinct` type, constant or function of an imported module that nothing uses (L0451), and two imports of files with the same text (L0452). Two files with the same text stay two modules, and a value of a type from one is a type mismatch in the other.

- The warnings need a program without errors.
- An import of a module that has a trait or an implementation, or that imports one, is never reported. It can matter without being named.
- Unused items of the root, and unused traits, fields and transparent types, are not reported.

### Interpreter budget

`test --interpreter` runs with 10,000,000 units of fuel and 64 MiB of memory unless `--fuel` and `--mem` are given. That isn't enough for some tests of these files in `lib/lang`. They stop with `V0001`, out of fuel:

`bip340.mb`, `ecdh_secp256k1.mb`, `ecdsa_secp256k1.mb`, `ed25519.mb`, `ed25519_sig.mb`, `mbs_bip340.mb`, `mbs_ed25519.mb`, `prims.mb`, `secp256k1.mb`

The tests of the other modules outside `unified/` fit the default, including those of `x25519.mb` and `dhkem_x25519_hkdf_sha256.mb`. None ran out of memory. Several tests of the two group modules in `unified/groups` and of the modules in `unified/crypto/signature` need more fuel too.

The higher values that CI passes, such as `--fuel 2000000000` on the [library page](../../lib/lang/README.md), are ceilings chosen for its scripts. They aren't measurements of what a test needs. The VM needs no option.

### Differences from the former `compile`

A [test](../../crates/milkybar-cli/tests/unified_builds.rs) compares the build of all 177 converted protocols with the recorded result of the former `compile` ([#462](https://github.com/KodeyThomas/milkybar/pull/462)). Of these, 117 are published by both and 42 rejected by both. The others are the exceptions below. The [release criteria](10-release.md#compatibility-exceptions) give the reason for each difference.

| Roots | `build` | Former `compile` |
|---|---|---|
| Ten: the five in `examples/concurrent`, the three in `examples/timed`, `corpus/or_proof_hvzk_inexpressible.mb` and `docs/unsupported_goals.mb` | Unsupported (`L0460`) at each declaration of the first row above | Published without those declarations, and without saying so |
| Six: `kdf_confusion`, `kdf_labels`, `nonce_reuse`, `psk_channel`, `psk_corrupt` and `signed_dh_bip340` in `examples/primitives` | Published | Refused, because it labels a public value as secret. The value is public under [E3](SPEC.md#labels-in-sequential-protocols). |
| Two: `kem_static_mlkem` and `signed_kem_ecdsa` in `examples/primitives` | Unsupported (`M1001`), no implementation of the scheme | The same |

### Older builds

A build of a protocol with handlers from a compiler without role families or without `fifo-v1` is refused. Build it again from its source. Builds and artifacts of other protocols keep their readers ([O7](SPEC.md#persistent-artifact-compatibility), C60, C174).

## Analysis

`scan` is a bounded search. A `HOLDS` covers the printed bounds and assumptions, or states a proof rule. The [model and limits](../../README.md#model-and-limits) of the engine apply to unified programs unchanged.

### Protocols with handlers

No analysis exists for them. `scan` checks the program, then reports every goal as `UNSUPPORTED` with the reason `no analysis exists for a protocol with handlers`, and exits 3 ([Threats and goals](SPEC.md#threats-and-goals), [J7](SPEC.md#verdicts), [#466](https://github.com/KodeyThomas/milkybar/pull/466)).

- Without goals it prints the reason, gives no verdict and also exits 3.
- After any error of `check` it prints the diagnostics, gives no verdict and exits 1. This includes a leaked secret. For a protocol with steps, `scan` continues after a leak and shows the attack.
- An accepting run is one execution. It says nothing about other events or orders ([H16](SPEC.md#accepting-runs)).

### Protocols with steps

A protocol can check, run and still not be analysed. The tables separate the two: constructs that `scan` can't read, and constructs that it reads but doesn't decide every goal about.

| `scan` can't read it | Verdict | Rules |
|---|---|---|
| The protocol uses anything that the engine input does not hold. Examples are integers, arrays, structures, `!`, `&&`, `if`, `match`, loops and mutable variables. | Every goal is `UNSUPPORTED`. The reason names the first such construct. | [K2](SPEC.md#values-outside-the-engine-input), C109 |
| Values of a group that is imported and not named by the `group` line | Every goal is `UNSUPPORTED` | K2 |
| `zero_knowledge` and `never` | `UNSUPPORTED`. Other goals keep their verdicts. | [J6](SPEC.md#secrecy-agreement-and-soundness), C122 |

| `scan` reads it, with limits | Verdict | Rules |
|---|---|---|
| Persistent state: `state`, `set`, a `Counter`, an ordering such as `<`, or `be_bytes` | Every goal is `UNKNOWN`, and nothing is searched | [J4](SPEC.md#secrecy-agreement-and-soundness), [J7](SPEC.md#verdicts) |
| Byte strings built with a literal, `++` or a slice, in a protocol that declares a primitive or a `psk` | Every goal is `UNKNOWN`, and nothing is searched | J7 |
| Byte strings built without a primitive | A goal with no attack found can be `HOLDS` only for secrecy, or for agreement under `network passive`. Secrecy under an active attacker is also `UNKNOWN` if a role that receives a byte string builds one. | J7 |
| A declared `sig`, `mac`, `kdf`, `aead` or `kem`, or a `psk` | Agreement and soundness are never `HOLDS`. A `VIOLATED` that the VM replay doesn't confirm, including under `--no-confirm-vm`, is `UNKNOWN`. | [Y5](SPEC.md#declared-primitives), J7 |
| Signing responses that concurrent sessions might forge, such as aggregated nonces or blind signatures | Agreement and soundness are `UNKNOWN` unless the [concurrency guard](../../crates/milkybar-core/src/attack/README.md#47-when-the-ws138-guard-lifts) lifts | J7 |
| `interleave` together with any `after step` | A `healing` goal is `UNKNOWN`, and no secrecy goal is `HOLDS` | [J10](SPEC.md#compromise-after-a-step), C129 |
| A goal that depends on ECDSA or on a decapsulation failure of ML-KEM | Never `HOLDS` | [Y11](SPEC.md#declared-primitives), C143 |
| An attack that cannot be replayed on the VM because a scheme has no implementation | `UNKNOWN` | Y11 |

The engine input holds scalars, points, `Bytes<N>`, counters, declared primitives and their hashes, comparisons and boolean literals. A module function can compute with these if its body is a sequence of `let` bindings and a `return`. `scan` cannot read a call of one in a `verify` block or in `never`, so every goal is `UNSUPPORTED`. Bind the result in a step instead.

### Timing on hardware

A program that passes the secrecy check isn't known to take the same time for different secrets on a real processor. Use test secrets, not live keys.

| Not established | What is established | Rules |
|---|---|---|
| Running time on hardware that is independent of secrets | On the VM, two runs with the same public inputs and released values have the same control flow, memory addresses and gas. [`lower ct`](../../crates/milkybar-cli/README.md) samples this. In the x86-64 release binary, [check-ct-asm.sh](../../scripts/check-ct-asm.sh), which CI runs, finds no data-dependent jump and no division in `ADDMOD`, `MULMOD` and `CSELECT`. | [E10](SPEC.md#secrecy-labels) |

The assembly check reads jumps, calls and divisions in those three functions. It doesn't look at memory addresses, other operations, other processors or time. The one branch on an operand that it allows asks whether the modulus is zero, so keep the modulus public.

A [timing probe](../../.github/workflows/tier-h.yml) on shared CI runners has reported differences on operations that change from one run to the next, its own control among them. It shows neither a leak nor the absence of one.

## Limits

| Limit | `default` | `researcher` | Rules |
|---|---:|---:|---|
| Bits of an integer or of a field modulus | 4,096 | 65,536 | [T8](SPEC.md#wide-integers) |
| Stack words of one frame, which hold the state, draws and messages of an entry | 1,024 | 65,536 | [T3](SPEC.md#types) |
| Role instances of a protocol | 1,024 | 65,536 | [H6](SPEC.md#role-families-and-composition) |
| Messages sent by one handler entry | 4,096 | 262,144 | [H18](SPEC.md#bounds) |
| Draw slots of one handler entry | 256 | 4,096 | H18 |

| Limit in every profile | Value | Rules |
|---|---:|---|
| Nesting of blocks, expressions and written types | 256 levels | |
| Nesting of generic types, [as counted below](#how-type-nesting-is-counted) | 64 levels | [M14](SPEC.md#implementations-and-coherence) |
| Instances of generic types, functions and implementations | 4,096 | M14 |
| Width of `Bytes<N>` | 65,536 | [X10](SPEC.md#byte-buffers) |
| Session count of a role in a `threat` block | 8 | [J1](SPEC.md#declaring-a-threat-and-a-goal) |
| Sessions of one `run --sessions` | 1,000 | [R4](SPEC.md#protocols) |

`test --max-cases` and `run --event-limit` change two further defaults, 65,536 cases of a property and 10,000 dispatched events.

### How type nesting is counted

The 64-level limit of [M14](SPEC.md#implementations-and-coherence) counts generic types such as your own `Wrap<T>`, `Option`, `Result` and `Vec`, and the arrays inside them.

```milkybar
struct Wrap<T> { inner: T }
struct Row { cells: Wrap<Wrap<u8>> }
```

| Type | Levels |
|---|---:|
| `Wrap<u8>` or `Option<u8>` | 1 |
| `Wrap<[u8; 4]>` | 1, because an array of scalars adds none |
| `Wrap<[[u8; 4]; 2]>` | 2 |
| `Wrap<Wrap<u8>>` | 2 |
| `Wrap<Row>` | 1, because `Row` isn't generic and the count starts again |
| `[[[u8; 2]; 2]; 2]` on its own | Not counted |

A call of a generic function adds no level. Its deepest type argument is what counts. An array type written on a `let` inside a generic function isn't counted either.

The 256-level syntax limit applies to each type as you write it. It doesn't add up types that refer to each other: an array built through `type` aliases, or a chain of non-generic structs, can be far deeper than 256 levels and still check.

Types nested only through aliases or non-generic structs have no depth limit. Long chains are accepted: [tests](../../crates/milkybar-cli/tests/deep_types_cli.rs) run `check`, `check --all`, `test` and `test --interpreter` on 20,000 nested structs and on 100,000 array aliases.

### What deep types cost

Most uses of a long chain check quickly. `==` and `Codec` don't. These are costs, not limits: the program is valid, and `check` accepts it if you give it the time and memory. Measured with a release build on Linux x86-64:

| `milkybar check` of | Cost |
|---|---|
| `Codec::encode`, 640 levels | 4 s, 368 MB |
| `Codec::decode`, 640 levels | 14 s, 1.7 GB |
| `==`, 8,000 levels with one opaque type inside | 18 s, under 90 MB |
| `==`, 8,000 levels with an opaque type at each | 13 s, under 90 MB |
| Either of those at 20,000 levels | Stopped after 90 s |
| `==`, 4,000 levels, each with an opaque type whose `equal` branches | 24 s, 111 MB |
| The same at 8,000 levels | Stopped after 90 s |

The time for `==` grows with the square of the levels or a little faster. At 640 levels, `Codec::encode` is close to the limit of 4,096 instances (`L0214`).

Running the code meets a limit much sooner. In the interpreter's default 64 MiB, encoding, decoding and comparing a value runs at 30 levels and exceeds the budget at 60. `--mem` raises it.

## Outside this version

The specification excludes these. They are not planned features.

| Excluded | Rules |
|---|---|
| `while`, unbounded loops and recursion | [X4](SPEC.md#expressions), [N4](SPEC.md#names) |
| Block comments, and `match` as a statement | [L1](SPEC.md#source), [T4](SPEC.md#constructing-and-inspecting-values) |
| More than one protocol in a module, and steps with handlers in one protocol | [N2](SPEC.md#names), [H1](SPEC.md#events) |
| Role families in a protocol with steps | [H17](SPEC.md#steps-and-families) |
| A `nonce` in a branch, in a loop or in a role with handlers | [K2](SPEC.md#values-outside-the-engine-input), [E3](SPEC.md#labels-in-sequential-protocols) |
| Nested protocols, roles created at run time and storage shared by roles | [H5](SPEC.md#role-families-and-composition) |
| Floating-point numbers, unbounded integers and implicit conversions between domains | [M3](SPEC.md#supported-mathematical-domains) |
| Type parameters of traits, and default bodies of trait functions | [M13](SPEC.md#traits-and-associated-items) |

## Change a limitation

The change that removes a limitation deletes its row and updates the [grammar](12-grammar-reference.md) if the syntax changes. A change that adds one names the rule that allows it. A verdict never gets stronger to remove a row ([O2](SPEC.md#outcomes)).
