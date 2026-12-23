# milkybar-core

The protocol language: syntax tree, static analyzer (`milkybar check`),
the bounded attack engine (`milkybar scan`), and the AST runtime (a test
oracle re-exported via `milkybar-oracle`; `milkybar run` executes lowered roles
on the VM via `milkybar-host`). `milkybar-proto` builds the tree of a program.
The root README introduces the syntax. This file covers details the syntax
leaves implicit.
`src/attack/README.md` holds the WS15 design for a general equational engine,
interleaved sessions and time-based corruption.

The WS20 designs below name a generator that wrote implementation text for each protocol. It is
deleted. [Direct lowering](../milkybar-proto/README.md#direct-lowering-unified-language-p8) does its
work.

## Ill-formed and discipline errors

The analyzer's errors come in two kinds (`Diagnostic::discipline`):

- **ill-formed**: types, scoping, unbound names, an acting role without
  state (`M1001`), and two roles whose entries would have one name (`M1002`).
  Nothing compiles. `milkybar-proto` ignores the last two for a unified protocol.
- **discipline**: an unsafe flow in a well-formed protocol: a secret or nonce
  sent without `reveal`, nonce reuse, a bare `random(...)` inside an
  expression, a constant `inv(0)`. `check`, `run` and `build` refuse it like
  any error, but `scan` still compiles the protocol to replay its VIOLATED verdicts on
  the VM.

`proto/tests/examples.rs` requires every protocol that `proto/tests/expected/runnable.txt` names to
run from its unified text.

The analyzer also judges the messages of a unified protocol, whose tree `milkybar-proto` builds
([Secrecy of messages](../milkybar-proto/README.md#secrecy-of-messages)). `ast::OPAQUE` is the
callee of a value there that this language has no form for. Only the analyzer knows it: the value
needs a `reveal` unless every operand is public, and it holds the nonces of all of them.

## Protocols in tests

The tests of the analyzer, the engine and the runtime take the saved tree of a protocol with
`inputs::saved_tree`, by the SHA-256 of its text. Nothing reads the old syntax any more, so every
tree is in a file, in the format of [`common/trees.rs`](tests/common/trees.rs):

- [`tests/trees/legacy.txt`](tests/trees/provenance.txt) has the trees that the deleted legacy parser
  gave for the old texts, the examples, their secp256k1 twins and the protocols of `tests/inputs.txt`.
  [`tests/kept`](tests/kept/provenance.txt) has the errors of each text that it refused, and what it
  gave for other tests. No test writes these files, and an entry is never replaced. If you change or
  remove one of the texts, remove its entry and correct the digest in `provenance.txt`.
- `tests/unified/trees.txt` has the engine input of each protocol that was written later.
  `proto/tests/core_trees.rs` requires that, so these trees are no evidence about the unified
  frontend.

To add a protocol, run its test with `MILKYBAR_BLESS=1`, which adds the text to
`tests/unified/sources.txt`. Then run `cargo test --release -p milkybar-proto --test core_trees`,
which prints the new `trees.txt`.

`proto/tests/core_inputs.rs` requires that the unified text of each protocol in `tests/inputs.txt`,
which [`proto/tests/core_inputs`](../milkybar-proto/tests/core_inputs/provenance.txt) keeps, has the
engine input and the verdicts of its legacy tree, or a listed difference. The two crates share files
only, because a dependency of these tests on `milkybar-proto` would bring a second copy of the types
of this crate. The protocols of `tests/false_holds_gen.rs` get the same check. Their trees and unified
texts come from [`common/rendered.rs`](tests/common/rendered.rs), which reads only what the generator
writes; extend it with a new shape.

The engine also attacks trees that the analyzer refuses, for example of a role that `knows` a secret.
They are kept as they are, and `proto/tests/refused_inputs.rs` has the unified text of each with its
first error. The unified frontend gives the analyzer only well-typed trees, so
`tests/mutated_trees.rs` tests its other errors on mutated ones.

## Byte strings: `Bytes<N>`

`Bytes<N>` is a string of `N` bytes, `1 <= N <= 65536`; `Bytes` is a
permanent alias of `Bytes<32>`, so a protocol that wrote `Bytes` means what it
meant (WS20 part b, M1; the design is below). Widths are distinct types, with
no implicit padding or truncation.

```text
let n = random(Bytes<16>);          // the first 16 bytes of a draw; N <= 64
let hdr = b"MB01" ++ n ++ 0x00ff;   // Bytes<4> ++ Bytes<16> ++ Bytes<2> : Bytes<22>
let k = okm[0..32];                 // constant bounds, 0 <= i < j <= N
```

- `b"..."` (printable ASCII, `\\`, `\"`, `\n`, `\t`, `\xNN`) and `0x..`
  (two hex digits per byte) are public `Bytes<N>` constants.
- `++` joins two byte strings; the width is the sum, at most 65536.
- `b[i..j]` takes integer-literal bounds; the label is `b`'s.
- `==` and `!=` compare equal widths. `hash` takes any width as an item,
  framed with its length, and returns `Bytes`.
- Codes: M0221 (width), M0222 (width mismatch, `++` overflow), M0223 (slice),
  M0224 (`random(Bytes<N>)` above 64 bytes: one draw slot is 64 bytes).
- Not yet: byte strings in `fn` bodies (a `fn` takes only `Bytes`),
  `K.expand` into a width other than 32 (part a).
- `scan` decides secrecy over the `bytes/1` theory (M2;
  `src/attack/README.md` §2.8): the attacker knows the byte ranges of the
  atoms it observes, and an atom all of whose bytes it holds. It is UNKNOWN
  for every goal of a protocol that builds byte strings and declares a
  primitive or a `psk`, for secrecy where a role that receives a byte
  string also builds byte strings, and for agreement and soundness HOLDS where
  byte strings are built. A delivered byte string of another width than its
  slot's aborts the receiver (`Value::transmit`).

## Persistent state: `state`, `set`, `Counter`

A role-level `secret` or `public` binding marked `state` keeps its value from
one session of its role to the next (WS20 part b, M3; the design is below).

```text
role Server { state public last: Counter = 0; }
step send {
    Client -> Server: seq;
    Server { assert seq > last; set last = seq; }
}
```

- `set NAME = EXPR;` assigns a `state` binding of the block's role, at most
  once per block. Reads before it see the old value and reads after it the
  new one. A `state public` binding takes only public values. No role
  imports a `state` binding with `knows`.
- `Counter` is an integer below 2^64. It allows only `c + 1`, and `==`,
  `!=`, `<`, `<=`, `>`, `>=` between `Counter`s. An integer literal is a
  `Counter` next to one, in a `: Counter` binding and in a `set` of one.
  Overflow aborts the role. A `Counter` is 8 bytes big-endian on the wire and
  as a `hash` item (type tag 6); `be_bytes(c)` gives those bytes as a
  `Bytes<8>`.
- **Atomic per entry.** `runtime::replay` loads each role's state at the
  start of a session. It stores the role's state where an entry
  ends: at the end of each step, and before the role receives again. An
  entry that aborts stores nothing.
- Codes: M0225 (`state` on anything but a role-level `secret` or `public`
  binding, or a `knows` import of one), M0226 (`set`), M0227 (`Counter`
  operations and `be_bytes`). A `set` whose value depends on a nonce is M0502, unless the
  value is a hash or a copy of one: a later session could use the nonce again, and the
  analyzer follows a nonce through one session only.
- `scan` reports UNKNOWN for every goal of a protocol that uses any of
  these until the engine models state (M4). `examples/state/` holds a
  hash ratchet over a `state secret` chain key and a sequence-number
  protocol with and without the `seq > last` check;
  `crates/milkybar-host/tests/state.rs` replays session 0's message to the
  server's session 1, which the runtime and the VM both reject with the check
  and both accept without it.

## Primitives (WS20 design, part a)

The command `compile` in this design is
[retired](../../docs/single-language/10-release.md#retired-commands), and `milkybar attack` is `scan` now.
The warning M0200 is retired too: a protocol without a `group` line has no group.

Status: design signed off by the owner on 2026-12-19, all 13 decisions as recommended; decision 4 includes adding `group G = Ristretto255;` to the 3 corpus files that rely on the default. Implemented so far: the parser and analyzer subset WS15 M15.8 needs (`mac`, `kdf`, `aead` and `psk` declarations, qualified types and operations, their flow labels and the per-block nonce warning; `src/analyzer_prims.rs`), analysed by `milkybar attack` (`src/attack/README.md` §2.6); then `sig` and `kem` declarations with their qualified operations and types for WS15 M15.9 (§2.7; `S.verify` spells its operation with the `verify` keyword); M3/M4: `lib/lang` modules `hmac_sha256`, `hkdf_sha256` and `chacha20_poly1305`, which generated code imports, so the symmetric declarations compile and run on the VM and their attacks replay there (decision 6); M5a: `sig` with Ed25519 and BIP-340 compiles and runs on the VM through the `lib/lang` adapters `mbs_ed25519.mb` and `mbs_bip340.mb` (carried after the prelude until WS17 M7(b)/(c) make the curve libraries importable), the engine signs and verifies with the same bytes (`Schemes::asym`), and an attack stands only when the VM runs every declared scheme and the attack reads no signed message, which the theory allows but neither scheme reveals; ECDSA stays refused (no fixed-length signature) and its attacks UNKNOWN. M5b: `kem Q = dhkem_x25519_hkdf_sha256;` imports `std/dhkem_x25519_hkdf_sha256.mb` over `std/x25519.mb` (RFC 9180 and RFC 7748; the coins are the ephemeral secret key), `Q.key` and `Q.decaps` abort the role on an all-zero Diffie-Hellman output as RFC 9180 does, the engine computes the KEM on the VM, and an attacker's own ciphertext is its encapsulation under coins it knows; ML-KEM stays symbolic (decision 5). M2: `hash H = sha256;` (`H.hash(..)` is the built-in `hash`, which `expand` rewrites it to), phase W (a protocol with a WS20 declaration and no `group` line has no group: `Profile::NONE`, no `Scalar` or `Point` (M0201), its own hash domain `milkybar-v2 || id("none") || id("none") || id(hash)`, run on the Ristretto255 engine instance and bundle, whose group code it never calls; a protocol with neither gets M0200 from `check`), and codes `M0200`–`M0210` (`src/codes.rs`; `M0211`–`M0219` reserved). Only `sha256` is a `hash` scheme so far: the group catalog, the engine and the runtime hash with nothing else yet. The bundle keeps the Ristretto255 adapter rather than a group-free `mb_wire.mb`, which WS17 M7(d)'s imports bring. Not yet: phase N (M7). It covers WS20 20.a
(symmetric primitives and pre-shared keys), the hash, KEM and signature
declarations, and `group` made optional. The equational theories it relies on
are WS15's (`src/attack/README.md` §2.2, milestones M15.8 and M15.9, already
approved); this design is the language surface, the implementations and the
rules that connect them. §10 lists the decisions for the owner.

Every reference below is `origin/main` at `9c9434f1`.

### 1. Today, measured

- **One declaration.** The only primitive a protocol can name is its group
  profile, `group G = <curve> encoding <id> hash <id>;`
  (`group/profile.rs`). The hash behind `hash` and `hash_scalar` is chosen
  through that line, so every protocol carries a group.
- **A missing `group` is silent.** `Protocol::group_profile` ends in
  `first.unwrap_or(Profile::LEGACY)`: no line means Ristretto255 + SHA-256,
  with no diagnostic. 4 of the 146 protocol files under `examples/` have no
  `group` line (`corpus/trap_salted_commit.mb`, `corpus/blind_otp_secure.mb`,
  `corpus/commit_reveal.mb`, `corpus/vacuous_empty_verify.mb`); all four use
  `Scalar`, so all four depend on the default.
- **Five value types.** `Scalar`, `Point`, `Bytes` (32 bytes, see above),
  `Bool` and string tags; four built-ins (`random`, `hash`, `hash_scalar`,
  `inv`). A MAC is written `hash("mac", k, m)` and compared with `==`
  (`examples/corpus/dh_mac_hash.mb`, `examples/heldout/r08_dh_mac_bound_tag.mb`);
  there is no encryption, no signature other than one spelled out in group
  algebra, and no KEM.
- **No shared secrets.** `knows Owner.var` accepts only a `public` binding
  (`analyzer.rs::check_knows`), so a pre-shared key cannot be written.
- **The concrete semantics live in two places.** `milkybar-core`'s runtime
  computes with `curve25519-dalek`, `k256` and `sha2`; the generated code
  computes with `lib/lang` on the VM. Since #207, `milkybar run` runs on the
  VM, and the AST runtime is on its way to `milkybar-oracle` (closeout §1).
- **`lib/lang` already has** SHA-256 (with HMAC helpers for 32-byte inputs),
  SHA-512, Keccak-256, SHA3-256 and SHAKE256 (`keccak.mb`, up to 512 output
  bytes), Ed25519, ECDSA over secp256k1 and BIP-340, each checked against
  pinned vectors. `ed25519_verify` rejects a non-canonical `s`
  (`ed25519_sig.mb:165`); `ecdsa_verify` accepts both `s` and `n - s`.

### 2. Syntax

```text
protocol Psk {
    hash H = sha256;
    mac  M = hmac_sha256;
    kdf  K = hkdf_sha256;
    aead E = chacha20_poly1305;
    sig  S = ed25519;
    kem  Q = dhkem_x25519_hkdf_sha256;

    psk k: E.Key shared Client, Server;

    role Client { secret sk = random(S.Sk); public vk = S.pk(sk); }
    role Server { knows Client.vk; }

    step hello {
        Client {
            nonce n = random(E.Nonce);
            let c = E.enc(k, n, "hello", vk);
            let t = S.sign(sk, c);
        }
        Client -> Server: n; Client -> Server: c; Client -> Server: t;
    }
    step open { Server { let v: S.Pk = E.dec(k, n, "hello", c); } }

    verify Server { assert S.verify(vk, c, t); assert v == vk; }
    threat { sessions Client = 2, Server = 2; network active; }
    goal secrecy Client.sk;
    goal agreement Server accepts with Client on { c };
}
```

- **Declarations.** `KIND NAME = SCHEME;` at protocol level, before the
  roles, for `KIND` in `hash`, `mac`, `kdf`, `aead`, `sig`, `kem`. `group`
  keeps its form. Declaration names share one namespace with roles and
  `fn` helpers, so `S.pk` is never ambiguous with `Role.var`.
- **Operations** are qualified calls, `NAME.op(args)`:

  | Kind | Operations | Types |
  |---|---|---|
  | `hash` | `H.hash(tag, items..)` | output `Bytes` |
  | `mac` | `M.mac(k, items..)` | `M.Key`, output `M.Tag` |
  | `kdf` | `K.extract(salt, items..)`, `K.expand(prk, info)` | `K.Prk`; `expand`'s output type comes from its binding's annotation |
  | `aead` | `E.enc(k, n, ad, m)`, `E.dec(k, n, ad, c)` | `E.Key`, `E.Nonce`, `E.Ct` |
  | `sig` | `S.pk(sk)`, `S.sign(sk, items..)`, `S.verify(vk, items.., t)` | `S.Sk`, `S.Pk`, `S.Sig` |
  | `kem` | `Q.pk(sk)`, `Q.encaps(pk, r)`, `Q.key(pk, r)`, `Q.decaps(sk, c)` | `Q.Sk`, `Q.Pk`, `Q.Coins`, `Q.Ct`, `Q.Key` |

  `items..` are framed as `hash`'s are today (one typed item per argument).
  The bare built-ins `hash` and `hash_scalar` keep working and mean the
  protocol's hash (§3.1).
- **Types** are qualified the same way (`random(E.Key)`, `let v: S.Pk = ..`).
  Each declaration's types are distinct from every other type, including
  another declaration of the same scheme: an `E.Key` is not an `M.Key` and is
  not `Bytes`. There are no conversions between them; a protocol that needs
  two keys from one secret derives them with `K.expand`.
- **Randomness is explicit for KEMs** (`Q.encaps(pk, r)` with `r` drawn as
  `random(Q.Coins)`), so the attacker model can name it. Signing takes no
  coins: every scheme above signs deterministically, or hedges with coins the
  library draws (part c's SLH-DSA), which the theory does not see.
- **`dec` and `decaps`** may fail. A failing `E.dec` aborts the role, exactly
  as an undecodable point does today. `Q.decaps` never fails for schemes with
  implicit rejection; it returns the rejection key.
- **`psk NAME: TYPE shared R1, R2..;`** declares a long-term secret drawn once
  by the host and held by the named roles. It is `secret` in each of them, it
  is never on a wire, and `corrupt R1` reveals it. `goal secrecy R1.NAME`
  names it as any secret.

### 3. Semantics

#### 3.1 Hash and group

- A protocol has **one hash function** in this design. It is the `hash`
  declaration's scheme, or the group's `hash` clause; if both exist they must
  name the same function (error otherwise). `hash(..)`, `hash_scalar(..)`
  and `H.hash(..)` all use it. Only 32-byte hashes are accepted until part b
  (`Bytes<N>`) lands: `sha256`, `sha3_256`, `keccak_256`.
- **No group, two phases** (decision 4):
  - *Phase W (warn).* A protocol with **any** WS20 declaration and no `group`
    line has no group: `Scalar`, `Point`, `*` on points, `inv` and
    `hash_scalar` are errors with a help line naming `group G = ..;`. A
    protocol with no WS20 declaration and no `group` line keeps today's
    meaning (`Profile::LEGACY`) and gets warning M0200, "no `group` line:
    this protocol uses Ristretto255 + SHA-256 by default". New code never
    depends on the default, and no existing verdict changes.
  - *Phase N (no group).* One release later, the default goes: no `group`
    line means no group for every protocol. The four files of §1 get the
    one-line `group G = Ristretto255;` (an exact alias of today's default).
- **Domain.** A protocol with no group hashes under a new domain that binds
  the hash id and the group id `none`, built as `milkybar-v2` binds its ids
  today (decision D7 of WS9). The legacy and secp256k1 domains are untouched.

#### 3.2 Values and wire

| Type | Wire | Notes |
|---|---|---|
| `M.Tag` | scheme output (32 bytes for `hmac_sha256`) | equality is `==`; the generated code compares in constant time (WS14 L0406) |
| `K.Prk` | 32 bytes | never on a wire unless the protocol sends it |
| `E.Key`, `E.Nonce` | 32, 12 bytes | |
| `E.Ct` | `len(framed m) + 16` | the plaintext's framing (below) fixes the length per wire slot |
| `S.Sk`, `S.Pk`, `S.Sig` | scheme sizes (Ed25519: 32, 32, 64) | each its own fixed-width type, so none of them waits for `Bytes<N>` |
| `Q.Pk`, `Q.Ct`, `Q.Key` | scheme sizes (X25519 DHKEM: 32, 32, 32; ML-KEM-768: 1184, 1088, 32) | |

**Plaintext framing.** `E.enc(k, n, ad, m)` encrypts **one** typed value,
framed as a `hash` item is: a one-byte sort tag, then the value's wire bytes.
`E.dec` must be bound with a type annotation, and the framing's tag must
match it, or decryption counts as failed. The tag is what makes the
theory's "`adec` of the wrong sort has no rewrite" true of the bytes: without
it, a 32-byte `Bytes` plaintext could decode as a canonical `Scalar` in the
VM while the engine believes the receiver aborted.

#### 3.3 Attacker theories

The theories are WS15 §2.2's, with three refinements this design fixes:

1. **KEM keys bind the public key:** `decaps(sk, encaps(pk(sk), r)) =
   key(pk(sk), r)`, and the language's `Q.key(pk, r)` is that `key`. WS15's
   table writes `key(r)`; that would equate the keys of one `r` under two
   public keys, an equality real ML-KEM and DHKEM do not have, and an
   equality the theory adds is attacker power that does not exist (a false
   VIOLATED risk).
2. **AEAD completeness needs unique nonces.** `aead/1` declares `Complete`
   only when every `E.enc` under one key takes its nonce from a fresh honest
   draw in the encrypting instance, or (part b) from a `state` counter the
   same block increments. A nonce read from a wire, or reused, makes the
   theory `BestEffort` for every goal whose terms include that key: the
   symbolic theory knows nothing of keystream reuse, so a `No` there would be
   a false HOLDS.
3. **MACs are keyed free functions.** `mac(k, items..)` is a constructor with
   no destructor; a check is `t == M.mac(k, ..)`, decided by WS15 M15.3b's
   free-hash deduction. There is no `mac_ok` symbol.

Signature strength follows WS15 decision 6: `ed25519` (canonical-`s`
verify) and `bip340` are strongly unforgeable and may declare `Complete`
once M15.9 records the review; `ecdsa_secp256k1` is `BestEffort` because its
verify accepts `(r, n - s)`. `ml_kem_*` decapsulation is marked
`probabilistic` (WS15 §6).

#### 3.4 Implementations

| Scheme | `lib/lang` module | VM ops used | Status |
|---|---|---|---|
| `sha256`, `sha3_256`, `keccak_256` | existing | `SHA256_BLOCK`, `KECCAK_F1600` | exists |
| `hmac_sha256`, `hkdf_sha256` | `std/hmac.mb`, `std/hkdf.mb` (general key and message lengths; today's helpers take 32-byte inputs) | `SHA256_BLOCK` | new |
| `chacha20_poly1305` (RFC 8439) | `std/chacha20.mb`, `std/poly1305.mb` | none: ChaCha20 is ARX on `u32`; Poly1305 is a field mod 2^130 - 5, which WS16's `field` declaration accepts, so at isa 2 it is `F_MUL` | new |
| `ed25519`, `bip340`, `ecdsa_secp256k1` | existing signature libraries | curve and hash ops | exists; adapter only |
| `dhkem_x25519_hkdf_sha256` (RFC 9180) | `std/x25519.mb` (RFC 7748 ladder on `ed25519.mb`'s field), `std/dhkem.mb` | field ops | new |
| `ml_kem_512/768/1024` | none | none | **symbolic only** (decision 11) |
| `aes_256_gcm` | none | — | deferred (decision 10) |

Under WS17 each scheme is one `std/` module, and the generator imports it
under the declaration's name: `aead E = chacha20_poly1305;` becomes
`import "std/aead/chacha20_poly1305.mb" as E;`, so `E.enc` in the protocol
and `E::enc` in the generated code are the same function.

**Concrete semantics come from `lib/lang` only** (decision 5). The AST
runtime gains no crypto dependency. It evaluates the new primitives with
*ideal stand-ins*, pure Rust over the existing `sha2`: `mac`, `kdf` and
`enc` as keyed random-oracle constructions, and `sig`/`kem` by a table the
runtime keeps of every `pk`, `sign` and `encaps` it has computed, so that
`decaps` of a recorded ciphertext returns its key and anything else returns
`H("kem-rej", sk, c)`. The stand-ins satisfy exactly the theory's equations
and nothing else, which is what the engine's concrete confirmation needs;
they are never used for `compile`, and their wire bytes are not the
scheme's.

### 4. Checker

- Declarations: unknown scheme, duplicate name, a name clashing with a role
  or `fn`, a kind/scheme mismatch (`aead E = sha256;`), two hashes that
  disagree. Each is an error.
- Types: each operation's arguments are checked against the table of §2;
  `E.dec` and `K.expand` require an annotated binding; `random` accepts the
  declared `Sk`, `Key`, `Nonce`, `Coins` types.
- Labels: a `psk` is `secret` in every sharing role. Sending a `Sk`, `Prk`
  or `psk` raw is the existing "secret sent" error. Reusing an `E.Nonce`
  binding in two `E.enc` calls in one block is warning M0207 (and, by
  §3.3 item 2, makes the AEAD theory `BestEffort` for that key).
- `psk`: each named role exists, at least two are named, and the type is a
  declared key type.

### 5. Generated code, host and manifest

- `milkybar-proto` emits one `import` per declaration (§3.4) and calls the
  module's fixed names, the way it calls the group adapter's `mbg_*` today.
- A failed `E.dec` is a generated `assert` with kind `decrypt` (a new
  `AssertKind`), so a `REVERT` maps back to the protocol line as `decode`
  does. An `S.verify` in a `verify` block is an `assert` of kind `assert`.
- **PSKs.** The host draws each `psk` once per run and writes it into every
  sharing role's initial state at the offset the manifest gives. The
  manifest gains `psks` (`name`, `type`, `len`, and per role `offset`) and
  `primitives` (`name`, `kind`, `scheme`, module path and code hash). No
  entry signature changes and no VM change.
- No group: the bundle is `mb_wire.mb` (WS17 decision 13), the hash module
  and the declared modules; there is no adapter.

### 6. Attack engine

- **Terms.** Each operation is a `Sym::App` of its declaration's theory
  (WS18 M9). Theory instances are per declaration: two `aead` declarations
  are two instances with disjoint signatures, which is the purification of
  WS15 §2.3 with no new rule.
- **No group.** The engine is monomorphised per group. A protocol with no
  group runs on the Ristretto255 instance with no `Scalar`/`Point` nodes, and
  the driver asserts that none appear, so the group theory takes part in no
  goal and contributes no completeness claim.
- **PSKs** are role-level secret atoms shared by their roles, never in the
  attacker's knowledge unless a sharing role is corrupt or the PSK is leaked.
  The bounds line states the assumption that a `psk` is uniformly random
  (low-entropy secrets are 20.d's).
- **Confirmation.** A VIOLATED is confirmed against the AST runtime's ideal
  stand-ins and must **also replay on the VM** (`--confirm-vm`), whatever the
  flag says, when its trace uses a WS20 primitive: only the VM runs the real
  scheme. A trace through a symbolic-only primitive cannot replay and ends
  `UNKNOWN` with the note "attack found in the ideal model of `ml_kem_768`;
  not executable until decision D5" (decision 6).
- **symvm (WS18).** Each scheme operation is an intrinsic row, a constructor
  (`enc`, `mac`, `sign`, `encaps`, `pk`) or a destructor (`dec`, `verify`,
  `decaps`), with the pinned code hash and the per-call dynamic check of WS18
  §4.4; a destructor's dynamic check compares the body's bytes with the
  concrete value of the theory's normal form, which catches an implementation
  that breaks a declared equation.

### 7. Soundness

| # | Risk | What closes it |
|---|---|---|
| 1 | A library breaks a declared equation, so the theory's `No` is wrong | RFC/FIPS vectors in `conformance/`; the symvm dynamic check on every lifted call; VIOLATED needs a VM replay |
| 2 | Nonce reuse under one AEAD key (keystream and Poly1305-key reuse are outside the theory) | §3.3 item 2: `Complete` only for statically unique nonces, `BestEffort` otherwise |
| 3 | One key used by two primitives (MAC and AEAD) | not expressible: each declaration's types are distinct and have no conversions |
| 4 | Signature malleability | `ecdsa_secp256k1` is `BestEffort`; strength per scheme, WS15 decision 6 |
| 5 | A KEM without implicit rejection, or ML-KEM decryption failure | no rejection rule means `BestEffort`; probabilistic equations give `UNKNOWN` (WS15 §6) |
| 6 | Plaintext decoded at another type succeeds in the VM but fails in the theory | the sort tag in the plaintext framing (§3.2) |
| 7 | An equation the theory has and the scheme lacks (`key(r)` without `pk`) | §3.3 item 1; equations are reviewed per scheme, and an unreviewed scheme is `BestEffort` |
| 8 | The ideal stand-in confirms an attack the real scheme does not have | VM replay is mandatory for WS20 primitives; no replay, no VIOLATED |
| 9 | The default group changes meaning silently | warning M0200 in phase W; new declarations never get the default |
| 10 | A weak PSK | stated in the bounds line; weak secrets are 20.d, which marks such goals `BestEffort` |

A primitive scheme the engine has no theory for is a `check` error, never a
free symbol; a theory with no reviewed fragment can only find attacks.

### 8. Milestones

Each is one small PR with tests.

- **M0** (this PR): the design.
- **M1, syntax and checker:** declarations, qualified calls and types,
  `psk`, the §4 rules, M0200 (phase W), codes. Protocols that use a new
  primitive get `UNKNOWN` ("primitive `E` is not modelled yet") from
  `attack` and are refused by `compile`. Acceptance: all 146 example files
  check, run and attack exactly as before, except M0200 on the four files of
  §1; a fixture per diagnostic.
- **M2, `hash` declarations and no group:** `hash H`, the no-group domain,
  `mb_wire.mb` bundles, the engine's no-group instance. Acceptance: a
  no-group hash commitment example compiles, runs on the VM and attacks with
  the same verdicts as its `group` twin.
- **M3, `lib/lang` symmetric modules:** `hmac`, `hkdf`, `chacha20`,
  `poly1305`, `chacha20_poly1305`, against RFC 4231, RFC 5869 and RFC 8439
  vectors in `conformance/`; constant-time traces in the key
  (`milkybar lower ct`). Needs WS16 field types for Poly1305, or a hand-
  written field first.
- **M4, symmetric surface end to end:** ideal stand-ins, generator,
  `decrypt` asserts, PSK provisioning and the manifest fields; WS15 M15.8's
  theories wired to it; the nonce rule; ProVerif rows. New examples under
  `examples/primitives/` with hand-derived ground truth (a PSK handshake, a
  nonce-reuse trap, a key-confusion trap). Acceptance: their verdicts, 0
  false HOLDS and 0 false VIOLATED on heldout and corpus.
- **M5, signatures and KEMs:** `sig` over the existing libraries,
  `std/x25519.mb` and `std/dhkem.mb` (RFC 7748, RFC 9180 vectors), ML-KEM
  as symbolic only; WS15 M15.9; the VM-replay rule.
- **M6, symvm rows** for every scheme, with WS18 M9 or later.
- **M7, phase N:** no `group` means no group; the four files get their
  `group` line (owner approval, decision 4).

### 9. Effects on other workstreams

- **WS14.** Keys, `Sk`, `Prk` and `psk` are `secret` in the generated
  code; tag comparison is the `bytes ==` sink, which lowers to `ct_eq`; the
  failure bit of `dec` and `verify` is declassified with the reason
  "the receiver's abort is observable".
- **WS15.** Consumes M15.8 and M15.9 with the three refinements of §3.3,
  which need recording in WS15 §2.2's table when M15.9 lands.
- **WS16.** Poly1305 is a `field` mod 2^130 - 5; X25519 reuses the Ed25519
  field type.
- **WS17.** One `std/` module per scheme, imported under the declaration's
  name.
- **WS18.** Intrinsic rows; manifest fields `psks` and `primitives`.
- **WS19.** Codes M0200–M0219 (decision 12).

### 10. Decisions for the owner

Each decision has a recommendation.

1. **Declaration form.** Recommended: `KIND NAME = SCHEME;`, operations as
   `NAME.op(..)` and types as `NAME.Type`, one theory instance per
   declaration. Alternative: global built-ins (`aenc`, `sign`) with the
   scheme as an argument, which is shorter but lets one key flow into two
   schemes.
2. **One hash per protocol, 32-byte outputs only, until part b.**
   Recommended. Several hashes (`H1.hash`, `H2.hash`) are easy to add later;
   SHA-512 and SHAKE need `Bytes<N>`.
3. **PSK syntax.** Recommended: a top-level `psk k: T shared A, B;`, drawn by
   the host. Alternative: let `knows` import a `secret`, which blurs the
   rule that `knows` is a public import.
4. **Optional group.** Recommended: any WS20 declaration means no implicit
   group at once; legacy files with no `group` line warn (M0200) for one
   release, then the default goes. The four files of §1 (three are corpus
   files) then get `group G = Ristretto255;`, an exact alias, with no ground
   truth touched; owner approval is needed because they sit in
   `examples/corpus`. Alternative: keep the default forever for files with
   no WS20 declaration, which keeps the silent default the plan wanted gone.
5. **Where concrete semantics live.** Recommended: in `lib/lang` only, run
   on the VM; `milkybar-core` gains no crypto dependency, and its runtime
   uses ideal stand-ins. Alternative: Rust implementations in core (about
   five new crates), which doubles the code to keep in step and runs against
   the "everything through the VM" goal.
6. **VIOLATED needs a VM replay for WS20 primitives.** Recommended: yes; a
   trace through a symbolic-only primitive is `UNKNOWN` with a note.
   Alternative: report it as VIOLATED labelled "ideal model", which is
   probably right (the trace uses only the scheme's equations) but is not
   demonstrated on the real scheme.
7. **KEM key binds the public key** (§3.3 item 1). Recommended: amend WS15's
   `kem` row to `key(pk, r)`.
8. **AEAD nonce rule** (§3.3 item 2). Recommended as stated. Alternative:
   refuse a non-unique nonce as a `check` error, which is simpler but rejects
   the nonce-reuse traps the corpus will want.
9. **Plaintexts.** Recommended: one typed value per `E.enc`, framed with a
   sort tag, and an annotated `E.dec`. Tuples can come later.
10. **Scheme set.** Recommended for this workstream: `sha256`, `sha3_256`,
    `keccak_256`; `hmac_sha256`; `hkdf_sha256`; `chacha20_poly1305`;
    `ed25519`, `bip340`, `ecdsa_secp256k1` (`BestEffort`);
    `dhkem_x25519_hkdf_sha256`; `ml_kem_512/768/1024` symbolic only.
    AES-GCM deferred: constant-time AES in bytecode is bitsliced and costly,
    and an AES precompile is a VM and ISA change, which this design does not
    propose.
11. **D5, lattice KEMs.** What D5 would add: an NTT precompile in a new
    `vm-isa-3` with its own gas schedule, which makes ML-KEM (and ML-DSA)
    executable at a practical gas cost, lets their attacks replay on the VM
    (decision 6) and lets symvm pin their code. It would not change the KEM
    theory, the probabilistic rule or the language surface above.
    There is a middle option needing no VM change: ML-KEM in pure bytecode
    at isa 2 with WS16's `field Zq = 3329;` and library NTT code, which WS16
    §6 says fits but is costly (`F_MUL` priced for 256-bit operands).
    Recommended: keep lattice KEMs symbolic now; after WS16 M9, measure
    ML-KEM-768 in bytecode at isa 2; bring D5 back only if that measurement
    is impractical.
12. **Diagnostic codes.** Recommended: reserve `M0200–M0299` for WS20, with
    `M0200–M0219` for this part; WS19's registry assigns the final numbers.
13. **Where this lives.** Recommended: this section of the crate README,
    next to the `Bytes` note, since it is mostly language surface; the
    theory changes go into `src/attack/README.md` with M15.9.

## Byte strings and state (WS20 design, part b)

The command `vm-run` in this design is
[retired](../../docs/single-language/10-release.md#retired-commands).

Status: design signed off by the owner on 2026-12-19, all 10 decisions as recommended. M1 (the `Bytes<N>` surface), M2 (the `bytes/1` theory) and M3 (`state`, `set`, `Counter`, the orderings) are implemented; see "Byte strings: `Bytes<N>`" and "Persistent state" above. It covers `Bytes<N>` and
WS20 20.f (counters, sequence numbers, timestamps and persistent per-role
state, with a `state` qualifier). Hash-based signatures (part c) need both.
It builds on part a's declarations (#212) and on WS15's timed corruption and
interleaving (`src/attack/README.md` §4–5). §9 lists the decisions for the
owner.

Every reference below is `origin/main` at `9c9434f1`.

### 1. Today, measured

- **`Bytes` is 32 bytes** (before M1; see "Byte strings: `Bytes<N>`"
  above): a SHA-256 output or a `random(Bytes)` draw. There are no byte
  literals, no concatenation, no slicing and no length. 44 `hash(`/
  `random(Bytes)` uses in `examples/corpus` all fit that.
- **Every binding is immutable.** A variable keeps one value and one type
  for the run (`crates/milkybar-proto/README.md`, "Entries").
- **Nothing crosses sessions except long-term keys.** Role-level bindings
  are evaluated once and shared by every session; each session starts from
  a copy of them (`runtime.rs::replay`: `rt.envs = longterm.clone()` per
  session; the engine's `sim.rs`, WS15 §1.3). A counter, a ratchet or a
  one-time key index cannot be written.
- **The protocol language has no ordering.** `BinaryOp` is `+ - * == !=`, so
  a replay window (`seq > last`) cannot be written either.
- **The implementation tier already has** `[u8; N]`, variable-length
  `bytes` with public lengths, `u64` and loops, so the generated code needs
  no new language feature.

### 2. `Bytes<N>`

#### 2.1 Syntax and semantics

```text
let tag: Bytes<16> = random(Bytes<16>);
let both = a ++ b;              // Bytes<N> ++ Bytes<M> : Bytes<N + M>
let k1 = okm[0..32];            // constant bounds only : Bytes<32>
let ctx = b"milkybar/ctx";      // byte literal : Bytes<12>
let id = 0x0102ff;              // hex literal : Bytes<3>
```

- `Bytes<N>` for `1 <= N <= 65536` (decision 1). `Bytes` is a permanent
  alias of `Bytes<32>`, so every existing protocol means what it meant.
- Types of different widths are distinct; there is no implicit padding or
  truncation.
- `++` concatenates; `b[i..j]` slices with **constant** bounds, `0 <= i < j
  <= N`; literals are public constants. `==` and `!=` compare equal widths.
- `hash` keeps returning the hash's output width: `Bytes<32>` for the
  part-a hashes, `Bytes<64>` once `sha512` is a declarable hash, and
  `H.hash<N>(..)` for an extendable-output hash (`shake256`).
- `K.expand(prk, info)` may be bound to a `Bytes<N>` (HKDF's `L = N`).
- A `Bytes<N>` item in a `hash` is framed with its length, so `a ++ b` and
  the two items `a, b` hash differently.
- **Variable-length strings are not in this part** (decision 2). Protocol
  messages are typed values; a signature or MAC over several values takes
  them as items, and nothing in the WS20 list needs a length known only at
  run time.

#### 2.2 Wire, state and generated code

`Bytes<N>` is `[u8; N]` in the generated code and `N` raw bytes on the wire,
so the manifest's lengths stay per slot. `++` and constant slices lower to
copies. A secret `Bytes<N>` is `secret [u8; N]` under WS14; constant slice
bounds keep L0403 (secret index) out of it.

#### 2.3 Attacker theory: byte ranges

A new theory `bytes/1`, with constructors `concat` and `slice(i, j)` and
the equations `slice(concat(a, b), 0, |a|) = a`, `slice(concat(a, b), |a|,
|a| + |b|) = b`, `slice(slice(x, i, j), k, l) = slice(x, i + k, i + l)` and
`concat(slice(x, i, j), slice(x, j, k)) = slice(x, i, k)`.

Normal form: every `Bytes<N>` node is a sequence of maximal parts `(atom,
range)` and constants; WS18 symvm already tags byte parts this way (§4.2
there). Deduction is per atom: the attacker knows `slice(x, i, j)` when it
knows a set of parts of `x` whose ranges cover `[i, j)`, or knows `x`
itself. It can build any `concat` of known values and any slice of a known
value.

Completeness: `Complete { byte-ranges }`, provided every atom is opaque
(a draw, a free-hash output, a theory constructor), which is the
random-oracle assumption WS15 already states. Partial knowledge of an atom
then reveals nothing about its other bytes. An atom with internal structure
the engine does not model (an XOR, 20.b) is outside the fragment.

### 3. State (20.f)

#### 3.1 Syntax

```text
role Client { state public seq: Counter = 0; }
role Server {
    secret sk = random(S.Sk);
    state public last: Counter = 0;          // persists across sessions
    state secret ck: Bytes<32> = hash("ck", sk);
}
step data {
    Client { set seq = seq + 1; let c = E.enc(k, 0x00000000 ++ be_bytes(seq), "", m); }
    Client -> Server: seq; Client -> Server: c;
    Server { assert seq > last; set last = seq; set ck = hash("ratchet", ck); }
}
```

- `state` is a modifier on a **role-level** binding, combined with a label
  (`state secret`, `state public`). It is the only mutable kind.
- `set NAME = EXPR;` assigns a state binding of the same role inside a role
  block. A role block (one generated entry) may `set` a binding at most
  once; reads before the `set` see the old value, reads after it the new one.
- **`Counter`** is a type of non-negative integers below 2^64 with `+ 1`,
  `==`, `!=`, `<`, `<=`, `>`, `>=`, and nothing else. The four orderings are
  new operators, defined on `Counter` only. Overflow aborts the role (the
  WS16 checked-arithmetic trap).
- **Encodings.** A `Counter` is 8 bytes big-endian on the wire and as a
  `hash` item; `be_bytes(c)` gives the `Bytes<8>`, so a nonce can be built
  as `0x00000000 ++ be_bytes(seq)` (`Bytes<12>`).
- **Time.** `now()` returns a `Counter` chosen by the attacker, under one
  rule: per role, successive `now()` values never decrease (decision 6).
  There is no real time.
- **Stateful signing** (part c): a `sig` scheme marked stateful (XMSS) signs
  as `S.sign(sk, i, items..)`, where `i` must be a `state Counter` of the
  signing role that the same block increments after the call. Anything else
  is an error. This makes index reuse impossible in honest code, so what is
  left to find is reuse caused by the environment (§3.3).

#### 3.2 Semantics

- **One state per role.** A role is one long-term identity with `sessions
  R = n` sessions, as today; its `state` bindings belong to that identity
  and are shared by all its sessions.
- **Atomic per entry.** A generated entry loads the role's persistent
  fields at its start and stores them at its end. With sequential sessions
  (today) session `s` sees the state left by session `s - 1`. With
  `interleave` (WS15 M15.5) two sessions can both load before either
  stores, which is exactly the lost-update bug real implementations have;
  the scheduler explores it.
- **Corruption** reveals the role's state at the corruption event (WS15
  timed corruption, M15.7); an untimed `corrupt` reveals the initial state,
  as today.

#### 3.3 Threats and goals

```text
threat { sessions A = 3, B = 3; network active; rollback A; }
goal once A.i;
```

- `rollback R` lets the attacker restore any earlier persistent state of
  `R` before any entry (a VM snapshot, a backup restored). It is an event in
  the WS15 schedule, so it composes with interleaving and timed corruption.
- `goal once R.i` holds when no two stateful-sign calls of `R` in one run
  use the same value of `i`. It is decided by the schedule search alone: a
  violation is two concrete calls with equal `i`, which replays exactly, so
  VIOLATED needs no forgery. Without `rollback` and with the static rule of
  §3.1, `once` holds by construction, and the engine reports HOLDS citing the
  rule (no session bound, like special soundness).
- `goal secrecy R.ck forward after step s` and `healing after step s` (WS15
  §5.2) apply unchanged to state bindings: a ratchet's forward secrecy is
  secrecy of the pre-`s` value against corruption after `s`.

#### 3.4 Generated code and host

- The role's state struct gains the persistent fields, and the manifest
  marks them `persistent` (`roles[].state[].persistent`).
- The host keeps one persistent blob per role and copies it into the state
  input of each entry and back out of its result. Today the host already
  threads the state through a session's entries; the change is that the
  persistent fields come from, and go back to, the role's store rather than
  the session's.
- `rollback` in `vm-run` and the replay restores a recorded blob. Nothing
  changes in the VM, the entry ABI or the gas schedule.
- Order operators lower to `LT`/`GT` on `u64`; `+ 1` to checked `+`.

### 4. Attack engine

- **State terms.** A state binding is a sequence of nodes, one per `set`,
  indexed by schedule position. Sessions are bounded (`MAX_SESSIONS` = 8), so
  a ratchet of depth 8 is eight nested hash nodes, well inside
  `MAX_THEORY_NODES`.
- **Counters: interval abstraction.** In a bounded run every honest counter
  value is a known constant (the number of increments). Attacker-chosen
  counters (from a wire or `now()`) are unknowns. Every acceptance condition
  on counters is an order or equality comparison against those constants, so
  its truth depends only on which interval between consecutive constants
  the unknown lies in. The solver splits each unknown into those finitely
  many intervals (each constant is a point interval) and picks one
  representative per interval. This is complete for counters that reach
  other primitives only through equality-preserving positions (`hash` and
  `enc` items, nonces), since two representatives of one open interval are
  indistinguishable there except through a hash, and two different values
  hash to unrelated atoms anyway. It declares `Complete { counter-intervals
  }`; arithmetic on counters other than `+ 1` is not in the language.
- **`once`** is a property of the schedule (§3.3).
- **WS18 symvm.** Persistent fields are memory the lifter already tags;
  rollback and the load/store are host actions in `simulate_vm`, not in
  summaries, consistent with WS15's rule that schedules change and summaries
  do not.

### 5. Soundness

| # | Risk | What closes it |
|---|---|---|
| 1 | A slice of an atom is treated as revealing the whole atom, or the reverse | per-range deduction (§2.3); unit tests for partial cover, full cover and nested slices |
| 2 | A structured atom (XOR, a group element's encoding) is sliced as if opaque | the fragment requires opaque atoms; slicing a `Point`'s encoding or an XOR node is `BestEffort` |
| 3 | The interval abstraction misses a counter value that matters | representatives cover every interval between the run's constants, including below the least and above the greatest; property test against brute force on runs with values below 16 |
| 4 | State updates assumed atomic where the host is not | the host implements exactly the per-entry load/store the engine assumes; a differential test runs the same schedule in the AST runtime and on the VM and compares persistent blobs |
| 5 | A HOLDS for `once` without rollback is read as security against rollback | the bounds line prints whether `rollback` was in the threat; HOLDS by the static rule says so |
| 6 | Timestamps assumed honest | `now()` is attacker-chosen; only monotonicity is assumed, and it is printed |
| 7 | Overflow wraps and a counter repeats | `Counter` overflow aborts (checked), in both runtimes |

### 6. Milestones

- **M0** (this PR): the design.
- **M1, `Bytes<N>` surface:** type, literals, `++`, slices, framing,
  generator. Acceptance: all 146 example files unchanged in check, run,
  attack and artifacts; a byte-level example (a 16-byte nonce, a split HKDF
  output) runs on the VM equal to the runtime.
- **M2, `bytes/1` theory** on the WS15 trait; unit tests per equation and
  for partial knowledge.
- **M3, `state`, `set`, `Counter`, order operators:** checker, runtime,
  generator, host persistence and the manifest flag. Acceptance: a
  sequence-number example decided both ways (with and without the replay
  check), sequential sessions only.
- **M4, engine:** state terms, the interval abstraction, `now()`.
- **M5, `rollback` and `once`**, with an XMSS-shaped example whose rollback
  VIOLATED replays on the VM (needs part c's library, or a stand-in one-time
  scheme).
- **M6, with WS15 M15.5 and M15.7:** interleaved lost updates and ratchet
  forward secrecy; examples under `examples/primitives/`.

### 7. Effects on other workstreams

- **WS14.** `state secret` fields are secret in the generated state struct.
  The order comparisons on public counters are public branches.
- **WS15.** Adds `bytes/1` and the counter abstraction as theories; uses
  `rollback` and persistent state as schedule events (M15.4).
- **WS16.** `Counter` lowers to checked `u64`.
- **WS18.** Manifest flag `persistent`; host load/store; symvm unchanged.
- **WS19.** Codes M0220–M0239.

### 8. Interactions with part a

With this part, `E.Nonce` becomes `Bytes<12>` (a nonce is public, and the
distinct-type rule of part a matters for keys, not nonces), so a nonce can
be built from a counter as in §3.1. AEAD nonce uniqueness (part a §3.3
item 2) accepts a `state Counter`
incremented by the same block as a unique nonce source. A `psk` may be a
`state` binding (a resumption secret that ratchets).

### 9. Decisions for the owner

Each decision has a recommendation.

1. **Width bound.** Recommended: `1 <= N <= 65536`. It covers every WS20
   value (SLH-DSA-256f signatures are 49,856 bytes) and keeps a state struct
   within the default profile's memory. Alternative: 4096, which keeps
   SLH-DSA out of the protocol tier.
2. **Variable-length strings.** Recommended: not now. Every WS20 item has a
   fixed size per wire slot, and variable lengths would need a length theory
   and length-dependent wire framing. Revisit if a target protocol needs one.
3. **Byte operations.** Recommended: `++`, constant-bound slices, byte and
   hex literals, `be_bytes` on counters; no runtime indices, no XOR (20.b).
4. **`state` form.** Recommended: a modifier on role-level bindings plus
   `set`, at most one `set` per binding per role block, one state per role.
   Alternative: per-session state with explicit hand-off, which cannot
   express a long-term counter.
5. **`Counter` and the order operators.** Recommended: a dedicated `Counter`
   type below 2^64, `+ 1` and the four orderings only, checked overflow.
   Alternative: orderings on `Scalar`, which has no order mod `q`.
6. **Time.** Recommended: `now()` attacker-chosen and monotone per role.
   Alternative: a global clock the engine schedules, which is more faithful
   for expiry protocols but adds a clock to every schedule.
7. **Persistence semantics.** Recommended: per-entry load/store, host-
   managed, no VM change.
8. **Stateful signatures.** Recommended: explicit index, the static
   increment rule, the `rollback` threat and the `once` goal, with `once`
   HOLDS by rule when there is no rollback. Alternative: an implicit index
   hidden in `S.sign`, which reads better and hides the state the attack is
   about.
9. **Counter abstraction.** Recommended: the interval split of §4, declared
   `Complete { counter-intervals }`.
10. **Diagnostic codes.** Recommended: `M0220–M0239`, inside part a's WS20
    block.

## Hash-to-curve (WS20 design, part d)

Status: design signed off by the owner on 2026-12-19, all 9 decisions as recommended except decision 5, changed: the suites are implemented only in `lib/lang`, and the AST runtime uses an ideal stand-in. Nothing below is implemented yet. It covers WS20 20.e:
RFC 9380 hash-to-curve as a protocol primitive, for OPRFs, OPAQUE, CPace,
BLS-style and VRF constructions. It proposes no VM, ISA or gas change; the
VM README already says hash-to-curve "is built from `F_SQRT`, `F_INV` and
the hash ops". §9 lists the decisions for the owner.

Every reference below is `origin/main` at `9c9434f1`.

### 1. Today, measured

- **Points come only from the generator.** A protocol `Point` is a scalar
  times a declared generator, a received value, or a sum of those. There is
  no way to hash to a point. A protocol that needs `H(x)` as a point has to
  write `hash_scalar(x) * G`, whose discrete log the attacker knows, which is
  a different and usually broken protocol.
- **Extra generators turn the derivation search off.**
  `attack/sim.rs:324 derived_terms_allowed` is `proto.groups.len() <= 1`: with
  two declared generators, derived attacker terms are refused ("derived
  attacker terms are disabled for protocols with multiple generators"),
  because the engine's `Point(Poly)` is a polynomial times the one base
  point. A hash-to-curve output is in effect a new generator per input, so
  modelling it as one would hit the same wall.
- **The pieces exist in `lib/lang`.** `ristretto255.mb` has
  `rist_from_uniform`, branch-free (RFC 9496's one-way map from 64 uniform
  bytes); `sha256.mb` and `sha512.mb` have the hashes `expand_message_xmd`
  needs; `secp256k1.mb` has a constant-time square root (`fe_pow_sqrt`) and,
  at isa 2, `F_SQRT` and `F_INV`.
- **The concrete runtime's dependencies cover it.** `curve25519-dalek` has
  `RistrettoPoint::from_uniform_bytes`; `k256` has RFC 9380 hashing behind
  its `hash2curve` feature, which the workspace does not enable.

### 2. Syntax

```text
let P = hash_point("oprf", x);                     // the group's RO suite
let Q = hash_point_raw("QUUX-V01-CS02-with-secp256k1_XMD:SHA-256_SSWU_RO_", m);
```

- `hash_point(tag, items..)` returns a `Point`. Items are framed exactly as
  `hash` frames them, and the DST is the profile's domain string, `/h2c/`,
  then the tag. It needs a `group` (part a, #212).
- `hash_point_raw(dst, m)` takes a string-literal DST used verbatim and one
  `Bytes<N>` message (part b, #213) hashed as its raw bytes, so that a
  protocol can match an external specification byte for byte (decision 3).

### 3. Semantics and implementation

| Group profile | Suite | `lib/lang` work |
|---|---|---|
| Ristretto255 | RFC 9496 §4.3.4 `hash_to_ristretto255`: `expand_message_xmd(SHA-512, msg, DST, 64)`, then the one-way map | `std/h2c/xmd.mb` (`expand_message_xmd` over SHA-256 and SHA-512); the map exists |
| secp256k1 | RFC 9380 `secp256k1_XMD:SHA-256_SSWU_RO_`: `hash_to_field` (two elements, `L = 48`), simplified SWU on the 3-isogenous curve, the 3-isogeny map, one point addition | `std/h2c/sswu_secp256k1.mb`: `sqrt_ratio` (p = 3 mod 4), straight-line SSWU (RFC 9380 appendix F.2), the 13 isogeny constants |

Only random-oracle suites (`_RO_`) are offered, never `encode_to_curve`
(`_NU_`), whose output is not indifferentiable from a random point and so
does not satisfy the engine's model below (decision 2).

**Constant time (WS14).** The input is often secret (a password in OPAQUE
and CPace). `expand_message_xmd` has public control flow for a public
length; the SSWU path is the straight-line version with masked selects; the
square root is a fixed exponentiation or `F_SQRT`. The result point is
secret when the input is. `milkybar lower ct --secret-arg` on the message
must show identical traces (M2's acceptance).

**Generated code.** Each adapter gains `mbg_hash_point(tag, payload)` and
`mbg_hash_point_raw(dst, m)`; the generator calls them as it calls
`mb_hash_scalar` today. The identity has negligible probability as an RO
output; if it occurs on secp256k1, sending it aborts as any identity does.

**Runtime.** The AST runtime does not compute hash-to-curve bytes. Like every
WS20 primitive (part a, decision 5), it uses an ideal stand-in: a fresh point
per distinct input (decision 5). The concrete bytes come only from `lib/lang`
on the VM, checked against the RFC vectors at both ISAs.

**Generators are unchanged.** `mbg_generator` keeps deriving extra
generators as today (`milkybar/generator/v1` and `v2`), so no artifact,
transcript or verdict changes (decision 6).

### 4. Attack engine

**The model: a point of unknown discrete log.** `hash_point(tag, a..)` is
interned (as `hash_scalar` is, `eval.rs:197`) to an atom `d` of a new kind,
*dlog-unknown*, keyed by `(h2c, tag, arg syms)`, and its value is the
point polynomial `d * G`. Then:

- **Equal inputs give equal points** by interning, and different inputs give
  independent atoms: the random-oracle assumption, stated in the bounds line.
- **The attacker can compute the point.** When every argument is derivable,
  the point `d * G` joins the attacker's known points, as a hash atom joins
  its known scalars (`know.rs:399`). Without this, the engine would
  under-approximate the attacker, a false HOLDS risk.
- **Nobody learns `d`.** A dlog-unknown atom never enters the scalar
  knowledge, whatever is known about its arguments, and the scalar span,
  products and quotients never contain it. If `d` became derivable, the
  attacker would hold discrete logs it does not have, and the engine would
  propose attacks that cannot replay (lost search power, and a modelling
  bug).
- **One base point.** Every hashed point is a multiple of `G` with an
  unknown coefficient, so `derived_terms_allowed` is untouched and the
  derivation search stays on. `k * hash_point(..)` is the degree-2 term
  `k * d * G`, inside the existing affine-degree-2 fragment; a product of
  three or more factors is outside it and reports `UNKNOWN`, as today.

For 2HashDH (the OPRF under OPAQUE), the attacker that queries `x` sees
`d_x * G` and `k * d_x * G`; it can derive `k * d_y * G` for a new `y` only
as a linear combination of known points with known scalars, which does not
exist. That is the one-more-DH problem in the generic group model, and the
engine reports HOLDS for the server key's secrecy and UNKNOWN for anything
that would need more than the affine-degree-2 fragment.

**symvm (WS18).** The adapter's `mbg_hash_point` is an intrinsic row,
`h2c.ristretto255-xmd-sha512/1` and `h2c.secp256k1-xmd-sha256-sswu-ro/1`,
whose result node is `d * G` with `d` keyed by the argument nodes; the
dynamic check runs the body and compares the point with the concrete map.

### 5. Soundness

| # | Risk | What closes it |
|---|---|---|
| 1 | The attacker cannot compute `H(x)` for an `x` it knows (false HOLDS) | the derivation rule above; a unit test per derivable argument shape |
| 2 | The attacker gets `d` (wrong model; failed replays) | dlog-unknown atoms are excluded from scalar knowledge by kind; a unit test that no closure step produces one |
| 3 | The implementation is not RFC 9380 | RFC 9380 appendix J and RFC 9496 vectors in `conformance/`, run on the VM at both ISAs |
| 4 | A non-uniform encoding treated as a random point | RO suites only (decision 2) |
| 5 | A low-entropy input (a password) is treated as unguessable | until 20.d lands, a goal whose terms contain `hash_point` of a value the checker marks weak is `BestEffort` (part a §7 item 10); until then the bounds line states that inputs are assumed high-entropy |
| 6 | A secret input leaks through timing | §3: straight-line SSWU, `lower ct` traces |

### 6. Milestones

- **M0** (this PR): the design.
- **M1, `expand_message_xmd`** over SHA-256 and SHA-512, against RFC 9380
  appendix K; **`hash_to_ristretto255`** against RFC 9496's vectors.
- **M2, secp256k1 SSWU** with the 3-isogeny, against RFC 9380 appendix J.8.1,
  on both ISAs; constant-time traces in the message.
- **M3, protocol surface:** `hash_point`, `hash_point_raw` (after part b's
  M1), the analyzer, the runtime stand-in and the adapters. Acceptance: the VM
  matches the RFC vectors on both profiles; every existing artifact is
  unchanged.
- **M4, engine:** dlog-unknown atoms and the two rules of §4. Acceptance:
  new examples under `examples/primitives/`, with hand-derived ground truth:
  2HashDH (server key secrecy HOLDS), a misuse trap that writes
  `hash_scalar(x) * G` instead (VIOLATED on the OPRF output), and a CPace-shaped
  exchange with a high-entropy input; 0 false HOLDS and 0 false VIOLATED on
  heldout and corpus.
- **M5, symvm rows**, with WS18 M9 or later.

### 7. Effects on other workstreams

- **WS14.** The two map functions are secret-polymorphic and need no
  `declassify`: the output stays secret when the input is.
- **WS15.** A new atom kind in the group theory; no new theory.
- **WS16.** The SSWU field arithmetic uses the secp256k1 field type when M9
  lands.
- **WS18.** Two intrinsic rows.
- **WS20 20.d.** PAKEs (CPace, OPAQUE) hash passwords to points; 20.d decides
  how guessing interacts with `hash_point`.
- **WS19.** Codes M0240–M0249.

### 8. A side effect worth taking separately

The dlog-unknown representation also fits a protocol's extra declared
generators: `H` would be `d_H * G` with `d_H` known to no one, which is what
"no one knows a discrete-log relation between them" already assumes. That
would let `derived_terms_allowed` go, and with it the "multiple generators"
corpus blocker (closeout §1 item 7). It can change corpus and heldout
verdicts, so it is not part of this design (decision 8).

### 9. Decisions for the owner

Each decision has a recommendation.

1. **Surface.** Recommended: built-ins `hash_point(tag, items..)` with the
   group's standard suite, and `hash_point_raw(dst, m)` for interoperable
   DSTs. Alternative: a declaration `h2c P = <suite>;` as in part a, which
   only pays off once a protocol needs two suites on one group.
2. **Suites.** Recommended: RFC 9496 `hash_to_ristretto255` and
   `secp256k1_XMD:SHA-256_SSWU_RO_`, random-oracle suites only. The
   edwards25519 suite waits for an edwards25519 group profile.
3. **DST.** Recommended: framed calls use the profile's domain, `/h2c/` and
   the tag; `hash_point_raw` takes a verbatim DST and raw bytes.
4. **Engine model.** Recommended: `d * G` with a dlog-unknown atom `d`, one
   base point, no new theory.
5. **Runtime.** Approved with a change (owner, 2026-12-19): the suites live
   only in `lib/lang` (`std/h2c/`) and run on the VM; the AST runtime uses an
   ideal stand-in, as part a's decision 5 does for every WS20 primitive. One
   concrete implementation, and no new crate feature in core. The design had
   recommended `expand_message_xmd` in Rust plus `k256`'s `hash2curve`
   feature.
6. **Generator derivation.** Recommended: unchanged. Moving
   `milkybar/generator/v2` to SSWU would change every secp256k1 artifact
   with an extra generator for no gain in soundness.
7. **Weak inputs.** Recommended: high-entropy assumption printed in the
   bounds line now; 20.d decides guessing.
8. **Extra generators as dlog-unknown atoms (§8).** Recommended: a separate
   PR after M4, under the rule that any heldout verdict change is a STOP for
   owner review.
9. **Diagnostic codes.** Recommended: `M0240–M0249`, inside part a's WS20
   block.

## Weak secrets and PAKEs (WS20 design, part e)

Status: design signed off by the owner on 2026-12-20, all 14 decisions as recommended (decision 14 moot: part b M1 has landed). Nothing below is implemented; implementation is scheduled after WS18 M12. It covers WS20
20.d: low-entropy secrets (passwords, PINs) and an attacker that guesses
them, so that PAKEs (SPAKE2, CPace, later OPAQUE) can be analysed. It builds
on part a's `psk` (#212), part b's `Bytes<N>` (#213), part d's `hash_point`
(#216) and WS15's `Theory` trait (`src/attack/README.md` §2). It proposes no
VM, ISA or gas change. §10 lists the decisions for the owner.

Every reference below is `origin/main` at `e67ea447`.

### 1. Today, measured

- **Every secret is high-entropy.** A `random(..)` draw is an atom the
  attacker can only derive, never guess. There is no way to say that a value
  comes from a small set; `weak`, `password` and `guess` appear nowhere in
  `src/`, and no file under `examples/` is a PAKE.
- **The WS15 table has a placeholder.** Its `weak/1` row reads "offline
  guessing: any weak secret appearing in a verifiable term is derivable",
  `Complete { guessable }`. "Verifiable term" is not defined, and the rule
  is wrong both ways: SPAKE2's `X = x*G + w*M` contains `w` in a term the
  attacker cannot test, and a test can come from a relation among several
  terms, none of which is "verifiable" alone. §4 replaces the row.
- **Parts a and d defer here.** Part a's PSKs are stated in the bounds line
  as uniformly random; part d's `hash_point` inputs are stated as
  high-entropy. Both said 20.d decides guessing.
- **Concrete confirmation cannot hash for the attacker yet.** WS15 M15.3b
  (#211) leaves a candidate that uses an attacker-computed hash unreplayed
  (`UNKNOWN`). An offline dictionary attack is exactly such a computation,
  so §6 adds the missing piece.

### 2. Syntax

```text
protocol Spake2 {
    group G = Ristretto255;
    weak psk pw: Bytes<16> shared A, B;

    role A { let w = hash_scalar("w", pw); }
    role B { let w = hash_scalar("w", pw); }
    // M and N by hash-to-curve: points of unknown discrete log (part d)
    step one {
        A { let M = hash_point("M"); nonce x = random(Scalar); let X = x * G + w * M; }
        A -> B: X;
        B {
            let M = hash_point("M"); let N = hash_point("N");
            nonce y = random(Scalar); let Y = y * G + w * N;
            let K = y * (X - w * M);
            let k = hash("k", X, Y, K, w);
            let cb = hash("cb", k);
        }
        B -> A: Y; B -> A: cb;
        A { let N = hash_point("N"); let K = x * (Y - w * N); let k = hash("k", X, Y, K, w); }
    }
    verify A { assert cb == hash("cb", k); }
    threat { sessions A = 2, B = 2; network active; }
    goal guessing A.pw;
    goal secrecy A.k;
    goal agreement A accepts with B on { X, Y };
}
```

- **`weak psk NAME: Bytes<N> shared R1, R2..;`** is part a's `psk` with the
  `weak` qualifier: drawn from a dictionary the attacker knows and can
  enumerate. It is `secret` in each sharing role, never on a wire, and
  revealed by `corrupt`. Only `Bytes<N>` may be weak (decision 1); a
  protocol that wants a scalar or key derives it (`hash_scalar`, `K.extract`,
  `hash_point`), and anything derived from a weak value is weak-dependent
  (§3.3).
- **`goal guessing R.NAME;`** asks whether the attacker can do better than
  one guess per active session (§3). It is the only goal a weak binding may
  name: `goal secrecy R.pw` is error M0250 with a help line pointing to
  `guessing` (decision 2).
- **No dictionary size.** The language does not state `|D|`; verdicts are
  stated per guess, and the user multiplies (§3.4).

### 3. Semantics

#### 3.1 Attacker model

The weak secret `w` is drawn uniformly from a dictionary `D` the attacker
knows. The attacker can run any number of protocol sessions within the
threat's bounds and then compute offline without limit. Two kinds of attack:

- **Offline.** After some run, the attacker holds values that let it check a
  candidate `g` for `w` with no further interaction. It then tries every
  `g ∈ D` and recovers `w`. This is always a break, whatever `|D|`.
- **Online.** The attacker puts a guess `γ` into a session (plays B with
  `Y = y*G + γ*N`) and learns whether `γ = w` from the honest party's
  response. Every PAKE allows one such guess per active session; it is the
  security bound, not an attack. Testing **two or more** guesses with one
  session is an attack.

#### 3.2 How a guess is tested: static inequivalence

Let `K` be the attacker's knowledge at the end of a run (wires, leaks,
corruptions), as the engine computes it today. Add a fresh public atom `g`,
the candidate. Compare two worlds:

- **real:** `K[w ↦ g] ∪ {g}`: the candidate is right, so every occurrence of
  `w` in observed terms is the attacker's own `g`;
- **fresh:** `K ∪ {g}`: the candidate is wrong, so `g` is independent of
  everything observed.

A **test** is a pair of attacker recipes that evaluate to the same term in
the real world and to different terms in the fresh world. An offline attack
exists if and only if a test exists (static inequivalence of the two frames,
the standard symbolic definition of guessing attacks; ProVerif's
`weaksecret` decides the same property).

The engine decides it by **running one closure over one recipe set in both
worlds** and comparing ranks. Every recipe the attacker can build from
`K ∪ {g}` (the existing closure: spans, one round of products, hash atoms
whose arguments are derivable, theory destructors) is evaluated in both
worlds. In the real world the images can only collapse; a rank drop is a
relation that holds only when the guess is right, and its two sides are the
printed test. Examples:

- `r = hash("resp", pw, n)` observed with `n` public: the recipe
  `hash("resp", g, n)` equals `r` in the real world and is a new atom in the
  fresh one. Test.
- SPAKE2's `X = x*G + w*M`: in the real world `X - g*M = x*G`, a new
  column; in the fresh world `X - g*M = x*G + (w - g)*M`, also one new
  column. Same rank, no test.

#### 3.3 Weak-dependent values

A term whose atom closure contains a weak atom is weak-dependent. Its
secrecy is never better than the guessing bound, so:

- a `secrecy` goal on a weak-dependent target reports `HOLDS` only when the
  guessing check (§3.4) holds for every weak atom it depends on, run whether
  or not the protocol states a `guessing` goal, and the verdict line carries
  "up to online guessing" (decision 5);
- `VIOLATED` on such a target needs a derivation that uses a guessed `w`
  recovered by an offline test, confirmed as §6 says;
- these checks run in the fresh world: deliveries come from the attacker's
  knowledge, which holds `w` only through a guess constant independent of
  it (§4.2). Runs where a guess constant equals `w` are the online bound,
  counted by §4.2, not searched as secrecy or agreement attacks;
- `agreement` is otherwise unchanged: an online guess that wins a session
  is the accepted bound, not an agreement failure. The note says so.

#### 3.4 Verdicts and bounds

`goal guessing R.pw`:

- **VIOLATED** when an offline test is found in some run and confirmed (§6),
  or when one session's deliveries test two distinct guesses (§4.2).
- **HOLDS** only when every explored run has no test in the fresh-vs-real
  comparison, every theory touching a weak-dependent term declared
  completeness for static equivalence (§4.1), and every session's delivery
  space was covered (`DerivState::covered()`). The bounds line then prints:
  `weak: pw uniform in an attacker-known dictionary; offline tests: none
  (static-eq fragment); online: ≤ 1 guess per active session (≤ 2 guess
  constants explored per session); active sessions ≤ n`, with `n` from the
  threat. The user's bound is `n / |D|` per run.
- **UNKNOWN** otherwise, with the reason: a theory without a static-
  equivalence fragment, a budget cut, an uncovered delivery, or a term
  outside the fragment.
- **VACUOUS** when every role sharing `pw` is corrupt, as today.

### 4. Engine changes

#### 4.1 `weak/1` is a driver, not a theory

`weak/1` has no symbols and no equations, so it does not fit the `Theory`
row WS15 gave it. It becomes a **driver** over the existing theories, plus
one trait method (decision 3):

```rust
/// A test separating `real` from `fresh`, or why none exists. `No` is sound
/// only inside the theory's declared static-equivalence fragment.
fn distinguish(&self, real: &Knowledge<F>, fresh: &Knowledge<F>, w: &WorkBudget)
    -> Answer<GuessTest> { Answer::Unknown(Reason::NoStaticEq) }
```

The default is `Unknown`, so a theory nobody has reviewed for guessing
contributes attacks only. Implementations:

| Theory | Test | Fragment (`Complete { .. }`) |
|---|---|---|
| `hash.free/1` | a computable hash atom coincides with an observed one | `static-eq-subterm`: locality (WS15 §3.1) bounds the recipes to subterms of `K[w ↦ g]` |
| `group.<curve>/1` | rank drop of the point and scalar spaces over the same recipes | `static-eq-affine-deg2`: today's fragment; the product-closure cap (`MAX_PRODUCT_SINGLES`) hit means `Unknown` |
| `aead/1`, `mac/1`, `kdf/1` (part a) | `adec` with a guessed key rewrites only in the real world; a MAC or KDF output is a free atom | `static-eq-subterm` |
| `sig/<scheme>/1` | `verify` under a guess-derived key succeeds only in the real world | with the scheme's strength rule (WS15 decision 6) |
| `kem/<scheme>/1` | none from `decaps` (implicit rejection never fails); the key is a free atom | `static-eq-subterm` with the rejection rule, else `BestEffort` |
| `xor/1`, `pairing/1`, `bytes/1` over a structured atom | not reviewed | `BestEffort` |

Combination follows WS15 §2.3: purify, run `distinguish` per theory on its
pure part with alien constants shared, and report `No` only when every
participant answered `No` inside a declared fragment.

**Degree and dlog-unknown atoms** (decision 6). Part d counts a hashed
point's atom `d` toward the affine-degree-2 limit, so SPAKE2's `x*w*N` is
degree 3 and out of fragment. `d` never enters scalar knowledge (part d §4),
so a monomial containing it can only label a point column, as a base point
does. This design counts degree over learnable scalar atoms only: `x*w*N` is
degree 2 on base `N`. Without that change SPAKE2 and CPace stay `UNKNOWN`.

#### 4.2 Runs with guesses in them

The delivery menu and the derivation search gain **guess constants**: up to
`MAX_GUESSES_PER_SESSION = 2` fresh public atoms `γ` per session the attacker
may build deliveries from (decision 4). For each explored run:

1. **Offline.** Run §3.2 with every `γ` independent of `w`. A test is an
   offline attack. This covers the passive attacker (no deliveries), an
   attacker that replays, and active-then-offline attacks such as the broken
   SPAKE2 of §7.
2. **Online count.** For each session `s` and each of its guess constants,
   substitute `γ := w` and rerun §3.2. A collapse is that session's online
   guess. Two distinct constants of one session that both collapse are a
   VIOLATED ("one session tests two guesses").

The search space grows by the guess constants only; budgets are WS15's
(`MAX_ATTACK_WORK` shared, every cut is `UNKNOWN`). A new constant
`MAX_GUESS_CHECKS = 256` bounds the §3.2 comparisons per goal.

#### 4.3 What changes in the code

- `attack/weak.rs`: the driver, the guess substitution `K[w ↦ g]` over the
  node store, and the online count.
- `Theory::distinguish` on the trait (WS15 M15.2) with the group and free-
  hash implementations; the others with WS15 M15.8–M15.9.
- `sim.rs`: guess constants in the menu; `goals.rs`: the `guessing` goal and
  the weak-dependent gate on `secrecy`.
- symvm (WS18): nothing new. A weak PSK is a PSK atom labelled weak in the
  summary's initial state; the driver reads `RunData`, which both engines
  produce.

### 5. Language, generated code and VM

- **Checker.** M0250 (`secrecy` on a weak binding), M0251 (`weak` on a
  non-`Bytes<N>` type), M0252 (a weak value sent raw: today's "secret sent"
  error, with the weak wording). A weak value compared with `==` against a
  received value is allowed; it is the protocol's own test, and the engine
  sees it.
- **Generated code.** A weak PSK is part a's PSK. The manifest's `psks[]`
  entry gains `weak: true` and `source: "input"`: the application supplies
  the password, and the host never draws it at random outside tests.
- **WS14.** A weak PSK is `secret`; `hash_scalar` and `hash_point` over it
  are already constant-time (part d §3).
- **No password stretching.** A real deployment runs a memory-hard KDF
  (Argon2, scrypt) over the password. It costs nothing in the symbolic model
  (a free function) and would dominate gas on the VM, so it is not modelled
  or generated; the bounds line says "no stretching modelled" (decision 8).
- **VM.** No change to milkybar-vm, the ISA or the gas schedule.

### 6. Confirmation

An offline VIOLATED is confirmed by running it:

1. The host draws `pw` from a fixed test dictionary `D_test` of 16 entries
   (`hash("milkybar/dict/v1", i)` truncated to `Bytes<N>`), at two seeds.
2. The run is replayed as today (`--confirm-vm` on the VM).
3. The attacker evaluates the test's two recipes for every candidate in
   `D_test` on the observed values. Exactly one candidate must pass, and it
   must equal `pw`, at both seeds.
4. For a `secrecy` VIOLATED, the target is then derived with that candidate
   and compared with the honest value.

Step 3 needs the attacker to compute hashes and group operations
concretely. For core-profile operations (`hash`, `hash_scalar`, group
arithmetic) the oracle (WS18 M5) computes the same bytes as the VM. For a
part-a or part-d primitive, whose AST-runtime stand-in has different bytes,
the recipe is evaluated by an **attacker program**: the recipe lowered to a
`lib/lang` function over the same `std/` modules, run on the VM outside the
protocol's entries (decision 7). Until that exists, an offline test through
such a primitive is `UNKNOWN` with "offline test found in the ideal model;
not confirmed on the real scheme".

Online guesses are never confirmed as attacks; they are the bound.

### 7. Examples and expected verdicts

New files under `examples/primitives/pake/`, with hand-derived ground truth
and ProVerif `weaksecret` cross-check rows (§9).

| File | Shape | Goal | Expected |
|---|---|---|---|
| `challenge_hash_broken.mb` | B sends nonce `n`; A answers `r = hash("resp", pw, n)` | `guessing A.pw` | VIOLATED, passive offline: `hash("resp", g, n) == r` |
| | | `secrecy A.k`, `k = hash("k", pw, n)` | VIOLATED via the guessed `pw` |
| `spake2.mb` | §2, `M`, `N` by `hash_point` | `guessing A.pw` | HOLDS, ≤ 1 guess per active session |
| | | `secrecy A.k` | HOLDS, up to online guessing |
| | | `agreement A accepts with B on {X, Y}` | HOLDS |
| `spake2_known_dlog_broken.mb` | §2 with `M = hash_scalar("M") * G`, `N = hash_scalar("N") * G` | `guessing A.pw` | VIOLATED, active then offline: play A with `X = x'*G` (no guess in it); B answers `Y` and `cb`; for each `g` compute `K_g = (x' - g*m)*(Y - g*n*G)` and check `cb` |
| `cpace.mb` | `P = hash_point("cpace", pw, sid)`; `Ya = a*P`, `Yb = b*P`; `K = a*Yb`; `isk = hash("isk", sid, Ya, Yb, K)` | `guessing A.pw`, `secrecy A.isk` | HOLDS, HOLDS up to online guessing |
| `spake2_leaked_x.mb` | `spake2.mb` with `leak A.x` | `guessing A.pw` | VIOLATED: `X - x*G == g*M` |

`spake2.mb` and `cpace.mb` need decision 6; without it they are `UNKNOWN`,
which is honest but leaves the good PAKEs undecided.

OPAQUE comes later (M6): it needs part d's 2HashDH, part a's AEAD envelope
and a server-side record. Expected then: `guessing Client.pw` HOLDS with no
corruption, and VIOLATED under `corrupt Server` (the record allows an offline
search after compromise, which is inherent to every augmented PAKE).
Precomputation resistance is a different property and is `UNSUPPORTED`.

### 8. Soundness

| # | Risk | What closes it |
|---|---|---|
| 1 | A test the engine misses (false HOLDS) | `No` only inside each theory's reviewed static-eq fragment; one recipe set in both worlds; a property test evaluates random small frames concretely and checks that every concrete relation that holds only for the right guess is found |
| 2 | A test reported that does not exist (false VIOLATED) | every offline VIOLATED replays with `D_test` at two seeds and needs a unique passing candidate; recipes through stand-ins need the attacker program, else `UNKNOWN` |
| 3 | An online guess counted as offline | guess constants are independent of `w` in step 1 of §4.2; only `γ := w` substitutions count as online |
| 4 | A session that tests three guesses but not two | the claim is bounded and printed (`≤ 2 guess constants explored per session`) |
| 5 | A weak PSK treated as high-entropy before the engine lands | M1 makes every goal whose terms reach a weak atom `UNKNOWN` ("weak secrets are not modelled yet") |
| 6 | The dlog-unknown degree rule (decision 6) is unsound | `d` is excluded from scalar knowledge by kind (part d §5 risk 2); a unit test that no closure step multiplies by `d` |
| 7 | Stretching, password reuse, two users with one password | not expressible; each weak PSK is an independent uniform atom; the bounds line states it |
| 8 | XOR, pairings, structured byte slices | `BestEffort`: attacks only |

### 9. Milestones

Each is one small PR with tests. They come after WS15 M15.3b and M15.4, and
the PAKE examples after part d's M4.

- **M0** (this PR): the design.
- **M1, syntax and fail-closed gate:** `weak psk`, `goal guessing`,
  M0250–M0252, the manifest flag; every goal reaching a weak atom is
  `UNKNOWN`. Acceptance: all example files unchanged in check, run, attack
  and artifacts; a fixture per diagnostic.
- **M2, passive guessing:** `Theory::distinguish` for `group` and
  `hash.free/1`, the driver over honest runs and leaks, the property test of
  §8 item 1. Acceptance: `challenge_hash_broken.mb` and
  `spake2_leaked_x.mb` VIOLATED (confirmed in the oracle), and a passive-only
  SPAKE2 HOLDS.
- **M3, active guessing:** guess constants, the online count, the
  weak-dependent `secrecy` gate, decision 6. Acceptance: the table of §7
  except OPAQUE; 0 false HOLDS and 0 false VIOLATED on heldout and corpus
  (neither has a weak secret, so no verdict may move).
- **M4, cross-check:** ProVerif `weaksecret` rows for the §7 files in
  `scripts/crosscheck.sh`; a Milkybar HOLDS against a ProVerif attack is a
  P0, as today.
- **M5, part a primitives:** `distinguish` for `aead`, `mac`, `kdf`, `sig`,
  `kem`; the attacker program for confirmation; an AEAD-envelope PAKE trap.
- **M6, OPAQUE:** server-side record syntax (decision 8) and the OPAQUE
  example.

### 10. Decisions for the owner

Each decision has a recommendation.

1. **Surface.** Recommended: a `weak` qualifier on part a's `psk`, on
   `Bytes<N>` only; derived scalars and points are weak-dependent.
   Alternative: a `Password` type, which reads well but needs conversions to
   every type a PAKE derives from it.
2. **Goal.** Recommended: `goal guessing R.pw`, meaning no offline test and
   at most one guess per active session; `secrecy` on a weak binding is an
   error. Alternative: reuse `secrecy` with a weak meaning, which hides that
   the verdict is a bound.
3. **Definition and procedure.** Recommended: offline guessing is static
   inequivalence of `K[w ↦ g] ∪ {g}` and `K ∪ {g}`, decided by one closure
   over one recipe set in both worlds; `weak/1` becomes a driver plus
   `Theory::distinguish` (default `Unknown`), replacing WS15's `weak/1` row
   and its `Complete { guessable }`.
4. **Online bound.** Recommended: up to 2 guess constants per session; two
   collapsing constants in one session is VIOLATED; HOLDS prints "≤ 1 guess
   per active session (≤ 2 guess constants explored)".
5. **Secrecy of weak-dependent values.** Recommended: HOLDS only when the
   guessing check holds, with "up to online guessing" on the verdict line and
   the bound in the bounds line; no new verdict (as WS15 decision 9).
   Alternative: always `UNKNOWN`, which leaves every PAKE key undecided.
6. **Degree over learnable atoms.** Recommended: dlog-unknown atoms (part d)
   do not count toward the affine-degree-2 limit, amending part d §4. Needed
   for SPAKE2 and CPace to reach HOLDS. Alternative: keep part d's count;
   those files stay `UNKNOWN`.
7. **Confirmation.** Recommended: a 16-entry test dictionary at two seeds
   with a unique passing candidate; core-profile recipes in the oracle, and
   an attacker program on the VM for part-a/d primitives (M5), `UNKNOWN`
   until then.
8. **Augmented PAKEs and stretching.** Recommended: defer the server record
   to M6; do not model memory-hard stretching (stated in the bounds line);
   precomputation resistance `UNSUPPORTED`.
9. **Examples.** Recommended: `examples/primitives/pake/` with its own
   expectations, beside part a's `examples/primitives/`; corpus and heldout
   untouched.
10. **Diagnostic codes.** Recommended: `M0250–M0259`, inside part a's WS20
    block.

## XOR and byte strings (WS20 design, 20.b)

The command `compile` in this design is
[retired](../../docs/single-language/10-release.md#retired-commands).

Status: design signed off by the owner on 2026-12-20, all 14 decisions as recommended (decision 14 moot: part b M1 has landed). Nothing below is implemented; implementation is scheduled after WS18 M12. It covers WS20
20.b: an XOR operator on byte strings, the attacker theory `xor/1` over GF(2)
that WS15 tabled (`src/attack/README.md` §2.2, §2.4, decision 4, milestone
M15.10), and the generated code that runs it on the VM. It builds on part b's
`Bytes<N>` (#213), which left XOR out ("no XOR (20.b)"), and on WS15's `Theory`
trait. It proposes no VM, ISA or gas change. §12 lists the decisions for the
owner.

**Naming.** The heading "part b" above belongs to the `Bytes<N>` and state
design, which took WS20's second design slot. This section is the plan's item
20.b and is called that below (decision 13).

Every reference below is `origin/main` at `090e94f4`.

### 1. Today, measured

- **The language has no XOR.** `BinaryOp` (`ast.rs:195`) is `+ - * == !=`,
  and the protocol lexer has no `^` token. Of the 152 `.mb` files under
  `examples/`, none uses XOR: the `^` that appears in four corpus files is in
  comments (`4^4 = 256 configurations`), and the rest are `lib/lang`
  programs.
- **The XOR-shaped examples are scalar.** Heldout `q08_xor_like.mb` (one pad
  masks two messages, VIOLATED) and corpus `blind_otp_secure.mb` (a one-time
  pad, HOLDS ×2) both use `+` over `Scalar`. So no heldout or corpus verdict
  can depend on this design.
- **`Bytes` is 32 bytes**, and `Bytes<N>` is signed off (part b) but not
  implemented. In the engine a byte string is one opaque atom:
  `Sym::Bytes(usize)` (`attack/algebra.rs:171`), known or not as a whole
  (`Know.bytes`, `know.rs:28`).
- **The GF(2) plumbing is half there.** WS15 M15.1 landed `Coeff`
  (`group/field.rs:278`), and `linalg_tests.rs:1445` proves `Echelon`,
  `Poly` and `Space` instantiate over a test-local `F2(bool)`. `Know` still
  has one scalar space and one point space; the `Theory` trait
  (`attack/theory.rs:55`) is `Theory<F: Field>` with `GroupTheory` its only
  implementation. M15.8 (#257) and M15.9 (#262), both open, add the
  symmetric, signature and KEM theories as interned atoms with `Know` rules.
- **M15.10 is half done.** #265 (open) adds the advisory Tamarin job and
  records the XOR half as blocked on this design.
- **The implementation tier already has XOR.** `lib/lang`'s `^`
  (`BinOp::BitXor`) works on unsigned integers and lowers to the VM's `XOR`
  (opcode `0x18`, `G_VERYLOW`, `milkybar-lower/src/emit.rs:1670`). A
  `[u8; N]` is `N` words, one byte each (`crates/milkybar-lower/README.md`).
- **The delivery menu** (`attack/sim.rs:16`) offers `Honest`, `Replay`,
  `Chosen`, `Offset` (`+1 / +G`), `Identity` (zero) and `Derived` per slot.
  Nothing in it flips bits.

### 2. Syntax and typing

```text
protocol OtpOnce {
    role A {
        secret x: Bytes<16> = random(Bytes<16>);
        nonce r: Bytes<16> = random(Bytes<16>);
    }
    role B { }
    step one {
        A { let c = x ^ r; }
        A -> B: c;
    }
    goal secrecy A.x;
    goal secrecy A.r;
}
```

- **`a ^ b`** is defined on `Bytes<N> × Bytes<N> → Bytes<N>`, for equal `N`
  only (decision 1). `Bytes` is `Bytes<32>`, so XOR works on today's byte
  strings before part b's widths land (decision 14).
- **No other type has XOR** (decision 2): not `Scalar` (it has `+`),
  `Point`, `Bool`, `Str`, `Counter`, nor part a's typed values (`E.Key`,
  `S.Sig`, `Q.Ct` ...). There is no implicit conversion. A key built from XOR
  goes through a KDF (`K.extract(salt, a ^ b)`), and a counter enters as
  `be_bytes(seq)` (part b §3.1).
- **Precedence.** `^` is left-associative, binds tighter than `==` and `!=`,
  and has the precedence of `++`; mixing `^` and `++` without parentheses is
  error M0261, since `a ^ b ++ c` reads both ways.
- **Labels.** The result's label is the existing inference: secret when any
  operand is.
- **Discipline.** A secret or `nonce` binding `p` that is XORed into two sent
  values, each with a different non-public summand, is the two-time pad:
  discipline error M0262, like nonce reuse, so `check`, `run` and `compile`
  refuse it and `attack` still runs (decision 6). `x ^ x` with one binding on
  both sides is warning M0263 ("is all zero bytes"). An operand of the wrong
  type or width is M0260.
- **No new literal.** An all-zero string is part b's hex literal.

**Semantics.** Byte-wise XOR in the AST runtime. A `Bytes<N>` is `N` raw bytes
on the wire and is framed with its length as a `hash` item (part b §2.1), so
XOR changes neither.

### 3. Attacker theory `xor/1`

#### 3.1 Equations

One theory instance per width `N`, with sort `Bytes<N>`, the binary symbol
`⊕` and the constant `0_N`:

```text
(x ⊕ y) ⊕ z = x ⊕ (y ⊕ z)      x ⊕ y = y ⊕ x      x ⊕ 0 = x      x ⊕ x = 0
```

This is ACUN (associativity, commutativity, unit, nilpotence), the standard
symbolic XOR. Widths never mix: XOR of a `Bytes<16>` and a `Bytes<32>` cannot
be written, and the attacker's own XORs are per width too, since every wire
slot has a fixed width.

#### 3.2 Normal form

A `Bytes<N>` term normalises to a pair `(c, S)`:

- `c` is `N` concrete bytes, the XOR of every public constant in the term
  (byte and hex literals, `be_bytes` of a counter the run fixes). Constants
  fold by value, not as free symbols, because their bytes are public and
  fixed: `0x01 ^ 0x03` is `0x02`. As free constants the two sides would
  compare unequal, and an acceptance check the attacker can pass with `0x02`
  would look impassable, which hides runs (decision 5).
- `S` is a set of atoms, the GF(2) support: the summands that occur an odd
  number of times. An atom is any `Bytes<N>` term whose head is not `⊕`: a
  draw, a free-hash output, a part-a constructor output (`M.mac`,
  `K.expand`, a decrypted plaintext), a `psk`, an attacker-chosen value, a
  counter encoding the run does not fix, and a part-b `slice` or `++` node.

`Sym::Bytes(atom)` becomes the special case `(0, {atom})`, so every existing
byte-string path is unchanged for protocols without `^`.

**Interning by normal form** (fail-closed rule 1, §6). Every atom whose
arguments include a `Bytes<N>` term is interned by the normal form of those
arguments. Otherwise `hash("t", a ^ b)` and `hash("t", b ^ a)` would be two
atoms, the attacker who knows one could not derive the other, and that is a
false HOLDS.

#### 3.3 Deduction

Per width `N`, the attacker's knowledge is one `Echelon<F2>` whose columns are
the atoms of sort `Bytes<N>` in the goal's term set and whose rows are the
supports `S` of the terms it knows, plus a unit row for every atom it knows
outright: its own choices, and atoms another theory derives (a hash whose
arguments it knows). A target `t` is derivable iff `S_t` is in the row
space; `c` is public and never matters. The combination that reduces `S_t`
is the recipe the report prints, for example `m2 = c1 ^ c2 ^ m1`.

An atom whose unit vector enters the span (the attacker learns `k` from
`c ^ k` and `c`) is published to the other theories, which rerun: the
fixpoint of WS15 §2.3, bounded by `MAX_THEORY_ROUNDS`. The knowledge is timed
like every other atom: a row joins at the first slot at which the closure
knows its term (WS15 M15.3a).

Passive deduction in this theory is Gaussian elimination, which is the
classical result (Comon-Lundh and Shmatikov, LICS 2003; Chevalier, Küsters,
Rusinowitch and Turuani, LICS 2003). Elimination costs `O(rows · cols²)` bit
operations; `MAX_XOR_ROWS` = 2,048 (WS15 §3.3) caps the rows per width, and
the cells count against `MAX_KNOW_CELLS` and `MAX_ATTACK_WORK` like every
other space.

#### 3.4 Active attacker

- **Menu.** In a protocol that uses `^`, a `Bytes<N>` slot also offers
  `Offset` as the honest value `^ 0x00..01` (label `TAMPERED (^1)`), and
  `Identity` as the all-zero string. `Chosen` is a fresh attacker atom, a
  known column. In a protocol without `^`, the menu and its labels are
  byte-identical to today (decision 7).
- **Solving.** An acceptance condition of sort `Bytes<N>` with marker atoms
  `μ` normalises to a GF(2)-affine equation `Σ μ_i ⊕ S = c`. A solution must
  be computable at the delivery slot, so each `μ_i` ranges over the timed
  span `K_t`: write `μ_i = K_t · λ_i` and solve for the bits `λ` by one more
  elimination. A marker under a hash or another constructor is refused by the
  existing linearity guard (`algebra.rs:294 marker_linear_poly`): inverting a
  hash is not an attacker capability, and such a condition makes the goal
  `UNKNOWN` if it is the one that decides it.
- **Why linear is enough here.** Insecurity with XOR for a bounded number of
  sessions is NP-complete in general (the LICS 2003 papers above). The hard
  part is solving constraints whose unknowns sit under constructors and
  inside XORs at once. Here every run is concrete except its markers, and
  the markers enter only at XOR level, so each condition is linear. This
  is the shape Küsters and Truderung call ⊕-linear (CCS 2008), and it covers
  the protocols the WS20 list needs: pads, masks, IV-xor-counter nonces and
  key combiners.

#### 3.5 Completeness

`xor/1` declares `Complete { linear-f2 }` for a goal when all of the
following hold for the goal's term set; otherwise it is `BestEffort` and can
only find attacks:

1. every atom in an XOR support is opaque (a draw, a free-hash output, a
   part-a constructor output, a `psk`, an attacker atom or a public
   constant), or is a `slice`, `++` or counter encoding that items 2 and 5
   allow;
2. **block level** (decision 3): no `slice` is taken of an XOR term, and every
   `slice` or `++` node in an XOR support has only public atoms in it. This
   is part b's soundness row 2: `slice(a ^ b, 0, 16)` is
   `slice(a, 0, 16) ^ slice(b, 0, 16)`, an equation crossing `bytes/1` and
   `xor/1` that purification cannot see;
3. no group-sorted term reaches an XOR node (WS15 decision 4). By typing
   none can: `Scalar` and `Point` have no conversion to `Bytes<N>` except
   `hash`, whose output is opaque. The engine asserts it anyway, so a future
   encoding function makes the goal `BestEffort` instead of silently complete.
   Decision 4 asks the owner to confirm that `m ^ hash("k", r*Y)` counts as
   opaque;
4. no weak atom (part e) is in a support: part e's `distinguish` is
   `BestEffort` for `xor/1`;
5. at most one counter encoding the run does not fix per XOR, and its result
   reaches only equality positions (a `hash` or `enc` item, a nonce, `==`).
   XOR with a fixed value is a bijection, so part b's interval abstraction
   stays complete there; `be_bytes(c1) ^ be_bytes(c2) == K` is not an
   equality between counters, and its solutions need not lie at an
   interval's representative;
6. no budget was cut (`MAX_XOR_ROWS`, `MAX_THEORY_ROUNDS`) and the marker
   linearity guard held.

**Why `No` is sound inside.** Opaque atoms are independent uniform strings
(the random-oracle assumption WS15 already states). If `S_t` is outside the
span, some atom in `S_t` has a component no known equation removes, so `t` is
masked by a uniform string. Combination with the other theories follows WS15
§2.3: XOR shares no sort with the group theory and meets the free-hash and
part-a theories only through atoms interned by normal form, which is the
disjoint case of the combination results for intruder theories (Chevalier and
Rusinowitch, ICALP 2005). WS15 §2.3 excluded AC theories because they can
share structure across a polynomial sort; rules 2 and 3 above are what keep
XOR from doing so.

#### 3.6 What other tools do, and the limits this design shares

- **ProVerif** has no associative-commutative equations, so XOR is not
  expressible (WS15 §7.3 leaves it out). Küsters and Truderung (CCS 2008)
  reduce ⊕-linear protocols to the XOR-free case for ProVerif, but that is a
  separate tool, not the pinned ProVerif 2.05. The ProVerif translator skips
  an XOR protocol with the recorded reason `xor` (decision 10).
- **Tamarin** has a built-in `xor` (Dreier, Hirschi, Radomirović and Sasse,
  CSF 2018), with AC unification and the finite-variant property, and proves
  unbounded sessions. It is often slow, may not terminate, and frequently
  needs hand-written sources lemmas. Its XOR is untyped: it will XOR values of
  different lengths, which no fixed-width wire slot allows. A Tamarin model
  is `faithful` (in #265's classes) only when every XOR in it has one width;
  otherwise it is `superset`, so a Tamarin attack against a Milkybar HOLDS is
  read before it is called a bug.
- **Shared by all symbolic tools, and by this design:** XOR is block-level
  over opaque atoms; there is no AND, OR, rotation or carry, so ARX cipher
  internals are not modelled; there are no lengths; a bit flip is XOR with a
  public constant. The bounds line says
  `xor: block-level GF(2) over opaque atoms`.

### 4. Engine changes

- **`attack/xor.rs`:** `F2` moves out of `linalg_tests.rs` (the tests keep
  using it); the normal form `(c, S)`; `XorTheory`, which implements
  `Theory<F>` for every group field `F`, because its space is `Echelon<F2>`
  whatever the group; deduction, recipes and the fragment test of §3.5.
- **`algebra.rs`:** a `Bytes<N>` symbol carries `(c, S)`; a singleton support
  with `c = 0` is today's atom. Atom interning keys `Bytes<N>` arguments by
  normal form.
- **`know.rs`:** one `Space<F2>` per width, as a map from width to space
  (decision 8). This is WS15 §2.4 item 3's per-`(TheoryId, Sort)` map with
  one theory in it; it becomes the general map when a second theory needs a
  space (pairings). Budgets are shared, so total work cannot rise.
- **`eval.rs`:** `^` evaluates both the symbol and the concrete bytes. The
  marker solve of §3.4 sits beside the scalar one.
- **`sim.rs`:** the gated `Offset` and `Identity` entries of §3.4.
- **`budget.rs`:** `MAX_XOR_ROWS`, printed in the bounds line.
- **symvm (WS18):** the generated helper of §5 is an intrinsic row with a
  pinned code hash and the per-call dynamic check of WS18 §4.4 (the bytes out
  must equal the XOR of the bytes in). Until the row exists, a summary that
  reaches the helper makes its goals `UNKNOWN` ("xor with unknown
  structure").

### 5. Generated code and VM replay

- `Bytes<N>` is `[u8; N]` (part b §2.2). `a ^ b` becomes a call to a bundle
  helper emitted once per width used, `fn mb_xor_N(a: [u8; N], b: [u8; N])
  -> [u8; N]`, a loop of `out[i] = a[i] ^ b[i]` with `lib/lang`'s `^` on
  `u8`, which lowers to the VM's `XOR` (decision 9). The cost is linear in
  `N`; M3 measures it.
- **No VM, ISA or gas change.** `XOR` on words exists, and the loop index is
  public.
- **WS14.** `^` is not a sink: secret operands give a secret result, with no
  branch and no secret index, so `lower ct` passes on it.
- **Replay.** XOR has the same bytes in the AST runtime, the oracle (WS18
  M5) and the VM. No ideal stand-in is involved, so a VIOLATED whose trace uses
  only XOR, hashes and the group replays under `--confirm-vm` as a group
  attack does today. A trace through a part-a primitive still follows part a
  decision 6.
- **Manifest.** No new field.

### 6. Fail-closed rules

1. **Normalise before interning.** An atom with a `Bytes<N>` argument is
   keyed by that argument's normal form; a unit test hashes `a ^ b` and
   `b ^ a ^ c ^ c` and requires one atom.
2. **Outside the fragment, attacks only.** Any condition of §3.5 that fails
   makes `xor/1` `BestEffort` for the goal, and the note names the
   condition.
3. **Unknown structure is `UNKNOWN`.** An XOR node the engine cannot
   normalise (an operand from a theory with no `Bytes<N>` normal form, an
   unlifted helper in a symvm summary, a width mismatch that reaches the
   engine) makes every goal it reaches `UNKNOWN` with "xor with unknown
   structure". It is never treated as a fresh atom: a fresh atom is
   underivable, which is exactly a false HOLDS.
4. **Symbol and value must agree.** Every XOR node is a `Dual`. If two XOR
   terms in a goal's set have equal bytes and different normal forms, or the
   reverse, the goal is `UNKNOWN` ("xor model disagrees with concrete
   values"). This catches a normalisation bug, and a low-entropy relation the
   model does not have.
5. **Budgets are `UNKNOWN`**, never a verdict, and printed.
6. **The marker guard stays.** A marker under a hash inside an XOR is
   refused, as today.
7. **No silent change.** The menu entries of §3.4 exist only in protocols
   that use `^`.
8. **VIOLATED replays** (§5); a candidate that does not reproduce is not
   reported as VIOLATED.
9. **The checker refuses, never coerces:** a width or type mismatch is an
   error (M0260).

### 7. Soundness

| # | Risk | What closes it |
|---|---|---|
| 1 | Two equal XOR terms interned as two atoms (false HOLDS) | rule 1; generator shape 5 (§8) |
| 2 | A slice of an XOR, or an XOR of overlapping slices of one secret, leaks bytes the block-level span does not see | §3.5 item 2, `BestEffort`; generator shape 7 |
| 3 | Public constants treated as free symbols, so a passable check looks impassable | constants fold by value (§3.2) |
| 4 | An XOR with structure the engine does not model is treated as opaque | rule 3 |
| 5 | XOR combined with group algebra loses an inference (WS15 decision 4) | typing, plus the assertion of §3.5 item 3 |
| 6 | Attacker-chosen counters in an XOR escape the interval abstraction | §3.5 item 5 |
| 7 | A weak secret under XOR is treated as high-entropy | §3.5 item 4; part e §8 row 8 |
| 8 | The bit-flip menu changes verdicts of existing files | rule 7; byte-identical acceptance on every example |
| 9 | Normal form and concrete value drift apart | rule 4, plus the AST-runtime vs VM differential in M3 |
| 10 | A Tamarin attack that needs untyped XOR is read as a Milkybar false HOLDS | the `faithful`/`superset` split of §3.6 |

### 8. False-HOLDS generator shapes

New shapes for `tests/false_holds_gen.rs`. Each target is derivable by
construction, so HOLDS is always wrong:

| # | Shape | Why the target is derivable |
|---|---|---|
| 1 | Two-time pad: `c1 = m1 ^ p`, `c2 = m2 ^ p`, `m1` revealed | `m2 = c1 ^ c2 ^ m1` (the XOR twin of heldout `q08`) |
| 2 | Random GF(2) system: secrets `x_1..x_k`; sent `w_i` are random 0/1 combinations, with the target a sum of some `w_i`; noise hash atoms | the target is in the span of the sent `w_i` |
| 3 | Reflection oracle: B receives `c` and returns `c ^ k` | `k = r ^ c` for any `c` the attacker sends |
| 4 | Malleability: B accepts `c ^ k` with no integrity check; agreement on the plaintext | `TAMPERED (^1)` makes B accept `m ^ 0x..01` |
| 5 | Cancellation under a hash: `hash("t", a ^ b)` sent, the target `hash("t", b ^ c ^ a ^ c)` | the two are one atom (§3.2) |
| 6 | Self-cancel: `k ^ m ^ k` sent | equals `m` |
| 7 | Slice gap: `slice(x ^ y, 0, 16)` and `slice(y, 0, 16)` sent | `slice(x, 0, 16)` is their XOR; out of fragment, so the expected answer is VIOLATED or UNKNOWN |
| 8 | Hashed DH pad leaked: `c = m ^ hash("k", r*Y)` with `r` leaked | the attacker computes `r*Y` and the pad |

Shapes 1, 2, 5 and 6 land with M2, shapes 3 and 4 with M4, shape 7 with part
b's slices, and shape 8 with M5.

### 9. Examples, heldout and corpus

**Heldout and corpus are untouched.** No file in either uses XOR, and the menu
change is gated (rule 7), so no verdict may move. Each milestone's acceptance
includes byte-identical `check`, `run`, `attack` and artifacts on every
protocol file under `examples/`, plus `scripts/check-heldout.sh` and
`scripts/check-corpus.sh --soundness-only` unchanged.

New files under `examples/primitives/xor/` with their own `expected.txt`
(decision 11), with hand-derived ground truth:

| File | Shape | Goal | Expected |
|---|---|---|---|
| `otp_once.mb` | §2, the twin of corpus `blind_otp_secure` | `secrecy A.x`, `secrecy A.r` | HOLDS, HOLDS |
| `otp_pad_reuse.mb` | the twin of heldout `q08` | `secrecy A.m2` | VIOLATED, replayed on the VM |
| `xor_oracle.mb` | B returns `c ^ k` | `secrecy B.k` | VIOLATED (`Chosen`) |
| `xor_malleable.mb` | B decrypts `c ^ k` and checks only a public header | `agreement B accepts with A on { m }` | VIOLATED (`TAMPERED (^1)`) |
| `xor_mac_ok.mb` | `xor_malleable.mb` plus `M.mac(km, c)` checked | the same goal | HOLDS (needs part a M4) |
| `hashed_elgamal.mb` | `R = r*G`, `c = m ^ hash("k", r*Y)` | `secrecy A.m` | HOLDS with decision 4, else UNKNOWN |
| `xor_cancel_hash.mb` | shape 5 | `secrecy A.t` | VIOLATED |
| `xor_slice_gap.mb` | shape 7 | `secrecy A.x` | UNKNOWN, fragment note (needs part b M1) |

Cross-check: Tamarin rows in `examples/crosscheck/manifest-tamarin.tsv` once
#265 lands; ProVerif rows are skipped with reason `xor`.

### 10. Milestones

Each is one small PR with tests.

- **M0** (this PR): the design.
- **M1, syntax and fail-closed gate:** `^`, the typing rules, M0260–M0263,
  AST-runtime evaluation; `compile` refuses `^` until M3; `attack` reports
  every goal whose terms reach an XOR as `UNKNOWN` ("xor is not modelled
  yet"). Acceptance: every example file unchanged; a fixture per
  diagnostic.
- **M2, passive `xor/1`:** `F2` promoted, `attack/xor.rs`, the normal form and
  interning, the per-width spaces, deduction and recipes, §3.5's fragment,
  rule 4, generator shapes 1, 2, 5 and 6. Acceptance: `otp_once` HOLDS ×2,
  `otp_pad_reuse` and `xor_cancel_hash` VIOLATED confirmed in the runtime;
  0 false HOLDS at the generator's fixed seed; the WS15 performance budget.
  This is the XOR half of WS15 M15.10.
- **M3, generated code and VM:** the per-width helper, lowering, `lower ct`,
  an AST-runtime vs VM byte differential. Acceptance: `otp_pad_reuse`
  replays with `--confirm-vm`; the helper's gas per width recorded.
- **M4, active:** the gated menu entries and the GF(2) marker solve.
  Acceptance: `xor_oracle` and `xor_malleable` VIOLATED replayed on the VM;
  shapes 3 and 4.
- **M5, combinations:** decision 4 (`hashed_elgamal`), part a's nonce rule
  accepting `iv ^ (0x00000000 ++ be_bytes(seq))` with a fixed `iv` as a unique
  nonce (§3.5 items 2 and 5: the concat has only public atoms), and
  `xor_mac_ok`; shape 8.
- **M6, cross-check and symvm:** Tamarin rows, ProVerif skip reasons, the
  symvm intrinsic row (with WS18).
- **Later:** a byte-level `bytes`-and-`xor` theory if decision 3's
  alternative is wanted.

M1 to M4 need only `Bytes` (32 bytes); other widths arrive with part b's M1
(decision 14).

### 11. Effects on other workstreams

- **WS14.** `^` is not a sink; the helper passes `lower ct`.
- **WS15.** This is the XOR half of M15.10. Its §2.2 row stands; §2.4's
  item 3 lands as a per-width map (decision 8); decision 4 is read as §3.5
  item 3 says (decision 4 here). The M15.10 row's notes are updated when M2
  lands; #265 edits that row now, so this PR leaves it alone.
- **WS18.** One intrinsic row per helper; no manifest change.
- **WS19.** Codes M0260–M0269.
- **WS20.** Part a's nonce rule gains the `iv ^ counter` shape (M5); part b's
  soundness row 2 is §3.5 item 2; part e's `xor/1` row stays `BestEffort`.

### 12. Decisions for the owner

Each decision has a recommendation.

1. **Surface.** Recommended: an infix `^`, as in `lib/lang`, on `Bytes<N>` of
   equal width. Alternative: a call `xor(a, b)`, which needs no precedence
   rule but reads worse in long masks.
2. **Types.** Recommended: `Bytes<N>` only. Alternative: XOR on `Counter` as
   well, for nonces; `be_bytes(seq)` already does that job without giving
   counters a second algebra.
3. **Block level first.** Recommended: §3.5 item 2, with slices of secret
   XOR terms `BestEffort` (attacks only). Alternative: a byte-level combined
   theory now (a column per atom and byte, 32 times the columns at 32 bytes),
   which decides the slice cases at a cost nothing in the WS20 list needs.
4. **Reading WS15 decision 4.** Recommended: a hash output is opaque, so
   `m ^ hash("k", r*Y)` (hashed ElGamal, ECIES-style pads) can be `Complete`;
   only an XOR operand that is itself group-sorted, which the types forbid,
   makes the goal `BestEffort`. WS15 §2.4 named `x ⊕ H(k*G)` as the worrying
   case. The argument here is that the hash sits between the two theories,
   so they share no symbol and no sort. Alternative: the literal reading,
   under which every DH-then-XOR protocol is attack-only.
5. **Constants fold by value** (§3.2). Recommended. Alternative: free
   constants, which miss passable checks and so risk a false HOLDS.
6. **Two-time-pad rule.** Recommended: discipline error M0262, like nonce
   reuse, so `attack` still analyses the trap. Alternatives: a warning only,
   or no rule, leaving it to the engine.
7. **Bit-flip menu entries.** Recommended: only in protocols that use `^`, so
   no existing report changes. Alternative: for every `Bytes` slot, which
   changes report text across the corpus for no verdict.
8. **Knowledge spaces.** Recommended: a map from width to `Space<F2>` now, and
   the general `(TheoryId, Sort)` map when a second theory needs a space.
   Alternative: the general map now, which has one user.
9. **Generated code.** Recommended: one helper per width, a byte loop over
   unpacked `[u8; N]`, with no VM, ISA or gas change. Alternative: a packed
   layout with one `XOR` per 32 bytes, which is a lowering change (not a VM
   one) and waits for M3's gas measurement.
10. **Cross-check.** Recommended: advisory Tamarin rows only, and ProVerif
    rows skipped with reason `xor`. Alternative: add XOR-ProVerif as a third
    external tool, which is not recommended.
11. **Examples.** Recommended: `examples/primitives/xor/` with its own
    expectations; corpus and heldout untouched.
12. **Diagnostic codes.** Recommended: `M0260–M0269`, inside part a's WS20
    block (M0260–M0263 used here).
13. **Name and place.** Recommended: this section of the crate README, called
    20.b; the "part b" heading stays with the `Bytes<N>` and state design.
14. **Order against part b.** Recommended: M1–M4 on `Bytes` (32 bytes) as
    soon as approved; other widths follow part b's M1 with no change here.
    Alternative: wait for part b's M1.
