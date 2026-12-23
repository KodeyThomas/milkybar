# milkybar-proto

Turns a protocol (the `milkybar-core` language, after `fn` macro expansion) into
implementation-language source (`milkybar-lang`): one state struct and a set of
pure entry functions per role. The host owns scheduling, the network and the
RNG; an entry only maps `(state, inbox, randomness)` to `(state, outbox)`, so no
VM change is needed. `milkybar-core` does not depend on this crate.

```sh
milkybar compile examples/schnorr.mb --profile default --out DIR
milkybar compile examples/schnorr.mb --emit-source-only --out DIR   # source only
```

`generate(&Protocol) -> Generated` returns the generated code, the per-role
layouts, the messages, the draws and a call schedule. `Generated::program()` is
the program: a root module (WS17, `crates/milkybar-lang/README.md`) whose
`import` lines (`Generated::imports`) load the `lib/lang` modules of the
protocol's group profile, followed by the generated code. It checks on its own,
`milkybar lang check DIR/<Protocol>.mb`, since `std/` paths resolve to the
embedded `lib/lang`.

The group profile selects a `Backend` (`Generated::backend`), which supplies the
imports, the point type and the encoding lengths. The generated code imports
the group adapter as `g` and calls only its `g::mbg_*`, `g::mb_*` and
`g::MBG_*` names, so it reads the same for every group (see
`lib/lang/README.md`); the curve library, under its own alias, gives the point
type and the scalar arithmetic, and `mb_wire.mb`, imported as `wire` only by
code that frames bytes itself (a received scalar, a hashed `Bytes`), gives
`wire::mb_bytes32` and `wire::mb_item_bytes`:

| Profile | Imports | Domain |
|---|---|---|
| `Ristretto255` (legacy) | `std/mb_ristretto255.mb` as `g`, `std/ed25519.mb` as `ed` | `milkybar-v1` |
| `Secp256k1 encoding sec1_compressed hash sha256` | `std/mb_secp256k1.mb` as `g`, `std/secp256k1.mb` as `secp` | `milkybar-v2` |

Generated names (`<Role>_State`, the entries, the `mbp_*` helpers and
`MBP_GEN_*`) are checked unique among themselves only: a library's names live in
its module, so a role may reuse one. A pc or `REVERT` tag in an imported module
has no line of `<Protocol>.mb` (line 0 in the sidecars; `milkybar_proto::program_line`).

`tests/differential.rs` runs both: the legacy examples, and the secp256k1
twin of each (`group::twin` names the secp256k1 profile in every Ristretto255 declaration) together
with `examples/groups/`. `milkybar-host` (`milkybar vm-run`, `milkybar fuzz`,
`milkybar scan`'s VM replay) runs both profiles. `milkybar compile` refuses a protocol with static errors
(it runs the analyzer and prints its diagnostics, as `milkybar run` does, but
has no `--unchecked`), refuses to write a program that does not type-check,
then lowers every role (see "Artifacts and manifest").

## Values

| Protocol | Implementation | Wire (32 bytes unless noted) | State |
|---|---|---|---|
| `Scalar` | `u256`, always `< MBG_Q` | canonical; little-endian (Ristretto255) or big-endian (secp256k1) | as wire |
| `Point` | `ed::EPoint` / `secp::Point` | Ristretto255 encoding / 33-byte `02\|03 \|\| x` | `x, y, z, t`, each 32 bytes LE (128 bytes) / `x, y` 32 bytes BE each, then `inf` as a byte (65 bytes) |
| `Bytes<N>` (`Bytes` is `Bytes<32>`) | `[u8; N]` | `N` raw bytes | as wire |
| `Bool` | `bool` | 1 byte, `0` or `1` | as wire |
| `Counter` | `u64` | 8 bytes, big-endian | as wire |

A primitive's declared types are byte strings too: a key, tag or PRK is `Bytes<32>`, an AEAD
nonce `Bytes<12>` and a ciphertext `Bytes<1 + wire + 16>` for its plaintext's wire length.

Arithmetic is the curve library's `addmod`/`submod` mod `g::MBG_Q` and `smul(..).v`, `mbg_add`/`mbg_neg`/`mbg_mul`, point
equality `mbg_eq`, `hash`/`hash_scalar` through `mb_hash_bytes`/`mb_hash_scalar`
with `mb_item_*`/`mbg_item_point` payloads, and `inv` through `mbp_inv_N`, one copy per call site. The first declared
generator is the group's standard one (`ed::B` or `secp::G`); each further one is a point constant the
generator computes once with the reference interpreter from `mbg_generator`, the runtime's
construction. Points stay in coordinates in state so loading a state
never re-decodes; `mbp_point_wire` turns a state point into its wire
encoding (all zero for the secp256k1 identity, which has none).

A `Counter` (WS20 part b, M3) goes to and from its 8 big-endian bytes through
the generated `mbp_be64` and `mbp_from_be64`, and is a hash item as
`mb_item(6u8, ..)`. `c + 1` is preceded by `assert(c < 2^64 - 1)`, so an
overflow is the role's `REVERT`, as the runtime aborts the role. The orderings
are `u64` comparisons. `set x = e;` assigns the field `x`.

Byte strings other than 32 bytes (WS20 part b) go through generated helpers,
one per shape: `mbp_cat_A_B` for `++`, `mbp_slice_N_I_J` for a constant
slice, `mbp_firstN` for `random(Bytes<N>)` and `mbp_bytesN`, which turns a
`[u8; N]` into the `bytes` of its hash item (`mb_bytes32` for 32), and
`mbp_arrN`, which takes a scheme's `bytes` output as `[u8; N]` (WS20 part a). Each copies
bytes in a loop with constant bounds, so a slice of a secret has no secret
index. A byte literal is an array literal. A `Bytes` protocol generates the
same code as before. A helper takes its arrays as arguments, one stack word per
byte, so under `--profile default` (1,024 words per frame) a byte-string
operation on more than 1,024 bytes of operands fails to lower; `researcher`
allows 65,536.

The secp256k1 identity has no encoding. A role that would send it, or hash it,
`REVERT`s on a generated `assert(mbg_encodable(..))`
(`AssertKind::Encode`), which is where the runtime's replay aborts that role.
A `knows` import also travels in the wire encoding, so on secp256k1 importing
the identity reverts the owner, whereas the runtime carries the identity.

## Primitives

WS20 part a's declarations (`mac M = hmac_sha256;`, `kdf K = hkdf_sha256;`,
`aead E = chacha20_poly1305;`) become imports of their `lib/lang` modules, ahead of the
prelude: `import "std/<scheme>.mb" as <kind>_<Name>;` (`Generated::imports`, which WS17 M7(d)
will join with the adapters). Calls frame their items as the engine and `term::hash` do
(`tag || LE32(len) || encoding`):

- `M.mac(k, x..)` and `K.extract(s, x..)` are HMAC-SHA256 of the key and the framed items;
- `K.expand(prk, info)` is HKDF-Expand of the framed `info`, 12 bytes for an `E.Nonce`
  binding and 32 otherwise;
- `E.enc(k, n, ad, m)` is ChaCha20-Poly1305 with the framed `ad` as associated data and
  `sort || wire(m)` as plaintext (sort 1 `Scalar`, 2 `Point`, 3 `Bytes`); `let x: T = E.dec(..)`
  checks the tag, the length and the sort, then decodes `m`, each an `AssertKind::Decrypt`
  (or `Decode`) `assert`.

A protocol with no group (WS20 part a, phase W: a WS20 declaration and no `group` line) uses
the `NOGROUP` backend: the Ristretto255 bundle, whose group code it never calls (the analyzer
leaves it no `Scalar` or `Point`), with `hash` computed as
`sha256_msg(milkybar-v2 || id("none") || id("none") || id(hash) || item(0, tag) || payload)`.
Its manifest names group and encoding `none`. `hash H = sha256;` adds nothing to the code:
`H.hash(..)` is the built-in `hash(..)`.

A `psk k: E.Key shared A, B;` is a 32-byte draw (label `A.k`) in the first sharing role's own
setup entry, handed to the others as a `knows` import (`Channel::Known`, never on the
network); with psks, they take setup pass 0. `Generated::primitives` and `Generated::psks`
list both; the manifest has them as `primitives` and `psks` only when there are any.
`schemes::LangSchemes` runs the same modules on the reference interpreter for the attack
engine, so its concrete values are the bytes the VM computes (attack README §2.6).

A `sig S = ed25519;` or `sig S = bip340;` (WS20 part a, M5a) calls the adapter
`lib/lang/mbs_<scheme>.mb`: `S.pk(sk)` is a 32-byte key from a 32-byte `S.Sk` draw,
`S.sign(sk, x..)` the 64-byte signature (`Bytes<64>`) over the framed items (BIP-340 with
the all-zero aux, so deterministic), and `S.verify(pk, x.., t)` a `bool`. The signature and
curve libraries are not importable modules yet (WS17 M7(b)/(c)), so the generator carries
the files of the scheme's `Sig-<scheme>` bundle line that the backend's bundle lacks,
tests stripped, after the prelude (`Generated::libraries`). Each brings its curve's
`field Scalar`, so Ed25519 runs with Ristretto255 or no group and BIP-340 with
Secp256k1; any other pairing, two `sig` schemes on different curves, and ECDSA (whose DER
signature has no fixed length) are refused.

A `kem Q = dhkem_x25519_hkdf_sha256;` (M5b) imports `std/dhkem_x25519_hkdf_sha256.mb`:
`Q.pk(sk)` and `Q.encaps(pk, r)` are 32 bytes (the coins `r` are the ephemeral secret key, so
`encaps` is X25519(r, 9)); `let k = Q.key(pk, r);` and `Q.decaps(sk, c)` must be a whole
binding, and an all-zero Diffie-Hellman output is the role's `AssertKind::Decrypt` `assert`, as
RFC 9180 aborts. ML-KEM is refused: it stays symbolic (decision 5). `LangSchemes` computes
signatures and DHKEM on the VM, from the same `lib/lang` code lowered on `vm-isa-2`: the
interpreter takes about a second for a signature.

## Entries

Each role has a struct `<Role>_State` with one field per variable it ever
binds or receives (`v_<name>`; macro temporaries `$fn_N` become `h_fn_N`), in
first-binding order, serialised to `[u8; S]` at the offsets in `Role::state`.
A variable keeps one type for the whole run. Entries read and write the state,
inbox and draw buffers inline: an internal call passing a `[u8; N]` costs `N`
stack words in the lowering, which would tie `S` to the profile's per-frame
stack. Entries, all with `[u8; N]` parameters as the lowering's entry ABI
requires:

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

Signature: `symbol(state: secret [u8; S]?, msgs: [u8; M]?, rand: secret
[u8; 64k]?) -> <symbol>_Out`, where `struct <symbol>_Out { state: secret
[u8; S], outbox: public [u8; O] }` is the new state followed by the outbox
(`secret [u8; S]` when there is no outbox). The lowering flattens it to the
`[u8; S + O]` it always was (`milkybar-lower` README, "Entry ABI and
manifest"), so the bytes, the gas and the manifest offsets are unchanged. Each
parameter is present only when non-empty, the first setup entry starts from
the zero state, and verify entries return `()`. `Entry` records the inbox and
outbox slots (message index and byte offset) and `Role` the state offsets.

**State access.** An entry decodes only the fields it reads before writing them
and encodes only the fields it writes. Every other field keeps its bytes: an
entry that takes a state starts its result as a copy of it. The first setup entry
takes none, so it encodes every field, which gives a point not yet bound its
identity rather than zeros. An overwritten secp256k1 point stores its `inf` byte
both ways, since the copied byte may be 1. `verify_global` decodes only the
fields its assertions name. A carried field therefore costs a copy, and generated
code grows with the fields an entry uses. The bytes are the same as decoding and
encoding every field, because each state comes from an earlier entry of the same
role and is canonical. The symbolic VM reads a scalar, point or byte string whose
output is its own input bytes as unchanged.

**Qualifiers** (WS14 M8, `milkybar-lang` README, "Secrets (WS14 design)" §5).
The qualifiers come from the labels below, so the two cannot drift
(`tests/secrecy.rs` checks that each state field is `secret` exactly when its
label is). `msgs` is public; `state` and `rand` are secret, and every
`declassify` the generator writes has one of these reasons:

- `label:<origin>` as a field is loaded: a field whose label is not `secret`,
  except a secret the role sends in this entry or a later one, which stays
  secret until its send (`label:<origin>, sent` once it has been sent). A draw a
  `let` binds is `label:let`, since the labels count it public.
- `public binding` on the value of a `public X = ...` (the analyzer checks it).
- `reveal`, `protocol send` or `knows export` on a value sent while it is
  secret. A `secret` or `nonce` sent without `reveal` gets none, so the send is
  an L0409, the language's form of the analyzer's error.
- `the outcome of a protocol check is public` on an `assert` that reads a
  secret; and `the identity is k = 0 mod N, which every protocol rejects` on
  a secp256k1 encodability check or state flag of a secret point, as
  `mbg_encode` declassifies it.

The generator tracks which fields hold a secret at each statement as the
checker does, so it writes no needless `declassify` (L0412). The checker
accepts every runnable example's program except where a secret `Bool` is
stored in state, which needs a branch until a `bool` can become a byte without
one (WS14 decision 12). `milkybar_proto::gaps` pins that one site and
`tests/secrecy.rs` checks it fails closed. No secret reaches a library sink:
the scalar product is `smul(..).v`, whose `MBG_Q` is the library's own order
(`mulmod`'s generic-modulus reference arm branches on its operand, and the
summary cannot see it is dead), and secp256k1's affine `padd`, `pdbl`, `pneg`,
`point_eq` and `pto_prim` are branch-free.

`Generated::schedule` lists every role entry in an order that delivers each
message before it is read: setup entries in resolution order, then each step's
entries by the position of their last receive (or their first item), senders
before receivers, then verify entries.

## Protocol plans (unified language P7)

`plan::compile(root, source)` checks a mixed module with `milkybar_lang::preview`
and returns a `plan::Program`: the typed functions and tests, and a `Plan` when
the root has a protocol. A program with an error has no plan. The
`--unified` commands of `milkybar-cli` use it, through `Program::new`, which plans a
module that is already checked.

A plan's `Sequence` holds bindings, messages, computations and transitions,
each named by its index:

- a binding has one owning role and a lifetime (`Setup`, `Session` or
  `Persistent`); a message joins the sender's binding to the receiver's;
- a transition is one entry of one role. It is enabled when the transition named
  by `after`, the role's previous one, has completed and every message in
  `receives` was delivered. `body` holds draws, computations and sends in source order,
  so a send takes the value at that point. A draw inside a statement is a `Drawn::Local` of
  that computation and has no binding; `on_demand` then bounds the bytes of all draws of the
  transition (H18). `reads` and `writes` are the only
  bindings it may load and commit, and all writes become visible together when
  it completes;
- transitions are in execution order, so the only successor of a transition is
  the next one.

`Plan::global` is the check of the protocol as a whole: the assertions of all `verify`
blocks without a role, in source order, and the bindings they read, named `Role.name`. No
role performs it (R7), so it is no transition. An empty block of this kind adds nothing to
the plan and stays in `Checked::protocol`, where the input of `scan` will need it. An empty
`verify Role {}` is a transition that does nothing, since the role then accepts when it
reaches it (R9).

Entry boundaries are those of "Entries" above: in a step, a receive after a
computation, a draw or a send starts another entry. The items of role bodies become
setup entries, one for each pass of `Protocol::setup` in which the role acts, and draws
are numbered in the order those items and then the steps run them.

`plan::Flow` holds the label of each binding, computed by following every variable a
computation reads. It does not judge the messages (see
[Secrecy of messages](#secrecy-of-messages)). It decides what the generated entries keep
`secret` and what they release. State fields that hold a secret are `secret` there, so the
secrecy check of the lowered code refuses a branch, an index or a trap that depends on one.

A label of a function or a structure makes a role value secret as well (E12), wherever the
expression stands. `secrecy::Unreleased` answers for each expression, as if no function
released anything: whether its value is secret, and whether a secret reaches a branch, a
trap or another sink of E10 in it or in a function it calls. Either one makes the value secret.

The product of a generator with a scalar is public for every scalar (E3), and `inv` stops the run
only for zero. A draw, or a copy, negation or inverse of one, is zero with probability 2^-252.
The generator may be `T::generator()` of any type that implements `Group` (`plan/algebra.rs`).
`Flow` follows an expression as if such a product were the generator and each `inv` its operand.
`Flow::released` lists the products and the inverses of a draw that depend on a secret, and the
entry releases exactly these: the product itself, and the operand of `inv`, whose result
`conceal` makes secret again. `inv` of any other secret is not released, so it is `L0427`.

An assignment never lowers what a variable depends on. It adds the value, each index used
and every enclosing condition and loop bound, and a statement with a loop is followed until
nothing changes. What the arms of a `match` bind depends on whatever its subject reads, and its result on
the subject and on every arm. A binding that receives a secret in any entry is secret from its first one, since a
label holds for the whole session. An assertion over a secret is declassified at that
assertion, never at the statement around it. A secret that is sent is declassified as it is
encoded, with the reason `reveal` or `protocol send`, as in generated source. A call of a function
whose body is one `return` depends only on the arguments that the body reads, as in the engine input.
If it reads every secret argument only in products with a generator, as `pk(k)` does in
`return k * G;`, the call is one of `Flow::released`. Any other call depends on all its arguments.
`inv` of a parameter is `L0427` for a secret argument, even for a draw.

### Secrecy of messages

The analyzer of `milkybar-core` decides which messages need a `reveal` and which nonces are used
up (E3, K1), as it does for a legacy protocol. `plan/engine.rs` translates the checked protocol
into the syntax tree that the analyzer reads, `Plan::engine_input`. `compile` and `Program::new`
reject a program with an error `M0501` to `M0505`. `Program::with_leaks` accepts it and keeps these
errors in `Plan::leaks`, so that `scan` can show the attack (E3). `Plan::warnings` keeps the
warnings. Only a misplaced `random` is found earlier, by `milkybar_lang::preview`, which keeps the
program in `Loaded::with_misplaced_draws`. The tree has such a draw where the source has it, so that
each session draws again.

`Program::for_replay` lowers the roles for a replay of what the engine found. Unlike
`Program::direct`, it does not check that the generated code keeps its secrets: the code of a leaking
program must run too, and none of it is published. The record has the names of the tree, and a
misplaced draw has the name of the binding that contains it, as in the trace of the engine.

The translation differs from the source in these ways (K2):

- A computation that the tree has no form for is a call of `ast::OPAQUE` on all its operands. It
  is public if they all are. Otherwise it needs a release, contains their nonces and is never
  masked. If the engine has no such type either, the value stands there as a `Bool`.
  A `match` is such a call on its subject and every arm, and what an arm binds is one on the
  subject, which is evaluated once.
- `Bytes<N>`, its literals and constants, `++` and slices are those of the tree. Any other
  value of bytes, such as a `[u8; N]`, is opaque.
- `H.hash(..)` is `hash(..)`, as the legacy parser leaves it. A call that is not inlined, of a
  function that reaches a `hash`, is an opaque value over a hash of its arguments, so it gets
  `M0507` as K2 requires.
- `S.sign(..)` and the other operations of a declared primitive are the calls of the tree, and its
  types keep their names, such as `S.Sk`.
- `M0201` of the analyzer is dropped. It takes the literal of a `Counter` for a `Scalar`, and the
  checker already refuses a scalar without a group.
- A draw of any other type but `Scalar` is one of `Bytes<N>`, where N is the bytes it reads but at most 64,
  the limit of the analyzer.
- Each value stored in a mutable variable is a binding `$in_N`, which also depends on the
  indices and conditions around the assignment. A read depends on every value stored so far
  and, through `Flow`, on what later statements store. A secret or nonce that is not declared at
  that point gets a stand-in in the role: `name$` for a nonce, `$declared` for a secret. The
  latter also stands for a secret that a label declares.
- A name that is reserved in the engine, or that a role or step shares there with another
  declaration, ends in `$`. Messages leave out the `$`.
- A function whose body is `let` bindings and one `return` is inlined under names `$fn_N`, as
  `expand.rs` of the core does, within its limits of depth and size. A call beyond these limits, in a
  `verify` block or of any other function is an opaque value that depends on every argument.
- If such a body has a binding, E3 makes the result public only if every argument is. The analyzer
  itself says which bindings are public (`analyze_with_public_expansions`). If a result is public although an
  argument is not, the analysis runs again on a copy of the tree with an opaque value of all
  arguments in its place. `Plan::engine_input` keeps the body, which is what the program computes.
- A generator that the `group` lines of another module declare is no generator of the protocol, even
  under the same name, because its position among the lines can differ. A product with it is public
  (E3), and it is an opaque point in the tree that the engine reads.

The rules of E3 are the same for every group and every named field, but the engine knows the theory of the
catalog groups alone (M19). So the analyzer reads a second tree if a protocol computes with other groups or
fields. In it (`Reading::Labels`) their values have the types `Scalar` and `Point`, and the generator of each such
group is `$generator_N`. `Plan::engine_input` (`Reading::Theory`) leaves them opaque.
The constructs that this tree does not hold are those of `Reading::Theory`, so `scan` reports a goal of a
protocol over another group as `UNSUPPORTED`.

The attack engine does not know `ast::OPAQUE`, and two differences leave no such call in the tree: a
draw of another type looks like one of `Bytes<N>`, and an assertion inside an `if` or a loop looks
unconditional. `Plan::unrepresented` therefore names every construct whose meaning the tree does not
hold exactly, by source position and with the outermost one first. The engine may read the tree only
if this list is empty. A construct in an inlined function is named where the function has it, which
can be in an imported module. Code that the language supplies, such as `==` on a structure, is named
where it is used. Contracts are not listed, since a program runs without them unless they are
enabled (F2). An opaque value in the tree without an entry in the list refuses the program with
`L0460`. `tests/scan_input.rs` covers each construct.

The tree also holds the `threat` block and every goal, in source order (`plan/engine/goal.rs`).
Each struct is taken apart field by field, so a new setting cannot be left out unnoticed. A mutable
value that one of them names is bound under its name at the end of the last step, if no send bound it
before. The analyzer uses the session counts for `M0502`, where a role that
the block does not list has the largest one (J2), and reports the warnings `M0801` and
`M0803`. `tests/goals.rs` compares the block and the goals with those of the legacy parser, and gives
the tree to the engine for the verdicts of J7.

The analyzer also checks what the generator of legacy protocols needs: that an acting role holds
state (`M1001`) and that no two roles can generate one name (`M1002`). Both are ignored, since the
direct lowering runs a role without state and checks the names it generates itself. Any other
error means that the translation is wrong. It is reported as `L0460`, so such a mistake refuses a
program and never accepts one. `tests/secrecy_messages.rs` compares the tree, the codes and the
sites with those of the legacy frontend.

`Plan::validate` checks a plan against its program without trusting the builder:
indices, owners, initialisation order, one send and one delivery per message,
declared reads and writes, types, assignments to mutable bindings only, message
layouts, and the visibility and signature of each called function. `compile` never
returns a plan that fails it.

`Program`'s `Display` form is the stable dump. Paths in it are relative to the
root's directory, so two checkouts give the same text.

`plan::legacy::translate` builds the same `Sequence` from a legacy protocol,
without the generator, so that `tests/plan.rs` can compare the two over
`examples/`: entries, schedule, messages, draws and state fields. Its
computations are source spans, not typed statements, and it keeps the goals and
the threat block by reference. No command routes a legacy file through it.

`Plan::global` corresponds to `Legacy::global`, which holds the spans of the assertions.

A computation is a whole statement of a role block, with the statements inside it.
`plan/walk.rs` visits it with the names it declares itself, which are no bindings. An
assignment to a binding both reads and writes it: a branch not taken, or an assignment to
one element, must keep what an earlier entry stored.

## Direct lowering (unified language P8)

`Program::direct()` turns a plan into `plan::Direct`: the same `Role`, `Entry`,
`Message` and `Call` layouts as `Generated`, and an executable program with one
function per transition. It writes no source text. Each entry is built as
`milkybar_lang::ast` nodes, with the spans of the statements it came from, next to
the module's own functions, and the whole goes through `check.rs`
(`preview::Checked::with_items`). Typing, constant bounds, labels, recursion and
overflow proofs therefore have one owner, and a malformed entry is a diagnostic,
never a program. The secrecy check then runs as it does for `milkybar compile`.

- `Direct::lower(profile)` gives the `Artifacts` that `artifact::Vm` runs, one
  per acting role. `Artifacts::source` is empty: spans index `Artifacts::sources`,
  the user's files. The whole check is `verify_global`, in an artifact of its own, with one
  state parameter `state_ROLE` for each role it reads. It loads only the bindings it reads,
  runs after every other entry and is left out if one of those roles has stopped.
- `Direct::oversized(error)` turns an error of `lower` about the stack words of an entry into
  the entry, the words it needs and its largest binding or message. A buffer takes one word
  for 32 bytes: the state, the inbox and the draws are arguments, and the new state with the
  outbox is the result. Any other error, such as a called function with too many words, gives
  `None`.
- `Direct::with_contracts()` gives the same protocol with the contracts of the functions its
  entries call turned into assertions, by `milkybar_lang::contract::enforce`.
- `Direct::run_with(exec, draws, network)` also takes the source of the draws. It is asked
  for a draw when an entry that takes it or a later one starts, so the order is that of the
  source, and never for a draw of a role that has stopped. An entry takes all its draws when it starts
  and a rejection returns none of them (SPEC E7). E7 also skips a draw that follows the
  failed assertion in the same entry; that draw is consumed here, unless the entry
  [draws on demand](#draws-on-demand). Each draw gets its whole slots,
  `slots_len(Draw::len)` bytes, and a source that gives any other number ends the run.
- `Direct::run(exec, network)` drives one session through the scheduler that
  `drive::run` uses. `exec` is `drive::interpret` or `Vm::execute`. A rejection is
  a `Site`: the failed `assert`, in the function that holds it, or the sent name
  with `AssertKind::Decode(message)` for an invalid `bool` byte, a field value that
  is not canonical or a delivery of any other length.
- `Direct::malformed(message, delivered)` says why such a delivery was rejected: the sender, the
  receiver, the binding, its type, and the first malformed component as a path
  (`g.cells[1][0].on`) with its `encoding::Defect`. It is computed on the host from the
  delivered bytes, so an entry carries no code for it. The length comes first, then the
  components in the order of their bytes. It is `None` exactly for the payloads that both
  executors accept. The canonical checks of a `Scalar` and a `Point` are those of
  `milkybar_core::group`.

### Draws on demand

The entry of a role block that draws inside an `if`, a `for` or a nested block cannot know its
draws when it starts, and their types decide how many bytes of the stream each reads. It has the
parameters `rand`, as long as `Entry::on_demand`, and `given`, the number of bytes of `rand` that
hold draws, as eight big-endian bytes. Every draw of the entry, those of its bindings included,
takes the next whole slots of `rand` in the order of execution and first asserts that they are
given. That assertion has the span of the draw, and `Direct::site` gives it the kind
`AssertKind::Draw`. The scheduler then asks the source for that draw, appends it to `rand` and
runs the entry again. An entry computes from its arguments alone and commits nothing before it
completes, so only the last run is observable. The draws consumed are exactly the executed ones,
also when the entry rejects or traps, on both executors and without a count in the result.

An entry that makes n draws runs n + 1 times. The draws of other entries that stand before its
first one in the source are taken before it starts, as always. `milkybar-proto-manifest-5` lists
the draws an entry takes and cannot say that a run decides about them, so
`Direct::unrecorded` lists each such draw and `build` reports it as unsupported (SPEC O9).

In the input of the analyzer such a draw is a call to `$opaque`, never `random`. No proof or
search can therefore count on it as a fresh value.

### Handlers

A protocol with handlers has no `Plan`. `Program::events` lowers it to `plan::Events`, whose
`events::Machine` describes the entries without source text, so that a build can carry it. A role
has one entry for its declarations, one for each handler and one for each `verify` block. The
members of a family share the entries of their role, and `Machine` numbers the instances by role and
then by member.

An entry takes, each only if it needs it, the state of the instance, the payload, the tick, the
index of the instance and that of the sender, each as eight big-endian bytes, and `rand` with `given` as an entry that draws on demand does. `rand` is as long
as the static maximum of draw slots. The count of consumed slots is therefore exact on both
executors, also for an entry that rejects or traps, and is not inferred from a source line.

It returns the state and an outbox. The outbox starts with its length in use, eight big-endian
bytes, and then holds each executed `send` in order: four bytes for the index of the route in
`Entry::sends`, and the value as in any other buffer. A route is a receiver and a type. A `send` to a
whole family is one record, from which `Machine` makes a message for each other member. A route to a
member that the entry computes has the index of the member, as eight big-endian bytes, before the
value. The entry itself traps if that member does not exist or is the sender, so nothing after such a
`send` runs. Its size is the static maximum of
SPEC H18.

The struct that holds the state labels each field `public` or `secret`, and the outbox is
`public`, so the secrecy check of the generated entries enforces SPEC E12 at the source of each
`set`, `send` and `assert`. A role-level `let` has the label of its value: it is generated as
public, and as secret if that is refused. A draw is secret.

`Machine::run` runs the setup of every instance in order, copies the imports from state to state
without running code, then takes the events sorted by tick and input
position, and verification only if none is left and none failed. Under `Policy::Fifo` it also delivers
every sent message. A message leaves the queue before the tick advances, so all that wait have the
current tick and `Queue` only counts how many were delivered. An `EventId` is a position in the
input or in `Run::messages`, which is the order of SPEC H8. A run checks a payload with
`Encoding::defect` before the entry starts. It selects a handler by receiver, kind, sender and
declared type and never by what decodes. The entry itself rejects bytes from which the module of
an opaque type reads no value. `Run` holds the selected handler, consumed slots and
messages of each dispatch, the committed states, why the run ended and the result of each role.
`drive::attempt` and `Vm::attempt` execute an entry and tell a trap from an exhausted resource.

`manifest::events_to_json` writes `milkybar-event-manifest-1`: the profile, the `limits` of SPEC
H18, the delivery `policies`, the `group`, and for each role its `state`, `artifact`, `setup` and
`handlers`, then `verifies` in declaration order and the source `files`. `size` is the number of
members of a family, or `null`, and `imports` lists each field (`var`) that is copied `from` the field
`source` of another role. An entry has its `symbol`, `function_index`, `takes_state`, `takes_now`,
`takes_index`, `takes_sender`, `sends` (`to`, `member`, `type`, `encoding`),
`max_sends`, `outbox_len`, `draws` (`var`, `type`, `slots`, and the rejection `tag` with which it
asks for them) and `max_draws`. A handler adds `on` and, for a message, `from`, `member`, `var`,
`type` and `encoding`. A `member` is `null` for a single role, an index, `every`, or `computed`. The arguments, results and assertions of an entry stand in its own sidecar.

Preview compilers wrote two earlier layouts under the same format name: one before role families,
and one before `fifo-v1`, when `policies` was `replay-v1` alone. The reader of builds knows their
fields only to answer that such a build is unsupported and must be rebuilt from source. It asks
for exactly those fields, so a damaged manifest still fails as one.
The format has no field for a declared primitive, a threat or a goal, so a build refuses them (O9).

`plan::Repr` is how a role value is stored and sent. It keeps the source type's
name for manifests and dumps, and owns the entry code that reads and writes it.
State and messages use the same bytes, those of SPEC R6: `bool` is `00` or `01`,
`uN` is `N / 8` bytes, big-endian, `iN` is its two's complement in as many, an array is
its elements and a struct is its fields in declaration order, without padding. `UInt<B>` and
`Int<B>` above 256 bits are `B / 8` bytes by the same rule. A value of a named field takes the bytes
of SPEC M25: its canonical integer in `FieldDef::byte_len` bytes, in the byte order of the
declaration. That length follows the modulus and not the storage, so a 257-bit modulus gives 33
bytes. Every `bool` and field value inside a delivery is checked before the receiver computes;
the canonical check is the checker's own `F::from_be_bytes` or `F::from_le_bytes`. An opaque structure is its fields in a state. On the wire it is the
`Codec::SIZE` bytes of its module, `codecN`, so the two lengths differ (`Side`). The entry encodes with `encoded` of
`std/algebra.mb`, which has no bytes for `None`, and decodes with `decoded`, which also compares the bytes that `encode`
gives for the value (M25, step 3). An element past the count of a `Vec` and the payload of another variant are zeros
in a buffer and need be no value, so the entry skips them. A manifest has only the length, so a saved build rejects
such a delivery without naming the component. `Direct::malformed` runs `decoded` to name it. A `Scalar`
and a `Point` of a `group` line have the wire and state bytes of
"Values" above and a draw of 64 bytes for Ristretto255 or 48 for Secp256k1. The functions
`encode`, `decode`, `store` and `load` of the curve's module in `std/groups/` convert a point,
and `decode_scalar`, `store_scalar`, `load_scalar` and `draw` a scalar.
Before a Secp256k1 point is encoded for a message, the entry asserts `encodable` at the send, so
the identity rejects the sender. That site is `AssertKind::Encode`, and `Direct::site` needs the
entry's symbol to tell it from the decoding of the same message. An array of them has no layout. A structure
can hold a `Scalar` but no `Point`, whose bytes in a state are not those of a message. Secret and public
bytes are converted in variables of two names, `kept` and `raw`, since the secrecy check gives
all variables of a function with one name one label. An `iN` is read and written as the `uN` with
the same bits. The entry code converts
with `$reinterpret`, a built-in whose name no source can spell: `as` would trap on a
negative value, and a secret in a role's state may reach no trap. An integer above 256 bits is
read and written one `u256` at a time, and the same built-in converts it to and from the array of
its words. A role cannot bind a
`Checked<T>`, which has no message layout, but
its expressions can read `.ok` and `.v` of one, and call every built-in. A `bytes` has no
layout either: an expression or a local of a nested block can hold one, a binding cannot. A value has at most 4,096 parts, counting each array element type once, nests at most 128 levels and
takes at most `u32::MAX` bytes; the VM's own limits are lower and are reported when
lowering. `Ty` only gives the storage of such a value (`Bytes(n)` for anything but
`bool`), because the layouts are shared with the generator, which has none of these
types.

A value of an `enum` has two forms. In a state and in the buffers of an entry it is laid out as
the structure that `ir::StructDef` describes: the four-byte big-endian index of its variant,
then the payload of every variant in declaration order, with zeros for all but its own. That
form has one length, so an entry copies a value without branching on its variant, which may be
secret (SPEC E10). On the wire only the payload of its own variant follows the index (SPEC R6),
so the message varies in length. `Schedule::run` converts between the two on the host,
at any depth, from the message's `encoding::Encoding`: `network`, `Session::sent` and
`Session::delivered` have the bytes on the wire, the arguments and results of an entry the other
form. A delivery with an unknown index, a truncated payload or trailing bytes is rejected
before the entry starts, as one of the wrong length is. The entry checks every other
component, and the index again. It does not check that the other payloads are zero: the host
writes those zeros, and another caller of an entry must do the same, since `==` compares them.
A message without an `enum` or a `Vec` is passed on as it is.

A `Bytes<N>` is its N bytes in a state, in a buffer and on the wire. The manifest gives it the type
and the encoding of the legacy language, `Bytes<22>` and `bytes22`, or `Bytes` and `bytes32` for 32
bytes. The host and the entry's parameter fix the length, so an entry has nothing to check.

A `Counter` is eight big-endian bytes in a state, in a buffer and on the wire, with the type
`Counter` and the encoding `u64-be` of the legacy manifest.

A `state` binding has `Lifetime::Persistent`, and `Var::persistent` in the layout. An entry returns
its whole new state only when it succeeds, so a rejected one changes no field. `Schedule::run_sessions`
runs the setup once and copies the persistent fields from the end of each session into the start of
the next one, as `milkybar-host` does for a generated protocol. `plan/updates.rs` refuses an entry
that can `set` a field twice on one path.

In the engine input a `set` is a `LocalStmt::Set`. Inside a conditional or a loop its value is an
opaque one that also depends on the conditions and on the old value. A field whose type the engine
does not have is an opaque `Bool`, like any other such value. `Plan::unrepresented` names both.

A hash stays a `Builtin::Hash` in the plan. `Items::check` turns every one in the entries and in the
functions they call into calls of the library, for the suite of the root's protocol, before the
secrecy check. A Secp256k1 identity among the operands rejects the entry there, and that site is
`AssertKind::Encode(None)`. `bytes_capacity_words` of the manifest is the longest digest input, as
in a generated one.

An operation of a declared primitive becomes calls of the library in the same place. Y5 makes the
results of `pk`, `encaps` and `verify` public, and that of `sign` unless it signs a secret. `Flow`
drops the operands of such a call and records its span in `released`, where the entry declassifies
the result. A signature check is variable-time, so the entry declassifies its secret operands
instead (`Flow::verified`). A failed `key` or `decaps` is a site of kind `AssertKind::Decrypt`. A scheme
without a library module is `M1001`, before anything is generated. `primitives` and `psks` in the
manifest are those of a generated one.

A `psk` is a draw of its first holder and an import by each other one, in new entries before those of
the role bodies, one pass per `psk`. Its origin is `Origin::Psk`, a secret that such an import may
carry. Setup releases it to the host for that delivery only.

A `Vec<T, N>` has the same two forms: a four-byte big-endian count and N elements, with zeros from
the count on, or on the wire only as many elements as the count says. The host rejects a count
over N and a payload of another length, and the entry checks the count again. No loop of an
entry depends on the count.

A boolean entry repeats the generated one statement for statement, including the
buffers it never reads (`rN`), so that the bytecode, gas and pc
attribution of a protocol both paths accept are equal. `tests/direct.rs` compares
them on both executors, over honest, changed, invalid and dropped deliveries.
Preview spans are narrower: an `assert` without its `;`, and a sent name instead
of the whole send. Remove the unread buffers only with the generator's.

`manifest::direct_to_json` writes the same `milkybar-proto-manifest-5` as
`milkybar compile` for a direct program. `source_map` is empty, because there is no
generated source to map, the group is that of the `group` lines or `none`, and `files` lists the root and its
imports. `tests/direct.rs` compares every other field with the generated manifest.

Two cases differ from the generator. A role that acts but binds nothing runs
with no state. An entry or struct name that a function or another role already
uses is `L0460`, since the program is valid and only its lowering is unavailable.

The variables of a generated entry are named `entry::NAME`, and the nested locals of a role
statement and the bindings of a `match` `local::NAME`. No source can spell either, so none of them captures another or a
constant. The parameters `state`, `msgs`, `rand` and `state_ROLE` appear in the manifest and
keep their names; a root constant with one of these names is `L0460`.

## Randomness

Each `random(...)` takes the next 64-byte slot of the entry's `rand`:
`random(Scalar)` is `mb_scalar_from_wide` of the slot (dalek's
`Scalar::random` reduces 64 bytes), `random(Bytes<N>)` its first `N` bytes,
`N <= 64` (the runtime fills `N`).

In a unified root a draw takes the next whole slots that hold its bytes, and reads them from the
start (SPEC M22 and H15):

| Type | Bytes read | Value |
|---|---:|---|
| `bool` | 1 | the low bit |
| an integer of B bits, at most 512 | B / 8 | the value those bytes have in a message |
| `[u8; N]`, N from 1 to 64 | N | the bytes |
| a `Scalar` of a `group` line | 64 | the little-endian integer, reduced modulo the group order |
| a named field with an encoding of `SIZE` bytes | `SIZE + 16` | the integer in the byte order of the field, reduced modulo m |

Only a field with a `SIZE` above 48 takes more than one slot. For a modulus of 521 bits `SIZE`
is 66, so a draw reads 82 bytes and takes two slots. A distinct type is drawn as the type inside
it. No other type can be drawn.

The entry code reduces a field draw with `F::reduce` if it reads at most 32 bytes. Otherwise it
pads the bytes with zeros to `2 * SIZE` and calls `F::reduce_be_bytes` or `F::reduce_le_bytes`,
which take a modulus of any size.

These slots are the layout of an entry's `rand`. A seeded `run` of a sequential protocol takes only
the bytes a draw reads from its stream, one draw after another, and leaves the rest of the slots
zero. After a first draw of 82 bytes the next one reads the stream from byte 82 and stands in
`rand` at byte 128.

`Generated::draws` lists every draw in the runtime's
evaluation order (role-level resolution, then steps, left to right within an
expression) with its runtime label `Role.var`, so a recorded RNG stream maps to
entries without changing the runtime.

## Rejections

Every protocol `assert` is a `milkybar-lang` `assert`, so a failed check is a
`REVERT`. A malformed incoming encoding (non-canonical scalar, invalid point,
bool byte above 1) is also an `assert`, never a trap. `Generated::asserts`
maps each generated `assert` line to its protocol span: the `assert`, or the
`send`/`knows` statement for a decode (`AssertKind::Decode(message)`), the
statement or hashed argument for an encode (`AssertKind::Encode`), the `dec` binding for a
failed AEAD tag, length or sort (`AssertKind::Decrypt`);
`Generated::assert_at` resolves a line of the full program. `inv(0)`, a runtime
error in the protocol tier, traps instead.

`Generated::source_map` gives the protocol span of each generated line range:
a binding's statement, an `assert`, a message's decode or encode, and the body
of each `mbp_inv_N`. Each `inv` call site has its own copy (the same body and
gas as one shared helper), because a VM trap reports only its `pc`: a shared
helper could not say which call trapped. `Generated::span_at` resolves a line
of the full program, so a trap maps back as pc → generated line (the lowered
`source_map`) → protocol span. `milkybar run` prints that span (WS18 M2).

The generator fails closed. It rejects, with the span of the construct:

- a group profile without a backend (both declarable profiles have one),
  duplicate roles or generators;
- a `Bool` hash item (type tag 4: not in `mb_wire.mb`), a string anywhere
  but as the literal tag of `hash`/`hash_scalar`;
- `Role.var` outside a global `verify` block, an unbound name, a send of a
  value the sender does not hold, a send to oneself, an unknown role;
- `random` outside a binding (in an `assert` the runtime's draw label would be
  stale), or in a role-level binding that waits for another role's value (the
  runtime draws before it blocks and draws again on retry);
- a role variable rebound with another type, a role-level variable bound
  twice, a circular role-level dependency;
- a role that acts but holds no state;
- a generated name defined twice (role `A_step_x` acting in step `y` and role
  `A` acting in step `x_step_y` both make `A_step_x_step_y_0`), or one that a
  helper or library also defines.

## Driving a session

`drive::run(&Generated, &mut dyn Executor, draws, network)` runs every entry
once in `schedule` order: it feeds each entry its state, the delivered bytes of
its inbox and the 64-byte slots of its draws, records what each role sends,
and asks `network` what to deliver (`None` drops the message). A `REVERT`
aborts that role for the rest of the session (`Abort::Rejected` with the
protocol span), as `runtime::replay` aborts a role; a role whose entry needs an
undelivered message stops with `Abort::Blocked`. A trap, exhaustion or a delivery
of the wrong length is an error for the whole run, never a rejection.
`drive::Interp` is the reference interpreter as an `Executor`, `artifact::Vm` the
VM.

## Coverage

`tests/examples.rs` enumerates every protocol under `examples/` that
`milkybar run` accepts (no static error, every check passes): all 97 generate
and type-check, none is rejected. `tests/rejections.rs` covers each rejection.

`tests/body_hash.rs` is body stability (`milkybar-vm` README, R11 check 1).
It lowers at `vm-isa-2` every `lib/lang` and `examples/lang` test block,
every `lib/lang/bundles.txt` bundle and every protocol under `examples/`
that generates, with the secp256k1 twin of each. Each library function must
have one `function_hash` in every artifact that contains it. A function is
keyed by its defining file and name. Functions of `mb_protocol.mb`, which
read the group's constants and call its codecs, are also keyed by the group
module the program includes. A failure names the function and two artifacts
that disagree.

`tests/differential.rs` is the correctness gate. For each of those 97
examples it runs the dalek runtime under a deterministic RNG that records every
`fill_bytes` call, maps the recorded draws onto `Generated::draws` (count and
width must match, so a different evaluation order fails), and drives the
generated entries on the interpreter:

- honest: every wire message has the runtime's step, sender, receiver, name
  and bytes; every role's final state equals the runtime's environment (points
  through `mbp_point_wire`); every check passes on both sides;
- `--tamper VAR` for every sent variable: the runtime's corruption applied to
  the wire bytes gives the same overall accept/reject as `milkybar_oracle::run` with
  `Fault::Tamper`, and every generated rejection is a check the runtime failed;
- a flipped low bit of each wire message's first byte: an invalid encoding is
  rejected by the receiver's decode check; a valid one gives the same set of
  accepting roles as `runtime::replay` with that delivery (a subset when a role
  blocked on a message its aborted peer never sent, which the replay skips
  until the value is read). Over the 97 examples: 83 malformed, 135 equal,
  11 subset.

The same sweep runs on the VM (`compiled_roles_match_the_runtime`): every
entry lowered to an artifact under the default profile and executed through
`artifact::Vm`. No runtime change was needed: the runtime draws once per
`random(...)` in a stable order. The two sweeps take about 85 s on ten cores in
release mode, mostly interpreter and VM scalar multiplications. `inv(0)` is
checked to trap on both executors and to fail the runtime.

## Artifacts and manifest

`artifact::lower(&Generated, &Profile)` lowers each role to one verified
artifact for `vm-isa-2` holding all its entries (setup, step, verify) with
`milkybar-lower`'s `lower_entries`, and `verify_global` to its own; the VM
selects an entry by its wrapper's function index, so there is no dispatcher.
The `bytes` capacity floor is `Generated::bytes_capacity`, the longest hash
input (`"milkybar-v1"`, counter, tag and 37 bytes per item) in words, because
hashes concatenate computed values. `artifact::Vm` runs them as an `Executor`
and records the gas of every call; a `REVERT` tag resolves to the generated
`assert`, hence to the protocol span.

`milkybar compile <file> --profile <default|researcher> [--gas N] --out DIR`
writes `DIR/<Protocol>.mb`, one `DIR/<Role>.mbvm` per role,
`DIR/<Protocol>.verify_global.mbvm` when there is a global block (role names
hold no `.`, so the paths never collide), one `milkybar lower exec` sidecar
per entry, `<artifact>.<entry>.manifest.json` (so each entry also runs on its
own: `milkybar lower exec DIR/Prover.mbvm --entry Prover_setup ...`), one source
map per artifact, `<artifact>.map.json`, that its sidecars share (see
[sidecar formats](../milkybar-lower/README.md#sidecar-formats);
`--legacy-sidecars` writes self-contained sidecars instead), and the
protocol manifest `DIR/<Protocol>.manifest.json`
(`milkybar-proto-manifest-5`):

- `source_sha256` of the protocol text; `isa` and `gas_schedule`, named from
  the profile's gas schedule (`vm-isa-2` and `mb-vm-gas-v2` by default); the full `profile`
  (`name`, `gas_limit`, `stack_words_per_frame`, `call_depth`,
  `memory_bytes`), so `--gas N` is reproducible; `group`: the `group`,
  `encoding` and `hash` ids of the profile, the group `order`, the precompile
  `descriptor` (`shape` `twisted-edwards` or `short-weierstrass`, `params`
  `[p, a, b|d]`) and `generators` (`name`, `index`, `affine` `[x, y]` and wire
  `encoding`), all evaluated from the artifact's own `lib/lang` modules;
  `bytes_capacity_words`;
- `randomness`: `draw_len` (64) and how a draw becomes a value, `Scalar`
  `wide-reduce-le64` (the 64 bytes little-endian mod l) or `wide-reduce-be48`
  (the first 48 bytes big-endian mod n), and `Bytes` `first-32` (a draw of type `Bytes<N>` is its first `N` bytes); an entry's `rand` is the slots of its `draws` in order (see
  Randomness);
- `roles`: `name`, `state_len`, `state` (`var`, `type`, `offset`, `len`,
  `label` and `secret`; see Labels; and `"persistent": true` on the field of
  a `state` binding, which the host keeps across sessions: present only
  there, so a manifest without state is unchanged),
  `artifact`, `artifact_sha256` and `functions`, each VM function's `name`,
  `index` and `body_sha256`, its `vm-isa-2` function hash (all three absent for a role without entries), and
  `entries`: `symbol`, `kind` (`setup`, `step`, `verify`), `step`, `index`,
  `takes_state`, `inbox`/`outbox` with their lengths (`message`, `var`,
  `type`, `offset`, `len`; the outbox follows the state in the result),
  `rand_len`, `draws`, the VM `function_index` (the entry's wrapper) and
  `source_function` (its lowered body), `nargs`, `args` (`name`,
  `type`, `first_word`, `words`), `result` (its type), and `rejections`, the
  `assert`s of that entry (`tag`, `kind` `assert`, `decode` or `encode`, protocol
  `line`, `message`, and `secret` for an `assert` that reads a secret of its
  role). At `vm-isa-2` a tag is the `assert`'s ordinal in `source_function`,
  and a `REVERT` names it only when the VM reports that function as its
  origin;
- `messages` (`from`, `to`, `var`, `type`, `encoding`, `len`, `channel`
  `wire` or `knows`, `step`, `reveal`, `wire` index in the runtime's order,
  `authenticated` (true for `knows`), `decode`, the adapter function that
  decodes it, or `null` for raw `Bytes` and inline-checked `Bool`),
  `draws`
  (`role`, `var`, `step`, `type`, which for a distinct type is the type inside it, and for a named
  field its `encoding` and the `len` in bytes that the draw reads), `schedule` (entry symbols) and
  `global_verify` (`symbol`, `roles`, its artifact, `functions` and entry
  fields);
- `goals` (`kind` `secrecy`, `agreement`, `soundness`, `zero_knowledge` or
  `never`, the `roles` and `vars` it names, `injective`, `forward`, protocol
  `line`) and `threat` (`null` without a block; `sessions` per `role`,
  `network`, `passive`, `corrupt`, `leaks` with `owner`, `var`,
  `after_step`). For a unified root, `interleave`, `rom programmable`, `never`, a `corrupt`
  after a step and the step of a goal have no field that holds them, so `Direct::unrecorded` lists them and there is no manifest (O9);
- `files`: each source file's `path` (its file name), its range `start`..`end`
  in WS17's global offset space and its `sha256`: the root file at 0, then the
  imports of a mixed module in load order;
- `source_map`: `Generated::source_map` as lines `first`..=`last` of
  `<Protocol>.mb` and the protocol span (`start`, `end` byte offsets, and
  `line`). Ranges are in line order and never overlap; the
  offsets index `files`.

Not yet in version 5: the design's per-artifact `intrinsics` (their meaning ids
come with the symbolic VM's lifting, WS18 M8). WS20 part a adds `primitives` (`name`,
`kind`, `scheme`, `module`) and `psks` (`name`, `type`, `len`, `roles`) after `draws`, present
only when the protocol declares any.

**Labels** (`labels.rs`, the one labelling function). A state variable's
`label` is where its value comes from: `secret`, `nonce`, `public`, `let`,
`received` or `knows`; a temporary the generator introduced is `public`, which
over-approximates the attacker. `secret` marks the role's own secrets: a
`secret` or `nonce` binding, or a `let` computed from one, that the role never
sends on the wire (every send declassifies; a `knows` export does not). The
fuzzer's timing oracle reads the `secret` flag of `assert`s, and the generated
qualifiers (see Entries) read the same function. `tests/labels.rs` checks the
labels against the analyzer (a `secret` it lets a role send is revealed) and
the manifest group against `milkybar-core`'s reference group and generators.

A message is one value with no length or type tag; its `encoding` fixes the
bytes: `scalar-le32` (canonical, 32 bytes little-endian), `scalar-be32` (the
same, big-endian), `point-ristretto255` (the 32-byte Ristretto encoding),
`point-sec1-compressed` (33 bytes, `02`/`03` || x), `bytesN` (`N` raw bytes, `bytes32` for
`Bytes`) or `bool-u8` (one
byte, `0` or `1`). In a direct program it is the text of an `encoding::Encoding`, which also reads
it back when a saved build runs and refuses any other text, including the encoding of another
curve than the manifest's `group`: `bool-u8`, `u8`, `i8`, `uN-be`,
`iN-be`, `UInt<B>-be`, `Int<B>-be`, `field-0xM-be` or `field-0xM-le`, `residue-0xM-be`, `binary-0xF-be`, `codecN`, `bytesN`, `[E; n]`,
`{name: E, ..}` and, for an `enum`,
`enum(Accepted: u64-be, Pair: (u8, bool-u8), Declined)`, and for a `Vec<E, n>` `vec(E; n)`, each nested freely. The `len` of a
message is its length in the entry's buffers, which is also the length on the wire
unless its encoding has an `enum(..)` or a `vec(..)`. A wire block is its messages concatenated in the entry's
`inbox`/`outbox` order.

The 97 examples lower to 199 artifacts (8.5 MB) instead of the 584 (11.0 MB)
of one artifact per entry, since a role's entries share the library functions
they call. Entries of one artifact also share the `bytes` capacity `K`, the
largest any of them needs, and a `bytes` slot reserves `1 + K` words: an
entry whose own `K` is smaller pays slightly more gas: 137 of the 584 entries
of the honest sessions, at most +0.55% (`Alice_verify` of
`examples/corpus/reflection_role_bound_fix_ok.mb`), +0.0016% in total. The
other entries, Schnorr's among them, cost exactly as before.

Sizes and cost over the 97 examples (vm-isa-1, mb-vm-gas-v1, no precompiles,
default profile): the largest state is 1,378 bytes (`examples/fn_macro.mb`,
whose macro temporaries are state), the largest inbox or outbox 160 bytes, and
the widest entry takes 46 argument words, against 1,024 stack words per frame
in the default profile and 65,536 in the researcher one; inside an entry the
state occupies one frame word per byte (44 KiB for the largest). The costliest
honest session is 455M gas (`examples/corpus/dh_mac_hash.mb`), the costliest
entry 173M; the 97 honest sessions together take about 37 s on one core.
Schnorr (`examples/schnorr.mb`) per entry:

| Entry | Gas |
|---|---|
| `Prover_setup` (`x`, `X = x * G`) | 42,618,342 |
| `Verifier_setup` (decode `X`) | 6,120,331 |
| `Prover_step_commit_0` (`k`, `R = k * G`) | 42,831,954 |
| `Verifier_step_commit_0` (decode `R`) | 6,270,224 |
| `Verifier_step_challenge_0` (`c`) | 434,866 |
| `Prover_step_challenge_0` | 471,030 |
| `Prover_step_respond_0` (`s = k + c * x`) | 467,263 |
| `Verifier_step_respond_0` | 397,991 |
| `Verifier_verify` (`s * G == R + c * X`) | 73,330,554 |

That is 173M gas and about 0.5 s for a session, dominated by scalar
multiplication (about 36M gas each for a random scalar) and point decoding.
