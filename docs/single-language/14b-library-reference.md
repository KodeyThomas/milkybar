# 14b · Library reference

[Plan](README.md) / [Grammar reference](12-grammar-reference.md) / [Known limitations](12a-known-limitations.md)

Find the operation, import its `std/` path, and check [how it reports failure](#check-how-it-fails) before you rely on it. This is [quorum.mb](../../examples/unified/quorum.mb), cut down to the import and its use:

```milkybar
import "std/collections/count.mb" as count;

fn approved(votes: [bool; 4]) -> bool {
    return count::count_true(votes) >= 3;
}

test "three of four votes approve" {
    assert approved([true, false, true, true]);
    assert !approved([true, false, false, true]);
}
```

`milkybar test` runs the test in the file you name, not the tests inside the modules it imports. If an assertion fails, the report points at it.

The library ships inside `milkybar`, so there's nothing to install. `std/` paths are resolved from the [manifest](../../lib/lang/manifest.txt) ([N1](SPEC.md#names)).

## Find a module

| You want to | Import | Section |
|---|---|---|
| Write code that works over several number types | `std/algebra.mb` | [Mathematics](#mathematics) |
| Use fractions, residues, vectors, polynomials or extension fields | `std/rational.mb` and [others](#mathematics) | [Mathematics](#mathematics) |
| Find the polynomial through given points, or its value at zero | `std/polynomial.mb` | [Mathematics](#stdpolynomialmb) |
| Use a prime-order group or your own curve | `std/groups/…`, `std/curve.mb` | [Groups, curves and encodings](#groups-curves-and-encodings) |
| Count, find or copy elements, or fill a list up to a limit | `std/collections/…` | [Collections](#collections) |
| Test, replace or convert an `Option` or a `Result` | `std/option.mb`, `std/result.mb` | [Options and results](#options-and-results) |
| Convert `bytes`, or read a record from them | `std/bytes.mb` | [Bytes and records](#bytes-and-records) |
| Prove that an entry is in a list, given one hash of the whole list | `std/merkle.mb` | [Merkle trees](#merkle-trees) |
| Count, limit or refuse repeats in a `state` field | `std/state/…` | [Persistent state](#persistent-state) |
| Number the messages of a session, build the bytes to sign, or hold a vote | `std/protocol/…` | [Messages and votes](#messages-and-votes) |
| Hash, authenticate, derive keys, encrypt, agree on a key or sign | `std/crypto/…` | [Cryptography](#cryptography) |
| Hash in several steps, or use SHAKE256 | `std/sha256.mb`, `std/sha512.mb`, `std/keccak.mb` | [Hashes](#hashes) |
| Do the same with keys and sizes that vary at run time | `std/hmac_sha256.mb`, `std/hkdf_sha256.mb`, `std/chacha20_poly1305.mb` | [MAC, key derivation and encryption](#mac-key-derivation-and-encryption) |
| Agree on a key over secp256k1 | `std/ecdh_secp256k1.mb` | [Key agreement](#key-agreement) |
| Test your own number, group or message type | `std/testing/laws.mb` | [Laws for your own types](#laws-for-your-own-types) |
| Sign with keys held in `bytes` | `std/ed25519_sig.mb`, `std/bip340.mb`, `std/ecdsa_secp256k1.mb` | [Signatures](#signatures) |

If your program is a protocol with goals, start with [declared primitives](#declared-primitives-and-library-calls) instead. `scan` has a theory for those, not for library code.

## Before you depend on a module

Being able to import a module doesn't make it a supported interface. Each one has a class, and the [library policy](#library-policy) says what the class promises.

| Class | Modules | What to expect |
|---|---|---|
| Public, schemes | `crypto/aead/chacha20_poly1305`, `crypto/exchange/x25519`, `crypto/hash`, `crypto/kdf/hkdf_sha256`, `crypto/kem/dhkem_x25519_hkdf_sha256`, `crypto/mac/hmac_sha256`, `crypto/signature/bip340`, `crypto/signature/ecdsa_secp256k1`, `crypto/signature/ed25519` | [One interface](#cryptography) for each kind of scheme |
| Public | `algebra`, `linear`, `rational`, `residue`, `polynomial`, `quotient`, `binary`, `curve`, `encoding`, `groups/ristretto255`, `groups/secp256k1`, `bytes`, `collections/array`, `collections/count`, `collections/slots`, `collections/vec`, `merkle`, `option`, `protocol/envelope`, `protocol/transcript`, `result`, `state/counter`, `state/quota`, `state/window`, `testing/laws` | Mathematics, groups and encodings that the [specification](SPEC.md#supported-mathematical-domains) describes, Merkle trees, laws to test, and helpers for collections, options, results, bytes, messages and persistent state |
| Advanced, schemes | `sha256`, `sha512`, `keccak`, `hmac_sha256`, `hkdf_sha256`, `chacha20_poly1305`, `x25519`, `dhkem_x25519_hkdf_sha256`, `ecdh_secp256k1`, `ed25519_sig`, `bip340`, `ecdsa_secp256k1` | Written to be called and described in the [library README](../../lib/lang/README.md). Their names and [errors](#check-how-it-fails) differ from scheme to scheme. Prefer [`std/crypto/`](#cryptography), which calls them. |
| Advanced, arithmetic | `ed25519`, `secp256k1`, `ristretto255` | You have to get encodings, subgroup checks and variable-time functions right yourself. |
| Advanced, roles | `protocol/vote` | A role template without authentication. Its interface can change when templates can use [declared primitives](13b-standard-library.md#language-blockers). |
| Internal | `prims`, `mb_wire`, `mb_sealed`, `mb_ristretto255`, `mb_secp256k1`, `mbs_ed25519`, `mbs_bip340` | Importable, but shaped by what the compiler needs |
| Internal, closed to your code | `counter`, `groups/none` | An import is refused as unsupported. Use `Counter` and `hash` directly. |

`Option`, `Result`, `Vec` and `Checked` belong to the language. You don't import them, only the [functions](#options-and-results) on the first two.

Only items marked `pub` cross a module boundary. The tables below list every one. [Library signatures](14d-library-api.md) has the full declarations of the public and advanced modules.

### Library policy

This policy has applied since revision 0.1 was signed off. The third column of the [manifest](../../lib/lang/manifest.txt) gives the class of a module, and the build fails without one.

| Class | Who may import it | Promise |
|---|---|---|
| Public | Everyone | Signatures, types, errors, canonical bytes and secrecy labels stay. A change needs a new name or a new language revision. |
| Advanced | Everyone, with care | None of that yet. It is easy to misuse, or its interface isn't settled. A change is noted in the [changelog](../../CHANGELOG.md). |
| Internal | `std/` and the compiler | None |

- **An import of an internal module isn't refused.** Programs that have one are valid, so refusing them needs a new [revision](SPEC.md#language-revision) ([S4](SPEC.md#status)). `counter` and `groups/none` were never open.
- **The specification comes first.** What one of its examples uses stays for the whole revision, whatever the class.
- **A class can rise at any time.** Lowering one needs a new revision.
- **Gas may change.** Every change is reviewed. The bytecode of a module isn't promised.
- **Moving a module is a breaking change.** Each file is its own module ([N1](SPEC.md#names)), so the path is part of a type's identity. Two files with the same text are still [two modules](12a-known-limitations.md#unused-imports-and-items), and values from an old and a new path don't mix. Paths stay unless a real problem outweighs this.

A new public item documents all of the following. Older ones get there with [2K5, 2K6 and 2K11](13b-standard-library.md#work-items).

| Topic | Rule |
|---|---|
| Meaning | One sentence, the domain of each input and one example that CI runs |
| Errors | `Option` for one obvious reason, such as not found. `Result` with a named `enum` for several. A trap only for a broken precondition that the page names. Never an empty or zero value that looks like success. |
| Secrecy | For each parameter, whether it accepts a secret. For each result, its label. Each `declassify` with its reason ([E11](SPEC.md#secrecy-labels)). |
| Cost | How gas and frame size grow with each size parameter, a measured example, and the largest size that the `default` profile runs |
| Encoding | Exact bytes and what is refused, if it has any ([M25](SPEC.md#canonical-encodings)) |
| Cryptography | The standard it follows, which parameters must be fresh or secret, and what stays the caller's duty. An error never says why a decryption or signature check failed. |

### What an import pulls in

An arrow points from a module to one it imports. It matters when you audit: a release in an imported module takes effect in your program too ([E11, E12](SPEC.md#secrecy-labels)).

Rounded teal boxes are the general library, amber hexagons are low-level arithmetic, and dashed double-sided boxes are compiler and VM support.

Hashing, key derivation and DHKEM:

```mermaid
flowchart TB
    dhkem([dhkem_x25519_hkdf_sha256]) --> x25519([x25519])
    dhkem --> hkdf([hkdf_sha256])
    hkdf --> hmac([hmac_sha256])
    hmac --> sha256([sha256])
    classDef general fill:#ccfbf1,stroke:#0f766e,color:#134e4a
    class dhkem,x25519,hkdf,hmac,sha256 general
```

Ed25519 and Ristretto255:

```mermaid
flowchart TB
    mbsed[[mbs_ed25519]] --> edsig([ed25519_sig])
    edsig --> sha512([sha512])
    edsig --> ed{{ed25519}}
    rist{{ristretto255}} --> ed
    ed --> prims[[prims]]
    classDef general fill:#ccfbf1,stroke:#0f766e,color:#134e4a
    classDef low fill:#fef3c7,stroke:#b45309,color:#78350f
    classDef support fill:#f3f4f6,stroke:#4b5563,color:#111827,stroke-dasharray:4 3
    class edsig,sha512 general
    class ed,rist low
    class mbsed,prims support
```

secp256k1:

```mermaid
%%{init: {"flowchart": {"nodeSpacing": 16, "diagramPadding": 4}}}%%
flowchart TB
    mbsbip[[mbs_bip340]] --> bip([bip340])
    bip --> secp{{secp256k1}}
    bip --> sha256([sha256])
    ecdh([ecdh_secp256k1]) ~~~ mbsbip
    ecdh --> secp
    ecdsa([ecdsa_secp256k1]) --> secp
    ecdsa --> sha256
    secp --> prims[[prims]]
    classDef general fill:#ccfbf1,stroke:#0f766e,color:#134e4a
    classDef low fill:#fef3c7,stroke:#b45309,color:#78350f
    classDef support fill:#f3f4f6,stroke:#4b5563,color:#111827,stroke-dasharray:4 3
    class bip,sha256,ecdsa,ecdh general
    class secp low
    class mbsbip,prims support
```

`merkle` imports `sha256` and `option`. `mb_sealed` imports `chacha20_poly1305` and `mb_wire`. The mathematics modules build on `std/algebra.mb`. The two group modules also import the arithmetic for their curve and its `mb_` adapter.

## Check how it fails

There isn't one error convention. Look up the operation.

| You get | Where | What to do |
|---|---|---|
| `Result<T, algebra::ArithmeticError>` | `rational`, `residue` | `match` on it, or use a [helper](#options-and-results). The variant says why. |
| `Result<T, CapacityError>` | `vec::append` | `match` on it. Nothing was added on `Full`. |
| An opaque `Opened<N>` or `Agreement` | `open_array`, `agree`, `encapsulate` and `decapsulate` of `std/crypto/` | Test `opened` or `agreed`. Reading the secret of a failed one rejects. |
| `Option<T>` | Keys and signatures of `crypto/signature/bip340` and `ecdsa_secp256k1`, `merkle::prove`, inverses, curve points, codecs, `decode_bytes`, `to_array`, `decode_be`, `decode_le`, `Polynomial::degree`, interpolation, `array::find`, `fill` and `copy_part`, `vec::last`, `slots::first_free` | `match` on it, or use a [helper](#options-and-results). |
| `Option<T>` or `Result<T, ReplayError>` | `counter::next`, `counter::accept`, `quota::take`, `window::accept` | Assert that there is a value before you `set` the field. |
| `Result<T, ReadError>` | The readers and `finish` of `std/bytes.mb` | `match` on it, or use a [helper](#options-and-results). The variant says why. |
| A structure with `ok: bool` | Signatures, ECDH, DHKEM, low-level arithmetic | Test `ok` before you read any other field. |
| `bool` | `merkle::verify`, `…_verify` and `…_eq` functions, `verify` and `can_open` of `std/crypto/` | `false` doesn't say what was wrong. Assert it if the entry must reject. |
| A trap or failed assertion | Checked integer overflow, `/` by an element with no inverse, `expand` above 8,160 bytes, `shake256` above 512 bytes, `fixed` for another length, `encode_prefixed_be` and `encode_prefixed_le` for a longer body | Check the bound first. You can't catch either. |
| Empty `bytes` | `chacha20_poly1305::dec`, `mb_sealed::open` | See below. |

A residue is one you can handle in place:

```milkybar
import "std/residue.mb" as residue;

test "the clock wraps" {
    let hour: residue::Residue<12> = residue::Residue::reduce(11u256);
    let later: residue::Residue<12> = residue::Residue::reduce(3u256);
    let sum = residue::Residue::add(hour, later);
    assert(residue::Residue::value(sum) == 2u256);
}
```

Give `later` the type `residue::Residue<24>` and it's a type error: two moduli don't mix (case C28).

### An empty decryption result is ambiguous

`chacha20_poly1305::dec` returns empty `bytes` when the tag doesn't verify or the input is shorter than a tag. It also returns empty `bytes` when it successfully opens an empty message. You can't tell these apart from the result. The module's own [tests](../../lib/lang/chacha20_poly1305.mb) show both.

The [interface in `std/crypto/`](#cryptography) tells them apart. If you call `dec` directly and your message can be empty, encrypt a marker byte in front of it. Then success always has at least one byte:

```milkybar
import "std/chacha20_poly1305.mb" as aead;

test "a marker byte separates failure from an empty message" {
    let key: [u8; 32] = [1u8; 32];
    let nonce: [u8; 12] = [2u8; 12];
    let marker: bytes = b"\x01";
    let message: bytes = b"";
    let sealed = aead::enc(key, nonce, b"note", marker + message);
    let opened = aead::dec(key, nonce, b"note", sealed);
    assert(len(opened) == 1);
    assert(len(aead::dec(key, nonce, b"other", sealed)) == 0);
}
```

The sender and receiver must both use this format. The fixed key and nonce are for the test only.

A declared primitive doesn't have this problem. If `E.dec` fails, the entry rejects at that line, and there's no value to inspect ([Y8](SPEC.md#declared-primitives)).

### Failed results that still hold bytes

| Call | What happens | What to do |
|---|---|---|
| `kem::key`, `kem::decaps` | With `ok` false, `k` is still filled in | Never use `k` without testing `ok`. |
| `x25519::x25519` | A small-order `u` gives 32 zero bytes and no flag | Reject an all-zero result, or use `std/crypto/exchange/x25519.mb`. |
| `mbs_bip340_pk`, `mbs_bip340_sign` | A zero or out-of-range key gives all-zero bytes and no flag | Call `bip340_key` or `bip340_sign` and test `ok`. |
| `ed25519::decode` | Accepts small-order and mixed-order points | Use `decode_strict` if you need the prime-order subgroup. |

## Secrets and results

A library function's result is secret when a secret argument reaches it, unless the body releases it ([E10](SPEC.md#secrecy-labels)). Some results are secret even if you didn't label the key, and some you'd expect to be public aren't:

| Result of | Label |
|---|---|
| `hmac::mac`, `sha256_hmac32_1`, `sha256_hmac32_2`, `sha256_hmac32_4`, `hkdf::extract`, `hkdf::expand`, `aead::enc`, `aead::dec`, `k` of `kem::key` and `kem::decaps`, `b` of `ecdh_shared` | Always secret |
| `ed25519_public_key`, `ed25519_sign`, `ecdsa_public_key`, `bip340_sign`, `x25519::x25519`, `x25519::base`, `kem::pk` | Secret if the key is labelled `secret` |
| `bip340_key`, `ecdsa_sign` | Public, released inside the module |

The length of a `bytes` is public, so you can test whether `aead::dec` returned something without a release.

To publish a secret result, write `declassify(value, "reason")` ([E11](SPEC.md#secrecy-labels)). `milkybar audit` lists your releases and the ones in functions of imported modules. It counts those in the tests of imported modules without listing them.

A function that branches on an argument refuses a secret one at the call. That includes `Field::inverse`, `multiply` and `power` for the scalar `k`, `Modular` operations except `neg`, fractions, `Polynomial::degree` and decoders of the encoding wrappers. The secrecy check looks at what a secret can influence inside a program. It isn't a statement about your hardware or your protocol.

## Declared primitives and library calls

A protocol can declare a primitive, or call the module behind it. They aren't interchangeable.

| Declaration | Module behind it | Differences |
|---|---|---|
| `mac M = hmac_sha256;` | `std/hmac_sha256.mb` | A declared tag under a secret key can be sent. A library tag needs a release. |
| `kdf K = hkdf_sha256;` | `std/hkdf_sha256.mb` | The declaration has fixed types and frames each item. |
| `aead E = chacha20_poly1305;` | `std/chacha20_poly1305.mb` | The declaration adds a type byte, rejects on failure and lets a ciphertext under a secret key be sent. |
| `sig S = ed25519;`, `sig S = bip340;` | `std/mbs_ed25519.mb`, `std/mbs_bip340.mb` | A declared `pk` is public. |
| `kem Q = dhkem_x25519_hkdf_sha256;` | `std/dhkem_x25519_hkdf_sha256.mb` | A declared failure rejects the entry. A library failure sets `ok` to false. |
| `sig S = ecdsa_secp256k1;` | None | `check` accepts it, but the protocol can't be built or run ([Y11](SPEC.md#declared-primitives)). `std/ecdsa_secp256k1.mb` runs as ordinary code. |

`scan` has a symbolic theory for declarations. A library call that uses arrays, integers, branches or loops isn't in the [engine input](SPEC.md#values-outside-the-engine-input), so every goal of that protocol is `UNSUPPORTED` ([K2](SPEC.md#values-outside-the-engine-input)). Use declarations when you have goals. Even then, only secrecy goals can be `HOLDS` ([limitations](12a-known-limitations.md#protocols-with-steps)). The library calls suit tests, pure functions and [role templates](SPEC.md#which-participant-is-this), which can't use declared primitives.

## Mathematics

Associated functions are written through the type, as in `rational::Rational::add(a, b)`. `scale` and `is_less` of fractions and the three functions for [interpolation](#stdpolynomialmb) belong to the module, as in `rational::is_less(a, b)`. Shape and capacity mismatches are compile errors.

### How to read the tables

Every function of these modules has a row with its domain, its errors and the parameters that accept a secret. [Library signatures](14d-library-api.md) has the types.

- **Domain.** The values that give a result. The type already excludes the rest where the row says "every value".
- **Errors.** What you get outside the domain. "None" means that the function neither returns an error nor traps. No function returns a zero or an empty value in place of an error.
- **Secrets.** A secret in a listed parameter makes the result secret, and all listed ones may be secret at once. In any other parameter it's an error at the call (L0402). A [test](../../crates/milkybar-proto/tests/mathematics.rs "the_library_page_says_which_parameters_accept_a_secret") compares the column with the checker. If the result is an `Option` or a `Result`, a `match` on it is a branch and needs a release too.
- **Elements.** For vectors, matrices, polynomials and quotients the tables assume elements that compute without a trap or a branch, such as named fields, `Residue` and `Binary`. Checked integers are different: `+`, `-`, `*` and all functions that use them trap on overflow, and refuse a secret because of that check. `a - b` adds the negation of b, so it also traps if an element of b is the smallest value of its type.

### `std/algebra.mb`

| Export | Contents |
|---|---|
| `Equal`, `Additive`, `AdditiveGroup` | `equal`; `zero`, `add`; `neg` |
| `Semiring`, `Ring`, `Field` | `one`, `mul`; negation with multiplication; `inverse(a) -> Option<Self>` |
| `PrimeField` | `MODULUS`, `value` |
| `Module`, `Group`, `Pairing` | `Scalar`, `scale`; `generator`; `pair` |
| `Codec` | `SIZE`, `encode(value) -> Option<[u8; SIZE]>`, `decode(wire) -> Option<Self>` |
| `ArithmeticError` | `InvalidModulus`, `NotCanonical`, `ModulusMismatch`, `NotInvertible`, `ZeroDenominator`, `DivisionByZero`, `OutOfRange` |
| `sum(xs)`, `multiply(k, x)`, `power(x, k)` | Array sum, repeated addition and exponentiation |
| `bytes_of`, `integer_of` | Big-endian conversion between `UInt<B>` and `[u8; N]`, used by other modules |

| Function | Domain | Errors | Accepts a secret as |
|---|---|---|---|
| `sum(xs)` of fields | Every value; an empty array gives zero | None | `xs` |
| `sum(xs)` of integers | Every partial sum from the left fits | Traps on overflow | — |
| `multiply(k, x)` of a field | Every value. k is an unsigned integer. | None | `x` |
| `multiply(k, x)` of an integer | k·x fits, and (k + 1)·x too if k is even and not 0 | Traps on overflow | — |
| `power(x, k)` of a field | Every value; k = 0 gives one | None | `x` |
| `power(x, k)` of an integer | xᵏ fits, and xᵏ⁺¹ too if k is even | Traps on overflow | — |
| `bytes_of(x)` | Every value. The N bytes are the lowest ones, with zeros in front if there are more than x has. | None | `x` |
| `integer_of(bytes)` | Every value. Bytes above the width of the result are dropped. | None | `bytes` |
| `add(a, b)` of fields | Every value | None | `a`, `b` |
| `add(a, b)` of integers | The sum fits | Traps on overflow | — |
| `mul(a, b)` of fields | Every value | None | `a`, `b` |
| `mul(a, b)` of integers | The product fits | Traps on overflow | — |
| `neg(a)` of a field | Every value | None | `a` |
| `neg(a)` of an integer | Signed, and not the smallest value | Traps on overflow | — |
| `equal(a, b)` | Every value | None | `a`, `b` |
| `inverse(a)` | A field element other than zero | `None` for zero | — |
| `value(a)` | Every field element | None | `a` |
| `encode(value)` of `bool`, an unsigned integer, a field or `Bytes<N>` | Every value | None: always `Some` | `value` |
| `encode(value)` of a signed integer | Every value | None: always `Some` | — |
| `encode(value)` of an array, distinct type or transparent structure | Every part has an encoding | `None` | — |
| `decode(wire)` of an integer or `Bytes<N>` | Every value | None: always `Some` | `wire` |
| `decode(wire)` of a field or `bool` | A field element below the modulus, or a byte 0 or 1 | `None` | — |
| `decode(wire)` of an array, distinct type or transparent structure | Every part decodes to a value with the same encoding | `None` | — |

`equal` compares arrays, distinct types, structures and enums part by part. It refuses a secret if a part does, such as a `bytes` or a `Rational`.

The module implements the traits for unsigned integers (`Semiring`), signed integers (`Ring`) and named fields (`PrimeField`), and `Codec` for the built-in types. No module implements `Pairing`; [pairing.mb](../../examples/unified/pairing.mb) shows your own. See [M13](SPEC.md#traits-and-associated-items) and [M16](SPEC.md#operators-on-user-types). `scale`, `generator` and `pair` depend on the type that implements them. `zero()` and `one()` have no parameters and can't fail.

### Number and polynomial types

The [library README](../../lib/lang/README.md) gives costs for the large cases.

#### `std/rational.mb`

`Rational<Int<B>>` is an exact fraction in lowest terms with a positive denominator ([M6](SPEC.md#rings-and-fractions)). Nothing traps. The other operators don't apply, since each operation can fail. The trait `SignedInteger` only says that the parts are signed integers.

| Function | Domain | Errors | Accepts a secret as |
|---|---|---|---|
| `new(n, d)` | d ≠ 0, and the lowest terms fit | `ZeroDenominator`, `OutOfRange` | — |
| `numerator(a)` | Every value | None | `a` |
| `denominator(a)` | Every value. The result is at least 1. | None | `a` |
| `add(a, b)` | The result fits. 2B is at most `max_integer_bits`. | `OutOfRange`; a compile error for a wider B | — |
| `sub(a, b)` | As `add` | As `add` | — |
| `mul(a, b)` | The result fits | `OutOfRange` | — |
| `div(a, b)` | b ≠ 0, and the result fits | `DivisionByZero`, `OutOfRange` | — |
| `neg(a)` | The numerator isn't the smallest `Int<B>` | `OutOfRange` | — |
| `scale(k, a)` | The integer k times a fits | `OutOfRange` | — |
| `is_less(a, b)` | Every value. 2B is at most `max_integer_bits`. | None; a compile error for a wider B | — |
| `a == b` | Every value | None | — |
| `encode(value)` | Every value | None: always `Some` | — |
| `decode(wire)` | Lowest terms, a denominator of at least 1, and zero as 0/1 | `None` | — |

A recipe for four, cooked for three, is scaled by 3/4. No amount is rounded:

```milkybar
import "std/rational.mb" as rational;

test "three eighths of a litre are three quarters of a half" {
    let half = rational::Rational::new(1i32, 2);
    let share = rational::Rational::new(3i32, 4);
    let milk = match half {
        Result::Ok(q) => match share {
            Result::Ok(r) => rational::Rational::mul(q, r),
            Result::Err(e) => Result::Err(e)
        },
        Result::Err(e) => Result::Err(e)
    };
    assert milk == rational::Rational::new(3, 8);
}
```

[recipe.mb](../../examples/unified/recipe.mb) scales the whole recipe, multiplies an amount by a number of days and checks whether there is enough milk.

#### `std/residue.mb`

`Residue<M>`, M ≥ 2, has its modulus in the type ([M5](SPEC.md#rings-and-fractions), [M22](SPEC.md#wide-moduli)). It has no division (case C29). `Modular<B>` carries a modulus that is known only at run time ([M23](SPEC.md#runtime-moduli)). It has no operators and no `Codec`, and a large `pow` can exceed the gas limit.

| Function | Domain | Errors | Accepts a secret as |
|---|---|---|---|
| `Residue::new(x)` | x < M | `NotCanonical` | — |
| `Residue::reduce(x)` | Every unsigned integer | None | `x` |
| `Residue::value(a)` | Every value | None | `a` |
| `a + b` | Every value | None | `a`, `b` |
| `a - b` | Every value | None | `a`, `b` |
| `-a` | Every value | None | `a` |
| `a * b` | Every value | None | `a`, `b` |
| `a == b` | Every value | None | `a`, `b` |
| `Residue::encode(value)` | Every value | None: always `Some` | `value` |
| `Residue::decode(wire)` | Bytes of an integer below M | `None` | — |
| `Modular::new(x, m)` | m ≥ 2 and x < m | `InvalidModulus`, then `NotCanonical` | — |
| `Modular::reduce(x, m)` | m ≥ 2 | `InvalidModulus` | — |
| `Modular::value(a)` | Every value | None | `a` |
| `Modular::modulus(a)` | Every value | None | `a` |
| `Modular::add(a, b)` | Equal moduli | `ModulusMismatch` | — |
| `Modular::sub(a, b)` | Equal moduli | `ModulusMismatch` | — |
| `Modular::mul(a, b)` | Equal moduli | `ModulusMismatch` | — |
| `Modular::equal(a, b)` | Equal moduli | `ModulusMismatch` | — |
| `Modular::neg(a)` | Every value | None | `a` |
| `Modular::pow(a, e)` | Every value; e = 0 gives one | None | — |
| `Modular::inverse(a)` | No common factor with the modulus | `NotInvertible` | — |

#### `std/linear.mb`

`Vector<T, N>` has the field `coords` and `Matrix<T, R, C>` the field `rows` ([M8](SPEC.md#vectors-and-matrices)). `Vector::dot` is the dot product and `Matrix::apply` the product of a matrix and a vector. A dimension may be 0. With integers, sums start at zero and run in index order, and every partial sum has to fit.

| Function | Domain | Errors | Accepts a secret as |
|---|---|---|---|
| `Vector::from_array(coords)` | Any length and element type | None | `coords` |
| `Vector::dot(a, b)` | Equal lengths; length 0 gives zero | None | `a`, `b` |
| `Matrix::from_rows(rows)` | Any shape and element type | None | `rows` |
| `Matrix::transpose(a)` | Any shape and element type | None | `a` |
| `Matrix::apply(a, x)` | One coordinate for each column | None | `a`, `x` |
| `Matrix::mul(a, b)` | As many rows in b as columns in a | None | `a`, `b` |
| `a + b` | Equal shapes | None | `a`, `b` |
| `a - b` | Equal shapes, elements with a negation | None | `a`, `b` |
| `-a` | Elements with a negation | None | `a` |
| `k * a` | k has the type of the elements, a `Ring` | None | `k`, `a` |
| `a == b` | Equal shapes | None | `a`, `b` |

#### `std/polynomial.mb`

`Polynomial<T, N>` has N coefficients in ascending order in the field `coeffs` ([M9](SPEC.md#polynomials)). With integers, `evaluate` starts at the highest coefficient, and every step has to fit.

| Function | Domain | Errors | Accepts a secret as |
|---|---|---|---|
| `from_coeffs(coeffs)` | N ≥ 1 | A compile error for N = 0 | `coeffs` |
| `degree(a)` | Any polynomial but zero | `None` for zero | — |
| `evaluate(a, x)` | Every value | None | `a`, `x` |
| `mul(a, b)` | Any capacities N and M. The result has N + M − 1. | None | `a`, `b` |
| `interpolate(xs, ys)` | N ≥ 1 different points | `None` for a repeated point | `ys` |
| `interpolate_at(xs, ys, x)` | As `interpolate`, and any x | `None` for a repeated point | `ys` |
| `weights_at(xs, x)` | As `interpolate`, and any x | `None` for a repeated point | `x` |
| `a + b` | Equal capacities | None | `a`, `b` |
| `a - b` | Equal capacities, coefficients with a negation | None | `a`, `b` |
| `-a` | Coefficients with a negation | None | `a` |
| `k * a` | k has the type of the coefficients, a `Ring` | None | `k`, `a` |
| `a == b` | Equal capacities | None | `a`, `b` |

Interpolation needs a `Field`. N points with different `xs` belong to exactly one polynomial of capacity N, and its degree is below N:

- `interpolate` returns that polynomial.
- `interpolate_at` returns its value at `x` without the coefficients. At `x = 0` this is the secret of a Shamir scheme.
- `weights_at` returns the N Lagrange weights for `x`, which don't depend on `ys`. The sum of each weight times its `ys[i]` is the value at `x`.

A repeated point gives `None` even if its two values agree. Over a `Quotient` or `Binary` that isn't a field, `None` can also mean that the difference of two points has no inverse. If `ys` are secret, use `weights_at`: its result is public for public points, and the sum needs no branch.

```milkybar
import "std/linear.mb" as linear;
import "std/polynomial.mb" as poly;

field F = 17u256;

fn opened(weights: [F; 3], shares: secret [F; 3]) -> secret F {
    return linear::Vector::dot(linear::Vector::from_array(weights), linear::Vector::from_array(shares));
}

test "three shares open the secret" {
    let holders: [F; 3] = [1, 2, 5];
    assert poly::interpolate_at(holders, [14, 3, 16], 0) == Option::Some(10);
    assert match poly::weights_at(holders, 0) {
        Option::Some(weights) => declassify(opened(weights, [14, 3, 16]), "opened") == 10,
        Option::None => false
    };
    assert poly::interpolate_at::<F, 3>([1, 2, 1], [14, 3, 14], 0) == Option::None;
}
```

[safe.mb](../../examples/unified/safe.mb) opens a safe with the shares of any three holders.

#### `std/quotient.mb`

`Quotient<P>` is a ring of polynomials modulo the monic polynomial that P names through the trait `Modulus`: `Base`, `DEGREE` and `tail()`, the coefficients below the leading one ([M18](SPEC.md#quotient-rings-and-extension-fields)). An element has the field `coeffs`. Only an irreducible modulus gives a field, which nothing checks.

| Function | Domain | Errors | Accepts a secret as |
|---|---|---|---|
| `from_coeffs(coeffs)` | `DEGREE` coefficients, at least 1 | None | `coeffs` |
| `a + b` | Every value | None | `a`, `b` |
| `a - b` | Every value | None | `a`, `b` |
| `-a` | Every value | None | `a` |
| `a * b` | Every value | None | `a`, `b` |
| `k * a` | k in `Base` | None | `k`, `a` |
| `a / b` | `Base` is a `Field`, and b has an inverse | Traps | `a` |
| `inverse(a)` | `Base` is a `Field`, and a shares no factor with the modulus | `None` | — |
| `a == b` | Every value | None | `a`, `b` |

#### `std/binary.mb`

`Binary<F>`, F ≥ 2, holds polynomials over GF(2) modulo the one whose coefficients are the bits of F ([M24](SPEC.md#binary-fields)). Only an irreducible F gives a field, which nothing checks.

| Function | Domain | Errors | Accepts a secret as |
|---|---|---|---|
| `new(x)` | x < 2ᵏ for degree k | `NotCanonical` | — |
| `reduce(x)` | Every unsigned integer | None | `x` |
| `value(a)` | Every value | None | `a` |
| `a + b` | Every value | None | `a`, `b` |
| `a - b` | Every value. The same as `a + b`. | None | `a`, `b` |
| `-a` | Every value. The result is a. | None | `a` |
| `a * b` | Every value | None | `a`, `b` |
| `a / b` | b has an inverse | Traps | `a` |
| `inverse(a)` | a shares no factor with F | `None` | — |
| `a == b` | Every value | None | `a`, `b` |
| `encode(value)` | Every value | None: always `Some` | `value` |
| `decode(wire)` | Bytes of an integer below 2ᵏ | `None` | — |

## Groups, curves and encodings

| Module | Exports | Failure and limits |
|---|---|---|
| `std/groups/ristretto255.mb` | `Scalar`, opaque `Point` with `Group`, `Equal`, `Codec` | A point is 32 bytes; 32 zero bytes are the identity. |
| `std/groups/secp256k1.mb` | `Scalar`, opaque `Point` with `Group`, `Equal`, `Codec` | A point is 33 bytes. The identity has no encoding, so `encode` gives `None`. |
| `std/curve.mb` | trait `Curve`, `Coordinates<T>` (`x`, `y`), `Point<C>` with `new`, `coordinates`, `Group`, `Equal`, and `Codec` if the base field has it | `new` gives `None` off the curve or outside the subgroup. `coordinates` gives `None` for the identity. `generator()` traps if your coordinates aren't a point. [M19](SPEC.md#groups-and-curves) |
| `std/encoding.mb` | `BigEndian<F>` and `LittleEndian<F>` with `new`, `value`, `Equal`, `Codec`; `decode_bytes<T>(wire)` | Decoding gives `None` for a wrong length or a non-canonical value. On the `default` profile a payload is limited to about 1,000 bytes. [M25](SPEC.md#canonical-encodings) |

In a protocol with a `group` line you already have `Scalar` and `Point`. Elsewhere, import the group module and write `g::Scalar` ([M21](SPEC.md#legacy-group-declarations), case C73). `scan` doesn't model an imported group that no `group` line names. For encodings in use, see [packed.mb](../../examples/unified/packed.mb).

### `std/curve.mb`

The columns are those of [Mathematics](#how-to-read-the-tables). The errors assume that `Base` is a field of a characteristic other than 2 and 3, in which every element but zero has an inverse. Nothing checks this. In characteristic 2, doubling a point with y ≠ 0 traps.

| Function | Domain | Errors | Accepts a secret as |
|---|---|---|---|
| `new(x, y)` | A point on the curve and, unless the cofactor is 1, in the subgroup | `None` | — |
| `coordinates(p)` | Every point but the identity | `None` for the identity | `p` |
| `a + b` | Every point | None | — |
| `a - b` | Every point | None | — |
| `-a` | Every point | None | — |
| `k * a` | k in `Scalar`, every point | None | — |
| `a == b` | Every point | None | `a`, `b` |
| `encode(value)` | Every point but the identity | `None` for the identity | — |
| `decode(wire)` | The byte 4, then a valid point as for `new` | `None` | — |

## Collections

`std/collections/count.mb` exports `count_true<const N: usize>(flags: [bool; N]) -> u64`. It takes any length including zero, never traps and doesn't branch on a flag. It costs about 250 gas per flag, and a secret flag makes the count secret. You can't build it as an entry, since an array of `bool` has no entry layout.

The other three modules work for every element type `T` and every length N, including 0. If an element is or contains `bytes`, they run [only on the interpreter](12a-known-limitations.md#language). No function traps by itself.

| Module | Exports | Failure and limits |
|---|---|---|
| `std/collections/array.mb`, for `[T; N]` | `count(xs, x)`, `contains(xs, x)`, `find(xs, x) -> Option<u64>`, `fill(xs, start, end, x) -> Option<[T; N]>`, `reverse(xs)`, `copy_part(xs, start) -> Option<[T; M]>` | `find` gives `None` if nothing equals `x`. `fill` and `copy_part` give `None` for a range that isn't inside the array. M must be at least 1. |
| `std/collections/vec.mb`, for `Vec<T, N>` | `length(xs)`, `is_empty(xs)`, `last(xs) -> Option<T>`, `append(xs, ys) -> Result<Vec<T, N>, CapacityError>`, `from_array(items)`, `contains(xs, x)` | `append` adds every element of `ys` or none. An array longer than N is a compile error in `from_array`. |
| `std/collections/slots.mb`, for `[Option<T>; N]` | `count_filled(slots)`, `first_free(slots) -> Option<u64>`, `all_filled(slots)` | `first_free` gives `None` if every slot is filled. |

`array::count`, `contains`, `fill`, `reverse` and `copy_part` take secret elements, and `vec::contains` a secret `x`. The three that compare elements refuse a secret that is or contains `bytes`, as `==` does ([E10](SPEC.md#secrecy-labels)). Everything else is a branch on the elements, on the length or on which slots are filled, so a secret there is refused. The [library README](../../lib/lang/README.md) says so for each parameter and gives the gas. [sign_up.mb](../../examples/unified/sign_up.mb) keeps a list with twelve places:

```milkybar
import "std/collections/vec.mb" as vec;

fn sign_up(sheet: Vec<u64, 12>, member: u64) -> Result<Vec<u64, 12>, CapacityError> {
    return push(sheet, member);
}

test "the thirteenth is refused" {
    let full: Vec<u64, 12> = vec::from_array([1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12]);
    assert(sign_up(full, 13) == Result::Err(CapacityError::Full));
    assert(vec::length(full) == 12 && !vec::contains(full, 13));
}
```

## Options and results

These work for any `T` and `E`, except that the VM doesn't support an option or a result that holds a `bytes`. None of them traps.

| `std/option.mb` | Result |
|---|---|
| `is_some(value: Option<T>) -> bool`, `is_none(value: Option<T>) -> bool` | Whether there is a value |
| `unwrap_or(value: Option<T>, fallback: T) -> T` | The value, or `fallback` for `None` |
| `or(first: Option<T>, second: Option<T>) -> Option<T>` | `first` if it has a value, otherwise `second` |
| `ok_or(value: Option<T>, error: E) -> Result<T, E>` | `Ok` with the value, or `Err(error)` for `None` |

| `std/result.mb` | Result |
|---|---|
| `is_ok(value: Result<T, E>) -> bool`, `is_err(value: Result<T, E>) -> bool` | Whether it is a success |
| `unwrap_or(value: Result<T, E>, fallback: T) -> T` | The value, or `fallback` for an error |
| `ok(value: Result<T, E>) -> Option<T>` | The value, without the reason of an error |
| `err(value: Result<T, E>) -> Option<E>` | The error, or `None` for a success |

```milkybar
import "std/option.mb" as option;

test "a guest without a wish gets table 1" {
    let wish: Option<u8> = Option::None;
    assert option::unwrap_or(wish, 1) == 1;
    assert option::unwrap_or(Option::Some(3u8), 1) == 3;
}
```

- **Fallbacks.** Pass one that is right for a missing value. After `unwrap_or(value, 0)` you can't tell a missing value from a zero.
- **Secrets.** The first argument must be public, because the function branches on it. The second may be secret, and then so is the result.
- **Evaluation.** Both arguments are evaluated, so a trap in the fallback always happens.
- **Cost.** It grows with the size of `T` and `E`. With a two-byte error, a call takes about 260 to 850 gas for 4 bytes and 8,300 to 45,000 for 256. `ok_or` of `None` and `ok` of an error cost the most. With 256 bytes in both `T` and `E`, `ok_or` takes about 75,000. On the `default` profile `unwrap_or` and `or` take an array of about 500 bytes and the others one of about 1,000.

[booking.mb](../../examples/unified/booking.mb) uses both modules, and [reconstruct.mb](../../examples/unified/reconstruct.mb) looks at the shares it holds with `is_some`.

## Bytes and records

`std/bytes.mb` moves values between `bytes`, `[u8; N]` and unsigned integers of any width. Import it under a name other than `bytes`, which is a type.

| Exports | Result |
|---|---|
| `from_array(a)`, `to_array::<N>(b)`, `fixed::<N>(b)` | `to_array` gives `None` for another length. `fixed` fails an assertion, so keep it for a length you have checked, or for a secret. |
| `to_be(x)`, `to_le(x)`, `from_be(wire)`, `from_le(wire)` | An integer to and from `[u8; B / 8]`. These can't fail. |
| `encode_be(x)`, `encode_le(x)`, `decode_be::<B>(b)`, `decode_le::<B>(b)` | An integer to and from a whole buffer. `None` for another length. |
| `encode_prefixed_be::<B>(body)`, `encode_prefixed_le::<B>(body)` | A length of B ≤ 64 bits, then the body. Traps if the length doesn't fit. |
| `read::<T>(b, at)`, `read_le::<B>(b, at)`, `read_array::<N>(b, at)` | `Result<Read<T>, ReadError>`. `Read` has the `value` and the `next` offset. |
| `read_prefixed_be::<B>(b, at)`, `read_prefixed_le::<B>(b, at)` | `Result<Span, ReadError>`. The field is `b[start..next]`. |
| `finish(b, at, value)` | `value` only if nothing is left after `at` |

`ReadError` is `TooShort`, `NotCanonical` or `TrailingBytes`. A record of several parts passes the buffer and the offset from one reader to the next:

```milkybar
import "std/bytes.mb" as wire;

fn ended(b: bytes, name: wire::Span) -> Result<u64, wire::ReadError> {
    return wire::finish(b, name.next, name.next - name.start);
}

fn name_length(b: bytes) -> Result<u64, wire::ReadError> {
    return match wire::read_prefixed_be::<8>(b, 0) {
        Result::Ok(name) => ended(b, name),
        Result::Err(e) => Result::Err(e)
    };
}

test "a name is read to its end" {
    assert(name_length(b"\x03Ada") == Result::Ok(3));
    assert(name_length(b"\x04Ada") == Result::Err(wire::ReadError::TooShort));
    assert(name_length(b"\x02Ada") == Result::Err(wire::ReadError::TrailingBytes));
}
```

The conversions accept a secret and have no branch on it. The readers need a public buffer, because their errors depend on its content. For a secret one, slice it at public offsets and use `fixed`. The [library README](../../lib/lang/README.md) has each signature and its cost, and [parcel.mb](../../examples/unified/parcel.mb) reads a complete record.

## Persistent state

A module can't own a `state` field. The role keeps it, and these pure functions compute its next value or refuse:

| Function | Result |
|---|---|
| `counter::next(last)` | `last + 1`, or `None` at the highest value |
| `counter::accept(last, value)` | `value` if it is greater than `last`, otherwise `None` |
| `quota::take(used, amount, limit)` | `used + amount` if it is at most `limit`, otherwise `None` |
| `window::empty()` | A `Window<W>` that has accepted nothing |
| `window::accept(window, value)` | The window with `value` in it, `Err(Repeated)`, or `Err(TooOld)` if `value` is W or more below the highest one |

A counter and a quota have any unsigned width. With `last` at 0, the first number that `counter::accept` takes is 1. A window takes numbers of type `u64` from 0 on, in any order. W is the width of an unsigned integer, so 8, 16, 32, 64, 128 or a multiple of 256, up to 4,096 on the default profile.

```milkybar
import "std/option.mb" as option;
import "std/result.mb" as result;
import "std/state/counter.mb" as counter;
import "std/state/quota.mb" as quota;
import "std/state/window.mb" as window;

test "a counter skips but never goes back" {
    assert counter::accept(7u64, 9) == Option::Some(9);
    assert option::is_none(counter::accept(7u64, 7));
}

test "a quota is used up" {
    assert quota::take(2u8, 1, 3) == Option::Some(3);
    assert option::is_none(quota::take(3u8, 1, 3));
}

test "a late number is accepted once" {
    let start: window::Window<64> = window::empty();
    let first = result::unwrap_or(window::accept(start, 5), start);
    let both = result::unwrap_or(window::accept(first, 3), first);
    assert result::is_ok(window::accept(first, 3));
    assert result::err(window::accept(both, 3)) == Option::Some(window::ReplayError::Repeated);
}
```

- **Reject, then keep.** Assert that the answer is a success. A rejected entry commits nothing ([V1](SPEC.md#execution)), so the field stays as it was even if a `set` comes first.
- **Check the sender too.** A number protects nothing unless a MAC, signature or `aead` covers it. Verify that in the same entry.
- **Secrets.** Every parameter must be public, because the functions branch on it.
- **Messages.** `Window<W>` is opaque and has no encoding, so it can be a `state` field but not a message.
- **Analysis.** `scan` searches nothing in a protocol with a `state` field, so every goal is `UNKNOWN` at best ([limitations](12a-known-limitations.md#protocols-with-steps)). It can't read these functions either, which makes goals `UNSUPPORTED` ([K2](SPEC.md#values-outside-the-engine-input)).

[thermometer.mb](../../examples/unified/thermometer.mb) refuses a recorded reading after a restart. The [library README](../../lib/lang/README.md) has the gas.

## Laws for your own types

`std/testing/laws.mb` states what the [traits](#stdalgebramb) leave unsaid. A trait fixes the signature of `add`, not that `a + b` equals `b + a` ([M7](SPEC.md#which-laws-may-a-generic-function-assume)). Each function is one law. It returns whether the law holds for the values that you pass, and nothing about other values. Call it in a [property](SPEC.md#properties):

```milkybar
import "std/algebra.mb" as algebra;
import "std/testing/laws.mb" as laws;

struct Money { cents: u32 }

impl algebra::Additive for Money {
    fn zero() -> Self { return Money { cents: 0 }; }
    fn add(a: Self, b: Self) -> Self { return Money { cents: a.cents + b.cents }; }
}

property order_does_not_matter(a: u8, b: u8) {
    assert laws::add_is_commutative(Money { cents: a as u32 }, Money { cents: b as u32 });
}
```

| Trait | Law | True if |
|---|---|---|
| `Equal` | `equal_is_reflexive(a)` | `a == a` |
| | `equal_is_symmetric(a, b)` | `a == b` and `b == a` give the same answer |
| | `equal_is_transitive(a, b, c)` | `a == c`, or `a == b` and `b == c` aren't both true |
| `Additive` | `add_is_associative(a, b, c)` | `(a + b) + c == a + (b + c)` |
| | `zero_is_neutral(a)` | `zero + a == a` and `a + zero == a` |
| `AdditiveGroup` | `neg_is_inverse(a)` | `-a + a == zero` and `a + -a == zero` |
| `Semiring`, `Module` | `add_is_commutative(a, b)` | `a + b == b + a` |
| `Semiring` | `mul_is_associative(a, b, c)` | `(a * b) * c == a * (b * c)` |
| | `one_is_neutral(a)` | `one * a == a` and `a * one == a` |
| | `mul_distributes(a, b, c)` | `a * (b + c) == a * b + a * c` and `(a + b) * c == a * c + b * c` |
| | `zero_absorbs(a)` | `zero * a == zero` and `a * zero == zero` |
| `Field` | `mul_is_commutative(a, b)` | `a * b == b * a` |
| | `one_is_not_zero::<T>()` | `one != zero` |
| | `inverse_is_exact(a)` | `inverse(a)` is `None`, or an `i` with `i * a == one` and `a * i == one` |
| | `only_zero_has_no_inverse(a)` | `inverse(a)` is `None` exactly if `a == zero` |
| `Module` | `scale_distributes(k, x, y)` | `k * (x + y) == k * x + k * y` |
| | `scale_adds(j, k, x)` | `(j + k) * x == j * x + k * x` |
| | `scale_is_associative(j, k, x)` | `(j * k) * x == j * (k * x)` |
| | `scale_by_one_is_neutral(x)` | `one * x == x` for the `one` of the scalars |
| `Group` | `order_cancels(x)` | Adding up `Scalar::MODULUS` copies of `x` gives `zero` |
| | `generator_is_not_zero::<T>()` | `generator != zero` |
| `Pairing` | `pair_is_bilinear::<E>(j, k, p, q)` | `pair(j * p, k * q) == (j * k) * pair(p, q)` |
| | `pair_of_generators_is_not_zero::<E>()` | The pair of the two generators isn't `zero` |
| `Codec` | `encoding_returns(a)` | `encode(a)` is `Some`, and `decode` of it gives `a` |
| | `decoding_is_canonical::<T>(wire)` | `decode(wire)` is `None`, or a value that encodes to `wire` |
| | `equal_matches_encoding(a, b)` | `a == b` exactly if `encode(a) == encode(b)` |

- **Which laws a type needs.** Those of its trait and of every trait that this one requires, as [M7](SPEC.md#which-laws-may-a-generic-function-assume) lists them. The bounds of a function ask for less: `add_is_commutative` accepts any `Additive`, but joining lists is an addition too, and its order matters.
- **Some hold without saying much.** `equal_is_transitive` is true for any three different values, `inverse_is_exact` for `None` and `decoding_is_canonical` for refused bytes. Random samples of a large type hit little else, so add a small domain where you can. For a large encoding, encode a sampled value, change its bytes and pass them to `decoding_is_canonical`.
- **Exact and partial types.** A checked integer or your own `assert` can stop inside a law, and then the property fails with that input. Keep the inputs in range. `Rational` and `Modular` return a `Result` and implement no trait of a ring. To test such a type, wrap it as [these fixtures](../../crates/milkybar-cli/tests/fixtures/laws/suites.mb) do.
- **No encoding.** `encoding_returns` is false for a value without one, such as the identity of a curve. Leave it out with `where`.
- **Opaque types.** A property can't sample one. Build it from sampled parts.
- **Secrets.** A law takes a secret where the operations of the type do, except those that join two conditions: `equal_is_transitive`, `zero_is_neutral`, `neg_is_inverse`, `one_is_neutral`, `mul_distributes`, `zero_absorbs`, the two about `inverse`, `encoding_returns` and `decoding_is_canonical`. The answer is secret if an argument is.

A passing law is a test result, `exhaustive` or `sampled` as the [report](SPEC.md#reproducible-sampling) says. It is never a proof, and `scan` doesn't read it. [Check every input](../tutorials/04-properties.md#check-the-laws-of-a-type) finds a mistake with one.

## Cryptography

The modules under `std/crypto/` put one shape over the schemes of the next four sections. Sizes are in the types, each kind of scheme has its own directory, and all schemes of a kind use the same names. They call the [older modules](#hashes), so the bytes are the same.

```milkybar
import "std/crypto/aead/chacha20_poly1305.mb" as aead;
import "std/crypto/hash.mb" as hash;

fn is_published(file: bytes, digest: [u8; 32]) -> bool {
    return hash::sha256(file) == digest;
}

fn note_length(key: [u8; 32], nonce: [u8; 12], sealed: bytes) -> Option<u64> {
    if !aead::can_open(key, nonce, b"note", sealed) {
        return Option::None;
    }
    return Option::Some(len(aead::open(key, nonce, b"note", sealed)));
}

test "an empty note is not a refused one" {
    let key = [1u8; 32];
    let nonce = [2u8; 12];
    let sealed = declassify(aead::seal(key, nonce, b"note", b""), "a ciphertext is public");
    assert(note_length(key, nonce, sealed) == Option::Some(0));
    assert(note_length(key, nonce, sealed + b"\x00") == Option::None);
    assert(!is_published(b"a file", [0; 32]));
}
```

| Module | Exports | Failure |
|---|---|---|
| `crypto/hash` | `sha256`, `sha512`, `sha3_256`, `keccak_256`, each from `bytes` to `[u8; 32]` or `[u8; 64]` | None |
| `crypto/mac/hmac_sha256` | `tag(key: [u8; N], message)`, `verify(key, message, expected: [u8; 32])` | `verify` is `false` |
| `crypto/kdf/hkdf_sha256` | `extract(salt, input)`, `expand::<N>(key: [u8; 32], info)`, `derive::<N>(salt, input, info)` | An N that isn't 1 to 8,160 is a compile error. |
| `crypto/aead/chacha20_poly1305` | `seal(key: [u8; 32], nonce: [u8; 12], ad, message)`; `can_open` and `open` with `sealed` in place of `message`; `open_array::<N>` with `opened(result)` and `message(result)` | `can_open` or `opened` is `false`. `open` and `message` then reject. |
| `crypto/exchange/x25519` | `public_key(secret_key)`, `agree(secret_key, public_key)`, `agreed(result)`, `shared_secret(result)` | `agreed` is `false` for an all-zero secret. `shared_secret` then rejects. |
| `crypto/kem/dhkem_x25519_hkdf_sha256` | `public_key(secret_key)`, `ciphertext(public_key, randomness)`, `encapsulate(public_key, randomness)`, `decapsulate(secret_key, ciphertext)`, `agreed(result)`, `key(result)` | As for the exchange, with `key` |
| `crypto/signature/ed25519` | `public_key(secret_key)`, `sign(secret_key, message) -> [u8; 64]`, `verify(public_key, message, signature)` | `verify` is `false` |
| `crypto/signature/bip340` | `public_key(secret_key) -> Option<[u8; 32]>`, `sign(secret_key, message, aux) -> Option<[u8; 64]>`, `verify` | `None` for a secret key of zero or at least the group order. `verify` is `false`. |
| `crypto/signature/ecdsa_secp256k1` | `public_key(secret_key) -> Option<[u8; 33]>`, `sign(secret_key, message) -> Option<Signature>`, `der(signature) -> bytes`, `verify` with a `bytes` signature. `Signature` is opaque, with `==` and `Codec`. | As for BIP 340 |

No failure says why. A wrong tag, a short ciphertext and a plaintext that isn't N bytes long are all just "not opened".

**Why a plaintext has no `Option`.** The VM can't hold `bytes` in an `Option` or a structure ([X10](SPEC.md#byte-buffers)), and an `Option` has one label for all of it, so you couldn't match on one with a secret inside without releasing the secret ([E10](SPEC.md#secrecy-labels)). For a plaintext of any length, ask `can_open` first and then call `open`. If you skip the question, a bad message rejects; it never gives you an empty buffer. Each call decrypts, so asking costs as much as opening. If you know the length, `open_array::<N>` decrypts once. Its result, like `Agreement`, is opaque: you can read the flag, and reading the secret without success rejects.

**Secrets.** Keys, `randomness`, `aux`, and the inputs of `extract` and `derive` may be secret, and so may a message to hash, authenticate or encrypt. A secret message to BIP 340 or ECDSA signing, and any secret argument of a signature `verify`, is refused. Tags, derived keys, ciphertexts and plaintexts come back secret. A public key, a KEM ciphertext and an Ed25519 signature are secret if the key was labelled. So are BIP 340 signatures and ECDSA public keys, which you release before you `match`: `match declassify(bip340::sign(key, message, aux), "the signature is published")`. The new modules release three facts: whether a tag is right, whether a message opens and whether a public key is refused. The modules below them add their [own](../../lib/lang/README.md).

**Your part.** Never use a nonce twice with one key. Use fresh `randomness` for each encapsulation, and a fresh `aux` if you can. Derive a key from a `shared_secret` instead of using it directly. A digest shows that a file matches, not who published it. To send an ECDSA signature, send the `Option<Signature>` that `sign` gives, with `reveal`. A `Signature` travels as 72 bytes, the DER and then zeros. A delivery with another length or padding is rejected, and `verify(key, message, ecdsa::der(signature))` judges the rest. ECDSA accepts high S, so a valid signature can be changed into another valid one.

**Limits.** On the `default` profile an array in a call is limited to about 1,000 bytes, which bounds N well below 8,160. The [library README](../../lib/lang/README.md) has the cost of each function and its standard. [download.mb](../../examples/unified/download.mb) is a complete program.

`scan` has no theory for these calls. In a protocol with goals, use a [declared primitive](#declared-primitives-and-library-calls).

## Messages and votes

`std/protocol/transcript.mb` and `std/protocol/envelope.mb` hold what most protocols write by hand. `std/protocol/vote.mb` is a role that uses both.

| Module | Exports | Failure and limits |
|---|---|---|
| `std/protocol/transcript.mb` | `begin(label)`, `add(transcript, part)`, `add_array(transcript, part)`, `add_integer(transcript, x)` | Bytes to hash or sign. Each part has its length in front, so different lists of parts never give the same bytes. |
| `std/protocol/envelope.mb` | `Header` with `session`, `sequence` and `sender`; `Envelope<T>` with `header` and `body`; `check(header, session, sender, last) -> Result<u64, Refusal>`; `add_header(statement, header)` | `Refusal` is `OtherSession`, `OtherMember`, `Repeat` or `Skipped`. |
| `std/protocol/vote.mb` | `role Voter<N, OPTIONS>(index me, peer host, peer group[N])`, `session_of(topic, fresh)`, `outcome(ballots) -> Result<u64, Undecided>` | `Undecided` is `Open` or `Tie`. The role rejects a repeated or misdirected ballot, which stops the run. Each vote needs a `host` of its own, because the session belongs to the host. |

The transcript functions, `add_header` and `session_of` take secrets, and the result is then secret. `check` and `outcome` branch on every argument, so they take none. The digest of this statement is what a member would sign:

```milkybar
import "std/protocol/envelope.mb" as envelope;
import "std/protocol/transcript.mb" as transcript;
import "std/sha256.mb" as sha;

fn statement(header: envelope::Header, meters: u64) -> [u8; 32] {
    let named = envelope::add_header(transcript::begin(b"harbour/depth/1"), header);
    return sha::sha256_msg(transcript::add_integer(named, meters));
}

test "a reading counts once and only in its session" {
    let session = [7u8; 32];
    let first = envelope::Header { session: session, sequence: 0, sender: 2 };
    let second = envelope::Header { session: session, sequence: 1, sender: 2 };
    assert(envelope::check(first, session, 2, Option::None) == Result::Ok(0));
    assert(envelope::check(second, session, 2, Option::Some(0)) == Result::Ok(1));
    let repeat = envelope::check(first, session, 2, Option::Some(0));
    assert(repeat == Result::Err(envelope::Refusal::Repeat));
    let elsewhere = envelope::check(first, [8; 32], 2, Option::None);
    assert(elsewhere == Result::Err(envelope::Refusal::OtherSession));
    assert(statement(first, 12) != statement(second, 12));
}
```

[club_date.mb](../../examples/unified/club_date.mb) and [club_budget.mb](../../examples/unified/club_budget.mb) are two protocols in which three members vote with the same `Voter`.

**`Voter` authenticates nobody.** The sender index is a claim, not an identity ([H10](SPEC.md#which-participant-is-this)), so a forged ballot counts and takes the place of the genuine one. A send to the group isn't an agreed broadcast ([H12](SPEC.md#sending-to-a-family)), so two honest members can accept different results. To authenticate a sender, sign the statement in a role of your own ([H11](SPEC.md#which-participant-is-this)). The [library README](../../lib/lang/README.md) has the exact bytes, the cost and the rest of these limits.

## Hashes

| Module | Exports |
|---|---|
| `std/sha256.mb` | `sha256_msg(msg: bytes) -> [u8; 32]`; `Sha256State` with `sha256_init`, `sha256_update_bytes`, `sha256_update_arr32`, `sha256_final`; `sha256_hmac32_1`, `sha256_hmac32_2`, `sha256_hmac32_4` |
| `std/sha512.mb` | `sha512_msg(msg: bytes) -> [u8; 64]`; `Sha512State` with `sha512_init`, `sha512_update_bytes`, `sha512_update_arr32`, `sha512_final` |
| `std/keccak.mb` | `sha3_256`, `keccak_256`, `shake256(msg, out_len) -> [u8; 512]`; `keccak_f`, `load_state`, `store_state`; `eq32`, `eq200`, `eq_prefix512` |

Treat the state structures as opaque: their fields are readable, but only the functions keep them consistent. `shake256` pads its array with zeros after `out_len`. `keccak_256` is original Keccak, not SHA3-256.

[commit_reveal.mb](../../examples/unified/commit_reveal.mb) builds a commitment with the streaming SHA-256 functions.

## Merkle trees

`std/merkle.mb` is the tree hash of [RFC 9162, section 2.1](https://www.rfc-editor.org/rfc/rfc9162#section-2.1) over SHA-256. One root hash stands for a whole list, and a short proof shows that an entry is in it.

| Export | Result |
|---|---|
| `leaf(entry: bytes) -> [u8; 32]` | The hash of an entry |
| `node(left: [u8; 32], right: [u8; 32]) -> [u8; 32]` | The hash of two subtrees. Its prefix differs from the one of `leaf`. |
| `root(leaves: Vec<[u8; 32], N>) -> [u8; 32]` | The root of a list of leaf hashes, which may be empty |
| `prove(leaves: Vec<[u8; 32], N>, index: u64) -> Option<Vec<[u8; 32], bit_len(N - 1)>>` | The inclusion proof, or `None` if there is no entry at `index`. A capacity of 0 is a compile error. |
| `verify(entry: bytes, index: u64, size: u64, proof: Vec<[u8; 32], D>, root_hash: [u8; 32]) -> bool` | Whether the proof leads from this entry at this index to the root. False for a size of 0, an index at or above the size, and a short or long proof. |

```milkybar
import "std/collections/vec.mb" as vec;
import "std/merkle.mb" as merkle;
import "std/option.mb" as option;

test "milk is on the list, and salt is not" {
    let leaves: Vec<[u8; 32], 2> = vec::from_array([merkle::leaf(b"tea"), merkle::leaf(b"milk")]);
    let root = merkle::root(leaves);
    let proof = option::unwrap_or(merkle::prove(leaves, 1), Vec::empty());
    assert(merkle::verify(b"milk", 1, 2, proof, root));
    assert(!merkle::verify(b"salt", 1, 2, proof, root));
}
```

- **Get the root and the size from someone you trust, together.** A proof can fit a wrong size, because the root doesn't contain it.
- **None of them traps.** The entry, the root and the two arguments of `node` may be secret. The list, the proof, the index and the size must be public.
- **Limits.** On the `default` profile, `root` and `prove` take up to 30 entries, and `verify` up to 30 hashes, which is enough for 2^30 entries.
- **Not included.** There is no consistency proof (section 2.1.4) between two sizes of a list.

[release_log.mb](../../examples/unified/release_log.mb) looks up a software release and has [its own page](../reference/release-log.md). The [library README](../../lib/lang/README.md) lists the gas.

## MAC, key derivation and encryption

| Module | Signature | Notes |
|---|---|---|
| `std/hmac_sha256.mb` | `mac(key: secret bytes, msg: bytes) -> secret [u8; 32]` | Compare tags as `[u8; 32]`; that `==` is constant-time, [as the specification means it](SPEC.md#secrecy-labels). |
| `std/hmac_sha256.mb` | `bytes32(a: [u8; 32]) -> bytes` | Converts an array to `bytes`. |
| `std/hkdf_sha256.mb` | `extract(salt: secret bytes, ikm: secret bytes) -> secret [u8; 32]` | RFC 5869 |
| `std/hkdf_sha256.mb` | `expand(prk: secret bytes, info: bytes, l: u64) -> secret bytes` | Traps if `l` > 8,160. |
| `std/chacha20_poly1305.mb` | `enc(key: secret [u8; 32], nonce: [u8; 12], ad: bytes, m: bytes) -> secret bytes` | Ciphertext followed by a 16-byte tag |
| `std/chacha20_poly1305.mb` | `dec(key: secret [u8; 32], nonce: [u8; 12], ad: bytes, c: bytes) -> secret bytes` | [Empty on failure](#an-empty-decryption-result-is-ambiguous) |

You choose every nonce. Never reuse one with the same key; the library doesn't check.

A role can't keep a `bytes` value. Compute with it inside a function and hand back fixed arrays ([X10](SPEC.md#byte-buffers)).

## Key agreement

| Module | Signature | Failure |
|---|---|---|
| `std/x25519.mb` | `x25519(k: secret [u8; 32], u: [u8; 32]) -> [u8; 32]`, `base(k)` | [No check](#failed-results-that-still-hold-bytes) for a zero result |
| `std/dhkem_x25519_hkdf_sha256.mb` | `pk(sk)`, `encaps(pk, r)`, `key(pk, r)`, `decaps(sk, c)`; `Shared { ok, k }` | `key` and `decaps` set `ok` to false for an all-zero Diffie-Hellman output. |
| `std/ecdh_secp256k1.mb` | `ecdh_shared(public_der: bytes, scalar: secret bytes) -> EcdhRes { ok, b }`, `ecdh_eq(r, want)` | `ok` is false for a bad key, point or scalar, and `b` is zero. |

In the DHKEM module `r` is the ephemeral secret key itself, so use a fresh one each time. A changed ciphertext normally gives a different key, not a failure. Confirm the key with a MAC or AEAD ([Y10](SPEC.md#declared-primitives)). `public_der` is a SubjectPublicKeyInfo in strict DER, and the result is the x coordinate, so derive a key from it before use.

## Signatures

| Module | Signatures | Format |
|---|---|---|
| `std/ed25519_sig.mb` | `ed25519_public_key(seed) -> Ed25519Key { ok, b }`, `ed25519_sign(seed, msg) -> Ed25519Sig { ok, b }`, `ed25519_verify(pk, msg, sig) -> bool`, `ed25519_key_eq`, `ed25519_sig_eq` | RFC 8032. 32-byte seed and key, 64-byte signature. Verification is strict about encodings and subgroup. |
| `std/bip340.mb` | `bip340_key(sk) -> Bip340Key { ok, b }`, `bip340_sign(sk, msg, aux) -> Bip340Sig { ok, b }`, `bip340_verify(pk, msg, sig) -> bool`, `bip340_key_eq`, `bip340_sig_eq` | BIP 340. x-only key, 32-byte `aux`, 64-byte signature. |
| `std/ecdsa_secp256k1.mb` | `ecdsa_public_key(sk) -> EcdsaKeyRes { ok, e }`, `ecdsa_sign(sk, msg) -> EcdsaSig { ok, len, b }`, `ecdsa_verify(pk, msg, sig) -> bool`, `ecdsa_der_eq` | SHA-256, deterministic (RFC 6979). `e` is a compressed point; `b` holds `len` bytes of DER. |

Seeds, secret keys and `aux` are `secret bytes`; messages, public keys and signatures passed to `verify` are `bytes`. A wrong-length or out-of-range secret sets `ok` to false. ECDSA signing emits low S, but verification also accepts high S, so don't treat signature bytes as a unique identifier.

## Low-level curve arithmetic

Prefer the group or signature modules. If you do need these: names ending in `_vartime` run in time that depends on their inputs, so give them public data only. `emul` and `pmul` are written to be constant-time in the scalar. `pmul` still compares its point with the generator, so the point must be public.

| Module | Group | Exports |
|---|---|---|
| `std/ed25519.mb` | Types and constants | `FRes`, `EPoint`, `ERes`, `P`, `L`, `D`, `SQRTM1`, `B`, `ED_DESC` |
| | Integers | `borrow_mask`, `ct_eq_mask`, `ct_select`, `ct_reduce`, `addmod`, `submod`, `mulmod`, `powmod` |
| | Field | `fe_add`, `fe_sub`, `fe_mul`, `fe_inv`, `fe_pow_p58`, `fres_bad`, `fadd`, `fsub`, `fmul`, `fneg`, `finv` |
| | Scalar | `sadd`, `ssub`, `smul`, `sneg`, `sinv`, `sreduce`, `sreduce_wide`, `sreduce_le64` |
| | Points | `identity`, `eadd`, `eneg`, `emul`, `emul_vartime`, `emul_double_vartime`, `epoint_eq`, `emul_checked` |
| | Bytes | `from_le32`, `to_le32`, `encode`, `decode`, `decode_strict`, `eres_bad`, `eq32` |
| `std/secp256k1.mb` | Types and constants | `FRes`, `Point`, `PRes`, `Enc`, `P`, `N`, `G`, `INF`, `SECP_DESC` |
| | Integers | `borrow_mask`, `ct_eq_mask`, `ct_select`, `ct_reduce`, `addmod`, `submod`, `mulmod`, `powmod` |
| | Field and scalar | `fres_bad`, `fadd`, `fsub`, `fmul`, `fneg`, `finv`, `sadd`, `ssub`, `smul`, `sneg`, `sinv`, `sreduce_wide` |
| | Points | `pneg`, `pdbl`, `padd`, `pmul`, `pmul_double_vartime`, `pmul_checked`, `point_eq` |
| | Bytes | `from_be32`, `to_be32`, `be_at`, `encode`, `decode`, `enc_eq`, `pres_bad` |
| `std/ristretto255.mb` | All | `rist_le_at`, `rist_sqrt_ratio`, `rist_decode`, `rist_encode`, `rist_eq`, `rist_from_uniform` |

## Compiler and VM support

These are listed so you can recognise them in a trace or an audit. Don't build an interface on them.

| Module | Used for | Exports |
|---|---|---|
| `std/prims.mb` | VM precompiles. A secret modulus, or a secret scalar to a `_vt` function, is refused (case C94). | Types `PrimRes`, `PrimCurve`, `PrimSw`, `PrimTe`, `PrimSwRes`, `PrimTeRes`; `prim_fadd`, `prim_fsub`, `prim_fmul`, `prim_finv`, `prim_fpow`, `prim_fsqrt`; `prim_sw_add`, `prim_sw_dbl`, `prim_sw_on_curve`, `prim_sw_to_affine`, `prim_sw_smul`, `prim_sw_smul_vt`, `prim_sw_msm_vt2`; `prim_te_add`, `prim_te_dbl`, `prim_te_neg`, `prim_te_on_curve`, `prim_te_smul`, `prim_te_smul_vt`, `prim_te_msm_vt2` |
| `std/mb_wire.mb` | Hash framing | `mb_le`, `mb_bytes32`, `mb_item`, `mb_id`, `mb_item_bytes` |
| `std/mb_sealed.mb` | Plaintext format of a declared `aead` | `seal`, `open` |
| `std/mb_ristretto255.mb`, `std/mb_secp256k1.mb` | Protocol wire format; the two export the same names | `MBG_Q`, `MBG_POINT_LEN`, `MBG_WIDE_LEN`; `mbg_domain`, `mbg_scalar_encode`, `mbg_scalar_from32`, `mbg_scalar_from_wide`, `mbg_encode`, `mbg_decode`, `mbg_encodable`, `mbg_wire_bytes`, `mbg_point_bytes`, `mbg_item_point`, `mbg_add`, `mbg_neg`, `mbg_mul`, `mbg_eq`, `mbg_generator`; `mb_item_scalar`, `mb_hash_bytes`, `mb_hash_scalar`, `mb_scalar_from_wide`, `mb_scalar_decode` |
| `std/mbs_ed25519.mb` | Declared `sig` with fixed-size arrays | `mbs_ed25519_pk`, `mbs_ed25519_sign`, `mbs_ed25519_verify` |
| `std/mbs_bip340.mb` | Declared `sig` with fixed-size arrays; signs with an all-zero `aux` | `mbs_bip340_pk`, `mbs_bip340_sign`, `mbs_bip340_verify` |
| `std/counter.mb` (not importable) | The `Counter` type | `Counter`, `next`, `be_bytes`, `item` |
| `std/groups/none.mb` (not importable) | `hash` without a group | `digest`, `default_digest` |

## What the tests show

A test shows what happened for its inputs. No library module is formally verified. These are separate facts, and none follows from another:

| Column | Means | Does not mean |
|---|---|---|
| **Runs on** | Its tests run on the interpreter, on the VM or on both. The VM needs no extra option. | Its results are right |
| **Engines agree** | Both gave the same results, errors and traps on the tested inputs ([V3](SPEC.md#execution)) | Both are right |
| **Reference** | It matched published vectors or an independent implementation | Every input was tried |
| **Exhaustive** | A property ran on every input of the named finite domain | It holds for larger domains |
| **Secret-safe** | No secret reached a branch or an address except through a `declassify`, as the checker reports or as the traces of a few sampled secrets show | It is proved, or the hardware leaks nothing |
| **Known to `scan`** | The engine has a model of the declared primitive or group. A library call has none ([K2](SPEC.md#values-outside-the-engine-input)). | A protocol that uses it is secure |

Each entry links to its test or script. Hover over a link for the name to look for in that file. A link to `check-lower-libs.sh` without a name means that the script runs every test of the module on both engines, the VM on its default profile. It prints one row for each module and fails if one has no test, or if a test did not run to the end. "None" means that no such result is recorded.

| Module | Class | Runs on | Engines agree | Reference | Exhaustive | Secret-safe | Known to `scan` |
|---|---|---|---|---|---|---|---|
| `algebra` | Public | [both](../../crates/milkybar-proto/tests/curve.rs "every_library_test_of_a_group_agrees_on_the_interpreter_and_the_vm") | [its tests](../../crates/milkybar-proto/tests/curve.rs "every_library_test_of_a_group_agrees_on_the_interpreter_and_the_vm") | [exact integers in Python](../../crates/milkybar-proto/tests/mathematics.rs "algebra_has_the_values_of_exact_integers") | [laws of a field of 5](../../crates/milkybar-cli/tests/fixtures/laws/library.mb "property named_fields"), [every byte read as `bool`, `i8` and a field](../../crates/milkybar-cli/tests/fixtures/laws/library.mb "property one_byte") | checker: [every function](../../crates/milkybar-proto/tests/mathematics.rs "the_library_page_says_which_parameters_accept_a_secret"), trace: [fields](../../scripts/check-lower-libs.sh "ct_library_algebra"), [their bytes](../../scripts/check-lower-libs.sh "ct_library_encode") with a released variant | none |
| `binary` | Public | [both](../../crates/milkybar-proto/tests/curve.rs "every_library_test_of_a_group_agrees_on_the_interpreter_and_the_vm") | [its tests](../../crates/milkybar-proto/tests/curve.rs "every_library_test_of_a_group_agrees_on_the_interpreter_and_the_vm"), [small rings](../../crates/milkybar-proto/tests/quotient.rs "m24_small_binary_rings_agree_with_polynomial_arithmetic") | [polynomial arithmetic in Rust](../../crates/milkybar-proto/tests/quotient.rs "m24_small_binary_rings_agree_with_polynomial_arithmetic") | [inverses in 13 rings of degree 1 to 8](../../crates/milkybar-proto/tests/quotient.rs "m24_small_binary_rings_agree_with_polynomial_arithmetic") | checker: [every function](../../crates/milkybar-proto/tests/mathematics.rs "the_library_page_says_which_parameters_accept_a_secret"), trace: [`+`, `-` and `*`](../../scripts/check-lower-libs.sh "ct_library_binary") | none |
| `bytes` | Public | [both](../../crates/milkybar-proto/tests/library_bytes.rs "the_tests_of_the_module_and_of_the_label_printer_agree_on_both_engines") | [its tests](../../crates/milkybar-proto/tests/library_bytes.rs "the_tests_of_the_module_and_of_the_label_printer_agree_on_both_engines"), [a record with a structure](../../crates/milkybar-proto/tests/library_bytes.rs "a_structure_is_read_at_an_offset_or_refused_with_a_reason") | [integers from Rust](../../crates/milkybar-proto/tests/library_bytes.rs "integers_have_the_bytes_that_rust_gives_them") of 16 to 128 bits | [every `u8`, and prefixed fields of 0 to 255 bytes](../../crates/milkybar-cli/tests/unified/records.rs "property any_length") | checker: [the conversions](../../crates/milkybar-proto/tests/library_bytes.rs "a_secret_reaches_no_sink_in_a_conversion"), trace: [a key in a record](../../crates/milkybar-lower/tests/constant_time.rs "a_key_in_a_record_is_moved_in_constant_time") | none |
| `collections/array` | Public | [both](../../crates/milkybar-proto/tests/collections.rs "each_collection_module_agrees_on_the_interpreter_and_the_vm") | [its tests](../../crates/milkybar-proto/tests/collections.rs "each_collection_module_agrees_on_the_interpreter_and_the_vm") | none | [lists of five values below 4](../../crates/milkybar-cli/tests/fixtures/library/small.mb "property an_array_is_searched"), [ranges with ends below 8](../../crates/milkybar-cli/tests/fixtures/library/small.mb "property a_range_is_filled_or_copied_or_refused") | checker: [all but `find`](../../crates/milkybar-proto/tests/collections.rs "e10_a_collection_helper_takes_a_secret_only_where_it_does_not_branch"), trace: [`count`, `contains` and `reverse`](../../scripts/check-lower-libs.sh "ct_library_array"), [`fill` and `copy_part`](../../scripts/check-lower-libs.sh "ct_library_array_parts") with a released variant | none |
| `collections/count` | Public | [both](../../scripts/check-lower-libs.sh) | [its tests](../../scripts/check-lower-libs.sh), [a role](../../crates/milkybar-proto/tests/collections.rs "a_role_and_a_test_count_flags_of_any_length") | [Python, up to 300 flags](../../crates/milkybar-proto/tests/mathematics.rs "count_true_has_the_values_of_python") | [all lists of 12 flags](../../crates/milkybar-cli/tests/fixtures/library/small.mb "property a_count_adds_one_for_each_true_flag") | checker: [five secret flags](../../crates/milkybar-proto/tests/collections.rs "counting_secret_flags_does_not_branch_on_them"), trace: [five flags](../../scripts/check-lower-libs.sh "ct_library_count") | none |
| `collections/slots` | Public | [both](../../scripts/check-lower-libs.sh) | [its tests](../../scripts/check-lower-libs.sh) | none | [eight slots](../../crates/milkybar-cli/tests/fixtures/library/small.mb "property slots_count_what_is_filled") | none | none |
| `collections/vec` | Public | [both](../../crates/milkybar-proto/tests/collections.rs "each_collection_module_agrees_on_the_interpreter_and_the_vm") | [its tests](../../crates/milkybar-proto/tests/collections.rs "each_collection_module_agrees_on_the_interpreter_and_the_vm") | none | [two lists of up to 3 flags in a capacity of 4](../../crates/milkybar-cli/tests/fixtures/library/small.mb "property a_vec_takes_all_or_nothing") | checker: [the element that `contains` looks for](../../crates/milkybar-proto/tests/collections.rs "e10_a_collection_helper_takes_a_secret_only_where_it_does_not_branch"), trace: [`contains`](../../scripts/check-lower-libs.sh "ct_library_vec") | none |
| `crypto/aead/chacha20_poly1305` | Public | [both](../../crates/milkybar-proto/tests/library_crypto.rs "the_tests_of_each_module_agree_on_both_engines_and_leak_nothing") | [its tests](../../crates/milkybar-proto/tests/library_crypto.rs "the_tests_of_each_module_agree_on_both_engines_and_leak_nothing"), [vectors](../../crates/milkybar-proto/tests/library_crypto.rs "a_pinned_message_opens") | [another implementation, with changed messages](../../crates/milkybar-proto/tests/library_crypto.rs "a_message_that_another_implementation_refuses_does_not_open") | none | checker: [secret arguments](../../crates/milkybar-proto/tests/library_crypto.rs "e10_a_secret_input_reaches_no_sink"), trace: [all four functions](../../scripts/check-lower-libs.sh "ct_crypto_open_array_refused") with a released check | none |
| `crypto/exchange/x25519` | Public | [both](../../crates/milkybar-proto/tests/library_crypto.rs "the_tests_of_each_module_agree_on_both_engines_and_leak_nothing") | [its tests](../../crates/milkybar-proto/tests/library_crypto.rs "the_tests_of_each_module_agree_on_both_engines_and_leak_nothing"), [vectors](../../crates/milkybar-proto/tests/library_crypto.rs "x25519_agrees_or_refuses_like_another_implementation") | [another implementation, with refused keys](../../crates/milkybar-proto/tests/library_crypto.rs "x25519_agrees_or_refuses_like_another_implementation") | none | checker: [secret arguments](../../crates/milkybar-proto/tests/library_crypto.rs "e10_a_secret_input_reaches_no_sink"), trace: [both functions](../../scripts/check-lower-libs.sh "ct_crypto_agree") | none |
| `crypto/hash` | Public | [both](../../crates/milkybar-proto/tests/library_crypto.rs "the_tests_of_each_module_agree_on_both_engines_and_leak_nothing") | [its tests](../../crates/milkybar-proto/tests/library_crypto.rs "the_tests_of_each_module_agree_on_both_engines_and_leak_nothing"), [vectors](../../crates/milkybar-proto/tests/library_crypto.rs "hashes_have_the_pinned_digests") | [hashlib, and the vectors of `keccak`](../../crates/milkybar-proto/tests/library_crypto.rs "hashes_have_the_pinned_digests") | none | checker: [secret arguments](../../crates/milkybar-proto/tests/library_crypto.rs "e10_a_secret_input_reaches_no_sink"), trace: [`sha256`](../../scripts/check-lower-libs.sh "ct_library_sha256"), [`sha512`](../../scripts/check-lower-libs.sh "ct_library_sha512"), [`sha3_256`](../../scripts/check-lower-libs.sh "ct_library_sha3_256"), [`keccak_256`](../../scripts/check-lower-libs.sh "ct_library_keccak_256") | none |
| `crypto/kdf/hkdf_sha256` | Public | [both](../../crates/milkybar-proto/tests/library_crypto.rs "the_tests_of_each_module_agree_on_both_engines_and_leak_nothing") | [its tests](../../crates/milkybar-proto/tests/library_crypto.rs "the_tests_of_each_module_agree_on_both_engines_and_leak_nothing"), [vectors](../../crates/milkybar-proto/tests/library_crypto.rs "hkdf_has_the_pinned_keys") | [another implementation](../../crates/milkybar-proto/tests/library_crypto.rs "hkdf_has_the_pinned_keys") | none | checker: [secret arguments](../../crates/milkybar-proto/tests/library_crypto.rs "e10_a_secret_input_reaches_no_sink"), trace: [all three functions](../../scripts/check-lower-libs.sh "ct_crypto_derive") | none |
| `crypto/kem/dhkem_x25519_hkdf_sha256` | Public | [both](../../crates/milkybar-proto/tests/library_crypto.rs "the_tests_of_each_module_agree_on_both_engines_and_leak_nothing") | [its tests](../../crates/milkybar-proto/tests/library_crypto.rs "the_tests_of_each_module_agree_on_both_engines_and_leak_nothing"), [vectors](../../crates/milkybar-proto/tests/library_crypto.rs "dhkem_has_the_pinned_keys") | [RFC 9180 example and another implementation](../../crates/milkybar-proto/tests/library_crypto.rs "dhkem_has_the_pinned_keys") | none | checker: [secret arguments](../../crates/milkybar-proto/tests/library_crypto.rs "e10_a_secret_input_reaches_no_sink"), trace: [all four functions](../../scripts/check-lower-libs.sh "ct_crypto_decapsulate") | none |
| `crypto/mac/hmac_sha256` | Public | [both](../../crates/milkybar-proto/tests/library_crypto.rs "the_tests_of_each_module_agree_on_both_engines_and_leak_nothing") | [its tests](../../crates/milkybar-proto/tests/library_crypto.rs "the_tests_of_each_module_agree_on_both_engines_and_leak_nothing"), [vectors](../../crates/milkybar-proto/tests/library_crypto.rs "hmac_has_the_pinned_tags_and_refuses_others") | [Python `hmac`](../../crates/milkybar-proto/tests/library_crypto.rs "hmac_has_the_pinned_tags_and_refuses_others") | none | checker: [secret arguments](../../crates/milkybar-proto/tests/library_crypto.rs "e10_a_secret_input_reaches_no_sink"), trace: [both functions](../../scripts/check-lower-libs.sh "ct_crypto_mac_refused") with a released check | none |
| `crypto/signature/bip340` | Public | [both](../../crates/milkybar-proto/tests/library_crypto.rs "the_tests_of_each_module_agree_on_both_engines_and_leak_nothing"), interpreter with [more fuel](12a-known-limitations.md#interpreter-budget) | [its tests](../../crates/milkybar-proto/tests/library_crypto.rs "the_tests_of_each_module_agree_on_both_engines_and_leak_nothing"), [vectors](../../crates/milkybar-proto/tests/library_crypto.rs "bip340_has_the_pinned_keys_and_signatures") | [all 19 BIP 340 vectors](../../crates/milkybar-proto/tests/library_crypto.rs "bip340_has_the_pinned_keys_and_signatures") | none | checker: [secret arguments](../../crates/milkybar-proto/tests/library_crypto.rs "e10_a_secret_input_reaches_no_sink"), trace: [key and signature](../../scripts/check-lower-libs.sh "ct_crypto_bip340_sign"), with released validity checks | none |
| `crypto/signature/ecdsa_secp256k1` | Public | [both](../../crates/milkybar-proto/tests/library_crypto.rs "the_tests_of_each_module_agree_on_both_engines_and_leak_nothing"), interpreter with [more fuel](12a-known-limitations.md#interpreter-budget) | [its tests](../../crates/milkybar-proto/tests/library_crypto.rs "the_tests_of_each_module_agree_on_both_engines_and_leak_nothing"), [vectors](../../crates/milkybar-proto/tests/library_crypto.rs "ecdsa_has_the_pinned_keys_and_signatures") | [generated](../../crates/milkybar-proto/tests/library_crypto.rs "ecdsa_has_the_pinned_keys_and_signatures") and [Wycheproof vectors](../../crates/milkybar-proto/tests/library_crypto.rs "ecdsa_judges_each_wycheproof_signature"), [deliveries](../../crates/milkybar-proto/tests/library_crypto.rs "m25_a_delivered_ecdsa_signature_has_one_encoding_and_never_traps") | none | checker: [secret arguments](../../crates/milkybar-proto/tests/library_crypto.rs "e10_a_secret_input_reaches_no_sink"), trace: [key and signature](../../scripts/check-lower-libs.sh "ct_crypto_ecdsa_sign"), with released validity checks | none |
| `crypto/signature/ed25519` | Public | [both](../../crates/milkybar-proto/tests/library_crypto.rs "the_tests_of_each_module_agree_on_both_engines_and_leak_nothing"), interpreter with [more fuel](12a-known-limitations.md#interpreter-budget) | [its tests](../../crates/milkybar-proto/tests/library_crypto.rs "the_tests_of_each_module_agree_on_both_engines_and_leak_nothing"), [vectors](../../crates/milkybar-proto/tests/library_crypto.rs "ed25519_has_the_pinned_keys_and_signatures") | [RFC 8032](../../crates/milkybar-proto/tests/library_crypto.rs "ed25519_has_the_signatures_of_rfc_8032") and [Wycheproof vectors](../../crates/milkybar-proto/tests/library_crypto.rs "ed25519_judges_each_wycheproof_signature_of_64_bytes") | none | checker: [secret arguments](../../crates/milkybar-proto/tests/library_crypto.rs "e10_a_secret_input_reaches_no_sink"), trace: [key and signature](../../scripts/check-lower-libs.sh "ct_crypto_ed25519_sign") | none |
| `curve` | Public | [both](../../crates/milkybar-proto/tests/curve.rs "every_library_test_of_a_group_agrees_on_the_interpreter_and_the_vm") | [its tests](../../crates/milkybar-proto/tests/curve.rs "every_library_test_of_a_group_agrees_on_the_interpreter_and_the_vm"), [multiples](../../crates/milkybar-proto/tests/curve.rs "m19_a_curve_agrees_with_every_multiple_of_its_generator") | [affine formulas in Rust](../../crates/milkybar-proto/tests/curve.rs "m19_a_curve_agrees_with_every_multiple_of_its_generator") | [every multiple of a generator of order 11](../../crates/milkybar-proto/tests/curve.rs "m19_a_curve_agrees_with_every_multiple_of_its_generator") | checker: [every function](../../crates/milkybar-proto/tests/mathematics.rs "the_library_page_says_which_parameters_accept_a_secret") | none |
| `encoding` | Public | [both](../../scripts/check-lower-libs.sh) | [its tests](../../scripts/check-lower-libs.sh), [byte orders](../../crates/milkybar-proto/tests/collections.rs "m25_a_wrapper_fixes_the_byte_order_of_a_field") | [exact integers in Python](../../crates/milkybar-proto/tests/mathematics.rs "encoding_has_the_bytes_of_exact_integers") | [both byte orders of a field of 3329](../../crates/milkybar-cli/tests/fixtures/laws/library.mb "property byte_orders"), [every two bytes read as one](../../crates/milkybar-cli/tests/fixtures/laws/library.mb "property two_bytes") | checker: [encoding a wrapped secret](../../crates/milkybar-proto/tests/collections.rs "a_wrapped_secret_is_encoded_without_a_branch"), trace: [both byte orders](../../scripts/check-lower-libs.sh "ct_library_byte_orders") with a released variant | none |
| `groups/ristretto255` | Public | [both](../../crates/milkybar-proto/tests/curve.rs "every_library_test_of_a_group_agrees_on_the_interpreter_and_the_vm"), interpreter with [more fuel](12a-known-limitations.md#interpreter-budget) | [its tests](../../crates/milkybar-proto/tests/curve.rs "every_library_test_of_a_group_agrees_on_the_interpreter_and_the_vm"), [protocols](../../crates/milkybar-proto/tests/group.rs "a_group_protocol_matches_the_kept_text_and_the_oracle") | [protocol runtime in Rust](../../crates/milkybar-proto/tests/group.rs "a_group_protocol_matches_the_kept_text_and_the_oracle") | none | checker: [products with a secret scalar](../../crates/milkybar-proto/tests/group.rs "secrecy_accepts_products_with_a_generator_and_refuses_to_send_other_secrets"), trace: [`k * G`](../../scripts/check-lower-libs.sh "ct_library_ristretto") with a released variant | as a [`group` line](../../crates/milkybar-cli/tests/scan_cli.rs "c119_login_and_its_changes_have_the_verdicts_of_j7"), [not by import](../../crates/milkybar-cli/tests/scan_cli.rs "m19_no_goal_of_a_protocol_over_an_imported_group_is_decided") |
| `groups/secp256k1` | Public | [both](../../crates/milkybar-proto/tests/curve.rs "every_library_test_of_a_group_agrees_on_the_interpreter_and_the_vm"), interpreter with [more fuel](12a-known-limitations.md#interpreter-budget) | [its tests](../../crates/milkybar-proto/tests/curve.rs "every_library_test_of_a_group_agrees_on_the_interpreter_and_the_vm"), [protocols](../../crates/milkybar-proto/tests/group.rs "m21_a_secp256k1_protocol_matches_the_kept_text_and_the_oracle") | [protocol runtime in Rust](../../crates/milkybar-proto/tests/group.rs "m21_a_secp256k1_protocol_matches_the_kept_text_and_the_oracle") | none | checker: [products with a secret scalar](../../crates/milkybar-proto/tests/group.rs "e3_secrecy_judges_products_over_secp256k1_alike"), trace: [`k * G` and `==`](../../scripts/check-lower-libs.sh "ct_library_secp") | as a [`group` line](../../scripts/check-examples.sh "examples/primitives/expected.txt") |
| `linear` | Public | [both](../../scripts/check-lower-libs.sh) | [its tests](../../scripts/check-lower-libs.sh), [products and shapes](../../crates/milkybar-proto/tests/linear.rs "products_and_transposition_keep_rows_and_columns_apart") | [exact integers in Python](../../crates/milkybar-proto/tests/mathematics.rs "linear_has_the_values_of_exact_integers") | [laws of two elements modulo 3 in a vector](../../crates/milkybar-cli/tests/fixtures/laws/library.mb "property vectors") or a [matrix](../../crates/milkybar-cli/tests/fixtures/laws/library.mb "property matrices") | checker: [every function](../../crates/milkybar-proto/tests/mathematics.rs "the_library_page_says_which_parameters_accept_a_secret"), trace: [products, sums and `transpose`](../../scripts/check-lower-libs.sh "ct_library_linear") | none |
| `merkle` | Public | [both](../../crates/milkybar-proto/tests/merkle.rs "the_tests_of_the_module_and_of_the_release_log_agree_on_both_engines") | [its tests](../../crates/milkybar-proto/tests/merkle.rs "the_tests_of_the_module_and_of_the_release_log_agree_on_both_engines"), [trees of up to 30 entries](../../crates/milkybar-proto/tests/merkle.rs "trees_of_up_to_30_entries_have_the_roots_and_proofs_of_the_definition"), [proofs of up to 30 hashes](../../crates/milkybar-proto/tests/merkle.rs "a_proof_of_up_to_30_hashes_is_checked_at_any_64_bit_index") | [roots and proofs from Python](../../scripts/gen-merkle-vectors.py "root_from"), [others from Rust](../../crates/milkybar-proto/tests/merkle.rs "trees_of_up_to_30_entries_have_the_roots_and_proofs_of_the_definition") | [four entries: the proof of one is accepted for its own entry and index only](../../examples/unified/release_log.mb "property a_proof_is_for_one_entry_and_one_index") | checker: [an entry and a hash](../../crates/milkybar-proto/tests/merkle.rs "an_entry_and_a_hash_may_be_secret"), trace: [`leaf` and `node`](../../scripts/check-lower-libs.sh "ct_library_merkle") | none |
| `option` | Public | [both](../../scripts/check-lower-libs.sh) | [its tests](../../scripts/check-lower-libs.sh) | none | [two options of values below 4](../../crates/milkybar-cli/tests/fixtures/library/small.mb "property an_option_has_a_value_or_a_replacement") | checker: [a fallback, a second option and an error](../../crates/milkybar-lang/tests/preview_library.rs "e10_an_option_or_a_result_is_public_and_what_replaces_it_may_be_secret"), trace: [a fallback](../../scripts/check-lower-libs.sh "ct_library_option") | none |
| `polynomial` | Public | [both](../../scripts/check-lower-libs.sh) | [its tests](../../scripts/check-lower-libs.sh), [five pairs of capacities](../../crates/milkybar-proto/tests/polynomial.rs "every_capacity_agrees_with_arithmetic_modulo_the_field") | [arithmetic modulo 17 in Rust](../../crates/milkybar-proto/tests/polynomial.rs "every_capacity_agrees_with_arithmetic_modulo_the_field"), [interpolation modulo a 61-bit prime in Rust](../../crates/milkybar-proto/tests/polynomial.rs "interpolation_agrees_with_the_formula_of_lagrange") | [interpolation through 1 to 3 points over a field of 5](../../crates/milkybar-proto/tests/polynomial.rs "every_polynomial_over_a_small_field_is_found_from_its_points") | checker: [every function](../../crates/milkybar-proto/tests/mathematics.rs "the_library_page_says_which_parameters_accept_a_secret"), trace: [`evaluate` and `mul`](../../scripts/check-lower-libs.sh "ct_library_polynomial"), [`interpolate_at`](../../scripts/check-lower-libs.sh "ct_library_shares") with a released variant | none |
| `protocol/envelope` | Public | [both](../../crates/milkybar-proto/tests/library_protocol.rs "the_tests_of_the_protocol_modules_agree_on_both_engines") | [its tests](../../crates/milkybar-proto/tests/library_protocol.rs "the_tests_of_the_protocol_modules_agree_on_both_engines") | [an encoder in Rust](../../crates/milkybar-proto/tests/library_protocol.rs "a_transcript_has_the_bytes_of_an_encoder_in_rust"), for `add_header` | none | checker: [`add_header`](../../crates/milkybar-proto/tests/library_protocol.rs "e10_a_transcript_takes_a_secret_and_keeps_its_label"), trace: [`add_header`](../../scripts/check-lower-libs.sh "ct_library_envelope") | none |
| `protocol/transcript` | Public | [both](../../crates/milkybar-proto/tests/library_protocol.rs "the_tests_of_the_protocol_modules_agree_on_both_engines") | [its tests](../../crates/milkybar-proto/tests/library_protocol.rs "the_tests_of_the_protocol_modules_agree_on_both_engines") | [an encoder in Rust](../../crates/milkybar-proto/tests/library_protocol.rs "a_transcript_has_the_bytes_of_an_encoder_in_rust") | [81 lists of parts, each compared with each](../../crates/milkybar-cli/tests/unified/transcripts.rs "property different_lists_give_different_bytes") | checker: [all four functions](../../crates/milkybar-proto/tests/library_protocol.rs "e10_a_transcript_takes_a_secret_and_keeps_its_label"), trace: [all four functions](../../scripts/check-lower-libs.sh "ct_library_transcript") | none |
| `quotient` | Public | [both](../../scripts/check-lower-libs.sh) | [its tests](../../scripts/check-lower-libs.sh), [five degrees](../../crates/milkybar-proto/tests/quotient.rs "m18_every_degree_agrees_with_arithmetic_modulo_the_polynomial") | [polynomial arithmetic in Rust](../../crates/milkybar-proto/tests/quotient.rs "m18_every_degree_agrees_with_arithmetic_modulo_the_polynomial") | [inverses in 12 rings of at most 27 elements](../../crates/milkybar-proto/tests/quotient.rs "m18_an_element_has_an_inverse_exactly_when_it_shares_no_factor_with_the_modulus") | checker: [every function](../../crates/milkybar-proto/tests/mathematics.rs "the_library_page_says_which_parameters_accept_a_secret"), trace: [`+`, `-` and `*`](../../scripts/check-lower-libs.sh "ct_library_quotient") | none |
| `rational` | Public | [both](../../scripts/check-lower-libs.sh) | [its tests](../../scripts/check-lower-libs.sh), [81 pairs of `i8` fractions](../../crates/milkybar-proto/tests/rational.rs "c31_a_result_is_exact_whatever_width_it_needs") | [exact fractions in Rust](../../crates/milkybar-proto/tests/rational.rs "c31_a_result_is_exact_whatever_width_it_needs"), also for [`scale` and `is_less`](../../crates/milkybar-proto/tests/rational.rs "a_multiple_and_an_order_agree_with_exact_fractions") | [laws of seven small fractions](../../crates/milkybar-cli/tests/fixtures/laws/library.mb "property fractions"), [every two bytes read as one](../../crates/milkybar-cli/tests/fixtures/laws/library.mb "property two_bytes") | checker: [every function](../../crates/milkybar-proto/tests/mathematics.rs "the_library_page_says_which_parameters_accept_a_secret") | none |
| `residue` | Public | [both](../../crates/milkybar-proto/tests/curve.rs "every_library_test_of_a_group_agrees_on_the_interpreter_and_the_vm") | [its tests](../../crates/milkybar-proto/tests/curve.rs "every_library_test_of_a_group_agrees_on_the_interpreter_and_the_vm"), [runtime moduli](../../crates/milkybar-proto/tests/residue.rs "a_runtime_modulus_agrees_with_integer_arithmetic") | [integer arithmetic in Rust](../../crates/milkybar-proto/tests/residue.rs "a_runtime_modulus_agrees_with_integer_arithmetic") | [`+`, `-`, `*` and `==` on every pair modulo 2, 3, 12 and 16](../../crates/milkybar-proto/tests/residue.rs "a_ring_of_residues_agrees_with_integer_arithmetic") | checker: [every function](../../crates/milkybar-proto/tests/mathematics.rs "the_library_page_says_which_parameters_accept_a_secret"), trace: [`+`, `-` and `*`](../../scripts/check-lower-libs.sh "ct_library_residue") | none |
| `result` | Public | [both](../../scripts/check-lower-libs.sh) | [its tests](../../scripts/check-lower-libs.sh) | none | [values and errors below 4](../../crates/milkybar-cli/tests/fixtures/library/small.mb "property a_result_has_a_value_or_an_error") | checker: [a fallback](../../crates/milkybar-lang/tests/preview_library.rs "e10_an_option_or_a_result_is_public_and_what_replaces_it_may_be_secret"), trace: [a fallback](../../scripts/check-lower-libs.sh "ct_library_result") | none |
| `state/counter` | Public | [both](../../scripts/check-lower-libs.sh) | [its tests](../../scripts/check-lower-libs.sh), [a role](../../crates/milkybar-proto/tests/state.rs "a_thermometer_reading_with_an_old_counter_is_refused_after_a_restart") | none | [every pair of `u8`](../../crates/milkybar-cli/tests/unified/state.rs "property a_counter_only_rises") | checker: [no parameter takes a secret](../../crates/milkybar-proto/tests/library_state.rs "e10_the_state_helpers_take_only_public_values") | none |
| `state/quota` | Public | [both](../../scripts/check-lower-libs.sh) | [its tests](../../scripts/check-lower-libs.sh), [a role](../../crates/milkybar-proto/tests/state.rs "a_refused_number_or_amount_leaves_the_window_and_the_quota") | none | [every pair of `u8` with six limits](../../crates/milkybar-cli/tests/unified/state.rs "property a_quota_is_never_exceeded") | checker: [no parameter takes a secret](../../crates/milkybar-proto/tests/library_state.rs "e10_the_state_helpers_take_only_public_values") | none |
| `state/window` | Public | [both](../../scripts/check-lower-libs.sh) | [its tests](../../scripts/check-lower-libs.sh), [a role](../../crates/milkybar-proto/tests/state.rs "a_refused_number_or_amount_leaves_the_window_and_the_quota") | [a set of accepted numbers in Rust](../../crates/milkybar-proto/tests/library_state.rs "a_window_agrees_with_a_set_of_every_accepted_number") | [four numbers of 0 to 15 with W = 8](../../crates/milkybar-cli/tests/unified/state.rs "property a_window_takes_each_number_once") | checker: [no parameter takes a secret](../../crates/milkybar-proto/tests/library_state.rs "e10_the_state_helpers_take_only_public_values") | none |
| `bip340` | Advanced | [both](../../scripts/check-lower-libs.sh), interpreter with [more fuel](12a-known-limitations.md#interpreter-budget) | [its tests](../../scripts/check-lower-libs.sh) | [BIP 340 vectors](../../scripts/check-lang-signatures.py "suite_bip340") | none | trace: [key and signature](../../scripts/check-lower-libs.sh "ct_bip340_sign"), with released validity checks | as [`sig`](../../crates/milkybar-core/src/attack/symmetric_tests.rs "unbound_dh_bip340") |
| `chacha20_poly1305` | Advanced | [both](../../scripts/check-lower-libs.sh) | [its tests](../../scripts/check-lower-libs.sh) | [RFC 8439 examples](../../lib/lang/chacha20_poly1305.mb "chacha20_poly1305: RFC 8439 2.8.2"), [pinned file](../../crates/milkybar-proto/tests/library_crypto.rs "a_message_that_another_implementation_refuses_does_not_open") | none | trace: [`enc`, and `dec`](../../scripts/check-lower-libs.sh "ct_dec_refused") with a released tag check | as [`aead`](../../crates/milkybar-core/src/attack/symmetric_tests.rs "primitives/psk_channel") |
| `dhkem_x25519_hkdf_sha256` | Advanced | [both](../../scripts/check-lower-libs.sh) | [its tests](../../scripts/check-lower-libs.sh) | [RFC 9180 example](../../lib/lang/dhkem_x25519_hkdf_sha256.mb "dhkem_x25519_hkdf_sha256: RFC 9180 A.1.1 decapsulation"), [pinned file](../../crates/milkybar-proto/tests/library_crypto.rs "dhkem_has_the_pinned_keys") | none | trace: [all four functions](../../scripts/check-lower-libs.sh "ct_dhkem_decaps") | as [`kem`](../../crates/milkybar-core/src/attack/asym_tests.rs "primitives/signed_kem") |
| `ecdh_secp256k1` | Advanced | [both](../../scripts/check-lower-libs.sh), interpreter with [more fuel](12a-known-limitations.md#interpreter-budget) | [its tests](../../scripts/check-lower-libs.sh) | [Wycheproof vectors](../../scripts/check-lang-signatures.py "suite_ecdh_secp256k1") | none | trace: [`ecdh_shared`](../../scripts/check-lower-libs.sh "ct_ecdh_shared") | none |
| `ecdsa_secp256k1` | Advanced | [both](../../scripts/check-lower-libs.sh), interpreter with [more fuel](12a-known-limitations.md#interpreter-budget) | [its tests](../../scripts/check-lower-libs.sh) | [Wycheproof](../../scripts/check-lang-signatures.py "suite_ecdsa_wycheproof") and [generated](../../scripts/check-lang-signatures.py "suite_generated") vectors | none | trace: [key and signature](../../scripts/check-lower-libs.sh "ct_ecdsa_sign"), with released validity checks | as [`sig`](../../crates/milkybar-core/src/attack/asym_tests.rs "primitives/signed_kem_ecdsa"), best effort |
| `ed25519` | Advanced | [both](../../scripts/check-lower-libs.sh), interpreter with [more fuel](12a-known-limitations.md#interpreter-budget) | [its tests](../../scripts/check-lower-libs.sh) | [generated vectors](../../scripts/check-lang-libs.sh "ed25519_arith") | none | trace: [`emul`](../../crates/milkybar-lower/tests/constant_time.rs "ed25519_emul_trace_is_independent_of_the_scalar") | none |
| `ed25519_sig` | Advanced | [both](../../scripts/check-lower-libs.sh), interpreter with [more fuel](12a-known-limitations.md#interpreter-budget) | [its tests](../../scripts/check-lower-libs.sh) | [RFC 8032](../../scripts/check-lang-signatures.py "suite_ed25519_rfc8032") and [Wycheproof](../../scripts/check-lang-signatures.py "suite_ed25519_wycheproof") vectors | none | trace: [key and signature](../../scripts/check-lower-libs.sh "ct_ed25519_sign") | as [`sig`](../../crates/milkybar-core/src/attack/asym_tests.rs "primitives/signed_kem") |
| `hkdf_sha256` | Advanced | [both](../../scripts/check-lower-libs.sh) | [its tests](../../scripts/check-lower-libs.sh) | [RFC 5869 examples](../../lib/lang/hkdf_sha256.mb "hkdf_sha256: RFC 5869 #1"), [pinned file](../../crates/milkybar-proto/tests/library_crypto.rs "hkdf_has_the_pinned_keys") | none | trace: [`extract` and `expand`](../../scripts/check-lower-libs.sh "ct_expand") | as [`kdf`](../../crates/milkybar-core/src/attack/symmetric_tests.rs "primitives/kdf_labels") |
| `hmac_sha256` | Advanced | [both](../../scripts/check-lower-libs.sh) | [its tests](../../scripts/check-lower-libs.sh) | [RFC 4231 examples](../../lib/lang/hmac_sha256.mb "hmac_sha256: RFC 4231 #1"), [pinned file](../../crates/milkybar-proto/tests/library_crypto.rs "hmac_has_the_pinned_tags_and_refuses_others") | none | trace: [`mac`](../../scripts/check-lower-libs.sh "ct_mac") | as [`mac`](../../crates/milkybar-core/src/attack/symmetric_tests.rs "primitives/kdf_labels") |
| `keccak` | Advanced | [both](../../scripts/check-lower-libs.sh) | [its tests](../../scripts/check-lower-libs.sh) | [NIST](../../scripts/check-lang-libs.sh "sha3_256_short"), [XKCP](../../scripts/check-lang-libs.sh "keccak_f_public") and [Keccak team](../../scripts/check-lang-libs.sh "keccak_256_kat") vectors | none | trace: [`sha3_256`](../../scripts/check-lower-libs.sh "ct_library_sha3") | none |
| `protocol/vote` | Advanced | [both](../../crates/milkybar-proto/tests/library_protocol.rs "the_tests_of_the_protocol_modules_agree_on_both_engines") | [its tests](../../crates/milkybar-proto/tests/library_protocol.rs "the_tests_of_the_protocol_modules_agree_on_both_engines"), [two protocols](../../crates/milkybar-proto/tests/library_protocol.rs "two_protocols_run_one_voting_role") | [the session digest in Rust](../../crates/milkybar-proto/tests/library_protocol.rs "two_protocols_run_one_voting_role") | none | checker: [`session_of`](../../crates/milkybar-proto/tests/library_protocol.rs "e10_a_transcript_takes_a_secret_and_keeps_its_label"), trace: [`session_of`](../../scripts/check-lower-libs.sh "ct_library_session_of") | none |
| `ristretto255` | Advanced | [both](../../scripts/check-lower-libs.sh) | [its tests](../../scripts/check-lower-libs.sh) | [RFC 9496](../../scripts/check-lang-libs.sh "rfc9496") and [generated](../../scripts/check-lang-libs.sh "ristretto255") vectors | none | trace: [`rist_encode`](../../crates/milkybar-lower/tests/constant_time.rs "ristretto255_encode_of_a_secret_multiple_is_constant_time") | none |
| `secp256k1` | Advanced | [both](../../scripts/check-lower-libs.sh), interpreter with [more fuel](12a-known-limitations.md#interpreter-budget) | [its tests](../../scripts/check-lower-libs.sh) | [generated vectors](../../scripts/check-lang-libs.sh "secp256k1_arith") | none | trace: [`pmul`](../../crates/milkybar-lower/tests/constant_time.rs "secp256k1_pmul_trace_is_independent_of_the_scalar") | none |
| `sha256` | Advanced | [both](../../scripts/check-lower-libs.sh) | [its tests](../../scripts/check-lower-libs.sh) | [FIPS 180-4 examples](../../lib/lang/sha256.mb "sha256: FIPS 180-4 examples"), [compression in Rust](../../crates/milkybar-lower/tests/prims.rs "hash_prims_agree_three_ways"), [pinned file](../../crates/milkybar-proto/tests/library_crypto.rs "hashes_have_the_pinned_digests") | none | trace: [the three `sha256_hmac32` functions](../../scripts/check-lower-libs.sh "ct_sha256_hmac32_4") | as [`hash`](../../crates/milkybar-core/src/attack/symmetric_tests.rs "primitives/hash_commit") |
| `sha512` | Advanced | [both](../../scripts/check-lower-libs.sh) | [its tests](../../scripts/check-lower-libs.sh) | [FIPS 180-4 examples](../../lib/lang/sha512.mb "sha512: FIPS 180-4 examples"), [compression in Rust](../../crates/milkybar-lower/tests/prims.rs "hash_prims_agree_three_ways"), [pinned file](../../crates/milkybar-proto/tests/library_crypto.rs "hashes_have_the_pinned_digests") | none | trace: [`sha512_msg`](../../scripts/check-lower-libs.sh "ct_library_sha512_msg") | none |
| `testing/laws` | Public | [both](../../crates/milkybar-proto/tests/laws.rs "the_tests_of_the_module_agree_on_the_interpreter_and_the_vm") | [its tests](../../crates/milkybar-proto/tests/laws.rs "the_tests_of_the_module_agree_on_the_interpreter_and_the_vm"), [a planted mistake for each law](../../crates/milkybar-cli/tests/unified/laws.rs "each_law_finds_a_planted_wrong_implementation") | none | [small library types](../../crates/milkybar-cli/tests/unified/laws.rs "the_library_keeps_the_laws_on_every_value_of_small_domains") | checker: [laws of one comparison](../../crates/milkybar-proto/tests/laws.rs "e10_a_law_takes_a_secret_unless_it_joins_two_conditions"), trace: [`add_is_commutative`](../../scripts/check-lower-libs.sh "ct_library_laws") | none |
| `x25519` | Advanced | [both](../../scripts/check-lower-libs.sh) | [its tests](../../scripts/check-lower-libs.sh) | [RFC 7748 examples](../../lib/lang/x25519.mb "x25519: RFC 7748 section 5.2"), [pinned file](../../crates/milkybar-proto/tests/library_crypto.rs "x25519_agrees_or_refuses_like_another_implementation") | none | trace: [both functions](../../scripts/check-lower-libs.sh "ct_x25519_base") | none |

- The RFC and FIPS examples of the hashes, `hmac_sha256`, `hkdf_sha256`, `chacha20_poly1305`, `x25519` and `dhkem_x25519_hkdf_sha256` are inside each module's own tests. The [pinned file](../../crates/milkybar-proto/tests/crypto/vectors.txt) has larger sets with invalid inputs. [gen-crypto-vectors.py](../../scripts/gen-crypto-vectors.py) makes it with Python's `hashlib` and `hmac` and the `cryptography` package, and a test runs each line through the module and its `std/crypto/` interface.
- Wycheproof's 12 Ed25519 signatures that aren't 64 bytes long can't be written with `[u8; 64]`. The other 198 run on the VM, and so do all 476 for ECDSA. The interpreter runs a sample of the signature vectors, from one in 12 to one in 60.
- The interpreter runs out of its default fuel in some tests of the modules marked "more fuel". That's a budget failure, not a wrong result.
- [check-lower-libs.sh](../../scripts/check-lower-libs.sh) also runs the internal modules on both engines, and it pins the gas of every test. The protocol adapters are compared with [vectors from the protocol runtime](../../conformance/README.md).
- [gen-math-vectors.py](../../scripts/gen-math-vectors.py) computes the [expected values](../../crates/milkybar-proto/tests/mathematics/vectors.txt) for `algebra`, `linear`, `encoding` and `collections/count` with the integers of Python, including the calls that must overflow.

## Missing operations

If an operation is missing, you can [add a module](../../lib/lang/README.md#adding-a-module) in Milkybar. A change that adds, removes or changes a `pub` item should update this page and the [generated signatures](14d-library-api.md) in the same pull request.
