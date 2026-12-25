# 14d · Library API

[Plan](README.md) / [Library reference](14b-library-reference.md) / [Library policy](14b-library-reference.md#library-policy)

Search this page for a name, such as `Rational::div`, to find its declaration, its errors and an example. The [library reference](14b-library-reference.md) helps you choose a module and says what to watch out for.

Each public module has three parts:

1. The declarations, as the source has them.
2. Tables with an entry for every item.
3. An example, which is a complete program. A test is named after the items that it shows.

Advanced modules have the declarations only, and internal ones are left out. Their [class](14b-library-reference.md#before-you-depend-on-a-module) says why.

## How to read an entry

- **Names.** `Residue::add` is `add` of the type `Residue`, whether it comes from a trait or not. `Codec::encode` is the function that a trait asks for. In `std/algebra.mb`, `UInt`, `Int` and `field` stand for every unsigned integer, signed integer and named field.
- **Declarations.** `;` stands for the body of a function, the fields of an opaque type, the value of a constant and the functions of a trait implementation. `secret` is a [label](SPEC.md#secrecy-labels). An `import` is listed if a signature uses its name.
- **Errors.** What you get for any other input than the result describes. A plain "None", as opposed to the value `None`, means that the function neither returns an error nor traps. No function returns a zero or an empty value in place of an error. You can't catch a trap or a failed assertion.
- **Secrets.** A secret in a listed parameter makes the result secret, unless the entry says that it is public. All listed ones may be secret at once. In any other parameter a secret is an error at the call (L0402, or L0406 where it compares `bytes`). A `match` on a secret `Option` or `Result` is a branch and needs a release too.
- **Elements.** A container or a generic function, such as a law of `std/testing/laws.mb`, uses the operations of the type that you give it. It traps where one of them traps. A secret needs operations without a trap or a branch, `encode` included if the function encodes. Named fields, `Residue` and `Binary` add, multiply and compare that way. Checked integers are different: `+`, `-`, `*` and all functions that use them trap on overflow, and refuse a secret because of that check. `a - b` adds the negation of b, so it also traps if an element of b is the smallest value of its type.

## Where the text comes from

A test makes this page, so don't edit it. The declarations are the source's. The entries and the example of a public module are in [`lib/lang/api/`](../../lib/lang/api), and the test fails for an item that has no entry or no example. Other tests run the examples [on both engines](../../crates/milkybar-cli/tests/tutorials.rs "every_example_of_the_library_api_passes_on_both_engines") and compare the last column with the checker, for the [mathematics](../../crates/milkybar-proto/tests/mathematics.rs "the_library_page_says_which_parameters_accept_a_secret") and for [the rest](../../crates/milkybar-proto/tests/library_page.rs "the_library_page_says_which_parameters_accept_a_secret"). After a change to a `pub` item, an entry or the [manifest](../../lib/lang/manifest.txt), run:

```sh
MILKYBAR_BLESS=1 cargo test --locked -p milkybar-lang --test stdlib_manifest
```

## `std/algebra.mb`

Public, [source](../../lib/lang/unified/algebra.mb)

```milkybar
pub trait Equal {
    fn equal(a: Self, b: Self) -> bool;
}

pub trait Additive {
    fn zero() -> Self;
    fn add(a: Self, b: Self) -> Self;
}

pub trait AdditiveGroup: Additive {
    fn neg(a: Self) -> Self;
}

pub trait Semiring: Additive {
    fn one() -> Self;
    fn mul(a: Self, b: Self) -> Self;
}

pub trait Ring: Semiring + AdditiveGroup {}

pub trait Field: Ring {
    fn inverse(a: Self) -> Option<Self>;
}

pub trait PrimeField: Field + Equal {
    const MODULUS: nat;
    fn value(a: Self) -> UInt<word_bits(Self::MODULUS)>;
}

pub trait Module: AdditiveGroup {
    type Scalar: Ring;
    fn scale(k: Self::Scalar, x: Self) -> Self;
}

pub trait Group: Module<Scalar: PrimeField> + Equal {
    fn generator() -> Self;
}

pub trait Pairing {
    type Scalar: PrimeField;
    type G1: Group<Scalar = Self::Scalar>;
    type G2: Group<Scalar = Self::Scalar>;
    type GT: Group<Scalar = Self::Scalar>;
    fn pair(p: Self::G1, q: Self::G2) -> Self::GT;
}

pub trait Codec {
    const SIZE: usize;
    fn encode(value: Self) -> Option<[u8; Self::SIZE]>;
    fn decode(wire: [u8; Self::SIZE]) -> Option<Self>;
}

pub enum ArithmeticError {
    InvalidModulus,
    NotCanonical,
    ModulusMismatch,
    NotInvertible,
    ZeroDenominator,
    DivisionByZero,
    OutOfRange
}

impl<const B: usize> Additive for UInt<B>;
impl<const B: usize> Semiring for UInt<B>;
impl<const B: usize> Additive for Int<B>;
impl<const B: usize> AdditiveGroup for Int<B>;
impl<const B: usize> Semiring for Int<B>;
impl<const B: usize> Ring for Int<B>;
impl Additive for field;
impl AdditiveGroup for field;
impl Semiring for field;
impl Ring for field;
impl Field for field;
impl PrimeField for field;

impl Codec for bool {
    const SIZE: usize = 1;
}

impl<const B: usize> Codec for UInt<B> {
    const SIZE: usize = B / 8;
}

impl<const B: usize> Codec for Int<B> {
    const SIZE: usize = B / 8;
}

impl Codec for field {
    const SIZE: usize = (bit_len(Self::MODULUS - 1) + 7) / 8;
}

impl<const N: usize> Codec for Bytes<N> {
    const SIZE: usize = N;
}

pub fn bytes_of<const B: usize, const N: usize>(x: UInt<B>) -> [u8; N];
pub fn integer_of<const B: usize, const N: usize>(bytes: [u8; N]) -> UInt<B>;
pub fn sum<T: Additive, const N: usize>(xs: [T; N]) -> T;
pub fn multiply<T: Additive, const B: usize>(k: UInt<B>, x: T) -> T;
pub fn power<T: Semiring, const B: usize>(x: T, k: UInt<B>) -> T;
```

| Item | Meaning |
|---|---|
| `Equal`, `Equal::equal(a, b)` | Whether two values are the same. It is behind `==` and `!=`. The language implements it for every built-in type, and for arrays, distinct types, transparent structures and enums part by part. |
| `Additive`, `Additive::zero()`, `Additive::add(a, b)` | A type with `+` and a neutral element |
| `AdditiveGroup`, `AdditiveGroup::neg(a)` | An `Additive` with `-a`, which also gives `a - b` as a plus the negation of b |
| `Semiring`, `Semiring::one()`, `Semiring::mul(a, b)` | An `Additive` with `*` and a neutral element for it |
| `Ring` | A `Semiring` that is also an `AdditiveGroup`. It has no functions of its own. |
| `Field`, `Field::inverse(a)` | A `Ring` with a multiplicative inverse, `None` if there is none. It gives `a / b`, which traps if b has no inverse. |
| `PrimeField`, `PrimeField::MODULUS`, `PrimeField::value(a)` | A `Field` of the integers modulo a prime, its modulus, and the element as an integer below it |
| `Module`, `Module::Scalar`, `Module::scale(k, x)` | An `AdditiveGroup` whose elements a scalar can multiply, the type of the scalars, and `k * x` |
| `Group`, `Group::generator()` | A group of prime order, the modulus of its `Scalar`, and a generator of it |
| `Pairing`, `Pairing::Scalar`, `Pairing::G1`, `Pairing::G2`, `Pairing::GT`, `Pairing::pair(p, q)` | A map from two groups to a third one with the same scalars, linear in both arguments. No module implements it. |
| `Codec`, `Codec::SIZE`, `Codec::encode(value)`, `Codec::decode(wire)` | A type with a canonical encoding of `SIZE` bytes. Either function gives `None` if there is no encoding or no value. |
| `UInt::SIZE`, `Int::SIZE` | B / 8 bytes |
| `field::SIZE` | The bytes that the largest element needs |
| `bool::SIZE`, `Bytes::SIZE` | 1 byte, and N bytes |
| `ArithmeticError` | Why an operation has no result. `std/rational.mb`, `std/residue.mb` and `std/binary.mb` return it. |
| `ArithmeticError::InvalidModulus` | The modulus is 0 or 1 |
| `ArithmeticError::NotCanonical` | The value isn't reduced: it is at least the modulus or, for a `Binary`, has a bit at or above the degree |
| `ArithmeticError::ModulusMismatch` | Two values have different moduli |
| `ArithmeticError::NotInvertible` | The value shares a factor with the modulus |
| `ArithmeticError::ZeroDenominator` | A fraction would have the denominator 0 |
| `ArithmeticError::DivisionByZero` | The divisor is 0 |
| `ArithmeticError::OutOfRange` | The exact result doesn't fit the type |

| Function | Result | Errors | Accepts a secret as |
|---|---|---|---|
| `sum(xs)` of fields | The sum of the array, zero for an empty one | None | `xs` |
| `sum(xs)` of integers | The same. Every partial sum from the left has to fit. | Traps on overflow | — |
| `multiply(k, x)` of a field | k times x for an unsigned integer k | None | `x` |
| `multiply(k, x)` of an integer | The same. k·x has to fit, and (k + 1)·x too if k is even and not 0. | Traps on overflow | — |
| `power(x, k)` of a field | x to the power of the unsigned integer k. k = 0 gives one. | None | `x` |
| `power(x, k)` of an integer | The same. xᵏ has to fit, and xᵏ⁺¹ too if k is even. | Traps on overflow | — |
| `bytes_of(x)` | The lowest N bytes of an unsigned integer, the highest first, with zeros in front if there are more than x has | None | `x` |
| `integer_of(bytes)` | The unsigned integer of big-endian bytes. Bytes above the width of the result are dropped. | None | `bytes` |
| `UInt::zero()`, `Int::zero()`, `field::zero()` | 0 | None | — |
| `UInt::one()`, `Int::one()`, `field::one()` | 1 | None | — |
| `field::add(a, b)` | The sum | None | `a`, `b` |
| `UInt::add(a, b)`, `Int::add(a, b)` | The sum, which has to fit | Traps on overflow | — |
| `field::mul(a, b)` | The product | None | `a`, `b` |
| `UInt::mul(a, b)`, `Int::mul(a, b)` | The product, which has to fit | Traps on overflow | — |
| `field::neg(a)` | The negation | None | `a` |
| `Int::neg(a)` | The negation. a isn't the smallest value. | Traps on overflow | — |
| `Equal::equal(a, b)` of a built-in type other than `bytes`, or of a type whose parts all accept a secret | Whether they are equal | None | `a`, `b` |
| `Equal::equal(a, b)` of `bytes`, or of a type with a part that refuses a secret, such as a `Rational` | The same. For `bytes` the comparison stops at the first difference. | None | — |
| `field::inverse(a)` | The inverse of an element other than zero | `None` for zero | — |
| `field::value(a)` | The integer below the modulus | None | `a` |
| `bool::encode(value)`, `UInt::encode(value)`, `field::encode(value)`, `Bytes::encode(value)` | The byte 0 or 1, big-endian bytes, the byte order of the field, or the bytes themselves | None: always `Some` | `value` |
| `Int::encode(value)` | Big-endian bytes in two's complement | None: always `Some` | — |
| `Codec::encode(value)` of an array, distinct type or transparent structure | The encodings of the parts, one after the other | `None` if a part has none | — |
| `UInt::decode(wire)`, `Int::decode(wire)`, `Bytes::decode(wire)` | The value with this encoding. Every wire has one. | None: always `Some` | `wire` |
| `field::decode(wire)`, `bool::decode(wire)` | The element below the modulus, or the bool of a byte 0 or 1 | `None` for any other wire | — |
| `Codec::decode(wire)` of an array, distinct type or transparent structure | The value whose encoding is `wire` | `None` if a part doesn't decode, or encodes to other bytes | — |

```milkybar
import "std/algebra.mb" as algebra;
import "std/rational.mb" as rational;
import "std/residue.mb" as residue;
import "std/result.mb" as result;

field F = 5u256;
type Error = algebra::ArithmeticError;
type Fraction = rational::Rational<i8>;
type Mod = residue::Modular<8>;
type Week = Bytes<7>;

struct Clock { hour: F }

impl algebra::Additive for Clock {
    fn zero() -> Self { return Clock { hour: 0 }; }
    fn add(a: Self, b: Self) -> Self { return Clock { hour: a.hour + b.hour }; }
}

impl algebra::AdditiveGroup for Clock {
    fn neg(a: Self) -> Self { return Clock { hour: -a.hour }; }
}

impl algebra::Module for Clock {
    type Scalar = F;
    fn scale(k: Self::Scalar, x: Self) -> Self { return Clock { hour: k * x.hour }; }
}

impl algebra::Group for Clock {
    fn generator() -> Self { return Clock { hour: 1 }; }
}

struct Product {}

impl algebra::Pairing for Product {
    type Scalar = F;
    type G1 = Clock;
    type G2 = Clock;
    type GT = Clock;
    fn pair(p: Self::G1, q: Self::G2) -> Self::GT { return Clock { hour: p.hour * q.hour }; }
}

fn square_minus_one<T: algebra::Semiring + algebra::Ring>(x: T) -> T {
    return x * x - T::one();
}

fn quotient<T: algebra::Field>(a: T, b: T) -> Option<T> {
    return match T::inverse(b) {
        Option::Some(i) => Option::Some(a * i),
        Option::None => Option::None
    };
}

fn bits<T: algebra::PrimeField>(a: T) -> [bool; bit_len(T::MODULUS)] {
    let mut out = [false; bit_len(T::MODULUS)];
    for i in 0..len(out) {
        out[i] = (T::value(a) >> i) & 1 == 1;
    }
    return out;
}

fn runtime(x: u8, m: u8) -> Mod {
    let none: Vec<Mod, 1> = Vec::empty();
    return match Mod::new(x, m) {
        Result::Ok(a) => a,
        Result::Err(e) => none[0]
    };
}

fn half() -> Fraction {
    let none: Vec<Fraction, 1> = Vec::empty();
    return match Fraction::new(1, 2) {
        Result::Ok(q) => q,
        Result::Err(e) => none[0]
    };
}

fn failed<T>(value: Result<T, Error>, error: Error) -> bool {
    return match value {
        Result::Ok(x) => false,
        Result::Err(e) => e == error
    };
}

test "Equal, Equal::equal" {
    assert algebra::Equal::equal([1u8, 2], [1, 2]);
    assert !algebra::Equal::equal(Clock { hour: 1 }, Clock { hour: 2 });
    assert algebra::Equal::equal(half(), half());
}

test "Additive, Additive::zero, Additive::add, AdditiveGroup, AdditiveGroup::neg" {
    let three = Clock { hour: 3 };
    assert three + three == Clock { hour: 1 };
    assert three + Clock::zero() == three;
    assert -three == Clock { hour: 2 };
}

test "Semiring, Semiring::one, Semiring::mul, Ring" {
    assert square_minus_one(3i8) == 8;
    assert square_minus_one::<F>(3) == 3;
}

test "Field, Field::inverse" {
    assert quotient::<F>(1, 2) == Option::Some(3);
    assert quotient::<F>(1, 0) == Option::None;
}

test "PrimeField, PrimeField::MODULUS, PrimeField::value" {
    assert bits::<F>(-1) == [false, false, true];
}

test "Module, Module::Scalar, Module::scale, Group, Group::generator" {
    assert 3 * Clock::generator() == Clock { hour: 3 };
}

test "Pairing, Pairing::Scalar, Pairing::G1, Pairing::G2, Pairing::GT, Pairing::pair" {
    let g = Clock::generator();
    assert Product::pair(2 * g, 3 * g) == Product::pair(g, g);
}

test "Codec, Codec::SIZE, Codec::encode, Codec::decode" {
    let hours: [Clock; 2] = [Clock { hour: 1 }, Clock { hour: 4 }];
    assert Clock::SIZE == 1;
    assert algebra::Codec::encode(hours) == Option::Some([1, 4]);
    assert algebra::Codec::decode([1, 4]) == Option::Some(hours);
    assert Clock::decode([5]) == Option::None;
}

test "ArithmeticError, ArithmeticError::InvalidModulus, ArithmeticError::NotCanonical" {
    assert failed(Mod::new(0, 1), algebra::ArithmeticError::InvalidModulus);
    assert failed(Mod::new(5, 5), algebra::ArithmeticError::NotCanonical);
}

test "ArithmeticError::ModulusMismatch, ArithmeticError::NotInvertible" {
    assert failed(Mod::add(runtime(1, 3), runtime(1, 4)), Error::ModulusMismatch);
    assert failed(Mod::inverse(runtime(2, 4)), Error::NotInvertible);
}

test "ArithmeticError::ZeroDenominator, ArithmeticError::DivisionByZero, ArithmeticError::OutOfRange" {
    assert failed(Fraction::new(1, 0), Error::ZeroDenominator);
    let zero = Fraction::sub(half(), half());
    assert match zero {
        Result::Ok(zero) => failed(Fraction::div(half(), zero), Error::DivisionByZero),
        Result::Err(e) => false
    };
    assert failed(Fraction::new(1, -128), Error::OutOfRange);
}

test "sum" {
    assert algebra::sum([1u8, 2, 3]) == 6;
    assert algebra::sum::<F, 3>([4, 4, 4]) == 2;
    assert algebra::sum::<F, 0>([]) == 0;
}

test "multiply, power" {
    assert algebra::multiply(10u8, 7u32) == 70;
    assert algebra::power(3u64, 5u8) == 243;
    assert algebra::power(0u64, 0u8) == 1;
}

test "bytes_of, integer_of" {
    assert algebra::bytes_of(258u16) == [0u8, 1, 2];
    assert algebra::integer_of([1u8, 2]) == 258u16;
}

test "UInt::zero, Int::zero, field::zero, UInt::one, Int::one, field::one" {
    assert u8::zero() == 0 && u8::one() == 1;
    assert i8::zero() == 0 && i8::one() == 1;
    assert F::zero() == 0 && F::one() == 1;
}

test "UInt::add, Int::add, field::add, UInt::mul, Int::mul, field::mul" {
    assert u8::add(200, 55) == 255 && u8::mul(51, 5) == 255;
    assert i8::add(-100, -28) == -128 && i8::mul(-64, 2) == -128;
    assert F::add(3, 4) == 2 && F::mul(3, 4) == 2;
}

test "Int::neg, field::neg, field::inverse, field::value" {
    assert i8::neg(127) == -127;
    assert F::neg(1) == 4;
    assert F::inverse(2) == Option::Some(3) && F::inverse(0) == Option::None;
    assert F::value(-1) == 4;
}

test "bool::SIZE, UInt::SIZE, Int::SIZE, field::SIZE, Bytes::SIZE" {
    assert bool::SIZE == 1 && u16::SIZE == 2 && i32::SIZE == 4;
    assert F::SIZE == 1 && Week::SIZE == 7;
}

test "bool::encode, bool::decode, field::encode, field::decode" {
    assert bool::encode(true) == Option::Some([1]);
    assert bool::decode([2]) == Option::None;
    assert F::encode(4) == Option::Some([4]);
    assert F::decode([5]) == Option::None;
}

test "UInt::encode, UInt::decode, Int::encode, Int::decode" {
    assert u16::encode(258) == Option::Some([1, 2]);
    assert u16::decode([1, 2]) == Option::Some(258);
    assert i16::encode(-2) == Option::Some([255, 254]);
    assert i16::decode([255, 254]) == Option::Some(-2);
}

test "Bytes::encode, Bytes::decode" {
    let word: Bytes<2> = b"\x01\x02";
    assert algebra::Codec::encode(word) == Option::Some([1, 2]);
    assert algebra::Codec::decode([1, 2]) == Option::Some(word);
}
```

## `std/binary.mb`

Public, [source](../../lib/lang/unified/binary.mb)

```milkybar
import "std/algebra.mb" as algebra;

pub opaque struct Binary<const F: nat> where F >= 2;

impl<const F: nat> Binary<F> {
    pub fn new<const B: usize>(x: UInt<B>) -> Result<Self, algebra::ArithmeticError>;
    pub fn reduce<const B: usize>(x: UInt<B>) -> Self;
    pub fn value(a: Self) -> UInt<256 * ((bit_len(F) + 254) / 256)>;
}

impl<const F: nat> algebra::Equal for Binary<F>;
impl<const F: nat> algebra::Additive for Binary<F>;
impl<const F: nat> algebra::AdditiveGroup for Binary<F>;
impl<const F: nat> algebra::Semiring for Binary<F>;
impl<const F: nat> algebra::Ring for Binary<F>;
impl<const F: nat> algebra::Field for Binary<F>;

impl<const F: nat> algebra::Codec for Binary<F> {
    const SIZE: usize = (bit_len(F) + 6) / 8;
}
```

| Item | Meaning |
|---|---|
| `Binary<F>` | A polynomial over GF(2) modulo the one whose coefficients are the bits of F ≥ 2. Only an irreducible F gives a field, which nothing checks. |
| `Binary::SIZE` | The bytes that k bits need, for the degree k of the modulus |

| Function | Result | Errors | Accepts a secret as |
|---|---|---|---|
| `Binary::new(x)` | The element whose coefficients are the bits of x, for x < 2ᵏ | `NotCanonical` for any other x | — |
| `Binary::reduce(x)` | The remainder of the polynomial with the bits of any unsigned integer x | None | `x` |
| `Binary::value(a)` | The integer whose bits are the coefficients | None | `a` |
| `Binary::zero()`, `Binary::one()` | The constants 0 and 1 | None | — |
| `Binary::add(a, b)`, `a + b` | The sum, which is the XOR of the bits | None | `a`, `b` |
| `a - b` | The same as `a + b` | None | `a`, `b` |
| `Binary::neg(a)`, `-a` | a itself | None | `a` |
| `Binary::mul(a, b)`, `a * b` | The product, reduced by the modulus | None | `a`, `b` |
| `a / b` | a times the inverse of b | Traps if b has no inverse | `a` |
| `Binary::inverse(a)` | The inverse | `None` if a shares a factor with F, as zero does | — |
| `Binary::equal(a, b)`, `a == b` | Whether they are the same element | None | `a`, `b` |
| `Binary::encode(value)` | The big-endian bytes of its value | None: always `Some` | `value` |
| `Binary::decode(wire)` | The element with this encoding | `None` for an integer of 2ᵏ or more | — |

```milkybar
import "std/algebra.mb" as algebra;
import "std/binary.mb" as binary;

type Byte = binary::Binary<283>;
type Nibble = binary::Binary<19>;

test "Binary, Binary::new, Binary::reduce, Binary::value" {
    let x: binary::Binary<283> = binary::Binary::reduce(256u16);
    assert Byte::value(x) == 27;
    assert Byte::new(27u16) == Result::Ok(x);
    assert Byte::new(256u16) == Result::Err(algebra::ArithmeticError::NotCanonical);
}

test "Binary::zero, Binary::one, Binary::add, Binary::neg, Binary::mul, Binary::equal" {
    let a = Byte::reduce(87u8);
    assert a + Byte::reduce(131u8) == Byte::reduce(212u8);
    assert a + a == Byte::zero() && -a == a;
    assert a * Byte::reduce(131u8) == Byte::reduce(193u8) && a != Byte::one();
}

test "Binary::inverse" {
    assert Byte::inverse(Byte::reduce(83u8)) == Option::Some(Byte::reduce(202u8));
    assert Byte::inverse(Byte::zero()) == Option::None;
}

test "Binary::SIZE, Binary::encode, Binary::decode" {
    assert Byte::SIZE == 1 && Nibble::SIZE == 1;
    assert Nibble::encode(Nibble::reduce(9u8)) == Option::Some([9]);
    assert Nibble::decode([9]) == Option::Some(Nibble::reduce(9u8));
    assert Nibble::decode([16]) == Option::None;
}
```

## `std/bip340.mb`

Advanced, [source](../../lib/lang/bip340.mb)

```milkybar
pub struct Bip340Key {
    ok: bool,
    b: [u8; 32],
}

pub struct Bip340Sig {
    ok: bool,
    b: [u8; 64],
}

pub fn bip340_key_eq(k: Bip340Key, want: bytes) -> bool;
pub fn bip340_sig_eq(s: Bip340Sig, want: bytes) -> bool;
pub fn bip340_key(sk: secret bytes) -> Bip340Key;
pub fn bip340_sign(sk: secret bytes, msg: bytes, aux: secret bytes) -> Bip340Sig;
pub fn bip340_verify(pk: bytes, msg: bytes, sig: bytes) -> bool;
```

## `std/bytes.mb`

Public, [source](../../lib/lang/unified/bytes.mb)

```milkybar
import "std/algebra.mb" as algebra;

pub enum ReadError { TooShort, NotCanonical, TrailingBytes }

pub struct Read<T> { value: T, next: u64 }
pub struct Span { start: u64, next: u64 }

pub fn from_array<const N: usize>(a: [u8; N]) -> bytes;
pub fn fixed<const N: usize>(b: bytes) -> [u8; N];
pub fn to_array<const N: usize>(b: bytes) -> Option<[u8; N]>;
pub fn to_be<const B: usize>(x: UInt<B>) -> [u8; B / 8];
pub fn to_le<const B: usize>(x: UInt<B>) -> [u8; B / 8];
pub fn from_be<const B: usize>(wire: [u8; B / 8]) -> UInt<B>;
pub fn from_le<const B: usize>(wire: [u8; B / 8]) -> UInt<B>;
pub fn encode_be<const B: usize>(x: UInt<B>) -> bytes;
pub fn encode_le<const B: usize>(x: UInt<B>) -> bytes;
pub fn decode_be<const B: usize>(b: bytes) -> Option<UInt<B>>;
pub fn decode_le<const B: usize>(b: bytes) -> Option<UInt<B>>;
pub fn encode_prefixed_be<const B: usize>(body: bytes) -> bytes where B <= 64;
pub fn encode_prefixed_le<const B: usize>(body: bytes) -> bytes where B <= 64;
pub fn read<T: algebra::Codec>(b: bytes, at: u64) -> Result<Read<T>, ReadError>;
pub fn read_array<const N: usize>(b: bytes, at: u64) -> Result<Read<[u8; N]>, ReadError>;
pub fn read_le<const B: usize>(b: bytes, at: u64) -> Result<Read<UInt<B>>, ReadError>;
pub fn read_prefixed_be<const B: usize>(b: bytes, at: u64) -> Result<Span, ReadError> where B <= 64;
pub fn read_prefixed_le<const B: usize>(b: bytes, at: u64) -> Result<Span, ReadError> where B <= 64;
pub fn finish<T>(b: bytes, at: u64, value: T) -> Result<T, ReadError>;
```

| Item | Meaning |
|---|---|
| `Read<T>`, `Read::value`, `Read::next` | What a reader found: the value, and the offset of the byte after it |
| `Span`, `Span::start`, `Span::next` | Where a field with a length prefix is. Its bytes are `b[start..next]`, which may be none. |
| `ReadError` | Why a reader gives no value |
| `ReadError::TooShort` | The buffer ends before the value does, or before the offset |
| `ReadError::NotCanonical` | The bytes are no encoding of the type |
| `ReadError::TrailingBytes` | Bytes are left after the end of the record |

| Function | Result | Errors | Accepts a secret as |
|---|---|---|---|
| `from_array(a)` | The N bytes of an array as a buffer | None | `a` |
| `to_array(b)` | The bytes of a buffer of length N as an array | `None` for another length | `b` |
| `fixed(b)` | The same, for a length that you have checked or for a secret | Fails an assertion for another length | `b` |
| `to_be(x)`, `to_le(x)` | The B / 8 bytes of an unsigned integer, the highest or the lowest first | None | `x` |
| `from_be(wire)`, `from_le(wire)` | The unsigned integer of B / 8 bytes | None | `wire` |
| `encode_be(x)`, `encode_le(x)` | As `to_be` and `to_le`, but a buffer | None | `x` |
| `decode_be(b)`, `decode_le(b)` | The unsigned integer of a whole buffer of B / 8 bytes | `None` for another length | `b` |
| `encode_prefixed_be(body)`, `encode_prefixed_le(body)` | The length of `body` as an integer of B ≤ 64 bits, then `body` | Traps if the length doesn't fit | `body` |
| `read(b, at)` | The value of a type with a `Codec` at the offset `at` | `TooShort`, `NotCanonical` | — |
| `read_array(b, at)` | The N bytes at the offset `at` | `TooShort` | `b` |
| `read_le(b, at)` | The little-endian integer of B bits at the offset `at` | `TooShort` | — |
| `read_prefixed_be(b, at)`, `read_prefixed_le(b, at)` | Where the field is whose length, an integer of B ≤ 64 bits, is at the offset `at` | `TooShort` if the length or the field doesn't fit into the buffer | — |
| `finish(b, at, value)` | `value`, if `at` is the end of the buffer | `TooShort` if `at` is past the end, `TrailingBytes` if bytes are left | `b`, `value` |

```milkybar
import "std/bytes.mb" as wire;

type Error = wire::ReadError;

test "from_array, to_array, fixed" {
    assert wire::from_array([1, 2]) == b"\x01\x02";
    assert wire::to_array::<2>(b"\x01\x02") == Option::Some([1, 2]);
    assert wire::to_array::<3>(b"\x01\x02") == Option::None;
    assert wire::fixed::<2>(b"\x01\x02") == [1, 2];
}

test "to_be, to_le, from_be, from_le" {
    assert wire::to_be(258u16) == [1, 2] && wire::to_le(258u16) == [2, 1];
    assert wire::from_be::<16>([1, 2]) == 258 && wire::from_le::<16>([1, 2]) == 513;
}

test "encode_be, encode_le, decode_be, decode_le" {
    assert wire::encode_be(258u16) == b"\x01\x02" && wire::encode_le(258u16) == b"\x02\x01";
    assert wire::decode_be::<16>(b"\x01\x02") == Option::Some(258);
    assert wire::decode_le::<16>(b"\x01\x02") == Option::Some(513);
    assert wire::decode_be::<16>(b"\x01") == Option::None;
}

test "encode_prefixed_be, encode_prefixed_le" {
    assert wire::encode_prefixed_be::<16>(b"Ada") == b"\x00\x03Ada";
    assert wire::encode_prefixed_le::<16>(b"Ada") == b"\x03\x00Ada";
}

test "Read, Read::value, Read::next, read, read_le, read_array" {
    let found: Result<wire::Read<u16>, Error> = wire::read(b"\x07\x01\x02", 1);
    assert found == Result::Ok(wire::Read { value: 258, next: 3 });
    assert wire::read_le::<16>(b"\x01\x02", 0) == Result::Ok(wire::Read { value: 513, next: 2 });
    assert wire::read_array::<1>(b"\x07", 0) == Result::Ok(wire::Read { value: [7], next: 1 });
}

test "ReadError, ReadError::TooShort, ReadError::NotCanonical" {
    assert wire::read::<u16>(b"\x01", 0) == Result::Err(wire::ReadError::TooShort);
    assert wire::read::<bool>(b"\x02", 0) == Result::Err(wire::ReadError::NotCanonical);
}

test "Span, Span::start, Span::next, read_prefixed_be, read_prefixed_le" {
    let name = wire::Span { start: 1, next: 4 };
    assert wire::read_prefixed_be::<8>(b"\x03Ada", 0) == Result::Ok(name);
    assert wire::read_prefixed_le::<8>(b"\x03Ada", 0) == Result::Ok(name);
    assert wire::read_prefixed_be::<8>(b"\x04Ada", 0) == Result::Err(Error::TooShort);
}

test "finish, ReadError::TrailingBytes" {
    assert wire::finish(b"abc", 3, 7u8) == Result::Ok(7);
    assert wire::finish(b"abc", 2, 7u8) == Result::Err(Error::TrailingBytes);
    assert wire::finish(b"abc", 4, 7u8) == Result::Err(Error::TooShort);
}
```

## `std/chacha20_poly1305.mb`

Advanced, [source](../../lib/lang/chacha20_poly1305.mb)

```milkybar
pub fn enc(key: secret [u8; 32], nonce: [u8; 12], ad: bytes, m: bytes) -> secret bytes;
pub fn dec(key: secret [u8; 32], nonce: [u8; 12], ad: bytes, c: bytes) -> secret bytes;
```

## `std/collections/array.mb`

Public, [source](../../lib/lang/unified/collections/array.mb)

```milkybar
import "std/algebra.mb" as algebra;

pub fn count<T: algebra::Equal, const N: usize>(xs: [T; N], x: T) -> u64;
pub fn contains<T: algebra::Equal, const N: usize>(xs: [T; N], x: T) -> bool;
pub fn find<T: algebra::Equal, const N: usize>(xs: [T; N], x: T) -> Option<u64>;
pub fn fill<T, const N: usize>(xs: [T; N], start: u64, end: u64, x: T) -> Option<[T; N]>;
pub fn reverse<T, const N: usize>(xs: [T; N]) -> [T; N];

pub fn copy_part<T, const N: usize, const M: usize>(xs: [T; N], start: u64) -> Option<[T; M]>
    where 1 <= M;
```

| Function | Result | Errors | Accepts a secret as |
|---|---|---|---|
| `count(xs, x)` | How many elements equal x | None | `xs`, `x` |
| `contains(xs, x)` | Whether an element equals x | None | `xs`, `x` |
| `find(xs, x)` | The index of the first element that equals x | `None` if there is none | — |
| `fill(xs, start, end, x)` | The array with x from `start` up to but not including `end` | `None` if `start` is above `end`, or `end` above N | `xs`, `x` |
| `reverse(xs)` | The elements from the last to the first | None | `xs` |
| `copy_part(xs, start)` | The M elements from `start` on. The expected type gives M. | `None` if fewer are left; a compile error for M = 0 | `xs` |

```milkybar
import "std/collections/array.mb" as array;

const TIDES: [u8; 4] = [3, 5, 3, 1];

test "count, contains, find" {
    assert array::count(TIDES, 3) == 2 && array::contains(TIDES, 5);
    assert array::find(TIDES, 3) == Option::Some(0) && array::find(TIDES, 4) == Option::None;
}

test "fill, reverse" {
    assert array::fill(TIDES, 1, 3, 0) == Option::Some([3, 0, 0, 1]);
    assert array::fill(TIDES, 1, 5, 0) == Option::None;
    assert array::reverse(TIDES) == [1, 3, 5, 3];
}

test "copy_part" {
    let middle: Option<[u8; 2]> = array::copy_part(TIDES, 1);
    assert middle == Option::Some([5, 3]);
    assert array::copy_part::<u8, 4, 2>(TIDES, 3) == Option::None;
}
```

## `std/collections/count.mb`

Public, [source](../../lib/lang/collections/count.mb)

```milkybar
pub fn count_true<const N: usize>(flags: [bool; N]) -> u64;
```

| Function | Result | Errors | Accepts a secret as |
|---|---|---|---|
| `count_true(flags)` | How many of the N flags are true, 0 for an empty array | None | `flags` |

```milkybar
import "std/collections/count.mb" as count;

test "count_true" {
    assert count::count_true([true, false, true]) == 2;
    assert count::count_true([]) == 0;
}
```

## `std/collections/slots.mb`

Public, [source](../../lib/lang/collections/slots.mb)

```milkybar
pub fn count_filled<T, const N: usize>(slots: [Option<T>; N]) -> u64;
pub fn first_free<T, const N: usize>(slots: [Option<T>; N]) -> Option<u64>;
pub fn all_filled<T, const N: usize>(slots: [Option<T>; N]) -> bool;
```

| Function | Result | Errors | Accepts a secret as |
|---|---|---|---|
| `count_filled(slots)` | How many of the N options hold a value | None | — |
| `first_free(slots)` | The index of the first `None` | `None` if every slot is filled | — |
| `all_filled(slots)` | Whether every slot is filled, true for no slots | None | — |

```milkybar
import "std/collections/slots.mb" as slots;

test "count_filled, first_free, all_filled" {
    let half: [Option<u8>; 2] = [Option::Some(7), Option::None];
    let full: [Option<u8>; 2] = [Option::Some(7), Option::Some(8)];
    assert slots::count_filled(half) == 1;
    assert slots::first_free(half) == Option::Some(1) && slots::first_free(full) == Option::None;
    assert slots::all_filled(full) && !slots::all_filled(half);
}
```

## `std/collections/vec.mb`

Public, [source](../../lib/lang/unified/collections/vec.mb)

```milkybar
import "std/algebra.mb" as algebra;

pub fn length<T, const N: usize>(xs: Vec<T, N>) -> u64;
pub fn is_empty<T, const N: usize>(xs: Vec<T, N>) -> bool;
pub fn last<T, const N: usize>(xs: Vec<T, N>) -> Option<T>;
pub fn append<T, const N: usize, const M: usize>(xs: Vec<T, N>, ys: Vec<T, M>) -> Result<Vec<T, N>, CapacityError>;

pub fn from_array<T, const M: usize, const N: usize>(items: [T; M]) -> Vec<T, N>
    where M <= N;

pub fn contains<T: algebra::Equal, const N: usize>(xs: Vec<T, N>, x: T) -> bool;
```

| Function | Result | Errors | Accepts a secret as |
|---|---|---|---|
| `length(xs)` | The number of elements | None | — |
| `is_empty(xs)` | Whether there are none | None | — |
| `last(xs)` | The element that was added last | `None` if there are none | — |
| `append(xs, ys)` | The elements of xs and then those of ys, with the capacity of xs | `CapacityError::Full` if they don't all fit. Then none is added. | — |
| `from_array(items)` | The M elements in order. The expected type gives the capacity N. | A compile error for M > N | — |
| `contains(xs, x)` | Whether an element equals x | None | `x` |

```milkybar
import "std/collections/vec.mb" as vec;

fn list() -> Vec<u8, 3> {
    return vec::from_array([4, 9]);
}

test "from_array, length, is_empty, last" {
    assert vec::length(list()) == 2 && !vec::is_empty(list());
    assert vec::last(list()) == Option::Some(9);
    let none: Vec<u8, 3> = Vec::empty();
    assert vec::is_empty(none) && vec::last(none) == Option::None;
}

test "append, contains" {
    let more: Vec<u8, 1> = vec::from_array([5]);
    let all: Vec<u8, 3> = vec::from_array([4, 9, 5]);
    assert vec::append(list(), more) == Result::Ok(all);
    assert vec::append(list(), list()) == Result::Err(CapacityError::Full);
    assert vec::contains(all, 5) && !vec::contains(list(), 5);
}
```

## `std/crypto/aead/chacha20_poly1305.mb`

Public, [source](../../lib/lang/unified/crypto/aead/chacha20_poly1305.mb)

```milkybar
pub opaque struct Opened<const N: usize>;

pub fn seal(key: secret [u8; 32], nonce: [u8; 12], ad: bytes, message: bytes) -> secret bytes;
pub fn can_open(key: secret [u8; 32], nonce: [u8; 12], ad: bytes, sealed: bytes) -> bool;
pub fn open(key: secret [u8; 32], nonce: [u8; 12], ad: bytes, sealed: bytes) -> secret bytes;
pub fn open_array<const N: usize>(key: secret [u8; 32], nonce: [u8; 12], ad: bytes, sealed: bytes) -> Opened<N>;
pub fn opened<const N: usize>(result: Opened<N>) -> bool;
pub fn message<const N: usize>(result: Opened<N>) -> secret [u8; N];
```

| Item | Meaning |
|---|---|
| `Opened<N>` | The answer of `open_array`: a message of N bytes, or a refusal without a reason |

| Function | Result | Errors | Accepts a secret as |
|---|---|---|---|
| `seal(key, nonce, ad, message)` | The ciphertext and then a tag of 16 bytes (RFC 8439). Never use a nonce twice with one key. | None | `key`, `nonce`, `ad`, `message`. The result is always secret. |
| `can_open(key, nonce, ad, sealed)` | Whether `sealed` is what `seal` gives for some message with this key, nonce and `ad` | `false` for anything else | `key`, `nonce`, `ad`, `sealed`. The result is public. |
| `open(key, nonce, ad, sealed)` | The message | Fails an assertion where `can_open` is `false` | `key`, `nonce`, `ad`, `sealed`. The result is always secret. |
| `open_array(key, nonce, ad, sealed)` | The message as an array of N bytes, behind `opened` and `message` | Not `opened` where `can_open` is `false`, or for another length | `key`, `nonce`, `ad`, `sealed`. The answer is public, and the secret in it always secret. |
| `opened(result)` | Whether there is a message | None | `result` |
| `message(result)` | The message | Fails an assertion if `opened` is `false` | —. The result is always secret. |

```milkybar
import "std/crypto/aead/chacha20_poly1305.mb" as aead;

const KEY: [u8; 32] = [1; 32];
const NONCE: [u8; 12] = [2; 12];

fn sealed() -> bytes {
    return declassify(aead::seal(KEY, NONCE, b"note", b"four"), "a ciphertext is public");
}

test "seal, can_open, open" {
    assert len(sealed()) == 20 && aead::can_open(KEY, NONCE, b"note", sealed());
    assert !aead::can_open(KEY, NONCE, b"other", sealed());
    let message = aead::open(KEY, NONCE, b"note", sealed());
    assert declassify(message, "a test shows it") == b"four";
}

test "Opened, open_array, opened, message" {
    let four: aead::Opened<4> = aead::open_array(KEY, NONCE, b"note", sealed());
    let five: aead::Opened<5> = aead::open_array(KEY, NONCE, b"note", sealed());
    assert aead::opened(four) && !aead::opened(five);
    assert declassify(aead::message(four), "a test shows it") == b"four";
}
```

## `std/crypto/exchange/x25519.mb`

Public, [source](../../lib/lang/crypto/exchange/x25519.mb)

```milkybar
pub opaque struct Agreement;

pub fn public_key(secret_key: secret [u8; 32]) -> [u8; 32];
pub fn agree(secret_key: secret [u8; 32], public_key: [u8; 32]) -> Agreement;
pub fn agreed(result: Agreement) -> bool;
pub fn shared_secret(result: Agreement) -> secret [u8; 32];
```

| Item | Meaning |
|---|---|
| `Agreement` | The answer of `agree`: a shared secret, or a refusal |

| Function | Result | Errors | Accepts a secret as |
|---|---|---|---|
| `public_key(secret_key)` | The public key of any 32 bytes (RFC 7748) | None | `secret_key` |
| `agree(secret_key, public_key)` | The shared secret with the owner of `public_key`, behind `agreed` and `shared_secret` | Not `agreed` if the shared secret would be zero | `secret_key`, `public_key`. The answer is public, and the secret in it always secret. |
| `agreed(result)` | Whether there is a shared secret | None | `result` |
| `shared_secret(result)` | The 32 bytes of the shared secret. Derive a key from it. | Fails an assertion if `agreed` is `false` | —. The result is always secret. |

```milkybar
import "std/crypto/exchange/x25519.mb" as exchange;

const ALICE: [u8; 32] = [1; 32];
const BOB: [u8; 32] = [2; 32];

test "Agreement, public_key, agree, agreed, shared_secret" {
    let hers: exchange::Agreement = exchange::agree(ALICE, exchange::public_key(BOB));
    let his = exchange::agree(BOB, exchange::public_key(ALICE));
    assert exchange::agreed(hers) && exchange::agreed(his);
    let same = exchange::shared_secret(hers) == exchange::shared_secret(his);
    assert declassify(same, "a test shows it");
    assert !exchange::agreed(exchange::agree(ALICE, [0; 32]));
}
```

## `std/crypto/hash.mb`

Public, [source](../../lib/lang/crypto/hash.mb)

```milkybar
pub fn sha256(message: bytes) -> [u8; 32];
pub fn sha512(message: bytes) -> [u8; 64];
pub fn sha3_256(message: bytes) -> [u8; 32];
pub fn keccak_256(message: bytes) -> [u8; 32];
```

| Function | Result | Errors | Accepts a secret as |
|---|---|---|---|
| `sha256(message)` | The 32 bytes of SHA-256 (FIPS 180-4) | None | `message` |
| `sha512(message)` | The 64 bytes of SHA-512 (FIPS 180-4) | None | `message` |
| `sha3_256(message)` | The 32 bytes of SHA3-256 (FIPS 202) | None | `message` |
| `keccak_256(message)` | The 32 bytes of the original Keccak, which differ from SHA3-256 | None | `message` |

```milkybar
import "std/crypto/hash.mb" as hash;

test "sha256" {
    assert hash::sha256(b"abc") == b"\xba\x78\x16\xbf\x8f\x01\xcf\xea\x41\x41\x40\xde\x5d\xae\x22\x23\xb0\x03\x61\xa3\x96\x17\x7a\x9c\xb4\x10\xff\x61\xf2\x00\x15\xad";
}

test "sha512" {
    assert hash::sha512(b"abc") == b"\xdd\xaf\x35\xa1\x93\x61\x7a\xba\xcc\x41\x73\x49\xae\x20\x41\x31\x12\xe6\xfa\x4e\x89\xa9\x7e\xa2\x0a\x9e\xee\xe6\x4b\x55\xd3\x9a\x21\x92\x99\x2a\x27\x4f\xc1\xa8\x36\xba\x3c\x23\xa3\xfe\xeb\xbd\x45\x4d\x44\x23\x64\x3c\xe8\x0e\x2a\x9a\xc9\x4f\xa5\x4c\xa4\x9f";
}

test "sha3_256" {
    assert hash::sha3_256(b"abc") == b"\x3a\x98\x5d\xa7\x4f\xe2\x25\xb2\x04\x5c\x17\x2d\x6b\xd3\x90\xbd\x85\x5f\x08\x6e\x3e\x9d\x52\x5b\x46\xbf\xe2\x45\x11\x43\x15\x32";
}

test "keccak_256" {
    assert hash::keccak_256(b"") == b"\xc5\xd2\x46\x01\x86\xf7\x23\x3c\x92\x7e\x7d\xb2\xdc\xc7\x03\xc0\xe5\x00\xb6\x53\xca\x82\x27\x3b\x7b\xfa\xd8\x04\x5d\x85\xa4\x70";
}
```

## `std/crypto/kdf/hkdf_sha256.mb`

Public, [source](../../lib/lang/unified/crypto/kdf/hkdf_sha256.mb)

```milkybar
pub fn extract(salt: secret bytes, input: secret bytes) -> secret [u8; 32];

pub fn expand<const N: usize>(key: secret [u8; 32], info: bytes) -> secret [u8; N]
    where 1 <= N, N <= 8160;

pub fn derive<const N: usize>(salt: secret bytes, input: secret bytes, info: bytes) -> secret [u8; N]
    where 1 <= N, N <= 8160;
```

| Function | Result | Errors | Accepts a secret as |
|---|---|---|---|
| `extract(salt, input)` | The 32-byte key of HKDF-Extract with SHA-256 (RFC 5869) | None | `salt`, `input`. The result is always secret. |
| `expand(key, info)` | The N bytes of HKDF-Expand | A compile error unless 1 ≤ N ≤ 8160 | `key`, `info`. The result is always secret. |
| `derive(salt, input, info)` | `extract` and then `expand` | As `expand` | `salt`, `input`, `info`. The result is always secret. |

```milkybar
import "std/crypto/kdf/hkdf_sha256.mb" as kdf;

const KEY: [u8; 32] = b"\x07\x77\x09\x36\x2c\x2e\x32\xdf\x0d\xdc\x3f\x0d\xc4\x7b\xba\x63\x90\xb6\xc7\x3b\xb5\x0f\x9c\x31\x22\xec\x84\x4a\xd7\xc2\xb3\xe5";
const OUTPUT: [u8; 8] = b"\x3c\xb2\x5f\x25\xfa\xac\xd5\x7a";

fn input() -> bytes {
    return b"\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b";
}

fn salt() -> bytes {
    return b"\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c";
}

fn info() -> bytes {
    return b"\xf0\xf1\xf2\xf3\xf4\xf5\xf6\xf7\xf8\xf9";
}

test "extract" {
    assert declassify(kdf::extract(salt(), input()), "a test vector is public") == KEY;
}

test "expand, derive" {
    let expanded: [u8; 8] = kdf::expand(KEY, info());
    let derived: [u8; 8] = kdf::derive(salt(), input(), info());
    assert declassify(expanded, "a test vector is public") == OUTPUT;
    assert declassify(derived, "a test vector is public") == OUTPUT;
}
```

## `std/crypto/kem/dhkem_x25519_hkdf_sha256.mb`

Public, [source](../../lib/lang/crypto/kem/dhkem_x25519_hkdf_sha256.mb)

```milkybar
pub opaque struct Agreement;

pub fn public_key(secret_key: secret [u8; 32]) -> [u8; 32];
pub fn ciphertext(public_key: [u8; 32], randomness: secret [u8; 32]) -> [u8; 32];
pub fn encapsulate(public_key: [u8; 32], randomness: secret [u8; 32]) -> Agreement;
pub fn decapsulate(secret_key: secret [u8; 32], ciphertext: [u8; 32]) -> Agreement;
pub fn agreed(result: Agreement) -> bool;
pub fn key(result: Agreement) -> secret [u8; 32];
```

| Item | Meaning |
|---|---|
| `Agreement` | The answer of `encapsulate` and `decapsulate`: a key, or a refusal |

| Function | Result | Errors | Accepts a secret as |
|---|---|---|---|
| `public_key(secret_key)` | The public key of any 32 bytes | None | `secret_key` |
| `ciphertext(public_key, randomness)` | The 32 bytes to send, for the same arguments as `encapsulate`. Use fresh `randomness` each time. | None | `public_key`, `randomness` |
| `encapsulate(public_key, randomness)` | The key for the owner of `public_key`, behind `agreed` and `key` (RFC 9180, 4.1) | Not `agreed` if the Diffie-Hellman secret would be zero | `public_key`, `randomness`. The answer is public, and the secret in it always secret. |
| `decapsulate(secret_key, ciphertext)` | The same key from the ciphertext, behind `agreed` and `key`. A changed ciphertext normally gives another key, not a refusal. | As `encapsulate` | `secret_key`, `ciphertext`. The answer is public, and the secret in it always secret. |
| `agreed(result)` | Whether there is a key | None | `result` |
| `key(result)` | The 32 bytes of the key | Fails an assertion if `agreed` is `false` | —. The result is always secret. |

```milkybar
import "std/crypto/kem/dhkem_x25519_hkdf_sha256.mb" as kem;

const SECRET: [u8; 32] = [1; 32];
const RANDOMNESS: [u8; 32] = [2; 32];

test "Agreement, public_key, ciphertext, encapsulate, decapsulate, agreed, key" {
    let to = kem::public_key(SECRET);
    let sent: kem::Agreement = kem::encapsulate(to, RANDOMNESS);
    let received = kem::decapsulate(SECRET, kem::ciphertext(to, RANDOMNESS));
    assert kem::agreed(sent) && kem::agreed(received);
    assert declassify(kem::key(sent) == kem::key(received), "a test shows it");
}

test "encapsulate, agreed" {
    assert !kem::agreed(kem::encapsulate([0; 32], RANDOMNESS));
}
```

## `std/crypto/mac/hmac_sha256.mb`

Public, [source](../../lib/lang/unified/crypto/mac/hmac_sha256.mb)

```milkybar
pub fn tag<const N: usize>(key: secret [u8; N], message: bytes) -> secret [u8; 32] where 1 <= N;
pub fn verify<const N: usize>(key: secret [u8; N], message: bytes, expected: [u8; 32]) -> bool where 1 <= N;
```

| Function | Result | Errors | Accepts a secret as |
|---|---|---|---|
| `tag(key, message)` | The 32 bytes of HMAC-SHA-256 (RFC 2104) under a key of N ≥ 1 bytes | A compile error for N = 0 | `key`, `message`. The result is always secret. |
| `verify(key, message, expected)` | Whether `expected` is the tag of the message | `false` for another tag; a compile error for N = 0 | `key`, `message`, `expected`. The result is public. |

```milkybar
import "std/crypto/mac/hmac_sha256.mb" as mac;

const KEY: [u8; 4] = b"Jefe";
const TAG: [u8; 32] = b"\x5b\xdc\xc1\x46\xbf\x60\x75\x4e\x6a\x04\x24\x26\x08\x95\x75\xc7\x5a\x00\x3f\x08\x9d\x27\x39\x83\x9d\xec\x58\xb9\x64\xec\x38\x43";

test "tag" {
    let tag = mac::tag(KEY, b"what do ya want for nothing?");
    assert declassify(tag, "a test vector is public") == TAG;
}

test "verify" {
    assert mac::verify(KEY, b"what do ya want for nothing?", TAG);
    assert !mac::verify(KEY, b"another message", TAG);
}
```

## `std/crypto/signature/bip340.mb`

Public, [source](../../lib/lang/unified/crypto/signature/bip340.mb)

```milkybar
pub fn public_key(secret_key: secret [u8; 32]) -> Option<[u8; 32]>;
pub fn sign(secret_key: secret [u8; 32], message: bytes, aux: secret [u8; 32]) -> Option<[u8; 64]>;
pub fn verify(public_key: [u8; 32], message: bytes, signature: [u8; 64]) -> bool;
```

| Function | Result | Errors | Accepts a secret as |
|---|---|---|---|
| `public_key(secret_key)` | The x-only public key of 32 bytes (BIP 340) | `None` for a secret key of 0 or at least the group order | `secret_key`. The result is public. |
| `sign(secret_key, message, aux)` | The signature of 64 bytes. A fresh `aux` protects the key better than a fixed one. | As `public_key` | `secret_key`, `aux` |
| `verify(public_key, message, signature)` | Whether the owner of the key signed the message | `false` for a wrong or malformed key or signature | — |

```milkybar
import "std/crypto/signature/bip340.mb" as bip340;
import "std/option.mb" as option;

const SECRET: [u8; 32] = [1; 32];

test "public_key, sign, verify" {
    let signer = option::unwrap_or(bip340::public_key(SECRET), [0; 32]);
    let signature = option::unwrap_or(bip340::sign(SECRET, b"harbour", [2; 32]), [0; 64]);
    assert bip340::verify(signer, b"harbour", signature);
    assert !bip340::verify(signer, b"tide", signature);
    assert bip340::public_key([0; 32]) == Option::None;
}
```

## `std/crypto/signature/ecdsa_secp256k1.mb`

Public, [source](../../lib/lang/unified/crypto/signature/ecdsa_secp256k1.mb)

```milkybar
import "std/algebra.mb" as algebra;

pub opaque struct Signature;

impl algebra::Equal for Signature;

impl algebra::Codec for Signature {
    const SIZE: usize = 72;
}

pub fn public_key(secret_key: secret [u8; 32]) -> Option<[u8; 33]>;
pub fn sign(secret_key: secret [u8; 32], message: bytes) -> Option<Signature>;
pub fn der(signature: Signature) -> bytes;
pub fn verify(public_key: [u8; 33], message: bytes, signature: bytes) -> bool;
```

| Item | Meaning |
|---|---|
| `Signature` | An ECDSA signature. A message can carry it. |
| `Signature::SIZE` | 72 bytes |

| Function | Result | Errors | Accepts a secret as |
|---|---|---|---|
| `public_key(secret_key)` | The compressed public key of 33 bytes | `None` for a secret key of 0 or at least the group order | `secret_key` |
| `sign(secret_key, message)` | The signature with SHA-256, the same at every call (RFC 6979) and with low S | As `public_key` | `secret_key`. The result is public. |
| `der(signature)` | Its DER bytes, as `verify` takes them | None | — |
| `verify(public_key, message, signature)` | Whether the owner of the key signed the message. It accepts high S, so another valid signature can be made from one. | `false` for a wrong or malformed key or signature | — |
| `Signature::equal(a, b)`, `a == b` | Whether the bytes are the same | None | `a`, `b` |
| `Signature::encode(value)` | The DER bytes and then zeros | None: always `Some` | `value` |
| `Signature::decode(wire)` | The signature with this encoding. Only `verify` checks the DER. | `None` if the second byte gives a length above 72 in all, or the padding isn't zero | — |

```milkybar
import "std/crypto/signature/ecdsa_secp256k1.mb" as ecdsa;
import "std/option.mb" as option;

const SECRET: [u8; 32] = [1; 32];

fn is_genuine(message: bytes, signature: Option<ecdsa::Signature>) -> bool {
    let signer = option::unwrap_or(ecdsa::public_key(SECRET), [0; 33]);
    return match signature {
        Option::Some(signature) => ecdsa::verify(signer, message, ecdsa::der(signature)),
        Option::None => false
    };
}

test "Signature, public_key, sign, der, verify" {
    let signature = ecdsa::sign(SECRET, b"harbour");
    assert is_genuine(b"harbour", signature) && !is_genuine(b"tide", signature);
    assert ecdsa::public_key([0; 32]) == Option::None;
}

test "Signature::SIZE, Signature::encode, Signature::decode, Signature::equal" {
    let signature = ecdsa::sign(SECRET, b"harbour");
    let returned = match signature {
        Option::Some(signature) => match ecdsa::Signature::encode(signature) {
            Option::Some(wire) => ecdsa::Signature::decode(wire),
            Option::None => Option::None
        },
        Option::None => Option::None
    };
    assert ecdsa::Signature::SIZE == 72 && returned == signature;
    assert ecdsa::Signature::decode([255; 72]) == Option::None;
}
```

## `std/crypto/signature/ed25519.mb`

Public, [source](../../lib/lang/unified/crypto/signature/ed25519.mb)

```milkybar
pub fn public_key(secret_key: secret [u8; 32]) -> [u8; 32];
pub fn sign(secret_key: secret [u8; 32], message: bytes) -> [u8; 64];
pub fn verify(public_key: [u8; 32], message: bytes, signature: [u8; 64]) -> bool;
```

| Function | Result | Errors | Accepts a secret as |
|---|---|---|---|
| `public_key(secret_key)` | The public key of any 32 bytes (RFC 8032) | None | `secret_key` |
| `sign(secret_key, message)` | The signature of 64 bytes, the same at every call | None | `secret_key`, `message` |
| `verify(public_key, message, signature)` | Whether the owner of the key signed the message | `false` for a wrong or malformed key or signature | — |

```milkybar
import "std/crypto/signature/ed25519.mb" as ed25519;

const SECRET: [u8; 32] = [1; 32];

test "public_key, sign, verify" {
    let signer = ed25519::public_key(SECRET);
    let signature = ed25519::sign(SECRET, b"harbour");
    assert ed25519::verify(signer, b"harbour", signature);
    assert !ed25519::verify(signer, b"tide", signature);
}
```

## `std/curve.mb`

Public, [source](../../lib/lang/unified/curve.mb)

```milkybar
import "std/algebra.mb" as algebra;

pub struct Coordinates<T> {
    x: T,
    y: T
}

pub trait Curve {
    type Base: algebra::Field + algebra::Equal;
    type Scalar: algebra::PrimeField;
    const COFACTOR: nat;
    fn a() -> Self::Base;
    fn b() -> Self::Base;
    fn generator() -> Coordinates<Self::Base>;
}

pub opaque struct Point<C: Curve>;

impl<C: Curve> Point<C> {
    pub fn new(x: C::Base, y: C::Base) -> Option<Self>;
    pub fn coordinates(p: Self) -> Option<Coordinates<C::Base>>;
}

impl<C: Curve> algebra::Equal for Point<C>;
impl<C: Curve> algebra::Additive for Point<C>;
impl<C: Curve> algebra::AdditiveGroup for Point<C>;

impl<C: Curve> algebra::Module for Point<C> {
    type Scalar = C::Scalar;
}

impl<C: Curve> algebra::Group for Point<C>;

impl<C: Curve<Base: algebra::Codec>> algebra::Codec for Point<C> {
    const SIZE: usize = 1 + 2 * C::Base::SIZE;
}
```

| Item | Meaning |
|---|---|
| `Coordinates<T>`, `Coordinates::x`, `Coordinates::y` | A pair of field elements. It needn't be a point. |
| `Curve` | Names the curve y² = x³ + ax + b and a subgroup of prime order |
| `Curve::Base`, `Curve::Scalar` | The field of the coordinates, of a characteristic other than 2 and 3, and the field whose modulus is the order of the subgroup |
| `Curve::COFACTOR` | How many times the subgroup fits into the group of all points. If it is 1, `new` doesn't check the subgroup. |
| `Curve::a()`, `Curve::b()`, `Curve::generator()` | The coefficients, and the coordinates of a point that generates the subgroup |
| `Point<C>` | A point of the subgroup, or the identity |
| `Point::Scalar` | The scalars of the curve, `C::Scalar` |
| `Point::SIZE` | 1 + 2 times the bytes of a coordinate, if `Base` has a `Codec` |

| Function | Result | Errors | Accepts a secret as |
|---|---|---|---|
| `Point::new(x, y)` | The point with these coordinates | `None` off the curve and, unless the cofactor is 1, outside the subgroup | — |
| `Point::coordinates(p)` | The coordinates of any point but the identity | `None` for the identity | `p` |
| `Point::zero()` | The identity | None | — |
| `Point::generator()` | The generator of the curve | Traps if its coordinates aren't a point as for `new` | — |
| `Point::add(a, b)`, `a + b` | The sum of any two points | None | — |
| `a - b` | The difference | None | — |
| `Point::neg(a)`, `-a` | The negation | None | — |
| `Point::scale(k, a)`, `k * a` | k in `Scalar` times any point | None | — |
| `Point::equal(a, b)`, `a == b` | Whether they are the same point | None | `a`, `b` |
| `Point::encode(value)` | The byte 4, then the encodings of x and y | `None` for the identity | — |
| `Point::decode(wire)` | The point with this encoding | `None` unless the byte is 4 and `new` accepts the coordinates | — |

```milkybar
import "std/curve.mb" as curve;

field F = 43u256;
field S = 11u256;

struct Toy {}

impl curve::Curve for Toy {
    type Base = F;
    type Scalar = S;
    const COFACTOR: nat = 4;
    fn a() -> Self::Base { return 1; }
    fn b() -> Self::Base { return 0; }
    fn generator() -> curve::Coordinates<Self::Base> { return curve::Coordinates { x: 4, y: 5 }; }
}

type P = curve::Point<Toy>;

test "Coordinates, Coordinates::x, Coordinates::y" {
    let pair: curve::Coordinates<F> = curve::Coordinates { x: 4, y: 6 };
    assert P::new(pair.x, pair.y) == Option::None;
}

test "Curve, Curve::Base, Curve::Scalar, Curve::COFACTOR, Curve::a, Curve::b, Curve::generator" {
    let last: S = -1;
    assert last * P::generator() == -P::generator();
}

test "Point, Point::new, Point::coordinates" {
    let g: curve::Point<Toy> = curve::Point::generator();
    assert P::new(4, 5) == Option::Some(g);
    assert P::new(0, 0) == Option::None;
    assert P::coordinates(g) == Option::Some(curve::Coordinates { x: 4, y: 5 });
    assert P::coordinates(P::zero()) == Option::None;
}

test "Point::zero, Point::generator, Point::add, Point::neg, Point::Scalar, Point::scale, Point::equal" {
    let k: P::Scalar = 2;
    let g = P::generator();
    assert g + g == k * g && g != k * g;
    assert g + -g == P::zero();
}

test "Point::SIZE, Point::encode, Point::decode" {
    assert P::SIZE == 3;
    assert P::encode(P::generator()) == Option::Some([4, 4, 5]);
    assert P::encode(P::zero()) == Option::None;
    assert P::decode([4, 4, 5]) == Option::Some(P::generator());
    assert P::decode([2, 4, 5]) == Option::None;
}
```

## `std/dhkem_x25519_hkdf_sha256.mb`

Advanced, [source](../../lib/lang/dhkem_x25519_hkdf_sha256.mb)

```milkybar
pub struct Shared {
    ok: bool,
    k: [u8; 32],
}

pub fn pk(sk: secret [u8; 32]) -> [u8; 32];
pub fn encaps(pk: [u8; 32], r: secret [u8; 32]) -> [u8; 32];
pub fn key(pk: [u8; 32], r: secret [u8; 32]) -> Shared;
pub fn decaps(sk: secret [u8; 32], c: [u8; 32]) -> Shared;
```

## `std/ecdh_secp256k1.mb`

Advanced, [source](../../lib/lang/ecdh_secp256k1.mb)

```milkybar
pub struct EcdhRes {
    ok: bool,
    b: secret [u8; 32],
}

pub fn ecdh_shared(public_der: bytes, scalar: secret bytes) -> EcdhRes;
pub fn ecdh_eq(r: EcdhRes, want: bytes) -> bool;
```

## `std/ecdsa_secp256k1.mb`

Advanced, [source](../../lib/lang/ecdsa_secp256k1.mb)

```milkybar
import "std/secp256k1.mb" as secp;

pub struct EcdsaKeyRes {
    ok: bool,
    e: secp::Enc,
}

pub struct EcdsaSig {
    ok: bool,
    len: u64,
    b: [u8; 72],
}

pub fn ecdsa_public_key(sk: secret bytes) -> EcdsaKeyRes;
pub fn ecdsa_der_eq(sig: EcdsaSig, want: bytes) -> bool;
pub fn ecdsa_sign(sk: secret bytes, msg: bytes) -> EcdsaSig;
pub fn ecdsa_verify(pk: bytes, msg: bytes, sig: bytes) -> bool;
```

## `std/ed25519.mb`

Advanced, [source](../../lib/lang/ed25519.mb)

```milkybar
import "std/prims.mb" as prims;

pub struct FRes {
    ok: bool,
    v: u256,
}

pub struct EPoint {
    x: u256,
    y: u256,
    z: u256,
    t: u256,
}

pub struct ERes {
    ok: bool,
    p: EPoint,
}

pub const P: u256;
pub const L: u256;
pub const D: u256;
pub const SQRTM1: u256;
pub const B: EPoint;
pub const ED_DESC: prims::PrimCurve;

pub fn borrow_mask(a: u256, b: u256) -> u256;
pub fn ct_eq_mask(a: u256, b: u256) -> u256;
pub fn ct_select(mask: u256, a: u256, b: u256) -> u256;
pub fn ct_reduce(a: u256, m: u256, k: u64) -> u256;
pub fn addmod(a: u256, b: u256, m: u256) -> u256;
pub fn submod(a: u256, b: u256, m: u256) -> u256;
pub fn mulmod(a: u256, b: u256, m: u256) -> u256;
pub fn powmod(a: u256, e: u256, m: u256) -> u256;
pub fn fe_add(a: u256, b: u256) -> u256;
pub fn fe_sub(a: u256, b: u256) -> u256;
pub fn fe_mul(a: u256, b: u256) -> u256;
pub fn fe_inv(a: u256) -> u256;
pub fn fe_pow_p58(a: u256) -> u256;
pub fn fres_bad() -> FRes;
pub fn fadd(a: u256, b: u256) -> FRes;
pub fn fsub(a: u256, b: u256) -> FRes;
pub fn fmul(a: u256, b: u256) -> FRes;
pub fn fneg(a: u256) -> FRes;
pub fn finv(a: u256) -> FRes;
pub fn sadd(a: u256, b: u256) -> FRes;
pub fn ssub(a: u256, b: u256) -> FRes;
pub fn smul(a: u256, b: u256) -> FRes;
pub fn sneg(a: u256) -> FRes;
pub fn sinv(a: u256) -> FRes;
pub fn sreduce(a: u256) -> u256;
pub fn sreduce_wide(lo: u256, hi: u256) -> u256;
pub fn sreduce_le64(h: [u8; 64]) -> u256;
pub fn identity() -> EPoint;
pub fn eadd(a: EPoint, b: EPoint) -> EPoint;
pub fn eneg(a: EPoint) -> EPoint;
pub fn emul(k: secret u256, p: EPoint) -> EPoint;
pub fn emul_double_vartime(a: u256, b: u256, q: EPoint) -> EPoint;
pub fn emul_vartime(k: u256, p: EPoint) -> EPoint;
pub fn epoint_eq(a: EPoint, b: EPoint) -> bool;
pub fn from_le32(b: [u8; 32]) -> u256;
pub fn to_le32(v: u256) -> [u8; 32];
pub fn encode(p: EPoint) -> [u8; 32];
pub fn eres_bad() -> ERes;
pub fn decode(b: bytes) -> ERes;
pub fn decode_strict(b: bytes) -> ERes;
pub fn emul_checked(k: u256, b: bytes) -> ERes;
pub fn eq32(a: [u8; 32], b: bytes) -> bool;
```

## `std/ed25519_sig.mb`

Advanced, [source](../../lib/lang/ed25519_sig.mb)

```milkybar
pub struct Ed25519Key {
    ok: bool,
    b: [u8; 32],
}

pub struct Ed25519Sig {
    ok: bool,
    b: [u8; 64],
}

pub fn ed25519_key_eq(k: Ed25519Key, want: bytes) -> bool;
pub fn ed25519_sig_eq(s: Ed25519Sig, want: bytes) -> bool;
pub fn ed25519_public_key(seed: secret bytes) -> Ed25519Key;
pub fn ed25519_sign(seed: secret bytes, msg: bytes) -> Ed25519Sig;
pub fn ed25519_verify(pk: bytes, msg: bytes, sig: bytes) -> bool;
```

## `std/encoding.mb`

Public, [source](../../lib/lang/unified/encoding.mb)

```milkybar
import "std/algebra.mb" as algebra;

pub opaque struct BigEndian<F: algebra::PrimeField + algebra::Codec>;
pub opaque struct LittleEndian<F: algebra::PrimeField + algebra::Codec>;

impl<F: algebra::PrimeField + algebra::Codec> BigEndian<F> {
    pub fn new(value: F) -> Self;
    pub fn value(a: Self) -> F;
}

impl<F: algebra::PrimeField + algebra::Codec> algebra::Equal for BigEndian<F>;

impl<F: algebra::PrimeField + algebra::Codec> algebra::Codec for BigEndian<F> {
    const SIZE: usize = F::SIZE;
}

impl<F: algebra::PrimeField + algebra::Codec> LittleEndian<F> {
    pub fn new(value: F) -> Self;
    pub fn value(a: Self) -> F;
}

impl<F: algebra::PrimeField + algebra::Codec> algebra::Equal for LittleEndian<F>;

impl<F: algebra::PrimeField + algebra::Codec> algebra::Codec for LittleEndian<F> {
    const SIZE: usize = F::SIZE;
}

pub fn decode_bytes<T: algebra::Codec>(wire: bytes) -> Option<T>;
```

| Item | Meaning |
|---|---|
| `BigEndian<F>`, `LittleEndian<F>` | An element of a prime field whose encoding has the highest or the lowest byte first, whatever order the field declares |
| `BigEndian::SIZE`, `LittleEndian::SIZE` | The bytes of the field, `F::SIZE` |

| Function | Result | Errors | Accepts a secret as |
|---|---|---|---|
| `BigEndian::new(value)`, `LittleEndian::new(value)` | The wrapper of an element | None | `value` |
| `BigEndian::value(a)`, `LittleEndian::value(a)` | The element in it | None | `a` |
| `BigEndian::equal(a, b)`, `LittleEndian::equal(a, b)`, `a == b` | Whether the elements are equal | None | `a`, `b` |
| `BigEndian::encode(value)`, `LittleEndian::encode(value)` | The element in the byte order of the type | None: always `Some` | `value` |
| `BigEndian::decode(wire)`, `LittleEndian::decode(wire)` | The element with this encoding | `None` for an integer of the modulus or more | — |
| `decode_bytes(wire)` | The value of a type with a `Codec` that these bytes encode | `None` for another length or if no value has this encoding | — |

```milkybar
import "std/encoding.mb" as encoding;

field F = 65537u256;
type Big = encoding::BigEndian<F>;
type Little = encoding::LittleEndian<F>;

test "BigEndian, BigEndian::new, BigEndian::value, BigEndian::equal" {
    let x: encoding::BigEndian<F> = encoding::BigEndian::new(258);
    assert Big::value(x) == 258 && x == Big::new(258);
}

test "LittleEndian, LittleEndian::new, LittleEndian::value, LittleEndian::equal" {
    let x: encoding::LittleEndian<F> = encoding::LittleEndian::new(258);
    assert Little::value(x) == 258 && x == Little::new(258);
}

test "BigEndian::SIZE, BigEndian::encode, BigEndian::decode" {
    assert Big::SIZE == 3;
    assert Big::encode(Big::new(258)) == Option::Some([0, 1, 2]);
    assert Big::decode([0, 1, 2]) == Option::Some(Big::new(258));
    assert Big::decode([1, 0, 1]) == Option::None;
}

test "LittleEndian::SIZE, LittleEndian::encode, LittleEndian::decode" {
    assert Little::SIZE == 3;
    assert Little::encode(Little::new(258)) == Option::Some([2, 1, 0]);
    assert Little::decode([2, 1, 0]) == Option::Some(Little::new(258));
    assert Little::decode([1, 0, 1]) == Option::None;
}

test "decode_bytes" {
    assert encoding::decode_bytes::<u16>(b"\x01\x02") == Option::Some(258);
    assert encoding::decode_bytes::<u16>(b"\x01") == Option::None;
    assert encoding::decode_bytes::<bool>(b"\x02") == Option::None;
}
```

## `std/groups/ristretto255.mb`

Public, [source](../../lib/lang/unified/groups/ristretto255.mb)

```milkybar
import "std/algebra.mb" as algebra;

pub opaque struct Point;

pub field Scalar = 0x1000000000000000000000000000000014DEF9DEA2F79CD65812631A5CF5D3EDu256 encoding little_endian;

impl algebra::Equal for Point;
impl algebra::Additive for Point;
impl algebra::AdditiveGroup for Point;

impl algebra::Module for Point {
    type Scalar = Scalar;
}

impl algebra::Group for Point;

impl algebra::Codec for Point {
    const SIZE: usize = 32;
}
```

| Item | Meaning |
|---|---|
| `Scalar` | The field of integers modulo the group order, whose encoding has 32 little-endian bytes |
| `Point` | An element of the group, which includes the identity |
| `Point::Scalar` | `Scalar` |
| `Point::SIZE` | 32 bytes |

| Function | Result | Errors | Accepts a secret as |
|---|---|---|---|
| `Point::zero()` | The identity | None | — |
| `Point::generator()` | The standard generator | None | — |
| `Point::add(a, b)`, `a + b` | The sum | None | `a`, `b` |
| `a - b` | The difference | None | `a`, `b` |
| `Point::neg(a)`, `-a` | The negation | None | `a` |
| `Point::scale(k, a)`, `k * a` | k times a | None | `k`, `a` |
| `Point::equal(a, b)`, `a == b` | Whether they are the same point | None | `a`, `b` |
| `Point::encode(value)` | The 32 bytes of RFC 9496. The identity is 32 zero bytes. | None: always `Some` | `value` |
| `Point::decode(wire)` | The point with this encoding | `None` for bytes that RFC 9496 refuses | — |

```milkybar
import "std/groups/ristretto255.mb" as g;

test "Scalar, Point, Point::Scalar, Point::generator, Point::scale, Point::add, Point::equal" {
    let two: g::Scalar = 2;
    let same: g::Point::Scalar = two;
    let base: g::Point = g::Point::generator();
    assert base + base == same * base && base != two * base;
}

test "Point::zero, Point::neg" {
    let base = g::Point::generator();
    assert base + -base == g::Point::zero() && base - base == g::Point::zero();
}

test "Point::SIZE, Point::encode, Point::decode" {
    let base = g::Point::generator();
    let wire: [u8; 32] = b"\xe2\xf2\xae\x0a\x6a\xbc\x4e\x71\xa8\x84\xa9\x61\xc5\x00\x51\x5f\x58\xe3\x0b\x6a\xa5\x82\xdd\x8d\xb6\xa6\x59\x45\xe0\x8d\x2d\x76";
    assert g::Point::SIZE == 32;
    assert g::Point::encode(base) == Option::Some(wire);
    assert g::Point::decode(wire) == Option::Some(base);
    assert g::Point::encode(g::Point::zero()) == Option::Some([0; 32]);
    assert g::Point::decode([255; 32]) == Option::None;
}
```

## `std/groups/secp256k1.mb`

Public, [source](../../lib/lang/unified/groups/secp256k1.mb)

```milkybar
import "std/algebra.mb" as algebra;

pub field Scalar = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141u256;

pub opaque struct Point;

impl algebra::Equal for Point;
impl algebra::Additive for Point;
impl algebra::AdditiveGroup for Point;

impl algebra::Module for Point {
    type Scalar = Scalar;
}

impl algebra::Group for Point;

impl algebra::Codec for Point {
    const SIZE: usize = 33;
}
```

| Item | Meaning |
|---|---|
| `Scalar` | The field of integers modulo the group order, whose encoding has 32 big-endian bytes |
| `Point` | An element of the group, which includes the identity |
| `Point::Scalar` | `Scalar` |
| `Point::SIZE` | 33 bytes |

| Function | Result | Errors | Accepts a secret as |
|---|---|---|---|
| `Point::zero()` | The identity | None | — |
| `Point::generator()` | The standard generator | None | — |
| `Point::add(a, b)`, `a + b` | The sum | None | `a`, `b` |
| `a - b` | The difference | None | `a`, `b` |
| `Point::neg(a)`, `-a` | The negation | None | `a` |
| `Point::scale(k, a)`, `k * a` | k times a | None | `k`, `a` |
| `Point::equal(a, b)`, `a == b` | Whether they are the same point | None | `a`, `b` |
| `Point::encode(value)` | The byte 2 or 3 for an even or odd y, then the 32 big-endian bytes of x | `None` for the identity | — |
| `Point::decode(wire)` | The point with this encoding | `None` unless the byte is 2 or 3 and x belongs to a point | — |

```milkybar
import "std/groups/secp256k1.mb" as g;

test "Scalar, Point, Point::Scalar, Point::generator, Point::scale, Point::add, Point::equal" {
    let two: g::Scalar = 2;
    let same: g::Point::Scalar = two;
    let base: g::Point = g::Point::generator();
    assert base + base == same * base && base != two * base;
}

test "Point::zero, Point::neg" {
    let base = g::Point::generator();
    assert base + -base == g::Point::zero() && base - base == g::Point::zero();
}

test "Point::SIZE, Point::encode, Point::decode" {
    let base = g::Point::generator();
    let wire: [u8; 33] = b"\x02\x79\xbe\x66\x7e\xf9\xdc\xbb\xac\x55\xa0\x62\x95\xce\x87\x0b\x07\x02\x9b\xfc\xdb\x2d\xce\x28\xd9\x59\xf2\x81\x5b\x16\xf8\x17\x98";
    assert g::Point::SIZE == 33;
    assert g::Point::encode(base) == Option::Some(wire);
    assert g::Point::decode(wire) == Option::Some(base);
    assert g::Point::encode(g::Point::zero()) == Option::None;
    assert g::Point::decode([0; 33]) == Option::None;
}
```

## `std/hkdf_sha256.mb`

Advanced, [source](../../lib/lang/hkdf_sha256.mb)

```milkybar
pub fn extract(salt: secret bytes, ikm: secret bytes) -> secret [u8; 32];
pub fn expand(prk: secret bytes, info: bytes, l: u64) -> secret bytes;
```

## `std/hmac_sha256.mb`

Advanced, [source](../../lib/lang/hmac_sha256.mb)

```milkybar
pub fn bytes32(a: [u8; 32]) -> bytes;
pub fn mac(key: secret bytes, msg: bytes) -> secret [u8; 32];
```

## `std/keccak.mb`

Advanced, [source](../../lib/lang/keccak.mb)

```milkybar
pub fn keccak_f(a: [u64; 25]) -> [u64; 25];
pub fn load_state(b: bytes) -> [u64; 25];
pub fn store_state(s: [u64; 25]) -> [u8; 200];
pub fn sha3_256(msg: bytes) -> [u8; 32];
pub fn keccak_256(msg: bytes) -> [u8; 32];
pub fn shake256(msg: bytes, out_len: u64) -> [u8; 512];
pub fn eq32(a: [u8; 32], b: bytes) -> bool;
pub fn eq200(a: [u8; 200], b: bytes) -> bool;
pub fn eq_prefix512(a: [u8; 512], n: u64, b: bytes) -> bool;
```

## `std/linear.mb`

Public, [source](../../lib/lang/unified/linear.mb)

```milkybar
import "std/algebra.mb" as algebra;

pub struct Vector<T, const N: usize> {
    coords: [T; N]
}

pub struct Matrix<T, const R: usize, const C: usize> {
    rows: [[T; C]; R]
}

impl<T, const N: usize> Vector<T, N> {
    pub fn from_array(coords: [T; N]) -> Self;
}

impl<T: algebra::Semiring, const N: usize> Vector<T, N> {
    pub fn dot(a: Self, b: Self) -> T;
}

impl<T: algebra::Additive, const N: usize> algebra::Additive for Vector<T, N>;
impl<T: algebra::AdditiveGroup, const N: usize> algebra::AdditiveGroup for Vector<T, N>;

impl<T: algebra::Ring, const N: usize> algebra::Module for Vector<T, N> {
    type Scalar = T;
}

impl<T, const R: usize, const C: usize> Matrix<T, R, C> {
    pub fn from_rows(rows: [[T; C]; R]) -> Self;
    pub fn transpose(a: Self) -> Matrix<T, C, R>;
}

impl<T: algebra::Semiring, const R: usize, const K: usize> Matrix<T, R, K> {
    pub fn apply(a: Self, x: Vector<T, K>) -> Vector<T, R>;
    pub fn mul<const C: usize>(a: Self, b: Matrix<T, K, C>) -> Matrix<T, R, C>;
}

impl<T: algebra::Additive, const R: usize, const C: usize> algebra::Additive for Matrix<T, R, C>;
impl<T: algebra::AdditiveGroup, const R: usize, const C: usize> algebra::AdditiveGroup for Matrix<T, R, C>;

impl<T: algebra::Ring, const R: usize, const C: usize> algebra::Module for Matrix<T, R, C> {
    type Scalar = T;
}
```

| Item | Meaning |
|---|---|
| `Vector<T, N>`, `Vector::coords` | N elements, and the array of them. N may be 0. |
| `Matrix<T, R, C>`, `Matrix::rows` | R rows of C elements, and the array of the rows. Either size may be 0. |
| `Vector::Scalar`, `Matrix::Scalar` | The type of the elements |

| Function | Result | Errors | Accepts a secret as |
|---|---|---|---|
| `Vector::from_array(coords)` | The vector of an array, of any length and element type | None | `coords` |
| `Vector::dot(a, b)` | The dot product of equal lengths. Length 0 gives zero. | None | `a`, `b` |
| `Matrix::from_rows(rows)` | The matrix of an array of rows, of any shape and element type | None | `rows` |
| `Matrix::transpose(a)` | Rows and columns exchanged, for any shape and element type | None | `a` |
| `Matrix::apply(a, x)` | The product of a matrix and a vector with one coordinate for each column | None | `a`, `x` |
| `Matrix::mul(a, b)` | The matrix product, for as many rows in b as columns in a | None | `a`, `b` |
| `Vector::zero()`, `Matrix::zero()` | Every element zero | None | — |
| `Vector::add(a, b)`, `Matrix::add(a, b)`, `a + b` | The sum of equal shapes, element by element | None | `a`, `b` |
| `a - b` | The difference of equal shapes, for elements with a negation | None | `a`, `b` |
| `Vector::neg(a)`, `Matrix::neg(a)`, `-a` | The negation, for elements that have one | None | `a` |
| `Vector::scale(k, a)`, `Matrix::scale(k, a)`, `k * a` | k times every element. k has the type of the elements, a `Ring`. | None | `k`, `a` |
| `a == b` | Whether equal shapes have equal elements | None | `a`, `b` |

```milkybar
import "std/linear.mb" as linear;

type V = linear::Vector<i32, 2>;
type M = linear::Matrix<i32, 2, 2>;

fn v(x: i32, y: i32) -> V {
    return linear::Vector::from_array([x, y]);
}

fn m(first: [i32; 2], second: [i32; 2]) -> M {
    return linear::Matrix::from_rows([first, second]);
}

test "Vector, Vector::coords, Vector::from_array" {
    let point: linear::Vector<i32, 2> = linear::Vector::from_array([3, 4]);
    assert point.coords == [3, 4];
}

test "Matrix, Matrix::rows, Matrix::from_rows, Matrix::transpose" {
    let wide: linear::Matrix<i32, 1, 2> = linear::Matrix::from_rows([[1, 2]]);
    assert linear::Matrix::transpose(wide).rows == [[1], [2]];
}

test "Vector::dot, Matrix::apply, Matrix::mul" {
    let turn = m([0, -1], [1, 0]);
    assert V::dot(v(1, 2), v(3, 4)) == 11;
    assert M::apply(turn, v(1, 2)) == v(-2, 1);
    assert linear::Matrix::mul(turn, turn) == m([-1, 0], [0, -1]);
}

test "Vector::zero, Vector::add, Vector::neg, Vector::Scalar, Vector::scale" {
    let k: V::Scalar = 3;
    assert v(1, 2) + v(3, 4) == v(4, 6);
    assert v(1, 2) + -v(1, 2) == V::zero();
    assert k * v(1, 2) == v(3, 6);
}

test "Matrix::zero, Matrix::add, Matrix::neg, Matrix::Scalar, Matrix::scale" {
    let k: M::Scalar = 2;
    let ones = m([1, 1], [1, 1]);
    assert ones + ones == k * ones;
    assert ones + -ones == M::zero();
}
```

## `std/merkle.mb`

Public, [source](../../lib/lang/merkle.mb)

```milkybar
pub fn leaf(entry: bytes) -> [u8; 32];
pub fn node(left: [u8; 32], right: [u8; 32]) -> [u8; 32];
pub fn root<const N: usize>(leaves: Vec<[u8; 32], N>) -> [u8; 32];

pub fn prove<const N: usize>(leaves: Vec<[u8; 32], N>, index: u64) -> Option<Vec<[u8; 32], bit_len(N - 1)>>
    where N >= 1;

pub fn verify<const D: usize>(entry: bytes, index: u64, size: u64, proof: Vec<[u8; 32], D>, root_hash: [u8; 32]) -> bool;
```

| Function | Result | Errors | Accepts a secret as |
|---|---|---|---|
| `leaf(entry)` | The SHA-256 hash of the byte 0 and the entry | None | `entry` |
| `node(left, right)` | The SHA-256 hash of the byte 1 and two subtrees | None | `left`, `right` |
| `root(leaves)` | The root of a list of leaf hashes, which may be empty | None | — |
| `prove(leaves, index)` | The hashes that lead from the entry at `index` to the root | `None` if there is no such entry; a compile error for a capacity of 0 | — |
| `verify(entry, index, size, proof, root_hash)` | Whether the proof leads from this entry, at this index of a list of `size` entries, to the root | `false` also for a size of 0, an index of `size` or more, and a short or long proof | `entry`, `root_hash` |

```milkybar
import "std/collections/vec.mb" as vec;
import "std/merkle.mb" as merkle;

fn list() -> Vec<[u8; 32], 2> {
    return vec::from_array([merkle::leaf(b"tea"), merkle::leaf(b"milk")]);
}

test "leaf, node, root" {
    assert merkle::root(list()) == merkle::node(merkle::leaf(b"tea"), merkle::leaf(b"milk"));
}

test "prove, verify" {
    let proof: Vec<[u8; 32], 1> = vec::from_array([merkle::leaf(b"tea")]);
    assert merkle::prove(list(), 1) == Option::Some(proof);
    assert merkle::prove(list(), 2) == Option::None;
    assert merkle::verify(b"milk", 1, 2, proof, merkle::root(list()));
    assert !merkle::verify(b"salt", 1, 2, proof, merkle::root(list()));
}
```

## `std/option.mb`

Public, [source](../../lib/lang/option.mb)

```milkybar
pub fn is_some<T>(value: Option<T>) -> bool;
pub fn is_none<T>(value: Option<T>) -> bool;
pub fn unwrap_or<T>(value: Option<T>, fallback: T) -> T;
pub fn or<T>(first: Option<T>, second: Option<T>) -> Option<T>;
pub fn ok_or<T, E>(value: Option<T>, error: E) -> Result<T, E>;
```

| Function | Result | Errors | Accepts a secret as |
|---|---|---|---|
| `is_some(value)` | Whether there is a value | None | — |
| `is_none(value)` | Whether there is none | None | — |
| `unwrap_or(value, fallback)` | The value, or `fallback` for `None` | None | `fallback` |
| `or(first, second)` | `first` if it has a value, otherwise `second` | None | `second` |
| `ok_or(value, error)` | `Ok` with the value | `Err(error)` for `None` | `error` |

```milkybar
import "std/option.mb" as option;

const SEAT: Option<u8> = Option::Some(4);
const NONE: Option<u8> = Option::None;

test "is_some, is_none" {
    assert option::is_some(SEAT) && option::is_none(NONE);
}

test "unwrap_or, or" {
    assert option::unwrap_or(SEAT, 1) == 4 && option::unwrap_or(NONE, 1) == 1;
    assert option::or(NONE, SEAT) == SEAT;
}

test "ok_or" {
    assert option::ok_or(SEAT, false) == Result::Ok(4);
    assert option::ok_or(NONE, false) == Result::Err(false);
}
```

## `std/polynomial.mb`

Public, [source](../../lib/lang/unified/polynomial.mb)

```milkybar
import "std/algebra.mb" as algebra;

pub struct Polynomial<T, const N: usize> where N >= 1 {
    coeffs: [T; N]
}

impl<T, const N: usize> Polynomial<T, N> {
    pub fn from_coeffs(coeffs: [T; N]) -> Self;
}

impl<T: algebra::Additive + algebra::Equal, const N: usize> Polynomial<T, N> {
    pub fn degree(a: Self) -> Option<u64>;
}

impl<T: algebra::Semiring, const N: usize> Polynomial<T, N> {
    pub fn evaluate(a: Self, x: T) -> T;
    pub fn mul<const M: usize>(a: Self, b: Polynomial<T, M>) -> Polynomial<T, N + M - 1>;
}

impl<T: algebra::Additive, const N: usize> algebra::Additive for Polynomial<T, N>;
impl<T: algebra::AdditiveGroup, const N: usize> algebra::AdditiveGroup for Polynomial<T, N>;

impl<T: algebra::Ring, const N: usize> algebra::Module for Polynomial<T, N> {
    type Scalar = T;
}

pub fn interpolate<T: algebra::Field, const N: usize>(xs: [T; N], ys: [T; N]) -> Option<Polynomial<T, N>>;
pub fn weights_at<T: algebra::Field, const N: usize>(xs: [T; N], x: T) -> Option<[T; N]> where N >= 1;
pub fn interpolate_at<T: algebra::Field, const N: usize>(xs: [T; N], ys: [T; N], x: T) -> Option<T> where N >= 1;
```

| Item | Meaning |
|---|---|
| `Polynomial<T, N>`, `Polynomial::coeffs` | A polynomial with N ≥ 1 coefficients, and the array of them in ascending order. Trailing zeros count. |
| `Polynomial::Scalar` | The type of the coefficients |

| Function | Result | Errors | Accepts a secret as |
|---|---|---|---|
| `Polynomial::from_coeffs(coeffs)` | The polynomial of N ≥ 1 coefficients, the constant one first | A compile error for N = 0 | `coeffs` |
| `Polynomial::degree(a)` | The index of the highest coefficient that isn't zero | `None` for zero | — |
| `Polynomial::evaluate(a, x)` | The value at x | None | `a`, `x` |
| `Polynomial::mul(a, b)` | The product of any capacities N and M, with the capacity N + M − 1 | None | `a`, `b` |
| `interpolate(xs, ys)` | The only polynomial of capacity N with the value `ys[i]` at each `xs[i]`, for N ≥ 1 different points | `None` for a repeated point | `ys` |
| `interpolate_at(xs, ys, x)` | The value of that polynomial at any x | `None` for a repeated point | `ys` |
| `weights_at(xs, x)` | The N Lagrange weights for any x. The sum of each weight times its `ys[i]` is the value at x. | `None` for a repeated point | `x` |
| `Polynomial::zero()` | Every coefficient zero | None | — |
| `Polynomial::add(a, b)`, `a + b` | The sum of equal capacities | None | `a`, `b` |
| `a - b` | The difference of equal capacities, for coefficients with a negation | None | `a`, `b` |
| `Polynomial::neg(a)`, `-a` | The negation, for coefficients that have one | None | `a` |
| `Polynomial::scale(k, a)`, `k * a` | k times every coefficient. k has the type of the coefficients, a `Ring`. | None | `k`, `a` |
| `a == b` | Whether equal capacities have equal coefficients | None | `a`, `b` |

```milkybar
import "std/polynomial.mb" as poly;

field F = 17u256;
type P = poly::Polynomial<F, 3>;

test "Polynomial, Polynomial::coeffs, Polynomial::from_coeffs" {
    let square: poly::Polynomial<F, 3> = poly::Polynomial::from_coeffs([0, 0, 1]);
    assert square.coeffs[2] == 1;
}

test "Polynomial::degree, Polynomial::zero, Polynomial::evaluate" {
    let line = P::from_coeffs([1, 2, 0]);
    assert P::degree(line) == Option::Some(1);
    assert P::degree(P::zero()) == Option::None;
    assert P::evaluate(line, 5) == 11;
}

test "Polynomial::mul" {
    let line: poly::Polynomial<F, 2> = poly::Polynomial::from_coeffs([1, 1]);
    assert poly::Polynomial::mul(line, line) == P::from_coeffs([1, 2, 1]);
}

test "Polynomial::add, Polynomial::neg, Polynomial::Scalar, Polynomial::scale" {
    let k: P::Scalar = 2;
    let a = P::from_coeffs([1, 2, 3]);
    assert a + a == k * a;
    assert a + -a == P::zero() && a - a == P::zero();
}

test "interpolate, interpolate_at" {
    let found = poly::interpolate::<F, 3>([1, 2, 5], [14, 3, 16]);
    assert found == Option::Some(P::from_coeffs([10, 3, 1]));
    assert poly::interpolate_at::<F, 3>([1, 2, 5], [14, 3, 16], 0) == Option::Some(10);
    assert poly::interpolate_at::<F, 3>([1, 2, 1], [14, 3, 14], 0) == Option::None;
}

test "weights_at" {
    assert poly::weights_at::<F, 2>([1, 2], 0) == Option::Some([2, -1]);
    assert poly::weights_at::<F, 2>([1, 1], 0) == Option::None;
}
```

## `std/protocol/envelope.mb`

Public, [source](../../lib/lang/unified/protocol/envelope.mb)

```milkybar
pub struct Header { session: [u8; 32], sequence: u64, sender: u64 }
pub struct Envelope<T> { header: Header, body: T }

pub enum Refusal { OtherSession, OtherMember, Repeat, Skipped }

pub fn check(
    header: Header,
    session: [u8; 32],
    sender: u64,
    last: Option<u64>
) -> Result<u64, Refusal>;

pub fn add_header(statement: bytes, header: Header) -> bytes;
```

| Item | Meaning |
|---|---|
| `Header`, `Header::session`, `Header::sequence`, `Header::sender` | What a message claims: its session, its number from 0 on, and the index of its sender. A claim proves nothing. |
| `Envelope<T>`, `Envelope::header`, `Envelope::body` | A header with a payload, to `send` and to receive |
| `Refusal` | The first thing that is wrong with a header, in this order |
| `Refusal::OtherSession` | It names another session |
| `Refusal::OtherMember` | It names another sender |
| `Refusal::Repeat` | Its number is at most the last one |
| `Refusal::Skipped` | Its number leaves a gap |

| Function | Result | Errors | Accepts a secret as |
|---|---|---|---|
| `check(header, session, sender, last)` | The number of the message, if the header names this session and sender and its number follows `last`. `None` expects 0. | `OtherSession`, `OtherMember`, `Repeat`, `Skipped` | — |
| `add_header(statement, header)` | The transcript `statement` with three more parts: the session, the number and the sender | None | `statement`, `header` |

```milkybar
import "std/protocol/envelope.mb" as envelope;
import "std/protocol/transcript.mb" as transcript;

const SESSION: [u8; 32] = [7; 32];

fn header(sequence: u64) -> envelope::Header {
    return envelope::Header { session: SESSION, sequence: sequence, sender: 2 };
}

test "Header, Header::session, Header::sequence, Header::sender, Envelope, Envelope::header, Envelope::body" {
    let claimed = envelope::Header { session: SESSION, sequence: 0, sender: 2 };
    let ballot: envelope::Envelope<u64> = envelope::Envelope { header: claimed, body: 5 };
    assert ballot.header == header(0) && ballot.body == 5;
}

test "check" {
    assert envelope::check(header(0), SESSION, 2, Option::None) == Result::Ok(0);
    assert envelope::check(header(1), SESSION, 2, Option::Some(0)) == Result::Ok(1);
}

test "Refusal, Refusal::OtherSession, Refusal::OtherMember, Refusal::Repeat, Refusal::Skipped" {
    let other = envelope::Refusal::OtherSession;
    assert envelope::check(header(0), [8; 32], 2, Option::None) == Result::Err(other);
    let member = envelope::Refusal::OtherMember;
    assert envelope::check(header(0), SESSION, 3, Option::None) == Result::Err(member);
    let repeat = envelope::Refusal::Repeat;
    assert envelope::check(header(0), SESSION, 2, Option::Some(0)) == Result::Err(repeat);
    let skipped = envelope::Refusal::Skipped;
    assert envelope::check(header(2), SESSION, 2, Option::Some(0)) == Result::Err(skipped);
}

test "add_header" {
    let start = transcript::begin(b"vote");
    let session = transcript::add_array(start, SESSION);
    let number = transcript::add_integer(session, 1u64);
    assert envelope::add_header(start, header(1)) == transcript::add_integer(number, 2u64);
}
```

## `std/protocol/transcript.mb`

Public, [source](../../lib/lang/unified/protocol/transcript.mb)

```milkybar
pub fn begin(label: bytes) -> bytes;
pub fn add(transcript: bytes, part: bytes) -> bytes;
pub fn add_array<const N: usize>(transcript: bytes, part: [u8; N]) -> bytes;
pub fn add_integer<const B: usize>(transcript: bytes, x: UInt<B>) -> bytes;
```

| Function | Result | Errors | Accepts a secret as |
|---|---|---|---|
| `begin(label)` | A transcript with the domain label as its first part. Each part is its length in four big-endian bytes, then its bytes. | Traps for 2³² bytes or more | `label` |
| `add(transcript, part)` | The transcript with one more part | As `begin` | `transcript`, `part` |
| `add_array(transcript, part)` | The same for the N bytes of an array | As `begin` | `transcript`, `part` |
| `add_integer(transcript, x)` | The same for the B / 8 big-endian bytes of an unsigned integer | None | `transcript`, `x` |

```milkybar
import "std/protocol/transcript.mb" as transcript;

test "begin, add, add_array, add_integer" {
    let start = transcript::begin(b"vote");
    assert start == b"\x00\x00\x00\x04vote";
    assert transcript::add(start, b"yes") == start + b"\x00\x00\x00\x03yes";
    assert transcript::add_array(start, [7, 8]) == start + b"\x00\x00\x00\x02\x07\x08";
    assert transcript::add_integer(start, 258u16) == start + b"\x00\x00\x00\x02\x01\x02";
}
```

## `std/protocol/vote.mb`

Advanced, [source](../../lib/lang/unified/protocol/vote.mb)

```milkybar
pub enum Undecided { Open, Tie }

pub fn session_of(topic: bytes, fresh: [u8; 32]) -> [u8; 32];
pub fn outcome<const N: usize>(ballots: [Option<u64>; N]) -> Result<u64, Undecided>;

pub role Voter<const N: usize, const OPTIONS: usize>(index me, peer host, peer group[N])
    where 1 <= OPTIONS;
```

## `std/quotient.mb`

Public, [source](../../lib/lang/unified/quotient.mb)

```milkybar
import "std/algebra.mb" as algebra;

pub trait Modulus {
    type Base: algebra::Ring + algebra::Equal;
    const DEGREE: usize;
    fn tail() -> [Self::Base; Self::DEGREE];
}

pub struct Quotient<P: Modulus> where P::DEGREE >= 1 {
    coeffs: [P::Base; P::DEGREE]
}

impl<P: Modulus> Quotient<P> {
    pub fn from_coeffs(coeffs: [P::Base; P::DEGREE]) -> Self;
}

impl<P: Modulus> algebra::Additive for Quotient<P>;
impl<P: Modulus> algebra::AdditiveGroup for Quotient<P>;
impl<P: Modulus> algebra::Semiring for Quotient<P>;
impl<P: Modulus> algebra::Ring for Quotient<P>;

impl<P: Modulus> algebra::Module for Quotient<P> {
    type Scalar = P::Base;
}

impl<P: Modulus<Base: algebra::Field>> algebra::Field for Quotient<P>;
```

| Item | Meaning |
|---|---|
| `Modulus`, `Modulus::Base`, `Modulus::DEGREE`, `Modulus::tail()` | Names a monic polynomial: the type of its coefficients, its degree, and the coefficients below the leading one in ascending order |
| `Quotient<P>`, `Quotient::coeffs` | A polynomial modulo the one that P names, for a `DEGREE` of at least 1, and its coefficients in ascending order. Only an irreducible modulus gives a field, which nothing checks. |
| `Quotient::Scalar` | The type of the coefficients, `P::Base` |

| Function | Result | Errors | Accepts a secret as |
|---|---|---|---|
| `Quotient::from_coeffs(coeffs)` | The element of `DEGREE` coefficients | None | `coeffs` |
| `Quotient::zero()`, `Quotient::one()` | The constants 0 and 1 | None | — |
| `Quotient::add(a, b)`, `a + b` | The sum | None | `a`, `b` |
| `a - b` | The difference | None | `a`, `b` |
| `Quotient::neg(a)`, `-a` | The negation | None | `a` |
| `Quotient::mul(a, b)`, `a * b` | The product, reduced by the modulus | None | `a`, `b` |
| `Quotient::scale(k, a)`, `k * a` | k in `Base` times every coefficient | None | `k`, `a` |
| `a / b` | a times the inverse of b. `Base` is a `Field`. | Traps if b has no inverse | `a` |
| `Quotient::inverse(a)` | The inverse. `Base` is a `Field`. | `None` if a shares a factor with the modulus, as zero does | — |
| `a == b` | Whether the coefficients are equal | None | `a`, `b` |

```milkybar
import "std/quotient.mb" as quotient;

field F = 7u256;

struct RootOfMinusOne {}

impl quotient::Modulus for RootOfMinusOne {
    type Base = F;
    const DEGREE: usize = 2;
    fn tail() -> [Self::Base; Self::DEGREE] { return [1, 0]; }
}

type F49 = quotient::Quotient<RootOfMinusOne>;

test "Modulus, Modulus::Base, Modulus::DEGREE, Modulus::tail" {
    let i = F49::from_coeffs([0, 1]);
    assert i * i == -F49::one();
}

test "Quotient, Quotient::coeffs, Quotient::from_coeffs" {
    let i: quotient::Quotient<RootOfMinusOne> = quotient::Quotient::from_coeffs([0, 1]);
    assert i.coeffs == [0, 1];
}

test "Quotient::zero, Quotient::one, Quotient::add, Quotient::neg, Quotient::mul" {
    let a = F49::from_coeffs([2, 3]);
    assert a + F49::one() == F49::from_coeffs([3, 3]);
    assert a + -a == F49::zero();
    assert a * a == F49::from_coeffs([2, 5]);
}

test "Quotient::Scalar, Quotient::scale, Quotient::inverse" {
    let k: F49::Scalar = 3;
    let i = F49::from_coeffs([0, 1]);
    assert k * i == F49::from_coeffs([0, 3]);
    assert F49::inverse(i) == Option::Some(-i) && F49::one() / i == -i;
    assert F49::inverse(F49::zero()) == Option::None;
}
```

## `std/rational.mb`

Public, [source](../../lib/lang/unified/rational.mb)

```milkybar
import "std/algebra.mb" as algebra;

pub trait SignedInteger {}

impl<const B: usize> SignedInteger for Int<B>;

pub opaque struct Rational<I: SignedInteger>;

impl<const B: usize> Rational<Int<B>> {
    pub fn new(n: Int<B>, d: Int<B>) -> Result<Self, algebra::ArithmeticError>;
    pub fn numerator(a: Self) -> Int<B>;
    pub fn denominator(a: Self) -> Int<B>;
    pub fn add(a: Self, b: Self) -> Result<Self, algebra::ArithmeticError>;
    pub fn sub(a: Self, b: Self) -> Result<Self, algebra::ArithmeticError>;
    pub fn neg(a: Self) -> Result<Self, algebra::ArithmeticError>;
    pub fn mul(a: Self, b: Self) -> Result<Self, algebra::ArithmeticError>;
    pub fn div(a: Self, b: Self) -> Result<Self, algebra::ArithmeticError>;
}

impl<const B: usize> algebra::Equal for Rational<Int<B>>;

pub fn scale<const B: usize>(k: Int<B>, a: Rational<Int<B>>) -> Result<Rational<Int<B>>, algebra::ArithmeticError>;
pub fn is_less<const B: usize>(a: Rational<Int<B>>, b: Rational<Int<B>>) -> bool;

impl<const B: usize> algebra::Codec for Rational<Int<B>> {
    const SIZE: usize = 2 * (B / 8);
}
```

| Item | Meaning |
|---|---|
| `SignedInteger` | Says that the parts of a fraction are signed integers. Every `Int<B>` implements it. |
| `Rational<Int<B>>` | An exact fraction in lowest terms with a positive denominator. Zero is 0/1. |
| `Rational::SIZE` | 2 · B / 8 bytes: the numerator and then the denominator |

| Function | Result | Errors | Accepts a secret as |
|---|---|---|---|
| `Rational::new(n, d)` | The fraction n/d in lowest terms | `ZeroDenominator` for d = 0, `OutOfRange` if the lowest terms don't fit | — |
| `Rational::numerator(a)` | The numerator, with the sign of the fraction | None | `a` |
| `Rational::denominator(a)` | The denominator, at least 1 | None | `a` |
| `Rational::add(a, b)` | The exact sum. 2B is at most `max_integer_bits`. | `OutOfRange` if it doesn't fit; a compile error for a wider B | — |
| `Rational::sub(a, b)` | The exact difference. B as in `add`. | As `add` | — |
| `Rational::mul(a, b)` | The exact product | `OutOfRange` if it doesn't fit | — |
| `Rational::div(a, b)` | The exact quotient | `DivisionByZero` if b is zero, `OutOfRange` if the quotient doesn't fit | — |
| `Rational::neg(a)` | The negation | `OutOfRange` if the numerator is the smallest `Int<B>` | — |
| `scale(k, a)` | The integer k times a | `OutOfRange` if it doesn't fit | — |
| `is_less(a, b)` | Whether a < b. 2B is at most `max_integer_bits`. | None; a compile error for a wider B | — |
| `Rational::equal(a, b)`, `a == b` | Whether they are the same fraction | None | — |
| `Rational::encode(value)` | The encodings of the numerator and the denominator | None: always `Some` | — |
| `Rational::decode(wire)` | The fraction with this encoding | `None` unless the terms are lowest, the denominator is at least 1 and zero is 0/1 | — |

```milkybar
import "std/algebra.mb" as algebra;
import "std/rational.mb" as rational;

type Fraction = rational::Rational<i8>;
type Error = algebra::ArithmeticError;

fn part(n: i8, d: i8) -> Fraction {
    let none: Vec<Fraction, 1> = Vec::empty();
    return match Fraction::new(n, d) {
        Result::Ok(q) => q,
        Result::Err(e) => none[0]
    };
}

fn has_a_sign<I: rational::SignedInteger>(q: rational::Rational<I>) -> bool {
    return true;
}

test "SignedInteger, Rational" {
    let half: rational::Rational<i8> = part(1, 2);
    assert has_a_sign(half);
}

test "Rational::new" {
    assert Fraction::new(6, -8) == Result::Ok(part(-3, 4));
    assert Fraction::new(1, 0) == Result::Err(Error::ZeroDenominator);
    assert Fraction::new(1, -128) == Result::Err(Error::OutOfRange);
}

test "Rational::numerator, Rational::denominator" {
    let q = part(6, -8);
    assert Fraction::numerator(q) == -3 && Fraction::denominator(q) == 4;
}

test "Rational::add, Rational::sub" {
    assert Fraction::add(part(1, 2), part(1, 3)) == Result::Ok(part(5, 6));
    assert Fraction::sub(part(1, 2), part(1, 3)) == Result::Ok(part(1, 6));
    assert Fraction::add(part(127, 1), part(1, 1)) == Result::Err(Error::OutOfRange);
}

test "Rational::mul" {
    assert Fraction::mul(part(2, 3), part(3, 4)) == Result::Ok(part(1, 2));
    assert Fraction::mul(part(1, 100), part(1, 2)) == Result::Err(Error::OutOfRange);
}

test "Rational::div" {
    assert Fraction::div(part(1, 2), part(3, 4)) == Result::Ok(part(2, 3));
    assert Fraction::div(part(1, 2), part(0, 1)) == Result::Err(Error::DivisionByZero);
    assert Fraction::div(part(100, 1), part(1, 2)) == Result::Err(Error::OutOfRange);
}

test "Rational::neg" {
    assert Fraction::neg(part(1, 2)) == Result::Ok(part(-1, 2));
    assert Fraction::neg(part(-128, 1)) == Result::Err(Error::OutOfRange);
}

test "scale, is_less" {
    assert rational::scale(6, part(3, 4)) == Result::Ok(part(9, 2));
    assert rational::is_less(part(-1, 2), part(1, 3));
}

test "Rational::equal" {
    assert part(2, 4) == part(1, 2) && part(1, 2) != part(1, 3);
}

test "Rational::SIZE, Rational::encode, Rational::decode" {
    assert Fraction::SIZE == 2;
    assert Fraction::encode(part(2, 4)) == Option::Some([1, 2]);
    assert Fraction::decode([1, 2]) == Option::Some(part(1, 2));
    assert Fraction::decode([2, 4]) == Option::None;
}
```

## `std/residue.mb`

Public, [source](../../lib/lang/unified/residue.mb)

```milkybar
import "std/algebra.mb" as algebra;

pub opaque struct Residue<const M: nat> where M >= 2;
pub opaque struct Modular<const B: usize>;

impl<const M: nat> Residue<M> {
    pub fn new<const B: usize>(x: UInt<B>) -> Result<Self, algebra::ArithmeticError>;
    pub fn reduce<const B: usize>(x: UInt<B>) -> Self;
    pub fn value(a: Self) -> UInt<word_bits(M)>;
}

impl<const M: nat> algebra::Equal for Residue<M>;
impl<const M: nat> algebra::Additive for Residue<M>;
impl<const M: nat> algebra::AdditiveGroup for Residue<M>;
impl<const M: nat> algebra::Semiring for Residue<M>;
impl<const M: nat> algebra::Ring for Residue<M>;

impl<const M: nat> algebra::Codec for Residue<M> {
    const SIZE: usize = (bit_len(M - 1) + 7) / 8;
}

impl<const B: usize> Modular<B> {
    pub fn new(x: UInt<B>, m: UInt<B>) -> Result<Self, algebra::ArithmeticError>;
    pub fn reduce(x: UInt<B>, m: UInt<B>) -> Result<Self, algebra::ArithmeticError>;
    pub fn value(a: Self) -> UInt<B>;
    pub fn modulus(a: Self) -> UInt<B>;
    pub fn add(a: Self, b: Self) -> Result<Self, algebra::ArithmeticError>;
    pub fn sub(a: Self, b: Self) -> Result<Self, algebra::ArithmeticError>;
    pub fn mul(a: Self, b: Self) -> Result<Self, algebra::ArithmeticError>;
    pub fn equal(a: Self, b: Self) -> Result<bool, algebra::ArithmeticError>;
    pub fn neg(a: Self) -> Self;
    pub fn pow<const E: usize>(a: Self, e: UInt<E>) -> Self;
    pub fn inverse(a: Self) -> Result<Self, algebra::ArithmeticError>;
}
```

| Item | Meaning |
|---|---|
| `Residue<M>` | An integer modulo M, for M ≥ 2 in the type. Two moduli don't mix, and nothing divides. |
| `Residue::SIZE` | The bytes that M − 1 needs |
| `Modular<B>` | An unsigned integer of B bits with a modulus that is known only at run time. It has no operators and no encoding. |

| Function | Result | Errors | Accepts a secret as |
|---|---|---|---|
| `Residue::new(x)` | The residue x, for x < M | `NotCanonical` for any other x | — |
| `Residue::reduce(x)` | The residue of an unsigned integer of any width | None | `x` |
| `Residue::value(a)` | The integer below M | None | `a` |
| `Residue::zero()`, `Residue::one()` | 0 and 1 | None | — |
| `Residue::add(a, b)`, `a + b` | The sum modulo M | None | `a`, `b` |
| `a - b` | The difference modulo M | None | `a`, `b` |
| `Residue::neg(a)`, `-a` | The negation modulo M | None | `a` |
| `Residue::mul(a, b)`, `a * b` | The product modulo M | None | `a`, `b` |
| `Residue::equal(a, b)`, `a == b` | Whether they are the same residue | None | `a`, `b` |
| `Residue::encode(value)` | Its big-endian bytes | None: always `Some` | `value` |
| `Residue::decode(wire)` | The residue with this encoding | `None` for an integer of M or more | — |
| `Modular::new(x, m)` | The residue x modulo m, for m ≥ 2 and x < m | `InvalidModulus`, then `NotCanonical` | — |
| `Modular::reduce(x, m)` | The residue of x modulo m, for m ≥ 2 | `InvalidModulus` | — |
| `Modular::value(a)` | The integer below the modulus | None | `a` |
| `Modular::modulus(a)` | The modulus | None | `a` |
| `Modular::add(a, b)` | The sum, for equal moduli | `ModulusMismatch` | — |
| `Modular::sub(a, b)` | The difference, for equal moduli | `ModulusMismatch` | — |
| `Modular::mul(a, b)` | The product, for equal moduli | `ModulusMismatch` | — |
| `Modular::equal(a, b)` | Whether they are the same residue, for equal moduli | `ModulusMismatch` | — |
| `Modular::neg(a)` | The negation | None | `a` |
| `Modular::pow(a, e)` | a to the power of the unsigned integer e. e = 0 gives one. | None | — |
| `Modular::inverse(a)` | The inverse of a value that has no common factor with the modulus | `NotInvertible` | — |

```milkybar
import "std/algebra.mb" as algebra;
import "std/residue.mb" as residue;

type Hour = residue::Residue<12>;
type Mod = residue::Modular<8>;
type Error = algebra::ArithmeticError;

fn of(x: u8, m: u8) -> Mod {
    let none: Vec<Mod, 1> = Vec::empty();
    return match Mod::new(x, m) {
        Result::Ok(a) => a,
        Result::Err(e) => none[0]
    };
}

fn is(found: Result<Mod, Error>, x: u8) -> bool {
    return match found {
        Result::Ok(a) => Mod::value(a) == x,
        Result::Err(e) => false
    };
}

fn fails(found: Result<Mod, Error>, error: Error) -> bool {
    return match found {
        Result::Ok(a) => false,
        Result::Err(e) => e == error
    };
}

test "Residue, Residue::new, Residue::reduce, Residue::value" {
    let three: residue::Residue<12> = residue::Residue::reduce(15u8);
    assert Hour::new(3u8) == Result::Ok(three);
    assert Hour::new(12u8) == Result::Err(Error::NotCanonical);
    assert Hour::value(three) == 3;
}

test "Residue::zero, Residue::one, Residue::add, Residue::neg, Residue::mul, Residue::equal" {
    let eleven = Hour::reduce(11u8);
    assert eleven + Hour::one() == Hour::zero();
    assert -eleven == Hour::one();
    assert Hour::zero() - Hour::one() == eleven;
    assert eleven * eleven == Hour::one() && eleven != Hour::one();
}

test "Residue::SIZE, Residue::encode, Residue::decode" {
    assert Hour::SIZE == 1;
    assert Hour::encode(Hour::reduce(23u8)) == Option::Some([11]);
    assert Hour::decode([11]) == Option::Some(Hour::reduce(11u8));
    assert Hour::decode([12]) == Option::None;
}

test "Modular, Modular::new, Modular::reduce" {
    let two: Result<residue::Modular<8>, Error> = residue::Modular::reduce(7, 5);
    assert is(two, 2) && is(Mod::new(2, 5), 2);
    assert fails(Mod::new(5, 5), Error::NotCanonical);
    assert fails(Mod::new(1, 1), Error::InvalidModulus);
    assert fails(Mod::reduce(7, 0), Error::InvalidModulus);
}

test "Modular::value, Modular::modulus, Modular::neg, Modular::pow" {
    let two = of(2, 5);
    assert Mod::value(two) == 2 && Mod::modulus(two) == 5;
    assert Mod::value(Mod::neg(two)) == 3;
    assert Mod::value(Mod::pow(two, 3u8)) == 3 && Mod::value(Mod::pow(two, 0u8)) == 1;
}

test "Modular::add, Modular::sub, Modular::mul" {
    assert is(Mod::add(of(3, 5), of(4, 5)), 2);
    assert is(Mod::sub(of(3, 5), of(4, 5)), 4);
    assert is(Mod::mul(of(3, 5), of(4, 5)), 2);
    assert fails(Mod::add(of(3, 5), of(4, 7)), Error::ModulusMismatch);
}

test "Modular::equal, Modular::inverse" {
    assert Mod::equal(of(3, 5), of(3, 5)) == Result::Ok(true);
    assert Mod::equal(of(3, 5), of(3, 7)) == Result::Err(Error::ModulusMismatch);
    assert is(Mod::inverse(of(3, 5)), 2);
    assert fails(Mod::inverse(of(2, 4)), Error::NotInvertible);
}
```

## `std/result.mb`

Public, [source](../../lib/lang/result.mb)

```milkybar
pub fn is_ok<T, E>(value: Result<T, E>) -> bool;
pub fn is_err<T, E>(value: Result<T, E>) -> bool;
pub fn unwrap_or<T, E>(value: Result<T, E>, fallback: T) -> T;
pub fn ok<T, E>(value: Result<T, E>) -> Option<T>;
pub fn err<T, E>(value: Result<T, E>) -> Option<E>;
```

| Function | Result | Errors | Accepts a secret as |
|---|---|---|---|
| `is_ok(value)` | Whether it is a success | None | — |
| `is_err(value)` | Whether it is an error | None | — |
| `unwrap_or(value, fallback)` | The value, or `fallback` for an error | None | `fallback` |
| `ok(value)` | The value, without the reason of an error | `None` for an error | — |
| `err(value)` | The error | `None` for a success | — |

```milkybar
import "std/result.mb" as result;

const FULL: Result<u8, CapacityError> = Result::Err(CapacityError::Full);
const SEAT: Result<u8, CapacityError> = Result::Ok(4);

test "is_ok, is_err" {
    assert result::is_ok(SEAT) && result::is_err(FULL);
}

test "unwrap_or, ok, err" {
    assert result::unwrap_or(SEAT, 1) == 4 && result::unwrap_or(FULL, 1) == 1;
    assert result::ok(SEAT) == Option::Some(4) && result::ok(FULL) == Option::None;
    assert result::err(FULL) == Option::Some(CapacityError::Full);
}
```

## `std/ristretto255.mb`

Advanced, [source](../../lib/lang/ristretto255.mb)

```milkybar
import "std/ed25519.mb" as ed;

pub fn rist_le_at(b: [u8; 64], off: u64) -> u256;
pub fn rist_sqrt_ratio(u: u256, v: u256) -> ed::FRes;
pub fn rist_decode(b: bytes) -> ed::ERes;
pub fn rist_encode(p: ed::EPoint) -> [u8; 32];
pub fn rist_eq(a: ed::EPoint, b: ed::EPoint) -> bool;
pub fn rist_from_uniform(b: [u8; 64]) -> ed::EPoint;
```

## `std/secp256k1.mb`

Advanced, [source](../../lib/lang/secp256k1.mb)

```milkybar
import "std/prims.mb" as prims;

pub struct FRes {
    ok: bool,
    v: u256,
}

pub struct Point {
    x: u256,
    y: u256,
    inf: bool,
}

pub struct PRes {
    ok: bool,
    p: Point,
}

pub struct Enc {
    len: u64,
    b: [u8; 65],
}

pub const P: u256;
pub const N: u256;
pub const G: Point;
pub const INF: Point;
pub const SECP_DESC: prims::PrimCurve;

pub fn borrow_mask(a: u256, b: u256) -> u256;
pub fn ct_eq_mask(a: u256, b: u256) -> u256;
pub fn ct_select(mask: u256, a: u256, b: u256) -> u256;
pub fn ct_reduce(a: u256, m: u256, k: u64) -> u256;
pub fn addmod(a: u256, b: u256, m: u256) -> u256;
pub fn submod(a: u256, b: u256, m: u256) -> u256;
pub fn mulmod(a: u256, b: u256, m: u256) -> u256;
pub fn powmod(a: u256, e: u256, m: u256) -> u256;
pub fn fres_bad() -> FRes;
pub fn fadd(a: u256, b: u256) -> FRes;
pub fn fsub(a: u256, b: u256) -> FRes;
pub fn fmul(a: u256, b: u256) -> FRes;
pub fn fneg(a: u256) -> FRes;
pub fn finv(a: u256) -> FRes;
pub fn sadd(a: u256, b: u256) -> FRes;
pub fn ssub(a: u256, b: u256) -> FRes;
pub fn smul(a: u256, b: u256) -> FRes;
pub fn sneg(a: u256) -> FRes;
pub fn sinv(a: u256) -> FRes;
pub fn sreduce_wide(lo: u256, hi: u256) -> u256;
pub fn pneg(a: Point) -> Point;
pub fn pdbl(a: Point) -> Point;
pub fn padd(a: Point, b: Point) -> Point;
pub fn pmul_double_vartime(a: u256, b: u256, q: Point) -> Point;
pub fn pmul(k: secret u256, p: Point) -> Point;
pub fn pmul_checked(k: u256, b: bytes) -> PRes;
pub fn from_be32(b: [u8; 32]) -> u256;
pub fn to_be32(v: u256) -> [u8; 32];
pub fn be_at(b: bytes, off: u64) -> u256;
pub fn encode(p: Point, compressed: bool) -> Enc;
pub fn pres_bad() -> PRes;
pub fn decode(b: bytes) -> PRes;
pub fn enc_eq(e: Enc, want: bytes) -> bool;
pub fn point_eq(a: Point, b: Point) -> bool;
```

## `std/sha256.mb`

Advanced, [source](../../lib/lang/sha256.mb)

```milkybar
pub struct Sha256State {
    h: [u32; 8],
    buf: [u8; 64],
    n: u64,
    total: u64,
}

pub fn sha256_init() -> Sha256State;
pub fn sha256_update_bytes(s: Sha256State, msg: bytes) -> Sha256State;
pub fn sha256_update_arr32(s: Sha256State, a: [u8; 32]) -> Sha256State;
pub fn sha256_final(s: Sha256State) -> [u8; 32];
pub fn sha256_msg(msg: bytes) -> [u8; 32];
pub fn sha256_hmac32_1(key: secret [u8; 32], a: [u8; 32]) -> secret [u8; 32];
pub fn sha256_hmac32_2(key: secret [u8; 32], a: [u8; 32], sep: u8) -> secret [u8; 32];
pub fn sha256_hmac32_4(key: secret [u8; 32], a: [u8; 32], sep: u8, b: [u8; 32], c: [u8; 32]) -> secret [u8; 32];
```

## `std/sha512.mb`

Advanced, [source](../../lib/lang/sha512.mb)

```milkybar
pub struct Sha512State {
    h: [u64; 8],
    buf: [u8; 128],
    n: u64,
    total: u64,
}

pub fn sha512_init() -> Sha512State;
pub fn sha512_update_bytes(s: Sha512State, msg: bytes) -> Sha512State;
pub fn sha512_update_arr32(s: Sha512State, a: [u8; 32]) -> Sha512State;
pub fn sha512_final(s: Sha512State) -> [u8; 64];
pub fn sha512_msg(msg: bytes) -> [u8; 64];
```

## `std/state/counter.mb`

Public, [source](../../lib/lang/state/counter.mb)

```milkybar
pub fn next<const B: usize>(last: UInt<B>) -> Option<UInt<B>>;
pub fn accept<const B: usize>(last: UInt<B>, value: UInt<B>) -> Option<UInt<B>>;
```

| Function | Result | Errors | Accepts a secret as |
|---|---|---|---|
| `next(last)` | `last + 1`, for an unsigned integer of any width | `None` at the highest value | — |
| `accept(last, value)` | `value`, if it is greater than `last` | `None` otherwise | — |

```milkybar
import "std/state/counter.mb" as counter;

test "next, accept" {
    assert counter::next(7u8) == Option::Some(8) && counter::next(255u8) == Option::None;
    assert counter::accept(7u64, 9) == Option::Some(9) && counter::accept(7u64, 7) == Option::None;
}
```

## `std/state/quota.mb`

Public, [source](../../lib/lang/state/quota.mb)

```milkybar
pub fn take<const B: usize>(used: UInt<B>, amount: UInt<B>, limit: UInt<B>) -> Option<UInt<B>>;
```

| Function | Result | Errors | Accepts a secret as |
|---|---|---|---|
| `take(used, amount, limit)` | The exact sum `used + amount`, if it is at most `limit` | `None` otherwise. It never wraps. | — |

```milkybar
import "std/state/quota.mb" as quota;

test "take" {
    assert quota::take(2u8, 1, 3) == Option::Some(3);
    assert quota::take(3u8, 1, 3) == Option::None && quota::take(255u8, 1, 255) == Option::None;
}
```

## `std/state/window.mb`

Public, [source](../../lib/lang/state/window.mb)

```milkybar
pub enum ReplayError { Repeated, TooOld }

pub opaque struct Window<const W: usize>;

pub fn empty<const W: usize>() -> Window<W>;
pub fn accept<const W: usize>(window: Window<W>, value: u64) -> Result<Window<W>, ReplayError>;
```

| Item | Meaning |
|---|---|
| `Window<W>` | The highest accepted number, and which of the W numbers up to it were accepted. W is the width of an unsigned integer. |
| `ReplayError` | Why a number is refused |
| `ReplayError::Repeated` | It was accepted before |
| `ReplayError::TooOld` | It is W or more below the highest accepted number |

| Function | Result | Errors | Accepts a secret as |
|---|---|---|---|
| `empty()` | A window that has accepted nothing. The expected type gives W. | None | — |
| `accept(window, value)` | The window with `value` accepted. The numbers start at 0 and may come in any order. | `Repeated`, `TooOld` | — |

```milkybar
import "std/result.mb" as result;
import "std/state/window.mb" as window;

type Seen = window::Window<8>;

fn after(before: Seen, value: u64) -> Seen {
    return result::unwrap_or(window::accept(before, value), before);
}

test "Window, empty, accept" {
    let none: window::Window<8> = window::empty();
    assert result::is_ok(window::accept(none, 0));
    assert result::is_ok(window::accept(after(none, 9), 2));
}

test "ReplayError, ReplayError::Repeated, ReplayError::TooOld" {
    let seen = after(window::empty(), 9);
    assert result::err(window::accept(seen, 9)) == Option::Some(window::ReplayError::Repeated);
    assert result::err(window::accept(seen, 1)) == Option::Some(window::ReplayError::TooOld);
}
```

## `std/testing/laws.mb`

Public, [source](../../lib/lang/unified/testing/laws.mb)

```milkybar
import "std/algebra.mb" as algebra;

pub fn equal_is_reflexive<T: algebra::Equal>(a: T) -> bool;
pub fn equal_is_symmetric<T: algebra::Equal>(a: T, b: T) -> bool;
pub fn equal_is_transitive<T: algebra::Equal>(a: T, b: T, c: T) -> bool;
pub fn add_is_commutative<T: algebra::Additive + algebra::Equal>(a: T, b: T) -> bool;
pub fn add_is_associative<T: algebra::Additive + algebra::Equal>(a: T, b: T, c: T) -> bool;
pub fn zero_is_neutral<T: algebra::Additive + algebra::Equal>(a: T) -> bool;
pub fn neg_is_inverse<T: algebra::AdditiveGroup + algebra::Equal>(a: T) -> bool;
pub fn mul_is_commutative<T: algebra::Semiring + algebra::Equal>(a: T, b: T) -> bool;
pub fn mul_is_associative<T: algebra::Semiring + algebra::Equal>(a: T, b: T, c: T) -> bool;
pub fn one_is_neutral<T: algebra::Semiring + algebra::Equal>(a: T) -> bool;
pub fn mul_distributes<T: algebra::Semiring + algebra::Equal>(a: T, b: T, c: T) -> bool;
pub fn zero_absorbs<T: algebra::Semiring + algebra::Equal>(a: T) -> bool;
pub fn one_is_not_zero<T: algebra::Semiring + algebra::Equal>() -> bool;
pub fn inverse_is_exact<T: algebra::Field + algebra::Equal>(a: T) -> bool;
pub fn only_zero_has_no_inverse<T: algebra::Field + algebra::Equal>(a: T) -> bool;
pub fn scale_distributes<T: algebra::Module + algebra::Equal>(k: T::Scalar, x: T, y: T) -> bool;
pub fn scale_adds<T: algebra::Module + algebra::Equal>(j: T::Scalar, k: T::Scalar, x: T) -> bool;

pub fn scale_is_associative<T: algebra::Module + algebra::Equal>(
    j: T::Scalar,
    k: T::Scalar,
    x: T
) -> bool;

pub fn scale_by_one_is_neutral<T: algebra::Module + algebra::Equal>(x: T) -> bool;
pub fn order_cancels<T: algebra::Group>(x: T) -> bool;
pub fn generator_is_not_zero<T: algebra::Group>() -> bool;

pub fn pair_is_bilinear<E: algebra::Pairing>(
    j: E::Scalar,
    k: E::Scalar,
    p: E::G1,
    q: E::G2
) -> bool;

pub fn pair_of_generators_is_not_zero<E: algebra::Pairing>() -> bool;
pub fn encoding_returns<T: algebra::Codec + algebra::Equal>(a: T) -> bool;
pub fn decoding_is_canonical<T: algebra::Codec>(wire: [u8; T::SIZE]) -> bool;
pub fn equal_matches_encoding<T: algebra::Codec + algebra::Equal>(a: T, b: T) -> bool;
```

| Function | Result | Errors | Accepts a secret as |
|---|---|---|---|
| `equal_is_reflexive(a)` | `a == a` | `false` if not | `a` |
| `equal_is_symmetric(a, b)` | `a == b` and `b == a` give the same answer | `false` if not | `a`, `b` |
| `equal_is_transitive(a, b, c)` | `a == c`, or `a == b` and `b == c` aren't both true | `false` if not | — |
| `add_is_commutative(a, b)` | `a + b == b + a` | `false` if not | `a`, `b` |
| `add_is_associative(a, b, c)` | `(a + b) + c == a + (b + c)` | `false` if not | `a`, `b`, `c` |
| `zero_is_neutral(a)` | `zero + a == a` and `a + zero == a` | `false` if not | — |
| `neg_is_inverse(a)` | `-a + a == zero` and `a + -a == zero` | `false` if not | — |
| `mul_is_commutative(a, b)` | `a * b == b * a` | `false` if not | `a`, `b` |
| `mul_is_associative(a, b, c)` | `(a * b) * c == a * (b * c)` | `false` if not | `a`, `b`, `c` |
| `one_is_neutral(a)` | `one * a == a` and `a * one == a` | `false` if not | — |
| `mul_distributes(a, b, c)` | `a * (b + c) == a * b + a * c` and `(a + b) * c == a * c + b * c` | `false` if not | — |
| `zero_absorbs(a)` | `zero * a == zero` and `a * zero == zero` | `false` if not | — |
| `one_is_not_zero()` | `one != zero` | `false` if not | — |
| `inverse_is_exact(a)` | `inverse(a)` is `None`, or an `i` with `i * a == one` and `a * i == one` | `false` if not | — |
| `only_zero_has_no_inverse(a)` | `inverse(a)` is `None` exactly if `a == zero` | `false` if not | — |
| `scale_distributes(k, x, y)` | `k * (x + y) == k * x + k * y` | `false` if not | `k`, `x`, `y` |
| `scale_adds(j, k, x)` | `(j + k) * x == j * x + k * x` | `false` if not | `j`, `k`, `x` |
| `scale_is_associative(j, k, x)` | `(j * k) * x == j * (k * x)` | `false` if not | `j`, `k`, `x` |
| `scale_by_one_is_neutral(x)` | `one * x == x` for the `one` of the scalars | `false` if not | `x` |
| `order_cancels(x)` | Adding up `Scalar::MODULUS` copies of `x` gives `zero` | `false` if not | `x` |
| `generator_is_not_zero()` | `generator != zero` | `false` if not | — |
| `pair_is_bilinear(j, k, p, q)` | `pair(j * p, k * q) == (j * k) * pair(p, q)` | `false` if not | `j`, `k`, `p`, `q` |
| `pair_of_generators_is_not_zero()` | The pair of the two generators isn't `zero` | `false` if not | — |
| `encoding_returns(a)` | `encode(a)` is `Some`, and `decode` of it gives `a` | `false` if not | — |
| `decoding_is_canonical(wire)` | `decode(wire)` is `None`, or a value that encodes to `wire` | `false` if not | — |
| `equal_matches_encoding(a, b)` of a type whose `encode` accepts a secret | `a == b` exactly if `encode(a) == encode(b)` | `false` if not | `a`, `b` |
| `equal_matches_encoding(a, b)` of another type, such as an array or a signed integer | The same | `false` if not | — |

```milkybar
import "std/algebra.mb" as algebra;
import "std/testing/laws.mb" as laws;

field F = 5u256;

struct Kept { first: F }

impl algebra::Additive for Kept {
    fn zero() -> Self { return Kept { first: 0 }; }
    fn add(a: Self, b: Self) -> Self { return a; }
}

struct Clock { hour: F }

impl algebra::Additive for Clock {
    fn zero() -> Self { return Clock { hour: 0 }; }
    fn add(a: Self, b: Self) -> Self { return Clock { hour: a.hour + b.hour }; }
}

impl algebra::AdditiveGroup for Clock {
    fn neg(a: Self) -> Self { return Clock { hour: -a.hour }; }
}

impl algebra::Module for Clock {
    type Scalar = F;
    fn scale(k: Self::Scalar, x: Self) -> Self { return Clock { hour: k * x.hour }; }
}

impl algebra::Group for Clock {
    fn generator() -> Self { return Clock { hour: 1 }; }
}

struct Product {}

impl algebra::Pairing for Product {
    type Scalar = F;
    type G1 = Clock;
    type G2 = Clock;
    type GT = Clock;
    fn pair(p: Self::G1, q: Self::G2) -> Self::GT { return Clock { hour: p.hour * q.hour }; }
}

fn at(hour: F) -> Clock {
    return Clock { hour: hour };
}

test "equal_is_reflexive, equal_is_symmetric, equal_is_transitive" {
    assert laws::equal_is_reflexive(at(2));
    assert laws::equal_is_symmetric(at(2), at(3));
    assert laws::equal_is_transitive(at(2), at(2), at(2));
}

test "add_is_commutative, add_is_associative, zero_is_neutral, neg_is_inverse" {
    assert laws::add_is_commutative(at(2), at(4));
    assert laws::add_is_associative(at(2), at(4), at(3));
    assert laws::zero_is_neutral(at(2)) && laws::neg_is_inverse(at(2));
}

test "add_is_commutative, zero_is_neutral" {
    assert !laws::add_is_commutative(Kept { first: 1 }, Kept { first: 2 });
    assert !laws::zero_is_neutral(Kept { first: 1 });
}

test "mul_is_commutative, mul_is_associative, mul_distributes" {
    assert laws::mul_is_commutative::<F>(2, 4);
    assert laws::mul_is_associative::<F>(2, 4, 3) && laws::mul_distributes::<F>(2, 4, 3);
}

test "one_is_neutral, zero_absorbs, one_is_not_zero" {
    assert laws::one_is_neutral::<F>(2) && laws::zero_absorbs::<F>(2);
    assert laws::one_is_not_zero::<F>();
}

test "inverse_is_exact, only_zero_has_no_inverse" {
    assert laws::inverse_is_exact::<F>(2) && laws::inverse_is_exact::<F>(0);
    assert laws::only_zero_has_no_inverse::<F>(2) && laws::only_zero_has_no_inverse::<F>(0);
}

test "scale_distributes, scale_adds, scale_is_associative, scale_by_one_is_neutral" {
    assert laws::scale_distributes(2, at(3), at(4)) && laws::scale_adds(2, 4, at(3));
    assert laws::scale_is_associative(2, 4, at(3)) && laws::scale_by_one_is_neutral(at(3));
}

test "order_cancels, generator_is_not_zero" {
    assert laws::order_cancels(at(3)) && laws::generator_is_not_zero::<Clock>();
}

test "pair_is_bilinear, pair_of_generators_is_not_zero" {
    assert laws::pair_is_bilinear::<Product>(2, 3, at(1), at(4));
    assert laws::pair_of_generators_is_not_zero::<Product>();
}

test "encoding_returns, decoding_is_canonical, equal_matches_encoding" {
    assert laws::encoding_returns(at(3)) && laws::equal_matches_encoding(at(3), at(4));
    assert laws::decoding_is_canonical::<Clock>([4]) && laws::decoding_is_canonical::<Clock>([5]);
}
```

## `std/x25519.mb`

Advanced, [source](../../lib/lang/x25519.mb)

```milkybar
pub fn x25519(k: secret [u8; 32], u: [u8; 32]) -> [u8; 32];
pub fn base(k: secret [u8; 32]) -> [u8; 32];
```
