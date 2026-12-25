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
