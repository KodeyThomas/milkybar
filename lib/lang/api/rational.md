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
