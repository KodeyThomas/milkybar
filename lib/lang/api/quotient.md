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
