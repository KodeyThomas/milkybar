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
