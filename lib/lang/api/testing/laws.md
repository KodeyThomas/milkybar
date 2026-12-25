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
