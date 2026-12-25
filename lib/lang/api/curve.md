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
