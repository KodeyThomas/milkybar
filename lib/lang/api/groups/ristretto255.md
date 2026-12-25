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
