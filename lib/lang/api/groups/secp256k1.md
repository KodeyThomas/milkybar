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
