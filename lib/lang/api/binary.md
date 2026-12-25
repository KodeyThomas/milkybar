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
