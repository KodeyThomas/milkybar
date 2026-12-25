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
