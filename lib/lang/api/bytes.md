| Item | Meaning |
|---|---|
| `Read<T>`, `Read::value`, `Read::next` | What a reader found: the value, and the offset of the byte after it |
| `Span`, `Span::start`, `Span::next` | Where a field with a length prefix is. Its bytes are `b[start..next]`, which may be none. |
| `ReadError` | Why a reader gives no value |
| `ReadError::TooShort` | The buffer ends before the value does, or before the offset |
| `ReadError::NotCanonical` | The bytes are no encoding of the type |
| `ReadError::TrailingBytes` | Bytes are left after the end of the record |

| Function | Result | Errors | Accepts a secret as |
|---|---|---|---|
| `from_array(a)` | The N bytes of an array as a buffer | None | `a` |
| `to_array(b)` | The bytes of a buffer of length N as an array | `None` for another length | `b` |
| `fixed(b)` | The same, for a length that you have checked or for a secret | Fails an assertion for another length | `b` |
| `to_be(x)`, `to_le(x)` | The B / 8 bytes of an unsigned integer, the highest or the lowest first | None | `x` |
| `from_be(wire)`, `from_le(wire)` | The unsigned integer of B / 8 bytes | None | `wire` |
| `encode_be(x)`, `encode_le(x)` | As `to_be` and `to_le`, but a buffer | None | `x` |
| `decode_be(b)`, `decode_le(b)` | The unsigned integer of a whole buffer of B / 8 bytes | `None` for another length | `b` |
| `encode_prefixed_be(body)`, `encode_prefixed_le(body)` | The length of `body` as an integer of B ≤ 64 bits, then `body` | Traps if the length doesn't fit | `body` |
| `read(b, at)` | The value of a type with a `Codec` at the offset `at` | `TooShort`, `NotCanonical` | — |
| `read_array(b, at)` | The N bytes at the offset `at` | `TooShort` | `b` |
| `read_le(b, at)` | The little-endian integer of B bits at the offset `at` | `TooShort` | — |
| `read_prefixed_be(b, at)`, `read_prefixed_le(b, at)` | Where the field is whose length, an integer of B ≤ 64 bits, is at the offset `at` | `TooShort` if the length or the field doesn't fit into the buffer | — |
| `finish(b, at, value)` | `value`, if `at` is the end of the buffer | `TooShort` if `at` is past the end, `TrailingBytes` if bytes are left | `b`, `value` |

```milkybar
import "std/bytes.mb" as wire;

type Error = wire::ReadError;

test "from_array, to_array, fixed" {
    assert wire::from_array([1, 2]) == b"\x01\x02";
    assert wire::to_array::<2>(b"\x01\x02") == Option::Some([1, 2]);
    assert wire::to_array::<3>(b"\x01\x02") == Option::None;
    assert wire::fixed::<2>(b"\x01\x02") == [1, 2];
}

test "to_be, to_le, from_be, from_le" {
    assert wire::to_be(258u16) == [1, 2] && wire::to_le(258u16) == [2, 1];
    assert wire::from_be::<16>([1, 2]) == 258 && wire::from_le::<16>([1, 2]) == 513;
}

test "encode_be, encode_le, decode_be, decode_le" {
    assert wire::encode_be(258u16) == b"\x01\x02" && wire::encode_le(258u16) == b"\x02\x01";
    assert wire::decode_be::<16>(b"\x01\x02") == Option::Some(258);
    assert wire::decode_le::<16>(b"\x01\x02") == Option::Some(513);
    assert wire::decode_be::<16>(b"\x01") == Option::None;
}

test "encode_prefixed_be, encode_prefixed_le" {
    assert wire::encode_prefixed_be::<16>(b"Ada") == b"\x00\x03Ada";
    assert wire::encode_prefixed_le::<16>(b"Ada") == b"\x03\x00Ada";
}

test "Read, Read::value, Read::next, read, read_le, read_array" {
    let found: Result<wire::Read<u16>, Error> = wire::read(b"\x07\x01\x02", 1);
    assert found == Result::Ok(wire::Read { value: 258, next: 3 });
    assert wire::read_le::<16>(b"\x01\x02", 0) == Result::Ok(wire::Read { value: 513, next: 2 });
    assert wire::read_array::<1>(b"\x07", 0) == Result::Ok(wire::Read { value: [7], next: 1 });
}

test "ReadError, ReadError::TooShort, ReadError::NotCanonical" {
    assert wire::read::<u16>(b"\x01", 0) == Result::Err(wire::ReadError::TooShort);
    assert wire::read::<bool>(b"\x02", 0) == Result::Err(wire::ReadError::NotCanonical);
}

test "Span, Span::start, Span::next, read_prefixed_be, read_prefixed_le" {
    let name = wire::Span { start: 1, next: 4 };
    assert wire::read_prefixed_be::<8>(b"\x03Ada", 0) == Result::Ok(name);
    assert wire::read_prefixed_le::<8>(b"\x03Ada", 0) == Result::Ok(name);
    assert wire::read_prefixed_be::<8>(b"\x04Ada", 0) == Result::Err(Error::TooShort);
}

test "finish, ReadError::TrailingBytes" {
    assert wire::finish(b"abc", 3, 7u8) == Result::Ok(7);
    assert wire::finish(b"abc", 2, 7u8) == Result::Err(Error::TrailingBytes);
    assert wire::finish(b"abc", 4, 7u8) == Result::Err(Error::TooShort);
}
```
