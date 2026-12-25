| Function | Result | Errors | Accepts a secret as |
|---|---|---|---|
| `extract(salt, input)` | The 32-byte key of HKDF-Extract with SHA-256 (RFC 5869) | None | `salt`, `input`. The result is always secret. |
| `expand(key, info)` | The N bytes of HKDF-Expand | A compile error unless 1 ≤ N ≤ 8160 | `key`, `info`. The result is always secret. |
| `derive(salt, input, info)` | `extract` and then `expand` | As `expand` | `salt`, `input`, `info`. The result is always secret. |

```milkybar
import "std/crypto/kdf/hkdf_sha256.mb" as kdf;

const KEY: [u8; 32] = b"\x07\x77\x09\x36\x2c\x2e\x32\xdf\x0d\xdc\x3f\x0d\xc4\x7b\xba\x63\x90\xb6\xc7\x3b\xb5\x0f\x9c\x31\x22\xec\x84\x4a\xd7\xc2\xb3\xe5";
const OUTPUT: [u8; 8] = b"\x3c\xb2\x5f\x25\xfa\xac\xd5\x7a";

fn input() -> bytes {
    return b"\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b";
}

fn salt() -> bytes {
    return b"\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c";
}

fn info() -> bytes {
    return b"\xf0\xf1\xf2\xf3\xf4\xf5\xf6\xf7\xf8\xf9";
}

test "extract" {
    assert declassify(kdf::extract(salt(), input()), "a test vector is public") == KEY;
}

test "expand, derive" {
    let expanded: [u8; 8] = kdf::expand(KEY, info());
    let derived: [u8; 8] = kdf::derive(salt(), input(), info());
    assert declassify(expanded, "a test vector is public") == OUTPUT;
    assert declassify(derived, "a test vector is public") == OUTPUT;
}
```
