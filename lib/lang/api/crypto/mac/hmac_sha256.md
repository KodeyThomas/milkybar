| Function | Result | Errors | Accepts a secret as |
|---|---|---|---|
| `tag(key, message)` | The 32 bytes of HMAC-SHA-256 (RFC 2104) under a key of N ≥ 1 bytes | A compile error for N = 0 | `key`, `message`. The result is always secret. |
| `verify(key, message, expected)` | Whether `expected` is the tag of the message | `false` for another tag; a compile error for N = 0 | `key`, `message`, `expected`. The result is public. |

```milkybar
import "std/crypto/mac/hmac_sha256.mb" as mac;

const KEY: [u8; 4] = b"Jefe";
const TAG: [u8; 32] = b"\x5b\xdc\xc1\x46\xbf\x60\x75\x4e\x6a\x04\x24\x26\x08\x95\x75\xc7\x5a\x00\x3f\x08\x9d\x27\x39\x83\x9d\xec\x58\xb9\x64\xec\x38\x43";

test "tag" {
    let tag = mac::tag(KEY, b"what do ya want for nothing?");
    assert declassify(tag, "a test vector is public") == TAG;
}

test "verify" {
    assert mac::verify(KEY, b"what do ya want for nothing?", TAG);
    assert !mac::verify(KEY, b"another message", TAG);
}
```
