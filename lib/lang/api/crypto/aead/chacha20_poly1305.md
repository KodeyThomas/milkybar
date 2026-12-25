| Item | Meaning |
|---|---|
| `Opened<N>` | The answer of `open_array`: a message of N bytes, or a refusal without a reason |

| Function | Result | Errors | Accepts a secret as |
|---|---|---|---|
| `seal(key, nonce, ad, message)` | The ciphertext and then a tag of 16 bytes (RFC 8439). Never use a nonce twice with one key. | None | `key`, `nonce`, `ad`, `message`. The result is always secret. |
| `can_open(key, nonce, ad, sealed)` | Whether `sealed` is what `seal` gives for some message with this key, nonce and `ad` | `false` for anything else | `key`, `nonce`, `ad`, `sealed`. The result is public. |
| `open(key, nonce, ad, sealed)` | The message | Fails an assertion where `can_open` is `false` | `key`, `nonce`, `ad`, `sealed`. The result is always secret. |
| `open_array(key, nonce, ad, sealed)` | The message as an array of N bytes, behind `opened` and `message` | Not `opened` where `can_open` is `false`, or for another length | `key`, `nonce`, `ad`, `sealed`. The answer is public, and the secret in it always secret. |
| `opened(result)` | Whether there is a message | None | `result` |
| `message(result)` | The message | Fails an assertion if `opened` is `false` | —. The result is always secret. |

```milkybar
import "std/crypto/aead/chacha20_poly1305.mb" as aead;

const KEY: [u8; 32] = [1; 32];
const NONCE: [u8; 12] = [2; 12];

fn sealed() -> bytes {
    return declassify(aead::seal(KEY, NONCE, b"note", b"four"), "a ciphertext is public");
}

test "seal, can_open, open" {
    assert len(sealed()) == 20 && aead::can_open(KEY, NONCE, b"note", sealed());
    assert !aead::can_open(KEY, NONCE, b"other", sealed());
    let message = aead::open(KEY, NONCE, b"note", sealed());
    assert declassify(message, "a test shows it") == b"four";
}

test "Opened, open_array, opened, message" {
    let four: aead::Opened<4> = aead::open_array(KEY, NONCE, b"note", sealed());
    let five: aead::Opened<5> = aead::open_array(KEY, NONCE, b"note", sealed());
    assert aead::opened(four) && !aead::opened(five);
    assert declassify(aead::message(four), "a test shows it") == b"four";
}
```
