| Item | Meaning |
|---|---|
| `Agreement` | The answer of `encapsulate` and `decapsulate`: a key, or a refusal |

| Function | Result | Errors | Accepts a secret as |
|---|---|---|---|
| `public_key(secret_key)` | The public key of any 32 bytes | None | `secret_key` |
| `ciphertext(public_key, randomness)` | The 32 bytes to send, for the same arguments as `encapsulate`. Use fresh `randomness` each time. | None | `public_key`, `randomness` |
| `encapsulate(public_key, randomness)` | The key for the owner of `public_key`, behind `agreed` and `key` (RFC 9180, 4.1) | Not `agreed` if the Diffie-Hellman secret would be zero | `public_key`, `randomness`. The answer is public, and the secret in it always secret. |
| `decapsulate(secret_key, ciphertext)` | The same key from the ciphertext, behind `agreed` and `key`. A changed ciphertext normally gives another key, not a refusal. | As `encapsulate` | `secret_key`, `ciphertext`. The answer is public, and the secret in it always secret. |
| `agreed(result)` | Whether there is a key | None | `result` |
| `key(result)` | The 32 bytes of the key | Fails an assertion if `agreed` is `false` | —. The result is always secret. |

```milkybar
import "std/crypto/kem/dhkem_x25519_hkdf_sha256.mb" as kem;

const SECRET: [u8; 32] = [1; 32];
const RANDOMNESS: [u8; 32] = [2; 32];

test "Agreement, public_key, ciphertext, encapsulate, decapsulate, agreed, key" {
    let to = kem::public_key(SECRET);
    let sent: kem::Agreement = kem::encapsulate(to, RANDOMNESS);
    let received = kem::decapsulate(SECRET, kem::ciphertext(to, RANDOMNESS));
    assert kem::agreed(sent) && kem::agreed(received);
    assert declassify(kem::key(sent) == kem::key(received), "a test shows it");
}

test "encapsulate, agreed" {
    assert !kem::agreed(kem::encapsulate([0; 32], RANDOMNESS));
}
```
