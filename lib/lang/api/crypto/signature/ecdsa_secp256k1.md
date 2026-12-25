| Item | Meaning |
|---|---|
| `Signature` | An ECDSA signature. A message can carry it. |
| `Signature::SIZE` | 72 bytes |

| Function | Result | Errors | Accepts a secret as |
|---|---|---|---|
| `public_key(secret_key)` | The compressed public key of 33 bytes | `None` for a secret key of 0 or at least the group order | `secret_key` |
| `sign(secret_key, message)` | The signature with SHA-256, the same at every call (RFC 6979) and with low S | As `public_key` | `secret_key`. The result is public. |
| `der(signature)` | Its DER bytes, as `verify` takes them | None | — |
| `verify(public_key, message, signature)` | Whether the owner of the key signed the message. It accepts high S, so another valid signature can be made from one. | `false` for a wrong or malformed key or signature | — |
| `Signature::equal(a, b)`, `a == b` | Whether the bytes are the same | None | `a`, `b` |
| `Signature::encode(value)` | The DER bytes and then zeros | None: always `Some` | `value` |
| `Signature::decode(wire)` | The signature with this encoding. Only `verify` checks the DER. | `None` if the second byte gives a length above 72 in all, or the padding isn't zero | — |

```milkybar
import "std/crypto/signature/ecdsa_secp256k1.mb" as ecdsa;
import "std/option.mb" as option;

const SECRET: [u8; 32] = [1; 32];

fn is_genuine(message: bytes, signature: Option<ecdsa::Signature>) -> bool {
    let signer = option::unwrap_or(ecdsa::public_key(SECRET), [0; 33]);
    return match signature {
        Option::Some(signature) => ecdsa::verify(signer, message, ecdsa::der(signature)),
        Option::None => false
    };
}

test "Signature, public_key, sign, der, verify" {
    let signature = ecdsa::sign(SECRET, b"harbour");
    assert is_genuine(b"harbour", signature) && !is_genuine(b"tide", signature);
    assert ecdsa::public_key([0; 32]) == Option::None;
}

test "Signature::SIZE, Signature::encode, Signature::decode, Signature::equal" {
    let signature = ecdsa::sign(SECRET, b"harbour");
    let returned = match signature {
        Option::Some(signature) => match ecdsa::Signature::encode(signature) {
            Option::Some(wire) => ecdsa::Signature::decode(wire),
            Option::None => Option::None
        },
        Option::None => Option::None
    };
    assert ecdsa::Signature::SIZE == 72 && returned == signature;
    assert ecdsa::Signature::decode([255; 72]) == Option::None;
}
```
