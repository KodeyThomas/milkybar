#!/usr/bin/env python3
"""Print crates/milkybar-proto/tests/crypto/vectors.txt, the pinned vectors of std/crypto.

The values come from Python's hashlib and hmac and from the `cryptography` package, which calls
OpenSSL. No code of Milkybar takes part. HKDF is written out here after RFC 5869 and compared with
`cryptography`, DHKEM after RFC 9180 section 4.1 and compared with appendix A.1.1. Inputs are
derived from SHA-256 of a counter, so every run prints the same text. The other schemes of std/crypto
have pinned vectors in conformance/vectors.

Each line has the operation and its fields in hexadecimal, `-` for an empty one. A `refused` line
is an input that `cryptography` refuses.

Usage: scripts/gen-crypto-vectors.py > crates/milkybar-proto/tests/crypto/vectors.txt
Needs: pip install cryptography
"""

import hashlib
import hmac

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.hashes import SHA256
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

P = 2**255 - 19
SMALL_ORDER = [
    0,
    1,
    0xB8495F16056286FDB1329CEB8D09DA6AC49FF1FAE35616AEB8413B7C7AEBE0,
    0x57119FD0DD4E22D8868E1C58C45C44045BEF839C55B1D0B1248C50A3BC959C5F,
    P - 1,
    P,
    P + 1,
]


class Inputs:
    def __init__(self):
        self.counter = 0

    def take(self, size):
        out = b""
        while len(out) < size:
            out += hashlib.sha256(b"milkybar std/crypto %d" % self.counter).digest()
            self.counter += 1
        return out[:size]


def line(name, *fields):
    print(name, *(f.hex() or "-" for f in fields))


def extract(salt, ikm):
    return hmac.digest(salt or bytes(32), ikm, "sha256")


def expand(prk, info, size):
    out, block = b"", b""
    for i in range(1, (size + 31) // 32 + 1):
        block = hmac.digest(prk, block + info + bytes([i]), "sha256")
        out += block
    return out[:size]


def public(secret):
    return secret.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)


def dhkem(shared, ciphertext, recipient):
    suite = b"HPKE-v1KEM\x00\x20"
    prk = extract(b"", suite + b"eae_prk" + shared)
    return expand(prk, b"\x00\x20" + suite + b"shared_secret" + ciphertext + recipient, 32)


def refuses(error, call):
    try:
        call()
    except error:
        return True
    return False


def hashes(inputs):
    for size in (0, 1, 55, 56, 57, 63, 64, 65, 119, 120, 127, 128, 129, 300):
        message = inputs.take(size)
        line("sha256", message, hashlib.sha256(message).digest())
    for size in (0, 1, 64, 111, 112, 113, 127, 128, 129, 239, 240, 256, 300):
        message = inputs.take(size)
        line("sha512", message, hashlib.sha512(message).digest())


def macs(inputs):
    sizes = [(1, 0), (4, 28), (20, 1), (32, 0), (32, 55), (32, 64), (32, 200)]
    for key_size, size in sizes + [(63, 9), (64, 9), (65, 9), (131, 152)]:
        key, message = inputs.take(key_size), inputs.take(size)
        line("hmac", key, message, hmac.digest(key, message, "sha256"))


def kdfs(inputs):
    for salt_size, ikm_size, info_size, size in (
        (0, 22, 0, 1),
        (0, 32, 0, 31),
        (13, 22, 10, 32),
        (13, 22, 10, 33),
        (32, 32, 1, 42),
        (64, 1, 80, 64),
        (65, 80, 80, 65),
        (80, 80, 80, 82),
        (32, 0, 7, 256),
        (32, 32, 7, 480),
    ):
        salt, ikm, info = (inputs.take(n) for n in (salt_size, ikm_size, info_size))
        prk = extract(salt, ikm)
        out = expand(prk, info, size)
        assert out == HKDF(SHA256(), size, salt or None, info).derive(ikm)
        line("hkdf", salt, ikm, info, prk, out)


def aeads(inputs):
    for size, ad_size in (
        (0, 0),
        (0, 12),
        (1, 1),
        (15, 15),
        (16, 16),
        (17, 17),
        (63, 0),
        (64, 32),
        (65, 5),
        (114, 12),
        (300, 40),
    ):
        key, nonce, ad, message = (inputs.take(n) for n in (32, 12, ad_size, size))
        sealed = ChaCha20Poly1305(key).encrypt(nonce, message, ad)
        line("aead", key, nonce, ad, message, sealed)

        def flip(value, at):
            return value[:at] + bytes([value[at] ^ 1]) + value[at + 1 :]

        changes = {
            (flip(key, 31), nonce, ad, sealed),
            (key, flip(nonce, 0), ad, sealed),
            (key, nonce, ad + b"\0", sealed),
            (key, nonce, ad, flip(sealed, 0)),
            (key, nonce, ad, flip(sealed, len(sealed) - 1)),
            (key, nonce, ad, sealed[:-1]),
            (key, nonce, ad, sealed + b"\0"),
            (key, nonce, ad, sealed[-15:]),
            (key, nonce, ad, sealed[-16:]),
            (key, nonce, ad, b""),
        } - {(key, nonce, ad, sealed)}
        for key, nonce, ad, sealed in sorted(changes):
            assert refuses(InvalidTag, lambda: ChaCha20Poly1305(key).decrypt(nonce, sealed, ad))
            line("aead-refused", key, nonce, ad, sealed)


def exchanges(inputs):
    keys = [X25519PrivateKey.from_private_bytes(inputs.take(32)) for _ in range(6)]
    for ours, theirs in zip(keys, keys[1:]):
        shared = ours.exchange(theirs.public_key())
        assert shared == theirs.exchange(ours.public_key())
        line("x25519", ours.private_bytes_raw(), public(ours), public(theirs), shared)
    for u in (2, 9 + P, 9 + 2**255):
        u = u.to_bytes(32, "little")
        shared = keys[0].exchange(X25519PublicKey.from_public_bytes(u))
        line("x25519", keys[0].private_bytes_raw(), public(keys[0]), u, shared)
    for u in SMALL_ORDER + [2**255 + u for u in SMALL_ORDER]:
        u = u.to_bytes(32, "little")
        peer = X25519PublicKey.from_public_bytes(u)
        assert refuses(ValueError, lambda: keys[0].exchange(peer))
        line("x25519-refused", keys[0].private_bytes_raw(), u)


def kems(inputs):
    example = [
        "4612c550263fc8ad58375df3f557aac531d26850903e55a9f23f21d8534e8ac8",
        "52c4a758a802cd8b936eceea314432798d5baf2d7e9235dc084ab1b9cfa2f736",
        "fe0e18c9f024ce43799ae393c7e8fe8fce9d218875e8227b0187c04e7d2ea1fc",
    ]
    secret, randomness, expected = map(bytes.fromhex, example)
    for i in range(5):
        recipient = X25519PrivateKey.from_private_bytes(secret)
        sender = X25519PrivateKey.from_private_bytes(randomness)
        ciphertext = public(sender)
        shared = dhkem(sender.exchange(recipient.public_key()), ciphertext, public(recipient))
        assert i > 0 or shared == expected
        line("dhkem", secret, randomness, public(recipient), ciphertext, shared)
        secret, randomness = inputs.take(32), inputs.take(32)


if __name__ == "__main__":
    print("# Printed by scripts/gen-crypto-vectors.py, which says where the values come from.")
    source = Inputs()
    for group in (hashes, macs, kdfs, aeads, exchanges, kems):
        group(source)
