mod common;

use std::collections::BTreeSet;

use common::secrets::{self, Case, MATHEMATICS, case};

const HEAD: &str = "import \"std/algebra.mb\" as algebra;
field F = 43u256;
type Digest = [u8; 32];
struct Clock { hour: F }
impl algebra::Additive for Clock {
    fn zero() -> Self { return Clock { hour: 0 }; }
    fn add(a: Self, b: Self) -> Self { return Clock { hour: a.hour + b.hour }; }
}
impl algebra::AdditiveGroup for Clock {
    fn neg(a: Self) -> Self { return Clock { hour: -a.hour }; }
}
impl algebra::Module for Clock {
    type Scalar = F;
    fn scale(k: Self::Scalar, x: Self) -> Self { return Clock { hour: k * x.hour }; }
}
impl algebra::Group for Clock {
    fn generator() -> Self { return Clock { hour: 1 }; }
}
struct Product {}
impl algebra::Pairing for Product {
    type Scalar = F;
    type G1 = Clock;
    type G2 = Clock;
    type GT = Clock;
    fn pair(p: Self::G1, q: Self::G2) -> Self::GT { return Clock { hour: p.hour * q.hour }; }
}
";

const BYTES: &[Case] = &[
    case(
        "`from_array(a)`",
        "a: [u8; 4]",
        "bytes",
        "wire::from_array(a)",
    ),
    case(
        "`to_array(b)`",
        "b: bytes",
        "Option<[u8; 4]>",
        "wire::to_array(b)",
    ),
    case("`fixed(b)`", "b: bytes", "[u8; 4]", "wire::fixed(b)"),
    case(
        "`to_be(x)`, `to_le(x)`",
        "x: u16",
        "[u8; 2]",
        "wire::to_be(x)",
    ),
    case(
        "`to_be(x)`, `to_le(x)`",
        "x: u16",
        "[u8; 2]",
        "wire::to_le(x)",
    ),
    case(
        "`from_be(wire)`, `from_le(wire)`",
        "wire: [u8; 2]",
        "u16",
        "wire::from_be(wire)",
    ),
    case(
        "`from_be(wire)`, `from_le(wire)`",
        "wire: [u8; 2]",
        "u16",
        "wire::from_le(wire)",
    ),
    case(
        "`encode_be(x)`, `encode_le(x)`",
        "x: u16",
        "bytes",
        "wire::encode_be(x)",
    ),
    case(
        "`encode_be(x)`, `encode_le(x)`",
        "x: u16",
        "bytes",
        "wire::encode_le(x)",
    ),
    case(
        "`decode_be(b)`, `decode_le(b)`",
        "b: bytes",
        "Option<u16>",
        "wire::decode_be(b)",
    ),
    case(
        "`decode_be(b)`, `decode_le(b)`",
        "b: bytes",
        "Option<u16>",
        "wire::decode_le(b)",
    ),
    case(
        "`encode_prefixed_be(body)`, `encode_prefixed_le(body)`",
        "body: bytes",
        "bytes",
        "wire::encode_prefixed_be::<8>(body)",
    ),
    case(
        "`encode_prefixed_be(body)`, `encode_prefixed_le(body)`",
        "body: bytes",
        "bytes",
        "wire::encode_prefixed_le::<8>(body)",
    ),
    case(
        "`read(b, at)`",
        "b: bytes, at: u64",
        "Result<wire::Read<u16>, wire::ReadError>",
        "wire::read(b, at)",
    ),
    case(
        "`read_array(b, at)`",
        "b: bytes, at: u64",
        "Result<wire::Read<[u8; 4]>, wire::ReadError>",
        "wire::read_array(b, at)",
    ),
    case(
        "`read_le(b, at)`",
        "b: bytes, at: u64",
        "Result<wire::Read<u16>, wire::ReadError>",
        "wire::read_le(b, at)",
    ),
    case(
        "`read_prefixed_be(b, at)`, `read_prefixed_le(b, at)`",
        "b: bytes, at: u64",
        "Result<wire::Span, wire::ReadError>",
        "wire::read_prefixed_be::<8>(b, at)",
    ),
    case(
        "`read_prefixed_be(b, at)`, `read_prefixed_le(b, at)`",
        "b: bytes, at: u64",
        "Result<wire::Span, wire::ReadError>",
        "wire::read_prefixed_le::<8>(b, at)",
    ),
    case(
        "`finish(b, at, value)`",
        "b: bytes, at: u64, value: u8",
        "Result<u8, wire::ReadError>",
        "wire::finish(b, at, value)",
    ),
];

const ENCODING: &[Case] = &[
    case(
        "`BigEndian::new(value)`, `LittleEndian::new(value)`",
        "value: F",
        "encoding::BigEndian<F>",
        "encoding::BigEndian::new(value)",
    ),
    case(
        "`BigEndian::value(a)`, `LittleEndian::value(a)`",
        "a: encoding::BigEndian<F>",
        "F",
        "encoding::BigEndian::value(a)",
    ),
    case(
        "`BigEndian::equal(a, b)`, `LittleEndian::equal(a, b)`, `a == b`",
        "a: encoding::BigEndian<F>, b: encoding::BigEndian<F>",
        "bool",
        "a == b",
    ),
    case(
        "`BigEndian::encode(value)`, `LittleEndian::encode(value)`",
        "value: encoding::BigEndian<F>",
        "Option<[u8; 1]>",
        "algebra::Codec::encode(value)",
    ),
    case(
        "`BigEndian::decode(wire)`, `LittleEndian::decode(wire)`",
        "wire: [u8; 1]",
        "Option<encoding::BigEndian<F>>",
        "algebra::Codec::decode(wire)",
    ),
    case(
        "`BigEndian::new(value)`, `LittleEndian::new(value)`",
        "value: F",
        "encoding::LittleEndian<F>",
        "encoding::LittleEndian::new(value)",
    ),
    case(
        "`BigEndian::value(a)`, `LittleEndian::value(a)`",
        "a: encoding::LittleEndian<F>",
        "F",
        "encoding::LittleEndian::value(a)",
    ),
    case(
        "`BigEndian::equal(a, b)`, `LittleEndian::equal(a, b)`, `a == b`",
        "a: encoding::LittleEndian<F>, b: encoding::LittleEndian<F>",
        "bool",
        "a == b",
    ),
    case(
        "`BigEndian::encode(value)`, `LittleEndian::encode(value)`",
        "value: encoding::LittleEndian<F>",
        "Option<[u8; 1]>",
        "algebra::Codec::encode(value)",
    ),
    case(
        "`BigEndian::decode(wire)`, `LittleEndian::decode(wire)`",
        "wire: [u8; 1]",
        "Option<encoding::LittleEndian<F>>",
        "algebra::Codec::decode(wire)",
    ),
    case(
        "`decode_bytes(wire)`",
        "wire: bytes",
        "Option<u16>",
        "encoding::decode_bytes(wire)",
    ),
];

const COLLECTIONS_ARRAY: &[Case] = &[
    case(
        "`count(xs, x)`",
        "xs: [F; 3], x: F",
        "u64",
        "array::count(xs, x)",
    ),
    case(
        "`contains(xs, x)`",
        "xs: [F; 3], x: F",
        "bool",
        "array::contains(xs, x)",
    ),
    case(
        "`find(xs, x)`",
        "xs: [F; 3], x: F",
        "Option<u64>",
        "array::find(xs, x)",
    ),
    case(
        "`fill(xs, start, end, x)`",
        "xs: [F; 3], start: u64, end: u64, x: F",
        "Option<[F; 3]>",
        "array::fill(xs, start, end, x)",
    ),
    case(
        "`reverse(xs)`",
        "xs: [F; 3]",
        "[F; 3]",
        "array::reverse(xs)",
    ),
    case(
        "`copy_part(xs, start)`",
        "xs: [F; 3], start: u64",
        "Option<[F; 2]>",
        "array::copy_part(xs, start)",
    ),
];

const COLLECTIONS_COUNT: &[Case] = &[case(
    "`count_true(flags)`",
    "flags: [bool; 3]",
    "u64",
    "count::count_true(flags)",
)];

const COLLECTIONS_SLOTS: &[Case] = &[
    case(
        "`count_filled(slots)`",
        "slots: [Option<F>; 3]",
        "u64",
        "slots::count_filled(slots)",
    ),
    case(
        "`first_free(slots)`",
        "slots: [Option<F>; 3]",
        "Option<u64>",
        "slots::first_free(slots)",
    ),
    case(
        "`all_filled(slots)`",
        "slots: [Option<F>; 3]",
        "bool",
        "slots::all_filled(slots)",
    ),
];

const COLLECTIONS_VEC: &[Case] = &[
    case("`length(xs)`", "xs: Vec<F, 3>", "u64", "vec::length(xs)"),
    case(
        "`is_empty(xs)`",
        "xs: Vec<F, 3>",
        "bool",
        "vec::is_empty(xs)",
    ),
    case("`last(xs)`", "xs: Vec<F, 3>", "Option<F>", "vec::last(xs)"),
    case(
        "`append(xs, ys)`",
        "xs: Vec<F, 3>, ys: Vec<F, 3>",
        "Result<Vec<F, 3>, CapacityError>",
        "vec::append(xs, ys)",
    ),
    case(
        "`from_array(items)`",
        "items: [F; 2]",
        "Vec<F, 3>",
        "vec::from_array(items)",
    ),
    case(
        "`contains(xs, x)`",
        "xs: Vec<F, 3>, x: F",
        "bool",
        "vec::contains(xs, x)",
    ),
];

const OPTION: &[Case] = &[
    case(
        "`is_some(value)`",
        "value: Option<F>",
        "bool",
        "option::is_some(value)",
    ),
    case(
        "`is_none(value)`",
        "value: Option<F>",
        "bool",
        "option::is_none(value)",
    ),
    case(
        "`unwrap_or(value, fallback)`",
        "value: Option<F>, fallback: F",
        "F",
        "option::unwrap_or(value, fallback)",
    ),
    case(
        "`or(first, second)`",
        "first: Option<F>, second: Option<F>",
        "Option<F>",
        "option::or(first, second)",
    ),
    case(
        "`ok_or(value, error)`",
        "value: Option<F>, error: u8",
        "Result<F, u8>",
        "option::ok_or(value, error)",
    ),
];

const RESULT: &[Case] = &[
    case(
        "`is_ok(value)`",
        "value: Result<F, u8>",
        "bool",
        "result::is_ok(value)",
    ),
    case(
        "`is_err(value)`",
        "value: Result<F, u8>",
        "bool",
        "result::is_err(value)",
    ),
    case(
        "`unwrap_or(value, fallback)`",
        "value: Result<F, u8>, fallback: F",
        "F",
        "result::unwrap_or(value, fallback)",
    ),
    case(
        "`ok(value)`",
        "value: Result<F, u8>",
        "Option<F>",
        "result::ok(value)",
    ),
    case(
        "`err(value)`",
        "value: Result<F, u8>",
        "Option<u8>",
        "result::err(value)",
    ),
];

const STATE_COUNTER: &[Case] = &[
    case(
        "`next(last)`",
        "last: u64",
        "Option<u64>",
        "counter::next(last)",
    ),
    case(
        "`accept(last, value)`",
        "last: u64, value: u64",
        "Option<u64>",
        "counter::accept(last, value)",
    ),
];

const STATE_QUOTA: &[Case] = &[case(
    "`take(used, amount, limit)`",
    "used: u8, amount: u8, limit: u8",
    "Option<u8>",
    "quota::take(used, amount, limit)",
)];

const STATE_WINDOW: &[Case] = &[case(
    "`accept(window, value)`",
    "window: window::Window<8>, value: u64",
    "Result<window::Window<8>, window::ReplayError>",
    "window::accept(window, value)",
)];

const MERKLE: &[Case] = &[
    case(
        "`leaf(entry)`",
        "entry: bytes",
        "Digest",
        "merkle::leaf(entry)",
    ),
    case(
        "`node(left, right)`",
        "left: Digest, right: Digest",
        "Digest",
        "merkle::node(left, right)",
    ),
    case(
        "`root(leaves)`",
        "leaves: Vec<Digest, 2>",
        "Digest",
        "merkle::root(leaves)",
    ),
    case(
        "`prove(leaves, index)`",
        "leaves: Vec<Digest, 2>, index: u64",
        "Option<Vec<Digest, 1>>",
        "merkle::prove(leaves, index)",
    ),
    case(
        "`verify(entry, index, size, proof, root_hash)`",
        "entry: bytes, index: u64, size: u64, proof: Vec<Digest, 1>, root_hash: Digest",
        "bool",
        "merkle::verify(entry, index, size, proof, root_hash)",
    ),
];

const PROTOCOL_TRANSCRIPT: &[Case] = &[
    case(
        "`begin(label)`",
        "label: bytes",
        "bytes",
        "transcript::begin(label)",
    ),
    case(
        "`add(transcript, part)`",
        "transcript: bytes, part: bytes",
        "bytes",
        "transcript::add(transcript, part)",
    ),
    case(
        "`add_array(transcript, part)`",
        "transcript: bytes, part: [u8; 4]",
        "bytes",
        "transcript::add_array(transcript, part)",
    ),
    case(
        "`add_integer(transcript, x)`",
        "transcript: bytes, x: u16",
        "bytes",
        "transcript::add_integer(transcript, x)",
    ),
];

const PROTOCOL_ENVELOPE: &[Case] = &[
    case(
        "`check(header, session, sender, last)`",
        "header: envelope::Header, session: Digest, sender: u64, last: Option<u64>",
        "Result<u64, envelope::Refusal>",
        "envelope::check(header, session, sender, last)",
    ),
    case(
        "`add_header(statement, header)`",
        "statement: bytes, header: envelope::Header",
        "bytes",
        "envelope::add_header(statement, header)",
    ),
];

const CRYPTO_HASH: &[Case] = &[
    case(
        "`sha256(message)`",
        "message: bytes",
        "Digest",
        "hash::sha256(message)",
    ),
    case(
        "`sha512(message)`",
        "message: bytes",
        "[u8; 64]",
        "hash::sha512(message)",
    ),
    case(
        "`sha3_256(message)`",
        "message: bytes",
        "Digest",
        "hash::sha3_256(message)",
    ),
    case(
        "`keccak_256(message)`",
        "message: bytes",
        "Digest",
        "hash::keccak_256(message)",
    ),
];

const CRYPTO_MAC_HMAC_SHA256: &[Case] = &[
    case(
        "`tag(key, message)`",
        "key: Digest, message: bytes",
        "Digest",
        "mac::tag(key, message)",
    ),
    case(
        "`verify(key, message, expected)`",
        "key: Digest, message: bytes, expected: Digest",
        "bool",
        "mac::verify(key, message, expected)",
    ),
];

const CRYPTO_KDF_HKDF_SHA256: &[Case] = &[
    case(
        "`extract(salt, input)`",
        "salt: bytes, input: bytes",
        "Digest",
        "kdf::extract(salt, input)",
    ),
    case(
        "`expand(key, info)`",
        "key: Digest, info: bytes",
        "Digest",
        "kdf::expand(key, info)",
    ),
    case(
        "`derive(salt, input, info)`",
        "salt: bytes, input: bytes, info: bytes",
        "Digest",
        "kdf::derive(salt, input, info)",
    ),
];

const CRYPTO_AEAD_CHACHA20_POLY1305: &[Case] = &[
    case(
        "`seal(key, nonce, ad, message)`",
        "key: Digest, nonce: [u8; 12], ad: bytes, message: bytes",
        "bytes",
        "aead::seal(key, nonce, ad, message)",
    ),
    case(
        "`can_open(key, nonce, ad, sealed)`",
        "key: Digest, nonce: [u8; 12], ad: bytes, sealed: bytes",
        "bool",
        "aead::can_open(key, nonce, ad, sealed)",
    ),
    case(
        "`open(key, nonce, ad, sealed)`",
        "key: Digest, nonce: [u8; 12], ad: bytes, sealed: bytes",
        "bytes",
        "aead::open(key, nonce, ad, sealed)",
    ),
    case(
        "`open_array(key, nonce, ad, sealed)`",
        "key: Digest, nonce: [u8; 12], ad: bytes, sealed: bytes",
        "aead::Opened<4>",
        "aead::open_array(key, nonce, ad, sealed)",
    ),
    case(
        "`opened(result)`",
        "result: aead::Opened<4>",
        "bool",
        "aead::opened(result)",
    ),
    case(
        "`message(result)`",
        "result: aead::Opened<4>",
        "[u8; 4]",
        "aead::message(result)",
    ),
];

const CRYPTO_EXCHANGE_X25519: &[Case] = &[
    case(
        "`public_key(secret_key)`",
        "secret_key: Digest",
        "Digest",
        "exchange::public_key(secret_key)",
    ),
    case(
        "`agree(secret_key, public_key)`",
        "secret_key: Digest, public_key: Digest",
        "exchange::Agreement",
        "exchange::agree(secret_key, public_key)",
    ),
    case(
        "`agreed(result)`",
        "result: exchange::Agreement",
        "bool",
        "exchange::agreed(result)",
    ),
    case(
        "`shared_secret(result)`",
        "result: exchange::Agreement",
        "Digest",
        "exchange::shared_secret(result)",
    ),
];

const CRYPTO_KEM_DHKEM_X25519_HKDF_SHA256: &[Case] = &[
    case(
        "`public_key(secret_key)`",
        "secret_key: Digest",
        "Digest",
        "kem::public_key(secret_key)",
    ),
    case(
        "`ciphertext(public_key, randomness)`",
        "public_key: Digest, randomness: Digest",
        "Digest",
        "kem::ciphertext(public_key, randomness)",
    ),
    case(
        "`encapsulate(public_key, randomness)`",
        "public_key: Digest, randomness: Digest",
        "kem::Agreement",
        "kem::encapsulate(public_key, randomness)",
    ),
    case(
        "`decapsulate(secret_key, ciphertext)`",
        "secret_key: Digest, ciphertext: Digest",
        "kem::Agreement",
        "kem::decapsulate(secret_key, ciphertext)",
    ),
    case(
        "`agreed(result)`",
        "result: kem::Agreement",
        "bool",
        "kem::agreed(result)",
    ),
    case(
        "`key(result)`",
        "result: kem::Agreement",
        "Digest",
        "kem::key(result)",
    ),
];

const CRYPTO_SIGNATURE_ED25519: &[Case] = &[
    case(
        "`public_key(secret_key)`",
        "secret_key: Digest",
        "Digest",
        "ed25519::public_key(secret_key)",
    ),
    case(
        "`sign(secret_key, message)`",
        "secret_key: Digest, message: bytes",
        "[u8; 64]",
        "ed25519::sign(secret_key, message)",
    ),
    case(
        "`verify(public_key, message, signature)`",
        "public_key: Digest, message: bytes, signature: [u8; 64]",
        "bool",
        "ed25519::verify(public_key, message, signature)",
    ),
];

const CRYPTO_SIGNATURE_BIP340: &[Case] = &[
    case(
        "`public_key(secret_key)`",
        "secret_key: Digest",
        "Option<Digest>",
        "bip340::public_key(secret_key)",
    ),
    case(
        "`sign(secret_key, message, aux)`",
        "secret_key: Digest, message: bytes, aux: Digest",
        "Option<[u8; 64]>",
        "bip340::sign(secret_key, message, aux)",
    ),
    case(
        "`verify(public_key, message, signature)`",
        "public_key: Digest, message: bytes, signature: [u8; 64]",
        "bool",
        "bip340::verify(public_key, message, signature)",
    ),
];

const CRYPTO_SIGNATURE_ECDSA_SECP256K1: &[Case] = &[
    case(
        "`public_key(secret_key)`",
        "secret_key: Digest",
        "Option<[u8; 33]>",
        "ecdsa::public_key(secret_key)",
    ),
    case(
        "`sign(secret_key, message)`",
        "secret_key: Digest, message: bytes",
        "Option<ecdsa::Signature>",
        "ecdsa::sign(secret_key, message)",
    ),
    case(
        "`der(signature)`",
        "signature: ecdsa::Signature",
        "bytes",
        "ecdsa::der(signature)",
    ),
    case(
        "`verify(public_key, message, signature)`",
        "public_key: [u8; 33], message: bytes, signature: bytes",
        "bool",
        "ecdsa::verify(public_key, message, signature)",
    ),
    case(
        "`Signature::equal(a, b)`, `a == b`",
        "a: ecdsa::Signature, b: ecdsa::Signature",
        "bool",
        "a == b",
    ),
    case(
        "`Signature::encode(value)`",
        "value: ecdsa::Signature",
        "Option<[u8; 72]>",
        "ecdsa::Signature::encode(value)",
    ),
    case(
        "`Signature::decode(wire)`",
        "wire: [u8; 72]",
        "Option<ecdsa::Signature>",
        "ecdsa::Signature::decode(wire)",
    ),
];

const GROUPS_RISTRETTO255: &[Case] = &[
    case(
        "`Point::add(a, b)`, `a + b`",
        "a: g::Point, b: g::Point",
        "g::Point",
        "a + b",
    ),
    case("`a - b`", "a: g::Point, b: g::Point", "g::Point", "a - b"),
    case("`Point::neg(a)`, `-a`", "a: g::Point", "g::Point", "-a"),
    case(
        "`Point::scale(k, a)`, `k * a`",
        "k: g::Scalar, a: g::Point",
        "g::Point",
        "k * a",
    ),
    case(
        "`Point::equal(a, b)`, `a == b`",
        "a: g::Point, b: g::Point",
        "bool",
        "a == b",
    ),
    case(
        "`Point::encode(value)`",
        "value: g::Point",
        "Option<[u8; 32]>",
        "g::Point::encode(value)",
    ),
    case(
        "`Point::decode(wire)`",
        "wire: [u8; 32]",
        "Option<g::Point>",
        "g::Point::decode(wire)",
    ),
];

const GROUPS_SECP256K1: &[Case] = &[
    case(
        "`Point::add(a, b)`, `a + b`",
        "a: g::Point, b: g::Point",
        "g::Point",
        "a + b",
    ),
    case("`a - b`", "a: g::Point, b: g::Point", "g::Point", "a - b"),
    case("`Point::neg(a)`, `-a`", "a: g::Point", "g::Point", "-a"),
    case(
        "`Point::scale(k, a)`, `k * a`",
        "k: g::Scalar, a: g::Point",
        "g::Point",
        "k * a",
    ),
    case(
        "`Point::equal(a, b)`, `a == b`",
        "a: g::Point, b: g::Point",
        "bool",
        "a == b",
    ),
    case(
        "`Point::encode(value)`",
        "value: g::Point",
        "Option<[u8; 33]>",
        "g::Point::encode(value)",
    ),
    case(
        "`Point::decode(wire)`",
        "wire: [u8; 33]",
        "Option<g::Point>",
        "g::Point::decode(wire)",
    ),
];

const TESTING_LAWS: &[Case] = &[
    case(
        "`equal_is_reflexive(a)`",
        "a: F",
        "bool",
        "laws::equal_is_reflexive(a)",
    ),
    case(
        "`equal_is_symmetric(a, b)`",
        "a: F, b: F",
        "bool",
        "laws::equal_is_symmetric(a, b)",
    ),
    case(
        "`equal_is_transitive(a, b, c)`",
        "a: F, b: F, c: F",
        "bool",
        "laws::equal_is_transitive(a, b, c)",
    ),
    case(
        "`add_is_commutative(a, b)`",
        "a: F, b: F",
        "bool",
        "laws::add_is_commutative(a, b)",
    ),
    case(
        "`add_is_associative(a, b, c)`",
        "a: F, b: F, c: F",
        "bool",
        "laws::add_is_associative(a, b, c)",
    ),
    case(
        "`zero_is_neutral(a)`",
        "a: F",
        "bool",
        "laws::zero_is_neutral(a)",
    ),
    case(
        "`neg_is_inverse(a)`",
        "a: F",
        "bool",
        "laws::neg_is_inverse(a)",
    ),
    case(
        "`mul_is_commutative(a, b)`",
        "a: F, b: F",
        "bool",
        "laws::mul_is_commutative(a, b)",
    ),
    case(
        "`mul_is_associative(a, b, c)`",
        "a: F, b: F, c: F",
        "bool",
        "laws::mul_is_associative(a, b, c)",
    ),
    case(
        "`one_is_neutral(a)`",
        "a: F",
        "bool",
        "laws::one_is_neutral(a)",
    ),
    case(
        "`mul_distributes(a, b, c)`",
        "a: F, b: F, c: F",
        "bool",
        "laws::mul_distributes(a, b, c)",
    ),
    case("`zero_absorbs(a)`", "a: F", "bool", "laws::zero_absorbs(a)"),
    case(
        "`inverse_is_exact(a)`",
        "a: F",
        "bool",
        "laws::inverse_is_exact(a)",
    ),
    case(
        "`only_zero_has_no_inverse(a)`",
        "a: F",
        "bool",
        "laws::only_zero_has_no_inverse(a)",
    ),
    case(
        "`scale_distributes(k, x, y)`",
        "k: F, x: Clock, y: Clock",
        "bool",
        "laws::scale_distributes(k, x, y)",
    ),
    case(
        "`scale_adds(j, k, x)`",
        "j: F, k: F, x: Clock",
        "bool",
        "laws::scale_adds(j, k, x)",
    ),
    case(
        "`scale_is_associative(j, k, x)`",
        "j: F, k: F, x: Clock",
        "bool",
        "laws::scale_is_associative(j, k, x)",
    ),
    case(
        "`scale_by_one_is_neutral(x)`",
        "x: Clock",
        "bool",
        "laws::scale_by_one_is_neutral(x)",
    ),
    case(
        "`order_cancels(x)`",
        "x: Clock",
        "bool",
        "laws::order_cancels(x)",
    ),
    case(
        "`pair_is_bilinear(j, k, p, q)`",
        "j: F, k: F, p: Clock, q: Clock",
        "bool",
        "laws::pair_is_bilinear::<Product>(j, k, p, q)",
    ),
    case(
        "`encoding_returns(a)`",
        "a: F",
        "bool",
        "laws::encoding_returns(a)",
    ),
    case(
        "`decoding_is_canonical(wire)`",
        "wire: [u8; 1]",
        "bool",
        "laws::decoding_is_canonical::<F>(wire)",
    ),
    case(
        "`equal_matches_encoding(a, b)` of a type whose `encode` accepts a secret",
        "a: F, b: F",
        "bool",
        "laws::equal_matches_encoding(a, b)",
    ),
    case(
        "`equal_matches_encoding(a, b)` of another type, such as an array or a signed integer",
        "a: [u8; 2], b: [u8; 2]",
        "bool",
        "laws::equal_matches_encoding(a, b)",
    ),
    case(
        "`equal_matches_encoding(a, b)` of another type, such as an array or a signed integer",
        "a: i8, b: i8",
        "bool",
        "laws::equal_matches_encoding(a, b)",
    ),
];

const MODULES: [(&str, &str, &[Case]); 26] = [
    ("bytes", "wire", BYTES),
    ("encoding", "encoding", ENCODING),
    ("collections/array", "array", COLLECTIONS_ARRAY),
    ("collections/count", "count", COLLECTIONS_COUNT),
    ("collections/slots", "slots", COLLECTIONS_SLOTS),
    ("collections/vec", "vec", COLLECTIONS_VEC),
    ("option", "option", OPTION),
    ("result", "result", RESULT),
    ("state/counter", "counter", STATE_COUNTER),
    ("state/quota", "quota", STATE_QUOTA),
    ("state/window", "window", STATE_WINDOW),
    ("merkle", "merkle", MERKLE),
    ("protocol/transcript", "transcript", PROTOCOL_TRANSCRIPT),
    ("protocol/envelope", "envelope", PROTOCOL_ENVELOPE),
    ("crypto/hash", "hash", CRYPTO_HASH),
    ("crypto/mac/hmac_sha256", "mac", CRYPTO_MAC_HMAC_SHA256),
    ("crypto/kdf/hkdf_sha256", "kdf", CRYPTO_KDF_HKDF_SHA256),
    (
        "crypto/aead/chacha20_poly1305",
        "aead",
        CRYPTO_AEAD_CHACHA20_POLY1305,
    ),
    ("crypto/exchange/x25519", "exchange", CRYPTO_EXCHANGE_X25519),
    (
        "crypto/kem/dhkem_x25519_hkdf_sha256",
        "kem",
        CRYPTO_KEM_DHKEM_X25519_HKDF_SHA256,
    ),
    (
        "crypto/signature/ed25519",
        "ed25519",
        CRYPTO_SIGNATURE_ED25519,
    ),
    ("crypto/signature/bip340", "bip340", CRYPTO_SIGNATURE_BIP340),
    (
        "crypto/signature/ecdsa_secp256k1",
        "ecdsa",
        CRYPTO_SIGNATURE_ECDSA_SECP256K1,
    ),
    ("groups/ristretto255", "g", GROUPS_RISTRETTO255),
    ("groups/secp256k1", "g", GROUPS_SECP256K1),
    ("testing/laws", "laws", TESTING_LAWS),
];

#[test]
fn the_library_page_says_which_parameters_accept_a_secret() {
    for (module, name, cases) in MODULES {
        let head = format!("import \"std/{module}.mb\" as {name};\n{HEAD}");
        secrets::check(module, &head, cases);
    }
}

#[test]
fn every_public_module_has_cases() {
    let modules = MODULES.map(|(module, _, _)| module);
    let covered: BTreeSet<_> = modules.into_iter().chain(MATHEMATICS).collect();
    let manifest = include_str!("../../../lib/lang/manifest.txt");
    let public: BTreeSet<_> = (manifest.lines())
        .filter(|line| line.ends_with(" public"))
        .filter_map(|line| line.strip_prefix("std/")?.split_once(".mb"))
        .map(|(module, _)| module)
        .collect();
    assert_eq!(covered, public);
}
