# 14d · Library signatures

[Plan](README.md) / [Library reference](14b-library-reference.md) / [Library policy](14b-library-reference.md#library-policy)

This page lists what each public and advanced module exports, as its source declares it. The [library reference](14b-library-reference.md) says what the functions do and how they fail. Internal modules are left out.

- `;` stands for the body of a function, the fields of an opaque type, the value of a constant and the functions of a trait implementation.
- `secret` is a [label](SPEC.md#secrecy-labels).
- An `import` is listed if a signature uses its name.

A test generates this page from the checked modules, so don't edit it. After a change to a `pub` item or to the [manifest](../../lib/lang/manifest.txt), run:

```sh
MILKYBAR_BLESS=1 cargo test --locked -p milkybar-lang --test stdlib_manifest
```

## `std/algebra.mb`

Public, [source](../../lib/lang/unified/algebra.mb)

```milkybar
pub trait Equal {
    fn equal(a: Self, b: Self) -> bool;
}

pub trait Additive {
    fn zero() -> Self;
    fn add(a: Self, b: Self) -> Self;
}

pub trait AdditiveGroup: Additive {
    fn neg(a: Self) -> Self;
}

pub trait Semiring: Additive {
    fn one() -> Self;
    fn mul(a: Self, b: Self) -> Self;
}

pub trait Ring: Semiring + AdditiveGroup {}

pub trait Field: Ring {
    fn inverse(a: Self) -> Option<Self>;
}

pub trait PrimeField: Field + Equal {
    const MODULUS: nat;
    fn value(a: Self) -> UInt<word_bits(Self::MODULUS)>;
}

pub trait Module: AdditiveGroup {
    type Scalar: Ring;
    fn scale(k: Self::Scalar, x: Self) -> Self;
}

pub trait Group: Module<Scalar: PrimeField> + Equal {
    fn generator() -> Self;
}

pub trait Pairing {
    type Scalar: PrimeField;
    type G1: Group<Scalar = Self::Scalar>;
    type G2: Group<Scalar = Self::Scalar>;
    type GT: Group<Scalar = Self::Scalar>;
    fn pair(p: Self::G1, q: Self::G2) -> Self::GT;
}

pub trait Codec {
    const SIZE: usize;
    fn encode(value: Self) -> Option<[u8; Self::SIZE]>;
    fn decode(wire: [u8; Self::SIZE]) -> Option<Self>;
}

pub enum ArithmeticError {
    InvalidModulus,
    NotCanonical,
    ModulusMismatch,
    NotInvertible,
    ZeroDenominator,
    DivisionByZero,
    OutOfRange
}

impl<const B: usize> Additive for UInt<B>;
impl<const B: usize> Semiring for UInt<B>;
impl<const B: usize> Additive for Int<B>;
impl<const B: usize> AdditiveGroup for Int<B>;
impl<const B: usize> Semiring for Int<B>;
impl<const B: usize> Ring for Int<B>;
impl Additive for field;
impl AdditiveGroup for field;
impl Semiring for field;
impl Ring for field;
impl Field for field;
impl PrimeField for field;

impl Codec for bool {
    const SIZE: usize = 1;
}

impl<const B: usize> Codec for UInt<B> {
    const SIZE: usize = B / 8;
}

impl<const B: usize> Codec for Int<B> {
    const SIZE: usize = B / 8;
}

impl Codec for field {
    const SIZE: usize = (bit_len(Self::MODULUS - 1) + 7) / 8;
}

impl<const N: usize> Codec for Bytes<N> {
    const SIZE: usize = N;
}

pub fn bytes_of<const B: usize, const N: usize>(x: UInt<B>) -> [u8; N];
pub fn integer_of<const B: usize, const N: usize>(bytes: [u8; N]) -> UInt<B>;
pub fn sum<T: Additive, const N: usize>(xs: [T; N]) -> T;
pub fn multiply<T: Additive, const B: usize>(k: UInt<B>, x: T) -> T;
pub fn power<T: Semiring, const B: usize>(x: T, k: UInt<B>) -> T;
```

## `std/binary.mb`

Public, [source](../../lib/lang/unified/binary.mb)

```milkybar
import "std/algebra.mb" as algebra;

pub opaque struct Binary<const F: nat> where F >= 2;

impl<const F: nat> Binary<F> {
    pub fn new<const B: usize>(x: UInt<B>) -> Result<Self, algebra::ArithmeticError>;
    pub fn reduce<const B: usize>(x: UInt<B>) -> Self;
    pub fn value(a: Self) -> UInt<256 * ((bit_len(F) + 254) / 256)>;
}

impl<const F: nat> algebra::Equal for Binary<F>;
impl<const F: nat> algebra::Additive for Binary<F>;
impl<const F: nat> algebra::AdditiveGroup for Binary<F>;
impl<const F: nat> algebra::Semiring for Binary<F>;
impl<const F: nat> algebra::Ring for Binary<F>;
impl<const F: nat> algebra::Field for Binary<F>;

impl<const F: nat> algebra::Codec for Binary<F> {
    const SIZE: usize = (bit_len(F) + 6) / 8;
}
```

## `std/bip340.mb`

Advanced, [source](../../lib/lang/bip340.mb)

```milkybar
pub struct Bip340Key {
    ok: bool,
    b: [u8; 32],
}

pub struct Bip340Sig {
    ok: bool,
    b: [u8; 64],
}

pub fn bip340_key_eq(k: Bip340Key, want: bytes) -> bool;
pub fn bip340_sig_eq(s: Bip340Sig, want: bytes) -> bool;
pub fn bip340_key(sk: secret bytes) -> Bip340Key;
pub fn bip340_sign(sk: secret bytes, msg: bytes, aux: secret bytes) -> Bip340Sig;
pub fn bip340_verify(pk: bytes, msg: bytes, sig: bytes) -> bool;
```

## `std/bytes.mb`

Public, [source](../../lib/lang/unified/bytes.mb)

```milkybar
import "std/algebra.mb" as algebra;

pub enum ReadError { TooShort, NotCanonical, TrailingBytes }

pub struct Read<T> { value: T, next: u64 }
pub struct Span { start: u64, next: u64 }

pub fn from_array<const N: usize>(a: [u8; N]) -> bytes;
pub fn fixed<const N: usize>(b: bytes) -> [u8; N];
pub fn to_array<const N: usize>(b: bytes) -> Option<[u8; N]>;
pub fn to_be<const B: usize>(x: UInt<B>) -> [u8; B / 8];
pub fn to_le<const B: usize>(x: UInt<B>) -> [u8; B / 8];
pub fn from_be<const B: usize>(wire: [u8; B / 8]) -> UInt<B>;
pub fn from_le<const B: usize>(wire: [u8; B / 8]) -> UInt<B>;
pub fn encode_be<const B: usize>(x: UInt<B>) -> bytes;
pub fn encode_le<const B: usize>(x: UInt<B>) -> bytes;
pub fn decode_be<const B: usize>(b: bytes) -> Option<UInt<B>>;
pub fn decode_le<const B: usize>(b: bytes) -> Option<UInt<B>>;
pub fn encode_prefixed_be<const B: usize>(body: bytes) -> bytes where B <= 64;
pub fn encode_prefixed_le<const B: usize>(body: bytes) -> bytes where B <= 64;
pub fn read<T: algebra::Codec>(b: bytes, at: u64) -> Result<Read<T>, ReadError>;
pub fn read_array<const N: usize>(b: bytes, at: u64) -> Result<Read<[u8; N]>, ReadError>;
pub fn read_le<const B: usize>(b: bytes, at: u64) -> Result<Read<UInt<B>>, ReadError>;
pub fn read_prefixed_be<const B: usize>(b: bytes, at: u64) -> Result<Span, ReadError> where B <= 64;
pub fn read_prefixed_le<const B: usize>(b: bytes, at: u64) -> Result<Span, ReadError> where B <= 64;
pub fn finish<T>(b: bytes, at: u64, value: T) -> Result<T, ReadError>;
```

## `std/chacha20_poly1305.mb`

Advanced, [source](../../lib/lang/chacha20_poly1305.mb)

```milkybar
pub fn enc(key: secret [u8; 32], nonce: [u8; 12], ad: bytes, m: bytes) -> secret bytes;
pub fn dec(key: secret [u8; 32], nonce: [u8; 12], ad: bytes, c: bytes) -> secret bytes;
```

## `std/collections/array.mb`

Public, [source](../../lib/lang/unified/collections/array.mb)

```milkybar
import "std/algebra.mb" as algebra;

pub fn count<T: algebra::Equal, const N: usize>(xs: [T; N], x: T) -> u64;
pub fn contains<T: algebra::Equal, const N: usize>(xs: [T; N], x: T) -> bool;
pub fn find<T: algebra::Equal, const N: usize>(xs: [T; N], x: T) -> Option<u64>;
pub fn fill<T, const N: usize>(xs: [T; N], start: u64, end: u64, x: T) -> Option<[T; N]>;
pub fn reverse<T, const N: usize>(xs: [T; N]) -> [T; N];

pub fn copy_part<T, const N: usize, const M: usize>(xs: [T; N], start: u64) -> Option<[T; M]>
    where 1 <= M;
```

## `std/collections/count.mb`

Public, [source](../../lib/lang/collections/count.mb)

```milkybar
pub fn count_true<const N: usize>(flags: [bool; N]) -> u64;
```

## `std/collections/slots.mb`

Public, [source](../../lib/lang/collections/slots.mb)

```milkybar
pub fn count_filled<T, const N: usize>(slots: [Option<T>; N]) -> u64;
pub fn first_free<T, const N: usize>(slots: [Option<T>; N]) -> Option<u64>;
pub fn all_filled<T, const N: usize>(slots: [Option<T>; N]) -> bool;
```

## `std/collections/vec.mb`

Public, [source](../../lib/lang/unified/collections/vec.mb)

```milkybar
import "std/algebra.mb" as algebra;

pub fn length<T, const N: usize>(xs: Vec<T, N>) -> u64;
pub fn is_empty<T, const N: usize>(xs: Vec<T, N>) -> bool;
pub fn last<T, const N: usize>(xs: Vec<T, N>) -> Option<T>;
pub fn append<T, const N: usize, const M: usize>(xs: Vec<T, N>, ys: Vec<T, M>) -> Result<Vec<T, N>, CapacityError>;

pub fn from_array<T, const M: usize, const N: usize>(items: [T; M]) -> Vec<T, N>
    where M <= N;

pub fn contains<T: algebra::Equal, const N: usize>(xs: Vec<T, N>, x: T) -> bool;
```

## `std/crypto/aead/chacha20_poly1305.mb`

Public, [source](../../lib/lang/unified/crypto/aead/chacha20_poly1305.mb)

```milkybar
pub opaque struct Opened<const N: usize>;

pub fn seal(key: secret [u8; 32], nonce: [u8; 12], ad: bytes, message: bytes) -> secret bytes;
pub fn can_open(key: secret [u8; 32], nonce: [u8; 12], ad: bytes, sealed: bytes) -> bool;
pub fn open(key: secret [u8; 32], nonce: [u8; 12], ad: bytes, sealed: bytes) -> secret bytes;
pub fn open_array<const N: usize>(key: secret [u8; 32], nonce: [u8; 12], ad: bytes, sealed: bytes) -> Opened<N>;
pub fn opened<const N: usize>(result: Opened<N>) -> bool;
pub fn message<const N: usize>(result: Opened<N>) -> secret [u8; N];
```

## `std/crypto/exchange/x25519.mb`

Public, [source](../../lib/lang/crypto/exchange/x25519.mb)

```milkybar
pub opaque struct Agreement;

pub fn public_key(secret_key: secret [u8; 32]) -> [u8; 32];
pub fn agree(secret_key: secret [u8; 32], public_key: [u8; 32]) -> Agreement;
pub fn agreed(result: Agreement) -> bool;
pub fn shared_secret(result: Agreement) -> secret [u8; 32];
```

## `std/crypto/hash.mb`

Public, [source](../../lib/lang/crypto/hash.mb)

```milkybar
pub fn sha256(message: bytes) -> [u8; 32];
pub fn sha512(message: bytes) -> [u8; 64];
pub fn sha3_256(message: bytes) -> [u8; 32];
pub fn keccak_256(message: bytes) -> [u8; 32];
```

## `std/crypto/kdf/hkdf_sha256.mb`

Public, [source](../../lib/lang/unified/crypto/kdf/hkdf_sha256.mb)

```milkybar
pub fn extract(salt: secret bytes, input: secret bytes) -> secret [u8; 32];

pub fn expand<const N: usize>(key: secret [u8; 32], info: bytes) -> secret [u8; N]
    where 1 <= N, N <= 8160;

pub fn derive<const N: usize>(salt: secret bytes, input: secret bytes, info: bytes) -> secret [u8; N]
    where 1 <= N, N <= 8160;
```

## `std/crypto/kem/dhkem_x25519_hkdf_sha256.mb`

Public, [source](../../lib/lang/crypto/kem/dhkem_x25519_hkdf_sha256.mb)

```milkybar
pub opaque struct Agreement;

pub fn public_key(secret_key: secret [u8; 32]) -> [u8; 32];
pub fn ciphertext(public_key: [u8; 32], randomness: secret [u8; 32]) -> [u8; 32];
pub fn encapsulate(public_key: [u8; 32], randomness: secret [u8; 32]) -> Agreement;
pub fn decapsulate(secret_key: secret [u8; 32], ciphertext: [u8; 32]) -> Agreement;
pub fn agreed(result: Agreement) -> bool;
pub fn key(result: Agreement) -> secret [u8; 32];
```

## `std/crypto/mac/hmac_sha256.mb`

Public, [source](../../lib/lang/unified/crypto/mac/hmac_sha256.mb)

```milkybar
pub fn tag<const N: usize>(key: secret [u8; N], message: bytes) -> secret [u8; 32] where 1 <= N;
pub fn verify<const N: usize>(key: secret [u8; N], message: bytes, expected: [u8; 32]) -> bool where 1 <= N;
```

## `std/crypto/signature/bip340.mb`

Public, [source](../../lib/lang/unified/crypto/signature/bip340.mb)

```milkybar
pub fn public_key(secret_key: secret [u8; 32]) -> Option<[u8; 32]>;
pub fn sign(secret_key: secret [u8; 32], message: bytes, aux: secret [u8; 32]) -> Option<[u8; 64]>;
pub fn verify(public_key: [u8; 32], message: bytes, signature: [u8; 64]) -> bool;
```

## `std/crypto/signature/ecdsa_secp256k1.mb`

Public, [source](../../lib/lang/unified/crypto/signature/ecdsa_secp256k1.mb)

```milkybar
import "std/algebra.mb" as algebra;

pub opaque struct Signature;

impl algebra::Equal for Signature;

impl algebra::Codec for Signature {
    const SIZE: usize = 72;
}

pub fn public_key(secret_key: secret [u8; 32]) -> Option<[u8; 33]>;
pub fn sign(secret_key: secret [u8; 32], message: bytes) -> Option<Signature>;
pub fn der(signature: Signature) -> bytes;
pub fn verify(public_key: [u8; 33], message: bytes, signature: bytes) -> bool;
```

## `std/crypto/signature/ed25519.mb`

Public, [source](../../lib/lang/unified/crypto/signature/ed25519.mb)

```milkybar
pub fn public_key(secret_key: secret [u8; 32]) -> [u8; 32];
pub fn sign(secret_key: secret [u8; 32], message: bytes) -> [u8; 64];
pub fn verify(public_key: [u8; 32], message: bytes, signature: [u8; 64]) -> bool;
```

## `std/curve.mb`

Public, [source](../../lib/lang/unified/curve.mb)

```milkybar
import "std/algebra.mb" as algebra;

pub struct Coordinates<T> {
    x: T,
    y: T
}

pub trait Curve {
    type Base: algebra::Field + algebra::Equal;
    type Scalar: algebra::PrimeField;
    const COFACTOR: nat;
    fn a() -> Self::Base;
    fn b() -> Self::Base;
    fn generator() -> Coordinates<Self::Base>;
}

pub opaque struct Point<C: Curve>;

impl<C: Curve> Point<C> {
    pub fn new(x: C::Base, y: C::Base) -> Option<Self>;
    pub fn coordinates(p: Self) -> Option<Coordinates<C::Base>>;
}

impl<C: Curve> algebra::Equal for Point<C>;
impl<C: Curve> algebra::Additive for Point<C>;
impl<C: Curve> algebra::AdditiveGroup for Point<C>;

impl<C: Curve> algebra::Module for Point<C> {
    type Scalar = C::Scalar;
}

impl<C: Curve> algebra::Group for Point<C>;

impl<C: Curve<Base: algebra::Codec>> algebra::Codec for Point<C> {
    const SIZE: usize = 1 + 2 * C::Base::SIZE;
}
```

## `std/dhkem_x25519_hkdf_sha256.mb`

Advanced, [source](../../lib/lang/dhkem_x25519_hkdf_sha256.mb)

```milkybar
pub struct Shared {
    ok: bool,
    k: [u8; 32],
}

pub fn pk(sk: secret [u8; 32]) -> [u8; 32];
pub fn encaps(pk: [u8; 32], r: secret [u8; 32]) -> [u8; 32];
pub fn key(pk: [u8; 32], r: secret [u8; 32]) -> Shared;
pub fn decaps(sk: secret [u8; 32], c: [u8; 32]) -> Shared;
```

## `std/ecdh_secp256k1.mb`

Advanced, [source](../../lib/lang/ecdh_secp256k1.mb)

```milkybar
pub struct EcdhRes {
    ok: bool,
    b: secret [u8; 32],
}

pub fn ecdh_shared(public_der: bytes, scalar: secret bytes) -> EcdhRes;
pub fn ecdh_eq(r: EcdhRes, want: bytes) -> bool;
```

## `std/ecdsa_secp256k1.mb`

Advanced, [source](../../lib/lang/ecdsa_secp256k1.mb)

```milkybar
import "std/secp256k1.mb" as secp;

pub struct EcdsaKeyRes {
    ok: bool,
    e: secp::Enc,
}

pub struct EcdsaSig {
    ok: bool,
    len: u64,
    b: [u8; 72],
}

pub fn ecdsa_public_key(sk: secret bytes) -> EcdsaKeyRes;
pub fn ecdsa_der_eq(sig: EcdsaSig, want: bytes) -> bool;
pub fn ecdsa_sign(sk: secret bytes, msg: bytes) -> EcdsaSig;
pub fn ecdsa_verify(pk: bytes, msg: bytes, sig: bytes) -> bool;
```

## `std/ed25519.mb`

Advanced, [source](../../lib/lang/ed25519.mb)

```milkybar
import "std/prims.mb" as prims;

pub struct FRes {
    ok: bool,
    v: u256,
}

pub struct EPoint {
    x: u256,
    y: u256,
    z: u256,
    t: u256,
}

pub struct ERes {
    ok: bool,
    p: EPoint,
}

pub const P: u256;
pub const L: u256;
pub const D: u256;
pub const SQRTM1: u256;
pub const B: EPoint;
pub const ED_DESC: prims::PrimCurve;

pub fn borrow_mask(a: u256, b: u256) -> u256;
pub fn ct_eq_mask(a: u256, b: u256) -> u256;
pub fn ct_select(mask: u256, a: u256, b: u256) -> u256;
pub fn ct_reduce(a: u256, m: u256, k: u64) -> u256;
pub fn addmod(a: u256, b: u256, m: u256) -> u256;
pub fn submod(a: u256, b: u256, m: u256) -> u256;
pub fn mulmod(a: u256, b: u256, m: u256) -> u256;
pub fn powmod(a: u256, e: u256, m: u256) -> u256;
pub fn fe_add(a: u256, b: u256) -> u256;
pub fn fe_sub(a: u256, b: u256) -> u256;
pub fn fe_mul(a: u256, b: u256) -> u256;
pub fn fe_inv(a: u256) -> u256;
pub fn fe_pow_p58(a: u256) -> u256;
pub fn fres_bad() -> FRes;
pub fn fadd(a: u256, b: u256) -> FRes;
pub fn fsub(a: u256, b: u256) -> FRes;
pub fn fmul(a: u256, b: u256) -> FRes;
pub fn fneg(a: u256) -> FRes;
pub fn finv(a: u256) -> FRes;
pub fn sadd(a: u256, b: u256) -> FRes;
pub fn ssub(a: u256, b: u256) -> FRes;
pub fn smul(a: u256, b: u256) -> FRes;
pub fn sneg(a: u256) -> FRes;
pub fn sinv(a: u256) -> FRes;
pub fn sreduce(a: u256) -> u256;
pub fn sreduce_wide(lo: u256, hi: u256) -> u256;
pub fn sreduce_le64(h: [u8; 64]) -> u256;
pub fn identity() -> EPoint;
pub fn eadd(a: EPoint, b: EPoint) -> EPoint;
pub fn eneg(a: EPoint) -> EPoint;
pub fn emul(k: secret u256, p: EPoint) -> EPoint;
pub fn emul_double_vartime(a: u256, b: u256, q: EPoint) -> EPoint;
pub fn emul_vartime(k: u256, p: EPoint) -> EPoint;
pub fn epoint_eq(a: EPoint, b: EPoint) -> bool;
pub fn from_le32(b: [u8; 32]) -> u256;
pub fn to_le32(v: u256) -> [u8; 32];
pub fn encode(p: EPoint) -> [u8; 32];
pub fn eres_bad() -> ERes;
pub fn decode(b: bytes) -> ERes;
pub fn decode_strict(b: bytes) -> ERes;
pub fn emul_checked(k: u256, b: bytes) -> ERes;
pub fn eq32(a: [u8; 32], b: bytes) -> bool;
```

## `std/ed25519_sig.mb`

Advanced, [source](../../lib/lang/ed25519_sig.mb)

```milkybar
pub struct Ed25519Key {
    ok: bool,
    b: [u8; 32],
}

pub struct Ed25519Sig {
    ok: bool,
    b: [u8; 64],
}

pub fn ed25519_key_eq(k: Ed25519Key, want: bytes) -> bool;
pub fn ed25519_sig_eq(s: Ed25519Sig, want: bytes) -> bool;
pub fn ed25519_public_key(seed: secret bytes) -> Ed25519Key;
pub fn ed25519_sign(seed: secret bytes, msg: bytes) -> Ed25519Sig;
pub fn ed25519_verify(pk: bytes, msg: bytes, sig: bytes) -> bool;
```

## `std/encoding.mb`

Public, [source](../../lib/lang/unified/encoding.mb)

```milkybar
import "std/algebra.mb" as algebra;

pub opaque struct BigEndian<F: algebra::PrimeField + algebra::Codec>;
pub opaque struct LittleEndian<F: algebra::PrimeField + algebra::Codec>;

impl<F: algebra::PrimeField + algebra::Codec> BigEndian<F> {
    pub fn new(value: F) -> Self;
    pub fn value(a: Self) -> F;
}

impl<F: algebra::PrimeField + algebra::Codec> algebra::Equal for BigEndian<F>;

impl<F: algebra::PrimeField + algebra::Codec> algebra::Codec for BigEndian<F> {
    const SIZE: usize = F::SIZE;
}

impl<F: algebra::PrimeField + algebra::Codec> LittleEndian<F> {
    pub fn new(value: F) -> Self;
    pub fn value(a: Self) -> F;
}

impl<F: algebra::PrimeField + algebra::Codec> algebra::Equal for LittleEndian<F>;

impl<F: algebra::PrimeField + algebra::Codec> algebra::Codec for LittleEndian<F> {
    const SIZE: usize = F::SIZE;
}

pub fn decode_bytes<T: algebra::Codec>(wire: bytes) -> Option<T>;
```

## `std/groups/ristretto255.mb`

Public, [source](../../lib/lang/unified/groups/ristretto255.mb)

```milkybar
import "std/algebra.mb" as algebra;

pub opaque struct Point;

pub field Scalar = 0x1000000000000000000000000000000014DEF9DEA2F79CD65812631A5CF5D3EDu256 encoding little_endian;

impl algebra::Equal for Point;
impl algebra::Additive for Point;
impl algebra::AdditiveGroup for Point;

impl algebra::Module for Point {
    type Scalar = Scalar;
}

impl algebra::Group for Point;

impl algebra::Codec for Point {
    const SIZE: usize = 32;
}
```

## `std/groups/secp256k1.mb`

Public, [source](../../lib/lang/unified/groups/secp256k1.mb)

```milkybar
import "std/algebra.mb" as algebra;

pub field Scalar = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141u256;

pub opaque struct Point;

impl algebra::Equal for Point;
impl algebra::Additive for Point;
impl algebra::AdditiveGroup for Point;

impl algebra::Module for Point {
    type Scalar = Scalar;
}

impl algebra::Group for Point;

impl algebra::Codec for Point {
    const SIZE: usize = 33;
}
```

## `std/hkdf_sha256.mb`

Advanced, [source](../../lib/lang/hkdf_sha256.mb)

```milkybar
pub fn extract(salt: secret bytes, ikm: secret bytes) -> secret [u8; 32];
pub fn expand(prk: secret bytes, info: bytes, l: u64) -> secret bytes;
```

## `std/hmac_sha256.mb`

Advanced, [source](../../lib/lang/hmac_sha256.mb)

```milkybar
pub fn bytes32(a: [u8; 32]) -> bytes;
pub fn mac(key: secret bytes, msg: bytes) -> secret [u8; 32];
```

## `std/keccak.mb`

Advanced, [source](../../lib/lang/keccak.mb)

```milkybar
pub fn keccak_f(a: [u64; 25]) -> [u64; 25];
pub fn load_state(b: bytes) -> [u64; 25];
pub fn store_state(s: [u64; 25]) -> [u8; 200];
pub fn sha3_256(msg: bytes) -> [u8; 32];
pub fn keccak_256(msg: bytes) -> [u8; 32];
pub fn shake256(msg: bytes, out_len: u64) -> [u8; 512];
pub fn eq32(a: [u8; 32], b: bytes) -> bool;
pub fn eq200(a: [u8; 200], b: bytes) -> bool;
pub fn eq_prefix512(a: [u8; 512], n: u64, b: bytes) -> bool;
```

## `std/linear.mb`

Public, [source](../../lib/lang/unified/linear.mb)

```milkybar
import "std/algebra.mb" as algebra;

pub struct Vector<T, const N: usize> {
    coords: [T; N]
}

pub struct Matrix<T, const R: usize, const C: usize> {
    rows: [[T; C]; R]
}

impl<T, const N: usize> Vector<T, N> {
    pub fn from_array(coords: [T; N]) -> Self;
}

impl<T: algebra::Semiring, const N: usize> Vector<T, N> {
    pub fn dot(a: Self, b: Self) -> T;
}

impl<T: algebra::Additive, const N: usize> algebra::Additive for Vector<T, N>;
impl<T: algebra::AdditiveGroup, const N: usize> algebra::AdditiveGroup for Vector<T, N>;

impl<T: algebra::Ring, const N: usize> algebra::Module for Vector<T, N> {
    type Scalar = T;
}

impl<T, const R: usize, const C: usize> Matrix<T, R, C> {
    pub fn from_rows(rows: [[T; C]; R]) -> Self;
    pub fn transpose(a: Self) -> Matrix<T, C, R>;
}

impl<T: algebra::Semiring, const R: usize, const K: usize> Matrix<T, R, K> {
    pub fn apply(a: Self, x: Vector<T, K>) -> Vector<T, R>;
    pub fn mul<const C: usize>(a: Self, b: Matrix<T, K, C>) -> Matrix<T, R, C>;
}

impl<T: algebra::Additive, const R: usize, const C: usize> algebra::Additive for Matrix<T, R, C>;
impl<T: algebra::AdditiveGroup, const R: usize, const C: usize> algebra::AdditiveGroup for Matrix<T, R, C>;

impl<T: algebra::Ring, const R: usize, const C: usize> algebra::Module for Matrix<T, R, C> {
    type Scalar = T;
}
```

## `std/merkle.mb`

Public, [source](../../lib/lang/merkle.mb)

```milkybar
pub fn leaf(entry: bytes) -> [u8; 32];
pub fn node(left: [u8; 32], right: [u8; 32]) -> [u8; 32];
pub fn root<const N: usize>(leaves: Vec<[u8; 32], N>) -> [u8; 32];

pub fn prove<const N: usize>(leaves: Vec<[u8; 32], N>, index: u64) -> Option<Vec<[u8; 32], bit_len(N - 1)>>
    where N >= 1;

pub fn verify<const D: usize>(entry: bytes, index: u64, size: u64, proof: Vec<[u8; 32], D>, root_hash: [u8; 32]) -> bool;
```

## `std/option.mb`

Public, [source](../../lib/lang/option.mb)

```milkybar
pub fn is_some<T>(value: Option<T>) -> bool;
pub fn is_none<T>(value: Option<T>) -> bool;
pub fn unwrap_or<T>(value: Option<T>, fallback: T) -> T;
pub fn or<T>(first: Option<T>, second: Option<T>) -> Option<T>;
pub fn ok_or<T, E>(value: Option<T>, error: E) -> Result<T, E>;
```

## `std/polynomial.mb`

Public, [source](../../lib/lang/unified/polynomial.mb)

```milkybar
import "std/algebra.mb" as algebra;

pub struct Polynomial<T, const N: usize> where N >= 1 {
    coeffs: [T; N]
}

impl<T, const N: usize> Polynomial<T, N> {
    pub fn from_coeffs(coeffs: [T; N]) -> Self;
}

impl<T: algebra::Additive + algebra::Equal, const N: usize> Polynomial<T, N> {
    pub fn degree(a: Self) -> Option<u64>;
}

impl<T: algebra::Semiring, const N: usize> Polynomial<T, N> {
    pub fn evaluate(a: Self, x: T) -> T;
    pub fn mul<const M: usize>(a: Self, b: Polynomial<T, M>) -> Polynomial<T, N + M - 1>;
}

impl<T: algebra::Additive, const N: usize> algebra::Additive for Polynomial<T, N>;
impl<T: algebra::AdditiveGroup, const N: usize> algebra::AdditiveGroup for Polynomial<T, N>;

impl<T: algebra::Ring, const N: usize> algebra::Module for Polynomial<T, N> {
    type Scalar = T;
}

pub fn interpolate<T: algebra::Field, const N: usize>(xs: [T; N], ys: [T; N]) -> Option<Polynomial<T, N>>;
pub fn weights_at<T: algebra::Field, const N: usize>(xs: [T; N], x: T) -> Option<[T; N]> where N >= 1;
pub fn interpolate_at<T: algebra::Field, const N: usize>(xs: [T; N], ys: [T; N], x: T) -> Option<T> where N >= 1;
```

## `std/protocol/envelope.mb`

Public, [source](../../lib/lang/unified/protocol/envelope.mb)

```milkybar
pub struct Header { session: [u8; 32], sequence: u64, sender: u64 }
pub struct Envelope<T> { header: Header, body: T }

pub enum Refusal { OtherSession, OtherMember, Repeat, Skipped }

pub fn check(
    header: Header,
    session: [u8; 32],
    sender: u64,
    last: Option<u64>
) -> Result<u64, Refusal>;

pub fn add_header(statement: bytes, header: Header) -> bytes;
```

## `std/protocol/transcript.mb`

Public, [source](../../lib/lang/unified/protocol/transcript.mb)

```milkybar
pub fn begin(label: bytes) -> bytes;
pub fn add(transcript: bytes, part: bytes) -> bytes;
pub fn add_array<const N: usize>(transcript: bytes, part: [u8; N]) -> bytes;
pub fn add_integer<const B: usize>(transcript: bytes, x: UInt<B>) -> bytes;
```

## `std/protocol/vote.mb`

Advanced, [source](../../lib/lang/unified/protocol/vote.mb)

```milkybar
pub enum Undecided { Open, Tie }

pub fn session_of(topic: bytes, fresh: [u8; 32]) -> [u8; 32];
pub fn outcome<const N: usize>(ballots: [Option<u64>; N]) -> Result<u64, Undecided>;

pub role Voter<const N: usize, const OPTIONS: usize>(index me, peer host, peer group[N])
    where 1 <= OPTIONS;
```

## `std/quotient.mb`

Public, [source](../../lib/lang/unified/quotient.mb)

```milkybar
import "std/algebra.mb" as algebra;

pub trait Modulus {
    type Base: algebra::Ring + algebra::Equal;
    const DEGREE: usize;
    fn tail() -> [Self::Base; Self::DEGREE];
}

pub struct Quotient<P: Modulus> where P::DEGREE >= 1 {
    coeffs: [P::Base; P::DEGREE]
}

impl<P: Modulus> Quotient<P> {
    pub fn from_coeffs(coeffs: [P::Base; P::DEGREE]) -> Self;
}

impl<P: Modulus> algebra::Additive for Quotient<P>;
impl<P: Modulus> algebra::AdditiveGroup for Quotient<P>;
impl<P: Modulus> algebra::Semiring for Quotient<P>;
impl<P: Modulus> algebra::Ring for Quotient<P>;

impl<P: Modulus> algebra::Module for Quotient<P> {
    type Scalar = P::Base;
}

impl<P: Modulus<Base: algebra::Field>> algebra::Field for Quotient<P>;
```

## `std/rational.mb`

Public, [source](../../lib/lang/unified/rational.mb)

```milkybar
import "std/algebra.mb" as algebra;

pub trait SignedInteger {}

impl<const B: usize> SignedInteger for Int<B>;

pub opaque struct Rational<I: SignedInteger>;

impl<const B: usize> Rational<Int<B>> {
    pub fn new(n: Int<B>, d: Int<B>) -> Result<Self, algebra::ArithmeticError>;
    pub fn numerator(a: Self) -> Int<B>;
    pub fn denominator(a: Self) -> Int<B>;
    pub fn add(a: Self, b: Self) -> Result<Self, algebra::ArithmeticError>;
    pub fn sub(a: Self, b: Self) -> Result<Self, algebra::ArithmeticError>;
    pub fn neg(a: Self) -> Result<Self, algebra::ArithmeticError>;
    pub fn mul(a: Self, b: Self) -> Result<Self, algebra::ArithmeticError>;
    pub fn div(a: Self, b: Self) -> Result<Self, algebra::ArithmeticError>;
}

impl<const B: usize> algebra::Equal for Rational<Int<B>>;

pub fn scale<const B: usize>(k: Int<B>, a: Rational<Int<B>>) -> Result<Rational<Int<B>>, algebra::ArithmeticError>;
pub fn is_less<const B: usize>(a: Rational<Int<B>>, b: Rational<Int<B>>) -> bool;

impl<const B: usize> algebra::Codec for Rational<Int<B>> {
    const SIZE: usize = 2 * (B / 8);
}
```

## `std/residue.mb`

Public, [source](../../lib/lang/unified/residue.mb)

```milkybar
import "std/algebra.mb" as algebra;

pub opaque struct Residue<const M: nat> where M >= 2;
pub opaque struct Modular<const B: usize>;

impl<const M: nat> Residue<M> {
    pub fn new<const B: usize>(x: UInt<B>) -> Result<Self, algebra::ArithmeticError>;
    pub fn reduce<const B: usize>(x: UInt<B>) -> Self;
    pub fn value(a: Self) -> UInt<word_bits(M)>;
}

impl<const M: nat> algebra::Equal for Residue<M>;
impl<const M: nat> algebra::Additive for Residue<M>;
impl<const M: nat> algebra::AdditiveGroup for Residue<M>;
impl<const M: nat> algebra::Semiring for Residue<M>;
impl<const M: nat> algebra::Ring for Residue<M>;

impl<const M: nat> algebra::Codec for Residue<M> {
    const SIZE: usize = (bit_len(M - 1) + 7) / 8;
}

impl<const B: usize> Modular<B> {
    pub fn new(x: UInt<B>, m: UInt<B>) -> Result<Self, algebra::ArithmeticError>;
    pub fn reduce(x: UInt<B>, m: UInt<B>) -> Result<Self, algebra::ArithmeticError>;
    pub fn value(a: Self) -> UInt<B>;
    pub fn modulus(a: Self) -> UInt<B>;
    pub fn add(a: Self, b: Self) -> Result<Self, algebra::ArithmeticError>;
    pub fn sub(a: Self, b: Self) -> Result<Self, algebra::ArithmeticError>;
    pub fn mul(a: Self, b: Self) -> Result<Self, algebra::ArithmeticError>;
    pub fn equal(a: Self, b: Self) -> Result<bool, algebra::ArithmeticError>;
    pub fn neg(a: Self) -> Self;
    pub fn pow<const E: usize>(a: Self, e: UInt<E>) -> Self;
    pub fn inverse(a: Self) -> Result<Self, algebra::ArithmeticError>;
}
```

## `std/result.mb`

Public, [source](../../lib/lang/result.mb)

```milkybar
pub fn is_ok<T, E>(value: Result<T, E>) -> bool;
pub fn is_err<T, E>(value: Result<T, E>) -> bool;
pub fn unwrap_or<T, E>(value: Result<T, E>, fallback: T) -> T;
pub fn ok<T, E>(value: Result<T, E>) -> Option<T>;
pub fn err<T, E>(value: Result<T, E>) -> Option<E>;
```

## `std/ristretto255.mb`

Advanced, [source](../../lib/lang/ristretto255.mb)

```milkybar
import "std/ed25519.mb" as ed;

pub fn rist_le_at(b: [u8; 64], off: u64) -> u256;
pub fn rist_sqrt_ratio(u: u256, v: u256) -> ed::FRes;
pub fn rist_decode(b: bytes) -> ed::ERes;
pub fn rist_encode(p: ed::EPoint) -> [u8; 32];
pub fn rist_eq(a: ed::EPoint, b: ed::EPoint) -> bool;
pub fn rist_from_uniform(b: [u8; 64]) -> ed::EPoint;
```

## `std/secp256k1.mb`

Advanced, [source](../../lib/lang/secp256k1.mb)

```milkybar
import "std/prims.mb" as prims;

pub struct FRes {
    ok: bool,
    v: u256,
}

pub struct Point {
    x: u256,
    y: u256,
    inf: bool,
}

pub struct PRes {
    ok: bool,
    p: Point,
}

pub struct Enc {
    len: u64,
    b: [u8; 65],
}

pub const P: u256;
pub const N: u256;
pub const G: Point;
pub const INF: Point;
pub const SECP_DESC: prims::PrimCurve;

pub fn borrow_mask(a: u256, b: u256) -> u256;
pub fn ct_eq_mask(a: u256, b: u256) -> u256;
pub fn ct_select(mask: u256, a: u256, b: u256) -> u256;
pub fn ct_reduce(a: u256, m: u256, k: u64) -> u256;
pub fn addmod(a: u256, b: u256, m: u256) -> u256;
pub fn submod(a: u256, b: u256, m: u256) -> u256;
pub fn mulmod(a: u256, b: u256, m: u256) -> u256;
pub fn powmod(a: u256, e: u256, m: u256) -> u256;
pub fn fres_bad() -> FRes;
pub fn fadd(a: u256, b: u256) -> FRes;
pub fn fsub(a: u256, b: u256) -> FRes;
pub fn fmul(a: u256, b: u256) -> FRes;
pub fn fneg(a: u256) -> FRes;
pub fn finv(a: u256) -> FRes;
pub fn sadd(a: u256, b: u256) -> FRes;
pub fn ssub(a: u256, b: u256) -> FRes;
pub fn smul(a: u256, b: u256) -> FRes;
pub fn sneg(a: u256) -> FRes;
pub fn sinv(a: u256) -> FRes;
pub fn sreduce_wide(lo: u256, hi: u256) -> u256;
pub fn pneg(a: Point) -> Point;
pub fn pdbl(a: Point) -> Point;
pub fn padd(a: Point, b: Point) -> Point;
pub fn pmul_double_vartime(a: u256, b: u256, q: Point) -> Point;
pub fn pmul(k: secret u256, p: Point) -> Point;
pub fn pmul_checked(k: u256, b: bytes) -> PRes;
pub fn from_be32(b: [u8; 32]) -> u256;
pub fn to_be32(v: u256) -> [u8; 32];
pub fn be_at(b: bytes, off: u64) -> u256;
pub fn encode(p: Point, compressed: bool) -> Enc;
pub fn pres_bad() -> PRes;
pub fn decode(b: bytes) -> PRes;
pub fn enc_eq(e: Enc, want: bytes) -> bool;
pub fn point_eq(a: Point, b: Point) -> bool;
```

## `std/sha256.mb`

Advanced, [source](../../lib/lang/sha256.mb)

```milkybar
pub struct Sha256State {
    h: [u32; 8],
    buf: [u8; 64],
    n: u64,
    total: u64,
}

pub fn sha256_init() -> Sha256State;
pub fn sha256_update_bytes(s: Sha256State, msg: bytes) -> Sha256State;
pub fn sha256_update_arr32(s: Sha256State, a: [u8; 32]) -> Sha256State;
pub fn sha256_final(s: Sha256State) -> [u8; 32];
pub fn sha256_msg(msg: bytes) -> [u8; 32];
pub fn sha256_hmac32_1(key: secret [u8; 32], a: [u8; 32]) -> secret [u8; 32];
pub fn sha256_hmac32_2(key: secret [u8; 32], a: [u8; 32], sep: u8) -> secret [u8; 32];
pub fn sha256_hmac32_4(key: secret [u8; 32], a: [u8; 32], sep: u8, b: [u8; 32], c: [u8; 32]) -> secret [u8; 32];
```

## `std/sha512.mb`

Advanced, [source](../../lib/lang/sha512.mb)

```milkybar
pub struct Sha512State {
    h: [u64; 8],
    buf: [u8; 128],
    n: u64,
    total: u64,
}

pub fn sha512_init() -> Sha512State;
pub fn sha512_update_bytes(s: Sha512State, msg: bytes) -> Sha512State;
pub fn sha512_update_arr32(s: Sha512State, a: [u8; 32]) -> Sha512State;
pub fn sha512_final(s: Sha512State) -> [u8; 64];
pub fn sha512_msg(msg: bytes) -> [u8; 64];
```

## `std/state/counter.mb`

Public, [source](../../lib/lang/state/counter.mb)

```milkybar
pub fn next<const B: usize>(last: UInt<B>) -> Option<UInt<B>>;
pub fn accept<const B: usize>(last: UInt<B>, value: UInt<B>) -> Option<UInt<B>>;
```

## `std/state/quota.mb`

Public, [source](../../lib/lang/state/quota.mb)

```milkybar
pub fn take<const B: usize>(used: UInt<B>, amount: UInt<B>, limit: UInt<B>) -> Option<UInt<B>>;
```

## `std/state/window.mb`

Public, [source](../../lib/lang/state/window.mb)

```milkybar
pub enum ReplayError { Repeated, TooOld }

pub opaque struct Window<const W: usize>;

pub fn empty<const W: usize>() -> Window<W>;
pub fn accept<const W: usize>(window: Window<W>, value: u64) -> Result<Window<W>, ReplayError>;
```

## `std/testing/laws.mb`

Public, [source](../../lib/lang/unified/testing/laws.mb)

```milkybar
import "std/algebra.mb" as algebra;

pub fn equal_is_reflexive<T: algebra::Equal>(a: T) -> bool;
pub fn equal_is_symmetric<T: algebra::Equal>(a: T, b: T) -> bool;
pub fn equal_is_transitive<T: algebra::Equal>(a: T, b: T, c: T) -> bool;
pub fn add_is_commutative<T: algebra::Additive + algebra::Equal>(a: T, b: T) -> bool;
pub fn add_is_associative<T: algebra::Additive + algebra::Equal>(a: T, b: T, c: T) -> bool;
pub fn zero_is_neutral<T: algebra::Additive + algebra::Equal>(a: T) -> bool;
pub fn neg_is_inverse<T: algebra::AdditiveGroup + algebra::Equal>(a: T) -> bool;
pub fn mul_is_commutative<T: algebra::Semiring + algebra::Equal>(a: T, b: T) -> bool;
pub fn mul_is_associative<T: algebra::Semiring + algebra::Equal>(a: T, b: T, c: T) -> bool;
pub fn one_is_neutral<T: algebra::Semiring + algebra::Equal>(a: T) -> bool;
pub fn mul_distributes<T: algebra::Semiring + algebra::Equal>(a: T, b: T, c: T) -> bool;
pub fn zero_absorbs<T: algebra::Semiring + algebra::Equal>(a: T) -> bool;
pub fn one_is_not_zero<T: algebra::Semiring + algebra::Equal>() -> bool;
pub fn inverse_is_exact<T: algebra::Field + algebra::Equal>(a: T) -> bool;
pub fn only_zero_has_no_inverse<T: algebra::Field + algebra::Equal>(a: T) -> bool;
pub fn scale_distributes<T: algebra::Module + algebra::Equal>(k: T::Scalar, x: T, y: T) -> bool;
pub fn scale_adds<T: algebra::Module + algebra::Equal>(j: T::Scalar, k: T::Scalar, x: T) -> bool;

pub fn scale_is_associative<T: algebra::Module + algebra::Equal>(
    j: T::Scalar,
    k: T::Scalar,
    x: T
) -> bool;

pub fn scale_by_one_is_neutral<T: algebra::Module + algebra::Equal>(x: T) -> bool;
pub fn order_cancels<T: algebra::Group>(x: T) -> bool;
pub fn generator_is_not_zero<T: algebra::Group>() -> bool;

pub fn pair_is_bilinear<E: algebra::Pairing>(
    j: E::Scalar,
    k: E::Scalar,
    p: E::G1,
    q: E::G2
) -> bool;

pub fn pair_of_generators_is_not_zero<E: algebra::Pairing>() -> bool;
pub fn encoding_returns<T: algebra::Codec + algebra::Equal>(a: T) -> bool;
pub fn decoding_is_canonical<T: algebra::Codec>(wire: [u8; T::SIZE]) -> bool;
pub fn equal_matches_encoding<T: algebra::Codec + algebra::Equal>(a: T, b: T) -> bool;
```

## `std/x25519.mb`

Advanced, [source](../../lib/lang/x25519.mb)

```milkybar
pub fn x25519(k: secret [u8; 32], u: [u8; 32]) -> [u8; 32];
pub fn base(k: secret [u8; 32]) -> [u8; 32];
```
