//! The hash compression ops against the FIPS 180-4 / FIPS 202 known answers
//! (hashed through the ops with the standard padding and sponge) and, on
//! random states and blocks, against the `sha2` and `keccak` crates.

use milkybar_vm::U256;
use milkybar_vm::precompile::{KECCAK_F1600, SHA256_BLOCK, SHA512_BLOCK, run_hash};
use sha2::Digest;

/// SplitMix64.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let z = (self.0 ^ (self.0 >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        let z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
    fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| self.next() as u8).collect()
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn words(v: impl IntoIterator<Item = u64>) -> Vec<U256> {
    v.into_iter().map(U256::from_u64).collect()
}

/// Merkle-Damgard padding to `block` bytes with a `len_bytes` big-endian bit length.
fn md_pad(msg: &[u8], block: usize, len_bytes: usize) -> Vec<u8> {
    let mut m = msg.to_vec();
    m.push(0x80);
    while m.len() % block != block - len_bytes {
        m.push(0);
    }
    let bits = (msg.len() as u128) * 8;
    m.extend(&bits.to_be_bytes()[16 - len_bytes..]);
    m
}

fn sha256_op(msg: &[u8]) -> Vec<u8> {
    let mut h: Vec<U256> = words([
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ]);
    for block in md_pad(msg, 64, 8).chunks(64) {
        let w = block
            .chunks(4)
            .map(|c| u32::from_be_bytes(c.try_into().unwrap()).into());
        let input: Vec<U256> = h.iter().copied().chain(words(w)).collect();
        h = run_hash(SHA256_BLOCK, &input);
    }
    h.iter()
        .flat_map(|w| (w.0[0] as u32).to_be_bytes())
        .collect()
}

fn sha512_op(msg: &[u8]) -> Vec<u8> {
    let mut h: Vec<U256> = words([
        0x6a09e667f3bcc908,
        0xbb67ae8584caa73b,
        0x3c6ef372fe94f82b,
        0xa54ff53a5f1d36f1,
        0x510e527fade682d1,
        0x9b05688c2b3e6c1f,
        0x1f83d9abfb41bd6b,
        0x5be0cd19137e2179,
    ]);
    for block in md_pad(msg, 128, 16).chunks(128) {
        let w = block
            .chunks(8)
            .map(|c| u64::from_be_bytes(c.try_into().unwrap()));
        let input: Vec<U256> = h.iter().copied().chain(words(w)).collect();
        h = run_hash(SHA512_BLOCK, &input);
    }
    h.iter().flat_map(|w| w.0[0].to_be_bytes()).collect()
}

/// The rate-136 sponge with domain byte `suffix` (0x06 SHA3-256, 0x01 Keccak-256).
fn keccak_op(msg: &[u8], suffix: u8) -> Vec<u8> {
    let mut m = msg.to_vec();
    m.push(suffix);
    while !m.len().is_multiple_of(136) {
        m.push(0);
    }
    *m.last_mut().unwrap() |= 0x80;
    let mut s = vec![U256::ZERO; 25];
    for block in m.chunks(136) {
        for (i, lane) in block.chunks(8).enumerate() {
            let v = s[i].0[0] ^ u64::from_le_bytes(lane.try_into().unwrap());
            s[i] = U256::from_u64(v);
        }
        s = run_hash(KECCAK_F1600, &s);
    }
    s[..4].iter().flat_map(|w| w.0[0].to_le_bytes()).collect()
}

#[test]
fn the_ops_hash_the_fips_known_answers() {
    let million = vec![b'a'; 1_000_000];
    let two_256 = b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq".as_slice();
    let two_512 = b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu".as_slice();
    let sha256 = [
        (
            b"".as_slice(),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        ),
        (
            b"abc",
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        ),
        (
            two_256,
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
        ),
        (
            &million,
            "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0",
        ),
    ];
    for (msg, want) in sha256 {
        assert_eq!(hex(&sha256_op(msg)), want, "SHA-256 of {} bytes", msg.len());
    }
    let sha512 = [
        (
            b"".as_slice(),
            "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e",
        ),
        (
            b"abc",
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
        ),
        (
            two_512,
            "8e959b75dae313da8cf4f72814fc143f8f7779c6eb9f7fa17299aeadb6889018501d289e4900f7e4331b99dec4b5433ac7d329eeb6dd26545e96e55b874be909",
        ),
        (
            &million,
            "e718483d0ce769644e2e42c7bc15b4638e1f98b13b2044285632a803afa973ebde0ff244877ea60a4cb0432ce577c31beb009c5c2c49aa2e4eadb217ad8cc09b",
        ),
    ];
    for (msg, want) in sha512 {
        assert_eq!(hex(&sha512_op(msg)), want, "SHA-512 of {} bytes", msg.len());
    }
    let sha3 = [
        (
            b"".as_slice(),
            "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a",
        ),
        (
            b"abc",
            "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532",
        ),
    ];
    for (msg, want) in sha3 {
        assert_eq!(
            hex(&keccak_op(msg, 0x06)),
            want,
            "SHA3-256 of {} bytes",
            msg.len()
        );
    }
    assert_eq!(
        hex(&keccak_op(b"", 0x01)),
        "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470",
        "Keccak-256 of the empty string"
    );
    // Keccak-f[1600] of the zero state (the Keccak team's KAT): first and last lanes.
    let z = run_hash(KECCAK_F1600, &[U256::ZERO; 25]);
    assert_eq!(
        (z[0].0[0], z[24].0[0]),
        (0xF1258F7940E1DDE7, 0xEAF1FF7B5CECA249)
    );
}

/// NIST-style short and long messages (every length to 300 bytes, then
/// multi-block lengths) against the `sha2` and `sha3` crates.
#[test]
fn every_message_length_agrees_with_the_sha2_and_sha3_crates() {
    let mut rng = Rng(1);
    let lengths = (0..=300).chain([511, 512, 1000, 4096, 10_007]);
    for n in lengths {
        let msg = rng.bytes(n);
        assert_eq!(
            sha256_op(&msg),
            sha2::Sha256::digest(&msg).to_vec(),
            "SHA-256, {n} bytes"
        );
        assert_eq!(
            sha512_op(&msg),
            sha2::Sha512::digest(&msg).to_vec(),
            "SHA-512, {n} bytes"
        );
        assert_eq!(
            keccak_op(&msg, 0x06),
            sha3::Sha3_256::digest(&msg).to_vec(),
            "SHA3, {n} bytes"
        );
        assert_eq!(
            keccak_op(&msg, 0x01),
            sha3::Keccak256::digest(&msg).to_vec(),
            "Keccak, {n} bytes"
        );
    }
}

/// Random states and blocks against the crates' raw compression functions,
/// with random high bits in every slot, which the ops ignore.
#[test]
fn random_states_and_blocks_agree_with_the_raw_compressions() {
    let mut rng = Rng(2);
    let noisy = |rng: &mut Rng, v: &[u64]| -> Vec<U256> {
        v.iter()
            .map(|&w| U256([w, rng.next(), rng.next(), rng.next()]))
            .collect()
    };
    for _ in 0..2_000 {
        let mut h: [u32; 8] = std::array::from_fn(|_| rng.next() as u32);
        let block = rng.bytes(64);
        let low: Vec<u64> = h
            .iter()
            .copied()
            .chain(
                block
                    .chunks(4)
                    .map(|c| u32::from_be_bytes(c.try_into().unwrap())),
            )
            .map(|w| u64::from(w) | rng.next() << 32)
            .collect();
        let input = noisy(&mut rng, &low);
        let got = run_hash(SHA256_BLOCK, &input);
        sha2::compress256(
            &mut h,
            &[*sha2::digest::generic_array::GenericArray::from_slice(
                &block,
            )],
        );
        assert_eq!(got, words(h.map(u64::from)), "SHA256_BLOCK");

        let mut h: [u64; 8] = std::array::from_fn(|_| rng.next());
        let block = rng.bytes(128);
        let low: Vec<u64> = h
            .iter()
            .copied()
            .chain(
                block
                    .chunks(8)
                    .map(|c| u64::from_be_bytes(c.try_into().unwrap())),
            )
            .collect();
        let input = noisy(&mut rng, &low);
        let got = run_hash(SHA512_BLOCK, &input);
        sha2::compress512(
            &mut h,
            &[*sha2::digest::generic_array::GenericArray::from_slice(
                &block,
            )],
        );
        assert_eq!(got, words(h), "SHA512_BLOCK");

        let mut a: [u64; 25] = std::array::from_fn(|_| rng.next());
        let input = noisy(&mut rng, &a);
        let got = run_hash(KECCAK_F1600, &input);
        keccak::f1600(&mut a);
        assert_eq!(got, words(a), "KECCAK_F1600");
    }
}
