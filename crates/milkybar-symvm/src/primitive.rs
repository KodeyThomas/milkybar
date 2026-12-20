//! Reference meanings of WS20 part a's symmetric schemes (README, section 4.8): HMAC-SHA-256
//! (RFC 2104), HKDF-SHA-256 (RFC 5869) and ChaCha20-Poly1305 (RFC 8439). They build on
//! [`sha256`] and integer arithmetic alone, and share no code with the `lib/lang` bodies or the
//! VM's precompiles they are checked against.

use crate::meaning::sha256;

/// HMAC-SHA-256 (RFC 2104).
pub(crate) fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let mut k = [0u8; 64];
    match key.len() > 64 {
        true => k[..32].copy_from_slice(&sha256(key)),
        false => k[..key.len()].copy_from_slice(key),
    }
    let pad = |b: u8| k.map(|x| x ^ b);
    let inner = sha256(&[&pad(0x36)[..], msg].concat());
    sha256(&[&pad(0x5c)[..], &inner].concat())
}

/// HKDF-Expand (RFC 5869): the first `l` bytes of `T(1) || T(2) || ..`; `None` past 255 blocks.
pub(crate) fn hkdf_expand(prk: &[u8], info: &[u8], l: usize) -> Option<Vec<u8>> {
    if l > 255 * 32 {
        return None;
    }
    let (mut out, mut t) = (Vec::with_capacity(l + 32), Vec::new());
    for i in 1..=l.div_ceil(32) {
        t = hmac_sha256(prk, &[&t[..], info, &[i as u8]].concat()).to_vec();
        out.extend_from_slice(&t);
    }
    out.truncate(l);
    Some(out)
}

fn le32(b: &[u8]) -> u32 {
    u32::from_le_bytes(b[..4].try_into().expect("4 bytes"))
}

/// The ChaCha20 block function (RFC 8439 2.3).
fn chacha_block(key: &[u8; 32], counter: u32, nonce: &[u8; 12]) -> [u8; 64] {
    let mut s = [0u32; 16];
    s[..4].copy_from_slice(&[0x61707865, 0x3320646e, 0x79622d32, 0x6b206574]);
    for i in 0..8 {
        s[4 + i] = le32(&key[4 * i..]);
    }
    s[12] = counter;
    for i in 0..3 {
        s[13 + i] = le32(&nonce[4 * i..]);
    }
    let mut w = s;
    let qr = |w: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize| {
        for (x, y, z, r) in [(a, b, d, 16), (c, d, b, 12), (a, b, d, 8), (c, d, b, 7)] {
            w[x] = w[x].wrapping_add(w[y]);
            w[z] = (w[z] ^ w[x]).rotate_left(r);
        }
    };
    for _ in 0..10 {
        for [a, b, c, d] in [[0, 4, 8, 12], [1, 5, 9, 13], [2, 6, 10, 14], [3, 7, 11, 15]] {
            qr(&mut w, a, b, c, d);
        }
        for [a, b, c, d] in [[0, 5, 10, 15], [1, 6, 11, 12], [2, 7, 8, 13], [3, 4, 9, 14]] {
            qr(&mut w, a, b, c, d);
        }
    }
    let mut out = [0u8; 64];
    for (i, c) in out.chunks_mut(4).enumerate() {
        c.copy_from_slice(&w[i].wrapping_add(s[i]).to_le_bytes());
    }
    out
}

/// ChaCha20 encryption from block `counter` (RFC 8439 2.4).
fn chacha20(key: &[u8; 32], counter: u32, nonce: &[u8; 12], m: &[u8]) -> Vec<u8> {
    m.chunks(64)
        .zip(counter..)
        .flat_map(|(c, i)| {
            let ks = chacha_block(key, i, nonce);
            c.iter().zip(ks).map(|(x, k)| x ^ k).collect::<Vec<_>>()
        })
        .collect()
}

/// Poly1305 (RFC 8439 2.5), in five 26-bit limbs.
fn poly1305(key: &[u8; 32], m: &[u8]) -> [u8; 16] {
    const M: u64 = 0x3ff_ffff;
    let r = [
        u64::from(le32(&key[0..])) & 0x3ff_ffff,
        u64::from(le32(&key[3..]) >> 2) & 0x3ff_ff03,
        u64::from(le32(&key[6..]) >> 4) & 0x3ff_c0ff,
        u64::from(le32(&key[9..]) >> 6) & 0x3f0_3fff,
        u64::from(le32(&key[12..]) >> 8) & 0x00f_ffff,
    ];
    let s = r.map(|x| x * 5);
    let mut h = [0u64; 5];
    for chunk in m.chunks(16) {
        let mut b = [0u8; 17];
        b[..chunk.len()].copy_from_slice(chunk);
        b[chunk.len()] = 1;
        let hi = u64::from(b[16]) << 24;
        h[0] += u64::from(le32(&b[0..])) & M;
        h[1] += u64::from(le32(&b[3..]) >> 2) & M;
        h[2] += u64::from(le32(&b[6..]) >> 4) & M;
        h[3] += u64::from(le32(&b[9..]) >> 6) & M;
        h[4] += u64::from(le32(&b[12..]) >> 8) | hi;
        let mut d = [0u64; 5];
        for (i, di) in d.iter_mut().enumerate() {
            // Limb products of weight i; a wrapped one (weight i + 5) is times 5.
            *di = (0..5)
                .map(|j| h[j] * if j <= i { r[i - j] } else { s[i + 5 - j] })
                .sum();
        }
        let mut c = 0;
        for i in 0..5 {
            d[i] += c;
            c = d[i] >> 26;
            h[i] = d[i] & M;
        }
        h[0] += c * 5;
        h[1] += h[0] >> 26;
        h[0] &= M;
    }
    let mut c = 0;
    for x in &mut h[1..] {
        *x += c;
        c = *x >> 26;
        *x &= M;
    }
    h[0] += c * 5;
    h[1] += h[0] >> 26;
    h[0] &= M;
    // h + 5 - 2^130, kept when it does not borrow: h reduced mod p.
    let mut g = [0u64; 5];
    c = 5;
    for i in 0..5 {
        g[i] = h[i] + c;
        c = g[i] >> 26;
        g[i] &= M;
    }
    if c == 1 {
        h = g;
    }
    let acc = (0..5).fold(0u128, |acc, i| {
        acc.wrapping_add(u128::from(h[i]) << (26 * i))
    });
    let tag = acc.wrapping_add(u128::from_le_bytes(key[16..].try_into().expect("16")));
    tag.to_le_bytes()
}

fn pad16(x: &[u8]) -> Vec<u8> {
    vec![0; x.len().next_multiple_of(16) - x.len()]
}

/// The AEAD tag over `ad` and the ciphertext `c` (RFC 8439 2.8).
fn aead_tag(key: &[u8; 32], nonce: &[u8; 12], ad: &[u8], c: &[u8]) -> [u8; 16] {
    let otk: [u8; 32] = chacha_block(key, 0, nonce)[..32].try_into().expect("32");
    let lens = [
        (ad.len() as u64).to_le_bytes(),
        (c.len() as u64).to_le_bytes(),
    ]
    .concat();
    poly1305(&otk, &[ad, &pad16(ad), c, &pad16(c), &lens].concat())
}

/// AEAD_CHACHA20_POLY1305 encryption: the ciphertext, then the tag.
pub(crate) fn aead_enc(key: &[u8; 32], nonce: &[u8; 12], ad: &[u8], m: &[u8]) -> Vec<u8> {
    let c = chacha20(key, 1, nonce, m);
    let tag = aead_tag(key, nonce, ad, &c);
    [c, tag.to_vec()].concat()
}

/// Decryption: the plaintext, or `None` for a ciphertext shorter than a tag or a tag that does
/// not verify.
pub(crate) fn aead_dec(key: &[u8; 32], nonce: &[u8; 12], ad: &[u8], c: &[u8]) -> Option<Vec<u8>> {
    let (body, tag) = c.split_at_checked(c.len().checked_sub(16)?)?;
    (aead_tag(key, nonce, ad, body) == tag).then(|| chacha20(key, 1, nonce, body))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn h(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    fn a<const N: usize>(s: &str) -> [u8; N] {
        h(s).try_into().unwrap()
    }

    #[test]
    fn hmac_rfc4231() {
        let cases = [
            (
                "0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b",
                "4869205468657265",
                "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7",
            ),
            (
                "4a656665",
                "7768617420646f2079612077616e7420666f72206e6f7468696e673f",
                "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843",
            ),
        ];
        for (k, m, t) in cases {
            assert_eq!(hmac_sha256(&h(k), &h(m)).to_vec(), h(t));
        }
        // RFC 4231 #6: a key longer than a block is hashed first.
        let msg = b"This is a test using a larger than block-size key and a larger than \
block-size data. The key needs to be hashed before being used by the HMAC algorithm.";
        assert_eq!(
            hmac_sha256(&[0xaa; 131], msg).to_vec(),
            h("9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2")
        );
    }

    #[test]
    fn hkdf_rfc5869() {
        let prk = hmac_sha256(&h("000102030405060708090a0b0c"), &[0x0b; 22]);
        assert_eq!(
            prk.to_vec(),
            h("077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5")
        );
        assert_eq!(
            hkdf_expand(&prk, &h("f0f1f2f3f4f5f6f7f8f9"), 42).unwrap(),
            h(
                "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
            )
        );
        let prk = hmac_sha256(&[], &[0x0b; 22]);
        let okm = h(
            "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8",
        );
        for l in [12, 32, 33, 42] {
            assert_eq!(hkdf_expand(&prk, &[], l).unwrap(), okm[..l]);
        }
        assert_eq!(hkdf_expand(&prk, &[], 255 * 32 + 1), None);
    }

    #[test]
    fn chacha20_block_rfc8439_2_3_2() {
        let key = a::<32>("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
        let nonce = a::<12>("000000090000004a00000000");
        assert_eq!(
            chacha_block(&key, 1, &nonce).to_vec(),
            h(
                "10f1e7e4d13b5915500fdd1fa32071c4c7d1f4c733c068030422aa9ac3d46c4ed2826446079faa0914c2d705d98b02a2b5129cd1de164eb9cbd083e8a2503c4e"
            )
        );
    }

    #[test]
    fn poly1305_rfc8439_2_5_2() {
        let key = a::<32>("85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b");
        assert_eq!(
            poly1305(&key, b"Cryptographic Forum Research Group").to_vec(),
            h("a8061dc1305136c6c22b8baf0c0127a9")
        );
    }

    #[test]
    fn aead_rfc8439_2_8_2() {
        let key = a::<32>("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f");
        let nonce = a::<12>("070000004041424344454647");
        let ad = h("50515253c0c1c2c3c4c5c6c7");
        let m = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for \
the future, sunscreen would be it.";
        let c = aead_enc(&key, &nonce, &ad, m);
        assert_eq!(
            c,
            h(
                "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d63dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b3692ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc3ff4def08e4b7a9de576d26586cec64b61161ae10b594f09e26a7e902ecbd0600691"
            )
        );
        assert_eq!(aead_dec(&key, &nonce, &ad, &c).as_deref(), Some(&m[..]));
        for i in [0, c.len() - 1] {
            let mut bad = c.clone();
            bad[i] ^= 1;
            assert_eq!(aead_dec(&key, &nonce, &ad, &bad), None);
        }
        assert_eq!(aead_dec(&key, &nonce, &ad[1..], &c), None);
        assert_eq!(aead_dec(&key, &nonce, &ad, &c[..15]), None);
    }

    /// Lengths around the 16- and 64-byte boundaries, from the library's self-tests.
    #[test]
    fn aead_lengths() {
        let key = a::<32>("2f5052c9fd15b19a18c584d01363568198613f0c34e84409ef7938709a159ec2");
        let nonce = a::<12>("8721d664ef60096aa559e1aa");
        for (ad, m, c) in [
            ("", "", "bd1e92df4f035a0c5ea7cdd79782c214"),
            ("00", "01", "4778e76411c4d2b114a294c6833b389a26"),
            (
                "000102030405060708090a0b0c0d0e0f",
                "10171e252c333a41484f565d646b7279",
                "56b5c9441b98cf2958d005cfdfcb34e5a06e90f6876bc6cebbae6c7ae83dfad5",
            ),
            (
                "000102030405060708090a0b0c0d0e0f10",
                "11181f262d343b424950575e656c737a81",
                "57bac8471a9fce2a59cf04ccdecc35e6e508576499f30e8a76b374d2474186a9ac",
            ),
            (
                "00010203",
                "40474e555c636a71787f868d949ba2a9b0b7bec5ccd3dae1e8eff6fd040b121920272e353c434a51585f666d747b828990979ea5acb3bac1c8cfd6dde4ebf2f9",
                "06e599346bc89f1968e0d51f2f3be435d4c0d707d01b986fba8510a7ec8e3d672d0efea12331426fddda3db053ba82b81a6929229aeca1bf4d9e7068f14acd69adf04e208a061233a9830bfa54bfc712",
            ),
        ] {
            assert_eq!(aead_enc(&key, &nonce, &h(ad), &h(m)), h(c), "{ad} {m}");
            assert_eq!(aead_dec(&key, &nonce, &h(ad), &h(c)), Some(h(m)));
        }
    }
}
