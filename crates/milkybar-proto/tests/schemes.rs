use milkybar_core::attack::{ASYM_SCHEMES, Schemes};
use milkybar_proto::schemes::LangSchemes;

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn hmac_and_hkdf_give_the_values_of_rfc_4231_and_rfc_5869() {
    let schemes = LangSchemes::new().unwrap();
    assert_eq!(
        schemes.hmac(b"Jefe", b"what do ya want for nothing?"),
        Some(unhex(
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        ))
    );

    let salt = unhex("000102030405060708090a0b0c");
    let prk = schemes.hmac(&salt, &[0x0b; 22]).unwrap();
    assert_eq!(
        prk,
        unhex("077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5")
    );
    let info = unhex("f0f1f2f3f4f5f6f7f8f9");
    assert_eq!(
        schemes.hkdf_expand(&prk, &info, 42),
        Some(unhex(
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
        ))
    );
    assert_eq!(schemes.hkdf_expand(&prk, &info, 8161), None);
}

#[test]
fn the_aead_gives_the_ciphertext_of_rfc_8439_and_opens_no_other() {
    let schemes = LangSchemes::new().unwrap();
    let key = unhex("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f");
    let nonce = unhex("070000004041424344454647");
    let ad = unhex("50515253c0c1c2c3c4c5c6c7");
    let plain = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
    let sealed = unhex(
        "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d63dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b3692ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc3ff4def08e4b7a9de576d26586cec64b61161ae10b594f09e26a7e902ecbd0600691",
    );
    assert_eq!(
        schemes.seal(&key, &nonce, &ad, plain).as_ref(),
        Some(&sealed)
    );
    let open = |key: &[u8], ad: &[u8], sealed: &[u8]| schemes.open(key, &nonce, ad, sealed);
    assert_eq!(open(&key, &ad, &sealed), Some(plain.to_vec()));
    for at in [0, sealed.len() - 1] {
        let mut changed = sealed.clone();
        changed[at] ^= 1;
        assert_eq!(open(&key, &ad, &changed), Some(Vec::new()), "byte {at}");
    }
    assert_eq!(open(&key, &ad[1..], &sealed), Some(Vec::new()));
    assert_eq!(open(&key[1..], &ad, &sealed), None);
}

#[test]
fn signatures_have_the_bytes_of_rfc_8032_and_bip_340() {
    let schemes = LangSchemes::new().unwrap();
    for (scheme, sk, msg, pk, sig) in [
        (
            "ed25519",
            "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
            &b""[..],
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
        ),
        (
            "bip340",
            "0000000000000000000000000000000000000000000000000000000000000003",
            &[0u8; 32][..],
            "f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9",
            "e907831f80848d1069a5371b402410364bdf1c5f8307b0084c55f1ce2dca821525f66a4a85ea8b71e482a74f382d2ce5ebeee8fdb2172f477df4900d310536c0",
        ),
    ] {
        let [sk, pk, sig] = [sk, pk, sig].map(unhex);
        let call = |op: &str, args: &[&[u8]]| schemes.asym(scheme, op, args);
        assert_eq!(call("pk", &[&sk]).as_ref(), Some(&pk), "{scheme}");
        assert_eq!(call("sign", &[&sk, msg]).as_ref(), Some(&sig), "{scheme}");
        let verify = |msg: &[u8], sig: &[u8]| call("verify", &[&pk, msg, sig]);
        assert_eq!(verify(msg, &sig), Some(vec![1]), "{scheme}");
        assert_eq!(verify(b"\x01", &sig), Some(vec![0]), "{scheme}");
        let mut changed = sig.clone();
        changed[0] ^= 1;
        assert_eq!(verify(msg, &changed), Some(vec![0]), "{scheme}");
    }
}

#[test]
fn the_kem_gives_the_values_of_rfc_9180_and_no_key_for_a_small_order_ciphertext() {
    let schemes = LangSchemes::new().unwrap();
    let [sk, pk, coins, sent, key] = [
        "4612c550263fc8ad58375df3f557aac531d26850903e55a9f23f21d8534e8ac8",
        "3948cfe0ad1ddb695d780e59077195da6c56506b027329794ab02bca80815c4d",
        "52c4a758a802cd8b936eceea314432798d5baf2d7e9235dc084ab1b9cfa2f736",
        "37fda3567bdbd628e88668c3c8d7e97d1d1253b6d4ea6d44c150f741f1bf4431",
        "fe0e18c9f024ce43799ae393c7e8fe8fce9d218875e8227b0187c04e7d2ea1fc",
    ]
    .map(unhex);
    let call = |op: &str, args: &[&[u8]]| schemes.asym("dhkem_x25519_hkdf_sha256", op, args);
    assert_eq!(call("pk", &[&sk]).as_ref(), Some(&pk));
    assert_eq!(call("encaps", &[&pk, &coins]).as_ref(), Some(&sent));
    assert_eq!(call("key", &[&pk, &coins]).as_ref(), Some(&key));
    assert_eq!(call("decaps", &[&sk, &sent]).as_ref(), Some(&key));
    assert_eq!(call("decaps", &[&sk, &[0u8; 32]]), Some(Vec::new()));
}

#[test]
fn only_the_schemes_of_the_engine_have_an_implementation() {
    let schemes = LangSchemes::new().unwrap();
    let sk: &[u8] = &[1; 32];
    for scheme in ASYM_SCHEMES {
        assert!(schemes.asym(scheme, "pk", &[sk]).is_some(), "{scheme}");
        assert_eq!(schemes.asym(scheme, "open", &[sk]), None, "{scheme}");
        assert_eq!(schemes.asym(scheme, "pk", &[&sk[1..]]), None, "{scheme}");
    }
    for scheme in ["ecdsa_secp256k1", "ml_kem_512", "ml_kem_768", "ml_kem_1024"] {
        assert_eq!(schemes.asym(scheme, "pk", &[sk]), None, "{scheme}");
    }
}
