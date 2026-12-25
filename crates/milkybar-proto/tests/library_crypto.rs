mod common;

use std::fmt::Write;

use common::session::{blocked_or_rejected, load, on_both, program};
use milkybar_lang::module::std_file;
use milkybar_lang::{InterpOptions, codes, preview, secrecy, stdlib};
use milkybar_lower::{
    DifferentialVerdict, InterpTestOutcome, lower_test_drivers, run_tests_differential,
};
use milkybar_proto::AssertKind;
use milkybar_proto::plan::Program;
use milkybar_vm::verifier::ISA_VERSION;
use milkybar_vm::{Outcome, Profile};

const PINNED: &str = include_str!("crypto/vectors.txt");
const HASHES: &str = include_str!("../../../conformance/vectors/generated/hashes.vec");
const SECP256K1: &str = include_str!("../../../conformance/vectors/generated/secp256k1_sign.vec");
const ED25519: &str = include_str!("../../../conformance/vectors/generated/ed25519_sign.vec");
const RFC_8032: &str = include_str!("../../../conformance/vectors/upstream/rfc8032/ed25519.json");
const BIP_340: &str = include_str!("../../../conformance/vectors/upstream/bip340/test-vectors.csv");
const WYCHEPROOF_ED25519: &str =
    include_str!("../../../conformance/vectors/upstream/wycheproof/ed25519_test.json");
const WYCHEPROOF_ECDSA: &str = include_str!(
    "../../../conformance/vectors/upstream/wycheproof/ecdsa_secp256k1_sha256_test.json"
);

const HEAD: &str = "import \"std/bytes.mb\" as wire;
import \"std/crypto/aead/chacha20_poly1305.mb\" as aead;
import \"std/crypto/exchange/x25519.mb\" as exchange;
import \"std/crypto/hash.mb\" as hash;
import \"std/crypto/kdf/hkdf_sha256.mb\" as kdf;
import \"std/crypto/kem/dhkem_x25519_hkdf_sha256.mb\" as kem;
import \"std/crypto/mac/hmac_sha256.mb\" as mac;
import \"std/crypto/signature/bip340.mb\" as bip340;
import \"std/crypto/signature/ecdsa_secp256k1.mb\" as ecdsa;
import \"std/crypto/signature/ed25519.mb\" as ed25519;
import \"std/bip340.mb\" as old_bip340;
import \"std/chacha20_poly1305.mb\" as old_aead;
import \"std/dhkem_x25519_hkdf_sha256.mb\" as old_kem;
import \"std/ecdsa_secp256k1.mb\" as old_ecdsa;
import \"std/ed25519_sig.mb\" as old_ed25519;
import \"std/hkdf_sha256.mb\" as old_kdf;
import \"std/hmac_sha256.mb\" as old_mac;
import \"std/keccak.mb\" as old_keccak;
import \"std/sha256.mb\" as old_sha256;
import \"std/sha512.mb\" as old_sha512;
import \"std/x25519.mb\" as old_x25519;
";

fn outcomes(program: &milkybar_lang::ir::Program) -> Vec<InterpTestOutcome> {
    let options = InterpOptions {
        fuel: 1 << 34,
        mem_bytes: 1 << 30,
        isa: ISA_VERSION,
        ..InterpOptions::default()
    };
    let report = run_tests_differential(program, &Profile::default_profile(), &options);
    assert!(!report.tests.is_empty());
    (report.tests.into_iter())
        .map(|test| {
            assert_eq!(test.verdict, DifferentialVerdict::Agree, "{test:?}");
            test.interpreter.expect("an outcome")
        })
        .collect()
}

fn all_pass(program: &milkybar_lang::ir::Program) {
    for outcome in outcomes(program) {
        assert!(
            matches!(outcome, InterpTestOutcome::Ok { .. }),
            "{outcome:?}"
        );
    }
}

fn vector_tests<'a>(tests: impl IntoIterator<Item = &'a String>) -> Program {
    let mut source = HEAD.to_string();
    for (i, body) in tests.into_iter().enumerate() {
        writeln!(source, "test \"vector {i}\" {{\n{body}}}").unwrap();
    }
    program(&source)
}

fn pass(tests: &[String]) {
    all_pass(&vector_tests(tests).checked().program);
}

fn all_pass_on_the_vm_and_some_on_both(tests: &[String], one_in: usize) {
    let profile = Profile::default_profile();
    let whole = vector_tests(tests);
    for test in lower_test_drivers(&whole.checked().program, &profile) {
        let lowered = test.driver.expect("a test lowers");
        let outcome = lowered.artifact.execute(lowered.entry, &[], &profile);
        assert!(
            matches!(outcome, Ok(Outcome::Success { .. })),
            "{}: {outcome:?}",
            test.name
        );
    }
    all_pass(&vector_tests(tests.iter().step_by(one_in)).checked().program);
}

fn literal(hex: &str) -> String {
    let digits = hex.trim_start_matches('-').to_lowercase();
    assert_eq!(digits.len() % 2, 0, "{hex}");
    let bytes = digits.as_bytes().chunks(2);
    let escaped = bytes.map(|pair| format!("\\x{}", str::from_utf8(pair).unwrap()));
    format!("b\"{}\"", escaped.collect::<String>())
}

fn size(hex: &str) -> usize {
    hex.trim_start_matches('-').len() / 2
}

fn array(name: &str, hex: &str) -> String {
    let (size, value) = (size(hex), literal(hex));
    format!("    let {name}: [u8; {size}] = wire::fixed({value});\n")
}

fn buffer(name: &str, hex: &str) -> String {
    format!("    let {name}: bytes = {};\n", literal(hex))
}

fn holds(condition: &str) -> String {
    format!("    assert(declassify({condition}, \"a test vector is public\"));\n")
}

fn vectors<'a, const N: usize>(text: &'a str, name: &str) -> Vec<[&'a str; N]> {
    let lines = text.lines().map(|line| line.split(' ').collect::<Vec<_>>());
    let found: Vec<[&str; N]> = lines
        .filter(|fields| fields[0] == name)
        .map(|fields| fields[1..].try_into().expect(name))
        .collect();
    assert!(!found.is_empty(), "{name}");
    found
}

fn value<'a>(line: &'a str, key: &str) -> Option<&'a str> {
    let rest = line.trim().strip_prefix(&format!("\"{key}\""))?;
    let rest = rest.trim_start().strip_prefix(':')?;
    Some(rest.trim().trim_end_matches(',').trim_matches('"'))
}

struct Case<'a> {
    key: &'a str,
    message: &'a str,
    signature: &'a str,
    valid: bool,
}

fn records<'a, const N: usize>(text: &'a str, names: [&str; N]) -> Vec<[&'a str; N]> {
    let mut record = [""; N];
    let mut found = Vec::new();
    for line in text.lines() {
        for (i, name) in names.iter().enumerate() {
            if let Some(hex) = value(line, name) {
                record[i] = hex;
                if i == N - 1 {
                    found.push(record);
                }
            }
        }
    }
    found
}

fn wycheproof<'a>(text: &'a str, key: &str) -> Vec<Case<'a>> {
    let found = records(text, [key, "msg", "sig", "result"]).into_iter();
    let found = found.map(|[key, message, signature, result]| Case {
        key,
        message,
        signature,
        valid: result == "valid",
    });
    found.collect()
}

#[test]
fn the_tests_of_each_module_agree_on_both_engines_and_leak_nothing() {
    let modules = stdlib::FILES.iter().map(|(name, _)| name);
    let names: Vec<_> = modules.filter(|name| name.starts_with("crypto/")).collect();
    assert_eq!(names.len(), 9);
    for name in names {
        let module = preview::check(&format!("std/{name}"), std_file).checked;
        let module = module.unwrap_or_else(|errors| panic!("{name}: {errors:?}"));
        assert_eq!(secrecy::check(&module.program), [], "{name}");
        all_pass(&module.program);
    }
}

#[test]
fn hashes_have_the_pinned_digests() {
    let mut tests = Vec::new();
    for (text, name, old) in [
        (PINNED, "sha256", "old_sha256::sha256_msg"),
        (PINNED, "sha512", "old_sha512::sha512_msg"),
        (HASHES, "sha3_256", "old_keccak::sha3_256"),
        (HASHES, "keccak_256", "old_keccak::keccak_256"),
    ] {
        for [message, digest] in vectors(text, name) {
            tests.push(
                buffer("message", message)
                    + &array("digest", digest)
                    + &holds(&format!("hash::{name}(message) == digest"))
                    + &holds(&format!("{old}(message) == digest")),
            );
        }
    }
    pass(&tests);
}

#[test]
fn hmac_has_the_pinned_tags_and_refuses_others() {
    let tests = vectors(PINNED, "hmac").into_iter();
    let tests = tests.map(|[key, message, tag]| {
        array("key", key)
            + &buffer("message", message)
            + &array("tag", tag)
            + &holds("mac::tag(key, message) == tag")
            + &holds("old_mac::mac(wire::from_array(key), message) == tag")
            + "    assert(mac::verify(key, message, tag));
    assert(!mac::verify(key, message + b\"\\x00\", tag));
    for i in 0..32 {
        let mut changed = tag;
        changed[i] = changed[i] ^ 16;
        assert(!mac::verify(key, message, changed));
    }\n"
    });
    pass(&tests.collect::<Vec<_>>());
}

#[test]
fn hkdf_has_the_pinned_keys() {
    let tests = vectors(PINNED, "hkdf").into_iter();
    let tests = tests.map(|[salt, input, info, key, output]| {
        let n = size(output);
        buffer("salt", salt)
            + &buffer("input", input)
            + &buffer("info", info)
            + &array("key", key)
            + &array("output", output)
            + &holds("kdf::extract(salt, input) == key")
            + &holds("kdf::expand(key, info) == output")
            + &holds("kdf::derive(salt, input, info) == output")
            + &holds("old_kdf::extract(salt, input) == key")
            + &holds(&format!(
                "wire::fixed::<{n}>(old_kdf::expand(wire::from_array(key), info, {n})) == output"
            ))
    });
    pass(&tests.collect::<Vec<_>>());
}

fn sealed(key: &str, nonce: &str, ad: &str, sealed: &str) -> String {
    array("key", key) + &array("nonce", nonce) + &buffer("ad", ad) + &buffer("sealed", sealed)
}

#[test]
fn a_pinned_message_opens() {
    let tests = vectors(PINNED, "aead").into_iter();
    let tests = tests.map(|[key, nonce, ad, message, wire]| {
        let n = size(message);
        sealed(key, nonce, ad, wire)
            + &buffer("text", message)
            + &format!(
                "    let ours = declassify(aead::seal(key, nonce, ad, text), \"public\");
    let old = declassify(old_aead::enc(key, nonce, ad, text), \"public\");
    let back = declassify(aead::open(key, nonce, ad, sealed), \"public\");
    let result: aead::Opened<{n}> = aead::open_array(key, nonce, ad, sealed);
    let larger: aead::Opened<{}> = aead::open_array(key, nonce, ad, sealed);
    assert(ours == sealed && old == sealed && back == text);
    assert(aead::can_open(key, nonce, ad, sealed));
    assert(aead::opened(result) && !aead::opened(larger));\n",
                n + 1
            )
            + &holds("aead::message(result) == wire::fixed(text)")
    });
    pass(&tests.collect::<Vec<_>>());
}

#[test]
fn a_message_that_another_implementation_refuses_does_not_open() {
    let tests = vectors(PINNED, "aead-refused").into_iter();
    let tests = tests.map(|[key, nonce, ad, wire]| {
        let n = size(wire).saturating_sub(16);
        sealed(key, nonce, ad, wire)
            + &format!(
                "    let result: aead::Opened<{n}> = aead::open_array(key, nonce, ad, sealed);
    assert(!aead::can_open(key, nonce, ad, sealed) && !aead::opened(result));
    assert(len(old_aead::dec(key, nonce, ad, sealed)) == 0);\n"
            )
    });
    pass(&tests.collect::<Vec<_>>());
}

#[test]
fn a_refused_value_cannot_be_read() {
    let mut source = HEAD.to_string();
    let mut count = 0;
    for [key, nonce, ad, wire] in vectors(PINNED, "aead-refused").into_iter().step_by(4) {
        let given = sealed(key, nonce, ad, wire);
        let n = size(wire).saturating_sub(16);
        for read in [
            "    assert(len(aead::open(key, nonce, ad, sealed)) < 1000);\n".to_string(),
            format!(
                "    let result: aead::Opened<{n}> = aead::open_array(key, nonce, ad, sealed);
    assert(len(wire::from_array(aead::message(result))) < 1000);\n"
            ),
        ] {
            writeln!(source, "test \"aead {count}\" {{\n{given}{read}}}").unwrap();
            count += 1;
        }
    }
    for read in [
        "exchange::shared_secret(exchange::agree([7; 32], [0; 32]))",
        "kem::key(kem::encapsulate([0; 32], [7; 32]))",
        "kem::key(kem::decapsulate([7; 32], [0; 32]))",
    ] {
        writeln!(
            source,
            "test \"key {count}\" {{ assert(len(wire::from_array({read})) == 32); }}"
        )
        .unwrap();
        count += 1;
    }
    let found = outcomes(&program(&source).checked().program);
    assert_eq!(found.len(), count);
    for outcome in found {
        assert!(
            matches!(outcome, InterpTestOutcome::Reject { .. }),
            "{outcome:?}"
        );
    }
}

#[test]
fn x25519_agrees_or_refuses_like_another_implementation() {
    let agreed = vectors(PINNED, "x25519").into_iter();
    let agreed = agreed.map(|[secret, public, theirs, shared]| {
        array("secret", secret)
            + &array("theirs", theirs)
            + &array("shared", shared)
            + &array("ours", public)
            + "    let result = exchange::agree(secret, theirs);
    assert(exchange::public_key(secret) == ours && old_x25519::base(secret) == ours);
    assert(exchange::agreed(result) && old_x25519::x25519(secret, theirs) == shared);\n"
            + &holds("exchange::shared_secret(result) == shared")
    });
    let refused = vectors(PINNED, "x25519-refused").into_iter();
    let refused = refused.map(|[secret, theirs]| {
        array("secret", secret)
            + &array("theirs", theirs)
            + "    assert(!exchange::agreed(exchange::agree(secret, theirs)));
    assert(!kem::agreed(kem::encapsulate(theirs, secret)));
    assert(!kem::agreed(kem::decapsulate(secret, theirs)));\n"
    });
    pass(&agreed.chain(refused).collect::<Vec<_>>());
}

#[test]
fn dhkem_has_the_pinned_keys() {
    let tests = vectors(PINNED, "dhkem").into_iter();
    let tests = tests.map(|[secret, randomness, recipient, ciphertext, key]| {
        array("secret", secret)
            + &array("randomness", randomness)
            + &array("recipient", recipient)
            + &array("sent", ciphertext)
            + &array("key", key)
            + "    let sender = kem::encapsulate(recipient, randomness);
    let receiver = kem::decapsulate(secret, sent);
    assert(kem::public_key(secret) == recipient && old_kem::pk(secret) == recipient);
    assert(kem::ciphertext(recipient, randomness) == sent);
    assert(old_kem::encaps(recipient, randomness) == sent);
    assert(kem::agreed(sender) && kem::agreed(receiver));\n"
            + &holds("kem::key(sender) == key")
            + &holds("kem::key(receiver) == key")
            + &holds("old_kem::key(recipient, randomness).k == key")
            + &holds("old_kem::decaps(secret, sent).k == key")
    });
    pass(&tests.collect::<Vec<_>>());
}

fn verifies(scheme: &str, old: &str, case: &Case) -> String {
    let not = if case.valid { "" } else { "!" };
    array("signer", case.key)
        + &buffer("text", case.message)
        + &buffer("signature", case.signature)
        + &format!(
            "    assert({not}{scheme}::verify(signer, text, {}));
    assert({not}{old}_verify(wire::from_array(signer), text, signature));\n",
            if scheme == "ecdsa" {
                "signature"
            } else {
                "wire::fixed(signature)"
            }
        )
}

fn signatures(name: &str, text: &str) -> Vec<String> {
    let found = vectors(text, &format!("{name}_verify")).into_iter();
    let expressible = found.filter(|[key, _, signature, _]| {
        size(key) == if name == "ecdsa" { 33 } else { 32 }
            && (name == "ecdsa" || size(signature) == 64)
    });
    let tests = expressible.map(|[key, message, signature, valid]| {
        let valid = valid == "1";
        let case = Case {
            key,
            message,
            signature,
            valid,
        };
        verifies(name, &format!("old_{name}::{name}"), &case)
    });
    let tests: Vec<_> = tests.collect();
    assert!(tests.len() >= 10, "{name}: {}", tests.len());
    tests
}

#[test]
fn ed25519_has_the_pinned_keys_and_signatures() {
    let keys = vectors(ED25519, "ed25519_key").into_iter();
    let mut tests: Vec<_> = keys
        .map(|[secret, public]| {
            array("secret", secret)
                + &array("signer", public)
                + "    assert(ed25519::public_key(secret) == signer);
    assert(old_ed25519::ed25519_public_key(wire::from_array(secret)).b == signer);\n"
        })
        .collect();
    let signed = vectors(ED25519, "ed25519_sign").into_iter();
    tests.extend(signed.map(|[secret, message, signature]| {
        array("secret", secret)
            + &buffer("text", message)
            + &array("signature", signature)
            + "    assert(ed25519::sign(secret, text) == signature);
    assert(old_ed25519::ed25519_sign(wire::from_array(secret), text).b == signature);\n"
    }));
    tests.extend(signatures("ed25519", ED25519));
    all_pass_on_the_vm_and_some_on_both(&tests, 12);
}

#[test]
fn bip340_has_the_pinned_keys_and_signatures() {
    let signs = |[secret, message, aux, signature]: [&str; 4]| {
        array("secret", secret)
            + &buffer("text", message)
            + &array("aux", aux)
            + &array("signature", signature)
            + "    assert(bip340::sign(secret, text, aux) == Option::Some(signature));
    let old = old_bip340::bip340_sign(wire::from_array(secret), text, wire::from_array(aux));
    assert(old.ok && old.b == signature);\n"
    };
    let has_key = |secret: &str, public: &str| {
        array("secret", secret)
            + &array("signer", public)
            + "    assert(bip340::public_key(secret) == Option::Some(signer));
    assert(old_bip340::bip340_key(wire::from_array(secret)).b == signer);\n"
    };
    let mut tests = signatures("bip340", SECP256K1);
    let keys = vectors(SECP256K1, "bip340_key").into_iter();
    tests.extend(keys.map(|[secret, public]| has_key(secret, public)));
    let signed = vectors(SECP256K1, "bip340_sign").into_iter();
    tests.extend(signed.map(signs));
    let mut official = 0;
    for row in BIP_340.lines().skip(1) {
        let row: Vec<_> = row.split(',').collect();
        let [secret, public, aux, message, signature, result] = row[1..7] else {
            panic!("{row:?}");
        };
        if !secret.is_empty() {
            tests.push(has_key(secret, public));
            tests.push(signs([secret, message, aux, signature]));
        }
        let case = Case {
            key: public,
            message,
            signature,
            valid: result == "TRUE",
        };
        tests.push(verifies("bip340", "old_bip340::bip340", &case));
        official += 1;
    }
    assert_eq!(official, 19);
    all_pass_on_the_vm_and_some_on_both(&tests, 12);
}

#[test]
fn ecdsa_has_the_pinned_keys_and_signatures() {
    let keys = vectors(SECP256K1, "ecdsa_key").into_iter();
    let mut tests: Vec<_> = keys
        .map(|[secret, public]| {
            array("secret", secret)
                + &array("signer", public)
                + "    let old = old_ecdsa::ecdsa_public_key(wire::from_array(secret));
    assert(ecdsa::public_key(secret) == Option::Some(signer));
    assert(old.ok && wire::from_array(old.e.b)[0..old.e.len] == wire::from_array(signer));\n"
        })
        .collect();
    let signed = vectors(SECP256K1, "ecdsa_sign").into_iter();
    tests.extend(signed.map(|[secret, message, signature]| {
        array("secret", secret)
            + &buffer("text", message)
            + &buffer("signature", signature)
            + "    let ours = match ecdsa::sign(secret, text) {
        Option::Some(found) => ecdsa::der(found) == signature,
        Option::None => false
    };
    assert(ours);
    assert(old_ecdsa::ecdsa_der_eq(old_ecdsa::ecdsa_sign(wire::from_array(secret), text), signature));\n"
    }));
    tests.extend(signatures("ecdsa", SECP256K1));
    all_pass_on_the_vm_and_some_on_both(&tests, 12);
}

#[test]
fn m25_a_delivered_ecdsa_signature_has_one_encoding_and_never_traps() {
    let program = program(
        "import \"std/crypto/signature/ecdsa_secp256k1.mb\" as ecdsa;
const KEY: [u8; 32] = [1; 32];
fn accepts(signature: Option<ecdsa::Signature>) -> bool {
    return match ecdsa::public_key(KEY) {
        Option::Some(signer) => match signature {
            Option::Some(found) => ecdsa::verify(signer, b\"m\", ecdsa::der(found)),
            Option::None => false
        },
        Option::None => false
    };
}
protocol Signed {
    role A { let signature = ecdsa::sign(KEY, b\"m\"); }
    role B {}
    step send {
        reveal A -> B: signature;
        B { let valid = accepts(signature); }
        B -> A: valid;
    }
    verify A { assert valid || !valid; }
}",
    );
    let honest = on_both(&program, &[]);
    assert_eq!(honest.sent(1), [1]);
    let sent = honest.sent(0);
    assert_eq!((sent.len(), &sent[..5]), (76, &[0, 0, 0, 1, 0x30][..]));
    let changed = |at: usize, byte: u8| {
        let mut bytes = sent.to_vec();
        bytes[at] = byte;
        bytes
    };
    for refused in [
        changed(5, 71),
        changed(5, 255),
        changed(5, sent[5] - 1),
        changed(75, 1),
        sent[..75].to_vec(),
        [sent, &[0]].concat(),
    ] {
        let run = on_both(&program, &[(0, &refused)]);
        assert_eq!(blocked_or_rejected(&run, 1).kind, AssertKind::Decode(0));
    }
    let zeros = [&[0, 0, 0, 1][..], &[0; 72]].concat();
    for wrong in [
        changed(4, 0),
        changed(20, !sent[20]),
        changed(5, 70),
        zeros,
        vec![0; 4],
    ] {
        assert_eq!(on_both(&program, &[(0, &wrong)]).sent(1), [0], "{wrong:?}");
    }
}

#[test]
fn ed25519_judges_each_wycheproof_signature_of_64_bytes() {
    let cases = wycheproof(WYCHEPROOF_ED25519, "pk");
    let cases: Vec<_> = (cases.iter())
        .filter(|case| size(case.signature) == 64)
        .collect();
    assert_eq!(cases.len(), 198);
    let tests = (cases.iter()).map(|case| verifies("ed25519", "old_ed25519::ed25519", case));
    all_pass_on_the_vm_and_some_on_both(&tests.collect::<Vec<_>>(), 40);
}

#[test]
fn ecdsa_judges_each_wycheproof_signature() {
    let cases = wycheproof(WYCHEPROOF_ECDSA, "uncompressed");
    assert_eq!(cases.len(), 476);
    let tests = cases.iter().map(|case| {
        let y_is_odd = u8::from_str_radix(&case.key[128..], 16).unwrap() & 1;
        let key = format!("{:02x}{}", 2 + y_is_odd, &case.key[2..66]);
        verifies("ecdsa", "old_ecdsa::ecdsa", &Case { key: &key, ..*case })
    });
    all_pass_on_the_vm_and_some_on_both(&tests.collect::<Vec<_>>(), 60);
}

#[test]
fn ed25519_has_the_signatures_of_rfc_8032() {
    let names = ["secret_key", "public_key", "message", "signature"];
    let found = records(RFC_8032, names).into_iter();
    let tests = found.map(|[secret, key, message, signature]| {
        let case = Case {
            key,
            message,
            signature,
            valid: true,
        };
        verifies("ed25519", "old_ed25519::ed25519", &case)
            + &array("secret", secret)
            + "    assert(ed25519::public_key(secret) == signer);
    assert(ed25519::sign(secret, text) == wire::fixed(signature));\n"
    });
    let tests: Vec<_> = tests.collect();
    assert_eq!(tests.len(), 5);
    pass(&tests);
}

fn findings(function: &str) -> Vec<&'static str> {
    let program = program(&format!("{HEAD}{function}"));
    let mut found: Vec<_> = (secrecy::check(&program.checked().program).iter())
        .map(|d| d.code)
        .collect();
    found.dedup();
    found
}

#[test]
fn e10_a_secret_input_reaches_no_sink() {
    for function in [
        "fn f(m: secret bytes) -> [u8; 32] { return hash::sha256(m); }",
        "fn f(m: secret bytes) -> [u8; 64] { return hash::sha512(m); }",
        "fn f(m: secret bytes) -> [u8; 32] { return hash::sha3_256(m); }",
        "fn f(m: secret bytes) -> [u8; 32] { return hash::keccak_256(m); }",
        "fn f(k: secret [u8; 70], m: secret bytes) -> [u8; 32] { return mac::tag(k, m); }",
        "fn f(k: secret [u8; 32], m: secret bytes, t: secret [u8; 32]) -> public bool { return mac::verify(k, m, t); }",
        "fn f(s: secret bytes, i: secret bytes, n: secret bytes) -> [u8; 40] { return kdf::derive(s, i, n); }",
        "fn f(k: secret [u8; 32], n: secret bytes) -> [u8; 40] { return kdf::expand(k, n); }",
        "fn f(k: secret [u8; 32], n: secret [u8; 12], a: secret bytes, m: secret bytes) -> bytes { return aead::seal(k, n, a, m); }",
        "fn f(k: secret [u8; 32], n: secret [u8; 12], a: secret bytes, m: secret bytes) -> bytes { return aead::open(k, n, a, m); }",
        "fn f(k: secret [u8; 32], n: secret [u8; 12], a: secret bytes, m: secret bytes) -> public bool { return aead::can_open(k, n, a, m); }",
        "fn f(k: secret [u8; 32], n: secret [u8; 12], a: secret bytes, m: secret bytes) -> [u8; 8] {
    let r: aead::Opened<8> = aead::open_array(k, n, a, m);
    if !aead::opened(r) { return [0; 8]; }
    return aead::message(r);
}",
        "fn f(k: secret [u8; 32], p: secret [u8; 32]) -> [u8; 32] {
    let r = exchange::agree(k, p);
    if !exchange::agreed(r) { return exchange::public_key(k); }
    return exchange::shared_secret(r);
}",
        "fn f(k: secret [u8; 32], p: secret [u8; 32]) -> [u8; 32] {
    let r = kem::encapsulate(p, k);
    if !kem::agreed(r) { return kem::ciphertext(p, k); }
    return kem::key(r);
}",
        "fn f(k: secret [u8; 32], c: secret [u8; 32]) -> [u8; 32] {
    let r = kem::decapsulate(k, c);
    if !kem::agreed(r) { return kem::public_key(k); }
    return kem::key(r);
}",
        "fn f(k: secret [u8; 32], m: secret bytes) -> [u8; 64] { return ed25519::sign(k, m); }",
        "fn f(k: secret [u8; 32]) -> [u8; 32] { return ed25519::public_key(k); }",
        "fn f(k: secret [u8; 32]) -> public Option<[u8; 32]> { return bip340::public_key(k); }",
        "fn f(k: secret [u8; 32], m: bytes, a: secret [u8; 32]) -> Option<[u8; 64]> { return bip340::sign(k, m, a); }",
        "fn f(k: secret [u8; 32]) -> Option<[u8; 33]> { return ecdsa::public_key(k); }",
        "fn f(k: secret [u8; 32], m: bytes) -> public Option<ecdsa::Signature> { return ecdsa::sign(k, m); }",
    ] {
        assert_eq!(findings(function), [""; 0], "{function}");
    }
}

#[test]
fn e10_a_result_that_depends_on_a_key_is_secret() {
    for function in [
        "fn f(k: [u8; 32], m: bytes) -> public [u8; 32] { return mac::tag(k, m); }",
        "fn f(s: bytes, i: bytes) -> public [u8; 32] { return kdf::extract(s, i); }",
        "fn f(k: [u8; 32]) -> public [u8; 32] { return kdf::expand(k, b\"\"); }",
        "fn f(s: bytes, i: bytes) -> public [u8; 32] { return kdf::derive(s, i, b\"\"); }",
        "fn f(k: [u8; 32], m: bytes) -> public bytes { return aead::seal(k, [0; 12], b\"\", m); }",
        "fn f(k: [u8; 32], m: bytes) -> public bytes { return aead::open(k, [0; 12], b\"\", m); }",
        "fn f(r: aead::Opened<4>) -> public [u8; 4] { return aead::message(r); }",
        "fn f(r: exchange::Agreement) -> public [u8; 32] { return exchange::shared_secret(r); }",
        "fn f(r: kem::Agreement) -> public [u8; 32] { return kem::key(r); }",
        "fn f(k: secret [u8; 32]) -> public [u8; 32] { return exchange::public_key(k); }",
        "fn f(k: secret [u8; 32]) -> public [u8; 32] { return kem::public_key(k); }",
        "fn f(k: secret [u8; 32]) -> public [u8; 32] { return kem::ciphertext([9; 32], k); }",
        "fn f(k: secret [u8; 32]) -> public [u8; 32] { return ed25519::public_key(k); }",
        "fn f(k: secret [u8; 32]) -> public [u8; 64] { return ed25519::sign(k, b\"\"); }",
        "fn f(k: secret [u8; 32]) -> public Option<[u8; 64]> { return bip340::sign(k, b\"\", [0; 32]); }",
        "fn f(k: secret [u8; 32]) -> public Option<[u8; 33]> { return ecdsa::public_key(k); }",
        "fn f(m: secret bytes) -> public [u8; 32] { return hash::sha256(m); }",
    ] {
        assert_eq!(findings(function), [codes::SECRET_TO_PUBLIC], "{function}");
    }
}

#[test]
fn e10_a_secret_that_would_be_branched_on_is_refused() {
    for function in [
        "fn f(p: secret [u8; 32], m: bytes, s: [u8; 64]) -> bool { return ed25519::verify(p, m, s); }",
        "fn f(p: [u8; 32], m: bytes, s: secret [u8; 64]) -> bool { return ed25519::verify(p, m, s); }",
        "fn f(p: [u8; 32], m: secret bytes, s: [u8; 64]) -> bool { return ed25519::verify(p, m, s); }",
        "fn f(p: secret [u8; 32], m: bytes, s: [u8; 64]) -> bool { return bip340::verify(p, m, s); }",
        "fn f(p: [u8; 32], m: bytes, s: secret [u8; 64]) -> bool { return bip340::verify(p, m, s); }",
        "fn f(p: [u8; 32], m: secret bytes, s: [u8; 64]) -> bool { return bip340::verify(p, m, s); }",
        "fn f(p: secret [u8; 33], m: bytes, s: bytes) -> bool { return ecdsa::verify(p, m, s); }",
        "fn f(p: [u8; 33], m: bytes, s: secret bytes) -> bool { return ecdsa::verify(p, m, s); }",
        "fn f(p: [u8; 33], m: secret bytes, s: bytes) -> bool { return ecdsa::verify(p, m, s); }",
        "fn f(k: [u8; 32], m: secret bytes) -> Option<[u8; 64]> { return bip340::sign(k, m, [0; 32]); }",
        "fn f(k: [u8; 32], m: secret bytes) -> Option<ecdsa::Signature> { return ecdsa::sign(k, m); }",
    ] {
        assert_eq!(findings(function), [codes::SECRET_IN_CALLEE], "{function}");
    }
}

#[test]
fn a_size_that_a_standard_does_not_allow_is_a_compile_error() {
    let cases: [(&str, &[&str]); 13] = [
        ("let r = mac::tag::<0>([], b\"\");", &["L0215"]),
        ("let r = mac::tag::<1>([1; 1], b\"\");", &[]),
        ("let r = kdf::expand::<0>([1; 32], b\"\");", &["L0215"]),
        ("let r = kdf::expand::<1>([1; 32], b\"\");", &[]),
        ("let r = kdf::expand::<8160>([1; 32], b\"\");", &[]),
        ("let r = kdf::expand::<8161>([1; 32], b\"\");", &["L0215"]),
        (
            "let r = kdf::derive::<8161>(b\"\", b\"\", b\"\");",
            &["L0215"],
        ),
        (
            "let r = aead::seal([1; 31], [1; 12], b\"\", b\"\");",
            &["L0204", "L0204"],
        ),
        (
            "let r = aead::seal([1; 32], [1; 11], b\"\", b\"\");",
            &["L0204", "L0204"],
        ),
        (
            "let r = aead::Opened { ok: true, message: [1; 4] };",
            &["L0445"],
        ),
        (
            "let r = exchange::Agreement { ok: true, key: [1; 32] };",
            &["L0445"],
        ),
        (
            "let r = kem::Agreement { ok: true, key: [1; 32] };",
            &["L0445"],
        ),
        ("let r = ecdsa::Signature { padded: [0; 72] };", &["L0445"]),
    ];
    for (call, codes) in cases {
        let loaded = load(&format!("{HEAD}fn f() {{ {call} }}"));
        let refused = loaded.map_or_else(|r| r.diagnostics, |_| Vec::new());
        let found: Vec<_> = refused.iter().map(|d| d.code).collect();
        assert_eq!(found, codes, "{call}");
    }
}
