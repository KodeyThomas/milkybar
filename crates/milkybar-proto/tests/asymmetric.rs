mod common;

use common::expected::Expected;
use common::session::{Run, Script, blocked_or_rejected, load, program, replayed, text};
use milkybar_core::parser::parse_str;
use milkybar_lang::codes;
use milkybar_proto::drive::Abort;
use milkybar_proto::manifest::{direct_to_json, to_json};
use milkybar_proto::{AssertKind, DRAW_LEN, artifact, generate};
use milkybar_vm::Profile;

/// `K.expand(prk, info)` of Y7 for the infos `"sig"`, `"kem"` and `"coins"`.
const SIG_SK: &str = "91b626dc4f92e0136faec1928b703a7a5d204b85458b219c3fef5fa81ba95bbd";
const KEM_SK: &str = "970d96afa3949905c2c3999a1ff61b38ad6aaec0a950eb72eeb21adbd3994012";
const COINS: &str = "d1ffed3bb85a45d2f5f25892e96f2e2b7dc170cab9778436dd8a1da234ebe606";

const RISTRETTO255: &str = "group G = Ristretto255;";
const SECP256K1: &str = "group G = Secp256k1 encoding sec1_compressed hash sha256;";

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

fn drawing(source: &str, script: Script, draws: &[&str]) -> Run {
    let slots = draws.iter().flat_map(|draw| {
        let mut slot = unhex(draw);
        slot.resize(DRAW_LEN, 0);
        slot
    });
    replayed(&program(source), script, &slots.collect::<Vec<_>>())
}

#[test]
fn c141_both_schemes_sign_the_message_of_the_specification() {
    let source = |scheme: &str| {
        format!(
            "protocol P {{
                sig S = {scheme};
                role A {{ secret sk = random(S.Sk); public vk = S.pk(sk); }}
                role B {{ knows A.vk; }}
                step s {{
                    A {{ let t = S.sign(sk, \"dh\", b\"abc\"); }}
                    A -> B: t;
                    B {{
                        let ok = S.verify(vk, \"dh\", b\"abc\", t);
                        let bytes = S.verify(vk, b\"dh\", b\"abc\", t);
                        let joined = S.verify(vk, \"dhabc\", t);
                    }}
                    B -> A: ok; B -> A: bytes; B -> A: joined;
                }}
                verify B {{ assert ok; assert !bytes; }}
            }}"
        )
    };
    for (scheme, pk, sig) in [
        (
            "ed25519",
            "a496af007e2882774eafe407e5e662e85724e63e621dd0fc5526dc158cda931e",
            "9871c53fcf42d37f926b50f2d1bc8d42e62b889f34159574eae827a63ee346bce92fdfdc94f7d797b49ce52b418ddd7133d2b8edab413ffea2cba70e8b42450b",
        ),
        (
            "bip340",
            "d18a60bca94237f2760ca4cae7836629e45468d21ebe0e2ac2e641779a397fe4",
            "ca1bca61c2822ec998d84ede0ce9c7ffc947341fe222d1964ef26ad65c67af3094528c4a3bcc079f9324438e55b6b087dfe20742d4a000143707a33c4b2aef66",
        ),
    ] {
        let source = source(scheme);
        let run = drawing(&source, &[], &[SIG_SK]);
        assert_eq!(hex(run.sent(0)), pk, "{scheme}");
        assert_eq!(hex(run.sent(1)), sig, "{scheme}");
        let results = [2, 3, 4].map(|message| run.sent(message).to_vec());
        assert_eq!(results, [[1], [0], [0]], "{scheme}");
        assert_eq!(run.session().accepted, [false, true]);

        for script in [(0, 0), (0, 31), (1, 0), (1, 63)] {
            let (message, byte) = script;
            let mut changed = run.sent(message).to_vec();
            changed[byte] ^= 1;
            let forged = drawing(&source, &[(message, &changed)], &[SIG_SK]);
            assert_eq!(forged.sent(2), [0], "{scheme}: {script:?}");
            assert_eq!(forged.session().aborted[0], None, "{scheme}: {script:?}");
        }
    }
}

const EXCHANGE: &str = "protocol P {
    kem Q = dhkem_x25519_hkdf_sha256;
    role Server { secret sk = random(Q.Sk); public pk = Q.pk(sk); }
    role Client { knows Server.pk; secret r = random(Q.Coins); }
    step hello { Client { let c = Q.encaps(pk, r); secret k = Q.key(pk, r); } Client -> Server: c; }
    step open { Server { let opened = Q.decaps(sk, c); } reveal Server -> Client: opened; }
    step show { reveal Client -> Server: k; }
    verify Server { assert opened == k; }
}";

fn exchange(script: Script) -> Run {
    drawing(EXCHANGE, script, &[KEM_SK, COINS])
}

#[test]
fn c142_both_ends_derive_the_key_of_the_specification() {
    let run = exchange(&[]);
    let sent = [1, 2, 3].map(|message| hex(run.sent(message)));
    let key = "460712b327cc85d663f5a097a8c80d54d0474a7e381760c51741ccb027cf970c";
    let ct = "dd4a5157d571aa71c239145eb063329a7f22a2d1c9eb91e60bb3127fbf9b4541";
    assert_eq!(sent, [ct, key, key]);
    assert!(run.session().accepted[0]);

    let mut other = unhex(ct);
    other[0] ^= 1;
    let changed = exchange(&[(1, &other)]);
    assert_ne!(hex(changed.sent(2)), key);
    let at = blocked_or_rejected(&changed, 0);
    assert_eq!(text(EXCHANGE, at.span), "assert opened == k");
}

#[test]
fn c142_a_zero_ciphertext_or_key_rejects_the_entry_at_the_operation() {
    let zero = [0u8; 32];
    for (message, role, site, unsent) in [(1, 0, "Q.decaps(sk, c)", 2), (0, 1, "Q.key(pk, r)", 1)] {
        let run = exchange(&[(message, &zero)]);
        let at = blocked_or_rejected(&run, role);
        assert_eq!(at.kind, AssertKind::Decrypt);
        assert_eq!(text(EXCHANGE, at.span), site);
        let session = run.session();
        assert_eq!(session.sent[unsent], None);
        assert!(!session.accepted[role]);
        let other = &session.aborted[1 - role];
        assert!(matches!(other, Some(Abort::Blocked(_))), "{other:?}");
    }
}

#[test]
fn y9_every_item_is_signed_as_it_is_framed() {
    let source = "protocol P {
        GROUP
        sig S = SCHEME; sig T = SCHEME;
        role A { secret sk = random(S.Sk); public vk = S.pk(sk); secret x = random(Scalar);
                 public X = x * G; }
        role B { knows A.vk; knows A.X; }
        step s {
            A { let t = S.sign(sk, \"\", X, 7, vk, b\"a\" ++ b\"b\"); }
            A -> B: t;
        }
        verify B { assert S.verify(vk, \"\", X, 7, vk, b\"ab\", t); assert !S.verify(vk, \"\", X, 7, vk, \"ab\", t); }
        verify A { assert S.verify(vk, \"\", x * G, 6 + 1, S.pk(sk), b\"ab\", t); }
    }";
    for group in [RISTRETTO255, SECP256K1] {
        for scheme in ["ed25519", "bip340"] {
            let source = source.replace("GROUP", group).replace("SCHEME", scheme);
            let run = drawing(&source, &[], &[SIG_SK, COINS]);
            assert_eq!(run.session().accepted, [true, true], "{source}");
            let identity = source.replace("\"\", X, 7", "\"\", X - X, 7");
            let run = drawing(&identity, &[], &[SIG_SK, COINS]);
            if group == RISTRETTO255 {
                assert!(run.session().aborted[0].is_some());
                continue;
            }
            let at = blocked_or_rejected(&run, 0);
            assert_eq!(at.kind, AssertKind::Encode(None));
            assert_eq!(text(&identity, at.span), "X - X");
        }
    }
}

#[test]
fn y12_a_counter_signed_as_bytes_needs_no_group() {
    let source = "protocol P {
        sig S = ed25519;
        role A { state secret sk: S.Sk = random(S.Sk); state public n: Counter = 0; }
        role B {}
        step s {
            A { set n = n + 1; let t = S.sign(sk, be_bytes(n)); let vk = S.pk(sk); }
            A -> B: n; A -> B: t; A -> B: vk;
        }
        verify B { assert S.verify(vk, be_bytes(n), t); }
    }";
    let run = drawing(source, &[], &[SIG_SK]);
    assert!(run.session().accepted[1]);
    assert_eq!(run.sent(0), [0, 0, 0, 0, 0, 0, 0, 1]);
    let skipped = drawing(source, &[(0, &[0, 0, 0, 0, 0, 0, 0, 2])], &[SIG_SK]);
    assert!(!skipped.session().accepted[1]);
}

#[test]
fn y11_a_scheme_without_an_implementation_is_planned_and_not_lowered() {
    for (line, body) in [
        ("sig S = ecdsa_secp256k1;", ""),
        (
            "sig S = ecdsa_secp256k1;",
            "secret sk = random(S.Sk); let t = S.sign(sk, \"m\"); let ok = S.verify(S.pk(sk), \"m\", t);",
        ),
        ("kem Q = ml_kem_512;", ""),
        (
            "kem Q = ml_kem_768;",
            "secret sk = random(Q.Sk); let pk = Q.pk(sk);",
        ),
        (
            "kem Q = ml_kem_1024;",
            "secret sk = random(Q.Sk); secret r = random(Q.Coins); let k = Q.key(Q.pk(sk), r);",
        ),
    ] {
        let source = format!(
            "protocol P {{ {line} role A {{ {body} let on = true; }} role B {{}} step s {{ A -> B: on; }} }}"
        );
        let program = program(&source);
        assert!(program.plan().is_some());
        let errors = program.direct().unwrap_err();
        let sites: Vec<_> = (errors.iter())
            .map(|d| (d.code, text(&source, d.span)))
            .collect();
        let scheme = &line[line.find('=').unwrap() + 2..line.len() - 1];
        assert_eq!(sites, [("M1001", scheme)], "{source}");
    }
}

#[test]
fn y5_a_protocol_signs_only_the_points_of_its_own_group() {
    let signed = |line: &str| {
        let source = format!(
            "import \"std/groups/ristretto255.mb\" as g;
            protocol P {{
                {line}
                sig S = ed25519;
                role A {{
                    secret sk = random(S.Sk);
                    let p = g::Point::generator();
                    let t = S.sign(sk, p);
                }}
                role B {{}}
                step s {{ A -> B: t; }}
            }}"
        );
        let refused = load(&source).err().map_or_else(Vec::new, |r| r.diagnostics);
        refused.iter().map(|d| d.code).collect::<Vec<_>>()
    };
    assert_eq!(signed(RISTRETTO255), [""; 0]);
    assert_eq!(signed(""), [codes::PRIMITIVE_OPERAND]);
}

#[test]
fn the_manifest_records_the_primitives_and_the_longest_input() {
    let source = "protocol P {
        group G = Ristretto255;
        sig S = ed25519;
        kem Q = dhkem_x25519_hkdf_sha256;
        role A { secret sk = random(S.Sk); public vk = S.pk(sk); public X = 2 * G; }
        role B { knows A.vk; }
        step s { A { let t = S.sign(sk, \"label\", X, vk); } A -> B: t; }
    }";
    let profile = Profile::default_profile();
    let generated = generate(&parse_str(source).unwrap()).unwrap();
    let old = artifact::lower(&generated, &profile).unwrap();
    let old = to_json(&generated, &old, &profile, "p.mb", source);
    let program = program(source);
    let direct = program.direct().unwrap().unwrap();
    let new = direct_to_json(&direct, &direct.lower(&profile).unwrap(), &profile).unwrap();
    let part = |json: &str, from: &str, to: &str| {
        let (_, rest) = json.split_once(from).unwrap();
        rest.split_once(to).unwrap().0.to_string()
    };
    let expected = Expected::read("manifests", "asymmetric");
    for (name, from, to) in [
        ("primitives", "\"primitives\": [", "]"),
        ("capacity", "\"bytes_capacity_words\": ", ","),
    ] {
        assert_eq!(part(&new, from, to), part(&old, from, to));
        expected.same(name, &part(&old, from, to), &part(&new, from, to));
    }
    expected.finish();
    assert!(part(&new, "\"primitives\": [", "]").contains("std/mbs_ed25519.mb"));
}
