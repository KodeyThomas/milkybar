mod common;

use common::session::{Run, Script, blocked_or_rejected, on_both, program, replayed, text};
use milkybar_core::attack::{AttackOptions, Schemes, Verdict, attack};
use milkybar_core::drbg::Sha256CtrDrbg;
use milkybar_proto::manifest::{direct_to_json, to_json};
use milkybar_proto::schemes::LangSchemes;
use milkybar_proto::{AssertKind, artifact, generate};
use milkybar_vm::Profile;

const CHANNEL: &str = r#"protocol Channel { LINES
    mac M = hmac_sha256;
    kdf K = hkdf_sha256;
    aead E = chacha20_poly1305;

    role A {}
    role B {}

    step derive {
        A {
            let prk = K.extract("salt", b"input key");
            let key: E.Key = K.expand(prk, "enc");
            let nonce_value: E.Nonce = K.expand(prk, "nonce");
            let mac_key: M.Key = K.expand(prk, "mac");
            let ct = E.enc(key, nonce_value, "data", b"0123456789abcdef0123456789abcdef");
            let tag = M.mac(mac_key, nonce_value, ct);
            let plain: Bytes<32> = E.dec(key, nonce_value, "data", ct);
        }
        A -> B: prk; A -> B: key; A -> B: nonce_value; A -> B: mac_key;
        A -> B: ct; A -> B: tag; A -> B: plain;
    }
    verify B { assert tag == M.mac(mac_key, nonce_value, ct); }
}"#;

const VALUES: [&str; 6] = [
    "69dab5b25d988b2769f9c3e6b64f6576137c74da491d3d8ae524f071fb266edf",
    "1168a57f49e04ba7d9ff6eff379a470a493d77273e54b48c00ec7b84022b7139",
    "91d9184e67b6fbb0d67fff04",
    "c688ea79c83c1d81bae24b195c3d40233fb912e9b2349dfcac422c72050019a7",
    "6982ff60a5fe667e36dfbd06c57ca72b0877dca15193f63849cdcb37a6352c70f8d5fcc368bb495e743a46dbb415b264ca",
    "ae0f48437697bf4556b41bda357c824db18ebea94964f3c2e6cb6562fa9d6504",
];

const GROUPS: [&str; 3] = [
    "",
    "group G = Ristretto255;",
    "group G = Secp256k1 encoding sec1_compressed hash sha256;",
];

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

const RECORD: [u8; 512] = {
    let mut record = [0; 512];
    let mut i = 0;
    while i < record.len() {
        record[i] = (i % 251) as u8 ^ 0x3c;
        i += 1;
    }
    record
};

fn drawn(source: &str, script: Script) -> Run {
    replayed(&program(source), script, &RECORD)
}

fn decryption<'s>(source: &'s str, run: &Run, role: usize) -> &'s str {
    let site = blocked_or_rejected(run, role);
    assert_eq!(site.kind, AssertKind::Decrypt, "{source}");
    text(source, site.span)
}

#[test]
fn c137_the_channel_has_the_values_of_the_specification() {
    for lines in GROUPS {
        let run = on_both(&program(&CHANNEL.replace("LINES", lines)), &[]);
        for (message, expected) in VALUES.into_iter().enumerate() {
            assert_eq!(hex(run.sent(message)), expected, "{lines}");
        }
        assert_eq!(run.sent(6), b"0123456789abcdef0123456789abcdef");
        assert_eq!(run.session().accepted, [false, true]);
    }
}

#[test]
fn c138_an_expansion_takes_the_length_of_its_type() {
    let source = r#"protocol P { kdf K = hkdf_sha256; aead E = chacha20_poly1305;
        role A { let prk = K.extract(b"\x00", b"input"); let n: E.Nonce = K.expand(prk, "x");
            let k: E.Key = K.expand(prk, "x"); let b: Bytes<32> = K.expand(prk, "x");
            let other: Bytes<32> = K.expand(prk, b"x"); }
        role B {}
        step s { A -> B: n; A -> B: k; A -> B: b; A -> B: other; } }"#;
    let run = on_both(&program(source), &[]);
    let schemes = LangSchemes::new().unwrap();
    let prk = schemes.hmac(b"\0", &[&[3, 5, 0, 0, 0][..], b"input"].concat());
    let info = [&[5, 1, 0, 0, 0][..], b"x"].concat();
    let expected = schemes.hkdf_expand(&prk.unwrap(), &info, 32).unwrap();
    assert_eq!(run.sent(0), &expected[..12]);
    assert_eq!((run.sent(1), run.sent(2)), (&expected[..], &expected[..]));
    assert_ne!(run.sent(3), &expected[..]);
}

const SHARED: &str = r#"protocol Shared { LINES
    aead E = chacha20_poly1305;
    psk k: E.Key shared Client, Server;
    role Client { public id = random(Bytes<32>); }
    role Server { let hello = true; }
    step send {
        Client {
            secret m = random(Bytes<32>);
            nonce n = random(E.Nonce);
            let c = E.enc(k, n, "ad", m);
        }
        Client -> Server: n;
        Client -> Server: c;
    }
    step open {
        Server { let first = true; let p: Bytes<32> = E.dec(k, n, "ad", c); let last = first; }
        reveal Server -> Client: p;
        Server -> Client: last;
    }
    verify Client { assert last; }
}"#;

#[test]
fn c136_the_receiver_decrypts_under_a_key_that_no_channel_carries() {
    for lines in GROUPS {
        let source = SHARED.replace("LINES", lines);
        let program = program(&source);
        let direct = program.direct().unwrap().unwrap();
        let wires: Vec<_> = (direct.messages.iter())
            .filter(|m| m.channel != milkybar_proto::Channel::Known)
            .map(|m| m.var.as_str())
            .collect();
        assert_eq!(wires, ["n", "c", "p", "last"]);
        assert_eq!(direct.draws[0].var, "k");

        let run = replayed(&program, &[], &RECORD);
        let (key, m, nonce) = (&RECORD[..32], &RECORD[128..160], &RECORD[192..204]);
        assert_eq!((run.sent(0), run.sent(1), run.sent(3)), (key, nonce, m));
        let sealed = LangSchemes::new().unwrap().seal(
            key,
            nonce,
            &[5, 2, 0, 0, 0, b'a', b'd'],
            &[&[3][..], m].concat(),
        );
        assert_eq!(run.sent(2), sealed.unwrap());
        assert_eq!(run.session().accepted, [true, false]);
    }
}

#[test]
fn c140_a_failed_decryption_ends_the_role_at_its_site() {
    let source = CHANNEL
        .replace("LINES", "")
        .replace("\"data\", ct)", "\"date\", ct)");
    let run = on_both(&program(&source), &[]);
    let site = "E.dec(key, nonce_value, \"date\", ct)";
    assert_eq!(decryption(&source, &run, 0), site);
    assert_eq!(run.session().sent, [const { None::<Vec<u8>> }; 7]);
    assert!(!run.session().accepted.contains(&true));

    let source = SHARED.replace("LINES", GROUPS[1]);
    let honest = drawn(&source, &[]);
    let site = "E.dec(k, n, \"ad\", c)";
    for (message, at) in [(2, 0), (2, 20), (2, 32), (2, 48), (1, 11)] {
        let mut changed = honest.sent(message).to_vec();
        changed[at] ^= 0x10;
        let run = drawn(&source, &[(message, &changed)]);
        assert_eq!(decryption(&source, &run, 1), site);
        assert_eq!(run.session().sent[3..], [None, None]);
        assert_eq!(run.session().accepted, [false, false]);
    }

    for (sealed, opened) in [
        ("1", "Bytes<32>"),
        ("b\"0123456789abcdef0123456789abcdef\"", "Scalar"),
        ("b\"0123456789abcdef0123456789abcdef\"", "Point"),
        ("G", "Scalar"),
        ("1", "Point"),
    ] {
        let source = format!(
            "protocol P {{ {} aead E = chacha20_poly1305; psk k: E.Key shared A, B;
                role A {{ nonce n = random(E.Nonce); }} role B {{}}
                step s {{ A {{ let c = E.enc(k, n, b\"-\", {sealed}); }} A -> B: n; A -> B: c; }}
                step t {{ B {{ let p: {opened} = E.dec(k, n, b\"-\", c); let on = true; }}
                    B -> A: on; }} }}",
            GROUPS[1]
        );
        let run = drawn(&source, &[]);
        let site = decryption(&source, &run, 1);
        assert_eq!(site, "E.dec(k, n, b\"-\", c)", "{source}");
        assert_eq!(run.session().sent[3], None);
    }
}

#[test]
fn y8_every_kind_of_plaintext_comes_back() {
    let source = |lines: &str, values: &str| {
        format!(
            "protocol P {{ {lines} aead E = chacha20_poly1305; mac M = hmac_sha256;
                psk k: E.Key shared A, B; psk j: M.Key shared B, A;
                role A {{ {values} nonce n = random(E.Nonce); nonce o = random(E.Nonce);
                    let ad = b\"ad\"; }}
                role B {{}}
                step s {{ A {{ let c = E.enc(k, n, ad, x); let d = E.enc(k, o, n, j); }}
                    A -> B: n; A -> B: o; A -> B: c; A -> B: d; A -> B: ad; }}
                step t {{
                    B {{ let y: TYPE = E.dec(k, n, ad, c); let i: M.Key = E.dec(k, o, n, d);
                        assert i == j; let t = M.mac(i, y, ad, c); }}
                    B -> A: t; }}
                verify A {{ assert t == M.mac(j, x, ad, c); }} }}"
        )
    };
    for (lines, value, ty) in [
        (GROUPS[1], "secret x = random(Scalar);", "Scalar"),
        (
            GROUPS[1],
            "secret r = random(Scalar); let x = r * G;",
            "Point",
        ),
        (GROUPS[2], "secret x = random(Scalar);", "Scalar"),
        (
            GROUPS[2],
            "secret r = random(Scalar); let x = r * G;",
            "Point",
        ),
        (GROUPS[0], "secret x = random(Bytes<32>);", "Bytes<32>"),
        (GROUPS[0], "secret x = random(E.Nonce);", "E.Nonce"),
    ] {
        let source = source(lines, value).replace("TYPE", ty);
        let run = drawn(&source, &[]);
        assert_eq!(run.session().accepted, [true, false], "{source}");
    }
}

#[test]
fn an_operand_without_an_encoding_rejects_at_the_operand() {
    for call in [
        "M.mac(j, I)",
        "E.enc(k, n, \"ad\", I)",
        "E.enc(k, n, I, G)",
        "K.extract(\"salt\", G, I)",
    ] {
        let source = format!(
            "protocol P {{ {} aead E = chacha20_poly1305; mac M = hmac_sha256; kdf K = hkdf_sha256;
                psk k: E.Key shared A, B; psk j: M.Key shared A, B;
                role A {{ nonce n = random(E.Nonce); let I = G - G; }} role B {{}}
                step s {{ A {{ let v = {call}; }} }} }}",
            GROUPS[2]
        );
        let run = drawn(&source, &[]);
        let site = blocked_or_rejected(&run, 0);
        assert_eq!(site.kind, AssertKind::Encode(None), "{source}");
        assert_eq!(text(&source, site.span), "I", "{source}");
    }
}

#[test]
fn c132_a_declared_value_is_hashed_as_its_bytes() {
    let source = r#"protocol P { mac M = hmac_sha256; kdf K = hkdf_sha256;
        role A { let prk = K.extract("salt", b"a"); let k: M.Key = K.expand(prk, "x");
            let b: Bytes<32> = K.expand(prk, "x"); let h = hash("t", k); let g = hash("t", b); }
        role B {}
        step s { A -> B: h; A -> B: g; } }"#;
    let run = on_both(&program(source), &[]);
    assert_eq!(run.sent(0), run.sent(1));
}

#[test]
fn y12_a_counter_is_an_item_other_than_its_bytes() {
    let source = r#"protocol P { mac M = hmac_sha256; aead E = chacha20_poly1305;
        psk j: M.Key shared A, B; psk k: E.Key shared A, B;
        role A { state public count: Counter = 0; } role B {}
        step s { A { set count = count + 1; nonce n = random(E.Nonce); secret m = random(Bytes<32>);
                let t = M.mac(j, count); let u = M.mac(j, be_bytes(count));
                let c = E.enc(k, n, count, m); }
            A -> B: count; A -> B: t; A -> B: u; A -> B: n; A -> B: c;
            B { assert t == M.mac(j, count); let got: Bytes<32> = E.dec(k, n, count, c); } } }"#;
    let program = program(source);
    let run = on_both(&program, &[]);
    assert_ne!(run.sent(1), run.sent(2));
    assert!(run.session().aborted.iter().all(Option::is_none));
    let other = on_both(&program, &[(0, &[0, 0, 0, 0, 0, 0, 0, 2])]);
    assert!(other.session().aborted[1].is_some());
}

fn verdicts(source: &str) -> Vec<&'static str> {
    let input = program(source).plan().unwrap().engine_input.clone();
    let mut rng = Sha256CtrDrbg::new([0x5a; 32]);
    let report = attack(&input, &AttackOptions::default(), &mut rng).expect("a report");
    (report.results.iter())
        .map(|result| match result.verdict {
            Verdict::Holds(_) => "HOLDS",
            Verdict::Violated { .. } => "VIOLATED",
            Verdict::Unknown(_) => "UNKNOWN",
            Verdict::Unsupported(_) => "UNSUPPORTED",
            Verdict::Vacuous(_) => "VACUOUS",
        })
        .collect()
}

#[test]
fn c139_a_second_use_of_a_nonce_leaves_the_secrecy_unknown() {
    let source = |second: &str| {
        format!(
            "protocol P {{ group G = Ristretto255; aead E = chacha20_poly1305;
                psk k: E.Key shared A, B; role A {{}} role B {{}}
                step s {{ A {{ secret m = random(Bytes<32>); let a = random(Bytes<32>);
                    nonce n = random(E.Nonce); let c = E.enc(k, n, \"a\", a); {second} }}
                    A -> B: n; A -> B: a; A -> B: c; A -> B: d; }}
                threat {{ sessions A = 1, B = 1; network active; }}
                goal secrecy A.m; }}"
        )
    };
    let reused = source("let d = E.enc(k, n, \"a\", m);");
    let found = program(&reused);
    let [warning] = &found.plan().unwrap().warnings[..] else {
        panic!("{:?}", found.plan().unwrap().warnings);
    };
    assert_eq!(warning.code, "M0502");
    let second = reused.rfind("n, \"a\", m").unwrap();
    assert_eq!((warning.span.start, warning.span.end), (second, second + 1));
    assert_eq!(verdicts(&reused), ["UNKNOWN"]);

    let fresh = source("nonce o = random(E.Nonce); let d = E.enc(k, o, \"a\", m);")
        .replace("A -> B: d;", "A -> B: d; A -> B: o;");
    assert!(program(&fresh).plan().unwrap().warnings.is_empty());
    assert_eq!(verdicts(&fresh), ["HOLDS"]);
}

#[test]
fn a_decryption_inside_a_branch_rejects_only_when_it_runs() {
    let source = |on: &str| {
        format!(
            "protocol P {{ aead E = chacha20_poly1305; psk k: E.Key shared A, B;
                role A {{ nonce n = random(E.Nonce); let c = E.enc(k, n, \"a\", b\"0123456789abcdef0123456789abcdef\"); let on = {on}; }}
                role B {{}}
                step s {{ A -> B: n; A -> B: c; A -> B: on; }}
                step t {{ B {{ if on {{ let key: Bytes<32> = E.dec(k, n, \"b\", c); }} let ok = true; }}
                    B -> A: ok; }} }}"
        )
    };
    let run = drawn(&source("false"), &[]);
    assert_eq!(run.session().aborted, [None, None]);
    let source = source("true");
    let run = drawn(&source, &[]);
    assert_eq!(decryption(&source, &run, 1), "E.dec(k, n, \"b\", c)");
}

#[test]
fn the_manifest_records_the_declarations_as_the_generator_does() {
    let profile = Profile::default_profile();
    let source = SHARED.replace("LINES", GROUPS[1]);
    let generated = generate(&milkybar_core::parser::parse_str(&source).unwrap()).unwrap();
    let old = artifact::lower(&generated, &profile).unwrap();
    let old = to_json(&generated, &old, &profile, "main.mb", &source);
    let program = program(&source);
    let direct = program.direct().unwrap().unwrap();
    let new = direct_to_json(&direct, &direct.lower(&profile).unwrap(), &profile).unwrap();
    let recorded = |json: &str| {
        let start = json.find("\"primitives\"").unwrap();
        let end = json.find("\"schedule\"").unwrap();
        json[start..end].to_string()
    };
    assert_eq!(recorded(&new), recorded(&old));
}
