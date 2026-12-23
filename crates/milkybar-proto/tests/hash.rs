mod common;

use common::expected::Expected;
use common::session::{Run, blocked_or_rejected, on_both, program, replayed, text};
use milkybar_core::parser::parse_str;
use milkybar_lang::{codes, module};
use milkybar_proto::manifest::{direct_to_json, to_json};
use milkybar_proto::plan::compile;
use milkybar_proto::{AssertKind, artifact, generate};
use milkybar_vm::Profile;

const RISTRETTO255: &str = "group G = Ristretto255;";
const SECP256K1: &str = "group G = Secp256k1 encoding sec1_compressed hash sha256;";
const HASH: &str = "hash H = sha256;";

const ABC: [(&str, &str); 4] = [
    (
        RISTRETTO255,
        "c05dc9b09165352e578d3a78f5962768320570dc9cd580e61739d51db2903313",
    ),
    (
        SECP256K1,
        "923bed9bc98f2c9b669818d3a56ce77528ca44b380117dd3cf74b82cfc331fc1",
    ),
    (
        HASH,
        "277712cfbdba79f37a4964b0fff4e0d82dbcc46dd2c9b8765a79071c8b07c8e3",
    ),
    (
        "",
        "c05dc9b09165352e578d3a78f5962768320570dc9cd580e61739d51db2903313",
    ),
];

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn sent(lines: &str, body: &str, names: &[&str]) -> Vec<String> {
    let sends: String = names.iter().map(|v| format!("A -> B: {v};")).collect();
    let source = format!(
        "{FUNCTIONS} protocol P {{ {lines} role A {{ {body} }} role B {{}} step s {{ {sends} }} }}"
    );
    let run = on_both(&program(&source), &[]);
    (0..names.len())
        .map(|message| hex(run.sent(message)))
        .collect()
}

const FUNCTIONS: &str = "
    fn digest(x: Bytes<3>, y: Bytes<2>) -> Bytes<32> { return hash(\"vector-v1\", x, y); }
    fn joined<const N: usize>(x: Bytes<N>) -> Bytes<32> {
        let mut all = hash(\"vector-v1\", x);
        for i in 0u64..2 { if i == 1 { all = hash(\"again\", all, x[0..1]); } }
        return all;
    }";

#[test]
fn c130_the_suite_of_a_protocol_gives_its_digest() {
    let call = r#"("vector-v1", b"abc", b"\x01\x02")"#;
    for (lines, expected) in ABC {
        let body = format!("let h = hash{call}; let f = digest(b\"abc\", b\"\\x01\\x02\");");
        assert_eq!(sent(lines, &body, &["h", "f"]), [expected; 2], "{lines}");
        if lines.starts_with("group") {
            let body = format!("{body} let q = H.hash{call};");
            for lines in [format!("{lines} {HASH}"), format!("{HASH} {lines}")] {
                let found = sent(&lines, &body, &["h", "f", "q"]);
                assert_eq!(found, [expected; 3], "{lines}");
            }
        }
    }
}

#[test]
fn c132_a_join_is_one_operand() {
    let joined = sent(
        RISTRETTO255,
        r#"let a = b"abc"; let h = hash("vector-v1", a ++ b"\x01\x02");
           let p = hash("vector-v1", (a ++ b"\x01\x02")[0..3], b"\x01\x02");"#,
        &["h", "p"],
    );
    let expected = [
        "3274a14e3f8265355290b054c79ff96fd37a4058c3a92cadda2799b10ea6e688",
        ABC[0].1,
    ];
    assert_eq!(joined, expected);
}

#[test]
fn c133_a_scalar_digest_joins_two_counters() {
    let ristretto = "c3cd7ee9ead1d0b0e1a3add649ff2eed91f80be57edf471b74710d534a0a5403";
    let secp256k1 = "39657f2bd5b2cf8f3369288f2ed07e58aca3fd7811bcd9e6efee69dc0f5b8cb8";
    for (lines, expected) in [(RISTRETTO255, ristretto), (SECP256K1, secp256k1)] {
        let body = "let k = hash_scalar(\"vector-v1\", 1, G);
            let same = hash_scalar(\"vector-v1\", 2 - 1, 2 * G - G);";
        assert_eq!(sent(lines, body, &["k", "same"]), [expected; 2]);
    }
    let body = "let h = hash(\"vector-v1\", 1, G);";
    let expected = "890fb3814d346826ae4b66840c42d474d89a3f42b599a4e0a71963ce1e381771";
    assert_eq!(sent(RISTRETTO255, body, &["h"]), [expected]);
}

const OPERANDS: &str = "protocol P { LINES
    role A { secret w = random(Bytes<31>); nonce n = random(Bytes<33>); public i = random(Bytes<1>); }
    role B { knows A.i; }
    step s {
        A { let c = hash(\"\u{e9} \\\"q\\\" \\\\\", w, n, i, w[3..20] ++ n); }
        A -> B: c;
        B { let d = hash(\"d\", hash(\"inner\", c, i), c[0..32]); }
        B -> A: d;
        reveal A -> B: w; reveal A -> B: n;
        B { let same = hash(\"\u{e9} \\\"q\\\" \\\\\", w, n, i, w[3..20] ++ n) == c; }
    }
    verify A { assert d == hash(\"d\", hash(\"inner\", c, i), c); }
    verify B { assert same; }
    verify { assert A.d == hash(\"d\", hash(\"inner\", B.c, A.i), B.c); }
}";

const RECORD: [u8; 192] = {
    let mut record = [0; 192];
    let mut i = 0;
    while i < record.len() {
        record[i] = i as u8 ^ 0xa5;
        i += 1;
    }
    record
};

fn drawn(source: &str, script: common::session::Script) -> Run {
    replayed(&program(source), script, &RECORD)
}

#[test]
fn y3_every_width_is_framed_with_its_length() {
    use milkybar_core::group::Profile as Suite;
    use milkybar_core::term::{Value, hash};
    let suites = [
        (RISTRETTO255, Suite::LEGACY),
        (SECP256K1, Suite::SECP256K1),
        (HASH, Suite::NONE),
        ("", Suite::LEGACY),
    ];
    for (lines, suite) in suites {
        let source = OPERANDS.replace("LINES", lines);
        let run = drawn(&source, &[]);
        let session = run.session();
        assert_eq!(session.accepted, [true, true], "{source}");
        assert_eq!(session.global, Some(Ok(())));
        let (w, n, i) = (&RECORD[..31], &RECORD[64..97], &RECORD[128..129]);
        let digest = |tag: &str, items: &[&[u8]]| {
            let items: Vec<_> = items.iter().map(|b| Value::Bytes(b.to_vec())).collect();
            match hash(suite, false, tag, &items) {
                Some(Value::Bytes(digest)) => digest,
                other => panic!("{other:?}"),
            }
        };
        let c = digest("\u{e9} \"q\" \\", &[w, n, i, &[&w[3..20], n].concat()]);
        let d = digest("d", &[&digest("inner", &[&c, i]), &c]);
        assert_eq!((run.sent(1), run.sent(2)), (&c[..], &d[..]), "{lines}");

        let mut other = w.to_vec();
        other[30] ^= 1;
        let changed = drawn(&source, &[(3, &other)]);
        assert_eq!(changed.session().accepted, [true, false]);
    }
}

#[test]
fn a_function_hashes_under_the_suite_of_its_caller() {
    let body = "let h = joined(b\"ab\"); let g = joined::<3>(b\"abc\");
        let e = hash(\"again\", hash(\"vector-v1\", b\"ab\"), b\"a\");";
    let body = body.replace("joined(b\"ab\")", "joined::<2>(b\"ab\")");
    let found = ABC.map(|(lines, _)| sent(lines, &body, &["h", "g", "e"]));
    for digests in &found {
        assert_eq!(digests[0], digests[2]);
        assert_ne!(digests[0], digests[1]);
    }
    assert_eq!(found[0], found[3]);
    assert_ne!(found[0], found[1]);
    assert_ne!(found[0], found[2]);
    assert_ne!(found[1], found[2]);
}

#[test]
fn y2_the_identity_rejects_the_entry_at_the_operand() {
    let source = |lines: &str, block: &str, check: &str| {
        format!(
            "protocol P {{ {lines} role A {{ secret x = random(Scalar); }} role B {{}}
                step s {{ A {{ let on = true; let I = x * G - x * G; {block} }} A -> B: on; }}
                verify B {{ assert on; {check} }} }}"
        )
    };
    let rejected = [
        ("let h = hash(\"t\", G, I);", "I"),
        ("let h = hash(\"t\", b\"a\", G - G, x);", "G - G"),
        ("let k = hash_scalar(\"t\", x * I);", "x * I"),
        ("if on { let h = hash(\"t\", I); }", "I"),
        ("assert on && hash(\"t\", I) == hash(\"t\", G);", "I"),
    ];
    for (block, site) in rejected {
        let encodes = source(RISTRETTO255, block, "");
        let run = drawn(&encodes, &[]);
        let stopped = run.session().aborted[0].is_some();
        assert_eq!(stopped, block.starts_with("assert"), "{encodes}");

        let source = source(SECP256K1, block, "");
        let run = drawn(&source, &[]);
        let at = blocked_or_rejected(&run, 0);
        assert_eq!(at.kind, AssertKind::Encode(None), "{source}");
        assert_eq!(text(&source, at.span), site, "{source}");
        assert_eq!(run.session().sent, [None], "{source}");
    }
    let skipped = "if !on { let h = hash(\"t\", I); } let g = hash(\"t\", x * G, G);";
    let run = drawn(&source(SECP256K1, skipped, ""), &[]);
    assert_eq!(run.session().aborted, [None, None]);
    let at_the_end = "assert hash(\"t\", G - G) != hash(\"t\", G);";
    let run = drawn(&source(SECP256K1, "", at_the_end), &[]);
    let at = blocked_or_rejected(&run, 1);
    assert_eq!(at.kind, AssertKind::Encode(None));
}

#[test]
fn the_manifest_has_the_capacity_of_the_longest_digest_input() {
    let profile = Profile::default_profile();
    let field = "\"bytes_capacity_words\": ";
    let capacity = |json: &str| {
        let (_, rest) = json.split_once(field).unwrap();
        rest.split_once(',').unwrap().0.parse::<u64>().unwrap()
    };
    let expected = Expected::read("manifests", "hash");
    for (suite, lines) in [
        ("ristretto255", RISTRETTO255),
        ("secp256k1", SECP256K1),
        ("sha256", HASH),
    ] {
        let source = OPERANDS
            .replace("LINES", lines)
            .replace("Bytes<31>", "Bytes<32>");
        let generated = generate(&parse_str(&source).unwrap()).unwrap();
        let old = artifact::lower(&generated, &profile).unwrap();
        let old = to_json(&generated, &old, &profile, "p.mb", &source);
        let program = program(&source);
        let direct = program.direct().unwrap().unwrap();
        let new = direct_to_json(&direct, &direct.lower(&profile).unwrap(), &profile).unwrap();
        assert_eq!(capacity(&new), capacity(&old), "{lines}");
        assert!(capacity(&new) > 1, "{lines}");
        let [old, new] = [&old, &new].map(|json| format!("{field}{}", capacity(json)));
        expected.same(suite, &old, &new);
    }
    expected.finish();
    let program =
        program("protocol P { role A { let on = true; } role B {} step s { A -> B: on; } }");
    let direct = program.direct().unwrap().unwrap();
    let new = direct_to_json(&direct, &direct.lower(&profile).unwrap(), &profile).unwrap();
    assert_eq!(capacity(&new), 1);
}

#[test]
fn a_function_hashes_only_the_group_of_the_calling_protocol() {
    let library = |curve: &str| {
        format!(
            "import \"std/groups/{curve}.mb\" as g;
            pub fn tag(X: g::Point, k: g::Scalar) -> Bytes<32> {{ return hash(\"t\", X, k); }}
            pub fn five() -> Bytes<32> {{ let k: g::Scalar = 5; return hash(\"t\", k); }}
            pub fn deep() -> Bytes<32> {{ return five(); }}
            pub fn plain(x: Bytes<2>) -> Bytes<32> {{ return hash(\"t\", x); }}"
        )
    };
    let compiled = |curve: &str, line: &str, body: &str, send: &str| {
        let root = format!(
            "import \"lib.mb\" as lib; protocol P {{ {line} role A {{ {body} }} role B {{}}
                step s {{ {send} }} }}"
        );
        compile("main.mb", |path| match path {
            "main.mb" => Some(root.clone()),
            "lib.mb" => Some(library(curve)),
            _ => module::std_file(path),
        })
        .map_err(|rejected| rejected.diagnostics)
    };
    for (curve, line) in [("ristretto255", RISTRETTO255), ("secp256k1", SECP256K1)] {
        let body = "let k: Scalar = 5; let f = lib::deep(); let own = hash(\"t\", k);
            let t = lib::tag(k * G, k); let same = hash(\"t\", k * G, k);";
        let send = "A -> B: f; A -> B: own; A -> B: t; A -> B: same;";
        let run = on_both(&compiled(curve, line, body, send).unwrap(), &[]);
        assert_eq!(run.sent(0), run.sent(1), "{line}");
        assert_eq!(run.sent(2), run.sent(3), "{line}");
        assert_ne!(run.sent(0), run.sent(2), "{line}");
    }
    for (curve, line) in [
        ("ristretto255", SECP256K1),
        ("secp256k1", RISTRETTO255),
        ("secp256k1", HASH),
        ("ristretto255", ""),
    ] {
        for (body, send) in [
            ("let h = lib::five();", "A -> B: h;"),
            ("let h = lib::deep();", "A -> B: h;"),
            ("let h = lib::deep() == lib::deep();", "A -> B: h;"),
        ] {
            let Err(errors) = compiled(curve, line, body, send) else {
                panic!("{line} {body}")
            };
            let codes: Vec<_> = errors.iter().map(|d| d.code).collect();
            assert_eq!(codes, [codes::HASH_ARGS], "{line} {body}");
        }
        let body = "let h = lib::plain(b\"ab\");";
        assert!(compiled(curve, line, body, "A -> B: h;").is_ok(), "{line}");
    }
}
