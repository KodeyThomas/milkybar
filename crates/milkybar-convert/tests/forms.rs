use milkybar_convert::{Error, convert};

const LEGACY: &str = include_str!("every_construct.mb");

const UNIFIED: &str = r#"// What the file shows.
// - a list

fn pub_key(s: Scalar, on: bool) -> Point {
    // An offset.
    let one: Scalar = 1;
    let t: Scalar = s + one;
    // of the group
    return t * G;
}

fn whole(b: Bytes<32>) -> Bytes<32> { return b; }

protocol Every {
    group G = Ristretto255 encoding ristretto255 hash sha256;
    // The second generator.
    group H = Ristretto255 encoding ristretto255 hash sha256;
    aead E = chacha20_poly1305;
    hash D = sha256;
    psk key: E.Key shared A, B;

    role A {
        knows B.Y;
        state public n: Counter = 0;
        secret k: Scalar = -(2 + 3) * 4;
        nonce r = random(Bytes<32>);
        public pad = b"\x00\xff" ++ b"hi";
    }

    role B {
        public Y = pub_key(5, true);
        secret s = random(Scalar);
    }

    step one {
        A {
            let c = D.hash("a\"b", (r ++ pad)[0..36][1..2], n);
            let z: E.Nonce = random(E.Nonce);
            set n = n + 1;
            assert (Y == Y) == true;
        }
        // Two values.
        reveal A -> B: c;
        reveal A -> B: z;
        A -> B: n;
        A -> B: pad;
        // Nothing else.
    }

    verify { assert A.k == B.s; }

    verify B {}

    // Both run twice.
    threat {
        sessions A = 2, B = 2;
        network passive;
        corrupt A, B;
        corrupt B after step one;
        leak A.k;
        leak A.k after step one;
        interleave;
        rom programmable;
    }

    goal secrecy A.k;
    goal secrecy B.s forward;
    goal secrecy B.s forward after step one;
    goal secrecy B.s healing after step one;
    goal agreement B accepts with A on { c, z } non_injective;
    goal soundness B accepts => knows A.k;
    goal zero_knowledge A.k;
    goal never { A.k * (G + H) - H == Y - (Y - H) };
}

// The end.
"#;

#[test]
fn every_construct_has_the_form_of_the_conversion_table() {
    let printed = convert(LEGACY).unwrap();
    assert_eq!(printed, UNIFIED);
}

fn group_line(head: &str, role: &str) -> Option<String> {
    let source = format!("protocol P {{ {head} role A {{ {role} }} }}");
    let printed = convert(&source).unwrap();
    let lines = printed.lines().map(str::trim);
    lines
        .filter(|l| l.starts_with("group"))
        .map(str::to_string)
        .next()
}

#[test]
fn a_group_line_is_added_only_where_the_group_is_the_legacy_default() {
    let named = Some("group G = Ristretto255;".to_string());
    for role in [
        "secret x = random(Scalar);",
        "let x: Point = y;",
        "let x = 0;",
        r#"let x = hash("t", y);"#,
    ] {
        assert_eq!(group_line("", role), named, "{role}");
    }
    let nameless = Some("group Ristretto255 encoding ristretto255 hash sha256;".to_string());
    for role in [
        "secret G = random(Scalar);",
        "let X = 2 * G; let y: Scalar = 1;",
    ] {
        assert_eq!(group_line("", role), nameless, "{role}");
    }
    assert_eq!(group_line("", "secret x = random(Bytes);"), None);
    assert_eq!(group_line("", "let x = true; knows Point.y;"), named);
    for head in ["hash H = sha256;", "mac M = hmac_sha256;"] {
        assert_eq!(group_line(head, "secret x = random(Scalar);"), None);
    }
}

#[test]
fn a_construct_without_a_unified_form_is_an_error_that_names_it() {
    let role = |body: &str| format!("protocol P {{ role A {{ {body} }} }}");
    let step = |body: &str| format!("protocol P {{ role A {{}} step s {{ {body} }} }}");
    for (source, construct, at) in [
        (step(""), "an empty step", "step s {  }"),
        (step("A { }"), "an empty role block", "A { }"),
        (
            step("A { assert 1 == 2 + 3; }"),
            "a comparison between integer literals",
            "1 == 2 + 3",
        ),
        (
            role("let test = true;"),
            "the name `test`, which is reserved,",
            "test",
        ),
        (
            role("let x: u64 = 5;"),
            "the undeclared legacy type `u64`",
            "u64",
        ),
        (
            role("let x: i64 = 5;"),
            "the undeclared legacy type `i64`",
            "i64",
        ),
        (
            role("let x = random(bytes);"),
            "the undeclared legacy type `bytes`",
            "bytes",
        ),
        (
            role("let x = y == Bytes<16>;"),
            "a type used as a value",
            "Bytes<16>",
        ),
        (
            role(r#"let x = hash("a\nb", y);"#),
            "a string with a control character",
            r#""a\nb""#,
        ),
        (
            "protocol P { fn P(x: Scalar) -> Scalar { x } role A {} }".into(),
            "a helper named like its protocol",
            "P",
        ),
        (
            "protocol P { role A {} threat { sessions A = 1, A = 2; } }".into(),
            "a second session count for one role",
            "A",
        ),
    ] {
        let Err(Error::Unconvertible(error)) = convert(&source) else {
            panic!("{source} converts");
        };
        assert_eq!(error.construct, construct, "{source}");
        assert_eq!(&source[error.span.start..error.span.end], at, "{source}");
    }
}
