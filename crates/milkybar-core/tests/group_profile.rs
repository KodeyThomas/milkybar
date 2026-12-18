//! The `group` declaration's profile (plan WS9.2): the analyzer checks it against
//! the catalog, the legacy form is an exact alias, every layer that supports only
//! Ristretto255 refuses other profiles with a span, and the attack engine treats
//! the hash function as a random oracle.

use std::fs;
use std::path::Path;

use milkybar_core::analyzer::{alias_notes, analyze};
use milkybar_core::ast::Protocol;
use milkybar_core::attack::{AttackOptions, Verdict, attack};
use milkybar_core::group::Profile;
use milkybar_core::parser::parse_str;
use milkybar_core::runtime::{OsRng, Replay, RunOptions, replay, run};
use milkybar_core::span::Severity;

const SECP: &str = "group G = Secp256k1 encoding sec1_compressed hash sha256;";
const FULL: &str = "group G = Ristretto255 encoding ristretto255 hash sha256;";

fn root() -> &'static Path {
    Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/../.."))
}

fn schnorr(group_line: &str) -> (String, Protocol) {
    let src = fs::read_to_string(root().join("examples/schnorr.mb")).unwrap();
    assert!(src.contains("group G = Ristretto255;"));
    let src = src.replace("group G = Ristretto255;", group_line);
    let proto = parse_str(&src).expect("parses");
    (src, proto)
}

fn errors(proto: &Protocol) -> Vec<String> {
    analyze(proto)
        .into_iter()
        .filter(|d| d.severity == Severity::Error)
        .map(|d| d.message)
        .collect()
}

#[test]
fn legacy_form_is_an_exact_alias() {
    let (_, legacy) = schnorr("group G = Ristretto255;");
    let (_, full) = schnorr(FULL);
    assert_eq!(legacy.group_profile(), Ok(Profile::LEGACY));
    assert_eq!(full.group_profile(), Ok(Profile::LEGACY));
    let render = |p: &Protocol| format!("{:?}", analyze(p));
    assert_eq!(
        render(&legacy),
        render(&full),
        "analyze output is unchanged"
    );
    assert_eq!(alias_notes(&legacy).len(), 1);
    assert!(alias_notes(&full).is_empty());
    let none = parse_str("protocol P { role A { secret x = random(Scalar); } }").unwrap();
    assert_eq!(none.group_profile(), Ok(Profile::LEGACY));
}

#[test]
fn analyzer_checks_the_catalog() {
    let (_, secp) = schnorr(SECP);
    assert_eq!(errors(&secp), Vec::<String>::new());
    let (_, bare) = schnorr("group G = Secp256k1;");
    assert_eq!(
        errors(&bare),
        ["group `Secp256k1` needs an explicit encoding and hash"]
    );
    let (_, mixed) = schnorr(&format!(
        "group G = Ristretto255; group H = {}",
        &SECP[10..]
    ));
    assert!(errors(&mixed)[0].contains("an earlier one"));
    let (_, unknown) = schnorr("group G = P256;");
    assert_eq!(errors(&unknown), ["unknown group `P256`"]);
}

#[test]
fn layers_refuse_other_profiles_with_a_span() {
    let (src, proto) = schnorr(SECP);
    let expect = |d: milkybar_core::span::Diagnostic, layer: &str| {
        assert!(
            d.message
                .ends_with(&format!("is not yet supported in {layer}")),
            "{}",
            d.message
        );
        assert_eq!(&src[d.span.start..d.span.end], SECP);
    };
    expect(
        run(&proto, &RunOptions::default(), &mut OsRng).unwrap_err(),
        "runtime",
    );
    let plan = Replay {
        sessions: 1,
        draws: Default::default(),
        deliveries: Default::default(),
    };
    expect(replay(&proto, &plan).unwrap_err(), "runtime");
    expect(
        attack(&proto, &AttackOptions::default(), &mut OsRng).unwrap_err(),
        "attack",
    );
}

/// Renames every string literal injectively: a tag `t` becomes `t/ro-2`.
fn retag(src: &str) -> String {
    let mut out = String::new();
    let mut parts = src.split('"');
    out.push_str(parts.next().unwrap());
    for (i, part) in parts.enumerate() {
        out.push('"');
        out.push_str(part);
        if i % 2 == 0 {
            out.push_str("/ro-2");
        }
    }
    out
}

fn kind(v: &Verdict) -> &'static str {
    match v {
        Verdict::Holds(_) => "HOLDS",
        Verdict::Attack { .. } => "ATTACK",
        Verdict::Unknown(_) => "UNKNOWN",
        Verdict::Unsupported(_) => "UNSUPPORTED",
        Verdict::Vacuous(_) => "VACUOUS",
    }
}

/// The attack engine treats `hash` and `hash_scalar` as random oracles, so the
/// choice of hash function cannot change a symbolic verdict. A different hash
/// id changes the hash domain (D7), which makes every hash an independent keyed
/// instance `H(domain || ...)`. Renaming every tag injectively does the same
/// through the tag, which the runtime hashes after the domain, so it is the
/// observable stand-in until a second hash function lands: every verdict on the
/// goal examples and the held-out set that use a hash must stay the same.
#[test]
fn hash_choice_cannot_change_a_verdict() {
    let mut checked = 0;
    for dir in ["examples/goals", "examples/heldout"] {
        let mut files: Vec<_> = fs::read_dir(root().join(dir))
            .unwrap()
            .map(|e| e.unwrap().path())
            .filter(|p| p.extension().is_some_and(|e| e == "mb"))
            .collect();
        files.sort();
        for path in files {
            let src = fs::read_to_string(&path).unwrap();
            if !src.contains("hash") {
                continue;
            }
            let verdicts = |src: &str| -> Vec<&'static str> {
                let proto = parse_str(src).expect("parses");
                let report = attack(&proto, &AttackOptions::default(), &mut OsRng).expect("runs");
                report.results.iter().map(|r| kind(&r.verdict)).collect()
            };
            let retagged = retag(&src);
            assert_ne!(retagged, src, "{}", path.display());
            assert_eq!(verdicts(&src), verdicts(&retagged), "{}", path.display());
            checked += 1;
        }
    }
    assert!(checked >= 10, "only {checked} protocols use a hash");
}
