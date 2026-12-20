//! The runtime over secp256k1 (plan WS9.5a): the `examples/groups` twins pass
//! `check` and `run`, tampering fails them, and the `sec1_compressed` codec
//! refuses the identity, which it cannot encode.

use std::fs;
use std::path::Path;

use milkybar_core::analyzer::analyze;
use milkybar_core::ast::Protocol;
use milkybar_core::group::{Elem, GroupId};
use milkybar_core::parser::parse_str;
use milkybar_core::runtime::{Fault, OsRng, Replay, RunOptions, RunReport, replay, run};
use milkybar_core::span::{Diagnostic, Severity};
use milkybar_core::term::Value;

const SECP: &str = "group G = Secp256k1 encoding sec1_compressed hash sha256;";

fn twin(name: &str) -> Protocol {
    let path = Path::new(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../examples/groups"
    ));
    let src = fs::read_to_string(path.join(format!("{name}_secp256k1.mb"))).unwrap();
    parse_str(&src).expect("parses")
}

fn exec(proto: &Protocol, faults: Vec<Fault>) -> Result<RunReport, Diagnostic> {
    run(proto, &RunOptions { faults }, &mut OsRng)
}

fn is_secp(v: &Value) -> bool {
    match v {
        Value::Scalar(s) => s.group() == GroupId::Secp256k1,
        Value::Point(p) => p.group() == GroupId::Secp256k1,
        _ => true,
    }
}

#[test]
fn twins_check_and_run() {
    for name in ["schnorr", "diffie_hellman", "commit_reveal"] {
        let proto = twin(name);
        assert!(
            analyze(&proto)
                .iter()
                .all(|d| d.severity != Severity::Error),
            "{name}"
        );
        let report = exec(&proto, vec![]).unwrap();
        assert!(report.all_passed(), "{name}");
        for m in &report.wire {
            assert!(is_secp(&m.sent), "{name}: {}", m.sent.display());
            assert_eq!(m.delivered.as_ref(), Some(&m.sent));
        }
    }
}

#[test]
fn tampering_fails_the_twins() {
    let schnorr = twin("schnorr");
    for var in ["s", "R", "c"] {
        let report = exec(&schnorr, vec![Fault::Tamper(var.into())]).unwrap();
        assert!(!report.all_passed(), "tampering {var}");
    }
    assert!(exec(&schnorr, vec![Fault::Drop("s".into())]).is_err());
    let dh = twin("diffie_hellman");
    assert!(
        !exec(&dh, vec![Fault::Tamper("A".into())])
            .unwrap()
            .all_passed()
    );
    let commit = twin("commit_reveal");
    assert!(
        !exec(&commit, vec![Fault::Tamper("blind".into())])
            .unwrap()
            .all_passed()
    );
}

/// The identity has no `sec1_compressed` encoding (decision D10): sending or
/// hashing it is an error in `run`. In a replay it aborts the sender, the
/// receiver of a forced identity, or the role that hashes it.
#[test]
fn the_identity_cannot_be_sent_or_hashed() {
    let send = format!(
        "protocol T {{ {SECP} role A {{ let Z = 0 * G; }} role B {{}} step s {{ A -> B: Z; }} }}"
    );
    let proto = parse_str(&send).unwrap();
    let err = exec(&proto, vec![]).unwrap_err();
    assert_eq!(
        err.message,
        "`Z` is the identity point, which `sec1_compressed` cannot encode"
    );
    assert_eq!(&send[err.span.start..err.span.end], "Z");
    let plan = Replay {
        sessions: 1,
        ..Replay::default()
    };
    let r = replay(&proto, &plan).unwrap();
    assert!(r.wire.is_empty(), "the sender aborts before the send");

    // A forced delivery of the identity does not decode: the receiver aborts.
    let ok = format!(
        "protocol T {{ {SECP} role A {{ let Z = G; }} role B {{}} step s {{ A -> B: Z; }} \
         verify B {{ assert Z == G; }} }}"
    );
    let ok = parse_str(&ok).unwrap();
    let identity = Value::Point(Elem::identity(GroupId::Secp256k1));
    let plan = Replay {
        sessions: 1,
        deliveries: [(0, Some(identity))].into(),
        ..Replay::default()
    };
    let r = replay(&ok, &plan).unwrap();
    assert!(r.accepted[0].is_empty());
    assert!(!r.sessions[0]["B"].contains_key("Z"));

    let hash = format!("protocol T {{ {SECP} role A {{ let h = hash(\"t\", G - G); }} }}");
    let err = exec(&parse_str(&hash).unwrap(), vec![]).unwrap_err();
    assert!(
        err.message
            .starts_with("a hash input is the identity point")
    );
}

/// A second generator is derived under `milkybar/generator/v2`: a valid point,
/// distinct from `G`, the same in every run.
#[test]
fn derived_generators() {
    let src = format!(
        "protocol T {{ {SECP} group H = Secp256k1 encoding sec1_compressed hash sha256; \
         role A {{ let g = G; let h = H; }} }}"
    );
    let proto = parse_str(&src).unwrap();
    let roles = |r: RunReport| r.roles["A"].clone();
    let a = roles(exec(&proto, vec![]).unwrap());
    assert_eq!(a, roles(exec(&proto, vec![]).unwrap()));
    let (Value::Point(g), Value::Point(h)) = (&a["g"], &a["h"]) else {
        panic!("points")
    };
    assert_eq!(*g, Elem::generator(GroupId::Secp256k1));
    assert_ne!(g, h);
    assert_eq!(
        Elem::decode(GroupId::Secp256k1, &h.encode().unwrap()),
        Some(*h)
    );
}
