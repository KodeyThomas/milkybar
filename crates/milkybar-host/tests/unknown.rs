//! A trap or exhaustion in any role aborts the run as UNKNOWN, naming the role, entry and line.

use milkybar_host::{HonestNetwork, Host, RngDraws, SplitMix64};
use milkybar_proto::artifact;
use milkybar_vm::Profile;

/// The UNKNOWN of a run, and the protocol span its line maps to.
fn unknown(src: &str, profile: Profile) -> (milkybar_host::Unknown, Option<&str>) {
    let proto = milkybar_core::parser::parse_str(src).unwrap();
    let g = milkybar_proto::generate(&proto).unwrap();
    let artifacts = artifact::lower(&g, &profile).unwrap();
    let u = Host::new(&g, &artifacts, profile)
        .run(&mut RngDraws(&mut SplitMix64(1)), &mut HonestNetwork)
        .unwrap_err();
    let span = u.line.and_then(|line| g.span_at(line));
    (u, span.map(|s| &src[s.start..s.end]))
}

#[test]
fn a_trap_is_unknown_at_its_line() {
    let src = "protocol T { role A { secret x = random(Scalar); let y = inv(x - x); } }";
    let (u, code) = unknown(src, Profile::researcher(1 << 40));
    assert_eq!(code, Some("inv(x - x)"), "{u}");
    assert_eq!(
        (u.role.as_str(), u.symbol.as_str()),
        ("A", "A_setup"),
        "{u}"
    );
    assert!(u.reason.starts_with("Trap"), "{u}");
    assert!(u.line.is_some(), "{u}");
}

#[test]
fn exhaustion_is_unknown() {
    let src = "protocol T { group G = Ristretto255; role A { secret x = random(Scalar); public X = x * G; } }";
    let (u, _) = unknown(src, Profile::researcher(1_000_000));
    assert_eq!((u.role.as_str(), u.session), ("A", None), "{u}");
    assert!(u.reason.starts_with("OutOfGas"), "{u}");
}
