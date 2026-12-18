//! A trap or exhaustion in any role aborts the run as UNKNOWN, naming the role, entry and line.

use milkybar_host::{HonestNetwork, Host, RngDraws, SplitMix64};
use milkybar_proto::artifact;
use milkybar_vm::Profile;

fn unknown(src: &str, profile: Profile) -> milkybar_host::Unknown {
    let proto = milkybar_core::parser::parse_str(src).unwrap();
    let g = milkybar_proto::generate(&proto).unwrap();
    let artifacts = artifact::lower(&g, &profile).unwrap();
    Host::new(&g, &artifacts, profile)
        .run(&mut RngDraws(&mut SplitMix64(1)), &mut HonestNetwork)
        .unwrap_err()
}

#[test]
fn a_trap_is_unknown_at_its_line() {
    let src = "protocol T { role A { secret x = random(Scalar); let y = inv(x - x); } }";
    let u = unknown(src, Profile::researcher(1 << 40));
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
    let u = unknown(src, Profile::researcher(1_000_000));
    assert_eq!((u.role.as_str(), u.session), ("A", None), "{u}");
    assert!(u.reason.starts_with("OutOfGas"), "{u}");
}
