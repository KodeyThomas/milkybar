#[path = "../../milkybar-proto/tests/common/replay.rs"]
mod replay;

use milkybar_host::{HonestNetwork, Host, RngDraws, SplitMix64, Unknown};
use milkybar_vm::Profile;
use replay::Frontend;

fn unknown(src: &str, profile: Profile) -> Unknown {
    let root = Frontend::Unified.read(src).unwrap();
    let (g, artifacts) = root.lower(&profile).unwrap();
    Host::new(&g, &artifacts, profile)
        .run(&mut RngDraws(&mut SplitMix64(1)), &mut HonestNetwork)
        .unwrap_err()
}

fn stops_in_the_setup(u: &Unknown) {
    assert_eq!(
        (u.role.as_str(), u.symbol.as_str()),
        ("A", "A_setup"),
        "{u}"
    );
    assert!(u.reason.starts_with("Trap"), "{u}");
}

#[test]
fn a_trap_of_a_unified_role_is_unknown_at_the_line_of_its_source() {
    let src = "protocol T {
        group G = Ristretto255;
        role A {
            secret x = random(Scalar);
            let y = inv(x - x);
        }
    }";
    let u = unknown(src, Profile::researcher(1 << 40));
    assert_eq!(u.generated_line(), None, "{u}");
    let place = u.trapped_at.as_ref().expect("the place of the trap");
    assert_eq!(place.description, "line 5", "{u}");
    assert!(!u.exhausted, "{u}");
    stops_in_the_setup(&u);
}

#[test]
fn exhaustion_is_unknown() {
    let src = "protocol T { group G = Ristretto255; role A { secret x = random(Scalar); public X = x * G; } }";
    let u = unknown(src, Profile::researcher(100_000));
    assert_eq!((u.role.as_str(), u.session), ("A", None), "{u}");
    assert!(u.reason.starts_with("OutOfGas"), "{u}");
}
