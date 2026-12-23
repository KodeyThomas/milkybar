#[path = "../../milkybar-proto/tests/common/replay.rs"]
mod replay;

use milkybar_host::{Draws, HonestNetwork, Host, RngDraws, SplitMix64, Unknown};
use milkybar_lang::value::Value;
use milkybar_lang::{Span, U256};
use milkybar_vm::{Outcome, Profile};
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

/// The source of the instruction that traps in the setup of A. The host reports its line, so this
/// repeats the entry with the draw of `unknown` and requires the outcome of the host.
fn trapped_expression(src: &str) -> Span {
    let profile = Profile::researcher(1 << 40);
    let u = unknown(src, profile.clone());
    stops_in_the_setup(&u);
    let root = Frontend::Unified.read(src).unwrap();
    let (g, artifacts) = root.lower(&profile).unwrap();
    let mut rng = SplitMix64(1);
    let draw = RngDraws(&mut rng).draw(None, 0, &g.draws[0]).unwrap();
    let byte = |&b: &u8| Value::Int(U256::from_u64(b.into()));
    let (set, manifest) = artifacts.get(&u.symbol).unwrap();
    let words = manifest
        .encode_args(&[Value::Array(draw.iter().map(byte).collect())])
        .unwrap();
    let outcome = (set.artifact)
        .execute(manifest.function_index, &words, &profile)
        .unwrap();
    assert_eq!(u.reason, outcome.to_string());
    let Outcome::Trap { pc, .. } = outcome else {
        panic!("{u}")
    };
    let span = set.span_at(pc).expect("a trap has a source site");
    let line = u.trapped_at.map(|at| at.description);
    assert_eq!(line, artifacts.place(span.start));
    assert_eq!(line.as_deref(), Some("line 1"));
    span
}

#[test]
fn a_trap_is_at_its_expression_among_others_of_the_line() {
    for (before, after) in [
        ("let y = ", ";"),
        ("let a = inv(x); let y = ", "; let b = inv(x);"),
        ("let y = ", "; let z = inv(x - x);"),
        ("let y = inv(x) + ", " + inv(x);"),
    ] {
        let start = "protocol T { group G = Ristretto255; role A { secret x = random(Scalar); ";
        let src = format!("{start}{before}inv(x - x){after} }} }}");
        let span = trapped_expression(&src);
        assert_eq!(&src[span.start..span.end], "inv(x - x)", "{src}");
        assert_eq!(span.start, start.len() + before.len(), "{src}");
    }
}

#[test]
fn exhaustion_is_unknown() {
    let src = "protocol T { group G = Ristretto255; role A { secret x = random(Scalar); public X = x * G; } }";
    let u = unknown(src, Profile::researcher(100_000));
    assert_eq!((u.role.as_str(), u.session), ("A", None), "{u}");
    assert!(u.reason.starts_with("OutOfGas"), "{u}");
}
