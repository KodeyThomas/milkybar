mod common;

use common::replay::{self, Frontend, Root};
use milkybar_core::span::Severity;
use milkybar_proto::{AssertKind, Channel, Origin};
use milkybar_vm::Profile;

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
fn labels_agree_with_the_analyzer() {
    let (mut checked, mut secret) = (0, 0);
    for (name, _, proto) in common::runnable().into_iter().chain(common::secp256k1()) {
        let g = milkybar_proto::generate(&proto).unwrap();
        let accepted = milkybar_core::analyzer::analyze(&proto)
            .iter()
            .all(|d| d.severity != Severity::Error);
        checked += usize::from(accepted);
        for r in &g.roles {
            assert_eq!(r.labels.len(), r.state.len(), "{name}");
            for (v, l) in r.state.iter().zip(&r.labels) {
                let mut sends = g.messages.iter().filter_map(|m| match &m.channel {
                    Channel::Wire { reveal, .. } if m.from == r.name && m.var == v.name => {
                        Some(*reveal)
                    }
                    _ => None,
                });
                if accepted && l.origin == Origin::Secret {
                    assert!(sends.all(|reveal| reveal), "{name}: {}.{}", r.name, v.name);
                }
                if l.secret {
                    secret += 1;
                    assert!(sends.next().is_none(), "{name}: {}.{}", r.name, v.name);
                    assert!(
                        matches!(l.origin, Origin::Secret | Origin::Nonce | Origin::Let),
                        "{name}: {}.{}",
                        r.name,
                        v.name
                    );
                }
            }
        }
        for a in &g.asserts {
            assert!(!a.secret || a.kind == milkybar_proto::AssertKind::Protocol);
        }
    }
    assert!(
        checked >= 60 && secret > 0,
        "{checked} checked, {secret} secret"
    );
}

/// A unified role may send a value that depends on a secret, such as a masked response, which the
/// generator gives no label.
#[test]
fn unified_labels_agree_with_the_analyzer() {
    let examples = [replay::examples(), replay::twins()].concat();
    let counted = replay::in_parallel(&examples, |(name, source)| {
        let root = Frontend::Unified.read(source).ok()?;
        let (g, _) = root.lowered(&Profile::default_profile())?;
        let mut secret = 0;
        for r in &g.roles {
            assert_eq!(r.labels.len(), r.state.len(), "{name}");
            for (v, l) in r.state.iter().zip(&r.labels) {
                let mut sends = g.messages.iter().filter_map(|m| match &m.channel {
                    Channel::Wire { reveal, .. } if m.from == r.name && m.var == v.name => {
                        Some(*reveal)
                    }
                    _ => None,
                });
                if !root.has_errors() && l.origin == Origin::Secret {
                    assert!(sends.all(|reveal| reveal), "{name}: {}.{}", r.name, v.name);
                }
                if l.secret {
                    secret += 1;
                    let is_open = matches!(l.origin, Origin::Public | Origin::Knows);
                    assert!(!is_open, "{name}: {}.{}", r.name, v.name);
                }
            }
        }
        for a in &g.asserts {
            assert!(!a.secret || a.kind == AssertKind::Protocol, "{name}");
        }
        Some((!root.has_errors(), secret))
    });
    let counted: Vec<_> = counted.into_iter().flatten().collect();
    let accepted = counted.iter().filter(|(accepted, _)| *accepted).count();
    let secret: usize = counted.iter().map(|(_, secret)| secret).sum();
    assert!(
        accepted >= 180 && secret > 0,
        "{accepted} accepted, {secret} secret"
    );
}

#[test]
fn group_matches_the_reference_meanings() {
    for (name, _, proto) in common::runnable().into_iter().chain(common::secp256k1()) {
        group_has_the_reference_meanings(&name, &Root::Legacy(Box::new(proto)));
    }
}

#[test]
fn a_unified_group_matches_the_reference_meanings() {
    let examples = [replay::examples(), replay::twins()].concat();
    let checked = replay::in_parallel(&examples, |(name, source)| {
        let root = Frontend::Unified.read(source).ok()?;
        let is_grouped = !root.protocol().groups.is_empty();
        is_grouped.then(|| group_has_the_reference_meanings(name, &root))?
    });
    let checked = checked.into_iter().flatten().count();
    assert!(checked >= 200, "only {checked} examples");
}

/// Checks the group of a protocol, if the VM can run it.
fn group_has_the_reference_meanings(name: &str, root: &Root) -> Option<()> {
    let proto = root.protocol();
    let (g, _) = root.lowered(&Profile::default_profile())?;
    let spec = g.backend.profile.group.spec();
    let word = |b: &[u8; 32]| format!("0x{}", hex(b).trim_start_matches('0'));
    assert_eq!(g.curve.order.to_hex(), word(&spec.order), "{name}");
    assert_eq!(g.curve.descriptor[0].to_hex(), word(&spec.field), "{name}");
    let runtime: Vec<_> = milkybar_host::oracle::generator_points(proto)
        .unwrap()
        .into_iter()
        .map(|(n, p)| (n, p.display()))
        .collect();
    let manifest: Vec<_> = g
        .curve
        .generators
        .iter()
        .map(|p| (p.name.clone(), format!("Point({})", hex(&p.encoding))))
        .collect();
    assert_eq!(manifest, runtime, "{name}");
    Some(())
}
