mod common;

use milkybar_core::span::Severity;
use milkybar_proto::{Channel, Origin};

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

#[test]
fn group_matches_the_reference_meanings() {
    for (name, _, proto) in common::runnable().into_iter().chain(common::secp256k1()) {
        let g = milkybar_proto::generate(&proto).unwrap();
        let spec = g.backend.profile.group.spec();
        let word = |b: &[u8; 32]| format!("0x{}", hex(b).trim_start_matches('0'));
        assert_eq!(g.curve.order.to_hex(), word(&spec.order), "{name}");
        assert_eq!(g.curve.descriptor[0].to_hex(), word(&spec.field), "{name}");
        let runtime: Vec<_> = milkybar_host::oracle::generator_points(&proto)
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
    }
}
