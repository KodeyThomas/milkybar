//! WS20 part a's primitives in generated code: the `psk` reaches every sharing role off the wire,
//! an honest session accepts, a tampered ciphertext is a `decrypt` rejection, and the bytes the
//! code computes are the ones the attack engine's concrete schemes compute from the same inputs.

use milkybar_core::attack::Schemes;
use milkybar_lang::InterpOptions;
use milkybar_proto::drive::{self, Abort, Interp};
use milkybar_proto::schemes::LangSchemes;
use milkybar_proto::{AssertKind, Channel, Generated, Ty};

fn generate(name: &str) -> Generated {
    let path = format!(
        "{}/../../examples/primitives/{name}",
        env!("CARGO_MANIFEST_DIR")
    );
    let source = std::fs::read_to_string(path).unwrap();
    let proto = milkybar_core::parser::parse_str(&source).unwrap();
    milkybar_proto::generate(&proto).unwrap_or_else(|d| panic!("{name}: {}", d.message))
}

fn draws(g: &Generated) -> Vec<[u8; 64]> {
    (0..g.draws.len())
        .map(|i| std::array::from_fn(|j| (31 * i + 7 * j + 1) as u8))
        .collect()
}

fn interp(g: &Generated) -> Interp {
    let options = InterpOptions {
        fuel: u64::MAX / 2,
        mem_bytes: 1 << 32,
        ..InterpOptions::default()
    };
    Interp::new(g, options).unwrap()
}

/// `role.var` in a session's final state.
fn var<'s>(g: &Generated, s: &'s drive::Session, role: &str, var: &str) -> &'s [u8] {
    let r = g.roles.iter().position(|r| r.name == role).unwrap();
    let v = g.roles[r].state.iter().find(|v| v.name == var).unwrap();
    let len = g.backend.state_len(v.ty);
    &s.states[r].as_ref().unwrap()[v.offset..v.offset + len]
}

#[test]
fn psk_channel_runs_and_matches_the_engine_schemes() {
    let g = generate("psk_channel.mb");
    assert!(
        g.imports
            .contains("import \"std/chacha20_poly1305.mb\" as aead_E;")
    );
    // The psk is Client's draw, handed to Server as a `knows` import.
    let psk = g.messages.iter().find(|m| m.var == "k").unwrap();
    assert_eq!((psk.channel.clone(), psk.ty), (Channel::Known, Ty::BYTES));
    let wire = |v: &str| g.messages.iter().find(|m| m.var == v).unwrap().ty;
    assert_eq!(
        (wire("n"), wire("c")),
        (Ty::Bytes(12), Ty::Bytes(1 + 32 + 16))
    );

    let s = drive::run(&g, &mut interp(&g), &draws(&g), &mut |_, b| {
        Some(b.to_vec())
    })
    .unwrap();
    assert!(s.all_accepted(&g), "{:?}", s.aborted);
    let (k, n, m) = (
        var(&g, &s, "Client", "k"),
        var(&g, &s, "Client", "n"),
        var(&g, &s, "Client", "m"),
    );
    assert_eq!(var(&g, &s, "Server", "k"), k);
    assert_eq!(var(&g, &s, "Server", "m"), m);
    // The ad "hello" framed as a string item, the plaintext as a `Bytes` (sort 3).
    let ad = [&[5u8, 5, 0, 0, 0][..], b"hello"].concat();
    let plain = [&[3u8][..], m].concat();
    let c = LangSchemes::new().unwrap().seal(k, n, &ad, &plain).unwrap();
    assert_eq!(var(&g, &s, "Client", "c"), c.as_slice());
}

#[test]
fn a_tampered_ciphertext_is_a_decrypt_rejection() {
    let g = generate("psk_channel.mb");
    let c = g.messages.iter().position(|m| m.var == "c").unwrap();
    let mut flip = |m: usize, b: &[u8]| {
        let mut b = b.to_vec();
        if m == c {
            b[0] ^= 1;
        }
        Some(b)
    };
    let s = drive::run(&g, &mut interp(&g), &draws(&g), &mut flip).unwrap();
    let server = g.roles.iter().position(|r| r.name == "Server").unwrap();
    assert!(
        matches!(&s.aborted[server], Some(Abort::Rejected(site)) if site.kind == AssertKind::Decrypt),
        "{:?}",
        s.aborted
    );
}

#[test]
fn kdf_labels_derives_both_keys_and_verifies_the_mac() {
    let g = generate("kdf_labels.mb");
    let s = drive::run(&g, &mut interp(&g), &draws(&g), &mut |_, b| {
        Some(b.to_vec())
    })
    .unwrap();
    assert!(s.all_accepted(&g), "{:?}", s.aborted);
    let (ek, mk) = (var(&g, &s, "Client", "ek"), var(&g, &s, "Client", "mk"));
    assert_ne!(ek, mk);
    assert_eq!(var(&g, &s, "Server", "ek"), ek);
    // prk = HKDF-Extract("salt", ikm framed as a `Bytes` item); mk = HKDF-Expand(prk, "mac").
    let schemes = LangSchemes::new().unwrap();
    let ikm = var(&g, &s, "Client", "ikm");
    let item = [&[3u8, 32, 0, 0, 0][..], ikm].concat();
    let prk = schemes.hmac(b"salt", &item).unwrap();
    let info = [&[5u8, 3, 0, 0, 0][..], b"mac"].concat();
    assert_eq!(schemes.hkdf_expand(&prk, &info, 32).unwrap(), mk);
}

/// A protocol with no group hashes in its own domain, in the generated code as in
/// `term::hash`, and that domain is neither the legacy nor the secp256k1 one (WS20 part a, M2).
#[test]
fn a_groupless_hash_uses_the_no_group_domain() {
    use milkybar_core::group::Profile;
    use milkybar_core::term::{Value, hash};
    let g = generate("hash_commit.mb");
    assert_eq!(g.backend.profile, Profile::NONE);
    let s = drive::run(&g, &mut interp(&g), &draws(&g), &mut |_, b| {
        Some(b.to_vec())
    })
    .unwrap();
    assert!(s.all_accepted(&g), "{:?}", s.aborted);
    let items = ["choice", "blind"].map(|v| Value::Bytes(var(&g, &s, "Alice", v).to_vec()));
    let digest = |p: Profile| match hash(p, false, "commit", &items) {
        Some(Value::Bytes(b)) => b,
        other => panic!("{other:?}"),
    };
    assert_eq!(var(&g, &s, "Alice", "c"), digest(Profile::NONE).as_slice());
    assert_ne!(digest(Profile::NONE), digest(Profile::LEGACY));
    assert_ne!(digest(Profile::NONE), digest(Profile::SECP256K1));
}
