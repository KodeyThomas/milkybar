mod common;

use common::replay::{Frontend, Root, on_both};
use milkybar_core::attack::Schemes;
use milkybar_lang::InterpOptions;
use milkybar_proto::drive::{self, Abort, Network, Session};
use milkybar_proto::schemes::LangSchemes;
use milkybar_proto::{AssertKind, Channel, Generated, Ty};
use milkybar_vm::Profile;

fn isa_2() -> Profile {
    Profile {
        gas_schedule_id: 2,
        ..Profile::default_profile()
    }
}

fn example(frontend: Frontend, name: &str) -> Root {
    let path = format!(
        "{}/../../examples/primitives/{name}",
        env!("CARGO_MANIFEST_DIR")
    );
    let source = std::fs::read_to_string(path).unwrap();
    (frontend.read(&source)).unwrap_or_else(|e| panic!("{name}: {e}"))
}

fn generate(root: &Root) -> Generated {
    let (record, _) = root.numbered(&isa_2()).unwrap_or_else(|e| panic!("{e}"));
    root.interpreted(&record).unwrap()
}

/// Whether the roles compute the primitive `name` with the library module `file`.
fn uses_module(root: &Root, g: &Generated, name: &str, kind: &str, file: &str) -> bool {
    let is_imported = match root {
        Root::Legacy(_) => {
            let import = format!("import \"std/{file}.mb\" as {kind}_{name};");
            g.imports.contains(&import)
        }
        Root::Unified(_) => g.imports.is_empty(),
    };
    let module = format!("std/{file}.mb");
    let mut declared = g.primitives.iter().filter(|p| p.name == name);
    is_imported && declared.any(|p| (p.kind, &p.module) == (kind, &module))
}

fn draws(g: &Generated) -> Vec<[u8; 64]> {
    (0..g.draws.len())
        .map(|i| std::array::from_fn(|j| (31 * i + 7 * j + 1) as u8))
        .collect()
}

fn run(root: &Root, g: &Generated, network: &mut Network) -> Session {
    let options = InterpOptions {
        fuel: u64::MAX / 2,
        mem_bytes: 1 << 32,
        ..InterpOptions::default()
    };
    let mut interp = root.interpreter(g, options).unwrap();
    drive::run(g, interp.as_mut(), &draws(g), network).unwrap()
}

fn honest(root: &Root, g: &Generated) -> Session {
    let s = run(root, g, &mut |_, b| Some(b.to_vec()));
    assert!(s.all_accepted(g), "{:?}", s.aborted);
    s
}

fn var<'s>(g: &Generated, s: &'s drive::Session, role: &str, var: &str) -> &'s [u8] {
    let r = g.roles.iter().position(|r| r.name == role).unwrap();
    let v = g.roles[r].state.iter().find(|v| v.name == var).unwrap();
    let len = g.backend.state_len(v.ty);
    &s.states[r].as_ref().unwrap()[v.offset..v.offset + len]
}

#[test]
fn psk_channel_runs_and_matches_the_engine_schemes() {
    on_both(psk_channel_matches_the_engine_schemes);
}

fn psk_channel_matches_the_engine_schemes(frontend: Frontend) {
    let root = example(frontend, "psk_channel.mb");
    let g = generate(&root);
    assert!(uses_module(&root, &g, "E", "aead", "chacha20_poly1305"));
    let psk = g.messages.iter().find(|m| m.var == "k").unwrap();
    assert_eq!((psk.channel.clone(), psk.ty), (Channel::Known, Ty::BYTES));
    let wire = |v: &str| g.messages.iter().find(|m| m.var == v).unwrap().ty;
    assert_eq!(
        (wire("n"), wire("c")),
        (Ty::Bytes(12), Ty::Bytes(1 + 32 + 16))
    );

    let s = honest(&root, &g);
    let (k, n, m) = (
        var(&g, &s, "Client", "k"),
        var(&g, &s, "Client", "n"),
        var(&g, &s, "Client", "m"),
    );
    assert_eq!(var(&g, &s, "Server", "k"), k);
    assert_eq!(var(&g, &s, "Server", "m"), m);
    let ad = [&[5u8, 5, 0, 0, 0][..], b"hello"].concat();
    let plain = [&[3u8][..], m].concat();
    let c = LangSchemes::new().unwrap().seal(k, n, &ad, &plain).unwrap();
    assert_eq!(var(&g, &s, "Client", "c"), c.as_slice());
}

#[test]
fn a_tampered_ciphertext_is_a_decrypt_rejection() {
    on_both(a_tampered_ciphertext_is_rejected);
}

fn a_tampered_ciphertext_is_rejected(frontend: Frontend) {
    let root = example(frontend, "psk_channel.mb");
    let g = generate(&root);
    let c = g.messages.iter().position(|m| m.var == "c").unwrap();
    let mut flip = |m: usize, b: &[u8]| {
        let mut b = b.to_vec();
        if m == c {
            b[0] ^= 1;
        }
        Some(b)
    };
    let s = run(&root, &g, &mut flip);
    let server = g.roles.iter().position(|r| r.name == "Server").unwrap();
    assert!(
        matches!(&s.aborted[server], Some(Abort::Rejected(site)) if site.kind == AssertKind::Decrypt),
        "{:?}",
        s.aborted
    );
}

#[test]
fn kdf_labels_derives_both_keys_and_verifies_the_mac() {
    on_both(kdf_labels_derives_both_keys);
}

fn kdf_labels_derives_both_keys(frontend: Frontend) {
    let root = example(frontend, "kdf_labels.mb");
    let g = generate(&root);
    let s = honest(&root, &g);
    let (ek, mk) = (var(&g, &s, "Client", "ek"), var(&g, &s, "Client", "mk"));
    assert_ne!(ek, mk);
    assert_eq!(var(&g, &s, "Server", "ek"), ek);
    let schemes = LangSchemes::new().unwrap();
    let ikm = var(&g, &s, "Client", "ikm");
    let item = [&[3u8, 32, 0, 0, 0][..], ikm].concat();
    let prk = schemes.hmac(b"salt", &item).unwrap();
    let info = [&[5u8, 3, 0, 0, 0][..], b"mac"].concat();
    assert_eq!(schemes.hkdf_expand(&prk, &info, 32).unwrap(), mk);
}

#[test]
fn a_groupless_hash_uses_the_no_group_domain() {
    on_both(a_groupless_hash_has_no_group_domain);
}

fn a_groupless_hash_has_no_group_domain(frontend: Frontend) {
    use milkybar_core::group::Profile;
    use milkybar_core::term::{Value, hash};
    let root = example(frontend, "hash_commit.mb");
    let g = generate(&root);
    assert_eq!(g.backend.profile, Profile::NONE);
    let s = honest(&root, &g);
    let items = ["choice", "blind"].map(|v| Value::Bytes(var(&g, &s, "Alice", v).to_vec()));
    let digest = |p: Profile| match hash(p, false, "commit", &items) {
        Some(Value::Bytes(b)) => b,
        other => panic!("{other:?}"),
    };
    assert_eq!(var(&g, &s, "Alice", "c"), digest(Profile::NONE).as_slice());
    assert_ne!(digest(Profile::NONE), digest(Profile::LEGACY));
    assert_ne!(digest(Profile::NONE), digest(Profile::SECP256K1));
}

#[test]
fn an_ed25519_signature_verifies_and_matches_the_engine_scheme() {
    on_both(an_ed25519_signature_matches_the_engine_scheme);
}

fn an_ed25519_signature_matches_the_engine_scheme(frontend: Frontend) {
    let root = example(frontend, "signed_dh.mb");
    let g = generate(&root);
    assert!(uses_module(&root, &g, "S", "sig", "mbs_ed25519"));
    assert!(g.libraries.is_empty());
    assert_eq!(
        g.messages.iter().find(|m| m.var == "t").unwrap().ty,
        Ty::Bytes(64)
    );
    let s = honest(&root, &g);
    let schemes = LangSchemes::new().unwrap();
    let ssk = var(&g, &s, "Server", "ssk");
    let vk = var(&g, &s, "Server", "vk");
    assert_eq!(schemes.asym("ed25519", "pk", &[ssk]).unwrap(), vk);
    let sent = g.messages.iter().position(|m| m.var == "e").unwrap();
    let e = s.sent[sent].as_deref().unwrap();
    let msg = [&[5u8, 2, 0, 0, 0][..], b"dh", &[2u8, 32, 0, 0, 0], e].concat();
    let t = schemes.asym("ed25519", "sign", &[ssk, &msg]).unwrap();
    assert_eq!(var(&g, &s, "Server", "t"), t.as_slice());
    assert_eq!(
        schemes.asym("ed25519", "verify", &[vk, &msg, &t]).unwrap(),
        [1]
    );
}

#[test]
fn signatures_the_vm_cannot_run_are_refused() {
    on_both(only_signatures_without_an_implementation_are_refused);
}

fn is_refused(root: &Root, why: &str) {
    let err = root.lower(&isa_2()).map(|_| ()).unwrap_err();
    assert!(err.contains(why), "{err}");
}

fn only_signatures_without_an_implementation_are_refused(frontend: Frontend) {
    let body = |group: &str, scheme: &str| {
        format!(
            "protocol P {{ group G = {group}; sig S = {scheme};
               role A {{ secret sk = random(S.Sk); public vk = S.pk(sk); }}
               role B {{ knows A.vk; }}
               step s {{ A {{ let t = S.sign(sk, \"m\"); }} A -> B: t; B {{ assert S.verify(vk, \"m\", t); }} }}
               goal secrecy A.sk; }}"
        )
    };
    let der = frontend.read(&body("Ristretto255", "ecdsa_secp256k1"));
    let why = match frontend {
        Frontend::Legacy => "DER signatures have no fixed length",
        Frontend::Unified => "`ecdsa_secp256k1` has no implementation for the VM",
    };
    is_refused(&der.unwrap(), why);
    let secp = "Secp256k1 encoding sec1_compressed hash sha256";
    for (group, scheme) in [(secp, "ed25519"), ("Ristretto255", "bip340")] {
        let root = frontend.read(&body(group, scheme)).unwrap();
        let (g, _) =
            (root.lower(&isa_2())).unwrap_or_else(|e| panic!("{group} + {scheme} lower: {e}"));
        let module = format!("mbs_{scheme}");
        assert!(uses_module(&root, &g, "S", "sig", &module));
        assert!(g.libraries.is_empty());
    }
    let two_sigs = "protocol P {
        group G = Ristretto255;
        sig S1 = ed25519;
        sig S2 = bip340;
        role A {
            secret sk1 = random(S1.Sk); public vk1 = S1.pk(sk1);
            secret sk2 = random(S2.Sk); public vk2 = S2.pk(sk2);
        }
        role B { knows A.vk1; knows A.vk2; }
        step s {
            A { let t1 = S1.sign(sk1, \"m\"); let t2 = S2.sign(sk2, \"m\"); }
            A -> B: t1; A -> B: t2;
            B { assert S1.verify(vk1, \"m\", t1); assert S2.verify(vk2, \"m\", t2); }
        }
        goal secrecy A.sk1;
    }";
    let root = frontend.read(two_sigs).unwrap();
    let (g, _) = (root.lower(&isa_2())).unwrap_or_else(|e| panic!("ed25519 + bip340 lower: {e}"));
    assert!(uses_module(&root, &g, "S1", "sig", "mbs_ed25519"));
    assert!(uses_module(&root, &g, "S2", "sig", "mbs_bip340"));
    assert!(g.libraries.is_empty());
}

#[test]
fn a_dhkem_session_agrees_with_the_engine_scheme() {
    on_both(a_dhkem_session_matches_the_engine_scheme);
}

fn a_dhkem_session_matches_the_engine_scheme(frontend: Frontend) {
    let root = example(frontend, "kem_static.mb");
    let g = generate(&root);
    let module = "dhkem_x25519_hkdf_sha256";
    assert!(uses_module(&root, &g, "Q", "kem", module));
    let s = honest(&root, &g);
    let k = var(&g, &s, "Client", "k");
    assert_eq!(var(&g, &s, "Server", "k"), k);
    let schemes = LangSchemes::new().unwrap();
    let kem =
        |op: &str, args: &[&[u8]]| schemes.asym("dhkem_x25519_hkdf_sha256", op, args).unwrap();
    let (sk, c) = (var(&g, &s, "Server", "sk"), var(&g, &s, "Client", "c"));
    assert_eq!(kem("decaps", &[sk, c]), k);
    assert_eq!(
        kem(
            "key",
            &[var(&g, &s, "Client", "pk"), var(&g, &s, "Client", "r")]
        ),
        k
    );
    assert!(kem("decaps", &[sk, &[0u8; 32]]).is_empty());

    let cm = g.messages.iter().position(|m| m.var == "c").unwrap();
    let mut zero = |m: usize, b: &[u8]| {
        Some(if m == cm {
            vec![0u8; b.len()]
        } else {
            b.to_vec()
        })
    };
    let s = run(&root, &g, &mut zero);
    let server = g.roles.iter().position(|r| r.name == "Server").unwrap();
    let site = match &s.aborted[server] {
        Some(Abort::Rejected(site)) => site,
        other => panic!("{other:?}"),
    };
    assert_eq!(site.kind, AssertKind::Decrypt);
}

#[test]
fn ml_kem_is_refused() {
    on_both(|frontend| {
        let why = match frontend {
            Frontend::Legacy => "ML-KEM stays symbolic",
            Frontend::Unified => "`ml_kem_768` has no implementation for the VM",
        };
        is_refused(&example(frontend, "kem_static_mlkem.mb"), why);
    });
}
