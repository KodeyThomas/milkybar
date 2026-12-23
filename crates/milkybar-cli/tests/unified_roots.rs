mod common;
#[path = "common/families.rs"]
mod families;
#[path = "common/frontend.rs"]
mod frontend;
#[path = "common/frozen.rs"]
mod frozen;
#[path = "common/judge.rs"]
mod judge;
#[path = "common/meaning.rs"]
mod meaning;

use std::collections::{BTreeMap, BTreeSet};

use common::repo_root;
use families::{
    Asymmetric, Buffers, Builtins, Bytes, Family, Goals, Group, Hash, Helpers, Labels, Needs, Root,
    Scan, Secp256k1, Secrecy, Setup, Shapes, State, Statements, Symmetric, Timed, Types,
    legacy_roots, protocol_needs,
};
use frontend::{Settled, settle};
use frozen::Frozen;
use judge::judge_all;
use meaning::{Difference, Legacy, compare, schedule};
use milkybar_core::ast::Protocol;
use milkybar_core::attack::{AttackOptions, attack};
use milkybar_core::drbg::Sha256CtrDrbg;
use milkybar_core::span::Severity;
use milkybar_core::{analyzer, lexer, parser};
use milkybar_lang::Diagnostic;
use milkybar_proto::plan::{Program, legacy};

fn unified(path: &str, legacy: &str) -> Result<(String, Settled), Diagnostic> {
    let text = milkybar_convert::convert(legacy).unwrap_or_else(|e| panic!("{path}: {e:?}"));
    let settled = settle(path, &text)?;
    Ok((text, settled))
}

fn same_meaning(path: &str, old: &Legacy, legacy: &str) -> Settled {
    let (text, settled) = unified(path, legacy).unwrap_or_else(|d| panic!("{path}: {d:?}"));
    let differences = compare(path, old, &text, &settled);
    assert!(differences.is_empty(), "{}", listed(&differences));
    settled
}

fn listed(differences: &[Difference]) -> String {
    let lines: Vec<_> = differences.iter().map(Difference::to_string).collect();
    lines.join("\n")
}

/// The unified program of a protocol that both frontends run, with the kept sessions of
/// `inline/PATH`.
fn accepted(path: &str, legacy: &str) -> Program {
    let sessions = Frozen::read("sessions");
    let kept = (sessions.get(&format!("inline/{path}"))).unwrap_or_else(|e| panic!("{e}"));
    let old = Legacy::new(legacy.into()).with_sessions(kept.lines.clone());
    same_meaning(path, &old, legacy).unwrap_or_else(|d| panic!("{path}: {d:?}"))
}

fn is_refused(legacy: &str) -> bool {
    same_meaning("refused.mb", &Legacy::new(legacy.into()), legacy).is_err()
}

fn probe(family: Family) -> &'static str {
    match family {
        Types | Statements | Buffers | Labels | Builtins => {
            panic!("no protocol root needs {family:?}")
        }
        Setup => {
            "protocol P {
                role A { secret k = false; knows B.on; }
                role B { public on = true; let c = on; }
                step s { B { let d = c; } B -> A: d; }
                verify A { assert d == on; }
            }"
        }
        Group => {
            "protocol P {
                group G = Ristretto255;
                role A { secret x = random(Scalar); let X = inv(x) * G; }
                role B {}
                step s { A { let same = X + G == 2 * X; } A -> B: same; }
                verify B { assert same; }
            }"
        }
        Secrecy => {
            "protocol P {
                role A { secret k = true; }
                role B {}
                step s { reveal A -> B: k; }
            }"
        }
        Goals | Scan => {
            "protocol P {
                role A { let on = true; }
                role B {}
                step s { A -> B: on; }
                verify B { assert on; }
                threat { sessions A = 1, B = 1; network active; }
                goal agreement B accepts with A on { on };
            }"
        }
        Bytes => {
            r#"protocol P {
                role A { nonce n = random(Bytes); let b: Bytes<4> = 0x0102 ++ b"cd"; let h = b[0..2]; }
                role B {}
                step s { A -> B: h; }
            }"#
        }
        Hash => {
            r#"protocol P {
                hash H = sha256;
                role A { let h = H.hash("t", 0x01); let same = h == hash("t", 0x01); }
                role B {}
                step s { A -> B: h, same; }
            }"#
        }
        Shapes => {
            "protocol P {
                role A { let on = true; }
                verify A {}
                verify { assert A.on; }
            }"
        }
        Helpers => {
            "protocol P {
                group G = Ristretto255;
                fn twice(x: Scalar) -> Point { let y = x + x; y * G }
                role A { let X = twice(3); }
                role B {}
                step s { A -> B: X; }
            }"
        }
        Secp256k1 => {
            "protocol P {
                group G = Secp256k1 encoding sec1_compressed hash sha256;
                role A { let x: Scalar = 2; let X = x * G; }
                role B {}
                step s { A -> B: X; }
            }"
        }
        Symmetric => {
            "protocol P {
                mac M = hmac_sha256;
                psk k: M.Key shared A, B;
                role A { let t = M.mac(k, 0x01); }
                role B { let t = M.mac(k, 0x01); }
                step s { B { assert t == t; } }
            }"
        }
        Asymmetric => {
            "protocol P {
                sig S = ed25519;
                role A { secret sk = random(S.Sk); public pk = S.pk(sk); }
                role B { knows A.pk; }
                step s { B { assert pk == pk; } }
            }"
        }
        State => {
            "protocol P {
                role A { state public n: Counter = 0; }
                role B {}
                step s { A { set n = n + 1; let b = be_bytes(n); } A -> B: b; }
            }"
        }
        Timed => {
            "protocol P {
                role A { let on = true; }
                role B {}
                step s { A -> B: on; }
                threat { corrupt B after step s; }
                goal secrecy A.on forward after step s;
            }"
        }
    }
}

fn landed(needed: &Needs) -> Needs {
    let accepts = |family: &Family| match unified("probe.mb", probe(*family)) {
        Ok((_, Ok(_))) => true,
        Err(_) => false,
        Ok((_, Err(errors))) => panic!("the probe of {family:?} is wrong: {errors:?}"),
    };
    needed.iter().copied().filter(accepts).collect()
}

#[test]
fn every_legacy_root_is_accepted_rejected_alike_or_waits_for_a_family() {
    let (roots, _) = legacy_roots();
    let needed: Needs = roots.iter().flat_map(|r| &r.needs).copied().collect();
    let landed = landed(&needed);
    let judge = |root: &Root| -> Result<Vec<Difference>, Needs> {
        let source = std::fs::read_to_string(repo_root().join(&root.path)).expect("example");
        let missing: Needs = root.needs.difference(&landed).copied().collect();
        match unified(&root.path, &source) {
            Ok((text, settled)) => {
                assert!(
                    missing.is_empty(),
                    "{}: settled although the probe of {missing:?} is refused",
                    root.path
                );
                assert_eq!(root.accepted, settled.is_ok(), "{}", root.path);
                Ok(compare(&root.path, &Legacy::new(source), &text, &settled))
            }
            Err(error) => {
                assert!(
                    !missing.is_empty(),
                    "{}: every family it needs has landed, but: {}",
                    root.path,
                    error.message
                );
                Err(missing)
            }
        }
    };
    let (mut compared, mut differences) = (0, Vec::new());
    let mut waiting: BTreeMap<Needs, usize> = BTreeMap::new();
    for judged in judge_all(&roots, judge) {
        match judged {
            Ok(found) => {
                compared += 1;
                differences.extend(found);
            }
            Err(missing) => *waiting.entry(missing).or_default() += 1,
        }
    }
    println!("landed: {landed:?}");
    println!("{compared} roots compared");
    for (missing, count) in waiting {
        println!("{count} roots wait for {missing:?}");
    }
    differences.sort_by_key(Difference::to_string);
    assert!(differences.is_empty(), "{}", listed(&differences));
}

const RELAY: &str = "protocol Relay {
    step hop { A { let on = seed; let off = on == false; } A -> B: on, off; }
    role A { knows B.start; public seed = start; }
    verify B { assert (on == seed) == true; }
    step back { B { let again = on; } B -> A: again; A { assert again == on; } }
    role B { public start = true; knows A.seed; secret k = false; }
}";

#[test]
fn a_converted_protocol_over_booleans_keeps_its_schedule() {
    let program = accepted("relay.mb", RELAY);
    let sequence = &program.plan().unwrap().sequence;
    let names = sequence
        .messages
        .iter()
        .map(|m| &sequence.bindings[m.source].name);
    let names: Vec<_> = names.collect();
    assert_eq!(names, ["start", "seed", "on", "off", "again"]);

    for (from, to) in [
        ("A -> B: on, off;", "A -> B: off, on;"),
        ("B -> A: again;", "B -> A: again; B -> A: k;"),
        ("secret k = false", "secret k = random(Bytes)"),
        ("verify B {", "verify A {"),
    ] {
        let changed = RELAY.replace(from, to);
        assert_ne!(changed, RELAY);
        let protocol = parser::parse_str(&changed).unwrap();
        let changed = legacy::translate(&protocol).unwrap();
        assert_ne!(schedule(sequence), schedule(&changed.sequence), "{to}");
    }
}

const WHOLE_CHECKS: &str =
    "protocol P { verify {} role A { public on = true; } verify A {} role B { knows A.on; }
        verify { assert A.on == B.on; } verify { assert B.on; assert true; } }";

const WHOLE_CHECK_OF_A_SECRET: &str =
    "protocol P { role A { secret k = true; } role B {} step s { B { let ok = true; } }
        verify { assert A.k; } verify B {} }";

const STATELESS: &str = "protocol P { role A {} role B {} verify B { assert true; } verify A {} }";

#[test]
fn c113_c114_a_converted_protocol_keeps_its_verification() {
    accepted("whole_checks.mb", WHOLE_CHECKS);
    accepted("whole_check_of_a_secret.mb", WHOLE_CHECK_OF_A_SECRET);
    let (_, settled) = unified("stateless.mb", STATELESS).unwrap();
    let program = settled.unwrap();
    let sequence = &program.plan().unwrap().sequence;
    let legacy = |source: &str| {
        let protocol = parser::parse_str(source).unwrap();
        schedule(&legacy::translate(&protocol).unwrap().sequence)
    };
    assert_eq!(schedule(sequence), legacy(STATELESS));
    for (from, to) in [
        (" verify A {}", ""),
        ("verify A {}", "verify A {} verify B {}"),
    ] {
        let changed = STATELESS.replace(from, to);
        assert_ne!(changed, STATELESS);
        let same = schedule(sequence) == legacy(&changed);
        assert_eq!(same, !to.is_empty(), "{changed}");
    }
}

fn on_secp256k1(source: &str) -> String {
    let changed = source.replace(
        "Ristretto255;",
        "Secp256k1 encoding sec1_compressed hash sha256;",
    );
    assert_ne!(changed, source);
    changed
}

const CHAIN: &str = r#"protocol Chain {
        group G = Ristretto255;
        hash H = sha256;
        role A { secret x = random(Scalar); public X = x * G; nonce b = random(Bytes<33>); }
        role B { knows A.X; }
        step s {
            A { let c = hash("a\"\\é", x, b); let e = H.hash("e", hash("i", X, 7), 0x01)[0..5]; }
            A -> B: c, e;
            B { let k = hash_scalar("k", e, X, c); let same = hash("e", hash("i", X, 7), 0x01)[0..5] == e; }
            B -> A: k;
        }
        verify A { assert k == hash_scalar("k", e, x * G, c); }
        verify B { assert same; }
        verify { assert hash("k", A.X) == H.hash("k", B.X); }
    }"#;

#[test]
fn a_converted_protocol_over_hashes_keeps_its_meaning() {
    accepted("chain.mb", CHAIN);
    accepted("chain_secp256k1.mb", &on_secp256k1(CHAIN));
}

const SEALED: &str = r#"protocol Sealed {
    group G = Ristretto255;
    sig S = ed25519;
    sig T = bip340;
    kem Q = dhkem_x25519_hkdf_sha256;
    role A { secret sk = random(S.Sk); public vk = S.pk(sk); secret x = random(Scalar); }
    role B { knows A.vk; secret d = random(Q.Sk); public e = Q.pk(d); }
    step s {
        B { secret tk = random(T.Sk); let tv = T.pk(tk); let own = T.sign(tk, e, vk); }
        B -> A: e, tv, own;
        A {
            assert T.verify(tv, e, vk, own);
            secret r = random(Q.Coins);
            let c = Q.encaps(e, r);
            let k = Q.key(e, r);
            let t = S.sign(sk, "a\"\\é", c, x * G, 7, 0x0102);
            let hidden = S.sign(sk, x);
            let ok = S.verify(vk, x, hidden);
            let h = hash("t", vk, t, c);
        }
        A -> B: c, t, ok, h;
        reveal A -> B: hidden;
        B { let k = Q.decaps(d, c); let same = h == hash("t", vk, t, c); }
    }
    verify B { assert same; assert ok; assert S.verify(vk, "t", c, t) == false; }
    verify A { assert S.verify(vk, "a\"\\é", c, x * G, 7, 0x0102, t); }
    threat { sessions A = 1, B = 1; network active; }
    goal secrecy A.k;
    goal agreement A accepts with B on { e };
}"#;

fn sealed_with(from: &str, to: &str) -> String {
    let changed = SEALED.replacen(from, to, 1);
    assert_ne!(changed, SEALED, "{from}");
    changed
}

fn sealed_with_a_revealed_key() -> String {
    sealed_with("ok, h;", "ok, h; reveal A -> B: sk;")
}

#[test]
fn a_converted_protocol_over_signatures_and_encapsulation_keeps_its_meaning() {
    accepted("sealed.mb", SEALED);
    accepted("sealed_secp256k1.mb", &on_secp256k1(SEALED));
    accepted("sealed_revealed.mb", &sealed_with_a_revealed_key());
    for (from, to) in [
        ("reveal A -> B: hidden;", "A -> B: hidden;"),
        ("ok, h;", "ok, h, k;"),
        ("c, x * G, 7, 0x0102);", "c, x, 7, 0x0102);"),
        ("hash(\"t\", vk, t, c);", "hash(\"t\", k);"),
    ] {
        assert!(is_refused(&sealed_with(from, to)), "{to}");
    }
}

const KEYS: &str = r#"protocol Keys {
        group G = Ristretto255;
        mac M = hmac_sha256;
        kdf K = hkdf_sha256;
        aead E = chacha20_poly1305;
        psk k: E.Key shared A, B;
        psk j: M.Key shared C, B, A;
        role A { secret x = random(Scalar); public X = x * G; nonce n = random(E.Nonce); }
        role B { knows A.X; public id = random(Bytes<5>); }
        role C { knows B.id; }
        step s {
            B -> A: id;
            A { let c = E.enc(k, n, "é", x); let prk = K.extract(id, k); }
            A -> B: n, c;
            B { let y: Scalar = E.dec(k, n, "é", c); let t = M.mac(j, y, id, c, 0x0102); }
            B -> A: t; B -> C: c;
        }
        step r {
            A {
                nonce o = random(E.Nonce);
                let d = E.enc(k, o, t, X);
                let q = K.extract("salt", d, 7);
                let u: M.Key = K.expand(q, id);
                let f: E.Nonce = K.expand(q, "n");
                let e = E.enc(k, f, "k", u);
            }
            A -> B: o, d, e;
        }
        step q {
            B {
                let Y: Point = E.dec(k, o, t, d);
                let p = K.extract("salt", d, 7);
                let w: M.Key = K.expand(p, id);
                let un: E.Nonce = K.expand(p, "n");
                let v: M.Key = E.dec(k, un, "k", e);
                let same = v == w;
            }
        }
        verify A { assert t == M.mac(j, x, id, c, 0x0102); }
        verify B { assert same; assert Y == X; }
        verify C { assert M.mac(j, c) == M.mac(j, c); }
        verify { assert A.u == B.w; }
    }"#;

#[test]
fn a_converted_protocol_over_shared_keys_keeps_its_meaning() {
    accepted("keys.mb", KEYS);
    accepted("keys_secp256k1.mb", &on_secp256k1(KEYS));
    let refused = KEYS.replace("B -> A: t;", "B -> A: t; B -> A: y;");
    assert!(is_refused(&refused));
}

const FRAMES: &str = r#"protocol Frames {
            role A { public id: Bytes = random(Bytes); let tag = 0x0102 ++ b"x\"\\"; }
            role B { knows A.id; }
            step s { A { let head = tag[1..4] ++ id; } A -> B: head, tag; }
            verify B { assert head[3..35] == id; assert tag == 0x010278225c; }
            verify { assert A.head == B.head; }
        }"#;

#[test]
fn a_converted_protocol_over_byte_strings_keeps_its_meaning() {
    accepted("frames.mb", FRAMES);
}

#[test]
fn a_converted_protocol_over_state_keeps_its_meaning_and_verdicts() {
    let verdicts = |protocol: &Protocol| -> Vec<_> {
        let mut rng = Sha256CtrDrbg::new([7; 32]);
        let report = attack(protocol, &AttackOptions::default(), &mut rng).unwrap();
        (report.results.iter())
            .map(|result| format!("{} {:?}", result.goal, result.verdict))
            .collect()
    };
    for name in ["ratchet", "sequence", "sequence_unchecked"] {
        let path = format!("examples/state/{name}.mb");
        let source = std::fs::read_to_string(repo_root().join(&path)).expect("example");
        let old = Legacy::new(source.clone());
        let program = same_meaning(&path, &old, &source).unwrap_or_else(|d| panic!("{d:?}"));
        let before = verdicts(&parser::parse_str(&source).unwrap());
        assert!(!before.is_empty(), "{path}");
        let input = &program.plan().unwrap().engine_input;
        assert_eq!(before, verdicts(input), "{path}");
    }
    accepted("kept.mb", KEPT);
}

const KEPT: &str = r#"protocol Kept {
        group G = Ristretto255;
        role A {
            secret x = random(Scalar);
            state secret key: Scalar = random(Scalar);
            state public P: Point = G;
            state public n: Counter = 254;
            state public tag: Bytes<8> = 0x0102030405060708;
        }
        role B { state public seen: Counter = 0; }
        step one {
            A {
                let before = n;
                set n = n + 1;
                let b = be_bytes(n);
                set tag = b;
                set key = hash_scalar("next", key, n, before);
                set P = x * G + P;
                assert before < n;
                assert be_bytes(before) != b;
            }
            A -> B: n, P, tag;
            B { assert seen < n; assert n <= 255; set seen = n; }
        }
        step two {
            B { let ok = seen == n; } B -> A: ok;
            A { assert ok; set n = n + 1; let again = n; } A -> B: again;
        }
        verify A { assert n >= again; assert n > 254; }
        verify B { assert again != n; assert seen + 1 == again; }
        verify { assert be_bytes(A.n) == be_bytes(B.again); }
    }"#;

/// The protocols that no example holds and that both frontends run.
fn inline_protocols() -> [(&'static str, String); 12] {
    [
        ("relay.mb", RELAY.into()),
        ("whole_checks.mb", WHOLE_CHECKS.into()),
        ("whole_check_of_a_secret.mb", WHOLE_CHECK_OF_A_SECRET.into()),
        ("chain.mb", CHAIN.into()),
        ("chain_secp256k1.mb", on_secp256k1(CHAIN)),
        ("sealed.mb", SEALED.into()),
        ("sealed_secp256k1.mb", on_secp256k1(SEALED)),
        ("sealed_revealed.mb", sealed_with_a_revealed_key()),
        ("keys.mb", KEYS.into()),
        ("keys_secp256k1.mb", on_secp256k1(KEYS)),
        ("frames.mb", FRAMES.into()),
        ("kept.mb", KEPT.into()),
    ]
}

#[test]
fn print_the_sessions() {
    let printed = judge_all(&inline_protocols(), |(name, source)| {
        let lines = Legacy::new(source.clone()).sessions();
        lines.map(|lines| format!("== inline/{name}: 0\n{}\n", lines.join("\n")))
    });
    for section in printed {
        for line in section.unwrap_or_else(|e| format!("ERROR {e}")).lines() {
            println!("SESSIONS|{line}");
        }
    }
    panic!("printed");
}

#[test]
fn the_legacy_generator_still_gives_the_kept_sessions_of_each_inline_protocol() {
    let sessions = Frozen::read("sessions");
    let protocols = inline_protocols();
    let kept: BTreeSet<_> = (sessions.records.iter())
        .filter_map(|(name, record)| Some((name.strip_prefix("inline/")?, record.exit)))
        .collect();
    assert_eq!(kept, protocols.iter().map(|(name, _)| (*name, 0)).collect());
    let failures = judge_all(&protocols, |(name, source)| {
        let kept = sessions.get(&format!("inline/{name}"));
        let compared =
            kept.and_then(|kept| Legacy::new(source.clone()).same_as_kept(Some(&kept.lines)));
        compared
            .err()
            .map(|difference| format!("{name}: {difference}"))
    });
    let failures: Vec<_> = failures.into_iter().flatten().collect();
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[test]
fn a_converted_error_is_rejected_with_the_paired_code() {
    for to in ["let again = onn;", "let again = on; let again = on;"] {
        let source = RELAY.replace("let again = on;", to);
        let leak = source.replace("A -> B: on, off;", "A -> B: on, off; B -> A: k;");
        assert_ne!(leak, source);
        for source in [source, leak] {
            assert!(is_refused(&source), "{to}");
        }
    }
}

#[test]
fn a_probe_is_a_legacy_protocol_that_needs_its_family() {
    let (roots, _) = legacy_roots();
    let needed: Needs = roots.iter().flat_map(|r| &r.needs).copied().collect();
    for family in needed {
        let source = probe(family);
        let errors: Vec<_> = (analyzer::analyze(&parser::parse_str(source).unwrap()).into_iter())
            .filter(|d| d.severity == Severity::Error)
            .collect();
        assert!(errors.is_empty(), "{family:?}: {errors:?}");
        let tokens = lexer::lex(source).unwrap();
        let needs = protocol_needs(&parser::parse_raw(&tokens).unwrap());
        assert!(needs.contains(&family), "{family:?}: {needs:?}");
    }
}
