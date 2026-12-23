mod common;
#[path = "common/expression.rs"]
mod expression;
#[path = "common/families.rs"]
mod families;
#[path = "common/frontend.rs"]
mod frontend;
#[path = "common/input.rs"]
mod input;
#[path = "common/judge.rs"]
mod judge;
#[path = "common/meaning.rs"]
mod meaning;
#[path = "common/parsed.rs"]
mod parsed;
#[path = "common/saved.rs"]
mod saved;
#[path = "../../milkybar-core/tests/common/trees.rs"]
mod trees;

use std::collections::BTreeMap;

use common::{protocol_files, repo_root};
use families::{
    Asymmetric, Buffers, Builtins, Bytes, Family, Goals, Group, Hash, Helpers, Labels, Needs, Root,
    Scan, Secp256k1, Secrecy, Setup, Shapes, State, Statements, Symmetric, Timed, Types,
    legacy_roots, protocol_needs,
};
use frontend::{Settled, settle};
use judge::judge_all;
use meaning::{Difference, compare, schedule};
use milkybar_core::span::Severity;
use milkybar_core::{analyzer, ast, lexer, parser, span};
use milkybar_lang::Diagnostic;
use milkybar_proto::manifest::sha256_hex;
use milkybar_proto::plan::legacy;
use trees::entries;

fn unified(path: &str, legacy: &str) -> Result<(String, Settled), Diagnostic> {
    let text = milkybar_convert::convert(legacy).unwrap_or_else(|e| panic!("{path}: {e:?}"));
    let settled = settle(path, &text)?;
    Ok((text, settled))
}

fn listed(differences: &[Difference]) -> String {
    let lines: Vec<_> = differences.iter().map(Difference::to_string).collect();
    lines.join("\n")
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
                Ok(compare(
                    &root.path,
                    &parsed::legacy(source),
                    &text,
                    &settled,
                ))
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

const INLINE: &str = "crates/milkybar-cli/tests/inline";
const INLINE_TREES: &str = include_str!("inline/trees.txt");

fn read(path: &str) -> String {
    std::fs::read_to_string(repo_root().join(path)).unwrap_or_else(|e| panic!("{path}: {e}"))
}

#[test]
fn the_saved_inline_protocols_are_those_of_the_legacy_parser_and_the_converter() {
    let names = protocol_files(&repo_root().join(INLINE).join("legacy"));
    let entries = entries(INLINE_TREES);
    assert_eq!(names.len(), entries.len());
    for (name, entry) in names.iter().zip(&entries) {
        let source = read(&format!("{INLINE}/legacy/{name}"));
        assert_eq!(entry.name, format!("inline/{name}"));
        assert_eq!(entry.sha256, sha256_hex(source.as_bytes()), "{name}");
        let tree = parser::parse_str(&source).unwrap_or_else(|e| panic!("{name}: {e:?}"));
        assert_eq!(entry.text, trees::write(&tree), "{name}");
        assert_eq!(entry.tree(), Some(tree), "{name}");
        let converted = milkybar_convert::convert(&source);
        let converted = converted.unwrap_or_else(|e| panic!("{name}: {e:?}"));
        assert_eq!(read(&format!("{INLINE}/{name}")), converted, "{name}");
    }
}

#[test]
fn the_saved_errors_are_those_of_the_legacy_parser() {
    let mut names = saved::refused().collect::<Vec<_>>();
    names.sort_unstable();
    let texts = "crates/milkybar-cli/tests/conversion";
    let without_a_tree: Vec<_> = protocol_files(&repo_root().join(texts))
        .into_iter()
        .filter(|name| parser::parse_str(&read(&format!("{texts}/{name}"))).is_err())
        .collect();
    assert_eq!(names, without_a_tree);
    for name in names {
        let source = read(&format!("{texts}/{name}"));
        let (kept, live) = (saved::legacy(name, source.clone()), parsed::legacy(source));
        assert_eq!(kept.findings(), live.findings(), "{name}");
    }
}

#[test]
fn the_legacy_plan_of_a_protocol_without_values_has_the_saved_schedule() {
    let source = read(&format!("{INLINE}/legacy/stateless.mb"));
    let legacy = |source: &str| {
        let protocol = parser::parse_str(source).unwrap();
        schedule(&legacy::translate(&protocol).unwrap().sequence)
    };
    let (_, settled) = unified("stateless.mb", &source).unwrap();
    let program = settled.unwrap();
    let sequence = &program.plan().unwrap().sequence;
    assert_eq!(schedule(sequence), legacy(&source));
    for (from, to) in [
        (" verify A {}", ""),
        ("verify A {}", "verify A {} verify B {}"),
    ] {
        let changed = source.replace(from, to);
        assert_ne!(changed, source);
        let same = schedule(sequence) == legacy(&changed);
        assert_eq!(same, !to.is_empty(), "{changed}");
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
