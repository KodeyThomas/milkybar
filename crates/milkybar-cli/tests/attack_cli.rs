//! CLI checks for `milkybar attack` and `milkybar run`.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn milkybar(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_milkybar"))
        .current_dir(root())
        .args(args)
        .output()
        .expect("run milkybar")
}

fn attack(args: &[&str]) -> Output {
    milkybar(&[&["attack"], args].concat())
}

/// `examples/goals/schnorr_fiat_shamir.mb` with its goals replaced by `goals`.
fn schnorr_with_goals(name: &str, goals: &str) -> PathBuf {
    let source = std::fs::read_to_string(root().join("examples/goals/schnorr_fiat_shamir.mb"))
        .expect("read example");
    let body = &source[..source.find("    goal ").expect("has goals")];
    let path =
        std::env::temp_dir().join(format!("milkybar-attack-{}-{name}.mb", std::process::id()));
    std::fs::write(&path, format!("{body}{goals}}}\n")).expect("write protocol");
    path
}

fn code(o: &Output) -> i32 {
    o.status.code().expect("exited")
}

#[test]
fn exit_codes_follow_the_verdicts() {
    assert_eq!(code(&attack(&["examples/goals/schnorr_fiat_shamir.mb"])), 0);
    assert_eq!(
        code(&attack(&["examples/corpus/vacuous_corrupt_goal.mb"])),
        0
    );
    assert_eq!(code(&attack(&["examples/goals/bad_nonce_reuse.mb"])), 2);
    let unsupported = schnorr_with_goals("zk", "    goal zero_knowledge Prover.x;\n");
    assert_eq!(code(&attack(&[unsupported.to_str().unwrap()])), 3);
    let none = schnorr_with_goals("none", "");
    assert_eq!(code(&attack(&[none.to_str().unwrap()])), 3);
    let _ = [unsupported, none].map(std::fs::remove_file);
}

#[test]
fn usage_and_parse_errors_exit_1() {
    let file = "examples/goals/schnorr_fiat_shamir.mb";
    assert_eq!(code(&attack(&[file, "--budget"])), 1);
    assert_eq!(code(&attack(&[file, "--nope"])), 1);
    assert_eq!(
        code(&attack(&[file, "--json", "--no-confirm-vm", "--gas", "5"])),
        1
    );
    assert_eq!(code(&attack(&["examples/no-such-file.mb"])), 1);
    let broken = schnorr_with_goals("broken", "    goal goal;\n");
    assert_eq!(code(&attack(&[broken.to_str().unwrap()])), 1);
    let _ = std::fs::remove_file(broken);
}

#[test]
fn a_seed_reproduces_the_output() {
    let seed = "0x000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
    // A small budget keeps the attack cheap and makes it sample configurations at random.
    for args in [
        [
            "attack",
            "examples/goals/schnorr.mb",
            "--seed",
            seed,
            "--budget",
            "4",
        ]
        .as_slice(),
        &["run", "examples/goals/schnorr.mb", "--seed", seed],
    ] {
        let cmd = args[0];
        let (a, b) = (milkybar(args), milkybar(args));
        assert!(!a.stdout.is_empty());
        assert_eq!(a.stdout, b.stdout, "{cmd}");
        assert_eq!(a.stderr, format!("seed: {seed}\n").into_bytes(), "{cmd}");
    }
}

#[test]
fn an_unseeded_run_prints_a_seed_that_reproduces_it() {
    let first = milkybar(&["run", "examples/goals/schnorr.mb"]);
    let stderr = String::from_utf8(first.stderr).unwrap();
    let seed = stderr.strip_prefix("seed: ").unwrap().trim_end();
    let again = milkybar(&["run", "examples/goals/schnorr.mb", "--seed", seed]);
    assert_eq!(first.stdout, again.stdout);
    assert_ne!(
        first.stdout,
        milkybar(&["run", "examples/goals/schnorr.mb"]).stdout
    );
    assert_eq!(
        code(&milkybar(&[
            "run",
            "examples/goals/schnorr.mb",
            "--seed",
            "0x12"
        ])),
        1
    );
    assert_eq!(
        code(&attack(&["examples/goals/schnorr.mb", "--seed", "0x12"])),
        1
    );
}

/// `--json` reports the same goals and verdicts as the text report, one object per line.
#[test]
fn json_matches_the_text_report() {
    let seed = "0x000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
    for file in ["bad_nonce_reuse", "schnorr", "unbound_echo"] {
        let file = format!("examples/goals/{file}.mb");
        let text = attack(&[&file, "--seed", seed, "--budget", "4"]);
        let json = attack(&[&file, "--seed", seed, "--budget", "4", "--json"]);
        assert_eq!(code(&text), code(&json));
        let field = |line: &str, key: &str| {
            let rest = &line[line.find(&format!("\"{key}\":\"")).unwrap() + key.len() + 4..];
            rest[..rest.find('"').unwrap()].to_string()
        };
        let from_json: Vec<String> = String::from_utf8(json.stdout)
            .unwrap()
            .lines()
            .map(|l| {
                assert!(l.starts_with('{') && l.ends_with('}'));
                assert_eq!(
                    l.contains("\"attack_trace\""),
                    field(l, "verdict") == "ATTACK"
                );
                format!("{}  {}", field(l, "goal"), field(l, "verdict"))
            })
            .collect();
        let from_text: Vec<String> = String::from_utf8(text.stdout)
            .unwrap()
            .lines()
            .filter_map(|l| l.trim_start().strip_prefix("line "))
            .map(|l| l.split_once(": ").unwrap().1.to_string())
            .collect();
        assert!(!from_json.is_empty());
        assert_eq!(from_json, from_text, "{file}");
    }
}

#[test]
fn every_subcommand_has_help() {
    for path in [
        &["lex"][..],
        &["parse"],
        &["check"],
        &["run"],
        &["vm-run"],
        &["attack"],
        &["explain"],
        &["lang"],
        &["lang", "check"],
        &["lang", "run"],
        &["lang", "ir"],
        &["lang", "audit"],
        &["compile"],
        &["fuzz"],
        &["lower"],
        &["lower", "compile"],
        &["lower", "run"],
        &["lower", "exec"],
        &["lower", "ct"],
        &["lower", "run-tests"],
    ] {
        let name = path.join(" ");
        for flag in ["--help", "-h"] {
            let out = milkybar(&[path, &[flag]].concat());
            assert_eq!(code(&out), 0, "{name} {flag}");
            let text = String::from_utf8(out.stdout).unwrap();
            assert!(
                text.starts_with(&format!("Usage: milkybar {name} ")),
                "{name}: {text}"
            );
        }
        assert_eq!(
            milkybar(&[&["help"], path].concat()).stdout,
            milkybar(&[path, &["--help"]].concat()).stdout,
            "{name}"
        );
    }
    let attack_help = String::from_utf8(milkybar(&["attack", "--help"]).stdout).unwrap();
    assert!(attack_help.contains("--engine"), "{attack_help}");
    let run_help = String::from_utf8(milkybar(&["run", "--help"]).stdout).unwrap();
    assert!(!run_help.contains("--engine"), "{run_help}");
    let all = String::from_utf8(milkybar(&["--help"]).stdout).unwrap();
    assert!(all.contains("attack <file.mb>") && all.contains("lower ct <file.mb>"));
    assert_eq!(code(&milkybar(&[])), 1);
}

#[test]
fn the_header_marks_undeclared_threat_settings_default() {
    let stdout = |file: &str| String::from_utf8(attack(&[file]).stdout).unwrap();
    let threat = |out: &str| {
        let line = out.lines().find(|l| l.starts_with("  threat: "));
        line.expect("threat line").to_string()
    };
    let declared = stdout("examples/goals/schnorr.mb");
    assert!(
        declared
            .lines()
            .nth(1)
            .unwrap()
            .starts_with("  model: sessions run one after another")
    );
    assert_eq!(
        threat(&declared),
        "  threat: sessions 2, network active, corrupt none (default), leaks none (default)"
    );
    assert_eq!(
        threat(&stdout("examples/docs/corrupt_goal.mb")),
        "  threat: sessions 1 (default: a HOLDS from the search covers 1 session; declare `threat { sessions <Role> = N; }` for more), network active (default), corrupt Alice, leaks none (default)"
    );
    let json = attack(&["examples/goals/schnorr.mb", "--json"]);
    let stderr = String::from_utf8(json.stderr).unwrap();
    assert!(stderr.contains("\nnote: model: ") && stderr.contains("\nnote: threat: sessions 2,"));
}

/// `A*B*C*P` from public products `A`, `B`, `C` and public point `P` is public, but the point
/// closure multiplies a point by one scalar row at a time, so it cannot derive it. That was a
/// false HOLDS; the fragment check now reports the gap. The siblings are `A*B*P`, a hash over
/// it, and an unknown scalar on a second generator.
#[test]
fn point_targets_outside_the_closure_fragment_are_unknown() {
    let cases = [
        (
            "public C = u * v; public P = t * G;",
            "A * B * C * P",
            "degree 7",
        ),
        ("public P = t * G;", "A * B * P", "degree 5"),
        ("public P = t * G;", "hash(\"k\", A * B * P)", "degree 5"),
        ("", "A * H", "first generator"),
    ];
    for (i, (publics, key, note)) in cases.into_iter().enumerate() {
        let path =
            std::env::temp_dir().join(format!("milkybar-attack-{}-frag{i}.mb", std::process::id()));
        std::fs::write(
            &path,
            format!(
                "protocol P {{ group G = Ristretto255; group H = Ristretto255;
  role Alice {{
    secret x = random(Scalar); secret y = random(Scalar); secret z = random(Scalar);
    secret w = random(Scalar); secret u = random(Scalar); secret v = random(Scalar);
    secret t = random(Scalar);
    public A = x * y; public B = z * w; {publics}
    let K = {key};
  }}
  threat {{ sessions Alice = 1; network active; }}
  goal secrecy Alice.K; }}\n"
            ),
        )
        .expect("write protocol");
        let out = attack(&[path.to_str().unwrap()]);
        let text = String::from_utf8_lossy(&out.stdout);
        let line = text
            .lines()
            .find(|l| l.contains("secrecy Alice.K"))
            .expect("goal line");
        assert!(line.contains("UNKNOWN"), "{key}: {text}");
        assert!(
            text.contains("affine closure cannot be shown complete") && text.contains(note),
            "{key}: {text}"
        );
        std::fs::remove_file(path).expect("remove protocol");
    }
}

const SEED: &str = "0x1111111111111111111111111111111111111111111111111111111111111111";

/// Each goal's line and verdict, from the text report.
fn verdicts(o: &Output) -> Vec<String> {
    let out = String::from_utf8_lossy(&o.stdout);
    let kinds = ["HOLDS", "ATTACK", "UNKNOWN", "UNSUPPORTED", "VACUOUS"];
    (out.lines())
        .filter(|l| l.starts_with("  line ") && kinds.iter().any(|k| l.ends_with(k)))
        .map(String::from)
        .collect()
}

/// `--engine vm` and `--engine both` give the AST engine's verdicts on a protocol the
/// symbolic VM summarizes whole, and name the engine in the header and in JSON.
#[test]
fn the_vm_engine_agrees_where_it_summarizes() {
    let file = "examples/goals/schnorr.mb";
    let ast = attack(&[file, "--seed", SEED]);
    for engine in ["vm", "both"] {
        let o = attack(&[file, "--seed", SEED, "--engine", engine]);
        assert_eq!(code(&o), code(&ast), "{engine}");
        assert_eq!(verdicts(&o), verdicts(&ast), "{engine}");
        let out = String::from_utf8_lossy(&o.stdout);
        assert!(out.contains(&format!("  engine: {engine}\n")), "{out}");
        assert!(!out.contains("engines "), "{out}");
        let json = attack(&[file, "--seed", SEED, "--engine", engine, "--json"]);
        let json = String::from_utf8_lossy(&json.stdout);
        assert!(
            json.lines()
                .all(|l| l.contains(&format!("\"engine\":\"{engine}\"")))
        );
    }
    assert!(!String::from_utf8_lossy(&ast.stdout).contains("engine:"));
    assert_eq!(code(&attack(&[file, "--engine", "nope"])), 1);
}

/// Where the summary has a gap the VM engine is `UNKNOWN`; under `both` the AST engine's
/// confirmed `ATTACK` stands and the disagreement is printed, in text and in JSON.
#[test]
fn both_engines_keep_an_attack_and_print_the_disagreement() {
    // A constant state scalar (`k = 0`) is a summary gap.
    let file = "examples/corpus/nonce_fixed_zero.mb";
    let vm = attack(&[file, "--seed", SEED, "--engine", "vm"]);
    assert_eq!(code(&vm), 3);
    assert!(verdicts(&vm).iter().all(|v| v.ends_with("UNKNOWN")));
    let both = attack(&[file, "--seed", SEED, "--engine", "both"]);
    assert_eq!(code(&both), 2);
    assert_eq!(verdicts(&both), verdicts(&attack(&[file, "--seed", SEED])));
    let out = String::from_utf8_lossy(&both.stdout);
    assert!(out.contains("engines differ: ast ATTACK"), "{out}");
    assert!(out.contains("vm: confirmed on vm-isa-2"), "{out}");
    let json = attack(&[file, "--seed", SEED, "--engine", "both", "--json"]);
    let json = String::from_utf8_lossy(&json.stdout);
    assert!(json.contains(r#""engines":{"#), "{json}");
    assert!(json.contains(r#""conflict":false"#), "{json}");
}
