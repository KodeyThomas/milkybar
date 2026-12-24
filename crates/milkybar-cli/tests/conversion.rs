mod common;
#[path = "common/expression.rs"]
mod expression;
#[path = "common/frontend.rs"]
mod frontend;
#[path = "common/frozen.rs"]
mod frozen;
#[path = "common/input.rs"]
mod input;
#[allow(dead_code)]
#[path = "../src/json.rs"]
mod json;
#[path = "common/judge.rs"]
mod judge;
#[path = "common/meaning.rs"]
mod meaning;
#[path = "common/saved.rs"]
mod saved;
#[path = "../../milkybar-core/tests/common/trees.rs"]
mod trees;

use std::collections::BTreeSet;
use std::path::PathBuf;

use common::{protocol_files, repo_root, run_at_repo_root};
use frontend::settle;
use frozen::{Frozen, Record};
use json::Json;
use judge::judge_all;
use meaning::{Difference, Legacy, compare};
use milkybar_core::{ast, span};
use milkybar_proto::manifest::sha256_hex;

const NEVER_LEGACY_PROTOCOLS: [&str; 2] = ["lang/", "unified/"];
const OLD_TEXTS: &str = "crates/milkybar-cli/tests/conversion";
const SEED: &str = "0x5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a";

fn old_texts() -> PathBuf {
    repo_root().join(OLD_TEXTS)
}

fn read(path: PathBuf) -> String {
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

fn pair(sessions: &Frozen, name: &str) -> (Legacy, String) {
    let new = repo_root().join("examples").join(name);
    let mut old = saved::legacy(name, &read(old_texts().join(name)));
    if old.accepted().is_some() {
        let kept = sessions.get(name).unwrap_or_else(|e| panic!("{e}"));
        old = old.with_sessions(kept.lines.clone());
    }
    (old, read(new))
}

fn check(name: &str, old: &Legacy, new: &str) -> Vec<Difference> {
    let path = format!("examples/{name}");
    let settled = settle(&path, new).unwrap_or_else(|d| panic!("{path}: {}", d.message));
    compare(&path, old, new, &settled)
}

#[test]
fn every_example_that_the_unified_frontend_reads_has_its_old_text() {
    let read_by_unified: BTreeSet<String> = (protocol_files(&repo_root().join("examples")))
        .into_iter()
        .filter(|name| {
            !NEVER_LEGACY_PROTOCOLS
                .iter()
                .any(|dir| name.starts_with(dir))
        })
        .filter(|name| {
            let text = read(repo_root().join("examples").join(name));
            settle(&format!("examples/{name}"), &text).is_ok()
        })
        .collect();
    let kept: BTreeSet<String> = protocol_files(&old_texts()).into_iter().collect();
    assert!(!kept.is_empty());
    let without_old_text: Vec<_> = read_by_unified.difference(&kept).collect();
    let without_example: Vec<_> = kept.difference(&read_by_unified).collect();
    assert!(
        without_old_text.is_empty() && without_example.is_empty(),
        "examples without their old text: {without_old_text:?}; \
         old texts without a converted example: {without_example:?}"
    );
}

#[test]
fn a_converted_example_keeps_its_meaning() {
    let sessions = Frozen::read("sessions");
    let differences = judge_all(&protocol_files(&old_texts()), |name| {
        let (old, new) = pair(&sessions, name);
        check(name, &old, &new)
    });
    let differences = differences.iter().flatten();
    let failures: Vec<_> = differences.map(Difference::to_string).collect();
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[test]
fn every_legacy_protocol_without_errors_has_its_kept_sessions() {
    let (sessions, compiled) = (Frozen::read("sessions"), Frozen::read("compile"));
    let expected: BTreeSet<_> = (compiled.records.iter())
        .filter(|(_, record)| record.lines != ["rejected"])
        .map(|(name, record)| (name, i32::from(record.lines == ["unavailable"])))
        .collect();
    let kept: BTreeSet<_> = (sessions.records.iter())
        .filter(|(name, _)| !name.starts_with("inline/"))
        .map(|(name, record)| (name, record.exit))
        .collect();
    assert!(!kept.is_empty());
    assert_eq!(kept, expected);
}

#[test]
fn the_frozen_results_have_their_recorded_digests() {
    let dir = repo_root().join("crates/milkybar-cli/tests/frozen");
    let provenance = read(dir.join("provenance.txt"));
    let listed: BTreeSet<(String, String)> = (provenance.lines())
        .filter_map(|line| line.trim_start().split_once("  "))
        .filter(|(digest, file)| digest.len() == 64 && file.ends_with(".txt"))
        .map(|(digest, file)| (file.into(), digest.into()))
        .collect();
    let found: BTreeSet<_> = (std::fs::read_dir(&dir).expect("the frozen results"))
        .map(|entry| entry.expect("a frozen result").path())
        .filter(|path| !path.ends_with("provenance.txt"))
        .map(|path| {
            let bytes = std::fs::read(&path).expect("a frozen result");
            let name = path.file_name().expect("a name").to_string_lossy();
            (name.into_owned(), sha256_hex(&bytes))
        })
        .collect();
    assert_eq!(found, listed);
}

/// What a scan reports for each goal, and what it prints beside them.
fn scan(
    file: &str,
    options: &[&str],
    shown: fn(&str) -> Result<Json, String>,
) -> Result<(Record, String), String> {
    let every_value = ["--json", "--dangerously-allow-secrets", "--seed", SEED];
    let output = run_at_repo_root(&[&["scan", file], &every_value[..], options].concat());
    let exit = output.status.code().ok_or("a signal ended the scan")?;
    let goals = String::from_utf8(output.stdout).map_err(|e| format!("{file}: {e}"))?;
    let errors = String::from_utf8_lossy(&output.stderr).into_owned();
    Ok((report(exit, &goals, shown)?, errors))
}

fn report(
    exit: i32,
    goals: &str,
    shown: fn(&str) -> Result<Json, String>,
) -> Result<Record, String> {
    let lines = goals.lines().map(|goal| Ok(shown(goal)?.to_string()));
    Ok(Record {
        exit,
        lines: lines.collect::<Result<_, String>>()?,
    })
}

/// A goal without its line, and without the gas and the identity of the program that replayed it.
fn verdict(goal: &str) -> Result<Json, String> {
    let mut goal = Json::parse(goal)?;
    if let Json::Obj(fields) = &mut goal {
        fields.remove("line");
        if let Some(Json::Obj(replay)) = fields.get_mut("vm_replay") {
            replay.remove("artifact_sha256");
            replay.remove("gas");
        }
    }
    Ok(goal)
}

/// A goal with its verdict only. The reasons of the VM engine quote the program that it reads.
fn decided(goal: &str) -> Result<Json, String> {
    let goal = Json::parse(goal)?;
    let field = |name| Ok::<_, String>((name, goal.get(name)?.clone()));
    Ok(Json::obj([field("goal")?, field("verdict")?]))
}

fn same_verdicts(old: &Record, new: &Record) -> Result<(), String> {
    let (before, after) = (old.lines.len(), new.lines.len());
    if before != after {
        return Err(format!("{before} goals were reported and {after} are"));
    }
    for (before, after) in old.lines.iter().zip(&new.lines) {
        if before != after {
            return Err(format!("a goal was {before} and is {after}"));
        }
    }
    if old.exit != new.exit {
        return Err(format!("the exit was {} and is {}", old.exit, new.exit));
    }
    Ok(())
}

/// The ending of a reason that named a milestone when the results were kept, and its ending now.
struct Untagged {
    tag: &'static str,
    kept: &'static str,
    now: &'static str,
    lines: usize,
}

const UNTAGGED: [Untagged; 6] = [
    Untagged {
        tag: " (WS20 part b, M4)",
        kept: "not analysed: the protocol keeps persistent state (`state`, `set`, `Counter`, an ordering or `be_bytes`), which the engine does not yet analyse (WS20 part b, M4)",
        now: "not analysed: the protocol keeps persistent state (`state`, `set`, `Counter`, an ordering or `be_bytes`), which the engine does not yet analyse",
        lines: 3,
    },
    Untagged {
        tag: " (WS20 M5)",
        kept: " yet (WS20 M5): adversary derives Server.k (session 0): recomputable: every input of Q.key(..) is derivable (confirmed against concrete values)",
        now: " yet: adversary derives Server.k (session 0): recomputable: every input of Q.key(..) is derivable (confirmed against concrete values)",
        lines: 2,
    },
    Untagged {
        tag: " (WS20 part a §3.3)",
        kept: "and the AEAD theory knows nothing of nonce reuse (WS20 part a §3.3): 1 session(s), active network, 4 input strategies/slot, 256 configuration(s) (exhaustive), 50000000 work units (100000000 split across 2 active goal(s))",
        now: "and the AEAD theory knows nothing of nonce reuse: 1 session(s), active network, 4 input strategies/slot, 256 configuration(s) (exhaustive), 50000000 work units (100000000 split across 2 active goal(s))",
        lines: 2,
    },
    Untagged {
        tag: ", M15.8",
        kept: "symmetric theories (attack README, M15.8): `mac` and `kdf` are free functions (HMAC under one key, HKDF length-indexed), `aead` has dec(k, n, ad, enc(k, n, ad, m)) = m with unique nonces, and a `psk` is uniformly random; assumes independent random draws of at least 128 bits are uniform and unguessable",
        now: "symmetric theories (attack README): `mac` and `kdf` are free functions (HMAC under one key, HKDF length-indexed), `aead` has dec(k, n, ad, enc(k, n, ad, m)) = m with unique nonces, and a `psk` is uniformly random; assumes independent random draws of at least 128 bits are uniform and unguessable",
        lines: 5,
    },
    Untagged {
        tag: ", M15.9",
        kept: "signature and KEM theories (attack README, M15.9): `kem` has decaps(sk, encaps(pk(sk), r)) = key(pk(sk), r) with implicit rejection, and fresh coins; assumes independent random draws of at least 128 bits are uniform and unguessable",
        now: "signature and KEM theories (attack README): `kem` has decaps(sk, encaps(pk(sk), r)) = key(pk(sk), r) with implicit rejection, and fresh coins; assumes independent random draws of at least 128 bits are uniform and unguessable",
        lines: 5,
    },
    Untagged {
        tag: ", M15.9",
        kept: "signature and KEM theories (attack README, M15.9): `sig` has verify(pk(sk), m, sign(sk, m)) = true for strongly unforgeable schemes, and a signature reveals its message; `kem` has decaps(sk, encaps(pk(sk), r)) = key(pk(sk), r) with implicit rejection, and fresh coins; assumes independent random draws of at least 128 bits are uniform and unguessable",
        now: "signature and KEM theories (attack README): `sig` has verify(pk(sk), m, sign(sk, m)) = true for strongly unforgeable schemes, and a signature reveals its message; `kem` has decaps(sk, encaps(pk(sk), r)) = key(pk(sk), r) with implicit rejection, and fresh coins; assumes independent random draws of at least 128 bits are uniform and unguessable",
        lines: 2,
    },
];

/// A kept goal whose reason has an ending of `UNTAGGED`, with the ending of now, and which one.
fn untagged(goal: &str) -> Option<(usize, String)> {
    let mut parsed = Json::parse(goal).expect("a kept goal");
    assert_eq!(parsed.to_string(), goal);
    let Json::Obj(fields) = &mut parsed else {
        return None;
    };
    let Some(Json::Str(reason)) = fields.get_mut("reason") else {
        return None;
    };
    let (entry, start) = (UNTAGGED.iter().enumerate())
        .find_map(|(entry, known)| Some((entry, reason.strip_suffix(known.kept)?.len())))?;
    reason.replace_range(start.., UNTAGGED[entry].now);
    Some((entry, parsed.to_string()))
}

#[test]
fn a_kept_reason_loses_nothing_but_the_name_of_a_milestone() {
    let goal = |goal: &str, reason: &str| {
        let fields = [("goal", goal), ("reason", reason), ("verdict", "UNKNOWN")];
        Json::obj(fields.map(|(name, text)| (name, text.into()))).to_string()
    };
    for (entry, known) in UNTAGGED.iter().enumerate() {
        assert_eq!(known.kept.matches(known.tag).count(), 1, "{}", known.kept);
        assert_eq!(known.kept.replace(known.tag, ""), known.now);
        let [kept, now] = [known.kept, known.now].map(|end| format!("so far, {end}"));
        let changed = goal("secrecy A.x", &now);
        assert_eq!(
            untagged(&goal("secrecy A.x", &kept)),
            Some((entry, changed.clone()))
        );
        assert_eq!(untagged(&changed), None);
        assert_eq!(untagged(&goal(&kept, "masked")), None, "only the reason");
        for unlisted in [format!("{kept} "), kept.replace(known.tag, " (WS21)")] {
            assert_eq!(untagged(&goal("secrecy A.x", &unlisted)), None);
        }
    }
}

/// The legacy scan went on after the unknown name in this root, which has no goals.
const REJECTED_BEFORE_THE_SCAN: &str = "bad_unknown_var.mb";

fn check_scan(frozen: &Frozen, name: &str) -> Result<(), String> {
    let kept = frozen.get(name)?;
    let (new, errors) = scan(&format!("examples/{name}"), &[], verdict)?;
    if name == REJECTED_BEFORE_THE_SCAN {
        let is_rejected = kept.lines.is_empty() && new.lines.is_empty() && new.exit == 1;
        let changed = || format!("the scan gave {kept} and gives {new}: {errors}");
        return is_rejected.then_some(()).ok_or_else(changed);
    }
    same_verdicts(kept, &new).map_err(|what| format!("{what}: {errors}"))
}

fn check_engine(frozen: &Frozen, name: &str, engine: &str) -> Result<(), String> {
    let kept = frozen.get(&format!("{name} --engine {engine}"))?;
    let options = ["--engine", engine];
    let (new, errors) = scan(&format!("examples/{name}"), &options, decided)?;
    same_verdicts(kept, &new).map_err(|what| format!("{what}: {errors}"))
}

#[test]
fn a_converted_example_keeps_its_verdicts() {
    let mut frozen = Frozen::read("scan");
    let mut changed = [0; UNTAGGED.len()];
    for line in (frozen.records.values_mut()).flat_map(|kept| &mut kept.lines) {
        if let Some((entry, goal)) = untagged(line) {
            changed[entry] += 1;
            *line = goal;
        }
    }
    assert_eq!(changed, UNTAGGED.map(|known| known.lines));
    let roots = protocol_files(&old_texts());
    assert_eq!(frozen.records.len(), roots.len());
    let failures = judge_all(&roots, |name| {
        let compared = check_scan(&frozen, name);
        (compared.err()).map(|difference| format!("examples/{name}: scan: {difference}"))
    });
    let failures: Vec<_> = failures.into_iter().flatten().collect();
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// Every root with a goal on the VM engine, and the declared primitives on each engine.
#[test]
fn a_converted_example_keeps_its_verdicts_on_every_engine() {
    let (scans, frozen) = (Frozen::read("scan"), Frozen::read("engines"));
    let expected: BTreeSet<(&str, &str)> = (scans.records.iter())
        .filter(|(_, scanned)| !scanned.lines.is_empty())
        .flat_map(|(name, _)| {
            let engines = if name.starts_with("primitives/") {
                &["ast", "vm", "both"][..]
            } else {
                &["vm"]
            };
            engines.iter().map(move |engine| (name.as_str(), *engine))
        })
        .collect();
    let kept: BTreeSet<_> = (frozen.records.keys())
        .map(|key| key.split_once(" --engine ").expect("a root and an engine"))
        .collect();
    assert_eq!(kept, expected);
    let kept: Vec<_> = kept.into_iter().collect();
    let failures = judge_all(&kept, |(name, engine)| {
        let compared = check_engine(&frozen, name, engine);
        (compared.err()).map(|difference| format!("examples/{name}: {engine}: {difference}"))
    });
    let failures: Vec<_> = failures.into_iter().flatten().collect();
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[test]
fn only_a_position_and_the_replayed_program_may_change_in_a_verdict() {
    let holds = r#"{"goal":"secrecy A.x","line":4,"reason":"masked","verdict":"HOLDS"}"#;
    let violated = r#"{"goal":"secrecy A.y","line":5,"verdict":"VIOLATED","vm_replay":{"artifact_sha256":"ab","gas":7,"isa":"vm-isa-2","status":"confirmed"}}"#;
    let report = |exit, goals: String| report(exit, &goals, verdict).unwrap();
    let goals = format!("{holds}\n{violated}\n");
    let old = report(2, goals.clone());
    for (from, to, same) in [
        (r#""line":4"#, r#""line":6"#, true),
        (r#""gas":7"#, r#""gas":8"#, true),
        (r#""ab""#, r#""cd""#, true),
        ("HOLDS", "UNKNOWN", false),
        ("VIOLATED", "UNKNOWN", false),
        ("masked", "bounded", false),
        ("confirmed", "skipped", false),
        ("vm-isa-2", "vm-isa-1", false),
        ("secrecy A.x", "secrecy A.y", false),
    ] {
        assert_eq!(goals.matches(from).count(), 1, "{from}");
        let new = report(2, goals.replace(from, to));
        assert_eq!(same_verdicts(&old, &new).is_ok(), same, "{to}");
    }
    for new in [
        report(3, goals),
        report(2, format!("{violated}\n{holds}\n")),
        report(2, format!("{violated}\n")),
        report(2, format!("{holds}\n{violated}\n{violated}\n")),
    ] {
        assert!(same_verdicts(&old, &new).is_err(), "{new}");
    }
}

#[test]
fn a_changed_example_fails_at_the_stage_that_changed() {
    let changes = [
        (
            "bad_secret_leak.mb",
            "check",
            "Alice -> Bob: x",
            "reveal Alice -> Bob: x",
        ),
        (
            "bad_ecdh_leak.mb",
            "check",
            "Alice -> Bob: shared",
            "Alice -> Bob: A",
        ),
        ("bad_unknown_var.mb", "check", "nope * G", "x * G"),
        (
            "bad_mask_cancel.mb",
            "secrecy",
            "Alice -> Bob: leaked",
            "Alice -> Bob: x",
        ),
        (
            "schnorr.mb",
            "check",
            "Prover -> Verifier: s",
            "Prover -> Verifier: k",
        ),
        (
            "schnorr.mb",
            "secrecy",
            "Prover -> Verifier: s",
            "reveal Prover -> Verifier: s",
        ),
        ("schnorr.mb", "run", "let R = k * G", "let R = k * G + G"),
        (
            "bad_unblinded_hash.mb",
            "check",
            "Alice -> Bob: commitment",
            "reveal Alice -> Bob: commitment",
        ),
        (
            "commit_reveal.mb",
            "secrecy",
            "Alice -> Bob: commitment",
            "reveal Alice -> Bob: commitment",
        ),
        (
            "commit_reveal.mb",
            "run",
            "let commitment = hash(\"commit-v1\"",
            "let commitment = hash(\"commit-v2\"",
        ),
        (
            "diffie_hellman.mb",
            "scan",
            "let shared_a = hash(\"dh-session-v1\", a * B)",
            "let shared_a = hash(\"dh-session-v1\", B * a)",
        ),
        (
            "groups/diffie_hellman_secp256k1.mb",
            "run",
            "hash(\"dh-session-v1\", b * A)",
            "hash(\"dh-session-v1\", b * A, G)",
        ),
        (
            "schnorr.mb",
            "run",
            "assert s * G == R",
            "assert R == s * G",
        ),
        ("schnorr.mb", "scan", "k + c * x", "c * x + k"),
        (
            "bad_fn_inv_zero_param.mb",
            "check",
            "my_inv(0)",
            "my_inv(1)",
        ),
        (
            "bad_fn_nonce_reuse.mb",
            "secrecy",
            "return n + cs",
            "return cs",
        ),
        (
            "fn_macro_assert_dlog.mb",
            "secrecy",
            "assert pubkey(x) == P",
            "let same = pubkey(x) == P",
        ),
        (
            "fn_macro_assert_dlog.mb",
            "run",
            "let P = 42 * G",
            "let P = 43 * G",
        ),
        (
            "fn_macro_assert_dlog.mb",
            "scan",
            "return a == b",
            "return b == a",
        ),
        (
            "groups/schnorr_secp256k1.mb",
            "check",
            "Prover -> Verifier: s",
            "Prover -> Verifier: k",
        ),
        (
            "groups/schnorr_secp256k1.mb",
            "secrecy",
            "Prover -> Verifier: s",
            "reveal Prover -> Verifier: s",
        ),
        (
            "groups/schnorr_secp256k1.mb",
            "run",
            "let R = k * G",
            "let R = k * G + G",
        ),
        (
            "goals/schnorr.mb",
            "scan",
            "network active;",
            "network passive;",
        ),
        (
            "goals/schnorr.mb",
            "scan",
            "network active;",
            "network active; interleave;",
        ),
        (
            "goals/schnorr.mb",
            "scan",
            "goal secrecy Prover.x;",
            "goal secrecy Prover.k;",
        ),
        ("goals/schnorr.mb", "scan", "goal secrecy Prover.x;", ""),
        ("goals/schnorr.mb", "scan", " };\n}", " } non_injective;\n}"),
        ("docs/corrupt_goal.mb", "scan", "corrupt Alice; ", ""),
        (
            "primitives/signed_kem.mb",
            "run",
            "S.sign(ssk, \"offer\", epk)",
            "S.sign(ssk, b\"offer\", epk)",
        ),
        (
            "primitives/kem_static_mlkem.mb",
            "scan",
            "goal secrecy Client.k;",
            "goal secrecy Client.r;",
        ),
        (
            "primitives/psk_corrupt.mb",
            "check",
            "Client -> Server: c;",
            "Client -> Server: c; Client -> Server: k;",
        ),
        (
            "primitives/psk_corrupt.mb",
            "secrecy",
            "Client -> Server: c;",
            "reveal Client -> Server: c;",
        ),
        ("primitives/psk_corrupt.mb", "scan", " corrupt Server;", ""),
        (
            "primitives/kdf_labels.mb",
            "run",
            "E.enc(ek, n, \"data\", m)",
            "E.enc(ek, n, \"date\", m)",
        ),
        (
            "corpus/okamoto.mb",
            "scan",
            "{ X, R, c, s1, s2 }",
            "{ X, R, c, s1 }",
        ),
    ];
    let sessions = Frozen::read("sessions");
    let missed = judge_all(&changes, |&(name, stage, from, to)| {
        let (old, new) = pair(&sessions, name);
        let once = new.matches(from).count() == 1;
        let differences = check(name, &old, &new.replace(from, to));
        let stages: Vec<_> = differences.iter().map(|d| d.stage).collect();
        let first = match stage {
            "run" => &["run", "vm"][..],
            _ => &[stage],
        };
        let found = once && stages.starts_with(first);
        (!found).then(|| format!("{name}: `{from}` to `{to}`: {differences:?}"))
    });
    let missed: Vec<_> = missed.into_iter().flatten().collect();
    assert!(missed.is_empty(), "{}", missed.join("\n"));
}
