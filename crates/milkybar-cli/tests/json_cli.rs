use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;

#[allow(dead_code)]
#[path = "../src/json.rs"]
mod json;

use json::Json;

const SEED: &str = "0x0707070707070707070707070707070707070707070707070707070707070707";

const CASES: &[(&str, i32)] = &[
    ("examples/goals/bad_nonce_reuse.mb", 2),
    ("examples/goals/diffie_hellman.mb", 2),
    ("examples/goals/unsound_no_challenge.mb", 2),
    ("examples/goals/half_aggregate.mb", 3),
    ("examples/corpus/or_proof_hvzk_inexpressible.mb", 3),
    ("examples/corpus/vacuous_corrupt_goal.mb", 0),
];

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn attack(file: &str, extra: &[&str], env: &[(&str, &str)]) -> (i32, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_milkybar"))
        .current_dir(root())
        .args(["scan", file, "--json", "--seed", SEED])
        .args(extra)
        .envs(env.iter().copied())
        .output()
        .expect("run milkybar");
    let stdout = String::from_utf8(out.stdout).expect("utf-8 stdout");
    (out.status.code().expect("exit code"), stdout)
}

#[test]
fn snapshots() {
    let bless = std::env::var_os("MILKYBAR_BLESS").is_some();
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/snapshots/attack_json");
    for &(file, exit) in CASES {
        let every_value = ["--no-confirm-vm", "--dangerously-allow-secrets"];
        let (code, out) = attack(file, &every_value, &[]);
        assert_eq!(code, exit, "{file}: {out}");
        out.lines().for_each(|line| goal(line, "disabled"));
        let stem = Path::new(file).file_stem().unwrap().to_str().unwrap();
        let snapshot = dir.join(format!("{stem}.jsonl"));
        if bless {
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(&snapshot, &out).unwrap();
        }
        let want = std::fs::read_to_string(&snapshot)
            .unwrap_or_else(|e| panic!("{}: {e}; rerun with MILKYBAR_BLESS=1", snapshot.display()));
        assert_eq!(
            out, want,
            "{file}: `scan --json` changed; if that is intended, update the README schema and rerun with MILKYBAR_BLESS=1"
        );
    }
}

#[test]
fn a_vm_replay_is_in_the_schema() {
    let file = "examples/goals/bad_nonce_reuse.mb";
    let (code, out) = attack(file, &[], &[]);
    assert_eq!(code, 2, "{out}");
    out.lines().for_each(|line| goal(line, "confirmed"));
    let forced = [("MILKYBAR_TEST_FORCE_VM_MISMATCH", "1")];
    let (code, out) = attack(file, &[], &forced);
    assert_eq!(code, 4, "{out}");
    out.lines().for_each(|line| goal(line, "not_reproduced"));
}

#[test]
fn each_engine_gates_the_short_draw() {
    let file = "crates/milkybar-cli/tests/fixtures/short_draw.mb";
    for engine in ["ast", "vm", "both"] {
        let (code, out) = attack(file, &["--no-confirm-vm", "--engine", engine], &[]);
        assert_eq!(code, 3, "{engine}: {out}");
        let goal = Json::parse(&out).unwrap();
        assert_eq!(goal.get("verdict").unwrap().str(), Ok("UNKNOWN"));
        let reason = goal.get("reason").unwrap().str().unwrap();
        assert!(
            reason.contains("A.b") && reason.contains("8 bits"),
            "{engine}: {reason}"
        );
    }
}

#[test]
fn json_is_the_same_on_a_terminal() {
    let file = CASES[0].0;
    let piped = attack(file, &["--no-confirm-vm"], &[]);
    let tty = [("MILKYBAR_TEST_FORCE_TTY", "1"), ("LC_ALL", "en_US.UTF-8")];
    assert_eq!(attack(file, &["--no-confirm-vm"], &tty), piped);
}

fn exact<'a>(v: &'a Json, keys: &[&str]) -> &'a BTreeMap<String, Json> {
    let Json::Obj(map) = v else {
        panic!("expected an object, got {v}")
    };
    let mut want = keys.to_vec();
    want.sort_unstable();
    assert!(
        map.keys().map(String::as_str).eq(want),
        "fields {keys:?}: {v}"
    );
    map
}

fn text(v: &Json) -> &str {
    v.str().unwrap_or_else(|e| panic!("{e}"))
}

fn texts(m: &BTreeMap<String, Json>, keys: &[&str]) {
    keys.iter().for_each(|k| _ = text(&m[*k]));
}

fn number(v: &Json) {
    v.num().unwrap_or_else(|e| panic!("{e}"));
}

fn boolean(v: &Json) {
    assert!(matches!(v, Json::Bool(_)), "expected a boolean, got {v}");
}

fn arr(v: &Json) -> &[Json] {
    v.arr().unwrap_or_else(|e| panic!("{e}"))
}

fn value(v: &Json) {
    let s = text(v);
    assert!(
        s == "<secret>"
            || s.split_once('(').is_some_and(|(kind, _)| !kind.is_empty()) && s.ends_with(')'),
        "not a value: {s}"
    );
}

fn named(v: &Json) {
    for item in arr(v) {
        let m = exact(item, &["name", "value"]);
        text(&m["name"]);
        value(&m["value"]);
    }
}

fn goal(line: &str, replay: &str) {
    let v = Json::parse(line).unwrap_or_else(|e| panic!("{e}: {line}"));
    let base = ["goal", "line", "verdict", "reason"];
    let verdict = text(v.get("verdict").unwrap());
    let m = match verdict {
        "VIOLATED" => exact(
            &v,
            &[&base[..], &["derivation", "attack_trace", "vm_replay"]].concat(),
        ),
        "HOLDS" => exact(&v, &[&base[..], &["assumption"]].concat()),
        "UNKNOWN" | "UNSUPPORTED" | "VACUOUS" => exact(&v, &base),
        other => panic!("unknown verdict {other}"),
    };
    text(&m["goal"]);
    number(&m["line"]);
    text(&m["reason"]);
    if verdict == "HOLDS" {
        assert!(text(&m["assumption"]).contains("128 bits"));
    }
    if verdict == "VIOLATED" {
        arr(&m["derivation"]).iter().for_each(|d| _ = text(d));
        trace(&m["attack_trace"]);
        vm_replay(&m["vm_replay"], replay);
    }
}

fn trace(v: &Json) {
    let m = exact(v, &["sessions", "draws", "wires", "claim"]);
    number(&m["sessions"]);
    named(&m["draws"]);
    for wire in arr(&m["wires"]) {
        let w = exact(
            wire,
            &[
                "session",
                "slot",
                "step",
                "from",
                "to",
                "var",
                "reveal",
                "action",
                "sent",
                "delivered",
            ],
        );
        number(&w["session"]);
        number(&w["slot"]);
        texts(w, &["step", "from", "to", "var"]);
        boolean(&w["reveal"]);
        value(&w["sent"]);
        if w["delivered"] != Json::Null {
            value(&w["delivered"]);
        }
        let action = &w["action"];
        match text(action.get("kind").unwrap()) {
            "honest" | "chosen" | "offset" | "identity" => _ = exact(action, &["kind"]),
            "replay" => number(&exact(action, &["kind", "from_session"])["from_session"]),
            "derived" => _ = text(&exact(action, &["kind", "description"])["description"]),
            other => panic!("unknown action kind {other}"),
        }
    }
    claim(&m["claim"]);
}

fn claim(v: &Json) {
    match text(v.get("kind").unwrap()) {
        "secrecy_derived" => {
            let m = exact(v, &["kind", "owner", "var", "session", "value"]);
            texts(m, &["owner", "var"]);
            m["session"].opt_num().unwrap();
            value(&m["value"]);
        }
        "agreement_violated" => {
            let m = exact(
                v,
                &["kind", "verifier", "peer", "session", "injective", "values"],
            );
            texts(m, &["verifier", "peer"]);
            number(&m["session"]);
            boolean(&m["injective"]);
            named(&m["values"]);
        }
        "soundness_forged" => {
            let m = exact(v, &["kind", "verifier", "session"]);
            text(&m["verifier"]);
            number(&m["session"]);
        }
        "no_extractor" => {
            let m = exact(v, &["kind", "verifier", "owner", "var"]);
            texts(m, &["verifier", "owner", "var"]);
        }
        other => panic!("unknown claim kind {other}"),
    }
}

fn vm_replay(v: &Json, want: &str) {
    let status = text(v.get("status").unwrap());
    assert_eq!(status, want, "{v}");
    let m = match status {
        "disabled" => {
            exact(v, &["status"]);
            return;
        }
        "confirmed" => {
            let m = exact(v, &["status", "isa", "artifact_sha256", "gas"]);
            let sha = text(&m["artifact_sha256"]);
            assert!(
                sha.len() == 64 && sha.bytes().all(|b| b.is_ascii_hexdigit()),
                "{sha}"
            );
            number(&m["gas"]);
            m
        }
        "not_reproduced" | "unknown" | "skipped" => {
            let m = exact(v, &["status", "isa", "reason"]);
            text(&m["reason"]);
            m
        }
        other => panic!("unknown vm_replay status {other}"),
    };
    let isa = text(&m["isa"]);
    assert!(
        isa.strip_prefix("vm-isa-")
            .is_some_and(|n| n.parse::<u16>().is_ok()),
        "{isa}"
    );
}
