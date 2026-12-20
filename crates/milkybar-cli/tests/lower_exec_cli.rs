//! CLI checks for `milkybar lower exec`: a compiled artifact plus its sidecar manifest
//! reproduces `lower run` exactly, and every inconsistency fails closed.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

mod common;

const SECP_P: &str = "0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f";
const ALL_ONES: &str = "0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff";

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .expect("repository root")
}

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_milkybar"))
        .current_dir(repo_root())
        .args(args)
        .output()
        .expect("run milkybar")
}

fn text(output: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

fn temp_path(name: &str) -> PathBuf {
    common::temp_path("lower-exec", name)
}

/// The outcome block of a `run`/`exec` report: everything from `outcome:` on.
fn outcome_block(output: &Output) -> String {
    let stdout = String::from_utf8_lossy(&output.stdout);
    let start = stdout.find("outcome:").expect("outcome line");
    stdout[start..].to_string()
}

fn compile(source: &str, entry: &str, artifact: &Path) {
    let out = run(&[
        "lower",
        "compile",
        source,
        "--entry",
        entry,
        "--profile",
        "default",
        "--out",
        artifact.to_str().expect("utf8"),
    ]);
    assert!(out.status.success(), "{}", text(&out));
    assert!(text(&out).contains(".manifest.json"), "{}", text(&out));
}

fn assert_exec_matches_run(source: &str, entry: &str, artifact: &Path, args: &[&str]) {
    let mut run_args = vec![
        "lower",
        "run",
        source,
        "--entry",
        entry,
        "--profile",
        "default",
    ];
    let mut exec_args = vec![
        "lower",
        "exec",
        artifact.to_str().expect("utf8"),
        "--profile",
        "default",
    ];
    for arg in args {
        run_args.extend(["--arg", arg]);
        exec_args.extend(["--arg", arg]);
    }
    let ran = run(&run_args);
    let executed = run(&exec_args);
    assert_eq!(
        ran.status.code(),
        executed.status.code(),
        "run: {}\nexec: {}",
        text(&ran),
        text(&executed)
    );
    assert_eq!(outcome_block(&ran), outcome_block(&executed));
}

fn cleanup(artifact: &Path) {
    let _ = std::fs::remove_file(artifact);
    let _ = std::fs::remove_file(format!("{}.manifest.json", artifact.display()));
}

#[test]
fn exec_reproduces_run_result_and_gas_for_mulmod() {
    let artifact = temp_path("mulmod.mbvm");
    compile("examples/lang/modmul256.mb", "mulmod", &artifact);
    for b in ["0x01", ALL_ONES] {
        assert_exec_matches_run(
            "examples/lang/modmul256.mb",
            "mulmod",
            &artifact,
            &["0x05", b, SECP_P],
        );
    }
    let out = run(&[
        "lower",
        "exec",
        artifact.to_str().expect("utf8"),
        "--profile",
        "default",
        "--arg",
        "0x05",
        "--arg",
        ALL_ONES,
        "--arg",
        SECP_P,
    ]);
    let all = text(&out);
    assert!(out.status.success(), "{all}");
    // 1025 zero-divisor checks of 14 gas each: `% m` in `mulmod` and twice per `addmod` call;
    // and two overflow checks (WS16) per `addmod` call: `m - y`, then `x - gap` or `x + y`.
    // No success check after the 512 `addmod` calls and the wrapper's call (rework M3): -11 * 513.
    assert!(all.contains("gas_used: 187079"), "{all}");
    assert!(all.contains("source: examples/lang/modmul256.mb"), "{all}");
    assert!(!all.contains("HOLDS") && !all.contains("ATTACK"), "{all}");
    cleanup(&artifact);
}

#[test]
fn exec_reports_rejection_and_trap_lines_like_run() {
    let source = temp_path("reject.mb");
    std::fs::write(
        &source,
        "fn f(x: u8) -> u8 {\n    assert(x != 0u8);\n    return x;\n}\n",
    )
    .expect("write source");
    let source = source.to_str().expect("utf8").to_string();
    let artifact = temp_path("reject.mbvm");
    compile(&source, "f", &artifact);
    assert_exec_matches_run(&source, "f", &artifact, &["0"]);
    assert_exec_matches_run(&source, "f", &artifact, &["7"]);
    cleanup(&artifact);
    let _ = std::fs::remove_file(&source);

    let artifact = temp_path("trap.mbvm");
    compile("examples/lang/keccak_flat.mb", "zero_state_lane", &artifact);
    assert_exec_matches_run(
        "examples/lang/keccak_flat.mb",
        "zero_state_lane",
        &artifact,
        &["25"],
    );
    let out = run(&[
        "lower",
        "exec",
        artifact.to_str().expect("utf8"),
        "--profile",
        "default",
        "--arg",
        "25",
    ]);
    assert!(text(&out).contains("trap_site: "), "{}", text(&out));
    cleanup(&artifact);
}

#[test]
fn exec_fails_closed_on_missing_or_mismatched_manifest() {
    let artifact = temp_path("mismatch.mbvm");
    compile("examples/lang/modmul256.mb", "mulmod", &artifact);
    let manifest = format!("{}.manifest.json", artifact.display());
    let exec = |extra: &[&str]| {
        let mut args = vec![
            "lower",
            "exec",
            artifact.to_str().expect("utf8"),
            "--profile",
            "default",
        ];
        args.extend_from_slice(extra);
        run(&args)
    };

    // Wrong argument count is a usage error.
    let out = exec(&["--arg", "1"]);
    assert_eq!(out.status.code(), Some(1), "{}", text(&out));

    // Shape flags belong to the manifest.
    let out = exec(&["--bytes-result", "1"]);
    assert_eq!(out.status.code(), Some(1), "{}", text(&out));

    // `--entry NAME` reads `<artifact>.NAME.manifest.json`, which must describe NAME.
    let other = format!("{}.other.manifest.json", artifact.display());
    std::fs::copy(&manifest, &other).expect("copy manifest");
    let out = exec(&["--entry", "other", "--arg", "1", "--arg", "2", "--arg", "3"]);
    assert_eq!(out.status.code(), Some(1), "{}", text(&out));
    assert!(
        text(&out).contains("is for entry `mulmod`, not `other`"),
        "{}",
        text(&out)
    );
    std::fs::remove_file(other).expect("remove manifest");

    // A manifest for a different artifact is refused.
    let original = std::fs::read_to_string(&manifest).expect("manifest");
    let hash_at = original.find("\"artifact_sha256\":\"").expect("hash field") + 19;
    let mut tampered = original.clone();
    let flipped = if &original[hash_at..hash_at + 1] == "0" {
        "1"
    } else {
        "0"
    };
    tampered.replace_range(hash_at..hash_at + 1, flipped);
    std::fs::write(&manifest, &tampered).expect("write manifest");
    let out = exec(&["--arg", "1", "--arg", "2", "--arg", "3"]);
    assert_eq!(out.status.code(), Some(1), "{}", text(&out));
    assert!(
        text(&out).contains("does not match manifest"),
        "{}",
        text(&out)
    );
    assert!(!text(&out).contains("outcome:"), "{}", text(&out));

    // A version 1 manifest, whose tags carry no scope, is refused.
    let v1 = original.replace("milkybar-lower-manifest-2", "milkybar-lower-manifest-1");
    std::fs::write(&manifest, v1).expect("write manifest");
    let out = exec(&["--arg", "1", "--arg", "2", "--arg", "3"]);
    assert_eq!(out.status.code(), Some(1), "{}", text(&out));
    assert!(
        text(&out).contains("unsupported manifest format"),
        "{}",
        text(&out)
    );

    // A malformed manifest is refused.
    std::fs::write(&manifest, "{\"format\":").expect("write manifest");
    let out = exec(&["--arg", "1", "--arg", "2", "--arg", "3"]);
    assert_eq!(out.status.code(), Some(1), "{}", text(&out));
    assert!(text(&out).contains("malformed manifest"), "{}", text(&out));

    // A missing manifest is refused.
    std::fs::remove_file(&manifest).expect("remove manifest");
    let out = exec(&["--arg", "1", "--arg", "2", "--arg", "3"]);
    assert_eq!(out.status.code(), Some(1), "{}", text(&out));
    assert!(
        text(&out).contains("failed to read manifest"),
        "{}",
        text(&out)
    );

    cleanup(&artifact);
}

#[test]
fn exec_returns_a_struct_of_byte_arrays_as_its_flattened_bytes() {
    let source = temp_path("role.mb");
    std::fs::write(
        &source,
        "struct RoleOut { state: [u8; 2], outbox: [u8; 3] }\n\
         fn step(x: u8) -> RoleOut { return RoleOut { state: [x, 1u8], outbox: [2u8, 3u8, x] }; }\n",
    )
    .expect("write source");
    let source = source.to_str().expect("utf8");
    let artifact = temp_path("role.mbvm");
    compile(source, "step", &artifact);
    let ran = run(&[
        "lower",
        "run",
        source,
        "--entry",
        "step",
        "--profile",
        "default",
        "--arg",
        "0x09",
    ]);
    let ran_text = text(&ran);
    assert!(ran.status.success(), "{ran_text}");
    assert!(
        ran_text.contains("result: RoleOut { state: 0x0901, outbox: 0x020309 }"),
        "{ran_text}"
    );
    // The sidecar records the wire type, so `exec` prints the same bytes, unsplit, at the same gas.
    let sidecar =
        std::fs::read_to_string(format!("{}.manifest.json", artifact.display())).expect("sidecar");
    assert!(sidecar.contains(r#""ret":"[u8; 5]""#), "{sidecar}");
    let executed = run(&[
        "lower",
        "exec",
        artifact.to_str().expect("utf8"),
        "--profile",
        "default",
        "--arg",
        "0x09",
    ]);
    let exec_text = text(&executed);
    assert!(executed.status.success(), "{exec_text}");
    assert!(exec_text.contains("result: 0x0901020309"), "{exec_text}");
    let gas = |out: &str| {
        out.lines()
            .find(|l| l.starts_with("gas_used:"))
            .map(str::to_string)
    };
    assert_eq!(gas(&ran_text), gas(&exec_text));
    cleanup(&artifact);
    let _ = std::fs::remove_file(source);
}
