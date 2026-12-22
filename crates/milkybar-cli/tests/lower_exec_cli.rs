use std::path::{Path, PathBuf};
use std::process::Output;

mod common;

use common::{run_at_repo_root as run, text};
use milkybar_lang::integer::Integer;

const SECP_P: &str = "0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f";
const ALL_ONES: &str = "0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff";

fn temp_path(name: &str) -> PathBuf {
    common::temp_path("lower-exec", name)
}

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
    assert!(all.contains("gas_used: 187079"), "{all}");
    assert!(all.contains("source: examples/lang/modmul256.mb"), "{all}");
    assert!(!all.contains("HOLDS") && !all.contains("VIOLATED"), "{all}");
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

    let out = exec(&["--arg", "1"]);
    assert_eq!(out.status.code(), Some(1), "{}", text(&out));

    let out = exec(&["--bytes-result", "1"]);
    assert_eq!(out.status.code(), Some(1), "{}", text(&out));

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

    let v1 = original.replace("milkybar-lower-manifest-2", "milkybar-lower-manifest-1");
    std::fs::write(&manifest, v1).expect("write manifest");
    let out = exec(&["--arg", "1", "--arg", "2", "--arg", "3"]);
    assert_eq!(out.status.code(), Some(1), "{}", text(&out));
    assert!(
        text(&out).contains("unsupported manifest format `milkybar-lower-manifest-1`"),
        "{}",
        text(&out)
    );

    std::fs::write(&manifest, "{\"format\":").expect("write manifest");
    let out = exec(&["--arg", "1", "--arg", "2", "--arg", "3"]);
    assert_eq!(out.status.code(), Some(1), "{}", text(&out));
    assert!(text(&out).contains("malformed manifest"), "{}", text(&out));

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
fn a_signed_argument_and_result_are_written_with_their_sign() {
    let path = temp_path("signed.mb");
    let source = "fn scale(x: i8, y: i256) -> i256 { return (x as i256) * y; }\n";
    std::fs::write(&path, source).expect("write source");
    let source = path.to_str().expect("utf8");
    let artifact = temp_path("signed.mbvm");
    compile(source, "scale", &artifact);
    for args in [["-128", "-0x10"], ["127", "-1"], ["-0", "5"]] {
        assert_exec_matches_run(source, "scale", &artifact, &args);
    }
    let exec = |x: &str| {
        let artifact = artifact.to_str().expect("utf8");
        let args = ["lower", "exec", artifact, "--profile", "default"];
        run(&[&args[..], &["--arg", x, "--arg", "3"]].concat())
    };
    let out = text(&exec("-128"));
    assert!(out.contains("result: -384\n"), "{out}");
    for (x, message) in [
        ("-129", "argument `x`: value does not fit `i8`"),
        ("128", "argument `x`: value does not fit `i8`"),
        ("--5", "argument `x`: `--5` is not a valid integer"),
        ("-", "argument `x`: `-` is not a valid integer"),
    ] {
        let out = exec(x);
        assert!(!out.status.success(), "{x}");
        assert!(text(&out).contains(message), "{x}: {}", text(&out));
    }
    cleanup(&artifact);
    let _ = std::fs::remove_file(path);
}

#[test]
fn a_wide_artifact_runs_from_its_manifest_without_the_source() {
    let path = temp_path("wide.mb");
    let source = "fn scale(x: Int<1024>, y: UInt<512>) -> Int<1024> { return x * (y as Int<1024>); }\n\
                  fn half(x: UInt<512>) -> UInt<512> { return x / 2; }\n";
    std::fs::write(&path, source).expect("write source");
    let source = path.to_str().expect("utf8");
    let [scale, half] = ["scale", "half"].map(|entry| {
        let artifact = temp_path(&format!("{entry}.mbvm"));
        compile(source, entry, &artifact);
        artifact
    });
    let least = -Integer::power_of_two(1023);
    let end = Integer::power_of_two(512);
    let most = &end - &1.into();
    let half_of_most = &Integer::power_of_two(511) - &1.into();
    let (least_hex, most_hex) = (format!("-0x8{}", "0".repeat(255)), "f".repeat(128));
    for args in [
        ["-5", "0x10"],
        [&least_hex, "1"],
        [&least_hex, "2"],
        ["-0", &most.to_string()],
    ] {
        assert_exec_matches_run(source, "scale", &scale, &args);
    }
    std::fs::remove_file(&path).expect("remove source");

    let sidecar =
        std::fs::read_to_string(format!("{}.manifest.json", scale.display())).expect("sidecar");
    let params = r#""params":[["x","Int<1024>",null],["y","UInt<512>",null]]"#;
    assert!(sidecar.contains(params), "{sidecar}");
    assert!(sidecar.contains(r#""ret":"Int<1024>""#), "{sidecar}");

    let exec = |artifact: &Path, args: &[&str]| {
        let mut command = vec![
            "lower",
            "exec",
            artifact.to_str().expect("utf8"),
            "--profile",
            "default",
        ];
        command.extend(args.iter().flat_map(|arg| ["--arg", arg]));
        run(&command)
    };
    for (artifact, args, result) in [
        (&scale, &["-5", "0x10"][..], "-80".to_string()),
        (&scale, &[&least_hex, "1"], least.to_string()),
        (&scale, &[&least.to_string(), "1"], least.to_string()),
        (&half, &[&format!("0x{most_hex}")], half_of_most.to_string()),
        (&half, &[&most.to_string()], half_of_most.to_string()),
        (&half, &["1"], "0".to_string()),
    ] {
        let out = exec(artifact, args);
        assert!(out.status.success(), "{args:?}: {}", text(&out));
        let line = format!("result: {result}\n");
        assert!(text(&out).contains(&line), "{args:?}: {}", text(&out));
    }
    let trapped = text(&exec(&scale, &[&least_hex, "2"]));
    assert!(
        trapped.contains("outcome: TRAP User(6)") && trapped.contains("trap_site: scale line 1\n"),
        "{trapped}"
    );

    let above = Integer::power_of_two(1023).to_string();
    let below = (&least - &1.into()).to_string();
    for (artifact, args, message) in [
        (
            &scale,
            &[above.as_str(), "1"][..],
            "`x`: value does not fit `Int<1024>`",
        ),
        (
            &scale,
            &[&below, "1"],
            "`x`: value does not fit `Int<1024>`",
        ),
        (
            &half,
            &[&end.to_string()],
            "`x`: value does not fit `UInt<512>`",
        ),
        (&half, &["-1"], "`x`: value does not fit `UInt<512>`"),
        (&half, &[""], "`x`: `` is not a valid integer"),
        (&half, &["-"], "`x`: `-` is not a valid integer"),
        (&half, &["0x"], "`x`: `0x` is not a valid integer"),
        (&half, &["ff"], "`x`: `ff` is not a valid integer"),
        (
            &scale,
            &["1"],
            "takes 2 argument(s) [x: Int<1024>, y: UInt<512>], got 1",
        ),
    ] {
        let out = exec(artifact, args);
        assert_eq!(out.status.code(), Some(1), "{args:?}: {}", text(&out));
        assert!(text(&out).contains(message), "{args:?}: {}", text(&out));
        assert!(!text(&out).contains("outcome:"), "{args:?}");
    }
    cleanup(&scale);
    cleanup(&half);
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
