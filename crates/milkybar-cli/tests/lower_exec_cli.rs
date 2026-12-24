use std::path::PathBuf;
use std::process::Output;

mod common;

use common::{run_at_repo_root as run, text};
use milkybar_lang::integer::Integer;

const SECP_P: &str = "0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f";
const ALL_ONES: &str = "0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff";

/// A root and its builds, which are removed together.
struct Workspace(PathBuf);

impl Drop for Workspace {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

impl Workspace {
    fn new(source: &str) -> Self {
        let ws = Self(common::temp_path("lower-exec", "root"));
        std::fs::create_dir_all(&ws.0).expect("a directory");
        std::fs::write(ws.root(), source).expect("write source");
        ws
    }

    fn root(&self) -> PathBuf {
        self.0.join("root.mb")
    }

    /// Builds the `pub fn` that `entry` names, and gives the path of its artifact.
    fn build(&self, entry: &str) -> String {
        let out = self.0.join("o");
        let (root, out) = (self.root(), out.to_str().expect("utf8"));
        let root = root.to_str().expect("utf8");
        let built = run(&["build", root, "--entry", entry, "--out", out]);
        assert!(built.status.success(), "{}", text(&built));
        let selected = std::fs::read_to_string(format!("{out}/{entry}/current"));
        let id = selected.expect("a selected build");
        format!("{out}/{entry}/builds/{}/{entry}.mbvm", id.trim_end())
    }
}

fn exec(artifact: &str, options: &[&str]) -> Output {
    let command = ["lower", "exec", artifact, "--profile", "default"];
    run(&[&command, options].concat())
}

fn exec_with(artifact: &str, args: &[&str]) -> Output {
    let options: Vec<_> = args.iter().flat_map(|arg| ["--arg", arg]).collect();
    exec(artifact, &options)
}

#[track_caller]
fn assert_result(artifact: &str, args: &[&str], result: &str) {
    let out = exec_with(artifact, args);
    assert!(out.status.success(), "{args:?}: {}", text(&out));
    let lines = format!("outcome: RETURN\nclass: RETURN\nresult: {result}\n");
    assert!(text(&out).contains(&lines), "{args:?}: {}", text(&out));
}

fn example(name: &str, entry: &str) -> Workspace {
    let path = common::repo_root().join("examples/lang").join(name);
    let private = std::fs::read_to_string(path).expect("an example");
    let public = private.replace(&format!("\nfn {entry}("), &format!("\npub fn {entry}("));
    assert_ne!(public, private);
    Workspace::new(&public)
}

#[test]
fn exec_gives_the_result_and_gas_of_mulmod() {
    let ws = example("modmul256.mb", "mulmod");
    let artifact = ws.build("mulmod");
    assert_result(&artifact, &["0x05", "0x01", SECP_P], "5");
    assert_result(&artifact, &["0x05", ALL_ONES, SECP_P], "21474841360");
    let out = exec_with(&artifact, &["0x05", ALL_ONES, SECP_P]);
    let all = text(&out);
    assert!(all.contains("gas_used: 187079"), "{all}");
    assert!(all.contains("source: root.mb\n"), "{all}");
    assert!(!all.contains("HOLDS") && !all.contains("VIOLATED"), "{all}");
}

#[test]
fn exec_reports_the_lines_of_a_rejection_and_a_trap() {
    let ws = Workspace::new("pub fn f(x: u8) -> u8 {\n    assert(x != 0u8);\n    return x;\n}\n");
    let artifact = ws.build("f");
    assert_result(&artifact, &["7"], "7");
    let out = exec_with(&artifact, &["0"]);
    assert_eq!(out.status.code(), Some(1), "{}", text(&out));
    let rejected = "outcome: REVERT\nclass: REJECTION\nrejection: assert in f at line 2 (tag 1)\n";
    assert!(text(&out).contains(rejected), "{}", text(&out));

    let ws = example("keccak_flat.mb", "zero_state_lane");
    let artifact = ws.build("zero_state_lane");
    let out = exec_with(&artifact, &["25"]);
    assert_eq!(out.status.code(), Some(1), "{}", text(&out));
    let site = "trap_site: zero_state_lane line ";
    assert!(text(&out).contains(site), "{}", text(&out));
}

#[test]
fn exec_fails_closed_on_missing_or_mismatched_manifest() {
    let ws = example("modmul256.mb", "mulmod");
    let artifact = ws.build("mulmod");
    let manifest = format!("{artifact}.manifest.json");
    let exec = |options: &[&str]| exec(&artifact, options);

    let out = exec(&["--arg", "1"]);
    assert_eq!(out.status.code(), Some(1), "{}", text(&out));

    let out = exec(&["--bytes-result", "1"]);
    assert_eq!(out.status.code(), Some(1), "{}", text(&out));

    let other = format!("{artifact}.other.manifest.json");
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

    let v1 = original.replace("milkybar-lower-manifest-4", "milkybar-lower-manifest-1");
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
}

#[test]
fn a_signed_argument_and_result_are_written_with_their_sign() {
    let ws = Workspace::new("pub fn scale(x: i8, y: i256) -> i256 { return (x as i256) * y; }\n");
    let artifact = ws.build("scale");
    for (args, result) in [
        (["-128", "-0x10"], "2048"),
        (["127", "-1"], "-127"),
        (["-0", "5"], "0"),
    ] {
        assert_result(&artifact, &args, result);
    }
    let exec = |x: &str| exec_with(&artifact, &[x, "3"]);
    let out = text(&exec("-128"));
    assert!(out.contains("result: -384\n"), "{out}");
    for (x, message) in [
        ("-129", "argument `x`: value does not fit `i8`"),
        ("128", "argument `x`: value does not fit `i8`"),
        ("--5", "argument `x`: character 2 is not a decimal digit"),
        ("-", "argument `x`: an integer needs a digit"),
    ] {
        let out = exec(x);
        assert!(!out.status.success(), "{x}");
        assert!(text(&out).contains(message), "{x}: {}", text(&out));
    }
}

#[test]
fn a_wide_artifact_runs_from_its_manifest_without_the_source() {
    let ws = Workspace::new(
        "pub fn scale(x: Int<1024>, y: UInt<512>) -> Int<1024> { return x * (y as Int<1024>); }
pub fn half(x: UInt<512>) -> UInt<512> { return x / 2; }
",
    );
    let [scale, half] = ["scale", "half"].map(|entry| ws.build(entry));
    let least = -Integer::power_of_two(1023);
    let end = Integer::power_of_two(512);
    let most = &end - &1.into();
    let half_of_most = &Integer::power_of_two(511) - &1.into();
    let (least_hex, most_hex) = (format!("-0x8{}", "0".repeat(255)), "f".repeat(128));
    std::fs::remove_file(ws.root()).expect("remove source");

    let sidecar = std::fs::read_to_string(format!("{scale}.manifest.json")).expect("sidecar");
    let params = r#""params":[["x","Int<1024>",null],["y","UInt<512>",null]]"#;
    assert!(sidecar.contains(params), "{sidecar}");
    assert!(sidecar.contains(r#""ret":"Int<1024>""#), "{sidecar}");

    for (artifact, args, result) in [
        (&scale, &["-5", "0x10"][..], "-80".to_string()),
        (&scale, &[&least_hex, "1"], least.to_string()),
        (&scale, &[&least.to_string(), "1"], least.to_string()),
        (&half, &[&format!("0x{most_hex}")], half_of_most.to_string()),
        (&half, &[&most.to_string()], half_of_most.to_string()),
        (&scale, &["-0", &most.to_string()], "0".to_string()),
        (&half, &["1"], "0".to_string()),
    ] {
        assert_result(artifact, args, &result);
    }
    let trapped = text(&exec_with(&scale, &[&least_hex, "2"]));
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
        (&half, &[""], "`x`: an integer needs a digit"),
        (&half, &["-"], "`x`: an integer needs a digit"),
        (&half, &["0x"], "`x`: an integer needs a digit"),
        (&half, &["ff"], "`x`: character 1 is not a decimal digit"),
        (
            &scale,
            &["1"],
            "takes 2 argument(s) [x: Int<1024>, y: UInt<512>], got 1",
        ),
    ] {
        let out = exec_with(artifact, args);
        assert_eq!(out.status.code(), Some(1), "{args:?}: {}", text(&out));
        assert!(text(&out).contains(message), "{args:?}: {}", text(&out));
        assert!(!text(&out).contains("outcome:"), "{args:?}");
    }
}

#[test]
fn exec_returns_a_struct_of_byte_arrays_as_its_flattened_bytes() {
    let ws = Workspace::new(
        "pub struct RoleOut { state: [u8; 2], outbox: [u8; 3] }
pub fn step(x: u8) -> RoleOut { return RoleOut { state: [x, 1u8], outbox: [2u8, 3u8, x] }; }
",
    );
    let artifact = ws.build("step");
    let sidecar = std::fs::read_to_string(format!("{artifact}.manifest.json")).expect("sidecar");
    assert!(sidecar.contains(r#""ret":"[u8; 5]""#), "{sidecar}");
    assert_result(&artifact, &["0x09"], "0x0901020309");
}

#[test]
fn a_malformed_argument_is_never_printed() {
    let ws = Workspace::new(
        "pub fn f(k: secret [u8; 4], n: u64, i: i8, b: bool, w: UInt<512>) -> u64 { return n; }\n",
    );
    let artifact = ws.build("f");
    let good = ["01020304", "5", "-5", "true", "7"];
    assert_result(&artifact, &good, "5");
    let huge = format!("7{}", "5310".repeat(2000));
    for (at, bad, message) in [
        (
            0,
            "0x5310zz53",
            "argument `k`: character 7 is not a hex digit",
        ),
        (
            0,
            "53105",
            "argument `k`: hex value has an odd number of digits",
        ),
        (
            0,
            "531053",
            "argument `k`: expected exactly 4 byte(s), got 3",
        ),
        (1, "0x5310g", "argument `n`: character 7 is not a hex digit"),
        (
            1,
            "5310_5310",
            "argument `n`: character 5 is not a decimal digit",
        ),
        (
            1,
            "-5310",
            "argument `n`: character 1 is not a decimal digit",
        ),
        (1, &huge, "argument `n`: value does not fit `u64`"),
        (
            2,
            "-5310x",
            "argument `i`: character 6 is not a decimal digit",
        ),
        (2, "-5310", "argument `i`: value does not fit `i8`"),
        (3, "5310", "argument `b`: expected `true` or `false`"),
        (
            4,
            "5310 ",
            "argument `w`: character 5 is not a decimal digit",
        ),
        (4, &huge, "argument `w`: value does not fit `UInt<512>`"),
    ] {
        let mut args = good;
        args[at] = bad;
        let out = exec_with(&artifact, &args);
        assert_eq!(out.status.code(), Some(1), "{bad}");
        assert_eq!(text(&out), format!("error: {message}\n"));
    }
    for (options, message) in [
        (
            &["5310"][..],
            "unexpected argument 4 after `lower exec` (a value needs --arg)",
        ),
        (&["-5310"], "unknown flag at argument 4 after `lower exec`"),
        (
            &["--arg=5310"],
            "unknown flag at argument 4 after `lower exec`",
        ),
    ] {
        let shown = text(&exec(&artifact, options));
        assert!(shown.starts_with(&format!("error: {message}\n")), "{shown}");
        assert!(!shown.contains("5310"), "{shown}");
    }
    for flag in ["--isa", "--samples"] {
        let shown = text(&exec(&artifact, &[flag]));
        assert!(
            shown.starts_with("error: ") && shown.contains(flag),
            "{shown}"
        );
    }
}
