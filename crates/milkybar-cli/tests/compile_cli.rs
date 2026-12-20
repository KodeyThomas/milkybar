//! CLI checks for `milkybar compile --emit-source-only`.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

mod common;

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_milkybar"))
        .current_dir(Path::new(env!("CARGO_MANIFEST_DIR")).join("../.."))
        .args(args)
        .output()
        .expect("run milkybar")
}

fn text(o: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    )
}

fn temp_dir(name: &str) -> PathBuf {
    common::temp_path("compile", name)
}

#[test]
fn emits_a_program_that_type_checks() {
    let dir = temp_dir("schnorr");
    let out = run(&[
        "compile",
        "examples/schnorr.mb",
        "--emit-source-only",
        "--out",
        dir.to_str().unwrap(),
    ]);
    assert!(out.status.success(), "{}", text(&out));
    assert!(
        text(&out).contains("role Prover: state 384 bytes; Prover_setup, Prover_step_commit_0")
    );
    let file = dir.join("Schnorr.mb");
    assert!(
        std::fs::read_to_string(&file)
            .unwrap()
            .contains("fn Verifier_verify(state: secret [u8; 320]) -> ()")
    );
    let check = run(&["lang", "check", file.to_str().unwrap()]);
    // Until the scalar product goes through `smul` (#276), its one secrecy error is the known
    // `mulmod_ref` gap (`milkybar_proto::gaps`); any other error fails.
    let output = text(&check);
    let errors: Vec<&str> = output.lines().filter(|l| l.starts_with("error")).collect();
    assert!(
        check.status.success()
            || errors
                == ["error[L0402]: a secret argument reaches the `if` condition in `mulmod_ref`"],
        "{output}"
    );
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn rejects_unsupported_constructs_with_a_span() {
    let dir = temp_dir("string");
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("string.mb");
    std::fs::write(
        &file,
        "protocol T {\n  role A {\n    let a = 1;\n    let s = \"x\";\n  }\n}\n",
    )
    .unwrap();
    let out = run(&[
        "compile",
        file.to_str().unwrap(),
        "--emit-source-only",
        "--out",
        dir.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(1), "{}", text(&out));
    // The analyzer rejects this before generation, at the generator's span (#114).
    assert!(
        text(&out).contains("a string literal is only allowed"),
        "{}",
        text(&out)
    );
    assert!(text(&out).contains(":4:"), "{}", text(&out));
    assert!(!dir.join("T.mb").exists());
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn refuses_a_protocol_with_static_errors() {
    let dir = temp_dir("nonce");
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("nonce.mb");
    // A role-level nonce masks a response in each of two sessions: key recovery.
    std::fs::write(
        &file,
        "protocol N {
    group G = Ristretto255;
    role P { secret x = random(Scalar); public X = x * G; nonce k = random(Scalar); }
    role V { knows P.X; }
    step commit { P { let R = k * G; } P -> V: R; }
    step challenge { V { let c = random(Scalar); } V -> P: c; }
    step respond { P { let s = k + c * x; } P -> V: s; }
    verify V { assert s * G == R + c * X; }
    threat { sessions P = 2, V = 2; network active; }
}
",
    )
    .unwrap();
    for mode in [&["--emit-source-only"][..], &["--profile", "default"]] {
        let args = [&["compile", file.to_str().unwrap()][..], mode];
        let out = run(&[&args.concat()[..], &["--out", dir.to_str().unwrap()]].concat());
        assert_eq!(out.status.code(), Some(1), "{}", text(&out));
        assert!(
            text(&out).contains("all 2 sessions of `P` reuse it"),
            "{}",
            text(&out)
        );
        assert!(
            text(&out).contains("refusing to compile: 1 static error(s)"),
            "{}",
            text(&out)
        );
        assert!(!dir.join("N.mb").exists());
    }
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn lowers_each_role_to_one_artifact_with_a_manifest() {
    let dir = temp_dir("lower");
    // The golden manifest is the `vm-isa-1` one; `vm-isa-2` is the default.
    let out = run(&[
        "compile",
        "examples/schnorr.mb",
        "--profile",
        "default",
        "--isa",
        "1",
        "--out",
        dir.to_str().unwrap(),
    ]);
    assert!(out.status.success(), "{}", text(&out));
    assert!(
        text(&out)
            .contains("role Verifier: state 320 bytes, largest message block 32 bytes, 5 entries")
    );
    let manifest = std::fs::read_to_string(dir.join("Schnorr.manifest.json")).unwrap();
    for needle in [
        "\"format\": \"milkybar-proto-manifest-5\"",
        "\"group\": \"Ristretto255\",\n    \"encoding\": \"ristretto255\",\n    \"hash\": \"sha256\",",
        "\"shape\": \"twisted-edwards\"",
        "\"encoding\": \"e2f2ae0a6abc4e71a884a961c500515f58e30b6aa582dd8db6a65945e08d2d76\"",
        "\"source_sha256\": \"2e09a6c5664e2da34f64d1c5656774e6fb3c10fdd17bbd57d078d901d6a1f1ba\"",
        "\"isa\": \"vm-isa-1\"",
        "\"gas_schedule\": \"mb-vm-gas-v1\"",
        "\"profile\": { \"name\": \"default\", \"gas_limit\": ",
        "\"randomness\": { \"draw_len\": 64, \"Scalar\": \"wide-reduce-le64\", \"Bytes\": \"first-32\" }",
        "\"var\": \"R\", \"type\": \"Point\", \"encoding\": \"point-ristretto255\", \"len\": 32",
        "{ \"var\": \"R\", \"type\": \"Point\", \"offset\": 192, \"len\": 128, \"label\": \"let\", \"secret\": false }",
        "{ \"var\": \"x\", \"type\": \"Scalar\", \"offset\": 0, \"len\": 32, \"label\": \"secret\", \"secret\": true }",
        "\"authenticated\": true, \"decode\": \"mbg_decode\"",
        "{ \"path\": \"schnorr.mb\", \"start\": 0, \"end\": 713,",
        "\"artifact\": \"Verifier.mbvm\"",
        "{ \"name\": \"borrow_mask\", \"index\": 0, \"body_sha256\": null }",
        "{ \"name\": \"state\", \"type\": \"[u8; 384]\", \"first_word\": 0, \"words\": 12 }",
        "{ \"tag\": 4, \"kind\": \"assert\", \"line\": 37, \"message\": null, \"secret\": false }",
        "\"source_map\": [",
        "\"schedule\": [\"Prover_setup\", \"Verifier_setup\", \"Prover_step_commit_0\"",
    ] {
        assert!(manifest.contains(needle), "missing {needle} in\n{manifest}");
    }
    // Each entry runs on its own through `lower exec --entry` and its sidecar.
    let prover = dir.join("Prover.mbvm");
    let rand = format!("0x{}", "01".repeat(64));
    let exec = |entry: &[&str]| {
        let args = [&["lower", "exec", prover.to_str().unwrap()][..], entry];
        run(&[
            &args.concat()[..],
            &["--profile", "default", "--isa", "1", "--arg", &rand],
        ]
        .concat())
    };
    let setup = exec(&["--entry", "Prover_setup"]);
    assert!(setup.status.success(), "{}", text(&setup));
    assert!(
        text(&setup).contains("entry: Prover_setup"),
        "{}",
        text(&setup)
    );
    assert!(text(&setup).contains("outcome: RETURN"), "{}", text(&setup));
    let missing = exec(&[]);
    assert_eq!(missing.status.code(), Some(1), "{}", text(&missing));
    assert!(
        text(&missing).contains("needs --entry NAME"),
        "{}",
        text(&missing)
    );
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn profile_flags_are_checked() {
    for (args, message) in [
        (&["--out", "unused"][..], "--profile is required"),
        (
            &["--profile", "researcher", "--out", "unused"][..],
            "needs --gas N",
        ),
        (
            &[
                "--emit-source-only",
                "--profile",
                "default",
                "--out",
                "unused",
            ][..],
            "takes no --profile",
        ),
    ] {
        let out = run(&[&["compile", "examples/schnorr.mb"][..], args].concat());
        assert_eq!(out.status.code(), Some(1), "{}", text(&out));
        assert!(text(&out).contains(message), "{}", text(&out));
    }
}

#[test]
fn isa_2_lowers_for_vm_isa_2_and_records_it() {
    let dir = temp_dir("isa2");
    let out = run(&[
        "compile",
        "examples/schnorr.mb",
        "--profile",
        "default",
        "--isa",
        "2",
        "--out",
        dir.to_str().unwrap(),
    ]);
    assert!(out.status.success(), "{}", text(&out));
    let manifest = std::fs::read_to_string(dir.join("Schnorr.manifest.json")).unwrap();
    assert!(manifest.contains("\"isa\": \"vm-isa-2\""), "{manifest}");
    assert!(manifest.contains("\"gas_schedule\": \"mb-vm-gas-v2\""));
    let prover = dir.join("Prover.mbvm");
    assert_eq!(std::fs::read(&prover).unwrap()[4..6], [0, 2]);
    // Each function's `body_sha256` is the VM's function hash, and a library function's is the
    // same in both roles.
    let profile = milkybar_vm::Profile {
        gas_schedule_id: 2,
        ..milkybar_vm::Profile::default_profile()
    };
    let art = milkybar_vm::verify(&std::fs::read(&prover).unwrap(), &profile, None).unwrap();
    let hash: String = art
        .function_hash(0)
        .unwrap()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let row = format!("{{ \"name\": \"borrow_mask\", \"index\": 0, \"body_sha256\": \"{hash}\" }}");
    assert_eq!(manifest.matches(&row).count(), 2, "{manifest}");
    let rand = format!("0x{}", "01".repeat(64));
    let exec = |isa: &str| {
        run(&[
            "lower",
            "exec",
            prover.to_str().unwrap(),
            "--entry",
            "Prover_setup",
            "--profile",
            "default",
            "--isa",
            isa,
            "--arg",
            &rand,
        ])
    };
    let v2 = exec("2");
    assert!(v2.status.success(), "{}", text(&v2));
    assert!(text(&v2).contains("gas_schedule_id=2"), "{}", text(&v2));
    assert!(!exec("1").status.success());
    let source_only = run(&[
        "compile",
        "examples/schnorr.mb",
        "--emit-source-only",
        "--isa",
        "2",
        "--out",
        dir.to_str().unwrap(),
    ]);
    assert!(!source_only.status.success());
    std::fs::remove_dir_all(dir).unwrap();
}
