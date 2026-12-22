use std::path::PathBuf;

mod common;

use common::{run_at_repo_root as run, text};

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
    let out = run(&[
        "compile",
        "examples/schnorr.mb",
        "--profile",
        "default",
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
        "\"isa\": \"vm-isa-2\"",
        "\"gas_schedule\": \"mb-vm-gas-v2\"",
        "\"profile\": { \"name\": \"default\", \"gas_limit\": ",
        "\"randomness\": { \"draw_len\": 64, \"Scalar\": \"wide-reduce-le64\", \"Bytes\": \"first-32\" }",
        "\"var\": \"R\", \"type\": \"Point\", \"encoding\": \"point-ristretto255\", \"len\": 32",
        "{ \"var\": \"R\", \"type\": \"Point\", \"offset\": 192, \"len\": 128, \"label\": \"let\", \"secret\": false }",
        "{ \"var\": \"x\", \"type\": \"Scalar\", \"offset\": 0, \"len\": 32, \"label\": \"secret\", \"secret\": true }",
        "\"authenticated\": true, \"decode\": \"mbg_decode\"",
        "{ \"path\": \"schnorr.mb\", \"start\": 0, \"end\": 713,",
        "\"artifact\": \"Verifier.mbvm\"",
        "{ \"name\": \"state\", \"type\": \"[u8; 384]\", \"first_word\": 0, \"words\": 12 }",
        "{ \"tag\": 1, \"kind\": \"assert\", \"line\": 37, \"message\": null, \"secret\": false }",
        "\"source_map\": [",
        "\"schedule\": [\"Prover_setup\", \"Verifier_setup\", \"Prover_step_commit_0\"",
    ] {
        assert!(manifest.contains(needle), "missing {needle} in\n{manifest}");
    }
    let prover = dir.join("Prover.mbvm");
    let rand = format!("0x{}", "01".repeat(64));
    let exec = |entry: &[&str]| {
        let args = [&["lower", "exec", prover.to_str().unwrap()][..], entry];
        run(&[
            &args.concat()[..],
            &["--profile", "default", "--arg", &rand],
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
            &["--profile", "default", "--gas", "1", "--out", "unused"][..],
            "takes no --gas",
        ),
        (
            &["--profile", "bogus", "--out", "unused"][..],
            "unknown profile 'bogus'",
        ),
        (
            &["--profile", "researcher", "--gas", "0", "--out", "unused"][..],
            "invalid profile",
        ),
        (
            &[
                "--profile",
                "researcher",
                "--gas",
                "9223372036854775808",
                "--out",
                "unused",
            ][..],
            "invalid profile",
        ),
        (
            &[
                "--profile",
                "researcher",
                "--gas",
                "0x10",
                "--out",
                "unused",
            ][..],
            "non-negative integer",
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
        (
            &["--emit-source-only", "--legacy-sidecars", "--out", "unused"][..],
            "--emit-source-only takes no --legacy-sidecars",
        ),
    ] {
        let out = run(&[&["compile", "does-not-exist.mb"][..], args].concat());
        assert_eq!(out.status.code(), Some(1), "{args:?}: {}", text(&out));
        assert!(
            text(&out).contains(message),
            "{args:?}: expected `{message}` in {}",
            text(&out)
        );
        assert!(
            !text(&out).contains("failed to read"),
            "{args:?}: read input before validating profile: {}",
            text(&out)
        );
    }
}

#[test]
fn single_prep_matches_prepare_and_lower_artifacts() {
    let dir = temp_dir("single_prep");
    let out = run(&[
        "compile",
        "examples/schnorr.mb",
        "--profile",
        "default",
        "--out",
        dir.to_str().unwrap(),
    ]);
    assert!(out.status.success(), "{}", text(&out));

    let source = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples/schnorr.mb"),
    )
    .unwrap();
    let proto = milkybar_core::parser::parse_str(&source).unwrap();
    let g = milkybar_proto::generate(&proto).unwrap();
    let profile = milkybar_vm::Profile::default_profile();
    let prepared = milkybar_proto::artifact::prepare(&g).unwrap();
    let expected_src = prepared.source().to_string();
    assert!(milkybar_lang::secrecy::check(prepared.program()).is_empty());
    let expected = prepared.lower(&profile).unwrap();

    assert_eq!(
        std::fs::read_to_string(dir.join("Schnorr.mb")).unwrap(),
        expected_src
    );
    assert_eq!(expected.source, expected_src);
    for (role, set) in g.roles.iter().zip(&expected.roles) {
        if let Some(set) = set {
            let file = milkybar_proto::manifest::artifact_path(&g.protocol, Some(&role.name));
            assert_eq!(std::fs::read(dir.join(&file)).unwrap(), set.bytes, "{file}");
            for m in &set.entries {
                let sidecar = format!("{file}.{}.manifest.json", m.symbol);
                let sidecar_json = std::fs::read_to_string(dir.join(&sidecar))
                    .unwrap_or_else(|e| panic!("missing sidecar {sidecar}: {e}"));
                assert!(
                    sidecar_json.contains(&format!("\"symbol\":\"{}\"", m.symbol)),
                    "{sidecar}: {sidecar_json}"
                );
            }
        }
    }
    let expected_manifest =
        milkybar_proto::manifest::to_json(&g, &expected, &profile, "schnorr.mb", &source);
    assert_eq!(
        std::fs::read_to_string(dir.join("Schnorr.manifest.json")).unwrap(),
        expected_manifest
    );
    std::fs::remove_dir_all(dir).unwrap();
}

fn compile_schnorr(dir: &std::path::Path, extra: &[&str]) {
    let args = [
        "compile",
        "examples/schnorr.mb",
        "--profile",
        "default",
        "--out",
        dir.to_str().unwrap(),
    ];
    let out = run(&[&args[..], extra].concat());
    assert!(out.status.success(), "{}", text(&out));
}

fn exec_entry(dir: &std::path::Path, role: &str, entry: &str, arg: &str) -> std::process::Output {
    common::run_in(
        dir,
        &[
            "lower",
            "exec",
            &format!("{role}.mbvm"),
            "--entry",
            entry,
            "--profile",
            "default",
            "--arg",
            arg,
        ],
    )
}

fn file_names(dir: &std::path::Path) -> std::collections::BTreeSet<String> {
    std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect()
}

#[test]
fn shared_maps_replace_the_tables_of_legacy_sidecars() {
    let root = temp_dir("shared_maps");
    let (shared, legacy) = (root.join("shared"), root.join("legacy"));
    compile_schnorr(&shared, &[]);
    compile_schnorr(&legacy, &["--legacy-sidecars"]);

    let maps = ["Prover.mbvm.map.json", "Verifier.mbvm.map.json"];
    let mut expected = file_names(&legacy);
    assert!(expected.iter().all(|name| !name.ends_with(".map.json")));
    expected.extend(maps.map(String::from));
    assert_eq!(file_names(&shared), expected);
    for name in file_names(&legacy) {
        let read = |dir: &std::path::Path| std::fs::read_to_string(dir.join(&name)).unwrap();
        if name.ends_with(".manifest.json") && name.contains(".mbvm.") {
            let (new, old) = (read(&shared), read(&legacy));
            assert!(new.contains("\"format\":\"milkybar-lower-manifest-3\""));
            assert!(new.contains("\"map_sha256\":\""));
            assert!(!new.contains("\"lines\":") && !new.contains("\"functions\":"));
            assert!(old.contains("\"format\":\"milkybar-lower-manifest-2\""));
            assert!(old.contains("\"lines\":[[") && old.contains("\"functions\":[["));
        } else {
            assert_eq!(
                std::fs::read(shared.join(&name)).unwrap(),
                std::fs::read(legacy.join(&name)).unwrap(),
                "{name}"
            );
        }
    }

    let rand = format!("0x{}", "01".repeat(64));
    let (zero, one) = ("00".repeat(32), format!("{}01", "00".repeat(31)));
    let identity = [&zero[..], &one, &one, &zero].concat();
    let bad_response = format!("0x{identity}{identity}{zero}{one}");
    for (role, entry, arg, outcome) in [
        ("Prover", "Prover_setup", &rand, "outcome: RETURN"),
        (
            "Verifier",
            "Verifier_verify",
            &bad_response,
            "rejection: assert in Verifier_verify",
        ),
    ] {
        let new = exec_entry(&shared, role, entry, arg);
        let old = exec_entry(&legacy, role, entry, arg);
        assert!(text(&new).contains(outcome), "{}", text(&new));
        let without_source = |out| {
            text(out)
                .lines()
                .filter(|line| !line.starts_with("source: "))
                .map(String::from)
                .collect::<Vec<_>>()
        };
        assert_eq!(new.status.code(), old.status.code());
        assert_eq!(without_source(&new), without_source(&old));
    }
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn exec_rejects_a_missing_or_mismatched_source_map() {
    let dir = temp_dir("map_mismatch");
    compile_schnorr(&dir, &[]);
    let map = dir.join("Prover.mbvm.map.json");
    let original = std::fs::read(&map).unwrap();
    let rand = format!("0x{}", "01".repeat(64));
    let exec = || exec_entry(&dir, "Prover", "Prover_setup", &rand);
    assert!(exec().status.success());

    let trailing_space = [&original[..], b" "].concat();
    let truncated = original[..original.len() / 2].to_vec();
    let other_role = std::fs::read(dir.join("Verifier.mbvm.map.json")).unwrap();
    for (case, bytes, message) in [
        ("missing", None, "failed to read source map"),
        (
            "trailing space",
            Some(trailing_space),
            "does not match manifest map_sha256",
        ),
        (
            "truncated",
            Some(truncated),
            "does not match manifest map_sha256",
        ),
        (
            "other role",
            Some(other_role),
            "does not match manifest map_sha256",
        ),
    ] {
        match bytes {
            Some(bytes) => std::fs::write(&map, bytes).unwrap(),
            None => std::fs::remove_file(&map).unwrap(),
        }
        let out = exec();
        assert_eq!(out.status.code(), Some(1), "{case}: {}", text(&out));
        assert!(text(&out).contains(message), "{case}: {}", text(&out));
        assert!(!text(&out).contains("outcome:"), "{case}: {}", text(&out));
    }

    std::fs::write(&map, &original).unwrap();
    assert!(exec().status.success());
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn compile_lowers_for_vm_isa_2_and_records_it() {
    let dir = temp_dir("isa2");
    let out = run(&[
        "compile",
        "examples/schnorr.mb",
        "--profile",
        "default",
        "--out",
        dir.to_str().unwrap(),
    ]);
    assert!(out.status.success(), "{}", text(&out));
    let manifest = std::fs::read_to_string(dir.join("Schnorr.manifest.json")).unwrap();
    assert!(manifest.contains("\"isa\": \"vm-isa-2\""), "{manifest}");
    assert!(manifest.contains("\"gas_schedule\": \"mb-vm-gas-v2\""));
    let prover = dir.join("Prover.mbvm");
    assert_eq!(std::fs::read(&prover).unwrap()[4..6], [0, 2]);
    let profile = milkybar_vm::Profile::default_profile();
    let art = milkybar_vm::verify(&std::fs::read(&prover).unwrap(), &profile, None).unwrap();
    let hash: String = art
        .function_hash(0)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let row = format!(
        "{{ \"name\": \"std/ed25519.mb::borrow_mask\", \"index\": 0, \"body_sha256\": \"{hash}\" }}"
    );
    assert_eq!(manifest.matches(&row).count(), 2, "{manifest}");
    let rand = format!("0x{}", "01".repeat(64));
    let exec = |extra: &[&str]| {
        let args = [
            "lower",
            "exec",
            prover.to_str().unwrap(),
            "--entry",
            "Prover_setup",
            "--profile",
            "default",
            "--arg",
            &rand,
        ];
        run(&[&args[..], extra].concat())
    };
    let v2 = exec(&[]);
    assert!(v2.status.success(), "{}", text(&v2));
    assert!(text(&v2).contains("gas_schedule_id=2"), "{}", text(&v2));
    let isa = exec(&["--isa", "2"]);
    assert!(!isa.status.success());
    assert!(
        text(&isa).contains("unknown flag '--isa'"),
        "{}",
        text(&isa)
    );
    std::fs::remove_dir_all(dir).unwrap();
}

fn schnorr_source() -> String {
    std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples/schnorr.mb"),
    )
    .unwrap()
}

#[test]
fn refuses_to_overwrite_its_own_source() {
    let dir = temp_dir("self_collision");
    std::fs::create_dir_all(&dir).unwrap();
    let input = dir.join("Schnorr.mb");
    std::fs::write(&input, schnorr_source()).unwrap();
    let before = std::fs::read(&input).unwrap();
    let out = run(&[
        "compile",
        input.to_str().unwrap(),
        "--emit-source-only",
        "--out",
        dir.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(1), "{}", text(&out));
    assert!(
        text(&out).contains("same file as the input"),
        "{}",
        text(&out)
    );
    assert!(
        text(&out).contains(input.to_str().unwrap()),
        "{}",
        text(&out)
    );
    assert_eq!(std::fs::read(&input).unwrap(), before);
    let names: Vec<_> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(names, vec![std::ffi::OsString::from("Schnorr.mb")]);
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn roles_differing_in_case_publish_both_artifacts_or_nothing() {
    let dir = temp_dir("case_collision");
    std::fs::create_dir_all(&dir).unwrap();
    let input = dir.join("case.mb");
    let source = "protocol P { role Peer {} role peer {} \
                  step s { Peer { let x = true; } Peer -> peer: x; } \
                  verify peer { assert x; } }";
    std::fs::write(&input, source).unwrap();
    let case_insensitive = dir.join("CASE.MB").exists();
    let built = dir.join("out");
    let out = run(&[
        "compile",
        input.to_str().unwrap(),
        "--profile",
        "default",
        "--out",
        built.to_str().unwrap(),
    ]);
    let names: Vec<_> = std::fs::read_dir(&built)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    if case_insensitive {
        assert_eq!(out.status.code(), Some(1), "{}", text(&out));
        assert!(text(&out).contains("names two outputs"), "{}", text(&out));
        assert!(names.is_empty(), "{names:?}");
    } else {
        assert!(out.status.success(), "{}", text(&out));
        for artifact in ["Peer.mbvm", "peer.mbvm"] {
            assert!(names.iter().any(|n| n == artifact), "{names:?}");
        }
    }
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn refuses_to_overwrite_an_existing_output_file() {
    let dir = temp_dir("existing_output");
    std::fs::create_dir_all(&dir).unwrap();
    let sentinel = dir.join("Schnorr.mb");
    std::fs::write(&sentinel, b"previous build\n").unwrap();
    let out = run(&[
        "compile",
        "examples/schnorr.mb",
        "--emit-source-only",
        "--out",
        dir.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(1), "{}", text(&out));
    assert!(
        text(&out).contains(&format!(
            "refusing to overwrite existing file {}",
            sentinel.display()
        )),
        "{}",
        text(&out)
    );
    assert_eq!(std::fs::read(&sentinel).unwrap(), b"previous build\n");
    let mut names: Vec<_> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    assert_eq!(names, ["Schnorr.mb"]);
    std::fs::remove_dir_all(dir).unwrap();
}

#[cfg(unix)]
#[test]
fn refuses_a_destination_symlinked_to_the_input() {
    let dir = temp_dir("symlink_collision");
    let src_dir = dir.join("src");
    let out_dir = dir.join("out");
    std::fs::create_dir_all(&src_dir).unwrap();
    std::fs::create_dir_all(&out_dir).unwrap();
    let input = src_dir.join("input.mb");
    std::fs::write(&input, schnorr_source()).unwrap();
    std::os::unix::fs::symlink(&input, out_dir.join("Schnorr.mb")).unwrap();
    let out = run(&[
        "compile",
        input.to_str().unwrap(),
        "--emit-source-only",
        "--out",
        out_dir.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(1), "{}", text(&out));
    assert!(
        text(&out).contains("same file as the input"),
        "{}",
        text(&out)
    );
    assert_eq!(
        std::fs::read(&input).unwrap(),
        schnorr_source().into_bytes()
    );
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn a_failed_compile_leaves_the_previous_build_untouched() {
    let dir = temp_dir("previous_build");
    let out = run(&[
        "compile",
        "examples/schnorr.mb",
        "--profile",
        "default",
        "--out",
        dir.to_str().unwrap(),
    ]);
    assert!(out.status.success(), "{}", text(&out));
    let snapshot: Vec<(String, Vec<u8>)> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|e| {
            let e = e.unwrap();
            (
                e.file_name().into_string().unwrap(),
                std::fs::read(e.path()).unwrap(),
            )
        })
        .collect();
    assert!(
        snapshot.len() > 2,
        "expected a full build, got {snapshot:?}"
    );
    let bad = dir.join("bad.mb");
    std::fs::write(
        &bad,
        "protocol T {\n  role A {\n    let a = 1;\n    let s = \"x\";\n  }\n}\n",
    )
    .unwrap();
    let out = run(&[
        "compile",
        bad.to_str().unwrap(),
        "--emit-source-only",
        "--out",
        dir.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(1), "{}", text(&out));
    for (name, bytes) in &snapshot {
        assert_eq!(
            &std::fs::read(dir.join(name)).unwrap(),
            bytes,
            "{name} changed"
        );
    }
    assert!(!dir.join("T.mb").exists());
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn builds_with_shared_role_names_coexist_in_separate_directories() {
    let schnorr = temp_dir("shared_roles_schnorr");
    let macro_dir = temp_dir("shared_roles_macro");
    for (out_dir, source) in [
        (&schnorr, "examples/schnorr.mb"),
        (
            &macro_dir,
            "crates/milkybar-cli/tests/conversion/fn_macro.mb",
        ),
    ] {
        let out = run(&[
            "compile",
            source,
            "--profile",
            "default",
            "--out",
            out_dir.to_str().unwrap(),
        ]);
        assert!(out.status.success(), "{source}: {}", text(&out));
        assert!(out_dir.join("Prover.mbvm").exists(), "{source}");
        assert!(out_dir.join("Verifier.mbvm").exists(), "{source}");
    }
    let manifest = std::fs::read_to_string(schnorr.join("Schnorr.manifest.json")).unwrap();
    assert!(manifest.contains("\"protocol\": \"Schnorr\""), "{manifest}");
    let macro_manifest = std::fs::read_to_string(macro_dir.join("SchnorrFnMacro.manifest.json"))
        .unwrap_or_else(|e| panic!("missing SchnorrFnMacro manifest: {e}"));
    assert!(
        macro_manifest.contains("\"protocol\": \"SchnorrFnMacro\""),
        "{macro_manifest}"
    );
    assert_ne!(
        std::fs::read(schnorr.join("Prover.mbvm")).unwrap(),
        std::fs::read(macro_dir.join("Prover.mbvm")).unwrap()
    );
    std::fs::remove_dir_all(schnorr).unwrap();
    std::fs::remove_dir_all(macro_dir).unwrap();
}
