use std::process::Output;

mod common;

use common::run_at_repo_root as run;

fn stdout(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).into_owned()
}

#[test]
fn an_honest_role_gives_the_same_clean_report_twice() {
    let args = [
        "fuzz",
        "examples/diffie_hellman.mb",
        "--role",
        "Bob",
        "--iterations",
        "60",
        "--seed",
        "5",
    ];
    let (a, b) = (run(&args), run(&args));
    assert_eq!(a.status.code(), Some(0), "{a:?}");
    assert!(stdout(&a).contains("60 cases"), "{}", stdout(&a));
    assert!(stdout(&a).contains("0 finding(s)"), "{}", stdout(&a));
    assert_eq!(stdout(&a), stdout(&b));
}

#[test]
fn a_script_replays() {
    let script = std::env::temp_dir().join(format!("milkybar-fuzz-{}.txt", std::process::id()));
    let s = format!(
        "milkybar-fuzz-script 1\nrole Verifier\nseed 0x0\nsession 1\ndeliver respond.s 0x{}80  # 2^255\n",
        "00".repeat(31)
    );
    std::fs::write(&script, s).unwrap();
    let o = run(&[
        "fuzz",
        "examples/schnorr.mb",
        "--replay",
        script.to_str().unwrap(),
    ]);
    std::fs::remove_file(&script).ok();
    assert_eq!(o.status.code(), Some(0), "{o:?}");
    let out = stdout(&o);
    assert!(out.contains("role Verifier rejects on the VM"), "{out}");
    assert!(out.contains("reference runtime: rejects"), "{out}");
}

#[test]
fn usage_errors_exit_1() {
    let stderr = |o: &Output| String::from_utf8_lossy(&o.stderr).into_owned();
    let o = run(&["fuzz", "does-not-exist.mb", "--iterations", "5"]);
    assert_eq!(o.status.code(), Some(1), "{o:?}");
    assert!(stderr(&o).contains("--role is required"), "{}", stderr(&o));

    let o = run(&[
        "fuzz",
        "does-not-exist.mb",
        "--role",
        "A",
        "--replay",
        "missing.script",
    ]);
    assert_eq!(o.status.code(), Some(1), "{o:?}");
    assert!(
        stderr(&o).contains("--replay takes its role from the script"),
        "{}",
        stderr(&o)
    );

    for (args, expected) in [
        (
            &["--role", "A", "--profile", "researcher", "--gas", "0"][..],
            "invalid profile",
        ),
        (
            &["--role", "A", "--profile", "researcher", "--gas", "0x10"][..],
            "non-negative integer",
        ),
        (
            &["--role", "A", "--iterations", "0x10"][..],
            "bad --iterations",
        ),
    ] {
        let o = run(&[&["fuzz", "does-not-exist.mb"][..], args].concat());
        assert_eq!(o.status.code(), Some(1), "{args:?}: {o:?}");
        assert!(
            stderr(&o).contains(expected),
            "{args:?}: expected `{expected}` in {}",
            stderr(&o)
        );
        assert!(
            !stderr(&o).contains("does-not-exist.mb"),
            "{args:?}: read input before validating flags: {}",
            stderr(&o)
        );
    }

    let o = run(&["fuzz", "examples/schnorr.mb", "--role", "Nobody"]);
    assert_eq!(o.status.code(), Some(1), "{o:?}");
}

fn temporary(name: &str, text: &str) -> String {
    let path = std::env::temp_dir().join(format!("milkybar-fuzz-{}-{name}", std::process::id()));
    std::fs::write(&path, text).unwrap();
    path.to_str().unwrap().to_string()
}

fn script(role: &str, deliver: &str, first_byte: &str) -> String {
    let zeros = "00".repeat(31);
    format!(
        "milkybar-fuzz-script 1\nrole {role}\nseed 0x0\nsession 0\ndeliver {deliver} 0x{first_byte}{zeros}\n"
    )
}

#[test]
fn a_replay_names_the_line_of_a_unified_root_or_of_the_generated_text() {
    let replayed = temporary("line.txt", &script("Verifier", "respond.s", "01"));
    let args = ["fuzz", "examples/schnorr.mb", "--replay", &replayed];
    let (old, new) = (run(&args), run(&[&args[..], &["--unified"]].concat()));
    std::fs::remove_file(&replayed).ok();
    let place = |o: &Output| {
        assert_eq!(o.status.code(), Some(0), "{o:?}");
        let out = stdout(o);
        let (_, at) = out.split_once("  verify rejects at ").expect("a rejection");
        at.split_once(" with ").unwrap().0.to_string()
    };
    assert!(place(&old).starts_with("generated line "), "{old:?}");
    assert_eq!(place(&new), "line 37");
}

const RESERVED: &str = "protocol Echo {
    group Bool = Ristretto255;
    role String { secret x = random(Scalar); public random = x * Bool; }
    role B { knows String.random; }
    step B { String { nonce k = random(Scalar); let Counter = k * Bool; } String -> B: Counter; }
    step inv { B { let Point = random(Scalar); } B -> String: Point; }
    step last { String { let s = k + Point * x; } String -> B: s; }
    verify B { assert s * Bool == Counter + Point * random; }
}";

#[test]
fn a_unified_root_keeps_its_names_in_reports_and_scripts() {
    let root = temporary("reserved.mb", RESERVED);
    let fuzz = |args: &[&str]| run(&[&["fuzz", &root, "--unified"], args].concat());
    for (role, targets) in [
        ("String", "inv.Point (Scalar)"),
        ("B", "B.Counter (Point), last.s (Scalar)"),
    ] {
        let o = fuzz(&["--role", role, "--iterations", "30"]);
        assert_eq!(o.status.code(), Some(0), "{o:?}");
        let head = format!("fuzz Echo role {role} seed 0x0: {targets}\n");
        assert!(stdout(&o).starts_with(&head), "{}", stdout(&o));
    }
    let replayed = temporary("reserved.txt", &script("String", "inv.Point", "01"));
    let o = fuzz(&["--replay", &replayed]);
    std::fs::remove_file(&replayed).ok();
    std::fs::remove_file(&root).ok();
    assert_eq!(o.status.code(), Some(0), "{o:?}");
    assert!(stdout(&o).contains("role String accepts on the VM"));
}

#[test]
fn a_unified_root_that_cannot_be_fuzzed_says_why() {
    let leak = LEAK.replace("reveal ", "");
    let leak = temporary("leak.mb", &leak);
    for (root, role, code, message) in [
        (
            "examples/unified/transfer.mb",
            "Bank",
            3,
            "cannot fuzz: the reference runtime has no `+` on `u64`, as at line ",
        ),
        (
            "examples/unified/jobs.mb",
            "Worker",
            3,
            "cannot fuzz: the reference runtime has no handlers, as at line ",
        ),
        (
            "lib/lang/sha256.mb",
            "A",
            1,
            "the root module has no protocol to fuzz",
        ),
        ("missing.mb", "A", 1, "failed to read missing.mb"),
        (&leak, "B", 1, "error[M0501]"),
    ] {
        let o = run(&["fuzz", root, "--unified", "--role", role]);
        assert_eq!(o.status.code(), Some(code), "{root}: {o:?}");
        assert!(o.stdout.is_empty(), "{root}: {o:?}");
        let stderr = String::from_utf8_lossy(&o.stderr);
        assert!(stderr.contains(message), "{root}: {stderr}");
    }
    let args = ["--role", "B", "--unchecked", "--iterations", "20"];
    let o = run(&[&["fuzz", &leak, "--unified"], &args[..]].concat());
    std::fs::remove_file(&leak).ok();
    assert_eq!(o.status.code(), Some(0), "{o:?}");
    assert!(stdout(&o).contains("20 cases"), "{o:?}");
}

const INVERTS: &str = "fn inverse(x: Scalar) -> Scalar { return inv(x); }
protocol Inverts {
    group G = Ristretto255;
    role A { let on = true; let v = VALUE; }
    role B {}
    step s { A -> B: on; }
    verify B { assert on; }
}";

#[test]
fn an_inverse_of_zero_stops_every_role_that_has_a_delivery() {
    let fuzz = |name: &str, value: &str, args: &[&str]| {
        let root = temporary(name, &INVERTS.replace("VALUE", value));
        let o = run(&[&["fuzz", &root, "--unified"], args].concat());
        std::fs::remove_file(&root).ok();
        assert!(o.stdout.is_empty(), "{o:?}");
        let stderr = String::from_utf8_lossy(&o.stderr).into_owned();
        (o.status.code(), stderr)
    };
    let idle = "error: cannot fuzz: role A receives no wire message\n";
    let unchecked = fuzz("called.mb", "inverse(0)", &["--role", "A", "--unchecked"]);
    assert_eq!(unchecked, (Some(3), idle.to_string()));
    for (value, args) in [
        ("inverse(0)", &["--role", "A"][..]),
        ("inverse(0)", &["--role", "B"]),
        ("inverse(0)", &["--role", "B", "--unchecked"]),
        ("inv(0)", &["--role", "A", "--unchecked"]),
        ("inv(0)", &["--role", "B", "--unchecked"]),
    ] {
        let (code, stderr) = fuzz("refused.mb", value, args);
        assert_eq!(code, Some(1), "{value} {args:?}: {stderr}");
        assert!(
            stderr.contains("error[M0405]"),
            "{value} {args:?}: {stderr}"
        );
    }
}

const LEAK: &str = "protocol Leak {
    group G = Ristretto255;
    role A { secret a = random(Scalar); }
    role B {}
    step s { reveal A -> B: a; }
    verify B { assert a == a; }
}";

#[test]
fn a_scheme_without_an_implementation_is_refused_as_in_the_old_text() {
    let refused = |args: &[&str]| {
        let o = run(&[&["fuzz"][..], args, &["--role", "Server"]].concat());
        assert_eq!(o.status.code(), Some(1), "{args:?}: {o:?}");
        assert_eq!(stdout(&o), "", "{args:?}");
        let errors = String::from_utf8_lossy(&o.stderr);
        assert!(errors.starts_with("error[M1001]: "), "{args:?}: {errors}");
    };
    for root in ["kem_static_mlkem", "signed_kem_ecdsa"] {
        refused(&[&format!(
            "crates/milkybar-cli/tests/conversion/primitives/{root}.mb"
        )]);
        refused(&[&format!("examples/primitives/{root}.mb"), "--unified"]);
    }
}

#[test]
fn a_finding_exits_2() {
    let path = std::env::temp_dir().join(format!("milkybar-fuzz-{}.mb", std::process::id()));
    let src = "protocol Timing {
        group G = Ristretto255;
        role A { secret a = random(Scalar); public X = a * G; }
        role B { knows A.X; secret b = random(Scalar); }
        step s { A { let u = a * G; let v = u + G; } A -> B: u; A -> B: v; }
        verify B { assert b * u == b * X; assert b * v == b * X + b * G; }
    }";
    std::fs::write(&path, src).unwrap();
    let file = path.to_str().unwrap();
    let args = ["--role", "B", "--iterations", "120", "--unchecked"];
    let args = [&["fuzz", file], &args[..]].concat();
    for frontend in [&[][..], &["--unified"]] {
        let o = run(&[&args, frontend].concat());
        assert_eq!(o.status.code(), Some(2), "{o:?}");
        assert!(stdout(&o).contains("timing signal"), "{}", stdout(&o));
    }
    std::fs::remove_file(&path).ok();
}
