//! CLI checks for `milkybar fuzz`.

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

#[test]
fn a_finding_exits_2() {
    let path = std::env::temp_dir().join(format!("milkybar-fuzz-{}.mb", std::process::id()));
    let src = "protocol Timing {
        group G = Ristretto255;
        role A { secret a = random(Scalar); public X = a * G; }
        role B { knows A.X; secret b = random(Scalar); }
        step s { A { let u = a * G; let v = u + G; } A -> B: u, v; }
        verify B { assert b * u == b * X; assert b * v == b * X + b * G; }
    }";
    std::fs::write(&path, src).unwrap();
    let file = path.to_str().unwrap();
    let o = run(&[
        "fuzz",
        file,
        "--role",
        "B",
        "--iterations",
        "120",
        "--unchecked",
    ]);
    std::fs::remove_file(&path).ok();
    assert_eq!(o.status.code(), Some(2), "{o:?}");
    assert!(stdout(&o).contains("timing signal"), "{}", stdout(&o));
}
