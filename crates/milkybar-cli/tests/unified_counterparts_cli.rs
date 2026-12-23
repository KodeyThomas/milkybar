//! The assertions of `lang_test_cli`, `lang_audit_cli` and `check_vm_run_cli` on the unified
//! commands, and those of `attack_cli` on each engine for a protocol that calls functions.

mod common;

use std::fs;
use std::path::PathBuf;
use std::process::Output;

use common::{repo_root, run_at_repo_root, run_in, temp_path, text};

const SEED: &str = "0x5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a";

struct Files(PathBuf);

impl Drop for Files {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

impl Files {
    fn new(files: &[(&str, &str)]) -> Self {
        let dir = Self(temp_path("counterparts", "files"));
        for (path, content) in files {
            let path = dir.0.join(path);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, content).unwrap();
        }
        dir
    }

    fn run(&self, args: &[&str]) -> Output {
        run_in(&self.0, args)
    }
}

fn stdout(out: &Output) -> String {
    String::from_utf8(out.stdout.clone()).unwrap()
}

fn stderr(out: &Output) -> String {
    String::from_utf8(out.stderr.clone()).unwrap()
}

#[track_caller]
fn assert_exit(out: &Output, code: i32) {
    assert_eq!(out.status.code(), Some(code), "{}", text(out));
}

#[track_caller]
fn assert_has(text: &str, needles: &[&str]) {
    for needle in needles {
        assert!(text.contains(needle), "no {needle:?} in:\n{text}");
    }
}

const VALID: &str = "fn add(a: u64, b: u64) -> u64 { return a + b; }
test \"alpha one\" { assert add(2, 3) == 5; }
";

const EMPTY: &str = "fn id(x: u64) -> u64 { return x; }\n";

const SECRECY_BAD: &str = "fn leak(k: secret u256) -> u256 {
    if k == 0 {
        return 1;
    }
    return k;
}
test \"must never run\" { assert leak(0) == 999; }
";

const SYNTAX_BAD: &str = "fn broken( -> u64 {
    return 1;
}
test \"cannot run\" { assert true; }
";

const ASSERT_FAIL: &str = "test \"bad assert\" { assert 1u64 == 2u64; }
test \"after bad\" { assert 1u64 == 1u64; }
";

const TRAP_FAIL: &str = "fn div0(x: u64) -> u64 { return x / 0; }
test \"div trap\" { assert div0(1) == 0; }
test \"after trap\" { assert true; }
";

const ENGINES: [&[&str]; 2] = [&[], &["--interpreter"]];

#[test]
fn every_language_example_passes_its_tests_on_both_engines() {
    let examples = [
        ("keccak_f", 2),
        ("keccak_flat", 2),
        ("modmul256", 5),
        ("modmul256_ct", 5),
    ];
    for (name, tests) in examples {
        let file = format!("examples/lang/{name}.mb");
        for (engine, unit) in ENGINES.iter().zip(["(gas ", "(fuel "]) {
            let out = run_at_repo_root(&[&["test", &file, "--unified"], *engine].concat());
            assert_exit(&out, 0);
            let shown = stdout(&out);
            let summary = format!("summary: {tests} test(s) passed, 0 failed\n");
            assert!(shown.ends_with(&summary), "{name}: {shown}");
            assert_eq!(shown.matches(unit).count(), tests, "{name}: {shown}");
            assert!(!shown.contains("FAIL "), "{name}: {shown}");
        }
    }
}

#[test]
fn a_root_without_tests_fails_and_never_runs_those_of_an_import() {
    let files = Files::new(&[
        ("empty.mb", EMPTY),
        (
            "lib/dep.mb",
            "pub fn one() -> u64 { return 1; }\ntest \"dep test\" { assert true; }\n",
        ),
        (
            "root.mb",
            "import \"lib/dep.mb\" as d;\nfn call() -> u64 { return d::one(); }\n",
        ),
    ]);
    for root in ["empty.mb", "root.mb"] {
        for engine in ENGINES {
            let out = files.run(&[&["test", root, "--unified"], engine].concat());
            assert_exit(&out, 1);
            let shown = text(&out);
            assert_has(&shown, &["no `test` blocks", "test failed"]);
            assert!(!shown.contains("dep test"), "{shown}");
        }
    }
}

#[test]
fn a_root_that_does_not_check_runs_no_test() {
    let files = Files::new(&[("syntax.mb", SYNTAX_BAD), ("secret.mb", SECRECY_BAD)]);
    let secret = [
        "error[L0401]: the `if` condition depends on a secret",
        "  --> secret.mb:2:8\n",
        "secrecy failed\n",
    ];
    for engine in ENGINES {
        for (root, never, expected) in [
            (
                "syntax.mb",
                "cannot run",
                ["error[L0101]", "  --> syntax.mb:1:12\n", "parse failed\n"],
            ),
            ("secret.mb", "must never run", secret),
            (
                "absent.mb",
                "ok: ",
                ["error[L0463]", "failed to read absent.mb", "parse failed\n"],
            ),
        ] {
            let out = files.run(&[&["test", root, "--unified"], engine].concat());
            assert_exit(&out, 1);
            let shown = text(&out);
            assert_has(&shown, &expected);
            assert!(!shown.contains(never), "{shown}");
            assert!(!shown.contains("summary: "), "{shown}");
        }
    }
}

#[test]
fn a_failed_test_names_its_place_and_the_next_one_runs() {
    let files = Files::new(&[("assert.mb", ASSERT_FAIL), ("trap.mb", TRAP_FAIL)]);
    for engine in ENGINES {
        for (root, expected) in [
            (
                "assert.mb",
                [
                    "FAIL bad assert (the assertion is false)\n",
                    "ok: after bad (",
                    "error[V0002]: the assertion is false\n  --> assert.mb:1:21\n",
                ],
            ),
            (
                "trap.mb",
                [
                    "FAIL div trap (the test trapped: DivisionByZero)\n",
                    "ok: after trap (",
                    "error[V0001]: the test trapped: DivisionByZero\n  --> trap.mb:1:33\n",
                ],
            ),
        ] {
            let out = files.run(&[&["test", root, "--unified"], engine].concat());
            assert_exit(&out, 1);
            assert_has(&text(&out), &expected);
            assert_has(&stdout(&out), &["summary: 1 test(s) passed, 1 failed\n"]);
        }
    }
}

#[test]
fn the_targets_of_a_project_are_tested_in_order_whatever_fails() {
    let roots = [
        ("syntax", SYNTAX_BAD),
        ("secret", SECRECY_BAD),
        ("empty", EMPTY),
        ("assert", ASSERT_FAIL),
        ("trap", TRAP_FAIL),
        ("valid", VALID),
    ];
    let names = ["absent"].into_iter().chain(roots.map(|(name, _)| name));
    let targets: Vec<_> = (names.clone())
        .map(|name| format!(r#"{{ "name": "{name}", "root": "{name}.mb" }}"#))
        .collect();
    let project = format!(
        r#"{{ "format": "milkybar-project-1", "language": "unified-0.3", "out": "build", "targets": [{}] }}"#,
        targets.join(", ")
    );
    let paths = roots.map(|(name, _)| format!("{name}.mb"));
    let mut sources = vec![("milkybar.json", project.as_str())];
    sources.extend((paths.iter().zip(roots)).map(|(path, (_, source))| (path.as_str(), source)));
    let files = Files::new(&sources);
    let out = files.run(&["test", "--project", "milkybar.json", "--unified"]);
    assert_exit(&out, 1);
    let shown = stdout(&out);
    let heads: Vec<_> = (shown.lines())
        .filter_map(|line| line.strip_prefix("target "))
        .collect();
    let expected: Vec<_> = names.map(|name| format!("{name}: {name}.mb")).collect();
    assert_eq!(heads, expected, "{}", text(&out));
    let summaries: Vec<_> = (shown.lines())
        .filter(|line| line.starts_with("summary: "))
        .collect();
    let failed = "summary: 1 test(s) passed, 1 failed";
    let passed = "summary: 1 test(s) passed, 0 failed";
    assert_eq!(summaries, [failed, failed, passed], "{shown}");
    assert_has(
        &shown,
        &["ok: after bad (", "ok: after trap (", "ok: alpha one ("],
    );
    for never in ["cannot run", "must never run"] {
        assert!(!shown.contains(never), "{shown}");
    }
}

const LIMITED: &str = "fn grown(n: u64) -> u64 {
    let mut out: bytes = b\"milky\";
    for i in 0..n {
        out = out + out;
    }
    return len(out);
}
fn one(n: u64) -> u64 { return n; }
fn two(n: u64) -> u64 { return one(n); }
fn spin(n: u64) -> u64 {
    let mut x = 0u64;
    for i in 0..n { x = x +% i; }
    return x;
}
test \"grows\" { assert grown(40) == 0; }
test \"nested\" { assert two(3) == 3; }
test \"spins\" { assert spin(100000) == 4999950000; }
test \"small\" { assert one(3) == 3 && spin(1) == 0; }
";

/// Each limit stops the tests that reach it, at their place, and not the smallest one.
#[test]
fn an_interpreter_limit_is_reported_where_a_test_reaches_it() {
    let files = Files::new(&[("limited.mb", LIMITED)]);
    let run = |flag: &str, limit: &str| {
        let args = ["test", "limited.mb", "--unified", "--interpreter"];
        let out = files.run(&[&args[..], &[flag, limit]].concat());
        assert_exit(&out, 1);
        let shown = text(&out);
        assert_has(&shown, &["ok: small (fuel ", "test limited\n"]);
        shown
    };
    let fuel = run("--fuel", "1000");
    assert_has(
        &fuel,
        &[
            "FAIL spins (the test ran out of fuel after ",
            "  --> limited.mb:17:1\n",
            "ok: nested (fuel ",
        ],
    );
    let memory = run("--mem", "100000");
    assert_has(
        &memory,
        &[
            "FAIL grows (the test trapped: MemoryLimit)\n",
            "error[V0001]: the test trapped: MemoryLimit\n  --> limited.mb:4:",
            "ok: nested (fuel ",
        ],
    );
    let depth = run("--depth", "2");
    assert_has(
        &depth,
        &[
            "FAIL nested (the test trapped: CallDepth)\n",
            "error[V0001]: the test trapped: CallDepth\n  --> limited.mb:9:32\n",
        ],
    );
}

#[test]
fn options_are_checked_before_a_file_is_read() {
    let researcher = ["--profile", "researcher"];
    let refused = |command: &str, options: &[&str], message: &str| {
        let out = run_at_repo_root(&[&[command, "absent.mb", "--unified"], options].concat());
        assert_exit(&out, 1);
        let shown = stderr(&out);
        assert_has(&shown, &[message]);
        assert!(
            shown.starts_with("error: "),
            "{command} {options:?}: {shown}"
        );
        assert!(
            !shown.contains("failed to read"),
            "{command} {options:?}: {shown}"
        );
        assert!(
            out.stdout.is_empty(),
            "{command} {options:?}: {}",
            text(&out)
        );
    };
    for (flag, bad) in [("--fuel", "0"), ("--mem", "abc"), ("--depth", "0")] {
        refused(
            "test",
            &[flag, bad],
            &format!("`{flag}` needs --interpreter"),
        );
        let message = format!("{flag} needs a positive integer, got `{bad}`");
        refused("test", &["--interpreter", flag, bad], &message);
    }
    refused(
        "test",
        &["--interpreter", "--profile", "default"],
        "cannot be used with --interpreter",
    );
    for command in ["test", "run"] {
        for gas in ["0", "9223372036854775808"] {
            let options = [&researcher[..], &["--gas", gas]].concat();
            refused(command, &options, "invalid profile");
        }
        refused(
            command,
            &["--profile", "default", "--gas", "1"],
            "takes no --gas",
        );
        refused(command, &researcher, "needs --gas N");
        refused(command, &["--profile", "bogus"], "unknown profile 'bogus'");
    }
    for seed in ["5", "0x12"] {
        let message = "--seed needs 0x plus 64 lowercase hex digits";
        refused("run", &["--seed", seed], message);
    }
    for engine in ["vm", "ast", "runtime"] {
        refused(
            "run",
            &["--engine", engine],
            "`--engine` is not available with --unified",
        );
    }
}

#[test]
fn each_library_module_has_the_releases_of_its_golden_audit() {
    let root = repo_root();
    let goldens = root.join("crates/milkybar-lang/tests/audit");
    let library = root.join("lib/lang");
    let sorted = |mut lines: Vec<String>| {
        lines.sort_unstable();
        lines
    };
    let mut audited = 0;
    for entry in fs::read_dir(goldens).unwrap() {
        let path = entry.unwrap().path();
        let name = path.file_stem().and_then(|s| s.to_str()).unwrap();
        let golden = fs::read_to_string(&path).unwrap();
        let out = run_in(&library, &["audit", &format!("{name}.mb"), "--unified"]);
        assert_exit(&out, 0);
        let shown = stdout(&out);
        let (old_head, old) = golden.split_once('\n').unwrap();
        let (new_head, new) = shown.split_once('\n').unwrap();
        let modules = |head: &str| {
            let files = head.strip_prefix("audit: ").unwrap();
            let files = files.split(" --secret ").next().unwrap();
            sorted(files.split(' ').map(str::to_string).collect())
        };
        assert_eq!(modules(new_head), modules(old_head), "{name}");
        // A unified audit names the module of an imported function.
        let unqualified = |line: &str| match line.split_once(" in `") {
            Some((site, function)) => {
                let (name, reason) = function.split_once('`').unwrap();
                let name = name.rsplit("::").next().unwrap();
                format!("{site} in `{name}`{reason}")
            }
            None => line.to_string(),
        };
        let old = sorted(old.lines().map(str::to_string).collect());
        let new = sorted(new.lines().map(unqualified).collect());
        assert_eq!(new, old, "{name}");
        audited += 1;
    }
    assert!(audited >= 14, "only {audited} modules");
}

const SEALED: &str = "import \"chacha20_poly1305.mb\" as aead;
fn sealed(key: secret [u8; 32], nonce: [u8; 12], m: secret bytes) -> bytes {
    return aead::enc(key, nonce, b\"ad\", m);
}
fn opened(key: secret [u8; 32], nonce: [u8; 12], c: bytes) -> bytes {
    return aead::dec(key, nonce, b\"ad\", c);
}
";

const JUDGED: &str = "import \"lib/rule.mb\" as rule;
fn judged(k: secret u8) -> bool {
    let copy = k;
    return rule::small(copy);
}
";

const RULE: &str = "pub fn small(x: u8) -> bool {
    if x < 10 { return true; }
    return false;
}
";

/// A label in the root takes the place of `--secret`.
#[test]
fn an_audit_follows_a_labelled_argument_into_an_import() {
    let module = "chacha20_poly1305.mb";
    let library = fs::read_to_string(repo_root().join("lib/lang").join(module)).unwrap();
    let files = Files::new(&[
        (module, &library),
        ("sealed.mb", SEALED),
        ("judged.mb", JUDGED),
        ("lib/rule.mb", RULE),
    ]);
    let out = files.run(&["audit", "sealed.mb", "--unified"]);
    assert_exit(&out, 0);
    let shown = stdout(&out);
    assert_has(
        &shown,
        &[
            "in `chacha20_poly1305.mb::dec`: \"the receiver's abort is observable\"\n",
            "\n1 declassification(s), 0 secrecy error(s), 0 warning(s)\n",
        ],
    );

    let out = files.run(&["audit", "judged.mb", "--unified"]);
    assert_exit(&out, 1);
    assert_eq!(
        stdout(&out),
        "audit: judged.mb lib/rule.mb
error[L0402] judged.mb:4:12 in `judged`: a secret argument reaches the `if` condition in `lib/rule.mb::small`
  flow: lib/rule.mb::small(x) -> the `if` condition in `lib/rule.mb::small` (lib/rule.mb:2:8)
0 declassification(s), 1 secrecy error(s), 0 warning(s)
"
    );
}

#[test]
fn an_audit_refuses_bad_arguments() {
    let library = repo_root().join("lib/lang");
    for (args, message) in [
        (
            &["prims.mb", "--unified", "--secret", "nope.k"][..],
            "unknown flag '--secret'",
        ),
        (
            &["prims.mb", "--unified", "--bogus"],
            "unknown flag '--bogus'",
        ),
        (&["--unified"], "missing operand"),
        (
            &["prims.mb", "keccak.mb", "--unified"],
            "unexpected argument 'keccak.mb'",
        ),
        (&["absent.mb", "--unified"], "failed to read absent.mb"),
    ] {
        let out = run_in(&library, &[&["audit"], args].concat());
        assert_exit(&out, 1);
        assert_has(&stderr(&out), &[message]);
        assert!(out.stdout.is_empty(), "{args:?}: {}", text(&out));
    }
}

const INVERSE: &str = "fn my_inv(x: Scalar) -> Scalar {
    return inv(x);
}
protocol Inverse {
    group G = Ristretto255;
    role Alice { public z: Scalar = 5; }
    role Bob {}
    step s {
        Alice -> Bob: z;
        Bob { let y = my_inv(z); }
    }
}
";

#[test]
fn an_inverse_of_zero_is_reported_in_the_function_that_inverts() {
    let received = INVERSE.replace("= 5;", "= 0;");
    let literal = INVERSE.replace("my_inv(z)", "my_inv(0)");
    let files = Files::new(&[
        ("five.mb", INVERSE),
        ("received.mb", &received),
        ("literal.mb", &literal),
    ]);
    assert_exit(&files.run(&["run", "five.mb", "--unified"]), 0);

    let out = files.run(&["run", "received.mb", "--unified"]);
    assert_exit(&out, 1);
    assert_has(
        &stderr(&out),
        &[
            "`Bob_step_s_0` trapped: DivisionByZero\n  --> received.mb:2:12\n",
            " 2 |     return inv(x);",
        ],
    );

    for command in ["check", "run"] {
        let out = files.run(&[command, "literal.mb", "--unified"]);
        assert_exit(&out, 1);
        let shown = text(&out);
        assert_has(&shown, &["error[M0405]: inv(0)", "  --> literal.mb:2:16\n"]);
        assert!(!shown.contains("protocol Inverse"), "{shown}");
    }
}

/// The gas of each entry of a traced run.
fn entry_gas(trace: &str) -> Vec<(String, u64)> {
    (trace.lines())
        .filter_map(|line| {
            let (gas, entry) = line.strip_prefix("  gas ")?.trim_start().split_once(' ')?;
            Some((entry.to_string(), gas.parse().unwrap()))
        })
        .filter(|(entry, _)| entry != "total")
        .collect()
}

#[test]
fn an_exhausted_gas_limit_exits_3_at_the_entry_that_reaches_it() {
    let files = Files::new(&[("five.mb", INVERSE)]);
    let out = files.run(&["run", "five.mb", "--unified", "--trace"]);
    assert_exit(&out, 0);
    let gas = entry_gas(&stderr(&out));
    let (last, others) = gas.split_last().unwrap();
    assert_eq!(last.0, "Bob_step_s_0", "{gas:?}");
    assert!(others.iter().all(|(_, gas)| *gas < last.1), "{gas:?}");

    let limited = |limit: u64| {
        let limit = limit.to_string();
        files.run(&[
            "run",
            "five.mb",
            "--unified",
            "--profile",
            "researcher",
            "--gas",
            &limit,
        ])
    };
    assert_exit(&limited(last.1), 0);
    let out = limited(last.1 - 1);
    assert_exit(&out, 3);
    assert_has(&stdout(&out), &["protocol Inverse\n"]);
    let message = format!(
        "`Bob_step_s_0` ran out of gas: the `researcher` profile allows at most {} gas\n  --> five.mb:",
        last.1 - 1
    );
    assert_has(&stderr(&out), &[&message, "execute limited\n"]);

    let schnorr = ["run", "examples/schnorr.mb", "--unified", "--seed", SEED];
    let limit = ["--profile", "researcher", "--gas", "1"];
    let out = run_at_repo_root(&[&schnorr[..], &limit].concat());
    assert_exit(&out, 3);
    assert_has(
        &stderr(&out),
        &[
            "`Prover_setup` ran out of gas",
            "  --> examples/schnorr.mb:6:9\n",
        ],
    );
}

/// `check --unified` does not print them, so the roles of a traced run do.
#[test]
fn the_generators_of_a_group_are_those_of_a_legacy_protocol() {
    let files = Files::new(&[(
        "generators.mb",
        "protocol Generators {
    group G = Ristretto255;
    group H = Ristretto255;
    role A { let g = G; let h = H; }
}
",
    )]);
    let out = files.run(&["run", "generators.mb", "--unified", "--trace"]);
    assert_exit(&out, 0);
    assert_eq!(
        stdout(&out),
        "protocol Generators
  role A:
    g = e2f2ae0a6abc4e71a884a961c500515f58e30b6aa582dd8db6a65945e08d2d76
    h = e2fc46446bbab3fe9179c23b935a395180e15894fae35fe13064eb53967c747e
"
    );
    for file in ["checks/paired_echo.mb", "corpus/pedersen_opening.mb"] {
        let out = run_at_repo_root(&["check", &format!("examples/{file}"), "--unified"]);
        assert_exit(&out, 0);
        let shown = text(&out);
        assert!(!shown.contains("warning"), "no new diagnostic: {shown}");
    }
}

const LOGIN: &str = "fn pubkey(k: Scalar) -> Point { return k * G; }
fn response(k: Scalar, c: Scalar, x: Scalar) -> Scalar { let cx = c * x; return k + cx; }
fn transcript(X: Point, R: Point) -> Bytes<32> { return hash(\"login\", X, R); }
fn accepts(l: Point, r: Point) -> bool { return l == r; }
protocol Login {
    group G = Ristretto255;
    role Prover { secret x = random(Scalar); public X = pubkey(x); }
    role Verifier { knows Prover.X; }
    step commit {
        Prover { nonce k = random(Scalar); let R = pubkey(k); }
        Prover -> Verifier: R;
    }
    step challenge {
        Verifier { let c = random(Scalar); let t = transcript(X, R); }
        Verifier -> Prover: c;
    }
    step respond {
        Prover { let s = response(k, c, x); }
        Prover -> Verifier: s;
    }
    verify Verifier { assert s * G == R + c * X; }
    threat { sessions Prover = 2, Verifier = 2; network active; }
    goal secrecy Prover.x;
    goal soundness Verifier accepts => knows Prover.x;
    goal agreement Verifier accepts with Prover on { X, R, c, s };
}
";

const VERIFY: &str = "verify Verifier { assert s * G == R + c * X; }";

fn login(from: &str, to: &str) -> String {
    assert_eq!(LOGIN.matches(from).count(), 1, "{from}");
    LOGIN.replace(from, to)
}

fn scan(dir: &Files, engine: &str, options: &[&str]) -> Output {
    let args = [
        "scan",
        "login.mb",
        "--unified",
        "--seed",
        SEED,
        "--engine",
        engine,
    ];
    dir.run(&[&args[..], options].concat())
}

fn verdicts(shown: &str) -> Vec<(&str, &str)> {
    (shown.lines())
        .filter_map(|line| line.strip_prefix("  line ")?.split_once(": "))
        .map(|(_, goal)| goal.rsplit_once("  ").unwrap())
        .collect()
}

const GOALS: [&str; 3] = [
    "secrecy Prover.x",
    "soundness Verifier accepts => knows Prover.x",
    "agreement Verifier accepts with Prover on {X, R, c, s}",
];

/// The verdicts are those of a legacy protocol with the same functions, on each engine.
#[test]
fn a_protocol_with_functions_has_the_legacy_verdicts_on_every_engine() {
    const HOLDS: &str = "HOLDS";
    const VIOLATED: &str = "VIOLATED";
    const UNKNOWN: &str = "UNKNOWN";
    let leaked = login("network active;", "network active; leak Prover.x;");
    let unchecked = login(VERIFY, "verify Verifier {}");
    for (source, ast, vm) in [
        (
            LOGIN,
            [HOLDS, UNKNOWN, VIOLATED],
            [HOLDS, UNKNOWN, VIOLATED],
        ),
        (
            leaked.as_str(),
            [VIOLATED, UNKNOWN, VIOLATED],
            [VIOLATED, UNKNOWN, VIOLATED],
        ),
        (
            unchecked.as_str(),
            [HOLDS, VIOLATED, VIOLATED],
            [HOLDS, UNKNOWN, VIOLATED],
        ),
    ] {
        let dir = Files::new(&[("login.mb", source)]);
        for (engine, expected) in [("ast", ast), ("vm", vm), ("both", ast)] {
            let out = scan(&dir, engine, &[]);
            assert_exit(&out, 2);
            let shown = stdout(&out);
            let expected: Vec<_> = GOALS.into_iter().zip(expected).collect();
            assert_eq!(verdicts(&shown), expected, "{engine}: {shown}");
            assert!(!shown.contains("built no run"), "{engine}: {shown}");
            let named = shown.contains(&format!("\n  engine: {engine}\n"));
            assert_eq!(named, engine != "ast", "{shown}");
            let differ = shown
                .matches("\n      engines differ: ast VIOLATED")
                .count();
            let differs = usize::from(engine == "both" && ast != vm);
            assert_eq!(differ, differs, "{engine}: {shown}");
            let attacks = expected.iter().filter(|(_, v)| *v == VIOLATED).count();
            let confirmed = shown.matches("\n      vm: confirmed on vm-isa-2 ").count();
            assert_eq!(confirmed, attacks, "{engine}: {shown}");
        }
        for engine in ["vm", "both"] {
            let out = scan(&dir, engine, &["--json"]);
            assert_exit(&out, 2);
            let shown = stdout(&out);
            assert_eq!(shown.lines().count(), GOALS.len(), "{shown}");
            let field = format!("\"engine\":\"{engine}\"");
            assert!(shown.lines().all(|line| line.contains(&field)), "{shown}");
            let differs = usize::from(engine == "both" && ast != vm);
            let kept = shown.matches("\"conflict\":false").count();
            assert_eq!(kept, differs, "{engine}: {shown}");
        }
    }
    let dir = Files::new(&[("login.mb", LOGIN)]);
    assert_exit(&scan(&dir, "nope", &[]), 1);
}

/// The VM engine has no summary of a `bool` in a state, so it decides nothing, as for a legacy
/// protocol. Both engines together keep the attack and withdraw the proof.
#[test]
fn a_function_with_a_boolean_result_is_undecided_on_the_vm_engine() {
    let step = "step check { Verifier { let ok = accepts(s * G, R + c * X); } }";
    let source = login(VERIFY, &format!("{step} verify Verifier {{ assert ok; }}"));
    let dir = Files::new(&[("login.mb", &source)]);
    for (engine, exit, expected) in [
        ("ast", 2, ["HOLDS", "UNKNOWN", "VIOLATED"]),
        ("vm", 3, ["UNKNOWN"; 3]),
        ("both", 2, ["UNKNOWN", "UNKNOWN", "VIOLATED"]),
    ] {
        let out = scan(&dir, engine, &[]);
        assert_exit(&out, exit);
        let shown = stdout(&out);
        let expected: Vec<_> = GOALS.into_iter().zip(expected).collect();
        assert_eq!(verdicts(&shown), expected, "{engine}: {shown}");
        if engine == "vm" {
            assert_eq!(
                shown.matches("the VM source built no run").count(),
                3,
                "{shown}"
            );
        }
    }
}
