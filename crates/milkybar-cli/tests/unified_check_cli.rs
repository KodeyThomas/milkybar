mod common;
#[path = "../src/json.rs"]
#[allow(dead_code)]
mod json;
#[path = "common/stream.rs"]
#[allow(dead_code)]
mod stream;

use std::fs;
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use common::{discover, repo_root, temp_path, text};
use json::Json;
use stream::{Site, Stream};

const TTY: (&str, &str) = ("MILKYBAR_TEST_FORCE_TTY", "1");
const HINT: &str = "looks like a Milkybar";
const LEAK: &str =
    "fn leak(s: secret u64) -> u64 {\n  if s == 0u64 { return 1u64; }\n  return 2u64;\n}\n";

/// Stage, severity, code, line and column.
type Finding = (&'static str, &'static str, &'static str, u64, u64);

/// What `check` reports for each example that is not free of findings.
const FINDINGS: &[(&str, &[Finding])] = &[
    ("bad_ecdh_leak.mb", &[("secrecy", "error", "M0501", 24, 23)]),
    ("bad_fn_arity.mb", &[("type", "error", "L0207", 8, 29)]),
    ("bad_fn_capture.mb", &[("resolve", "error", "L0203", 3, 40)]),
    (
        "bad_fn_hash_scalar.mb",
        &[("effects", "error", "L0464", 3, 53)],
    ),
    (
        "bad_fn_inv_zero_param.mb",
        &[("type", "error", "M0405", 4, 45)],
    ),
    (
        "bad_fn_nonce_hash_blinded.mb",
        &[("secrecy", "error", "M0502", 27, 23)],
    ),
    (
        "bad_fn_nonce_hash_double.mb",
        &[
            ("secrecy", "error", "M0502", 27, 23),
            ("secrecy", "warning", "M0508", 32, 30),
        ],
    ),
    (
        "bad_fn_nonce_hash_linear.mb",
        &[("secrecy", "error", "M0502", 28, 23)],
    ),
    (
        "bad_fn_nonce_hash_revealed.mb",
        &[("secrecy", "error", "M0502", 23, 23)],
    ),
    (
        "bad_fn_nonce_reuse.mb",
        &[("secrecy", "error", "M0502", 39, 29)],
    ),
    ("bad_fn_random.mb", &[("effects", "error", "L0464", 4, 13)]),
    (
        "bad_fn_recursion.mb",
        &[("resolve", "error", "L0210", 3, 4)],
    ),
    (
        "bad_fn_type_mismatch.mb",
        &[("type", "error", "L0204", 10, 26)],
    ),
    (
        "bad_mask_cancel.mb",
        &[("secrecy", "error", "M0501", 18, 23)],
    ),
    (
        "bad_nonce_reuse.mb",
        &[("secrecy", "error", "M0502", 34, 29)],
    ),
    (
        "bad_secret_leak.mb",
        &[("secrecy", "error", "M0501", 12, 23)],
    ),
    (
        "bad_unblinded_hash.mb",
        &[
            ("secrecy", "error", "M0501", 15, 23),
            ("secrecy", "warning", "M0507", 15, 23),
        ],
    ),
    (
        "bad_unknown_var.mb",
        &[("resolve", "error", "L0203", 13, 21)],
    ),
    (
        "bytes/half_key.mb",
        &[
            ("secrecy", "warning", "M0507", 18, 30),
            ("secrecy", "warning", "M0507", 18, 55),
        ],
    ),
    (
        "corpus/commit_reveal.mb",
        &[("secrecy", "warning", "M0509", 26, 30)],
    ),
    (
        "corpus/dh_mac_hash.mb",
        &[
            ("secrecy", "warning", "M0507", 51, 30),
            ("secrecy", "warning", "M0507", 59, 30),
        ],
    ),
    (
        "corpus/interleaving_dual_confirmation.mb",
        &[
            ("secrecy", "warning", "M0509", 54, 30),
            ("secrecy", "warning", "M0507", 54, 55),
            ("secrecy", "warning", "M0509", 54, 80),
            ("secrecy", "warning", "M0507", 54, 105),
        ],
    ),
    (
        "corpus/kex_identity_point_attack.mb",
        &[("secrecy", "warning", "M0507", 44, 30)],
    ),
    (
        "corpus/kex_static_auth_fix_ok.mb",
        &[
            ("secrecy", "warning", "M0507", 59, 30),
            ("secrecy", "warning", "M0507", 67, 30),
        ],
    ),
    (
        "corpus/key_confusion_unknown_key_share.mb",
        &[("secrecy", "warning", "M0507", 46, 30)],
    ),
    (
        "corpus/linear_secret_relation_leak.mb",
        &[("secrecy", "error", "M0502", 26, 41)],
    ),
    (
        "corpus/multiple_generators_mask_trap.mb",
        &[("secrecy", "warning", "M0507", 32, 30)],
    ),
    (
        "corpus/nonce_bias_two_equations.mb",
        &[
            ("secrecy", "warning", "M0506", 27, 22),
            ("secrecy", "error", "M0501", 44, 53),
        ],
    ),
    (
        "corpus/nonce_deterministic_reuse.mb",
        &[
            ("secrecy", "warning", "M0506", 30, 26),
            ("secrecy", "error", "M0501", 41, 29),
            ("secrecy", "warning", "M0507", 41, 29),
        ],
    ),
    (
        "corpus/nonce_fixed_zero.mb",
        &[("secrecy", "error", "M0501", 37, 29)],
    ),
    (
        "corpus/nonce_reuse.mb",
        &[("secrecy", "error", "M0502", 42, 53)],
    ),
    (
        "corpus/nonce_reuse_cross_session_role.mb",
        &[("secrecy", "error", "M0502", 38, 29)],
    ),
    (
        "corpus/reflection_role_bound_fix_ok.mb",
        &[
            ("secrecy", "warning", "M0507", 48, 30),
            ("secrecy", "warning", "M0507", 56, 30),
        ],
    ),
    (
        "corpus/reflection_symmetric.mb",
        &[
            ("secrecy", "warning", "M0507", 63, 30),
            ("secrecy", "warning", "M0507", 71, 30),
        ],
    ),
    (
        "corpus/reflection_tag_confirmation.mb",
        &[
            ("secrecy", "warning", "M0509", 52, 30),
            ("secrecy", "warning", "M0507", 52, 55),
            ("secrecy", "warning", "M0507", 60, 30),
        ],
    ),
    (
        "docs/dh_mac_hash.mb",
        &[
            ("secrecy", "warning", "M0507", 40, 30),
            ("secrecy", "warning", "M0507", 48, 30),
        ],
    ),
    (
        "fn_macro_named_result_unrevealed.mb",
        &[("secrecy", "warning", "M0508", 25, 24)],
    ),
    (
        "goals/bad_ecdh_leak.mb",
        &[("secrecy", "error", "M0501", 24, 23)],
    ),
    (
        "goals/bad_mask_cancel.mb",
        &[("secrecy", "error", "M0501", 18, 23)],
    ),
    (
        "goals/bad_nonce_reuse.mb",
        &[("secrecy", "error", "M0502", 32, 53)],
    ),
    (
        "heldout/p01_inv_mask.mb",
        &[("secrecy", "error", "M0501", 6, 83)],
    ),
    (
        "heldout/p02_product.mb",
        &[("secrecy", "error", "M0501", 6, 78)],
    ),
    (
        "heldout/p03_related_nonce.mb",
        &[
            ("secrecy", "warning", "M0506", 6, 86),
            ("secrecy", "error", "M0502", 8, 82),
        ],
    ),
    (
        "heldout/p05_shares.mb",
        &[("secrecy", "error", "M0501", 6, 81)],
    ),
    (
        "heldout/p06_mitm_dh.mb",
        &[("secrecy", "warning", "M0507", 8, 146)],
    ),
    (
        "heldout/p07_hash_of_wire_secret.mb",
        &[("secrecy", "error", "M0501", 7, 72)],
    ),
    (
        "heldout/p08_point_secret_scalar_mult.mb",
        &[("secrecy", "error", "M0503", 7, 29)],
    ),
    (
        "heldout/p09_cross_session_nonce.mb",
        &[("secrecy", "error", "M0501", 7, 45)],
    ),
    (
        "heldout/p10_inv_eq.mb",
        &[("secrecy", "error", "M0501", 6, 44)],
    ),
    (
        "heldout/p11_square.mb",
        &[("secrecy", "error", "M0501", 6, 69)],
    ),
    (
        "heldout/q01_inv_plus.mb",
        &[("secrecy", "error", "M0501", 4, 83)],
    ),
    (
        "heldout/q02_inv_sum.mb",
        &[("secrecy", "error", "M0501", 4, 83)],
    ),
    (
        "heldout/q03_ecdsa_nonce_reuse.mb",
        &[
            ("secrecy", "error", "M0501", 7, 49),
            ("secrecy", "error", "M0501", 7, 61),
        ],
    ),
    (
        "heldout/q05_hash_pad_dh.mb",
        &[
            ("secrecy", "error", "M0501", 6, 73),
            ("secrecy", "warning", "M0507", 6, 73),
        ],
    ),
    (
        "heldout/q07_double_hash.mb",
        &[("secrecy", "warning", "M0507", 4, 95)],
    ),
    (
        "heldout/q08_xor_like.mb",
        &[
            ("secrecy", "error", "M0501", 4, 62),
            ("secrecy", "error", "M0501", 4, 74),
        ],
    ),
    (
        "heldout/q09_point_dl.mb",
        &[("secrecy", "error", "M0504", 5, 27)],
    ),
    (
        "heldout/q11_no_nonce_auth.mb",
        &[("resolve", "warning", "M0801", 7, 3)],
    ),
    (
        "heldout/r01_public_dh_tag.mb",
        &[("secrecy", "warning", "M0506", 6, 25)],
    ),
    (
        "heldout/r07_two_step_relay.mb",
        &[("secrecy", "warning", "M0507", 6, 102)],
    ),
    (
        "heldout/r08_dh_mac_bound_tag.mb",
        &[("secrecy", "warning", "M0507", 6, 110)],
    ),
    (
        "primitives/hash_commit.mb",
        &[("secrecy", "warning", "M0508", 26, 30)],
    ),
    (
        "primitives/hash_commit_group.mb",
        &[("secrecy", "warning", "M0508", 27, 30)],
    ),
    (
        "primitives/kem_static_mlkem.mb",
        &[("secrecy", "warning", "M1001", 13, 13)],
    ),
    (
        "primitives/nonce_reuse.mb",
        &[("secrecy", "warning", "M0502", 29, 31)],
    ),
    (
        "primitives/signed_kem_ecdsa.mb",
        &[("secrecy", "warning", "M1001", 8, 13)],
    ),
    (
        "state/ratchet.mb",
        &[("secrecy", "warning", "M0507", 24, 30)],
    ),
    (
        "state/sequence.mb",
        &[("resolve", "warning", "M0801", 38, 5)],
    ),
    (
        "state/sequence_unchecked.mb",
        &[("resolve", "warning", "M0801", 36, 5)],
    ),
];

struct Workspace(PathBuf);

impl Drop for Workspace {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

impl Workspace {
    fn new(name: &str) -> Self {
        let workspace = Self(temp_path("unified-check", name));
        fs::create_dir_all(&workspace.0).unwrap();
        workspace
    }

    fn write(&self, path: &str, text: &str) {
        let path = self.0.join(path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, text).unwrap();
    }

    fn check(&self, args: &[&str], stdin: &str) -> Output {
        check(&self.0, args, stdin, &[])
    }

    fn stream(&self, args: &[&str], stdin: &str) -> Stream {
        stream(&self.0, args, stdin)
    }
}

fn check(dir: &Path, args: &[&str], stdin: &str, env: &[(&str, &str)]) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_milkybar"))
        .current_dir(dir)
        .arg("check")
        .args(args)
        .envs(env.iter().copied())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("run milkybar");
    let mut input = child.stdin.take().expect("a pipe");
    if let Err(e) = input.write_all(stdin.as_bytes()) {
        assert_eq!(e.kind(), ErrorKind::BrokenPipe, "{e}");
    }
    drop(input);
    child.wait_with_output().expect("wait for milkybar")
}

/// The records of a check, which are the same on a terminal. Beside them it only names the goals,
/// properties and contracts that it leaves unchecked.
fn records(dir: &Path, args: &[&str], stdin: &str) -> (String, Stream) {
    let args = [args, &["--json"]].concat();
    let piped = check(dir, &args, stdin, &[]);
    let shown = check(dir, &args, stdin, &[TTY]);
    assert_eq!(piped, shown, "{args:?}");
    let beside = String::from_utf8(piped.stderr).unwrap();
    let is_claim = |line: &str| {
        let claim = line.strip_prefix("unchecked: ").unwrap_or_default();
        let kinds = ["goal ", "property ", "contract of "];
        kinds.iter().any(|kind| claim.starts_with(kind))
            || line.starts_with("note: `milkybar scan ")
    };
    assert!(beside.lines().all(is_claim), "{args:?}: {beside}");
    let records = String::from_utf8(piped.stdout).unwrap();
    assert!(!records.contains('\x1b'), "{records}");
    let stream = stream::read(&records).unwrap_or_else(|e| panic!("{args:?}: {e}\n{records}"));
    assert_eq!(piped.status.code(), Some(i32::from(!stream.ok)), "{args:?}");
    (records, stream)
}

fn stream(dir: &Path, args: &[&str], stdin: &str) -> Stream {
    records(dir, args, stdin).1
}

/// The one finding of a failed check, as its stage, code and site.
fn only(stream: &Stream) -> (&str, &str, &Site) {
    let [finding] = &stream.diagnostics[..] else {
        panic!("not one finding: {stream:?}")
    };
    assert!(!stream.ok, "{stream:?}");
    assert_eq!(stream.status(&finding.stage), "failed", "{stream:?}");
    let site = finding.site.as_ref().expect("a site");
    (&finding.stage, &finding.code, site)
}

fn site(path: &str, source: &str, found: &str, line: u64, column: u64) -> Site {
    assert_eq!(source.matches(found).count(), 1, "{found}");
    let start = source.find(found).unwrap();
    Site {
        path: path.into(),
        start,
        end: start + found.len(),
        line,
        column,
    }
}

#[test]
fn text_names_stdin_by_its_display_path() {
    let ws = Workspace::new("display");
    let source = "protocol Draft {\n@\n}\n";
    for (name, shown) in [
        (&[][..], "<stdin>"),
        (
            &["--stdin-filename", "virtual/draft.mb"],
            "virtual/draft.mb",
        ),
    ] {
        let args = [&["-"], name].concat();
        let out = ws.check(&args, source);
        assert_eq!(out.status.code(), Some(1), "{}", text(&out));
        let place = format!("--> {shown}:2:1");
        let errors = String::from_utf8(out.stderr).unwrap();
        assert!(errors.contains(&place), "{errors}");

        let stream = ws.stream(&args, source);
        assert_eq!(stream.root, shown);
        let expected = site(shown, source, "@", 2, 1);
        assert_eq!(only(&stream), ("parse", "L0002", &expected));
    }
}

#[test]
fn a_goal_from_stdin_is_scanned_from_where_the_text_came() {
    let ws = Workspace::new("stdin-goal");
    let source = "protocol P { role A { secret x = random(Bytes<32>); } goal secrecy A.x; }\n";
    for (name, file) in [
        (&[][..], "-"),
        (&["--stdin-filename", "draft.mb"], "draft.mb"),
    ] {
        let stream = ws.stream(&[&["-"], name].concat(), source);
        assert_eq!(stream.unchecked_goals, ["secrecy A.x"]);
        let help = format!("`milkybar scan {file}` looks for attacks on these goals");
        assert_eq!(stream.help, Some(help));
    }
}

#[test]
fn stdin_replaces_the_named_file_and_imports_from_its_folder() {
    let ws = Workspace::new("imports");
    ws.write(
        "sub/helper.mb",
        "pub fn add_one(x: u64) -> u64 { return x + 1u64; }\n",
    );
    ws.write("sub/main.mb", "this is broken on disk @@@");
    ws.write(
        "std/local.mb",
        "pub fn local_fn() -> u64 { return 9u64; }\n",
    );
    let helper = "import \"helper.mb\" as h;\nfn f(x: u64) -> u64 { return h::add_one(x); }\n";
    let local = "import \"local.mb\" as l;\nfn f() -> u64 { return l::local_fn(); }\n";
    for (name, source, shown) in [
        ("sub/main.mb", helper, "sub/main.mb"),
        ("std/main.mb", local, "./std/main.mb"),
    ] {
        let stream = ws.stream(&["-", "--stdin-filename", name], source);
        assert!(stream.ok && stream.diagnostics.is_empty(), "{stream:?}");
        assert_eq!(stream.root, shown);
    }
    assert!(!ws.stream(&["sub/main.mb"], helper).ok);
    let unnamed = ws.stream(&["-"], helper);
    let import = site("<stdin>", helper, "import", 1, 1);
    assert_eq!(only(&unnamed), ("resolve", "L0440", &import));
}

#[test]
fn stdin_cannot_call_a_private_function_of_the_library() {
    let ws = Workspace::new("private");
    let source =
        "import \"std/sha256.mb\" as s;\nfn f() -> u32 { return s::sha256_rotr(1u32, 2u64); }\n";
    let stream = ws.stream(&["-"], source);
    let call = site("<stdin>", source, "s::sha256_rotr(1u32, 2u64)", 2, 24);
    assert_eq!(only(&stream), ("resolve", "L0445", &call));
    let [declared] = &stream.diagnostics[0].related[..] else {
        panic!("{stream:?}")
    };
    assert_eq!(declared.path, "std/sha256.mb");
}

#[test]
fn a_file_named_dash_is_not_stdin() {
    let ws = Workspace::new("dash");
    ws.write("-", "fn from_disk() -> u64 { return 7u64; }\n");
    let stream = ws.stream(&["./-"], "@@@");
    assert!(stream.ok, "{stream:?}");
    assert_eq!(stream.root, "./-");
    assert!(!ws.stream(&["-"], "@@@").ok);
}

#[test]
fn an_error_has_the_exact_bytes_and_columns_of_its_source() {
    let ws = Workspace::new("spans");
    let draft = "protocol Draft {\n@\n}";
    let accent = "protocol P {\n  // é\n  \"é\" @\n}\n";
    for (file, source, line, column) in [
        ("draft.mb", draft, 2, 1),
        ("weird \"quote\".mb", draft, 2, 1),
        ("accent.mb", accent, 3, 7),
    ] {
        ws.write(file, source);
        let path = ws.0.join(file);
        let path = path.to_str().unwrap();
        let stream = ws.stream(&[path], "");
        assert_eq!(stream.root, path);
        let expected = site(path, source, "@", line, column);
        assert_eq!(only(&stream), ("parse", "L0002", &expected));
    }
}

#[test]
fn an_error_in_an_import_has_the_site_in_its_own_file() {
    let ws = Workspace::new("module");
    let math = "pub fn double(x: u64) -> u64 { return x + x; }\n";
    ws.write("lib/math.mb", math);
    ws.write(
        "main.mb",
        "import \"lib/math.mb\" as m;\nfn f(x: u64) -> u64 { return m::double(x); }\n",
    );
    let stream = ws.stream(&["main.mb"], "");
    assert!(stream.ok && stream.diagnostics.is_empty(), "{stream:?}");

    let wrong = math.replace("x + x", "x + y");
    ws.write("lib/math.mb", &wrong);
    let stream = ws.stream(&["main.mb"], "");
    let expected = site("lib/math.mb", &wrong, "y", 1, 43);
    assert_eq!(only(&stream), ("resolve", "L0203", &expected));
}

#[test]
fn a_leak_fails_a_plain_check_and_a_clean_function_reports_nothing() {
    let ws = Workspace::new("secrecy");
    let stream = ws.stream(&["-"], LEAK);
    let expected = site("<stdin>", LEAK, "s == 0u64", 2, 6);
    assert_eq!(only(&stream), ("secrecy", "L0401", &expected));
    for source in [
        "fn id(x: u64) -> u64 { return x; }\n",
        "protocol OkProto {\n  group G = Ristretto255;\n  role A { secret x = random(Scalar); }\n}\n",
    ] {
        let stream = ws.stream(&["-"], source);
        assert!(stream.ok && stream.diagnostics.is_empty(), "{stream:?}");
    }
}

#[test]
fn a_protocol_over_scalars_needs_its_group_line() {
    let ws = Workspace::new("group");
    let source = "protocol DefaultGroup {\n  role A { secret x = random(Scalar); }\n}\n";
    let (records, stream) = records(&ws.0, &["-"], source);
    let expected = [("type", "L0460", 2, 30)];
    assert_eq!(stream.sites(), expected);
    assert_eq!(stream.status("type"), "unsupported");
    assert!(!stream.ok);
    let help = "start the protocol with `group G = Ristretto255;`";
    assert!(records.contains(help), "{records}");
}

/// One frontend reads modules and protocols, so no error suggests the command for the other kind.
#[test]
fn no_check_takes_a_file_for_the_other_kind() {
    const UNUSED_IMPORT: &str = "L0450";
    let ws = Workspace::new("kinds");
    let protocol =
        "protocol P {\n  group G = Ristretto255;\n  role A { secret x = random(Scalar); }\n}\n";
    ws.write("p.mb", protocol);
    let commented = format!("// fn fake() -> u64 {{}}\n{protocol}");
    let unknown = protocol.replace("random(Scalar)", "missing");
    for (source, code) in [
        ("", None),
        ("// fn foo() -> u64 { return 1u64; }\n", None),
        ("/* protocol P {} */\n", Some("L0460")),
        ("fn {{{ protocol ??? @@@", Some("L0002")),
        (
            "// protocol Fake { role A {} }\nfn f() -> u64 { return 1u64; }\n",
            None,
        ),
        (&commented, None),
        ("fn f() -> u64 { return unknown_var; }\n", Some("L0203")),
        (&unknown, Some("L0203")),
        (
            "import \"p.mb\" as b;\nfn main() -> u64 { return 1u64; }\n",
            Some(UNUSED_IMPORT),
        ),
        ("import \"nope.mb\" as n;\n", Some("L0440")),
    ] {
        let (records, stream) = records(&ws.0, &["-"], source);
        let found = stream.diagnostics.first().map(|d| d.code.as_str());
        assert_eq!(found, code, "{source}: {stream:?}");
        let ok = code.is_none_or(|code| code == UNUSED_IMPORT);
        assert_eq!(stream.ok, ok, "{source}: {stream:?}");
        if ok {
            let count = usize::from(code.is_some());
            assert_eq!(stream.diagnostics.len(), count, "{source}: {stream:?}");
        }
        assert!(!records.contains(HINT), "{records}");
        for env in [&[][..], &[TTY]] {
            let out = check(&ws.0, &["-"], source, env);
            assert_eq!(out.status.code(), Some(i32::from(!ok)));
            assert!(!text(&out).contains(HINT), "{}", text(&out));
        }
    }
    for file in ["examples/lang/modmul256.mb", "examples/schnorr.mb"] {
        for env in [&[][..], &[TTY]] {
            let out = check(&repo_root(), &[file], "", env);
            assert_eq!(out.status.code(), Some(0), "{}", text(&out));
            assert!(!text(&out).contains(HINT), "{}", text(&out));
        }
    }
}

type Reported = (String, String, String, u64, u64);

/// What a check reports, all of it in `file`.
fn reported(dir: &Path, file: &str) -> Vec<Reported> {
    let (records, stream) = records(dir, &[file], "");
    let records = records.lines().map(|line| Json::parse(line).unwrap());
    let found: Vec<Reported> = records
        .filter(|record| record.get("kind").unwrap().str() == Ok("diagnostic"))
        .map(|record| {
            let word = |key| record.get(key).unwrap().str().unwrap().to_string();
            let site = record.get("site").unwrap();
            let number = |key| site.get(key).unwrap().num().unwrap();
            assert_eq!(site.get("path").unwrap().str(), Ok(file));
            let place = (number("line"), number("column"));
            (
                word("stage"),
                word("severity"),
                word("code"),
                place.0,
                place.1,
            )
        })
        .collect();
    let is_rejected = found.iter().any(|(_, severity, ..)| severity == "error");
    assert_eq!(stream.ok, !is_rejected, "{file}: {found:?}");
    found
}

fn is_expected(expected: &[Finding], found: &[Reported]) -> bool {
    let found = found.iter().map(|(stage, severity, code, line, column)| {
        (
            stage.as_str(),
            severity.as_str(),
            code.as_str(),
            *line,
            *column,
        )
    });
    found.eq(expected.iter().copied())
}

#[test]
fn every_example_has_its_listed_findings() {
    let root = repo_root();
    let examples = discover(&root);
    let name = |path: &str| path.strip_prefix("examples/").unwrap().to_string();
    let listed = |path: &str| FINDINGS.iter().find(|(listed, _)| *listed == name(path));
    let gone = |listed: &str| !examples.iter().any(|path| name(path) == listed);
    let gone: Vec<_> = (FINDINGS.iter().map(|(listed, _)| *listed))
        .filter(|listed| gone(listed))
        .collect();
    assert!(gone.is_empty(), "listed without an example: {gone:?}");
    assert!(FINDINGS.is_sorted_by(|a, b| a.0 < b.0));
    let mut failures = Vec::new();
    for path in &examples {
        let expected = listed(path).map_or(&[][..], |(_, findings)| findings);
        let found = reported(&root, path);
        if !is_expected(expected, &found) {
            failures.push(format!("{path}: expected {expected:?}, found {found:?}"));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[test]
fn a_changed_example_loses_its_listed_findings() {
    let ws = Workspace::new("drift");
    let source = fs::read_to_string(repo_root().join("examples/bad_secret_leak.mb")).unwrap();
    let (_, expected) = (FINDINGS.iter())
        .find(|(name, _)| *name == "bad_secret_leak.mb")
        .unwrap();
    let send = source.lines().nth(11).unwrap();
    for (changed, same) in [
        (source.clone(), true),
        (format!("\n{source}"), false),
        (source.replace(send, &format!(" {send}")), false),
        (
            source.replace(send, &send.replace("Alice", "reveal Alice")),
            false,
        ),
    ] {
        ws.write("root.mb", &changed);
        let found = reported(&ws.0, "root.mb");
        assert_eq!(is_expected(expected, &found), same, "{changed}: {found:?}");
    }
}

#[test]
fn every_test_of_the_language_examples_passes() {
    for (file, tests) in [
        ("keccak_f", 2),
        ("keccak_flat", 2),
        ("modmul256", 5),
        ("modmul256_ct", 5),
    ] {
        let out = common::run_at_repo_root(&["test", &format!("examples/lang/{file}.mb")]);
        assert_eq!(out.status.code(), Some(0), "{file}: {}", text(&out));
        let shown = String::from_utf8(out.stdout).unwrap();
        let summary = format!("summary: {tests} test(s) passed, 0 failed");
        assert_eq!(shown.lines().last(), Some(summary.as_str()), "{file}");
    }
}
