//! CLI tests for `--json`, stdin (`-`), `--stdin-filename`, and wrong-dialect detection
//! in `milkybar check` and `milkybar lang check`.

mod common;
#[path = "../src/json.rs"]
#[allow(dead_code)]
mod json;

use std::fs;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Output, Stdio};

use common::{repo_root, temp_path};
use json::Json;

const TTY: (&str, &str) = ("MILKYBAR_TEST_FORCE_TTY", "1");

fn run_cmd(dir: &Path, args: &[&str], stdin: Option<&str>, env: &[(&str, &str)]) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_milkybar"));
    cmd.current_dir(dir).args(args);
    for (k, v) in env {
        cmd.env(k, v);
    }
    if stdin.is_some() {
        cmd.stdin(Stdio::piped());
    }
    cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = cmd.spawn().expect("spawn milkybar");
    if let Some(input) = stdin {
        child
            .stdin
            .as_mut()
            .expect("stdin pipe")
            .write_all(input.as_bytes())
            .expect("write stdin");
    }
    child.wait_with_output().expect("wait milkybar")
}

fn parse_jsonl(stdout: &[u8]) -> Vec<Json> {
    let text = std::str::from_utf8(stdout).expect("stdout must be UTF-8");
    assert!(
        !text.contains('\x1b'),
        "JSON stdout contained ANSI: {text:?}"
    );
    let mut records = Vec::new();
    for line in text.lines() {
        assert!(!line.is_empty(), "unexpected blank line in JSONL:\n{text}");
        let v = Json::parse(line).unwrap_or_else(|e| panic!("bad JSONL line {line:?}: {e}"));
        assert_eq!(v.get("v").unwrap().num().unwrap(), 1, "missing v:1: {line}");
        records.push(v);
    }
    records
}

fn kind(v: &Json) -> &str {
    v.get("kind").unwrap().str().unwrap()
}

fn bool_field(v: &Json, key: &str) -> bool {
    match v.get(key).unwrap() {
        Json::Bool(b) => *b,
        other => panic!("expected bool for {key}, got {other}"),
    }
}

#[test]
fn stdin_and_stdin_filename_and_literal_dash_file() {
    let dir = temp_path("check-stdin", "ws");
    fs::create_dir_all(dir.join("sub")).unwrap();
    fs::write(
        dir.join("sub/helper.mb"),
        "pub fn add_one(x: u64) -> u64 { return x + 1u64; }\n",
    )
    .unwrap();
    fs::write(dir.join("-"), "fn from_disk() -> u64 { return 7u64; }\n").unwrap();

    // Unnamed stdin for `check -`
    let proto_err = "protocol Draft {\n@\n}\n";
    let out = run_cmd(&dir, &["check", "-"], Some(proto_err), &[]);
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("--> <stdin>:2:1"), "{stderr}");

    // Named stdin for `check - --stdin-filename`
    let out = run_cmd(
        &dir,
        &["check", "-", "--stdin-filename", "virtual/draft.mb"],
        Some(proto_err),
        &[],
    );
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("--> virtual/draft.mb:2:1"), "{stderr}");

    // `lang check - --stdin-filename` resolves relative imports from logical path
    // and overrides disk file content if that path exists.
    fs::write(dir.join("sub/main.mb"), "this is broken on disk @@@").unwrap();
    let lang_stdin = "import \"helper.mb\" as h;\nfn f(x: u64) -> u64 { return h::add_one(x); }\n";
    let out = run_cmd(
        &dir,
        &["lang", "check", "-", "--stdin-filename", "sub/main.mb"],
        Some(lang_stdin),
        &[],
    );
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("ok: typed IR built"),
        "{}",
        String::from_utf8_lossy(&out.stdout)
    );

    // `lang check -` with `std/` import works without `--stdin-filename`.
    let std_stdin =
        "import \"std/sha256.mb\" as s;\nfn f() -> u32 { return s::sha256_rotr(1u32, 2u64); }\n";
    let out = run_cmd(&dir, &["lang", "check", "-"], Some(std_stdin), &[]);
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("error[L0445]"), "{stderr}");
    assert!(stderr.contains("std/sha256.mb"), "{stderr}");

    // `lang check - --stdin-filename std/main.mb` treats local `std/` as disk, not stdlib.
    fs::create_dir_all(dir.join("std")).unwrap();
    fs::write(
        dir.join("std/local.mb"),
        "pub fn local_fn() -> u64 { return 9u64; }\n",
    )
    .unwrap();
    let local_std_stdin = "import \"local.mb\" as l;\nfn f() -> u64 { return l::local_fn(); }\n";
    let out = run_cmd(
        &dir,
        &["lang", "check", "-", "--stdin-filename", "std/main.mb"],
        Some(local_std_stdin),
        &[],
    );
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    // Literal `./-` still reads from disk (NOT stdin).
    let out = run_cmd(&dir, &["lang", "check", "./-"], Some("@@@"), &[]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    // `--stdin-filename` is rejected before any file/stdin I/O when operand != `-`.
    for cmd in [
        &["check", "does-not-exist.mb", "--stdin-filename", "x.mb"][..],
        &[
            "lang",
            "check",
            "does-not-exist.mb",
            "--stdin-filename",
            "x.mb",
        ][..],
    ] {
        let out = run_cmd(&dir, cmd, None, &[]);
        assert_eq!(out.status.code(), Some(1), "{cmd:?}");
        assert!(out.stdout.is_empty(), "{cmd:?}");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("--stdin-filename can only be used with `-`"),
            "{cmd:?}: {stderr}"
        );
        assert!(!stderr.contains("failed to read"), "{cmd:?}: {stderr}");
    }

    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn wrong_dialect_detection_both_directions_and_modes() {
    let root = repo_root();

    // 1. `check` on an implementation file: piped, TTY, and JSON
    let piped = run_cmd(&root, &["check", "examples/lang/modmul256.mb"], None, &[]);
    assert_eq!(piped.status.code(), Some(1));
    let piped_err = String::from_utf8_lossy(&piped.stderr);
    assert!(
        piped_err.contains("error["),
        "original diags must remain:\n{piped_err}"
    );
    assert!(
        piped_err.contains(
            "hint: this file looks like a Milkybar implementation; try `milkybar lang check examples/lang/modmul256.mb`"
        ),
        "{piped_err}"
    );

    let tty = run_cmd(
        &root,
        &["check", "examples/lang/modmul256.mb"],
        None,
        &[TTY],
    );
    assert_eq!(tty.status.code(), Some(1));
    assert_eq!(
        String::from_utf8_lossy(&tty.stderr),
        "This file looks like a Milkybar implementation.\nTry: milkybar lang check examples/lang/modmul256.mb\n"
    );

    let json_out = run_cmd(
        &root,
        &["check", "examples/lang/modmul256.mb", "--json"],
        None,
        &[],
    );
    assert_eq!(json_out.status.code(), Some(1));
    assert!(json_out.stderr.is_empty());
    let recs = parse_jsonl(&json_out.stdout);
    assert!(recs.iter().any(|r| kind(r) == "diagnostic"), "{recs:?}");
    assert!(
        recs.iter().any(|r| {
            kind(r) == "note"
                && r.get("message")
                    .unwrap()
                    .str()
                    .unwrap()
                    .contains("milkybar lang check examples/lang/modmul256.mb")
        }),
        "{recs:?}"
    );
    let summary = recs.last().unwrap();
    assert_eq!(kind(summary), "summary");
    assert!(!bool_field(summary, "ok"));
    assert!(summary.get("errors").unwrap().num().unwrap() >= 1);

    // 2. `lang check` on a protocol file: piped, TTY, and JSON
    let piped = run_cmd(&root, &["lang", "check", "examples/schnorr.mb"], None, &[]);
    assert_eq!(piped.status.code(), Some(1));
    let piped_err = String::from_utf8_lossy(&piped.stderr);
    assert!(
        piped_err.contains("error["),
        "original diags must remain:\n{piped_err}"
    );
    assert!(
        piped_err.contains(
            "hint: this file looks like a Milkybar protocol; try `milkybar check examples/schnorr.mb`"
        ),
        "{piped_err}"
    );

    let tty = run_cmd(
        &root,
        &["lang", "check", "examples/schnorr.mb"],
        None,
        &[TTY],
    );
    assert_eq!(tty.status.code(), Some(1));
    assert_eq!(
        String::from_utf8_lossy(&tty.stderr),
        "This file looks like a Milkybar protocol.\nTry: milkybar check examples/schnorr.mb\n"
    );

    let json_out = run_cmd(
        &root,
        &["lang", "check", "examples/schnorr.mb", "--json"],
        None,
        &[],
    );
    assert_eq!(json_out.status.code(), Some(1));
    assert!(json_out.stderr.is_empty());
    let recs = parse_jsonl(&json_out.stdout);
    assert!(recs.iter().any(|r| kind(r) == "diagnostic"), "{recs:?}");
    assert!(
        recs.iter().any(|r| {
            kind(r) == "note"
                && r.get("message")
                    .unwrap()
                    .str()
                    .unwrap()
                    .contains("milkybar check examples/schnorr.mb")
        }),
        "{recs:?}"
    );
    let summary = recs.last().unwrap();
    assert_eq!(kind(summary), "summary");
    assert!(!bool_field(summary, "ok"));

    // 3. Stdin with `--stdin-filename` formats runnable recovery command
    let lang_src = fs::read_to_string(root.join("examples/lang/modmul256.mb")).unwrap();
    let stdin_tty = run_cmd(
        &root,
        &["check", "-", "--stdin-filename", "foo.mb"],
        Some(&lang_src),
        &[TTY],
    );
    assert_eq!(stdin_tty.status.code(), Some(1));
    assert_eq!(
        String::from_utf8_lossy(&stdin_tty.stderr),
        "This file looks like a Milkybar implementation.\nTry: milkybar lang check - --stdin-filename foo.mb\n"
    );
    let stdin_unnamed = run_cmd(&root, &["check", "-"], Some(&lang_src), &[TTY]);
    assert_eq!(stdin_unnamed.status.code(), Some(1));
    assert_eq!(
        String::from_utf8_lossy(&stdin_unnamed.stderr),
        "This file looks like a Milkybar implementation.\nTry: milkybar lang check -\n"
    );
}

#[test]
fn wrong_dialect_negative_cases_never_hint() {
    let dir = temp_path("wrong-dialect-neg", "ws");
    fs::create_dir_all(&dir).unwrap();

    // Empty, comment-only, and doubly invalid inputs
    for (name, content) in [
        ("empty", ""),
        (
            "comments",
            "// fn foo() -> u64 { return 1u64; }\n/* protocol P {} */\n",
        ),
        ("invalid", "fn {{{ protocol ??? @@@"),
    ] {
        for args in [
            &["check", "-"][..],
            &["lang", "check", "-"][..],
            &["check", "-", "--json"][..],
            &["lang", "check", "-", "--json"][..],
        ] {
            let out = run_cmd(&dir, args, Some(content), &[]);
            let combined = format!(
                "{}{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
            assert!(
                !combined.contains("looks like a Milkybar"),
                "{name} {args:?}: {combined}"
            );
        }
    }

    // Valid files containing misleading keywords in comments/strings
    let valid_lang = "// protocol Fake { role A {} }\nfn f() -> u64 { return 1u64; }\n";
    let out = run_cmd(&dir, &["lang", "check", "-"], Some(valid_lang), &[]);
    assert_eq!(out.status.code(), Some(0));
    assert!(!String::from_utf8_lossy(&out.stderr).contains("looks like a Milkybar"));

    let valid_proto = "// fn fake() -> u64 {}\nprotocol P {\n  group G = Ristretto255;\n  role A { secret x = random(Scalar); }\n}\n";
    let out = run_cmd(&dir, &["check", "-"], Some(valid_proto), &[]);
    assert_eq!(out.status.code(), Some(0));
    assert!(!String::from_utf8_lossy(&out.stderr).contains("looks like a Milkybar"));

    // Semantic/type errors must NOT trigger wrong-dialect hint
    let semantic_lang = "fn f() -> u64 { return unknown_var; }\n";
    let out = run_cmd(&dir, &["lang", "check", "-"], Some(semantic_lang), &[]);
    assert_eq!(out.status.code(), Some(1));
    assert!(!String::from_utf8_lossy(&out.stderr).contains("looks like a Milkybar"));

    let semantic_proto =
        "protocol P {\n  group G = Ristretto255;\n  role A { secret x = missing; }\n}\n";
    let out = run_cmd(&dir, &["check", "-"], Some(semantic_proto), &[]);
    assert_eq!(out.status.code(), Some(1));
    assert!(!String::from_utf8_lossy(&out.stderr).contains("looks like a Milkybar"));

    // Imported module syntax error containing a valid protocol must NOT hint on root
    fs::write(
        dir.join("bad_mod.mb"),
        "protocol P {\n  group G = Ristretto255;\n  role A { secret x = random(Scalar); }\n}\n",
    )
    .unwrap();
    fs::write(
        dir.join("root.mb"),
        "import \"bad_mod.mb\" as b;\nfn main() -> u64 { return 1u64; }\n",
    )
    .unwrap();
    let out = run_cmd(
        &dir,
        &["lang", "check", dir.join("root.mb").to_str().unwrap()],
        None,
        &[],
    );
    assert_eq!(out.status.code(), Some(1));
    assert!(!String::from_utf8_lossy(&out.stderr).contains("looks like a Milkybar"));

    // Missing import error (`L0440` at root span 0..0) must NOT hint
    let missing_imp = "import \"nope.mb\" as n;\n";
    let out = run_cmd(&dir, &["lang", "check", "-"], Some(missing_imp), &[]);
    assert_eq!(out.status.code(), Some(1));
    assert!(!String::from_utf8_lossy(&out.stderr).contains("looks like a Milkybar"));

    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn check_json_schema_exact_spans_unicode_notes_and_tty_equivalence() {
    let dir = temp_path("check-json", "ws");
    fs::create_dir_all(&dir).unwrap();

    // 1. Exact syntax error: `protocol Draft {\n@\n}`
    let draft_path = dir.join("draft.mb");
    fs::write(&draft_path, "protocol Draft {\n@\n}").unwrap();
    let draft_str = draft_path.to_str().unwrap();
    let piped = run_cmd(&dir, &["check", draft_str, "--json"], None, &[]);
    let tty = run_cmd(&dir, &["check", draft_str, "--json"], None, &[TTY]);
    assert_eq!(piped.status.code(), Some(1));
    assert_eq!(piped.stdout, tty.stdout, "--json stdout must match on TTY");
    assert!(piped.stderr.is_empty());
    assert!(tty.stderr.is_empty());

    let recs = parse_jsonl(&piped.stdout);
    assert_eq!(recs.len(), 2, "{recs:?}");
    let d = &recs[0];
    assert_eq!(kind(d), "diagnostic");
    assert_eq!(d.get("path").unwrap().str().unwrap(), draft_str);
    assert_eq!(d.get("code").unwrap().str().unwrap(), "M0004");
    assert_eq!(d.get("severity").unwrap().str().unwrap(), "error");
    assert_eq!(d.get("start").unwrap().num().unwrap(), 17);
    assert_eq!(d.get("end").unwrap().num().unwrap(), 18);
    assert_eq!(d.get("line").unwrap().num().unwrap(), 2);
    assert_eq!(d.get("column").unwrap().num().unwrap(), 1);
    let summary = &recs[1];
    assert_eq!(kind(summary), "summary");
    assert!(!bool_field(summary, "ok"));
    assert_eq!(summary.get("errors").unwrap().num().unwrap(), 1);
    assert_eq!(summary.get("warnings").unwrap().num().unwrap(), 0);

    // 2. Multi-byte Unicode byte offsets and 1-based byte columns
    let unicode_src = "protocol P {\n  // é\n  \"é\" @\n}\n";
    let expected_start = unicode_src.find('@').unwrap() as u64;
    let out = run_cmd(&dir, &["check", "-", "--json"], Some(unicode_src), &[]);
    assert_eq!(out.status.code(), Some(1));
    let recs = parse_jsonl(&out.stdout);
    let d = &recs[0];
    assert_eq!(d.get("start").unwrap().num().unwrap(), expected_start);
    assert_eq!(d.get("end").unwrap().num().unwrap(), expected_start + 1);
    assert_eq!(d.get("line").unwrap().num().unwrap(), 3);
    // "  \"é\" " is 2 + 1 + 2 + 1 + 1 = 7 bytes, so `@` is at 1-based byte column 8.
    assert_eq!(d.get("column").unwrap().num().unwrap(), 8);

    // 3. Special/quoted path escaping in JSONL
    let weird_path = dir.join("weird \"quote\".mb");
    fs::write(&weird_path, "protocol Q {\n@\n}\n").unwrap();
    let weird_str = weird_path.to_str().unwrap();
    let out = run_cmd(&dir, &["check", weird_str, "--json"], None, &[]);
    assert_eq!(out.status.code(), Some(1));
    let recs = parse_jsonl(&out.stdout);
    assert_eq!(recs[0].get("path").unwrap().str().unwrap(), weird_str);

    // 4. Clean success with alias note (non-counted!) and zero human stdout lines
    let ok_alias = "protocol OkProto {\n  group G = Ristretto255;\n  role A { secret x = random(Scalar); }\n}\n";
    let out = run_cmd(&dir, &["check", "-", "--json"], Some(ok_alias), &[]);
    assert_eq!(out.status.code(), Some(0));
    assert!(out.stderr.is_empty());
    let recs = parse_jsonl(&out.stdout);
    assert!(
        recs.iter().any(|r| {
            kind(r) == "note"
                && r.get("message")
                    .unwrap()
                    .str()
                    .unwrap()
                    .contains("group G = Ristretto255")
        }),
        "{recs:?}"
    );
    let summary = recs.last().unwrap();
    assert_eq!(kind(summary), "summary");
    assert!(bool_field(summary, "ok"));
    assert_eq!(summary.get("errors").unwrap().num().unwrap(), 0);
    assert_eq!(summary.get("warnings").unwrap().num().unwrap(), 0);

    // 5. Default group warning emitted as non-counted note
    let ok_default = "protocol DefaultGroup {\n  role A { secret x = random(Scalar); }\n}\n";
    let out = run_cmd(&dir, &["check", "-", "--json"], Some(ok_default), &[]);
    assert_eq!(out.status.code(), Some(0));
    let recs = parse_jsonl(&out.stdout);
    assert!(
        recs.iter().any(|r| {
            kind(r) == "note"
                && r.get("message")
                    .unwrap()
                    .str()
                    .unwrap()
                    .contains("no `group` line")
        }),
        "{recs:?}"
    );
    let summary = recs.last().unwrap();
    assert!(bool_field(summary, "ok"));
    assert_eq!(summary.get("errors").unwrap().num().unwrap(), 0);
    assert_eq!(summary.get("warnings").unwrap().num().unwrap(), 0);

    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn lang_check_json_imports_and_secrecy() {
    let dir = temp_path("lang-check-json", "ws");
    fs::create_dir_all(dir.join("lib")).unwrap();

    // 1. Clean imported program: zero human `ok:` line, summary ok: true
    let math_ok = "pub fn double(x: u64) -> u64 { return x + x; }\n";
    let main_src = "import \"lib/math.mb\" as m;\nfn f(x: u64) -> u64 { return m::double(x); }\n";
    fs::write(dir.join("lib/math.mb"), math_ok).unwrap();
    fs::write(dir.join("main.mb"), main_src).unwrap();

    let out = run_cmd(&dir, &["lang", "check", "main.mb", "--json"], None, &[]);
    assert_eq!(out.status.code(), Some(0));
    assert!(out.stderr.is_empty());
    let recs = parse_jsonl(&out.stdout);
    let summary = recs.last().unwrap();
    assert_eq!(kind(summary), "summary");
    assert!(bool_field(summary, "ok"));
    assert_eq!(summary.get("errors").unwrap().num().unwrap(), 0);
    assert_eq!(summary.get("warnings").unwrap().num().unwrap(), 0);

    // 2. Imported module error has module path and module-relative byte offsets
    let math_bad = "pub fn double(x: u64) -> u64 { return x + y; }\n";
    let y_offset = math_bad.find('y').unwrap() as u64;
    fs::write(dir.join("lib/math.mb"), math_bad).unwrap();
    let out = run_cmd(&dir, &["lang", "check", "main.mb", "--json"], None, &[]);
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stderr.is_empty());
    let recs = parse_jsonl(&out.stdout);
    let d = recs.iter().find(|r| kind(r) == "diagnostic").unwrap();
    assert_eq!(d.get("path").unwrap().str().unwrap(), "lib/math.mb");
    assert_eq!(d.get("code").unwrap().str().unwrap(), "L0203");
    assert_eq!(d.get("severity").unwrap().str().unwrap(), "error");
    assert_eq!(d.get("start").unwrap().num().unwrap(), y_offset);
    assert_eq!(d.get("end").unwrap().num().unwrap(), y_offset + 1);
    assert_eq!(d.get("line").unwrap().num().unwrap(), 1);
    let summary = recs.last().unwrap();
    assert_eq!(kind(summary), "summary");
    assert!(!bool_field(summary, "ok"));
    assert_eq!(summary.get("errors").unwrap().num().unwrap(), 1);

    // 3. `lang check --secrecy --json` emits secrecy diagnostics and summary (never exits early)
    let leaky =
        "fn leak(s: secret u64) -> u64 {\n  if s == 0u64 { return 1u64; }\n  return 2u64;\n}\n";
    let piped = run_cmd(
        &dir,
        &["lang", "check", "-", "--secrecy", "--json"],
        Some(leaky),
        &[],
    );
    let tty = run_cmd(
        &dir,
        &["lang", "check", "-", "--secrecy", "--json"],
        Some(leaky),
        &[TTY],
    );
    assert_eq!(piped.status.code(), Some(1));
    assert_eq!(piped.stdout, tty.stdout);
    assert!(piped.stderr.is_empty());
    let recs = parse_jsonl(&piped.stdout);
    assert!(
        recs.iter().any(|r| {
            kind(r) == "diagnostic" && r.get("code").unwrap().str().unwrap() == "L0401"
        }),
        "{recs:?}"
    );
    let summary = recs.last().unwrap();
    assert_eq!(kind(summary), "summary");
    assert!(!bool_field(summary, "ok"));
    assert!(summary.get("errors").unwrap().num().unwrap() >= 1);

    // 4. `lang check --secrecy --json` clean file emits summary ok:true and no stderr count line
    let clean = "fn id(x: u64) -> u64 { return x; }\n";
    let out = run_cmd(
        &dir,
        &["lang", "check", "-", "--secrecy", "--json"],
        Some(clean),
        &[],
    );
    assert_eq!(out.status.code(), Some(0));
    assert!(out.stderr.is_empty());
    let recs = parse_jsonl(&out.stdout);
    assert_eq!(recs.len(), 1);
    assert_eq!(kind(&recs[0]), "summary");
    assert!(bool_field(&recs[0], "ok"));
    assert_eq!(recs[0].get("errors").unwrap().num().unwrap(), 0);
    assert_eq!(recs[0].get("warnings").unwrap().num().unwrap(), 0);

    fs::remove_dir_all(dir).unwrap();
}
