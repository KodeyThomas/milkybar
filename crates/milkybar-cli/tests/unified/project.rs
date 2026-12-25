use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;

use super::common::{repo_root, run_in, text};
use super::stream::{self, assert_build_manifest, is_project_file};
use super::{TRANSCRIPT, Workspace, ZERO_SEED, example, notice, statuses};

const APPROVAL: &str = r#"{ "name": "approval", "root": "src/approval.mb" }"#;
const CAP: &str = r#"{
    "name": "cap",
    "root": "src/small_cap.mb",
    "entry": "cap",
    "profile": { "name": "researcher", "gas_limit": "50000000" }
}"#;
const CAP_FLAGS: &str = "--profile researcher --gas 50000000";

fn project(targets: &[&str]) -> String {
    format!(
        r#"{{ "format": "milkybar-project-1", "language": "milkybar-0.1", "out": "build", "targets": [{}] }}"#,
        targets.join(", ")
    )
}

fn target(name: &str, root: &str) -> String {
    format!(r#"{{ "name": "{name}", "root": "{root}" }}"#)
}

fn workspace(name: &str, targets: &[&str]) -> Workspace {
    let ws = Workspace::new(name);
    fs::create_dir(ws.0.join("src")).unwrap();
    for file in ["approval.mb", "small_cap.mb"] {
        ws.write(&format!("src/{file}"), &example(file));
    }
    let file = project(targets);
    assert!(is_project_file(&file), "{file}");
    ws.write("milkybar.json", &file);
    ws
}

fn refusal(ws: &Workspace, command: &str) -> String {
    let out = ws.run(command);
    assert_eq!(out.status.code(), Some(1), "{command}: {}", text(&out));
    assert!(out.stdout.is_empty(), "{command}: {}", text(&out));
    String::from_utf8(out.stderr).unwrap()
}

fn refuses(ws: &Workspace, command: &str, message: &str) {
    let err = refusal(ws, command);
    let expected = format!("error: {message}");
    assert!(err.starts_with(&expected), "{command}: {err}\n{expected}");
}

fn refuses_file(ws: &Workspace, file: &str, message: &str) {
    ws.write("milkybar.json", file);
    for command in ["check", "build"] {
        refuses(
            ws,
            &format!("{command} --project milkybar.json --json"),
            &format!("invalid project file milkybar.json: {message}"),
        );
    }
}

fn below(ws: &Workspace, dir: &str) -> BTreeMap<PathBuf, Vec<u8>> {
    let home = ws.0.join(dir);
    (ws.files(dir).into_iter())
        .map(|(path, bytes)| (path.strip_prefix(&home).unwrap().to_path_buf(), bytes))
        .collect()
}

#[test]
fn d6_1_a_command_on_a_file_never_reads_a_project_file() {
    let ws = Workspace::new("d6-1");
    let commands = [
        "check approval.mb",
        "check approval.mb",
        "check approval.mb --all --json",
        "test approval.mb",
        "build approval.mb --out out",
        "run approval.mb",
        "run approval.mb",
        "audit approval.mb",
        "inspect approval.mb --ir",
    ];
    let observe = || commands.map(|command| ws.run(command));
    let before = observe();
    ws.write("milkybar.json", "{");
    assert_eq!(before, observe());
    refuses(
        &ws,
        "check --project milkybar.json",
        "invalid project file milkybar.json: expected a string at byte 1",
    );
}

#[test]
fn d6_2_a_target_publishes_the_build_of_its_explicit_command() {
    let other = CAP
        .replace(r#""cap","#, r#""other","#)
        .replace("small_cap.mb", "other.mb");
    let other = other.replacen(r#""entry": "other""#, r#""entry": "cap""#, 1);
    let ws = workspace("d6-2", &[APPROVAL, CAP, &other]);
    ws.write("src/other.mb", &example("small_cap.mb"));
    ws.change("src/other.mb", "10", "20");
    let built = ws.passes("build --project milkybar.json");
    let mut expected = String::new();
    for (name, command) in [
        ("approval", "build src/approval.mb".to_string()),
        (
            "cap",
            format!("build src/small_cap.mb --entry cap {CAP_FLAGS}"),
        ),
        (
            "other",
            format!("build src/other.mb --entry cap {CAP_FLAGS}"),
        ),
    ] {
        let stdout = ws.passes(&format!("{command} --out explicit/{name}"));
        let root = command.split(' ').nth(1).unwrap();
        expected += &format!("target {name}: {root}\n{stdout}");
    }
    assert_eq!(built, expected.replace("explicit/", "build/"));
    assert_eq!(below(&ws, "build"), below(&ws, "explicit"));

    let mut roots = Vec::new();
    for name in ["cap", "other"] {
        let build = ws.selected(&format!("build/{name}/cap"));
        let manifest = fs::read_to_string(build.join("build.json")).unwrap();
        let manifest = assert_build_manifest(&manifest);
        let profile = manifest.get("profile").unwrap();
        assert_eq!(profile.get("name").unwrap().str(), Ok("researcher"));
        assert_eq!(profile.get("gas_limit").unwrap().str(), Ok("50000000"));
        roots.push(manifest.get("root").unwrap().str().unwrap().to_string());
    }
    assert_eq!(roots, ["small_cap.mb", "other.mb"]);
    assert_eq!(ws.passes("run build/approval/Approval"), TRANSCRIPT);
}

#[test]
fn each_command_on_a_target_is_the_explicit_command() {
    let ws = workspace("explicit", &[APPROVAL, CAP]);
    for (options, flags) in [
        ("check", ""),
        ("check --all", CAP_FLAGS),
        ("test", CAP_FLAGS),
        ("test --interpreter", ""),
        ("audit", ""),
        ("inspect --ir", ""),
    ] {
        let given = ws.passes(&format!("{options} --project milkybar.json cap"));
        let explicit = format!("{options} src/small_cap.mb {flags}");
        assert_eq!(given, ws.passes(explicit.trim_end()), "{options}");
    }
    assert_eq!(
        ws.passes("run --project milkybar.json approval"),
        TRANSCRIPT
    );
    let run = ws.fails("run --project milkybar.json cap", 1);
    let explicit = format!("run src/small_cap.mb {CAP_FLAGS}");
    assert_eq!(run, ws.fails(&explicit, 1));
}

#[test]
fn the_profile_of_a_target_sets_its_integer_limit() {
    let narrow = target("narrow", "src/small_cap.mb");
    let ws = workspace("wide-target", &[CAP, &narrow]);
    ws.write(
        "src/small_cap.mb",
        "struct Pair<A, B> { a: A, b: B }
         pub fn cap(x: u8) -> bool {
             let p = Pair { a: x, b: x as UInt<4352> };
             return p.b * p.b >= p.b && p.a == x;
         }
         test \"cap\" { assert cap(200u8); }\n",
    );
    for command in ["check --all", "test", "build"] {
        let command = format!("{command} --project milkybar.json");
        ws.passes(&command.replacen("milkybar.json", "milkybar.json cap", 1));
        let refused = ws.fails(
            &command.replacen("milkybar.json", "milkybar.json narrow", 1),
            1,
        );
        let limit = "error[L0214]: `UInt<4352>` needs 4352 bits, over the limit of 4096 bits";
        assert!(refused.contains(limit), "{command}: {refused}");
    }
}

#[test]
fn the_operands_select_targets_in_the_order_of_the_file() {
    let ws = workspace("select", &[APPROVAL, CAP]);
    let all = ws.passes("test --project milkybar.json");
    assert!(all.starts_with("target approval: src/approval.mb\n"));
    for names in ["approval cap", "cap approval cap"] {
        let command = format!("test --project milkybar.json {names}");
        assert_eq!(ws.passes(&command), all);
    }
    refuses(
        &ws,
        "check --project milkybar.json cap Cap",
        "the project has no target `Cap`; its targets are `approval`, `cap`",
    );
    for command in ["run", "audit", "inspect --ir"] {
        let name = command.split(' ').next().unwrap();
        let message = format!("`{name}` needs exactly one target of `approval`, `cap`");
        for names in ["", " cap approval"] {
            let command = format!("{command} --project milkybar.json{names}");
            refuses(&ws, &command, &message);
        }
    }
    ws.write("milkybar.json", &project(&[APPROVAL]));
    assert_eq!(ws.passes("run --project milkybar.json"), TRANSCRIPT);
}

#[test]
fn d6_3_an_invalid_file_is_refused_at_its_field_or_position() {
    let absent = CAP.replace("small_cap", "absent");
    let ws = workspace("d6-3", &[&absent]);
    let valid = project(&[&absent]);
    let stream = ws.stream("check --project milkybar.json");
    assert_eq!(stream.diagnostics[0].code, "L0463", "the root is absent");

    let name = r#""name": "cap","#;
    let root = r#""root": "src/absent.mb","#;
    let entry = r#""entry": "cap""#;
    let researcher = r#""name": "researcher""#;
    let gas = r#", "gas_limit": "50000000""#;
    let format = r#""format": "milkybar-project-1","#;
    let language = r#""language": "milkybar-0.1","#;
    let out = r#""out": "build","#;
    let list = format!(r#", "targets": [{absent}]"#);
    let position = format!("expected a string at byte {}", valid.find(name).unwrap());
    let extra = |field: &str| format!(r#"{field} "extra": 1,"#);
    let twice = |field: &str| format!("{field} {field}");
    for (from, to, message) in [
        (format, extra(format), "unknown field `extra`"),
        (name, extra(name), "unknown field `targets[0].extra`"),
        (
            researcher,
            format!(r#""extra": 1, {researcher}"#),
            "unknown field `targets[0].profile.extra`",
        ),
        (format, twice(format), "duplicate key `format`"),
        (name, twice(name), "duplicate key `name`"),
        (gas, twice(gas), "duplicate key `gas_limit`"),
        (format, String::new(), "missing field `format`"),
        (language, String::new(), "missing field `language`"),
        (&list, String::new(), "missing field `targets`"),
        (name, String::new(), "missing field `targets[0].name`"),
        (root, String::new(), "missing field `targets[0].root`"),
        (
            &format!("{researcher},"),
            String::new(),
            "missing field `targets[0].profile.name`",
        ),
        (
            gas,
            String::new(),
            "missing field `targets[0].profile.gas_limit`",
        ),
        (
            &format!("[{absent}]"),
            "[]".into(),
            "`targets` needs at least one target",
        ),
        (
            researcher,
            r#""name": "default""#.into(),
            "`targets[0].profile.gas_limit` is only for the profile `researcher`",
        ),
        (
            researcher,
            r#""name": "custom""#.into(),
            "`targets[0].profile.name` needs `default` or `researcher`, got \"custom\"",
        ),
        (r#""cap","#, "1,".into(), "`targets[0].name` needs a string"),
        (
            entry,
            r#""entry": null"#.into(),
            "`targets[0].entry` needs a string",
        ),
        (
            entry,
            r#""entry": "7up""#.into(),
            "`targets[0].entry` needs an identifier",
        ),
        (out, r#""out": [],"#.into(), "`out` needs a string"),
        (
            r#""50000000""#,
            "50000000".into(),
            "`targets[0].profile.gas_limit` needs a string",
        ),
        (
            r#""50000000""#,
            r#""050""#.into(),
            "`targets[0].profile.gas_limit` needs a positive decimal string",
        ),
        (
            &format!("[{absent}]"),
            "{}".into(),
            "`targets` needs an array",
        ),
        (
            &format!("[{absent}]"),
            "[1]".into(),
            "`targets[0]` needs an object",
        ),
        (name, "%".into(), &position),
    ] {
        assert!(valid.contains(from), "{from}");
        let file = valid.replacen(from, &to, 1);
        assert!(!is_project_file(&file), "{file}");
        refuses_file(&ws, &file, message);
    }
    let targets = format!(r#", "targets": [{absent}] }}"#);
    assert!(valid.ends_with(&targets));
    let file = valid.replace(&targets, " }");
    refuses_file(&ws, &file, "missing field `targets`");
    refuses_file(&ws, "[]", "the file needs an object");
    let limit = valid.replace("50000000", "18446744073709551616");
    refuses_file(
        &ws,
        &limit,
        "`targets[0].profile.gas_limit` needs a positive",
    );
    let limit = valid.replace("50000000", "18446744073709551615");
    refuses_file(&ws, &limit, "`targets[0].profile.gas_limit`: ");
    fs::write(ws.0.join("milkybar.json"), b"{ \"\xff\" }").unwrap();
    let command = "check --project milkybar.json";
    let message = "invalid project file milkybar.json: invalid UTF-8 at byte 3";
    refuses(&ws, command, message);
    let command = "check --project absent.json";
    refuses(&ws, command, "failed to read absent.json: ");
}

#[test]
fn d6_4_another_format_or_language_is_unsupported() {
    let ws = workspace("d6-4", &[APPROVAL]);
    let valid = project(&[&target("approval", "absent.mb")]);
    let languages = "`milkybar-0.1` or `unified-0.3`";
    for (from, to, field, supported) in [
        (
            "milkybar-project-1\",",
            "milkybar-project-2\", \"new\": 1,",
            "format",
            "`milkybar-project-1`",
        ),
        ("milkybar-0.1", "milkybar-0.2", "language", languages),
        ("milkybar-0.1", "unified-9", "language", languages),
    ] {
        let file = valid.replace(from, to);
        assert!(!is_project_file(&file), "{file}");
        ws.write("milkybar.json", &file);
        let found = to.split('"').next().unwrap();
        refuses(
            &ws,
            "check --project milkybar.json --json",
            &format!(
                "unsupported project file milkybar.json: `{field}` is \"{found}\", and this compiler reads {supported}"
            ),
        );
    }
}

#[test]
fn d6_4_both_names_of_the_language_give_the_same_build() {
    let ws = workspace("d6-4-names", &[APPROVAL, CAP]);
    let commands = [
        "check --project milkybar.json --all",
        "build --project milkybar.json",
        "run --project milkybar.json approval",
    ];
    let expected = commands.map(|command| ws.passes(command));
    let built = ws.files("build");
    fs::remove_dir_all(ws.0.join("build")).unwrap();

    ws.change("milkybar.json", "milkybar-0.1", "unified-0.3");
    let older = fs::read_to_string(ws.0.join("milkybar.json")).unwrap();
    assert!(is_project_file(&older), "{older}");
    assert_eq!(commands.map(|command| ws.passes(command)), expected);
    assert_eq!(ws.files("build"), built);
    let after = fs::read_to_string(ws.0.join("milkybar.json")).unwrap();
    assert_eq!(after, older);
}

#[test]
fn d6_5_paths_are_relative_to_the_project_file() {
    let ws = workspace("d6-5", &[APPROVAL, CAP]);
    let project_file = project(&[APPROVAL, CAP]);
    for path in [
        "/a.mb",
        "../a.mb",
        "src/../a.mb",
        r"src\\a.mb",
        "C:a.mb",
        "",
        "./a.mb",
        "a//b",
    ] {
        let file = project(&[&target("a", path)]);
        assert!(!is_project_file(&file), "{file}");
        refuses_file(&ws, &file, "`targets[0].root` needs a relative path");
        let file = project_file.replace(r#""build""#, &format!(r#""{path}""#));
        assert!(!is_project_file(&file), "{file}");
        refuses_file(&ws, &file, "`out` needs a relative path");
    }

    ws.write("milkybar.json", &project_file);
    ws.passes("build --project milkybar.json");
    let here = below(&ws, "build");
    let checked = ws.passes("check --project milkybar.json cap --all");
    fs::rename(ws.0.join("build"), ws.0.join("first")).unwrap();
    let file = ws.0.join("milkybar.json");
    let file = file.to_str().unwrap();
    for (dir, file) in [(ws.0.join("src"), "../milkybar.json"), (repo_root(), file)] {
        let out = run_in(&dir, &["build", "--project", file]);
        assert_eq!(out.status.code(), Some(0), "{}", text(&out));
        assert_eq!(below(&ws, "build"), here);
        fs::remove_dir_all(ws.0.join("build")).unwrap();
        let out = run_in(&dir, &["check", "--project", file, "cap", "--all"]);
        assert_eq!(String::from_utf8(out.stdout).unwrap(), checked);
    }

    ws.write("-", &example("approval.mb"));
    ws.write("milkybar.json", &project(&[&target("dash", "-")]));
    assert_eq!(ws.passes("run --project milkybar.json"), TRANSCRIPT);
}

#[test]
fn each_target_names_its_own_goals_and_root() {
    let roots = [("one", "x"), ("none", ""), ("two", "y")];
    let targets = roots.map(|(name, _)| target(name, &format!("src/{name}.mb")));
    let ws = workspace("project-goals", &targets.each_ref().map(String::as_str));
    for (name, value) in roots {
        let goal = if value.is_empty() {
            String::new()
        } else {
            format!("goal secrecy A.{value};")
        };
        let source = format!(
            "protocol P {{ role A {{ secret x = random(Bytes<32>); secret y = random(Bytes<32>); }} {goal} }}\n"
        );
        ws.write(&format!("src/{name}.mb"), &source);
    }
    let named = |name: &str, value: &str| {
        let help = format!("`milkybar scan src/{name}.mb` looks for attacks on these goals");
        notice(&[&format!("secrecy A.{value}")], &help)
    };
    for command in ["check", "build"] {
        let shown = ws.passes(&format!("{command} --project milkybar.json"));
        let (one, rest) = shown.split_once("target none: ").unwrap();
        let (none, two) = rest.split_once("target two: ").unwrap();
        assert!(one.contains(&named("one", "x")), "{shown}");
        assert!(two.contains(&named("two", "y")), "{shown}");
        assert!(!none.contains("unchecked: "), "{shown}");
        assert_eq!(shown.matches("unchecked: ").count(), 2, "{shown}");
    }
    let shown = ws.passes("run --project milkybar.json two");
    assert!(shown.contains(&named("two", "y")), "{shown}");
    let stream = ws.stream("check --project milkybar.json one");
    assert_eq!(stream.unchecked_goals, ["secrecy A.x"]);
}

#[test]
fn d6_6_a_target_name_is_one_portable_directory() {
    let ws = workspace("d6-6", &[APPROVAL]);
    let root = "absent.mb";
    let pair = project(&[&target("cap", root), &target("Cap", root)]);
    refuses_file(
        &ws,
        &pair,
        "`targets[1].name` is `Cap` and `targets[0].name` is `cap`; names must differ in more than case",
    );
    for name in ["a/b", "", "..", "é"] {
        let file = project(&[&target(name, root)]);
        assert!(!is_project_file(&file), "{file}");
        let message = "`targets[0].name` needs ASCII letters, digits, `-` or `_`";
        refuses_file(&ws, &file, message);
    }
}

#[test]
fn d6_7_the_file_sets_its_options_and_the_command_the_others() {
    let second = CAP.replacen(r#""cap""#, r#""again""#, 1);
    let ws = workspace("d6-7", &[CAP, &second]);
    for flag in [
        "--entry cap",
        "--profile default",
        "--gas 5",
        "--out o",
        "--stdin-filename x.mb",
    ] {
        let name = flag.split(' ').next().unwrap();
        let command = format!("build --project absent.json --json {flag}");
        refuses(
            &ws,
            &command,
            &format!("`{name}` cannot be used with --project"),
        );
    }
    refuses(
        &ws,
        "check --project milkybar.json --all --profile default",
        "`--profile` cannot be used with --project",
    );
    refuses(
        &ws,
        "test --project milkybar.json --library",
        "`--library` cannot be used with --project",
    );
    let sampling = format!("--samples 4 --seed {ZERO_SEED}");
    let explicit = ws.passes(&format!("test src/small_cap.mb {CAP_FLAGS} {sampling}"));
    assert!(explicit.contains(&format!("sampled by uniform-v1 with seed {ZERO_SEED}")));
    assert_eq!(
        ws.passes(&format!("test --project milkybar.json {sampling}")),
        format!(
            "target cap: src/small_cap.mb\n{explicit}target again: src/small_cap.mb\n{explicit}"
        )
    );
    let evaluated = ws.passes("test --project milkybar.json --contracts --interpreter");
    assert_eq!(evaluated.matches("; contracts evaluated").count(), 2);
    refuses(
        &ws,
        "test --project milkybar.json --seed 5",
        "--seed needs 0x",
    );
    refuses(&ws, "inspect --project milkybar.json cap", "missing --ir");
}

#[test]
fn d6_8_every_selected_target_runs_after_a_failure() {
    let broken = target("broken", "src/broken.mb");
    let ws = workspace("d6-8", &[&broken, APPROVAL, CAP]);
    ws.write("src/broken.mb", "fn f() -> bool { return 1u8; }\n");
    let out = ws.run("check --project milkybar.json --all");
    assert_eq!(out.status.code(), Some(1), "{}", text(&out));
    let stdout = String::from_utf8(out.stdout).unwrap();
    let (first, rest) = stdout.split_once("target approval: ").unwrap();
    assert!(first.starts_with("target broken: src/broken.mb\nparse: passed\nresolve: passed\n"));
    assert!(first.contains("\ntype: failed ("), "{first}");
    assert_eq!(rest.matches(": passed\n").count(), 14, "{rest}");
    assert!(rest.contains("\ntarget cap: src/small_cap.mb\n"), "{rest}");
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(stderr.contains("--> src/broken.mb:1:"), "{stderr}");

    ws.write("src/broken.mb", "fn f() -> bool { return true; }\n");
    let stream = ws.stream("test --project milkybar.json broken");
    assert_eq!(stream.status("test"), "failed");
    assert!(stream.diagnostics[0].message.contains("no `test` blocks"));
    let out = ws.run("test --project milkybar.json");
    assert_eq!(out.status.code(), Some(1), "{}", text(&out));
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert_eq!(stdout.matches("1 test(s) passed, 0 failed").count(), 2);
}

#[test]
fn d6_9_json_needs_one_target_and_gives_its_stream() {
    let ws = workspace("d6-9", &[APPROVAL, CAP]);
    for command in ["check --all", "test", "build"] {
        for names in ["", " cap approval"] {
            refuses(
                &ws,
                &format!("{command} --project milkybar.json{names} --json"),
                "`--json` needs exactly one target of `approval`, `cap`",
            );
        }
        let command = format!("{command} --json");
        let given = ws.passes(&format!("{command} --project milkybar.json cap"));
        let explicit = if command.starts_with("build") {
            " --entry cap --out explicit"
        } else {
            ""
        };
        let explicit = format!("{command} src/small_cap.mb {CAP_FLAGS}{explicit}");
        assert_eq!(given, ws.passes(&explicit));
        let stream = stream::read(&given).unwrap();
        assert!(stream.ok && statuses(&stream).iter().all(|s| *s == "passed"));
        assert_eq!(stream.root, "src/small_cap.mb");
    }
}

#[test]
fn a_command_without_targets_takes_no_project_file() {
    let ws = workspace("no-targets", &[APPROVAL]);
    for command in ["scan", "fuzz", "lower ct", "lsp"] {
        let command = format!("{command} --project milkybar.json");
        refuses(&ws, &command, "unknown flag '--project'");
    }
}
