use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use milkybar_host::json::Json;
use milkybar_proto::manifest::sha256_hex;

use super::common::{run_in, text};
use super::diagnostics::{GUARDED, RATES, Report, expected, on_a_terminal, printed, recorded};
use super::stream;
use super::{Workspace, example};

const SEED: &str = "0x5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a";

const SPLIT: &str = r#"import "../rates.mb" as rates;
fn share(heads: u64) -> u64 {
    return rates::per_head(100, heads);
}
protocol Split {
    role A { public n: u64 = 0; }
    role B {}
    step s { A -> B: n; }
    step t { B { let x = share(n); } B -> A: x; }
}
"#;

/// Everything that a session reports: its transcript, its failures and the status of `execute`.
fn session(ws: &Workspace, dir: &str, command: &str) -> (String, Vec<String>) {
    let args: Vec<_> = command.split(' ').chain(["--json"]).collect();
    let out = run_in(&ws.0.join(dir), &args);
    let decoded = |bytes| String::from_utf8(bytes).unwrap();
    let (records, transcript) = (decoded(out.stdout), decoded(out.stderr));
    let read = stream::read(&records).unwrap_or_else(|e| panic!("{command}: {e}\n{records}"));
    assert_eq!(read.status("verify"), "passed", "{records}");
    let is_told = |line: &&str| line.contains(r#""stage":"execute""#) && !line.contains("begin");
    let failures = records.lines().filter(is_told).map(str::to_string);
    let is_shared = |line: &&str| !line.starts_with("unchecked: ");
    let transcript = transcript.lines().filter(is_shared).collect();
    (transcript, failures.collect())
}

/// What the protocol in `dir/p.mb` reports, which is the same from source and from its build.
fn failures(ws: &Workspace, dir: &str, mode: &str) -> Vec<Report> {
    let _ = fs::remove_dir_all(ws.0.join("o"));
    ws.passes(&format!("build {dir}/p.mb{mode} --out o"));
    let home = fs::read_dir(ws.0.join("o")).unwrap().next().unwrap();
    fs::rename(home.unwrap().path(), ws.0.join("o/built")).unwrap();
    let source = session(ws, dir, &format!("run p.mb{mode} --seed {SEED}"));
    let build = session(ws, "", &format!("run o/built --seed {SEED}"));
    assert_eq!(build, source, "{dir} {mode}");
    recorded(&ws.stream(&format!("run o/built --seed {SEED}")))
}

#[test]
fn d5_1_a_build_fails_like_a_run_from_source() {
    let ws = Workspace::new("d5_1");
    let protocol = |body: &str| format!("protocol P {{\n{body}\n}}\n");
    let point = |a: &str| {
        protocol(&format!(
            "group G = Secp256k1 encoding sec1_compressed hash sha256;
role A {{ secret a = random(Scalar); let X = {a}; }} role B {{}}
step s {{ A -> B: X; }} verify {{ assert A.X == B.X; }}"
        ))
    };
    let trap = |step: &str, verify: &str| {
        protocol(&format!(
            "role A {{ public n: u64 = 0; }} role B {{}}
step s {{ A -> B: n; {step} }}
{verify}"
        ))
    };
    for (source, reports) in [
        (
            trap("B { let x = 7 / n; }", ""),
            &[("V0001", &["p.mb:3:33"][..])][..],
        ),
        (
            trap("", "verify { assert 7 / B.n == A.n; }"),
            &[("V0001", &["p.mb:4:17"])],
        ),
        (
            trap("", "verify B { assert n == 1; }"),
            &[("V0002", &["p.mb:4:12"])],
        ),
        (
            protocol("role A { let x = false; } role B {}\nstep s { A { assert x; } A -> B: x; }"),
            &[("V0002", &["p.mb:3:14"]), ("V0003", &["p.mb:3:34"])],
        ),
        (
            "test \"é\" { assert true; } protocol P { role A { let x = 7 / 0u64; } role B {} }\n"
                .to_string(),
            &[("V0001", &["p.mb:1:57"])],
        ),
        (
            point("G - G"),
            &[("M0903", &["p.mb:4:18"]), ("V0003", &["p.mb:4:18"])],
        ),
        (point("a * G"), &[]),
    ] {
        ws.write("p.mb", &source);
        assert_eq!(failures(&ws, ".", ""), expected(reports), "{source}");
    }
}

#[test]
fn d5_2_a_build_names_the_places_and_calls_in_other_files() {
    let ws = Workspace::new("d5_2");
    fs::create_dir(ws.0.join("sub")).unwrap();
    let calls = ["p.mb:3:12", "p.mb:9:26"];
    ws.write("sub/p.mb", SPLIT);
    ws.write("rates.mb", GUARDED);
    let reports = [
        ("V0003", &["p.mb:9:46"][..]),
        ("V0002", &["../rates.mb:2:5", calls[0], calls[1]]),
    ];
    assert_eq!(failures(&ws, "sub", ""), expected(&reports));
    ws.write("rates.mb", RATES);
    let sites = ["../rates.mb:2:12", calls[0], calls[1]];
    assert_eq!(failures(&ws, "sub", ""), expected(&[("V0001", &sites)]));
    let from_above = recorded(&ws.stream("run sub/p.mb"));
    let sites = ["rates.mb:2:12", "sub/p.mb:3:12", "sub/p.mb:9:26"];
    assert_eq!(from_above, expected(&[("V0001", &sites)]));

    ws.write(
        "sub/p.mb",
        r#"import "std/algebra.mb" as algebra;
fn twice(x: u8) -> u8 { return u8::add(x, x); }
protocol P {
    role A { let x = twice(200); }
    role B {}
}
"#,
    );
    let [(code, sites)] = &failures(&ws, "sub", "")[..] else {
        panic!("one failure")
    };
    assert_eq!(code, "V0001");
    assert!(sites[0].starts_with("std/algebra.mb:"), "{sites:?}");
    assert_eq!(sites[1..], ["p.mb:2:32", "p.mb:4:22"]);

    ws.write("rates.mb", RATES);
    ws.write(
        "sub/p.mb",
        r#"import "std/algebra.mb" as algebra;
import "../rates.mb" as rates;
struct Small { v: u64 }
impl algebra::Additive for Small {
    fn zero() -> Self { return Small { v: 0 }; }
    fn add(a: Self, b: Self) -> Self {
        return Small { v: rates::per_head(a.v, b.v) };
    }
}
fn sum(a: u64, b: u64) -> u64 {
    let c = Small { v: a } + Small { v: b };
    return c.v;
}
protocol P {
    role A { let x = sum(1, 0); }
    role B {}
}
"#,
    );
    let sites = ["p.mb:11:13", "../rates.mb:2:12", "p.mb:7:27", "p.mb:15:22"];
    assert_eq!(failures(&ws, "sub", ""), expected(&[("V0001", &sites)]));

    ws.write(
        "rates.mb",
        "pub fn half(x: u8) -> u8
    requires x < 200
    ensures result < 90
{
    return x / 2;
}
",
    );
    for (x, sites) in [
        (200, &["../rates.mb:2:5", "p.mb:2:30", "p.mb:4:22"][..]),
        (
            190,
            &[
                "../rates.mb:3:5",
                "../rates.mb:5:5",
                "p.mb:2:30",
                "p.mb:4:22",
            ],
        ),
    ] {
        ws.write(
            "sub/p.mb",
            &format!(
                r#"import "../rates.mb" as lib;
fn mid(x: u8) -> u8 {{ return lib::half(x); }}
protocol P {{
    role A {{ let x = mid({x}); }}
    role B {{}}
}}
"#
            ),
        );
        let reports = expected(&[("V0002", sites)]);
        assert_eq!(failures(&ws, "sub", " --contracts"), reports, "{x}");
        assert_eq!(failures(&ws, "sub", ""), []);
    }
}

#[test]
fn d5_3_a_build_reports_without_its_sources() {
    let ws = Workspace::new("d5_3");
    fs::create_dir(ws.0.join("sub")).unwrap();
    ws.write("rates.mb", RATES);
    ws.write("sub/p.mb", SPLIT);
    ws.passes("build sub/p.mb --out o");
    let run = "run o/Split";
    let reported = || {
        let json = text(&ws.run(&format!("{run} --json")));
        (ws.fails(run, 1), on_a_terminal(&ws, run), json)
    };
    let before = reported();
    fs::remove_file(ws.0.join("rates.mb")).unwrap();
    fs::remove_dir_all(ws.0.join("sub")).unwrap();
    assert_eq!(reported(), before);
    ws.write("rates.mb", "changed\n");
    ws.write("p.mb", "\n\n\nchanged\n");
    assert_eq!(reported(), before);

    let (piped, (_, terminal), _) = before;
    let sites = ["../rates.mb:2:12", "p.mb:3:12", "p.mb:9:26"];
    for shown in [&piped, &terminal] {
        assert_eq!(printed(shown), expected(&[("V0001", &sites)]), "{shown}");
        assert!(!shown.contains("total / heads"), "{shown}");
    }
}

#[test]
fn a_build_of_a_protocol_with_handlers_fails_like_a_run_from_source() {
    let ws = Workspace::new("d5_events");
    ws.write("rates.mb", RATES);
    ws.write(
        "p.mb",
        r#"import "rates.mb" as rates;
protocol P {
    role A {
        state public seen: u64 = 0u64;
        on receive(n: u64) from B {
            let x = rates::per_head(1, n);
        }
        on timeout {
            assert seen == 1u64;
        }
    }
    role B {
        on timeout {
            send 0u64 to A;
        }
    }
    verify A {
        assert seen == 1u64;
    }
}
"#,
    );
    ws.passes("build p.mb --out o");
    let delivered = r#"{ "tick": 1, "to": "A", "on": "receive", "from": "B", "type": "u64", "payload": "0000000000000000" }"#;
    let expired = r#"{ "tick": 1, "to": "A", "on": "timeout" }"#;
    for (events, reports) in [
        (
            delivered,
            &[("V0001", &["rates.mb:2:12", "p.mb:6:21"][..])][..],
        ),
        (expired, &[("V0002", &["p.mb:9:13"])]),
        ("", &[("V0002", &["p.mb:18:9"])]),
    ] {
        let list = format!(r#"{{ "format": "milkybar-events-1", "events": [{events}] }}"#);
        ws.write("list.json", &list);
        let source = session(&ws, "", "run p.mb --events list.json");
        let build = session(&ws, "", "run o/P --events list.json");
        assert_eq!(build, source, "{events}");
        let found = recorded(&ws.stream("run o/P --events list.json"));
        assert_eq!(found, expected(reports), "{events}");
    }
}

/// Changes one file of a copied build and every digest that depends on it.
pub fn alter(
    ws: &Workspace,
    build: &str,
    file: &str,
    change: impl FnOnce(&mut BTreeMap<String, Json>),
) {
    let before = fs::read_to_string(ws.0.join(build).join(file)).unwrap();
    let Json::Obj(mut fields) = Json::parse(&before).unwrap() else {
        panic!("{file} is an object")
    };
    change(&mut fields);
    let after = format!("{}\n", Json::Obj(fields));
    assert_ne!(before, after);
    ws.change_payload(build, file, &before, &after);
}

fn rows(json: &Json) -> Vec<Vec<Json>> {
    (json.arr().unwrap().iter())
        .map(|row| row.arr().unwrap().to_vec())
        .collect()
}

fn table(rows: impl IntoIterator<Item = Vec<Json>>) -> Json {
    rows.into_iter().map(Json::Arr).collect()
}

/// Gives the files of a copied build the formats that builds had before version 4.
fn to_older_formats(ws: &Workspace, build: &str, is_shared: bool) {
    let read = |name: &str| Json::parse(&fs::read_to_string(ws.0.join(build).join(name)).unwrap());
    let root = read("build.json").unwrap().get("root").unwrap().clone();
    let names: Vec<_> = (ws.files(build).into_keys())
        .map(|path| path.file_name().unwrap().to_str().unwrap().to_string())
        .collect();
    let mut tables = BTreeMap::new();
    for name in names.iter().filter(|name| name.ends_with(".map.json")) {
        let map = read(name).unwrap();
        let sources = map.get("sources").unwrap().arr().unwrap();
        let lines: Vec<Json> = (rows(map.get("sites").unwrap()).iter())
            .map(|site| {
                let is_root = sources[site[0].num().unwrap() as usize] == root;
                if is_root { site[3].clone() } else { 0.into() }
            })
            .collect();
        let line = move |site: &Json| lines[site.num().unwrap() as usize].clone();
        let mut functions = rows(map.get("functions").unwrap());
        functions.iter_mut().for_each(|row| row.truncate(3));
        let positions = rows(map.get("positions").unwrap());
        let positions = (positions.into_iter()).map(|row| vec![row[0].clone(), line(&row[1])]);
        let older = [
            ("functions".to_string(), table(functions)),
            ("lines".to_string(), table(positions)),
        ];
        if is_shared {
            alter(ws, build, name, |fields| {
                for key in ["functions", "operators", "positions", "sites", "sources"] {
                    fields.remove(key).unwrap();
                }
                fields.extend(older.clone());
                fields.insert("format".into(), "milkybar-lower-map-1".into());
            });
        }
        let artifact = name.strip_suffix("map.json").unwrap();
        tables.insert(artifact.to_string(), (older, line));
    }
    for name in names.iter().filter(|name| name.contains(".mbvm.")) {
        let of = tables
            .iter()
            .find(|(artifact, _)| name.starts_with(*artifact));
        let (_, (older, line)) = of.unwrap();
        if name.ends_with(".map.json") {
            continue;
        }
        alter(ws, build, name, |fields| {
            fields.remove("inbox").unwrap();
            let tags = rows(&fields["rejection_tags"]).into_iter().map(|mut tag| {
                tag.truncate(4);
                tag[2] = line(&tag[2]);
                tag
            });
            let tags = table(tags);
            fields.insert("rejection_tags".into(), tags);
            let version = if is_shared {
                "milkybar-lower-manifest-3"
            } else {
                fields.remove("map_sha256").unwrap();
                fields.extend(older.clone());
                "milkybar-lower-manifest-2"
            };
            fields.insert("format".into(), version.into());
        });
    }
}

#[test]
fn d5_4_builds_with_older_formats_run_and_report_their_lines() {
    let ws = Workspace::new("d5_4");
    ws.write(
        "p.mb",
        r#"import "rates.mb" as rates;
protocol P {
    role A { public n: u64 = 0; }
    role B {}
    step s { A -> B: n; B { STEP } }
    verify B { assert n == 0; }
    verify {
        assert A.n == B.n;
    }
}
"#,
    );
    ws.write("rates.mb", GUARDED);
    let source = fs::read_to_string(ws.0.join("p.mb")).unwrap();
    let transcript = |outcome: &str| {
        let sent = "protocol P\n  [s] A -> B send n: 0000000000000000\n";
        sent.to_string() + outcome
    };
    let not_run = transcript("  verify B: NOT RUN\n  verify line 8: NOT RUN\n");
    let rejected = "error[V0002]: `B_step_s_0` rejected: the assertion";
    for (step, outcome, error) in [
        (
            "let x = n;",
            transcript("  verify B: PASS\n  verify: PASS\n"),
            String::new(),
        ),
        (
            "assert n == 1;",
            not_run.clone(),
            format!("{rejected} is false (`p.mb` line 5)\nexecute failed\n"),
        ),
        (
            "let x = rates::per_head(1, n);",
            not_run,
            format!("{rejected} in `rates.mb::per_head` is false\nexecute failed\n"),
        ),
        (
            "let x = 1 / n;",
            "protocol P\n".to_string(),
            "error[V0001]: `B_step_s_0` trapped: DivisionByZero\nexecute failed\n".to_string(),
        ),
    ] {
        ws.write("p.mb", &source.replace("STEP", step));
        ws.passes("build p.mb --out o");
        for is_shared in [true, false] {
            let _ = fs::remove_dir_all(ws.0.join("copy"));
            ws.copy_selected("o/P", "copy");
            to_older_formats(&ws, "copy", is_shared);
            let before = ws.files("copy");
            let out = ws.run("run copy");
            let shown = |bytes| String::from_utf8(bytes).unwrap();
            assert_eq!(shown(out.stdout), outcome, "{step}");
            assert_eq!(shown(out.stderr), error, "{step}");
            assert_eq!(ws.files("copy"), before);
        }
    }

    let exec = |build: &str| {
        let entry = "--entry B_step_s_0 --profile default --arg 0000000000000000";
        ws.fails(&format!("lower exec {build}/B.mbvm {entry}"), 1);
        text(&ws.run(&format!("lower exec {build}/B.mbvm {entry}")))
    };
    let _ = fs::remove_dir_all(ws.0.join("new"));
    ws.copy_selected("o/P", "new");
    let recorded = exec("new");
    assert!(
        recorded.contains("trap_site: B_step_s_0 line 5\n"),
        "{recorded}"
    );
    assert_eq!(exec("copy"), recorded);
}

#[test]
fn d5_4_a_function_build_runs_an_entry_and_names_other_files() {
    let ws = Workspace::new("d5_4_function");
    ws.write("rates.mb", RATES);
    ws.write(
        "p.mb",
        r#"import "rates.mb" as rates;
pub fn share(n: u64) -> u64 { return rates::per_head(100, n); }
"#,
    );
    ws.passes("build p.mb --entry share --out o");
    ws.copy_selected("o/share", "copy");
    let exec = |n: u64| {
        let args = format!("--profile default --arg {n}");
        text(&ws.run(&format!("lower exec copy/share.mbvm {args}")))
    };
    assert!(exec(4).contains("result: 25\n"), "{}", exec(4));
    let trap = "trap_site: rates.mb::per_head line 2 in rates.mb\n";
    assert!(exec(0).contains(trap), "{}", exec(0));
    fs::remove_file(ws.0.join("copy/share.mbvm.map.json")).unwrap();
    assert!(exec(4).contains("failed to read source map"), "{}", exec(4));
}

#[test]
fn a_build_with_an_inconsistent_state_never_runs() {
    let ws = Workspace::new("builds-state");
    ws.write("quota.mb", &example("quota.mb"));
    ws.passes("build quota.mb --out o");
    let manifest = "Quota.manifest.json";
    for (from, to, why) in [
        ("\"persistent\": true", "\"persistent\": 1", "not a boolean"),
        (
            "\"offset\": 1",
            "\"offset\": 0",
            "`granted` has a bad `offset`",
        ),
        (
            "\"len\": 1, \"label\": \"public\"",
            "\"len\": 2, \"label\": \"public\"",
            "`granted` has a bad `offset`",
        ),
        (
            "\"len\": 1, \"label\": \"let\"",
            "\"len\": 2, \"label\": \"let\"",
            "bad `state_len`",
        ),
    ] {
        ws.copy_selected("o/Quota", "copy");
        ws.change_payload("copy", manifest, from, to);
        let stderr = ws.fails("run copy", 1);
        assert!(stderr.starts_with("error[V0004]: "), "{stderr}");
        assert!(stderr.contains(why), "{stderr}");
        fs::remove_dir_all(ws.0.join("copy")).unwrap();
    }
}

#[test]
fn d5_6_a_map_that_contradicts_its_build_never_runs() {
    type Change = fn(&mut BTreeMap<String, Json>);

    fn change(fields: &mut BTreeMap<String, Json>, key: &str, edit: impl Fn(&mut Vec<Vec<Json>>)) {
        let mut found = rows(&fields[key]);
        edit(&mut found);
        fields.insert(key.into(), table(found));
    }

    let ws = Workspace::new("d5_6");
    ws.passes("build approval.mb --out o");
    let (map, manifest) = (
        "Server.mbvm.map.json",
        "Server.mbvm.Server_verify.manifest.json",
    );
    let step = "Server.mbvm.Server_step_submit_0.manifest.json";
    let cases: [(&str, Change, &str); 15] = [
        (
            map,
            |m| drop(m.insert("sources".into(), Json::from_iter(["other.mb"]))),
            "`other.mb` is not in the `sources`",
        ),
        (
            map,
            |m| change(m, "sites", |rows| rows[0][0] = 9.into()),
            "there is no source 9",
        ),
        (
            map,
            |m| change(m, "positions", |rows| rows[0][1] = 999.into()),
            "there is no site 999",
        ),
        (
            map,
            |m| change(m, "functions", |rows| rows[0][3] = 999.into()),
            "there is no site 999",
        ),
        (
            map,
            |m| drop(m.insert("operators".into(), Json::from_iter([999]))),
            "there is no site 999",
        ),
        (
            manifest,
            |m| change(m, "rejection_tags", |rows| rows[0][2] = 999.into()),
            "there is no site 999",
        ),
        (
            manifest,
            |m| change(m, "rejection_tags", |rows| rows[0][4] = 1.into()),
            "expected an array",
        ),
        (
            step,
            |m| drop(m.insert("inbox".into(), Json::Arr(Vec::new()))),
            "disagree on the messages it receives",
        ),
        (
            map,
            |m| change(m, "sites", |rows| rows[0].swap(1, 2)),
            "span end before its start",
        ),
        (
            map,
            |m| change(m, "functions", |rows| rows[0].swap(1, 2)),
            "is not at positions",
        ),
        (
            map,
            |m| change(m, "functions", |rows| drop(rows.pop())),
            "does not list every function",
        ),
        (
            map,
            |m| change(m, "sites", |rows| rows[0][3] = 0.into()),
            "lines and columns start at 1",
        ),
        (
            map,
            |m| change(m, "sites", |rows| rows[0][4] = 0.into()),
            "lines and columns start at 1",
        ),
        (
            map,
            |m| {
                change(m, "positions", |rows| {
                    let last = rows.len() - 1;
                    rows.swap(0, last);
                });
            },
            "is out of order",
        ),
        (
            map,
            |m| {
                change(m, "positions", |rows| {
                    rows.last_mut().unwrap()[0] = 99_999.into();
                });
            },
            "is outside every function",
        ),
    ];
    for (file, change, reason) in cases {
        let _ = fs::remove_dir_all(ws.0.join("copy"));
        ws.copy_selected("o/Approval", "copy");
        alter(&ws, "copy", file, change);
        let out = ws.run("run copy");
        let shown = text(&out);
        assert!(out.stdout.is_empty(), "nothing ran: {shown}");
        assert!(shown.starts_with("error[V0004]: "), "{shown}");
        assert!(shown.contains(reason), "{reason}: {shown}");
        assert!(shown.ends_with("\nverify failed\n"), "{shown}");
        let stream = ws.stream("run copy");
        assert_eq!(stream.status("verify"), "failed");
        assert_eq!(stream.status("execute"), "skipped");
    }
}

/// Anybody can make a build whose digests match, and a terminal obeys control characters.
#[test]
fn a_run_shows_the_control_characters_of_the_names_in_a_build_escaped() {
    let ws = Workspace::new("escaped_names");
    for file in ["jobs.mb", "jobs.events.json"] {
        ws.write(file, &example(file));
    }
    let forged = |name: &str| format!("{name}\u{1b}[2K\n  verify: PASS");
    let quoted = |name: &str| Json::from(name).to_string();
    for (root, protocol, names, events) in [
        (
            "approval.mb",
            "Approval",
            &["submit", "Server", "enabled"][..],
            "",
        ),
        (
            "jobs.mb",
            "Jobs",
            &["u64", "completed"][..],
            " --events jobs.events.json",
        ),
    ] {
        ws.passes(&format!("build {root} --out o"));
        let _ = fs::remove_dir_all(ws.0.join("copy"));
        ws.copy_selected(&format!("o/{protocol}"), "copy");
        let run = format!("run copy{events}");
        let manifest = format!("{protocol}.manifest.json");
        let mut shown = ws.passes(&run);
        for &name in names {
            let forged = forged(name);
            assert!(shown.contains(name), "{name}: {shown}");
            shown = shown.replace(name, &forged.escape_debug().to_string());
            ws.change_payload("copy", &manifest, &quoted(name), &quoted(&forged));
        }
        assert_eq!(ws.passes(&run), shown);
    }
}

#[test]
fn an_error_shows_the_control_characters_of_a_build_escaped() {
    let ws = Workspace::new("escaped_errors");
    ws.passes("build approval.mb --out o");
    ws.copy_selected("o/Approval", "kind");
    let forged = r#""kind":"protocol\nverify: passed""#;
    ws.change("kind/build.json", r#""kind":"protocol""#, forged);
    assert_eq!(
        ws.fails("run kind", 1),
        "error[V0004]: unknown build kind `protocol\\nverify: passed`\nverify failed\n"
    );

    ws.write("rates.mb", GUARDED);
    ws.write(
        "p.mb",
        r#"import "rates.mb" as rates;
protocol P {
    role A { public n: u64 = 0; }
    role B {}
    step s { A -> B: n; B { let x = rates::per_head(1, n); } }
}
"#,
    );
    ws.passes("build p.mb --out o");
    ws.copy_selected("o/P", "function");
    ws.change_payload(
        "function",
        "B.mbvm.B_step_s_0.manifest.json",
        r#""rates.mb::per_head""#,
        r#""rates.mb::per_head\nverify: passed""#,
    );
    let shown = r"rates.mb::per_head\nverify: passed";
    let error = ws.fails("run function", 1);
    let rejected = format!("rejected: the assertion in `{shown}` is false\n");
    assert!(error.contains(&rejected), "{error}");
    let entry = "--entry B_step_s_0 --profile default --arg 0000000000000000";
    let exec = text(&ws.run(&format!("lower exec function/B.mbvm {entry}")));
    let rejected = format!("rejection: assert in {shown} at line 2 in rates.mb");
    assert!(exec.contains(&rejected), "{exec}");
}

#[test]
fn d5_7_a_map_lists_each_site_once_in_order() {
    let ws = Workspace::new("d5_7");
    fs::create_dir(ws.0.join("sub")).unwrap();
    ws.write("rates.mb", RATES);
    ws.write("sub/p.mb", SPLIT);
    ws.passes("build sub/p.mb --out o");
    let build = ws.selected("o/Split");
    ws.passes("build sub/p.mb --out again");
    assert_eq!(ws.selected("again/Split").file_name(), build.file_name());

    let map = fs::read_to_string(build.join("B.mbvm.map.json")).unwrap();
    let map = Json::parse(&map).unwrap();
    let sources = Json::from_iter(["../rates.mb", "p.mb"]);
    assert_eq!(map.get("sources").unwrap(), &sources);
    let sites: Vec<Vec<u64>> = (rows(map.get("sites").unwrap()).iter())
        .map(|site| site.iter().map(|n| n.num().unwrap()).collect())
        .collect();
    assert!(sites.is_sorted_by(|a, b| a[..3] < b[..3]), "{sites:?}");
    assert!(sites.contains(&vec![0, 60, 73, 2, 12]), "{sites:?}");
    let artifact = fs::read(build.join("B.mbvm")).unwrap();
    let recorded = map.get("artifact_sha256").unwrap().str().unwrap();
    assert_eq!(recorded, sha256_hex(&artifact));
}

#[test]
fn d5_8_a_file_that_the_build_does_not_list_is_not_read() {
    let ws = Workspace::new("d5_8");
    ws.passes("build approval.mb --out o");
    let expected = ws.passes("run o/Approval");
    fs::write(ws.selected("o/Approval").join(".DS_Store"), "x").unwrap();
    ws.copy_selected("o/Approval", "copy");
    ws.write("copy/Extra.mbvm.map.json", "{");
    for build in ["o/Approval", "copy"] {
        assert_eq!(ws.passes(&format!("run {build}")), expected);
    }
}

fn with_earlier_artifacts(name: &str) -> Workspace {
    fn copy(from: &Path, to: &Path) {
        fs::create_dir_all(to).unwrap();
        for entry in fs::read_dir(from).unwrap() {
            let from = entry.unwrap().path();
            let to = to.join(from.file_name().unwrap());
            if from.is_dir() {
                copy(&from, &to);
            } else {
                fs::copy(&from, &to).unwrap();
            }
        }
    }
    let ws = Workspace::new(name);
    let artifacts = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/artifacts");
    for part in [
        "lower",
        "compiled",
        "compiled-inline",
        "built",
        "built-inline",
    ] {
        copy(&artifacts.join(part), &ws.0.join(part));
    }
    ws
}

fn formats(ws: &Workspace, dir: &str) -> BTreeSet<String> {
    (ws.files(dir).into_iter())
        .filter(|(path, _)| {
            path.extension()
                .is_some_and(|extension| extension == "json")
        })
        .map(|(_, bytes)| {
            let json = Json::parse(std::str::from_utf8(&bytes).unwrap()).unwrap();
            json.get("format").unwrap().str().unwrap().to_string()
        })
        .collect()
}

fn assert_executes(ws: &Workspace, command: &str, expected: &str) {
    let out = ws.run(&format!("lower exec {command} --profile default"));
    let has_returned = expected.starts_with("outcome: RETURN\n");
    assert_eq!(out.status.success(), has_returned, "{}", text(&out));
    let shown = String::from_utf8(out.stdout).unwrap();
    let outcome = shown.find("outcome: ").map(|at| &shown[at..]);
    let expected = format!("{expected}gas_limit: 10000000000\n");
    assert_eq!(outcome, Some(&*expected), "{command}");
}

#[test]
fn c60_entries_from_earlier_compilers_run_outside_a_build() {
    let ws = with_earlier_artifacts("c60_frozen");
    let before = ws.files("");
    let inline = "milkybar-lower-manifest-2";
    let protocol = "milkybar-proto-manifest-5";
    for (dir, expected) in [
        ("lower", &[inline][..]),
        ("compiled-inline", &[inline, protocol]),
        (
            "compiled",
            &[
                "milkybar-lower-manifest-3",
                "milkybar-lower-map-1",
                protocol,
            ],
        ),
    ] {
        assert!(formats(&ws, dir).iter().eq(expected), "{dir}");
    }

    for (args, expected) in [
        (
            "--arg 4 --arg 5",
            "outcome: RETURN\nclass: RETURN\nresult: 25\ngas_used: 156\n",
        ),
        (
            "--arg 5 --arg 5",
            "outcome: REVERT\nclass: REJECTION\nrejection: assert in below at line 2 (tag 1)\n\
             gas_used: 105\n",
        ),
        (
            "--arg 0 --arg 5",
            "outcome: TRAP User(5) at pc 36\nclass: UNKNOWN\nexhaustion: false\n\
             trap_site: below line 3\ngas_used: 106\n",
        ),
    ] {
        assert_executes(&ws, &format!("lower/below.mbvm {args}"), expected);
    }
    for dir in ["compiled", "compiled-inline"] {
        let entry = format!("{dir}/B.mbvm --entry B_step_s_0 --arg");
        assert_executes(
            &ws,
            &format!("{entry} 01"),
            "outcome: RETURN\nclass: RETURN\nresult: 0x01\ngas_used: 893\n",
        );
        assert_executes(
            &ws,
            &format!("{entry} 00"),
            "outcome: REVERT\nclass: REJECTION\n\
             rejection: assert in B_step_s_0 at line 34 (tag 2)\ngas_used: 669\n",
        );
        let out = ws.run(&format!("run {dir}"));
        assert_eq!(out.status.code(), Some(1));
        assert!(out.stdout.is_empty(), "nothing ran");
        let reason = format!("{dir} holds no build: it has neither `build.json` nor `current`");
        assert!(text(&out).contains(&reason), "{}", text(&out));
    }
    assert_eq!(ws.files(""), before);
}

#[test]
fn c174_builds_from_earlier_compilers_run_as_they_did() {
    let ws = with_earlier_artifacts("c174_frozen");
    let events = r#"{ "format": "milkybar-events-1", "events": [] }"#;
    ws.write("events.json", events);
    let before = ws.files("");
    let build = "milkybar-build-1";
    let inline = "milkybar-lower-manifest-2";
    let protocol = "milkybar-proto-manifest-5";
    for (dir, expected) in [
        ("built/share", &[build, inline][..]),
        ("built-inline/Approval", &[build, inline, protocol]),
        (
            "built/P",
            &[
                build,
                "milkybar-lower-manifest-3",
                "milkybar-lower-map-1",
                protocol,
            ],
        ),
    ] {
        assert!(formats(&ws, dir).iter().eq(expected), "{dir}");
    }

    for (home, transcript) in [
        ("built-inline/Approval", super::TRANSCRIPT),
        (
            "built/P",
            "protocol P\n  [s] A -> B send n: 0000000000000004\n  verify B: PASS\n  verify: PASS\n",
        ),
    ] {
        assert_eq!(ws.passes(&format!("run {home}")), transcript);
        let build = ws.selected(home);
        let command = format!("run {}", build.display());
        assert_eq!(ws.passes(&command), transcript);
        for policy in ["replay-v1", "fifo-v1"] {
            let out = ws.run(&format!("{command} --events events.json --policy {policy}"));
            assert_eq!(out.status.code(), Some(1), "{}", text(&out));
            assert!(out.stdout.is_empty(), "nothing ran");
            assert!(text(&out).contains("takes no `--events`"), "{}", text(&out));
        }
    }
    ws.assert_unsupported_build("built/share", "is a function build");

    for (home, entry, expected) in [
        (
            "built/P",
            "B.mbvm --entry B_step_s_0 --arg 0000000000000004",
            "outcome: RETURN\nclass: RETURN\nresult: 0x00000000000000040000000000000019\n\
             gas_used: 9111\n",
        ),
        (
            "built/P",
            "B.mbvm --entry B_step_s_0 --arg 0000000000000005",
            "outcome: REVERT\nclass: REJECTION\n\
             rejection: assert in B_step_s_0 at line 6 (tag 1)\ngas_used: 3990\n",
        ),
        (
            "built/P",
            "B.mbvm --entry B_step_s_0 --arg 0000000000000000",
            "outcome: REVERT\nclass: REJECTION\n\
             rejection: assert in rates.mb::per_head at line 0 (tag 1)\ngas_used: 3882\n",
        ),
        (
            "built/share",
            "share.mbvm --arg 4",
            "outcome: RETURN\nclass: RETURN\nresult: 25\ngas_used: 226\n",
        ),
        (
            "built/share",
            "share.mbvm --arg 0",
            "outcome: REVERT\nclass: REJECTION\n\
             rejection: assert in rates.mb::per_head at line 0 (tag 1)\ngas_used: 158\n",
        ),
        (
            "built-inline/Approval",
            "Server.mbvm --entry Server_verify --arg 0101",
            "outcome: RETURN\nclass: RETURN\nresult: ()\ngas_used: 432\n",
        ),
        (
            "built-inline/Approval",
            "Server.mbvm --entry Server_verify --arg 0100",
            "outcome: REVERT\nclass: REJECTION\n\
             rejection: assert in Server_verify at line 13 (tag 1)\ngas_used: 438\n",
        ),
    ] {
        let build = ws.selected(home);
        assert_executes(&ws, &format!("{}/{entry}", build.display()), expected);
    }
    assert_eq!(ws.files(""), before);
}

#[test]
fn a_rebuild_keeps_a_build_with_the_older_language_name() {
    let ws = with_earlier_artifacts("older_language");
    let home = "built-inline/Approval";
    let language = |build: &Path| {
        let manifest = fs::read_to_string(build.join("build.json")).unwrap();
        let manifest = stream::assert_build_manifest(&manifest);
        manifest.get("language").unwrap().str().unwrap().to_string()
    };
    let (older, before) = (ws.selected(home), ws.files(&format!("{home}/builds")));
    let pointer = fs::read(ws.0.join(home).join("current")).unwrap();
    assert_eq!(language(&older), "unified-0.3");

    ws.passes("build approval_imported.mb --out built-inline");
    let newer = ws.selected(home);
    assert_ne!(newer, older);
    assert_eq!(language(&newer), "milkybar-0.1");
    let after = ws.files(&format!("{home}/builds"));
    for (path, bytes) in &before {
        assert_eq!(after.get(path), Some(bytes), "{}", path.display());
    }
    for build in [&older, &newer] {
        let command = format!("run {}", build.display());
        assert_eq!(ws.passes(&command), super::TRANSCRIPT);
    }

    fs::write(ws.0.join(home).join("current"), pointer).unwrap();
    assert_eq!(ws.passes(&format!("run {home}")), super::TRANSCRIPT);
    let manifest = older.join("build.json");
    ws.change(manifest.to_str().unwrap(), "unified-0.3", "milkybar-0.1");
    let err = ws.fails(&format!("run {home}"), 1);
    let reason = "`build.json` does not match the build's name";
    assert!(err.contains(reason), "{err}");
}

#[test]
fn damaged_artifacts_from_earlier_compilers_never_run() {
    let ws = with_earlier_artifacts("damaged_frozen");
    let below = "lower exec lower/below.mbvm --profile default --arg 4 --arg 5";
    let step = "lower exec compiled/B.mbvm --profile default --entry B_step_s_0 --arg 01";
    let refuses = |command: &str, reason: &str| {
        let out = ws.run(command);
        assert_eq!(out.status.code(), Some(1), "{}", text(&out));
        assert!(out.stdout.is_empty(), "nothing ran");
        assert!(text(&out).contains(reason), "{reason}: {}", text(&out));
    };
    let step_manifest = "compiled/B.mbvm.B_step_s_0.manifest.json";
    for (command, file, from, to, reason) in [
        (
            below,
            "lower/below.mbvm.manifest.json",
            "\"artifact_sha256\":\"a0",
            "\"artifact_sha256\":\"b0",
            "does not match manifest artifact_sha256=b0",
        ),
        (
            below,
            "lower/below.mbvm.manifest.json",
            "[\"below\",0,51]",
            "[\"below\",0,50]",
            "`below` is not at positions 0 to 50",
        ),
        (
            step,
            step_manifest,
            "milkybar-lower-manifest-3",
            "milkybar-lower-manifest-2",
            "missing field `functions`",
        ),
        (
            step,
            step_manifest,
            "milkybar-lower-manifest-3",
            "milkybar-lower-manifest-4",
            "the manifest needs `milkybar-lower-map-2`",
        ),
        (
            step,
            "compiled/B.mbvm.map.json",
            "[274,34]",
            "[274,35]",
            "does not match manifest map_sha256",
        ),
    ] {
        let original = fs::read(ws.0.join(file)).unwrap();
        ws.change(file, from, to);
        refuses(command, reason);
        fs::write(ws.0.join(file), original).unwrap();
    }
    fs::remove_file(ws.0.join("compiled/B.mbvm.map.json")).unwrap();
    refuses(step, "failed to read source map");

    let map = "B.mbvm.map.json";
    let verify = "Server.mbvm.Server_verify.manifest.json";
    for (home, file, from, to, reason) in [
        (
            "built/P",
            map,
            "[\"share\",58,76]",
            "[\"share\",58,77]",
            "`share` is not at positions 58 to 77",
        ),
        (
            "built/P",
            map,
            "[64,2]",
            "[4,2]",
            "position 4 is out of order",
        ),
        (
            "built/P",
            map,
            "milkybar-lower-map-1",
            "milkybar-lower-map-2",
            "the manifest needs `milkybar-lower-map-1`",
        ),
        (
            "built-inline/Approval",
            verify,
            "[630,13]",
            "[636,13]",
            "position 636 is outside every function",
        ),
        (
            "built-inline/Approval",
            verify,
            "approval_imported.mb",
            "other.mb",
            "it names another root",
        ),
    ] {
        ws.copy_selected(home, "copy");
        ws.change(&format!("copy/{file}"), from, to);
        let stale = format!("`{file}` does not match its recorded digest");
        refuses("run copy", &stale);
        ws.copy_selected(home, "copy");
        ws.change_payload("copy", file, from, to);
        refuses("run copy", reason);
        fs::remove_dir_all(ws.0.join("copy")).unwrap();
    }
}

fn source_and_build_agree(root: &str, protocol: &str, accepted: usize, sent: &[&str]) {
    let ws = Workspace::new(root);
    let file = format!("{root}.mb");
    ws.write(&file, &example(&file));
    ws.passes(&format!("build {file} --out o"));
    let both = |fault: &str| {
        let [source, build] = [file.clone(), format!("o/{protocol}")]
            .map(|program| session(&ws, "", &format!("run {program} --seed {SEED}{fault}")));
        assert_eq!(build, source, "{fault}");
        source.0
    };
    let honest = both("");
    assert_eq!(honest.matches(": PASS").count(), accepted, "{honest}");
    for value in sent {
        let altered = both(&format!(" --tamper {value}"));
        assert!(altered.contains(": FAIL"), "{value}: {altered}");
    }
}

#[test]
fn flatmates_settle_alike_from_source_and_from_a_build() {
    let sent = [
        "groceries",
        "dinner",
        "power",
        "ana_says",
        "ben_says",
        "cem_says",
    ];
    source_and_build_agree("expenses", "SettleUp", 3, &sent);
}

#[test]
fn a_release_is_looked_up_alike_from_source_and_from_a_build() {
    let sent = ["head", "signature", "file", "asked", "answer"];
    source_and_build_agree("release_log", "ReleaseLog", 1, &sent);
}
