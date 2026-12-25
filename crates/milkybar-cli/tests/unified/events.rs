use std::fs;
use std::path::Path;

use milkybar_host::json::Json;
use milkybar_proto::manifest::sha256_hex;

use super::common::text;
use super::stream::is_event_file;

use super::{Workspace, ZERO_SEED, example, statuses};

const EXECUTE: usize = 7;

fn workspace(name: &str) -> Workspace {
    let ws = Workspace::new(name);
    for file in ["jobs.mb", "jobs.events.json"] {
        ws.write(file, &example(file));
    }
    ws
}

fn job(tick: u64, payload: &str) -> String {
    format!(
        r#"{{ "tick": {tick}, "to": "Worker", "on": "receive", "from": "Coordinator", "type": "bool", "payload": "{payload}" }}"#
    )
}

pub fn timeout(tick: u64, to: &str) -> String {
    format!(r#"{{ "tick": {tick}, "to": "{to}", "on": "timeout" }}"#)
}

pub fn list(events: &[String]) -> String {
    let file = format!(
        r#"{{ "format": "milkybar-events-1", "events": [{}] }}"#,
        events.join(", ")
    );
    assert!(is_event_file(&file), "{file}");
    file
}

#[test]
fn a_supplied_event_list_runs_the_same_from_a_source_and_from_its_build() {
    let ws = workspace("events-run");
    assert!(is_event_file(&example("jobs.events.json")));
    ws.passes("build jobs.mb --out out");
    let expected = "protocol Jobs
  policy replay-v1, event limit 10000
  1. tick 7, `bool` from `Coordinator` to `Worker`: ok
       Worker -> Coordinator u64: 0000000000000001
  2. tick 7, timeout to `Worker`: ok
       Worker -> Coordinator u64: 0000000000000001
  3. tick 9, `bool` from `Coordinator` to `Worker`: ok
       Worker -> Coordinator u64: 0000000000000002
  state Worker.completed: 0000000000000002
  state Coordinator.last: 0000000000000000
  verify Worker: ACCEPTS
  run: complete, accepting
";
    let runs = ["jobs.mb", "out/Jobs"].map(|root| format!("run {root} --events "));
    for run in &runs {
        for _ in 0..2 {
            assert_eq!(ws.passes(&format!("{run}jobs.events.json")), expected);
        }
        let stream = ws.stream(&format!("{run}jobs.events.json"));
        assert!(stream.ok && stream.diagnostics.is_empty());
    }
    let outcomes = [
        (list(&[]), "", "failed", "V0002"),
        (list(&[job(1, "00")]), "", "failed", "V0002"),
        (list(&[job(1, "02")]), "", "failed", "V0002"),
        (list(&[timeout(1, "Nobody")]), "", "failed", "V0008"),
        (
            list(&[job(1, "01"), job(1, "01")]),
            " --event-limit 1",
            "incomplete",
            "V0009",
        ),
        (
            list(&[job(1, "01"), job(1, "01")]),
            " --event-limit 2",
            "passed",
            "",
        ),
    ];
    for (events, limit, status, code) in outcomes {
        ws.write("list.json", &events);
        let transcripts = runs.each_ref().map(|run| {
            let command = format!("{run}list.json{limit}");
            let stream = ws.stream(&command);
            assert_eq!(statuses(&stream).last(), Some(&status), "{events}");
            let codes: Vec<_> = stream.diagnostics.iter().map(|d| d.code.as_str()).collect();
            let expected: &[&str] = if code.is_empty() { &[] } else { &[code] };
            assert_eq!(codes, expected, "{events}");
            ws.run(&command).stdout
        });
        assert_eq!(transcripts[0], transcripts[1], "{events}");
    }
}

#[test]
fn a_sign_up_sheet_with_twelve_places_refuses_the_thirteenth_name() {
    let ws = workspace("events-sign-up");
    for file in ["sign_up.mb", "sign_up.events.json"] {
        ws.write(file, &example(file));
    }
    for engine in ["", " --interpreter"] {
        let tested = ws.passes(&format!("test sign_up.mb{engine}"));
        let summary = "summary: 2 test(s) passed, 0 failed; 1 of 1 property(s) exhaustive\n";
        assert!(tested.ends_with(summary), "{tested}");
    }
    ws.passes("build sign_up.mb --out out");
    let runs = ["sign_up.mb", "out/SignUp"].map(|root| format!("run {root} --policy fifo-v1"));
    let guests: Vec<_> = (0..13).map(|guest| format!("Guest[{guest}]")).collect();
    let answered =
        |guest: usize, answer: &str| format!("  Desk -> Guest[{guest}] Answer: {answer}\n");
    let listed: String = (0..12u8)
        .map(|guest| {
            format!(
                "677565737420{:02x}{:02x}",
                b'0' + guest / 10,
                b'0' + guest % 10
            )
        })
        .collect();

    let once: Vec<_> = guests.iter().map(|guest| timeout(1, guest)).collect();
    let mut twice = once.clone();
    twice.insert(1, timeout(1, "Guest[0]"));
    ws.write("once.json", &list(&once));
    ws.write("twice.json", &list(&twice));
    for events in ["sign_up.events.json", "once.json", "twice.json"] {
        let [source, built] = runs
            .each_ref()
            .map(|run| ws.passes(&format!("{run} --events {events}")));
        let unchecked = "unchecked: property places_are_given_while_there_are_any\n";
        assert_eq!(source, format!("{unchecked}{built}"), "{events}");
        for guest in 0..12 {
            let place = format!("00000000{:016x}", guest + 1);
            assert!(source.contains(&answered(guest, &place)), "{source}");
        }
        assert!(source.contains(&answered(12, "00000002")), "{source}");
        assert!(
            source.contains(&format!("  state Desk.sheet: 0000000c{listed}\n")),
            "{source}"
        );
        assert!(
            source.ends_with("  verify Desk: ACCEPTS\n  run: complete, accepting\n"),
            "{source}"
        );
        let is_repeated = source.contains(&answered(0, "00000001"));
        assert_eq!(is_repeated, events == "twice.json", "{source}");
    }

    ws.write("early.json", &list(&once[..12]));
    for run in &runs {
        let stream = ws.stream(&format!("{run} --events early.json"));
        assert_eq!(statuses(&stream).last(), Some(&"failed"));
        assert_eq!(stream.diagnostics[0].code, "V0002");
    }
}

#[test]
fn a_role_family_runs_the_same_from_a_source_and_from_its_build() {
    let ws = workspace("events-families");
    for file in ["reconstruct.mb", "reconstruct.events.json"] {
        ws.write(file, &example(file));
    }
    ws.passes("build reconstruct.mb --out out");
    let mut expected =
        String::from("protocol Reconstruct\n  policy replay-v1, event limit 10000\n");
    for (at, (member, share)) in [(0, 14), (2, 11), (4, 16)].into_iter().enumerate() {
        let (tick, number) = (at + 1, 2 * at + 1);
        expected += &format!(
            "  {number}. tick {tick}, timeout to `Holder[{member}]`: ok
       Holder[{member}] -> Combiner u256: {share:064x}
  {}. tick {tick}, `u256` from `Holder[{member}]` to `Combiner`: ok\n",
            number + 1
        );
    }
    for (member, share) in [14, 3, 11, 4, 16].into_iter().enumerate() {
        expected += &format!("  state Holder[{member}].share: {share:02x}\n");
    }
    expected += "  state Combiner.shares: 000000010e0000000000000000010b00000000000000000110
  state Combiner.opened: 000000010a
  verify Combiner: ACCEPTS
  run: complete, accepting
";
    for root in ["reconstruct.mb", "out/Reconstruct"] {
        let run = format!("run {root} --events reconstruct.events.json");
        assert_eq!(ws.passes(&run), expected);
    }

    ws.write(
        "ring.mb",
        "role Station<const N: usize>(index me, peer ring[N], peer hub) {
            public key: u8 = 40 + (me as u8);
            knows ring[*].key as keys: [u8; N];
            state public seen: u8 = 0;
            on receive(at: u64) from hub { send keys[at] to ring[at]; }
            on receive(k: u8) from ring[*] as who { assert k == keys[me]; set seen = keys[who]; }
        }
        protocol Ring {
            role S[3] = Station<3>(ring = S, hub = Hub);
            role Hub { on timeout { send 2u64 to S[*]; } }
            verify S { assert seen != 1; }
        }",
    );
    ws.passes("build ring.mb --out out");
    let deliver = |to: &str, from: &str, ty: &str, payload: &str| {
        format!(
            r#"{{ "tick": 1, "to": "{to}", "on": "receive", "from": "{from}", "type": "{ty}", "payload": "{payload}" }}"#
        )
    };
    let order = |member| deliver("S[1]", "Hub", "u64", &format!("{member:016x}"));
    let runs = ["ring.mb", "out/Ring"].map(|root| format!("run {root} --events "));
    let pass = [
        timeout(1, "Hub"),
        order(2),
        deliver("S[2]", "S[1]", "u8", "2a"),
    ];
    ws.write("ring.json", &list(&pass));
    for run in &runs {
        let printed = ws.passes(&format!("{run}ring.json"));
        for line in [
            "       Hub -> S[0] u64: 0000000000000002\n",
            "       Hub -> S[2] u64: 0000000000000002\n",
            "       S[1] -> S[2] u8: 2a\n",
            "  state S[2].seen: 29\n",
            "  verify S[0]: ACCEPTS\n",
        ] {
            assert!(printed.contains(line), "{printed}");
        }
    }
    for (event, code) in [
        (order(1), "V0001"),
        (order(3), "V0001"),
        (deliver("S[1]", "S[1]", "u8", "29"), "V0008"),
        (timeout(1, "S"), "V0008"),
    ] {
        ws.write("ring.json", &list(&[event]));
        for run in &runs {
            let stream = ws.stream(&format!("{run}ring.json"));
            let codes: Vec<_> = stream.diagnostics.iter().map(|d| d.code.as_str()).collect();
            assert_eq!(codes, [code]);
        }
    }

    let dir = ws.copy_selected("out/Ring", "copy");
    ws.write("ring.json", &list(&pass));
    let run = "run copy --events ring.json";
    ws.passes(run);
    let changes = [
        ("\"size\": 3", "\"size\": 0", "role instances"),
        ("\"size\": 3", "\"size\": 4", "does not fit its source"),
        ("\"every\"", "\"none\"", "unknown member"),
        (
            "\"takes_sender\": true",
            "\"takes_sender\": false",
            "disagree on the bytes",
        ),
        (
            "\"source\": \"key\"",
            "\"source\": \"seen\"",
            "does not fit its source",
        ),
    ];
    refuses_changes(&ws, &dir, "Ring", run, &changes);
}

/// Each change of the manifest, with its digest updated, is refused for its reason.
/// Puts `changed` in the place of the manifest `original`, with its digest in `build.json`.
fn replace_manifest(dir: &Path, protocol: &str, original: &str, changed: &str) {
    fs::write(dir.join(format!("{protocol}.manifest.json")), changed).unwrap();
    let path = dir.join("build.json");
    let build = fs::read_to_string(&path).unwrap();
    let digests = [original, changed].map(|text| sha256_hex(text.as_bytes()));
    assert!(build.contains(&digests[0]));
    fs::write(&path, build.replace(&digests[0], &digests[1])).unwrap();
}

fn refuses_changes(
    ws: &Workspace,
    dir: &Path,
    protocol: &str,
    run: &str,
    changes: &[(&str, &str, &str)],
) {
    let path = dir.join(format!("{protocol}.manifest.json"));
    let manifest = fs::read_to_string(&path).unwrap();
    for (from, to, reason) in changes {
        assert!(manifest.contains(from), "{from}");
        let changed = manifest.replacen(from, to, 1);
        replace_manifest(dir, protocol, &manifest, &changed);
        let out = ws.run(run);
        replace_manifest(dir, protocol, &changed, &manifest);
        let errors = text(&out);
        assert_eq!(out.status.code(), Some(1), "{to}: {errors}");
        assert!(out.stdout.is_empty(), "{to}: {errors}");
        assert!(
            errors.contains("V0004") && errors.contains(reason),
            "{to}: {errors}"
        );
    }
}

#[test]
fn a_seeded_run_prints_the_slots_of_a_draw_but_no_secret() {
    let ws = workspace("events-draws");
    ws.write(
        "sampler.mb",
        "protocol Sampling { role Sampler { state public kept: u8 = 0; state secret last: u8 = 0;
            on timeout { let first = random(u8); if kept == 0 { let second = random(u8); set last = first ^ second; }
                set kept = kept + 1; } } role Desk {} }",
    );
    ws.write(
        "list.json",
        &list(&[timeout(1, "Sampler"), timeout(2, "Sampler")]),
    );
    let expected = "protocol Sampling
  policy replay-v1, event limit 10000
  1. tick 1, timeout to `Sampler`: ok, 2 draw slot(s)
  2. tick 2, timeout to `Sampler`: ok, 1 draw slot(s)
  state Sampler.kept: 02
  state Sampler.last: (secret)
  run: complete, without an acceptance condition
";
    ws.passes("build sampler.mb --out out");
    for root in ["sampler.mb", "out/Sampling"] {
        let command = format!("run {root} --events list.json --seed {ZERO_SEED}");
        assert_eq!(ws.passes(&command), expected);
    }
}

#[test]
fn d4_10_a_malformed_payload_is_reported_at_its_handler_without_its_bytes() {
    let ws = workspace("events-malformed");
    let source = "struct Receipt { number: u16, paid: bool }
protocol P {
    role A {
        on receive(r: Receipt) from B {}
        on receive(o: Option<u8>) from B {}
    }
    role B { on timeout {} }
}
";
    ws.write("wire.mb", source);
    ws.passes("build wire.mb --out out");
    for (ty, payload, line, component) in [
        (
            "Receipt",
            "b1c2",
            4,
            "`r` is malformed: expected 3 bytes, found 2",
        ),
        (
            "Receipt",
            "b1c201d3",
            4,
            "`r` is malformed: expected 3 bytes, found 4",
        ),
        (
            "Receipt",
            "b1c202",
            4,
            "`r.paid` is malformed: a `bool` is the byte 00 or 01",
        ),
        (
            "Option<u8>",
            "00000002",
            5,
            "`o` is malformed: a variant index is below 2",
        ),
    ] {
        let event = format!(
            r#"{{ "tick": 1, "to": "A", "on": "receive", "from": "B", "type": "{ty}", "payload": "{payload}" }}"#
        );
        ws.write("list.json", &list(&[event]));
        let expected =
            format!("dispatch 1: the payload of a `{ty}` from `B` to `A` is rejected: {component}");
        let stream = ws.stream("run wire.mb --events list.json");
        assert_eq!(stream.sites(), [("execute", "V0002", line, 9)]);
        assert_eq!(stream.diagnostics[0].message, expected);
        let stream = ws.stream("run out/P --events list.json");
        assert_eq!(stream.sites(), [("execute", "V0002", line, 9)]);
        assert_eq!(stream.diagnostics[0].message, expected);
    }
}

#[test]
fn a_handler_reports_a_full_counter_and_an_identity_that_it_hashes() {
    let ws = workspace("events-causes");
    ws.write(
        "causes.mb",
        "protocol P { group G = Secp256k1 encoding sec1_compressed hash sha256;
            role A { state public n: Counter = 18446744073709551615;
                on timeout { set n = n + 1; }
                on receive(x: bool) from B { let h = hash(\"t\", G - G); assert h == h; } }
            role B { on timeout { send true to A; } } }",
    );
    ws.passes("build causes.mb --out out");
    let delivered = r#"{ "tick": 1, "to": "A", "on": "receive", "from": "B", "type": "bool", "payload": "01" }"#;
    for (event, code, reason) in [
        (timeout(1, "A"), "V0002", "a `Counter` is at its maximum"),
        (
            delivered.to_string(),
            "M0903",
            "a hash input is the identity point, which `sec1_compressed` cannot encode",
        ),
    ] {
        ws.write("causes.json", &list(&[event]));
        let reports = ["causes.mb", "out/P"].map(|root| {
            let command = format!("run {root} --events causes.json");
            let errors = ws.fails(&command, 1);
            assert!(errors.contains(code) && errors.contains(reason), "{errors}");
            let stream = ws.stream(&command);
            let failure = &stream.diagnostics[0];
            assert!(failure.site.is_some(), "{stream:?}");
            (failure.site.clone(), failure.related.clone())
        });
        assert_eq!(reports[0], reports[1]);
    }
}

const NO_ANALYSIS: &str = "no analysis exists for a protocol with handlers";

/// `jobs.mb` with `end` after its `verify` block, and the line on which `end` starts.
fn jobs_with(end: &str) -> (String, usize) {
    let jobs = (example("jobs.mb"))
        .replace("last: u64", "completed: u64")
        .replace("last", "completed");
    let body = jobs.strip_suffix("}\n").unwrap();
    (format!("{body}{end}\n}}\n"), body.lines().count() + 1)
}

#[test]
fn j7_every_goal_of_a_protocol_with_handlers_is_unsupported() {
    let ws = workspace("events-scan");
    let goals = [
        "secrecy Worker.completed",
        "secrecy Worker.completed forward",
        "agreement Worker accepts with Coordinator on {completed}",
        "agreement Worker accepts with Coordinator on {completed} non_injective",
        "soundness Worker accepts => knows Coordinator.completed",
        "zero_knowledge Worker.completed",
        "never { Worker.completed == 0u64 }",
        "secrecy Worker.completed",
    ];
    let threat = "threat { corrupt Worker; leak Coordinator.completed; }";
    let written: String = goals.map(|goal| format!("\ngoal {goal};")).concat();
    let (source, threat_line) = jobs_with(&format!("{threat}{written}"));
    ws.write("goals.mb", &source);
    ws.passes("check goals.mb --all");

    let named = goals.map(|goal| {
        if goal.starts_with("never") {
            "never { .. }"
        } else {
            goal
        }
    });
    let help = "`milkybar scan goals.mb` reports these goals as UNSUPPORTED";
    for command in ["check goals.mb", "run goals.mb --events jobs.events.json"] {
        let stream = ws.stream(command);
        assert_eq!(stream.unchecked_goals, named, "{command}");
        assert_eq!(stream.help.as_deref(), Some(help), "{command}");
    }
    let lines = || (threat_line + 1..).zip(named);
    let shown: String = lines()
        .map(|(line, goal)| format!("  line {line}: {goal}  UNSUPPORTED\n      {NO_ANALYSIS}\n"))
        .collect();
    let out = ws.run("scan goals.mb");
    assert_eq!(out.status.code(), Some(3), "{}", text(&out));
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert_eq!(stdout, format!("protocol Jobs\n{shown}"));

    let out = ws.run("scan goals.mb --json --engine both");
    assert_eq!(out.status.code(), Some(3), "{}", text(&out));
    let stdout = String::from_utf8(out.stdout).unwrap();
    let expected: String = lines()
        .map(|(line, goal)| {
            let fields = [
                ("v", Json::Num(1)),
                ("goal", goal.into()),
                ("line", Json::Num(line as u64)),
                ("verdict", "UNSUPPORTED".into()),
                ("reason", NO_ANALYSIS.into()),
                ("engine", "both".into()),
            ];
            format!("{}\n", Json::obj(fields))
        })
        .collect();
    assert_eq!(stdout, expected);
}

#[test]
fn j7_a_protocol_with_handlers_and_no_goals_gets_no_verdict_and_no_success() {
    let ws = workspace("events-no-goals");
    let out = ws.run("scan jobs.mb");
    assert_eq!(out.status.code(), Some(3), "{}", text(&out));
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert_eq!(stdout, format!("protocol Jobs\n  note: {NO_ANALYSIS}\n"));
    let out = ws.run("scan jobs.mb --json");
    assert_eq!(out.status.code(), Some(3), "{}", text(&out));
    assert!(out.stdout.is_empty(), "{}", text(&out));
    assert!(text(&out).contains(NO_ANALYSIS), "{}", text(&out));
}

#[test]
fn an_error_in_a_protocol_with_handlers_leaves_its_goals_without_a_verdict() {
    let ws = workspace("events-scan-errors");
    let goal = "goal secrecy Worker.completed;";
    let (source, _) = jobs_with(goal);
    let worker = "role Worker {";
    let drawn = "role Worker { state secret odd: bool = random(u8) == 1u8;";
    for (changed, code) in [
        (
            source.replacen("state public completed", "state secret completed", 1),
            "L0409",
        ),
        (source.replace(worker, drawn), "M0504"),
        (source.replace(goal, "goal secrecy Worker.absent;"), "M0304"),
        (
            source.replace(goal, "goal secrecy Worker.completed forward after step s;"),
            "M0304",
        ),
        (source.replace("bool", "boolean"), "L0"),
    ] {
        assert_ne!(changed, source);
        ws.write("error.mb", &changed);
        let checked = ws.fails("check error.mb", 1);
        assert!(checked.contains(&format!("error[{code}")), "{checked}");
        let out = ws.run("scan error.mb");
        assert_eq!(out.status.code(), Some(1), "{}", text(&out));
        assert!(out.stdout.is_empty(), "{code}: {}", text(&out));
        let printed = String::from_utf8(out.stderr).unwrap();
        assert!(printed.contains(&format!("error[{code}")), "{printed}");
        assert!(!printed.contains(NO_ANALYSIS), "{printed}");
    }
}

#[test]
fn an_event_list_is_validated_before_the_root_is_read() {
    let ws = workspace("events-invalid");
    let event =
        |event: &str| format!(r#"{{ "format": "milkybar-events-1", "events": [{event}] }}"#);
    let good = timeout(1, "Worker");
    for (file, reason) in [
        ("[]".into(), "the file needs an object"),
        (
            r#"{ "format": "milkybar-events-2", "events": [] }"#.into(),
            "unsupported event file",
        ),
        (
            r#"{ "format": "milkybar-events-1" }"#.into(),
            "missing field `events`",
        ),
        (event("7"), "`events[0]` needs an object"),
        (event(&good.replace("1", "-1")), "malformed"),
        (event(&good.replace("1", "\"1\"")), "`events[0].tick` needs"),
        (
            event(&good.replace("timeout", "expire")),
            "`events[0].on` needs",
        ),
        (
            event(&good.replace("\"to\"", "\"at\"")),
            "unknown field `events[0].at`",
        ),
        (event(&job(1, "1")), "`events[0].payload` needs"),
        (event(&job(1, "0x01")), "`events[0].payload` needs"),
        (event(&job(1, "zz")), "`events[0].payload` needs"),
    ] {
        ws.write("bad.json", &file);
        assert!(!is_event_file(&file), "{file}");
        let errors = ws.fails("run missing.mb --events bad.json", 1);
        let is_parse_error = reason == "malformed" && errors.contains("expected a value");
        assert!(
            errors.contains(reason) || is_parse_error,
            "{file}: {errors}"
        );
    }
    for (flags, reason) in [
        ("--event-limit 3", "needs --events"),
        ("--policy fifo-v1", "`--policy` needs --events"),
        (
            "--events jobs.events.json --policy fifo",
            "--policy needs `replay-v1` or `fifo-v1`, got `fifo`",
        ),
        (
            "--events jobs.events.json --tamper last",
            "`--tamper` cannot be used with --events",
        ),
        (
            "--events jobs.events.json --drop last",
            "`--drop` cannot be used with --events",
        ),
        (
            "--events jobs.events.json --trace",
            "`--trace` cannot be used with --events",
        ),
        (
            "--events jobs.events.json --event-limit 0",
            "needs a positive integer",
        ),
        ("--events none.json", "failed to read none.json"),
    ] {
        let errors = ws.fails(&format!("run jobs.mb {flags}"), 1);
        assert!(errors.contains(reason), "{errors}");
    }
}

#[test]
fn h8_a_fifo_run_is_the_same_from_a_source_and_from_its_build() {
    let ws = workspace("events-fifo");
    ws.write(
        "notice.mb",
        "role Announcer<const N: usize>(peer group[N]) {
            state public heard: u64 = 0;
            on timeout { send now() to group[*]; }
            on receive(tick: u64) from group[*] { set heard = heard + 1; }
        }
        protocol Notice { role Node[3] = Announcer<3>(group = Node); }",
    );
    ws.passes("build notice.mb --out out");
    ws.write("list.json", &list(&[timeout(5, "Node[1]")]));
    let started = "  1. tick 5, timeout to `Node[1]`: ok
       Node[1] -> Node[0] u64: 0000000000000005
       Node[1] -> Node[2] u64: 0000000000000005
  2. tick 5, `u64` from `Node[1]` to `Node[0]`: ok
";
    let heard = |heard: [u8; 3]| -> String {
        let nodes = heard.iter().enumerate();
        nodes
            .map(|(node, count)| format!("  state Node[{node}].heard: {count:016x}\n"))
            .collect()
    };
    let complete = format!(
        "protocol Notice\n  policy fifo-v1, event limit 3\n{started}  \
         3. tick 5, `u64` from `Node[1]` to `Node[2]`: ok\n{}  \
         run: complete, without an acceptance condition\n",
        heard([1, 0, 1])
    );
    for root in ["notice.mb", "out/Notice"] {
        let run = format!("run {root} --events list.json");
        let delivered = format!("{run} --policy fifo-v1");
        assert_eq!(ws.passes(&format!("{delivered} --event-limit 3")), complete);
        let stream = ws.stream(&format!("{delivered} --event-limit 2"));
        assert_eq!(statuses(&stream).last(), Some(&"incomplete"));
        assert_eq!(stream.diagnostics[0].code, "V0009");
        assert_eq!(
            stream.diagnostics[0].message,
            "the event limit 2 was reached; the next event is a `u64` from `Node[1]` to `Node[2]` at tick 5"
        );
        let replayed = ws.passes(&run);
        assert_eq!(ws.passes(&format!("{run} --policy replay-v1")), replayed);
        assert!(replayed.contains("policy replay-v1") && !replayed.contains("  2. "));
    }
}

#[test]
fn events_belong_to_a_protocol_with_handlers() {
    let ws = workspace("events-selection");
    ws.passes("build jobs.mb --out out");
    ws.passes("build approval.mb --out out");
    for (root, flags, reason) in [
        ("jobs.mb", "", "supply its events"),
        ("out/Jobs", "", "supply its events"),
        (
            "approval.mb",
            " --events jobs.events.json",
            "takes no `--events`",
        ),
        (
            "out/Approval",
            " --events jobs.events.json",
            "takes no `--events`",
        ),
    ] {
        let errors = ws.fails(&format!("run {root}{flags}"), 1);
        assert!(
            errors.contains("L0461") && errors.contains(reason),
            "{errors}"
        );
    }
}

#[test]
fn o9_an_event_manifest_records_the_entry_limits_and_is_closed() {
    let ws = workspace("events-manifest");
    ws.passes("build jobs.mb --out out");
    let dir = ws.copy_selected("out/Jobs", "copy");
    let path = dir.join("Jobs.manifest.json");
    let manifest = fs::read_to_string(&path).unwrap();
    let json = Json::parse(&manifest).unwrap();
    let limits = json.get("limits").unwrap();
    assert_eq!(limits.get("max_role_instances").unwrap().num(), Ok(1_024));
    assert_eq!(limits.get("max_entry_sends").unwrap().num(), Ok(4_096));
    assert_eq!(limits.get("max_entry_draws").unwrap().num(), Ok(256));

    let run = "run copy --events jobs.events.json";
    ws.passes(run);
    let changes = [
        (
            "milkybar-event-manifest-1",
            "milkybar-event-manifest-2",
            "missing field `primitives`",
        ),
        (
            "milkybar-event-manifest-1",
            "milkybar-event-manifest-3",
            "unsupported",
        ),
        ("\"replay-v1\"", "\"fifo-v1\"", "unsupported"),
        ("\"u64-be\"", "\"u65-be\"", "unsupported"),
        (
            "\"max_entry_sends\": 4096",
            "\"max_entry_sends\": 4097",
            "limits",
        ),
        ("\"max_sends\": 1", "\"max_sends\": 0", "not a valid entry"),
        (
            "\"takes_now\": false",
            "\"takes_now\": true",
            "not a valid entry",
        ),
        (
            "\"outbox_len\": 20",
            "\"outbox_len\": 19",
            "disagree on the bytes",
        ),
        (
            "\"encoding\": \"bool-u8\"",
            "\"encoding\": \"u16-be\"",
            "disagree on the bytes",
        ),
        ("\"function_index\": 5", "\"function_index\": 6", "disagree"),
        ("\"offset\": 0", "\"offset\": 1", "bad `offset`"),
        (
            "\"from\": \"Coordinator\"",
            "\"from\": \"Nobody\"",
            "unknown role",
        ),
        (
            "\"on\": \"timeout\"",
            "\"on\": \"alarm\"",
            "unknown handler kind",
        ),
        (
            "\"draw_len\": 64,",
            "\"draw_len\": 64, \"extra\": 1,",
            "unknown field `extra`",
        ),
        (
            "\"secret\": false",
            "\"secret\": false, \"extra\": 1",
            "unknown field `extra`",
        ),
    ];
    refuses_changes(&ws, &dir, "Jobs", run, &changes);
}

/// The fields that `milkybar-event-manifest-1` did not have before role families.
const FAMILY_FIELDS: [&str; 6] = [
    "max_role_instances",
    "size",
    "imports",
    "takes_index",
    "takes_sender",
    "member",
];

fn without(json: &Json, fields: &[&str]) -> Json {
    match json {
        Json::Obj(map) => Json::Obj(
            (map.iter())
                .filter(|(key, _)| !fields.contains(&key.as_str()))
                .map(|(key, value)| (key.clone(), without(value, fields)))
                .collect(),
        ),
        Json::Arr(items) => Json::Arr(items.iter().map(|item| without(item, fields)).collect()),
        other => other.clone(),
    }
}

/// `manifest` with the policies of the compilers before `fifo-v1`.
fn with_replay_only(manifest: &Json) -> Json {
    let Json::Obj(mut fields) = manifest.clone() else {
        panic!("{manifest}");
    };
    fields.insert("policies".into(), Json::Arr(vec!["replay-v1".into()]));
    Json::Obj(fields)
}

#[test]
fn r5_a_build_with_an_earlier_event_layout_is_unsupported() {
    let ws = workspace("events-earlier");
    ws.write("reconstruct.mb", &example("reconstruct.mb"));
    ws.write(
        "draws.mb",
        "protocol Draws { role A { state secret s: u8 = random(u8);
            on timeout { let d = random(u8); set s = d; send declassify(d, \"sent\") to B; } }
            role B { on receive(x: u8) from A {} } }",
    );
    for (root, protocol) in [
        ("jobs.mb", "Jobs"),
        ("reconstruct.mb", "Reconstruct"),
        ("draws.mb", "Draws"),
    ] {
        ws.passes(&format!("build {root} --out out"));
        let copy = format!("{protocol}-copy");
        let dir = ws.copy_selected(&format!("out/{protocol}"), &copy);
        let current = fs::read_to_string(dir.join(format!("{protocol}.manifest.json"))).unwrap();
        let before_fifo = with_replay_only(&Json::parse(&current).unwrap());
        let mut layouts = vec![(before_fifo.to_string(), "before `fifo-v1`")];
        if protocol != "Reconstruct" {
            let before_families = without(&before_fifo, &FAMILY_FIELDS);
            layouts.push((before_families.to_string(), "before role families"));
        }
        for (earlier, reason) in layouts {
            replace_manifest(&dir, protocol, &current, &earlier);
            ws.assert_unsupported_build(&copy, &format!("{reason}; rebuild from source"));
            replace_manifest(&dir, protocol, &earlier, &current);
        }
        let run = format!("run {copy} --events jobs.events.json");
        let output = text(&ws.run(&run));
        assert!(!output.contains("V0004"), "{output}");
    }
}

#[test]
fn r5_a_damaged_event_manifest_is_not_taken_for_an_earlier_layout() {
    let ws = workspace("events-damaged");
    ws.passes("build jobs.mb --out out");
    let dir = ws.copy_selected("out/Jobs", "copy");
    let path = dir.join("Jobs.manifest.json");
    let current = fs::read_to_string(&path).unwrap();
    let json = Json::parse(&current).unwrap();
    let run = "run copy --events jobs.events.json";
    let fails = |reason: &str| {
        let stream = ws.stream(run);
        assert_eq!(statuses(&stream), ["failed", "skipped"], "{reason}");
        let message = &stream.diagnostics[0].message;
        assert!(message.contains(reason), "{message}");
        assert!(!message.contains("rebuild"), "{message}");
    };

    let before_families = without(&with_replay_only(&json), &FAMILY_FIELDS).to_string();
    fs::write(&path, &before_families).unwrap();
    fails("`Jobs.manifest.json` does not match its recorded digest");
    fs::write(&path, &current).unwrap();

    let mut damaged: Vec<(String, String)> = (FAMILY_FIELDS.into_iter())
        .map(|field| {
            let reason = format!("missing field `{field}`");
            (without(&json, &[field]).to_string(), reason)
        })
        .collect();
    damaged.push((
        without(&json, &FAMILY_FIELDS).to_string(),
        "missing field `max_role_instances`".into(),
    ));
    let changes = [
        ("\"draw_len\":64", "\"draw_len\":64,\"extra\":1", "extra"),
        (
            "\"takes_now\":false",
            "\"takes_now\":false,\"takes_index\":false",
            "max_role_instances",
        ),
        (
            "\"max_entry_sends\":4096",
            "\"max_entry_sends\":4097",
            "max_role_instances",
        ),
        ("\"persistent\":true,", "", "max_role_instances"),
    ];
    for (from, to, field) in changes {
        assert!(before_families.contains(from), "{from}");
        damaged.push((
            before_families.replacen(from, to, 1),
            format!("field `{field}`"),
        ));
    }
    for (changed, reason) in damaged {
        replace_manifest(&dir, "Jobs", &current, &changed);
        fails(&reason);
        replace_manifest(&dir, "Jobs", &changed, &current);
    }
    ws.passes(run);
}

#[test]
fn a_build_refuses_what_an_event_manifest_cannot_record() {
    let ws = workspace("events-goals");
    let source = example("jobs.mb");
    let goal = "threat { network active; }\n    goal agreement Worker accepts with Coordinator on { completed };\n    goal never { Worker.completed == Coordinator.completed };\n    goal never { Worker.completed != Coordinator.completed };\n}\n";
    let source = source.strip_suffix("}\n").unwrap().to_string() + goal;
    ws.write(
        "goal.mb",
        &source
            .replace("last: u64", "completed: u64")
            .replace("last", "completed"),
    );
    ws.passes("check goal.mb --all");
    let stream = ws.stream("build goal.mb --out out");
    let found: Vec<_> = stream
        .diagnostics
        .iter()
        .map(|d| (&d.stage[..], &d.code[..]))
        .collect();
    assert_eq!(found, [("lower", "L0460"), ("lower", "L0460")]);
    assert_eq!(statuses(&stream)[EXECUTE - 2], "unsupported");
    let errors = ws.fails("build goal.mb --out out", 1);
    let refused = "the manifest of a build cannot record the expression of a `never` goal";
    assert_eq!(errors.matches(refused).count(), 2, "{errors}");
    assert!(!ws.0.join("out").exists());
    ws.write(
        "signed.mb",
        "protocol P { sig S = ed25519; role A { on timeout { } } role B {} }",
    );
    ws.passes("check signed.mb --all");
    ws.passes("build signed.mb --out out");
}

#[test]
fn h18_the_profile_limits_what_an_entry_can_send() {
    let ws = workspace("events-limits");
    ws.write(
        "many.mb",
        "protocol Many { role A { on timeout { for i in 0..5000 { send true to B; } } }
            role B { on receive(x: bool) from A {} } }",
    );
    ws.passes("check many.mb");
    let stream = ws.stream("check many.mb --all");
    assert_eq!(statuses(&stream)[EXECUTE - 2], "limited");
    assert_eq!(stream.sites(), [("lower", "L0214", 1, 26)]);
    assert!(stream.diagnostics[0].message.contains("5000 messages"));
    ws.passes("check many.mb --all --profile researcher --gas 1000000");
}
