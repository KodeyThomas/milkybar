mod common;

use std::collections::BTreeSet;

use common::expected::{self, Expected, without_code};
use common::{APPROVAL, RULES, imported};
use milkybar_core::parser::parse_str;
use milkybar_lang::{InterpOptions, Span, codes, lexer};
use milkybar_lower::{DifferentialVerdict, InterpTestOutcome, LoweredSet, run_tests_differential};
use milkybar_proto::artifact::{self, Vm};
use milkybar_proto::drive::{self, Abort, Executor, Interp, Session, Stop};
use milkybar_proto::plan::{Direct, Program, Site, compile};
use milkybar_proto::{AssertKind, AssertSite, Generated, generate, manifest};
use milkybar_vm::Profile;

type Script<'a> = &'a [(usize, Option<&'a [u8]>)];

fn deliver(script: Script, message: usize, sent: &[u8]) -> Option<Vec<u8>> {
    match script.iter().find(|(m, _)| *m == message) {
        Some((_, delivery)) => delivery.map(<[u8]>::to_vec),
        None => Some(sent.to_vec()),
    }
}

#[derive(Debug, PartialEq, Eq)]
struct Entry {
    symbol: String,
    args: Vec<Vec<u8>>,
    result: Result<Vec<u8>, Site>,
}

#[derive(Debug, PartialEq, Eq)]
struct Run {
    entries: Vec<Entry>,
    session: Session<Site>,
}

fn recorded(symbol: &str, args: &[&[u8]], result: Result<Vec<u8>, Site>) -> Entry {
    Entry {
        symbol: symbol.to_string(),
        args: args.iter().map(|a| a.to_vec()).collect(),
        result,
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn run_text(script: Script, run: &Run) -> String {
    let site = |site: &Site| format!("{:?} at {}..{}", site.kind, site.span.start, site.span.end);
    let mut text = format!("with {script:?}\n");
    for Entry {
        symbol,
        args,
        result,
    } in &run.entries
    {
        let args: Vec<_> = args.iter().map(|arg| hex(arg)).collect();
        let result = match result {
            Ok(out) => hex(out),
            Err(at) => format!("rejected by {}", site(at)),
        };
        text += &format!("{symbol}({}) = {result}\n", args.join(", "));
    }
    text + &expected::session(&run.session, site)
}

fn direct_run(
    direct: &Direct,
    script: Script,
    mut exec: impl FnMut(&str, &[&[u8]]) -> Result<Vec<u8>, Stop<Span>>,
) -> Result<Run, String> {
    let mut entries = Vec::new();
    let session = direct.run(
        |symbol, args| {
            let result = exec(symbol, args);
            let outcome = match &result {
                Ok(out) => Ok(out.clone()),
                Err(Stop::Reject(span)) => Err(direct.site(symbol, *span)),
                Err(Stop::Fault(_)) => return result,
            };
            entries.push(recorded(symbol, args, outcome));
            result
        },
        &mut |message, sent| deliver(script, message, sent),
    )?;
    Ok(Run { entries, session })
}

fn on_both(direct: &Direct, script: Script) -> Run {
    let options = InterpOptions::default();
    let interpreted = direct_run(direct, script, |symbol, args| {
        drive::interpret(direct.program(), &options, symbol, args)
    })
    .unwrap();
    for profile in [Profile::default_profile(), Profile::researcher(1 << 30)] {
        let artifacts = direct.lower(&profile).unwrap();
        let mut vm = Vm::new(&artifacts, profile);
        let compiled = direct_run(direct, script, |symbol, args| vm.execute(symbol, args)).unwrap();
        assert_eq!(compiled, interpreted, "{script:?}");
    }
    interpreted
}

struct Recorder<'a> {
    source: &'a str,
    g: &'a Generated,
    exec: &'a mut dyn Executor,
    entries: Vec<Entry>,
}

fn preview_site(source: &str, at: &AssertSite) -> Site {
    let statement = source[at.span.start..at.span.end].trim_end_matches(';');
    let skipped = match at.kind {
        AssertKind::Decode(_) => statement.rfind(' ').map_or(0, |space| space + 1),
        _ => 0,
    };
    let start = at.span.start;
    Site {
        span: Span::new(start + skipped, start + statement.len()),
        kind: at.kind,
    }
}

impl Executor for Recorder<'_> {
    fn call(&mut self, symbol: &str, args: &[&[u8]]) -> Result<Vec<u8>, Stop> {
        let result = self.exec.call(symbol, args);
        let outcome = match &result {
            Ok(out) => Ok(out.clone()),
            Err(Stop::Reject(rejection)) => {
                let at = self.g.site(symbol, rejection).unwrap();
                Err(preview_site(self.source, at))
            }
            Err(Stop::Fault(_)) => return result,
        };
        self.entries.push(recorded(symbol, args, outcome));
        result
    }
}

fn generated_run(source: &str, g: &Generated, exec: &mut dyn Executor, script: Script) -> Run {
    let mut recorder = Recorder {
        source,
        g,
        exec,
        entries: Vec::new(),
    };
    let session = drive::run(g, &mut recorder, &[], &mut |message, sent| {
        deliver(script, message, sent)
    })
    .unwrap();
    let aborted = (session.aborted.iter())
        .map(|abort| match abort {
            Some(Abort::Rejected(at)) => Some(Abort::Rejected(preview_site(source, at))),
            Some(Abort::Blocked(message)) => Some(Abort::Blocked(*message)),
            None => None,
        })
        .collect();
    Run {
        entries: recorder.entries,
        session: Session {
            states: session.states,
            sent: session.sent,
            delivered: session.delivered,
            aborted,
            accepted: session.accepted,
            global: (session.global).map(|outcome| outcome.map_err(|at| preview_site(source, &at))),
        },
    }
}

fn load(dir: &str, files: &[(&str, &str)]) -> Program {
    compile(&format!("{dir}{}", files[0].0), |path| {
        let name = path.strip_prefix(dir)?;
        let (_, text) = files.iter().find(|(p, _)| *p == name)?;
        Some(text.to_string())
    })
    .unwrap_or_else(|r| panic!("{:?}", r.diagnostics))
}

fn single(source: &str) -> Program {
    load("", &[("approval.mb", source)])
}

fn text(program: &Program, span: Span) -> &str {
    let (start, _, text) = program.sources().file(span.start);
    &text[span.start - start..span.end - start]
}

fn rejection<'p>(program: &'p Program, run: &Run, role: usize) -> (&'p str, AssertKind) {
    match &run.session.aborted[role] {
        Some(Abort::Rejected(site)) => (text(program, site.span), site.kind),
        other => panic!("role {role}: {other:?}"),
    }
}

const CLIENT: usize = 0;
const SERVER: usize = 1;

fn assert_same_artifact(source: &str, g: &Generated, old: &LoweredSet, new: &LoweredSet) {
    assert_eq!(old.bytes, new.bytes, "{source}");
    for (a, b) in old.entries.iter().zip(&new.entries) {
        assert_eq!(
            (&a.symbol, a.function_index, a.nargs, a.nrets, &a.args),
            (&b.symbol, b.function_index, b.nargs, b.nrets, &b.args)
        );
        assert_eq!(a.result.layout, b.result.layout);
        assert_eq!(a.artifact_hash, b.artifact_hash);
        let tags = |m: &milkybar_lower::Manifest| -> Vec<_> {
            (m.rejection_tags.iter())
                .map(|t| (t.tag, t.function.clone(), t.scope))
                .collect()
        };
        assert_eq!(tags(a), tags(b), "{source}");
    }
    let program = g.program();
    let mut attributed = 0;
    for pos in &old.source_map {
        let line = milkybar_proto::program_line(&program, pos.span);
        let Some(statement) = g.span_at(line) else {
            continue;
        };
        attributed += 1;
        let mut spans = (new.source_map.iter())
            .filter(|p| (p.function, p.pc) == (pos.function, pos.pc))
            .map(|p| p.span)
            .peekable();
        assert!(spans.peek().is_some(), "{source}: pc {}", pos.pc);
        for span in spans {
            assert!(
                statement.start <= span.start && span.end <= statement.end,
                "{source}: pc {} at {span:?}, generated {statement:?}",
                pos.pc
            );
        }
    }
    assert!(attributed > 0, "{source}");
}

#[test]
fn direct_entries_are_the_generated_ones() {
    let profile = Profile::default_profile();
    let cases = [
        (
            "Client { let x = true; } Client -> Server: x; Server { let ok = x; }",
            "verify Server { assert ok; }",
        ),
        (
            "Client { let x = true; let y = false; } Client -> Server: x; Client -> Server: y;
             Server { let ok = x == y; }",
            "verify Server { assert ok; assert x != y; }",
        ),
        (
            "Client { let x = true; let y = false; } Client -> Server: x; Server { let a = x; }
             Client -> Server: y; Server { let b = y; assert a != b; }",
            "verify Server { assert a; } verify Client { assert x; } verify Server { assert b; }",
        ),
        (
            "Client { let x = true; } Client -> Server: x; Server { let y = x; }
             Server -> Client: y; Client { let z = y == x; } Client -> Server: z;
             } step t { Server { let w = z; } Server -> Client: w;",
            "verify Client { assert w; }",
        ),
        (
            "Server { let s = true; } Client { let x = true; } Client -> Server: x;
             } step t { Server { let u = x; } Client { let v = x; }",
            "",
        ),
        (
            "Client { let x = true; let y = false; } Client -> Server: x; Client -> Server: y;
             Server { let ok = x == y; }",
            "verify { assert Client.x == Server.x; assert Server.ok == Client.y; } verify Client {}
             verify {} verify Server { assert x; } verify { assert Server.y == false; }",
        ),
        (
            "Client { let x = true; } Client -> Server: x; Server { let ok = x; }",
            "verify { assert Server.ok; } verify Client { assert x; }",
        ),
    ];
    let expected = Expected::read("direct", "case");
    for (case, (body, verify)) in cases.into_iter().enumerate() {
        let source = format!(
            "protocol P {{ role Client {{}} role Server {{}} step s {{ {body} }} {verify} }}"
        );
        let program = single(&source);
        let direct = program.direct().unwrap().unwrap();
        let g = generate(&parse_str(&source).unwrap()).unwrap();
        assert_eq!(direct.roles, g.roles, "{source}");
        assert_eq!(direct.messages, g.messages, "{source}");
        assert_eq!(direct.schedule, g.schedule, "{source}");
        assert_eq!(direct.global_verify, g.global_verify, "{source}");
        expected.same(
            &format!("{case} layout"),
            &expected::layout(&g.roles, &g.messages, &g.schedule, g.global_verify.as_ref()),
            &expected::layout(
                &direct.roles,
                &direct.messages,
                &direct.schedule,
                direct.global_verify.as_ref(),
            ),
        );

        let mut statements = String::new();
        for range in &g.source_map {
            let [first, last] = [range.first, range.last].map(|line| g.program_line(line));
            statements += &format!(
                "{first}-{last} at {}..{}\n",
                range.span.start, range.span.end
            );
        }
        record(&format!(
            "== case {case} statements\n{statements}== case {case} program\n{}\n",
            g.program().trim_end()
        ));

        let old = artifact::lower(&g, &profile).unwrap();
        let new = direct.lower(&profile).unwrap();
        let manifests = [
            manifest::to_json(&g, &old, &profile, "approval.mb", &source),
            manifest::direct_to_json(&direct, &new, &profile).unwrap(),
        ]
        .map(|json| json.split_once("\"source_map\"").unwrap().0.to_string());
        let groupless = "\"group\": \"none\",\n    \"encoding\": \"none\"";
        let legacy = "\"group\": \"Ristretto255\",\n    \"encoding\": \"ristretto255\"";
        assert!(manifests[1].contains(groupless));
        assert_eq!(
            manifests[0],
            manifests[1].replace(groupless, legacy),
            "{source}"
        );
        expected.same(
            &format!("{case} manifest"),
            &without_code(&manifests[0].replace(legacy, groupless)),
            &without_code(&manifests[1]),
        );
        assert_eq!(old.all().count(), new.all().count(), "{source}");
        for (old, new) in old.all().zip(new.all()) {
            assert_same_artifact(&source, &g, old, new);
        }

        let bytes: [Option<&[u8]>; 4] = [Some(&[0]), Some(&[1]), Some(&[2]), None];
        let changed = (0..g.messages.len()).flat_map(|m| bytes.map(|b| vec![(m, b)]));
        let mut sessions = [String::new(), String::new()];
        for script in std::iter::once(Vec::new()).chain(changed) {
            let direct_result = on_both(&direct, &script);
            let mut interp = Interp::new(&g, InterpOptions::default()).unwrap();
            let interpreted = generated_run(&source, &g, &mut interp, &script);
            assert_eq!(direct_result, interpreted, "{source} {script:?}");
            for (sessions, run) in sessions.iter_mut().zip([&interpreted, &direct_result]) {
                *sessions += &run_text(&script, run);
            }

            let mut old_vm = Vm::new(&old, profile.clone());
            let compiled = generated_run(&source, &g, &mut old_vm, &script);
            assert_eq!(direct_result, compiled, "{source} {script:?}");
            let mut new_vm = Vm::new(&new, profile.clone());
            direct_run(&direct, &script, |s, a| new_vm.execute(s, a)).unwrap();
            assert_eq!(new_vm.gas, old_vm.gas, "{source} {script:?}");
        }
        expected.same(&format!("{case} sessions"), &sessions[0], &sessions[1]);
    }
    expected.finish();
}

#[test]
fn c01_and_c02_approval_sends_one_byte_and_verifies() {
    let root = imported();
    let files = [("approval.mb", root.as_str()), ("rules.mb", RULES)];
    for program in [single(APPROVAL), load("", &files)] {
        let direct = program.direct().unwrap().unwrap();
        let run = on_both(&direct, &[]);
        let entries: Vec<_> = (run.entries.iter())
            .map(|e| (e.symbol.as_str(), e.args.concat(), e.result.clone()))
            .collect();
        assert_eq!(
            entries,
            [
                ("Client_step_submit_0", vec![], Ok(vec![1, 1])),
                ("Server_step_submit_0", vec![1], Ok(vec![1, 1])),
                ("Server_verify", vec![1, 1], Ok(vec![])),
            ]
        );
        assert_eq!(run.session.sent, [Some(vec![1])]);
        assert_eq!(run.session.aborted, [None, None]);
        assert_eq!(run.session.accepted, [false, true]);
        assert_eq!(tests(&program), [None]);
    }
}

fn tests(program: &Program) -> Vec<Option<&str>> {
    let report = run_tests_differential(
        &program.checked().program,
        &Profile::default_profile(),
        &InterpOptions::default(),
    );
    (report.tests.iter())
        .map(|test| {
            assert_eq!(test.verdict, DifferentialVerdict::Agree, "{}", test.name);
            match &test.interpreter {
                Some(InterpTestOutcome::Ok { .. }) => None,
                Some(InterpTestOutcome::Reject { span, .. }) => Some(text(program, *span)),
                other => panic!("{}: {other:?}", test.name),
            }
        })
        .collect()
}

#[test]
fn c05_a_parenthesised_assertion_has_the_same_operand_and_outcome() {
    let plain = single(APPROVAL);
    let parenthesised = single(&APPROVAL.replace("assert ok;", "assert(ok);"));
    assert!(plain.to_string().contains("\n  assert ok at "));
    assert_eq!(parenthesised.to_string(), plain.to_string());
    let direct = parenthesised.direct().unwrap().unwrap();
    assert_eq!(on_both(&direct, &[]).session.accepted, [false, true]);
    let run = on_both(&direct, &[(0, Some(&[0]))]);
    let expected = ("assert(ok)", AssertKind::Protocol);
    assert_eq!(rejection(&parenthesised, &run, SERVER), expected);
    assert_eq!(tests(&parenthesised), [None]);
}

#[test]
fn c08_a_false_rule_fails_the_test_and_the_verification() {
    let program = single(&APPROVAL.replace("return enabled;", "return false;"));
    assert_eq!(tests(&program), [Some("assert(accepted(true))")]);
    let run = on_both(&program.direct().unwrap().unwrap(), &[]);
    let expected = ("assert ok", AssertKind::Protocol);
    assert_eq!(rejection(&program, &run, SERVER), expected);
    assert_eq!(run.session.states[SERVER], Some(vec![1, 0]));
    assert_eq!(run.session.accepted, [false, false]);
}

#[test]
fn c09_an_invalid_boolean_rejects_and_an_absent_one_blocks() {
    let program = single(APPROVAL);
    let direct = program.direct().unwrap().unwrap();
    let invalid: [&[u8]; 5] = [&[2], &[255], &[], &[1, 1], &[1, 0]];
    for bytes in invalid {
        let run = on_both(&direct, &[(0, Some(bytes))]);
        let expected = ("enabled", AssertKind::Decode(0));
        assert_eq!(rejection(&program, &run, SERVER), expected, "{bytes:?}");
        assert_eq!(run.session.states[SERVER], None);
        assert_eq!(run.session.accepted, [false, false]);
        assert_eq!(run.session.states[CLIENT], Some(vec![1]));
    }
    let run = on_both(&direct, &[(0, None)]);
    assert_eq!(run.session.aborted, [None, Some(Abort::Blocked(0))]);
    assert_eq!(run.session.accepted, [false, false]);
    assert_eq!(run.entries.len(), 1);
}

#[test]
fn compensating_lengths_do_not_hide_a_malformed_message() {
    let program = single(
        "protocol P { role A {} role B {} step s {
           A { let x = true; let y = true; } A -> B: x; A -> B: y; B { let ok = x == y; }
         } verify B { assert ok; } }",
    );
    let direct = program.direct().unwrap().unwrap();
    let run = on_both(&direct, &[(0, Some(&[])), (1, Some(&[1, 1]))]);
    assert_eq!(rejection(&program, &run, 1), ("x", AssertKind::Decode(0)));
    let run = on_both(&direct, &[(0, Some(&[])), (1, None)]);
    assert_eq!(run.session.aborted[1], Some(Abort::Blocked(1)));
}

#[test]
fn c19_a_changed_delivery_rejects_without_failing_the_test() {
    let program = single(APPROVAL);
    let run = on_both(&program.direct().unwrap().unwrap(), &[(0, Some(&[0]))]);
    assert_eq!(run.session.sent, [Some(vec![1])]);
    let expected = ("assert ok", AssertKind::Protocol);
    assert_eq!(rejection(&program, &run, SERVER), expected);
    assert_eq!(tests(&program), [None]);
}

#[test]
fn c07_a_role_skips_or_reaches_an_assertion_in_a_function() {
    let helper = "fn helper() -> bool { assert false; return true; }\n";
    let with = |op: &str| {
        single(&format!(
            "{helper}{}",
            APPROVAL.replace("accepted(enabled);", &format!("enabled {op} helper();"))
        ))
    };
    let run = on_both(&with("||").direct().unwrap().unwrap(), &[]);
    assert_eq!(run.session.accepted, [false, true]);
    let program = with("&&");
    let run = on_both(&program.direct().unwrap().unwrap(), &[]);
    let expected = ("assert false", AssertKind::Protocol);
    assert_eq!(rejection(&program, &run, SERVER), expected);
    assert_eq!(run.session.states, [Some(vec![1]), None]);
    assert_eq!(run.entries.len(), 2);
}

#[test]
fn a_rejected_entry_sends_nothing() {
    let program = single(
        "protocol P { role A {} role B {} step s {
           A { let x = false; } A -> B: x; A { assert x; } B { let y = !x; }
         } verify A { assert true; } verify B { assert y; } }",
    );
    let run = on_both(&program.direct().unwrap().unwrap(), &[]);
    assert_eq!(rejection(&program, &run, 0).0, "assert x");
    assert_eq!(run.session.sent, [None]);
    assert_eq!(run.session.aborted[1], Some(Abort::Blocked(0)));
    assert_eq!(run.session.accepted, [false, false]);
}

#[test]
fn a_role_without_bindings_runs() {
    let program = single(
        "protocol P { role A {} role B {} step s { A { assert true; } }
         verify A { assert true; } verify A { assert !false; } }",
    );
    let direct = program.direct().unwrap().unwrap();
    let run = on_both(&direct, &[]);
    assert_eq!(run.session.accepted, [true, false]);
    assert_eq!(run.entries.len(), 2);
    let artifacts = direct.lower(&Profile::default_profile()).unwrap();
    assert!(artifacts.roles[1].is_none());
}

const SHAPES: &str = "field F = 251;
struct Pair { n: i16, on: bool }
const LEAST: i16 = -3;
fn small(x: u64) -> bool { assert x < 100; return true; }
fn text() -> bytes { return b\"ab\"; }
fn last<const L: usize>(xs: [u16; L]) -> u16 where L >= 1 { return xs[L - 1]; }
protocol P {
    role A { secret k: u64 = 7; public p = Pair { n: LEAST, on: true }; let f: F = 250; }
    role B { secret k: u64 = 7; knows A.p; let xs: [u16; 2] = [1, 513]; let f: F = 1; }
    role C { let k: u64 = 1; }
    step s { A { let x: u64 = 9; } A -> C: x; }
    verify C { assert x == 9; }
    verify {
        assert A.k == B.k;
        assert small(A.x) && B.p.n == LEAST && A.p.on;
        assert last(B.xs) == 513 && A.f + B.f == 0;
        assert text()[A.x - 9] == 97 && len(text()[1..2] + text()) == 3;
    }
}";

#[test]
fn a_global_check_reads_every_type_and_secrets_on_both_engines() {
    let global = |source: &str, script: Script| {
        let program = single(source);
        let run = on_both(&program.direct().unwrap().unwrap(), script);
        let checked = run.entries.iter().any(|e| e.symbol == "verify_global");
        assert_eq!(run.session.global.is_some(), checked);
        run.session
            .global
            .map(|outcome| outcome.map_err(|site| text(&program, site.span).to_string()))
    };
    assert_eq!(global(SHAPES, &[]), Some(Ok(())));
    for (from, to, site) in [
        ("A.k == B.k", "A.k != B.k", "assert A.k != B.k"),
        ("small(A.x)", "small(A.x * 20)", "assert x < 100"),
        (
            "text()[A.x - 9] == 97",
            "text()[A.x - 8] == 97",
            "assert text()[A.x - 8] == 97 && len(text()[1..2] + text()) == 3",
        ),
        (
            "A.f + B.f == 0",
            "A.f == B.f",
            "assert last(B.xs) == 513 && A.f == B.f",
        ),
    ] {
        let changed = SHAPES.replace(from, to);
        assert_eq!(global(&changed, &[]), Some(Err(site.into())), "{to}");
    }
    let other_role_rejects: Script = &[(1, Some(&[0; 8]))];
    assert_eq!(global(SHAPES, other_role_rejects), Some(Ok(())));
    let read = SHAPES.replace("assert A.k == B.k;", "assert A.k == B.k; assert C.k == 1;");
    assert_eq!(global(&read, &[]), Some(Ok(())));
    assert_eq!(global(&read, other_role_rejects), None);
    assert_eq!(global(&read, &[(1, None)]), None);

    let trap = single(&SHAPES.replace("A.k == B.k", "A.x / (A.x - 9) == 1"));
    let direct = trap.direct().unwrap().unwrap();
    let options = InterpOptions::default();
    let stopped = direct_run(&direct, &[], |symbol, args| {
        drive::interpret(direct.program(), &options, symbol, args)
    });
    assert!(stopped.unwrap_err().contains("verify_global"));
    let profile = Profile::default_profile();
    let artifacts = direct.lower(&profile).unwrap();
    let mut vm = Vm::new(&artifacts, profile);
    let stopped = direct_run(&direct, &[], |symbol, args| vm.execute(symbol, args));
    assert!(stopped.unwrap_err().contains("verify_global"));
}

#[test]
fn artifacts_do_not_depend_on_the_checkout() {
    let root = imported();
    let files = [("approval.mb", root.as_str()), ("rules.mb", RULES)];
    let artifacts = |dir: &str| -> Vec<Vec<u8>> {
        let program = load(dir, &files);
        let artifacts = (program.direct().unwrap().unwrap())
            .lower(&Profile::default_profile())
            .unwrap();
        artifacts.all().map(|set| set.bytes.clone()).collect()
    };
    let here = artifacts("");
    assert_eq!(here.len(), 2);
    assert_eq!(artifacts("/srv/b/"), here);
}

#[test]
fn a_direct_run_lexes_no_generated_text() {
    let root = imported();
    let files = [("approval.mb", root.as_str()), ("rules.mb", RULES)];
    let before = lexer::lexed();
    let program = load("", &files);
    let direct = program.direct().unwrap().unwrap();
    on_both(&direct, &[]);
    assert_eq!(lexer::lexed(), before);
    assert_eq!(
        program.sources().paths().collect::<BTreeSet<_>>(),
        BTreeSet::from(["approval.mb", "rules.mb"])
    );
    let legacy = "protocol P { role A {} role B {} step s { A { let x = true; } A -> B: x; } }";
    let g = generate(&parse_str(legacy).unwrap()).unwrap();
    artifact::lower(&g, &Profile::default_profile()).unwrap();
    assert!(lexer::lexed() > before);
}

#[test]
fn a_taken_entry_name_is_unsupported() {
    let named = |name: &str| format!("fn {name}() -> bool {{ return true; }}\n{APPROVAL}");
    let clash = "protocol P { role A {} role A_step_x {} step y { A_step_x { let c = true; } }
         step x_step_y { A { let d = true; } } }";
    let cases = [
        (named("Server_verify"), "`Server_verify`"),
        (named("Client_State"), "`Client_State`"),
        (clash.to_string(), "`A_step_x_step_y_0`"),
    ];
    let whole = APPROVAL.replace(
        "verify Server {",
        "verify { assert Server.ok; } verify Server {",
    );
    let global = [
        (
            format!("fn verify_global() {{}}\n{whole}"),
            "`verify_global`",
        ),
        (
            format!("const state_Server: u8 = 1;\n{whole}"),
            "`state_Server`",
        ),
    ];
    for (source, name) in cases.into_iter().chain(global) {
        let program = single(&source);
        let errors = program.direct().expect_err(name);
        assert_eq!(errors.len(), 1, "{errors:?}");
        assert_eq!(errors[0].code, codes::UNSUPPORTED);
        assert!(errors[0].message.contains(name), "{errors:?}");
    }
}

#[test]
fn exhaustion_is_an_error_and_not_a_rejection() {
    let program = single(APPROVAL);
    let direct = program.direct().unwrap().unwrap();
    let profile = Profile {
        gas_limit: 10,
        ..Profile::default_profile()
    };
    let artifacts = direct.lower(&profile).unwrap();
    let mut vm = Vm::new(&artifacts, profile);
    let error = direct_run(&direct, &[], |s, a| vm.execute(s, a)).unwrap_err();
    assert!(error.contains("OutOfGas"), "{error}");
}

#[test]
fn a_module_without_a_protocol_has_no_entries() {
    assert!(single(RULES).direct().unwrap().is_none());
}

fn record(text: &str) {
    use std::io::Write;
    let path = std::env::var("RECORDS").unwrap() + "/programs.txt";
    let mut file = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .unwrap();
    file.write_all(text.as_bytes()).unwrap();
}
