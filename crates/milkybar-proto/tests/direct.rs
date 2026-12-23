mod common;

use std::collections::BTreeSet;

use common::expected::{self, Expected, without_code};
use common::{APPROVAL, RULES, imported};
use milkybar_lang::{InterpOptions, Span, codes, ir, lexer};
use milkybar_lower::{DifferentialVerdict, InterpTestOutcome, run_tests_differential};
use milkybar_proto::artifact::{Artifacts, Vm};
use milkybar_proto::drive::{self, Abort, Session, Stop};
use milkybar_proto::plan::{Direct, Program, Site, compile};
use milkybar_proto::{AssertKind, manifest};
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

/// Requires that each instruction of an entry belongs to a statement of the protocol, or to the
/// block of an entry without statements, that each statement and message has an instruction, and
/// that each rejection tag names its function.
fn assert_attributed(source: &str, program: &Program, artifacts: &Artifacts) {
    let plan = program.plan().unwrap();
    let checks = plan.global.iter().flat_map(|global| &global.asserts);
    let computed = plan.sequence.computations.iter().chain(checks);
    let sent = plan.sequence.messages.iter().map(|message| message.span);
    let statements: Vec<_> = computed.map(ir::Stmt::span).chain(sent).collect();
    let empty: Vec<_> = (plan.sequence.transitions.iter())
        .filter(|entry| entry.body.is_empty())
        .map(|entry| entry.span)
        .collect();
    let mut attributed = vec![false; statements.len()];
    for set in artifacts.all() {
        let entries: BTreeSet<_> = (set.functions.iter())
            .filter(|f| set.entries.iter().any(|entry| entry.symbol == f.name))
            .map(|f| f.vm_index)
            .collect();
        assert_eq!(entries.len(), set.entries.len(), "{source}");
        let mut positions = (set.source_map.iter())
            .filter(|pos| entries.contains(&pos.function))
            .peekable();
        assert!(positions.peek().is_some(), "{source}");
        for pos in positions {
            let mut is_inside = empty.contains(&pos.span);
            for (statement, found) in statements.iter().zip(&mut attributed) {
                if statement.start <= pos.span.start && pos.span.end <= statement.end {
                    (*found, is_inside) = (true, true);
                }
            }
            let at = &source[pos.span.start..pos.span.end];
            assert!(is_inside, "{source}: pc {} is at `{at}`", pos.pc);
        }
        for entry in &set.entries {
            assert_eq!(entry.nrets, 0, "{source}");
            for tag in &entry.rejection_tags {
                let mut functions = set.functions.iter();
                let is_named =
                    functions.any(|f| (f.vm_index, &f.name) == (tag.scope, &tag.function));
                assert!(is_named, "{source}: {tag:?}");
            }
        }
    }
    for (statement, found) in statements.iter().zip(attributed) {
        let text = &source[statement.start..statement.end];
        assert!(found, "{source}: no instruction of `{text}`");
    }
}

#[test]
fn entries_have_the_kept_layouts_manifests_and_sessions() {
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
        expected.same(
            &format!("{case} layout"),
            &expected::layout(
                &direct.roles,
                &direct.messages,
                &direct.schedule,
                direct.global_verify.as_ref(),
            ),
        );

        let artifacts = direct.lower(&profile).unwrap();
        let manifest = manifest::direct_to_json(&direct, &artifacts, &profile).unwrap();
        let (manifest, _) = manifest.split_once("\"source_map\"").unwrap();
        expected.same(&format!("{case} manifest"), &without_code(manifest));
        assert_attributed(&source, &program, &artifacts);
        let again = direct.lower(&profile).unwrap();
        for (first, second) in artifacts.all().zip(again.all()) {
            assert_eq!(first.bytes, second.bytes, "{source}");
        }

        let bytes: [Option<&[u8]>; 4] = [Some(&[0]), Some(&[1]), Some(&[2]), None];
        let changed = (0..direct.messages.len()).flat_map(|m| bytes.map(|b| vec![(m, b)]));
        let scripts = std::iter::once(Vec::new()).chain(changed);
        let sessions: String = scripts
            .map(|script| run_text(&script, &on_both(&direct, &script)))
            .collect();
        expected.same(&format!("{case} sessions"), &sessions);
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
    milkybar_lang::compile(RULES).unwrap();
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
