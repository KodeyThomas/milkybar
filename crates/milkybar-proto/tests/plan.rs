mod common;

use common::expected::{Expected, lines};
use common::replay::{self, Frontend, Root};
use common::{APPROVAL, RULES, imported};
use milkybar_core::ast::Protocol;
use milkybar_core::parser::parse_str;
use milkybar_lang::ir::Stmt;
use milkybar_lang::{codes, preview};
use milkybar_proto::plan::legacy::{Legacy, translate};
use milkybar_proto::plan::{Action, Lifetime, Plan, Program, Rejected, Sequence, compile};
use milkybar_proto::{AssertKind, Channel, EntryKind, Generated, generate};
use milkybar_vm::Profile;

const DUMP: &str = r#"function 0 accepted(enabled: bool) -> bool at approval.mb:1:4
  return enabled at approval.mb:2:5
  called by test "enabled requests pass" at approval.mb:19:11
  called by protocol "Approval" at approval.mb:12:27
test "enabled requests pass" at approval.mb:18:1
  assert accepted(true) at approval.mb:19:5
protocol Approval at approval.mb:5:10
role 0 Client at approval.mb:6:10
role 1 Server at approval.mb:7:10
binding 0 Client.enabled: Bool, session, at approval.mb:10:18
binding 1 Server.enabled: Bool, session, at approval.mb:11:27
binding 2 Server.ok: Bool, session, at approval.mb:12:18
message 0 binding 0 -> binding 1: bool-u8, 1 byte, step submit, at approval.mb:11:27
transition 0 Client_step_submit_0 at approval.mb:10:18
  writes 0
  let enabled: bool = true at approval.mb:10:18
  send 0
transition 1 Server_step_submit_0 at approval.mb:11:27
  receives 0
  writes 1 2
  let ok: bool = accepted(enabled) at approval.mb:12:18
transition 2 Server_verify after 1 at approval.mb:15:21
  reads 2
  assert ok at approval.mb:15:21
"#;

fn load(dir: &str, files: &[(&str, &str)]) -> Result<Program, Rejected> {
    compile(&format!("{dir}{}", files[0].0), |path| {
        let name = path.strip_prefix(dir)?;
        let (_, text) = files.iter().find(|(p, _)| *p == name)?;
        Some(text.to_string())
    })
}

fn single(source: &str) -> Program {
    load("", &[("approval.mb", source)]).unwrap_or_else(|r| panic!("{:?}", r.diagnostics))
}

type Entry = (String, EntryKind, bool, Vec<usize>, Vec<usize>, Vec<usize>);

#[derive(Debug, PartialEq, Eq)]
struct Shape {
    entries: Vec<Entry>,
    messages: Vec<(String, String, String, Option<String>, bool)>,
    draws: Vec<(String, String)>,
    state: Vec<Vec<(String, bool)>>,
}

/// A shape, and what each transition reads and writes.
fn shape_text<C>(shape: &Shape, s: &Sequence<C>) -> String {
    let bindings: Vec<_> = (s.transitions.iter())
        .map(|t| (&t.reads, &t.writes))
        .collect();
    [
        lines(&shape.entries, "entry"),
        lines(&bindings, "reads and writes"),
        lines(&shape.messages, "message"),
        lines(&shape.draws, "draw"),
        lines(&shape.state, "state"),
    ]
    .concat()
}

fn planned<C>(s: &Sequence<C>) -> Shape {
    let owner = |b: usize| s.roles[s.bindings[b].role].clone();
    Shape {
        entries: (s.transitions.iter())
            .map(|t| {
                let sends = (t.body.iter())
                    .filter_map(|a| match a {
                        Action::Send(id) => Some(*id),
                        Action::Draw(_) | Action::Compute(_) => None,
                    })
                    .collect();
                (
                    s.symbol(t),
                    t.kind.clone(),
                    t.after.is_some(),
                    t.receives.clone(),
                    sends,
                    t.draws.clone(),
                )
            })
            .collect(),
        messages: (s.messages.iter())
            .map(|m| {
                let name = s.bindings[m.source].name.clone();
                assert_eq!(name, s.bindings[m.target].name);
                (
                    owner(m.source),
                    owner(m.target),
                    name,
                    m.step.clone(),
                    m.reveal,
                )
            })
            .collect(),
        draws: (s.draws.iter())
            .map(|drawn| drawn.binding().unwrap())
            .map(|b| (owner(b), s.bindings[b].name.clone()))
            .collect(),
        state: (0..s.roles.len())
            .map(|role| {
                (s.bindings.iter().filter(|b| b.role == role))
                    .map(|b| (b.name.clone(), b.lifetime == Lifetime::Persistent))
                    .collect()
            })
            .collect(),
    }
}

fn generated(g: &Generated) -> Shape {
    let ids = |slots: &[milkybar_proto::Slot]| slots.iter().map(|s| s.message).collect();
    Shape {
        entries: (g.schedule.iter())
            .map(|c| &g.roles[c.role].entries[c.entry])
            .map(|e| {
                (
                    e.symbol.clone(),
                    e.kind.clone(),
                    e.takes_state,
                    ids(&e.inbox),
                    ids(&e.outbox),
                    e.draws.clone(),
                )
            })
            .collect(),
        messages: (g.messages.iter())
            .map(|m| {
                let (step, reveal) = match &m.channel {
                    Channel::Wire { step, reveal, .. } => (Some(step.clone()), *reveal),
                    Channel::Known => (None, false),
                };
                (m.from.clone(), m.to.clone(), m.var.clone(), step, reveal)
            })
            .collect(),
        draws: (g.draws.iter())
            .map(|d| (d.role.clone(), d.var.clone()))
            .collect(),
        state: (g.roles.iter())
            .map(|r| {
                (r.state.iter())
                    .map(|v| (v.name.clone(), v.persistent))
                    .collect()
            })
            .collect(),
    }
}

#[test]
fn c01_approval_dump_shows_one_shared_function_and_three_entries() {
    assert_eq!(single(APPROVAL).to_string(), DUMP);
}

#[test]
fn c02_imported_approval_has_the_same_plan_in_every_checkout() {
    let root = imported();
    let files = [("approval.mb", root.as_str()), ("rules.mb", RULES)];
    let here = load("", &files).expect("compiles");
    assert_eq!(here.checked().functions.len(), 1);
    assert_eq!(here.checked().program.tests.len(), 1);
    let plan = here.plan().expect("a plan");
    let local = single(APPROVAL);
    assert_eq!(
        planned(&plan.sequence),
        planned(&local.plan().unwrap().sequence)
    );
    for dir in ["/home/a/milkybar/", "/srv/b/", "work/"] {
        let there = load(dir, &files).expect("compiles");
        assert_eq!(there.to_string(), here.to_string());
        assert_eq!(
            milkybar_lang::pretty_program(&there.checked().program),
            milkybar_lang::pretty_program(&here.checked().program)
        );
    }
}

#[test]
fn rejected_programs_have_no_plan() {
    let private = [("approval.mb", &*imported()), ("rules.mb", &RULES[4..])];
    let errors = load("", &private).expect_err("C03").diagnostics;
    assert!(errors.iter().all(|d| d.code == codes::PRIVATE_ITEM));
    let unsent = APPROVAL.replace("        Client -> Server: enabled;\n", "");
    let errors = load("", &[("approval.mb", &unsent)])
        .expect_err("C04")
        .diagnostics;
    assert_eq!(errors.len(), 1);
    assert_eq!(errors[0].code, codes::UNKNOWN_NAME);
}

#[test]
fn a_module_without_a_protocol_has_no_plan() {
    let program = single(RULES);
    assert!(program.plan().is_none());
    assert!(!program.to_string().contains("protocol"));
    let root = format!("import \"approval.mb\" as a;\n{RULES}");
    let program = load("", &[("root.mb", &root), ("approval.mb", APPROVAL)]).expect("compiles");
    assert!(program.plan().is_none());
}

#[test]
fn preview_entry_boundaries_match_the_generator() {
    let cases = [
        (
            "Client { let x = true; } Client -> Server: x; Server { let ok = x; }",
            "verify Server { assert ok; }",
            vec!["Client_step_s_0", "Server_step_s_0", "Server_verify"],
        ),
        (
            "Client { let x = true; let y = false; } Client -> Server: x; Client -> Server: y;
             Server { let ok = x == y; }",
            "",
            vec!["Client_step_s_0", "Server_step_s_0"],
        ),
        (
            "Client { let x = true; let y = false; } Client -> Server: x; Server { let a = x; }
             Client -> Server: y; Server { let b = y; }",
            "verify Server { assert a; } verify Client { assert x; } verify Server { assert b; }",
            vec![
                "Client_step_s_0",
                "Server_step_s_0",
                "Server_step_s_1",
                "Server_verify",
                "Client_verify",
            ],
        ),
        (
            "Client { let x = true; } Client -> Server: x; Server { let y = x; }
             Server -> Client: y; Client { let z = y; } Client -> Server: z;
             } step t { Server { let w = z; } Server -> Client: w;",
            "",
            vec![
                "Client_step_s_0",
                "Server_step_s_0",
                "Client_step_s_1",
                "Server_step_s_1",
                "Server_step_t_0",
                "Client_step_t_0",
            ],
        ),
        (
            "Server { let s = true; } Client { let x = true; } Client -> Server: x;
             } step t { Server { let u = x; } Client { let v = x; }",
            "",
            vec![
                "Server_step_s_0",
                "Client_step_s_0",
                "Server_step_s_1",
                "Server_step_t_0",
                "Client_step_t_0",
            ],
        ),
    ];
    let expected = Expected::read("plan", "case");
    for (case, (body, verify, symbols)) in cases.into_iter().enumerate() {
        let source = format!(
            "protocol P {{ role Client {{}} role Server {{}} step s {{ {body} }} {verify} }}"
        );
        let program = single(&source);
        let s = &program.plan().expect("a plan").sequence;
        let found: Vec<_> = s.transitions.iter().map(|t| s.symbol(t)).collect();
        assert_eq!(found, symbols, "{source}");
        let legacy = parse_str(&source).expect("the legacy parser accepts it");
        let g = generate(&legacy).expect("generates");
        assert_eq!(planned(s), generated(&g), "{source}");
        let translated = translate(&legacy).expect("translates").sequence;
        assert_eq!(s.transitions.len(), translated.transitions.len());
        for (a, b) in s.transitions.iter().zip(&translated.transitions) {
            assert_eq!((&a.reads, &a.writes), (&b.reads, &b.writes), "{source}");
        }
        expected.same(
            &case.to_string(),
            &shape_text(&generated(&g), &translated),
            &shape_text(&planned(s), s),
        );
    }
    expected.finish();
}

fn runs(proto: &Protocol) -> bool {
    let schemes = ["ecdsa_secp256k1", "ml_kem_512", "ml_kem_768", "ml_kem_1024"];
    (proto.prims.iter()).all(|prim| !schemes.contains(&&*prim.scheme.name))
}

#[test]
fn legacy_plans_match_the_generator() {
    let mut translated = 0;
    for (name, _, proto) in &common::checked() {
        let plan = translate(proto).unwrap_or_else(|d| panic!("{name}: {}", d.message));
        translated += 1;
        let g = match generate(proto) {
            Ok(g) => g,
            Err(d) => {
                assert!(!runs(proto), "{name}: {}", d.message);
                continue;
            }
        };
        assert!(runs(proto), "{name}");
        assert_eq!(planned(&plan.sequence), generated(&g), "{name}");
        assert_eq!(plan.goals.len(), g.goals.len(), "{name}");
        assert_eq!(plan.threat.is_some(), g.threat.is_some(), "{name}");
        assert_global(name, &plan, &g);
        let sites = (plan.sequence.computations.iter())
            .chain(plan.global.iter().flat_map(|global| &global.asserts))
            .collect::<Vec<_>>();
        for site in g.asserts.iter().filter(|a| a.kind == AssertKind::Protocol) {
            let held = (sites.iter()).any(|s| s.start <= site.span.start && site.span.end <= s.end);
            assert!(held, "{name}: {:?}", site.span);
        }
    }
    assert!(translated >= 100, "only {translated} translated");
}

fn assert_global(name: &str, plan: &Legacy<'_>, g: &Generated) {
    let roles = plan.global.as_ref().map(|global| {
        let mut roles: Vec<_> = (global.reads.iter())
            .map(|&b| plan.sequence.bindings[b].role)
            .collect();
        roles.sort_unstable();
        roles.dedup();
        roles
    });
    let expected = g.global_verify.as_ref().map(|v| v.roles.clone());
    assert_eq!(roles, expected, "{name}");
}

/// Whether only the engine input and the record of a replay have this binding.
fn is_part_of_a_call(binding: &str) -> bool {
    binding.starts_with('$')
}

#[test]
fn unified_records_match_their_plans() {
    let compared = replay::in_parallel(&replay::examples(), |(name, source)| {
        let root = Frontend::Unified.read(source).ok()?;
        let (g, _) = root.lowered(&Profile::default_profile())?;
        let Root::Unified(program) = &root else {
            unreachable!("a unified root")
        };
        let plan = program.plan().unwrap();
        let s = &plan.sequence;
        if (s.bindings.iter()).any(|b| preview::is_misplaced_draw(&b.name)) {
            return None;
        }
        let mut recorded = generated(&g);
        for state in &mut recorded.state {
            state.retain(|(binding, _)| !is_part_of_a_call(binding));
        }
        assert_eq!(planned(s), recorded, "{name}");
        assert_eq!(plan.engine_input.goals.len(), g.goals.len(), "{name}");
        let declared = plan.engine_input.threat.is_some();
        assert_eq!(declared, g.threat.is_some(), "{name}");
        let reads = plan.global.as_ref().map(|global| global.roles(s));
        let expected = g.global_verify.as_ref().map(|v| v.roles.clone());
        assert_eq!(reads, expected, "{name}");
        let checks = plan.global.iter().flat_map(|global| &global.asserts);
        let spans: Vec<_> = (s.computations.iter().chain(checks))
            .map(Stmt::span)
            .collect();
        for site in g.asserts.iter().filter(|a| a.kind == AssertKind::Protocol) {
            let held = (spans.iter()).any(|s| s.start <= site.span.start && site.span.end <= s.end);
            assert!(held, "{name}: {:?}", site.span);
        }
        Some(())
    });
    let compared = compared.into_iter().flatten().count();
    assert!(compared >= 130, "only {compared} records");
}

const SEQUENCE: &str = include_str!("../../../examples/state/sequence.mb");

#[test]
fn a_persistent_update_is_visible_to_the_send_after_it() {
    let proto = parse_str(SEQUENCE).unwrap();
    let s = translate(&proto).unwrap().sequence;
    let set = SEQUENCE.find("set seq").unwrap();
    updates_before_it_sends(&s, |computation| computation.start == set);
}

#[test]
fn a_unified_persistent_update_is_visible_to_the_send_after_it() {
    let program = replay::load(SEQUENCE, milkybar_lang::module::std_file).unwrap();
    let s = &program.plan().unwrap().sequence;
    let set = SEQUENCE.find("set seq").unwrap();
    let statement = set..set + "set seq = seq + 1;".len();
    updates_before_it_sends(s, |computation| {
        statement.contains(&computation.span().start)
    });
}

fn updates_before_it_sends<C>(s: &Sequence<C>, is_update: impl Fn(&C) -> bool) {
    let seq = s.binding(0, "seq").unwrap();
    assert_eq!(s.bindings[seq].lifetime, Lifetime::Persistent);
    let client = s
        .transitions
        .iter()
        .find(|t| s.symbol(t) == "Client_step_send_0")
        .unwrap();
    assert!(client.reads.contains(&seq) && client.writes.contains(&seq));
    let set = client
        .body
        .iter()
        .position(|a| matches!(a, Action::Compute(id) if is_update(&s.computations[*id])));
    let send = client
        .body
        .iter()
        .position(|a| matches!(a, Action::Send(id) if s.messages[*id].source == seq));
    assert!(set.is_some() && set < send);
    let server = s.binding(1, "seq").unwrap();
    assert_ne!(seq, server);
    assert_eq!(s.bindings[server].lifetime, Lifetime::Session);
}

#[test]
fn malformed_plans_fail_validation() {
    let program = single(APPROVAL);
    let plan = program.plan().unwrap();
    let check = |plan: &Plan| plan.validate("approval.mb", program.checked());
    assert!(check(plan).is_ok());
    let rename = |stmt: &mut Stmt, to: &str| match stmt {
        Stmt::Let {
            value: milkybar_lang::ir::Expr::Call { name, .. },
            ..
        } => *name = to.into(),
        _ => panic!("a call"),
    };
    type Break = fn(&mut Plan);
    let cases: [(&str, Break); 10] = [
        ("has no owner", |p| p.sequence.transitions[1].role = 9),
        ("belongs to another role", |p| {
            p.sequence.messages[0].source = 1;
        }),
        ("does not exist", |p| {
            p.sequence.transitions[1].receives = vec![7];
        }),
        ("received before its send", |p| {
            p.sequence.transitions.swap(0, 1);
            p.sequence.transitions[1].after = None;
        }),
        ("skips its role's previous one", |p| {
            p.sequence.transitions[2].after = None;
        }),
        ("state it does not declare", |p| {
            p.sequence.transitions[2].reads.clear();
        }),
        ("occurs twice", |p| {
            p.sequence.transitions[0].body.push(Action::Send(0));
        }),
        ("is missing", |p| {
            p.sequence.transitions.pop();
        }),
        ("changes type in transit", |p| {
            p.types[1] = milkybar_proto::Ty::Counter;
        }),
        ("layout does not match", |p| {
            p.types.pop();
        }),
    ];
    for (reason, corrupt) in cases {
        let mut broken = plan.clone();
        corrupt(&mut broken);
        let error = check(&broken).expect_err(reason);
        assert!(error.message.contains(reason), "{reason}: {error:?}");
    }
    let whole = single(&APPROVAL.replace(
        "verify Server {",
        "verify { assert Client.enabled == Server.ok; }\n    verify Server {",
    ));
    let global: [(&str, Break); 4] = [
        ("whole protocol is missing", |p| p.global = None),
        ("state it does not declare", |p| {
            p.global.as_mut().unwrap().reads.pop();
        }),
        ("only asserts", |p| {
            let stmt = p.sequence.computations[0].clone();
            p.global.as_mut().unwrap().asserts[0] = stmt;
        }),
        ("is not bound", |p| p.sequence.roles[0] = "Other".into()),
    ];
    for (reason, corrupt) in global {
        let mut broken = whole.plan().unwrap().clone();
        corrupt(&mut broken);
        let error = broken.validate("approval.mb", whole.checked());
        let error = error.expect_err(reason);
        assert!(error.message.contains(reason), "{reason}: {error:?}");
    }
    let mut broken = plan.clone();
    rename(&mut broken.sequence.computations[1], "missing");
    let error = check(&broken).expect_err("unknown callee");
    assert!(error.message.contains("does not exist"), "{error:?}");
    let private = plan.validate("other.mb", program.checked());
    assert!(private.expect_err("private").message.contains("is private"));
}

#[test]
fn a_dump_shows_the_check_of_the_whole_protocol() {
    let program = single(
        "protocol P { role A { let a = true; } role B { let a = false; }
  verify { assert B.a != A.a; }
  verify B {}
  verify { assert A.a; } }",
    );
    let dump = program.to_string();
    let end = "transition 2 B_verify after 1 at approval.mb:3:3
verify every role
  reads 1 0
  assert (B.a != A.a) at approval.mb:2:12
  assert A.a at approval.mb:4:12
";
    assert!(dump.ends_with(end), "{dump}");
}

#[test]
fn a_dump_shows_nested_statements_and_constants() {
    let program = single(
        "const N: u8 = 2;
fn f(x: u8) {
    if x > N { return; } else if x == 0 { assert false; } else { f2(); }
}
fn f2() { for i in 0..N { let mut y = [i; 2]; y[1] = N; } }
protocol P { role A {} step s { A { let mut n = N; { n = n + 1; } f(n); } } }",
    );
    let dump = program.to_string();
    let shown = |text: &str| assert!(dump.contains(text), "{text}\n{dump}");
    shown("const N: u8 = 0x2 at approval.mb:1:");
    shown(
        "  if (x > N) at approval.mb:3:5\n    return at approval.mb:3:16\n  else\n    if (x == 0x0) at approval.mb:3:",
    );
    shown("      assert false at approval.mb:3:");
    shown("    else\n      f2() at approval.mb:3:");
    shown("  for i: u8 in 0x0..N at approval.mb:5:11\n    let mut y: [u8; 2] = [i; 2] at");
    shown("    y[0x1] = N at approval.mb:5:");
    shown("  writes 0\n  let mut n: u8 = N at");
    shown("  block at approval.mb:6:");
    shown("    n = (n + 0x1) at approval.mb:6:");
}
