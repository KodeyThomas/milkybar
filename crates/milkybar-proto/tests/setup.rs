use milkybar_core::drbg::Sha256CtrDrbg;
use milkybar_host::oracle::{self, RunOptions};
use milkybar_lang::{InterpOptions, Span, codes};
use milkybar_proto::artifact::Vm;
use milkybar_proto::drive::{self, Abort, Interp, Session, interpret};
use milkybar_proto::plan::{Direct, Program, Rejected, Site, compile};
use milkybar_proto::{Channel, DRAW_LEN, Draw, EntryKind, generate};
use milkybar_vm::Profile;
use rand_core::RngCore;

const SEED: [u8; 32] = [0x5a; 32];

struct Stream {
    rng: Sha256CtrDrbg,
    taken: Vec<(usize, Vec<u8>)>,
}

impl Stream {
    fn new() -> Self {
        let rng = Sha256CtrDrbg::new(SEED);
        Self {
            rng,
            taken: Vec::new(),
        }
    }

    fn draw(&mut self, id: usize, draw: &Draw) -> [u8; DRAW_LEN] {
        let mut slot = [0; DRAW_LEN];
        self.rng.fill_bytes(&mut slot[..draw.len]);
        self.taken.push((id, slot[..draw.len].to_vec()));
        slot
    }
}

struct Recorder(Stream);

impl RngCore for Recorder {
    fn next_u32(&mut self) -> u32 {
        unreachable!("the runtime draws through fill_bytes")
    }

    fn next_u64(&mut self) -> u64 {
        unreachable!("the runtime draws through fill_bytes")
    }

    fn fill_bytes(&mut self, dest: &mut [u8]) {
        self.0.rng.fill_bytes(dest);
        let id = self.0.taken.len();
        self.0.taken.push((id, dest.to_vec()));
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core::Error> {
        self.fill_bytes(dest);
        Ok(())
    }
}

impl rand_core::CryptoRng for Recorder {}

type Deliver = dyn Fn(usize, &[u8]) -> Option<Vec<u8>>;

type Run = (Result<Session<Site>, String>, Vec<(usize, Vec<u8>)>);

fn load(source: &str) -> Result<Program, Rejected> {
    compile("setup.mb", |path| {
        (path == "setup.mb").then(|| source.to_string())
    })
}

fn program(source: &str) -> Program {
    load(source).unwrap_or_else(|r| panic!("{source}: {:?}", r.diagnostics))
}

fn profiles() -> [Profile; 2] {
    [Profile::default_profile(), Profile::researcher(1 << 30)]
}

fn run_with(program: &Program, network: &Deliver) -> Run {
    let direct = program.direct().unwrap().unwrap();
    let options = InterpOptions::default();
    let mut stream = Stream::new();
    let session = direct.run_with(
        |symbol, args| interpret(direct.program(), &options, symbol, args),
        &mut |id| Ok(stream.draw(id, &direct.draws[id])),
        &mut |id, bytes| network(id, bytes),
    );
    for profile in profiles() {
        let artifacts = direct.lower(&profile).unwrap();
        let mut vm = Vm::new(&artifacts, profile);
        let mut compiled = Stream::new();
        let on_vm = direct.run_with(
            |symbol, args| vm.execute(symbol, args),
            &mut |id| Ok(compiled.draw(id, &direct.draws[id])),
            &mut |id, bytes| network(id, bytes),
        );
        assert_eq!(on_vm.is_ok(), session.is_ok());
        if session.is_ok() {
            assert_eq!(on_vm, session);
        }
        assert_eq!(compiled.taken, stream.taken);
    }
    (session, stream.taken)
}

fn run(source: &str) -> (Session<Site>, Vec<(usize, Vec<u8>)>) {
    let (session, taken) = run_with(&program(source), &|_, bytes| Some(bytes.to_vec()));
    (session.unwrap_or_else(|e| panic!("{source}: {e}")), taken)
}

fn unified(legacy: &str) -> String {
    let mut out = legacy.replace(": Bool", ": bool");
    while let Some(start) = out.find("Bytes<") {
        let end = start + out[start..].find('>').unwrap();
        let ty = format!("[u8; {}]", &out[start + "Bytes<".len()..end]);
        out.replace_range(start..=end, &ty);
    }
    out
}

const EQUIVALENT: [&str; 6] = [
    "protocol P {
        role A { secret k = random(Bytes<32>); let same = k == k; public p = random(Bytes<16>); }
        role B { knows A.p; nonce n = random(Bytes<64>); let q = p; }
        step s { A { let ok = true; } A -> B: ok; }
        verify A { assert same; assert k == k; }
        verify B { assert ok; assert q == p; }
    }",
    "protocol P {
        role A { let one = true; knows B.x; secret a = random(Bytes<5>); public z = random(Bytes<3>); }
        role B { public x = random(Bytes<7>); let y = random(Bytes<1>); knows A.z; let w = random(Bytes<2>); }
        role C { let c = random(Bytes<9>); knows A.z; let d = random(Bytes<4>); }
        step s { C { let ok = d == d; } A { let fine = one; } A -> C: fine; }
        verify A { assert x == x; }
        verify C { assert fine; assert z == z; assert ok; }
    }",
    "protocol P {
        role A { public first = random(Bytes<8>); }
        role B { knows A.first; }
        step s {
            A { let a = random(Bytes<6>); let go = true; }
            B { let b = random(Bytes<10>); }
            A { secret c = random(Bytes<11>); }
            A -> B: go;
            B { nonce d = random(Bytes<12>); let back = go; }
            B -> A: back;
        }
        step t { A { let e = random(Bytes<13>); let same = e == e; } B { let f = random(Bytes<14>); } }
        verify A { assert back; assert same; assert a == a; }
        verify B { assert first == first; assert f == f; assert b == b; }
    }",
    "protocol P {
        role A { knows C.x; public a = random(Bytes<2>); }
        role B { knows A.a; public b = random(Bytes<3>); }
        role C { public x = random(Bytes<4>); knows B.b; secret c = random(Bytes<5>); }
        step s { A { let ok = true; } A -> B: ok; B -> C: ok; }
        verify C { assert ok; assert c == c; assert b == b; }
    }",
    "protocol P {
        role A { secret no = random(Bytes<32>); public other = random(Bytes<32>); }
        role B { }
        step s { A { let ok = true; } A -> B: ok; A { assert no == other; } }
        verify A { assert ok; }
        verify B { assert ok; }
    }",
    "protocol P {
        role A { secret k = random(Bytes<32>); public other = random(Bytes<32>); }
        role B { knows A.other; }
        step s { A { let ok = true; } A -> B: ok; B { secret mine = random(Bytes<32>); } }
        verify A { assert k == other; }
        verify B { assert mine == other; }
    }",
];

#[test]
fn setup_and_draws_match_the_legacy_protocol() {
    for legacy in EQUIVALENT {
        let parsed = milkybar_core::parser::parse_str(legacy).unwrap();
        let errors: Vec<_> = (milkybar_core::analyzer::analyze(&parsed).into_iter())
            .filter(|d| d.severity == milkybar_core::span::Severity::Error)
            .collect();
        assert!(errors.is_empty(), "{legacy}: {errors:?}");
        let g = generate(&parsed).unwrap();
        let mut stream = Stream::new();
        let slots: Vec<_> = (g.draws.iter().enumerate())
            .map(|(id, draw)| stream.draw(id, draw))
            .collect();
        let mut interp = Interp::new(&g, InterpOptions::default()).unwrap();
        let old = drive::run(&g, &mut interp, &slots, &mut |_, b| Some(b.to_vec())).unwrap();

        let mut oracle = Recorder(Stream::new());
        let _ = oracle::run(&parsed, &RunOptions::default(), &mut oracle).unwrap();
        assert_eq!(oracle.0.taken, stream.taken, "{legacy}");

        let source = unified(legacy);
        let program = program(&source);
        let direct = program.direct().unwrap().unwrap();
        let (new, taken) = run(&source);
        let named = |draws: &[Draw]| -> Vec<_> {
            (draws.iter())
                .map(|d| (d.role.clone(), d.var.clone(), d.step.clone(), d.len))
                .collect()
        };
        assert_eq!(named(&direct.draws), named(&g.draws), "{legacy}");
        assert_eq!(taken, stream.taken, "{legacy}");
        assert_eq!(new.states, old.states, "{legacy}");
        assert_eq!(new.sent, old.sent, "{legacy}");
        assert_eq!(new.delivered, old.delivered, "{legacy}");
        assert_eq!(new.accepted, old.accepted, "{legacy}");
        assert_eq!(
            new.aborted.iter().map(Option::is_some).collect::<Vec<_>>(),
            old.aborted.iter().map(Option::is_some).collect::<Vec<_>>(),
            "{legacy}"
        );
        for (new, old) in direct.roles.iter().zip(&g.roles) {
            assert_eq!(new.labels, old.labels, "{legacy}");
            let kinds = |role: &milkybar_proto::Role| -> Vec<_> {
                role.entries.iter().map(|e| e.kind.clone()).collect()
            };
            assert_eq!(kinds(new), kinds(old), "{legacy}");
        }
    }
}

#[test]
fn every_type_decodes_its_draw() {
    let source = "protocol P {
        role A { public b = random(bool); public i8 = random(u8); public i16 = random(u16);
          public i32 = random(u32); public i64 = random(u64); public i128 = random(u128);
          public i256 = random(u256); public a1 = random([u8; 1]); public a64 = random([u8; 64]); }
        role B { knows A.b; knows A.i8; knows A.i16; knows A.i32; knows A.i64; knows A.i128;
          knows A.i256; knows A.a1; knows A.a64; }
        step s { A { let on = true; } }
        verify B { assert i16 == i16; } }";
    let (session, taken) = run(source);
    let lens: Vec<_> = taken.iter().map(|(_, bytes)| bytes.len()).collect();
    assert_eq!(lens, [1, 1, 2, 4, 8, 16, 32, 1, 64]);
    let mut want: Vec<_> = taken.iter().map(|(_, bytes)| bytes.clone()).collect();
    want[0][0] &= 1;
    let delivered: Vec<_> = session.delivered.into_iter().flatten().collect();
    assert_eq!(delivered, want);
}

#[test]
fn a_bool_draw_takes_the_low_bit() {
    let source = "protocol P { role A { public b = random(bool); } role B { knows A.b; }
        step s { A { let on = true; } } }";
    let program = program(source);
    let direct = program.direct().unwrap().unwrap();
    for (byte, bit) in [(0, 0), (1, 1), (2, 0), (0xfe, 0), (0xff, 1)] {
        let session = direct
            .run_with(
                |symbol, args| interpret(direct.program(), &InterpOptions::default(), symbol, args),
                &mut |_| {
                    let mut slot = [0xaa; DRAW_LEN];
                    slot[0] = byte;
                    Ok(slot)
                },
                &mut |_, bytes| Some(bytes.to_vec()),
            )
            .unwrap();
        assert_eq!(session.delivered[0], Some(vec![bit]), "{byte}");
    }
}

fn step_draws(rejects: &str) -> String {
    format!(
        "protocol P {{ role A {{ let base = random(u8); }} role B {{ }} role C {{ }}
            step s {{ A {{ let ok = true; }} A -> B: ok;
              B {{ {rejects} let b = random(u16); }} }}
            step t {{ C {{ let go = 1u8; }} C -> B: go; B {{ let later = random(u32); }} }}
            step u {{ C {{ let c = random(u64); }} }} }}"
    )
}

#[test]
fn skipped_draws_consume_nothing_and_a_rejection_never_rewinds() {
    let (session, taken) = run(&step_draws("assert ok;"));
    assert_eq!(session.aborted, [None, None, None]);
    let ids = |taken: &[(usize, Vec<u8>)]| taken.iter().map(|t| t.0).collect::<Vec<_>>();
    assert_eq!(ids(&taken), [0, 1, 2, 3]);

    let (session, taken) = run(&step_draws("assert !ok;"));
    assert!(matches!(session.aborted[1], Some(Abort::Rejected(_))));
    assert_eq!(ids(&taken), [0, 1, 3]);
    let mut stream = vec![0; 1 + 2 + 8];
    Sha256CtrDrbg::new(SEED).fill_bytes(&mut stream);
    let bytes: Vec<_> = taken.into_iter().flat_map(|(_, bytes)| bytes).collect();
    assert_eq!(bytes, stream);

    let program = program(&step_draws("assert ok;"));
    let (session, taken) = run_with(&program, &|id, bytes| (id != 0).then(|| bytes.to_vec()));
    assert!(matches!(
        session.unwrap().aborted[1],
        Some(Abort::Blocked(0))
    ));
    assert_eq!(ids(&taken), [0, 3]);
}

#[test]
fn a_setup_trap_stops_the_session() {
    for (body, reason) in [
        ("let zero = 0u8; public x = 1u8 / zero;", "DivisionByZero"),
        ("let big = 255u8; public x = big + 1;", "ArithmeticOverflow"),
    ] {
        let source = format!(
            "protocol P {{ role A {{ {body} }} role B {{ knows A.x; }}
                step s {{ B {{ let on = true; }} }} }}"
        );
        let (session, _) = run_with(&program(&source), &|_, bytes| Some(bytes.to_vec()));
        let error = session.unwrap_err();
        assert!(error.contains(reason), "{error}");
    }
}

#[test]
fn a_withheld_import_blocks_the_importer() {
    let source =
        "protocol P { role A { public x = random(u8); } role B { knows A.x; let y = random(u8); }
        step s { A { let on = true; } } verify A { assert on; } verify B { assert x == x; } }";
    let (session, taken) = run_with(&program(source), &|_, _| None);
    let session = session.unwrap();
    assert_eq!(session.aborted, [None, Some(Abort::Blocked(0))]);
    assert_eq!(session.accepted, [true, false]);
    assert_eq!(taken.len(), 1);
}

fn refusals(source: &str) -> Vec<(&'static str, String, Span)> {
    let Err(rejected) = load(source) else {
        panic!("accepted: {source}");
    };
    (rejected.diagnostics.into_iter())
        .map(|d| (d.code, d.message, d.span))
        .collect()
}

#[test]
fn a_value_that_depends_on_a_draw_or_a_secret_is_never_sent() {
    let functions = "struct Pair { a: u8, b: bool } struct Deep { p: Pair, q: [u8; 2] }
        fn id(x: u8) -> u8 { return x; } fn first(x: u8, y: u8) -> u8 { return x; }
        fn make(x: u8) -> Pair { return Pair { a: x, b: true }; }
        fn zero(x: u8) -> u8 { return 0; }";
    let flows = [
        ("", "let v = k;"),
        ("", "let v = id(k);"),
        ("", "let v = first(1, k);"),
        ("", "let v = zero(k);"),
        ("", "let v = k ^ k;"),
        ("", "let v = k == 1;"),
        ("", "let v = true && k == 1;"),
        ("", "let v = ~k;"),
        ("", "let v = [k, 1];"),
        ("", "let v = [k; 3];"),
        ("", "let v = [k, 1][1];"),
        ("", "let v = Pair { a: k, b: true };"),
        ("", "let v = Pair { a: k, b: true }.b;"),
        ("", "let v = make(k).a;"),
        ("", "let v = Deep { p: make(k), q: [0, 1] }.q;"),
        ("", "let one = k; let two = one; let v = two;"),
        ("let one = k; let two = [one; 2];", "let v = two[0];"),
        ("let v = k;", ""),
        ("", "let v = k as u16;"),
    ];
    let sources = [
        "secret k = random(u8);",
        "nonce k = random(u8);",
        "let k = random(u8);",
        "public k = random(u8);",
        "secret k = 7u8;",
    ];
    for source in sources {
        for (setup, step) in flows {
            for in_step in [false, true] {
                let (body, step) = if in_step {
                    if !setup.is_empty() {
                        continue;
                    }
                    (String::new(), format!("{source} {step}"))
                } else {
                    (format!("{source} {setup}"), step.to_string())
                };
                let text = format!(
                    "{functions} protocol P {{ role A {{ {body} }} role B {{ }}
                        step s {{ A {{ let on = true; {step} }} A -> B: v; }} }}"
                );
                let found = refusals(&text);
                let [(code, message, span)] = found.as_slice() else {
                    panic!("{text}: {found:?}");
                };
                assert_eq!(*code, codes::UNSUPPORTED, "{text}: {message}");
                assert!(message.starts_with("sending `v`"), "{message}");
                assert!(
                    span.start >= text.find("A -> B").unwrap(),
                    "{text}: {span:?}"
                );
            }
        }
    }
}

#[test]
fn an_imported_draw_is_not_sent_on() {
    for (owner, value) in [
        ("public x = random(u8);", "x"),
        ("let d = random(u8); public x = d;", "x"),
        ("public x = random(u8);", "x ^ 1"),
    ] {
        let source = format!(
            "protocol P {{ role A {{ {owner} }} role B {{ knows A.x; }}
                step s {{ B {{ let v = {value}; }} B -> A: v; }} }}"
        );
        let found = refusals(&source);
        assert_eq!(found.len(), 1, "{source}: {found:?}");
        assert_eq!(found[0].0, codes::UNSUPPORTED, "{found:?}");
    }
}

#[test]
fn a_send_after_a_check_of_a_draw_or_a_secret_is_refused() {
    for (setup, step) in [
        ("secret k = random(u8);", "assert k == 1;"),
        ("let k = random(u8);", "assert k == 1;"),
        ("let k = random(u8);", "let t = 200u8 + k;"),
        ("let k = random(u8);", "let t = [1u8, 2][k & 1];"),
        ("let k = random(u8); let t = 1 / k;", ""),
        ("let k = random(u16);", "let t = k as u8;"),
        (
            "let k = random(u8); secret s = random(u8);",
            "let t = (200u8 + k) ^ s;",
        ),
        ("secret k = 1u8;", "let t = true || k == 1; assert t;"),
    ] {
        let source = format!(
            "protocol P {{ role A {{ {setup} }} role B {{ }}
                step s {{ A {{ let on = true; {step} }} A -> B: on; }} }}"
        );
        let found = refusals(&source);
        assert_eq!(found.len(), 1, "{source}: {found:?}");
        assert_eq!(found[0].0, codes::UNSUPPORTED, "{source}: {found:?}");
        assert!(found[0].1.starts_with("sending `on` after"), "{found:?}");
    }
}

#[test]
fn a_public_binding_never_holds_a_secret() {
    for (setup, step) in [
        ("secret k = random(u8); public p = k;", ""),
        ("nonce k = random(u8); let m = k; public p = m == 1;", ""),
        ("secret k = 1u8;", "public p = [k, 2];"),
    ] {
        let source = format!(
            "protocol P {{ role A {{ {setup} }} role B {{ }} step s {{ A {{ let on = true; {step} }} }} }}"
        );
        let found = refusals(&source);
        assert_eq!(found.len(), 1, "{source}: {found:?}");
        assert_eq!(found[0].0, codes::SECRET_TO_PUBLIC, "{found:?}");
    }
}

#[test]
fn a_secret_never_decides_a_trap_a_branch_or_an_index() {
    for step in [
        "let t = 200u8 + k;",
        "let t = 1u8 / k;",
        "let t = [1u8, 2][k & 1];",
        "let t = 1u8 << k;",
    ] {
        let source = format!(
            "protocol P {{ role A {{ secret k = random(u8); }} step s {{ A {{ {step} }} }} }}"
        );
        let rejected = match load(&source) {
            Err(rejected) => rejected.diagnostics,
            Ok(program) => program.direct().expect_err(&source),
        };
        assert!(
            rejected.iter().all(|d| codes::is_secrecy(d.code)),
            "{source}: {rejected:?}"
        );
    }
}

#[test]
fn public_values_are_sent_beside_secrets() {
    let source = "protocol P {
        role A { secret k = random([u8; 32]); public limit: u64 = 40; let next = limit + 1; }
        role B { knows A.limit; }
        step s { A { let tag = k[0] ^ 1; } A -> B: next; B { let ok = next == limit + 1; } B -> A: ok; }
        verify A { assert ok; assert tag == k[0] ^ 1; }
        verify B { assert ok; } }";
    let (session, _) = run(source);
    assert_eq!(session.accepted, [true, true]);
    let program = program(source);
    let direct = program.direct().unwrap().unwrap();
    let wires: Vec<_> = (direct.messages.iter())
        .map(|m| match m.channel {
            Channel::Wire { wire, .. } => Some(wire),
            Channel::Known => None,
        })
        .collect();
    assert_eq!(wires, [None, Some(0), Some(1)]);
    assert_eq!(direct.roles[0].entries[0].kind, EntryKind::Setup(0));
}

#[test]
fn a_field_value_carries_the_draw_or_secret_it_came_from() {
    let source = |label: &str, step: &str, sends: &str| {
        format!(
            "field F = 97u256; protocol P {{
               role A {{ {label} k = random(u256); let x = F::reduce(k); }} role B {{ }}
               step s {{ A {{ let on = true; {step} }} {sends} }}
               verify A {{ assert x * x == pow(x, 2); }} }}"
        )
    };
    for label in ["let", "secret"] {
        for step in [
            "let v = x;",
            "let v = -x;",
            "let v = to_u256(x);",
            "let v = to_le_bytes(x)[0];",
            "let v = F::from_u256(k).ok;",
            "let v = pow(F::reduce(3), k);",
        ] {
            let found = refusals(&source(label, step, "A -> B: v;"));
            assert_eq!(found.len(), 1, "{label} {step}: {found:?}");
            assert_eq!(found[0].0, codes::UNSUPPORTED, "{label} {step}: {found:?}");
            assert!(found[0].1.starts_with("sending `v`"), "{found:?}");
        }
        for step in ["let t = inv(x);", "let t = 1 / x;"] {
            match load(&source(label, step, "A -> B: on;")) {
                Err(rejected) => {
                    let [found] = rejected.diagnostics.as_slice() else {
                        panic!("{label} {step}: {:?}", rejected.diagnostics);
                    };
                    assert_eq!(found.code, codes::UNSUPPORTED, "{found:?}");
                    assert!(found.message.starts_with("sending `on` after"), "{found:?}");
                }
                Ok(program) => {
                    assert_eq!(label, "secret", "{step}");
                    let found = program.direct().expect_err(step);
                    assert!(found.iter().all(|d| codes::is_secrecy(d.code)), "{found:?}");
                }
            }
        }
        let (session, taken) = run(&source(label, "let y = x + 1;", "A -> B: on;"));
        assert_eq!(session.accepted, [true, false], "{label}");
        assert_eq!(taken.len(), 1);
    }
    let found = refusals(&source("let", "let f = random(F);", ""));
    assert_eq!(found.len(), 1, "{found:?}");
    assert_eq!(found[0].0, codes::UNSUPPORTED, "{found:?}");
}

#[test]
fn altered_draws_and_labels_fail_validation() {
    use milkybar_proto::plan::Plan;
    let program = program(
        "protocol P { role A { secret k = random(u8); let m = k; public p = random(u8); }
            role B { knows A.p; } step s { A { let on = true; } A -> B: on; } }",
    );
    let plan = program.plan().unwrap();
    let check = |plan: &Plan| plan.validate("setup.mb", program.checked());
    assert!(check(plan).is_ok());
    let cases: [fn(&mut Plan); 7] = [
        |p| p.flow.labels[0].secret = false,
        |p| p.flow.labels[1].secret = false,
        |p| p.flow.labels[0].origin = milkybar_proto::Origin::Let,
        |p| {
            p.flow.labels.pop();
        },
        |p| p.sequence.draws.swap(0, 1),
        |p| {
            p.sequence.transitions[0].draws.pop();
        },
        |p| p.sequence.transitions[0].draws.push(0),
    ];
    for (case, alter) in cases.into_iter().enumerate() {
        let mut altered = plan.clone();
        alter(&mut altered);
        assert!(check(&altered).is_err(), "{case}");
    }
}

#[test]
fn n3_a_constant_named_like_a_variable_of_the_entry_keeps_its_value() {
    let source = "field F = 257u256; const NAME: F = 7; protocol P {
        role A { knows B.p; } role B { public p = random(u16); }
        step s { A { let k = random(u16); let x: [F; 2] = [NAME, 256]; let on = true; assert k == k; } }
        step t { A { secret r = random(u16); assert x[0] == NAME; } B { let z = NAME * NAME; } }
        verify A { assert p == p && on; assert r == r; } verify B { assert z == 49; } }";
    for name in ["raw", "read", "st", "i0", "i", "r0", "out"] {
        let (session, taken) = run(&source.replace("NAME", name));
        assert_eq!(session.accepted, [true, true], "{name}");
        assert_eq!(taken.len(), 3, "{name}");
    }
    let program = program(&source.replace("NAME", "rand"));
    let errors = program.direct().unwrap_err();
    assert_eq!(errors.len(), 1, "{errors:?}");
    assert_eq!(errors[0].code, codes::UNSUPPORTED, "{errors:?}");
}

const HOLDERS: [&str; 2] = ["let k = random(u8);", "secret k = random(u8);"];

fn step(holder: &str, body: &str, sent: &str) -> String {
    format!(
        "struct Pair {{ a: u8, b: u8 }} fn id(x: u8) -> u8 {{ return x; }}
         fn check(x: u8) {{ assert x < 9; }}
         protocol P {{ role A {{ {holder} }} role B {{ }}
           step s {{ A {{ let zero = 0u8; let on = true; let mut v = 0u8; let mut w = 0u8;
             let mut xs = [0u8; 4]; let mut p = Pair {{ a: 0, b: 0 }}; {body} }} A -> B: {sent}; }} }}"
    )
}

#[test]
fn x4_an_assigned_draw_or_secret_is_never_sent() {
    let mut nested = "v = w; w = k;".to_string();
    for _ in 0..60 {
        nested = format!("for i in 0..1 {{ {nested} }}");
    }
    let flows = [
        ("v = k;", "v"),
        ("v = k; v = 0;", "v"),
        ("v = 1; w = k; v = w;", "v"),
        ("xs[1] = k;", "xs"),
        ("xs[1] = k; v = xs[0];", "v"),
        ("xs[k & 3] = 1;", "xs"),
        ("p.b = k;", "p"),
        ("p.b = k; v = p.a;", "v"),
        (
            "{ let t = k; { let mut u = id(t); u = u ^ 1; v = u; } }",
            "v",
        ),
        ("{ let mut t = 1u8; t = k; let v = t; w = v; }", "w"),
        ("{ let k = k; v = k; }", "v"),
        ("if k == 1 { v = 1; }", "v"),
        ("if k == 1 {} else { v = 1; }", "v"),
        ("if on {} else if k == 1 { v = 1; } else { w = 2; }", "w"),
        ("if k == 1 { if on { { v = 1; } } }", "v"),
        ("if k == 1 { for i in 0..2 { v = 1; } }", "v"),
        ("if k == 1 { let mut t = 1u8; v = t; }", "v"),
        ("let t = k == 1; if t { v = 1; }", "v"),
        ("for i in 0..k { v = 1; }", "v"),
        ("for i in k..9 { v = 1; }", "v"),
        ("for i in 0..k { v = i; }", "v"),
        ("for i in 0..4 { v = w; w = k; }", "v"),
        ("for i in 0..4 { v = w; w = xs[0]; xs[1] = k; }", "v"),
        ("for i in 0..4 { let t = w; v = t; if on { w = k; } }", "v"),
        ("for i in 0..2 { for j in 0..2 { v = w; } w = k; }", "v"),
        (
            "for i in 0..2 { let mut a = 0u8; for j in 0..2 { v = a; a = k; } }",
            "v",
        ),
        ("for i in 0..4 { if w == 1 { v = 1; } w = k; }", "v"),
        (&nested, "v"),
    ];
    for holder in HOLDERS {
        for (body, sent) in flows {
            let text = step(holder, body, sent);
            let found = refusals(&text);
            let [(code, message, span)] = found.as_slice() else {
                panic!("{text}: {found:?}");
            };
            assert_eq!(*code, codes::UNSUPPORTED, "{text}: {message}");
            assert!(
                message.starts_with(&format!("sending `{sent}`, which depends on")),
                "{message}"
            );
            assert_eq!(&text[span.start..span.end], sent, "{text}");
        }
    }
}

#[test]
fn e1_a_nested_check_or_trap_that_depends_on_a_draw_or_a_secret_stops_later_sends() {
    for holder in HOLDERS {
        for body in [
            "{ assert k == 1; }",
            "if on { assert k == 1; }",
            "for i in 0..2u8 { assert k == i; }",
            "for i in 0..2 { assert w == 0; w = k; }",
            "if k == 1 { assert on; }",
            "if k == 1 { check(3); }",
            "if k == 1 { let t = 1 / zero; }",
            "if k == 1 { let t = zero - 1; }",
            "if k == 1 { let t = xs[zero]; }",
            "if k == 1 { xs[zero] = 1; }",
            "if k == 1 { for i in 0..2 { w = 1; } }",
            "if k == 1 && 1 / zero == 1 {}",
            "let t = k == 1 || 1 / zero == 1;",
            "for i in 0..k {}",
        ] {
            let text = step(holder, body, "on");
            let found = refusals(&text);
            assert_eq!(found.len(), 1, "{text}: {found:?}");
            assert_eq!(found[0].0, codes::UNSUPPORTED, "{text}: {found:?}");
            assert!(
                found[0].1.starts_with("sending `on` after"),
                "{text}: {found:?}"
            );
        }
    }
    for body in [
        "{ let t = 200 + k; }",
        "if on { let t = 1 / k; }",
        "xs[k] = 1;",
        "for i in 0..2 { w = 200 + w; w = k; }",
        "check(k);",
    ] {
        let found = refusals(&step(HOLDERS[0], body, "on"));
        assert_eq!(found.len(), 1, "{body}: {found:?}");
        assert!(
            found[0].1.starts_with("sending `on` after"),
            "{body}: {found:?}"
        );
    }
}

#[test]
fn an_untouched_binding_is_sent_beside_an_assigned_draw_or_secret() {
    for (body, secrets) in [
        ("w = k; v = 7;", true),
        ("xs[1] = k; v = 7;", true),
        ("p.b = k; { let k = 3u8; v = k; }", true),
        ("{ let t = v; w = k; } v = 7;", true),
        ("for i in 0..4 { xs[i] = xs[i] ^ k; v = v + 1; }", true),
        ("if on { w = k; } else { w = 0; } v = 7;", true),
        ("if k == 1 { w = 1; } v = 7;", false),
        ("if k == 1 { let mut t = w; t = 2; w = t ^ 1; }", false),
    ] {
        for holder in &HOLDERS[..1 + usize::from(secrets)] {
            let source = step(holder, body, "v");
            let (session, taken) = run(&source);
            assert!(session.sent[0].is_some(), "{source}");
            assert_eq!(taken.len(), 1, "{source}");
        }
    }
}

#[test]
fn a_secret_decides_no_branch_loop_index_or_trap_in_a_statement() {
    for body in [
        "if k == 1 { w = 1; }",
        "for i in 0..k { w = 1; }",
        "xs[k & 3] = 1;",
        "w = xs[k & 3];",
        "for i in 0..2 { w = w + k; }",
        "{ let t = 1 / k; }",
        "if on { check(k); }",
        "if k == 1 { assert on; }",
    ] {
        let source = step(HOLDERS[1], body, "v").replace("A -> B: v;", "");
        let rejected = program(&source).direct().expect_err(&source);
        assert!(
            rejected.iter().all(|d| codes::is_secrecy(d.code)),
            "{source}: {rejected:?}"
        );
    }
}

#[test]
fn a_nested_check_of_a_secret_is_released_at_that_check_alone() {
    let source = "protocol P { role A { secret k = random([u8; 4]); } role B { }
        step s { A { let on = true; let mut t = 0u8; let mut all = true; } A -> B: on;
          A { for i in 0..4 { let j = i; assert k[i] == k[j]; assert i < 4; t = t ^ k[i]; }
              if on { assert t == t; { all = t == t; assert all; } } } }
        verify A { assert all; assert t == k[0] ^ k[1] ^ k[2] ^ k[3]; } }";
    let (session, _) = run(source);
    assert_eq!(session.accepted, [true, false]);
    let program = program(source);
    let released: Vec<_> = (program.plan().unwrap().flow.secret_checks.iter())
        .map(|span| &source[span.start..span.end])
        .collect();
    let expected = [
        "assert k[i] == k[j];",
        "assert t == t;",
        "assert all;",
        "assert all;",
        "assert t == k[0] ^ k[1] ^ k[2] ^ k[3];",
    ];
    let expected = expected.map(|check| check.trim_end_matches(';'));
    assert_eq!(
        released
            .iter()
            .map(|r| r.trim_end_matches(';'))
            .collect::<Vec<_>>(),
        expected
    );
    for leak in ["if t == 1 { all = false; }", "all = [true, false][t & 1];"] {
        let source = source.replace("assert t == t; {", &format!("{leak} {{"));
        let rejected = load(&source).unwrap().direct().expect_err(&source);
        assert!(
            rejected.iter().all(|d| codes::is_secrecy(d.code)),
            "{rejected:?}"
        );
    }
}

#[test]
fn r4_a_label_applies_to_every_entry_of_the_session() {
    let source = |holder: &str, sends: &str| {
        format!(
            "protocol P {{ role A {{ {holder} }} role B {{ }}
               step s {{ A {{ let mut x = 1u8; let y = 1u8; let on = true; }} {sends} }}
               step t {{ A {{ let z = x; assert x == y; x = x ^ k; }} }}
               step u {{ A {{ x = x ^ k; }} }}
               verify A {{ assert x == y; assert z == y; }} }}"
        )
    };
    for (holder, secret) in HOLDERS.into_iter().zip([false, true]) {
        let text = source(holder, "A -> B: y;");
        let program = program(&text);
        let plan = program.plan().unwrap();
        for (name, secret) in [("x", secret), ("z", secret), ("y", false)] {
            let binding = plan.sequence.binding(0, name).unwrap();
            assert_eq!(plan.flow.labels[binding].secret, secret, "{name}");
            let mut broken = plan.clone();
            broken.flow.labels[binding].secret = !secret;
            assert!(broken.validate("setup.mb", program.checked()).is_err());
        }
        assert_eq!(run(&text).0.accepted, [true, false]);
        assert_eq!(plan.flow.secret_checks.len(), if secret { 3 } else { 0 });
        let mut broken = plan.clone();
        if secret {
            broken.flow.secret_checks.pop();
        } else {
            broken.flow.secret_checks.push(Span::new(0, 1));
        }
        assert!(broken.validate("setup.mb", program.checked()).is_err());
    }
    let sent = source(HOLDERS[0], "A -> B: x;");
    assert_eq!(run(&sent).0.accepted, [true, false]);
    let found = refusals(&source(HOLDERS[1], "A -> B: x;"));
    assert_eq!(found.len(), 1, "{found:?}");
    assert_eq!(found[0].0, codes::UNSUPPORTED);
    assert!(
        found[0]
            .1
            .starts_with("sending `x`, which depends on a secret"),
        "{found:?}"
    );
}

struct Source {
    rng: Sha256CtrDrbg,
    traps: bool,
}

impl Source {
    fn pick<'a>(&mut self, options: &[&'a str]) -> &'a str {
        options[self.rng.next_u32() as usize % options.len()]
    }

    fn value(&mut self, depth: usize) -> String {
        if depth == 0 {
            return self
                .pick(&[
                    "0u8", "1u8", "2u8", "v", "v", "v", "w", "w", "w", "w", "xs[0]", "xs[3]",
                    "xs[3]", "k",
                ])
                .into();
        }
        let (a, b) = (self.value(depth - 1), self.value(depth - 1));
        match self.rng.next_u32() % 8 {
            0..=2 if !self.traps => format!("({a} ^ {b})"),
            0 => format!("({a} + {b})"),
            1 => format!("({a} / ({b} | 1u8))"),
            2 => format!("({a} / {b})"),
            3 if self.traps => format!("xs[{a} & 3u8]"),
            4 if self.traps => format!("id({a})"),
            _ => format!("({a} ^ {b})"),
        }
    }

    fn condition(&mut self) -> String {
        let (a, b) = (self.value(0), self.value(1));
        let first = format!("{a} {} {b}", self.pick(&["==", "<", ">="]));
        match self.rng.next_u32() % 4 {
            0 => {
                let second = self.value(1);
                format!("{first} {} {second} == 1", self.pick(&["&&", "||"]))
            }
            _ => first,
        }
    }

    fn statements(&mut self, depth: usize) -> String {
        let count = 1 + self.rng.next_u32() % 3;
        (0..count).map(|_| self.statement(depth)).collect()
    }

    fn statement(&mut self, depth: usize) -> String {
        let target = self.pick(&["v", "w", "w"]);
        match self.rng.next_u32() % if depth == 0 { 5 } else { 9 } {
            0..=2 => format!("{target} = {}; ", self.value(1)),
            3 if self.traps => format!("xs[{} & 3u8] = {}; ", self.value(0), self.value(0)),
            3 | 4 if !self.traps => format!("xs[2] = {}; ", self.value(1)),
            4 => format!(
                "assert {} | 1 != 0 || {}; ",
                self.value(0),
                self.condition()
            ),
            5 => format!(
                "if {} {{ {}}} else {{ {}}} ",
                self.condition(),
                self.statements(depth - 1),
                self.statements(depth - 1)
            ),
            6 => format!(
                "if {} {{ {}}} ",
                self.condition(),
                self.statements(depth - 1)
            ),
            7 => format!(
                "for i in 0..{} & 3u8 {{ {}}} ",
                self.value(0),
                self.statements(depth - 1)
            ),
            _ => format!(
                "{{ let mut {target} = {}; {}w = {target}; }} ",
                self.value(1),
                self.statements(depth - 1)
            ),
        }
    }
}

fn transcript(direct: &Direct<'_>, byte: u8) -> Vec<(usize, Vec<u8>)> {
    let options = InterpOptions::default();
    let mut sent = Vec::new();
    let _ = direct.run_with(
        |symbol, args| interpret(direct.program(), &options, symbol, args),
        &mut |_| Ok([byte; DRAW_LEN]),
        &mut |id, bytes| {
            sent.push((id, bytes.to_vec()));
            Some(bytes.to_vec())
        },
    );
    sent
}

#[test]
fn an_accepted_protocol_sends_the_same_bytes_for_every_draw() {
    let mut source = Source {
        rng: Sha256CtrDrbg::new(SEED),
        traps: false,
    };
    let mut accepted = [0; 2];
    let mut refused = [0; 2];
    for _ in 0..2000 {
        source.traps = !source.traps;
        let text = format!(
            "fn id(x: u8) -> u8 {{ return x; }}
             protocol P {{ role A {{ HOLDER }} role B {{ }} role C {{ }}
               step s {{ A {{ let mut v = 1u8; let mut w = 2u8; let mut xs = [0u8, 1, 2, 3]; {} }}
                 A -> B: v; }}
               step t {{ A {{ {} }} A -> C: v; A {{ {} }} A -> B: xs; }} }}",
            source.statements(2),
            source.statements(2),
            source.statements(1),
        );
        for (kind, holder) in HOLDERS.iter().enumerate() {
            let text = text.replace("HOLDER", holder);
            let program = match load(&text) {
                Ok(program) => program,
                Err(rejected) => {
                    refused[kind] += 1;
                    for found in &rejected.diagnostics {
                        assert_eq!(found.code, codes::UNSUPPORTED, "{text}: {found:?}");
                    }
                    continue;
                }
            };
            match program.direct() {
                Ok(direct) => {
                    accepted[kind] += 1;
                    let direct = direct.unwrap();
                    let expected = transcript(&direct, 0);
                    for byte in [1, 2, 3, 7, 0x80, 0xff] {
                        assert_eq!(transcript(&direct, byte), expected, "{text}");
                    }
                }
                Err(rejected) => {
                    assert_eq!(kind, 1, "{text}: {rejected:?}");
                    let secrecy = rejected.iter().all(|d| codes::is_secrecy(d.code));
                    assert!(secrecy, "{text}: {rejected:?}");
                }
            }
        }
    }
    let enough = accepted.iter().chain(&refused).all(|&n| n > 100);
    assert!(enough, "{accepted:?} {refused:?}");
}
