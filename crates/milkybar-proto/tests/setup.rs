#[path = "common/expected.rs"]
mod expected;

use std::fmt::Write;

use expected::Expected;
use milkybar_core::drbg::Sha256CtrDrbg;
use milkybar_host::oracle::{self, RunOptions};
use milkybar_lang::{InterpOptions, Span, codes};
use milkybar_proto::artifact::Vm;
use milkybar_proto::drive::{self, Abort, Interp, Session, interpret};
use milkybar_proto::plan::{Direct, Program, Rejected, Site, compile};
use milkybar_proto::{Channel, DRAW_LEN, Draw, EntryKind, Role, generate};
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
    legacy.replace(": Bool", ": bool")
}

const EQUIVALENT: [&str; 7] = [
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
        step s { A { let ok = true; } A -> B: ok; }
        step t { A { assert no == other; } }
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
    r#"protocol P {
        role A { secret k: Bytes<32> = random(Bytes<32>); let n = random(Bytes<16>); let same = k[0..16] ++ k[16..32] == k; }
        role B { public tag = b"ab" ++ b"c"; }
        step s { A { let hdr = b"MB01" ++ n ++ b"\x00\xff"; } A -> B: hdr; B { let back: Bytes<16> = hdr[4..20]; } B -> A: back; }
        verify A { assert back == n; assert same; }
        verify B { assert hdr[0..4] == b"MB01"; assert hdr[20..22] == b"\x00\xff"; assert tag[1..3] == b"bc"; }
    }"#,
];

#[test]
fn setup_and_draws_match_the_legacy_protocol() {
    let expected = Expected::read("setup", "case");
    for (case, legacy) in EQUIVALENT.into_iter().enumerate() {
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
        let mut oracle = Recorder(Stream::new());
        let input = &program.plan().unwrap().engine_input;
        let _ = oracle::run(input, &RunOptions::default(), &mut oracle).unwrap();
        assert_eq!(oracle.0.taken, stream.taken, "{legacy}");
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
        let rejected = "an assertion";
        let old = [
            setup_text(&g.roles, &g.draws, &stream.taken),
            expected::session(&old, |_| rejected.to_string()),
        ];
        let new = [
            setup_text(&direct.roles, &direct.draws, &taken),
            expected::session(&new, |_| rejected.to_string()),
        ];
        expected.same(&case.to_string(), &old.concat(), &new.concat());
    }
    expected.finish();
}

fn setup_text(roles: &[Role], draws: &[Draw], taken: &[(usize, Vec<u8>)]) -> String {
    let mut text = expected::draws(draws);
    for role in roles {
        text += &expected::labels(role);
        for entry in &role.entries {
            let _ = writeln!(text, "entry of {}: {:?}", role.name, entry.kind);
        }
    }
    text + &expected::lines(taken, "takes")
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
fn h15_a_distinct_type_is_drawn_as_what_it_holds() {
    let plain = "protocol P {
        role A { public id = random(u16); public flag = random(bool); public token = random([u8; 64]);
          public deep = random(i32); }
        role B { knows A.id; knows A.flag; knows A.token; knows A.deep; }
        step s { A { let on = true; } }
        verify B { assert id == id; } }";
    let wrapped = format!(
        "type Id = distinct u16; type Flag = distinct bool; type Token = distinct [u8; 64];
         type Offset = distinct i32; type Deep = distinct Offset; type Other = Id; {}",
        plain
            .replace("id = random(u16)", "id: Id = random(Other)")
            .replace("random(bool)", "random(Flag)")
            .replace("random([u8; 64])", "random(Token)")
            .replace("random(i32)", "random(Deep)")
    );
    let ((plain, drawn), (wrapped, same)) = (run(plain), run(&wrapped));
    assert_eq!(drawn, same);
    assert_eq!(drawn.len(), 4);
    assert_eq!(plain.delivered, wrapped.delivered);
    assert_eq!(plain.states, wrapped.states);

    let sent = "type Id = distinct u16; protocol P { role A { secret id = random(Id); } role B {}
        step s { A { let on = true; } A -> B: id; } }";
    refused(sent, "id");
}

#[test]
fn a_signed_draw_is_the_signed_value_of_its_bytes() {
    let source = "protocol P {
        role A { public a = random(i8); public b = random(i16); public c = random(i32);
          public d = random(i64); public e = random(i128); public f = random(i256);
          let low = [a < 0, b < 0, c < 0, d < 0, e < 0, f < 0]; }
        role B { knows A.a; knows A.b; knows A.c; knows A.d; knows A.e; knows A.f; }
        step s { A { let on = true; } A -> B: on; } }";
    let (session, taken) = run(source);
    let bytes: Vec<_> = taken.iter().map(|(_, bytes)| bytes.clone()).collect();
    let lens: Vec<_> = bytes.iter().map(Vec::len).collect();
    assert_eq!(lens, [1, 2, 4, 8, 16, 32]);
    let delivered: Vec<_> = session.delivered.into_iter().flatten().collect();
    assert_eq!(delivered[..6], bytes);
    let negative = bytes.iter().map(|bytes| bytes[0] >> 7);
    let state = session.states[0].as_ref().unwrap();
    assert!(
        state[bytes.concat().len()..]
            .iter()
            .copied()
            .take(6)
            .eq(negative)
    );
}

#[test]
fn a_secret_signed_value_is_stored_without_a_trap_or_a_branch() {
    let source = "protocol P {
        role A { secret k = random(i16); secret w = random(i256); }
        step s { A { let on = true; let t = k *% k -% 1; let v = (k as i32) +% 1; } }
        step t { A { let same = t == k; let u = w +% -1; } } }";
    let (session, taken) = run(source);
    let k = i16::from_be_bytes(taken[0].1[..].try_into().unwrap());
    let state = session.states[0].as_ref().unwrap();
    let t = k.wrapping_mul(k).wrapping_sub(1).to_be_bytes();
    let v = (i32::from(k) + 1).to_be_bytes();
    assert_eq!(state[..2], k.to_be_bytes());
    assert_eq!(state[35..41], [&t[..], &v[..]].concat());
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

const NEEDS_RELEASE: &str = "M0501";

fn refused(source: &str, at: &str) {
    let found = refusals(source);
    let [(code, message, span)] = found.as_slice() else {
        panic!("{source}: {found:?}");
    };
    assert_eq!(*code, NEEDS_RELEASE, "{source}: {message}");
    assert_eq!(&source[span.start..span.end], at, "{source}: {message}");
}

fn leaks(source: &str) {
    let found = program(source).direct().expect_err(source);
    assert!(
        found.iter().all(|d| codes::is_secrecy(d.code)),
        "{source}: {found:?}"
    );
}

fn sending(source: &str) -> Vec<u8> {
    let program = program(source);
    let direct = program.direct();
    let direct = direct
        .unwrap_or_else(|r| panic!("{source}: {r:?}"))
        .unwrap();
    (BYTES.into_iter())
        .filter(|&byte| !transcript(&program, &direct, None, |_| byte).is_empty())
        .collect()
}

#[test]
fn e3_a_value_that_depends_on_a_secret_needs_a_release_and_a_draw_is_sent() {
    let functions = "struct Pair { a: u8, b: bool } struct Deep { p: Pair, q: [u8; 2] }
        type Id = distinct u8;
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
        ("", "let v = Id(k);"),
        ("let one = Id(k);", "let v = one.value;"),
        ("", "let v = Deep { p: make(k), q: [0, 1] }.q;"),
        ("", "let one = k; let two = one; let v = two;"),
        ("let one = k; let two = [one; 2];", "let v = two[0];"),
        ("let v = k;", ""),
        ("", "let v = k as u16;"),
    ];
    let sources = [
        ("secret k = random(u8);", true),
        ("nonce k = random(u8);", true),
        ("let k = random(u8);", false),
        ("public k = random(u8);", false),
        ("secret k = 7u8;", true),
    ];
    for (source, secret) in sources {
        for (setup, step) in flows {
            for in_step in [false, true] {
                let (body, block) = if in_step {
                    if !setup.is_empty() {
                        continue;
                    }
                    (String::new(), format!("{source} {step}"))
                } else {
                    (format!("{source} {setup}"), step.to_string())
                };
                let text = format!(
                    "{functions} protocol P {{ role A {{ {body} }} role B {{ }}
                        step s {{ A {{ let on = true; {block} }} A -> B: v; }} }}"
                );
                let constant = ["let v = first(1, k);", "let v = zero(k);"].contains(&step);
                if secret && !constant {
                    refused(&text, "v");
                } else {
                    let (session, _) = run(&text);
                    assert!(session.sent[0].is_some(), "{text}");
                }
            }
        }
    }
}

#[test]
fn an_imported_draw_is_sent_on() {
    for (owner, value) in [
        ("public x = random(u8);", "x"),
        ("let d = random(u8); public x = d;", "x"),
        ("public x = random(u8);", "x ^ 1"),
    ] {
        let source = format!(
            "protocol P {{ role A {{ {owner} }} role B {{ knows A.x; }}
                step s {{ B {{ let v = {value}; }} B -> A: v; }} }}"
        );
        let (session, _) = run(&source);
        let [Some(imported), Some(sent)] = &session.sent[..] else {
            panic!("{source}: {:?}", session.sent);
        };
        let changed = u8::from(value != "x");
        assert_eq!(sent[..], [imported[0] ^ changed], "{source}");
    }
}

#[test]
fn e3_a_check_of_a_draw_or_a_secret_permits_a_later_send() {
    for (setup, step, passes) in [
        ("secret k = random(u8);", "assert k == 1;", &[1][..]),
        ("let k = random(u8);", "assert k == 1;", &[1]),
        ("let k = random(u8);", "let t = 200u8 + k;", &SMALL),
        ("let k = random(u8);", "let t = [1u8, 2][k & 1];", &BYTES),
        ("let k = random(u8); let t = 1 / k;", "", &BYTES[1..]),
        ("let k = random(u16);", "let t = k as u8;", &[0]),
        ("let k = random(i16);", "let t = -k;", &BYTES),
        ("let k = random(i16);", "let t = k / -1;", &BYTES),
        ("let k = random(i8);", "let t = k as u256;", &SMALL),
        (
            "let k = random(u8); secret s = random(u8);",
            "let t = (200u8 + k) ^ s;",
            &SMALL,
        ),
        (
            "secret k = 1u8;",
            "let t = true || k == 1; assert t;",
            &BYTES,
        ),
    ] {
        let source = format!(
            "protocol P {{ role A {{ {setup} }} role B {{ }}
                step s {{ A {{ let on = true; {step} }} A -> B: on; }} }}"
        );
        assert_eq!(sending(&source), passes, "{source}");
    }
}

#[test]
fn a_public_binding_never_holds_a_secret() {
    for (setup, step, value) in [
        ("secret k = random(u8); public p = k;", "", "k"),
        (
            "nonce k = random(u8); let m = k; public p = m == 1;",
            "",
            "m == 1",
        ),
        ("secret k = 1u8;", "public p = [k, 2];", "[k, 2]"),
    ] {
        let source = format!(
            "protocol P {{ role A {{ {setup} }} role B {{ }} step s {{ A {{ let on = true; {step} }} }} }}"
        );
        refused(&source, value);
    }
}

#[test]
fn a_secret_never_decides_a_trap_a_branch_or_an_index() {
    for (ty, step) in [
        ("u8", "let t = 200u8 + k;"),
        ("u8", "let t = 1u8 / k;"),
        ("u8", "let t = [1u8, 2][k & 1];"),
        ("u8", "let t = 1u8 << k;"),
        ("i8", "let t = k + 1;"),
        ("i8", "let t = -k;"),
        ("i8", "let t = k / 2;"),
        ("i8", "let t = k < 0;"),
        ("i8", "let t = k as u8;"),
    ] {
        let source = format!(
            "protocol P {{ role A {{ secret k = random({ty}); }} step s {{ A {{ {step} }} }} }}"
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
    for (label, secret) in [("let", false), ("secret", true)] {
        for step in [
            "let v = x;",
            "let v = -x;",
            "let v = to_u256(x);",
            "let v = to_le_bytes(x)[0];",
            "let v = F::from_u256(k).ok;",
            "let v = pow(F::reduce(3), k);",
        ] {
            let text = source(label, step, "A -> B: v;");
            if secret {
                refused(&text, "v");
            } else {
                assert!(run(&text).0.sent[0].is_some(), "{text}");
            }
        }
        for step in ["let t = inv(x);", "let t = 1 / x;"] {
            let text = source(label, step, "A -> B: on;");
            if secret {
                leaks(&text);
            } else {
                assert_eq!(sending(&text), BYTES[1..], "{text}");
            }
        }
        let (session, taken) = run(&source(label, "let y = x + 1;", "A -> B: on;"));
        assert_eq!(session.accepted, [true, false], "{label}");
        assert_eq!(taken.len(), 1);
    }
    let (session, taken) = run(&source("let", "let f = random(F);", ""));
    assert_eq!(session.accepted, [true, false]);
    let drawn = taken[1]
        .1
        .iter()
        .fold(0, |x, b| (256 * x + u32::from(*b)) % 97);
    let state = session.states[0].as_ref().unwrap();
    assert_eq!(state.last().copied().map(u32::from), Some(drawn));
    for send in ["A -> B: f;", "A -> B: t;"] {
        let text = source("let", "let f = random(F); let t = 1 / f;", send);
        assert!(run(&text).0.sent[0].is_some(), "{text}");
    }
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
fn x4_an_assigned_secret_needs_a_release_and_an_assigned_draw_is_sent() {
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
            if holder == HOLDERS[1] {
                refused(&text, sent);
            } else {
                assert!(run(&text).0.sent[0].is_some(), "{text}");
            }
        }
    }
}

#[test]
fn e1_a_nested_check_or_trap_withholds_only_the_sends_it_prevents() {
    let not_one = &[0, 2, 3, 7, 0x80, 0xff];
    for (body, passes) in [
        ("{ assert k == 1; }", &[1][..]),
        ("if on { assert k == 1; }", &[1]),
        ("for i in 0..2u8 { assert k == i; }", &[]),
        ("for i in 0..2 { assert w == 0; w = k; }", &[0]),
    ] {
        for holder in HOLDERS {
            let text = step(holder, body, "on");
            assert_eq!(sending(&text), passes, "{text}");
        }
    }
    for (body, passes) in [
        ("if k == 1 { assert on; }", &BYTES[..]),
        ("if k == 1 { check(3); }", &BYTES),
        ("if k == 1 { let t = 1 / zero; }", not_one),
        ("if k == 1 { let t = zero - 1; }", not_one),
        ("if k == 1 { let t = xs[zero]; }", &BYTES),
        ("if k == 1 { xs[zero] = 1; }", &BYTES),
        ("if k == 1 { for i in 0..2 { w = 1; } }", &BYTES),
        ("if k == 1 && 1 / zero == 1 {}", not_one),
        ("let t = k == 1 || 1 / zero == 1;", &[1]),
        ("for i in 0..k {}", &BYTES),
        ("if k == 1 { w = 1; }", &BYTES),
        ("if k == 1 { let mut t = w; t = 2; w = t ^ 1; }", &BYTES),
        ("if on && k == 1 {}", &BYTES),
        ("let t = k == 1 && on;", &BYTES),
    ] {
        let text = step(HOLDERS[0], body, "on");
        assert_eq!(sending(&text), passes, "{text}");
        leaks(&step(HOLDERS[1], body, "on"));
    }
    for (body, passes) in [
        ("{ let t = 200 + k; }", &SMALL[..]),
        ("if on { let t = 1 / k; }", &BYTES[1..]),
        ("xs[k] = 1;", &[0, 1, 2, 3]),
        ("for i in 0..2 { w = 200 + w; w = k; }", &SMALL),
        ("check(k);", &SMALL),
    ] {
        let text = step(HOLDERS[0], body, "on");
        assert_eq!(sending(&text), passes, "{text}");
    }
}

#[test]
fn an_untouched_binding_is_sent_beside_an_assigned_draw_or_secret() {
    for body in [
        "w = k; v = 7;",
        "xs[1] = k; v = 7;",
        "p.b = k; { let k = 3u8; v = k; }",
        "{ let t = v; w = k; } v = 7;",
        "for i in 0..4 { xs[i] = xs[i] ^ k; v = v + 1; }",
        "if on { w = k; } else { w = 0; } v = 7;",
        "{ let t = on && k == 1; } let t = 1 / (zero | 1);",
        "w = select(k == 1, 1u8, 2u8);",
        "let t = [k, 1][0]; let u = len([k; 3]);",
    ] {
        for holder in HOLDERS {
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
        step s { A { let on = true; let mut t = 0u8; let mut all = true; } A -> B: on; }
        step t { A { for i in 0..4 { let j = i; assert k[i] == k[j]; assert i < 4; t = t ^ k[i]; }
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
    refused(&source(HOLDERS[1], "A -> B: x;"), "x");
}

const LIBRARY: &str = "struct Pair { a: u8, b: u8 }
    fn even(x: u8) -> bool { assert x & 1 == 0; return true; }
    fn open(x: u8) -> u8 { return x; } ";

fn session(body: &str) -> String {
    format!("{LIBRARY} protocol P {{ {body} }}")
}

fn sends_x(body: &str) {
    let text = session(body);
    let program = program(&text);
    let direct = program.direct();
    let direct = direct.unwrap_or_else(|r| panic!("{text}: {r:?}")).unwrap();
    let expected = transcript(&program, &direct, None, |_| 0);
    assert!(!expected.is_empty(), "{text}");
    for byte in BYTES {
        let found = transcript(&program, &direct, None, |_| byte);
        assert_eq!(found, expected, "{text}");
    }
}

#[test]
fn v1_a_check_or_trap_later_in_the_entry_withholds_its_sends() {
    let late = |holder: &str, body: &str, between: &str| {
        format!(
            "role A {{ {holder} }} role B {{ }} step s {{ A {{ let x = 7u8; let one = 1u8; }}
               A -> B: x; {between} A {{ {body} }} }}"
        )
    };
    for holder in HOLDERS {
        for (body, passes) in [
            ("assert k & 1 == 0;", &EVEN[..]),
            ("if k == 1 { assert one == 1; }", &BYTES),
            ("let t = even(k);", &EVEN),
        ] {
            let text = session(&late(holder, body, ""));
            if holder == HOLDERS[0] || body.starts_with("assert") {
                assert_eq!(sending(&text), passes, "{text}");
            } else {
                leaks(&text);
            }
        }
        sends_x(&late(holder, "assert k & 1 == 0;", "} step t {"));
        for body in ["assert one == 1;", "let t = 10 / one;", "let t = k ^ one;"] {
            sends_x(&late(holder, body, ""));
        }
    }
    let divides = session(&late(HOLDERS[0], "let t = 10 / (k & 1);", ""));
    assert_eq!(sending(&divides), ODD);
    for body in [
        "let t = 10 / (k & 1);",
        "if k == 1 { assert one == 1; }",
        "let t = even(k);",
    ] {
        sends_x(&late(HOLDERS[0], body, "} step t {"));
    }
    sends_x(&late(HOLDERS[1], "let t = open(k);", ""));
}

#[test]
fn v1_a_failed_public_check_withholds_the_sends_of_its_entry() {
    let source = "protocol P { role A { let k = random(u8); } role B { }
        step s { A { let x = 7u8; let one = 1u8; } A -> B: x; A { assert one == 2; } }
        verify B { assert x == 7; } }";
    let (session, _) = run(source);
    assert_eq!(session.sent, [None]);
    assert!(session.aborted.iter().all(Option::is_some));
}

#[test]
fn v4_a_role_that_stops_the_run_withholds_the_sends_of_every_role() {
    let other = |holder: &str, body: &str| {
        let roles = format!("role A {{ {holder} }} role B {{ }} role C {{ }}");
        let check = format!("A {{ let zero = 0u8; {body} }}");
        let send = "B { let x = 7u8; } B -> C: x;";
        (
            format!("{roles} step s {{ {check} {send} }}"),
            format!("{roles} step s {{ {check} }} step t {{ {send} }}"),
            format!("{roles} step s {{ {send} }} step t {{ {check} }}"),
        )
    };
    for holder in HOLDERS {
        for (body, passes) in [
            ("assert k & 1 == 0; let y = 10 / zero;", &ODD[..]),
            ("assert k & 1 == 0; { let t = [0u8; 4000000]; }", &ODD),
            ("assert k & 1 == 0;", &BYTES),
            (
                "if k == 1 { let y = 10 / zero; }",
                &[0, 2, 3, 7, 0x80, 0xff],
            ),
            ("let y = even(k);", &BYTES),
        ] {
            let (same_step, later, earlier) = other(holder, body);
            let checked = [same_step, later].map(|body| session(&body));
            if holder == HOLDERS[0] || body.starts_with("assert") {
                for text in checked {
                    assert_eq!(sending(&text), passes, "{text}");
                }
                sends_x(&earlier);
            } else {
                for text in checked {
                    leaks(&text);
                }
            }
        }
        sends_x(&other(holder, "let y = 10 / (zero | 1);").1);
        sends_x(&other(holder, "assert zero == 0; let t = k ^ 1;").1);
    }
    let divides = session(&other(HOLDERS[0], "let y = 10 / (k & 1);").1);
    assert_eq!(sending(&divides), ODD);
}

#[test]
fn v4_a_blocked_import_withholds_the_sends_of_the_importer() {
    let import = |holder: &str, check: &str| {
        format!(
            "role A {{ {holder} public p = 100u8; {check} }}
             role B {{ knows A.p; let x = 7u8; }} role C {{ }}
             step s {{ B -> C: x; }}"
        )
    };
    let blocks = |holder: &str, body: &str| {
        let text = session(body);
        if holder == HOLDERS[0] {
            assert_eq!(sending(&text), EVEN, "{text}");
        } else {
            leaks(&text);
        }
    };
    for holder in HOLDERS {
        blocks(holder, &import(holder, "let ok = even(k);"));
        sends_x(&import(holder, "let ok = even(100);"));
        let forwards = |check: &str| {
            format!(
                "role A {{ {holder} public p = 100u8; {check} }}
                 role B {{ knows A.p; public q = 1u8; }}
                 role C {{ knows B.q; let x = 7u8; }}
                 step s {{ C -> A: x; }}"
            )
        };
        blocks(holder, &forwards("let ok = even(k);"));
        sends_x(&forwards(""));
    }
}

#[test]
fn e10_a_draw_stored_beside_a_secret_still_decides_a_trap() {
    let beside = |body: &str| {
        format!(
            "role A {{ secret k = random(u8); secret ks = random([u8; 4]); let r = random(u8); }}
             role B {{ }} step s {{ A {{ let x = 7u8; let r64 = 1u64; {body} }} A -> B: x; }}"
        )
    };
    for (body, passes) in [
        (
            "{ let p = Pair { a: r, b: k }; let y = even(p.a); }",
            &EVEN[..],
        ),
        (
            "{ let p = Pair { a: r & 1, b: k }; let mut a = [0u8; 1]; a[p.a] = 1; }",
            &EVEN,
        ),
        (
            "{ let n = r & (len(ks) as u8); let y = 10 / n; }",
            &[7, 0xff],
        ),
        ("{ let y = 10 / (r & 1); }", &ODD),
        ("{ let y = 10 / (r & (len(ks) as u8)); }", &[7, 0xff]),
    ] {
        let text = session(&beside(body));
        assert_eq!(sending(&text), passes, "{text}");
    }
    leaks(&session(&beside(
        "let p = Pair { a: r, b: k }; let y = 10 / (p.a & 1);",
    )));
    for body in [
        "let p = Pair { a: r, b: k }; let y = p.a ^ 1;",
        "let p = Pair { a: 2, b: k }; let y = p.b ^ r;",
        "let y = 10 / len(ks);",
    ] {
        sends_x(&beside(body));
    }
}

#[test]
fn v2_a_branch_on_a_draw_permits_later_sends_and_one_on_a_secret_leaks() {
    let branch = |holder: &str, body: &str| {
        format!(
            "role A {{ {holder} }} role B {{ }} step s {{ A {{ let x = 7u8; let on = true;
               let mut w = 0u8; {body} }} A -> B: x; }}"
        )
    };
    for holder in HOLDERS {
        for body in [
            "for i in 0u64..9 { if k == 1 { w = w ^ 1; } }",
            "if k == 1 {}",
            "let t = k == 1 || on;",
        ] {
            if holder == HOLDERS[0] {
                sends_x(&branch(holder, body));
            } else {
                leaks(&session(&branch(holder, body)));
            }
        }
        for body in [
            "for i in 0u64..9 { if on { w = w ^ k; } }",
            "for i in 0u64..9 { w = select(k == 1, w, 1u8); }",
            "let t = on || k == 1;",
        ] {
            sends_x(&branch(holder, body));
        }
    }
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

fn transcript(
    program: &Program,
    direct: &Direct<'_>,
    fuel: Option<u64>,
    byte: impl Fn(usize) -> u8,
) -> Vec<(usize, Vec<u8>)> {
    let mut options = InterpOptions::default();
    options.fuel = fuel.unwrap_or(options.fuel);
    let messages = &program.plan().unwrap().sequence.messages;
    let mut sent = Vec::new();
    let _ = direct.run_with(
        |symbol, args| interpret(direct.program(), &options, symbol, args),
        &mut |draw| Ok([byte(draw); DRAW_LEN]),
        &mut |id, bytes| {
            if messages[id].step.is_some() {
                sent.push((id, bytes.to_vec()));
            }
            Some(bytes.to_vec())
        },
    );
    sent
}

const BYTES: [u8; 7] = [0, 1, 2, 3, 7, 0x80, 0xff];
const SMALL: [u8; 5] = [0, 1, 2, 3, 7];
const EVEN: [u8; 3] = [0, 2, 0x80];
const ODD: [u8; 4] = [1, 3, 7, 0xff];

enum Outcome {
    Sent,
    Refused,
    Leaks,
}

#[test]
fn an_accepted_protocol_sends_the_same_bytes_for_every_secret_draw() {
    let mut source = Source {
        rng: Sha256CtrDrbg::new(SEED),
        traps: false,
    };
    let mut outcomes = [[0; 3]; 2];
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
            let outcome = sends_the_same(&text.replace("HOLDER", holder));
            outcomes[kind][outcome as usize] += 1;
        }
    }
    let [drawn, [sent, refused, _]] = outcomes;
    assert_eq!(drawn, [2000, 0, 0]);
    assert!(sent > 100 && refused > 100, "{outcomes:?}");
}

fn sends_the_same(text: &str) -> Outcome {
    let program = match load(text) {
        Ok(program) => program,
        Err(rejected) => {
            for found in &rejected.diagnostics {
                assert_eq!(found.code, NEEDS_RELEASE, "{text}: {found:?}");
            }
            return Outcome::Refused;
        }
    };
    let direct = match program.direct() {
        Ok(direct) => direct.unwrap(),
        Err(rejected) => {
            let secrecy = rejected.iter().all(|d| codes::is_secrecy(d.code));
            assert!(secrecy, "{text}: {rejected:?}");
            return Outcome::Leaks;
        }
    };
    let plan = program.plan().unwrap();
    let secret: Vec<_> = (plan.sequence.draws.iter())
        .map(|drawn| plan.flow.labels[drawn.binding().unwrap()].secret)
        .collect();
    if !secret.contains(&true) {
        return Outcome::Sent;
    }
    for fuel in [None, Some(60), Some(120), Some(240)] {
        for open in [0, 1, 0xff] {
            let sent = |hidden: u8| {
                let byte = |draw: usize| if secret[draw] { hidden } else { open };
                transcript(&program, &direct, fuel, byte)
            };
            let expected = sent(0);
            for hidden in BYTES {
                for (id, bytes) in sent(hidden) {
                    if let Some((_, other)) = expected.iter().find(|(other, _)| *other == id) {
                        assert_eq!(bytes, *other, "{fuel:?} {open} {hidden} {id}: {text}");
                    }
                }
            }
        }
    }
    Outcome::Sent
}

impl Source {
    fn below(&mut self, bound: usize) -> usize {
        self.rng.next_u32() as usize % bound
    }

    fn open(&mut self, known: &[String]) -> String {
        match self.below(4) {
            0 => format!("({} ^ {})", self.pick(&["v", "w"]), self.below(9)),
            1 if !known.is_empty() => known[self.below(known.len())].clone(),
            2 => self.pick(&["xs[0]", "xs[3]", "1u8"]).into(),
            _ => self.pick(&["v", "w"]).into(),
        }
    }

    fn event(&mut self, known: &[String]) -> String {
        let a = self.open(known);
        let zero = self.pick(&["zero", "zero", "one"]);
        match self.below(16) {
            0 => "assert k & 1 == 0; ".into(),
            1 => "if on { assert q & 1 == 0; } ".into(),
            2 => "{ let t = 10 / (q & 1); } ".into(),
            3 => "{ let t = Pair { a: q, b: k }; let y = even(t.a); } ".into(),
            4 => "{ let t = Pair { a: q, b: k }; let y = 10 / (t.a & 1); } ".into(),
            5 => "if q & 1 == 0 { h = h ^ 1; } ".into(),
            6 => "for i in 0..q & 3 { h = h ^ 1; } ".into(),
            7 | 8 => format!("{{ let t = 10 / {zero}; }} "),
            9 => format!("assert {a} == {a}; "),
            10 => "assert zero == 1; ".into(),
            11 => "{ let t = [0u8; 90000]; } ".into(),
            12 => "h = h ^ k ^ q; { let t = h as u16; } ".into(),
            13 => format!("for i in 0u8..3 {{ w = {a} ^ i; }} "),
            14 => "{ let t = even(zero); } ".into(),
            _ => format!("xs[3] = {a}; "),
        }
    }

    fn block(&mut self, known: &[String]) -> String {
        let count = self.below(3);
        let mut body = String::new();
        for _ in 0..count {
            body += &if self.below(3) == 0 {
                self.event(known)
            } else {
                let target = self.pick(&["v", "w"]);
                format!("{target} = {}; ", self.open(known))
            };
        }
        if body.is_empty() {
            body += "h = h ^ 1; ";
        }
        body
    }

    fn session(&mut self) -> String {
        const ROLES: [&str; 3] = ["A", "B", "C"];
        let setups = [(); 2].map(|()| {
            self.pick(&[
                "",
                "",
                "",
                "let ok = even(k);",
                "let ok = even(q);",
                "let ok = 1u8;",
            ])
            .to_string()
        });
        let imports = [(); 2].map(|()| self.below(2) == 0);
        let mut known = [const { Vec::new() }; 3];
        let mut roles = String::new();
        for (id, role) in ROLES.into_iter().enumerate() {
            let holds = if id < 2 {
                let import = if id == 1 && imports[0] {
                    "knows A.p;"
                } else {
                    ""
                };
                let public = if id == 0 {
                    "public p = 5u8;"
                } else {
                    "public r = 6u8;"
                };
                format!(
                    "{import} HOLDER let q = random(u8); {public} {}",
                    setups[id]
                )
            } else {
                let import = if imports[1] { "knows B.r;" } else { "" };
                format!("{import} let k = 1u8; let q = 1u8;")
            };
            write!(roles, "role {role} {{ {holds} }} ").unwrap();
        }
        if imports[0] {
            known[1].push("p".to_string());
        }
        if imports[1] {
            known[2].push("r".to_string());
        }
        let start = "let on = true; let zero = 0u8; let one = 1u8; let mut h = 0u8;
             let mut v = 1u8; let mut w = 2u8; let mut xs = [0u8, 1, 2, 3];";
        let mut steps: String = (ROLES.iter())
            .map(|role| format!("{role} {{ {start} }} "))
            .collect();
        steps = format!("step start {{ {steps} }} ");
        let mut sent = 0;
        for step in 0..2 + self.below(3) {
            let mut body = String::new();
            for _ in 0..1 + self.below(3) {
                let from = self.below(3);
                let to = (from + 1 + self.below(2)) % 3;
                let role = ROLES[from];
                let work = self.block(&known[from]);
                if self.below(3) == 0 {
                    write!(body, "{role} {{ {work} }} ").unwrap();
                    continue;
                }
                let value = self.open(&known[from]);
                let name = format!("m{sent}");
                sent += 1;
                write!(
                    body,
                    "{role} {{ {work} let {name} = {value}; }} {role} -> {}: {name}; ",
                    ROLES[to]
                )
                .unwrap();
                known[from].push(name.clone());
                known[to].push(name);
                if self.below(3) == 0 {
                    write!(body, "{role} {{ {} }} ", self.event(&[])).unwrap();
                }
            }
            write!(steps, "step t{step} {{ {body} }} ").unwrap();
        }
        format!(
            "struct Pair {{ a: u8, b: u8 }}
             fn even(x: u8) -> bool {{ assert x & 1 == 0; return true; }}
             protocol P {{ {roles} {steps} }}"
        )
    }
}

#[test]
fn v1_accepted_roles_send_the_same_messages_for_every_secret_draw() {
    let mut source = Source {
        rng: Sha256CtrDrbg::new([0x17; 32]),
        traps: true,
    };
    let mut outcomes = [[0; 3]; 2];
    for _ in 0..3000 {
        let text = source.session();
        for (kind, holder) in HOLDERS.iter().enumerate() {
            let outcome = sends_the_same(&text.replace("HOLDER", holder));
            outcomes[kind][outcome as usize] += 1;
        }
    }
    let [drawn, [sent, refused, leaks]] = outcomes;
    assert_eq!(drawn, [3000, 0, 0]);
    assert!(sent > 100 && refused == 0 && leaks > 100, "{outcomes:?}");
}

#[test]
fn e3_a_public_value_is_sent_beside_a_secret_of_the_same_type() {
    for (ty, value, sent) in [("i16", "-5", [255, 251]), ("F", "258", [1, 2])] {
        let source = format!(
            "field F = 3329u256;
             protocol P {{
                 role A {{ secret k: {ty} = {value}; public p: {ty} = {value}; }}
                 role B {{}}
                 step s {{ A {{ let on = true; }} A -> B: on; }}
                 step t {{ A {{ let kept = k; }} A -> B: p; B {{ let same = p; }} }}
                 verify B {{ assert same == {value}; }}
             }}"
        );
        let (session, _) = run(&source);
        assert_eq!(session.accepted, [false, true], "{source}");
        assert_eq!(session.sent[1].as_deref(), Some(&sent[..]), "{source}");
        let leak = source.replace("A -> B: p;", "A -> B: k;");
        assert!(load(&leak).is_err(), "{leak}");
    }
    let source = "protocol P { role A { public x = random(i16); secret k = random(i16); }
        role B { knows A.x; } step s { A { let on = true; } } }";
    let (session, taken) = run(source);
    assert_eq!(session.sent[0].as_ref(), Some(&taken[0].1));
}

fn coins(after: &str) -> String {
    format!(
        "protocol P {{ role A {{ let base = random(u8); }} role B {{}} role C {{ let c = random(u8); }}
            step s {{
                A {{
                    let first = random(bool);
                    let mut total = 0u64;
                    for i in 0..3 {{
                        let coin = random(u8);
                        if coin < 100 {{
                            let extra = random(u16);
                            total = total + extra as u64;
                        }} else if coin == 255 {{
                            let never = random(UInt<512>);
                        }}
                        {after}
                        total = total + coin as u64;
                    }}
                    let last = random(u32);
                }}
                A -> B: total;
                A -> B: last;
            }}
            step t {{ C {{ let d = random(u64); }} C -> B: d; }} }}"
    )
}

#[test]
fn c168_a_skipped_draw_takes_nothing_from_the_stream() {
    let source = coins("");
    let program = program(&source);
    let direct = program.direct().unwrap().unwrap();
    let vars: Vec<_> = direct.draws.iter().map(|d| (&*d.var, d.len)).collect();
    let sites = [
        ("base", 1),
        ("c", 1),
        ("first", 1),
        ("coin", 1),
        ("extra", 2),
        ("never", 64),
        ("last", 4),
        ("d", 8),
    ];
    assert_eq!(vars, sites);
    let [_, entry] = &direct.roles[0].entries[..] else {
        panic!("{:?}", direct.roles[0].entries)
    };
    assert_eq!(entry.on_demand, Some(DRAW_LEN * (1 + 3 * 2 + 1)));

    let (session, taken) = run(&source);
    assert_eq!(session.aborted, [None, None, None]);
    let mut stream = Sha256CtrDrbg::new(SEED);
    let mut expected = Vec::new();
    let mut next = |id: usize| {
        let mut bytes = vec![0; sites[id].1];
        stream.fill_bytes(&mut bytes);
        expected.push((id, bytes.clone()));
        bytes
            .iter()
            .fold(0, |value, &byte| value << 8 | u64::from(byte))
    };
    for id in 0..3 {
        next(id);
    }
    let mut total = 0;
    let mut extras = 0;
    for _ in 0..3 {
        let coin = next(3);
        if coin < 100 {
            extras += 1;
            total += next(4);
        }
        total += coin;
    }
    let (last, d) = (next(6), next(7));
    assert!((1..3).contains(&extras), "the seed takes both branches");
    assert_eq!(taken, expected);
    let sent = [
        &total.to_be_bytes()[..],
        &last.to_be_bytes()[4..],
        &d.to_be_bytes(),
    ];
    assert_eq!(session.sent, sent.map(|bytes| Some(bytes.to_vec())));
}

#[test]
fn c168_a_rejected_entry_keeps_only_the_draws_it_made() {
    let (_, all) = run(&coins(""));
    let (session, taken) = run(&coins("assert i != 1;"));
    assert!(matches!(session.aborted[0], Some(Abort::Rejected(site))
        if site.kind == milkybar_proto::AssertKind::Protocol));
    assert_eq!(session.sent[0], None);
    let ids: Vec<_> = taken.iter().map(|(id, _)| *id).collect();
    let made = ids.len() - 1;
    assert_eq!(ids.last(), Some(&7));
    assert_eq!(ids[..made].iter().filter(|&&id| id == 3).count(), 2);
    assert_eq!(taken[..made], all[..made]);
    let bytes: Vec<u8> = taken.into_iter().flat_map(|(_, bytes)| bytes).collect();
    let mut stream = vec![0; bytes.len()];
    Sha256CtrDrbg::new(SEED).fill_bytes(&mut stream);
    assert_eq!(bytes, stream);
}

#[test]
fn an_empty_loop_draws_nothing_and_a_blocked_entry_neither() {
    let source = "protocol P { role A {} role B {}
        step s { A { for i in 3..3 { let x = random(u8); } let on = true; } A -> B: on;
            B { if on { let y = random(u8); } } } }";
    let program = program(source);
    let (session, taken) = run_with(&program, &|_, bytes| Some(bytes.to_vec()));
    assert_eq!(session.unwrap().aborted, [None, None]);
    assert_eq!(taken.iter().map(|t| t.0).collect::<Vec<_>>(), [1]);
    for delivered in [None, Some(vec![2])] {
        let (session, taken) = run_with(&program, &move |_, _| delivered.clone());
        assert!(session.unwrap().aborted[1].is_some());
        assert!(taken.is_empty(), "{taken:?}");
    }
}

#[test]
fn a_draw_in_a_statement_has_the_value_of_one_in_a_binding() {
    let wide = "116861031711507117942968879996637373555345612423250313509121155759695164604417
        by { 2^240: 5, 3^2: 5, 7349: 2 }";
    for (ty, zero) in [
        ("bool", "false"),
        ("u8", "0"),
        ("u256", "0"),
        ("i64", "0"),
        ("UInt<512>", "0"),
        ("Int<512>", "0"),
        ("[u8; 5]", "[0; 5]"),
        ("Bytes<5>", "b\"\\x00\\x00\\x00\\x00\\x00\""),
        ("Small", "0"),
        ("Wide", "0"),
        ("Id", "Id(0)"),
    ] {
        let source = |body: &str| {
            format!(
                "field Small = 17; field Wide = {wide}; type Id = distinct u32;
                 protocol P {{ role A {{}} role B {{}}
                    step s {{ A {{ let mut v: {ty} = {zero}; {body} let after = random(u16); }}
                        A -> B: v; A -> B: after; }} }}"
            )
        };
        let drawn = format!("let x = random({ty}); v = x;");
        let (plain, _) = run(&source(&drawn));
        let (nested, _) = run(&source(&format!("if true {{ {drawn} }}")));
        assert_eq!(nested.sent, plain.sent, "{ty}");
        assert!(nested.sent.iter().all(Option::is_some), "{ty}");
    }
}

#[test]
fn k2_a_draw_in_a_statement_is_opaque_to_the_analyzer() {
    let draws = |source: &str| {
        let program = program(source);
        let input = format!("{:?}", program.plan().unwrap().engine_input);
        let count = |name: &str| input.matches(&format!("name: \"{name}\"")).count();
        (count("random"), count("$opaque"))
    };
    let source = |body: &str| {
        format!("protocol P {{ role A {{}} role B {{}} step s {{ A {{ {body} }} }} }}")
    };
    assert_eq!(draws(&source("let x = random(u256);")), (1, 0));
    assert_eq!(draws(&source("{ let x = random(u256); }")), (0, 1));
}

#[test]
fn e10_a_secret_never_decides_whether_a_statement_draws() {
    leaks(
        "protocol P { role A { secret k = random(bool); } role B {}
            step s { A { if k { let x = random(u8); } } } }",
    );
}

#[test]
fn altered_draws_of_a_statement_fail_validation() {
    use milkybar_proto::plan::{Drawn, Plan};
    let program = program(&coins(""));
    let plan = program.plan().unwrap();
    let check = |plan: &Plan| plan.validate("setup.mb", program.checked());
    assert!(check(plan).is_ok());
    let entry = |p: &mut Plan| -> usize {
        let found = p
            .sequence
            .transitions
            .iter()
            .position(|t| t.on_demand.is_some());
        found.unwrap()
    };
    let cases: [fn(&mut Plan, usize); 5] = [
        |p, entry| p.sequence.transitions[entry].on_demand = None,
        |p, entry| p.sequence.transitions[entry].on_demand = Some(DRAW_LEN),
        |p, entry| {
            p.sequence.transitions[entry].draws.pop();
        },
        |p, _| p.sequence.draws.swap(3, 4),
        |p, _| {
            if let Drawn::Local { name, .. } = &mut p.sequence.draws[3] {
                name.push('x');
            }
        },
    ];
    for (case, alter) in cases.into_iter().enumerate() {
        let mut altered = plan.clone();
        let entry = entry(&mut altered);
        alter(&mut altered, entry);
        assert!(check(&altered).is_err(), "{case}");
    }
}
