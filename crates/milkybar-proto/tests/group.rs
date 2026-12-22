mod common;

use common::session::agrees_on_malformed;
use milkybar_core::drbg::Sha256CtrDrbg;
use milkybar_core::group::{Elem, GroupId};
use milkybar_core::parser::parse_str;
use milkybar_core::term::Value;
use milkybar_host::oracle::{self, RunOptions};
use milkybar_lang::module::std_file;
use milkybar_lang::{InterpOptions, Span, codes};
use milkybar_proto::artifact::{self, Vm};
use milkybar_proto::drive::{self, Abort, Executor, Interp, Session, interpret};
use milkybar_proto::encoding::Defect;
use milkybar_proto::plan::{Direct, Program, Rejected, Site, compile};
use milkybar_proto::{AssertKind, Channel, DRAW_LEN, Generated, Ty, generate, manifest};
use milkybar_vm::Profile;
use milkybar_vm::verifier::ISA_VERSION;
use rand_core::{CryptoRng, RngCore};

struct Stream {
    rng: Sha256CtrDrbg,
    fill: Option<u8>,
    taken: Vec<Vec<u8>>,
}

impl Stream {
    fn new(fill: Option<u8>) -> Self {
        Self {
            rng: Sha256CtrDrbg::new([0x5a; 32]),
            fill,
            taken: Vec::new(),
        }
    }

    fn draw(&mut self, len: usize) -> [u8; DRAW_LEN] {
        let mut slot = [0; DRAW_LEN];
        self.fill_bytes(&mut slot[..len]);
        slot
    }
}

impl RngCore for Stream {
    fn next_u32(&mut self) -> u32 {
        unreachable!("the runtime draws through fill_bytes")
    }

    fn next_u64(&mut self) -> u64 {
        unreachable!("the runtime draws through fill_bytes")
    }

    fn fill_bytes(&mut self, dest: &mut [u8]) {
        match self.fill {
            Some(byte) => dest.fill(byte),
            None => self.rng.fill_bytes(dest),
        }
        self.taken.push(dest.to_vec());
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core::Error> {
        self.fill_bytes(dest);
        Ok(())
    }
}

impl CryptoRng for Stream {}

type Script<'a> = &'a [(usize, &'a [u8])];

fn deliver(script: Script, message: usize, sent: &[u8]) -> Option<Vec<u8>> {
    let changed = script.iter().find(|(id, _)| *id == message);
    Some(changed.map_or(sent, |(_, bytes)| bytes).to_vec())
}

fn options() -> InterpOptions {
    InterpOptions {
        fuel: u64::MAX / 2,
        mem_bytes: 1 << 32,
        isa: ISA_VERSION,
        ..InterpOptions::default()
    }
}

fn load(source: &str) -> Result<Program, Rejected> {
    compile("group.mb", |path| match path {
        "group.mb" => Some(source.to_string()),
        _ => std_file(path),
    })
}

fn program(source: &str) -> Program {
    load(source).unwrap_or_else(|r| panic!("{source}: {:?}", r.diagnostics))
}

struct Run {
    engines: [Result<Session<Site>, String>; 3],
    taken: Vec<Vec<u8>>,
}

impl Run {
    fn session(self) -> Session<Site> {
        let [interpreted, first, second] = self.engines.map(Result::unwrap);
        assert_eq!(first, interpreted);
        assert_eq!(second, interpreted);
        interpreted
    }
}

fn run(direct: &Direct, fill: Option<u8>, script: Script) -> Run {
    let options = options();
    let mut stream = Stream::new(fill);
    let interpreted = direct.run_with(
        |symbol, args| interpret(direct.program(), &options, symbol, args),
        &mut |id| Ok(stream.draw(direct.draws[id].len)),
        &mut |id, bytes| deliver(script, id, bytes),
    );
    if let Ok(session) = &interpreted {
        agrees_on_malformed(direct, session);
    }
    let compiled = [Profile::default_profile(), Profile::researcher(1 << 30)].map(|profile| {
        let artifacts = direct.lower(&profile).unwrap();
        let mut vm = Vm::new(&artifacts, profile);
        let mut compiled = Stream::new(fill);
        let session = direct.run_with(
            |symbol, args| vm.execute(symbol, args),
            &mut |id| Ok(compiled.draw(direct.draws[id].len)),
            &mut |id, bytes| deliver(script, id, bytes),
        );
        assert_eq!(compiled.taken, stream.taken);
        session
    });
    let [first, second] = compiled;
    Run {
        engines: [interpreted, first, second],
        taken: stream.taken,
    }
}

fn legacy(source: &str) -> Generated {
    let parsed = parse_str(source).unwrap();
    let errors: Vec<_> = (milkybar_core::analyzer::analyze(&parsed).into_iter())
        .filter(|d| d.severity == milkybar_core::span::Severity::Error)
        .collect();
    assert!(errors.is_empty(), "{source}: {errors:?}");
    generate(&parsed).unwrap()
}

fn encoded(value: &Value) -> Vec<u8> {
    match value {
        Value::Scalar(s) => s.to_bytes().to_vec(),
        Value::Point(p) => p.encode().unwrap(),
        Value::Bool(b) => vec![u8::from(*b)],
        other => panic!("{other:?}"),
    }
}

const DIFFIE_HELLMAN: &str = "protocol P {
    group G = Ristretto255;
    role A { secret a = random(Scalar); }
    role B { secret b = random(Scalar); }
    step s {
        A { let X = a * G; } A -> B: X;
        B { let Y = G * b; let kb = b * X; } B -> A: Y;
        A { let ka = Y * a; }
    }
    verify A { assert X == G * a; assert ka == a * Y; }
    verify { assert A.ka == B.kb; assert A.a * B.Y == B.b * A.X; }
}";

const EQUIVALENT: [&str; 5] = [
    "protocol P {
        group G = Ristretto255;
        role A { nonce r = random(Scalar); let half = inv(2); public Q = 3 * G; }
        role B { knows A.Q; }
        step s {
            A { let R = inv(r) * G; let N = -r * G; let D = 2 * R - N; let M = -Q; }
            A -> B: half; A -> B: R; A -> B: N; A -> B: D; A -> B: M;
            B { let one = half + half; let less = one - half * 3; let E = (D + N) * half; }
            B -> A: less;
            B -> A: E;
        }
        verify A { assert r * R == G; assert E == R; assert less == -half; assert N != R; }
        verify B { assert M + Q == G - G; assert Q == G * 3; }
    }",
    "protocol P {
        group G = Ristretto255 encoding ristretto255 hash sha256;
        group H = Ristretto255;
        group Ristretto255 encoding ristretto255 hash sha256;
        group K = Ristretto255 encoding ristretto255 hash sha256;
        role A { secret m = random(Scalar); nonce r = random(Scalar); }
        role B { }
        step s {
            A { let C = m * H + r * K; let U = H; let V = K + G; }
            A -> B: C; A -> B: U; A -> B: V;
        }
        verify A { assert C - r * K == H * m; assert H != K; assert G != H; }
        verify B { assert U == H; assert V - G == K; assert C != U; }
    }",
    "protocol P {
        group G = Ristretto255;
        role A { knows B.Y; secret x = random(Scalar); public X = x * G; }
        role B { secret y = random(Scalar); public Y = y * G; knows A.X; let S = y * X; }
        role C { knows A.X; secret z = random(Scalar); let T = z * X; }
        step s {
            A { let S = x * Y; let ok = X == X; nonce w = random(Scalar); let W = w * S; }
            A -> B: ok;
            A { let O = X - X; } A -> B: O;
            B { let Z = O + Y; let same = O == -O; } B -> A: Z; B -> A: same;
        }
        verify A { assert Z == Y; assert inv(w) * W == S; assert same; }
        verify C { assert inv(z) * T == X; }
        verify { assert A.S == B.S; }
    }",
    "protocol P {
        group G = Ristretto255;
        role A { secret x = random(Scalar); let ten = 10 * G; }
        role B { }
        step s { A { let X = x * G; } A -> B: X; B { let Y = X + G; assert Y == X; } B -> A: Y; }
        verify A { assert X == x * G; }
        verify B { assert X == X; }
    }",
    "protocol P {
        group G = Ristretto255;
        role A { secret x = random(Scalar); public Two = 2 * G; }
        role B { knows A.Two; }
        step s { A { let X = x * G; } A -> B: X; B { let Y = X + Two; } B -> A: Y; }
        verify A { assert Y - X == G; }
        verify B { assert Y != X; }
        verify { assert A.x * G == B.X; assert A.x * G == B.Y; }
    }",
];

fn matches_the_legacy_protocol(source: &str, fill: Option<u8>) {
    let g = legacy(source);
    let program = program(source);
    let direct = program.direct().unwrap().unwrap();
    assert_eq!(direct.draws, g.draws, "{source}");
    assert_eq!(direct.messages, g.messages, "{source}");
    assert_eq!(direct.schedule, g.schedule, "{source}");
    assert_eq!(direct.global_verify, g.global_verify, "{source}");
    assert_eq!(direct.roles, g.roles, "{source}");

    let ran = run(&direct, fill, &[]);
    let mut oracle = Stream::new(fill);
    let parsed = parse_str(source).unwrap();
    let report = oracle::run(&parsed, &RunOptions::default(), &mut oracle).unwrap();
    assert_eq!(ran.taken, oracle.taken, "{source}");
    let new = ran.session();

    let mut stream = Stream::new(fill);
    let slots: Vec<_> = g.draws.iter().map(|d| stream.draw(d.len)).collect();
    let mut interp = Interp::new(&g, options()).unwrap();
    let network = &mut |_, bytes: &[u8]| Some(bytes.to_vec());
    let old = drive::run(&g, &mut interp, &slots, network).unwrap();
    assert_eq!(new.states, old.states, "{source}");
    assert_eq!(new.sent, old.sent, "{source}");
    assert_eq!(new.delivered, old.delivered, "{source}");
    assert_eq!(new.accepted, old.accepted, "{source}");

    let statement = |start: usize, end: usize| source[start..end].trim_end_matches(';');
    let site = |s: &Site| (statement(s.span.start, s.span.end), s.kind);
    let old_site = |s: &milkybar_proto::AssertSite| {
        assert_eq!(s.kind, AssertKind::Protocol, "{source}");
        (statement(s.span.start, s.span.end), s.kind)
    };
    for (new, old) in new.aborted.iter().zip(&old.aborted) {
        match (new, old) {
            (None, None) => {}
            (Some(Abort::Blocked(new)), Some(Abort::Blocked(old))) => assert_eq!(new, old),
            (Some(Abort::Rejected(new)), Some(Abort::Rejected(old))) => {
                assert_eq!(site(new), old_site(old));
            }
            other => panic!("{source}: {other:?}"),
        }
    }
    let global = new.global.as_ref().map(|r| r.as_ref().map_err(site));
    let old_global = (old.global.as_ref()).map(|r| r.as_ref().map_err(old_site));
    assert_eq!(global, old_global, "{source}");

    let accepted = new.aborted.iter().all(Option::is_none) && !matches!(global, Some(Err(_)));
    assert_eq!(accepted, report.all_passed(), "{source}");
    for (id, message) in g.messages.iter().enumerate() {
        let Some(sent) = &new.sent[id] else { continue };
        let value = match message.channel {
            Channel::Wire { wire, .. } => report.wire[wire].delivered.as_ref().unwrap(),
            Channel::Known => &report.roles[&message.from][&message.var],
        };
        assert_eq!(*sent, encoded(value), "{source}: {}", message.var);
    }
    for ((role, state), aborted) in g.roles.iter().zip(&new.states).zip(&new.aborted) {
        let (Some(state), None) = (state, aborted) else {
            continue;
        };
        for v in &role.state {
            let raw = &state[v.offset..v.offset + g.backend.state_len(v.ty)];
            let bytes = match v.ty {
                Ty::Point => interp.call("mbp_point_wire", &[raw]).unwrap(),
                _ => raw.to_vec(),
            };
            let value = &report.roles[&role.name][&v.name];
            assert_eq!(bytes, encoded(value), "{source}: {}.{}", role.name, v.name);
        }
    }
}

#[test]
fn a_group_protocol_matches_the_legacy_protocol_and_the_oracle() {
    let fixed = [Some(0), Some(0xff)].map(|fill| (DIFFIE_HELLMAN, fill));
    let cases = (EQUIVALENT.into_iter().chain([DIFFIE_HELLMAN])).map(|source| (source, None));
    std::thread::scope(|scope| {
        for (source, fill) in cases.chain(fixed) {
            scope.spawn(move || matches_the_legacy_protocol(source, fill));
        }
    });
}

fn bytes(hex: &str) -> Vec<u8> {
    (0..hex.len() / 2)
        .map(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

fn edges(first: u8, middle: u8, last: u8) -> Vec<u8> {
    let mut out = vec![middle; 32];
    (out[0], out[31]) = (first, last);
    out
}

const ONE_G: &str = "e2f2ae0a6abc4e71a884a961c500515f58e30b6aa582dd8db6a65945e08d2d76";
const TWO_G: &str = "6a493210f7499cd17fecb510ae0cea23a110e8d5b901f8acadd3095c73a3b919";
const ORDER_LESS_ONE: &str = "ecd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010";

fn check_deliveries(
    source: &str,
    invalid: &Defect,
    refused: &[Vec<u8>],
    accepted: &[(Vec<u8>, Vec<u8>)],
) {
    let program = program(source);
    let direct = program.direct().unwrap().unwrap();
    let honest = run(&direct, None, &[]).session();
    assert_eq!(honest.accepted, [true, true]);
    for sent in refused {
        let session = run(&direct, None, &[(0, sent)]).session();
        let Some(Abort::Rejected(site)) = &session.aborted[1] else {
            panic!("{sent:02x?}: {:?}", session.aborted);
        };
        assert_eq!(site.span, direct.message_span(0), "{sent:02x?}");
        assert_eq!(&source[site.span.start..site.span.end], "V");
        assert_eq!(site.kind, AssertKind::Decode(0), "{sent:02x?}");
        assert_eq!(session.states[1], None, "{sent:02x?}");
        assert_eq!(session.sent, [honest.sent[0].clone(), None], "{sent:02x?}");
        assert_eq!(session.aborted[0], Some(Abort::Blocked(1)), "{sent:02x?}");
        assert_eq!(session.accepted, [false, false], "{sent:02x?}");
        let malformed = direct.malformed(0, sent).unwrap();
        let (expected, found) = (32, sent.len());
        let defect = if expected == found {
            invalid.clone()
        } else {
            Defect::Length { expected, found }
        };
        assert_eq!(malformed.defect, defect, "{sent:02x?}");
        assert_eq!(malformed.component, "V", "{sent:02x?}");
    }
    for (sent, reply) in accepted {
        let session = run(&direct, None, &[(0, sent)]).session();
        assert_eq!(session.aborted, [None, None], "{sent:02x?}");
        assert_eq!(session.accepted, [true, true], "{sent:02x?}");
        assert_eq!(session.sent[1].as_ref(), Some(reply), "{sent:02x?}");
    }
}

#[test]
fn an_invalid_point_rejects_the_receiver_and_any_other_is_a_value() {
    let source = "protocol P { group G = Ristretto255; role A {} role B {}
        step s { A { let V = 3 * G; } A -> B: V; B { let W = V + G; } B -> A: W; }
        verify A { assert W != V; } verify B { assert W - G == V; } }";
    let invalid = [
        edges(0xed, 0xff, 0x7f),
        edges(0xf3, 0xff, 0x7f),
        edges(0x00, 0xff, 0xff),
        edges(0xff, 0xff, 0xff),
        edges(0x01, 0x00, 0x00),
        edges(0x01, 0xff, 0x7f),
        bytes("26948d35ca62e643e26a83177332e6b6afeb9d08e4268b650f1f5bbd8d81d371"),
        bytes("3eb858e78f5a7254d8c9731174a94f76755fd3941c0ac93735c07ba14579630e"),
        edges(0xec, 0xff, 0x7f),
    ];
    for encoding in &invalid {
        assert!(Elem::decode(GroupId::Ristretto255, encoding).is_none());
    }
    let refused = [invalid.to_vec(), vec![vec![0; 31], vec![0; 33], vec![]]].concat();
    let accepted = [(vec![0; 32], bytes(ONE_G)), (bytes(ONE_G), bytes(TWO_G))];
    check_deliveries(source, &Defect::Point, &refused, &accepted);
}

#[test]
fn a_scalar_message_is_canonical() {
    let source = "protocol P { group G = Ristretto255; role A {} role B {}
        step s { A { let V: Scalar = 5; } A -> B: V; B { let w = V + 1; } B -> A: w; }
        verify A { assert w != V; } verify B { assert w * G == V * G + G; } }";
    let top = bytes(ORDER_LESS_ONE);
    let above = |by: u8| {
        let mut out = top.clone();
        out[0] += by;
        out
    };
    let refused = [above(1), above(2), vec![0xff; 32], vec![0; 31], vec![0; 33]];
    let accepted = [(top.clone(), vec![0; 32]), (vec![0; 32], edges(1, 0, 0))];
    check_deliveries(source, &Defect::Scalar, &refused, &accepted);
}

#[test]
fn a_malformed_group_value_inside_a_generic_structure_is_named() {
    let source = "struct Pair<T> { on: bool, a: T, b: T }
        protocol P { group G = Ristretto255; role A {} role B {}
        step s { A { let x: Scalar = 5; let p = Pair { on: true, a: x, b: 7 };
            let all = [p, p]; }
          A -> B: p; A -> B: all; B { let sum = p.a + p.b; } B -> A: sum; }
        verify A { assert sum == 12; } }";
    let program = program(source);
    let direct = program.direct().unwrap().unwrap();
    let honest = run(&direct, None, &[]).session();
    assert_eq!(honest.accepted, [true, false]);
    for (message, at, component, ty, defect) in [
        (0, 1, "p.a", "Pair<Scalar>", Defect::Scalar),
        (0, 33, "p.b", "Pair<Scalar>", Defect::Scalar),
        (0, 0, "p.on", "Pair<Scalar>", Defect::Bool(255)),
        (1, 98, "all[1].b", "[Pair<Scalar>; 2]", Defect::Scalar),
    ] {
        let mut sent = honest.sent[message].clone().unwrap();
        let len = if component == "p.on" { 1 } else { 32 };
        sent[at..at + len].fill(0xff);
        let session = run(&direct, None, &[(message, &sent)]).session();
        let Some(Abort::Rejected(site)) = &session.aborted[1] else {
            panic!("{component}: {:?}", session.aborted);
        };
        assert_eq!(site.kind, AssertKind::Decode(message), "{component}");
        let malformed = direct.malformed(message, &sent).unwrap();
        assert_eq!(malformed.component, component);
        assert_eq!((malformed.ty.as_str(), malformed.defect), (ty, defect));
    }
}

#[test]
fn a_point_inside_a_structure_of_a_role_is_refused() {
    for (value, sent, ty) in [
        ("Box { v: X }", "A -> B: p;", "Box<Point>"),
        ("Box { v: X }", "", "Box<Point>"),
        ("[Box { v: X }; 2]", "A -> B: p;", "[Box<Point>; 2]"),
        ("Box { v: Box { v: X } }", "", "Box<Box<Point>>"),
    ] {
        let source = format!(
            "struct Box<T> {{ v: T }}
             protocol P {{ group G = Ristretto255; role A {{}} role B {{}}
               step s {{ A {{ let X = 2 * G; let p = {value}; }} {sent} }} }}"
        );
        let Err(rejected) = load(&source) else {
            panic!("accepted: {source}");
        };
        let [error] = &rejected.diagnostics[..] else {
            panic!("{:?}", rejected.diagnostics);
        };
        assert_eq!(error.code, codes::UNSUPPORTED);
        let reason = "holds a point of a group, which only a binding of its own can";
        let message = format!("no protocol plan: type `{ty}` {reason}");
        assert_eq!(error.message, message);
    }
}

#[test]
fn an_inverse_of_zero_at_run_time_is_a_fault() {
    let public = "protocol P { group G = Ristretto255; role A {} role B {}
        step s { A { let c: Scalar = 5; } A -> B: c; B { let d = inv(c - 4); } B -> A: d; }
        verify A { assert d == 1; } }";
    let drawn = "protocol P { group G = Ristretto255; role A { secret x = random(Scalar); } role B {}
        step s { B { let on = true; } B -> A: on; A { let y = inv(x); } } verify A { assert x * y == 1; } }";
    let four = edges(4, 0, 0);
    let cases: [(_, _, _, _, Script); 2] = [
        (public, None, "B_step_s_0", "inv(c - 4)", &[(0, &four)]),
        (drawn, Some(0), "A_step_s_0", "inv(x)", &[]),
    ];
    for (source, fill, entry, at, script) in cases {
        let program = program(source);
        let direct = program.direct().unwrap().unwrap();
        assert!(run(&direct, None, &[]).session().accepted[0], "{source}");
        let faults = run(&direct, fill, script).engines.map(Result::unwrap_err);
        let start = source.find(at).unwrap();
        let span = Span::new(start, start + at.len());
        let trap = format!("{entry}: Exit(Trap {{ kind: DivisionByZero, span: {span:?}");
        assert!(faults[0].starts_with(&trap), "{}", faults[0]);
        for fault in &faults[1..] {
            assert!(fault.starts_with(&format!("{entry}: Trap")), "{fault}");
        }
    }
}

#[test]
fn secrecy_accepts_products_with_a_generator_and_refuses_other_secrets() {
    let source = |setup: &str, step: &str, verify: &str| {
        format!(
            "protocol P {{ group G = Ristretto255; group H = Ristretto255;
                role A {{ knows B.X; {setup} }} role B {{ public X = 7 * G; }}
                step s {{ A {{ {step} }} A -> B: S; }} verify A {{ {verify} }} }}"
        )
    };
    let drawn = "secret x = random(Scalar);";
    let known = "secret x: Scalar = 5;";
    let inverse = "let y = inv(x); let S = 2 * G;";
    let product = "let T = x * X; let S = X;";
    let checks = "assert x * G == 5 * G; assert (x + 1) * X != X;";
    let accepted = [
        (drawn, "let S = x * G;", ""),
        ("nonce x = random(Scalar);", "let S = H * x;", ""),
        ("let x = random(Scalar);", "let S = (x + 1) * G;", ""),
        (drawn, "let S = inv(-x) * H - 3 * X;", ""),
        (drawn, "let y = x; let z = -y; let S = z * G;", ""),
        (drawn, "let S = x * G == X;", ""),
        (drawn, "assert x * G != X; let S = 2 * G;", ""),
        (drawn, inverse, "assert x * y == 1;"),
        (drawn, product, "assert T == 7 * (x * G);"),
        (known, "let S = 2 * G;", checks),
    ];
    for (setup, step, verify) in accepted {
        let source = source(setup, step, verify);
        assert!(program(&source).direct().unwrap().is_some(), "{source}");
    }
    let private = codes::SECRET_TO_PUBLIC;
    let unsupported = codes::UNSUPPORTED;
    let refused = [
        (known, unsupported, "let S = x * G;", "x * G"),
        (known, unsupported, "let y = -x; let S = H * y;", "H * y"),
        (known, unsupported, inverse, "S"),
        (known, unsupported, "assert x * G == G; let S = G + G;", "S"),
        (drawn, unsupported, "let S = (x + 1) * G;", "(x + 1) * G"),
        (drawn, unsupported, "let S = x * x * G;", "x * x * G"),
        (drawn, unsupported, "let mut y = x; let S = y * G;", "y * G"),
        (drawn, unsupported, "let S = x * X;", "S"),
        (drawn, unsupported, "let S = x * -G;", "S"),
        (drawn, unsupported, "let S = x * (x * G);", "S"),
        (drawn, unsupported, "let S = x * G + x * X;", "S"),
        (drawn, unsupported, "let S = x;", "S"),
        (drawn, unsupported, "let S = inv(x);", "S"),
        (
            drawn,
            unsupported,
            "let y = inv(x - 1); let S = G + G;",
            "S",
        ),
        (drawn, private, "public T = x * X; let S = G + G;", "x * X"),
    ];
    for (setup, code, step, at) in refused {
        let source = source(setup, step, "");
        let Err(rejected) = load(&source) else {
            panic!("accepted: {source}");
        };
        let found: Vec<_> = (rejected.diagnostics.iter())
            .map(|d| (d.code, &source[d.span.start..d.span.end]))
            .collect();
        assert_eq!(found, [(code, at)], "{source}");
    }
}

#[test]
fn the_manifest_describes_the_group_as_the_legacy_one_does() {
    let source = "protocol P {
        group G = Ristretto255;
        group H = Ristretto255;
        role A { secret x = random(Scalar); public X = x * H; let half = inv(2); }
        role B { knows A.X; }
        step s { A { let on = true; nonce r = random(Scalar); let R = r * G; }
            A -> B: half; A -> B: R; A -> B: on; }
        verify B { assert on; assert X != R; }
    }";
    let profile = Profile::default_profile();
    let g = legacy(source);
    let old = artifact::lower(&g, &profile).unwrap();
    let program = program(source);
    let direct = program.direct().unwrap().unwrap();
    let new = direct.lower(&profile).unwrap();
    let manifests = [
        manifest::to_json(&g, &old, &profile, "group.mb", source),
        manifest::direct_to_json(&direct, &new, &profile).unwrap(),
    ];
    let between = |json: &str, from: &str, to: &str| {
        let (_, rest) = json.split_once(&format!("\n  \"{from}\": ")).unwrap();
        let (section, _) = rest.split_once(&format!("\n  \"{to}\": ")).unwrap();
        section.to_string()
    };
    for (section, next, part) in [
        ("group", "bytes_capacity_words", r#""index": 1"#),
        ("randomness", "roles", r#""Scalar": "wide-reduce"#),
        ("messages", "draws", r#""encoding": "point-ristretto255"#),
        ("draws", "schedule", r#""type": "Scalar""#),
    ] {
        let [old, new] = [0, 1].map(|i| between(&manifests[i], section, next));
        assert_eq!(new, old, "{section}");
        assert!(new.contains(part), "{section}: {new}");
    }
    let states = |json: &str| -> Vec<String> {
        (json.split(r#""state": ["#).skip(1))
            .map(|rest| rest.split_once(r#""artifact""#).unwrap().0.to_string())
            .collect()
    };
    let [old, new] = [0, 1].map(|i| states(&manifests[i]));
    assert_eq!(new, old);
    assert_eq!(new.len(), 2);
    assert!(new[0].contains(r#""len": 128"#), "{}", new[0]);
}
