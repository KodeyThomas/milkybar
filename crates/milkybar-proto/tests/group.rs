mod common;

use common::expected::{self, Expected};
use common::session::agrees_on_malformed;
use milkybar_core::codes::{LOW_ENTROPY_DLOG, SECRET_SENT, UNENCODABLE};
use milkybar_core::drbg::Sha256CtrDrbg;
use milkybar_core::group::{Elem, GroupId};
use milkybar_core::parser::parse_str;
use milkybar_core::term::Value;
use milkybar_host::oracle::{self, RunOptions};
use milkybar_lang::integer::Integer;
use milkybar_lang::module::std_file;
use milkybar_lang::preview::Curve;
use milkybar_lang::{Diagnostic, InterpOptions, Span, codes};
use milkybar_proto::artifact::{self, Vm};
use milkybar_proto::drive::{self, Abort, Executor, Interp, Session, interpret};
use milkybar_proto::encoding::Defect;
use milkybar_proto::plan::{Direct, Program, Rejected, Site, compile};
use milkybar_proto::{
    AssertKind, Channel, DRAW_LEN, Draw, Generated, Role, Ty, generate, manifest,
};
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

const SCHNORR: &str = include_str!("../../../examples/schnorr.mb");

const SECP256K1: &str = "Secp256k1 encoding sec1_compressed hash sha256";

fn over_secp256k1(source: &str) -> String {
    let twin = source
        .replace("Ristretto255 encoding ristretto255 hash sha256", SECP256K1)
        .replace("Ristretto255;", &format!("{SECP256K1};"));
    assert_ne!(twin, source);
    assert!(!twin.contains("Ristretto255"), "{twin}");
    twin
}

fn matches_the_legacy_protocol(
    (expected, case): (&Expected, &str),
    source: &str,
    fill: Option<u8>,
    sent_secrets: &[(&str, &str)],
) {
    let g = legacy(source);
    let program = program(source);
    let direct = program.direct().unwrap().unwrap();
    assert_eq!(direct.draws, g.draws, "{source}");
    assert_eq!(direct.messages, g.messages, "{source}");
    assert_eq!(direct.schedule, g.schedule, "{source}");
    assert_eq!(direct.global_verify, g.global_verify, "{source}");
    let marked = |mut roles: Vec<Role>, is_secret: bool| {
        for (role, name) in sent_secrets {
            let role = roles.iter_mut().find(|r| r.name == *role).unwrap();
            let binding = role.state.iter().position(|v| v.name == *name).unwrap();
            let secret = &mut role.labels[binding].secret;
            let was = std::mem::replace(secret, is_secret);
            assert_ne!(was, is_secret, "{source}: {name}");
        }
        roles
    };
    assert_eq!(direct.roles, marked(g.roles.clone(), true), "{source}");
    let laid = |roles: &[Role], draws: &[Draw], global| {
        let layout = expected::layout(roles, &g.messages, &g.schedule, global);
        expected::draws(draws) + &layout
    };
    expected.same(
        &format!("{case} layout"),
        &laid(&g.roles, &g.draws, g.global_verify.as_ref()),
        &laid(
            &marked(direct.roles.clone(), false),
            &direct.draws,
            direct.global_verify.as_ref(),
        ),
    );

    let ran = run(&direct, fill, &[]);
    let taken = ran.taken.clone();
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
        let text = statement(s.span.start, s.span.end);
        let text = match s.kind {
            AssertKind::Protocol => text,
            AssertKind::Encode(_) => text.rsplit(' ').next().unwrap(),
            other => panic!("{source}: {other:?}"),
        };
        (text, s.kind)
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
    expected.same(
        &format!("{case} session"),
        &expected::session(&old, |s| format!("{:?}", old_site(s))),
        &expected::session(&new, |s| format!("{:?}", site(s))),
    );
    let unencodable = (new.aborted.iter().flatten()).find_map(|abort| match abort {
        Abort::Rejected(site) if matches!(site.kind, AssertKind::Encode(_)) => Some(site),
        _ => None,
    });
    let curve = Curve::of(&program.checked().protocol.as_ref().unwrap().groups).unwrap();
    let parsed = parse_str(source).unwrap();
    for input in [&parsed, &program.plan().unwrap().engine_input] {
        let mut oracle = Stream::new(fill);
        let report = match oracle::run(input, &RunOptions::default(), &mut oracle) {
            Ok(report) => report,
            Err(error) => {
                assert_eq!(error.code, UNENCODABLE, "{source}");
                let sent = &source[error.span.start..error.span.end];
                let site = unencodable.unwrap_or_else(|| panic!("{source}: {error:?}"));
                assert_eq!(&source[site.span.start..site.span.end], sent);
                continue;
            }
        };
        assert_eq!(unencodable, None, "{source}");
        assert_eq!(taken, oracle.taken, "{source}");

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
                    Ty::Point => {
                        let wire = interp.call("mbp_point_wire", &[raw]).unwrap();
                        assert_eq!(curve.encode_stored(raw).as_ref(), Some(&wire), "{source}");
                        wire
                    }
                    _ => raw.to_vec(),
                };
                let value = &report.roles[&role.name][&v.name];
                assert_eq!(bytes, encoded(value), "{source}: {}.{}", role.name, v.name);
            }
        }
    }
}

fn every_protocol_matches(curve: &str, over_curve: impl Fn(&str) -> String + Sync) {
    let over_curve = &over_curve;
    let expected = Expected::read("group", curve);
    let drawn = [
        ("diffie_hellman", None),
        ("diffie_hellman with zeros", Some(0)),
        ("diffie_hellman with ones", Some(0xff)),
    ];
    let cases = (EQUIVALENT.into_iter().enumerate())
        .map(|(case, source)| (case.to_string(), source, None))
        .chain(drawn.map(|(case, fill)| (case.to_string(), DIFFIE_HELLMAN, fill)));
    std::thread::scope(|scope| {
        let expected = &expected;
        for (case, source, fill) in cases {
            scope.spawn(move || {
                matches_the_legacy_protocol((expected, &case), &over_curve(source), fill, &[]);
            });
        }
        let secrets = &[("Prover", "s")];
        scope.spawn(move || {
            let source = over_curve(SCHNORR);
            matches_the_legacy_protocol((expected, "schnorr"), &source, None, secrets);
        });
    });
    expected.finish();
}

#[test]
fn a_group_protocol_matches_the_legacy_protocol_and_the_oracle() {
    every_protocol_matches("ristretto255", str::to_string);
}

#[test]
fn m21_a_secp256k1_protocol_matches_the_legacy_protocol_and_the_oracle() {
    every_protocol_matches("secp256k1", over_secp256k1);
}

const ROUNDS: &str = "protocol P {
    group G = Ristretto255;
    role A { secret x = random(Scalar); public X = pk(x); }
    role B { knows A.X; }
    step s {
        A { nonce k = random(Scalar); let R = pk(k); } A -> B: R;
        B { let c = random(Scalar); } B -> A: c;
        A { let s = respond(k, c, x); } A -> B: s;
        B { let ok = accepts(s, R, c, X); assert ok; }
    }
    verify B { assert accepts(s, R, c, X); assert accepts(s + 1, R, c, X); }
}
fn pk(s: Scalar) -> Point { return s * G; }
fn respond(k: Scalar, c: Scalar, x: Scalar) -> Scalar { let cx = c * x; return k + cx; }
fn accepts(s: Scalar, R: Point, c: Scalar, X: Point) -> bool {
    let left = pk(s);
    return left == R + c * X;
}";

#[test]
fn n4_a_role_that_calls_functions_runs_as_if_it_held_their_bodies() {
    let inlined = [
        ("pk(x)", "x * G"),
        ("pk(k)", "k * G"),
        ("respond(k, c, x)", "k + c * x"),
        ("accepts(s, R, c, X)", "s * G == R + c * X"),
        ("accepts(s + 1, R, c, X)", "(s + 1) * G == R + c * X"),
    ];
    let inlined = (inlined.iter()).fold(ROUNDS.to_string(), |source, (call, body)| {
        assert!(source.contains(call), "{call}");
        source.replace(call, body)
    });
    let sources = [ROUNDS.to_string(), inlined];
    for over_curve in [str::to_string, over_secp256k1 as fn(&str) -> String] {
        let programs = sources.clone().map(|source| program(&over_curve(&source)));
        let [called, written] = [&programs[0], &programs[1]].map(|p| p.direct().unwrap().unwrap());
        assert_eq!(called.roles, written.roles);
        let ends = |session: &Session<Site>| -> Vec<bool> {
            session.aborted.iter().map(Option::is_none).collect()
        };
        for script in [&[][..], &[(3, &[0; 32][..])]] {
            let [a, b] = [&called, &written].map(|direct| run(direct, None, script).session());
            assert_eq!((&a.states, &a.sent), (&b.states, &b.sent));
            assert_eq!((&a.accepted, ends(&a)), (&b.accepted, ends(&b)));
            assert_eq!(ends(&a), [true, false], "the last assertion fails");
        }
    }
}

#[test]
fn m21_the_secp256k1_identity_rejects_its_sender_and_reaches_nobody() {
    let step = "protocol P { group G = Ristretto255; role A { let on = true; } role B {}
        step s { A { let X = G; let O = X - X; } A -> B: on; A -> B: X; A -> B: O; }
        step t { B { let Y = X + G; } B -> A: Y; }
        verify A { assert Y == 2 * G; } verify B { assert O == G - G; } }";
    let import = "protocol P { group G = Ristretto255; role A { public O = 0 * G; }
        role B { knows A.O; } step s { B { let same = O == G - G; } B -> A: same; } }";
    let unset = [vec![0; 64], vec![1]].concat();
    let before_step = [vec![1], unset.repeat(3)].concat();
    for (source, message, kept) in [(step, 2, Some(before_step)), (import, 0, None)] {
        let ristretto = program(source);
        let direct = ristretto.direct().unwrap().unwrap();
        let session = run(&direct, None, &[]).session();
        assert_eq!(session.aborted, [None, None], "{source}");
        assert_eq!(session.sent[message], Some(vec![0; 32]), "{source}");

        let source = over_secp256k1(source);
        let secp = program(&source);
        let direct = secp.direct().unwrap().unwrap();
        let session = run(&direct, None, &[]).session();
        let site = Site {
            span: direct.message_span(message),
            kind: AssertKind::Encode(Some(message)),
        };
        assert_eq!(&source[site.span.start..site.span.end], "O");
        assert_eq!(session.aborted[0], Some(Abort::Rejected(site)), "{source}");
        assert!(matches!(session.aborted[1], Some(Abort::Blocked(_))));
        assert!(session.sent.iter().all(Option::is_none), "{source}");
        assert_eq!(session.states[0], kept, "{source}");
        assert_eq!(session.accepted, [false, false], "{source}");
    }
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
        let (expected, found) = (honest.sent[0].as_ref().unwrap().len(), sent.len());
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
fn m21_an_invalid_secp256k1_point_rejects_the_receiver() {
    let source = over_secp256k1(
        "protocol P { group G = Ristretto255; role A {} role B {}
        step s { A { let V = 3 * G; } A -> B: V; B { let W = V + G; } B -> A: W; }
        verify A { assert W != V; } verify B { assert W - G == V; } }",
    );
    let compressed = |tag: u8, x: &str| [vec![tag], bytes(x)].concat();
    let small = |x: u8| format!("{:062}{x:02x}", 0);
    let base = "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
    let double = "c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5";
    let modulus = "fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f";
    let above = "fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc30";
    let invalid = [
        vec![0; 33],
        compressed(0, base),
        compressed(1, base),
        compressed(4, base),
        compressed(2, &small(5)),
        compressed(3, &small(0)),
        compressed(2, modulus),
        compressed(2, above),
        vec![0xff; 33],
    ];
    for encoding in &invalid {
        assert!(Elem::decode(GroupId::Secp256k1, encoding).is_none());
    }
    let lengths = [vec![0], bytes(base), vec![2; 34], vec![4; 65], vec![]];
    let refused = [invalid.to_vec(), lengths.to_vec()].concat();
    let accepted = [(compressed(2, base), compressed(2, double))];
    check_deliveries(&source, &Defect::Point, &refused, &accepted);

    let program = program(&source);
    let direct = program.direct().unwrap().unwrap();
    let session = run(&direct, None, &[(0, &compressed(3, base))]).session();
    let Some(Abort::Rejected(site)) = &session.aborted[1] else {
        panic!("{:?}", session.aborted);
    };
    assert_eq!(site.kind, AssertKind::Encode(Some(1)));
    assert_eq!(session.aborted[0], Some(Abort::Blocked(1)));
}

#[test]
fn m21_a_secp256k1_scalar_message_is_canonical_and_big_endian() {
    let source = over_secp256k1(
        "protocol P { group G = Ristretto255; role A {} role B {}
        step s { A { let V: Scalar = 5; } A -> B: V; B { let w = V + 1; } B -> A: w; }
        verify A { assert w != V; } verify B { assert w * G == V * G + G; } }",
    );
    let top = bytes("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364140");
    let above = |by: u8| {
        let mut out = top.clone();
        out[31] += by;
        out
    };
    let refused = [above(1), above(2), vec![0xff; 32], vec![0; 31], vec![0; 33]];
    let accepted = [(top.clone(), vec![0; 32]), (vec![0; 32], edges(0, 0, 1))];
    check_deliveries(&source, &Defect::Scalar, &refused, &accepted);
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
    let ristretto = "struct Pair<T> { on: bool, a: T, b: T }
        protocol P { group G = Ristretto255; role A {} role B {}
        step s { A { let x: Scalar = 5; let p = Pair { on: true, a: x, b: 7 };
            let all = [p, p]; }
          A -> B: p; A -> B: all; B { let sum = p.a + p.b; } B -> A: sum; }
        verify A { assert sum == 12; } }";
    for source in [ristretto.to_string(), over_secp256k1(ristretto)] {
        let program = program(&source);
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
}

#[test]
fn a_point_inside_a_structure_of_a_role_is_refused() {
    for (value, sent, ty) in [
        ("Box { v: X }", "A -> B: p;", "Box<Point>"),
        ("Box { v: X }", "", "Box<Point>"),
        ("[Box { v: X }; 2]", "A -> B: p;", "[Box<Point>; 2]"),
        ("Box { v: Box { v: X } }", "", "Box<Box<Point>>"),
        ("Option::Some(X)", "A -> B: p;", "Option<Point>"),
        ("[Option::Some(X); 2]", "", "[Option<Point>; 2]"),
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
fn a_scalar_inside_a_variant_crosses_a_message_and_a_state() {
    let source = "enum Share<T> { Lost, Held(bool, T), Both([Box<T>; 2]) } struct Box<T> { v: T }
        protocol P { group G = Ristretto255;
        role A { let first: Option<Scalar> = Option::None; } role B {}
        step s { A { let x: Scalar = 5; let some = Option::Some(x); let none: Option<Scalar> = Option::None;
            let held = Share::Held(true, x);
            let all = [held, Share::Lost, Share::Both([Box { v: x }, Box { v: 7 }])]; }
          A -> B: some; A -> B: none; A -> B: held; A -> B: all; }
        step t { B { let kept = some;
            let P = match some { Option::Some(k) => k * G, Option::None => G };
            let sum = match all[2] { Share::Both(b) => b[0].v + b[1].v, Share::Held(on, v) => v, Share::Lost => 0 }; }
          B -> A: P; B -> A: sum; }
        verify A { assert P == 5 * G && sum == 12 && first == none; }
        verify B { assert none == Option::None && kept == Option::Some(5) && all[0] == held; } }";
    let program = program(source);
    let direct = program.direct().unwrap().unwrap();
    let honest = run(&direct, None, &[]).session();
    assert_eq!(honest.accepted, [true, true]);
    let index = |i: u8| vec![0, 0, 0, i];
    let five = edges(5, 0, 0);
    let held = [index(1), vec![1], five.clone()].concat();
    let both = [index(2), five.clone(), edges(7, 0, 0)].concat();
    let some = [index(1), five].concat();
    let all = [held.clone(), index(0), both].concat();
    let sent = [some.clone(), index(0), held, all].map(Some);
    assert_eq!(honest.sent[..4], sent);
    let a = honest.states[0].as_ref().unwrap();
    let unused = [index(0), vec![0; 32]].concat();
    assert_eq!(a[..36], unused);
    assert_eq!(a[68..140], [some, unused].concat());

    let top = bytes(ORDER_LESS_ONE);
    let mut order = top.clone();
    order[0] += 1;
    let accepted = [index(1), top].concat();
    let session = run(&direct, None, &[(0, &accepted)]).session();
    let kept = session.states[1].as_ref().unwrap();
    assert_eq!(kept[..36], accepted);
    for (message, at, invalid, component) in [
        (0, 4, &order, "some.Some.0"),
        (2, 5, &order, "held.Held.1"),
        (3, 5, &order, "all[0].Held.1"),
        (3, 77, &vec![0xff; 32], "all[2].Both.0[1].v"),
    ] {
        let mut sent = honest.sent[message].clone().unwrap();
        sent[at..at + 32].copy_from_slice(invalid);
        let session = run(&direct, None, &[(message, &sent)]).session();
        let Some(Abort::Rejected(site)) = &session.aborted[1] else {
            panic!("{component}: {:?}", session.aborted);
        };
        assert_eq!(site.kind, AssertKind::Decode(message), "{component}");
        assert_eq!(session.states[1], None, "{component}");
        let malformed = direct.malformed(message, &sent).unwrap();
        assert_eq!(malformed.component, component);
        assert_eq!(malformed.defect, Defect::Scalar, "{component}");
    }
}

fn secret_result(source: &str) -> Result<bool, String> {
    let program = load(source).map_err(|r| r.diagnostics[0].message.clone())?;
    program
        .direct()
        .map_err(|errors| errors[0].message.clone())?;
    let plan = program.plan().unwrap();
    let bindings = plan.sequence.bindings.iter();
    let result = bindings.zip(&plan.flow.labels).find(|(b, _)| b.name == "R");
    Ok(result.unwrap().1.secret)
}

#[test]
fn e10_a_match_is_never_less_secret_than_an_if_with_helpers() {
    let setups = [
        "secret x = random(Scalar);",
        "secret x: Scalar = 5;",
        "let x = random(Scalar);",
        "public x: Scalar = 5;",
    ];
    let arms = [
        ("n * G", "G"),
        ("n * n * G", "G"),
        ("inv(n) * G", "G"),
        ("x * G", "G"),
        ("G", "x * G"),
        ("inv(x)", "c"),
        ("inv(n)", "c"),
        ("n", "c"),
        ("c", "x"),
        ("c + 1", "c"),
    ];
    let compare = |setup: &str, held: &str, sent: &str| {
        let source = |compute: &str| {
            format!(
                "struct Box<T> {{ on: bool, v: T }}
                 fn on<T>(b: Box<T>) -> bool {{ return b.on; }}
                 fn value<T>(b: Box<T>) -> T {{ return b.v; }}
                 protocol P {{ group G = Ristretto255;
                   role A {{ {setup} public c: Scalar = 3; let ok = true; }} role B {{}}
                   step s {{ A {{ {compute} }} A -> B: {sent}; }} }}"
            )
        };
        for (some, none) in arms {
            let matched = source(&format!(
                "let R = match Option::Some({held}) {{
                   Option::Some(n) => {some}, Option::None => {none} }};"
            ));
            let value = some.split(' ').map(|word| match word {
                "n" => "value(d)",
                "inv(n)" => "inv(value(d))",
                other => other,
            });
            let value = value.collect::<Vec<_>>().join(" ");
            let branched = source(&format!(
                "let d = Box {{ on: true, v: {held} }}; let mut R = {none};
                 if on(d) {{ R = {value}; }}"
            ));
            match (secret_result(&matched), secret_result(&branched)) {
                (Ok(secret), Ok(expected)) => assert!(secret || !expected, "{matched}"),
                (Ok(_), Err(reason)) => panic!("{matched}: {reason}"),
                (Err(_), _) => {}
            }
        }
    };
    std::thread::scope(|scope| {
        for setup in setups {
            for held in ["x", "c"] {
                for sent in ["R", "ok"] {
                    scope.spawn(move || compare(setup, held, sent));
                }
            }
        }
    });
}

#[test]
fn an_arm_binding_is_no_draw_of_the_role_with_the_same_name() {
    let source = |setup: &str, compute: &str| {
        format!(
            "protocol P {{ group G = Ristretto255; role A {{ secret x = random(Scalar); {setup} }} role B {{}}
               step s {{ A {{ {compute} let on = true; }} A -> B: on; }} }}"
        )
    };
    let known = "secret k: Scalar = 5;";
    let product = "let S = match Option::Some(k) { Option::Some(x) => x * G, Option::None => G };";
    let inverse = "let S = match Option::Some(k) { Option::Some(x) => inv(x), Option::None => 1 };";
    for (compute, warnings, released) in [
        (product, vec![LOW_ENTROPY_DLOG], vec!["x * G"]),
        (inverse, Vec::new(), Vec::new()),
    ] {
        let source = source(known, compute);
        let program = program(&source);
        let plan = program.plan().unwrap();
        let list = |found: &[Diagnostic]| found.iter().map(|d| d.code).collect::<Vec<_>>();
        assert_eq!(list(&plan.warnings), warnings, "{compute}");
        let at = (plan.flow.released.iter()).map(|at| &source[at.start..at.end]);
        assert_eq!(at.collect::<Vec<_>>(), released, "{compute}");
        let refused = list(&program.direct().unwrap_err());
        assert_eq!(refused, [codes::SECRET_BRANCH], "{compute}");
    }
    let public = "public o: Option<u8> = Option::Some(3);";
    let compute = "let S = match o { Option::Some(n) => x * G, Option::None => inv(x) * G };";
    assert!(program(&source(public, compute)).direct().is_ok());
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
fn secrecy_accepts_products_with_a_generator_and_refuses_to_send_other_secrets() {
    secrecy_of_products("Ristretto255");
}

#[test]
fn e3_secrecy_judges_products_over_secp256k1_alike() {
    secrecy_of_products(SECP256K1);
}

fn secrecy_of_products(curve: &str) {
    let source = |setup: &str, step: &str, verify: &str| {
        format!(
            "protocol P {{ group G = {curve}; group H = {curve};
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
        let program = program(&source);
        assert_eq!(program.plan().unwrap().warnings, [], "{source}");
        assert!(program.direct().unwrap().is_some(), "{source}");
    }
    let found = |source: &str, diagnostics: &[Diagnostic]| -> Vec<_> {
        (diagnostics.iter())
            .map(|d| (d.code, source[d.span.start..d.span.end].to_string()))
            .collect()
    };

    let failing = source(known, "assert x * G == G; let S = G + G;", "");
    let checked = program(&failing);
    assert_eq!(checked.plan().unwrap().warnings, [], "{failing}");
    let session = run(&checked.direct().unwrap().unwrap(), None, &[]).session();
    let Some(Abort::Rejected(site)) = &session.aborted[0] else {
        panic!("{failing}: {:?}", session.aborted);
    };
    let assertion = &failing[site.span.start..site.span.end];
    assert_eq!(assertion.trim_end_matches(';'), "assert x * G == G");
    assert_eq!(session.sent.last(), Some(&None), "{failing}");

    let guessable = [
        (known, "let S = x * G;", "x * G"),
        (known, "let y = -x; let S = H * y;", "H * y"),
        (drawn, "let S = (x + 1) * G;", "(x + 1) * G"),
        (drawn, "let S = x * x * G;", "x * x * G"),
        (drawn, "let mut y = x; let S = y * G;", "y * G"),
    ];
    for (setup, step, at) in guessable {
        let source = source(setup, step, "");
        let program = program(&source);
        let warnings = found(&source, &program.plan().unwrap().warnings);
        assert_eq!(warnings, [(LOW_ENTROPY_DLOG, at.to_string())], "{source}");
        let session = run(&program.direct().unwrap().unwrap(), None, &[]).session();
        assert_eq!(session.aborted, [None, None], "{source}");
        assert!(session.sent.iter().all(Option::is_some), "{source}");
    }

    let inverted = [
        (known, inverse, "x"),
        (drawn, "let y = inv(x - 1); let S = G + G;", "x - 1"),
    ];
    for (setup, step, at) in inverted {
        let source = source(setup, step, "");
        let errors = program(&source).direct().map(|_| ()).expect_err(&source);
        let expected = [(codes::SECRET_FIELD_ZERO, at.to_string())];
        assert_eq!(found(&source, &errors), expected, "{source}");
    }

    let refused = [
        (drawn, "let S = x * X;", "S"),
        (drawn, "let S = x * -G;", "S"),
        (drawn, "let S = x * (x * G);", "S"),
        (drawn, "let S = x * G + x * X;", "S"),
        (drawn, "let S = x;", "S"),
        (drawn, "let S = inv(x);", "S"),
        (drawn, "public T = x * X; let S = G + G;", "x * X"),
    ];
    for (setup, step, at) in refused {
        let source = source(setup, step, "");
        let Err(rejected) = load(&source) else {
            panic!("accepted: {source}");
        };
        let errors = found(&source, &rejected.diagnostics);
        assert_eq!(errors, [(SECRET_SENT, at.to_string())], "{source}");
    }
}

#[test]
fn the_manifest_describes_the_group_as_the_legacy_one_does() {
    let ristretto = "protocol P {
        group G = Ristretto255;
        group H = Ristretto255;
        role A { secret x = random(Scalar); public X = x * H; let half = inv(2); }
        role B { knows A.X; }
        step s { A { let on = true; nonce r = random(Scalar); let R = r * G; }
            A -> B: half; A -> B: R; A -> B: on; }
        verify B { assert on; assert X != R; }
    }";
    let expected = Expected::read("manifests", "group");
    for (curve, source, draw, point, stored) in [
        (
            "ristretto255",
            ristretto.to_string(),
            "wide-reduce-le64",
            "point-ristretto255",
            128,
        ),
        (
            "secp256k1",
            over_secp256k1(ristretto),
            "wide-reduce-be48",
            "point-sec1-compressed",
            65,
        ),
    ] {
        let profile = Profile::default_profile();
        let g = legacy(&source);
        let old = artifact::lower(&g, &profile).unwrap();
        let program = program(&source);
        let direct = program.direct().unwrap().unwrap();
        let new = direct.lower(&profile).unwrap();
        let manifests = [
            manifest::to_json(&g, &old, &profile, "group.mb", &source),
            manifest::direct_to_json(&direct, &new, &profile).unwrap(),
        ];
        let between = |json: &str, from: &str, to: &str| {
            let (_, rest) = json.split_once(&format!("\n  \"{from}\": ")).unwrap();
            let (section, _) = rest.split_once(&format!("\n  \"{to}\": ")).unwrap();
            section.to_string()
        };
        for (section, next, part) in [
            ("group", "bytes_capacity_words", r#""index": 1"#),
            ("randomness", "roles", &format!("\"Scalar\": \"{draw}\"")),
            ("messages", "draws", &format!("\"encoding\": \"{point}\"")),
            ("draws", "schedule", r#""type": "Scalar""#),
        ] {
            let [old, new] = [0, 1].map(|i| between(&manifests[i], section, next));
            assert_eq!(new, old, "{section}");
            assert!(new.contains(part), "{section}: {new}");
            expected.same(&format!("{curve} {section}"), &old, &new);
        }
        let states = |json: &str| -> Vec<String> {
            (json.split(r#""state": ["#).skip(1))
                .map(|rest| rest.split_once(r#""artifact""#).unwrap().0.to_string())
                .collect()
        };
        let [old, new] = [0, 1].map(|i| states(&manifests[i]));
        assert_eq!(new, old);
        assert_eq!(new.len(), 2);
        assert!(new[0].contains(&format!("\"len\": {stored}")), "{}", new[0]);
        expected.same(&format!("{curve} states"), &old.concat(), &new.concat());
    }
    expected.finish();
}

#[test]
fn m21_a_scalar_keeps_its_draw_beside_wide_values() {
    let modulus = "116861031711507117942968879996637373555345612423250313509121155759695164604417";
    let ristretto = format!(
        "field F = {modulus} by {{ 2^240: 5, 3^2: 5, 7349: 2 }};
         struct Note {{ f: F, n: Int<512> }}
         protocol P {{ group G = Ristretto255;
           role A {{ secret x = random(Scalar); public f = random(F); secret w = random(UInt<512>);
             public X = x * G; }}
           role B {{ knows A.f; knows A.X; }}
           step s {{ A {{ let note = Note {{ f: 258, n: -7 }}; }} A -> B: note;
             B {{ let sum = note.f + f; let twice = note.n * 2; }} B -> A: twice; }}
           verify A {{ assert twice == -14; assert X == x * G; }}
           verify B {{ assert sum - f == 258 && X != G; }} }}"
    );
    let order = "7237005577332262213973186563042994240857116359379907606001950938285454250989";
    let secp_order =
        "115792089237316195423570985008687907852837564279074904382605163141518161494337";
    let secp256k1 = over_secp256k1(&ristretto);
    for (source, order, drawn, little_endian) in [
        (ristretto, order, 64, true),
        (secp256k1, secp_order, 48, false),
    ] {
        let program = program(&source);
        let direct = program.direct().unwrap().unwrap();
        let lens: Vec<_> = direct.draws.iter().map(|d| d.len).collect();
        assert_eq!(lens, [drawn, 49, 64]);
        let run = run(&direct, None, &[]);
        let taken = run.taken.clone();
        let session = run.session();
        assert_eq!(session.accepted, [true, true]);

        let reduced = |bytes: &[u8], modulus: &str, len: usize| {
            let modulus = Integer::parse(modulus, 10).unwrap();
            let (_, rest) = Integer::from_be_bytes(bytes).div_rem(&modulus).unwrap();
            rest.to_be_bytes(len)
        };
        let mut wide = taken[0].clone();
        if little_endian {
            wide.reverse();
        }
        let mut x = reduced(&wide, order, 32);
        if little_endian {
            x.reverse();
        }
        let f = reduced(&taken[1], modulus, 33);
        let state = session.states[0].as_ref().unwrap();
        assert_eq!(state[..129], [&x[..], &f, &taken[2]].concat());

        let profile = Profile::default_profile();
        let artifacts = direct.lower(&profile).unwrap();
        let json = manifest::direct_to_json(&direct, &artifacts, &profile).unwrap();
        assert!(json.contains("\"var\": \"x\", \"step\": null, \"type\": \"Scalar\" }"));
    }
}
