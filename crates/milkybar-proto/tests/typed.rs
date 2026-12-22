use milkybar_lang::value::Value;
use milkybar_lang::{Bits, CallFailure, InterpOptions, Outcome, Span, TrapKind, U256, codes};
use milkybar_lower::{DifferentialVerdict, InterpTestOutcome, run_tests_differential, source_trap};
use milkybar_proto::AssertKind;
use milkybar_proto::artifact::{Artifacts, Vm};
use milkybar_proto::drive::{Abort, Session, Stop, interpret};
use milkybar_proto::plan::{Direct, Plan, Program, Rejected, Site, compile};
use milkybar_vm::outcome::TrapKind as VmTrapKind;
use milkybar_vm::{Outcome as VmOutcome, Profile};

const WIDTHS: [Bits; 6] = [
    Bits::B8,
    Bits::B16,
    Bits::B32,
    Bits::B64,
    Bits::B128,
    Bits::B256,
];

type Script<'a> = &'a [(usize, &'a [u8])];

type Entry = (String, Vec<Vec<u8>>, Result<Vec<u8>, Site>);

#[derive(Debug, PartialEq, Eq)]
enum End {
    Finished(Session<Site>),
    Trapped {
        symbol: String,
        kind: TrapKind,
        span: Span,
    },
}

#[derive(Debug, PartialEq, Eq)]
struct Run {
    entries: Vec<Entry>,
    end: End,
}

impl Run {
    fn session(&self) -> &Session<Site> {
        match &self.end {
            End::Finished(session) => session,
            trapped => panic!("{trapped:?}"),
        }
    }

    fn sent(&self, message: usize) -> &[u8] {
        self.session().sent[message].as_deref().expect("sent")
    }
}

fn drive(
    direct: &Direct,
    script: Script,
    mut exec: impl FnMut(&str, &[&[u8]]) -> Result<Vec<u8>, Stop<Span>>,
    trap: impl Fn(&str, Vec<Value>) -> (TrapKind, Span),
) -> Run {
    let mut entries = Vec::new();
    let mut trapped = None;
    let finished = direct.run(
        |symbol, args| {
            let result = exec(symbol, args);
            let outcome = match &result {
                Ok(out) => Ok(out.clone()),
                Err(Stop::Reject(span)) => Err(direct.site(*span)),
                Err(Stop::Fault(_)) => {
                    let (kind, span) = trap(symbol, args.iter().map(|a| byte_array(a)).collect());
                    let symbol = symbol.to_string();
                    trapped = Some(End::Trapped { symbol, kind, span });
                    return result;
                }
            };
            let args = args.iter().map(|a| a.to_vec()).collect();
            entries.push((symbol.to_string(), args, outcome));
            result
        },
        &mut |message, sent| {
            let changed = script.iter().find(|(m, _)| *m == message);
            Some(changed.map_or(sent, |(_, bytes)| bytes).to_vec())
        },
    );
    let end = match finished {
        Ok(session) => End::Finished(session),
        Err(reason) => trapped.unwrap_or_else(|| panic!("{reason}")),
    };
    Run { entries, end }
}

fn byte_array(bytes: &[u8]) -> Value {
    let byte = |&b: &u8| Value::Int(U256::from_u64(b.into()));
    Value::Array(bytes.iter().map(byte).collect())
}

fn vm_trap(artifacts: &Artifacts, profile: &Profile, symbol: &str, args: &[Value]) -> (u8, Span) {
    let (set, manifest) = artifacts.get(symbol).unwrap();
    let words = manifest.encode_args(args).unwrap();
    let outcome = (set.artifact)
        .execute(manifest.function_index, &words, profile)
        .unwrap();
    match outcome {
        VmOutcome::Trap {
            kind: VmTrapKind::User(reason),
            pc,
            ..
        } => (reason, set.span_at(pc).expect("a trap has a source site")),
        other => panic!("{symbol}: {other:?}"),
    }
}

fn on_both(program: &Program, script: Script) -> Run {
    let direct = &program.direct().unwrap().unwrap();
    let options = InterpOptions::default();
    let interpreted = drive(
        direct,
        script,
        |symbol, args| interpret(direct.program(), &options, symbol, args),
        |symbol, args| match milkybar_lang::call_function(direct.program(), symbol, args, &options)
        {
            Err(CallFailure::Exit(Outcome::Trap { kind, span, .. })) => (kind, span),
            other => panic!("{symbol}: {other:?}"),
        },
    );
    for profile in [Profile::default_profile(), Profile::researcher(1 << 30)] {
        let artifacts = direct.lower(&profile).unwrap();
        let mut vm = Vm::new(&artifacts, profile.clone());
        let compiled = drive(
            direct,
            script,
            |symbol, args| vm.execute(symbol, args),
            |symbol, args| {
                let (reason, span) = vm_trap(&artifacts, &profile, symbol, &args);
                (source_trap(reason).expect("a source trap"), span)
            },
        );
        assert_eq!(compiled, interpreted, "{script:?}");
    }
    interpreted
}

fn load(source: &str) -> Result<Program, Rejected> {
    compile("typed.mb", |path| {
        (path == "typed.mb").then(|| source.to_string())
    })
}

fn program(source: &str) -> Program {
    load(source).unwrap_or_else(|r| panic!("{source}: {:?}", r.diagnostics))
}

fn text(source: &str, span: Span) -> &str {
    &source[span.start..span.end]
}

fn big_endian(value: U256, bits: Bits) -> Vec<u8> {
    let bytes = value.limbs.iter().rev().flat_map(|l| l.to_be_bytes());
    bytes.skip(32 - bits.width() as usize / 8).collect()
}

fn counting(bits: Bits) -> U256 {
    (1..=u64::from(bits.width() / 8)).fold(U256::ZERO, |v, byte| {
        v.wrapping_shl(8).or_bits(U256::from_u64(byte))
    })
}

#[test]
fn every_integer_width_is_big_endian_in_messages_and_kept_in_state() {
    for bits in WIDTHS {
        let x = counting(bits);
        let doubled = x.wrapping_add(x).truncate(bits.width());
        let source = format!(
            "fn double(x: {bits}) -> {bits} {{ return x *% 2; }}
             protocol P {{ role A {{}} role B {{}}
               step s {{ A {{ let on = true; let x = {x}{bits}; let max = ~0{bits}; }}
                 A -> B: x; A -> B: on; A -> B: max; B {{ let y = double(x); }} B -> A: y; }}
               step t {{ A {{ let z = y; }} }}
               verify A {{ assert z == x *% 2 && x / z == 0; }}
               verify B {{ assert x == {x}{bits}; assert max == ~0; assert on && y > 0; }} }}",
            x = x.to_hex()
        );
        let run = on_both(&program(&source), &[]);
        assert_eq!(run.session().accepted, [true, true], "{source}");
        assert_eq!(run.sent(0), big_endian(x, bits), "{source}");
        assert_eq!(run.sent(1), [1]);
        assert_eq!(run.sent(2), vec![0xff; bits.width() as usize / 8]);
        assert_eq!(run.sent(3), big_endian(doubled, bits));
    }
}

#[test]
fn an_integer_message_of_another_length_is_malformed() {
    for bits in WIDTHS {
        let source = format!(
            "protocol P {{ role A {{}} role B {{}}
               step s {{ A {{ let x = 1{bits}; let y = 2{bits}; }} A -> B: x; A -> B: y; }}
               verify B {{ assert x < y; }} }}"
        );
        let program = program(&source);
        let len = bits.width() as usize / 8;
        for wrong in [0, len - 1, len + 1, 2 * len] {
            let run = on_both(&program, &[(1, &vec![0; wrong])]);
            let session = run.session();
            let Some(Abort::Rejected(site)) = &session.aborted[1] else {
                panic!("{bits} with {wrong} bytes: {session:?}");
            };
            assert_eq!(site.kind, AssertKind::Decode(1));
            assert_eq!(site.span.start, source.find("y; }\n").unwrap());
            assert_eq!(session.states[1], None);
            assert_eq!(session.accepted, [false, false]);
            assert_eq!(session.states[0].as_ref().map(Vec::len), Some(2 * len));
        }
        let max = vec![0xff; len];
        let run = on_both(&program, &[(0, &max)]);
        assert_eq!(run.session().accepted, [false, false]);
        assert_eq!(run.session().states[1].as_ref().unwrap()[..len], max);
    }
}

#[test]
fn a_failed_operation_traps_at_its_own_site() {
    for bits in WIDTHS {
        let len = bits.width() as usize / 8;
        let max: &[u8] = &vec![0xff; len];
        let zero: &[u8] = &vec![0; len];
        let mut cases = vec![
            ("x + 1", max, TrapKind::ArithmeticOverflow),
            ("x * 2", max, TrapKind::ArithmeticOverflow),
            ("x - 1", zero, TrapKind::ArithmeticOverflow),
            ("7 / x", zero, TrapKind::DivisionByZero),
            ("7 % x", zero, TrapKind::DivisionByZero),
        ];
        if bits != Bits::B8 {
            cases.push(("x as u8", max, TrapKind::ArithmeticOverflow));
        }
        for (operation, delivered, kind) in cases {
            let source = format!(
                "fn fails(x: {bits}) -> bool {{ return ({operation}) == 0; }}
                 protocol P {{ role A {{}} role B {{}}
                   step s {{ A {{ let x = 1{bits}; }} A -> B: x; B {{ let first = x; }} }}
                   step t {{ BODY }} verify B {{ assert first == x; }} }}"
            );
            for body in [
                "B { let ok = fails(x); }".to_string(),
                format!("B {{ let y = {operation}; }}"),
            ] {
                let source = source.replace("BODY", &body);
                let program = program(&source);
                let run = on_both(&program, &[(0, delivered)]);
                let End::Trapped {
                    symbol,
                    kind: k,
                    span,
                } = &run.end
                else {
                    panic!("{source}: {run:?}");
                };
                assert_eq!((symbol.as_str(), *k), ("B_step_t_0", kind), "{source}");
                assert!(
                    text(&source, *span).contains(operation),
                    "{source}: {span:?}"
                );
                let in_function = span.start < source.find("protocol").unwrap();
                assert_eq!(in_function, body.contains("fails"), "{source}");
                let results: Vec<_> = (run.entries.iter())
                    .map(|e| &e.2.as_ref().unwrap()[..2 * len])
                    .collect();
                let mut sent = vec![0; len];
                sent[len - 1] = 1;
                assert_eq!(results, [sent.repeat(2), delivered.repeat(2)], "{source}");
            }
        }
        let source = format!(
            "protocol P {{ role A {{}} role B {{}}
               step s {{ A {{ let x = 1{bits}; }} A -> B: x; B {{ let y = x +% 1; }} }}
               verify B {{ assert y == 0; }} }}"
        );
        let run = on_both(&program(&source), &[(0, max)]);
        assert_eq!(run.session().accepted, [false, true], "{source}");
    }
}

#[test]
fn integer_tests_agree_on_the_interpreter_and_the_vm() {
    let source = "fn quotient_or_zero(n: u64, d: u64) -> u64 { return n / d; }
        test \"precedence\" { assert 2u8 + 3u8 * 4u8 == 14; }
        test \"skips\" { let d = 0u64; assert d == 0 || quotient_or_zero(8, d) == 0; }
        test \"rejects\" { let x = 0xffu8; assert x > 1; assert x as u16 + 1 == 255; }
        test \"traps\" { assert quotient_or_zero(8, 0) == 0; }";
    let program = program(source);
    let report = run_tests_differential(
        &program.checked().program,
        &Profile::default_profile(),
        &InterpOptions::default(),
    );
    let ends: Vec<_> = (report.tests.iter())
        .map(|test| {
            assert_eq!(test.verdict, DifferentialVerdict::Agree, "{}", test.name);
            match &test.interpreter {
                Some(InterpTestOutcome::Ok { .. }) => "",
                Some(
                    InterpTestOutcome::Reject { span, .. } | InterpTestOutcome::Trap { span, .. },
                ) => text(source, *span),
                other => panic!("{}: {other:?}", test.name),
            }
        })
        .collect();
    assert_eq!(ends, ["", "", "assert x as u16 + 1 == 255", "n / d"]);
}

#[test]
fn malformed_integer_plans_fail_validation() {
    use milkybar_lang::Type;
    use milkybar_lang::ir::{Expr, Stmt};
    use milkybar_proto::plan::Repr;

    let program = program(
        "protocol P { role A {} role B {} step s { A { let x = 1u8; let y = x + 2; } A -> B: y; } }",
    );
    let plan = program.plan().unwrap();
    let check = |plan: &Plan| plan.validate("typed.mb", program.checked());
    assert!(check(plan).is_ok());
    fn value(plan: &mut Plan, id: usize) -> &mut Expr {
        match &mut plan.sequence.computations[id] {
            Stmt::Let { value, .. } => value,
            other => panic!("{other:?}"),
        }
    }
    type Break = fn(&mut Plan);
    let cases: [(&str, Break); 5] = [
        ("changes type in transit", |p| {
            p.reprs[2] = Repr::Uint(Bits::B16)
        }),
        ("changes type", |p| {
            p.types[0] = milkybar_proto::Ty::Bytes(2)
        }),
        ("not well typed", |p| {
            if let Expr::Int { value, .. } = value(p, 0) {
                *value = U256::from_u64(256);
            }
        }),
        ("not well typed", |p| {
            if let Expr::Binary { rhs, .. } = value(p, 1)
                && let Expr::Int { ty, .. } = &mut **rhs
            {
                *ty = Type::U(Bits::B16);
            }
        }),
        ("not well typed", |p| {
            if let Expr::Binary { ty, .. } = value(p, 1) {
                *ty = Type::Bool;
            }
        }),
    ];
    for (reason, corrupt) in cases {
        let mut broken = plan.clone();
        corrupt(&mut broken);
        let error = check(&broken).expect_err(reason);
        assert_eq!(error.code, codes::UNSUPPORTED);
        assert!(error.message.contains(reason), "{reason}: {error:?}");
    }
}
