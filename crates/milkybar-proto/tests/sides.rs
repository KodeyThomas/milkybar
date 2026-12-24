mod common;

use std::sync::atomic::{AtomicUsize, Ordering};

use common::replay;
use common::session::program;
use milkybar_host::{HonestNetwork, Host, RngDraws, SplitMix64};
use milkybar_lang::ast::BinOp;
use milkybar_lang::value::Value;
use milkybar_lang::{InterpOptions, Part, PartKind, PartResult, Span, U256, call_function_watched};
use milkybar_proto::artifact::{Artifacts, Vm};
use milkybar_proto::debug::{Call, Calls, Failure};
use milkybar_proto::drive::Stop;
use milkybar_proto::events::Halt;
use milkybar_proto::plan::{Compared, Comparisons, Direct, Ended, Judged, Program, Side};
use milkybar_proto::slots_len;
use milkybar_vm::opcode::{EQ, GT, LT, SLT};
use milkybar_vm::{Event, Observer, Outcome, Profile};

type Word = [u64; 4];

/// What the code of an assertion took from the stack of the VM.
#[derive(Debug)]
enum Taken {
    /// The two words of a comparison.
    Compared([Word; 2]),
    /// The stack at a call, whose last words are the arguments.
    Called(Vec<Word>),
}

struct Words {
    entry: usize,
    /// By the place in the code, whether an assertion starts there or something else does.
    places: Vec<Option<bool>>,
    is_inside: bool,
    opcode: Option<u8>,
    stack: Vec<Word>,
    taken: Vec<Taken>,
}

impl Words {
    fn new(artifacts: &Artifacts, symbol: &str, assertions: &[Span]) -> Self {
        let has_entry = |set: &&milkybar_lower::LoweredSet| {
            set.entries.iter().any(|entry| entry.symbol == symbol)
        };
        let set = artifacts.all().find(has_entry).unwrap();
        let mut functions = set.functions.iter();
        let entry = functions
            .position(|f| !f.is_wrapper && f.name == symbol)
            .unwrap();
        let mut places = vec![None; set.artifact.code().len()];
        for at in set.source_map.iter().filter(|at| at.function == entry) {
            let inside = |outer: &Span| outer.start <= at.span.start && at.span.end <= outer.end;
            places[at.pc as usize] = Some(assertions.iter().any(inside));
        }
        Self {
            entry: set.functions[entry].vm_index,
            places,
            is_inside: false,
            opcode: None,
            stack: Vec::new(),
            taken: Vec::new(),
        }
    }
}

struct Both<'a>(&'a mut Calls, &'a mut Words);

impl Observer for Both<'_> {
    fn event(&mut self, event: Event) {
        self.0.event(event);
        let words = &mut *self.1;
        match event {
            Event::Step {
                func, pc, opcode, ..
            } => {
                let is_entry = func == words.entry;
                if let Some(inside) = words.places[pc as usize].filter(|_| is_entry) {
                    words.is_inside = inside;
                }
                words.opcode = (is_entry && words.is_inside).then_some(opcode);
            }
            Event::Call { .. } if words.opcode.is_some() => {
                let stack = std::mem::take(&mut words.stack);
                words.taken.push(Taken::Called(stack));
            }
            _ => {}
        }
    }

    fn state(&mut self, stack: &[milkybar_vm::U256], memory: &[u8]) {
        self.0.state(stack, memory);
        let words = &mut *self.1;
        let Some(opcode) = words.opcode else {
            return;
        };
        words.stack = stack.iter().map(|word| word.0).collect();
        if let ([.., a, b], EQ | LT | GT | SLT) = (stack, opcode) {
            words.taken.push(Taken::Compared([a.0, b.0]));
        }
    }
}

/// The words of a value on the stack, or none if it is in a buffer or wider than a word.
fn words(value: &Value, found: &mut Vec<Word>) -> Option<()> {
    match value {
        Value::Int(x) => found.push(x.limbs),
        Value::Bool(x) => found.push(U256::from_u64((*x).into()).limbs),
        Value::Array(items) | Value::Struct(items) => {
            return items.iter().try_for_each(|item| words(item, found));
        }
        Value::Wide(_) | Value::Bytes(_) | Value::Unit => return None,
    }
    Some(())
}

/// Where the VM took the operands of `part` after `from`, or none if no test can tell. Fails if it
/// did not take them.
fn taken(part: &Part, taken: &[Taken], from: usize) -> Option<Result<usize, String>> {
    let is_comparison = match &part.kind {
        PartKind::Compare(_) => true,
        PartKind::Call(_) => false,
        _ => return None,
    };
    let mut sides = Vec::new();
    for side in &part.sides {
        let mut of_side = Vec::new();
        words(side.value.as_ref()?, &mut of_side)?;
        sides.push(of_side);
    }
    let all = sides.concat();
    if all.is_empty() {
        return None;
    }
    let called = |t: &Taken| matches!(t, Taken::Called(stack) if stack.ends_with(&all));
    let calls = (from..taken.len()).find(|&at| called(&taken[at]));
    let compared = || {
        let [left, right] = &sides[..] else {
            return None;
        };
        let count = left.len().max(1);
        let is_pair = |(n, t): (usize, &Taken)| {
            let (l, r) = (left[n], right[n]);
            matches!(t, Taken::Compared(pair) if *pair == [l, r] || *pair == [r, l])
        };
        let mut starts = from..(taken.len() + 1).saturating_sub(count);
        starts.find(|&at| taken[at..at + count].iter().enumerate().all(is_pair))
    };
    let found = calls.or_else(|| is_comparison.then(compared).flatten());
    let builtin = !is_comparison && !taken[from..].iter().any(|t| matches!(t, Taken::Called(_)));
    if found.is_none() && builtin {
        return None;
    }
    Some(found.ok_or_else(|| format!("the VM did not take {all:?} for {part:?} from {taken:?}")))
}

#[derive(Default)]
struct Ran {
    /// The calls that came to an assertion, and what these compared.
    calls: Vec<(String, Option<Vec<Compared>>)>,
    sent: Vec<Option<Vec<u8>>>,
    /// How many parts the words of the VM confirm, and how many no word can.
    confirmed: usize,
    unchecked: usize,
}

struct Subject<'a> {
    direct: Direct<'a>,
    artifacts: Artifacts,
    comparisons: Comparisons<'a>,
    spans: Vec<Span>,
}

impl<'a> Subject<'a> {
    fn new(program: &'a Program) -> Option<Self> {
        let direct = program.direct().ok()??;
        let artifacts = direct.lower(&Profile::default_profile()).ok()?;
        let code = direct.program().clone();
        let assertions = program.plan()?.assertions();
        Some(Self {
            comparisons: program.comparisons(code).unwrap().unwrap(),
            artifacts,
            spans: assertions.iter().map(|a| a.span).collect(),
            direct,
        })
    }

    fn confirm(&self, symbol: &str, args: &[&[u8]], log: &[Taken], ran: &mut Ran) {
        let options = InterpOptions {
            fuel: u64::MAX,
            mem_bytes: u64::MAX,
            isa: milkybar_vm::verifier::ISA_VERSION,
            ..InterpOptions::default()
        };
        let byte = |b: &u8| Value::Int(U256::from_u64((*b).into()));
        let args = args
            .iter()
            .map(|a| Value::Array(a.iter().map(byte).collect()));
        let (_, evaluated) = call_function_watched(
            self.direct.program(),
            symbol,
            args.collect(),
            &options,
            &self.spans,
            1 << 20,
        );
        let mut from = 0;
        for part in (evaluated.iter()).flat_map(|e| e.evaluations.iter().flat_map(|r| &r.parts)) {
            match taken(part, log, if evaluated.len() == 1 { from } else { 0 }) {
                None => ran.unchecked += 1,
                Some(Ok(at)) => {
                    from = at;
                    ran.confirmed += 1;
                }
                Some(Err(why)) => panic!("{symbol}: {why}"),
            }
        }
    }

    fn run(&self, deliver: impl Fn(usize, &[u8]) -> Vec<u8>) -> Ran {
        let direct = &self.direct;
        let mut vm = Vm::new(&self.artifacts, Profile::default_profile());
        let mut ran = Ran::default();
        let execute = |symbol: &str, args: &[&[u8]]| {
            let mut watch = Calls::new(&self.artifacts, &self.spans);
            let mut words = Words::new(&self.artifacts, symbol, &self.spans);
            watch.begin(symbol, args);
            let mut both = Both(&mut watch, &mut words);
            let (outcome, result) = match vm.attempt_observed(symbol, args, &mut both) {
                Ok(out) => (Ok(out.clone()), Ok(out)),
                Err(Halt::Rejected(at)) => (Err((Failure::Rejected, at)), Err(Stop::Reject(at))),
                Err(Halt::Trapped(at)) => {
                    let fault = Stop::Fault("a trap".into());
                    (Err((Failure::Trapped, at)), Err(fault))
                }
                Err(other) => panic!("{symbol}: {other:?}"),
            };
            let reached = &watch.calls[0].reached;
            if !reached.is_empty() {
                let compared = self.comparisons.of(symbol, args, &outcome, reached);
                self.confirm(symbol, args, &words.taken, &mut ran);
                ran.calls.push((symbol.to_string(), compared));
            }
            result
        };
        let mut drawn = 0u8;
        let mut draws = |draw: usize| {
            drawn = drawn.wrapping_add(1);
            Ok(vec![drawn; slots_len(direct.draws[draw].len)])
        };
        let mut sent = vec![None; direct.messages.len()];
        let mut network = |message: usize, bytes: &[u8]| {
            sent[message] = Some(bytes.to_vec());
            Some(deliver(message, bytes))
        };
        let _ = direct.run_with(execute, &mut draws, &mut network);
        ran.sent = sent;
        ran
    }
}

fn ran(program: &Program, deliver: impl Fn(usize, &[u8]) -> Vec<u8>) -> Ran {
    Subject::new(program).unwrap().run(deliver)
}

fn honest(source: &str) -> (Vec<Judged>, Ran) {
    let ran = ran(&program(source), |_, sent| sent.to_vec());
    let compared = ran
        .calls
        .iter()
        .flat_map(|(_, compared)| compared.as_ref().unwrap());
    let last = compared.map(|c| c.evaluations.last().unwrap().parts[0].clone());
    (last.collect(), ran)
}

fn value(side: &Side) -> &[u8] {
    side.value.as_ref().unwrap().as_ref().unwrap()
}

#[test]
fn a_comparison_shows_both_sides_in_the_bytes_of_a_message() {
    let source = "protocol P { group G = Ristretto255;
        role A { secret a = random(Scalar); }
        role B {}
        step s { A { let p = a * G; let n = 7u32; } A -> B: p; A -> B: n; reveal A -> B: a;
            B { assert p == a * G; assert n + 1 > 5; assert p != G; } } }";
    let (parts, ran) = honest(source);
    let point = ran.sent[0].as_deref().unwrap();
    let [equal, greater, unequal] = &parts[..] else {
        panic!("{parts:?}")
    };
    assert_eq!(equal.kind, PartKind::Compare(BinOp::Eq));
    assert_eq!(equal.operator.as_deref(), Some("=="));
    let texts = |part: &Judged| {
        let sides = part.sides.iter();
        sides
            .map(|s| source[s.span.start..s.span.end].to_string())
            .collect::<Vec<_>>()
    };
    assert_eq!(texts(equal), ["p", "a * G"]);
    assert_eq!(
        equal.sides.iter().map(value).collect::<Vec<_>>(),
        [point, point]
    );
    assert_eq!(equal.sides[0].ty, "Point");
    assert_eq!(texts(greater), ["n + 1", "5"]);
    assert_eq!(value(&greater.sides[0]), 8u32.to_be_bytes());
    assert_eq!(value(&greater.sides[1]), 5u32.to_be_bytes());
    assert_eq!(unequal.kind, PartKind::Compare(BinOp::Ne));
    assert_eq!(texts(unequal), ["p", "G"]);
    assert_eq!(unequal.result, PartResult::Is(true));
}

#[test]
fn a_side_is_public_only_if_nothing_secret_leads_to_it() {
    let source = "fn double(x: u64) -> u64 { return x +% x; }
        protocol P {
        role A { secret k = random(u64); public n: u64 = 7; }
        role B {}
        step s { A { let a = k ^ n; let b = n + 1;
            assert n == 7; assert b == 8; assert k == k; assert a == n ^ k; assert double(n) == 14; } } }";
    let (parts, _) = honest(source);
    let secret: Vec<Vec<bool>> = (parts.iter())
        .map(|part| part.sides.iter().map(|side| side.secret).collect())
        .collect();
    let expected = [[false; 2], [false; 2], [true; 2], [true; 2], [false; 2]];
    assert_eq!(secret, expected);
}

#[test]
fn a_call_is_named_as_it_is_written_with_its_arguments() {
    let source = "fn within(x: u64, limit: u64) -> bool { return x < limit; }
        protocol P { role A {} role B {}
        step s { A { let x = 3u64; } A -> B: x; B { assert within(x, 9) || x == 0; } } }";
    let ran = ran(&program(source), |_, _| 9u64.to_be_bytes().to_vec());
    let compared = ran.calls[0].1.as_ref().unwrap();
    let parts = &compared[0].evaluations[0].parts;
    assert_eq!(
        (&parts[0].kind, &parts[0].of[..]),
        (&PartKind::Or, &[1, 2][..])
    );
    assert_eq!(parts[1].operator.as_deref(), Some("within"));
    assert_eq!(value(&parts[1].sides[0]), 9u64.to_be_bytes());
    assert!(
        parts
            .iter()
            .all(|part| part.result == PartResult::Is(false))
    );
}

#[test]
fn an_outcome_that_the_vm_did_not_have_gives_no_values() {
    let source = "protocol P { role A {} step s { A { let x = 3u64; assert x == 3; } } }";
    let program = program(source);
    let direct = program.direct().unwrap().unwrap();
    let comparisons = program
        .comparisons(direct.program().clone())
        .unwrap()
        .unwrap();
    let symbol = &direct.roles[0].entries[0].symbol;
    let at = program.plan().unwrap().assertions()[0].span;
    let refused = |outcome, reached: &[usize]| {
        assert_eq!(comparisons.of(symbol, &[], &outcome, reached), None);
    };
    refused(Err((Failure::Rejected, at)), &[0]);
    refused(Err((Failure::Exhausted, at)), &[0]);
    refused(Ok(vec![1]), &[0]);
}

#[test]
fn the_sides_are_the_words_that_the_vm_took() {
    let source = "enum E { A(u64), B }
        struct S { a: u8, b: [u16; 2] }
        field F = 97u256;
        fn within(x: u64, limit: u64) -> bool { return x < limit; }
        protocol P { group G = Secp256k1 encoding sec1_compressed hash sha256; role A { secret a = random(Scalar); } role B {}
        step s { A { let x = 3u64; let i = -4i32; let b = true; let f = F::reduce(100);
            let e = E::A(x); let s = S { a: 1, b: [2, 3] }; let p = a * G; let k: Bytes<3> = b\"abc\"; }
          A -> B: x; A -> B: i; A -> B: b; A -> B: f; A -> B: e; A -> B: s; A -> B: p; A -> B: k;
          B { assert x == 3; assert x != 4; assert x < 4; assert x <= 3; assert x > 2; assert x >= 3;
              assert i == -4; assert i < 3; assert i <= -4; assert i > -5; assert i >= -4;
              assert b == true; assert f == F::reduce(3); assert e == E::A(3); assert e != E::B;
              assert s == S { a: 1, b: [2, 3] }; assert p == p + p - p; assert p != G;
              assert k == b\"abc\"; assert within(x, 9); } } }";
    let ran = ran(&program(source), |_, sent| sent.to_vec());
    assert_eq!((ran.confirmed, ran.unchecked), (20, 0));
}

#[test]
fn the_vm_did_not_take_another_value() {
    let int = |x| Some(Value::Int(U256::from_u64(x)));
    let part = |left, right| {
        let side = |value| milkybar_lang::Side {
            span: Span::new(0, 0),
            ty: milkybar_lang::Type::Bool,
            value,
        };
        Part {
            kind: PartKind::Compare(BinOp::Lt),
            span: Span::new(0, 0),
            result: PartResult::Is(true),
            of: Vec::new(),
            sides: vec![side(int(left)), side(int(right))],
        }
    };
    let word = |x| U256::from_u64(x).limbs;
    let log = [Taken::Compared([word(4), word(3)])];
    assert_eq!(taken(&part(3, 4), &log, 0), Some(Ok(0)));
    assert!(taken(&part(3, 5), &log, 0).unwrap().is_err());
    assert!(taken(&part(3, 4), &log, 1).unwrap().is_err());
}

#[test]
fn many_calls_at_once_show_what_each_shows_alone() {
    let source = "protocol P { role A { state public n: u64 = 3; }
        step s { A { assert n < 5; } } }";
    let program = program(source);
    let direct = program.direct().unwrap().unwrap();
    let code = direct.program().clone();
    let comparisons = program.comparisons(code).unwrap().unwrap();
    let symbol = &direct.roles[0].entries.last().unwrap().symbol;
    let at = program.plan().unwrap().assertions()[0].span;
    let states: Vec<[Vec<u8>; 1]> = [3u64, 9, 4, 3].map(|n| [n.to_be_bytes().to_vec()]).into();
    let outcome = |n: usize| match n {
        1 => Err((Failure::Rejected, at)),
        _ => Ok(states[n][0].clone()),
    };
    let outcomes: Vec<_> = (0..4).map(outcome).collect();
    let calls: Vec<Ended> = (states.iter().zip(&outcomes))
        .map(|(args, outcome)| Ended {
            symbol,
            args,
            outcome,
            reached: &[0],
        })
        .collect();
    let all = comparisons.all(&calls);
    let left = |compared: &Option<Vec<Compared>>| {
        let compared = compared.as_ref().unwrap();
        value(&compared[0].evaluations[0].parts[0].sides[0]).to_vec()
    };
    let expected: Vec<_> = states.iter().map(|[state]| state.clone()).collect();
    assert_eq!(all.iter().map(left).collect::<Vec<_>>(), expected);
    assert!(comparisons.all(&[]).is_empty());
}

/// An attack of `scan` runs on code of its own.
#[test]
fn the_code_of_a_replay_shows_its_comparisons() {
    for name in ["examples/schnorr.mb", "examples/docs/dh_mac_hash.mb"] {
        let source = common::file(name).unwrap();
        let program = replay::load(&source, common::file).unwrap();
        let profile = Profile::default_profile();
        let (g, artifacts) = program.for_replay(&profile).unwrap();
        let code = program.replay_code().unwrap();
        let comparisons = program.comparisons(code).unwrap().unwrap();
        let assertions = program.plan().unwrap().assertions();
        let spans: Vec<Span> = assertions.iter().map(|a| a.span).collect();
        let host = Host::new(&g, &artifacts, profile).watched(Calls::new(&artifacts, &spans));
        let ran = host
            .run(&mut RngDraws(&mut SplitMix64(7)), &mut HonestNetwork)
            .unwrap_or_else(|unknown| panic!("{unknown}"));
        let calls = host.into_calls().unwrap().calls;
        let mut found = 0;
        for (step, call) in ran.steps.into_iter().zip(calls) {
            let Outcome::Success { output, .. } = step.outcome else {
                panic!("{name}: {}", step.symbol)
            };
            let Call {
                symbol,
                args,
                reached,
                ..
            } = &call;
            let args: Vec<&[u8]> = args.iter().map(Vec::as_slice).collect();
            let compared = comparisons.of(symbol, &args, &Ok(output), reached).unwrap();
            assert_eq!(compared.len(), reached.len());
            found += compared.len();
        }
        assert_eq!(found, assertions.len(), "{name}");
    }
}

/// The interpreter agrees with the VM on every call, and equal bytes mean equal values.
#[test]
fn examples_show_their_comparisons_also_if_a_message_changes() {
    let [sessions, calls, compared, confirmed, unchecked] = [0; 5].map(AtomicUsize::new);
    let examples: Vec<_> = replay::examples().into_iter().step_by(4).collect();
    let failed = replay::in_parallel(&examples, |(name, source)| {
        let program = replay::load(source, common::file).ok()?;
        let subject = Subject::new(&program)?;
        let direct = &subject.direct;
        let changes = (0..direct.messages.len().min(1)).map(Some);
        for changed in [None].into_iter().chain(changes) {
            let deliver = |message, sent: &[u8]| {
                let other = direct.message_encoding(message).tampered(sent);
                other
                    .filter(|_| changed == Some(message))
                    .unwrap_or_else(|| sent.to_vec())
            };
            let ran = subject.run(deliver);
            confirmed.fetch_add(ran.confirmed, Ordering::Relaxed);
            unchecked.fetch_add(ran.unchecked, Ordering::Relaxed);
            sessions.fetch_add(1, Ordering::Relaxed);
            for (symbol, found) in ran.calls {
                calls.fetch_add(1, Ordering::Relaxed);
                let Some(found) = found else {
                    return Some(format!("{name}, {changed:?}: {symbol} does not agree"));
                };
                let rounds = found.iter().flat_map(|c| &c.evaluations);
                for part in rounds.flat_map(|round| &round.parts) {
                    let PartKind::Compare(op @ (BinOp::Eq | BinOp::Ne)) = part.kind else {
                        continue;
                    };
                    let [Some(Ok(left)), Some(Ok(right))] =
                        [0, 1].map(|n| part.sides[n].value.as_ref())
                    else {
                        continue;
                    };
                    compared.fetch_add(1, Ordering::Relaxed);
                    if part.result != PartResult::Is((left == right) == (op == BinOp::Eq)) {
                        return Some(format!("{name}, {changed:?}: {symbol}: {part:?}"));
                    }
                }
            }
        }
        None
    });
    let failed: Vec<_> = failed.into_iter().flatten().collect();
    assert!(failed.is_empty(), "{failed:#?}");
    let counts = [sessions, calls, compared, confirmed, unchecked].map(AtomicUsize::into_inner);
    println!(
        "{counts:?} sessions, calls with an assertion, comparisons with two values, parts that the \
         words of the VM confirm, and parts that no word can"
    );
    assert!(counts[..4].iter().all(|count| *count > 20), "{counts:?}");
}
