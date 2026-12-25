mod common;

use std::fmt::Write;
use std::slice::from_ref;

use common::events::{delivery, events, fifo, program, replay, seeded, state};
use milkybar_lang::module::std_file;
use milkybar_lang::{InterpOptions, Span, codes, preview, secrecy};
use milkybar_lower::{DifferentialVerdict, TestDifferentialReport, run_tests_differential};
use milkybar_proto::events::{Cause, DEFAULT_EVENT_LIMIT, End, Event, Place, Policy, Run, Verdict};
use milkybar_vm::Profile;
use sha2::{Digest, Sha256};

const DATE: &str = include_str!("../../../examples/unified/club_date.mb");
const BUDGET: &str = include_str!("../../../examples/unified/club_budget.mb");
const BALLOT: &str = "std/protocol/envelope.mb::Envelope<u64>";

const HEAD: &str = "import \"std/bytes.mb\" as wire;
import \"std/protocol/envelope.mb\" as envelope;
import \"std/protocol/transcript.mb\" as transcript;
import \"std/protocol/vote.mb\" as vote;
";

fn agreeing(program: &milkybar_lang::ir::Program) -> TestDifferentialReport {
    let options = InterpOptions {
        mem_bytes: 1 << 30,
        ..InterpOptions::default()
    };
    let report = |profile| run_tests_differential(program, &profile, &options);
    let reports = [
        report(Profile::researcher(1 << 30)),
        report(Profile::default_profile()),
    ];
    for report in &reports {
        assert!(!report.tests.is_empty());
        for test in &report.tests {
            assert_eq!(test.verdict, DifferentialVerdict::Agree, "{test:?}");
        }
        assert_eq!(report.passed_count(), report.tests.len(), "{report:?}");
    }
    let [_, on_the_default_profile] = reports;
    on_the_default_profile
}

#[test]
fn the_tests_of_the_protocol_modules_agree_on_both_engines() {
    for name in ["envelope", "transcript", "vote"] {
        let module = preview::check(&format!("std/protocol/{name}.mb"), std_file).checked;
        let module = module.unwrap_or_else(|errors| panic!("{name}: {errors:?}"));
        assert_eq!(secrecy::check(&module.program), [], "{name}");
        agreeing(&module.program);
    }
    for root in [DATE, BUDGET] {
        let program = program(root);
        assert_eq!(secrecy::check(&program.checked().program), []);
        agreeing(&program.checked().program);
    }
}

fn literal(bytes: &[u8]) -> String {
    let mut out = String::from("b\"");
    for byte in bytes {
        write!(out, "\\x{byte:02x}").unwrap();
    }
    out + "\""
}

fn framed(parts: &[&[u8]]) -> Vec<u8> {
    (parts.iter())
        .flat_map(|part| [&u32::try_from(part.len()).unwrap().to_be_bytes(), *part].concat())
        .collect()
}

#[test]
fn a_transcript_has_the_bytes_of_an_encoder_in_rust() {
    let session: Vec<u8> = (0..32).map(|i| 255 - i).collect();
    let long: Vec<u8> = (0..=255).chain(0..44).collect();
    let (sequence, sender) = (0x0102_0304_0506_0708u64, u64::MAX);
    let statement = framed(&[
        b"label",
        &long,
        b"",
        &session,
        &sequence.to_be_bytes(),
        &sender.to_be_bytes(),
    ]);
    let source = format!(
        "{HEAD}test \"statement\" {{
    let session: [u8; 32] = {};
    let header = envelope::Header {{ session: session, sequence: {sequence}, sender: {sender} }};
    let parts = transcript::add(transcript::add(transcript::begin(b\"label\"), {}), b\"\");
    assert(envelope::add_header(parts, header) == {});
}}",
        literal(&session),
        literal(&long),
        literal(&statement),
    );
    agreeing(&program(&source).checked().program);
}

fn findings(function: &str) -> Vec<&'static str> {
    let program = program(&format!("{HEAD}{function}"));
    let mut found: Vec<_> = (secrecy::check(&program.checked().program).iter())
        .map(|d| d.code)
        .collect();
    found.dedup();
    found
}

#[test]
fn e10_a_transcript_takes_a_secret_and_keeps_its_label() {
    for (parameters, call) in [
        ("x: secret bytes", "transcript::begin(x)"),
        ("x: secret bytes", "transcript::add(x, b\"a\")"),
        ("x: secret bytes", "transcript::add(b\"a\", x)"),
        ("x: secret bytes", "transcript::add_array(x, [1, 2])"),
        ("x: secret [u8; 40]", "transcript::add_array(b\"a\", x)"),
        ("x: secret bytes", "transcript::add_integer(x, 7u16)"),
        ("x: secret u128", "transcript::add_integer(b\"a\", x)"),
        (
            "x: secret bytes, h: envelope::Header",
            "envelope::add_header(x, h)",
        ),
        (
            "x: secret envelope::Header",
            "envelope::add_header(b\"a\", x)",
        ),
        (
            "x: secret bytes, f: [u8; 32]",
            "wire::from_array(vote::session_of(x, f))",
        ),
        (
            "x: secret [u8; 32]",
            "wire::from_array(vote::session_of(b\"a\", x))",
        ),
    ] {
        let function = |ty: &str| format!("fn f({parameters}) -> {ty} {{ return {call}; }}");
        assert_eq!(findings(&function("bytes")), [""; 0], "{call}");
        assert_eq!(
            findings(&function("public bytes")),
            [codes::SECRET_TO_PUBLIC],
            "{call}"
        );
    }
}

#[test]
fn e10_a_check_and_an_outcome_refuse_a_secret() {
    let public = "h: envelope::Header, s: [u8; 32], n: u64, o: Option<u64>";
    for (secret, call) in [
        ("x: secret envelope::Header", "envelope::check(x, s, n, o)"),
        ("x: secret [u8; 32]", "envelope::check(h, x, n, o)"),
        ("x: secret u64", "envelope::check(h, s, x, o)"),
        ("x: secret Option<u64>", "envelope::check(h, s, n, x)"),
    ] {
        let function = format!(
            "fn f({public}, {secret}) -> Result<u64, envelope::Refusal> {{ return {call}; }}"
        );
        assert_eq!(findings(&function), [codes::SECRET_IN_CALLEE], "{call}");
    }
    let outcome = "fn f(x: secret [Option<u64>; 3]) -> Result<u64, vote::Undecided> { return vote::outcome(x); }";
    assert_eq!(findings(outcome), [codes::SECRET_IN_CALLEE]);
}

struct Vote {
    source: &'static str,
    topic: &'static [u8],
    options: u64,
    choices: [u64; 3],
}

const VOTES: [Vote; 2] = [
    Vote {
        source: DATE,
        topic: b"club/date",
        options: 4,
        choices: [2, 0, 2],
    },
    Vote {
        source: BUDGET,
        topic: b"club/budget",
        options: 2,
        choices: [1, 1, 0],
    },
];

impl Vote {
    fn session(&self) -> [u8; 32] {
        let slot = seeded()(1).unwrap();
        let fresh = &slot[..32];
        Sha256::digest(framed(&[b"milkybar/std/vote/session/1", self.topic, fresh])).into()
    }

    fn ballot(&self, sequence: u64, sender: u64, choice: u64) -> Vec<u8> {
        let numbers = [sequence, sender, choice].map(u64::to_be_bytes).concat();
        [&self.session()[..], &numbers].concat()
    }
}

fn choose(tick: u64, member: usize, choice: u64) -> Event {
    let to = format!("Member[{member}]");
    delivery(tick, "Club", &to, "u64", &choice.to_be_bytes())
}

fn cast(tick: u64, from: u64, to: usize, ballot: &[u8]) -> Event {
    let (from, to) = (format!("Member[{from}]"), format!("Member[{to}]"));
    delivery(tick, &from, &to, BALLOT, ballot)
}

fn slots(held: [Option<u64>; 3]) -> Vec<u8> {
    let slot = |value: Option<u64>| {
        let tag = u32::from(value.is_some()).to_be_bytes();
        [&tag[..], &value.unwrap_or(0).to_be_bytes()].concat()
    };
    held.map(slot).concat()
}

fn ballots(run: &Run<Span>, member: usize) -> &[u8] {
    &state(run, member + 1)[..36]
}

#[test]
fn two_protocols_run_one_voting_role() {
    for vote in &VOTES {
        let list: Vec<_> = (vote.choices.iter().enumerate())
            .map(|(member, choice)| choose(1, member, *choice))
            .collect();
        let run = fifo(vote.source, &list, DEFAULT_EVENT_LIMIT);
        assert!(run.is_accepting(), "{:?}", run.end);
        assert_eq!(run.dispatches.len(), 9);
        assert_eq!(run.setup_slots, 1);
        assert_eq!(run.slots(), 1);
        let sent: Vec<_> = (run.messages.iter())
            .map(|m| (m.from, m.to, m.payload.to_vec()))
            .collect();
        let expected: Vec<_> = [(0, 1), (0, 2), (1, 0), (1, 2), (2, 0), (2, 1)]
            .map(|(from, to)| {
                let ballot = vote.ballot(0, from as u64, vote.choices[from]);
                (from + 1, to + 1, ballot)
            })
            .into();
        assert_eq!(sent, expected);
        for member in 0..3 {
            assert_eq!(ballots(&run, member), slots(vote.choices.map(Some)));
        }
    }
    assert_ne!(VOTES[0].session(), VOTES[1].session());
}

#[test]
fn a_vote_is_accepted_only_with_every_ballot_and_a_result() {
    for (vote, choices) in [(&VOTES[0], [0, 1, 2]), (&VOTES[1], [0, 1, 0])] {
        let list = [0, 1, 2].map(|member| choose(1, member, choices[member]));
        for list in [&list[..], &list[..2]] {
            let run = fifo(vote.source, list, DEFAULT_EVENT_LIMIT);
            assert_eq!(run.end, End::Complete);
            for member in 1..4 {
                assert!(matches!(run.verdicts[member], Verdict::Rejects(_)));
            }
        }
    }
}

fn refusal(source: &str, list: &[Event]) -> String {
    let run = replay(source, list);
    let End::Stopped { at, cause } = &run.end else {
        panic!("{:?}", run.end);
    };
    assert_eq!(*at, Place::Dispatch(list.len() - 1));
    let Cause::Rejected(span) = cause else {
        panic!("{cause:?}");
    };
    let before = replay(source, &list[..list.len() - 1]);
    assert_eq!(run.states, before.states);
    assert_eq!(run.messages, before.messages);
    let program = program(source);
    let (start, path, text) = program.sources().file(span.start);
    assert_eq!(path, "std/protocol/vote.mb");
    text[span.start - start..span.end - start].to_string()
}

#[test]
fn a_repeated_or_misdirected_ballot_is_refused_in_both_protocols() {
    const SESSION: &str = "assert checked != Result::Err(envelope::Refusal::OtherSession)";
    const MEMBER: &str = "assert checked != Result::Err(envelope::Refusal::OtherMember)";
    const REPEAT: &str = "assert checked != Result::Err(envelope::Refusal::Repeat)";
    const ONLY: &str = "assert checked == Result::Ok(0)";
    const OPTION: &str = "assert ballot.body < OPTIONS";
    for (vote, other) in [(&VOTES[0], &VOTES[1]), (&VOTES[1], &VOTES[0])] {
        let genuine = vote.ballot(0, 0, 1);
        let first = cast(1, 0, 1, &genuine);
        assert_eq!(replay(vote.source, from_ref(&first)).end, End::Complete);
        for (ballot, from, assertion) in [
            (genuine.clone(), 0, REPEAT),
            (vote.ballot(0, 0, 0), 0, REPEAT),
            (genuine, 2, MEMBER),
            (vote.ballot(0, 1, 1), 2, MEMBER),
            (vote.ballot(0, 3, 1), 2, MEMBER),
            (other.ballot(0, 2, 1), 2, SESSION),
            (other.ballot(0, 0, 1), 0, SESSION),
            (vote.ballot(1, 2, 1), 2, ONLY),
            (vote.ballot(1, 0, 1), 0, ONLY),
            (vote.ballot(0, 2, vote.options), 2, OPTION),
        ] {
            let second = cast(2, from, 1, &ballot);
            assert_eq!(refusal(vote.source, &[first.clone(), second]), assertion);
        }
    }
}

#[test]
fn two_votes_of_one_protocol_need_a_host_each() {
    let club = |budget_host: &str| {
        format!(
            "{HEAD}protocol Club {{
    role DateHost {{
        secret fresh: [u8; 32] = random([u8; 32]);
        public session: [u8; 32] = declassify(vote::session_of(b\"date\", fresh), \"public\");
    }}
    role BudgetHost {{
        secret fresh: [u8; 32] = random([u8; 32]);
        public session: [u8; 32] = declassify(vote::session_of(b\"budget\", fresh), \"public\");
    }}
    role Date[2] = vote::Voter<2, 3>(host = DateHost, group = Date);
    role Budget[2] = vote::Voter<2, 3>(host = {budget_host}, group = Budget);
}}"
        )
    };
    let choice = delivery(1, "DateHost", "Date[0]", "u64", &1u64.to_be_bytes());
    let list = |source: &str| {
        let sent = replay(source, from_ref(&choice)).messages;
        assert_eq!(sent.len(), 1);
        let ballot = &sent[0].payload;
        [
            choice.clone(),
            delivery(2, "Date[0]", "Date[1]", BALLOT, ballot),
            delivery(3, "Budget[0]", "Budget[1]", BALLOT, ballot),
        ]
    };
    let shared = club("DateHost");
    assert_eq!(replay(&shared, &list(&shared)).end, End::Complete);
    let separate = club("BudgetHost");
    assert_eq!(
        refusal(&separate, &list(&separate)),
        "assert checked != Result::Err(envelope::Refusal::OtherSession)"
    );
}

#[test]
fn a_member_chooses_once_and_only_among_the_options() {
    let refused = |vote: &Vote, list: &[Event]| refusal(vote.source, list);
    for vote in &VOTES {
        let last = choose(1, 0, vote.options - 1);
        assert_eq!(replay(vote.source, from_ref(&last)).end, End::Complete);
        for beyond in [vote.options, u64::MAX] {
            let found = refused(vote, &[choose(1, 0, beyond)]);
            assert_eq!(found, "assert choice < OPTIONS");
        }
        let found = refused(vote, &[last, choose(2, 0, 0)]);
        assert_eq!(found, "assert option::is_none(ballots[me])");
    }
}

#[test]
fn h10_a_forged_ballot_is_counted_and_takes_the_place_of_the_genuine_one() {
    for vote in &VOTES {
        let forged = cast(1, 2, 1, &vote.ballot(0, 2, 1));
        let run = replay(vote.source, from_ref(&forged));
        assert_eq!(run.end, End::Complete);
        assert_eq!(ballots(&run, 1), slots([None, None, Some(1)]));
        let genuine = cast(2, 2, 1, &vote.ballot(0, 2, 0));
        let found = refusal(vote.source, &[forged, genuine]);
        assert!(found.ends_with("Refusal::Repeat)"), "{found}");
    }
}

#[test]
fn h12_two_members_can_accept_different_results() {
    let vote = &VOTES[0];
    let run = replay(
        vote.source,
        &[
            choose(1, 0, 0),
            choose(1, 1, 1),
            cast(2, 1, 0, &vote.ballot(0, 1, 1)),
            cast(2, 0, 1, &vote.ballot(0, 0, 0)),
            cast(3, 2, 0, &vote.ballot(0, 2, 0)),
            cast(3, 2, 1, &vote.ballot(0, 2, 1)),
        ],
    );
    assert_eq!(run.end, End::Complete);
    assert_eq!(run.verdicts[1..3], [Verdict::Accepts, Verdict::Accepts]);
    assert_eq!(ballots(&run, 0), slots([Some(0), Some(1), Some(0)]));
    assert_eq!(ballots(&run, 1), slots([Some(0), Some(1), Some(1)]));
}

#[test]
fn a_club_of_one_and_a_club_of_forty_can_vote() {
    for members in [1, 40] {
        let source = DATE.replace("MEMBERS: usize = 3", &format!("MEMBERS: usize = {members}"));
        let program = program(&source);
        let list: Vec<_> = (0..members).map(|member| choose(1, member, 3)).collect();
        let supply = common::events::supply(Policy::Fifo, &list, DEFAULT_EVENT_LIMIT);
        let run = common::events::run_on_vm(&events(&program), &supply);
        assert!(run.is_accepting(), "{members}: {:?}", run.end);
        assert_eq!(run.dispatches.len(), members * members);
    }
    let none = DATE.replace("DATES: usize = 4", "DATES: usize = 0");
    let found = common::events::load(&none)
        .expect_err("no options")
        .diagnostics;
    assert_eq!(found[0].code, codes::UNSATISFIED);
}

fn gas(setup: &str, call: &str) -> u64 {
    let source = format!(
        "{HEAD}test \"without\" {{ {setup} assert true; }}
test \"with\" {{ {setup} let result = {call}; assert true; }}"
    );
    let tests = agreeing(&program(&source).checked().program).tests;
    tests[1].gas_used - tests[0].gas_used
}

#[test]
fn the_library_page_has_the_gas_of_each_protocol_helper() {
    let page = include_str!("../../../lib/lang/README.md").replace(',', "");
    let bytes = "let b = wire::from_array([7u8; SIZE]);";
    let empty = "let t: bytes = b\"\";";
    let array = &format!("{empty} let a = [7u8; SIZE];");
    let part = &format!("{empty} {bytes}");
    let number = &format!("{empty} let x: UInt<8 * SIZE> = 7;");
    let ballots = "let xs = [Option::Some(7u64); SIZE];";
    let header = "let h = envelope::Header { session: [1; 32], sequence: 0, sender: 2 };";
    let topic = &format!("{bytes} let f = [1u8; 32];");
    let mut rows = Vec::new();
    for (setup, function, arguments, [small, large]) in [
        (bytes, "transcript::begin", "(b)", [1, 480]),
        (part, "transcript::add", "(t, b)", [1, 480]),
        (array, "transcript::add_array", "(t, a)", [1, 480]),
        (number, "transcript::add_integer", "(t, x)", [1, 32]),
        (topic, "vote::session_of", "(b, f)", [1, 480]),
        (ballots, "vote::outcome", "(xs)", [3, 40]),
    ] {
        let of = |size: u64| {
            let sized = |text: &str| text.replace("SIZE", &size.to_string());
            format!(
                "{} ({size})",
                gas(&sized(setup), &sized(&format!("{function}{arguments}")))
            )
        };
        rows.push(format!("| `{function}` | {} | {} |", of(small), of(large)));
    }
    let whole = format!("{empty} {header}");
    let check = "envelope::check(h, [1; 32], 2, Option::None)";
    let add = "envelope::add_header(t, h)";
    rows.push(format!("| `envelope::check` | {} | |", gas(&whole, check)));
    rows.push(format!(
        "| `envelope::add_header` | {} | |",
        gas(&whole, add)
    ));
    let missing: Vec<_> = rows.iter().filter(|row| !page.contains(*row)).collect();
    assert!(missing.is_empty(), "{missing:#?}");
}
