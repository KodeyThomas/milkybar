mod common;

use milkybar_lang::{Span, codes};
use milkybar_proto::events::{
    Cause, DEFAULT_EVENT_LIMIT, End, Event, EventId, Limits, Place, Policy, Run, Verdict,
};
use milkybar_vm::Profile;
use sha2::{Digest, Sha256};

use common::events::{
    delivery, events, fifo, load, program, refused, replay, run_on_vm, state, supply, timeout,
};

const RECONSTRUCT: &str = include_str!("../../../examples/unified/reconstruct.mb");
const COMMIT_REVEAL: &str = include_str!("../../../examples/unified/commit_reveal.mb");

const POOL: &str = "pub role CounterWorker(peer desk) {
    state public count: u64 = 0u64;

    on receive(job: bool) from desk {
        assert job;
        set count = count + 1u64;
        send count to desk;
    }
}

protocol Pool {
    role Worker[2] = CounterWorker(desk = Desk);

    role Desk {
        state public last: u64 = 0u64;

        on receive(value: u64) from Worker[*] {
            set last = value;
        }

        on timeout {
            send true to Worker[0];
        }
    }
}";

const ROLL_CALL: &str = "pub role Numbered(index me, peer desk) {
    on timeout {
        send me to desk;
    }
}

protocol RollCall {
    role Worker[3] = Numbered(desk = Desk);

    role Desk {
        state public last: u64 = 0u64;

        on receive(claim: u64) from Worker[*] as who {
            assert claim == who;
            set last = who;
        }
    }
}";

const NOTICE: &str = "pub role Announcer<const N: usize>(peer group[N]) {
    state public heard: u64 = 0u64;

    on timeout {
        send now() to group[*];
    }

    on receive(tick: u64) from group[*] {
        set heard = heard + 1u64;
    }
}

protocol Notice {
    role Node[4] = Announcer<4>(group = Node);
}";

fn number(value: u64) -> [u8; 8] {
    value.to_be_bytes()
}

/// The sender, the receiver and the big-endian number of each message.
fn messages(run: &Run<Span>) -> Vec<(usize, usize, u64)> {
    let number =
        |payload: &[u8]| (payload.iter()).fold(0, |number, byte| (number << 8) | u64::from(*byte));
    (run.messages.iter())
        .map(|m| (m.from, m.to, number(&m.payload)))
        .collect()
}

fn stopped(run: &Run<Span>) -> (Place, &Cause<Span>) {
    match &run.end {
        End::Stopped { at, cause } => (*at, cause),
        end => panic!("{end:?}"),
    }
}

#[track_caller]
fn rejected_at(source: &str, run: &Run<Span>, dispatch: usize, assertion: &str) {
    let (at, cause) = stopped(run);
    assert_eq!(at, Place::Dispatch(dispatch - 1));
    let Cause::Rejected(span) = cause else {
        panic!("{cause:?}");
    };
    assert_eq!(&source[span.start..span.end], assertion);
    assert_eq!(run.dispatches.len(), dispatch);
    assert!(run.dispatches[dispatch - 1].sent.is_empty());
    assert!(!run.is_accepting());
}

/// The one error of `source`, with the text it is at and the text its first note is at.
#[track_caller]
fn refusal(source: &str) -> (&'static str, String, String) {
    let found = match load(source) {
        Err(rejected) => rejected.diagnostics,
        Ok(_) => panic!("accepted: {source}"),
    };
    let [error] = &found[..] else {
        panic!("{found:?}");
    };
    let text = |at: Span| source[at.start..at.end].to_string();
    let note = error.notes.iter().find_map(|(_, at)| *at);
    (
        error.code,
        text(error.span),
        note.map(text).unwrap_or_default(),
    )
}

#[track_caller]
fn related(source: &str, code: &str, at: &str, note: &str) {
    let found = refusal(source);
    assert_eq!(
        (found.0, &*found.1, &*found.2),
        (code, at, note),
        "{source}"
    );
}

const WORKERS: &str = "role Worker[2] = CounterWorker(desk = Desk);";

#[test]
fn c47_a_family_has_a_member() {
    let empty = POOL.replace("Worker[2]", "Worker[0]");
    refused(&empty, codes::OUT_OF_RANGE, "0");
    let one = POOL.replace("Worker[2]", "Worker[1]");
    let run = replay(&one, &[delivery(1, "Desk", "Worker[0]", "bool", &[1])]);
    assert_eq!(state(&run, 0), number(1));
    let unindexed = replay(&one, &[delivery(1, "Desk", "Worker", "bool", &[1])]);
    assert_eq!(stopped(&unindexed), (Place::Dispatch(0), &Cause::Unmatched));
}

#[test]
fn c48_each_member_counts_for_itself() {
    let run = replay(
        POOL,
        &[
            delivery(1, "Desk", "Worker[0]", "bool", &[1]),
            delivery(2, "Desk", "Worker[1]", "bool", &[1]),
        ],
    );
    assert_eq!(messages(&run), [(0, 2, 1), (1, 2, 1)]);
    let run = replay(
        POOL,
        &[
            delivery(1, "Desk", "Worker[1]", "bool", &[1]),
            delivery(2, "Desk", "Worker[1]", "bool", &[1]),
            delivery(3, "Desk", "Worker[0]", "bool", &[0]),
        ],
    );
    assert_eq!([state(&run, 0), state(&run, 1)], [number(0), number(2)]);
    rejected_at(POOL, &run, 3, "assert job");
}

#[test]
fn c49_a_wildcard_and_an_explicit_handler_overlap() {
    let wildcard = "on receive(value: u64) from Worker[*]";
    let explicit = "on receive(other: u64) from Worker[0]";
    let both = POOL.replace(
        "        on timeout",
        &format!("        {explicit} {{}}\n        on timeout"),
    );
    related(&both, codes::DUPLICATE, explicit, wildcard);
    let another_type = both.replace("other: u64", "other: bool");
    let run = replay(
        &another_type,
        &[
            delivery(1, "Worker[0]", "Desk", "bool", &[1]),
            delivery(2, "Worker[1]", "Desk", "bool", &[1]),
        ],
    );
    assert_eq!(run.dispatches[0].handler, Some((2, 1)));
    assert_eq!(stopped(&run), (Place::Dispatch(1), &Cause::Unmatched));
}

#[test]
fn c50_a_peer_is_a_member_that_exists() {
    let source = |member: &str| {
        POOL.replace(
            "    role Desk {",
            &format!("    role Extra = CounterWorker(desk = {member});\n    role Desk {{"),
        )
    };
    refused(&source("Worker[2]"), codes::OUT_OF_RANGE, "2");
    refused(&source("Worker"), codes::TYPE_MISMATCH, "Worker");
    refused(&source("Desk[0]"), codes::TYPE_MISMATCH, "Desk");
    refused(&source("Nobody"), codes::UNKNOWN_NAME, "Nobody");
}

#[test]
fn c51_a_policy_records_or_delivers_what_is_sent() {
    let list = [timeout(7, "Desk")];
    let run = replay(POOL, &list);
    assert_eq!(run.end, End::Complete);
    assert_eq!(run.dispatches.len(), 1);
    assert_eq!(messages(&run), [(2, 0, 1)]);
    assert_eq!([0, 1, 2].map(|i| state(&run, i)), [number(0); 3]);

    let run = fifo(POOL, &list, DEFAULT_EVENT_LIMIT);
    assert_eq!(run.end, End::Complete);
    let order: Vec<_> = (run.dispatches.iter())
        .map(|d| (d.event, d.tick, d.handler.unwrap().0))
        .collect();
    let expected = [
        (EventId::Supplied(0), 7, 2),
        (EventId::Sent(0), 7, 0),
        (EventId::Sent(1), 7, 2),
    ];
    assert_eq!(order, expected);
    assert_eq!(messages(&run), [(2, 0, 1), (0, 2, 1)]);
    let states = [0, 1, 2].map(|i| state(&run, i));
    assert_eq!(states, [number(1), number(0), number(1)]);
}

#[test]
fn c52_a_queue_that_is_empty_at_the_limit_is_complete() {
    let run = |limit| fifo(POOL, &[timeout(7, "Desk")], limit);
    let short = run(2);
    let next = EventId::Sent(1);
    assert_eq!(short.end, End::Incomplete { next, tick: 7 });
    assert_eq!((short.messages[1].from, short.messages[1].to), (0, 2));
    assert_eq!(short.dispatches.len(), 2);
    assert_eq!([state(&short, 0), state(&short, 2)], [number(1), number(0)]);
    assert_eq!(run(3).end, End::Complete);
    assert_eq!(run(3), run(4));
}

/// The five slots of `Combiner`, each a tag of four bytes and a share.
fn shares(held: [Option<u8>; 5]) -> Vec<u8> {
    (held.iter())
        .flat_map(|slot| [0, 0, 0, u8::from(slot.is_some()), slot.unwrap_or(0)])
        .collect()
}

#[test]
fn c88_the_holders_open_the_secret_and_a_duplicate_stops_the_run() {
    let honest = [
        timeout(1, "Holder[0]"),
        share(1, 0, 14),
        timeout(2, "Holder[2]"),
        share(2, 2, 11),
        timeout(3, "Holder[4]"),
        share(3, 4, 16),
    ];
    let run = replay(RECONSTRUCT, &honest);
    assert!(run.is_accepting());
    assert_eq!(run.dispatches.len(), 6);
    assert_eq!(opened(&run), Some(10));
    let sent: Vec<_> = (run.messages.iter())
        .map(|m| (m.from, m.to, m.payload[31]))
        .collect();
    assert_eq!(sent, [(0, 5, 14), (2, 5, 11), (4, 5, 16)]);
    let mut verdicts = vec![Verdict::NoClaim; 5];
    verdicts.push(Verdict::Accepts);
    assert_eq!(run.verdicts, verdicts);

    let sending =
        [(1, 0), (2, 2), (3, 4)].map(|(tick, member)| timeout(tick, &format!("Holder[{member}]")));
    let delivered = fifo(RECONSTRUCT, &sending, DEFAULT_EVENT_LIMIT);
    assert!(delivered.is_accepting());
    assert_eq!(delivered.dispatches.len(), 6);
    assert_eq!(delivered.states, run.states);
    assert_eq!(delivered.messages, run.messages);

    let twice = [
        share(1, 0, 14),
        share(2, 2, 11),
        share(3, 2, 11),
        share(4, 4, 16),
    ];
    let run = replay(RECONSTRUCT, &twice);
    rejected_at(RECONSTRUCT, &run, 3, "assert !option::is_some(shares[j])");
    let two = shares([Some(14), None, Some(11), None, None]);
    assert_eq!(state(&run, 5)[..25], two);
    assert_eq!(opened(&run), None);
    assert_eq!(run.verdicts[5], Verdict::Undecided);

    let run = replay(RECONSTRUCT, &twice[..2]);
    assert_eq!(run.end, End::Complete);
    assert!(matches!(run.verdicts[5], Verdict::Rejects(_)));
    assert!(!run.is_accepting());
}

#[test]
fn c80_a_forged_share_opens_a_wrong_secret_or_takes_the_slot() {
    let forged = [share(1, 0, 14), share(2, 2, 11), share(3, 4, 0)];
    let run = replay(RECONSTRUCT, &forged);
    assert!(run.is_accepting());
    let bound = shares([Some(14), None, Some(11), None, Some(0)]);
    assert_eq!(state(&run, 5)[..25], bound);
    assert_eq!(opened(&run), Some(4));

    let run = replay(RECONSTRUCT, &[share(1, 4, 0), share(2, 4, 16)]);
    rejected_at(RECONSTRUCT, &run, 2, "assert !option::is_some(shares[j])");
    let taken = shares([None, None, None, None, Some(0)]);
    assert_eq!(state(&run, 5)[..25], taken);
}

#[test]
fn a_checked_conversion_stays_in_its_handler() {
    let run = replay(RECONSTRUCT, &[share(1, 0, 14), share(2, 2, 17)]);
    rejected_at(RECONSTRUCT, &run, 2, "assert parsed.ok");
    let kept = shares([Some(14), None, None, None, None]);
    assert_eq!(state(&run, 5)[..25], kept);

    let holding = |item: &str| {
        format!(
            "field F = 17u256; protocol P {{ role A {{ {item} on timeout {{}} }} role B {{}} }}"
        )
    };
    let binding = "let c = F::from_u256(3u256);";
    refused(&holding(binding), codes::UNSUPPORTED, binding);
    let handler = "on receive(c: Checked<F>) from B {}";
    refused(&holding(handler), codes::UNSUPPORTED, "Checked<F>");
}

/// `Reconstruct` with the changes of SPEC H11.
fn signed() -> String {
    const HOLDER: &str = "    state public share: F = dealt_share(me);

    on timeout {
        send to_u256(share) to combiner;
    }
";
    const SIGNER: &str = r#"    secret sk: [u8; 32] = random([u8; 32]);
    public vk: [u8; 32] = declassify(ed::ed25519_public_key(hmac::bytes32(sk)).b, "published key");
    state public share: F = dealt_share(me);

    on timeout {
        let sig = ed::ed25519_sign(hmac::bytes32(sk), share_statement(me, share)).b;
        send SignedShare {
            raw: to_u256(share),
            sig: declassify(sig, "published signature"),
        } to combiner;
    }
"#;
    const IMPORTS: &str = r#"import "std/ed25519_sig.mb" as ed;
import "std/hmac_sha256.mb" as hmac;
import "std/sha256.mb" as sha;
"#;
    const DEFINITIONS: &str = r#"
struct SignedShare { raw: u256, sig: [u8; 64] }

fn share_statement(member: u64, share: F) -> bytes {
    let label: [u8; 32] = b"milkybar/example/signed-share/v1";
    let mut head: [u8; 32] = [0u8; 32];
    head[0] = member as u8;
    head[1] = to_u256(share) as u8;
    let mut s = sha::sha256_init();
    s = sha::sha256_update_arr32(s, label);
    s = sha::sha256_update_arr32(s, head);
    return hmac::bytes32(sha::sha256_final(s));
}

fn signature_bytes(sig: [u8; 64]) -> bytes {
    let half = hmac::bytes32([0u8; 32]);
    let mut out = half + half;
    for i in 0u64..64u64 {
        out[i] = sig[i];
    }
    return out;
}
"#;
    let changes = [
        (HOLDER, SIGNER),
        (
            "    on receive(raw: u256) from holders[*] as j {
        let parsed = F::from_u256(raw);
        assert parsed.ok;
",
            "    knows holders[*].vk as keys: [[u8; 32]; N];

    on receive(m: SignedShare) from holders[*] as j {
        let parsed = F::from_u256(m.raw);
        assert parsed.ok;
        assert ed::ed25519_verify(hmac::bytes32(keys[j]), share_statement(j, parsed.v), signature_bytes(m.sig));
",
        ),
    ];
    let mut source = format!("{IMPORTS}{RECONSTRUCT}{DEFINITIONS}");
    for (from, to) in changes {
        assert!(source.contains(from), "{from}");
        source = source.replace(from, to);
    }
    source
}

fn signed_through_the_adapter() -> String {
    let mut source = signed();
    for (from, to) in [
        ("std/ed25519_sig.mb", "std/mbs_ed25519.mb"),
        (
            "ed::ed25519_public_key(hmac::bytes32(sk)).b",
            "ed::mbs_ed25519_pk(sk)",
        ),
        (
            "ed::ed25519_sign(hmac::bytes32(sk), share_statement(me, share)).b",
            "ed::mbs_ed25519_sign(sk, share_statement(me, share))",
        ),
        (
            "ed::ed25519_verify(hmac::bytes32(keys[j]), share_statement(j, parsed.v), signature_bytes(m.sig))",
            "ed::mbs_ed25519_verify(keys[j], share_statement(j, parsed.v), m.sig)",
        ),
    ] {
        assert!(source.contains(from), "{from}");
        source = source.replace(from, to);
    }
    source
}

fn signatures_that_reject_forged_shares(source: &str, check: &str) -> Vec<Vec<u8>> {
    let program = program(source);
    let events = events(&program);
    let sending = [0, 2, 4].map(|member| timeout(1, &format!("Holder[{member}]")));
    let run = common::events::run_once(&events, &sending);
    let signed: Vec<Vec<u8>> = run.messages.iter().map(|m| m.payload.to_vec()).collect();
    let deliver = |tick, member: u64, payload: &[u8]| {
        let from = format!("Holder[{member}]");
        delivery(tick, &from, "Combiner", "SignedShare", payload)
    };
    let genuine = [
        deliver(1, 0, &signed[0]),
        deliver(2, 2, &signed[1]),
        deliver(3, 4, &signed[2]),
    ];
    let run = common::events::run_once(&events, &genuine);
    assert!(run.is_accepting(), "{:?}", run.end);

    let mut with_another_key = signed[1].clone();
    with_another_key[..32].copy_from_slice(&signed[2][..32]);
    for forged in [&[0; 96][..], &with_another_key] {
        let [first, second, _] = genuine.clone();
        let run = common::events::run_once(&events, &[first, second, deliver(3, 4, forged)]);
        rejected_at(source, &run, 3, check);
        let kept = &state(&run, 5)[..25];
        assert_eq!(kept, shares([Some(14), None, Some(11), None, None]));
    }
    signed
}

#[test]
fn c80_a_signature_rejects_the_forged_share() {
    let signed = signatures_that_reject_forged_shares(
        &signed(),
        "assert ed::ed25519_verify(hmac::bytes32(keys[j]), share_statement(j, parsed.v), signature_bytes(m.sig))",
    );
    let through_the_adapter = signatures_that_reject_forged_shares(
        &signed_through_the_adapter(),
        "assert ed::mbs_ed25519_verify(keys[j], share_statement(j, parsed.v), m.sig)",
    );
    assert_eq!(signed, through_the_adapter);
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn commitment(owner: u8, value: u8, blind: &[u8; 32]) -> [u8; 32] {
    let mut head = [0; 32];
    head[..2].copy_from_slice(&[owner, value]);
    Sha256::new()
        .chain_update(b"milkybar/example/commit-reveal/1")
        .chain_update(head)
        .chain_update(blind)
        .finalize()
        .into()
}

fn commits(tick: u64, member: u64, value: &[u8]) -> Event {
    let from = format!("Party[{member}]");
    delivery(tick, &from, "Party[1]", "Commitment", value)
}

fn opens(tick: u64, member: u64, value: u8, blind: &[u8]) -> Event {
    let from = format!("Party[{member}]");
    let payload = [&[value][..], blind].concat();
    delivery(tick, &from, "Party[1]", "Opening", &payload)
}

/// The values that `Party[1]` recorded. They are the last field, after its mask and commitments.
fn values(run: &Run<Span>, party: usize) -> [Option<u8>; 3] {
    let state = state(run, party);
    let at = state.len() - 15;
    [0, 1, 2].map(|slot| {
        let [0, 0, 0, tag, value] = state[at + 5 * slot..][..5] else {
            panic!("{state:?}");
        };
        (tag == 1).then_some(value)
    })
}

const ELEVENS: [u8; 32] = [0x11; 32];
const TWOS: [u8; 32] = [0x22; 32];

#[test]
fn c85_only_the_party_that_ran_accepts() {
    let (first, third) = (commitment(0, 9, &ELEVENS), commitment(2, 5, &TWOS));
    assert_eq!(hex(&first[..4]), "a453b971");
    assert_eq!(hex(&third[..4]), "a30fb52e");
    let run = replay(
        COMMIT_REVEAL,
        &[
            timeout(0, "Party[1]"),
            commits(1, 0, &first),
            commits(2, 2, &third),
            opens(3, 0, 9, &ELEVENS),
            opens(4, 2, 5, &TWOS),
        ],
    );
    assert_eq!(run.end, End::Complete);
    assert_eq!(run.dispatches.len(), 5);
    assert_eq!(values(&run, 1), [Some(9), Some(44), Some(5)]);
    assert_eq!(run.verdicts[1], Verdict::Accepts);
    assert!(matches!(run.verdicts[0], Verdict::Rejects(_)));
    assert!(matches!(run.verdicts[2], Verdict::Rejects(_)));
    assert!(!run.is_accepting());
}

#[test]
fn c85_a_run_accepts_only_if_nothing_is_left_at_the_limit() {
    let starts = [0, 1, 2].map(|member| timeout(0, &format!("Party[{member}]")));
    let run = fifo(COMMIT_REVEAL, &starts, 15);
    assert_eq!(run.end, End::Complete);
    assert!(run.is_accepting());
    let short = fifo(COMMIT_REVEAL, &starts, 14);
    let next = EventId::Sent(11);
    assert_eq!(short.end, End::Incomplete { next, tick: 0 });
    assert_eq!(short.verdicts, vec![Verdict::Undecided; 3]);
    assert!(!short.is_accepting());
    assert_eq!(short.dispatches, run.dispatches[..14]);
}

#[test]
fn c87_a_profile_limits_what_an_entry_sends() {
    let source = program(COMMIT_REVEAL);
    let events = events(&source);
    let with = |max_entry_sends| {
        let limits = Limits {
            max_entry_sends,
            ..Limits::of(&Profile::default_profile())
        };
        events.over_limit(limits, "custom")
    };
    let [error] = &with(3)[..] else {
        panic!("{:?}", with(3));
    };
    assert_eq!(error.code, codes::LIMIT);
    let message = "this entry can send 4 messages, but the `custom` profile allows 3";
    assert_eq!(error.message, message);
    assert!(with(4).is_empty());
}

/// Runs `CommitReveal` for this many parties from a timeout to each, at the default limit.
fn revealed(parties: usize) -> Run<Span> {
    let source =
        COMMIT_REVEAL.replace("PARTIES: usize = 3", &format!("PARTIES: usize = {parties}"));
    let program = program(&source);
    let starts: Vec<_> = (0..parties)
        .map(|member| timeout(0, &format!("Party[{member}]")))
        .collect();
    let supply = supply(Policy::Fifo, &starts, DEFAULT_EVENT_LIMIT);
    run_on_vm(&events(&program), &supply)
}

#[test]
fn c87_seventy_parties_finish_within_the_default_limit() {
    let run = revealed(70);
    assert_eq!(run.end, End::Complete);
    assert_eq!(run.dispatches.len(), 9_730);
    assert!(run.is_accepting());
}

#[test]
fn c87_seventy_one_parties_reach_the_default_limit() {
    let run = revealed(71);
    assert!(matches!(run.end, End::Incomplete { tick: 0, .. }));
    assert_eq!(run.dispatches.len(), 10_000);
    assert!(!run.is_accepting());
}

#[test]
fn c89_an_early_or_wrong_opening_stops_the_replay() {
    let first = commitment(0, 9, &ELEVENS);
    let start = [timeout(0, "Party[1]"), commits(1, 0, &first)];
    let replayed = |rest: &[Event]| replay(COMMIT_REVEAL, &[&start[..], rest].concat());

    let early = replayed(&[opens(2, 0, 9, &ELEVENS)]);
    rejected_at(
        COMMIT_REVEAL,
        &early,
        3,
        "assert slots::count_filled(commits) == N",
    );
    assert_eq!(values(&early, 1), [None; 3]);
    assert_eq!(early.messages.len(), 2);

    let wrong = replayed(&[
        commits(2, 2, &commitment(2, 5, &TWOS)),
        opens(3, 0, 10, &ELEVENS),
    ]);
    let matches = "assert holds(commits[j], commit_to(j, o.value, o.blind))";
    rejected_at(COMMIT_REVEAL, &wrong, 4, matches);
    assert_eq!(values(&wrong, 1), [None, Some(44), None]);

    let own = &wrong.messages[0].payload;
    let opening = &wrong.messages[2].payload;
    let copied = replayed(&[commits(2, 2, own), opens(3, 2, opening[0], &opening[1..])]);
    rejected_at(COMMIT_REVEAL, &copied, 4, matches);
    assert_eq!(values(&copied, 1), [None, Some(44), None]);
}

#[test]
fn c89_fifo_delivers_what_a_replay_is_supplied_with_by_hand() {
    let source = program(COMMIT_REVEAL);
    let events = events(&source);
    let party = |member: usize| events.machine.name(member);
    let mut list: Vec<Event> = (0..3).map(|member| timeout(0, &party(member))).collect();
    let delivered = fifo(COMMIT_REVEAL, &list, DEFAULT_EVENT_LIMIT);
    let mut run = common::events::run(&events, &list);
    let committed: Vec<_> = run.messages.iter().map(|m| hex(&m.payload[..4])).collect();
    let expected = ["c46d2508", "d1e95194", "80181eee"];
    assert_eq!(committed, expected.map(|c| [c; 2]).concat());
    while run.messages.len() > list.len() - 3 {
        let queued = &run.messages[list.len() - 3];
        let (from, to) = (party(queued.from), party(queued.to));
        list.push(delivery(0, &from, &to, &queued.ty, &queued.payload));
        run = common::events::run_once(&events, &list);
    }
    assert_eq!(common::events::run(&events, &list), run);
    assert_eq!(run.dispatches.len(), 15);
    assert_eq!(run.slots(), 6);
    assert!(run.is_accepting());
    for member in 0..3 {
        assert_eq!(values(&run, member), [Some(44), Some(147), Some(183)]);
    }
    let senders: Vec<_> = run.messages[6..].iter().map(|m| m.from).collect();
    assert_eq!(senders, [2, 2, 0, 0, 1, 1]);
    assert_eq!(delivered.messages, run.messages);
    assert_eq!(delivered.states, run.states);
    assert_eq!(delivered.verdicts, run.verdicts);
    assert_eq!(delivered.end, End::Complete);
    let handled = |run: &Run<Span>| -> Vec<_> {
        let dispatches = run.dispatches.iter();
        dispatches
            .map(|d| (d.tick, d.handler, d.slots, d.sent.clone()))
            .collect()
    };
    assert_eq!(handled(&delivered), handled(&run));
}

const COLLECTOR: &str = "Collector<HOLDERS, THRESHOLD>(holders = Holder)";

fn collector(arguments: &str) -> String {
    RECONSTRUCT.replace(
        COLLECTOR,
        &format!("Collector<{arguments}>(holders = Holder)"),
    )
}

#[test]
fn c82_a_threshold_and_a_family_size_must_fit() {
    for accepted in ["5, 1", "5, 5", "2 * THRESHOLD - 1, THRESHOLD"] {
        program(&collector(accepted));
    }
    let instance = |arguments| format!("role Combiner = Collector<{arguments}>(holders = Holder);");
    for (arguments, predicate) in [("5, 0", "1 <= T"), ("5, 6", "T <= N")] {
        related(
            &collector(arguments),
            codes::UNSATISFIED,
            &instance(arguments),
            predicate,
        );
    }
    related(&collector("4, 3"), codes::TYPE_MISMATCH, "Holder", "N");
    refused(&collector("5"), codes::ARITY, "Collector<5>");
    refused(&collector("5, 1 - 2"), codes::OUT_OF_RANGE, "1 - 2");
}

#[test]
fn c83_a_slot_is_set_by_the_index_of_the_sender() {
    let source = |body: &str| {
        format!(
            "pub role Voter(peer desk) {{ on timeout {{ send 7u8 to desk; }} }}
             protocol Vote {{ role Member[3] = Voter(desk = Desk);
                role Desk {{ state public slots: [Option<u8>; 3] = [Option::None; 3];
                    on receive(vote: u8) from Member[*] as who {{
                        let empty = match slots[who] {{ Option::None => true, Option::Some(v) => false }};
                        {body} }} }} }}"
        )
    };
    let twice = [
        delivery(1, "Member[1]", "Desk", "u8", &[7]),
        delivery(2, "Member[1]", "Desk", "u8", &[8]),
    ];
    let slots = [0, 0, 0, 0, 0, 0, 0, 0, 1, 7, 0, 0, 0, 0, 0];
    let set = "set slots[who] = Option::Some(vote);";
    let asserting = source(&format!("assert empty; {set}"));
    let run = replay(&asserting, &twice);
    rejected_at(&asserting, &run, 2, "assert empty");
    assert_eq!(state(&run, 3), slots);
    let run = replay(&source(&format!("if empty {{ {set} }}")), &twice);
    assert_eq!(run.end, End::Complete);
    assert_eq!(state(&run, 3), slots);
}

#[test]
fn c86_a_protocol_with_steps_has_no_family() {
    let step = "step report { Desk { let x = true; } }";
    let source = format!("{} {step} }}", POOL.strip_suffix('}').unwrap());
    related(&source, codes::EFFECT, WORKERS, "step");
}

#[test]
fn h10_an_index_is_readable_and_the_sender_index_is_a_claim() {
    let run = replay(ROLL_CALL, &[timeout(1, "Worker[2]")]);
    assert_eq!(messages(&run), [(2, 3, 2)]);
    assert_eq!(state(&run, 3), number(0));
    let claim = |source: &str, claim| {
        let list = [delivery(1, source, "Desk", "u64", &number(claim))];
        replay(ROLL_CALL, &list)
    };
    let forged = claim("Worker[2]", 2);
    assert_eq!(forged.end, End::Complete);
    assert_eq!(state(&forged, 3), number(2));
    let inconsistent = claim("Worker[1]", 2);
    rejected_at(ROLL_CALL, &inconsistent, 1, "assert claim == who");
    assert_eq!(state(&inconsistent, 3), number(0));
    for source in ["Worker[3]", "Worker[02]", "Worker", "Worker[*]", "Desk[0]"] {
        assert_eq!(
            stopped(&claim(source, 2)),
            (Place::Dispatch(0), &Cause::Unmatched)
        );
    }
}

#[test]
fn h10_an_index_starts_a_field_and_a_single_role_has_index_zero() {
    let source = "role T(index me, peer other) {
            state public held: u64 = me * 10 + 1; let twice = me + me;
            on timeout { let mut sum = twice; for i in 0..2 { let me = 5u64; sum = sum + me; }
                set held = sum + me; } }
        protocol P { role F[3] = T(other = One); role One = T(other = F[1]); }";
    let run = replay(source, &[]);
    let held = |run: &Run<Span>| (0..4).map(|i| state(run, i)[7]).collect::<Vec<_>>();
    assert_eq!(held(&run), [1, 11, 21, 1]);
    let run = replay(source, &[timeout(1, "F[2]"), timeout(1, "One")]);
    assert_eq!(held(&run), [1, 11, 16, 10]);
}

const TALLY: &str = "pub role Tally<const N: usize>(index me, peer desk) {
    state public slots: [u64; N] = [0u64; N];
    state public first: u64 = scaled(10u64);

    fn scaled(by: u64) -> u64 { return me * by + N; }
    fn keep(value: u64) -> u64 effects(state) {
        slots[me] = value + scaled(100u64);
        return slots[me];
    }

    on receive(value: u64) from desk {
        let kept = keep(value);
        send kept to desk;
    }
}

protocol Tallies {
    role Worker[3] = Tally<3>(desk = Desk);
    role One = Tally<1>(desk = Desk);

    role Desk {
        on receive(value: u64) from Worker[*] {}
        on receive(value: u64) from One {}
    }
}";

#[test]
fn h10_a_helper_reads_the_index_of_the_instance_that_calls_it() {
    let held = |run: &Run<Span>, role| -> Vec<u64> {
        let words = state(run, role).chunks(8);
        words
            .map(|word| u64::from_be_bytes(word.try_into().unwrap()))
            .collect()
    };
    let to = |member: &str, value| delivery(1, "Desk", member, "u64", &number(value));
    let list = [to("Worker[2]", 7), to("Worker[1]", 5), to("One", 4)];
    let run = replay(TALLY, &list);
    assert_eq!(messages(&run), [(2, 4, 210), (1, 4, 108), (3, 4, 5)]);
    assert_eq!(held(&run, 0), [0, 0, 0, 3]);
    assert_eq!(held(&run, 1), [0, 108, 0, 13]);
    assert_eq!(held(&run, 2), [0, 0, 210, 23]);
    assert_eq!(held(&run, 3), [5, 1]);
}

#[test]
fn h10_a_template_and_a_role_of_one_name_have_their_own_helpers() {
    let source = "role T(index me, peer other) { fn f() -> u64 { return me + 1; }
            on timeout { send f() to other; } }
        protocol P { role F[2] = T(other = T);
            role T { state public held: u64 = f(); fn f() -> u64 { return 9; }
                on receive(x: u64) from F[*] {} } }";
    let run = replay(source, &[timeout(1, "F[1]")]);
    assert_eq!(messages(&run), [(1, 2, 2)]);
    assert_eq!(state(&run, 2), number(9));
}

#[test]
fn h10_nothing_hides_or_changes_the_index_in_a_helper() {
    let changed = |from: &str, to: &str| {
        assert_eq!(TALLY.matches(from).count(), 1, "{from}");
        TALLY.replace(from, to)
    };
    let with = |helper: &str| changed("fn scaled(", &format!("{helper} fn scaled("));
    refused(
        &with("fn same(me: u64) -> u64 { return 1; }"),
        codes::DUPLICATE,
        "me",
    );
    refused(
        &with("fn me() -> u64 { return 1; }"),
        codes::DUPLICATE,
        "me",
    );
    refused(
        &with("fn other() -> u64 { for me in 0..2 {} return 1; }"),
        codes::DUPLICATE,
        "for me in 0..2 {}",
    );
    refused(
        &with("fn next() -> u64 { me = 2; return me; }"),
        codes::IMMUTABLE,
        "me",
    );
    let hidden = changed("let kept = keep(", "let me = 0u64; let kept = keep(");
    refused(&hidden, codes::DUPLICATE, "keep(value)");
    let sized = changed("let kept = keep(", "let kept = keep::<3>(");
    refused(&sized, codes::ARITY, "keep::<3>(value)");
}

#[test]
fn h10_an_index_does_not_hide_another_name() {
    let template = |formals: &str, body: &str| {
        format!(
            "const LIMIT: u64 = 3; role T<const N: usize>({formals}) {{ {body} on timeout {{}} }}
             protocol P {{ role A = T<2>(b = B[1]); role B[2] = T<2>(b = B[0]); }}"
        )
    };
    program(&template("index me, peer b", ""));
    refused(
        &template("index me, peer b", "public me = 1u8;"),
        codes::DUPLICATE,
        "public me = 1u8;",
    );
    refused(&template("index b, peer b", ""), codes::DUPLICATE, "b");
    refused(&template("index N, peer b", ""), codes::DUPLICATE, "N");
    refused(
        &template("index LIMIT, peer b", ""),
        codes::DUPLICATE,
        "LIMIT",
    );
    refused(
        &template("index me, peer b", "public N = 1u8;"),
        codes::DUPLICATE,
        "N",
    );
    let sender = |name: &str| ROLL_CALL.replace("who", name);
    refused(&sender("claim"), codes::DUPLICATE, "claim");
    refused(&sender("last"), codes::DUPLICATE, "last");
    refused(&sender("Desk"), codes::DUPLICATE, "Desk");
}

#[test]
fn c81_a_send_to_a_family_leaves_out_the_sender() {
    let run = replay(NOTICE, &[timeout(5, "Node[1]")]);
    assert_eq!(messages(&run), [(1, 0, 5), (1, 2, 5), (1, 3, 5)]);
    assert_eq!(run.dispatches.len(), 1);
    assert_eq!(run.end, End::Complete);

    let starts = [timeout(5, "Node[1]")];
    let run = fifo(NOTICE, &starts, DEFAULT_EVENT_LIMIT);
    assert_eq!(messages(&run), [(1, 0, 5), (1, 2, 5), (1, 3, 5)]);
    assert_eq!(run.dispatches.len(), 4);
    assert_eq!(run.end, End::Complete);
    let heard = |run: &Run<Span>| [0, 1, 2, 3].map(|i| state(run, i)[7]);
    assert_eq!(heard(&run), [1, 0, 1, 1]);
    let short = fifo(NOTICE, &starts, 2);
    let next = EventId::Sent(1);
    assert_eq!(short.end, End::Incomplete { next, tick: 5 });
    assert_eq!(short.messages[1].to, 2);
    assert_eq!(heard(&short), [1, 0, 0, 0]);

    let failing = NOTICE.replace("to group[*];", "to group[*]; assert false;");
    for run in [
        replay(&failing, &starts),
        fifo(&failing, &starts, DEFAULT_EVENT_LIMIT),
    ] {
        rejected_at(&failing, &run, 1, "assert false");
        assert!(run.messages.is_empty());
    }

    let run = replay(
        NOTICE,
        &[
            delivery(1, "Node[0]", "Node[1]", "u64", &number(5)),
            delivery(2, "Node[1]", "Node[1]", "u64", &number(5)),
        ],
    );
    assert_eq!(stopped(&run), (Place::Dispatch(1), &Cause::Unmatched));
    assert_eq!(state(&run, 1), number(1));
}

#[test]
fn h12_a_computed_receiver_is_another_member() {
    let source = "role T<const N: usize>(index me, peer group[N], peer desk) {
            on receive(at: u64) from desk { send at to group[at]; }
            on receive(x: u64) from group[*] {}
            on timeout { for i in 0..N { if i != me { send i * 2 to group[i]; } } } }
        role D<const N: usize>(peer all[N]) {
            on timeout { for i in 0..N { send i to all[i]; } } }
        protocol P { role M[3] = T<3>(group = M, desk = Desk); role Desk = D<3>(all = M); }";
    let run = replay(source, &[timeout(1, "M[1]"), timeout(2, "Desk")]);
    assert_eq!(
        messages(&run),
        [(1, 0, 0), (1, 2, 4), (3, 0, 0), (3, 1, 1), (3, 2, 2),]
    );
    let order = |to| {
        let list = [delivery(1, "Desk", "M[1]", "u64", &number(to))];
        replay(source, &list)
    };
    assert_eq!(messages(&order(2)), [(1, 2, 2)]);
    for to in [1, 3, u64::MAX] {
        let run = order(to);
        let (at, cause) = stopped(&run);
        assert_eq!(at, Place::Dispatch(0));
        let Cause::Trapped(site) = cause else {
            panic!("{cause:?}")
        };
        assert_eq!(&source[site.start..site.end], "at");
        assert!(run.messages.is_empty());
    }
}

#[test]
fn h12_a_member_that_sends_to_itself_traps_before_what_follows() {
    let source = "role T<const N: usize>(peer first, peer all[N]) { state public n: u64 = 0;
            on timeout { send 9u8 to first; let d = random(u8); set n = 1; }
            on receive(x: u8) from all[*] {} }
        protocol P { role M[2] = T<2>(first = M[0], all = M); }";
    let run = replay(source, &[timeout(1, "M[1]"), timeout(2, "M[0]")]);
    assert_eq!(messages(&run), [(1, 0, 9)]);
    let (at, cause) = stopped(&run);
    assert_eq!(at, Place::Dispatch(1));
    assert!(matches!(cause, Cause::Trapped(_)), "{cause:?}");
    assert_eq!(run.dispatches[1].slots, 0);
    refused(
        &source.replace("M[2] = T<2>", "M[1] = T<1>"),
        codes::EFFECT,
        "role M[1] = T<1>(first = M[0], all = M);",
    );
}

#[test]
fn h12_the_index_of_a_receiver_is_public() {
    let source = "role T(peer d) { on receive(x: u8) from d {} }
        protocol P { role M[2] = T(d = D);
            role D { on timeout { let i = random(u64); send 1u8 to M[i]; } } }";
    refused(source, codes::SECRET_INDEX, "i");
    refused(&source.replace("M[i]", "M[2]"), codes::OUT_OF_RANGE, "2");
    refused(&source.replace("M[i]", "M"), codes::TYPE_MISMATCH, "M");
}

#[test]
fn h7_every_member_that_sends_has_a_handler() {
    let source = |handlers: &str| {
        format!(
            "role T(peer d) {{ on timeout {{ send 1u8 to d; }} }}
             protocol P {{ role M[2] = T(d = D); role D {{ {handlers} }} }}"
        )
    };
    let instance = "role M[2] = T(d = D);";
    for handlers in [
        "on receive(x: u8) from M[*] {}",
        "on receive(x: u8) from M[1] {} on receive(x: u8) from M[0] {}",
    ] {
        let run = replay(&source(handlers), &[timeout(1, "M[1]")]);
        assert_eq!(messages(&run), [(1, 2, 1)]);
    }
    related(
        &source("on receive(x: u8) from M[0] {}"),
        codes::UNKNOWN_NAME,
        instance,
        "1u8",
    );
    related(
        &source("on receive(x: u16) from M[*] {}"),
        codes::TYPE_MISMATCH,
        instance,
        "1u8",
    );
    refused(
        &source("on receive(x: u8) from M[2] {}"),
        codes::OUT_OF_RANGE,
        "2",
    );
    refused(
        &source("on receive(x: u8) from M {}"),
        codes::TYPE_MISMATCH,
        "M",
    );
}

#[test]
fn h11_an_import_holds_what_every_member_declared() {
    let source = "role Key(index me, peer desk) {
            secret sk = random(u8); public vk: u16 = 100 + (me as u16);
            state public seen: u16 = 0;
            knows desk.tag as tag: u8;
            on timeout { set seen = vk + (tag as u16); } }
        role Ring<const N: usize>(index me, peer ring[N]) {
            public own: u8 = 40 + (me as u8);
            knows ring[*].own as all: [u8; N];
            state public last: u8 = 0;
            on timeout { set last = all[N - 1] + all[me]; } }
        protocol P {
            role Desk { knows Holder[*].vk as keys: [u16; 3]; knows Holder[1].vk as one: u16;
                public tag = 7u8; state public sum: u16 = 0;
                on timeout { set sum = keys[0] + keys[1] + keys[2] + one; } }
            role Holder[3] = Key(desk = Desk);
            role R[2] = Ring<2>(ring = R);
        }";
    let run = replay(
        source,
        &[
            timeout(1, "Desk"),
            timeout(2, "Holder[2]"),
            timeout(3, "R[0]"),
            timeout(4, "R[1]"),
        ],
    );
    assert_eq!(run.end, End::Complete);
    assert_eq!(run.setup_slots, 3);
    let [high, low] = (100 + 101 + 102 + 101u16).to_be_bytes();
    assert_eq!(state(&run, 0)[..3], [7, high, low]);
    assert_eq!(state(&run, 3)[3..5], 109u16.to_be_bytes());
    assert_eq!([state(&run, 4)[1], state(&run, 5)[1]], [81, 82]);

    let change = |from: &str, to: &str| {
        assert!(source.contains(from));
        source.replace(from, to)
    };
    refused(
        &change("[u16; 3]", "[u16; 2]"),
        codes::TYPE_MISMATCH,
        "[u16; 2]",
    );
    refused(&change("].vk as one", "].sk as one"), codes::EFFECT, "sk");
    refused(
        &change("].vk as one", "].seen as one"),
        codes::BAD_STATE,
        "seen",
    );
    refused(&change("].vk as one", "].tag as one"), codes::EFFECT, "tag");
    refused(
        &change("].vk as one", "].no as one"),
        codes::UNKNOWN_NAME,
        "no",
    );
    refused(
        &change("Holder[1].vk", "Holder[3].vk"),
        codes::OUT_OF_RANGE,
        "3",
    );
    refused(&change("Holder[1].vk", "Desk.tag"), codes::EFFECT, "Desk");
    refused(
        &change("tag = 7u8", "tag = one as u8"),
        codes::EFFECT,
        "one",
    );
    refused(
        &change(
            "as one: u16;",
            "as one: u16; knows Holder[1].vk as sum: u16;",
        ),
        codes::DUPLICATE,
        "sum",
    );
    refused(&change(" as one: u16", ""), codes::SYNTAX, ";");
}

#[test]
fn h5_a_peer_is_bound_once_to_what_it_declares() {
    let source = |bindings: &str| {
        format!(
            "role T<const N: usize>(peer one, peer all[N]) {{ on timeout {{ send 1u8 to one; }} }}
             role U() {{ on timeout {{}} }}
             protocol P {{ role A = T<2>({bindings}); role B[2] = U();
                role C {{ on receive(x: u8) from A {{}} }} }}"
        )
    };
    program(&source("all = B, one = C"));
    refused(&source("one = C"), codes::ARITY, "role A = T<2>(one = C);");
    refused(
        &source("one = C, all = B, one = C"),
        codes::DUPLICATE,
        "one",
    );
    refused(
        &source("one = C, all = B, two = C"),
        codes::UNKNOWN_NAME,
        "two",
    );
    refused(&source("one = C, all = C"), codes::TYPE_MISMATCH, "C");
    refused(&source("one = C, all = B[0]"), codes::TYPE_MISMATCH, "B");
    refused(&source("one = B, all = B"), codes::TYPE_MISMATCH, "B");
    refused(&source("one = C, all = B[*]"), codes::SYNTAX, "B");
    refused(
        &source("one = C, all = B").replace("= U()", "= V()"),
        codes::UNKNOWN_NAME,
        "V",
    );
}

#[test]
fn h5_a_template_is_checked_without_an_instance_and_knows_only_its_peers() {
    let source = |body: &str| {
        format!(
            "role T<const N: usize>(peer all[N]) {{ state public n: u64 = N; {body} }}
             protocol P {{ role A {{ on timeout {{}} }} }}"
        )
    };
    program(&source(
        "on timeout { for i in 0..N { let r = random([u8; N]); send i to all[i]; } }",
    ));
    refused(
        &source("on timeout { set n = true; }"),
        codes::TYPE_MISMATCH,
        "true",
    );
    refused(
        &source("on timeout { send 1u8 to A; }"),
        codes::UNKNOWN_NAME,
        "A",
    );
    refused(
        &source("on timeout { send 1u8 to all; }"),
        codes::TYPE_MISMATCH,
        "all",
    );
    refused(
        &source("").replace("const N: usize", "T"),
        codes::SYNTAX,
        "T",
    );
    refused(
        "protocol P { role A[2] { on timeout {} } role B {} }",
        codes::SYNTAX,
        "{",
    );
}

#[test]
fn h6_a_protocol_has_a_limited_number_of_instances() {
    let source = |size: u64| {
        format!(
            "role T() {{ on timeout {{}} }} protocol P {{ role A[{size}] = T(); role B = T(); }}"
        )
    };
    let limited = |size: u64| {
        let program = program(&source(size));
        let events = events(&program);
        [Profile::default_profile(), Profile::researcher(1)]
            .map(|profile| events.over_limit(Limits::of(&profile), "p").len())
    };
    assert_eq!(limited(1_023), [0, 0]);
    assert_eq!(limited(1_024), [1, 0]);
    assert_eq!(limited(65_535), [1, 0]);
    refused(&source(65_536), codes::LIMIT, "P");
    refused(&source(u64::MAX), codes::LIMIT, "P");
    assert_eq!(Limits::LARGEST.max_role_instances, 65_536);
}

#[test]
fn h15_setup_draws_follow_the_order_of_the_instances() {
    let source =
        "role T() { state secret a: u8 = random(u8); secret b = random(u8); on timeout {} }
        protocol P { role B[2] = T(); role A = T(); }";
    let run = replay(source, &[]);
    assert_eq!(run.setup_slots, 6);
    let first = [44, 151, 147, 21, 183];
    let states: Vec<u8> = (0..3).flat_map(|i| state(&run, i).to_vec()).collect();
    assert_eq!(states[..5], first);
}

#[test]
fn h18_a_send_to_a_family_counts_each_receiver() {
    let program = program(COMMIT_REVEAL);
    let events = events(&program);
    let sends: Vec<_> = (events.machine.roles[0].handlers.iter())
        .map(|handler| (handler.entry.max_sends, handler.entry.max_draws))
        .collect();
    assert_eq!(sends, [(4, 2), (2, 0), (0, 0)]);
    assert_eq!(events.machine.roles.len(), 1);
    assert_eq!(events.machine.instance_count(), 3);
}

#[test]
fn a_wildcard_route_is_one_line_of_the_plan() {
    let dump = program(RECONSTRUCT).to_string();
    let lines: Vec<_> = (dump.lines())
        .filter(|line| line.starts_with("handler") || line.starts_with("role"))
        .map(|line| line.split(" at ").next().unwrap())
        .collect();
    assert_eq!(
        lines,
        [
            "role 0 Holder[5], index me",
            "role 1 Combiner",
            "handler Holder on timeout",
            "handler Combiner on receive raw: u256 from Holder[*] as j",
        ]
    );
}

#[test]
fn a_template_of_another_module_keeps_its_names() {
    use milkybar_proto::plan::compile;
    let library = "const STEP: u64 = 5; fn bump(x: u64) -> u64 { return x + STEP; }
        pub role Bumper(index me, peer desk) { state public n: u64 = STEP;
            fn next() -> u64 effects(state) { n = bump(n) + me; return n; }
            on timeout { let sent = next(); send sent to desk; } }
        role Hidden() { on timeout {} }";
    let root = "import \"library.mb\" as lib; const STEP: u64 = 1;
        protocol P { role B[2] = lib::Bumper(desk = D);
            role D { state public last: u64 = STEP; on receive(x: u64) from B[*] { set last = x; } } }";
    let compiled = |root: &str| {
        compile("root.mb", |path| match path {
            "root.mb" => Some(root.to_string()),
            "library.mb" => Some(library.to_string()),
            _ => None,
        })
    };
    let program = compiled(root).unwrap_or_else(|r| panic!("{:?}", r.diagnostics));
    let run = common::events::run(&events(&program), &[timeout(1, "B[1]")]);
    assert_eq!(messages(&run), [(1, 2, 11)]);
    assert_eq!([state(&run, 0), state(&run, 2)], [number(5), number(1)]);
    let Err(rejected) = compiled(&root.replace("lib::Bumper(desk = D)", "lib::Hidden()")) else {
        panic!("a private template is used");
    };
    assert_eq!(rejected.diagnostics[0].code, codes::PRIVATE_ITEM);
}

fn share(tick: u64, member: u64, value: u8) -> Event {
    let mut payload = [0; 32];
    payload[31] = value;
    delivery(
        tick,
        &format!("Holder[{member}]"),
        "Combiner",
        "u256",
        &payload,
    )
}

/// The secret that `Combiner` opened.
fn opened(run: &Run<Span>) -> Option<u8> {
    let state = state(run, 5);
    let [0, 0, 0, tag, value] = state[state.len() - 5..] else {
        panic!("{state:?}");
    };
    (tag == 1).then_some(value)
}
