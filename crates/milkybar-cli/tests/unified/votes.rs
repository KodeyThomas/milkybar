use super::events::list;
use super::stream::is_event_file;
use super::{Workspace, ZERO_SEED, example, statuses};

const BALLOT: &str = "std/protocol/envelope.mb::Envelope<u64>";

const ROOTS: [(&str, &str, &str, &str); 2] = [
    (
        "club_date",
        "ClubDate",
        "cc9a3a232255f0a03e09cb2fc9b6c2aac25f3ff82a0b5c3b884275b4d8e2c7c7",
        "000000010000000000000002000000010000000000000000000000010000000000000002",
    ),
    (
        "club_budget",
        "ClubBudget",
        "c43ad8045f06ce3dfba66610fc382e4b6e9380b5b60ff611bd1d85f32074e521",
        "000000010000000000000001000000010000000000000001000000010000000000000000",
    ),
];

fn workspace(name: &str) -> Workspace {
    let ws = Workspace::new(name);
    for (root, ..) in ROOTS {
        for file in [format!("{root}.mb"), format!("{root}.events.json")] {
            ws.write(&file, &example(&file));
        }
        ws.passes(&format!("build {root}.mb --out out"));
    }
    ws
}

fn ballot(session: &str, sequence: u64, sender: u64, choice: u64) -> String {
    format!("{session}{sequence:016x}{sender:016x}{choice:016x}")
}

fn cast(tick: u64, from: u64, payload: &str) -> String {
    format!(
        r#"{{ "tick": {tick}, "to": "Member[1]", "on": "receive", "from": "Member[{from}]", "type": "{BALLOT}", "payload": "{payload}" }}"#
    )
}

#[test]
fn three_club_members_vote_on_a_date_and_on_a_budget() {
    let ws = workspace("votes");
    for (root, protocol, session, ballots) in ROOTS {
        assert!(is_event_file(&example(&format!("{root}.events.json"))));
        ws.passes(&format!("check {root}.mb --all"));
        for engine in ["", " --interpreter"] {
            let tested = ws.passes(&format!("test {root}.mb{engine}"));
            assert!(tested.ends_with("\nsummary: 2 test(s) passed, 0 failed\n"));
        }
        let run = |from: &str| {
            ws.passes(&format!(
                "run {from} --events {root}.events.json --policy fifo-v1 --seed {ZERO_SEED}"
            ))
        };
        let source = run(&format!("{root}.mb"));
        assert_eq!(source, run(&format!("out/{protocol}")));
        assert_eq!(source.matches(&format!(" {BALLOT}: {session}")).count(), 6);
        for member in 0..3 {
            let held = format!("  state Member[{member}].ballots: {ballots}\n");
            assert!(source.contains(&held), "{source}");
        }
        assert!(
            source.ends_with(
                "  verify Member[0]: ACCEPTS
  verify Member[1]: ACCEPTS
  verify Member[2]: ACCEPTS
  run: complete, accepting
"
            ),
            "{source}"
        );
    }
}

#[test]
fn a_repeated_or_misdirected_ballot_stops_a_source_and_its_build() {
    let ws = workspace("votes-refused");
    let [(.., date, _), (.., budget, _)] = ROOTS;
    for ((root, protocol, session, _), other) in ROOTS.into_iter().zip([budget, date]) {
        let first = ballot(session, 0, 0, 1);
        for (from, second) in [
            (0, first.clone()),
            (2, first.clone()),
            (2, ballot(other, 0, 2, 1)),
        ] {
            let events = list(&[cast(1, 0, &first), cast(2, from, &second)]);
            ws.write("list.json", &events);
            for run in [format!("{root}.mb"), format!("out/{protocol}")] {
                let command = format!("run {run} --events list.json --seed {ZERO_SEED}");
                let stream = ws.stream(&command);
                assert_eq!(statuses(&stream).last(), Some(&"failed"), "{command}");
                let found: Vec<_> = stream.diagnostics.iter().map(|d| &*d.code).collect();
                assert_eq!(found, ["V0002"], "{command}");
            }
        }
    }
}
