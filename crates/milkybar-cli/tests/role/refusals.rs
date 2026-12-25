use std::collections::HashMap;
use std::convert::Infallible;
use std::fs;
use std::path::Path;

use milkybar_proto::manifest::sha256_hex;
use milkybar_role::{Build, Error, Message, State};

use super::common::repo_root;
use super::{Workspace, seeded};

const BUILD: &str = "build.json";

fn files(home: &Path) -> HashMap<String, Vec<u8>> {
    let id = fs::read_to_string(home.join("current")).unwrap();
    (fs::read_dir(home.join("builds").join(id.trim())).unwrap())
        .map(|file| {
            let file = file.unwrap();
            let name = file.file_name().into_string().unwrap();
            (name, fs::read(file.path()).unwrap())
        })
        .collect()
}

fn kept(_: &[u8]) -> Result<(), Infallible> {
    Ok(())
}

fn no_draw(_: &mut [u8]) -> Result<(), String> {
    panic!("the entry draws nothing")
}

/// Both roles of the thermometer after the setup, and the messages of the first report.
fn thermometer(build: &Build) -> (State, Vec<Message>) {
    let mut random = seeded();
    let mut sensor = build.role("Sensor").unwrap().start();
    let mut display = build.role("Display").unwrap().start();
    let key = sensor.run(&[], &mut random).unwrap().commit(kept).unwrap();
    assert!(
        (sensor.run(&[], no_draw).unwrap())
            .commit(kept)
            .unwrap()
            .is_empty()
    );
    display.run(&key, no_draw).unwrap().commit(kept).unwrap();
    display.run(&[], no_draw).unwrap().commit(kept).unwrap();
    let sent = sensor.run(&[], no_draw).unwrap().commit(kept).unwrap();
    (display, sent)
}

#[test]
fn a_changed_or_incomplete_build_is_refused() {
    let ws = Workspace::new("changed");
    let home = ws.build_example("unified/thermometer.mb");
    let files = files(&home);
    let id = sha256_hex(&files[BUILD]);
    let build = Build::from_files(&files).unwrap();
    assert_eq!((build.id(), build.protocol()), (id.as_str(), "Thermometer"));
    assert_eq!(build.roles().collect::<Vec<_>>(), ["Sensor", "Display"]);
    assert!(!build.has_joint_verification());
    assert_eq!(Build::open(&home).unwrap().id(), id);
    let one = Build::open(home.join("builds").join(&id)).unwrap();
    let other = "0".repeat(64);
    let expected = Error::OtherBuild {
        expected: other.clone(),
        found: id.clone(),
    };
    assert_eq!(one.clone().expect_id(&other).unwrap_err(), expected);
    assert_eq!(one.expect_id(&id).unwrap().id(), id);
    let unknown = build.role("Server").unwrap_err();
    assert_eq!(unknown, Error::UnknownRole("Server".into()));

    for name in files.keys() {
        let mut missing = files.clone();
        missing.remove(name);
        let refused = Build::from_files(&missing).unwrap_err();
        assert!(matches!(refused, Error::InvalidBuild(_)), "{refused}");
        for at in [0, files[name].len() / 2, files[name].len() - 1] {
            let mut changed = files.clone();
            changed.get_mut(name).unwrap()[at] ^= 1;
            let refused = Build::from_files(&changed);
            let is_refused = matches!(refused, Err(Error::InvalidBuild(_) | Error::Unsupported(_)));
            let is_other = refused.is_ok_and(|build| build.id() != id);
            assert!(is_refused || (name == BUILD && is_other), "{name} {at}");
        }
    }
    let changed = |from: &str, to: &str| {
        let manifest = String::from_utf8(files[BUILD].clone()).unwrap();
        assert!(manifest.contains(from));
        let mut files = files.clone();
        files.insert(BUILD.into(), manifest.replacen(from, to, 1).into_bytes());
        Build::from_files(&files).unwrap_err()
    };
    for (from, to) in [
        ("milkybar-build-1", "milkybar-build-2"),
        ("milkybar-0.1", "milkybar-9.9"),
        ("vm-isa-2", "vm-isa-9"),
    ] {
        let refused = changed(from, to);
        assert!(matches!(refused, Error::Unsupported(_)), "{refused}");
    }
    let refused = changed("\"Thermometer\"", "\"Barometer\"");
    assert!(matches!(refused, Error::InvalidBuild(_)), "{refused}");

    let selected = home.join("builds").join(&id).join("Display.mbvm");
    let mut code = fs::read(&selected).unwrap();
    *code.last_mut().unwrap() ^= 1;
    fs::write(&selected, code).unwrap();
    let refused = Build::open(&home).unwrap_err();
    assert!(matches!(refused, Error::InvalidBuild(_)), "{refused}");
    let refused = Build::open(ws.path("nothing")).unwrap_err();
    assert!(matches!(refused, Error::InvalidBuild(_)), "{refused}");
}

#[test]
fn a_joint_verification_is_reported() {
    let built = repo_root().join("crates/milkybar-cli/tests/fixtures/artifacts/built/P");
    assert!(Build::open(built).unwrap().has_joint_verification());
}

#[test]
fn handlers_and_functions_are_unsupported() {
    let ws = Workspace::new("unsupported");
    let refused = Build::open(ws.build_example("unified/jobs.mb")).unwrap_err();
    assert!(matches!(refused, Error::Unsupported(_)), "{refused}");
    assert!(refused.to_string().contains("has handlers"), "{refused}");
    fs::write(
        ws.path("double.mb"),
        "pub fn double(n: u8) -> u16 { return (n as u16) * 2; }\n",
    )
    .unwrap();
    let out = super::run_in(
        &ws.0,
        &["build", "double.mb", "--entry", "double", "--out", "f"],
    );
    assert!(out.status.success(), "{}", super::text(&out));
    let home = fs::read_dir(ws.path("f")).unwrap().next().unwrap().unwrap();
    let refused = Build::open(home.path()).unwrap_err();
    assert!(matches!(refused, Error::Unsupported(_)), "{refused}");
    assert!(refused.to_string().contains("is a function"), "{refused}");
}

#[test]
fn a_state_belongs_to_its_build_and_role() {
    let ws = Workspace::new("states");
    let dir = ws.build_example("unified/thermometer.mb");
    let build = Build::open(&dir).unwrap();
    let (display, _) = thermometer(&build);
    let role = build.role("Display").unwrap();
    let stored = display.to_bytes();
    assert_eq!(role.restore(&stored).unwrap().to_bytes(), stored);
    let start = role.start().to_bytes();
    assert_eq!(role.restore(&start).unwrap().to_bytes(), start);

    let refused = |bytes: &[u8]| {
        let refused = role.restore(bytes).unwrap_err();
        assert!(matches!(refused, Error::InvalidState(_)), "{refused}");
    };
    for len in 0..stored.len() {
        refused(&stored[..len]);
    }
    for at in 0..stored.len() {
        let mut damaged = stored.clone();
        damaged[at] ^= 1;
        refused(&damaged);
    }
    refused(&[&stored[..], b"\0"].concat());

    let program = fs::read_to_string(repo_root().join("examples/unified/thermometer.mb")).unwrap();
    let warmer = ws.build_text("warmer", &program.replace("215i16", "216i16"));
    let warmer = Build::open(&warmer).unwrap().role("Display").unwrap();
    let other = |role: &milkybar_role::Role| role.restore(&stored).unwrap_err().to_string();
    assert!(other(&warmer).contains("another build"));
    assert!(other(&build.role("Sensor").unwrap()).contains("another role"));

    let body = stored.len() - 64;
    let resealed = |change: &dyn Fn(&mut Vec<u8>)| {
        let mut bytes = stored[..body].to_vec();
        change(&mut bytes);
        let checksum = sha256_hex(&bytes);
        bytes.extend(checksum.as_bytes());
        bytes
    };
    assert_eq!(resealed(&|_| {}), stored);
    refused(&resealed(&|bytes| bytes.push(0)));
    refused(&resealed(&|bytes| bytes.truncate(body - 1)));
    let position = stored
        .windows(16)
        .position(|part| part == [8u64.to_be_bytes(), 2u64.to_be_bytes()].concat())
        .unwrap();
    for done in [0, 1, 5, u8::MAX] {
        refused(&resealed(&|bytes| bytes[position + 15] = done));
    }
}

#[test]
fn a_message_has_to_be_the_next_one() {
    let ws = Workspace::new("messages");
    let build = Build::open(ws.build_example("unified/thermometer.mb")).unwrap();
    let (mut display, sent) = thermometer(&build);
    let before = display.to_bytes();
    let next = display.next_entry().unwrap();
    assert_eq!(next.step.as_deref(), Some("report"));
    let lens: Vec<_> = next.receives.iter().map(|m| m.len.clone()).collect();
    assert_eq!(lens, [10..=10, 32..=32]);

    let changes: [fn(&mut Vec<Message>); 10] = [
        |sent| sent[0].from = "Display".into(),
        |sent| sent[0].to = "Sensor".into(),
        |sent| sent[0].step = Some("request".into()),
        |sent| sent[0].step = None,
        |sent| sent[0].name = "tag".into(),
        |sent| sent[0].bytes.push(0),
        |sent| sent[1].bytes.truncate(31),
        |sent| sent.swap(0, 1),
        |sent| sent.truncate(1),
        |sent| sent.push(sent[0].clone()),
    ];
    for change in changes {
        let mut changed = sent.clone();
        change(&mut changed);
        let refused = display.run(&changed, no_draw).unwrap_err();
        assert!(matches!(refused, Error::Message(_)), "{refused}");
        assert!(!display.is_stopped());
        assert_eq!(display.to_bytes(), before);
    }
    let mut hostile = sent.clone();
    hostile[0].name = "a\nb\u{1b}[31m".into();
    let refused = display.run(&hostile, no_draw).unwrap_err().to_string();
    assert!(!refused.contains(char::is_control), "{refused}");
    display.run(&sent, no_draw).unwrap().commit(kept).unwrap();
}

#[test]
fn only_a_stored_step_changes_the_state_and_gives_its_messages() {
    let ws = Workspace::new("steps");
    let build = Build::open(ws.build_example("unified/thermometer.mb")).unwrap();
    let mut sensor = build.role("Sensor").unwrap().start();
    let start = sensor.to_bytes();
    let early = sensor.next_session().unwrap_err();
    assert!(matches!(early, Error::OutOfOrder(_)), "{early}");
    let failed = (sensor.run(&[], |_| Err("the source is empty".into()))).unwrap_err();
    assert_eq!(failed, Error::Randomness("the source is empty".into()));
    drop(sensor.run(&[], seeded()).unwrap());
    let refused = (sensor.run(&[], seeded()).unwrap()).commit(|_| Err("the disk is full"));
    assert_eq!(refused, Err("the disk is full"));
    assert_eq!(sensor.to_bytes(), start);

    let (mut display, sent) = thermometer(&build);
    let after_setup = display.to_bytes();
    let mut forged = sent.clone();
    forged[1].bytes[0] ^= 1;
    let Error::Rejected { entry, place } = display.run(&forged, no_draw).unwrap_err() else {
        panic!("a forged tag was not rejected");
    };
    assert_eq!(entry, "Display_step_report_0");
    assert!(place.ends_with("thermometer.mb:42:13"), "{place}");
    assert!(display.is_stopped());
    assert_eq!(display.next_entry(), None);
    let stopped = display.to_bytes();
    let mut display = display.role().restore(&stopped).unwrap();
    let late = display.run(&sent, no_draw).unwrap_err();
    assert!(matches!(late, Error::OutOfOrder(_)), "{late}");
    display.next_session().unwrap();
    assert_eq!(display.to_bytes(), after_setup);

    display.run(&sent, no_draw).unwrap().commit(kept).unwrap();
    display.run(&[], no_draw).unwrap().commit(kept).unwrap();
    assert_eq!(display.next_entry(), None);
    assert!(!display.is_stopped());
    let late = display.run(&[], no_draw).unwrap_err();
    assert!(matches!(late, Error::OutOfOrder(_)), "{late}");
    display.next_session().unwrap();
    let replayed = display.run(&sent, no_draw).unwrap_err();
    assert!(matches!(replayed, Error::Rejected { .. }), "{replayed}");
}

#[test]
fn a_trap_stops_the_role_until_the_next_session() {
    let ws = Workspace::new("trap");
    let program = "protocol Sum {
        role A { public n: u8 = 100; }
        role B { state public total: u8 = 1; }
        step s { A -> B: n; B { set total = total + n; } }
    }";
    let build = Build::open(ws.build_text("sum", program)).unwrap();
    let mut state = build.role("B").unwrap().start();
    state.run(&[], no_draw).unwrap().commit(kept).unwrap();
    let after_setup = state.to_bytes();
    let mut receive = |n: u8| {
        let mut entry = state.next_entry().unwrap();
        let message = entry.receives.remove(0).with_bytes(vec![n]);
        let ran = state.run(&[message], no_draw);
        let ran = ran.map(|step| step.commit(kept).unwrap());
        let is_stopped = state.is_stopped();
        state.next_session().unwrap();
        (ran, is_stopped, state.to_bytes())
    };
    let (ran, is_stopped, after_trap) = receive(255);
    let failed = ran.unwrap_err();
    let Error::Failed { entry, place, .. } = &failed else {
        panic!("{failed}");
    };
    assert_eq!(entry, "B_step_s_0");
    let place = place.as_deref().unwrap();
    assert!(place.ends_with("sum.mb:4:45"), "{place}");
    let shown = format!("`B_step_s_0` failed: it trapped: ArithmeticOverflow at {place}");
    assert_eq!(failed.to_string(), shown);
    assert!(is_stopped);
    assert_eq!(after_trap, after_setup);
    let (ran, is_stopped, after_sum) = receive(100);
    assert_eq!((ran, is_stopped), (Ok(Vec::new()), false));
    assert_ne!(after_sum, after_setup);
}

#[test]
fn an_entry_asks_for_its_draws_in_their_order_and_length() {
    let ws = Workspace::new("draws");
    let program = "field F = 97u256;
    protocol Draws {
        role A { secret a = random(bool); secret b = random(u32); secret c = random([u8; 20]); }
        role B {}
        step s {
            A { let f = random(F); let m = random(Bytes<16>); let h = c == c; }
            A -> B: m;
        }
    }";
    let build = Build::open(ws.build_text("draws", program)).unwrap();
    let mut state = build.role("A").unwrap().start();
    let mut lens = Vec::new();
    while let Some(entry) = state.next_entry() {
        let mut asked = Vec::new();
        let failing = entry.draws.len().checked_sub(1);
        let before = state.to_bytes();
        if let Some(last) = failing {
            let mut left = last;
            let failed = state.run(&[], |_| {
                left = left.checked_sub(1).ok_or("no more")?;
                Ok(())
            });
            assert_eq!(failed.unwrap_err(), Error::Randomness("no more".into()));
            assert_eq!(state.to_bytes(), before);
        }
        let step = state.run(&[], |buffer| {
            asked.push(buffer.len());
            buffer.fill(7);
            Ok(())
        });
        step.unwrap().commit(kept).unwrap();
        assert_eq!(asked, entry.draws);
        lens.extend(asked);
    }
    assert_eq!(lens, [1, 4, 20, 17, 16]);
}

#[test]
fn what_is_printed_holds_no_value() {
    fn is_shared_by_threads<T: Send + Sync>(_: &T) {}
    let ws = Workspace::new("printed");
    let build = Build::open(ws.build_example("unified/thermometer.mb")).unwrap();
    is_shared_by_threads(&build);
    let secret = |buffer: &mut [u8]| {
        buffer.fill(0xab);
        Ok(())
    };
    let mut sensor = build.role("Sensor").unwrap().start();
    let step = sensor.run(&[], secret).unwrap();
    let mut printed = format!("{step:?}");
    let messages = step.commit(kept).unwrap();
    assert_eq!(messages[0].bytes, [0xab; 32]);
    is_shared_by_threads(&sensor);
    printed += &format!("{messages:?} {} {sensor:?} {build:?}", messages[0]);
    assert!(sensor.to_bytes().windows(32).any(|part| part == [0xab; 32]));
    for shown in ["171, 171", "ababab", "ABABAB", "0xab"] {
        assert!(!printed.contains(shown), "{printed}");
    }
    assert!(printed.contains("Sensor"), "{printed}");
}
