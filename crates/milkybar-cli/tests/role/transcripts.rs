use std::collections::BTreeSet;
use std::fmt::Write;
use std::path::Path;

use milkybar_host::build::{self, Bundle};
use milkybar_proto::{Channel, EntryKind};
use milkybar_role::{Build, Error, State};

use super::common::{protocol_files, repo_root};
use super::{Workspace, hex, run_build, seeded, unhex};

const SESSIONS: usize = 3;

enum Delivery {
    NotSent,
    Dropped,
    Bytes(Vec<u8>),
}

/// The messages of the steps that the command line printed, by session.
fn delivered(printed: &str, sessions: usize) -> Vec<Vec<Delivery>> {
    let mut read: Vec<Vec<_>> = Vec::new();
    for line in printed.lines() {
        if line.starts_with("session ") || (sessions == 1 && line.starts_with("protocol ")) {
            read.push(Vec::new());
        }
        let Some((_, value)) = line
            .strip_prefix("  [")
            .and_then(|line| line.split_once(": "))
        else {
            continue;
        };
        read.last_mut().unwrap().push(match value {
            "NOT SENT" => Delivery::NotSent,
            "DROPPED" => Delivery::Dropped,
            bytes => Delivery::Bytes(unhex(bytes.split(' ').next().unwrap())),
        });
    }
    assert_eq!(read.len(), sessions, "{printed}");
    read
}

struct Outside<'a> {
    dir: &'a Path,
    bundle: Bundle,
    states: Vec<State>,
    blocked: Vec<bool>,
    /// The bytes that each role sent and those that arrived.
    sent: Vec<Option<Vec<u8>>>,
    arrived: Vec<Option<Vec<u8>>>,
    accepted: Vec<&'static str>,
    drawn: Vec<Vec<u8>>,
}

impl<'a> Outside<'a> {
    fn new(dir: &'a Path) -> Self {
        let bundle = build::open(dir).unwrap();
        let roles = Build::open(dir).unwrap();
        let states = (roles.roles())
            .map(|name| roles.role(name).unwrap().start())
            .collect();
        Self {
            dir,
            states,
            blocked: vec![false; bundle.roles.len()],
            sent: vec![None; bundle.messages.len()],
            arrived: vec![None; bundle.messages.len()],
            accepted: vec!["NOT RUN"; bundle.roles.len()],
            drawn: Vec::new(),
            bundle,
        }
    }

    fn draw_up_to(&mut self, end: usize, random: &mut dyn FnMut(&mut [u8]) -> Result<(), String>) {
        for draw in self.drawn.len()..end {
            let owns = |role: &milkybar_proto::Role| {
                (role.entries.iter()).any(|entry| entry.draws.contains(&draw))
            };
            let owner = self.bundle.roles.iter().position(owns).unwrap();
            let is_skipped = self.blocked[owner] || self.states[owner].is_stopped();
            let mut bytes = vec![
                0;
                if is_skipped {
                    0
                } else {
                    self.bundle.draws[draw]
                }
            ];
            random(&mut bytes).unwrap();
            self.drawn.push(bytes);
        }
    }

    /// Runs the calls as separate programs would, each of which reads the build again and restores
    /// the stored state for every entry. The messages of the steps come from the command line.
    fn play(
        &mut self,
        calls: &[milkybar_proto::Call],
        delivered: &[Delivery],
        random: &mut dyn FnMut(&mut [u8]) -> Result<(), String>,
    ) {
        for call in calls {
            if self.blocked[call.role] || self.states[call.role].is_stopped() {
                continue;
            }
            let entry = self.bundle.roles[call.role].entries[call.entry].clone();
            let mut inbox = Vec::new();
            for slot in &entry.inbox {
                match &self.arrived[slot.message] {
                    Some(bytes) => inbox.push(bytes.clone()),
                    None => self.blocked[call.role] = true,
                }
            }
            if self.blocked[call.role] {
                continue;
            }
            self.draw_up_to(entry.draws.last().map_or(0, |last| last + 1), random);
            let build = Build::open(self.dir).unwrap();
            let role = build.role(&self.bundle.roles[call.role].name).unwrap();
            let mut state = role.restore(&self.states[call.role].to_bytes()).unwrap();
            let next = state.next_entry().unwrap();
            assert_eq!(next.name, entry.symbol);
            let messages: Vec<_> = (next.receives.into_iter().zip(inbox))
                .map(|(expected, bytes)| {
                    assert!(expected.len.contains(&bytes.len()), "{expected}");
                    expected.with_bytes(bytes)
                })
                .collect();
            let mut draws = entry.draws.iter().map(|&draw| &self.drawn[draw]);
            let ran = state.run(&messages, |buffer| {
                buffer.copy_from_slice(draws.next().unwrap());
                Ok(())
            });
            let ran = ran.map(|step| {
                let mut stored = Vec::new();
                let messages = step.commit(|bytes| {
                    stored = bytes.to_vec();
                    Ok::<_, std::convert::Infallible>(())
                });
                (messages.unwrap(), stored)
            });
            assert_eq!(draws.next(), None);
            let is_verify = entry.kind == EntryKind::Verify;
            match ran {
                Ok((messages, stored)) => {
                    assert_eq!(state.to_bytes(), stored);
                    assert_eq!(messages.len(), entry.outbox.len());
                    for (slot, message) in entry.outbox.iter().zip(messages) {
                        self.send(slot.message, message, delivered);
                    }
                    if is_verify {
                        self.accepted[call.role] = "PASS";
                    }
                }
                Err(Error::Rejected { entry: at, .. }) => {
                    assert_eq!(at, entry.symbol);
                    assert!(state.is_stopped());
                    if is_verify {
                        self.accepted[call.role] = "FAIL";
                    }
                }
                Err(error) => panic!("{error}"),
            }
            self.states[call.role] = state;
        }
    }

    fn send(&mut self, id: usize, message: milkybar_role::Message, delivered: &[Delivery]) {
        let sent = &self.bundle.messages[id];
        assert_eq!(
            [&message.from, &message.to, &message.name],
            [&sent.from, &sent.to, &sent.var]
        );
        self.arrived[id] = match &sent.channel {
            Channel::Known => {
                assert_eq!(message.step, None);
                Some(message.bytes.clone())
            }
            Channel::Wire { step, wire, .. } => {
                assert_eq!(message.step.as_ref(), Some(step));
                match &delivered[*wire] {
                    Delivery::Bytes(bytes) => Some(bytes.clone()),
                    Delivery::Dropped => None,
                    Delivery::NotSent => panic!("only the role outside sent {message}"),
                }
            }
        };
        self.sent[id] = Some(message.bytes);
    }

    fn transcript(&self) -> String {
        let mut out = String::new();
        let ends = self.sent.iter().zip(&self.arrived);
        for (message, ends) in self.bundle.messages.iter().zip(ends) {
            let Channel::Wire { step, .. } = &message.channel else {
                continue;
            };
            let value = match ends {
                (None, _) => "NOT SENT".to_string(),
                (Some(_), None) => "DROPPED".to_string(),
                (Some(sent), Some(arrived)) if sent == arrived => hex(sent),
                (Some(sent), Some(arrived)) => {
                    format!("{}  (TAMPERED, sent {})", hex(arrived), hex(sent))
                }
            };
            let (from, to, var) = (&message.from, &message.to, &message.var);
            writeln!(out, "  [{step}] {from} -> {to} send {var}: {value}").unwrap();
        }
        for (role, accepted) in self.bundle.roles.iter().zip(&self.accepted) {
            if (role.entries.iter()).any(|entry| entry.kind == EntryKind::Verify) {
                writeln!(out, "  verify {}: {accepted}", role.name).unwrap();
            }
        }
        out
    }
}

fn is_of_one_role(line: &&str) -> bool {
    !(line.starts_with("  verify: ") || line.starts_with("  verify line "))
}

/// The transcript of the same sessions, with every role run outside of the command line on the
/// messages that arrived there.
fn play_outside(dir: &Path, printed: &str, sessions: usize) -> String {
    let mut outside = Outside::new(dir);
    let mut random = seeded();
    let calls = outside.bundle.calls.clone();
    let is_setup = |call: &&milkybar_proto::Call| {
        let entry = &outside.bundle.roles[call.role].entries[call.entry];
        matches!(entry.kind, EntryKind::Setup(_))
    };
    let (setup, steps) = calls.split_at(calls.iter().take_while(is_setup).count());
    outside.play(setup, &[], &mut random);
    let drawn = outside.drawn.len();
    let mut out = format!("protocol {}\n", outside.bundle.entry);
    for (id, delivered) in delivered(printed, sessions).iter().enumerate() {
        if sessions > 1 {
            writeln!(out, "session {} of {sessions}", id + 1).unwrap();
        }
        if id > 0 {
            outside.drawn.truncate(drawn);
            for state in &mut outside.states {
                state.next_session().unwrap();
            }
            for (message, sent) in outside.bundle.messages.iter().zip(&mut outside.sent) {
                if message.channel != Channel::Known {
                    *sent = None;
                }
            }
            for (message, arrived) in outside.bundle.messages.iter().zip(&mut outside.arrived) {
                if message.channel != Channel::Known {
                    *arrived = None;
                }
            }
            outside.blocked.fill(false);
            outside.accepted.fill("NOT RUN");
        }
        outside.play(steps, delivered, &mut random);
        out.push_str(&outside.transcript());
    }
    out
}

#[derive(Default)]
struct Seen {
    roots: BTreeSet<String>,
    rejected: usize,
    dropped: usize,
    accepted: usize,
}

fn compare(dir: &Path, root: &str, fault: &[&str], seen: &mut Seen) {
    let (mut printed, mut errors) = run_build(dir, SESSIONS, fault);
    let mut sessions = SESSIONS;
    if printed.is_empty() && errors.contains("M0502") {
        sessions = 1;
        (printed, errors) = run_build(dir, sessions, fault);
    }
    if printed.is_empty() && errors.contains("cannot be tampered with") {
        return;
    }
    assert!(!printed.is_empty(), "{root} {fault:?}: {errors}");
    let expected: String = (printed
        .lines()
        .skip_while(|line| !line.starts_with("protocol ")))
    .filter(is_of_one_role)
    .flat_map(|line| [line, "\n"])
    .collect();
    assert_eq!(
        play_outside(dir, &printed, sessions),
        expected,
        "{root} {fault:?}"
    );
    seen.roots.insert(root.to_string());
    seen.rejected += usize::from(errors.contains(" rejected: "));
    seen.dropped += usize::from(errors.contains("was never delivered"));
    seen.accepted += usize::from(!errors.contains("error"));
}

#[test]
fn every_role_outside_sends_the_bytes_of_the_command_line() {
    let ws = Workspace::new("transcripts");
    let mut seen = Seen::default();
    for group in ["unified", "primitives", "state", "bytes", "groups"] {
        for file in protocol_files(&repo_root().join("examples").join(group)) {
            let root = format!("{group}/{file}");
            let source = repo_root().join("examples").join(&root);
            let is_protocol = std::fs::read_to_string(&source).unwrap();
            if !is_protocol
                .lines()
                .any(|line| line.starts_with("protocol "))
            {
                continue;
            }
            let Ok(dir) = ws.try_build(&source, &root.replace('/', "-")) else {
                continue;
            };
            let bundle = build::open(&dir).unwrap();
            if bundle.machine.is_some() {
                continue;
            }
            compare(&dir, &root, &[], &mut seen);
            let names: BTreeSet<_> = (bundle.messages.iter())
                .filter(|message| message.channel != Channel::Known)
                .map(|message| message.var.as_str())
                .collect();
            for name in names {
                compare(&dir, &root, &["--tamper", name], &mut seen);
                compare(&dir, &root, &["--drop", name], &mut seen);
            }
        }
    }
    for root in [
        "unified/thermometer.mb",
        "unified/quota.mb",
        "unified/pairing.mb",
        "unified/schnorr.mb",
        "unified/safe.mb",
        "primitives/psk_channel.mb",
        "primitives/signed_kem.mb",
        "state/ratchet.mb",
        "bytes/halves.mb",
        "groups/schnorr_secp256k1.mb",
    ] {
        assert!(seen.roots.contains(root), "{root}: {:?}", seen.roots);
    }
    assert!(seen.roots.len() >= 35, "{:?}", seen.roots);
    assert!(seen.accepted >= 30, "{}", seen.accepted);
    assert!(seen.rejected >= 30, "{}", seen.rejected);
    assert!(seen.dropped >= 30, "{}", seen.dropped);
}

#[test]
fn a_nonce_of_the_setup_serves_one_session() {
    let ws = Workspace::new("nonce");
    let program = "protocol Shared {
        group G = Ristretto255;
        role P { secret x = random(Scalar); nonce k = random(Scalar); }
        role V {}
        step s {
            V { let c = random(Scalar); }
            V -> P: c;
            P { let s = k + c * x; }
            P -> V: s;
        }
    }";
    let dir = ws.build_text("shared", program);
    let mut seen = Seen::default();
    compare(&dir, "shared", &[], &mut seen);
    let mut state = Build::open(&dir).unwrap().role("P").unwrap().start();
    while state.next_entry().is_some_and(|entry| entry.step.is_none()) {
        let step = state.run(&[], |buffer| {
            buffer.fill(1);
            Ok(())
        });
        (step.unwrap().commit(|_| Ok::<_, Error>(()))).unwrap();
    }
    let before = state.to_bytes();
    let refused = state.next_session().unwrap_err();
    let expected = Error::SharedNonce {
        role: "P".into(),
        nonce: "k".into(),
    };
    assert_eq!(refused, expected);
    assert_eq!(state.to_bytes(), before);
}
