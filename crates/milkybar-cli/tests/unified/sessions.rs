use std::collections::BTreeMap;

use milkybar_core::drbg::Sha256CtrDrbg;
use milkybar_core::group::{Fq, GroupId};
use milkybar_core::runtime::{self, Replay};
use milkybar_core::term::Value;
use milkybar_host::{HonestNetwork, Host, RngDraws, wire_bytes};
use milkybar_vm::Profile;
use rand_core::RngCore;

use super::common::text;
use super::replay::Root;
use super::{Workspace, example, statuses};

const QUOTA: &str = "protocol Quota
session 1 of 3
  [request] Desk -> Client send granted: 01
  verify Client: PASS
session 2 of 3
  [request] Desk -> Client send granted: 01
  verify Client: PASS
session 3 of 3
  [request] Desk -> Client send granted: 00
  verify Client: FAIL
";

const SECOND_NUMBER_IS_STORED_AND_REFUSED: &str = r#"protocol Seq {
  group G = Ristretto255;
  role Client { secret x = random(Scalar); public X = x * G; state public seq: Counter = 0; }
  role Server { knows Client.X; state public last: Counter = 0; }
  step send {
    Client {
      set seq = seq + 1;
      nonce r = random(Scalar);
      let R = r * G;
      let s = r + hash_scalar("seq", X, R, seq) * x;
    }
    Client -> Server: seq;
    Client -> Server: R;
    Client -> Server: s;
    Server {
      assert s * G == R + hash_scalar("seq", X, R, seq) * X;
      let before = last;
      set last = seq;
      assert seq != 2;
    }
  }
  verify Server { assert last == seq; }
}
"#;

const SEED: [u8; 32] = [0x5a; 32];

fn seed() -> String {
    format!("--seed 0x{}", "5a".repeat(32))
}

fn sessions(stdout: &str, count: usize) -> Vec<String> {
    let mut parts = Vec::new();
    let mut rest = stdout;
    for number in 1..=count {
        let heading = format!("session {number} of {count}\n");
        let (before, after) = rest.split_once(&heading).expect("a heading");
        parts.push(before.to_string());
        rest = after;
    }
    parts.push(rest.to_string());
    let first = parts.remove(0);
    assert!(first.lines().last().unwrap().starts_with("protocol "));
    parts
}

fn shown<'a>(session: &'a str, name: &str) -> &'a str {
    let lines = session.lines().filter_map(|line| line.split_once(name));
    let mut values = lines.map(|(_, value)| value);
    values
        .next()
        .unwrap_or_else(|| panic!("no {name} in {session}"))
}

#[test]
fn c17_a_run_of_three_sessions_refuses_the_third_request() {
    let ws = Workspace::new("sessions-quota");
    ws.write("quota.mb", &example("quota.mb"));
    ws.passes("build quota.mb --out o");
    for root in ["quota.mb", "o/Quota"] {
        let out = ws.run(&format!("run {root} --sessions 3"));
        assert_eq!(out.status.code(), Some(1), "{}", text(&out));
        let stdout = String::from_utf8(out.stdout).unwrap();
        let (_, played) = stdout.split_at(stdout.find("protocol").unwrap());
        assert_eq!(played, QUOTA, "{root}");
        let stderr = String::from_utf8(out.stderr).unwrap();
        let error = "error[V0002]: session 3: `Client_verify` rejected: the assertion is false\n";
        assert!(stderr.starts_with(error), "{stderr}");
        assert_eq!(stderr.matches("error[").count(), 1, "{stderr}");

        ws.passes(&format!("run {root} --sessions 2"));
        ws.passes(&format!("run {root}"));
    }
}

#[test]
fn c20_a_rejected_entry_keeps_the_last_committed_state() {
    let ws = Workspace::new("sessions-tickets");
    ws.write(
        "tickets.mb",
        "protocol Tickets {
           role Desk {
             state public counter: u64 = 0;
             fn increment() -> u64 effects(state) { counter = counter + 1; return counter; }
           }
           role Client {}
           step issue {
             Desk { let ticket = increment(); assert ticket <= 2; }
             Desk -> Client: ticket;
           }
           verify Client { assert ticket > 0; }
         }",
    );
    ws.passes("build tickets.mb --out o");
    let failures = [
        "error[V0002]: session 3: `Desk_step_issue_0` rejected: the assertion is false",
        "error[V0003]: session 3: role `Client` is blocked: `ticket` was never delivered",
        "error[V0002]: session 4: `Desk_step_issue_0` rejected: the assertion is false",
        "error[V0003]: session 4: role `Client` is blocked: `ticket` was never delivered",
    ];
    for (root, option) in [("tickets.mb", " --trace"), ("o/Tickets", "")] {
        let out = ws.run(&format!("run {root} --sessions 4{option}"));
        assert_eq!(out.status.code(), Some(1), "{}", text(&out));
        let ran = sessions(&String::from_utf8(out.stdout).unwrap(), 4);
        let tickets = [0, 1, 2, 3].map(|s| shown(&ran[s], "send ticket: "));
        let [one, two] = ["0000000000000001", "0000000000000002"];
        assert_eq!(tickets, [one, two, "NOT SENT", "NOT SENT"], "{root}");
        let checks = [0, 1, 2, 3].map(|s| shown(&ran[s], "verify Client: "));
        assert_eq!(checks, ["PASS", "PASS", "NOT RUN", "NOT RUN"], "{root}");
        if !option.is_empty() {
            let counters = [0, 1, 2, 3].map(|s| shown(&ran[s], "counter = "));
            assert_eq!(counters, [one, two, two, two]);
        }
        let stderr = String::from_utf8(out.stderr).unwrap();
        let errors: Vec<_> = stderr.lines().filter(|l| l.starts_with("error")).collect();
        assert_eq!(errors, failures, "{root}");
    }
}

#[test]
fn a_role_that_rejects_in_the_setup_has_stopped_in_every_session() {
    let ws = Workspace::new("sessions-setup");
    ws.write(
        "setup.mb",
        "fn two(x: u8) -> u8 { assert x == 2; return x; }
         protocol Setup {
           role A { let start = two(1); }
           role B { state public count: u8 = 0; }
           step s { B { set count = count + 1; } B -> A: count; }
         }",
    );
    ws.passes("build setup.mb --out o");
    for root in ["setup.mb", "o/Setup"] {
        let out = ws.run(&format!("run {root} --sessions 2"));
        assert_eq!(out.status.code(), Some(1), "{}", text(&out));
        let ran = sessions(&String::from_utf8(out.stdout).unwrap(), 2);
        let counts = [0, 1].map(|s| shown(&ran[s], "send count: "));
        assert_eq!(counts, ["01", "02"], "{root}");
        let stderr = String::from_utf8(out.stderr).unwrap();
        let errors: Vec<_> = stderr.lines().filter(|l| l.starts_with("error")).collect();
        let why = "`A_setup` rejected: the assertion in `two` is false";
        let stopped = [1, 2].map(|s| format!("error[V0002]: session {s}: {why}"));
        assert_eq!(errors, stopped, "{root}");
    }
}

#[test]
fn one_seed_gives_the_same_sessions_from_source_and_from_a_build() {
    let ws = Workspace::new("sessions-seed");
    ws.write(
        "mixed.mb",
        "protocol Mixed {
           group G = Ristretto255;
           role A {
             public wide = random(u128);
             state public total: Point = G;
             let pad = 7u16;
             state public flags: [bool; 3] = [false, false, true];
             state public rounds: u16 = 0;
           }
           role B { state public seen: Point = G; }
           step add {
             A {
               public step = random(Scalar);
               set total = total + step * G;
               set flags = [flags[1], flags[2], !flags[0]];
               set rounds = rounds + pad;
             }
             A -> B: wide; A -> B: total; A -> B: flags; A -> B: rounds;
             B { let last = seen; set seen = total; }
             B -> A: last;
           }
         }",
    );
    ws.passes("build mixed.mb --out o");
    let run = |command: &str| {
        let out = ws.run(&format!("run {command} {}", seed()));
        assert_eq!(out.status.code(), Some(0), "{command}: {}", text(&out));
        let read = |bytes| String::from_utf8(bytes).unwrap();
        (read(out.stdout), read(out.stderr))
    };
    let single = run("mixed.mb");
    assert_eq!(run("mixed.mb --sessions 1"), single);
    assert_eq!(run("o/Mixed --sessions 1"), single);
    let four = run("mixed.mb --sessions 4");
    assert_eq!(run("o/Mixed --sessions 4"), four);
    assert_eq!(four.1, single.1, "the seed is printed once");

    let ran = sessions(&four.0, 4);
    assert_eq!(format!("protocol Mixed\n{}", ran[0]), single.0);
    let sent = |name: &str| ran.iter().map(|s| shown(s, name)).collect::<Vec<_>>();
    assert_eq!(sent("send rounds: "), ["0007", "000e", "0015", "001c"]);
    let flags = ["000101", "010101", "010100", "010000"];
    assert_eq!(sent("send flags: "), flags);
    let (totals, last) = (sent("send total: "), sent("send last: "));
    assert_eq!(last[1..], totals[..3], "each session starts from the last");
    assert!((1..4).all(|s| !totals[..s].contains(&totals[s])));
    let wide = sent("send wide: ");
    assert!(wide.iter().all(|w| *w == wide[0]), "the setup draws once");
}

#[test]
fn the_sessions_of_a_run_are_those_of_the_host_and_of_the_reference_runtime() {
    const COUNT: usize = 5;
    let ws = Workspace::new("sessions-host");
    ws.write("seq.mb", SECOND_NUMBER_IS_STORED_AND_REFUSED);
    ws.passes("build seq.mb --out o");
    let run = |command: &str| {
        let out = ws.run(&format!("run {command} --sessions {COUNT} {}", seed()));
        assert_eq!(out.status.code(), Some(1), "{command}: {}", text(&out));
        sessions(&String::from_utf8(out.stdout).unwrap(), COUNT)
    };
    let traced = run("seq.mb --trace");
    let built = run("o/Seq");

    let root = Root::read(SECOND_NUMBER_IS_STORED_AND_REFUSED).unwrap();
    let profile = Profile::default_profile();
    let (g, artifacts) = root.lower(&profile).unwrap();
    let mut host = Host::new(&g, &artifacts, profile);
    host.sessions = COUNT;
    let mut rng = Sha256CtrDrbg::new(SEED);
    let hosted = host.run(&mut RngDraws(&mut rng), &mut HonestNetwork);
    let hosted = hosted.unwrap_or_else(|unknown| panic!("{unknown}"));

    let mut rng = Sha256CtrDrbg::new(SEED);
    let labels = ["Client.x".to_string()].into_iter();
    let labels = labels.chain((0..COUNT).map(|s| format!("Client.r#{s}")));
    let draws = labels.map(|label| {
        let mut wide = [0; 64];
        rng.fill_bytes(&mut wide);
        let scalar = Fq::from_wide(GroupId::Ristretto255, &wide);
        (label, Value::Scalar(scalar))
    });
    let plan = Replay {
        sessions: COUNT,
        draws: draws.collect(),
        deliveries: BTreeMap::new(),
    };
    let reference = runtime::replay(root.protocol(), &plan).unwrap();

    let hex = |bytes: &[u8]| bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
    let field = |session: usize, role: &str, name: &str| {
        let role = g.roles.iter().position(|r| r.name == role).unwrap();
        let var = g.roles[role].state.iter().find(|v| v.name == name).unwrap();
        let state = hosted.sessions[session].states[role].as_ref().unwrap();
        hex(&state[var.offset..var.offset + g.backend.state_len(var.ty)])
    };
    let wires = ["seq", "R", "s"];
    for session in 0..COUNT {
        for (wire, name) in wires.into_iter().enumerate() {
            let sent = shown(&traced[session], &format!("send {name}: "));
            assert_eq!(shown(&built[session], &format!("send {name}: ")), sent);
            let message = g.messages.iter().position(|m| {
                m.var == name && matches!(m.channel, milkybar_proto::Channel::Wire { .. })
            });
            let hosted = hosted.sessions[session].sent[message.unwrap()].as_deref();
            assert_eq!(hex(hosted.unwrap()), sent, "session {session}, {name}");
            let expected = &reference.wire[session * wires.len() + wire].sent;
            assert_eq!(hex(&wire_bytes(expected).unwrap()), sent);
        }
        let accepts = shown(&built[session], "verify Server: ") == "PASS";
        assert_eq!(accepts, session != 1);
        assert_eq!(reference.accepted[session].contains("Server"), accepts);
        assert_eq!(hosted.sessions[session].accepted[1], accepts);
        for (role, name) in [("Client", "seq"), ("Server", "last")] {
            let block = traced[session].split_once(&format!("role {role}:\n"));
            let kept = shown(block.unwrap().1, &format!("    {name} = "));
            assert_eq!(field(session, role, name), kept, "session {session}");
        }
    }
    let last: Vec<_> = (0..COUNT).map(|s| field(s, "Server", "last")).collect();
    assert_eq!(last, [1, 1, 3, 4, 5].map(|n| format!("{n:016x}")));
    let before = |s: usize| &reference.sessions[s]["Server"]["before"];
    let before: Vec<_> = (0..COUNT).map(|s| before(s).clone()).collect();
    assert_eq!(before, [0, 1, 1, 3, 4].map(Value::Counter));
}

const SHARED_NONCE: &str = "protocol Shared {
  group G = Ristretto255;
  role P { secret x = random(Scalar); nonce k = random(Scalar); }
  role V {}
  step s {
    V { let c = random(Scalar); }
    V -> P: c;
    P { let s = k + c * x; }
    P -> V: s;
  }
}
";

fn with_threat(protocol: &str, settings: &str) -> String {
    let steps = protocol.strip_suffix("}\n").unwrap();
    format!("{steps}  threat {{ {settings} }}\n}}\n")
}

#[test]
fn a_nonce_of_a_role_masks_no_value_in_several_sessions() {
    let ws = Workspace::new("sessions-nonce");
    let reused = |count: usize| {
        format!(
            "error[M0502]: nonce `k` is declared at role level, so all {count} sessions of `P` "
        )
    };
    let single = with_threat(SHARED_NONCE, "sessions P = 1, V = 2;");
    for (name, source) in [("plain", SHARED_NONCE), ("counted", &single)] {
        let file = format!("{name}.mb");
        ws.write(&file, source);
        ws.passes(&format!("build {file} --out {name}"));
        let build = format!("{name}/Shared");
        for root in [&file, &build] {
            ws.passes(&format!("run {root}"));
            ws.passes(&format!("run {root} --sessions 1"));
            for count in [2, 5] {
                let out = ws.run(&format!("run {root} --sessions {count}"));
                let printed = text(&out);
                assert_eq!(out.status.code(), Some(1), "{printed}");
                assert!(printed.contains(&reused(count)), "{printed}");
                assert!(!printed.contains("session 1 of"), "{printed}");
            }
        }
        let stages = ws.stream(&format!("run {file} --sessions 2"));
        let found = stages.sites();
        assert_eq!(found.last(), Some(&("secrecy", "M0502", 9, 13)));
    }

    let nonce = " nonce k = random(Scalar);";
    let fresh = SHARED_NONCE.replace(nonce, "");
    let fresh = fresh.replace("P { let s", &format!("P {{{nonce} let s"));
    ws.write("fresh.mb", &fresh);
    ws.passes("build fresh.mb --out fresh");
    for root in ["fresh.mb", "fresh/Shared"] {
        ws.passes(&format!("run {root} --sessions 3"));
    }
}

#[test]
fn a_build_runs_with_a_nonce_of_a_role_that_was_checked_for_several_sessions() {
    let ws = Workspace::new("sessions-checked-nonce");
    let commits = SHARED_NONCE.replace("k + c * x", "hash_scalar(\"t\", c, x, k)");
    ws.write("commits.mb", &commits);
    ws.write("checked.mb", &with_threat(&commits, "sessions P = 2;"));
    for name in ["commits", "checked"] {
        ws.passes(&format!("build {name}.mb --out {name}"));
        ws.passes(&format!("run {name}.mb --sessions 2"));
    }
    let stderr = ws.fails("run commits/Shared --sessions 2", 1);
    assert!(stderr.contains("it may mask `s`"), "{stderr}");
    assert!(stderr.contains("`sessions P = 2`"), "{stderr}");
    ws.passes("run checked/Shared --sessions 3");
}

#[test]
fn a_nonce_of_a_named_field_is_refused_alike() {
    let ws = Workspace::new("sessions-field-nonce");
    ws.write(
        "field.mb",
        "field F = 97u256;
         protocol Field {
           role P { secret x = random(F); nonce k = random(F); }
           role V {}
           step s { P { let s = k + x; } P -> V: s; }
         }",
    );
    ws.passes("build field.mb --out o");
    for root in ["field.mb", "o/Field"] {
        ws.passes(&format!("run {root}"));
        let stderr = ws.fails(&format!("run {root} --sessions 2"), 1);
        assert!(stderr.starts_with("error[M0502]: "), "{stderr}");
    }
}

#[test]
fn a_fault_acts_on_every_session() {
    let ws = Workspace::new("sessions-faults");
    ws.write("quota.mb", &example("quota.mb"));
    ws.passes("build quota.mb --out o");
    for root in ["quota.mb", "o/Quota"] {
        let run = |fault: &str| {
            let out = ws.run(&format!("run {root} --sessions 3 {fault} granted"));
            assert_eq!(out.status.code(), Some(1), "{}", text(&out));
            let stderr = String::from_utf8(out.stderr).unwrap();
            let errors = stderr.lines().filter(|l| l.starts_with("error"));
            let errors: Vec<_> = errors.map(str::to_string).collect();
            (
                sessions(&String::from_utf8(out.stdout).unwrap(), 3),
                errors.join("\n"),
            )
        };
        let (ran, errors) = run("--tamper");
        let delivered = [0, 1, 2].map(|s| shown(&ran[s], "send granted: "));
        let [no, yes] = ["00  (TAMPERED, sent 01)", "01  (TAMPERED, sent 00)"];
        assert_eq!(delivered, [no, no, yes], "{root}");
        let rejected =
            |s| format!("error[V0002]: session {s}: `Client_verify` rejected: the assertion is");
        assert_eq!(errors, [1, 2].map(|s| rejected(s) + " false").join("\n"));

        let (ran, errors) = run("--drop");
        assert!(ran.iter().all(|s| shown(s, "granted: ") == "DROPPED"));
        let blocked = |s| {
            format!(
                "error[V0003]: session {s}: role `Client` is blocked: `granted` was never delivered"
            )
        };
        assert_eq!(errors, [1, 2, 3].map(blocked).join("\n"));
    }
    let stderr = ws.fails("run quota.mb --sessions 3 --drop nothing", 1);
    assert!(stderr.contains("no step sends a message `nothing`"));
    assert!(!stderr.contains("session "), "{stderr}");
}

#[test]
fn a_trace_lists_the_gas_of_each_session_and_the_setup_in_the_first() {
    let ws = Workspace::new("sessions-gas");
    ws.write(
        "alone.mb",
        "protocol Alone {
           role A { state public n: u8 = 0; }
           step s { A { set n = n + 1; } }
         }",
    );
    let out = ws.run("run alone.mb --sessions 2 --trace");
    assert_eq!(out.status.code(), Some(0), "{}", text(&out));
    let stderr = String::from_utf8(out.stderr).unwrap();
    let words = |line: &str| {
        let is_gas = |word: &&str| word.bytes().all(|b| b.is_ascii_digit());
        let named = line.split_whitespace().filter(|word| !is_gas(word));
        named.map(str::to_string).collect::<Vec<_>>().join(" ")
    };
    let lines: Vec<_> = stderr.lines().collect();
    let shown: Vec<_> = lines.iter().map(|line| words(line)).collect();
    let step = "gas A_step_s_0";
    let first = ["session gas:", "gas A_setup", step, "gas total"];
    let second = ["session gas:", step, "gas total"];
    assert_eq!(shown, [&first[..], &second].concat(), "{stderr}");
    assert_eq!((lines[0], lines[4]), ("session 1 gas:", "session 2 gas:"));
    assert_eq!(
        lines[5].replace("A_step_s_0", "total"),
        lines[6],
        "{stderr}"
    );
}

#[test]
fn a_trap_or_a_lack_of_gas_ends_the_run_in_its_session() {
    let ws = Workspace::new("sessions-stops");
    ws.write(
        "stops.mb",
        "protocol Stops {
           role A { state public n: u64 = 0; }
           role B {}
           step s {
             A { set n = n + 1; let left = 100 / (3 - n); }
             A -> B: left;
           }
         }",
    );
    ws.write(
        "spends.mb",
        "protocol Spends {
           role A { state public n: u64 = 0; }
           role B {}
           step s {
             A {
               set n = n + 1;
               let mut sum = 0u64;
               if n == 3 { for i in 0..1000 { sum = sum + i; } }
             }
             A -> B: sum;
           }
         }",
    );
    ws.passes("build stops.mb --out o");
    let gas = "--profile researcher --gas 20000";
    ws.passes(&format!("build spends.mb --out o {gas}"));
    let spends = format!("spends.mb {gas}");
    let trapped = "session 3: `A_step_s_0` trapped: DivisionByZero";
    let exhausted = "session 3: `A_step_s_0` ran out of gas";
    for (run, name, code, why) in [
        ("stops.mb", "Stops", 1, trapped),
        ("o/Stops", "Stops", 1, trapped),
        (spends.as_str(), "Spends", 3, exhausted),
        ("o/Spends", "Spends", 3, exhausted),
    ] {
        let out = ws.run(&format!("run {run} --sessions 5"));
        assert_eq!(out.status.code(), Some(code), "{run}: {}", text(&out));
        let stdout = String::from_utf8(out.stdout).unwrap();
        assert!(stdout.starts_with(&format!("protocol {name}\nsession 1 of 5\n  [s] A")));
        assert!(stdout.ends_with("\nsession 3 of 5\n"), "{stdout}");
        assert_eq!(stdout.matches(" send ").count(), 2, "{stdout}");
        let stderr = String::from_utf8(out.stderr).unwrap();
        assert!(
            stderr.starts_with(&format!("error[V0001]: {why}")),
            "{stderr}"
        );
        assert_eq!(stderr.matches("error[").count(), 1, "{stderr}");
        ws.passes(&format!("run {run} --sessions 2"));
    }

    let sent = "A -> B: sum;";
    ws.change(
        "spends.mb",
        sent,
        &format!("{sent} B {{ assert sum > 0; }}"),
    );
    let stderr = ws.fails(&format!("run {spends} --sessions 5"), 1);
    let errors: Vec<_> = stderr.lines().filter(|l| l.starts_with("error")).collect();
    assert_eq!(errors.len(), 3, "{stderr}");
    assert!(errors[1].starts_with("error[V0002]: session 2: "));
    assert!(errors[2].starts_with(&format!("error[V0001]: {exhausted}")));
}

#[test]
fn a_stream_names_the_session_of_a_failure_and_adds_no_record() {
    let ws = Workspace::new("sessions-json");
    ws.write("quota.mb", &example("quota.mb"));
    ws.passes("build quota.mb --out o");
    for root in ["quota.mb", "o/Quota"] {
        let single = ws.stream(&format!("run {root}"));
        let several = ws.stream(&format!("run {root} --sessions 4"));
        let names = |stages: &[(String, String)]| -> Vec<String> {
            stages.iter().map(|(name, _)| name.clone()).collect()
        };
        assert_eq!(names(&several.stages), names(&single.stages));
        let statuses = statuses(&several);
        let (execute, before) = statuses.split_last().unwrap();
        assert_eq!(*execute, "failed");
        assert!(before.iter().all(|status| *status == "passed"));
        assert_eq!(
            several.sites(),
            [("execute", "V0002", 26, 21), ("execute", "V0002", 26, 21)]
        );
        for (failure, session) in several.diagnostics.iter().zip([3, 4]) {
            let named = format!("session {session}: `Client_verify` rejected");
            assert!(failure.message.starts_with(&named), "{failure:?}");
        }
    }
}

#[test]
fn a_project_target_runs_as_many_sessions_and_the_bound_is_reached() {
    let ws = Workspace::new("sessions-project");
    ws.write(
        "count.mb",
        "protocol Count {
           role A { state public n: Counter = 0; }
           role B { state public last: Counter = 0; }
           step s { A { set n = n + 1; } A -> B: n; B { assert n > last; set last = n; } }
         }",
    );
    ws.write(
        "milkybar.json",
        r#"{ "format": "milkybar-project-1", "language": "milkybar-0.1",
             "targets": [{ "name": "count", "root": "count.mb" }] }"#,
    );
    let stdout = ws.passes("run --project milkybar.json count --sessions 1000");
    let ran = sessions(&stdout, 1000);
    let last = format!("{:016x}", 1000);
    assert_eq!(shown(&ran[999], "send n: "), last);
}
