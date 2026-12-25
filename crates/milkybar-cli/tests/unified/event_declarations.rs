use std::collections::BTreeMap;
use std::fs;

use milkybar_host::json::Json;

use super::builds::alter;
use super::common::text;
use super::events::{list, timeout};
use super::{Workspace, ZERO_SEED, notice};

const BEACON: &str = r#"protocol Beacon {
    sig S = ed25519;

    role Station {
        secret sk = random(S.Sk);
        public vk = declassify(S.pk(sk), "public key");
        state public beats: Counter = 0;

        on timeout {
            let count = beats + 1;
            set beats = count;
            send declassify(S.sign(sk, "beat", be_bytes(count)), "signature") to Log;
        }
    }

    role Log {
        knows Station.vk as vk: S.Pk;
        state public beats: Counter = 0;

        on receive(s: S.Sig) from Station {
            let count = beats + 1;
            assert S.verify(vk, "beat", be_bytes(count), s);
            set beats = count;
        }
    }

    verify Log { assert beats > 0; }

    threat {
        sessions Station = 2, Log = 2;
        network active;
        corrupt Log;
        leak Station.vk;
        interleave;
        rom programmable;
    }

    goal secrecy Station.sk;
    goal secrecy Station.sk forward;
    goal agreement Log accepts with Station on { beats, vk };
    goal agreement Log accepts with Station on { beats } non_injective;
    goal soundness Log accepts => knows Station.sk;
    goal zero_knowledge Station.sk;
}
"#;

const GOALS: [&str; 6] = [
    "secrecy Station.sk",
    "secrecy Station.sk forward",
    "agreement Log accepts with Station on {beats, vk}",
    "agreement Log accepts with Station on {beats} non_injective",
    "soundness Log accepts => knows Station.sk",
    "zero_knowledge Station.sk",
];

const NO_SOURCE: &str = "`milkybar scan` needs the source `p.mb`, which a build does not hold";

const FORMAT_1: &str = "milkybar-event-manifest-1";
const FORMAT_2: &str = "milkybar-event-manifest-2";

fn delivery(to: &str, from: &str, ty: &str, payload: &str) -> String {
    format!(
        r#"{{ "tick": 1, "to": "{to}", "on": "receive", "from": "{from}", "type": "{ty}", "payload": "{payload}" }}"#
    )
}

#[derive(Debug, PartialEq, Eq)]
struct Session {
    transcript: Vec<String>,
    records: Vec<String>,
    unchecked_goals: Vec<String>,
}

fn session(ws: &Workspace, root: &str, flags: &str) -> Session {
    let command = format!("run {root} --events list.json --seed {ZERO_SEED}{flags}");
    let lines = |command: &str, is_kept: fn(&str) -> bool| {
        let shown = String::from_utf8(ws.run(command).stdout).unwrap();
        let kept = shown.lines().filter(|line| is_kept(line));
        kept.map(str::to_string).collect::<Vec<_>>()
    };
    Session {
        transcript: lines(&command, |line| !line.starts_with("note: ")),
        records: lines(&format!("{command} --json"), |line| {
            line.contains(r#""stage":"execute""#)
        }),
        unchecked_goals: ws.stream(&command).unchecked_goals,
    }
}

fn manifest(ws: &Workspace, protocol: &str) -> Json {
    let build = ws.selected(&format!("o/{protocol}"));
    let text = fs::read_to_string(build.join(format!("{protocol}.manifest.json"))).unwrap();
    Json::parse(&text).unwrap()
}

#[test]
fn o9_a_build_with_handlers_records_its_declarations_and_runs_like_its_source() {
    let ws = Workspace::new("events-declared");
    ws.write("p.mb", BEACON);
    ws.passes("build p.mb --out o");
    let recorded = manifest(&ws, "Beacon");
    for (key, expected) in [
        ("format", format!("{FORMAT_2:?}")),
        (
            "primitives",
            r#"[{"name": "S", "kind": "sig", "scheme": "ed25519", "module": "std/mbs_ed25519.mb"}]"#
                .into(),
        ),
        (
            "threat",
            r#"{
                "sessions": [
                    {"role": "Station", "sessions": 2},
                    {"role": "Log", "sessions": 2}
                ],
                "network": "active",
                "passive": false,
                "corrupt": ["Log"],
                "leaks": [{"owner": "Station", "var": "vk", "after_step": null}],
                "interleave": true,
                "rom_programmable": true
            }"#
            .into(),
        ),
    ] {
        let expected = Json::parse(&expected).unwrap();
        assert_eq!(*recorded.get(key).unwrap(), expected, "{key}");
    }
    let goals = recorded.get("goals").unwrap().arr().unwrap();
    assert_eq!(goals.len(), GOALS.len());
    let agreement = r#"{"kind": "agreement", "roles": ["Log", "Station"], "vars": ["beats", "vk"],
        "injective": true, "forward": false, "line": 40}"#;
    assert_eq!(goals[2], Json::parse(agreement).unwrap());

    let forged = "00".repeat(64);
    for (events, flags, outcome) in [
        (
            vec![timeout(1, "Station"), timeout(2, "Station")],
            " --policy fifo-v1",
            "run: complete, accepting",
        ),
        (
            vec![timeout(1, "Station")],
            "",
            "run: complete, not accepting",
        ),
        (
            vec![delivery("Log", "Station", "S.Sig", &forged)],
            "",
            "run: stopped",
        ),
        (
            vec![delivery("Log", "Station", "S.Sig", "00")],
            "",
            "run: stopped",
        ),
        (
            vec![delivery("Log", "Station", "S.Pk", &forged)],
            "",
            "run: stopped",
        ),
        (
            vec![timeout(1, "Station"), timeout(1, "Station")],
            " --policy fifo-v1 --event-limit 2",
            "run: incomplete",
        ),
    ] {
        ws.write("list.json", &list(&events));
        let source = session(&ws, "p.mb", flags);
        let ended = source.transcript.last().unwrap();
        assert!(ended.ends_with(outcome), "{source:?}");
        assert!(!source.records.is_empty(), "{source:?}");
        assert_eq!(source.unchecked_goals, GOALS);
        assert_eq!(session(&ws, "o/Beacon", flags), source);
    }

    fs::remove_file(ws.0.join("p.mb")).unwrap();
    let shown = ws.run("run o/Beacon --events list.json");
    let expected = notice(&GOALS, NO_SOURCE);
    let shown = String::from_utf8(shown.stdout).unwrap();
    assert!(shown.starts_with(&expected), "{shown}");
}

#[test]
fn o9_only_a_declaration_changes_the_version_of_an_event_manifest() {
    let ws = Workspace::new("events-version");
    let plain = "protocol P { role A { public n: u8 = 1; on timeout {} } role B {} }";
    let with = |before: &str, after: &str| {
        plain
            .replace("protocol P {", &format!("protocol P {{ {before}"))
            .replace("role B {} }", &format!("role B {{}} {after} }}"))
    };
    let declarations = ["primitives", "goals", "threat"];
    for (source, format) in [
        (plain.to_string(), FORMAT_1),
        (with("mac M = hmac_sha256;", ""), FORMAT_2),
        (with("", "threat {}"), FORMAT_2),
        (with("", "goal secrecy A.n;"), FORMAT_2),
    ] {
        let _ = fs::remove_dir_all(ws.0.join("o"));
        ws.write("p.mb", &source);
        ws.passes("build p.mb --out o");
        let recorded = manifest(&ws, "P");
        assert_eq!(recorded.get("format").unwrap().str(), Ok(format));
        for key in declarations {
            assert_eq!(recorded.get(key).is_ok(), format == FORMAT_2, "{key}");
        }
        ws.write("list.json", &list(&[timeout(1, "A")]));
        assert_eq!(session(&ws, "o/P", ""), session(&ws, "p.mb", ""));
    }
}

#[test]
fn o9_an_event_manifest_records_no_setting_that_the_threat_leaves_out() {
    let ws = Workspace::new("events-threat");
    ws.write("list.json", &list(&[timeout(1, "A")]));
    for (declared, network, passive, interleave, rom_programmable) in [
        ("", "null", false, false, false),
        ("network active;", r#""active""#, false, false, false),
        ("network passive;", r#""passive""#, true, false, false),
        ("interleave;", "null", false, true, false),
        ("rom programmable;", "null", false, false, true),
    ] {
        let _ = fs::remove_dir_all(ws.0.join("o"));
        ws.write(
            "p.mb",
            &format!(
                "protocol P {{ role A {{ on timeout {{}} }} role B {{}} threat {{ {declared} }} }}"
            ),
        );
        ws.passes("build p.mb --out o");
        let expected = format!(
            r#"{{
                "sessions": [], "network": {network}, "passive": {passive}, "corrupt": [], "leaks": [],
                "interleave": {interleave}, "rom_programmable": {rom_programmable}
            }}"#
        );
        let recorded = manifest(&ws, "P");
        let threat = recorded.get("threat").unwrap();
        assert_eq!(*threat, Json::parse(&expected).unwrap(), "{declared}");
        ws.passes("run o/P --events list.json");
    }
}

#[test]
fn o9_declarations_of_families_and_failed_decryptions_survive_a_build() {
    let ws = Workspace::new("events-declared-families");
    ws.write(
        "geo.v2.mb",
        "pub struct Point { a: u8 }\npub fn one() -> Point { return Point { a: 1 }; }\n",
    );
    ws.write(
        "p.mb",
        r#"import "geo.v2.mb" as geo;
struct Point { b: u8 }
role Voter<const N: usize>(index me, peer desk, peer group[N]) {
    public mark: u8 = 1 + (me as u8);
    knows group[*].mark as marks: [u8; N];
    state public outcome: u8 = 0;
    on timeout { send mark to desk; }
    on receive(x: u8) from desk { set outcome = x; }
}
protocol Vote {
    aead E = chacha20_poly1305;
    sig S = ed25519;
    role Member[3] = Voter<3>(desk = Desk, group = Member);
    role Desk {
        state public outcome: u8 = 0;
        state public place: [geo::Point; 2] = [geo::one(); 2];
        state public other: Point = Point { b: 1 };
        state public seen: [Option<S.Pk>; 2] = [Option::None; 2];
        secret key: E.Key = random(E.Key);
        on receive(x: u8) from Member[*] as who {
            set outcome = x;
            send x to Member[*];
        }
        on receive(x: Bytes<32>) from Post {
            let n = random(E.Nonce);
            let sealed = E.enc(key, declassify(n, "nonce"), "vote", x);
            let opened: Bytes<32> = E.dec(key, declassify(n, "nonce"), "note", sealed);
        }
    }
    role Post {}
    verify Member { assert outcome > 0; }
    threat { corrupt Member; leak Member.marks; network passive; }
    goal agreement Member accepts with Desk on { outcome };
    goal secrecy Desk.key;
}
"#,
    );
    ws.passes("build p.mb --out o");
    let recorded = manifest(&ws, "Vote");
    let lines = recorded.get("goals").unwrap().arr().unwrap().iter();
    let lines: Vec<_> = lines.map(|goal| goal.get("line").unwrap().num()).collect();
    assert_eq!(lines, [Ok(33), Ok(34)]);
    let goals = [
        "agreement Member accepts with Desk on {outcome}",
        "secrecy Desk.key",
    ];
    for (events, failure) in [
        (vec![timeout(1, "Member[2]")], None),
        (
            vec![delivery("Desk", "Post", "Bytes<32>", &"00".repeat(32))],
            Some(("execute", "V0002", 27, 37)),
        ),
    ] {
        ws.write("list.json", &list(&events));
        for root in ["p.mb", "o/Vote"] {
            let command = format!("run {root} --events list.json --policy fifo-v1");
            let stream = ws.stream(&command);
            assert_eq!(stream.sites(), failure.into_iter().collect::<Vec<_>>());
            assert_eq!(stream.unchecked_goals, goals);
        }
        let flags = " --policy fifo-v1";
        assert_eq!(session(&ws, "o/Vote", flags), session(&ws, "p.mb", flags));
    }
}

fn place<'a>(json: &'a mut Json, path: &str) -> &'a mut Json {
    path.split('/').fold(json, |json, part| match json {
        Json::Obj(fields) => fields.entry(part.into()).or_insert(Json::Null),
        Json::Arr(items) => &mut items[part.parse::<usize>().unwrap()],
        _ => panic!("no {path}"),
    })
}

const RUN_FORGED: &str = "run copy --events list.json --policy fifo-v1";

fn refuses(
    ws: &Workspace,
    what: &str,
    reason: &str,
    change: impl FnOnce(&mut BTreeMap<String, Json>),
) {
    let _ = fs::remove_dir_all(ws.0.join("copy"));
    ws.copy_selected("o/Beacon", "copy");
    ws.passes(RUN_FORGED);
    alter(ws, "copy", "Beacon.manifest.json", change);
    let out = ws.run(RUN_FORGED);
    let errors = text(&out);
    assert_eq!(out.status.code(), Some(1), "{what}: {errors}");
    assert!(out.stdout.is_empty(), "{what}: {errors}");
    assert!(errors.contains("V0004"), "{what}: {errors}");
    assert!(errors.contains(reason), "{what}: {errors}");
}

fn refuses_value(ws: &Workspace, path: &str, value: &str, reason: &str) {
    refuses(ws, path, reason, |fields| {
        let mut manifest = Json::Obj(std::mem::take(fields));
        *place(&mut manifest, path) = Json::parse(value).unwrap();
        let Json::Obj(changed) = manifest else {
            unreachable!()
        };
        *fields = changed;
    });
}

#[test]
fn o9_a_primitive_type_inside_a_type_of_a_module_needs_its_declaration() {
    let ws = Workspace::new("events-forged-modules");
    let module = "pub struct Slot<T> { value: Option<T> }
pub fn empty<T>() -> Slot<T> { return Slot { value: Option::None }; }
";
    fs::create_dir(ws.0.join("std")).unwrap();
    for path in ["lib-x.v1.mb", "x.v1.mb", "a.x.v1.mb", "std/counter.mb"] {
        ws.write(path, module);
    }
    ws.write(
        "p.mb",
        r#"import "x.v1.mb" as x;
import "a.x.v1.mb" as a;
import "lib-x.v1.mb" as lib;
import "./std/counter.mb" as own;
protocol Beacon {
    sig S = ed25519;
    role Station {
        state public keys: lib::Slot<S.Pk> = lib::empty();
        state public seen: [a::Slot<x::Slot<S.Sig>>; 2] = [a::empty(); 2];
        state public last: own::Slot<S.Pk> = own::empty();
        on timeout {}
    }
    role Log {}
    goal secrecy Station.keys;
}
"#,
    );
    ws.write("list.json", &list(&[timeout(1, "Station")]));
    ws.passes("build p.mb --out o");
    assert_eq!(session(&ws, "o/Beacon", ""), session(&ws, "p.mb", ""));

    let sig = r#""scheme": "ed25519", "module": "std/mbs_ed25519.mb"}]"#;
    let renamed = format!(r#"[{{"name": "T", "kind": "sig", {sig}"#);
    let (keys, seen) = ("roles/0/state/0/type", "roles/0/state/1/type");
    for (path, value, reason) in [
        ("primitives", "[]", "the type `S.Pk`"),
        ("primitives", &renamed, "the type `S.Pk`"),
        (keys, r#""lib-x.v1.mb::Slot<S.Tag>""#, "the type `S.Tag`"),
        (keys, r#""lib-x.v1.mb::Slot<Z.Pk>""#, "the type `Z.Pk`"),
        (keys, r#""lib::Slot<Z.Pk>""#, "the type `Z.Pk`"),
        (keys, r#""[Z.Pk; 2]::""#, "the type `Z.Pk`"),
        (keys, r#""S.x.v1.mb::Pk""#, "the type `S.`"),
        (
            seen,
            r#""[a.x.v1.mb::Slot<x.v1.mb::Slot<Z.Sig>>; 2]""#,
            "the type `Z.Sig`",
        ),
    ] {
        refuses_value(&ws, path, value, reason);
    }
}

#[test]
fn o9_an_event_manifest_that_contradicts_itself_is_refused() {
    let ws = Workspace::new("events-forged");
    ws.write("p.mb", BEACON);
    ws.write("list.json", &list(&[timeout(1, "Station")]));
    ws.passes("build p.mb --out o");

    let format = "unsupported protocol manifest format";
    let primitive = "cannot have the recorded primitive";
    let goal = "cannot have the recorded goal";
    let leak = "cannot have the recorded leak";
    let unknown_goal = "one of the `goals` is not supported";
    let unknown_threat = "this `threat` is not supported";
    for (path, value, reason) in [
        ("format", r#""milkybar-event-manifest-1""#, "unknown field"),
        ("format", r#""milkybar-event-manifest-3""#, format),
        ("note", "1", "unknown field `note`"),
        (
            "primitives",
            "[]",
            "no recorded primitive has the type `S.Sk`",
        ),
        ("primitives", "null", "V0004"),
        ("primitives/0/note", "1", "unknown field `note`"),
        ("primitives/0/name", r#""Log""#, primitive),
        ("primitives/0/name", r#""S\u000averify: passed""#, primitive),
        ("primitives/0/name", r#""T""#, "has the type `S.Sk`"),
        (
            "primitives/0/kind",
            r#""mac""#,
            "a `mac` with the scheme `ed25519` is not",
        ),
        (
            "primitives/0/kind",
            r#""seal""#,
            "a `seal` with the scheme `ed25519` is not",
        ),
        (
            "primitives/0/scheme",
            r#""ed448""#,
            "the scheme `ed448` is not supported",
        ),
        (
            "primitives/0/scheme",
            r#""ecdsa_secp256k1""#,
            "`ecdsa_secp256k1` is not supported",
        ),
        ("primitives/0/scheme", r#""bip340""#, primitive),
        ("primitives/0/module", r#""std/sha512.mb""#, primitive),
        (
            "primitives/0",
            r#"{"name": "S", "kind": "sig", "scheme": "bip340", "module": "std/mbs_bip340.mb"}"#,
            primitive,
        ),
        (
            "primitives",
            r#"[{"name": "S", "kind": "sig", "scheme": "ed25519", "module": "std/mbs_ed25519.mb"},
                {"name": "S", "kind": "sig", "scheme": "ed25519", "module": "std/mbs_ed25519.mb"}]"#,
            primitive,
        ),
        (
            "roles/0/state/2/type",
            r#""[Option<S.Tag>; 2]""#,
            "has the type `S.Tag`",
        ),
        ("threat/note", "1", "unknown field `note`"),
        (
            "threat/sessions/0/role",
            r#""Nobody""#,
            "unknown role `Nobody`",
        ),
        (
            "threat/sessions/0/role",
            r#""Log""#,
            "the sessions of `Log` twice",
        ),
        ("threat/sessions/0/sessions", "9", unknown_threat),
        ("threat/sessions/0/sessions", "0", unknown_threat),
        ("threat/sessions/0/note", "1", "unknown field `note`"),
        ("threat/passive", "true", unknown_threat),
        ("threat/network", r#""slow""#, unknown_threat),
        ("threat/corrupt/0", r#""Nobody""#, "unknown role `Nobody`"),
        ("threat/leaks/0/owner", r#""Nobody""#, leak),
        ("threat/leaks/0/var", r#""ab""#, leak),
        ("threat/leaks/0/after_step", r#""s""#, leak),
        ("threat/leaks/0/note", "1", "unknown field `note`"),
        ("threat/interleave", "1", "`interleave` is not a boolean"),
        (
            "threat/rom_programmable",
            "null",
            "`rom_programmable` is not a boolean",
        ),
        ("goals/0/note", "1", "unknown field `note`"),
        ("goals/0/line", "0", goal),
        ("goals/0/injective", "true", goal),
        ("goals/0/injective", "0", "`injective` is not a boolean"),
        ("goals/0/vars/0", r#""key""#, goal),
        ("goals/0/kind", r#""never""#, unknown_goal),
        ("goals/0/kind", r#""agreement""#, unknown_goal),
        ("goals/2/forward", "true", unknown_goal),
        ("goals/2/roles/1", r#""Nobody""#, unknown_goal),
        ("goals/2/vars/0", r#""b\u000a""#, unknown_goal),
        ("goals/2/vars", "[]", unknown_goal),
        ("goals/2/vars/1", r#""sk""#, goal),
        ("goals/2/roles", r#"["Station", "Log"]"#, goal),
        ("goals/2/roles", r#"["Log", "Log"]"#, goal),
        ("goals/4/roles", r#"["Log", "Log"]"#, goal),
        ("goals/5/vars/0", r#""key""#, goal),
        ("roles/1/state/1/type", r#""u64""#, goal),
        ("verifies", "[]", goal),
    ] {
        refuses_value(&ws, path, value, reason);
    }
    for key in ["primitives", "goals", "threat"] {
        refuses(&ws, key, &format!("missing field `{key}`"), |fields| {
            fields.remove(key);
        });
    }

    let path = ws.0.join("copy/Beacon.manifest.json");
    let forged = fs::read_to_string(&path).unwrap() + " ";
    fs::write(&path, forged).unwrap();
    let errors = ws.fails(RUN_FORGED, 1);
    assert!(errors.contains("V0004"), "{errors}");
}

#[test]
fn y11_a_scheme_without_an_implementation_is_never_built_with_handlers() {
    let ws = Workspace::new("events-unavailable");
    for (kind, scheme) in [("sig", "ecdsa_secp256k1"), ("kem", "ml_kem_768")] {
        let source = format!(
            "protocol P {{\n{kind} S = {scheme};\nrole A {{ on timeout {{}} }}\nrole B {{}}\n}}"
        );
        ws.write("p.mb", &source);
        ws.write("list.json", &list(&[timeout(1, "A")]));
        ws.passes("check p.mb");
        for command in ["build p.mb --out o", "run p.mb --events list.json"] {
            let stream = ws.stream(command);
            assert_eq!(stream.sites(), [("lower", "M1001", 2, 9)], "{command}");
            assert_eq!(stream.status("lower"), "unsupported", "{command}");
        }
        assert!(!ws.0.join("o").exists());
    }
}
