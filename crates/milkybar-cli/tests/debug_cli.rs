mod common;

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Output;

#[allow(dead_code)]
#[path = "../src/json.rs"]
mod json;

use common::{repo_root, run_in, temp_path, text};
use json::Json;
use milkybar_core::group::{Fq, GroupId};
use milkybar_lang::integer::Integer;

struct Directory(PathBuf);

impl Drop for Directory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

impl Directory {
    fn new(name: &str) -> Self {
        let directory = Self(temp_path("debug", name));
        fs::create_dir_all(&directory.0).unwrap();
        directory
    }

    fn with_schnorr(name: &str) -> Self {
        let directory = Self::new(name);
        directory.write("schnorr.mb", &schnorr());
        directory
    }

    fn write(&self, name: &str, content: &str) {
        fs::write(self.0.join(name), content).unwrap();
    }

    fn read(&self, name: &str) -> String {
        fs::read_to_string(self.0.join(name)).unwrap()
    }

    fn debug(&self, source: &str, out: &str) -> Output {
        run_in(&self.0, &["debug", source, "--out", out])
    }

    fn refuses(&self, source: &str, out: &str, message: &str) {
        let output = self.debug(source, out);
        let stderr = String::from_utf8(output.stderr).unwrap();
        assert_eq!(output.status.code(), Some(1), "{source}: {stderr}");
        assert!(output.stdout.is_empty(), "{source}");
        assert!(stderr.starts_with("error"), "{source}: {stderr}");
        assert!(stderr.contains(message), "{source}: {stderr}");
    }

    fn names(&self) -> Vec<String> {
        let entries = fs::read_dir(&self.0).unwrap();
        let mut names: Vec<_> = entries
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        names
    }
}

fn schnorr() -> String {
    fs::read_to_string(repo_root().join("examples/goals/schnorr.mb")).unwrap()
}

#[cfg(unix)]
#[test]
fn debug_opens_the_recorded_session_unless_exporting() {
    use std::os::unix::fs::PermissionsExt;
    use std::process::Command;

    let dir = Directory::with_schnorr("launch");
    let opener = if cfg!(target_os = "macos") {
        "open"
    } else {
        "xdg-open"
    };
    dir.write(opener, "#!/bin/sh\nprintf '%s' \"$1\" > opened\n");
    fs::set_permissions(dir.0.join(opener), fs::Permissions::from_mode(0o700)).unwrap();
    let run = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_milkybar"))
            .current_dir(&dir.0)
            .env("PATH", &dir.0)
            .env("TMPDIR", &dir.0)
            .args(args)
            .output()
            .unwrap()
    };
    let allowed = [
        "debug",
        "schnorr.mb",
        "--seed",
        SEED,
        "--out",
        "session.json",
        ALLOW,
    ];
    let exported = run(&allowed);
    assert!(exported.status.success(), "{}", text(&exported));
    assert!(!dir.0.join("opened").exists());
    let launched = run(&["debug", "schnorr.mb", "--seed", SEED]);
    assert!(launched.status.success(), "{}", text(&launched));
    let path = dir.read("opened");
    let html = fs::read_to_string(&path).unwrap();
    let trace = dir.read("session.json").replace('<', "\\u003c");
    assert!(html.contains(trace.trim()));
    fs::create_dir(dir.0.join("deep")).unwrap();
    dir.write("deep/schnorr.mb", &schnorr());
    let named = |typed: &str| format!(r#""path":"{typed}""#);
    assert!(run(&["debug", "deep/schnorr.mb"]).status.success());
    let nested = fs::read_to_string(dir.read("opened")).unwrap();
    assert!(nested.contains(&named("deep/schnorr.mb")));
    let deep = ["debug", "deep/schnorr.mb", "--out", "deep.json", ALLOW];
    assert!(run(&deep).status.success());
    assert!(dir.read("deep.json").contains(&named("schnorr.mb")));
    let mode = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(Path::new(&path)), 0o600);
    assert_eq!(mode(Path::new(&path).parent().unwrap()), 0o700);
    assert!(String::from_utf8(launched.stdout).unwrap().contains(&path));
    dir.write(opener, "#!/bin/sh\nexit 1\n");
    let failed = run(&["debug", "schnorr.mb"]);
    assert_eq!(failed.status.code(), Some(1));
    assert!(
        String::from_utf8(failed.stderr)
            .unwrap()
            .contains("open the browser")
    );
}

const SEED: &str = "0x5a17c0de9b3e4f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8";
const ALLOW: &str = "--dangerously-allow-secrets";

fn example(name: &str) -> String {
    fs::read_to_string(repo_root().join("examples").join(name)).unwrap()
}

fn list<'a>(value: &'a Json, key: &str) -> &'a [Json] {
    value.get(key).unwrap().arr().unwrap()
}

fn string<'a>(value: &'a Json, key: &str) -> &'a str {
    value.get(key).unwrap().str().unwrap()
}

fn index(value: &Json, key: &str) -> usize {
    value.get(key).unwrap().num().unwrap() as usize
}

/// Checks `value` with the part of JSON Schema that `trace.schema.json` uses, except patterns.
fn conforms(value: &Json, schema: &Json) -> Result<(), String> {
    for key in ["oneOf", "anyOf"] {
        if let Ok(choices) = schema.get(key) {
            let mut choices = choices.arr()?.iter();
            let fits = choices.any(|choice| conforms(value, choice).is_ok());
            return fits
                .then_some(())
                .ok_or(format!("no choice fits {value:.200}"));
        }
    }
    if let Ok(allowed) = schema.get("enum") {
        let fits = allowed.arr()?.contains(value);
        return fits
            .then_some(())
            .ok_or(format!("{value} is not in {allowed}"));
    }
    let bound = |key: &str, none: u64| schema.get(key).map_or(Ok(none), Json::num);
    match (schema.get("type")?.str()?, value) {
        ("object", Json::Obj(fields)) => {
            let Json::Obj(known) = schema.get("properties")? else {
                return Err("bad schema".into());
            };
            if !fields.keys().eq(known.keys()) {
                return Err(format!("{:?} are not {:?}", fields.keys(), known.keys()));
            }
            for (key, field) in fields {
                conforms(field, &known[key]).map_err(|e| format!(".{key}{e}"))?;
            }
            Ok(())
        }
        ("array", Json::Arr(items)) => {
            if items.len() as u64 > bound("maxItems", u64::MAX)? {
                return Err("too long".into());
            }
            for (at, item) in items.iter().enumerate() {
                conforms(item, schema.get("items")?).map_err(|e| format!("[{at}]{e}"))?;
            }
            Ok(())
        }
        ("string", Json::Str(text)) => {
            let len = text.encode_utf16().count() as u64;
            let fits = (bound("minLength", 0)?..=bound("maxLength", u64::MAX)?).contains(&len);
            fits.then_some(()).ok_or(format!(" has {len} units"))
        }
        ("integer", Json::Num(n))
            if (bound("minimum", 0)?..=bound("maximum", u64::MAX)?).contains(n) =>
        {
            Ok(())
        }
        ("boolean", Json::Bool(_)) | ("null", Json::Null) => Ok(()),
        (kind, _) => Err(format!(" is no {kind}: {value:.200}")),
    }
}

/// Exports the runs of `source`, checks the file against the schema and reads it.
fn exported(dir: &Directory, source: &str, out: &str, flags: &[&str]) -> (String, Json) {
    let output = run_in(&dir.0, &[&["debug", source, "--out", out], flags].concat());
    assert_eq!(output.status.code(), Some(0), "{}", text(&output));
    let trace = dir.read(out);
    assert_eq!(trace.find('\n'), Some(trace.len() - 1));
    let schema = fs::read_to_string(repo_root().join("gui/trace.schema.json")).unwrap();
    let json = Json::parse_any(&trace).unwrap();
    conforms(&json, &Json::parse_any(&schema).unwrap()).unwrap_or_else(|e| panic!("{source}{e}"));
    assert_eq!(
        json.get("secrets").unwrap(),
        &Json::Bool(flags.contains(&ALLOW))
    );
    (trace, json)
}

/// The run in which these messages change, such as `alter c`.
fn case<'a>(trace: &'a Json, moves: &[&str]) -> &'a Json {
    let found = list(trace, "cases").iter().find(|case| {
        case.get("moves").unwrap().arr().is_ok_and(|changes| {
            let changes = (changes.iter())
                .map(|change| format!("{} {}", string(change, "move"), string(change, "name")));
            changes.eq(moves.iter().copied())
        })
    });
    let found = found.unwrap_or_else(|| panic!("no case {moves:?}"));
    &list(trace, "runs")[index(found, "run")]
}

fn outcomes(run: &Json) -> Vec<&str> {
    let ends = list(&list(run, "sessions")[0], "outcomes").iter();
    ends.map(|end| string(end, "result")).collect()
}

fn hexes<'a>(value: &'a Json, found: &mut Vec<&'a str>) {
    match value {
        Json::Obj(fields) => {
            for (key, field) in fields {
                match field {
                    Json::Str(hex) if key == "hex" => found.push(hex),
                    _ => hexes(field, found),
                }
            }
        }
        Json::Arr(items) => items.iter().for_each(|item| hexes(item, found)),
        _ => {}
    }
}

fn bytes(hex: &str) -> Vec<u8> {
    let digits = hex.trim_start_matches("0x").as_bytes().chunks(2);
    let byte = |pair: &[u8]| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap();
    digits.map(byte).collect()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn base64(bytes: &[u8]) -> String {
    const DIGITS: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut text = String::new();
    for chunk in bytes.chunks(3) {
        let word = (0..3).fold(0, |word, at| {
            word << 8 | u32::from(*chunk.get(at).unwrap_or(&0))
        });
        for at in 0..=chunk.len() {
            text.push(DIGITS[(word >> (18 - 6 * at)) as usize & 63].into());
        }
    }
    text
}

/// How a value of at least eight bytes could appear in text: whole, reversed, as a number, in
/// base64, as a list, by a prefix or by its hash.
fn forms(value: &[u8]) -> Vec<String> {
    let reversed: Vec<u8> = value.iter().rev().copied().collect();
    let mut forms = vec![hex(&milkybar_vm::sha256(value))];
    for order in [value, &reversed[..]] {
        let list: Vec<_> = order.iter().map(u8::to_string).collect();
        forms.extend([
            hex(&order[..8]),
            Integer::from_be_bytes(order).to_string(),
            base64(order),
            list.join(","),
            list.join(", "),
        ]);
    }
    forms
}

/// The secrets of a trace that holds them: every value but those that the untouched run sent.
fn planted(full: &Json) -> Vec<Vec<u8>> {
    let mut open = Vec::new();
    for transfer in list(&list(&list(full, "runs")[0], "sessions")[0], "transfers") {
        let known = &list(full, "messages")[index(transfer, "message")];
        if *known.get("alter").unwrap() != Json::Null {
            hexes(transfer, &mut open);
        }
    }
    let mut all = Vec::new();
    hexes(full, &mut all);
    all.retain(|hex| hex.len() >= 16 && !open.contains(hex));
    all.sort_unstable();
    all.dedup();
    all.into_iter().chain([SEED]).map(bytes).collect()
}

fn holds_none(export: &str, secrets: &[Vec<u8>], what: &str) {
    let export = export.to_lowercase();
    for secret in secrets {
        for form in forms(secret) {
            assert!(
                !export.contains(&form.to_lowercase()),
                "{what} holds {form}"
            );
        }
    }
}

const GROUP: GroupId = GroupId::Ristretto255;

fn scalars(hexes: &[&str]) -> Vec<Fq> {
    let mut found: Vec<Fq> = Vec::new();
    for scalar in hexes
        .iter()
        .filter_map(|hex| Fq::from_canonical(GROUP, &bytes(hex)))
    {
        if !found.contains(&scalar) {
            found.push(scalar);
        }
    }
    found
}

/// Whether sums, products, quotients or the slope of two answers of these scalars give `secret`.
fn solves(known: &[Fq], secret: Fq) -> bool {
    let mut terms = known.to_vec();
    for &a in known {
        for &b in known.iter().filter(|b| **b != a) {
            terms.extend([a - b, a + b, a * b]);
        }
    }
    terms
        .iter()
        .any(|&a| a == secret || (terms.iter()).any(|&b| !b.is_zero() && secret * b == a))
}

/// The secret scalars that no role sent. An answer such as `s = k + c * x` has a secret label too.
fn secret_scalars(full: &Json) -> Vec<Fq> {
    let run = &list(full, "runs")[0];
    let entries = list(run, "setup")
        .iter()
        .chain(list(&list(run, "sessions")[0], "entries"));
    let binds = entries.flat_map(|entry| list(entry, "binds"));
    let secrets = binds.filter(|bind| {
        let binding = &list(full, "bindings")[index(bind, "binding")];
        *binding.get("secret").unwrap() == Json::Bool(true) && string(binding, "type") == "Scalar"
    });
    let mut found = Vec::new();
    secrets.for_each(|bind| hexes(bind, &mut found));
    let unsent = planted(full);
    found.retain(|hex| unsent.contains(&bytes(hex)));
    scalars(&found)
}

#[test]
fn an_export_holds_no_secret_in_any_form_and_none_can_be_solved() {
    let literal = "protocol Pin { role A { secret pin: u64 = 8123499127734401; } role B {}
        step s { A { let half = pin ^ 5; let on = true; } A -> B: on; } verify B { assert on; } }";
    for (name, source) in [
        ("schnorr", schnorr()),
        ("okamoto", example("corpus/okamoto.mb")),
        ("signed_dh", example("primitives/signed_dh.mb")),
        ("pin", literal.to_string()),
    ] {
        let dir = Directory::new(name);
        dir.write("p.mb", &source);
        let (_, full) = exported(&dir, "p.mb", "full.json", &["--seed", SEED, ALLOW]);
        let secrets = planted(&full);
        assert!(secrets.len() > 1, "{name}");

        let sent: Vec<String> = (list(&full, "messages").iter())
            .filter(|message| *message.get("alter").unwrap() != Json::Null)
            .map(|m| string(&list(&full, "bindings")[index(m, "sender")], "name").to_string())
            .collect();
        let last = sent.last().unwrap().as_str();
        let mut together = Vec::new();
        for (at, flags) in [
            vec![],
            vec!["--tamper", last],
            vec!["--tamper", &sent[0], "--drop", last],
        ]
        .into_iter()
        .enumerate()
        {
            let flags = [&["--seed", SEED][..], &flags].concat();
            let (export, json) = exported(&dir, "p.mb", &format!("{at}.json"), &flags);
            holds_none(&export, &secrets, name);
            assert!(!export.contains("8123499127734401"));
            let mut shown = Vec::new();
            hexes(&json, &mut shown);
            assert!(
                !shown.is_empty(),
                "{name} shows what the untouched run sent"
            );
            together.extend(shown.into_iter().map(str::to_string));
        }
        let together: Vec<_> = together.iter().map(String::as_str).collect();
        let known = scalars(&together);
        let unsent = secret_scalars(&full);
        assert!(name == "pin" || !unsent.is_empty(), "{name}");
        for secret in unsent {
            assert!(!solves(&known, secret), "{name}");
        }
    }
}

#[test]
fn the_search_for_secrets_finds_them_where_they_are() {
    let dir = Directory::with_schnorr("control");
    let (trace, full) = exported(&dir, "schnorr.mb", "full.json", &["--seed", SEED, ALLOW]);
    let secrets = planted(&full);
    assert!(
        secrets
            .iter()
            .any(|secret| trace.contains(&hex(&secret[..8])))
    );
    let mut answers = Vec::new();
    for run in [case(&full, &[]), case(&full, &["alter c"])] {
        for transfer in &list(&list(run, "sessions")[0], "transfers")[2..] {
            hexes(transfer.get("delivered").unwrap(), &mut answers);
        }
    }
    let known = scalars(&answers);
    let x = secret_scalars(&full)[0];
    assert!(solves(&known, x), "two answers with one nonce give x");
}

#[test]
fn schnorr_is_recorded_with_every_mix_and_its_attack() {
    let dir = Directory::with_schnorr("mixes");
    let (_, trace) = exported(&dir, "schnorr.mb", "t.json", &["--seed", SEED, ALLOW]);
    assert_eq!(outcomes(case(&trace, &[])), ["finished", "accepted"]);
    assert_eq!(
        outcomes(case(&trace, &["alter c"])),
        ["finished", "rejected"]
    );
    assert_eq!(outcomes(case(&trace, &["drop c"])), ["waiting", "waiting"]);
    assert_eq!(
        outcomes(case(&trace, &["alter R", "alter c"])),
        ["finished", "rejected"]
    );
    let changes = |case: &Json| case.get("moves").unwrap().arr().map(<[Json]>::len);
    let mixes = list(&trace, "cases")
        .iter()
        .filter(|case| changes(case).is_ok());
    assert_eq!(
        mixes.count(),
        15,
        "a change of a message that is never sent is no case"
    );

    let checks = |run: &Json| list(&list(run, "sessions")[0], "checks").to_vec();
    assert_eq!(checks(case(&trace, &[])), ["holds".into()]);
    assert_eq!(checks(case(&trace, &["alter s"])), ["fails".into()]);
    assert_eq!(checks(case(&trace, &["drop s"])), ["not_run".into()]);

    let attack = list(&trace, "cases")
        .iter()
        .find(|case| changes(case).is_err())
        .unwrap();
    let goal = &list(&trace, "goals")[list(attack, "goals")[0].num().unwrap() as usize];
    assert_eq!(string(goal, "verdict"), "violated");
    assert_eq!(string(goal.get("replay").unwrap(), "status"), "confirmed");
    let runs = list(&trace, "runs");
    let attacked = &runs[index(attack, "run")];
    let sessions = list(attacked, "sessions");
    assert_eq!(sessions.len(), 2);
    assert_eq!(
        string(&list(&sessions[0], "outcomes")[1], "result"),
        "accepted"
    );
    let kinds: Vec<_> = (list(&sessions[0], "transfers").iter())
        .map(|transfer| string(transfer.get("action").unwrap(), "kind"))
        .collect();
    assert_eq!(kinds, ["deliver", "alter", "deliver", "alter"]);
    let honest = &runs[index(attack, "honest")];
    assert_eq!(outcomes(honest), ["finished", "accepted"]);

    let values = |run: &Json| {
        let mut found = Vec::new();
        for session in list(run, "sessions") {
            let sent = list(session, "transfers")
                .iter()
                .map(|t| t.get("sent").unwrap());
            found.push(sent.cloned().collect::<Vec<_>>());
        }
        found
    };
    assert!(
        values(honest).contains(&values(&runs[0])[0]),
        "the mixes share its draws"
    );
}

/// The bindings of the trace that `ids` refers to, such as `Prover.x`.
fn bindings(trace: &Json, ids: &[Json]) -> Vec<String> {
    let roles = list(trace, "roles");
    let written = ids.iter().map(|id| {
        let binding = &list(trace, "bindings")[id.num().unwrap() as usize];
        let role = roles[index(binding, "role")].str().unwrap();
        format!("{role}.{}", string(binding, "name"))
    });
    written.collect()
}

#[test]
fn a_case_tells_which_draws_it_shares_with_the_honest_run() {
    let dir = Directory::new("shared");
    let source = schnorr().replace(
        "goal soundness",
        "goal agreement Verifier accepts with Prover on { R };\n    goal soundness",
    );
    dir.write("two.mb", &source);
    let (_, trace) = exported(&dir, "two.mb", "t.json", &["--seed", SEED, ALLOW]);
    let shared: Vec<Vec<_>> = (list(&trace, "cases").iter())
        .map(|case| {
            let sessions = list(case, "shared").iter();
            sessions
                .map(|ids| bindings(&trace, ids.arr().unwrap()))
                .collect()
        })
        .collect();
    let every = ["Prover.x", "Prover.k", "Verifier.c"];
    assert_eq!(shared[0], [every]);
    let (mixes, attacks) = shared.split_at(15);
    assert!(
        mixes
            .iter()
            .flatten()
            .flatten()
            .any(|name| name == every[1])
    );
    let [first, second] = attacks else {
        panic!("expected two attacks: {attacks:?}")
    };
    assert_eq!(first[0], every, "the honest run has the draws of session 0");
    assert_eq!(first[1], ["Prover.x"], "a later session draws its own");
    assert_eq!(second.concat(), [""; 0], "another attack has its own draws");
}

#[test]
fn a_goal_tells_its_bounds_and_its_attacks_apart() {
    let dir = Directory::with_schnorr("facts");
    let (_, full) = exported(&dir, "schnorr.mb", "t.json", &["--seed", SEED, ALLOW]);
    let (_, export) = exported(&dir, "schnorr.mb", "u.json", &["--seed", SEED]);
    for trace in [&full, &export] {
        let goals = list(trace, "goals");
        let basis = |goal: usize| goals[goal].get("basis").unwrap();
        assert_eq!(string(basis(0), "kind"), "search");
        assert_eq!(index(basis(0), "sessions"), 2);
        assert_eq!(basis(0).get("exhaustive").unwrap(), &Json::Bool(true));
        assert_eq!(string(basis(1), "name"), "special soundness");
        assert_eq!(basis(2), &Json::Null);
        assert_eq!(list(&goals[2], "others").len(), 1);
    }
    let agreement = &list(&full, "goals")[2];
    assert!(!string(agreement, "reason").contains("derivation search"));
    assert!(list(agreement, "derivation").is_empty());
    let other = &list(agreement, "others")[0];
    assert!(string(other, "reason").contains("accepted with"));
    assert!(!list(other, "steps").is_empty());
    let hidden = &list(&list(&export, "goals")[2], "others")[0];
    assert_eq!(hidden.get("reason").unwrap(), &Json::Null);
    assert!(list(hidden, "steps").is_empty());
}

#[test]
fn a_goal_tells_which_secrets_it_gives_away_and_when() {
    let dir = Directory::new("leaks");
    let leaks = |path: &str| {
        dir.write("p.mb", &example(path));
        let out = format!("{}.json", path.replace('/', "_"));
        let (_, trace) = exported(&dir, "p.mb", &out, &[]);
        let leak = |goal: &Json| {
            let leak = goal.get("leak").unwrap();
            (leak != &Json::Null).then(|| {
                let after = leak.get("after").unwrap().num().ok();
                let after = after
                    .map(|phase| string(&list(&trace, "phases")[phase as usize], "name").into());
                (after, bindings(&trace, list(leak, "bindings")))
            })
        };
        list(&trace, "goals").iter().map(leak).collect::<Vec<_>>()
    };
    let given = |after: Option<&str>, names: &[&str]| {
        let names = names.iter().map(ToString::to_string).collect();
        Some((after.map(String::from), names))
    };
    assert_eq!(
        leaks("goals/diffie_hellman.mb"),
        [None, given(None, &["Alice.a", "Bob.b"])]
    );
    let healing = given(Some("old"), &["Alice.x1"]);
    assert_eq!(leaks("timed/healing.mb"), [healing.clone(), healing]);
}

#[test]
fn a_threat_tells_what_the_file_declares() {
    let dir = Directory::new("declared");
    let settings = ["sessions", "network", "corrupt", "leaks"];
    let declared = |threat: &str, out: &str| {
        let default = "threat { sessions Prover = 2, Verifier = 2; network active; }";
        assert!(schnorr().contains(default));
        dir.write("s.mb", &schnorr().replace(default, threat));
        let (_, trace) = exported(&dir, "s.mb", out, &[ALLOW]);
        let declared = trace.get("threat").unwrap().get("declared").unwrap();
        settings.map(|setting| {
            let span = declared.get(setting).unwrap();
            (span != &Json::Null)
                .then(|| dir.read("s.mb")[index(span, "start")..index(span, "end")].to_string())
        })
    };
    assert_eq!(declared("", "none.json"), [const { None }; 4]);
    let some = "threat { sessions Prover = 1; network active; leak Prover.x; }";
    let expected = [Some("Prover"), Some("active"), None, Some("leak Prover.x")];
    assert_eq!(
        declared(some, "some.json"),
        expected.map(|text| text.map(String::from))
    );
}

/// The trace with one number for every count of instructions and gas, which a change of the compiler
/// or the library moves. A missing one stays missing.
fn without_counts(trace: &str) -> Json {
    fn clear(value: &mut Json) {
        match value {
            Json::Obj(fields) => {
                for (key, field) in fields {
                    match field {
                        Json::Num(count) if key == "instructions" || key == "gas" => *count = 0,
                        _ => clear(field),
                    }
                }
            }
            Json::Arr(items) => items.iter_mut().for_each(clear),
            _ => {}
        }
    }
    let mut trace = Json::parse_any(trace).unwrap();
    clear(&mut trace);
    trace
}

#[test]
fn a_literal_secret_does_not_show_its_length() {
    let export = |pin: &str| {
        let source = format!(
            "protocol Pin {{ role A {{ secret pin: u64 = {pin}; public n: u64 = 7; }}
                role B {{ knows A.n; }}
                step s {{ A {{ let k = pin ^ {pin}; let on = true; }} A -> B: on;
                    B {{ assert on; let m = n; }} }}
                verify A {{ assert pin == {pin}; }} verify B {{ assert on; assert m == 7; }}
                threat {{ network active; }} goal secrecy A.pin; }}"
        );
        let dir = Directory::new("literal");
        dir.write("p.mb", &source);
        let long = exported(&dir, "p.mb", "full.json", &["--seed", SEED, ALLOW]).0;
        (exported(&dir, "p.mb", "t.json", &["--seed", SEED]).0, long)
    };
    let ((short, _), (long, full)) = (export("5"), export("8123499127734401"));
    assert_eq!(short, long, "two exports differ only by the secret");
    assert!(full.contains("8123499127734401"));
}

#[test]
fn the_fixtures_of_the_page_are_what_debug_writes() {
    let bless = std::env::var_os("MILKYBAR_BLESS").is_some();
    let seed = format!("0x{}", "11".repeat(32));
    for (name, path) in [
        ("schnorr", "goals/schnorr.mb"),
        ("signed_dh", "primitives/signed_dh.mb"),
    ] {
        let dir = Directory::new(name);
        let source = format!("{name}.mb");
        dir.write(&source, &example(path));
        let (trace, _) = exported(&dir, &source, "t.json", &["--seed", &seed, ALLOW]);
        let fixture = repo_root().join(format!("gui/fixtures/{name}.json"));
        if bless {
            fs::write(&fixture, &trace).unwrap();
        }
        let fixed = fs::read_to_string(&fixture).unwrap();
        assert!(
            without_counts(&fixed) == without_counts(&trace),
            "{} is not what `debug` writes; if that is intended, rerun with MILKYBAR_BLESS=1",
            fixture.display()
        );
    }
}

#[test]
fn a_dropped_message_does_not_move_the_draws_of_the_others() {
    let source = "protocol P { role A {} role B {} role C {}
        step s { A { let a = random(u64); } A -> B: a; B { let b = random(u64); } B -> C: b; }
        step t { C { let c = random(u64); } C -> A: c; } verify A { assert c == c; } }";
    let dir = Directory::new("draws");
    dir.write("p.mb", source);
    let (_, trace) = exported(&dir, "p.mb", "t.json", &["--seed", SEED, ALLOW]);
    let sent = |run: &Json, at: usize| {
        let transfer = &list(&list(run, "sessions")[0], "transfers")[at];
        transfer.get("sent").unwrap().clone()
    };
    let honest = case(&trace, &[]);
    let altered = case(&trace, &["alter a"]);
    assert_eq!(sent(altered, 1), sent(honest, 1));
    assert_eq!(sent(altered, 2), sent(honest, 2));
    let run = run_in(&dir.0, &["run", "p.mb", "--seed", SEED]);
    let transcript = String::from_utf8(run.stdout).unwrap();
    for at in 0..3 {
        assert!(
            transcript.contains(string(&sent(honest, at), "hex")),
            "{transcript}"
        );
    }
}

#[test]
fn a_requested_mix_is_recorded_beside_the_others() {
    let dir = Directory::new("requested");
    dir.write("p.mb", &example("corpus/dh_mac_hash.mb"));
    let flags = ["--seed", SEED, "--tamper", "EB", "--drop", "tag_b"];
    let (_, trace) = exported(&dir, "p.mb", "t.json", &flags);
    case(&trace, &["alter EB", "drop tag_b"]);
    assert_eq!(list(&trace, "cases").len(), 10);
    let output = run_in(
        &dir.0,
        &["debug", "p.mb", "--out", "u.json", "--drop", "nope"],
    );
    assert_eq!(output.status.code(), Some(1));
    assert!(text(&output).contains("no step sends a message `nope`"));
}

#[test]
fn a_trap_stops_the_other_roles_and_a_trapped_run_is_recorded() {
    let source = "protocol P { role A {} role B {}
        step s { A { let zero = 0u8; } A -> B: zero; B { let q = 1u8 / zero; let on = true; }
            B -> A: on; } verify A { assert on; } }";
    let dir = Directory::new("trap");
    dir.write("p.mb", source);
    let (_, trace) = exported(&dir, "p.mb", "t.json", &[ALLOW]);
    let honest = case(&trace, &[]);
    assert_eq!(outcomes(honest), ["stopped", "trapped"]);
    let end = &list(&list(honest, "sessions")[0], "outcomes")[1];
    let span = end.get("span").unwrap();
    assert_eq!(
        &source[index(span, "start")..index(span, "end")],
        "1u8 / zero"
    );
}

#[test]
fn every_protocol_that_runs_can_be_recorded() {
    let dir = Directory::new("examples");
    for name in [
        "goals/musig_2of2.mb",
        "goals/two_signers.mb",
        "corpus/reflection_tag_confirmation.mb",
        "corpus/interleaving_dual_confirmation.mb",
        "corpus/kex_identity_point_attack.mb",
        "primitives/kdf_confusion.mb",
        "primitives/psk_channel.mb",
        "unified/packed.mb",
        "unified/checkout.mb",
        "unified/transfer.mb",
        "unified/schnorr.mb",
    ] {
        let path = repo_root().join("examples").join(name);
        let path = path.to_str().unwrap();
        let checked = run_in(&dir.0, &["check", path]);
        if !checked.status.success() {
            continue;
        }
        let out = format!("{}.json", name.replace('/', "-"));
        let (_, trace) = exported(&dir, path, &out, &["--seed", SEED, ALLOW]);
        let found = list(&trace, "goals").iter();
        let confirmed = found.filter(|goal| {
            let replay = goal.get("replay").unwrap();
            replay
                .get("status")
                .is_ok_and(|status| status.str() == Ok("confirmed"))
        });
        let cases = list(&trace, "cases").iter();
        let attacks = cases.filter(|case| *case.get("moves").unwrap() == Json::Null);
        assert_eq!(attacks.count(), confirmed.count(), "{name}");
    }
}

#[test]
fn paths_do_not_tell_where_the_root_is() {
    let dir = Directory::new("whereabouts");
    fs::create_dir(dir.0.join("app")).unwrap();
    dir.write(
        "rules.mb",
        "// Größe\npub fn small(n: u8) -> bool { assert n < 9; return true; }\n",
    );
    dir.write(
        "app/root.mb",
        "import \"../rules.mb\" as rules;
        protocol P { role A {} role B {} step s { A { let n = 9u8; } A -> B: n;
            B { let ok = rules::small(n); } } verify B { assert ok; } }",
    );
    let root = dir.0.join("app/root.mb");
    let (export, _) = exported(&dir, root.to_str().unwrap(), "u.json", &[]);
    let (_, trace) = exported(&dir, root.to_str().unwrap(), "t.json", &[ALLOW]);
    let files: Vec<_> = list(&trace, "files")
        .iter()
        .map(|file| string(file, "path"))
        .collect();
    assert_eq!(files, ["root.mb", "../rules.mb"]);
    assert!(!export.contains(dir.0.file_name().unwrap().to_str().unwrap()));
    let end = &list(&list(case(&trace, &[]), "sessions")[0], "outcomes")[1];
    let span = end.get("span").unwrap();
    assert_eq!((index(span, "file"), index(span, "line")), (1, 2));
    let rules = dir.read("rules.mb");
    assert_eq!(
        &rules[index(span, "start")..index(span, "end")],
        "assert n < 9"
    );
}

#[test]
fn an_export_with_secrets_warns_and_needs_a_file() {
    let dir = Directory::with_schnorr("warning");
    let output = run_in(&dir.0, &["debug", "schnorr.mb", ALLOW]);
    assert_eq!(output.status.code(), Some(1));
    assert!(text(&output).contains("needs --out"));
    let output = run_in(&dir.0, &["debug", "schnorr.mb", "--out", "t.json", ALLOW]);
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(
        stderr.contains("warning: t.json holds the secrets"),
        "{stderr}"
    );
    let output = run_in(&dir.0, &["debug", "schnorr.mb", "--out", "u.json"]);
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(
        stderr.contains(ALLOW) && !stderr.contains("seed:"),
        "{stderr}"
    );
}

#[cfg(unix)]
#[test]
fn only_the_user_can_read_an_export_with_secrets() {
    use std::os::unix::fs::PermissionsExt;

    let dir = Directory::with_schnorr("modes");
    exported(&dir, "schnorr.mb", "t.json", &[ALLOW]);
    let mode = fs::metadata(dir.0.join("t.json"))
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o600);
}

#[test]
fn a_source_that_cannot_run_leaves_no_file() {
    let dir = Directory::new("source");
    dir.write("cut.mb", "protocol P {\n");
    dir.write("functions.mb", "fn one() -> u64 { return 1; }\n");
    let before = dir.names();
    for (source, message) in [
        ("missing.mb", "missing.mb"),
        ("cut.mb", "cut.mb:"),
        ("functions.mb", "no protocol"),
    ] {
        dir.refuses(source, "trace.json", message);
        assert_eq!(dir.names(), before, "{source}");
    }
}

#[test]
fn an_existing_file_is_never_replaced() {
    let dir = Directory::with_schnorr("existing");
    dir.write("trace.json", "kept");
    dir.refuses("schnorr.mb", "trace.json", "trace.json already exists");
    dir.refuses("schnorr.mb", "schnorr.mb", "schnorr.mb already exists");
    assert_eq!(dir.read("trace.json"), "kept");
    assert_eq!(dir.read("schnorr.mb"), schnorr());
    assert_eq!(dir.names(), ["schnorr.mb", "trace.json"]);
}

#[cfg(unix)]
#[test]
fn a_link_is_not_followed() {
    let dir = Directory::with_schnorr("link");
    dir.write("kept.json", "kept");
    for (target, link) in [("kept.json", "link.json"), ("absent.json", "dangling.json")] {
        std::os::unix::fs::symlink(target, dir.0.join(link)).unwrap();
        dir.refuses("schnorr.mb", link, &format!("{link} already exists"));
        assert_eq!(fs::read_link(dir.0.join(link)).unwrap(), Path::new(target));
    }
    assert_eq!(dir.read("kept.json"), "kept");
    let names = ["dangling.json", "kept.json", "link.json", "schnorr.mb"];
    assert_eq!(dir.names(), names);
}

#[test]
fn a_missing_directory_is_reported_and_not_created() {
    let dir = Directory::with_schnorr("parent");
    let message = "error: failed to create absent/trace.json: ";
    dir.refuses("schnorr.mb", "absent/trace.json", message);
    assert_eq!(dir.names(), ["schnorr.mb"]);
}
