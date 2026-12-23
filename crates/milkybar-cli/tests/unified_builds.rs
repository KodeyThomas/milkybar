mod common;
#[path = "common/frozen.rs"]
mod frozen;
#[path = "../src/json.rs"]
#[allow(dead_code)]
mod json;
#[path = "common/judge.rs"]
mod judge;
#[path = "common/stream.rs"]
#[allow(dead_code)]
mod stream;
#[path = "../../milkybar-core/tests/common/trees.rs"]
mod trees;

use std::fs;
use std::path::{Path, PathBuf};

use common::{protocol_files, repo_root, run_at_repo_root, temp_path, text};
use frozen::{Frozen, Record};
use json::Json;
use judge::judge_all;
use milkybar_core::ast::{BindingKind, BindingStmt, LocalStmt, Protocol, StepItem};
use milkybar_core::{ast, span};
use milkybar_lang::{Severity, secrecy};
use milkybar_proto::artifact::prepare;
use milkybar_proto::manifest::sha256_hex;
use milkybar_proto::{generate, program_line};
use stream::{Site, Stream, assert_build_manifest};
use trees::entries;

const TREES: &str = include_str!("../../milkybar-core/tests/trees/legacy.txt");
const OLD_TEXTS: &str = "crates/milkybar-cli/tests/conversion";
const SEED: &str = "0x5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a";
const PROFILE: [&str; 2] = ["--profile", "default"];

type Place = (u64, u64);

/// What the legacy `compile` did with the old text of a root.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Compiled {
    Published,
    Rejected,
    Leaks(String),
    Unavailable,
}

/// What `build` does with the converted root.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Built {
    Published,
    Rejected,
    Unsupported(&'static str, Vec<Place>),
}

/// O9: the legacy manifest leaves these declarations out, and a unified build refuses to.
const UNRECORDED: [(&str, &[Place]); 10] = [
    ("concurrent/blind_schnorr.mb", &[(57, 35), (57, 47)]),
    ("concurrent/musig_2of2.mb", &[(63, 30), (63, 42)]),
    ("concurrent/nonce_fold.mb", &[(48, 30)]),
    ("concurrent/response_sum.mb", &[(39, 30)]),
    ("concurrent/unblind_offset.mb", &[(47, 30)]),
    ("corpus/or_proof_hvzk_inexpressible.mb", &[(60, 5)]),
    ("docs/unsupported_goals.mb", &[(10, 5)]),
    ("timed/corrupt_after.mb", &[(41, 9)]),
    ("timed/forward_secrecy.mb", &[(56, 5), (57, 5)]),
    ("timed/healing.mb", &[(42, 5), (43, 5)]),
];

/// Y11: these schemes have no implementation for the VM in either frontend.
const UNAVAILABLE: [(&str, Place); 2] = [
    ("primitives/kem_static_mlkem.mb", (13, 13)),
    ("primitives/signed_kem_ecdsa.mb", (8, 13)),
];

const DEPENDS_ON_A_SECRET: &str = "the `public` value depends on a secret";

/// E3: `compile` refused the code generated for these roots at the operations that
/// `only_a_sent_nonce_or_a_signed_product_stopped_compile` names, whose operands E3 makes public.
const RELEASED: [(&str, &str); 6] = [
    ("primitives/kdf_confusion.mb", DEPENDS_ON_A_SECRET),
    ("primitives/kdf_labels.mb", DEPENDS_ON_A_SECRET),
    ("primitives/nonce_reuse.mb", DEPENDS_ON_A_SECRET),
    ("primitives/psk_channel.mb", DEPENDS_ON_A_SECRET),
    ("primitives/psk_corrupt.mb", DEPENDS_ON_A_SECRET),
    (
        "primitives/signed_dh_bip340.mb",
        "a secret argument reaches the `if` condition in `std/bip340.mb::bip340_challenge`",
    ),
];

/// The outcomes of a root that a table lists. Any other root has the same one twice.
fn listed(name: &str) -> Option<(Compiled, Built)> {
    let unrecorded = UNRECORDED.iter().map(|&(root, places)| {
        let refused = Built::Unsupported("L0460", places.to_vec());
        (root, (Compiled::Published, refused))
    });
    let unavailable = UNAVAILABLE.iter().map(|&(root, place)| {
        let refused = Built::Unsupported("M1001", vec![place]);
        (root, (Compiled::Unavailable, refused))
    });
    let released = RELEASED.iter().map(|&(root, reason)| {
        let refused = Compiled::Leaks(reason.into());
        (root, (refused, Built::Published))
    });
    (unrecorded.chain(unavailable).chain(released))
        .find_map(|(root, outcomes)| (root == name).then_some(outcomes))
}

fn is_expected(name: &str, compiled: &Compiled, built: &Built) -> bool {
    match listed(name) {
        Some((old, new)) => (&old, &new) == (compiled, built),
        None => matches!(
            (compiled, built),
            (Compiled::Published, Built::Published) | (Compiled::Rejected, Built::Rejected)
        ),
    }
}

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        let scratch = Self(temp_path("unified-builds", "root"));
        fs::create_dir_all(&scratch.0).expect("a scratch directory");
        scratch
    }

    fn path(&self, name: &str) -> String {
        self.0.join(name).to_str().expect("UTF-8").to_string()
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn ensure(holds: bool, what: impl FnOnce() -> String) -> Result<(), String> {
    if holds { Ok(()) } else { Err(what()) }
}

/// The records of a unified command, and what it prints beside them.
fn stream(command: &[&str]) -> Result<(Stream, String), String> {
    let out = run_at_repo_root(&[command, &["--json"]].concat());
    let failed = |e: String| format!("{}: {e}: {}", command.join(" "), text(&out));
    let stream = stream::read(&String::from_utf8_lossy(&out.stdout)).map_err(failed)?;
    ensure(out.status.code() == Some(i32::from(!stream.ok)), || {
        failed(format!("the exit is {:?}", out.status.code()))
    })?;
    Ok((stream, String::from_utf8_lossy(&out.stderr).into_owned()))
}

fn passes(command: &[&str]) -> Result<String, String> {
    let (stream, printed) = stream(command)?;
    ensure(stream.ok, || {
        format!("{} did not pass: {stream:?}", command.join(" "))
    })?;
    Ok(printed)
}

fn outcome(record: &Record) -> Result<Compiled, String> {
    let first = record.lines.first().map_or("", String::as_str);
    match (record.exit, first.split_once(' ').unwrap_or((first, ""))) {
        (0, ("published", _)) => Ok(Compiled::Published),
        (1, ("rejected", "")) => Ok(Compiled::Rejected),
        (1, ("unavailable", "")) => Ok(Compiled::Unavailable),
        (1, ("leaks", reason)) => Ok(Compiled::Leaks(reason.into())),
        _ => Err(format!("an unknown outcome: {record}")),
    }
}

fn lowering_errors(stream: &Stream) -> Vec<(&str, Option<&Site>)> {
    let errors = stream.diagnostics.iter().filter(|d| d.stage == "lower");
    errors.map(|d| (d.code.as_str(), d.site.as_ref())).collect()
}

fn refused_code(errors: &[(&str, Option<&Site>)]) -> Option<&'static str> {
    ["L0460", "M1001"]
        .into_iter()
        .find(|known| !errors.is_empty() && errors.iter().all(|(code, _)| code == known))
}

fn build(file: &str, out: &str) -> Result<(Built, Stream), String> {
    let (stream, _) = stream(&[&["build", file, "--out", out], &PROFILE[..]].concat())?;
    let exists = Path::new(out).exists();
    if stream.ok {
        ensure(exists, || "build wrote nothing".into())?;
        return Ok((Built::Published, stream));
    }
    let unexplained = || format!("build failed without a known reason: {stream:?}");
    ensure(!exists && stream.status("publish") == "skipped", || {
        format!("a failed build published: {stream:?}")
    })?;
    let lower = stream.status("lower");
    if lower == "skipped" {
        let is_limit = |(_, status): &(String, String)| {
            matches!(status.as_str(), "unsupported" | "limited" | "incomplete")
        };
        ensure(!stream.stages.iter().any(is_limit), unexplained)?;
        return Ok((Built::Rejected, stream));
    }
    ensure(lower == "unsupported", unexplained)?;
    let errors = lowering_errors(&stream);
    let code = refused_code(&errors).ok_or_else(unexplained)?;
    let places: Option<Vec<_>> = (errors.iter())
        .map(|(_, site)| site.map(|site| (site.line, site.column)))
        .collect();
    let places = places.ok_or_else(unexplained)?;
    Ok((Built::Unsupported(code, places), stream))
}

fn read_json(path: &Path) -> Result<Json, String> {
    let text = fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    Json::parse(&text)
}

/// The name of a protocol, and the threat and the goals that its manifest records, without the
/// lines of the goals.
fn recorded(protocol: &str, manifest: &Json) -> Result<Vec<String>, String> {
    let goals = manifest.get("goals")?.arr()?.iter().map(|goal| {
        let mut goal = goal.clone();
        if let Json::Obj(fields) = &mut goal {
            fields.remove("line");
        }
        goal.to_string()
    });
    let threat = manifest.get("threat")?.to_string();
    Ok([format!("published {protocol}"), threat]
        .into_iter()
        .chain(goals)
        .collect())
}

/// The directory that a build of a protocol published in `out`, with the name of the protocol.
fn published(out: &str) -> Result<(PathBuf, String), String> {
    let entries = fs::read_dir(out).map_err(|e| format!("{out}: {e}"))?;
    let homes: Vec<_> = entries
        .map(|entry| entry.map(|entry| entry.path()).map_err(|e| e.to_string()))
        .collect::<Result<_, _>>()?;
    let [home] = &homes[..] else {
        return Err(format!("one protocol is built, not {homes:?}"));
    };
    let id = fs::read_to_string(home.join("current")).map_err(|e| e.to_string())?;
    let name = home.file_name().expect("a name").to_string_lossy();
    Ok((home.join("builds").join(id.trim_end()), name.into_owned()))
}

/// A build runs like its source, and records what the legacy manifest did if there is one.
fn check_build(file: &str, out: &str, legacy: Option<&Record>) -> Result<(), String> {
    let (dir, protocol) = published(out)?;
    let path = dir.join("build.json");
    let outer = fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
    let outer = assert_build_manifest(&outer);
    ensure(
        outer.get("entry")?.str()? == protocol && outer.get("kind")?.str()? == "protocol",
        || format!("the build is {outer}"),
    )?;
    let nested = read_json(&dir.join(outer.get("manifest")?.str()?))?;
    if let Some(legacy) = legacy {
        let new = recorded(&protocol, &nested)?;
        ensure(legacy.lines == new, || {
            format!("the manifest recorded {legacy} and records {new:?}")
        })?;
    }
    let seeded = |target: &str| passes(&["run", target, "--seed", SEED]);
    let source = seeded(file)?;
    let header = format!("protocol {protocol}");
    ensure(source.lines().any(|line| line == header), || {
        format!("the run printed {source}")
    })?;
    let home = format!("{out}/{protocol}");
    for build in [home.as_str(), dir.to_str().expect("UTF-8")] {
        let reloaded = seeded(build)?;
        ensure(reloaded == source, || {
            format!("the source printed {source} and its build {reloaded}")
        })?;
    }
    Ok(())
}

/// What the commands beside `build` say about a root that `build` settled as `built`.
fn check_commands(file: &str, built: &Built, build: &Stream) -> Result<(), String> {
    let complete = [&["check", file, "--all"], &PROFILE[..]].concat();
    match built {
        Built::Published => passes(&complete).map(drop),
        Built::Unsupported("L0460", _) => {
            passes(&complete)?;
            passes(&["run", file, "--seed", SEED]).map(drop)
        }
        Built::Unsupported(..) => {
            passes(&["check", file])?;
            for command in [&complete[..], &["run", file, "--seed", SEED]] {
                let (stream, _) = stream(command)?;
                let last = stream.stages.last().map(|(_, status)| status.as_str());
                ensure(
                    stream.status("lower") == "unsupported"
                        && last == Some("skipped")
                        && lowering_errors(&stream) == lowering_errors(build),
                    || format!("{} differs from the build: {stream:?}", command.join(" ")),
                )?;
            }
            Ok(())
        }
        Built::Rejected => {
            let (plain, _) = stream(&["check", file])?;
            let analysis = plain.stages.len();
            for command in [&complete[..], &["run", file, "--seed", SEED]] {
                let (stream, _) = stream(command)?;
                same_rejection(&plain, &stream, analysis)?;
            }
            same_rejection(&plain, build, analysis)
        }
    }
}

fn same_rejection(plain: &Stream, other: &Stream, analysis: usize) -> Result<(), String> {
    let told = |stream: &Stream| format!("{:?}", stream.diagnostics);
    let skipped = other.stages[analysis..].iter().all(|(_, s)| s == "skipped");
    ensure(
        !plain.ok
            && skipped
            && plain.stages[..] == other.stages[..analysis]
            && told(plain) == told(other),
        || {
            format!(
                "`check` reports {plain:?} and `{}` {other:?}",
                other.command
            )
        },
    )
}

fn inspect(frozen: &Frozen, name: &str) -> Result<(), String> {
    let scratch = Scratch::new();
    let new = scratch.path("new");
    let file = format!("examples/{name}");
    let old = frozen.get(name)?;
    let compiled = outcome(old)?;
    let (built, stream) = build(&file, &new)?;
    ensure(is_expected(name, &compiled, &built), || {
        format!(
            "expected {}, but `compile` gave {compiled:?} and `build` gives {built:?}",
            listed(name).map_or("one outcome for both".into(), |both| format!("{both:?}")),
        )
    })?;
    check_commands(&file, &built, &stream)?;
    if built == Built::Published {
        let legacy = (compiled == Compiled::Published).then_some(old);
        check_build(&file, &new, legacy)?;
    }
    Ok(())
}

fn report(roots: &[String], judge: impl Fn(&str) -> Result<(), String> + Sync) {
    let failures = judge_all(roots, |name| {
        judge(name).err().map(|what| format!("{name}: {what}"))
    });
    let failures: Vec<_> = failures.into_iter().flatten().collect();
    assert!(
        failures.is_empty(),
        "{} of {} roots:\n{}",
        failures.len(),
        roots.len(),
        failures.join("\n")
    );
}

#[test]
fn every_converted_root_builds_or_is_refused_for_a_listed_reason() {
    let roots = protocol_files(&repo_root().join(OLD_TEXTS));
    let unrecorded = UNRECORDED.iter().map(|(root, _)| root);
    let unavailable = UNAVAILABLE.iter().map(|(root, _)| root);
    let released = RELEASED.iter().map(|(root, _)| root);
    let gone: Vec<_> = (unrecorded.chain(unavailable).chain(released))
        .filter(|listed| !roots.iter().any(|root| root == *listed))
        .collect();
    assert!(gone.is_empty(), "listed without an example: {gone:?}");
    let frozen = Frozen::read("compile");
    assert_eq!(frozen.records.len(), roots.len());
    report(&roots, |name| inspect(&frozen, name));
}

/// What each root of `RELEASED` leaked: the statement, and the declaration that makes its operand
/// secret, with one that does not.
fn stopped_by(root: &str) -> (&'static str, Declaration, Declaration) {
    if root == "primitives/signed_dh_bip340.mb" {
        let statement = "let t = S.sign(ssk, \"dh\", e);";
        (
            statement,
            (BindingKind::Let, "e"),
            (BindingKind::Public, "e"),
        )
    } else {
        let statement = "Client -> Server: n;";
        (
            statement,
            (BindingKind::Nonce, "n"),
            (BindingKind::Let, "n"),
        )
    }
}

type Declaration = (BindingKind, &'static str);

fn declared((kind, name): Declaration) -> String {
    let keyword = match kind {
        BindingKind::Secret => "secret",
        BindingKind::Public => "public",
        BindingKind::Nonce => "nonce",
        BindingKind::Let => "let",
    };
    format!("{keyword} {name}")
}

fn with_public(root: &str, declaration: Declaration) -> String {
    format!("{root} with `{}`", declared(declaration))
}

fn old_text(root: &str) -> String {
    fs::read_to_string(repo_root().join(OLD_TEXTS).join(root)).expect("an old text")
}

/// E3: each kept error is at the statement that sends the nonce or signs the product, and the
/// first one is why `compile` stopped. The unified text releases that operand.
#[test]
fn only_a_sent_nonce_or_a_signed_product_stopped_compile() {
    let (leaks, compiled) = (Frozen::read("leaks"), Frozen::read("compile"));
    assert_eq!(leaks.records.len(), 2 * RELEASED.len());
    for (root, reason) in RELEASED {
        let (statement, from, to) = stopped_by(root);
        let old = old_text(root);
        assert_eq!(
            old.matches(&format!("{} = ", declared(from))).count(),
            1,
            "{root}"
        );
        let kept = leaks.get(root).unwrap();
        assert_eq!(kept.exit, 1, "{root}");
        let errors: Vec<Vec<_>> = (kept.lines.iter())
            .map(|line| line.splitn(3, " | ").collect())
            .collect();
        for error in &errors {
            let line: usize = error[0].parse().expect("a line");
            let found = old.lines().nth(line - 1).map(str::trim);
            assert_eq!((found, error[1]), (Some(statement), statement), "{root}");
        }
        let messages: Vec<_> = errors.iter().map(|error| error[2]).collect();
        assert_eq!(messages[0], reason, "{root}");
        assert_eq!(
            compiled.get(root).unwrap().lines,
            [format!("leaks {reason}")]
        );
        let challenge = "in `std/bip340.mb::bip340_challenge`";
        let is_signed = from.0 == BindingKind::Let;
        assert_eq!(messages.len(), if is_signed { 2 } else { 1 }, "{root}");
        assert!(messages[1..].iter().all(|m| m.ends_with(challenge)));
        let public = leaks.get(&with_public(root, to)).unwrap();
        assert_eq!((public.exit, public.lines.len()), (0, 0), "{root}");

        let file = format!("examples/{root}");
        let released = if is_signed {
            "let e = es * G;"
        } else {
            statement
        };
        let new = fs::read_to_string(repo_root().join(&file)).expect("an example");
        let line = new.lines().position(|line| line.trim() == released);
        let line = line.expect("the released statement") + 1;
        let audit = run_at_repo_root(&["audit", &file]);
        assert!(audit.status.success(), "{}", text(&audit));
        let audit = text(&audit);
        let release = format!("declassify {file}:{line}:");
        assert!(audit.contains(&release), "{release}\n{audit}");
    }
}

/// Each secrecy error in the code generated for a legacy protocol, as `leaks.txt` has it.
fn generated_leaks(protocol: &Protocol, old: &str) -> Vec<String> {
    let generated = generate(protocol).expect("generated code");
    let prepared = prepare(&generated).expect("typed code");
    (secrecy::check(prepared.program()).iter())
        .filter(|d| d.severity == Severity::Error)
        .map(|d| {
            let line = program_line(prepared.source(), d.span);
            let at = generated
                .span_at(line)
                .expect("a statement of the protocol");
            let line = at.line_col(old).0;
            let statement = old.lines().nth(line - 1).expect("a line").trim();
            format!("{line} | {statement} | {}", d.message)
        })
        .collect()
}

fn bindings(protocol: &mut Protocol) -> impl Iterator<Item = &mut BindingStmt> {
    let items = protocol.steps.iter_mut().flat_map(|step| &mut step.items);
    let stmts = items.filter_map(|item| match item {
        StepItem::RoleBlock(block) => Some(&mut block.stmts),
        StepItem::Send(_) => None,
    });
    stmts.flatten().filter_map(|stmt| match stmt {
        LocalStmt::Binding(binding) => Some(binding),
        LocalStmt::Assert(_) | LocalStmt::Set(_) => None,
    })
}

#[test]
fn the_legacy_generator_still_leaks_where_it_did() {
    let (leaks, trees) = (Frozen::read("leaks"), entries(TREES));
    for (root, _) in RELEASED {
        let (_, from, to) = stopped_by(root);
        let old = old_text(root);
        let entry = trees.iter().find(|entry| entry.name == root).unwrap();
        assert_eq!(entry.sha256, sha256_hex(old.as_bytes()), "{root}");
        let mut protocol = entry.tree().expect("a tree");
        let kept = leaks.get(root).unwrap();
        assert_eq!(generated_leaks(&protocol, &old), kept.lines, "{root}");

        let mut changed = 0;
        for binding in bindings(&mut protocol) {
            if (binding.kind, binding.name.name.as_str()) == from {
                binding.kind = to.0;
                changed += 1;
            }
        }
        assert_eq!(changed, 1, "{root}");
        let kept = leaks.get(&with_public(root, to)).unwrap();
        assert_eq!(generated_leaks(&protocol, &old), kept.lines, "{root}");
    }
}

#[test]
fn a_root_that_a_build_cannot_record_builds_without_those_declarations() {
    let roots: Vec<_> = (UNRECORDED.iter())
        .map(|(root, _)| root.to_string())
        .collect();
    report(&roots, |name| {
        let scratch = Scratch::new();
        let out = scratch.path("out");
        let file = format!("examples/{name}");
        let (_, refused) = build(&file, &out)?;
        let mut source = fs::read_to_string(repo_root().join(&file)).map_err(|e| e.to_string())?;
        let mut sites: Vec<_> = (refused.diagnostics.iter())
            .filter(|d| d.stage == "lower")
            .map(|d| d.site.as_ref().map(|site| (site.start, site.end)))
            .collect::<Option<_>>()
            .ok_or("a refusal without a site")?;
        sites.sort_unstable();
        for &(start, end) in sites.iter().rev() {
            let rest = source.split_off(end);
            source.truncate(start);
            source.push_str(rest.strip_prefix(';').unwrap_or(&rest));
        }
        let copy = scratch.path("root.mb");
        fs::write(&copy, source).map_err(|e| e.to_string())?;
        let (built, stream) = build(&copy, &out)?;
        ensure(built == Built::Published, || format!("{stream:?}"))?;
        check_build(&copy, &out, None)
    });
}

#[test]
fn a_changed_outcome_is_not_expected() {
    use Built::Unsupported;

    let (same, timed) = ("schnorr.mb", "timed/healing.mb");
    let refused = |places: &[Place]| Unsupported("L0460", places.to_vec());
    let goals = refused(&[(42, 5), (43, 5)]);
    for (name, compiled, built, expected) in [
        (same, Compiled::Published, Built::Published, true),
        (same, Compiled::Rejected, Built::Rejected, true),
        (same, Compiled::Published, Built::Rejected, false),
        (same, Compiled::Rejected, Built::Published, false),
        (same, Compiled::Published, goals.clone(), false),
        (timed, Compiled::Published, goals.clone(), true),
        (timed, Compiled::Published, Built::Published, false),
        (timed, Compiled::Rejected, goals, false),
        (timed, Compiled::Published, refused(&[(42, 5)]), false),
    ] {
        let found = is_expected(name, &compiled, &built);
        assert_eq!(found, expected, "{name}: {compiled:?} and {built:?}");
    }
}

/// H8: three examples with handlers, the members that a timeout starts, and the dispatches of a
/// run that only replays those timeouts and of one that also delivers what is sent.
const HANDLERS: [(&str, &[&str], [usize; 2]); 3] = [
    (
        "unified/commit_reveal.mb",
        &["Party[0]", "Party[1]", "Party[2]"],
        [3, 15],
    ),
    ("unified/jobs.mb", &["Coordinator"], [1, 3]),
    (
        "unified/reconstruct.mb",
        &["Holder[0]", "Holder[2]", "Holder[4]"],
        [3, 6],
    ),
];
const POLICIES: [&str; 2] = ["replay-v1", "fifo-v1"];

type Failure<'a> = (&'a str, &'a str, Option<Place>);

fn failures(stream: &Stream) -> Vec<Failure<'_>> {
    let place = |site: &Site| (site.line, site.column);
    (stream.diagnostics.iter().filter(|d| d.stage == "execute"))
        .map(|d| (&*d.code, &*d.message, d.site.as_ref().map(place)))
        .collect()
}

fn check_handlers(name: &str) -> Result<(), String> {
    let (_, starts, dispatches) = (HANDLERS.iter())
        .find(|(root, ..)| *root == name)
        .ok_or("an example with handlers that no run covers")?;
    let scratch = Scratch::new();
    let (out, list) = (scratch.path("out"), scratch.path("list.json"));
    let file = format!("examples/{name}");
    passes(&[&["check", &file, "--all"], &PROFILE[..]].concat())?;
    let (built, stopped) = build(&file, &out)?;
    ensure(built == Built::Published, || format!("{stopped:?}"))?;
    let (dir, protocol) = published(&out)?;
    let outer = read_json(&dir.join("build.json"))?;
    let nested = read_json(&dir.join(outer.get("manifest")?.str()?))?;
    ensure(
        nested.get("format")?.str()? == "milkybar-event-manifest-1"
            && *nested.get("policies")? == POLICIES.into_iter().collect::<Json>(),
        || format!("the event manifest is {nested}"),
    )?;

    let events: Vec<_> = (starts.iter())
        .map(|to| format!(r#"{{ "tick": 1, "to": "{to}", "on": "timeout" }}"#))
        .collect();
    let events = events.join(", ");
    let events = format!(r#"{{ "format": "milkybar-events-1", "events": [{events}] }}"#);
    fs::write(&list, events).map_err(|e| e.to_string())?;
    let home = format!("{out}/{protocol}");
    let targets = [file.as_str(), &home, dir.to_str().expect("UTF-8")];
    let run = |target: &str, policy: &[&str]| {
        stream(&[&["run", target, "--events", &list, "--seed", SEED], policy].concat())
    };
    for (policy, dispatches) in POLICIES.into_iter().zip(dispatches) {
        let selected = ["--policy", policy];
        let (source, printed) = run(&file, &selected)?;
        let is_delivered = policy == "fifo-v1";
        let ran = printed.lines().filter(|l| l.contains(". tick ")).count();
        let is_unmet = |(code, ..): &Failure| *code == "V0002";
        ensure(
            ran == *dispatches
                && printed.contains(&format!("  policy {policy}, "))
                && source.ok == is_delivered
                && failures(&source).iter().all(is_unmet),
            || format!("{policy} ran {ran} dispatches: {source:?}\n{printed}"),
        )?;
        for target in targets {
            let (loaded, reloaded) = run(target, &selected)?;
            ensure(
                reloaded == printed
                    && loaded.status("execute") == source.status("execute")
                    && failures(&loaded) == failures(&source),
                || format!("{policy}: {target} printed {reloaded}, not {printed}"),
            )?;
            if !is_delivered {
                let (_, unselected) = run(target, &[])?;
                ensure(unselected == printed, || {
                    format!("the default is not {policy}: {unselected}")
                })?;
            }
        }
    }
    Ok(())
}

#[test]
fn every_example_with_handlers_runs_like_its_build_under_both_policies() {
    let examples = repo_root().join("examples");
    let roots: Vec<_> = (protocol_files(&examples).into_iter())
        .filter(|name| {
            let source = fs::read_to_string(examples.join(name)).expect("an example");
            let mut lines = source.lines().map(str::trim_start);
            lines.any(|line| line.starts_with("on timeout") || line.starts_with("on receive"))
        })
        .collect();
    assert_eq!(roots, HANDLERS.map(|(root, ..)| root));
    report(&roots, check_handlers);
}
