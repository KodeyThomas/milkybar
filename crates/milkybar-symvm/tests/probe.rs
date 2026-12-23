#[path = "../../milkybar-cli/tests/common/old_text.rs"]
mod old_text;
#[path = "../../milkybar-proto/tests/common/replay.rs"]
mod replay;

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt::{Debug, Write};
use std::path::Path;

use milkybar_core::ast::{LocalStmt, Protocol, RoleBlock, StepItem};
use milkybar_core::attack::summary::{Check, Leaf, Message, Node as Term, NodeId, Part, Summary};
use milkybar_core::attack::{AttackOptions, attack_with_summary, compare_rules};
use milkybar_core::group::{self, twin};
use milkybar_lang::value::Value;
use milkybar_lang::{module, preview};
use milkybar_lower::{LoweredFunction, LoweredSet, Manifest};
use milkybar_proto::drive::{self, Executor, Rejection, Stop};
use milkybar_symvm::pin::PINS;
use milkybar_symvm::summary::summarize;
use milkybar_symvm::{Group, Input, Intrinsic, lift};
use milkybar_vm::{Event, Observer, Outcome, Profile, U256, VerifiedArtifact};
use rand_core::OsRng;
use replay::{Frontend, in_parallel};

fn profile() -> Profile {
    Profile {
        gas_schedule_id: 2,
        ..Profile::researcher(1_000_000_000_000)
    }
}

fn out(name: &str, text: &str) {
    let dir = std::env::var("EXPECT_OUT").expect("EXPECT_OUT");
    std::fs::write(Path::new(&dir).join(name), text).unwrap();
}

fn word(x: milkybar_lang::U256) -> U256 {
    U256(x.limbs)
}

fn kind(node: &impl Debug) -> String {
    let text = format!("{node:?}");
    let end = text.find(|c: char| c.is_ascii_digit() || c == '[' || c == '"');
    text[..end.unwrap_or(text.len())].to_string()
}

struct Seen<'a> {
    functions: &'a [LoweredFunction],
    seen: &'a mut BTreeSet<String>,
}

impl Observer for Seen<'_> {
    fn event(&mut self, event: Event) {
        match event {
            Event::Step { opcode, .. } => {
                self.seen.insert(format!("opcode {opcode:#04x}"));
            }
            Event::Precompile { op, mode, .. } => {
                self.seen.insert(format!("precompile {op:#04x} {mode}"));
            }
            Event::Call { target } => {
                let called = self.functions.iter().find(|f| f.vm_index == target);
                if let Some(f) = called.filter(|f| f.name.starts_with("std/")) {
                    self.seen.insert(format!("calls {}", f.name));
                }
            }
            _ => {}
        }
    }
}

fn intrinsics(artifact: &VerifiedArtifact, fs: &[LoweredFunction], g: &Group) -> Vec<Intrinsic> {
    PINS.iter()
        .filter(|p| p.group == g.pin_group())
        .filter_map(|p| {
            let f = (fs.iter()).find(|f| !f.is_wrapper && f.name == p.lowered_name())?;
            Some(Intrinsic {
                function: f.vm_index,
                meaning: p.meaning,
                body_sha256: Some(artifact.function_hash(f.vm_index)),
            })
        })
        .collect()
}

struct Lifts<'a> {
    entries: HashMap<&'a str, (&'a LoweredSet, &'a Manifest)>,
    group: Group,
    seen: BTreeSet<String>,
    calls: usize,
    lifted: usize,
}

impl Executor for Lifts<'_> {
    fn call(&mut self, symbol: &str, args: &[&[u8]]) -> Result<Vec<u8>, Stop> {
        let (set, manifest) = self.entries[symbol];
        let byte = |b: &u8| Value::Int(milkybar_lang::U256::from_u64(*b as u64));
        let values: Vec<Value> = (args.iter())
            .map(|a| Value::Array(a.iter().map(byte).collect()))
            .collect();
        let words = manifest.encode_args(&values).expect("entry arguments");
        let (entry, p) = (manifest.function_index, profile());
        let mut seen = Seen {
            functions: &set.functions,
            seen: &mut self.seen,
        };
        let outcome = (set.artifact)
            .execute_observed(entry, &words, &p, &mut seen)
            .expect("runs");
        let inputs: Vec<Input> = args.iter().map(|a| Input::Bytes(a.to_vec())).collect();
        self.calls += 1;
        let bound = intrinsics(&set.artifact, &set.functions, &self.group);
        match lift(&set.artifact, entry, &inputs, &self.group, &bound, &p).expect("runs") {
            Ok(l) => {
                self.lifted += 1;
                for (n, _) in &l.nodes {
                    self.seen.insert(format!("lift {}", kind(n)));
                }
                if !l.guards.is_empty() {
                    self.seen.insert("lift guards".into());
                }
            }
            Err(u) => {
                self.seen.insert(format!("unknown {:?}", u.reason));
            }
        }
        match outcome {
            Outcome::Success { output, .. } => Ok(output),
            Outcome::Revert { origin, output, .. } => {
                match manifest.rejection_tag_from_output(origin, &output) {
                    Some(tag) => Err(Stop::Reject(Rejection::Tag(tag.clone()))),
                    None => Err(Stop::Fault("REVERT without a tag".into())),
                }
            }
            other => Err(Stop::Fault(other.to_string())),
        }
    }
}

fn sources(frontend: Frontend) -> Vec<(String, String)> {
    let examples = replay::examples();
    if frontend == Frontend::Unified {
        return examples.into_iter().chain(replay::twins()).collect();
    }
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let mut found = Vec::new();
    for (name, _) in examples {
        let text = std::fs::read_to_string(old_text::legacy_form(&root.join(&name))).unwrap();
        if let Some(t) = twin(&text, group::Profile::SECP256K1).filter(|t| *t != text) {
            found.push((format!("{name}@secp256k1"), t));
        }
        found.push((name, text));
    }
    found
}

fn session(frontend: Frontend, source: &str) -> Result<(String, BTreeSet<String>), String> {
    let root = frontend.read(source)?;
    let (g, artifacts) = root.lowered(&profile()).ok_or("does not lower")?;
    let c = &g.curve;
    let generators: Vec<[U256; 2]> = c.generators.iter().map(|g| g.affine.map(word)).collect();
    let group = Group::new(word(c.order), c.descriptor.map(word), &generators).unwrap();
    let mut seen = BTreeSet::new();
    for set in artifacts.all() {
        for p in PINS.iter().filter(|p| p.group == group.pin_group()) {
            if (set.functions.iter()).any(|f| !f.is_wrapper && f.name == p.lowered_name()) {
                seen.insert(format!("pin {:?} {}", p.group, p.lowered_name()));
            }
        }
    }
    let mut exec = Lifts {
        entries: (artifacts.all())
            .flat_map(|set| (set.entries.iter()).map(move |m| (m.symbol.as_str(), (set, m))))
            .collect(),
        group,
        seen,
        calls: 0,
        lifted: 0,
    };
    let draws: Vec<[u8; 64]> = (0..g.draws.len())
        .map(|i| std::array::from_fn(|j| (i * 64 + j) as u8 ^ 0x5a))
        .collect();
    let _ = drive::run(&g, &mut exec, &draws, &mut |_, b| Some(b.to_vec()));
    let summary = summarize(&g, &artifacts, &profile(), 16);
    for leaf in summary.entries.iter().flat_map(|e| &e.paths) {
        for n in &leaf.nodes {
            exec.seen.insert(format!("summary {}", kind(n)));
        }
    }
    let line = format!(
        "{} calls, {} whole, summary gap {:?}",
        exec.calls, exec.lifted, summary.gap
    );
    Ok((line, exec.seen))
}

#[test]
fn coverage() {
    for frontend in [Frontend::Legacy, Frontend::Unified] {
        let sources = sources(frontend);
        let results = in_parallel(&sources, |(name, text)| {
            (name.clone(), session(frontend, text))
        });
        let results: BTreeMap<_, _> = results.into_iter().collect();
        let (mut names, mut seen) = (String::new(), BTreeMap::<String, (usize, String)>::new());
        for (name, result) in results {
            match result {
                Ok((line, own)) => {
                    let _ = writeln!(names, "{name}: {line}");
                    for s in own {
                        seen.entry(s).or_insert((0, name.clone())).0 += 1;
                    }
                }
                Err(why) => {
                    let _ = writeln!(names, "{name}: NO {}", why.replace('\n', " "));
                }
            }
        }
        out(&format!("names-{frontend:?}.txt"), &names);
        let seen: String = (seen.iter())
            .map(|(s, (n, first))| format!("{s} | {n}, first {first}\n"))
            .collect();
        out(&format!("seen-{frontend:?}.txt"), &seen);
    }
}

#[test]
fn library_tests() {
    let mut seen = BTreeSet::new();
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    for dir in ["lib/lang", "examples/lang"] {
        for entry in std::fs::read_dir(root.join(dir)).unwrap() {
            let file = entry.unwrap().file_name().into_string().unwrap();
            if !file.ends_with(".mb") {
                continue;
            }
            let path = match dir {
                "lib/lang" => format!("std/{file}"),
                _ => format!("{dir}/{file}"),
            };
            let loaded = preview::check(&path, |wanted| {
                module::std_file(wanted).or_else(|| std::fs::read_to_string(root.join(wanted)).ok())
            });
            let program = loaded.checked.unwrap().program;
            for test in milkybar_lower::lower_test_drivers(&program, &profile()) {
                let l = test.driver.unwrap();
                let mut seen = Seen {
                    functions: &l.functions,
                    seen: &mut seen,
                };
                (l.artifact
                    .execute_observed(l.entry, &[], &profile(), &mut seen))
                .unwrap();
            }
        }
    }
    let seen: String = seen.iter().map(|s| format!("{s}\n")).collect();
    out("seen-tests.txt", &seen);
}

const RISTRETTO255: &str = r#"import "std/ed25519.mb" as ed;
import "std/mb_ristretto255.mb" as g;
import "std/mb_wire.mb" as wire;

fn draws(b: [u8; 64]) -> [u8; 32] { return g::mbg_scalar_encode(g::mb_scalar_from_wide(b)); }
fn loads(b: [u8; 32]) -> [u8; 32] { return g::mbg_scalar_encode(g::mbg_scalar_from32(b)); }
fn decodes(b: [u8; 32]) -> [u8; 32] {
    let r = g::mb_scalar_decode(wire::mb_bytes32(b));
    assert(r.ok);
    return g::mbg_scalar_encode(r.v);
}
fn starts() -> [u8; 32] { return g::mbg_encode(ed::identity()); }
"#;

const SECP256K1: &str = r#"import "std/secp256k1.mb" as secp;
import "std/mb_secp256k1.mb" as g;
import "std/mb_wire.mb" as wire;

fn draws(b: [u8; 64]) -> [u8; 32] { return g::mbg_scalar_encode(g::mb_scalar_from_wide(b)); }
fn loads(b: [u8; 32]) -> [u8; 32] { return g::mbg_scalar_encode(g::mbg_scalar_from32(b)); }
fn decodes(b: [u8; 32]) -> [u8; 32] {
    let r = g::mb_scalar_decode(wire::mb_bytes32(b));
    assert(r.ok);
    return g::mbg_scalar_encode(r.v);
}
fn scales(k: [u8; 32]) -> [u8; 33] {
    return g::mbg_encode(g::mbg_mul(g::mbg_scalar_from32(k), secp::G));
}
"#;

#[test]
fn library_calls() {
    let mut text = String::new();
    for (example, source, functions) in [
        (
            "examples/schnorr.mb",
            RISTRETTO255,
            [("draws", 64), ("loads", 32), ("decodes", 32), ("starts", 0)],
        ),
        (
            "examples/groups/schnorr_secp256k1.mb",
            SECP256K1,
            [
                ("draws", 64),
                ("loads", 32),
                ("decodes", 32),
                ("scales", 32),
            ],
        ),
    ] {
        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../..")
            .join(example);
        let root = (Frontend::Unified.read(&std::fs::read_to_string(path).unwrap())).unwrap();
        let (record, _) = root.lower(&profile()).unwrap();
        let c = &record.curve;
        let generators: Vec<_> = c.generators.iter().map(|g| g.affine.map(word)).collect();
        let group = Group::new(word(c.order), c.descriptor.map(word), &generators).unwrap();
        let loaded = preview::check("main.mb", |path| match path {
            "main.mb" => Some(source.to_string()),
            _ => module::std_file(path),
        });
        let program = match loaded.checked {
            Ok(checked) => checked.program,
            Err(errors) => {
                let _ = writeln!(text, "{example}: {errors:?}");
                continue;
            }
        };
        for (function, len) in functions {
            let l = match milkybar_lower::lower_program(&program, function, &profile()) {
                Ok(l) => l,
                Err(errors) => {
                    let _ = writeln!(text, "{example} {function}: {errors:?}");
                    continue;
                }
            };
            for p in PINS.iter().filter(|p| p.group == group.pin_group()) {
                let found =
                    (l.functions.iter()).find(|f| !f.is_wrapper && f.name == p.lowered_name());
                if let Some(f) = found {
                    let same = l.artifact.function_hash(f.vm_index) == p.body_sha256;
                    let _ = writeln!(text, "{function}: {} pinned {same}", p.lowered_name());
                }
            }
            let inputs: Vec<Input> = match len {
                0 => Vec::new(),
                len => vec![Input::Bytes((0..len).map(|i| i as u8 % 13).collect())],
            };
            let bound = intrinsics(&l.artifact, &l.functions, &group);
            let lifted = lift(&l.artifact, l.entry, &inputs, &group, &bound, &profile());
            let _ = writeln!(text, "{function}: {lifted:?}\n");
        }
    }
    out("library.txt", &text);
}

fn expression(leaf: &Leaf, n: NodeId) -> String {
    let e = |n: &NodeId| expression(leaf, *n);
    match &leaf.nodes[n as usize] {
        Term::Add(a, b) => format!("Add({}, {})", e(a), e(b)),
        Term::Sub(a, b) => format!("Sub({}, {})", e(a), e(b)),
        Term::Mul(a, b) => format!("Mul({}, {})", e(a), e(b)),
        Term::PointAdd(a, b) => format!("PointAdd({}, {})", e(a), e(b)),
        Term::Eq(a, b) => format!("Eq({}, {})", e(a), e(b)),
        Term::Neg(a) => format!("Neg({})", e(a)),
        Term::Inv(a) => format!("Inv({})", e(a)),
        Term::PointDbl(a) => format!("PointDbl({})", e(a)),
        Term::PointNeg(a) => format!("PointNeg({})", e(a)),
        Term::Not(a) => format!("Not({})", e(a)),
        Term::NonZero(a) => format!("NonZero({})", e(a)),
        Term::Pow(a, k) => format!("Pow({}, {k})", e(a)),
        Term::Slice(a, i, j) => format!("Slice({}, {i}, {j})", e(a)),
        Term::Msm(terms) => {
            let terms: Vec<_> = (terms.iter()).map(|(k, p)| e(k) + "*" + &e(p)).collect();
            format!("Msm({})", terms.join(" + "))
        }
        Term::Cat(xs) => format!("Cat({})", xs.iter().map(e).collect::<Vec<_>>().join(", ")),
        Term::Hash { scalar, tag, items } => {
            let items: Vec<_> = (items.iter())
                .map(|(k, x)| format!("{k}:{}", e(x)))
                .collect();
            format!("Hash({scalar}, {tag}, {})", items.join(", "))
        }
        leaf => format!("{leaf:?}"),
    }
}

fn rendered(s: &Summary) -> String {
    let mut lines = Vec::new();
    for e in &s.entries {
        for (k, leaf) in e.paths.iter().enumerate() {
            let at = format!("{} {} {:?} path {k}", e.symbol, e.role, e.part);
            lines.push(at.clone());
            for (var, n) in &leaf.writes {
                lines.push(format!("{at}: write {var} = {}", expression(leaf, *n)));
            }
            for (i, (n, want, check)) in leaf.constraints.iter().enumerate() {
                let check = match check {
                    Check::Protocol(_) => "protocol",
                    Check::Decode => "decode",
                    Check::Encode => "encode",
                };
                let value = expression(leaf, *n);
                lines.push(format!("{at}: check {i} {check} {want} {value}"));
            }
            for (n, want) in &leaf.guards {
                lines.push(format!("{at}: guard {want} {}", expression(leaf, *n)));
            }
        }
    }
    lines.extend(s.messages.iter().map(|m| format!("{m:?}")));
    lines.extend(s.origins.iter().map(|o| format!("{o:?}")));
    lines.push(format!("gap {:?}", s.gap));
    lines.sort();
    lines.join("\n") + "\n"
}

const INTERACTIVE: &str = r"protocol T { group G = Ristretto255; group H = Ristretto255;
  role P { secret x = random(Scalar); secret y = random(Scalar); public X = x * G; public Z = y * H; }
  role V { knows P.X; knows P.Z; }
  step commit { P { nonce k = random(Scalar); let R = k * G; } P -> V: R; }
  step challenge { V { let c = random(Scalar); } V -> P: c; }
  step respond { P { let s = k + c * x; } P -> V: s; }
  verify V { assert s * G == R + c * X; }
  threat { sessions P = 1, V = 1; network active; }
  goal soundness V accepts => knows P.x; }";

fn send_known(
    proto: &mut Protocol,
    summary: &mut Summary,
    [from, to, var]: [&str; 3],
    is_decoded: bool,
) {
    let sends = |item: &StepItem| matches!(item, StepItem::Send(s) if s.from.name == from && s.to.name == to);
    let step = (proto.steps.iter_mut())
        .find(|s| s.items.iter().any(sends))
        .expect("a message");
    let at = step.items.iter().rposition(sends).unwrap();
    let mut again = step.items[at].clone();
    if let StepItem::Send(send) = &mut again {
        send.vars[0].name = var.to_string();
    }
    step.items.insert(at + 1, again);
    summary.messages.push(Message {
        from: from.to_string(),
        to: to.to_string(),
        var: var.to_string(),
        known: false,
    });
    let received = Part::Step(step.name.name.clone());
    let entry = (summary.entries.iter_mut())
        .find(|e| e.role == to && e.part == received)
        .expect("the entry that receives");
    for leaf in &mut entry.paths {
        leaf.writes
            .push((var.to_string(), leaf.nodes.len() as NodeId));
        leaf.nodes.push(Term::Inbox(var.to_string()));
        if is_decoded {
            let valid = (leaf.nodes.len() as NodeId, true, Check::Decode);
            leaf.constraints.push(valid);
            leaf.nodes.push(Term::True);
        }
    }
}

fn draw_again(proto: &mut Protocol, summary: &mut Summary, [role, drawn, var]: [&str; 3]) {
    let blocks = proto.steps.iter().flat_map(|s| &s.items);
    let mut draw = blocks
        .filter_map(|item| match item {
            StepItem::RoleBlock(block) if block.role.name == role => Some(block),
            _ => None,
        })
        .find_map(|block| {
            let binds = |s: &&LocalStmt| matches!(s, LocalStmt::Binding(b) if b.name.name == drawn);
            let binding = block.stmts.iter().find(binds)?;
            Some(RoleBlock {
                stmts: vec![binding.clone()],
                ..block.clone()
            })
        })
        .expect("a draw");
    if let LocalStmt::Binding(binding) = &mut draw.stmts[0] {
        binding.name.name = var.to_string();
    }
    let sends = |item: &StepItem| matches!(item, StepItem::Send(s) if s.to.name == role && s.vars.iter().any(|v| v.name == var));
    let step = (proto.steps.iter_mut())
        .find(|s| s.items.iter().any(sends))
        .expect("a message");
    step.items.push(StepItem::RoleBlock(draw));
    let received = Part::Step(step.name.name.clone());
    let entry = (summary.entries.iter_mut())
        .find(|e| e.role == role && e.part == received)
        .expect("the entry that receives");
    for leaf in &mut entry.paths {
        let n = leaf.nodes.len() as NodeId;
        leaf.nodes.push(Term::Draw {
            var: var.to_string(),
            bytes: None,
        });
        let write = leaf.writes.iter_mut().find(|w| w.0 == var);
        write.expect("a write").1 = n;
    }
}

type Mutation = fn(&mut Protocol, &mut Summary);

#[test]
fn mutants() {
    let example = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../examples/corpus/commit_reveal_trusted_ok.mb");
    let commit = std::fs::read_to_string(example).unwrap();
    let cases: [(&str, String, &str, &str, Mutation); 3] = [
        (
            "import",
            commit,
            "Bob: blind;",
            "Bob: blind; Alice -> Bob: commitment;",
            |p, s| send_known(p, s, ["Alice", "Bob", "commitment"], false),
        ),
        (
            "statement",
            INTERACTIVE.into(),
            "P -> V: R;",
            "P -> V: X; P -> V: R;",
            |p, s| send_known(p, s, ["P", "V", "X"], true),
        ),
        (
            "response",
            INTERACTIVE.into(),
            "P -> V: s;",
            "P -> V: s; V { let s = random(Scalar); }",
            |p, s| draw_again(p, s, ["V", "c", "s"]),
        ),
    ];
    let mut text = String::new();
    for (name, base, from, to, mutation) in cases {
        let changed = base.replace(from, to);
        assert_ne!(changed, base);
        let read = |frontend: Frontend, source: &str| {
            let root = frontend.read(source)?;
            let (g, artifacts) = root.lower(&profile())?;
            let summary = summarize(&g, &artifacts, &profile(), 16);
            Ok::<_, String>((root.protocol().clone(), summary))
        };
        let refused = read(Frontend::Unified, &changed).err();
        let _ = writeln!(text, "== {name}: unified {refused:?}");
        let mut show = |what: &str, proto: &Protocol, summary: &Summary| {
            let options = AttackOptions::default();
            let report = attack_with_summary(proto, summary, None, &options, &mut OsRng);
            let results = report.map(|r| {
                let results = r.results.into_iter();
                results.map(|g| (g.goal, g.verdict)).collect::<Vec<_>>()
            });
            let rules = compare_rules(proto, summary);
            out(&format!("mutant-{name}-{what}.txt"), &rendered(summary));
            let _ = writeln!(text, "{what}\n  {results:?}");
            for r in rules {
                let _ = writeln!(text, "  {r:?}");
            }
        };
        match read(Frontend::Legacy, &changed) {
            Ok((proto, summary)) => show("legacy", &proto, &summary),
            Err(why) => out(&format!("mutant-{name}-legacy.txt"), &why),
        }
        let (mut proto, mut summary) = read(Frontend::Unified, &base).unwrap();
        show("base", &proto, &summary);
        mutation(&mut proto, &mut summary);
        show("made", &proto, &summary);
    }
    out("mutants.txt", &text);
}
