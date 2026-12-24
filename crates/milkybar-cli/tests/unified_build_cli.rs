mod common;
#[path = "../src/json.rs"]
#[allow(dead_code)]
mod json;
#[path = "common/stream.rs"]
#[allow(dead_code)]
mod stream;

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Output;

use common::{repo_root, run_in, temp_path, text};
use json::Json;
use milkybar_lang::{module, preview};
use milkybar_lower::Lowerer;
use milkybar_proto::manifest::{artifact_path, direct_to_json, sha256_hex};
use milkybar_proto::plan;
use milkybar_vm::Profile;
use stream::{Stream, assert_build_manifest};

struct Workspace(PathBuf);

impl Drop for Workspace {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

impl Workspace {
    fn new(name: &str, files: &[(&str, &str)]) -> Self {
        let ws = Self(temp_path("unified-build", name));
        fs::create_dir_all(&ws.0).unwrap();
        for (path, text) in files {
            ws.write(path, text);
        }
        ws
    }

    fn write(&self, path: &str, text: &str) {
        let path = self.0.join(path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, text).unwrap();
    }

    fn run(&self, command: &str) -> Output {
        run_in(&self.0, &command.split_whitespace().collect::<Vec<_>>())
    }

    fn passes(&self, command: &str) -> String {
        let out = self.run(command);
        assert_eq!(out.status.code(), Some(0), "{command}: {}", text(&out));
        text(&out)
    }

    fn fails(&self, command: &str) -> String {
        let out = self.run(command);
        assert_eq!(out.status.code(), Some(1), "{command}: {}", text(&out));
        text(&out)
    }

    fn stream(&self, command: &str) -> Stream {
        let out = self.run(&format!("{command} --json"));
        let stdout = String::from_utf8(out.stdout.clone()).unwrap();
        let stream = stream::read(&stdout).unwrap_or_else(|e| panic!("{command}: {e}\n{stdout}"));
        assert_eq!(out.status.success(), stream.ok, "{command}: {}", text(&out));
        stream
    }

    fn build(&self, root: &str, entry: &str) -> Built<'_> {
        self.passes(&format!("build {root} --entry {entry} --out o"));
        self.selected(&format!("o/{entry}"))
    }

    fn selected(&self, home: &str) -> Built<'_> {
        let id = fs::read_to_string(self.0.join(home).join("current")).unwrap();
        Built {
            ws: self,
            dir: format!("{home}/builds/{}", id.trim_end()),
        }
    }

    fn files(&self, dir: &str) -> BTreeMap<PathBuf, Vec<u8>> {
        let mut found = BTreeMap::new();
        let mut pending = vec![self.0.join(dir)];
        while let Some(dir) = pending.pop() {
            for entry in fs::read_dir(dir).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    pending.push(path);
                } else {
                    let bytes = fs::read(&path).unwrap();
                    found.insert(path, bytes);
                }
            }
        }
        found
    }
}

struct Built<'a> {
    ws: &'a Workspace,
    dir: String,
}

impl Built<'_> {
    fn path(&self, file: &str) -> PathBuf {
        self.ws.0.join(&self.dir).join(file)
    }

    fn bytes(&self, file: &str) -> Vec<u8> {
        fs::read(self.path(file)).unwrap_or_else(|e| panic!("{file}: {e}"))
    }

    fn text(&self, file: &str) -> String {
        String::from_utf8(self.bytes(file)).unwrap()
    }

    fn exec(&self, artifact: &str, options: &str) -> (Option<i32>, String) {
        let command = format!("lower exec {}/{artifact}.mbvm {options}", self.dir);
        let out = self.ws.run(&command);
        let shown = text(&out);
        assert!(
            !shown.contains("HOLDS") && !shown.contains("VIOLATED"),
            "{shown}"
        );
        (out.status.code(), shown)
    }

    fn returns(&self, artifact: &str, options: &str, result: &str) {
        let (code, shown) = self.exec(artifact, &format!("--profile default {options}"));
        assert_eq!(code, Some(0), "{shown}");
        for line in ["outcome: RETURN", "class: RETURN", result] {
            assert!(shown.lines().any(|l| l == line), "{line}\n{shown}");
        }
    }

    fn stops(&self, artifact: &str, options: &str, needles: &[&str]) {
        let (code, shown) = self.exec(artifact, options);
        assert_eq!(code, Some(1), "{shown}");
        for needle in needles {
            assert!(shown.contains(needle), "{needle}\n{shown}");
        }
    }
}

fn source(path: &str) -> String {
    fs::read_to_string(repo_root().join(path)).unwrap()
}

fn setup_draw() -> String {
    format!("--entry Prover_setup --arg 0x{}", "01".repeat(64))
}

#[test]
fn a_hash_entry_returns_the_published_digest() {
    let root = "import \"std/keccak.mb\" as keccak;
import \"std/sha256.mb\" as sha256;
pub fn keccak_empty() -> [u8; 32] { return keccak::keccak_256(b\"\"); }
pub fn sha256_block(m: [u8; 32]) -> [u8; 32] {
    return sha256::sha256_final(sha256::sha256_update_arr32(sha256::sha256_init(), m));
}
";
    let ws = Workspace::new("digests", &[("main.mb", root)]);
    let keccak = ws.build("main.mb", "keccak_empty");
    keccak.returns(
        "keccak_empty",
        "",
        "result: 0xc5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470",
    );
    let (_, shown) = keccak.exec("keccak_empty", "--profile default");
    for needle in [
        "profile_version=1 name=default",
        "gas_used: ",
        "gas_limit: 10000000000",
    ] {
        assert!(shown.contains(needle), "{needle}\n{shown}");
    }
    let sha256 = ws.build("main.mb", "sha256_block");
    sha256.returns(
        "sha256_block",
        &format!("--arg 0x{}", "00".repeat(32)),
        "result: 0x66687aadf862bd776c8fc18b8e9f8e20089714856ee233b3902a591d0d5f2925",
    );
    for (argument, message) in [
        ("\u{1f600}", "character 1 is not a hex digit"),
        ("a\u{1f600}b", "character 2 is not a hex digit"),
        ("0x0", "hex value has an odd number of digits"),
        ("0x00", "expected exactly 32 byte(s), got 1"),
    ] {
        let options = format!("--profile default --arg {argument}");
        let (code, shown) = sha256.exec("sha256_block", &options);
        assert_eq!(code, Some(1), "{shown}");
        assert!(shown.contains(message), "{shown}");
        assert!(!shown.contains("panicked"), "{shown}");
        assert!(!shown.contains("outcome:"), "{shown}");
    }
}

#[test]
fn an_entry_returns_traps_or_runs_out_of_gas_under_the_chosen_profile() {
    let private = source("examples/lang/keccak_flat.mb");
    let public = private.replace("fn zero_state_lane", "pub fn zero_state_lane");
    assert_ne!(public, private);
    let ws = Workspace::new("lanes", &[("flat.mb", &public)]);
    for engine in ["", " --interpreter"] {
        let shown = ws.passes(&format!("test flat.mb{engine}"));
        for needle in [
            "ok: keccak-f[1600] zero state (",
            "ok: keccak-f[1600] pattern state (",
            "summary: 2 test(s) passed, 0 failed",
        ] {
            assert!(shown.contains(needle), "{needle}\n{shown}");
        }
    }

    let built = ws.build("flat.mb", "zero_state_lane");
    let lane = "zero_state_lane";
    built.returns(lane, "--arg 0", "result: 17376452488221285863");
    built.stops(
        lane,
        "--profile default --arg 25",
        &["outcome: TRAP User(2)", "class: UNKNOWN"],
    );
    built.stops(
        lane,
        "--profile custom --gas 10 --arg 0",
        &[
            "name=custom",
            "gas_limit=10",
            "outcome: OutOfGas",
            "class: UNKNOWN",
        ],
    );
    built.stops(lane, "--arg 0", &["--profile is required"]);
    built.stops(
        lane,
        "--profile default --gas 1000000 --arg 0",
        &["takes no limit overrides"],
    );
    built.stops(
        lane,
        "--profile custom --stack 1 --arg 0",
        &["the declared profile cannot verify the artifact"],
    );
    let (code, shown) = built.exec(lane, "--profile researcher --gas 10000000 --arg 0");
    assert_eq!(code, Some(0), "{shown}");
    for needle in [
        "name=researcher",
        "gas_limit=10000000",
        "memory_bytes=4294967296",
    ] {
        assert!(shown.contains(needle), "{needle}\n{shown}");
    }
}

#[test]
fn a_false_assertion_of_an_entry_is_a_rejection() {
    let root = "pub fn f(x: u8) -> u8 {\n    assert(x != 0u8);\n    return x;\n}\n";
    let ws = Workspace::new("reject", &[("main.mb", root)]);
    let built = ws.build("main.mb", "f");
    built.stops(
        "f",
        "--profile default --arg 0",
        &[
            "outcome: REVERT",
            "class: REJECTION",
            "assert in f at line 2",
        ],
    );
    built.returns("f", "--arg 7", "result: 7");
}

#[test]
fn a_function_build_holds_the_verified_code_of_its_entry() {
    let root = "pub fn add(a: u64, b: u64) -> u64 {\n    return a + b;\n}\n";
    let ws = Workspace::new("artifact", &[("main.mb", root)]);
    let built = ws.build("main.mb", "add");
    let bytes = built.bytes("add.mbvm");
    assert_eq!(&bytes[..4], b"MBVM");
    let profile = Profile::default_profile();
    milkybar_vm::verify(&bytes, &profile, None).expect("the artifact verifies");

    let loaded = preview::check("main.mb", |path| (path == "main.mb").then(|| root.into()));
    let checked = loaded.checked.expect("the root checks");
    let lowered = Lowerer::new(&checked.program)
        .function("add", &profile)
        .expect("the entry lowers");
    assert_eq!(bytes, lowered.bytes);

    let (code, shown) = built.exec("add", "--profile default --arg 2 --arg 3");
    assert_eq!(code, Some(0), "{shown}");
    assert!(shown.contains("result: 5"), "{shown}");
    let hash: String = (lowered.artifact.artifact_hash().iter())
        .map(|b| format!("{b:02x}"))
        .collect();
    assert!(shown.contains(&format!("sha256={hash}")), "{shown}");
}

#[test]
fn a_false_or_unsupported_test_fails_the_command() {
    let failing = "fn inc(x: u64) -> u64 { return x + 1u64; }
test \"passes\" { assert(inc(1u64) == 2u64); }
test \"fails\" { assert(inc(1u64) == 3u64); }
";
    let buffered = "struct Msg { body: bytes }
test \"bytes field\" {
    let m = Msg { body: b\"a\" };
    assert(len(m.body) == 1u64);
}
";
    let ws = Workspace::new(
        "tests",
        &[("failing.mb", failing), ("buffered.mb", buffered)],
    );
    for engine in ["", " --interpreter"] {
        let shown = ws.fails(&format!("test failing.mb{engine}"));
        for needle in [
            "ok: passes (",
            "FAIL fails (",
            "summary: 1 test(s) passed, 1 failed",
        ] {
            assert!(shown.contains(needle), "{engine}: {needle}\n{shown}");
        }
        let stream = ws.stream(&format!("test failing.mb{engine}"));
        let sites = stream.sites();
        assert_eq!(sites.len(), 1, "{stream:?}");
        assert_eq!((sites[0].1, sites[0].2), ("V0002", 3), "{stream:?}");
    }
    ws.passes("test buffered.mb --interpreter");
    let stream = ws.stream("test buffered.mb");
    assert_eq!(stream.status("lower"), "unsupported", "{stream:?}");
    assert_eq!(stream.status("test"), "skipped", "{stream:?}");
}

#[test]
fn a_secret_condition_stops_a_function_build_and_a_warning_does_not() {
    let branch = "pub fn f(k: secret u256) -> u256 {
    if k == 0u256 {
        return 1u256;
    }
    return k;
}
";
    let released = "pub fn g() -> u256 {\n    return declassify(7u256, \"a constant\");\n}\n";
    let ws = Workspace::new(
        "secrecy",
        &[("branch.mb", branch), ("released.mb", released)],
    );
    for command in [
        "check branch.mb",
        "test branch.mb",
        "build branch.mb --entry f --out o",
    ] {
        let stream = ws.stream(command);
        assert_eq!(
            stream.sites(),
            [("secrecy", "L0401", 2, 8)],
            "{command}: {stream:?}"
        );
        let message = &stream.diagnostics[0].message;
        assert!(
            message.contains("the `if` condition depends on a secret"),
            "{message}"
        );
    }
    assert!(!ws.0.join("o").exists());

    let shown = ws.passes("check released.mb --json");
    for count in ["\"errors\":0,", "\"warnings\":1}"] {
        assert!(shown.contains(count), "{count}\n{shown}");
    }
    let stream = ws.stream("build released.mb --entry g --out o");
    assert_eq!(stream.diagnostics[0].code, "L0412", "{stream:?}");
    ws.selected("o/g").returns("g", "", "result: 7");
}

const ROOT: &str = "import \"lib/math.mb\" as m;
pub fn twice(x: u64) -> u64 { return m::double(x); }
pub fn halve(x: u64) -> u64 { return m::half(x); }
test \"root\" { assert(twice(3u64) == 6u64); }
";

const MATH: &str = "pub fn double(x: u64) -> u64 { return x + x; }
pub fn half(x: u64) -> u64 {
    assert(x % 2u64 == 0u64);
    return x / 2u64;
}
test \"imported, never run\" { assert(false); }
";

#[test]
fn an_entry_calls_an_imported_module_whose_tests_never_run() {
    let ws = Workspace::new("modules", &[("main.mb", ROOT), ("lib/math.mb", MATH)]);
    for engine in ["", " --interpreter"] {
        let shown = ws.passes(&format!("test main.mb{engine}"));
        assert!(shown.contains("ok: root ("), "{shown}");
        assert!(!shown.contains("never run"), "{shown}");
    }
    let ir = ws.passes("inspect main.mb --ir");
    assert!(ir.contains("lib/math.mb::double"), "{ir}");

    let twice = ws.build("main.mb", "twice");
    twice.returns("twice", "--arg 21", "result: 42");
    let halve = ws.build("main.mb", "halve");
    halve.returns("halve", "--arg 8", "result: 4");
    halve.stops(
        "halve",
        "--profile default --arg 3",
        &["rejection: assert in lib/math.mb::half at line 3 in lib/math.mb"],
    );
    let sidecar = Json::parse(&halve.text("halve.mbvm.manifest.json")).unwrap();
    assert_eq!(sidecar.get("source_path").unwrap().str(), Ok("main.mb"));

    let stream = ws.stream("build main.mb --entry lib/math.mb::double --out imported");
    assert_eq!(stream.status("resolve"), "failed", "{stream:?}");
    assert_eq!(stream.diagnostics[0].code, "L0461", "{stream:?}");
    assert!(!ws.0.join("imported").exists());
}

#[test]
fn a_diagnostic_names_the_file_of_its_module() {
    let unknown = MATH.replace("x + x", "x + y");
    let ws = Workspace::new(
        "module-errors",
        &[
            ("main.mb", ROOT),
            ("lib/math.mb", &unknown),
            ("gone.mb", "import \"lib/gone.mb\" as g;\n"),
            (
                "private.mb",
                "import \"std/sha256.mb\" as s;
fn f() -> u32 { return s::sha256_rotr(1u32, 2u64); }
",
            ),
        ],
    );
    let stream = ws.stream("check main.mb");
    assert_eq!(stream.sites(), [("resolve", "L0203", 1, 43)]);
    let unknown = &stream.diagnostics[0];
    assert_eq!(unknown.message, "unknown variable or constant `y`");
    assert_eq!(unknown.site.as_ref().unwrap().path, "lib/math.mb");
    let shown = ws.fails("check main.mb");
    assert!(shown.contains("--> lib/math.mb:1:43"), "{shown}");

    let stream = ws.stream("check gone.mb");
    assert_eq!(stream.sites(), [("resolve", "L0440", 1, 1)]);
    let shown = ws.fails("check gone.mb");
    assert!(shown.contains("--> gone.mb:1:"), "{shown}");

    let stream = ws.stream("check private.mb");
    let [refused] = &stream.diagnostics[..] else {
        panic!("{stream:?}")
    };
    assert_eq!((&*refused.stage, &*refused.code), ("resolve", "L0445"));
    assert_eq!(refused.site.as_ref().unwrap().path, "private.mb");
    assert_eq!(refused.related[0].path, "std/sha256.mb");
}

#[test]
fn a_local_std_directory_replaces_no_library_module() {
    let near = "pub fn which() -> u8 { return 1u8; }\n";
    let nested = "pub fn which() -> u8 { return 2u8; }\n";
    let names = "import \"sha256.mb\" as near;
import \"./std/sha256.mb\" as nested;
import \"std/sha256.mb\" as library;
import \"std/hmac_sha256.mb\" as hmac;
test \"names\" {
    assert(near::which() == 1u8);
    assert(nested::which() == 2u8);
    assert(library::sha256_msg(b\"\")[0] == 0xe3u8);
    assert(declassify(hmac::mac(b\"\", b\"\")[0], \"a test vector is public\") == 0xb6u8);
}
";
    let root = ROOT.replace("lib/math.mb", "math.mb");
    let ws = Workspace::new(
        "local-std",
        &[
            ("names.mb", names),
            ("sha256.mb", near),
            ("std/sha256.mb", nested),
            ("std/main.mb", &root),
            ("std/math.mb", MATH),
        ],
    );
    for engine in ["", " --interpreter"] {
        for (file, name) in [("names.mb", "names"), ("std/main.mb", "root")] {
            let shown = ws.passes(&format!("test {file}{engine}"));
            assert!(shown.contains(&format!("ok: {name} (")), "{shown}");
        }
    }
    ws.build("std/main.mb", "twice")
        .returns("twice", "--arg 21", "result: 42");
}

const REUSED_NONCE: &str = "protocol N {
    group G = Ristretto255;
    role P { secret x = random(Scalar); public X = x * G; nonce k = random(Scalar); }
    role V { knows P.X; }
    step commit { P { let R = k * G; } P -> V: R; }
    step challenge { V { let c = random(Scalar); } V -> P: c; }
    step respond { P { let s = k + c * x; } P -> V: s; }
    verify V { assert s * G == R + c * X; }
    threat { sessions P = 2, V = 2; network active; }
}
";

#[test]
fn a_protocol_with_an_error_is_never_published() {
    let text_value = "protocol T {
  role A {
    let a = 1;
    let s = \"x\";
  }
}
";
    let ws = Workspace::new(
        "refused",
        &[("text.mb", text_value), ("nonce.mb", REUSED_NONCE)],
    );
    let stream = ws.stream("build text.mb --out o");
    let refused = &stream.diagnostics[0];
    assert_eq!(refused.code, "L0460", "{stream:?}");
    assert_eq!(refused.site.as_ref().unwrap().line, 4, "{stream:?}");
    assert_eq!(stream.status("publish"), "skipped");
    assert!(!ws.0.join("o").exists());

    for profile in ["default", "researcher --gas 1000000000"] {
        let stream = ws.stream(&format!("build nonce.mb --out o --profile {profile}"));
        assert_eq!(stream.status("secrecy"), "failed", "{stream:?}");
        let mut reused = stream.diagnostics.iter().filter(|d| d.code == "M0502");
        let message = &reused.next().expect("the reused nonce").message;
        assert!(
            message.contains("all 2 sessions of `P` reuse it"),
            "{message}"
        );
        assert!(reused.next().is_none(), "{stream:?}");
        assert_eq!(stream.status("publish"), "skipped");
        assert!(!ws.0.join("o").exists());
    }
}

#[test]
fn a_profile_is_checked_before_the_root_of_a_build_is_read() {
    let ws = Workspace::new("profiles", &[]);
    for (options, message) in [
        ("--profile researcher", "needs --gas N"),
        ("--profile default --gas 1", "takes no --gas"),
        ("--profile bogus", "unknown profile 'bogus'"),
        ("--profile researcher --gas 0", "invalid profile"),
        (
            "--profile researcher --gas 9223372036854775808",
            "invalid profile",
        ),
        ("--profile researcher --gas 0x10", "non-negative integer"),
        ("--emit-source-only", "unknown flag '--emit-source-only'"),
        ("--legacy-sidecars", "unknown flag '--legacy-sidecars'"),
    ] {
        let shown = ws.fails(&format!("build absent.mb --out o {options}"));
        assert!(shown.contains(message), "{options}: {shown}");
        assert!(!shown.contains("failed to read"), "{options}: {shown}");
        assert!(!ws.0.join("o").exists(), "{options}");
    }
}

fn field<'a>(json: &'a Json, key: &str) -> &'a str {
    json.get(key).and_then(Json::str).unwrap()
}

fn items<'a>(json: &'a Json, key: &str) -> &'a [Json] {
    json.get(key).and_then(Json::arr).unwrap()
}

fn named<'a>(rows: &'a [Json], key: &str, name: &str) -> &'a Json {
    let row = rows.iter().find(|row| field(row, key) == name);
    row.unwrap_or_else(|| panic!("no {key} `{name}`"))
}

#[test]
fn a_protocol_build_records_one_artifact_per_role_with_its_layout() {
    let schnorr = source("examples/schnorr.mb");
    let ws = Workspace::new("layout", &[("schnorr.mb", &schnorr)]);
    let built = ws.build("schnorr.mb", "Schnorr");
    let outer = assert_build_manifest(&built.text("build.json"));
    assert_eq!(field(&outer, "isa"), "vm-isa-2");
    assert_eq!(field(&outer, "gas_schedule"), "mb-vm-gas-v2");

    let manifest = built.text("Schnorr.manifest.json");
    let digest = sha256_hex(schnorr.as_bytes());
    for needle in [
        "\"format\": \"milkybar-proto-manifest-5\"",
        "\"group\": \"Ristretto255\",\n    \"encoding\": \"ristretto255\",\n    \"hash\": \"sha256\",",
        "\"shape\": \"twisted-edwards\"",
        "\"encoding\": \"e2f2ae0a6abc4e71a884a961c500515f58e30b6aa582dd8db6a65945e08d2d76\"",
        "\"isa\": \"vm-isa-2\"",
        "\"gas_schedule\": \"mb-vm-gas-v2\"",
        "\"profile\": { \"name\": \"default\", \"gas_limit\": ",
        "\"randomness\": { \"draw_len\": 64, \"Scalar\": \"wide-reduce-le64\", \"Bytes\": \"first-32\" }",
        &format!("\"source_sha256\": \"{digest}\""),
    ] {
        assert!(manifest.contains(needle), "missing {needle} in\n{manifest}");
    }
    let manifest = Json::parse(&manifest).unwrap();
    let file = &items(&manifest, "files")[0];
    assert_eq!(field(file, "path"), "schnorr.mb");
    assert_eq!(
        file.get("end").and_then(Json::num),
        Ok(schnorr.len() as u64)
    );

    let messages = items(&manifest, "messages");
    let sent = named(messages, "var", "R");
    assert_eq!(field(sent, "type"), "Point");
    assert_eq!(field(sent, "encoding"), "point-ristretto255");
    assert_eq!(sent.get("len").and_then(Json::num), Ok(32));
    let known = named(messages, "var", "X");
    assert_eq!(known.get("authenticated"), Ok(&Json::Bool(true)));

    let roles = items(&manifest, "roles");
    let prover = items(named(roles, "name", "Prover"), "state");
    for (var, ty, len, label, secret) in [
        ("x", "Scalar", 32, "secret", true),
        ("R", "Point", 128, "let", false),
    ] {
        let slot = named(prover, "var", var);
        assert_eq!(field(slot, "type"), ty, "{var}");
        assert_eq!(slot.get("len").and_then(Json::num), Ok(len), "{var}");
        assert_eq!(field(slot, "label"), label, "{var}");
        assert_eq!(slot.get("secret"), Ok(&Json::Bool(secret)), "{var}");
    }
    let verifier = items(named(roles, "name", "Verifier"), "entries");
    let verify = named(verifier, "symbol", "Verifier_verify");
    let asserted = named(items(verify, "rejections"), "kind", "assert");
    assert_eq!(asserted.get("line").and_then(Json::num), Ok(37));

    let profile = Profile::default_profile();
    for role in roles {
        let file = field(role, "artifact");
        assert_eq!(file, format!("{}.mbvm", field(role, "name")));
        let bytes = built.bytes(file);
        assert_eq!(bytes[4..6], [0, 2], "{file} is not vm-isa-2");
        let map = Json::parse(&built.text(&format!("{file}.map.json"))).unwrap();
        assert!(!items(&map, "positions").is_empty(), "{file}");
        let artifact = milkybar_vm::verify(&bytes, &profile, None).unwrap();
        let functions = items(role, "functions");
        assert!(!functions.is_empty(), "{file}");
        for function in functions {
            let index = function.get("index").and_then(Json::num).unwrap();
            let hash: String = (artifact.function_hash(index as usize).iter())
                .map(|b| format!("{b:02x}"))
                .collect();
            assert_eq!(field(function, "body_sha256"), hash, "{file}: {index}");
        }
    }
}

#[test]
fn a_protocol_build_publishes_what_the_library_lowers() {
    let schnorr = source("examples/schnorr.mb");
    let ws = Workspace::new("library", &[("schnorr.mb", &schnorr)]);
    let built = ws.build("schnorr.mb", "Schnorr");

    let program = plan::compile("schnorr.mb", |path| {
        if path == "schnorr.mb" {
            Some(schnorr.clone())
        } else {
            module::std_file(path)
        }
    })
    .expect("the root compiles");
    let direct = (program.direct().expect("the roles lower")).expect("the root has a protocol");
    let profile = Profile::default_profile();
    let artifacts = direct.lower(&profile).expect("the roles lower");
    for (role, set) in direct.roles.iter().zip(&artifacts.roles) {
        let set = set.as_ref().expect("both roles have entries");
        let file = artifact_path("Schnorr", Some(&role.name));
        assert_eq!(built.bytes(&file), set.bytes, "{file}");
        for entry in &set.entries {
            let sidecar = built.text(&format!("{file}.{}.manifest.json", entry.symbol));
            let sidecar = Json::parse(&sidecar).unwrap();
            assert_eq!(field(&sidecar, "symbol"), entry.symbol);
        }
    }
    assert_eq!(
        built.text("Schnorr.manifest.json"),
        direct_to_json(&direct, &artifacts, &profile).unwrap()
    );
}

#[test]
fn a_role_entry_needs_its_name_and_its_own_source_map() {
    let schnorr = source("examples/schnorr.mb");
    let ws = Workspace::new("role-map", &[("schnorr.mb", &schnorr)]);
    let built = ws.build("schnorr.mb", "Schnorr");
    let setup = format!("--profile default {}", setup_draw());
    let runs = || {
        let (code, shown) = built.exec("Prover", &setup);
        assert_eq!(code, Some(0), "{shown}");
        assert!(shown.contains("entry: Prover_setup"), "{shown}");
        assert!(shown.contains("outcome: RETURN"), "{shown}");
        assert!(shown.contains("gas_schedule_id=2"), "{shown}");
    };
    runs();
    built.stops("Prover", "--profile default", &["needs --entry NAME"]);
    built.stops(
        "Prover",
        &format!("{setup} --isa 2"),
        &["unknown flag '--isa'"],
    );

    let map = built.path("Prover.mbvm.map.json");
    let original = fs::read(&map).unwrap();
    let mismatch = "does not match manifest map_sha256";
    for (case, bytes, message) in [
        ("missing", None, "failed to read source map"),
        (
            "trailing space",
            Some([&original[..], b" "].concat()),
            mismatch,
        ),
        (
            "truncated",
            Some(original[..original.len() / 2].to_vec()),
            mismatch,
        ),
        (
            "other role",
            Some(built.bytes("Verifier.mbvm.map.json")),
            mismatch,
        ),
    ] {
        match bytes {
            Some(bytes) => fs::write(&map, bytes).unwrap(),
            None => fs::remove_file(&map).unwrap(),
        }
        let (code, shown) = built.exec("Prover", &setup);
        assert_eq!(code, Some(1), "{case}: {shown}");
        assert!(shown.contains(message), "{case}: {shown}");
        assert!(!shown.contains("outcome:"), "{case}: {shown}");
    }
    fs::write(&map, original).unwrap();
    runs();
}

#[test]
fn roles_differing_in_case_publish_both_artifacts_or_nothing() {
    let source = "protocol P { role Peer {} role peer {} \
                  step s { Peer { let x = true; } Peer -> peer: x; } \
                  verify peer { assert x; } }";
    let ws = Workspace::new("case", &[("case.mb", source)]);
    if ws.0.join("CASE.MB").exists() {
        let stream = ws.stream("build case.mb --out o");
        assert_eq!(stream.status("publish"), "failed", "{stream:?}");
        assert_eq!(stream.diagnostics[0].code, "V0005", "{stream:?}");
        assert!(ws.files("o").is_empty(), "{:?}", ws.files("o").keys());
    } else {
        let built = ws.build("case.mb", "P");
        assert_ne!(built.bytes("Peer.mbvm"), built.bytes("peer.mbvm"));
        ws.passes("run o/P");
    }
}

#[test]
fn protocols_with_the_same_role_names_share_a_destination() {
    let ws = Workspace::new(
        "shared-roles",
        &[
            ("schnorr.mb", &source("examples/schnorr.mb")),
            ("fn_macro.mb", &source("examples/fn_macro.mb")),
        ],
    );
    let schnorr = ws.build("schnorr.mb", "Schnorr");
    let before = ws.files("o/Schnorr");
    let helpers = ws.build("fn_macro.mb", "SchnorrFnMacro");
    assert_eq!(ws.files("o/Schnorr"), before);
    for (built, protocol) in [(&schnorr, "Schnorr"), (&helpers, "SchnorrFnMacro")] {
        assert!(built.path("Verifier.mbvm").exists(), "{protocol}");
        let manifest = built.text(&format!("{protocol}.manifest.json"));
        let recorded = format!("\"protocol\": \"{protocol}\"");
        assert!(manifest.contains(&recorded), "{manifest}");
        ws.passes(&format!("run o/{protocol}"));
    }
    assert_ne!(schnorr.bytes("Prover.mbvm"), helpers.bytes("Prover.mbvm"));
}

#[test]
fn a_refused_function_build_leaves_the_selected_one_usable() {
    let ws = Workspace::new("previous", &[("main.mb", ROOT), ("lib/math.mb", MATH)]);
    let built = ws.build("main.mb", "halve");
    let before = ws.files("o");
    let halve = "pub fn halve(x: u64) -> u64 { return m::half(x); }";
    for (changed, stage) in [
        ("fn halve(x: u64) -> u64 { return m::half(x); }", "resolve"),
        ("pub fn halve(x: u64) -> u8 { return m::half(x); }", "type"),
        (
            "pub fn halve(x: secret u64) -> u64 { if x == 0 { return 1; } return 2; }",
            "secrecy",
        ),
        ("pub fn halve(b: bytes) -> u64 { return len(b); }", "lower"),
    ] {
        ws.write("main.mb", &ROOT.replace(halve, changed));
        let stream = ws.stream("build main.mb --entry halve --out o");
        assert!(!stream.ok, "{changed}");
        assert_ne!(stream.status(stage), "passed", "{changed}: {stream:?}");
        assert_eq!(stream.status("publish"), "skipped", "{changed}");
        assert_eq!(ws.files("o"), before, "{changed}");
        built.returns("halve", "--arg 8", "result: 4");
    }
}

#[test]
fn a_function_build_replaces_no_input_and_no_other_build() {
    let function = "pub fn P(x: bool) -> bool { return x; }\n";
    let protocol = "protocol P { role A {} role B {} \
                    step s { A { let x = true; } A -> B: x; } verify B { assert x; } }\n";
    let ws = Workspace::new(
        "destinations",
        &[
            ("main.mb", function),
            ("other.mb", function),
            ("in/P", function),
            ("unowned/P/current", "notes\n"),
        ],
    );
    ws.build("main.mb", "P");
    let refuses = |command: &str, needles: &[&str]| {
        let before = ws.files("");
        let shown = ws.fails(command);
        assert!(shown.contains("error[V0005]: "), "{command}: {shown}");
        for needle in needles {
            assert!(shown.contains(needle), "{command}: {shown}");
        }
        assert_eq!(ws.files(""), before, "{command}");
    };
    refuses(
        "build in/P --entry P --out in",
        &["same file as the input in/P"],
    );
    refuses(
        "build main.mb --entry P --out in",
        &["in/P", "not a directory"],
    );
    refuses(
        "build main.mb --entry P --out unowned",
        &["unowned/P/current does not select a build"],
    );
    let replaced = "refusing to replace the selected build o/P";
    refuses("build other.mb --entry P --out o", &[replaced, "other.mb"]);
    ws.write("main.mb", protocol);
    refuses("build main.mb --out o", &[replaced, "main.mb"]);
}

#[cfg(unix)]
#[test]
fn a_function_build_refuses_an_import_linked_into_its_destination() {
    let ws = Workspace::new("links", &[("main.mb", ROOT), ("lib/math.mb", MATH)]);
    let import = ws.0.join("lib/math.mb");
    fs::create_dir_all(ws.0.join("o/twice")).unwrap();
    let command = "build main.mb --entry twice --out o";
    let link = |name: &str| ws.0.join("o/twice").join(name);
    let refuses = |linked: &Path| {
        let shown = ws.fails(command);
        assert!(
            shown.contains("same file as the input lib/math.mb"),
            "{shown}"
        );
        assert_eq!(fs::read_to_string(&import).unwrap(), MATH);
        fs::remove_file(linked).unwrap();
    };
    fs::hard_link(&import, link("current")).unwrap();
    refuses(&link("current"));
    std::os::unix::fs::symlink(&import, link("current")).unwrap();
    refuses(&link("current"));
    std::os::unix::fs::symlink(&import, link("builds")).unwrap();
    refuses(&link("builds"));
    ws.build("main.mb", "twice")
        .returns("twice", "--arg 21", "result: 42");
}
