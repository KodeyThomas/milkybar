//! Acceptance harness for end-to-end Keccak-256.
//!
//! The vectors are the pinned upstream known-answer suite in
//! `conformance/vectors/upstream/keccak/ShortMsgKAT_256.txt` and the
//! `keccak_256` rows of `conformance/vectors/generated/hashes.vec` above the
//! KAT's 255-byte ceiling; the source under test is `lib/lang/keccak.mb`, used
//! verbatim. Both the reference-interpreter arm and the compiled arm run the
//! same vectors under separately recorded units (`fuel` vs `vm-isa-1` gas).

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::PathBuf;
use std::process::Command;

use milkybar_lang::value::Value;
use milkybar_lang::{CallFailure, InterpOptions, Outcome, call_function, compile, ir};
use milkybar_lower::{EntryShape, Lowered, lower_program_with_shape};
use milkybar_vm::{Outcome as VmOutcome, Profile, TrapKind as VmTrapKind};

/// The source entry the vectors are run against.
pub const ENTRY: &str = "keccak_256";
/// The single `bytes` parameter of the entry function.
pub const ENTRY_MESSAGE_PARAM: &str = "msg";

/// Upstream vector file, relative to the repository root.
pub const KAT_PATH: &str = "conformance/vectors/upstream/keccak/ShortMsgKAT_256.txt";

/// Generated hash vector file, relative to the repository root.
pub const GENERATED_HASHES_PATH: &str = "conformance/vectors/generated/hashes.vec";

/// The KAT's largest message; multi-block cases are those above it.
pub const SHORT_MSG_KAT_MAX_BYTES: usize = 255;

/// Library source under test, relative to the repository root.
pub const LIBRARY_PATH: &str = "lib/lang/keccak.mb";

/// Declared reference-interpreter profile for the acceptance run.
///
/// These are the reference defaults of `design/lang-subset.md` §6.3, named here
/// so an acceptance record states them instead of inheriting whatever the crate
/// defaults happen to be. Fuel is the interpreter's model-relative schedule,
/// not VM gas. `declared_profile_is_the_interpreter_default` fails if the
/// crate defaults move without this declaration moving too.
pub const DECLARED_FUEL: u64 = 10_000_000;
pub const DECLARED_MEM_BYTES: u64 = 64 * 1024 * 1024;
pub const DECLARED_CALL_DEPTH: u32 = 256;

pub fn declared_options() -> InterpOptions {
    InterpOptions {
        fuel: DECLARED_FUEL,
        mem_bytes: DECLARED_MEM_BYTES,
        call_depth: DECLARED_CALL_DEPTH,
    }
}

pub fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

pub fn library_source() -> Result<String, String> {
    let path = repo_root().join(LIBRARY_PATH);
    std::fs::read_to_string(&path).map_err(|e| format!("read {}: {e}", path.display()))
}

pub fn compile_library() -> Result<ir::Program, String> {
    let src = library_source()?;
    compile(&src).map_err(|diags| {
        let first = diags
            .first()
            .map(|d| d.render(LIBRARY_PATH, &src))
            .unwrap_or_default();
        format!(
            "{LIBRARY_PATH} does not compile ({} diagnostic(s)); first: {first}",
            diags.len()
        )
    })
}

/// One message/digest vector. The KAT's `Len` is in bits and always a whole
/// number of bytes here; the parser applies it to `Msg`, because the file
/// writes `Msg = 00` for `Len = 0`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HashCase {
    pub message: Vec<u8>,
    pub digest: [u8; 32],
}

pub fn load_kat() -> Result<Vec<HashCase>, String> {
    let path = repo_root().join(KAT_PATH);
    let text =
        std::fs::read_to_string(&path).map_err(|e| format!("read {}: {e}", path.display()))?;
    let mut cases = Vec::new();
    let mut len_bits = None;
    let mut message = None;
    let mut digest = None;
    for (i, line) in text.lines().enumerate() {
        let line = line.trim();
        let at = format!("{KAT_PATH}:{}", i + 1);
        if line.is_empty() {
            if let Some(case) = take_block(&mut len_bits, &mut message, &mut digest, &at)? {
                cases.push(case);
            }
            continue;
        }
        if line.starts_with('#') {
            continue;
        }
        if let Some(rest) = line.strip_prefix("Len = ") {
            len_bits = Some(
                rest.parse::<usize>()
                    .map_err(|_| format!("{at}: bad Len `{rest}`"))?,
            );
        } else if let Some(rest) = line.strip_prefix("Msg = ") {
            message = Some(parse_hex(rest).map_err(|e| format!("{at}: {e}"))?);
        } else if let Some(rest) = line.strip_prefix("MD = ") {
            let hex = parse_hex(rest).map_err(|e| format!("{at}: {e}"))?;
            digest = Some(
                <[u8; 32]>::try_from(hex.as_slice())
                    .map_err(|_| format!("{at}: MD is {} bytes, expected 32", hex.len()))?,
            );
        } else {
            return Err(format!("{at}: unexpected line `{line}`"));
        }
    }
    let at = format!("{KAT_PATH}: end of file");
    if let Some(case) = take_block(&mut len_bits, &mut message, &mut digest, &at)? {
        cases.push(case);
    }
    if cases.is_empty() {
        return Err(format!("{KAT_PATH}: no vectors"));
    }
    Ok(cases)
}

fn take_block(
    len_bits: &mut Option<usize>,
    message: &mut Option<Vec<u8>>,
    digest: &mut Option<[u8; 32]>,
    at: &str,
) -> Result<Option<HashCase>, String> {
    match (len_bits.take(), message.take(), digest.take()) {
        (None, None, None) => Ok(None),
        (Some(bits), Some(raw), Some(digest)) => {
            if !bits.is_multiple_of(8) {
                return Err(format!("{at}: bit length {bits} is not whole bytes"));
            }
            let len = bits / 8;
            if raw.len() < len {
                return Err(format!(
                    "{at}: Len = {bits} but Msg has {} bytes",
                    raw.len()
                ));
            }
            Ok(Some(HashCase {
                message: raw[..len].to_vec(),
                digest,
            }))
        }
        _ => Err(format!(
            "{at}: incomplete block; Len, Msg and MD are all required"
        )),
    }
}

/// `keccak_256` rows of the generated hash suite longer than the KAT's
/// 255-byte ceiling: the multi-block coverage the KAT cannot provide.
pub fn load_multi_block_keccak() -> Result<Vec<HashCase>, String> {
    let path = repo_root().join(GENERATED_HASHES_PATH);
    let text =
        std::fs::read_to_string(&path).map_err(|e| format!("read {}: {e}", path.display()))?;
    let mut cases = Vec::new();
    for (i, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let at = format!("{GENERATED_HASHES_PATH}:{}", i + 1);
        let mut cols = line.split_whitespace();
        let op = cols.next().unwrap_or("");
        if op != ENTRY {
            continue;
        }
        let msg_token = cols
            .next()
            .ok_or_else(|| format!("{at}: missing message"))?;
        let digest_token = cols.next().ok_or_else(|| format!("{at}: missing digest"))?;
        if cols.next().is_some() {
            return Err(format!("{at}: trailing column"));
        }
        let message = if msg_token == "-" {
            Vec::new()
        } else {
            parse_hex(msg_token).map_err(|e| format!("{at}: {e}"))?
        };
        let digest_hex = parse_hex(digest_token).map_err(|e| format!("{at}: {e}"))?;
        let digest = <[u8; 32]>::try_from(digest_hex.as_slice())
            .map_err(|_| format!("{at}: digest is {} bytes, expected 32", digest_hex.len()))?;
        if message.len() > SHORT_MSG_KAT_MAX_BYTES {
            cases.push(HashCase { message, digest });
        }
    }
    if cases.is_empty() {
        return Err(format!(
            "{GENERATED_HASHES_PATH}: no multi-block {ENTRY} rows"
        ));
    }
    Ok(cases)
}

fn parse_hex(s: &str) -> Result<Vec<u8>, String> {
    if !s.len().is_multiple_of(2) {
        return Err(format!("odd hex length {}", s.len()));
    }
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).map_err(|_| format!("bad hex `{s}`")))
        .collect()
}

/// Per-vector actual usage from one interpreter run of the generated suite.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CaseOutcome {
    pub index: usize,
    pub message_len: usize,
    pub fuel_used: u64,
    pub mem_used: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CaseFailure {
    pub index: usize,
    pub message_len: usize,
    pub outcome: String,
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct AcceptanceRun {
    pub cases: Vec<CaseOutcome>,
    pub failures: Vec<CaseFailure>,
    pub selftests_passed: usize,
    pub selftest_failures: Vec<String>,
    pub fuel_total: u64,
    pub fuel_max: u64,
    pub mem_max: u64,
}

impl AcceptanceRun {
    pub fn fuel_max_case(&self) -> Option<&CaseOutcome> {
        self.cases.iter().max_by_key(|c| c.fuel_used)
    }
}

/// Run `keccak_256` over `cases` as one generated `test` block per vector
/// appended to the library source.
///
/// `run_tests` is the only public interpreter entry point that reports
/// per-invocation `fuel_used`/`mem_used`; the digest assertion lives in the
/// generated block, which is how the library's own self-tests run. A digest
/// mismatch therefore arrives as a `Reject` for the named case; callers use
/// [`run_interpreter`] to turn that into a byte-level diff.
pub fn run_vectors_through_tests(
    cases: &[HashCase],
    opts: &InterpOptions,
) -> Result<AcceptanceRun, String> {
    let mut src = library_source()?;
    for (i, case) in cases.iter().enumerate() {
        write!(
            src,
            "\ntest \"keccak#{} len {}\" {{\n    assert(eq32({ENTRY}({}), {}));\n}}\n",
            i,
            case.message.len(),
            bytes_literal(&case.message),
            bytes_literal(&case.digest),
        )
        .expect("writing to a String cannot fail");
    }
    let program = compile(&src).map_err(|diags| {
        format!(
            "generated suite does not compile ({} diagnostic(s)); first: {}",
            diags.len(),
            diags
                .first()
                .map(|d| d.render("<generated>", &src))
                .unwrap_or_default()
        )
    })?;
    let mut run = AcceptanceRun::default();
    for test in milkybar_lang::run_tests(&program, opts) {
        let Some(index) = case_index(&test.name) else {
            match &test.outcome {
                Outcome::Ok { .. } => run.selftests_passed += 1,
                other => run
                    .selftest_failures
                    .push(format!("{}: {other:?}", test.name)),
            }
            continue;
        };
        match &test.outcome {
            Outcome::Ok {
                fuel_used,
                mem_used,
            } => {
                run.fuel_total += fuel_used;
                run.fuel_max = run.fuel_max.max(*fuel_used);
                run.mem_max = run.mem_max.max(*mem_used);
                run.cases.push(CaseOutcome {
                    index,
                    message_len: cases[index].message.len(),
                    fuel_used: *fuel_used,
                    mem_used: *mem_used,
                });
            }
            other => run.failures.push(CaseFailure {
                index,
                message_len: cases[index].message.len(),
                outcome: format!("{other:?}"),
            }),
        }
    }
    if run.cases.len() + run.failures.len() != cases.len() {
        return Err(format!(
            "generated {} case(s) but the interpreter reported {}",
            cases.len(),
            run.cases.len() + run.failures.len()
        ));
    }
    Ok(run)
}

fn digest_from_values(items: &[Value]) -> Result<[u8; 32], String> {
    if items.len() != 32 {
        return Err(format!(
            "{ENTRY} returned {} element(s), expected 32",
            items.len()
        ));
    }
    let mut digest = [0u8; 32];
    for (i, item) in items.iter().enumerate() {
        let Value::Int(value) = item else {
            return Err(format!("element {i} is not an integer: {item:?}"));
        };
        let word = value
            .to_u64()
            .ok_or_else(|| format!("element {i} does not fit u64"))?;
        digest[i] =
            u8::try_from(word).map_err(|_| format!("element {i} = {word} is outside u8"))?;
    }
    Ok(digest)
}

/// Call the entry directly and decode its `[u8; 32]` result.
pub fn run_interpreter(
    program: &ir::Program,
    message: &[u8],
    opts: &InterpOptions,
) -> Result<[u8; 32], String> {
    match call_function(program, ENTRY, vec![Value::Bytes(message.to_vec())], opts) {
        Ok(Value::Array(items)) => digest_from_values(&items),
        Ok(other) => Err(format!(
            "{ENTRY} returned {other:?}, expected a 32-element array"
        )),
        Err(CallFailure::Exit(outcome)) => Err(format!("{ENTRY} exited: {outcome:?}")),
        Err(other) => Err(format!("{ENTRY} call failed: {other:?}")),
    }
}

/// Declared VM profile for the compiled arm.
///
/// This uses the reference VM's existing default caps; it introduces no limit
/// change. Gas is `vm-isa-1` gas and is never compared with interpreter fuel.
pub fn compiled_profile() -> Profile {
    Profile::default_profile()
}

/// Commit checked out for this harness run, or `unknown` when git is not
/// available next to the manifest.
pub fn head_sha() -> String {
    let manifest_dir = env!("CARGO_MANIFEST_DIR");
    let repo_root = PathBuf::from(manifest_dir)
        .parent()
        .and_then(|crates| crates.parent())
        .map(PathBuf::from);
    let Some(repo_root) = repo_root else {
        return "unknown".to_string();
    };
    let output = Command::new("git")
        .arg("-C")
        .arg(repo_root)
        .args(["rev-parse", "HEAD"])
        .output();
    match output {
        Ok(output) if output.status.success() => {
            String::from_utf8_lossy(&output.stdout).trim().to_string()
        }
        _ => "unknown".to_string(),
    }
}

/// One lowered artifact used by the compiled runner, keyed by the `bytes`
/// message-word capacity it was lowered for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompiledArtifact {
    pub message_words: u64,
    pub nargs: u16,
    pub artifact_hash: [u8; 32],
    pub artifact_len: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CompiledResult {
    Match,
    Mismatch { got: [u8; 32] },
    Malformed { detail: String },
    Reject { output: Vec<u8> },
    Unknown { reason: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompiledCaseOutcome {
    pub index: usize,
    pub message_len: usize,
    pub gas_used: u64,
    pub result: CompiledResult,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompiledRun {
    pub head_sha: String,
    pub profile_record: String,
    pub artifacts: Vec<CompiledArtifact>,
    pub cases: Vec<CompiledCaseOutcome>,
    pub gas_total: u64,
    pub gas_max: u64,
}

impl CompiledRun {
    pub fn gas_max_case(&self) -> Option<&CompiledCaseOutcome> {
        self.cases.iter().max_by_key(|case| case.gas_used)
    }

    pub fn matched_count(&self) -> usize {
        self.cases
            .iter()
            .filter(|case| matches!(case.result, CompiledResult::Match))
            .count()
    }

    pub fn failure_count(&self) -> usize {
        self.cases
            .iter()
            .filter(|case| {
                matches!(
                    case.result,
                    CompiledResult::Mismatch { .. }
                        | CompiledResult::Malformed { .. }
                        | CompiledResult::Reject { .. }
                )
            })
            .count()
    }

    pub fn unknown_count(&self) -> usize {
        self.cases
            .iter()
            .filter(|case| matches!(case.result, CompiledResult::Unknown { .. }))
            .count()
    }

    pub fn all_matched(&self) -> bool {
        self.matched_count() == self.cases.len()
    }
}

/// Lower `keccak_256` per needed message-word capacity, run every vector, and
/// classify outcomes without comparing gas to interpreter fuel.
///
/// A successful execution is matched or mismatched on the 32 digest bytes; a
/// top-level `REVERT` is a failed run (`Reject`), never a pass; every sticky
/// `Trap` or `OutOfGas` is `Unknown` with its reason and is neither a pass nor
/// a KAT mismatch.
pub fn run_compiled_vectors(
    program: &ir::Program,
    cases: &[HashCase],
    profile: &Profile,
) -> Result<CompiledRun, String> {
    let mut by_words: BTreeMap<u64, Lowered> = BTreeMap::new();
    for case in cases {
        let words = case.message.len().div_ceil(32) as u64;
        if by_words.contains_key(&words) {
            continue;
        }
        let shape = EntryShape::new().with_bytes_arg(ENTRY_MESSAGE_PARAM, words);
        let lowered = lower_program_with_shape(program, ENTRY, profile, &shape).map_err(
            |errors| {
                let first = errors
                    .first()
                    .map(|error| error.to_string())
                    .unwrap_or_default();
                format!(
                    "lowering {ENTRY} for {words} message words failed ({} error(s)); first: {first}",
                    errors.len()
                )
            },
        )?;
        by_words.insert(words, lowered);
    }
    let artifacts: Vec<CompiledArtifact> = by_words
        .iter()
        .map(|(words, lowered)| CompiledArtifact {
            message_words: *words,
            nargs: lowered.manifest.nargs,
            artifact_hash: lowered.artifact.artifact_hash(),
            artifact_len: lowered.bytes.len(),
        })
        .collect();
    let mut run = CompiledRun {
        head_sha: head_sha(),
        profile_record: profile.record(),
        artifacts,
        cases: Vec::with_capacity(cases.len()),
        gas_total: 0,
        gas_max: 0,
    };
    for (index, case) in cases.iter().enumerate() {
        let words = case.message.len().div_ceil(32) as u64;
        let lowered = by_words
            .get(&words)
            .ok_or_else(|| format!("missing artifact for {words} message words"))?;
        let args = lowered
            .manifest
            .encode_args(&[Value::Bytes(case.message.clone())])
            .map_err(|error| format!("case {index}: argument encoding failed: {error}"))?;
        let outcome = lowered
            .artifact
            .execute(lowered.entry, &args, profile)
            .map_err(|error| format!("case {index}: host execute failed: {error}"))?;
        let gas_used = outcome.gas_used();
        run.gas_total = run.gas_total.saturating_add(gas_used);
        run.gas_max = run.gas_max.max(gas_used);
        let result = match outcome {
            VmOutcome::Success { output, .. } => match lowered.manifest.decode_result(&output) {
                Ok(Value::Array(items)) => match digest_from_values(&items) {
                    Ok(got) if got == case.digest => CompiledResult::Match,
                    Ok(got) => CompiledResult::Mismatch { got },
                    Err(detail) => CompiledResult::Malformed { detail },
                },
                Ok(other) => CompiledResult::Malformed {
                    detail: format!("decoded {other:?}, expected a 32-element digest array"),
                },
                Err(error) => CompiledResult::Malformed {
                    detail: format!("result decode failed: {error}"),
                },
            },
            VmOutcome::Revert { output, .. } => CompiledResult::Reject { output },
            VmOutcome::Trap { kind, pc, .. } => CompiledResult::Unknown {
                reason: match kind {
                    VmTrapKind::User(reason) => format!("Trap User({reason}) at pc {pc}"),
                    other => format!("Trap {other} at pc {pc}"),
                },
            },
            VmOutcome::OutOfGas { .. } => CompiledResult::Unknown {
                reason: format!("OutOfGas under profile {}", profile.name.as_str()),
            },
        };
        run.cases.push(CompiledCaseOutcome {
            index,
            message_len: case.message.len(),
            gas_used,
            result,
        });
    }
    if run.cases.len() != cases.len() {
        return Err(format!(
            "compiled runner produced {} outcome(s) for {} case(s)",
            run.cases.len(),
            cases.len()
        ));
    }
    Ok(run)
}

/// Describe the first difference between an expected and an actual digest, or
/// `None` when they agree. Used for failure detail and verified by a negative
/// control so the gate cannot pass by comparing nothing.
pub fn first_mismatch(expected: &[u8], got: &[u8]) -> Option<String> {
    if expected.len() != got.len() {
        return Some(format!(
            "length differs: expected {}, got {}",
            expected.len(),
            got.len()
        ));
    }
    for (i, (want, have)) in expected.iter().zip(got).enumerate() {
        if want != have {
            return Some(format!(
                "byte {i}: expected {want:02x}, got {have:02x} (expected {}, got {})",
                hex(expected),
                hex(got)
            ));
        }
    }
    None
}

pub fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(2 * bytes.len());
    for b in bytes {
        write!(out, "{b:02x}").expect("writing to a String cannot fail");
    }
    out
}

pub fn bytes_literal(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(4 * bytes.len() + 3);
    out.push_str("b\"");
    for b in bytes {
        write!(out, "\\x{b:02x}").expect("writing to a String cannot fail");
    }
    out.push('"');
    out
}

fn case_index(name: &str) -> Option<usize> {
    let rest = name.strip_prefix("keccak#")?;
    let digits = rest.split(' ').next()?;
    digits.parse().ok()
}
