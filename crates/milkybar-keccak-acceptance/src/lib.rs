//! Acceptance harness for end-to-end Keccak-256.
//!
//! The vectors are the pinned upstream known-answer suite in
//! `conformance/vectors/upstream/keccak/ShortMsgKAT_256.txt`; the source under
//! test is `lib/lang/keccak.mb`, used verbatim. Today only the
//! reference-interpreter arm runs. The compiled arm, the ABI assumptions it
//! rests on and the record it must produce are specified in `README.md`; no
//! code here claims a compiled execution path exists.

use std::fmt::Write as _;
use std::path::PathBuf;

use milkybar_lang::value::Value;
use milkybar_lang::{CallFailure, InterpOptions, Outcome, call_function, compile, ir};

/// The source entry the vectors are run against.
pub const ENTRY: &str = "keccak_256";

/// Upstream vector file, relative to the repository root.
pub const KAT_PATH: &str = "conformance/vectors/upstream/keccak/ShortMsgKAT_256.txt";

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

/// One vector: `Len` is the message length in bits in the source file, which is
/// always a whole number of bytes here.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KatCase {
    pub len_bits: usize,
    pub message: Vec<u8>,
    pub digest: [u8; 32],
}

pub fn load_kat() -> Result<Vec<KatCase>, String> {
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
) -> Result<Option<KatCase>, String> {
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
            Ok(Some(KatCase {
                len_bits: bits,
                message: raw[..len].to_vec(),
                digest,
            }))
        }
        _ => Err(format!(
            "{at}: incomplete block; Len, Msg and MD are all required"
        )),
    }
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
pub fn run_kat_through_tests(
    cases: &[KatCase],
    opts: &InterpOptions,
) -> Result<AcceptanceRun, String> {
    let mut src = library_source()?;
    for (i, case) in cases.iter().enumerate() {
        write!(
            src,
            "\ntest \"kat#{} len {}\" {{\n    assert(eq32({ENTRY}({}), {}));\n}}\n",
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
        let Some(index) = kat_index(&test.name) else {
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

/// Call the entry directly and decode its `[u8; 32]` result.
pub fn run_interpreter(
    program: &ir::Program,
    message: &[u8],
    opts: &InterpOptions,
) -> Result<[u8; 32], String> {
    match call_function(program, ENTRY, vec![Value::Bytes(message.to_vec())], opts) {
        Ok(Value::Array(items)) => {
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
                digest[i] = u8::try_from(word)
                    .map_err(|_| format!("element {i} = {word} is outside u8"))?;
            }
            Ok(digest)
        }
        Ok(other) => Err(format!(
            "{ENTRY} returned {other:?}, expected a 32-element array"
        )),
        Err(CallFailure::Exit(outcome)) => Err(format!("{ENTRY} exited: {outcome:?}")),
        Err(other) => Err(format!("{ENTRY} call failed: {other:?}")),
    }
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

fn kat_index(name: &str) -> Option<usize> {
    let rest = name.strip_prefix("kat#")?;
    let digits = rest.split(' ').next()?;
    digits.parse().ok()
}
