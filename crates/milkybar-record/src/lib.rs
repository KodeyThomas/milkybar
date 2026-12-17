//! Producer for `mb-model-check-cert-v1` records.
//!
//! The recorder owns the deterministic RNG (`sha256-ctr-drbg-v1`), runs the
//! AST attack engine through `milkybar-core`, applies the producer gates, and
//! writes a canonical certificate. The offline checker is a separate crate and
//! never depends on this one.

use std::collections::BTreeSet;
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};

use milkybar_cert::digest::{
    hex_digits, hex_of_digest, is_lower_hex_40, parse_hex32, sha256_bytes, source_bundle_digest,
};
use milkybar_cert::json::{Value, parse_strict_canonical, to_canonical_bytes};
use milkybar_cert::model::{
    LEGACY_V1_ASSURANCE, LEGACY_V1_ID, MODEL_FORMAT, legacy_v1_canonical_bytes,
    legacy_v1_declaration, legacy_v1_sha256,
};
use milkybar_cert::schema::{
    Counts, EVIDENCE_MANIFEST_FORMAT, EVIDENCE_RECORD_FORMAT, decode_evidence_manifest,
    decode_evidence_record,
};
use milkybar_core::ast::{GoalKind, Protocol, StepItem};
use milkybar_core::attack::{AttackOptions, AttackReport, Verdict};
use rand_core::{CryptoRng, RngCore};
use sha2::{Digest, Sha256};

pub const SEED_ALGORITHM: &str = "sha256-ctr-drbg-v1";
pub const MODEL_PATH: &str = "models/legacy-v1.json";
pub const MANIFEST_PATH: &str = "models/legacy-v1/evidence.json";
pub const MAX_ATTACK_WORK: &str = "100000000";
pub const MAX_SECRECY_EXTRA: &str = "512";

pub fn default_master_seed() -> [u8; 32] {
    let mut seed = [0u8; 32];
    for (i, byte) in seed.iter_mut().enumerate() {
        *byte = i as u8;
    }
    seed
}

#[derive(Debug, Clone)]
pub struct RecordError(pub String);

impl fmt::Display for RecordError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for RecordError {}

fn err(msg: impl Into<String>) -> RecordError {
    RecordError(msg.into())
}

/// `sha256-ctr-drbg-v1`: a deterministic SHA-256 counter stream.
///
/// Block `i` (starting at 0) is `SHA-256(master || i as u64 big-endian)`.
/// Bytes are consumed sequentially; `next_u32` and `next_u64` read big-endian
/// values from the same stream.
pub struct Sha256CtrDrbg {
    master: [u8; 32],
    counter: u64,
    block: [u8; 32],
    offset: usize,
}

impl Sha256CtrDrbg {
    pub fn new(master: [u8; 32]) -> Self {
        let mut drbg = Self {
            master,
            counter: 0,
            block: [0u8; 32],
            offset: 32,
        };
        drbg.refill();
        drbg
    }

    fn refill(&mut self) {
        let mut hasher = Sha256::new();
        hasher.update(self.master);
        hasher.update(self.counter.to_be_bytes());
        let out = hasher.finalize();
        self.block.copy_from_slice(&out);
        self.counter = self.counter.wrapping_add(1);
        self.offset = 0;
    }

    pub fn master(&self) -> [u8; 32] {
        self.master
    }
}

impl RngCore for Sha256CtrDrbg {
    fn next_u32(&mut self) -> u32 {
        let mut bytes = [0u8; 4];
        self.fill_bytes(&mut bytes);
        u32::from_be_bytes(bytes)
    }

    fn next_u64(&mut self) -> u64 {
        let mut bytes = [0u8; 8];
        self.fill_bytes(&mut bytes);
        u64::from_be_bytes(bytes)
    }

    fn fill_bytes(&mut self, dest: &mut [u8]) {
        let mut written = 0usize;
        while written < dest.len() {
            if self.offset == self.block.len() {
                self.refill();
            }
            let take = (self.block.len() - self.offset).min(dest.len() - written);
            dest[written..written + take]
                .copy_from_slice(&self.block[self.offset..self.offset + take]);
            self.offset += take;
            written += take;
        }
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core::Error> {
        self.fill_bytes(dest);
        Ok(())
    }
}

impl CryptoRng for Sha256CtrDrbg {}

#[derive(Debug, Clone)]
pub struct RecordOptions {
    pub root: PathBuf,
    pub source_rel: String,
    pub goal_index: usize,
    pub budget: usize,
    pub master: [u8; 32],
    pub engine_binary: PathBuf,
    pub source_commit: String,
    pub out: PathBuf,
}

#[derive(Debug, Clone)]
pub struct RecordOutput {
    pub certificate_bytes: Vec<u8>,
    pub certificate_digest: String,
    pub goal_text: String,
    pub source_sha256: String,
    pub configs: usize,
    pub slots: usize,
    pub sessions: usize,
    pub exhaustive: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct GoalSig {
    goal: String,
    start: usize,
    end: usize,
    kind: &'static str,
    detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ReportSig {
    results: Vec<GoalSig>,
    configs: usize,
    exhaustive: bool,
    sessions: usize,
    notes: Vec<String>,
}

fn verdict_key(verdict: &Verdict) -> (&'static str, String) {
    match verdict {
        Verdict::Holds(m) => ("Holds", m.clone()),
        Verdict::Attack {
            summary,
            trace,
            derivation,
        } => (
            "Attack",
            format!(
                "{}\n{}\n{}",
                summary,
                trace.join("\n"),
                derivation.join("\n")
            ),
        ),
        Verdict::Unknown(m) => ("Unknown", m.clone()),
        Verdict::Unsupported(m) => ("Unsupported", m.clone()),
        Verdict::Vacuous(m) => ("Vacuous", m.clone()),
    }
}

fn report_sig(report: &AttackReport) -> ReportSig {
    ReportSig {
        results: report
            .results
            .iter()
            .map(|r| {
                let (kind, detail) = verdict_key(&r.verdict);
                GoalSig {
                    goal: r.goal.clone(),
                    start: r.span.start,
                    end: r.span.end,
                    kind,
                    detail,
                }
            })
            .collect(),
        configs: report.configs,
        exhaustive: report.exhaustive,
        sessions: report.sessions,
        notes: report.notes.clone(),
    }
}

struct SettingsInfo {
    sessions: usize,
    passive: bool,
    corrupt: Vec<String>,
    leaks: Vec<String>,
}

fn settings_for(proto: &Protocol) -> SettingsInfo {
    let mut sessions = 1usize;
    let mut passive = false;
    let mut corrupt = BTreeSet::new();
    let mut leaks = BTreeSet::new();
    if let Some(t) = &proto.threat {
        for (_, n) in &t.sessions {
            sessions = sessions.max(*n as usize);
        }
        passive = t.passive;
        for c in &t.corrupt {
            corrupt.insert(c.name.clone());
        }
        for l in &t.leaks {
            leaks.insert(format!("{}.{}", l.owner.name, l.var.name));
        }
    }
    SettingsInfo {
        sessions,
        passive,
        corrupt: corrupt.into_iter().collect(),
        leaks: leaks.into_iter().collect(),
    }
}

fn count_slots(proto: &Protocol) -> usize {
    let mut slots = 0usize;
    for st in &proto.steps {
        for it in &st.items {
            if let StepItem::Send(s) = it {
                slots += s.vars.len();
            }
        }
    }
    slots
}

fn validate_rel_path(path: &str) -> Result<(), RecordError> {
    if path.is_empty()
        || path.starts_with('/')
        || path.contains('\\')
        || path.contains('\0')
        || path
            .split('/')
            .any(|s| s.is_empty() || s == "." || s == "..")
    {
        return Err(err(format!(
            "source path `{path}` is not a normalized relative path"
        )));
    }
    Ok(())
}

fn read_json_canonical(path: &Path, label: &str) -> Result<(Vec<u8>, Value), RecordError> {
    let bytes = fs::read(path)
        .map_err(|e| err(format!("cannot read {label} `{}`: {e}", path.display())))?;
    let value = parse_strict_canonical(&bytes)
        .map_err(|e| err(format!("{label} is not canonical JSON: {e}")))?;
    Ok((bytes, value))
}

fn vstr(s: impl Into<String>) -> Value {
    Value::string(s)
}

fn vbool(b: bool) -> Value {
    Value::bool(b)
}

fn vobj(pairs: impl IntoIterator<Item = (&'static str, Value)>) -> Value {
    Value::object(pairs)
}

fn varray(items: impl IntoIterator<Item = Value>) -> Value {
    Value::array(items)
}

pub fn record(options: &RecordOptions) -> Result<RecordOutput, RecordError> {
    validate_rel_path(&options.source_rel)?;
    if options.budget == 0 {
        return Err(err("budget must be positive"));
    }
    if !is_lower_hex_40(&options.source_commit) {
        return Err(err("source commit must be 40 lowercase hex digits"));
    }
    let root = fs::canonicalize(&options.root).map_err(|e| {
        err(format!(
            "cannot resolve root `{}`: {e}",
            options.root.display()
        ))
    })?;
    let source_path = root.join(&options.source_rel);
    let source_bytes = fs::read(&source_path).map_err(|e| {
        err(format!(
            "cannot read source `{}`: {e}",
            source_path.display()
        ))
    })?;
    let source =
        String::from_utf8(source_bytes.clone()).map_err(|_| err("source is not valid UTF-8"))?;
    let source_digest = sha256_bytes(&source_bytes);
    let source_sha256 = hex_of_digest(&source_digest);

    let ast = milkybar_core::parser::parse_str(&source).map_err(|diags| {
        err(format!(
            "source parse failed: {} diagnostic(s)",
            diags.len()
        ))
    })?;
    let diagnostics = milkybar_core::analyzer::analyze(&ast);
    let static_analysis_clean = diagnostics.is_empty();
    if !static_analysis_clean {
        return Err(err(format!(
            "static analysis is not clean ({} diagnostic(s)); refusing to record",
            diagnostics.len()
        )));
    }
    let goal = ast
        .goals
        .get(options.goal_index)
        .ok_or_else(|| err(format!("goal index {} is out of range", options.goal_index)))?;
    let GoalKind::Secrecy { .. } = &goal.kind else {
        return Err(err("v1 certificates certify only secrecy goals"));
    };
    let text = source
        .get(goal.span.start..goal.span.end)
        .ok_or_else(|| err("goal span is out of range"))?
        .to_string();
    if !text.starts_with("goal secrecy ")
        || !text.ends_with(';')
        || text.contains("//")
        || text.contains("/*")
        || text.contains('\n')
        || text.contains('\r')
        || text[13..text.len() - 1].trim().is_empty()
    {
        return Err(err(
            "goal declaration does not have the v1 single-line canonical shape",
        ));
    }
    let settings = settings_for(&ast);
    let slots = count_slots(&ast);
    if slots == 0 {
        return Err(err("protocol has no send slots"));
    }
    let total_slots = slots
        .checked_mul(settings.sessions)
        .ok_or_else(|| err("slots * sessions overflows"))?;
    let mut radices: Vec<u128> = Vec::with_capacity(total_slots);
    for k in 0..total_slots {
        let session_index = k / slots;
        let radix = if settings.passive {
            1
        } else {
            4 + session_index
        };
        radices.push(radix as u128);
    }
    let mut product: u128 = 1;
    for r in &radices {
        product = product
            .checked_mul(*r)
            .ok_or_else(|| err("configuration product overflows"))?;
    }
    let attack_options = AttackOptions {
        budget: options.budget,
    };

    let mut rng_a = Sha256CtrDrbg::new(options.master);
    let report_a = milkybar_core::attack::attack(&ast, &attack_options, &mut rng_a)
        .map_err(|d| err(format!("attack engine error: {}", d.message)))?;
    let mut rng_b = Sha256CtrDrbg::new(options.master);
    let report_b = milkybar_core::attack::attack(&ast, &attack_options, &mut rng_b)
        .map_err(|d| err(format!("attack engine error on repeat run: {}", d.message)))?;
    let sig_a = report_sig(&report_a);
    let sig_b = report_sig(&report_b);
    if sig_a != sig_b {
        return Err(err(
            "same seed produced a different report; refusing to record",
        ));
    }

    let mut alt_master = options.master;
    alt_master[31] ^= 0xff;
    let mut rng_c = Sha256CtrDrbg::new(alt_master);
    let report_c =
        milkybar_core::attack::attack(&ast, &attack_options, &mut rng_c).map_err(|d| {
            err(format!(
                "attack engine error on alternate seed: {}",
                d.message
            ))
        })?;
    let target_a = report_a
        .results
        .get(options.goal_index)
        .ok_or_else(|| err("engine report has no target goal result"))?;
    let target_c = report_c
        .results
        .get(options.goal_index)
        .ok_or_else(|| err("alternate-seed report has no target goal result"))?;
    if target_a.span != goal.span {
        return Err(err(
            "engine result span disagrees with the parsed goal span",
        ));
    }
    if verdict_key(&target_a.verdict) != verdict_key(&target_c.verdict)
        || report_a.configs != report_c.configs
        || report_a.exhaustive != report_c.exhaustive
        || report_a.sessions != report_c.sessions
    {
        return Err(err(
            "alternate seed changed the verdict or scope; refusing to record",
        ));
    }
    if !report_a.notes.is_empty() {
        return Err(err(
            "engine report has notes; refusing the clean exhaustive path",
        ));
    }
    if report_a.has_attack() {
        return Err(err("engine reported an attack; refusing a positive record"));
    }
    let target_holds = matches!(target_a.verdict, Verdict::Holds(_));
    if !target_holds {
        return Err(err("target goal is not a positive Holds result"));
    }
    if report_a.configs as u128 != product {
        return Err(err(format!(
            "recomputed product {product} != engine configs {}",
            report_a.configs
        )));
    }
    if report_a.exhaustive != (product <= options.budget as u128) {
        return Err(err(
            "recomputed exhaustive flag disagrees with engine report",
        ));
    }
    if !report_a.exhaustive {
        return Err(err("search was not exhaustive; refusing to record"));
    }
    if report_a.sessions != settings.sessions {
        return Err(err("engine sessions disagree with parsed threat sessions"));
    }

    let engine_binary_bytes = fs::read(&options.engine_binary).map_err(|e| {
        err(format!(
            "cannot read engine binary `{}`: {e}",
            options.engine_binary.display()
        ))
    })?;
    let binary_sha256 = hex_of_digest(&sha256_bytes(&engine_binary_bytes));

    let lock_path = root.join("Cargo.lock");
    let lock_bytes = fs::read(&lock_path).map_err(|e| {
        err(format!(
            "cannot read Cargo.lock at `{}`: {e}",
            lock_path.display()
        ))
    })?;
    let lock_sha256 = hex_of_digest(&sha256_bytes(&lock_bytes));

    let model_path = root.join(MODEL_PATH);
    let (model_bytes, model_value) = read_json_canonical(&model_path, "model declaration")?;
    if model_bytes != legacy_v1_canonical_bytes() {
        return Err(err(
            "model declaration file is not the pinned legacy-v1 bytes",
        ));
    }
    let _ = model_value;
    let model_sha256 = legacy_v1_sha256();
    let pinned = legacy_v1_declaration();
    if pinned.format != MODEL_FORMAT
        || pinned.id != LEGACY_V1_ID
        || pinned.assurance != LEGACY_V1_ASSURANCE
    {
        return Err(err("internal pinned model declaration mismatch"));
    }

    let manifest_path = root.join(MANIFEST_PATH);
    let (manifest_bytes, manifest_value) =
        read_json_canonical(&manifest_path, "evidence manifest")?;
    let manifest_sha256 = hex_of_digest(&sha256_bytes(&manifest_bytes));
    let manifest = decode_evidence_manifest(&manifest_value, "")
        .map_err(|e| err(format!("evidence manifest decode failed: {e}")))?;
    if manifest.format != EVIDENCE_MANIFEST_FORMAT {
        return Err(err("evidence manifest format mismatch"));
    }
    let mut totals = Counts::default();
    let mut has_review = false;
    for entry in &manifest.entries {
        if entry.kind != "model-review" {
            return Err(err("unsupported evidence kind"));
        }
        let path = root.join(&entry.path);
        let (bytes, value) = read_json_canonical(&path, "evidence record")?;
        let actual = hex_of_digest(&sha256_bytes(&bytes));
        if actual != entry.sha256 {
            return Err(err(format!(
                "evidence record `{}` hash is {actual}, manifest records {}",
                entry.path, entry.sha256
            )));
        }
        let record = decode_evidence_record(&value, "")
            .map_err(|e| err(format!("evidence record decode failed: {e}")))?;
        if record.format != EVIDENCE_RECORD_FORMAT {
            return Err(err("evidence record format mismatch"));
        }
        if record.kind != entry.kind || record.subject != LEGACY_V1_ID || record.result != "pass" {
            return Err(err("evidence record kind, subject, or result mismatch"));
        }
        let c = record.counts;
        if c.total != c.passed + c.failed + c.aborted || c.failed != 0 || c.aborted != 0 {
            return Err(err("evidence record counts are not a clean pass"));
        }
        totals.aborted += c.aborted;
        totals.failed += c.failed;
        totals.passed += c.passed;
        totals.total += c.total;
        if record.kind == "model-review" && !record.references.is_empty() {
            has_review = true;
        }
    }
    if !has_review {
        return Err(err("no model-review evidence record with references"));
    }

    let source_bundle = hex_of_digest(&source_bundle_digest(&[(
        options.source_rel.clone(),
        source_digest,
    )]));
    let text_sha256 = hex_of_digest(&sha256_bytes(text.as_bytes()));
    let params = &pinned;
    let master_hex = format!("0x{}", hex_digits(&options.master));

    let certificate = vobj([
        ("certificate_version", vstr("mb-model-check-cert-v1")),
        (
            "check",
            vobj([
                (
                    "goal",
                    vobj([
                        (
                            "declaration",
                            vobj([
                                ("path", vstr(options.source_rel.clone())),
                                ("sha256", vstr(source_sha256.clone())),
                                ("span_end", vstr(goal.span.end.to_string())),
                                ("span_start", vstr(goal.span.start.to_string())),
                                ("syntax", vstr("milkybar-goal-v1")),
                                ("text", vstr(text.clone())),
                                ("text_sha256", vstr(text_sha256)),
                            ]),
                        ),
                        ("goal_index", vstr(options.goal_index.to_string())),
                        ("kind", vstr("secrecy")),
                    ]),
                ),
                ("kind", vstr("model_relative_holds")),
                (
                    "scope",
                    vobj([
                        ("fragment", vstr("scalar-point-single-group-v1")),
                        (
                            "limits",
                            vobj([
                                ("attack_work_total", vstr(MAX_ATTACK_WORK)),
                                ("secrecy_extra_cap", vstr(MAX_SECRECY_EXTRA)),
                            ]),
                        ),
                        (
                            "search",
                            vobj([
                                ("budget", vstr(options.budget.to_string())),
                                ("configs", vstr(report_a.configs.to_string())),
                                ("exhaustive", vbool(report_a.exhaustive)),
                                (
                                    "option_radices",
                                    varray(radices.iter().map(|r| vstr(r.to_string()))),
                                ),
                                ("policy", vstr("mb-search-menu-v1")),
                                ("slots", vstr(slots.to_string())),
                            ]),
                        ),
                        (
                            "threat",
                            vobj([
                                (
                                    "corrupt",
                                    varray(settings.corrupt.iter().map(|s| vstr(s.clone()))),
                                ),
                                (
                                    "leaks",
                                    varray(settings.leaks.iter().map(|s| vstr(s.clone()))),
                                ),
                                (
                                    "network",
                                    vstr(if settings.passive {
                                        "passive"
                                    } else {
                                        "active"
                                    }),
                                ),
                                ("sessions", vstr(settings.sessions.to_string())),
                            ]),
                        ),
                    ]),
                ),
            ]),
        ),
        (
            "engine",
            vobj([
                ("binary_sha256", vstr(binary_sha256)),
                ("evaluator", vstr("pre-m5-ast-reference")),
                ("name", vstr("milkybar-attack")),
                ("source_commit", vstr(options.source_commit.clone())),
                ("version", vstr("0.1.0")),
            ]),
        ),
        (
            "evidence",
            vobj([
                ("assurance", vstr("trusted-core-review")),
                ("manifest_sha256", vstr(manifest_sha256.clone())),
                (
                    "totals",
                    vobj([
                        ("aborted", vstr(totals.aborted.to_string())),
                        ("failed", vstr(totals.failed.to_string())),
                        ("passed", vstr(totals.passed.to_string())),
                        ("total", vstr(totals.total.to_string())),
                    ]),
                ),
            ]),
        ),
        (
            "inputs",
            vobj([
                (
                    "evidence_manifest",
                    vobj([
                        ("format", vstr(EVIDENCE_MANIFEST_FORMAT)),
                        ("path", vstr(MANIFEST_PATH)),
                        ("sha256", vstr(manifest_sha256)),
                    ]),
                ),
                (
                    "model_declarations",
                    varray([vobj([
                        ("format", vstr(MODEL_FORMAT)),
                        ("id", vstr(LEGACY_V1_ID)),
                        ("path", vstr(MODEL_PATH)),
                        ("sha256", vstr(model_sha256.clone())),
                    ])]),
                ),
                (
                    "protocol_sources",
                    varray([vobj([
                        ("path", vstr(options.source_rel.clone())),
                        ("sha256", vstr(source_sha256.clone())),
                    ])]),
                ),
                ("source_bundle_sha256", vstr(source_bundle)),
                (
                    "toolchain",
                    vobj([
                        (
                            "cargo_lock",
                            vobj([("path", vstr("Cargo.lock")), ("sha256", vstr(lock_sha256))]),
                        ),
                        ("source_commit", vstr(options.source_commit.clone())),
                    ]),
                ),
            ]),
        ),
        (
            "limitations",
            vobj([
                ("compiled_code", vbool(false)),
                ("model_relative", vbool(true)),
                ("proof", vbool(false)),
                ("real_world", vbool(false)),
            ]),
        ),
        (
            "model",
            vobj([
                ("assurance", vstr(LEGACY_V1_ASSURANCE)),
                (
                    "declaration",
                    vobj([
                        ("format", vstr(MODEL_FORMAT)),
                        ("path", vstr(MODEL_PATH)),
                        ("sha256", vstr(model_sha256.clone())),
                    ]),
                ),
                ("id", vstr(LEGACY_V1_ID)),
                (
                    "parameters",
                    vobj([
                        (
                            "group",
                            vobj([
                                ("cofactor", vstr(params.group.cofactor.clone())),
                                ("generator", vstr(params.group.generator.clone())),
                                ("name", vstr(params.group.name.clone())),
                                ("order", vstr(params.group.order.clone())),
                            ]),
                        ),
                        (
                            "hash",
                            vobj([
                                ("construction", vstr(params.hash.construction.clone())),
                                ("name", vstr(params.hash.name.clone())),
                                ("output_bytes", vstr(params.hash.output_bytes.clone())),
                            ]),
                        ),
                    ]),
                ),
            ]),
        ),
        (
            "result",
            vobj([
                ("outcome", vstr("model_relative_holds")),
                (
                    "producer_preconditions",
                    vobj([
                        ("attack_absent", vbool(true)),
                        ("notes_empty", vbool(true)),
                        ("static_analysis_clean", vbool(true)),
                        ("target_holds", vbool(true)),
                    ]),
                ),
                ("reason", vstr("exhaustive_menu_no_attack")),
                ("work_exhausted", vbool(false)),
            ]),
        ),
        (
            "seed",
            vobj([
                ("algorithm", vstr(SEED_ALGORITHM)),
                ("master", vstr(master_hex)),
                ("origin", vstr("fixed-test-vector")),
            ]),
        ),
    ]);
    let certificate_bytes = to_canonical_bytes(&certificate);
    let certificate_digest = hex_of_digest(&sha256_bytes(&certificate_bytes));
    if let Some(parent) = options.out.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .map_err(|e| err(format!("cannot create `{}`: {e}", parent.display())))?;
    }
    fs::write(&options.out, &certificate_bytes)
        .map_err(|e| err(format!("cannot write `{}`: {e}", options.out.display())))?;
    Ok(RecordOutput {
        certificate_bytes,
        certificate_digest,
        goal_text: text,
        source_sha256,
        configs: report_a.configs,
        slots,
        sessions: settings.sessions,
        exhaustive: report_a.exhaustive,
    })
}

pub fn parse_seed_arg(text: &str) -> Result<[u8; 32], RecordError> {
    parse_hex32(text).ok_or_else(|| err("seed must be 0x plus 64 lowercase hex digits"))
}
