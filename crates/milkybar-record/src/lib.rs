use std::collections::BTreeSet;
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};

use milkybar_cert::digest::{
    hex_digits, hex_of_digest, is_lower_hex_40, sha256_bytes, source_bundle_digest,
};
use milkybar_cert::json::{Value, parse_strict_canonical, to_canonical_bytes};
use milkybar_cert::model::{
    LEGACY_V1_ASSURANCE, LEGACY_V1_ID, MODEL_FORMAT, legacy_v1_canonical_bytes,
    legacy_v1_declaration, legacy_v1_sha256,
};
use milkybar_cert::rules::{is_valid_relative_path, parse_secrecy_goal_text};
use milkybar_cert::schema::EVIDENCE_MANIFEST_FORMAT;
use milkybar_cert::{ATTACK_WORK_TOTAL_V1, SECRECY_EXTRA_CAP_V1, validate_evidence_bundle};
use milkybar_core::ast::{GoalKind, MAX_SESSIONS, Protocol, StepItem, ThreatDecl};
use milkybar_core::attack::{
    AttackOptions, AttackReport, MAX_ATTACK_WORK, MAX_SECRECY_EXTRA, Verdict,
};
pub use milkybar_core::drbg::{SEED_ALGORITHM, Sha256CtrDrbg};
use milkybar_lang::{module, preview, secrecy};
use milkybar_proto::plan::{Program, as_written};

pub const MODEL_PATH: &str = "models/legacy-v1.json";
pub const MANIFEST_PATH: &str = "models/legacy-v1/evidence.json";

const _: () = assert!(
    MAX_ATTACK_WORK as u128 == ATTACK_WORK_TOTAL_V1
        && MAX_SECRECY_EXTRA as u128 == SECRECY_EXTRA_CAP_V1
        && MAX_SESSIONS as u128 == milkybar_cert::check::MAX_SESSIONS
);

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

#[derive(Debug, Clone)]
pub struct RecordOptions {
    pub root: PathBuf,
    pub source_rel: String,
    pub unified: bool,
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
    pub digest_path: PathBuf,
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
        Verdict::Violated {
            summary,
            trace,
            derivation,
            ..
        } => (
            "Violated",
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

fn legacy_protocol(source: &str) -> Result<Protocol, RecordError> {
    milkybar_core::parser::parse_str(source).map_err(|diags| {
        err(format!(
            "source parse failed: {} diagnostic(s)",
            diags.len()
        ))
    })
}

/// The engine input of a unified root. A certificate binds one source file, so the root can import
/// nothing.
fn unified_protocol(path: &str, source: &str) -> Result<Protocol, RecordError> {
    if preview::imports(source).is_ok_and(|imports| !imports.is_empty()) {
        return Err(err(
            "the source imports a module, which a certificate does not bind",
        ));
    }
    let failed = |count: usize| err(format!("source check failed: {count} diagnostic(s)"));
    let loaded = preview::check(path, |wanted| {
        if wanted == path {
            Some(source.to_string())
        } else {
            module::std_file(wanted)
        }
    });
    let checked = loaded.checked.map_err(|diags| failed(diags.len()))?;
    let mut diagnostics = checked.program.warnings.len();
    diagnostics += secrecy::check(&checked.audited()).len();
    let program = Program::new(path, loaded.sources, checked)
        .map_err(|rejected| failed(rejected.diagnostics.len()))?;
    let plan = program
        .plan()
        .ok_or_else(|| err("the source has no protocol, or one with handlers"))?;
    if let Some(first) = plan.unrepresented.first() {
        return Err(err(format!(
            "no analysis exists for {} in this protocol",
            first.construct
        )));
    }
    diagnostics += plan.warnings.len();
    if diagnostics > 0 {
        return Err(unclean(diagnostics));
    }
    Ok(plan.engine_input.clone())
}

fn unclean(diagnostics: usize) -> RecordError {
    err(format!(
        "static analysis is not clean ({diagnostics} diagnostic(s)); refusing to record"
    ))
}

fn source_name(mut name: String) -> String {
    as_written(&mut name);
    name
}

/// The threat model in the terms of a v1 certificate, which has no field for a compromise after a
/// step, for `interleave` or for `rom`.
fn settings_for(proto: &Protocol) -> Result<SettingsInfo, RecordError> {
    let mut sessions = 1usize;
    let mut passive = false;
    let mut corrupt = BTreeSet::new();
    let mut leaks = BTreeSet::new();
    if let Some(ThreatDecl {
        sessions: counts,
        network: _,
        passive: is_passive,
        corrupt: corrupted,
        corrupt_after,
        leaks: leaked,
        interleave,
        rom_programmable,
        span: _,
    }) = &proto.threat
    {
        let unrecorded = [
            (!corrupt_after.is_empty(), "corrupt .. after step"),
            (
                leaked.iter().any(|l| l.after_step.is_some()),
                "leak .. after step",
            ),
            (*interleave, "interleave"),
            (*rom_programmable, "rom programmable"),
        ];
        if let Some((_, setting)) = unrecorded.iter().find(|(declared, _)| *declared) {
            return Err(err(format!(
                "a v1 certificate cannot record the threat setting `{setting}`"
            )));
        }
        for (_, n) in counts {
            sessions = sessions.max(*n as usize);
        }
        passive = *is_passive;
        for c in corrupted {
            corrupt.insert(source_name(c.name.clone()));
        }
        for l in leaked {
            leaks.insert(source_name(format!("{}.{}", l.owner.name, l.var.name)));
        }
    }
    Ok(SettingsInfo {
        sessions,
        passive,
        corrupt: corrupt.into_iter().collect(),
        leaks: leaks.into_iter().collect(),
    })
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
    if !is_valid_relative_path(path) {
        return Err(err(format!(
            "source path `{path}` is not a normalized relative path without control characters or reserved output tokens"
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

    let ast = if options.unified {
        unified_protocol(&options.source_rel, &source)?
    } else {
        legacy_protocol(&source)?
    };
    if ast.groupless() {
        return Err(err("a protocol without a group cannot be recorded"));
    }
    milkybar_core::group::require_legacy(&ast, "record")
        .map_err(|d| err(d.render(&source_path.display().to_string(), &source)))?;
    let diagnostics = milkybar_core::analyzer::analyze(&ast);
    let static_analysis_clean = diagnostics.is_empty();
    if !static_analysis_clean {
        return Err(unclean(diagnostics.len()));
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
    if parse_secrecy_goal_text(&text).is_none() {
        return Err(err(
            "goal declaration does not match `goal secrecy <Role>.<ident>;` with ASCII identifiers and no reserved verdict tokens",
        ));
    }
    let settings = settings_for(&ast)?;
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
        ..AttackOptions::default()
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
    let manifest_bytes = fs::read(&manifest_path).map_err(|e| {
        err(format!(
            "cannot read evidence manifest `{}`: {e}",
            manifest_path.display()
        ))
    })?;
    let manifest_sha256 = hex_of_digest(&sha256_bytes(&manifest_bytes));
    let evidence_bundle =
        validate_evidence_bundle(&root, MANIFEST_PATH, &manifest_sha256, LEGACY_V1_ID)
            .map_err(|e| err(format!("evidence bundle validation failed: {e}")))?;
    let totals = evidence_bundle.totals;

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
                                ("attack_work_total", vstr(MAX_ATTACK_WORK.to_string())),
                                ("secrecy_extra_cap", vstr(MAX_SECRECY_EXTRA.to_string())),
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
                        ("sha256", vstr(model_sha256)),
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
    let mut digest_os = options.out.as_os_str().to_os_string();
    digest_os.push(".sha256");
    let digest_path = PathBuf::from(digest_os);
    fs::write(&digest_path, format!("{certificate_digest}\n"))
        .map_err(|e| err(format!("cannot write `{}`: {e}", digest_path.display())))?;
    Ok(RecordOutput {
        certificate_bytes,
        certificate_digest,
        digest_path,
        goal_text: text,
        source_sha256,
        configs: report_a.configs,
        slots,
        sessions: settings.sessions,
        exhaustive: report_a.exhaustive,
    })
}

pub fn parse_seed_arg(text: &str) -> Result<[u8; 32], RecordError> {
    milkybar_core::drbg::parse_seed_arg(text).map_err(err)
}
