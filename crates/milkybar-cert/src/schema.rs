//! Typed decoding for `mb-model-check-cert-v1` and its companion files.

use std::collections::BTreeMap;

use crate::digest::parse_hex32;
use crate::error::{Error, ErrorCode, pointer_join};
use crate::json::Value;

pub const CERT_VERSION: &str = "mb-model-check-cert-v1";
pub const MODEL_DECL_FORMAT: &str = "mb-model-decl-v1";
pub const EVIDENCE_MANIFEST_FORMAT: &str = "mb-evidence-manifest-v1";
pub const EVIDENCE_RECORD_FORMAT: &str = "mb-evidence-record-v1";

#[derive(Debug, Clone)]
pub struct Certificate {
    pub check: Check,
    pub engine: Engine,
    pub evidence: Evidence,
    pub inputs: Inputs,
    pub limitations: Limitations,
    pub model: Model,
    pub result: ResultSection,
    pub seed: Seed,
}

#[derive(Debug, Clone)]
pub struct Check {
    pub goal: Goal,
    pub kind: String,
    pub scope: Scope,
}

#[derive(Debug, Clone)]
pub struct Goal {
    pub declaration: GoalDeclaration,
    pub goal_index: u128,
    pub kind: String,
}

#[derive(Debug, Clone)]
pub struct GoalDeclaration {
    pub path: String,
    pub sha256: String,
    pub span_start: u128,
    pub span_end: u128,
    pub syntax: String,
    pub text: String,
    pub text_sha256: String,
}

#[derive(Debug, Clone)]
pub struct Scope {
    pub fragment: String,
    pub limits: Limits,
    pub search: Search,
    pub threat: Threat,
}

#[derive(Debug, Clone)]
pub struct Limits {
    pub attack_work_total: u128,
    pub secrecy_extra_cap: u128,
}

#[derive(Debug, Clone)]
pub struct Search {
    pub budget: u128,
    pub configs: u128,
    pub exhaustive: bool,
    pub option_radices: Vec<u128>,
    pub policy: String,
    pub slots: u128,
}

#[derive(Debug, Clone)]
pub struct Threat {
    pub corrupt: Vec<String>,
    pub leaks: Vec<String>,
    pub network: String,
    pub sessions: u128,
}

#[derive(Debug, Clone)]
pub struct Model {
    pub assurance: String,
    pub declaration: ModelDeclarationRef,
    pub id: String,
    pub parameters: ModelParameters,
}

#[derive(Debug, Clone)]
pub struct ModelDeclarationRef {
    pub format: String,
    pub path: String,
    pub sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModelParameters {
    pub group: GroupParameters,
    pub hash: HashParameters,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupParameters {
    pub cofactor: String,
    pub generator: String,
    pub name: String,
    pub order: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HashParameters {
    pub construction: String,
    pub name: String,
    pub output_bytes: String,
}

#[derive(Debug, Clone)]
pub struct Engine {
    pub binary_sha256: String,
    pub evaluator: String,
    pub name: String,
    pub source_commit: String,
    pub version: String,
}

#[derive(Debug, Clone)]
pub struct Seed {
    pub algorithm: String,
    pub master: String,
    pub origin: String,
}

#[derive(Debug, Clone)]
pub struct Inputs {
    pub evidence_manifest: EvidenceManifestRef,
    pub model_declarations: Vec<ModelDeclarationEntry>,
    pub protocol_sources: Vec<SourceEntry>,
    pub source_bundle_sha256: String,
    pub toolchain: Toolchain,
}

#[derive(Debug, Clone)]
pub struct EvidenceManifestRef {
    pub format: String,
    pub path: String,
    pub sha256: String,
}

#[derive(Debug, Clone)]
pub struct ModelDeclarationEntry {
    pub format: String,
    pub id: String,
    pub path: String,
    pub sha256: String,
}

#[derive(Debug, Clone)]
pub struct SourceEntry {
    pub path: String,
    pub sha256: String,
}

#[derive(Debug, Clone)]
pub struct Toolchain {
    pub cargo_lock: FileRef,
    pub source_commit: String,
}

#[derive(Debug, Clone)]
pub struct FileRef {
    pub path: String,
    pub sha256: String,
}

#[derive(Debug, Clone)]
pub struct Evidence {
    pub assurance: String,
    pub manifest_sha256: String,
    pub totals: Counts,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Counts {
    pub aborted: u128,
    pub failed: u128,
    pub passed: u128,
    pub total: u128,
}

#[derive(Debug, Clone)]
pub struct ResultSection {
    pub outcome: String,
    pub producer_preconditions: Preconditions,
    pub reason: String,
    pub work_exhausted: bool,
}

#[derive(Debug, Clone)]
pub struct Preconditions {
    pub attack_absent: bool,
    pub notes_empty: bool,
    pub static_analysis_clean: bool,
    pub target_holds: bool,
}

#[derive(Debug, Clone)]
pub struct Limitations {
    pub compiled_code: bool,
    pub model_relative: bool,
    pub proof: bool,
    pub real_world: bool,
}

#[derive(Debug, Clone)]
pub struct ModelDeclaration {
    pub assurance: String,
    pub format: String,
    pub group: GroupParameters,
    pub hash: HashParameters,
    pub id: String,
}

#[derive(Debug, Clone)]
pub struct EvidenceManifest {
    pub entries: Vec<ManifestEntry>,
    pub format: String,
}

#[derive(Debug, Clone)]
pub struct ManifestEntry {
    pub kind: String,
    pub path: String,
    pub sha256: String,
}

#[derive(Debug, Clone)]
pub struct EvidenceRecord {
    pub counts: Counts,
    pub format: String,
    pub kind: String,
    pub references: Vec<String>,
    pub result: String,
    pub subject: String,
}

pub fn parse_decimal(s: &str, pointer: &str, what: &str) -> Result<u128, Error> {
    if s.is_empty() {
        return Err(Error::new(
            ErrorCode::IntFormat,
            pointer,
            format!("{what} must be a decimal string"),
        ));
    }
    let bytes = s.as_bytes();
    if !bytes.iter().all(|b| b.is_ascii_digit()) {
        return Err(Error::new(
            ErrorCode::IntFormat,
            pointer,
            format!("{what} has a sign, fraction, or non-digit"),
        ));
    }
    if bytes.len() > 1 && bytes[0] == b'0' {
        return Err(Error::new(
            ErrorCode::IntFormat,
            pointer,
            format!("{what} has a leading zero"),
        ));
    }
    s.parse::<u128>().map_err(|_| {
        Error::new(
            ErrorCode::IntFormat,
            pointer,
            format!("{what} overflows 128 bits"),
        )
    })
}

fn expect_object<'a>(
    v: &'a Value,
    ptr: &str,
    what: &str,
) -> Result<&'a BTreeMap<String, Value>, Error> {
    v.as_object().ok_or_else(|| {
        Error::new(
            ErrorCode::FieldType,
            ptr,
            format!("{what} must be a JSON object"),
        )
    })
}

fn check_fields(map: &BTreeMap<String, Value>, expected: &[&str], ptr: &str) -> Result<(), Error> {
    for key in map.keys() {
        if !expected.contains(&key.as_str()) {
            return Err(Error::new(
                ErrorCode::FieldUnknown,
                pointer_join(ptr, key),
                "unknown field",
            ));
        }
    }
    Ok(())
}

fn required<'a>(
    map: &'a BTreeMap<String, Value>,
    key: &str,
    ptr: &str,
) -> Result<(&'a Value, String), Error> {
    let field_ptr = pointer_join(ptr, key);
    let value = map.get(key).ok_or_else(|| {
        Error::new(
            ErrorCode::FieldType,
            &field_ptr,
            format!("missing required field `{key}`"),
        )
    })?;
    Ok((value, field_ptr))
}

fn req_str(
    map: &BTreeMap<String, Value>,
    key: &str,
    ptr: &str,
    what: &str,
) -> Result<String, Error> {
    let (value, field_ptr) = required(map, key, ptr)?;
    value.as_str().map(String::from).ok_or_else(|| {
        Error::new(
            ErrorCode::FieldType,
            field_ptr,
            format!("{what} must be a string"),
        )
    })
}

fn req_bool(
    map: &BTreeMap<String, Value>,
    key: &str,
    ptr: &str,
    what: &str,
) -> Result<bool, Error> {
    let (value, field_ptr) = required(map, key, ptr)?;
    value.as_bool().ok_or_else(|| {
        Error::new(
            ErrorCode::FieldType,
            field_ptr,
            format!("{what} must be a boolean"),
        )
    })
}

fn req_dec(map: &BTreeMap<String, Value>, key: &str, ptr: &str, what: &str) -> Result<u128, Error> {
    let s = req_str(map, key, ptr, what)?;
    let field_ptr = pointer_join(ptr, key);
    parse_decimal(&s, &field_ptr, what)
}

fn req_hex32(map: &BTreeMap<String, Value>, key: &str, ptr: &str) -> Result<String, Error> {
    let s = req_str(map, key, ptr, key)?;
    let field_ptr = pointer_join(ptr, key);
    if parse_hex32(&s).is_none() {
        return Err(Error::new(
            ErrorCode::HexFormat,
            field_ptr,
            format!("`{key}` must be 0x plus 64 lowercase hex digits"),
        ));
    }
    Ok(s)
}

fn req_array<'a>(
    map: &'a BTreeMap<String, Value>,
    key: &str,
    ptr: &str,
) -> Result<(&'a [Value], String), Error> {
    let (value, field_ptr) = required(map, key, ptr)?;
    let items = value.as_array().ok_or_else(|| {
        Error::new(
            ErrorCode::FieldType,
            &field_ptr,
            format!("`{key}` must be an array"),
        )
    })?;
    Ok((items, field_ptr))
}

fn decode_string_array(
    map: &BTreeMap<String, Value>,
    key: &str,
    ptr: &str,
) -> Result<Vec<String>, Error> {
    let (items, array_ptr) = req_array(map, key, ptr)?;
    let mut out = Vec::with_capacity(items.len());
    for (i, item) in items.iter().enumerate() {
        let item_ptr = pointer_join(&array_ptr, &i.to_string());
        let s = item.as_str().ok_or_else(|| {
            Error::new(
                ErrorCode::FieldType,
                &item_ptr,
                format!("`{key}` entries must be strings"),
            )
        })?;
        out.push(s.to_string());
    }
    Ok(out)
}

pub fn decode_certificate(value: &Value) -> Result<Certificate, Error> {
    let map = expect_object(value, "", "certificate")?;
    let version = req_str(map, "certificate_version", "", "certificate_version")?;
    if version != CERT_VERSION {
        return Err(Error::new(
            ErrorCode::CertVersion,
            "/certificate_version",
            format!("unsupported certificate_version `{version}`"),
        ));
    }
    check_fields(
        map,
        &[
            "certificate_version",
            "check",
            "engine",
            "evidence",
            "inputs",
            "limitations",
            "model",
            "result",
            "seed",
        ],
        "",
    )?;
    let check = decode_check(required(map, "check", "")?.0, "/check")?;
    let engine = decode_engine(required(map, "engine", "")?.0, "/engine")?;
    let evidence = decode_evidence(required(map, "evidence", "")?.0, "/evidence")?;
    let inputs = decode_inputs(required(map, "inputs", "")?.0, "/inputs")?;
    let limitations = decode_limitations(required(map, "limitations", "")?.0, "/limitations")?;
    let model = decode_model(required(map, "model", "")?.0, "/model")?;
    let result = decode_result(required(map, "result", "")?.0, "/result")?;
    let seed = decode_seed(required(map, "seed", "")?.0, "/seed")?;
    Ok(Certificate {
        check,
        engine,
        evidence,
        inputs,
        limitations,
        model,
        result,
        seed,
    })
}

fn decode_check(value: &Value, ptr: &str) -> Result<Check, Error> {
    let map = expect_object(value, ptr, "check")?;
    check_fields(map, &["goal", "kind", "scope"], ptr)?;
    let goal = decode_goal(required(map, "goal", ptr)?.0, &pointer_join(ptr, "goal"))?;
    let kind = req_str(map, "kind", ptr, "check.kind")?;
    let scope = decode_scope(required(map, "scope", ptr)?.0, &pointer_join(ptr, "scope"))?;
    Ok(Check { goal, kind, scope })
}

fn decode_goal(value: &Value, ptr: &str) -> Result<Goal, Error> {
    let map = expect_object(value, ptr, "goal")?;
    check_fields(map, &["declaration", "goal_index", "kind"], ptr)?;
    let declaration = decode_goal_declaration(
        required(map, "declaration", ptr)?.0,
        &pointer_join(ptr, "declaration"),
    )?;
    let goal_index = req_dec(map, "goal_index", ptr, "goal_index")?;
    let kind = req_str(map, "kind", ptr, "goal.kind")?;
    Ok(Goal {
        declaration,
        goal_index,
        kind,
    })
}

fn decode_goal_declaration(value: &Value, ptr: &str) -> Result<GoalDeclaration, Error> {
    let map = expect_object(value, ptr, "goal declaration")?;
    check_fields(
        map,
        &[
            "path",
            "sha256",
            "span_end",
            "span_start",
            "syntax",
            "text",
            "text_sha256",
        ],
        ptr,
    )?;
    Ok(GoalDeclaration {
        path: req_str(map, "path", ptr, "declaration.path")?,
        sha256: req_hex32(map, "sha256", ptr)?,
        span_start: req_dec(map, "span_start", ptr, "span_start")?,
        span_end: req_dec(map, "span_end", ptr, "span_end")?,
        syntax: req_str(map, "syntax", ptr, "declaration.syntax")?,
        text: req_str(map, "text", ptr, "declaration.text")?,
        text_sha256: req_hex32(map, "text_sha256", ptr)?,
    })
}

fn decode_scope(value: &Value, ptr: &str) -> Result<Scope, Error> {
    let map = expect_object(value, ptr, "scope")?;
    check_fields(map, &["fragment", "limits", "search", "threat"], ptr)?;
    Ok(Scope {
        fragment: req_str(map, "fragment", ptr, "scope.fragment")?,
        limits: decode_limits(
            required(map, "limits", ptr)?.0,
            &pointer_join(ptr, "limits"),
        )?,
        search: decode_search(
            required(map, "search", ptr)?.0,
            &pointer_join(ptr, "search"),
        )?,
        threat: decode_threat(
            required(map, "threat", ptr)?.0,
            &pointer_join(ptr, "threat"),
        )?,
    })
}

fn decode_limits(value: &Value, ptr: &str) -> Result<Limits, Error> {
    let map = expect_object(value, ptr, "limits")?;
    check_fields(map, &["attack_work_total", "secrecy_extra_cap"], ptr)?;
    Ok(Limits {
        attack_work_total: req_dec(map, "attack_work_total", ptr, "attack_work_total")?,
        secrecy_extra_cap: req_dec(map, "secrecy_extra_cap", ptr, "secrecy_extra_cap")?,
    })
}

fn decode_search(value: &Value, ptr: &str) -> Result<Search, Error> {
    let map = expect_object(value, ptr, "search")?;
    check_fields(
        map,
        &[
            "budget",
            "configs",
            "exhaustive",
            "option_radices",
            "policy",
            "slots",
        ],
        ptr,
    )?;
    let (items, array_ptr) = req_array(map, "option_radices", ptr)?;
    let mut option_radices = Vec::with_capacity(items.len());
    for (i, item) in items.iter().enumerate() {
        let item_ptr = pointer_join(&array_ptr, &i.to_string());
        let s = item.as_str().ok_or_else(|| {
            Error::new(
                ErrorCode::FieldType,
                &item_ptr,
                "option_radices entries must be decimal strings",
            )
        })?;
        option_radices.push(parse_decimal(s, &item_ptr, "option_radices entry")?);
    }
    Ok(Search {
        budget: req_dec(map, "budget", ptr, "search.budget")?,
        configs: req_dec(map, "configs", ptr, "search.configs")?,
        exhaustive: req_bool(map, "exhaustive", ptr, "search.exhaustive")?,
        option_radices,
        policy: req_str(map, "policy", ptr, "search.policy")?,
        slots: req_dec(map, "slots", ptr, "search.slots")?,
    })
}

fn decode_threat(value: &Value, ptr: &str) -> Result<Threat, Error> {
    let map = expect_object(value, ptr, "threat")?;
    check_fields(map, &["corrupt", "leaks", "network", "sessions"], ptr)?;
    Ok(Threat {
        corrupt: decode_string_array(map, "corrupt", ptr)?,
        leaks: decode_string_array(map, "leaks", ptr)?,
        network: req_str(map, "network", ptr, "threat.network")?,
        sessions: req_dec(map, "sessions", ptr, "threat.sessions")?,
    })
}

fn decode_model(value: &Value, ptr: &str) -> Result<Model, Error> {
    let map = expect_object(value, ptr, "model")?;
    check_fields(map, &["assurance", "declaration", "id", "parameters"], ptr)?;
    let decl_map_value = required(map, "declaration", ptr)?.0;
    let decl_ptr = pointer_join(ptr, "declaration");
    let decl_map = expect_object(decl_map_value, &decl_ptr, "model.declaration")?;
    check_fields(decl_map, &["format", "path", "sha256"], &decl_ptr)?;
    let declaration = ModelDeclarationRef {
        format: req_str(decl_map, "format", &decl_ptr, "model.declaration.format")?,
        path: req_str(decl_map, "path", &decl_ptr, "model.declaration.path")?,
        sha256: req_hex32(decl_map, "sha256", &decl_ptr)?,
    };
    Ok(Model {
        assurance: req_str(map, "assurance", ptr, "model.assurance")?,
        declaration,
        id: req_str(map, "id", ptr, "model.id")?,
        parameters: decode_model_parameters(
            required(map, "parameters", ptr)?.0,
            &pointer_join(ptr, "parameters"),
        )?,
    })
}

fn decode_model_parameters(value: &Value, ptr: &str) -> Result<ModelParameters, Error> {
    let map = expect_object(value, ptr, "model.parameters")?;
    check_fields(map, &["group", "hash"], ptr)?;
    let group_ptr = pointer_join(ptr, "group");
    let group = decode_group_parameters(required(map, "group", ptr)?.0, &group_ptr)?;
    let hash_ptr = pointer_join(ptr, "hash");
    let hash = decode_hash_parameters(required(map, "hash", ptr)?.0, &hash_ptr)?;
    Ok(ModelParameters { group, hash })
}

fn decode_group_parameters(value: &Value, ptr: &str) -> Result<GroupParameters, Error> {
    let map = expect_object(value, ptr, "group parameters")?;
    check_fields(map, &["cofactor", "generator", "name", "order"], ptr)?;
    Ok(GroupParameters {
        cofactor: req_str(map, "cofactor", ptr, "group.cofactor")?,
        generator: req_str(map, "generator", ptr, "group.generator")?,
        name: req_str(map, "name", ptr, "group.name")?,
        order: req_str(map, "order", ptr, "group.order")?,
    })
}

fn decode_hash_parameters(value: &Value, ptr: &str) -> Result<HashParameters, Error> {
    let map = expect_object(value, ptr, "hash parameters")?;
    check_fields(map, &["construction", "name", "output_bytes"], ptr)?;
    Ok(HashParameters {
        construction: req_str(map, "construction", ptr, "hash.construction")?,
        name: req_str(map, "name", ptr, "hash.name")?,
        output_bytes: req_str(map, "output_bytes", ptr, "hash.output_bytes")?,
    })
}

fn decode_engine(value: &Value, ptr: &str) -> Result<Engine, Error> {
    let map = expect_object(value, ptr, "engine")?;
    check_fields(
        map,
        &[
            "binary_sha256",
            "evaluator",
            "name",
            "source_commit",
            "version",
        ],
        ptr,
    )?;
    Ok(Engine {
        binary_sha256: req_hex32(map, "binary_sha256", ptr)?,
        evaluator: req_str(map, "evaluator", ptr, "engine.evaluator")?,
        name: req_str(map, "name", ptr, "engine.name")?,
        source_commit: req_str(map, "source_commit", ptr, "engine.source_commit")?,
        version: req_str(map, "version", ptr, "engine.version")?,
    })
}

fn decode_seed(value: &Value, ptr: &str) -> Result<Seed, Error> {
    let map = expect_object(value, ptr, "seed")?;
    check_fields(map, &["algorithm", "master", "origin"], ptr)?;
    Ok(Seed {
        algorithm: req_str(map, "algorithm", ptr, "seed.algorithm")?,
        master: req_str(map, "master", ptr, "seed.master")?,
        origin: req_str(map, "origin", ptr, "seed.origin")?,
    })
}

fn decode_inputs(value: &Value, ptr: &str) -> Result<Inputs, Error> {
    let map = expect_object(value, ptr, "inputs")?;
    check_fields(
        map,
        &[
            "evidence_manifest",
            "model_declarations",
            "protocol_sources",
            "source_bundle_sha256",
            "toolchain",
        ],
        ptr,
    )?;
    let em_ptr = pointer_join(ptr, "evidence_manifest");
    let em_map = expect_object(
        required(map, "evidence_manifest", ptr)?.0,
        &em_ptr,
        "evidence_manifest",
    )?;
    check_fields(em_map, &["format", "path", "sha256"], &em_ptr)?;
    let evidence_manifest = EvidenceManifestRef {
        format: req_str(em_map, "format", &em_ptr, "evidence_manifest.format")?,
        path: req_str(em_map, "path", &em_ptr, "evidence_manifest.path")?,
        sha256: req_hex32(em_map, "sha256", &em_ptr)?,
    };

    let (model_items, model_array_ptr) = req_array(map, "model_declarations", ptr)?;
    let mut model_declarations = Vec::with_capacity(model_items.len());
    for (i, item) in model_items.iter().enumerate() {
        let item_ptr = pointer_join(&model_array_ptr, &i.to_string());
        let item_map = expect_object(item, &item_ptr, "model declaration entry")?;
        check_fields(item_map, &["format", "id", "path", "sha256"], &item_ptr)?;
        model_declarations.push(ModelDeclarationEntry {
            format: req_str(item_map, "format", &item_ptr, "model_declarations.format")?,
            id: req_str(item_map, "id", &item_ptr, "model_declarations.id")?,
            path: req_str(item_map, "path", &item_ptr, "model_declarations.path")?,
            sha256: req_hex32(item_map, "sha256", &item_ptr)?,
        });
    }

    let (source_items, source_array_ptr) = req_array(map, "protocol_sources", ptr)?;
    let mut protocol_sources = Vec::with_capacity(source_items.len());
    for (i, item) in source_items.iter().enumerate() {
        let item_ptr = pointer_join(&source_array_ptr, &i.to_string());
        let item_map = expect_object(item, &item_ptr, "protocol source entry")?;
        check_fields(item_map, &["path", "sha256"], &item_ptr)?;
        protocol_sources.push(SourceEntry {
            path: req_str(item_map, "path", &item_ptr, "protocol_sources.path")?,
            sha256: req_hex32(item_map, "sha256", &item_ptr)?,
        });
    }

    let toolchain_ptr = pointer_join(ptr, "toolchain");
    let toolchain_map = expect_object(
        required(map, "toolchain", ptr)?.0,
        &toolchain_ptr,
        "toolchain",
    )?;
    check_fields(
        toolchain_map,
        &["cargo_lock", "source_commit"],
        &toolchain_ptr,
    )?;
    let lock_ptr = pointer_join(&toolchain_ptr, "cargo_lock");
    let lock_map = expect_object(
        required(toolchain_map, "cargo_lock", &toolchain_ptr)?.0,
        &lock_ptr,
        "cargo_lock",
    )?;
    check_fields(lock_map, &["path", "sha256"], &lock_ptr)?;
    let cargo_lock = FileRef {
        path: req_str(lock_map, "path", &lock_ptr, "cargo_lock.path")?,
        sha256: req_hex32(lock_map, "sha256", &lock_ptr)?,
    };
    Ok(Inputs {
        evidence_manifest,
        model_declarations,
        protocol_sources,
        source_bundle_sha256: req_hex32(map, "source_bundle_sha256", ptr)?,
        toolchain: Toolchain {
            cargo_lock,
            source_commit: req_str(
                toolchain_map,
                "source_commit",
                &toolchain_ptr,
                "toolchain.source_commit",
            )?,
        },
    })
}

fn decode_counts_map(
    map: &BTreeMap<String, Value>,
    ptr: &str,
    what: &str,
) -> Result<Counts, Error> {
    check_fields(map, &["aborted", "failed", "passed", "total"], ptr)?;
    Ok(Counts {
        aborted: req_dec(map, "aborted", ptr, &format!("{what}.aborted"))?,
        failed: req_dec(map, "failed", ptr, &format!("{what}.failed"))?,
        passed: req_dec(map, "passed", ptr, &format!("{what}.passed"))?,
        total: req_dec(map, "total", ptr, &format!("{what}.total"))?,
    })
}

fn decode_evidence(value: &Value, ptr: &str) -> Result<Evidence, Error> {
    let map = expect_object(value, ptr, "evidence")?;
    check_fields(map, &["assurance", "manifest_sha256", "totals"], ptr)?;
    let totals_ptr = pointer_join(ptr, "totals");
    let totals_map = expect_object(
        required(map, "totals", ptr)?.0,
        &totals_ptr,
        "evidence.totals",
    )?;
    Ok(Evidence {
        assurance: req_str(map, "assurance", ptr, "evidence.assurance")?,
        manifest_sha256: req_hex32(map, "manifest_sha256", ptr)?,
        totals: decode_counts_map(totals_map, &totals_ptr, "evidence.totals")?,
    })
}

fn decode_result(value: &Value, ptr: &str) -> Result<ResultSection, Error> {
    let map = expect_object(value, ptr, "result")?;
    check_fields(
        map,
        &[
            "outcome",
            "producer_preconditions",
            "reason",
            "work_exhausted",
        ],
        ptr,
    )?;
    let pre_ptr = pointer_join(ptr, "producer_preconditions");
    let pre_map = expect_object(
        required(map, "producer_preconditions", ptr)?.0,
        &pre_ptr,
        "producer_preconditions",
    )?;
    check_fields(
        pre_map,
        &[
            "attack_absent",
            "notes_empty",
            "static_analysis_clean",
            "target_holds",
        ],
        &pre_ptr,
    )?;
    Ok(ResultSection {
        outcome: req_str(map, "outcome", ptr, "result.outcome")?,
        producer_preconditions: Preconditions {
            attack_absent: req_bool(pre_map, "attack_absent", &pre_ptr, "attack_absent")?,
            notes_empty: req_bool(pre_map, "notes_empty", &pre_ptr, "notes_empty")?,
            static_analysis_clean: req_bool(
                pre_map,
                "static_analysis_clean",
                &pre_ptr,
                "static_analysis_clean",
            )?,
            target_holds: req_bool(pre_map, "target_holds", &pre_ptr, "target_holds")?,
        },
        reason: req_str(map, "reason", ptr, "result.reason")?,
        work_exhausted: req_bool(map, "work_exhausted", ptr, "result.work_exhausted")?,
    })
}

fn decode_limitations(value: &Value, ptr: &str) -> Result<Limitations, Error> {
    let map = expect_object(value, ptr, "limitations")?;
    check_fields(
        map,
        &["compiled_code", "model_relative", "proof", "real_world"],
        ptr,
    )?;
    Ok(Limitations {
        compiled_code: req_bool(map, "compiled_code", ptr, "limitations.compiled_code")?,
        model_relative: req_bool(map, "model_relative", ptr, "limitations.model_relative")?,
        proof: req_bool(map, "proof", ptr, "limitations.proof")?,
        real_world: req_bool(map, "real_world", ptr, "limitations.real_world")?,
    })
}

pub fn decode_model_declaration(value: &Value, ptr: &str) -> Result<ModelDeclaration, Error> {
    let map = expect_object(value, ptr, "model declaration")?;
    check_fields(map, &["assurance", "format", "group", "hash", "id"], ptr)?;
    let group_ptr = pointer_join(ptr, "group");
    let group = decode_group_parameters(required(map, "group", ptr)?.0, &group_ptr)?;
    let hash_ptr = pointer_join(ptr, "hash");
    let hash = decode_hash_parameters(required(map, "hash", ptr)?.0, &hash_ptr)?;
    Ok(ModelDeclaration {
        assurance: req_str(map, "assurance", ptr, "assurance")?,
        format: req_str(map, "format", ptr, "format")?,
        group,
        hash,
        id: req_str(map, "id", ptr, "id")?,
    })
}

pub fn decode_evidence_manifest(value: &Value, ptr: &str) -> Result<EvidenceManifest, Error> {
    let map = expect_object(value, ptr, "evidence manifest")?;
    check_fields(map, &["entries", "format"], ptr)?;
    let (items, array_ptr) = req_array(map, "entries", ptr)?;
    let mut entries = Vec::with_capacity(items.len());
    for (i, item) in items.iter().enumerate() {
        let item_ptr = pointer_join(&array_ptr, &i.to_string());
        let item_map = expect_object(item, &item_ptr, "manifest entry")?;
        check_fields(item_map, &["kind", "path", "sha256"], &item_ptr)?;
        entries.push(ManifestEntry {
            kind: req_str(item_map, "kind", &item_ptr, "entry.kind")?,
            path: req_str(item_map, "path", &item_ptr, "entry.path")?,
            sha256: req_hex32(item_map, "sha256", &item_ptr)?,
        });
    }
    Ok(EvidenceManifest {
        entries,
        format: req_str(map, "format", ptr, "format")?,
    })
}

pub fn decode_evidence_record(value: &Value, ptr: &str) -> Result<EvidenceRecord, Error> {
    let map = expect_object(value, ptr, "evidence record")?;
    check_fields(
        map,
        &[
            "counts",
            "format",
            "kind",
            "references",
            "result",
            "subject",
        ],
        ptr,
    )?;
    let counts_ptr = pointer_join(ptr, "counts");
    let counts_map = expect_object(required(map, "counts", ptr)?.0, &counts_ptr, "counts")?;
    Ok(EvidenceRecord {
        counts: decode_counts_map(counts_map, &counts_ptr, "counts")?,
        format: req_str(map, "format", ptr, "format")?,
        kind: req_str(map, "kind", ptr, "kind")?,
        references: decode_string_array(map, "references", ptr)?,
        result: req_str(map, "result", ptr, "result")?,
        subject: req_str(map, "subject", ptr, "subject")?,
    })
}
