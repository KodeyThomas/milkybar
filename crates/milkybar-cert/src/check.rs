//! Offline certificate checking pipeline.

use std::fs;
use std::path::{Path, PathBuf};

use crate::digest::{
    MAX_FILE_BYTES, hex_of_digest, is_lower_hex_40, parse_hex32, sha256_bytes, source_bundle_digest,
};
use crate::error::{Error, ErrorCode};
use crate::json::{Value, parse_strict_canonical};
use crate::model::{
    LEGACY_V1_ASSURANCE, LEGACY_V1_ID, MODEL_FORMAT, legacy_v1_canonical_bytes,
    legacy_v1_declaration, legacy_v1_parameters, legacy_v1_sha256,
};
use crate::rules::{
    is_strictly_sorted_unique, is_valid_relative_path, parse_secrecy_goal_text,
    toolchain_lock_snapshot_path,
};
use crate::schema::{
    CERT_VERSION, Certificate, Counts, EVIDENCE_MANIFEST_FORMAT, EVIDENCE_RECORD_FORMAT,
    ModelParameters, decode_certificate, decode_evidence_manifest, decode_evidence_record,
    decode_model_declaration,
};

pub const SEARCH_POLICY: &str = "mb-search-menu-v1";
pub const FRAGMENT_V1: &str = "scalar-point-single-group-v1";
pub const GOAL_SYNTAX_V1: &str = "milkybar-goal-v1";
pub const ENGINE_NAME: &str = "milkybar-attack";
pub const ENGINE_VERSION_V1: &str = "0.1.0";
pub const ENGINE_EVALUATOR_V1: &str = "pre-m5-ast-reference";
pub const SEED_ALGORITHM: &str = "sha256-ctr-drbg-v1";
pub const ATTACK_WORK_TOTAL_V1: u128 = 100_000_000;
pub const SECRECY_EXTRA_CAP_V1: u128 = 512;
pub const MAX_SESSIONS: u128 = 8;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Accepted {
    pub certificate_version: String,
    pub check_kind: String,
    pub goal_kind: String,
    pub goal_summary: String,
    pub goal_index: u128,
    pub source_path: String,
    pub source_sha256: String,
    pub model_id: String,
    pub model_assurance: String,
    pub sessions: u128,
    pub network: String,
    pub slots: u128,
    pub configs: u128,
    pub exhaustive: bool,
    pub digest: String,
}

/// Check one certificate file against files under `root`.
pub fn check_certificate(
    cert_path: &Path,
    root: &Path,
    expect_digest: Option<&str>,
) -> Result<Accepted, Error> {
    let cert_bytes = fs::read(cert_path).map_err(|e| {
        Error::new(
            ErrorCode::Io,
            "",
            format!("cannot read certificate `{}`: {e}", cert_path.display()),
        )
    })?;
    if cert_bytes.len() > MAX_FILE_BYTES {
        return Err(Error::new(
            ErrorCode::Size,
            "",
            format!(
                "certificate is {} bytes, limit is {MAX_FILE_BYTES}",
                cert_bytes.len()
            ),
        ));
    }
    let digest_bytes = sha256_bytes(&cert_bytes);
    let digest = hex_of_digest(&digest_bytes);
    if let Some(expected) = expect_digest {
        let Some(expected_bytes) = parse_hex32(expected) else {
            return Err(Error::new(
                ErrorCode::HexFormat,
                "",
                "expected digest must be 0x plus 64 lowercase hex digits",
            ));
        };
        if expected_bytes != digest_bytes {
            return Err(Error::new(
                ErrorCode::SelfRef,
                "/digest",
                format!("certificate digest is {digest}, expected {expected}"),
            ));
        }
    }
    let value = parse_strict_canonical(&cert_bytes)?;
    let cert = decode_certificate(&value)?;
    let root = fs::canonicalize(root).map_err(|e| {
        Error::new(
            ErrorCode::Io,
            "",
            format!("cannot resolve input root `{}`: {e}", root.display()),
        )
    })?;
    verify_certificate(&cert, &root, digest)
}

pub fn check_certificate_value(value: &Value, root: &Path) -> Result<Accepted, Error> {
    let canonical = crate::json::to_canonical_bytes(value);
    let digest = hex_of_digest(&sha256_bytes(&canonical));
    let cert = decode_certificate(value)?;
    let root = fs::canonicalize(root).map_err(|e| {
        Error::new(
            ErrorCode::Io,
            "",
            format!("cannot resolve input root `{}`: {e}", root.display()),
        )
    })?;
    verify_certificate(&cert, &root, digest)
}

fn validate_rel_path(path: &str, ptr: &str) -> Result<(), Error> {
    if !is_valid_relative_path(path) {
        return Err(Error::new(
            ErrorCode::Path,
            ptr,
            "path must be a normalized relative POSIX path without control characters or reserved output tokens",
        ));
    }
    Ok(())
}

fn list_files_under(root: &Path, dir_rel: &str) -> Result<Vec<String>, Error> {
    let base = if dir_rel.is_empty() {
        root.to_path_buf()
    } else {
        root.join(dir_rel)
    };
    let base = fs::canonicalize(&base).map_err(|e| {
        Error::new(
            ErrorCode::Io,
            "/entries",
            format!("cannot read evidence directory: {e}"),
        )
    })?;
    if !base.starts_with(root) {
        return Err(Error::new(
            ErrorCode::Path,
            "/entries",
            "evidence directory resolves outside the input root",
        ));
    }
    fn walk(base: &Path, rel: &str, out: &mut Vec<String>) -> std::io::Result<()> {
        for entry in fs::read_dir(base)? {
            let entry = entry?;
            let name = entry.file_name().into_string().map_err(|_| {
                std::io::Error::new(std::io::ErrorKind::InvalidData, "non-UTF-8 filename")
            })?;
            let child_rel = if rel.is_empty() {
                name
            } else {
                format!("{rel}/{name}")
            };
            let file_type = entry.file_type()?;
            if file_type.is_dir() {
                walk(&entry.path(), &child_rel, out)?;
            } else {
                out.push(child_rel);
            }
        }
        Ok(())
    }
    let mut files = Vec::new();
    walk(&base, dir_rel, &mut files).map_err(|e| {
        Error::new(
            ErrorCode::Io,
            "/entries",
            format!("cannot list evidence directory: {e}"),
        )
    })?;
    files.sort();
    Ok(files)
}

fn resolve_under(root: &Path, rel: &str, ptr: &str) -> Result<PathBuf, Error> {
    validate_rel_path(rel, ptr)?;
    let candidate = root.join(rel);
    let canonical = fs::canonicalize(&candidate)
        .map_err(|e| Error::new(ErrorCode::Io, ptr, format!("cannot read `{rel}`: {e}")))?;
    if !canonical.starts_with(root) {
        return Err(Error::new(
            ErrorCode::Path,
            ptr,
            format!("`{rel}` resolves outside the input root"),
        ));
    }
    Ok(canonical)
}

fn read_file(path: &Path, rel: &str, ptr: &str, json_cap: bool) -> Result<Vec<u8>, Error> {
    let bytes = fs::read(path)
        .map_err(|e| Error::new(ErrorCode::Io, ptr, format!("cannot read `{rel}`: {e}")))?;
    if json_cap && bytes.len() > MAX_FILE_BYTES {
        return Err(Error::new(
            ErrorCode::Size,
            ptr,
            format!(
                "`{rel}` is {} bytes, limit is {MAX_FILE_BYTES}",
                bytes.len()
            ),
        ));
    }
    Ok(bytes)
}

fn sorted_unique(items: &[String], ptr: &str, what: &str) -> Result<(), Error> {
    for pair in items.windows(2) {
        match pair[0].as_bytes().cmp(pair[1].as_bytes()) {
            std::cmp::Ordering::Less => {}
            std::cmp::Ordering::Equal => {
                return Err(Error::new(
                    ErrorCode::Path,
                    ptr,
                    format!("{what} contains duplicate `{}`", pair[0]),
                ));
            }
            std::cmp::Ordering::Greater => {
                return Err(Error::new(
                    ErrorCode::FieldType,
                    ptr,
                    format!("{what} is not sorted"),
                ));
            }
        }
    }
    Ok(())
}

fn verify_certificate(cert: &Certificate, root: &Path, digest: String) -> Result<Accepted, Error> {
    verify_model(cert, root)?;
    verify_engine_and_toolchain(cert, root)?;
    verify_seed(cert)?;
    verify_scope(cert)?;
    let (goal_role, goal_var) = verify_goal_and_sources(cert, root)?;
    verify_evidence(cert, root)?;
    verify_result(cert)?;
    verify_limitations(cert)?;
    verify_self_consistency(cert)?;

    let goal_summary = format!("{} {}.{}", cert.check.goal.kind, goal_role, goal_var);
    let network = cert.check.scope.threat.network.clone();
    let sessions = cert.check.scope.threat.sessions;
    let slots = cert.check.scope.search.slots;
    let configs = cert.check.scope.search.configs;
    Ok(Accepted {
        certificate_version: CERT_VERSION.to_string(),
        check_kind: cert.check.kind.clone(),
        goal_kind: cert.check.goal.kind.clone(),
        goal_summary,
        goal_index: cert.check.goal.goal_index,
        source_path: cert.check.goal.declaration.path.clone(),
        source_sha256: cert.check.goal.declaration.sha256.clone(),
        model_id: cert.model.id.clone(),
        model_assurance: cert.model.assurance.clone(),
        sessions,
        network,
        slots,
        configs,
        exhaustive: cert.check.scope.search.exhaustive,
        digest,
    })
}

fn verify_model(cert: &Certificate, root: &Path) -> Result<(), Error> {
    if cert.model.id != LEGACY_V1_ID {
        return Err(Error::new(
            ErrorCode::ModelId,
            "/model/id",
            format!("model id must be `{LEGACY_V1_ID}` in v1"),
        ));
    }
    if cert.model.assurance != LEGACY_V1_ASSURANCE {
        return Err(Error::new(
            ErrorCode::ModelAssurance,
            "/model/assurance",
            format!("model assurance must be `{LEGACY_V1_ASSURANCE}` in v1"),
        ));
    }
    if cert.model.declaration.format != MODEL_FORMAT {
        return Err(Error::new(
            ErrorCode::Version,
            "/model/declaration/format",
            format!("model declaration format must be `{MODEL_FORMAT}`"),
        ));
    }
    if cert.inputs.model_declarations.len() != 1 {
        return Err(Error::new(
            ErrorCode::FieldType,
            "/inputs/model_declarations",
            "exactly one model declaration entry is required in v1",
        ));
    }
    let entry = &cert.inputs.model_declarations[0];
    if entry.format != MODEL_FORMAT {
        return Err(Error::new(
            ErrorCode::Version,
            "/inputs/model_declarations/0/format",
            format!("model declaration format must be `{MODEL_FORMAT}`"),
        ));
    }
    if entry.id != LEGACY_V1_ID {
        return Err(Error::new(
            ErrorCode::ModelId,
            "/inputs/model_declarations/0/id",
            format!("model id must be `{LEGACY_V1_ID}` in v1"),
        ));
    }
    if entry.path != cert.model.declaration.path {
        return Err(Error::new(
            ErrorCode::SelfRef,
            "/inputs/model_declarations",
            "model declaration paths disagree",
        ));
    }
    if entry.sha256 != cert.model.declaration.sha256 {
        return Err(Error::new(
            ErrorCode::SelfRef,
            "/model/declaration/sha256",
            "model declaration hashes disagree",
        ));
    }
    let pinned_hash = legacy_v1_sha256();
    if entry.sha256 != pinned_hash {
        return Err(Error::new(
            ErrorCode::ModelHash,
            "/model/declaration/sha256",
            format!("model declaration hash must equal pinned legacy-v1 hash {pinned_hash}"),
        ));
    }
    let path = resolve_under(root, &entry.path, "/model/declaration/path")?;
    let bytes = read_file(&path, &entry.path, "/model/declaration/path", true)?;
    let actual = hex_of_digest(&sha256_bytes(&bytes));
    if actual != entry.sha256 {
        return Err(Error::new(
            ErrorCode::ModelHash,
            "/model/declaration/sha256",
            format!(
                "model declaration file hash is {actual}, recorded {}",
                entry.sha256
            ),
        ));
    }
    let value = parse_strict_canonical(&bytes)?;
    let declaration = decode_model_declaration(&value, "")?;
    if declaration.format != MODEL_FORMAT {
        return Err(Error::new(
            ErrorCode::Version,
            "/format",
            format!("model declaration format must be `{MODEL_FORMAT}`"),
        ));
    }
    if declaration.id != LEGACY_V1_ID {
        return Err(Error::new(
            ErrorCode::ModelId,
            "/id",
            format!("model id must be `{LEGACY_V1_ID}` in v1"),
        ));
    }
    if declaration.assurance != LEGACY_V1_ASSURANCE {
        return Err(Error::new(
            ErrorCode::ModelAssurance,
            "/assurance",
            format!("model assurance must be `{LEGACY_V1_ASSURANCE}` in v1"),
        ));
    }
    let pinned = legacy_v1_declaration();
    if declaration.group != pinned.group || declaration.hash != pinned.hash {
        return Err(Error::new(
            ErrorCode::ModelHash,
            "/group",
            "model declaration parameters drift from pinned legacy-v1",
        ));
    }
    if bytes != legacy_v1_canonical_bytes() {
        return Err(Error::new(
            ErrorCode::ModelHash,
            "",
            "model declaration bytes are not the pinned canonical legacy-v1 declaration",
        ));
    }
    let expected_params: ModelParameters = legacy_v1_parameters();
    if cert.model.parameters != expected_params {
        return Err(Error::new(
            ErrorCode::ModelHash,
            "/model/parameters",
            "model parameters drift from pinned legacy-v1",
        ));
    }
    Ok(())
}

fn verify_engine_and_toolchain(cert: &Certificate, root: &Path) -> Result<(), Error> {
    let engine = &cert.engine;
    if engine.name != ENGINE_NAME {
        return Err(Error::new(
            ErrorCode::Engine,
            "/engine/name",
            format!("engine name must be `{ENGINE_NAME}`"),
        ));
    }
    if engine.version != ENGINE_VERSION_V1 {
        return Err(Error::new(
            ErrorCode::Engine,
            "/engine/version",
            format!("engine version must be `{ENGINE_VERSION_V1}` in v1"),
        ));
    }
    if engine.evaluator != ENGINE_EVALUATOR_V1 {
        return Err(Error::new(
            ErrorCode::Engine,
            "/engine/evaluator",
            format!("engine evaluator must be `{ENGINE_EVALUATOR_V1}` in v1"),
        ));
    }
    if !is_lower_hex_40(&engine.source_commit) {
        return Err(Error::new(
            ErrorCode::Engine,
            "/engine/source_commit",
            "engine source_commit must be 40 lowercase hex digits",
        ));
    }
    if !is_lower_hex_40(&cert.inputs.toolchain.source_commit) {
        return Err(Error::new(
            ErrorCode::Engine,
            "/inputs/toolchain/source_commit",
            "toolchain source_commit must be 40 lowercase hex digits",
        ));
    }
    if engine.source_commit != cert.inputs.toolchain.source_commit {
        return Err(Error::new(
            ErrorCode::Engine,
            "/engine/source_commit",
            "engine source_commit disagrees with toolchain source_commit",
        ));
    }
    let lock = &cert.inputs.toolchain.cargo_lock;
    let expected_lock = toolchain_lock_snapshot_path(&engine.source_commit);
    if lock.path != expected_lock {
        return Err(Error::new(
            ErrorCode::Path,
            "/inputs/toolchain/cargo_lock/path",
            format!(
                "toolchain cargo_lock must bind committed snapshot `{expected_lock}` of the recorded engine commit's dependency set, not the live workspace lock"
            ),
        ));
    }
    let path = resolve_under(root, &lock.path, "/inputs/toolchain/cargo_lock/path")?;
    let bytes = read_file(
        &path,
        &lock.path,
        "/inputs/toolchain/cargo_lock/path",
        false,
    )?;
    let actual = hex_of_digest(&sha256_bytes(&bytes));
    if actual != lock.sha256 {
        return Err(Error::new(
            ErrorCode::SourceHash,
            "/inputs/toolchain/cargo_lock/sha256",
            format!("cargo lock hash is {actual}, recorded {}", lock.sha256),
        ));
    }
    Ok(())
}

fn verify_seed(cert: &Certificate) -> Result<(), Error> {
    if cert.seed.algorithm != SEED_ALGORITHM {
        return Err(Error::new(
            ErrorCode::Seed,
            "/seed/algorithm",
            format!("seed algorithm must be `{SEED_ALGORITHM}`"),
        ));
    }
    if parse_hex32(&cert.seed.master).is_none() {
        return Err(Error::new(
            ErrorCode::Seed,
            "/seed/master",
            "seed master must be 32 bytes as 0x plus 64 lowercase hex digits",
        ));
    }
    if cert.seed.origin != "fixed-test-vector" && cert.seed.origin != "os" {
        return Err(Error::new(
            ErrorCode::Seed,
            "/seed/origin",
            "seed origin must be `fixed-test-vector` or `os`",
        ));
    }
    Ok(())
}

fn verify_scope(cert: &Certificate) -> Result<(), Error> {
    let scope = &cert.check.scope;
    if scope.fragment != FRAGMENT_V1 {
        return Err(Error::new(
            ErrorCode::Version,
            "/check/scope/fragment",
            format!("scope fragment must be `{FRAGMENT_V1}`"),
        ));
    }
    if scope.threat.sessions < 1 || scope.threat.sessions > MAX_SESSIONS {
        return Err(Error::new(
            ErrorCode::FieldType,
            "/check/scope/threat/sessions",
            format!("sessions must be between 1 and {MAX_SESSIONS}"),
        ));
    }
    if scope.threat.network != "passive" && scope.threat.network != "active" {
        return Err(Error::new(
            ErrorCode::FieldType,
            "/check/scope/threat/network",
            "network must be `passive` or `active`",
        ));
    }
    if scope.threat.corrupt.iter().any(|s| s.is_empty()) {
        return Err(Error::new(
            ErrorCode::FieldType,
            "/check/scope/threat/corrupt",
            "corrupt roles must be non-empty",
        ));
    }
    sorted_unique(
        &scope.threat.corrupt,
        "/check/scope/threat/corrupt",
        "corrupt",
    )?;
    if scope.threat.leaks.iter().any(|s| {
        let mut parts = s.split('.');
        let owner = parts.next().unwrap_or("");
        let var = parts.next().unwrap_or("");
        parts.next().is_some() || owner.is_empty() || var.is_empty()
    }) {
        return Err(Error::new(
            ErrorCode::FieldType,
            "/check/scope/threat/leaks",
            "leaks entries must be `Role.var`",
        ));
    }
    sorted_unique(&scope.threat.leaks, "/check/scope/threat/leaks", "leaks")?;
    if scope.limits.attack_work_total != ATTACK_WORK_TOTAL_V1 {
        return Err(Error::new(
            ErrorCode::SearchProduct,
            "/check/scope/limits/attack_work_total",
            format!("attack_work_total must be {ATTACK_WORK_TOTAL_V1} for {SEARCH_POLICY}"),
        ));
    }
    if scope.limits.secrecy_extra_cap != SECRECY_EXTRA_CAP_V1 {
        return Err(Error::new(
            ErrorCode::SearchProduct,
            "/check/scope/limits/secrecy_extra_cap",
            format!("secrecy_extra_cap must be {SECRECY_EXTRA_CAP_V1} for {SEARCH_POLICY}"),
        ));
    }
    let search = &scope.search;
    if search.policy != SEARCH_POLICY {
        return Err(Error::new(
            ErrorCode::Version,
            "/check/scope/search/policy",
            format!("search policy must be `{SEARCH_POLICY}`"),
        ));
    }
    if search.slots == 0 {
        return Err(Error::new(
            ErrorCode::SearchProduct,
            "/check/scope/search/slots",
            "slots must be positive",
        ));
    }
    if search.budget == 0 {
        return Err(Error::new(
            ErrorCode::SearchProduct,
            "/check/scope/search/budget",
            "budget must be positive",
        ));
    }
    for (i, radix) in search.option_radices.iter().enumerate() {
        if *radix == 0 {
            return Err(Error::new(
                ErrorCode::SearchRadix,
                format!("/check/scope/search/option_radices/{i}"),
                "radix must be positive",
            ));
        }
    }
    let expected_arity = search
        .slots
        .checked_mul(scope.threat.sessions)
        .ok_or_else(|| {
            Error::new(
                ErrorCode::SearchArity,
                "/check/scope/search/option_radices",
                "slots * sessions overflows",
            )
        })?;
    if expected_arity != search.option_radices.len() as u128 {
        return Err(Error::new(
            ErrorCode::SearchArity,
            "/check/scope/search/option_radices",
            format!(
                "expected slots * sessions = {expected_arity} radices, found {}",
                search.option_radices.len()
            ),
        ));
    }
    let passive = scope.threat.network == "passive";
    for (k, radix) in search.option_radices.iter().enumerate() {
        let session_index = k as u128 / search.slots;
        let expected = if passive { 1 } else { 4 + session_index };
        if *radix != expected {
            return Err(Error::new(
                ErrorCode::SearchRadix,
                format!("/check/scope/search/option_radices/{k}"),
                format!("radix {radix} != expected {expected} under {SEARCH_POLICY}"),
            ));
        }
    }
    if !search.exhaustive {
        return Err(Error::new(
            ErrorCode::ResultScope,
            "/check/scope/search/exhaustive",
            "a positive result requires an exhaustive search",
        ));
    }
    let mut product: u128 = 1;
    for radix in &search.option_radices {
        product = product.checked_mul(*radix).ok_or_else(|| {
            Error::new(
                ErrorCode::SearchProduct,
                "/check/scope/search/option_radices",
                "configuration product overflows",
            )
        })?;
    }
    if search.configs != product {
        return Err(Error::new(
            ErrorCode::SearchProduct,
            "/check/scope/search/configs",
            format!("product {product} != configs {}", search.configs),
        ));
    }
    if search.configs > search.budget {
        return Err(Error::new(
            ErrorCode::SearchProduct,
            "/check/scope/search/configs",
            format!(
                "configs {} exceeds budget {}",
                search.configs, search.budget
            ),
        ));
    }
    Ok(())
}

fn lexical_goal_offsets(source: &str) -> Vec<usize> {
    let bytes = source.as_bytes();
    let len = bytes.len();
    let mut offsets = Vec::new();
    let mut i = 0usize;
    let mut line_start = true;
    let mut in_block = false;
    while i < len {
        if in_block {
            if bytes[i] == b'*' && i + 1 < len && bytes[i + 1] == b'/' {
                in_block = false;
                i += 2;
            } else {
                if bytes[i] == b'\n' {
                    line_start = true;
                }
                i += 1;
            }
            continue;
        }
        if bytes[i] == b'\n' {
            line_start = true;
            i += 1;
            continue;
        }
        if line_start {
            if bytes[i] == b' ' || bytes[i] == b'\t' || bytes[i] == b'\r' {
                i += 1;
                continue;
            }
            if bytes[i] == b'/' && i + 1 < len && bytes[i + 1] == b'/' {
                while i < len && bytes[i] != b'\n' {
                    i += 1;
                }
                continue;
            }
            if bytes[i] == b'/' && i + 1 < len && bytes[i + 1] == b'*' {
                in_block = true;
                i += 2;
                continue;
            }
            line_start = false;
            if bytes[i..].starts_with(b"goal")
                && i + 4 < len
                && (bytes[i + 4] == b' ' || bytes[i + 4] == b'\t')
            {
                offsets.push(i);
            }
            i += 1;
            continue;
        }
        if bytes[i] == b'/' && i + 1 < len && bytes[i + 1] == b'*' {
            in_block = true;
            i += 2;
            continue;
        }
        i += 1;
    }
    offsets
}

fn verify_goal_and_sources(cert: &Certificate, root: &Path) -> Result<(String, String), Error> {
    let inputs = &cert.inputs;
    if inputs.protocol_sources.is_empty() {
        return Err(Error::new(
            ErrorCode::FieldType,
            "/inputs/protocol_sources",
            "at least one protocol source is required",
        ));
    }
    let mut paths: Vec<&str> = Vec::with_capacity(inputs.protocol_sources.len());
    for (i, entry) in inputs.protocol_sources.iter().enumerate() {
        validate_rel_path(&entry.path, &format!("/inputs/protocol_sources/{i}/path"))?;
        paths.push(entry.path.as_str());
    }
    for pair in paths.windows(2) {
        match pair[0].as_bytes().cmp(pair[1].as_bytes()) {
            std::cmp::Ordering::Less => {}
            std::cmp::Ordering::Equal => {
                return Err(Error::new(
                    ErrorCode::Path,
                    "/inputs/protocol_sources",
                    format!("duplicate source path `{}`", pair[0]),
                ));
            }
            std::cmp::Ordering::Greater => {
                return Err(Error::new(
                    ErrorCode::FieldType,
                    "/inputs/protocol_sources",
                    "protocol_sources is not sorted by path",
                ));
            }
        }
    }
    let mut loaded: Vec<(String, [u8; 32], Vec<u8>)> = Vec::new();
    for (i, entry) in inputs.protocol_sources.iter().enumerate() {
        let ptr = format!("/inputs/protocol_sources/{i}/path");
        let path = resolve_under(root, &entry.path, &ptr)?;
        let bytes = read_file(&path, &entry.path, &ptr, false)?;
        let digest = sha256_bytes(&bytes);
        let actual = hex_of_digest(&digest);
        if actual != entry.sha256 {
            return Err(Error::new(
                ErrorCode::SourceHash,
                format!("/inputs/protocol_sources/{i}/sha256"),
                format!(
                    "source `{}` hash is {actual}, recorded {}",
                    entry.path, entry.sha256
                ),
            ));
        }
        loaded.push((entry.path.clone(), digest, bytes));
    }
    let bundle_input: Vec<(String, [u8; 32])> =
        loaded.iter().map(|(p, d, _)| (p.clone(), *d)).collect();
    let bundle_actual = hex_of_digest(&source_bundle_digest(&bundle_input));
    if bundle_actual != inputs.source_bundle_sha256 {
        return Err(Error::new(
            ErrorCode::SourceHash,
            "/inputs/source_bundle_sha256",
            format!(
                "source bundle digest is {bundle_actual}, recorded {}",
                inputs.source_bundle_sha256
            ),
        ));
    }

    let goal = &cert.check.goal;
    if goal.kind != "secrecy" {
        return Err(Error::new(
            ErrorCode::FieldType,
            "/check/goal/kind",
            "v1 certifies only secrecy goals",
        ));
    }
    let decl = &goal.declaration;
    if decl.syntax != GOAL_SYNTAX_V1 {
        return Err(Error::new(
            ErrorCode::Version,
            "/check/goal/declaration/syntax",
            format!("goal syntax must be `{GOAL_SYNTAX_V1}`"),
        ));
    }
    let source = loaded
        .iter()
        .find(|(p, _, _)| p == &decl.path)
        .ok_or_else(|| {
            Error::new(
                ErrorCode::SelfRef,
                "/check/goal/declaration/path",
                "goal declaration path is not in inputs.protocol_sources",
            )
        })?;
    let recorded = inputs
        .protocol_sources
        .iter()
        .find(|e| e.path == decl.path)
        .expect("source exists");
    if recorded.sha256 != decl.sha256 {
        return Err(Error::new(
            ErrorCode::SelfRef,
            "/check/goal/declaration/sha256",
            "goal declaration source hash disagrees with protocol_sources entry",
        ));
    }
    let source_text = std::str::from_utf8(&source.2).map_err(|_| {
        Error::new(
            ErrorCode::Utf8,
            "/inputs/protocol_sources",
            format!("source `{}` is not valid UTF-8", decl.path),
        )
    })?;
    let span_start = usize::try_from(decl.span_start).map_err(|_| {
        Error::new(
            ErrorCode::Span,
            "/check/goal/declaration/span_start",
            "span_offset overflows",
        )
    })?;
    let span_end = usize::try_from(decl.span_end).map_err(|_| {
        Error::new(
            ErrorCode::Span,
            "/check/goal/declaration/span_end",
            "span offset overflows",
        )
    })?;
    if span_start >= span_end {
        return Err(Error::new(
            ErrorCode::Span,
            "/check/goal/declaration/span_start",
            "span_start must be less than span_end",
        ));
    }
    if span_end > source.2.len() {
        return Err(Error::new(
            ErrorCode::Span,
            "/check/goal/declaration/span_end",
            "span_end is past end of source",
        ));
    }
    if !source_text.is_char_boundary(span_start) || !source_text.is_char_boundary(span_end) {
        return Err(Error::new(
            ErrorCode::Span,
            "/check/goal/declaration/span_end",
            "span splits a UTF-8 character",
        ));
    }
    let slice = &source.2[span_start..span_end];
    if slice != decl.text.as_bytes() {
        return Err(Error::new(
            ErrorCode::GoalText,
            "/check/goal/declaration/text",
            "declaration text does not equal the exact source slice",
        ));
    }
    let text_hash = hex_of_digest(&sha256_bytes(slice));
    if text_hash != decl.text_sha256 {
        return Err(Error::new(
            ErrorCode::GoalText,
            "/check/goal/declaration/text_sha256",
            format!(
                "declaration text hash is {text_hash}, recorded {}",
                decl.text_sha256
            ),
        ));
    }
    let Some((role, var)) = parse_secrecy_goal_text(&decl.text) else {
        return Err(Error::new(
            ErrorCode::GoalShape,
            "/check/goal/declaration/text",
            "declaration must be `goal secrecy <Role>.<ident>;` with ASCII identifier characters and no reserved verdict tokens",
        ));
    };
    let offsets = lexical_goal_offsets(source_text);
    let idx = usize::try_from(goal.goal_index).map_err(|_| {
        Error::new(
            ErrorCode::SelfRef,
            "/check/goal/goal_index",
            "goal_index overflows",
        )
    })?;
    if idx >= offsets.len() || offsets[idx] != span_start {
        return Err(Error::new(
            ErrorCode::SelfRef,
            "/check/goal/goal_index",
            "goal_index does not identify the declaration at the recorded span",
        ));
    }
    Ok((role, var))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvidenceBundle {
    pub manifest_sha256: String,
    pub totals: Counts,
}

/// Validate an evidence manifest, every listed evidence record, and exact
/// coverage of the manifest's directory. Shared by the checker and recorder.
pub fn validate_evidence_bundle(
    root: &Path,
    manifest_rel: &str,
    expected_manifest_sha256: &str,
    model_id: &str,
) -> Result<EvidenceBundle, Error> {
    let manifest_path = resolve_under(root, manifest_rel, "/inputs/evidence_manifest/path")?;
    let manifest_bytes = read_file(
        &manifest_path,
        manifest_rel,
        "/inputs/evidence_manifest/path",
        true,
    )?;
    let manifest_sha256 = hex_of_digest(&sha256_bytes(&manifest_bytes));
    if manifest_sha256 != expected_manifest_sha256 {
        return Err(Error::new(
            ErrorCode::EvidenceHash,
            "/inputs/evidence_manifest/sha256",
            format!("manifest file hash is {manifest_sha256}, recorded {expected_manifest_sha256}"),
        ));
    }
    let manifest_value = parse_strict_canonical(&manifest_bytes)?;
    let manifest = decode_evidence_manifest(&manifest_value, "")?;
    if manifest.format != EVIDENCE_MANIFEST_FORMAT {
        return Err(Error::new(
            ErrorCode::Version,
            "/format",
            format!("evidence manifest format must be `{EVIDENCE_MANIFEST_FORMAT}`"),
        ));
    }
    for (i, entry) in manifest.entries.iter().enumerate() {
        validate_rel_path(&entry.path, &format!("/entries/{i}/path"))?;
    }
    let entry_paths: Vec<&str> = manifest.entries.iter().map(|e| e.path.as_str()).collect();
    for pair in entry_paths.windows(2) {
        match pair[0].as_bytes().cmp(pair[1].as_bytes()) {
            std::cmp::Ordering::Less => {}
            std::cmp::Ordering::Equal => {
                return Err(Error::new(
                    ErrorCode::Path,
                    "/entries",
                    format!("duplicate manifest path `{}`", pair[0]),
                ));
            }
            std::cmp::Ordering::Greater => {
                return Err(Error::new(
                    ErrorCode::FieldType,
                    "/entries",
                    "manifest entries are not sorted by path",
                ));
            }
        }
    }
    let manifest_dir = manifest_rel
        .rsplit_once('/')
        .map(|(dir, _)| dir)
        .unwrap_or("");
    let actual = list_files_under(root, manifest_dir)?;
    let actual_set: std::collections::BTreeSet<&str> = actual
        .iter()
        .map(|p| p.as_str())
        .filter(|p| *p != manifest_rel)
        .collect();
    let listed_set: std::collections::BTreeSet<&str> = entry_paths.iter().copied().collect();
    if let Some(extra) = actual_set.difference(&listed_set).next() {
        return Err(Error::new(
            ErrorCode::EvidenceHash,
            "/entries",
            format!("unlisted evidence file `{extra}` in the manifest directory"),
        ));
    }
    if let Some(missing) = listed_set.difference(&actual_set).next() {
        return Err(Error::new(
            ErrorCode::EvidenceHash,
            "/entries",
            format!("manifest entry `{missing}` is not an evidence file in the manifest directory"),
        ));
    }

    let mut totals = Counts::default();
    let mut has_model_review = false;
    for (i, entry) in manifest.entries.iter().enumerate() {
        if entry.kind != "model-review" {
            return Err(Error::new(
                ErrorCode::EvidenceResult,
                format!("/entries/{i}/kind"),
                "unsupported evidence kind in v1",
            ));
        }
        let ptr = format!("/entries/{i}/path");
        let path = resolve_under(root, &entry.path, &ptr)?;
        let bytes = read_file(&path, &entry.path, &ptr, true)?;
        let actual_hash = hex_of_digest(&sha256_bytes(&bytes));
        if actual_hash != entry.sha256 {
            return Err(Error::new(
                ErrorCode::EvidenceHash,
                format!("/entries/{i}/sha256"),
                format!(
                    "evidence file `{}` hash is {actual_hash}, recorded {}",
                    entry.path, entry.sha256
                ),
            ));
        }
        let value = parse_strict_canonical(&bytes)?;
        let record = decode_evidence_record(&value, "")?;
        if record.format != EVIDENCE_RECORD_FORMAT {
            return Err(Error::new(
                ErrorCode::Version,
                "/format",
                format!("evidence record format must be `{EVIDENCE_RECORD_FORMAT}`"),
            ));
        }
        if record.kind != entry.kind {
            return Err(Error::new(
                ErrorCode::SelfRef,
                "/kind",
                "evidence record kind disagrees with manifest entry kind",
            ));
        }
        if record.result != "pass" {
            return Err(Error::new(
                ErrorCode::EvidenceResult,
                "/result",
                "evidence record does not report pass",
            ));
        }
        let c = record.counts;
        let sum = c
            .passed
            .checked_add(c.failed)
            .and_then(|v| v.checked_add(c.aborted))
            .ok_or_else(|| {
                Error::new(ErrorCode::EvidenceResult, "/counts", "count sum overflows")
            })?;
        if c.total != sum {
            return Err(Error::new(
                ErrorCode::EvidenceResult,
                "/counts/total",
                format!("total {} != passed + failed + aborted {sum}", c.total),
            ));
        }
        if c.failed != 0 || c.aborted != 0 {
            return Err(Error::new(
                ErrorCode::EvidenceResult,
                "/counts",
                "positive certificate requires zero failed and aborted evidence",
            ));
        }
        if record.subject != model_id {
            return Err(Error::new(
                ErrorCode::SelfRef,
                "/subject",
                "evidence subject disagrees with model id",
            ));
        }
        for reference in &record.references {
            if reference.is_empty() {
                return Err(Error::new(
                    ErrorCode::FieldType,
                    "/references",
                    "evidence references must be non-empty",
                ));
            }
            validate_rel_path(reference, "/references")?;
        }
        if !is_strictly_sorted_unique(&record.references) {
            return Err(Error::new(
                ErrorCode::FieldType,
                "/references",
                "references must be sorted and duplicate-free",
            ));
        }
        if record.kind == "model-review" && !record.references.is_empty() {
            has_model_review = true;
        }
        totals.aborted = totals.aborted.checked_add(c.aborted).ok_or_else(|| {
            Error::new(
                ErrorCode::EvidenceHash,
                "/evidence/totals",
                "count overflow",
            )
        })?;
        totals.failed = totals.failed.checked_add(c.failed).ok_or_else(|| {
            Error::new(
                ErrorCode::EvidenceHash,
                "/evidence/totals",
                "count overflow",
            )
        })?;
        totals.passed = totals.passed.checked_add(c.passed).ok_or_else(|| {
            Error::new(
                ErrorCode::EvidenceHash,
                "/evidence/totals",
                "count overflow",
            )
        })?;
        totals.total = totals.total.checked_add(c.total).ok_or_else(|| {
            Error::new(
                ErrorCode::EvidenceHash,
                "/evidence/totals",
                "count overflow",
            )
        })?;
    }
    if !has_model_review {
        return Err(Error::new(
            ErrorCode::EvidenceResult,
            "/entries",
            "at least one model-review evidence record with references is required",
        ));
    }
    Ok(EvidenceBundle {
        manifest_sha256,
        totals,
    })
}

fn verify_evidence(cert: &Certificate, root: &Path) -> Result<(), Error> {
    let inputs = &cert.inputs;
    if inputs.evidence_manifest.format != EVIDENCE_MANIFEST_FORMAT {
        return Err(Error::new(
            ErrorCode::Version,
            "/inputs/evidence_manifest/format",
            format!("evidence manifest format must be `{EVIDENCE_MANIFEST_FORMAT}`"),
        ));
    }
    if cert.evidence.assurance != "trusted-core-review" {
        return Err(Error::new(
            ErrorCode::FieldType,
            "/evidence/assurance",
            "evidence assurance must be `trusted-core-review` in v1",
        ));
    }
    if cert.evidence.manifest_sha256 != inputs.evidence_manifest.sha256 {
        return Err(Error::new(
            ErrorCode::EvidenceHash,
            "/evidence/manifest_sha256",
            "evidence manifest hash disagrees with inputs.evidence_manifest",
        ));
    }
    let bundle = validate_evidence_bundle(
        root,
        &inputs.evidence_manifest.path,
        &inputs.evidence_manifest.sha256,
        &cert.model.id,
    )?;
    if cert.evidence.totals != bundle.totals {
        return Err(Error::new(
            ErrorCode::EvidenceHash,
            "/evidence/totals",
            "evidence totals do not equal the sum of evidence records",
        ));
    }
    Ok(())
}

fn verify_result(cert: &Certificate) -> Result<(), Error> {
    let result = &cert.result;
    if result.outcome != "model_relative_holds" {
        return Err(Error::new(
            ErrorCode::FieldType,
            "/result/outcome",
            "result outcome must be `model_relative_holds` in v1",
        ));
    }
    if cert.check.kind != "model_relative_holds" {
        return Err(Error::new(
            ErrorCode::FieldType,
            "/check/kind",
            "check kind must be `model_relative_holds` in v1",
        ));
    }
    if result.outcome != cert.check.kind {
        return Err(Error::new(
            ErrorCode::SelfRef,
            "/result/outcome",
            "result outcome disagrees with check kind",
        ));
    }
    if result.reason != "exhaustive_menu_no_attack" {
        return Err(Error::new(
            ErrorCode::ResultScope,
            "/result/reason",
            "positive result reason must be `exhaustive_menu_no_attack`",
        ));
    }
    if result.work_exhausted {
        return Err(Error::new(
            ErrorCode::ResultScope,
            "/result/work_exhausted",
            "positive result requires work_exhausted false",
        ));
    }
    let pre = &result.producer_preconditions;
    if !pre.attack_absent {
        return Err(Error::new(
            ErrorCode::ResultScope,
            "/result/producer_preconditions/attack_absent",
            "producer precondition attack_absent must be true",
        ));
    }
    if !pre.notes_empty {
        return Err(Error::new(
            ErrorCode::ResultScope,
            "/result/producer_preconditions/notes_empty",
            "producer precondition notes_empty must be true",
        ));
    }
    if !pre.static_analysis_clean {
        return Err(Error::new(
            ErrorCode::ResultScope,
            "/result/producer_preconditions/static_analysis_clean",
            "producer precondition static_analysis_clean must be true",
        ));
    }
    if !pre.target_holds {
        return Err(Error::new(
            ErrorCode::ResultScope,
            "/result/producer_preconditions/target_holds",
            "producer precondition target_holds must be true",
        ));
    }
    if !cert.check.scope.search.exhaustive {
        return Err(Error::new(
            ErrorCode::ResultScope,
            "/check/scope/search/exhaustive",
            "positive result requires an exhaustive search",
        ));
    }
    Ok(())
}

fn verify_limitations(cert: &Certificate) -> Result<(), Error> {
    let l = &cert.limitations;
    if l.compiled_code || !l.model_relative || l.proof || l.real_world {
        return Err(Error::new(
            ErrorCode::Limitations,
            "/limitations",
            "limitations flags must be compiled_code=false, model_relative=true, proof=false, real_world=false",
        ));
    }
    Ok(())
}

fn verify_self_consistency(cert: &Certificate) -> Result<(), Error> {
    if cert.check.kind != "model_relative_holds" {
        return Err(Error::new(
            ErrorCode::FieldType,
            "/check/kind",
            "check kind must be `model_relative_holds` in v1",
        ));
    }
    if cert.result.outcome != cert.check.kind {
        return Err(Error::new(
            ErrorCode::SelfRef,
            "/result/outcome",
            "result outcome disagrees with check kind",
        ));
    }
    let goal_source = cert
        .inputs
        .protocol_sources
        .iter()
        .find(|s| s.path == cert.check.goal.declaration.path);
    if goal_source.is_none() {
        return Err(Error::new(
            ErrorCode::SelfRef,
            "/check/goal/declaration/path",
            "goal source is not listed in protocol_sources",
        ));
    }
    if cert.model.declaration.path != cert.inputs.model_declarations[0].path
        || cert.model.declaration.sha256 != cert.inputs.model_declarations[0].sha256
    {
        return Err(Error::new(
            ErrorCode::SelfRef,
            "/model/declaration",
            "model declaration disagrees with inputs.model_declarations",
        ));
    }
    if cert.evidence.manifest_sha256 != cert.inputs.evidence_manifest.sha256 {
        return Err(Error::new(
            ErrorCode::EvidenceHash,
            "/evidence/manifest_sha256",
            "evidence manifest hash disagrees with inputs.evidence_manifest",
        ));
    }
    if cert.engine.source_commit != cert.inputs.toolchain.source_commit {
        return Err(Error::new(
            ErrorCode::Engine,
            "/engine/source_commit",
            "engine source commit disagrees with toolchain source commit",
        ));
    }
    Ok(())
}
