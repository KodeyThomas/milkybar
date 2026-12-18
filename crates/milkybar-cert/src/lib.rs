//! Offline checker for `mb-model-check-cert-v1` model-relative records.
//!
//! This crate validates canonical encoding, version pins, file hashes, goal
//! slice bindings, the pinned built-in `legacy-v1` model, search-scope
//! arithmetic, and evidence aggregation. Acceptance means the record is
//! well-formed and correctly scoped. It does not mean the claim is true.

#![forbid(unsafe_code)]

pub mod check;
pub mod digest;
pub mod error;
pub mod json;
pub mod model;
pub mod rules;
pub mod schema;

pub use check::{
    ATTACK_WORK_TOTAL_V1, Accepted, ENGINE_EVALUATOR_V1, ENGINE_NAME, ENGINE_VERSION_V1,
    FRAGMENT_V1, GOAL_SYNTAX_V1, SEARCH_POLICY, SECRECY_EXTRA_CAP_V1, SEED_ALGORITHM,
    check_certificate, check_certificate_value, validate_evidence_bundle,
};
pub use error::{Error, ErrorCode};
