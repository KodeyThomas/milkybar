#![allow(dead_code)]

//! Shared test/example support: reference oracle, vector adapters and
//! deterministic generated-vector producers.

pub mod generated;
pub mod hex;
pub mod oracle;
pub mod protocol;
pub mod protocol_secp;
pub mod ristretto;
pub mod upstream;

use std::fs;
use std::path::Path;

use sha2::{Digest, Sha256};

/// SHA-256 of a byte slice as lowercase hex.
pub fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// SHA-256 over `(relative path, file digest)` pairs in order: the suite content hash.
pub fn content_sha256(vectors_dir: &Path, files: &[String]) -> String {
    let mut hasher = Sha256::new();
    for relative in files {
        let path = vectors_dir.join(relative);
        let bytes =
            fs::read(&path).unwrap_or_else(|err| panic!("cannot read {}: {err}", path.display()));
        hasher.update(relative.as_bytes());
        hasher.update(b"\0");
        hasher.update(Sha256::digest(&bytes));
        hasher.update(b"\n");
    }
    hex::encode(hasher.finalize())
}

/// Result summary for one vector suite.
#[derive(Clone, Debug)]
pub struct SuiteReport {
    pub name: &'static str,
    pub vectors: usize,
    pub checks: usize,
    pub mismatches: usize,
    pub failures: Vec<String>,
    pub note: Option<String>,
    /// Declared verification policy exercised by this suite (tier B contract).
    pub policy: Option<&'static str>,
    /// Fixed generator seed for generated differential suites.
    pub seed: Option<u64>,
    /// Vector files whose bytes define this suite's content hash.
    pub files: Vec<String>,
    /// Content hash of `files`, filled in by [`finalize`](Self::finalize).
    pub sha256: Option<String>,
}

impl SuiteReport {
    pub fn new(name: &'static str) -> Self {
        Self {
            name,
            vectors: 0,
            checks: 0,
            mismatches: 0,
            failures: Vec::new(),
            note: None,
            policy: None,
            seed: None,
            files: Vec::new(),
            sha256: None,
        }
    }

    pub fn check(&mut self, ok: bool, detail: impl FnOnce() -> String) {
        self.checks += 1;
        if !ok {
            self.mismatches += 1;
            if self.failures.len() < 20 {
                self.failures.push(detail());
            }
        }
    }

    /// Record the files, policy and (for generated suites) fixed seed that
    /// define what this suite exercised.
    pub fn declare(
        mut self,
        files: &[&str],
        policy: Option<&'static str>,
        seed: Option<u64>,
    ) -> Self {
        self.files = files.iter().map(|path| path.to_string()).collect();
        self.policy = policy;
        self.seed = seed;
        self
    }

    /// Compute this suite's content hash from the committed vector files.
    pub fn finalize(&mut self, vectors_dir: &Path) {
        if self.files.is_empty() {
            panic!("suite {} declares no vector files", self.name);
        }
        self.sha256 = Some(content_sha256(vectors_dir, &self.files));
    }

    pub fn print(&self) {
        let sha = self.sha256.as_deref().unwrap_or("unavailable");
        println!(
            "conformance: {:<34} vectors={:<5} checks={:<5} mismatches={} sha256={}",
            self.name, self.vectors, self.checks, self.mismatches, sha
        );
        if let Some(policy) = self.policy {
            println!("  policy: {policy}");
        }
        if let Some(seed) = self.seed {
            println!("  seed: 0x{seed:016x}");
        }
        if let Some(note) = &self.note {
            println!("  note: {note}");
        }
        for failure in &self.failures {
            println!("  mismatch: {failure}");
        }
    }
}

/// Check a vector file whose data lines are `<op> <args>... <expected>` against `expected`.
pub fn check_lines(
    file: &str,
    text: &str,
    report: &mut SuiteReport,
    expected: fn(&str, &[&str]) -> Option<String>,
) {
    let data = text.lines().enumerate();
    for (n, line) in data.filter(|(_, l)| !l.trim().is_empty() && !l.starts_with('#')) {
        report.vectors += 1;
        let cols: Vec<&str> = line.split_whitespace().collect();
        let ok = match cols.as_slice() {
            [op, args @ .., want] => expected(op, args).as_deref() == Some(*want),
            _ => false,
        };
        report.check(ok, || format!("{file}:{}: mismatch or bad line", n + 1));
    }
}

/// Finalize every suite's content hash.
pub fn finalize_reports(reports: &mut [SuiteReport], vectors_dir: &Path) {
    for report in reports.iter_mut() {
        report.finalize(vectors_dir);
    }
}

/// SHA-256 over the manifest bytes, then over every suite's identity, content
/// hash, counts, declared policy and fixed seed: the single `suites_sha256`
/// recorded in the result.
pub fn suites_sha256(manifest_sha256: &str, reports: &[SuiteReport]) -> String {
    let mut sorted: Vec<&SuiteReport> = reports.iter().collect();
    sorted.sort_by_key(|report| report.name);
    let mut hasher = Sha256::new();
    hasher.update(b"manifest\0");
    hasher.update(manifest_sha256.as_bytes());
    hasher.update(b"\n");
    for report in sorted {
        hasher.update(report.name.as_bytes());
        hasher.update(b"\0");
        hasher.update(report.sha256.as_deref().unwrap_or("unavailable").as_bytes());
        hasher.update(b"\0");
        hasher.update(report.vectors.to_string().as_bytes());
        hasher.update(b"\0");
        hasher.update(report.checks.to_string().as_bytes());
        hasher.update(b"\0");
        hasher.update(report.mismatches.to_string().as_bytes());
        hasher.update(b"\0");
        hasher.update(report.policy.unwrap_or("none").as_bytes());
        hasher.update(b"\0");
        match report.seed {
            Some(seed) => hasher.update(format!("0x{seed:016x}").as_bytes()),
            None => hasher.update(b"none"),
        }
        hasher.update(b"\n");
    }
    hex::encode(hasher.finalize())
}
