#![allow(dead_code)]

//! Shared test/example support: reference oracle, vector adapters and
//! deterministic generated-vector producers.

pub mod generated;
pub mod hex;
pub mod oracle;
pub mod upstream;

/// Result summary for one vector suite.
#[derive(Clone, Debug)]
pub struct SuiteReport {
    pub name: &'static str,
    pub vectors: usize,
    pub checks: usize,
    pub mismatches: usize,
    pub failures: Vec<String>,
    pub note: Option<String>,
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

    pub fn print(&self) {
        println!(
            "conformance: {:<34} vectors={:<5} checks={:<5} mismatches={}",
            self.name, self.vectors, self.checks, self.mismatches
        );
        if let Some(note) = &self.note {
            println!("  note: {note}");
        }
        for failure in &self.failures {
            println!("  mismatch: {failure}");
        }
    }
}
