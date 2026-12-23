use std::collections::BTreeMap;
use std::fmt::{self, Display};

use crate::common::repo_root;

const DIR: &str = "crates/milkybar-cli/tests/frozen";

/// The exit of a command, and what it printed in the form that a test compares.
#[derive(Debug, PartialEq, Eq)]
pub struct Record {
    pub exit: i32,
    pub lines: Vec<String>,
}

impl Display for Record {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "exit {}", self.exit)?;
        self.lines.iter().try_for_each(|line| write!(f, "\n{line}"))
    }
}

/// What the legacy frontend gave for the old text of each root. A section starts with
/// `== ROOT OPTIONS: EXIT`. No test writes these files, so that no other frontend can, and
/// `provenance.txt` names the compiler.
pub struct Frozen {
    path: String,
    pub records: BTreeMap<String, Record>,
}

impl Frozen {
    pub fn read(name: &str) -> Self {
        let path = format!("{DIR}/{name}.txt");
        let text = std::fs::read_to_string(repo_root().join(&path))
            .unwrap_or_else(|e| panic!("{path}: {e}"));
        let records = parse(&text).unwrap_or_else(|e| panic!("{path}: {e}"));
        Self { path, records }
    }

    pub fn get(&self, key: &str) -> Result<&Record, String> {
        let missing = || format!("{} has no section `{key}`", self.path);
        self.records.get(key).ok_or_else(missing)
    }

    /// The record of `key`, which `legacy` has to equal for as long as that frontend exists.
    pub fn check(&self, key: &str, legacy: &Record) -> Result<&Record, String> {
        let kept = self.get(key)?;
        if kept == legacy {
            Ok(kept)
        } else {
            let path = &self.path;
            Err(format!(
                "{path} has for `{key}`: {kept}\nbut the legacy frontend gives: {legacy}"
            ))
        }
    }
}

fn parse(text: &str) -> Result<BTreeMap<String, Record>, String> {
    let mut records = BTreeMap::new();
    let sections = text
        .strip_prefix("== ")
        .ok_or("no section at the start")?
        .split("\n== ");
    for section in sections {
        let mut lines = section.lines();
        let (key, exit) = (lines.next())
            .and_then(|head| head.rsplit_once(": "))
            .ok_or_else(|| format!("no exit in `{section}`"))?;
        let record = Record {
            exit: exit.parse().map_err(|e| format!("{key}: {e}"))?,
            lines: lines.map(str::to_string).collect(),
        };
        if records.insert(key.to_string(), record).is_some() {
            return Err(format!("two sections `{key}`"));
        }
    }
    Ok(records)
}
