//! Helpers shared by the CLI tests.

use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

/// A fresh path in the system temp dir, unique to this process and moment:
/// `milkybar-{prefix}-{pid}-{name}-{nanos}`.
pub fn temp_path(prefix: &str, name: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    std::env::temp_dir().join(format!(
        "milkybar-{prefix}-{}-{name}-{nanos}",
        std::process::id()
    ))
}
