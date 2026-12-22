use std::path::{Path, PathBuf};

/// The text of `example` that the legacy parser reads, which has no function outside a protocol.
pub fn legacy_form(example: &Path) -> PathBuf {
    let has_function = std::fs::read_to_string(example)
        .is_ok_and(|text| text.lines().any(|line| line.starts_with("fn ")));
    let path = example.to_string_lossy().replace('\\', "/");
    let kept = path.rsplit_once("examples/").map(|(_, name)| {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../milkybar-cli/tests/conversion")
            .join(name)
    });
    kept.filter(|kept| has_function && kept.exists())
        .unwrap_or_else(|| example.to_path_buf())
}
