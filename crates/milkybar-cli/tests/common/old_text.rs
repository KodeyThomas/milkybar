use std::path::{Path, PathBuf};

pub fn legacy_form(example: &Path) -> PathBuf {
    let path = example.to_string_lossy().replace('\\', "/");
    let kept = path.rsplit_once("examples/").map(|(_, name)| {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../milkybar-cli/tests/conversion")
            .join(name)
    });
    kept.filter(|kept| kept.exists())
        .unwrap_or_else(|| example.to_path_buf())
}
