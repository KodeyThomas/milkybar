//! Emit the fixed-seed generated differential vector files into
//! `conformance/vectors/generated/`.
//!
//! Run from the repository root:
//!   cargo run --release --locked --manifest-path conformance/Cargo.toml \
//!     --example emit_generated_vectors

#[path = "../tests/support/mod.rs"]
mod support;

use std::fs;
use std::path::PathBuf;

fn main() {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("vectors/generated");
    fs::create_dir_all(&dir).expect("create generated vectors directory");
    for file in support::generated::generate_all() {
        let path = dir.join(file.name);
        fs::write(&path, &file.content).expect("write generated vector file");
        let cases = file
            .content
            .lines()
            .filter(|line| !line.trim().is_empty() && !line.trim().starts_with('#'))
            .count();
        println!("wrote {} ({cases} cases)", path.display());
    }
}
