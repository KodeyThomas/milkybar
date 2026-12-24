mod manifest;

use std::path::Path;
use std::{env, fs};

fn main() {
    if let Err(why) = generate() {
        println!("cargo::error={why}");
    }
}

fn generate() -> Result<(), String> {
    let library = Path::new(manifest::LIBRARY);
    let path = library.join(manifest::FILE);
    println!("cargo::rerun-if-changed={}", path.display());
    let named = |e: String| format!("{}: {e}", path.display());
    let text = fs::read_to_string(&path).map_err(|e| named(e.to_string()))?;
    let modules = manifest::modules(&text, library).map_err(named)?;
    for (source, _) in modules.values() {
        println!("cargo::rerun-if-changed={}", library.join(source).display());
    }
    let out = env::var_os("OUT_DIR").ok_or("OUT_DIR is not set")?;
    fs::write(Path::new(&out).join("stdlib.rs"), manifest::table(&modules))
        .map_err(|e| format!("stdlib.rs: {e}"))
}
