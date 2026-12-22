use std::collections::BTreeMap;
use std::fmt::Write;
use std::path::Path;

pub const LIBRARY: &str = "../../lib/lang";
pub const FILE: &str = "manifest.txt";

pub fn modules<'a>(text: &'a str, library: &Path) -> Result<BTreeMap<&'a str, &'a str>, String> {
    let library = library
        .canonicalize()
        .map_err(|e| format!("{}: {e}", library.display()))?;
    let mut modules = BTreeMap::new();
    for (i, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        entry(line, &library)
            .and_then(|(logical, source)| match modules.insert(logical, source) {
                None => Ok(()),
                Some(first) => Err(format!("`std/{logical}` is already listed for `{first}`")),
            })
            .map_err(|why| format!("line {}: `{line}`: {why}", i + 1))?;
    }
    Ok(modules)
}

fn entry<'a>(line: &'a str, library: &Path) -> Result<(&'a str, &'a str), String> {
    let mut columns = line.split_whitespace();
    let (Some(logical), Some(source), None) = (columns.next(), columns.next(), columns.next())
    else {
        return Err("an entry is an import path and a source file".to_string());
    };
    let logical = logical
        .strip_prefix("std/")
        .ok_or_else(|| format!("the import path `{logical}` does not start with `std/`"))?;
    for path in [logical, source] {
        if !path.ends_with(".mb") {
            return Err(format!("`{path}` does not end in `.mb`"));
        }
        if path.contains(['\\', ':']) || path.split('/').any(|s| matches!(s, "" | "." | "..")) {
            return Err(format!("`{path}` is not a plain path inside the library"));
        }
    }
    let file = library
        .join(source)
        .canonicalize()
        .ok()
        .filter(|p| p.is_file())
        .ok_or_else(|| format!("the library has no file `{source}`"))?;
    if !file.starts_with(library) {
        return Err(format!("`{source}` links to a file outside the library"));
    }
    Ok((logical, source))
}

pub fn table(modules: &BTreeMap<&str, &str>) -> String {
    let mut out = String::from("&[\n");
    for (logical, source) in modules {
        let path = format!("/{LIBRARY}/{source}");
        writeln!(
            out,
            "    ({logical:?}, include_str!(concat!(env!(\"CARGO_MANIFEST_DIR\"), {path:?}))),"
        )
        .expect("writing to a string");
    }
    out.push_str("]\n");
    out
}
