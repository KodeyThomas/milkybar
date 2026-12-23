#[path = "errors.rs"]
mod errors;
#[path = "trees.rs"]
mod trees;

use std::collections::HashMap;
use std::io::Write;
use std::sync::LazyLock;
use std::{env, fs};

use sha2::{Digest, Sha256};
use trees::Entry;

use super::ast::{self, Protocol};
use super::span::{self, Diagnostic};

const LEGACY: &str = include_str!("../trees/legacy.txt");
const UNIFIED: &str = include_str!("../unified/trees.txt");
const ERRORS: &str = include_str!("../kept/errors.txt");
const NEW: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/unified/sources.txt");
const END: &str = "\n%%%%\n";

type Saved = LazyLock<HashMap<&'static str, Entry<'static>>>;

fn by_digest(saved: &[&'static str]) -> HashMap<&'static str, Entry<'static>> {
    (saved.iter().copied().flat_map(trees::entries))
        .map(|entry| (entry.sha256, entry))
        .collect()
}

static TREES: Saved = LazyLock::new(|| by_digest(&[LEGACY, UNIFIED]));
static REFUSALS: Saved = LazyLock::new(|| by_digest(&[ERRORS]));

/// The tree of `source` in `tests/trees` or `tests/unified`, or its errors in `tests/kept` if the
/// legacy parser refused it.
pub fn saved_tree(source: &str) -> Result<Protocol, Vec<Diagnostic>> {
    let digest = Sha256::digest(source);
    let sha256: String = digest.iter().map(|byte| format!("{byte:02x}")).collect();
    let Some(entry) = TREES.get(sha256.as_str()) else {
        without_a_tree(source)
    };
    (entry.tree()).ok_or_else(|| {
        let refusal = REFUSALS.get(entry.sha256);
        errors::read(refusal.expect("the errors of a refused text").text)
    })
}

fn without_a_tree(source: &str) -> ! {
    let sources = fs::read_to_string(NEW).expect("read the new protocols");
    let is_listed = sources.split_terminator(END).any(|text| text == source);
    if !is_listed && env::var_os("MILKYBAR_BLESS").is_some() {
        let mut file = (fs::OpenOptions::new().append(true).open(NEW)).expect("open them");
        file.write_all(format!("{source}{END}").as_bytes())
            .expect("add a protocol");
    }
    panic!(
        "this protocol has no saved tree. With MILKYBAR_BLESS=1 the test adds it to \
         tests/unified/sources.txt, and core_trees.rs of milkybar-proto then prints its tree:\n{source}"
    );
}
