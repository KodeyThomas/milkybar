#[path = "errors.rs"]
mod errors;
#[path = "trees.rs"]
mod trees;

use std::collections::{HashMap, HashSet};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;
use std::{env, fs};

use sha2::{Digest, Sha256};
use trees::Entry;

use super::ast::{self, Protocol};
use super::group::{Profile, twin};
use super::span::{self, Diagnostic};

const INPUTS: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/inputs.txt");
const END: &str = "\n%%%%\n";
const SAVED: &str = include_str!("../trees/legacy.txt");
const ERRORS: &str = include_str!("../kept/errors.txt");

type Saved = LazyLock<HashMap<&'static str, Entry<'static>>>;

fn by_digest(saved: &'static str) -> HashMap<&'static str, Entry<'static>> {
    (trees::entries(saved).into_iter())
        .map(|entry| (entry.sha256, entry))
        .collect()
}

static TREES: Saved = LazyLock::new(|| by_digest(SAVED));
static REFUSALS: Saved = LazyLock::new(|| by_digest(ERRORS));

static RECORDED: LazyLock<HashSet<String>> = LazyLock::new(|| {
    let repository = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let mut texts = HashSet::new();
    for directory in ["examples", "crates/milkybar-cli/tests/conversion"] {
        let mut waiting: Vec<PathBuf> = vec![repository.join(directory)];
        while let Some(next) = waiting.pop() {
            for entry in fs::read_dir(next).expect("read the examples") {
                let path = entry.expect("read the examples").path();
                if path.is_dir() {
                    waiting.push(path);
                } else if path.extension().is_some_and(|e| e == "mb") {
                    let text = fs::read_to_string(path).expect("read an example");
                    texts.extend(twin(&text, Profile::SECP256K1));
                    texts.insert(text);
                }
            }
        }
    }
    let inputs = fs::read_to_string(INPUTS).expect("read the recorded inputs");
    texts.extend(inputs.split_terminator(END).map(str::to_string));
    texts
});

/// `source`, which must be an example, the secp256k1 twin of one, or in `tests/inputs.txt`.
pub fn recorded(source: &str) -> &str {
    if RECORDED.contains(source) {
        return source;
    }
    assert!(
        env::var_os("MILKYBAR_BLESS").is_some(),
        "tests/inputs.txt of milkybar-core lacks this protocol; run the test with MILKYBAR_BLESS=1:\n{source}"
    );
    let mut inputs = (fs::OpenOptions::new().append(true).open(INPUTS)).expect("open the inputs");
    inputs
        .write_all(format!("{source}{END}").as_bytes())
        .expect("record an input");
    source
}

/// The tree of `source` in `tests/trees`, or its errors in `tests/kept` if the legacy parser refused
/// it.
pub fn saved_tree(source: &str) -> Result<Protocol, Vec<Diagnostic>> {
    let digest = Sha256::digest(source);
    let sha256: String = digest.iter().map(|byte| format!("{byte:02x}")).collect();
    let Some(entry) = TREES.get(sha256.as_str()) else {
        let source = recorded(source);
        panic!(
            "tests/trees/legacy.txt lacks this protocol; tests/saved_trees.rs prints its entry:\n{source}"
        );
    };
    (entry.tree()).ok_or_else(|| {
        let refusal = REFUSALS.get(entry.sha256);
        errors::read(refusal.expect("the errors of a refused text").text)
    })
}
