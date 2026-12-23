use std::collections::HashSet;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;
use std::{env, fs};

use super::ast::Protocol;
use super::group::{Profile, twin};
use super::parser;
use super::span::Diagnostic;

const INPUTS: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/inputs.txt");
const END: &str = "\n%%%%\n";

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

pub fn parse_str(source: &str) -> Result<Protocol, Vec<Diagnostic>> {
    parser::parse_str(recorded(source))
}
