#![cfg(unix)]

use std::io::Read;
use std::process::{Command, Stdio};

const WITH_TESTS: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../examples/unified/quota.mb"
);
const WITH_GOALS: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../examples/primitives/signed_dh.mb"
);

#[test]
fn a_reader_that_leaves_ends_the_command_quietly_and_not_with_success() {
    for args in [&["test", WITH_TESTS][..], &["scan", WITH_GOALS, "--json"]] {
        let mut child = Command::new(env!("CARGO_BIN_EXE_milkybar"))
            .args(args)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        drop(child.stdout.take());
        let mut err = String::new();
        child
            .stderr
            .take()
            .unwrap()
            .read_to_string(&mut err)
            .unwrap();
        assert_eq!(child.wait().unwrap().code(), Some(141), "{args:?}: {err}");
        assert!(!err.contains("panicked"), "{args:?}: {err}");
    }
}
