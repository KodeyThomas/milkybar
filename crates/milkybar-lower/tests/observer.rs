//! Observing a lowered program never changes its outcome: every `test` driver
//! of the example and library sources that lowers today runs identically with
//! and without the VM's stock observers.

use milkybar_lower::lower_test_drivers;
use milkybar_vm::{Profile, TraceDigest, TraceRecorder};

#[test]
fn observed_test_drivers_match_unobserved() {
    let profile = Profile::researcher(20_000_000_000);
    let root = concat!(env!("CARGO_MANIFEST_DIR"), "/../..");
    let mut drivers = 0;
    for dir in ["examples/lang", "lib/lang"] {
        let mut paths: Vec<_> = std::fs::read_dir(format!("{root}/{dir}"))
            .expect("source directory")
            .map(|entry| entry.expect("entry").path())
            .filter(|path| path.extension().is_some_and(|ext| ext == "mb"))
            .collect();
        paths.sort();
        for path in paths {
            let source = std::fs::read_to_string(&path).expect("source");
            let Ok(program) = milkybar_lang::compile(&source) else {
                continue; // library bundles compile only with their dependencies
            };
            for driver in lower_test_drivers(&program, &profile) {
                let Ok(lowered) = driver.driver else { continue };
                let run = |observe: &mut dyn milkybar_vm::Observer| {
                    lowered
                        .artifact
                        .execute_observed(lowered.entry, &[], &profile, observe)
                };
                let plain = lowered.artifact.execute(lowered.entry, &[], &profile);
                let at = format!("{} {}", path.display(), driver.name);
                assert_eq!(run(&mut TraceRecorder::new(1 << 16)), plain, "{at}");
                assert_eq!(run(&mut TraceDigest::new()), plain, "{at}");
                drivers += 1;
            }
        }
    }
    assert!(drivers >= 15, "only {drivers} drivers lowered");
}
