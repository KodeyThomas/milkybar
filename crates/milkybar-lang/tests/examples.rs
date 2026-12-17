//! End-to-end tests over the subset: compile + interpret real programs,
//! including the Keccak-f[1600] and 256-bit modmul libraries in
//! `examples/lang/`, checked against published / independently computed
//! vectors.

use std::path::PathBuf;

use milkybar_lang::{InterpOptions, Outcome, compile, run_tests};

fn examples_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../examples/lang")
}

fn load_example(name: &str) -> String {
    let path = examples_dir().join(name);
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()))
}

/// Compile a program and run its tests, returning (name, outcome) pairs.
fn run_source(src: &str, opts: InterpOptions) -> Vec<(String, Outcome)> {
    let program = match compile(src) {
        Ok(p) => p,
        Err(diags) => {
            let rendered: Vec<String> = diags.iter().map(|d| d.render("<test>", src)).collect();
            panic!("compile failed:\n{}", rendered.join("\n"));
        }
    };
    run_tests(&program, &opts)
        .into_iter()
        .map(|t| (t.name, t.outcome))
        .collect()
}

fn assert_all_ok(src: &str) {
    let results = run_source(src, InterpOptions::default());
    assert!(!results.is_empty(), "no tests ran");
    for (name, outcome) in results {
        match outcome {
            Outcome::Ok { .. } => {}
            other => panic!("test `{name}` did not pass: {other:?}"),
        }
    }
}

#[test]
fn keccak_f_vectors() {
    // Two fully-asserted 25-lane vectors (zero state from FIPS 202, plus a
    // distinct pattern state) inside the example file itself.
    let src = load_example("keccak_f.mb");
    assert_all_ok(&src);
}

#[test]
fn modmul_vectors() {
    let src = load_example("modmul256.mb");
    assert_all_ok(&src);
}

#[test]
fn keccak_rejects_wrong_vector() {
    // Anti-vacuity for the harness: a deliberately wrong lane must fail.
    let src = load_example("keccak_f.mb").replace("0xEAF1FF7B5CECA249u64", "0xEAF1FF7B5CECA248u64");
    let results = run_source(&src, InterpOptions::default());
    let rejected = results
        .iter()
        .any(|(_, o)| matches!(o, Outcome::Reject { .. }));
    assert!(
        rejected,
        "a wrong expected lane must produce a Reject: {results:?}"
    );
}

#[test]
fn modmul_rejects_wrong_vector() {
    let src = load_example("modmul256.mb").replace("== 0x75E0FB4D", "== 0x75E0FB4E");
    let results = run_source(&src, InterpOptions::default());
    let rejected = results
        .iter()
        .any(|(_, o)| matches!(o, Outcome::Reject { .. }));
    assert!(
        rejected,
        "a wrong expected product must produce a Reject: {results:?}"
    );
}

#[test]
fn interpretation_is_deterministic() {
    let src = load_example("keccak_f.mb");
    let a = run_source(&src, InterpOptions::default());
    let b = run_source(&src, InterpOptions::default());
    assert_eq!(a.len(), b.len());
    for ((n1, o1), (n2, o2)) in a.iter().zip(&b) {
        assert_eq!(n1, n2);
        match (o1, o2) {
            (
                Outcome::Ok {
                    fuel_used: f1,
                    mem_used: m1,
                },
                Outcome::Ok {
                    fuel_used: f2,
                    mem_used: m2,
                },
            ) => {
                assert_eq!(f1, f2, "fuel accounting must be deterministic");
                assert_eq!(m1, m2, "memory accounting must be deterministic");
            }
            (Outcome::Reject { fuel_used: f1, .. }, Outcome::Reject { fuel_used: f2, .. }) => {
                assert_eq!(f1, f2);
            }
            _ => panic!("outcomes differ between identical runs"),
        }
    }
}

#[test]
fn fuel_exhaustion_is_sticky_out_of_gas() {
    let src = load_example("keccak_f.mb");
    let tight = InterpOptions {
        fuel: 5_000,
        ..InterpOptions::default()
    };
    let results = run_source(&src, tight);
    assert!(
        results
            .iter()
            .all(|(_, o)| matches!(o, Outcome::OutOfGas { .. })),
        "a tiny fuel budget must end every test sticky OutOfGas: {results:?}"
    );
}

#[test]
fn memory_limit_is_sticky_trap() {
    let src = r#"
        fn big() -> [u64; 64] {
            let a: [u64; 64] = [0u64; 64];
            return a;
        }
        test "allocates past a tiny memory cap" {
            let a = big();
            assert(len(a) == 64u64);
        }
    "#;
    let tight = InterpOptions {
        mem_bytes: 64,
        ..InterpOptions::default()
    };
    let results = run_source(src, tight);
    assert!(
        matches!(results[0].1, Outcome::Trap { .. }),
        "expected a sticky MemoryLimit trap, got {:?}",
        results[0].1
    );
}
