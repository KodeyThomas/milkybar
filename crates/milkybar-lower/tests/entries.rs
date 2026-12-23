#[path = "../../milkybar-lang/tests/common/frontends.rs"]
mod frontends;

use frontends::compile;
use milkybar_lang::u256::U256;
use milkybar_lang::value::Value;
use milkybar_lower::{EntryShape, LowerErrorKind, lower_entries, lower_program_with_shape};
use milkybar_vm::{Outcome, Profile};

const SOURCE: &str = r#"
struct Acc { n: u64, tag: [u8; 2] }
fn bump(a: Acc, k: u64) -> Acc { assert(k != 0u64); return Acc { n: a.n + k, tag: a.tag }; }
fn add(k: u64) -> u64 { return bump(Acc { n: 1u64, tag: [7u8, 8u8] }, k).n; }
fn tag(k: u64, b: bytes) -> [u8; 2] {
    let t = b + b"!";
    return [bump(Acc { n: k, tag: [t[0], t[len(t) - 1u64]] }, 1u64).tag[0], t[len(t) - 1u64]];
}
fn twice(k: u64) -> u64 { return add(k) + add(k); }
"#;

fn int(v: u64) -> Value {
    Value::Int(U256::from_u64(v))
}

fn bytes(b: &[u8]) -> Value {
    Value::Bytes(b.to_vec())
}

#[test]
fn entries_share_one_artifact_and_run_as_when_lowered_alone() {
    let program = compile(SOURCE).expect("compile");
    let profile = Profile::researcher(10_000_000);
    let shapes = [
        ("add", EntryShape::default()),
        ("tag", EntryShape::default().with_bytes_arg("b", 1)),
    ];
    let set = lower_entries(&program, &shapes, &profile).expect("lower");
    assert_eq!(set.entries.len(), 2);
    assert!(
        set.entries
            .iter()
            .all(|m| m.artifact_hash == set.artifact.artifact_hash())
    );
    let wrappers: Vec<&str> = set
        .functions
        .iter()
        .filter(|f| f.is_wrapper)
        .map(|f| f.name.as_str())
        .collect();
    assert_eq!(wrappers, ["<entry add>", "<entry tag>"]);
    assert_eq!(set.functions.iter().filter(|f| f.name == "bump").count(), 1);

    let cases: [(usize, Vec<Value>); 3] = [
        (0, vec![int(41)]),
        (0, vec![int(0)]),
        (1, vec![int(5), bytes(b"ab")]),
    ];
    for (k, args) in cases {
        let (name, shape) = &shapes[k];
        let alone = lower_program_with_shape(&program, name, &profile, shape).expect("lower alone");
        let run = |artifact: &milkybar_vm::VerifiedArtifact,
                   manifest: &milkybar_lower::Manifest| {
            let words = manifest.encode_args(&args).expect("encode");
            match artifact
                .execute(manifest.function_index, &words, &profile)
                .expect("execute")
            {
                Outcome::Success { output, .. } => {
                    Ok(manifest.decode_result(&output).expect("decode"))
                }
                Outcome::Revert { output, origin, .. } => Err(manifest
                    .rejection_tag_from_output(origin, &output)
                    .map(|t| t.span)),
                other => panic!("{name}: {other:?}"),
            }
        };
        assert_eq!(
            run(&set.artifact, &set.entries[k]),
            run(&alone.artifact, &alone.manifest),
            "{name} {args:?}"
        );
    }
}

#[test]
fn entries_reached_from_another_entry_or_listed_twice_are_rejected() {
    let program = compile(SOURCE).expect("compile");
    let profile = Profile::researcher(10_000_000);
    let kinds = |entries: &[(&str, EntryShape)]| -> Vec<LowerErrorKind> {
        lower_entries(&program, entries, &profile)
            .expect_err("rejected")
            .into_iter()
            .map(|e| e.kind)
            .collect()
    };
    let plain = EntryShape::default;
    assert_eq!(
        kinds(&[("twice", plain()), ("add", plain())]),
        [LowerErrorKind::EntryCalled("add".into())]
    );
    assert_eq!(
        kinds(&[("add", plain()), ("add", plain())]),
        [LowerErrorKind::DuplicateEntry("add".into())]
    );
    assert_eq!(
        kinds(&[
            ("add", plain()),
            ("missing", plain()),
            ("twice", plain()),
            ("add", plain()),
        ]),
        [
            LowerErrorKind::UnknownEntry("missing".into()),
            LowerErrorKind::DuplicateEntry("add".into()),
            LowerErrorKind::EntryCalled("add".into()),
            LowerErrorKind::EntryCalled("add".into()),
        ]
    );
}
