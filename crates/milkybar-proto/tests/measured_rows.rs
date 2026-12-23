#![allow(dead_code)]

include!("../examples/measure_isa2_pic.rs");

/// The files that the measurement could not read, since it resolved only imports from `std/`.
const UNREAD: [&str; 16] = [
    "bip340.mb",
    "counter.mb",
    "dhkem_x25519_hkdf_sha256.mb",
    "ecdh_secp256k1.mb",
    "ecdsa_secp256k1.mb",
    "ed25519.mb",
    "ed25519_sig.mb",
    "hkdf_sha256.mb",
    "hmac_sha256.mb",
    "mb_ristretto255.mb",
    "mb_sealed.mb",
    "mb_secp256k1.mb",
    "mbs_bip340.mb",
    "mbs_ed25519.mb",
    "ristretto255.mb",
    "secp256k1.mb",
];

/// The lines of `test-gas-isa2.txt` for the files that the measurement reads, under their paths.
fn pinned_gas(root: &Path) -> BTreeSet<String> {
    let text = std::fs::read_to_string(root.join("lib/lang/test-gas-isa2.txt")).unwrap();
    let by_file = |line: &str| match line.strip_prefix("bundle ") {
        Some(bundle) => {
            let (_, rest) = bundle.split_once(" (").unwrap();
            format!("lib/lang/{}", rest.replacen("): ", ": ", 1))
        }
        None => line.to_string(),
    };
    let is_measured = |line: &String| {
        let (file, _) = line.split_once(": ").unwrap();
        file.matches('/').count() == 2
    };
    text.lines().map(by_file).filter(is_measured).collect()
}

fn rows_of(rows: &[Row]) -> Vec<String> {
    rows.iter().map(Row::tsv).collect()
}

type Shown = (String, String, Option<String>, u64, [u64; LEVELS]);

fn bodies_of(arts: &[Art]) -> Vec<Shown> {
    let of = |art: &Art| {
        let label = art.label.clone();
        let shown = move |b: &Body| {
            let (name, file) = (b.name.clone(), b.file.clone());
            (label.clone(), name, file, b.context, b.levels)
        };
        art.bodies.iter().map(shown).collect::<Vec<_>>()
    };
    arts.iter().flat_map(of).collect()
}

#[test]
fn the_rows_of_the_old_reading_stay_and_every_row_has_the_pinned_gas() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let (mut unread, mut read, mut measured) = (Vec::new(), 0, BTreeSet::new());
    for job in test_jobs(&root) {
        let Job::Tests(label) = job else {
            panic!("a protocol")
        };
        let (rows, arts) = measure_tests(&root, &label);
        assert!(!rows.is_empty(), "{label}");
        for row in &rows {
            assert_eq!(row.status, "ok", "{}", row.label);
            assert!(measured.insert(format!("{}: {}", row.label, row.gas)));
        }
        let text = std::fs::read_to_string(root.join(&label)).unwrap();
        match milkybar_lang::compile(&text) {
            Ok(program) => {
                let mut sources = SourceMap::default();
                sources.add(label.as_str(), text.as_str());
                let (old_rows, old_arts) = measure_program(&label, &program, &sources);
                assert_eq!(rows_of(&rows), rows_of(&old_rows), "{label}");
                assert_eq!(bodies_of(&arts), bodies_of(&old_arts), "{label}");
                read += 1;
            }
            Err(errors) => {
                assert!(errors[0].message.starts_with("import not found: "));
                unread.push(label);
            }
        }
    }
    assert_eq!(unread, UNREAD.map(|file| format!("lib/lang/{file}")));
    assert_eq!(read, 11);
    let pinned = pinned_gas(&root);
    let differences: Vec<_> = measured.symmetric_difference(&pinned).collect();
    assert!(differences.is_empty(), "{differences:#?}");
}
