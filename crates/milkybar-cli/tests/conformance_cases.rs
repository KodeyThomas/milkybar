mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use common::{repo_root, run_at_repo_root};
use milkybar_lang::preview::Checked;
use milkybar_lang::property::Domain;
use milkybar_proto::plan::compile;

const PAGE: &str = "10a-conformance.md";

const SCAN: &str = "Scan of a unified root";

const REFUSED: [(&str, &str, &str, &str); 17] = [
    (
        "Operators",
        "struct Pair { x: u8, y: u8 } fn twice(p: Pair) -> Pair { return ",
        "p + p",
        "; }",
    ),
    (
        "Properties over a field",
        "field F = 17u256; ",
        "property p(x: F) { assert x == x; }",
        "",
    ),
    ("Residues", "fn f(", "x: Residue<12>", ") {}"),
    ("Rational numbers", "fn f(", "x: Rational<i8>", ") {}"),
    (
        "Vectors and matrices",
        "fn f(",
        "x: Matrix<u64, 2, 3>",
        ") {}",
    ),
    ("Polynomials", "fn f(", "x: Polynomial<u64, 3>", ") {}"),
    (
        "Quotient rings and binary fields",
        "",
        "import \"std/quotient.mb\" as quotient;",
        "",
    ),
    (
        "Groups and pairings",
        "",
        "import \"std/curve.mb\" as curve;",
        "",
    ),
    (
        "State and effects",
        "protocol P { role A { ",
        "state public count: u64 = 0;",
        " } role B {} }",
    ),
    (
        "Handlers",
        "protocol P { role A { ",
        "on timeout { }",
        " } role B {} }",
    ),
    (
        "Role families",
        "protocol P { role A {} ",
        "role Worker[2] = Counting(desk = A);",
        " }",
    ),
    (
        "Timed goals",
        "protocol P { role A {} role B {} step s { A { let x = true; } A -> B: x; } ",
        "threat { corrupt B after step s; }",
        " }",
    ),
    ("Bytes", "fn f(x: ", "Bytes<3>", ") {}"),
    ("Helpers", "fn f(", "x: Scalar", ") {}"),
    (
        "Hash",
        "protocol P { ",
        "hash H = sha256;",
        " role A {} role B {} }",
    ),
    (
        "Symmetric",
        "protocol P { ",
        "mac M = hmac_sha256;",
        " role A {} role B {} }",
    ),
    (
        "Asymmetric",
        "protocol P { ",
        "kem K = ml_kem_768;",
        " role A {} role B {} }",
    ),
];

type Test = (String, String);

fn page(name: &str) -> String {
    let path = repo_root().join("docs/single-language").join(name);
    fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

fn table<'a>(page: &'a str, heading: &str) -> impl Iterator<Item = Vec<&'a str>> {
    let (_, rest) = page
        .split_once(&format!("\n## {heading}\n"))
        .unwrap_or_else(|| panic!("no section `{heading}`"));
    let section = rest
        .split_once("\n## ")
        .map_or(rest, |(section, _)| section);
    section.lines().filter_map(cells).skip(1)
}

fn cells(line: &str) -> Option<Vec<&str>> {
    let row = line.strip_prefix("| ")?.strip_suffix('|')?;
    Some(row.split(" |").map(str::trim).collect())
}

fn number(case: &str) -> Option<u32> {
    case.strip_prefix(['C', 'c'])?.parse().ok()
}

fn cases(cell: &str) -> Vec<u32> {
    let case = |text| number(text).unwrap_or_else(|| panic!("`{text}` is not a case"));
    cell.split(", ")
        .flat_map(|item| {
            let (first, last) = item.split_once('–').unwrap_or((item, item));
            case(first)..=case(last)
        })
        .collect()
}

fn add(cases: &mut BTreeSet<u32>, cell: &str) {
    for case in self::cases(cell) {
        assert!(cases.insert(case), "C{case:02} is listed twice");
    }
}

fn references(cell: &str) -> Vec<(&str, &str)> {
    let mut parts = cell.split('`');
    std::iter::from_fn(|| Some((parts.next()?, parts.next()?)))
        .map(|(before, name)| (before.split_whitespace().last().unwrap_or(""), name))
        .collect()
}

fn files(page: &str) -> BTreeMap<&str, &str> {
    table(page, "Files")
        .map(|row| {
            let (_, link) = row[1].split_once("](../../").expect("a link");
            (row[0], link.split_once(')').expect("a link").0)
        })
        .collect()
}

fn tests(file: &Path) -> Vec<String> {
    let source = fs::read_to_string(file).unwrap_or_else(|e| panic!("{}: {e}", file.display()));
    let mut found = Vec::new();
    let mut marked = false;
    for line in source.lines().map(str::trim) {
        if line == "#[test]" {
            marked = true;
        } else if let Some(rest) = line.strip_prefix("fn ") {
            if marked {
                found.push(rest.split('(').next().unwrap().to_string());
            }
            marked = false;
        }
    }
    found
}

#[test]
fn every_case_is_covered_or_waits() {
    let spec = page("SPEC.md");
    let expected: BTreeSet<_> = (spec.lines())
        .filter_map(|line| number(cells(line)?[0]))
        .collect();
    let page = page(PAGE);
    let (mut covered, mut partly, mut waiting) =
        (BTreeSet::new(), BTreeSet::new(), BTreeSet::new());
    for row in table(&page, "Covered") {
        assert!(!row[1].is_empty(), "{} has no test", row[0]);
        add(&mut covered, row[0]);
        if !row[2].is_empty() {
            add(&mut partly, row[0]);
        }
    }
    for row in table(&page, "Waiting") {
        add(&mut waiting, row[2]);
    }
    assert_eq!(&covered | &waiting, expected);
    assert_eq!(&covered & &waiting, partly);
}

#[test]
fn every_listed_test_exists_and_every_named_test_is_listed() {
    let root = repo_root();
    let page = page(PAGE);
    let files = files(&page);
    let declared: BTreeMap<_, _> = (files.values())
        .map(|file| (*file, tests(&root.join(file))))
        .collect();
    let resolve = |(key, name): (&str, &str)| -> Option<Test> {
        let file = *files.get(key)?;
        let known = declared[file].iter().any(|test| test == name);
        assert!(known, "{file} has no test `{name}`");
        Some((file.to_string(), name.to_string()))
    };

    let mut listed: BTreeMap<u32, BTreeSet<Test>> = BTreeMap::new();
    for row in table(&page, "Covered") {
        let tests: BTreeSet<_> = (references(row[1]).into_iter())
            .map(|r| resolve(r).unwrap_or_else(|| panic!("{}: no file key before {r:?}", row[0])))
            .collect();
        for case in cases(row[0]) {
            listed.insert(case, tests.clone());
        }
    }
    let release = self::page("10-release.md");
    let gates: usize = table(&release, "Preview")
        .map(|row| references(row[1]).into_iter().filter_map(resolve).count())
        .sum();
    assert!(gates > 0, "the release criteria list no test");

    for package in fs::read_dir(root.join("crates")).unwrap() {
        let Ok(entries) = fs::read_dir(package.unwrap().path().join("tests")) else {
            continue;
        };
        for path in entries.map(|entry| entry.unwrap().path()) {
            if path.extension().is_none_or(|e| e != "rs") {
                continue;
            }
            let file = path.strip_prefix(&root).unwrap().to_str().unwrap();
            for name in tests(&path) {
                for case in name.split('_').map_while(number) {
                    let test = (file.to_string(), name.clone());
                    assert!(
                        listed.get(&case).is_some_and(|tests| tests.contains(&test)),
                        "{PAGE} does not list {file} `{name}` for C{case:02}"
                    );
                }
            }
        }
    }
}

/// Where a property starts whose inputs cannot be enumerated.
fn unenumerated(checked: &Checked) -> Option<usize> {
    let structs = &checked.program.structs;
    let mut properties = checked.properties.iter();
    let refused = properties.find(|p| Domain::new(&p.params, structs).is_err());
    refused.map(|property| property.span.start)
}

#[test]
fn what_a_case_waits_for_is_still_refused() {
    let page = page(PAGE);
    let waiting: BTreeSet<_> = table(&page, "Waiting").map(|row| row[0]).collect();
    let refused = REFUSED.iter().map(|(name, ..)| *name);
    let known: BTreeSet<_> = refused.chain([SCAN]).collect();
    assert_eq!(waiting, known);
    let scan = run_at_repo_root(&["scan", "examples/unified/approval.mb", "--unified"]);
    let errors = String::from_utf8_lossy(&scan.stderr);
    assert!(
        !scan.status.success() && errors.contains("unknown flag '--unified'"),
        "{SCAN} is accepted; cover its cases as {PAGE} describes: {errors}"
    );
    for (name, before, construct, after) in REFUSED {
        let source = format!("{before}{construct}{after}");
        let result = compile("main.mb", |path| {
            (path == "main.mb").then(|| source.clone())
        });
        let at = match &result {
            Err(rejected) => rejected.diagnostics[0].span.start,
            Ok(program) => unenumerated(program.checked()).unwrap_or_else(|| {
                panic!("{name} is accepted; cover its cases as {PAGE} describes: {source}")
            }),
        };
        assert!(
            (before.len()..before.len() + construct.len()).contains(&at),
            "{name} is no longer what is refused: {source}\n{:?}",
            result.err().map(|rejected| rejected.diagnostics)
        );
    }
}
