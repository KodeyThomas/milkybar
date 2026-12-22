mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use common::{repo_root, run_at_repo_root};

const PAGE: &str = "10a-conformance.md";

const SCHEDULING: &str = "Scheduling";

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

#[test]
fn what_a_case_waits_for_is_still_refused() {
    let page = page(PAGE);
    let waiting: BTreeSet<_> = table(&page, "Waiting").map(|row| row[0]).collect();
    assert_eq!(waiting, BTreeSet::from([SCHEDULING]));
    let (root, events) = (
        "examples/unified/jobs.mb",
        "examples/unified/jobs.events.json",
    );
    let run = [
        "run",
        root,
        "--unified",
        "--events",
        events,
        "--policy",
        "fifo-v1",
    ];
    let fifo = run_at_repo_root(&run);
    let errors = String::from_utf8_lossy(&fifo.stderr);
    assert!(
        !fifo.status.success() && errors.contains("unknown flag '--policy'"),
        "{SCHEDULING} is accepted; cover its cases as {PAGE} describes: {errors}"
    );
}
