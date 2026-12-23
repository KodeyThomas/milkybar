mod libs;

use libs::{BUNDLES, unified};
use milkybar_lang::audit::{self, Bundle};
use milkybar_lang::{preview, stdlib};

const ROOT: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../..");

#[test]
fn an_audit_lists_each_release_and_flow_in_its_file() {
    let root = "import \"b.mb\" as b;
fn f(k: secret u256) -> u256 {
    if declassify(k == 0u256, \"zero is rejected\") { return 0u256; }
    return b::g(k);
}
test \"t\" { let y = declassify(1u256, \"why\"); assert(y == 1u256); }";
    let imported = "pub fn g(x: u256) -> u256 {\n    return x / 3u256;\n}";
    let loaded = preview::check("a.mb", |path| match path {
        "a.mb" => Some(root.to_string()),
        "b.mb" => Some(imported.to_string()),
        _ => None,
    });
    let checked = loaded.checked.unwrap();
    assert_eq!(
        audit::report(&loaded.sources, &[&*checked.audited()], &[]),
        "audit: a.mb b.mb\n\
         declassify a.mb:3:8 in `f`: \"zero is rejected\"\n\
         declassify a.mb:6:20 in test \"t\": \"why\"\n\
         error[L0402] a.mb:4:12 in `f`: a secret argument reaches the dividend of `/` or `%` in `b.mb::g`\n  \
         flow: b.mb::g(x) -> the dividend of `/` or `%` in `b.mb::g` (b.mb:2:12)\n\
         warning[L0412] a.mb:6:20 in test \"t\": `declassify` of a value that is already public\n\
         2 declassification(s), 1 secrecy error(s), 1 warning(s)\n"
    );
}

#[test]
fn lib_audits_match_the_golden_lists() {
    let bless = std::env::var_os("MILKYBAR_BLESS").is_some_and(|v| v != "0");
    let mut stale = Vec::new();
    for (files, seeds) in BUNDLES {
        let sources: Vec<(String, String)> = files
            .iter()
            .map(|f| {
                let text = std::fs::read_to_string(format!("{ROOT}/lib/lang/{f}.mb"));
                (format!("{f}.mb"), text.expect("lib"))
            })
            .collect();
        let secrets: Vec<(String, String)> = seeds
            .iter()
            .flat_map(|(func, params)| params.iter().map(|p| (func.to_string(), p.to_string())))
            .collect();
        let bundle = Bundle::new(sources.iter().map(|(n, s)| (n.as_str(), s.as_str())));
        let report = bundle.audit(&secrets).expect("bundle checks");
        let path = format!(
            "{}/tests/audit/{}.txt",
            env!("CARGO_MANIFEST_DIR"),
            files.last().unwrap()
        );
        if bless {
            std::fs::write(&path, &report).expect("write golden");
        } else if std::fs::read_to_string(&path).ok().as_deref() != Some(report.as_str()) {
            stale.push(format!("{path}:\n{report}"));
        }
    }
    assert!(
        stale.is_empty(),
        "audit lists differ from the golden files; if intended, regenerate with \
         `MILKYBAR_BLESS=1 cargo test -p milkybar-lang --test audit_libs`\n\n{}",
        stale.join("\n")
    );
}

/// The words of the first line and every other line of an audit, both in alphabetical order. The
/// files of a bundle and the modules of a root come in different orders, and the paths and the
/// names of the imported items of a root start with its module.
fn unordered(report: &str) -> (Vec<String>, Vec<String>) {
    let mut report = report.to_string();
    for (module, _) in stdlib::FILES {
        report = report.replace(&format!("std/{module}::"), "");
    }
    let report = report.replace("std/", "");
    let (first, rest) = report.split_once('\n').expect("a first line");
    let sorted = |parts: &mut dyn Iterator<Item = &str>| {
        let mut parts: Vec<_> = parts.map(String::from).collect();
        parts.sort();
        parts
    };
    (sorted(&mut first.split(' ')), sorted(&mut rest.lines()))
}

#[test]
fn unified_lib_audits_match_the_same_golden_lists() {
    for (files, seeds) in BUNDLES {
        let (sources, program) = unified(files, seeds);
        let secrets: Vec<(String, String)> = (seeds.iter())
            .flat_map(|(f, params)| params.iter().map(|p| (f.to_string(), p.to_string())))
            .collect();
        let report = audit::report(&sources, &[&program], &secrets);
        let name = files.last().unwrap();
        let path = format!("{}/tests/audit/{name}.txt", env!("CARGO_MANIFEST_DIR"));
        let golden = std::fs::read_to_string(path).expect("golden");
        assert_eq!(unordered(&report), unordered(&golden), "{name}");
    }
}
