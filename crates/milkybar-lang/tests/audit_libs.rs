//! The golden audit lists of `lib/lang` (WS14 M3): `milkybar lang audit` on each bundle, with
//! its entry parameters marked `secret`, must match `tests/audit/<bundle>.txt` byte for byte, so
//! a new `declassify` or a changed secret flow shows up in review as a diff. After an intended
//! change, regenerate every list with
//! `MILKYBAR_BLESS=1 cargo test -p milkybar-lang --test audit_libs`.

mod libs;

use libs::{BUNDLES, ROOT};
use milkybar_lang::audit::Bundle;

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
