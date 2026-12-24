use std::collections::BTreeSet;

use milkybar_lang::secrecy;

mod libs;

use libs::{BUNDLES, unified};

#[test]
fn no_secret_reaches_a_lib_sink() {
    let mut sites = BTreeSet::new();
    for (files, seeds) in BUNDLES {
        let (sources, program, _) = unified(files, seeds);
        for d in secrecy::check(&program) {
            let sink = d.notes.iter().find_map(|n| n.1).unwrap_or(d.span);
            sites.insert(sources.locate(sink));
        }
    }
    assert!(sites.is_empty(), "secret flows reach sinks: {sites:?}");
}
