mod common;
#[path = "common/families.rs"]
mod families;
#[path = "common/frontend.rs"]
mod frontend;

use std::collections::BTreeMap;
use std::fmt::Write;

use common::repo_root;
use families::{
    Asymmetric, Buffers, Builtins, Bytes, Family, Goals, Group, Hash, Helpers, Labels, Needs, Root,
    Scan, Secp256k1, Secrecy, Setup, Shapes, State, Statements, Symmetric, Timed, Types,
    legacy_roots,
};

const PAGE: &str = "docs/single-language/01c-legacy-retirement.md";
const BEGIN: &str = "<!-- figures: begin -->\n";
const END: &str = "<!-- figures: end -->\n";

const ORDER: [Family; 19] = [
    Types, Statements, Buffers, Labels, Builtins, Setup, Group, Secrecy, Goals, Scan, Bytes, Hash,
    Shapes, Helpers, Secp256k1, Symmetric, Asymmetric, State, Timed,
];

fn grouped<'a>(paths: impl Iterator<Item = &'a str>) -> String {
    let mut dirs: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for path in paths {
        let (dir, file) = path.rsplit_once('/').expect("a directory");
        let name = file.strip_suffix(".mb").expect("an .mb file");
        dirs.entry(dir).or_default().push(name);
    }
    dirs.iter()
        .map(|(dir, names)| format!("`{dir}/`: {}", names.join(", ")))
        .collect::<Vec<_>>()
        .join("<br>")
}

fn names(needs: &Needs) -> String {
    needs
        .iter()
        .map(|f| format!("{f:?}"))
        .collect::<Vec<_>>()
        .join(", ")
}

fn unlocks(roots: &[Root], family: Family) -> impl Iterator<Item = &Root> {
    roots
        .iter()
        .filter(move |r| r.needs.last() == Some(&family))
}

fn figures(protocols: &[Root], modules: &[Root]) -> String {
    let accepted = protocols.iter().filter(|r| r.accepted).count();
    let mut out = format!(
        "\n{} protocol roots ({accepted} accepted, {} rejected on purpose) and {} modules.\n\n\
         | Family | Protocols that need it | Unlocked in order | Modules that need it | Unlocked in order |\n\
         |---|---:|---:|---:|---:|\n",
        protocols.len(),
        protocols.len() - accepted,
        modules.len()
    );
    for family in ORDER {
        let need = |roots: &[Root]| roots.iter().filter(|r| r.needs.contains(&family)).count();
        writeln!(
            out,
            "| {family:?} | {} | {} | {} | {} |",
            need(protocols),
            unlocks(protocols, family).count(),
            need(modules),
            unlocks(modules, family).count()
        )
        .unwrap();
    }
    out.push_str(
        "\n<details><summary>Every root, by the families it needs</summary>\n\n\
         | Families | Roots |\n|---|---|\n",
    );
    let mut sets: BTreeMap<(Option<Family>, &Needs), Vec<&str>> = BTreeMap::new();
    for root in protocols.iter().chain(modules) {
        sets.entry((root.needs.last().copied(), &root.needs))
            .or_default()
            .push(&root.path);
    }
    for ((_, needs), paths) in sets {
        writeln!(out, "| {} | {} |", names(needs), grouped(paths.into_iter())).unwrap();
    }
    out.push_str("\n</details>\n\n");
    out
}

#[test]
fn the_page_lists_what_the_legacy_roots_need() {
    let (protocols, modules) = legacy_roots();
    for root in protocols.iter().chain(&modules) {
        assert!(
            !root.needs.is_empty(),
            "{}: the unified frontend refuses this root and no family explains why",
            root.path
        );
    }
    let page = repo_root().join(PAGE);
    let text = std::fs::read_to_string(&page).expect("the retirement page");
    let (before, rest) = text.split_once(BEGIN).expect("a begin marker");
    let (_, after) = rest.split_once(END).expect("an end marker");
    let fresh = format!(
        "{before}{BEGIN}{}{END}{after}",
        figures(&protocols, &modules)
    );
    if std::env::var_os("MILKYBAR_BLESS").is_some_and(|v| v != "0") {
        std::fs::write(&page, fresh).expect("write the page");
    } else {
        assert!(
            text == fresh,
            "{PAGE} is out of date; regenerate its figures with \
             `MILKYBAR_BLESS=1 cargo test --release --locked -p milkybar-cli --test legacy_families`"
        );
    }
}
