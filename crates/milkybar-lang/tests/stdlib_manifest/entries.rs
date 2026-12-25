use std::collections::{BTreeMap, BTreeSet};

use milkybar_lang::ir::{Builtin, Expr};
use milkybar_lang::preview::{self, Checked, Symbol, SymbolKind};
use milkybar_lang::visit::visit_block;
use milkybar_source::scan::{Token, scan};

use super::api::implemented_type;

const MEANINGS: &str = "| Item | Meaning |";
const FUNCTIONS: &str = "| Function | Result | Errors | Accepts a secret as |";
const PROGRAM: &str = "```milkybar\n";

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Function,
    TraitFunction,
    Other,
}

pub type Items = BTreeMap<String, Kind>;

fn listed(cell: &str) -> Vec<&str> {
    let mut names = Vec::new();
    let mut rest = cell;
    while let Some((span, after)) = rest.strip_prefix('`').and_then(|r| r.split_once('`')) {
        let end = span
            .find(|c: char| !c.is_ascii_alphanumeric() && c != '_' && c != ':')
            .unwrap_or(span.len());
        let is_an_item = !span[end..].starts_with(' ') && end > 0;
        if is_an_item {
            names.push(span[..end].trim_end_matches(':'));
        }
        let Some(next) = after.strip_prefix(", ") else {
            break;
        };
        rest = next;
    }
    names
}

fn rows(tables: &str) -> Result<Vec<(Kind, Vec<&str>)>, String> {
    let mut rows = Vec::new();
    let mut lines = tables.lines();
    while let Some(line) = lines.next() {
        let kind = match line {
            "" => continue,
            MEANINGS => Kind::Other,
            FUNCTIONS => Kind::Function,
            _ => return Err(format!("`{line}` is not the head of a table")),
        };
        let columns = line.matches(" | ").count() + 1;
        lines.next();
        for line in lines.by_ref().take_while(|line| !line.is_empty()) {
            let cells: Vec<&str> = (line.strip_prefix("| "))
                .and_then(|row| row.strip_suffix(" |"))
                .map(|row| row.split(" | ").collect())
                .unwrap_or_default();
            if cells.len() != columns || cells.iter().any(|cell| cell.trim().is_empty()) {
                return Err(format!("`{line}` has not {columns} filled cells"));
            }
            rows.push((kind, cells));
        }
    }
    Ok(rows)
}

fn type_name(ty: &str) -> &str {
    let path = ty.split('<').next().unwrap_or(ty);
    path.rsplit("::").next().unwrap_or(path)
}

fn items_called(module: &str, declared_in: Option<&str>, name: &str) -> Vec<String> {
    let (owner, function) = name.rsplit_once("::").unwrap_or(("", name));
    let implementation = (owner.strip_prefix('<'))
        .and_then(|owner| owner.strip_suffix('>'))
        .and_then(|owner| owner.rsplit_once(" as "));
    let (owner, interface) = match implementation {
        Some((owner, interface)) => (type_name(owner), interface.strip_prefix(module)),
        None => (type_name(owner.strip_prefix(module).unwrap_or(owner)), None),
    };
    let own = (declared_in == Some(module)).then(|| match owner {
        "" => function.to_string(),
        _ => format!("{owner}::{function}"),
    });
    let of_the_trait = interface
        .and_then(|interface| interface.strip_prefix("::"))
        .map(|interface| format!("{interface}::{function}"));
    own.into_iter().chain(of_the_trait).collect()
}

fn calls(checked: &Checked, main: &str, module: &str, test: &str) -> BTreeSet<String> {
    let program = &checked.program;
    let test = (program.tests.iter().find(|t| t.name == test)).expect("the checked test");
    let mut bodies = vec![(&test.body, true)];
    let mut seen = BTreeSet::new();
    let mut found = BTreeSet::new();
    while let Some((body, in_example)) = bodies.pop() {
        visit_block(body, &mut |e| {
            let name = match e {
                Expr::Call { name, .. } => name,
                Expr::Builtin {
                    builtin: Builtin::Field(_, function),
                    ..
                } if in_example => {
                    found.insert(format!("field::{}", function.name()));
                    return;
                }
                _ => return,
            };
            if !seen.insert((name.clone(), in_example)) {
                return;
            }
            let Some(function) = program.function(name) else {
                return;
            };
            let declared_in = checked.declaration(function).map(|f| f.module.as_str());
            let is_declared_here = declared_in == Some(main);
            if in_example || is_declared_here {
                found.extend(items_called(module, declared_in, function.declared_name()));
            }
            let is_supplied = declared_in.is_none();
            let stays = is_declared_here || (in_example && is_supplied);
            bodies.push((&function.body, stays));
        });
    }
    found
}

fn words<'a>(tokens: &[Token<'a>], items: &[Symbol], test: &Symbol) -> BTreeSet<&'a str> {
    let within = |item: &Symbol| {
        let at = |offset| tokens.partition_point(|t| t.span.start < offset);
        &tokens[at(item.extent.start)..at(item.extent.end)]
    };
    let mut words: BTreeSet<&str> = within(test).iter().map(|t| t.text).collect();
    let mut rest: Vec<&Symbol> = (items.iter())
        .filter(|item| item.kind != SymbolKind::Test)
        .collect();
    loop {
        let (reached, unreached): (Vec<_>, Vec<_>) = rest.into_iter().partition(|item| {
            let name = match item.kind {
                SymbolKind::Impl => implemented_type(within(item)),
                _ => item.name.as_str(),
            };
            words.contains(name)
        });
        if reached.is_empty() {
            return words;
        }
        words.extend(reached.into_iter().flat_map(within).map(|t| t.text));
        rest = unreached;
    }
}

fn examples(
    path: &str,
    program: &str,
    items: &Items,
    read: impl Fn(&str) -> Option<String>,
) -> Result<BTreeSet<String>, String> {
    let main = "main.mb";
    let loaded = preview::check(main, |file| {
        (file == main)
            .then(|| program.to_string())
            .or_else(|| read(file))
    });
    let checked = (loaded.checked).map_err(|errors| format!("the example is wrong: {errors:?}"))?;
    let imports = preview::imports(program).map_err(|e| format!("{e:?}"))?;
    if !imports.iter().any(|import| import.path == path) {
        return Err(format!("the example does not import `{path}`"));
    }
    let root = (loaded.modules.iter().find(|m| m.path == main)).expect("the checked example");
    let tokens = scan(program).map_err(|e| format!("{e:?}"))?;
    let mut shown = BTreeSet::new();
    let is_a_test = |item: &&Symbol| item.kind == SymbolKind::Test;
    for test in root.items.iter().filter(is_a_test) {
        let calls = calls(&checked, main, path, &test.name);
        let words = words(&tokens, &root.items, test);
        for item in test.name.split(", ") {
            let is_used = match items.get(item) {
                Some(Kind::Function | Kind::TraitFunction) => calls.contains(item),
                _ => words.contains(type_name(item)),
            };
            if !is_used {
                return Err(format!("the example `{}` does not use `{item}`", test.name));
            }
            shown.insert(item.to_string());
        }
    }
    Ok(shown)
}

pub fn problems(
    path: &str,
    entries: &str,
    items: &Items,
    read: impl Fn(&str) -> Option<String>,
) -> Vec<String> {
    let parts = entries
        .split_once(PROGRAM)
        .and_then(|(tables, rest)| Some((tables, rest.strip_suffix("```\n")?)));
    let Some((tables, program)) = parts else {
        return vec!["one program has to follow the tables".to_string()];
    };
    let (rows, shown) =
        match rows(tables).and_then(|rows| Ok((rows, examples(path, program, items, read)?))) {
            Ok(found) => found,
            Err(why) => return vec![why],
        };
    let mut problems = Vec::new();
    let mut subjects = BTreeSet::new();
    let mut described = BTreeSet::new();
    let mut functions = BTreeSet::new();
    for (kind, cells) in &rows {
        if !subjects.insert((*kind == Kind::Function, cells[0])) {
            problems.push(format!("{} has two rows", cells[0]));
        }
        let names = listed(cells[0]);
        described.extend(names.iter().copied());
        if *kind == Kind::Function {
            functions.extend(names);
        }
    }
    for (item, kind) in items {
        if !described.contains(item.as_str()) {
            problems.push(format!("`{item}` has no description"));
        } else if *kind == Kind::Function && !functions.contains(item.as_str()) {
            problems.push(format!("`{item}` has no row that names its errors"));
        }
        if !shown.contains(item) {
            problems.push(format!("`{item}` has no example"));
        }
    }
    let named = (described.into_iter()).chain(shown.iter().map(String::as_str));
    let unknown: BTreeSet<&str> = named.filter(|item| !items.contains_key(*item)).collect();
    problems.extend((unknown.into_iter()).map(|item| format!("`{item}` is not an item")));
    problems
}
