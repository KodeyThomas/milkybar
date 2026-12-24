use std::collections::{BTreeSet, HashSet};
use std::fmt::Write;
use std::fs;

use milkybar_lang::preview::{self, Symbol, SymbolKind};
use milkybar_lang::{Span, module};
use milkybar_source::scan::{Token, TokenKind, scan};

use super::manifest::{self, Class};
use super::{library, repository};

const PAGE: &str = "docs/single-language/14d-library-api.md";
const REGENERATE: &str =
    "MILKYBAR_BLESS=1 cargo test --locked -p milkybar-lang --test stdlib_manifest";
const HEAD: &str = "# 14d · Library signatures

[Plan](README.md) / [Library reference](14b-library-reference.md) / [Library policy](14b-library-reference.md#library-policy)

This page lists what each public and advanced module exports, as its source declares it. The [library reference](14b-library-reference.md) says what the functions do and how they fail. Internal modules are left out.

- `;` stands for the body of a function, the fields of an opaque type, the value of a constant and the functions of a trait implementation.
- `secret` is a [label](SPEC.md#secrecy-labels).
- An `import` is listed if a signature uses its name.

A test generates this page from the checked modules, so don't edit it. After a change to a `pub` item or to the [manifest](../../lib/lang/manifest.txt), run:

```sh
";

struct Source<'a> {
    text: &'a str,
    tokens: Vec<Token<'a>>,
    private: HashSet<&'a str>,
}

impl<'a> Source<'a> {
    fn new(text: &'a str, items: &'a [Symbol]) -> Self {
        let mut source = Self {
            text,
            tokens: scan(text).expect("tokens"),
            private: HashSet::new(),
        };
        source.private = (items.iter())
            .filter(|item| !matches!(item.kind, SymbolKind::Impl | SymbolKind::Test))
            .filter(|item| !is_public(source.tokens(item.extent)))
            .map(|item| item.name.as_str())
            .collect();
        source
    }

    fn tokens(&self, extent: Span) -> &[Token<'a>] {
        let at = |offset| self.tokens.partition_point(|t| t.span.start < offset);
        &self.tokens[at(extent.start)..at(extent.end)]
    }

    fn print(&self, tokens: &[Token]) -> String {
        let mut out = String::new();
        let mut end = tokens[0].span.start;
        for token in tokens {
            let gap = &self.text[end..token.span.start];
            match gap.rfind('\n') {
                Some(line) => out.push_str(&gap[line..]),
                None if gap.is_empty() => {}
                None => out.push(' '),
            }
            out.push_str(token.text);
            end = token.span.end;
        }
        out
    }

    fn export(&self, item: &Symbol) -> Option<String> {
        let tokens = self.tokens(item.extent);
        if item.kind == SymbolKind::Impl {
            return self.implementation(item);
        }
        if !is_public(tokens) {
            return None;
        }
        Some(match item.kind {
            SymbolKind::Function | SymbolKind::Role => self.signature(tokens),
            SymbolKind::Type if tokens[1].text == "opaque" => self.signature(tokens),
            SymbolKind::Constant => {
                let value = tokens.iter().position(|t| t.kind == TokenKind::Assign);
                format!("{};", self.print(&tokens[..value.expect("a value")]))
            }
            _ => self.print(tokens),
        })
    }

    fn signature(&self, tokens: &[Token]) -> String {
        format!("{};", self.print(before_body(tokens)))
    }

    fn implementation(&self, item: &Symbol) -> Option<String> {
        let tokens = self.tokens(item.extent);
        let header = before_body(tokens);
        let generics = generics(header);
        let is_private = |t: &Token| self.private.contains(t.text) && !generics.contains(t.text);
        if header.iter().any(is_private) {
            return None;
        }
        let in_a_function = |t: &Token| {
            let holds = |f: &Symbol| (f.extent.start..f.extent.end).contains(&t.span.start);
            item.children.iter().any(holds)
        };
        let associated = tokens[header.len() + 1..tokens.len() - 1]
            .split(in_a_function)
            .flat_map(|part| part.split_inclusive(|t| t.kind == TokenKind::Semicolon))
            .map(|part| self.print(part));
        let functions = (item.children.iter())
            .map(|f| self.tokens(f.extent))
            .filter(|tokens| is_public(tokens))
            .map(|tokens| self.signature(tokens));
        let members: Vec<String> = associated.chain(functions).collect();
        if members.is_empty() {
            let of_a_trait = header.iter().any(|t| t.text == "for");
            return of_a_trait.then(|| self.signature(tokens));
        }
        let header = self.print(header);
        Some(format!("{header} {{\n    {}\n}}", members.join("\n    ")))
    }
}

fn is_public(tokens: &[Token]) -> bool {
    tokens[0].text == "pub"
}

fn before_body<'t, 'a>(tokens: &'t [Token<'a>]) -> &'t [Token<'a>] {
    let mut depth = 0;
    let body = tokens.iter().rposition(|t| {
        match t.kind {
            TokenKind::RBrace => depth += 1,
            TokenKind::LBrace => depth -= 1,
            _ => {}
        }
        depth == 0
    });
    &tokens[..body.expect("a body")]
}

fn generics<'a>(header: &[Token<'a>]) -> HashSet<&'a str> {
    let mut names = HashSet::new();
    let mut depth = 0;
    for pair in header[1..].windows(2) {
        depth += match pair[0].kind {
            TokenKind::Lt => 1,
            TokenKind::Gt => -1,
            TokenKind::Shr => -2,
            _ => 0,
        };
        if depth <= 0 {
            break;
        }
        let starts = matches!(pair[0].kind, TokenKind::Lt | TokenKind::Comma);
        if depth == 1 && (starts || pair[0].text == "const") {
            names.insert(pair[1].text);
        }
    }
    names
}

fn exports(path: &str, read: impl Fn(&str) -> Option<String>) -> String {
    let loaded = preview::check(path, &read);
    if let Err(errors) = &loaded.checked {
        panic!("{path}: {errors:?}");
    }
    let text = read(path).expect("a module");
    let root = (loaded.modules.iter().find(|m| m.path == path)).expect("the checked module");
    let source = Source::new(&text, &root.items);

    let exports: Vec<String> = (root.items.iter())
        .filter_map(|item| source.export(item))
        .collect();
    let joined = exports.join("\n");
    let named = scan(&joined).expect("tokens of the exports");
    let mut out = String::new();
    for import in preview::imports(&text).expect("imports") {
        let qualifies =
            |pair: &[Token]| pair[0].text == import.alias && pair[1].kind == TokenKind::ColonColon;
        if named.windows(2).any(qualifies) {
            let target = module::canonical(path, &import.path).expect("a module path");
            writeln!(out, "import \"{target}\" as {};", import.alias).expect("a string");
        }
    }
    let mut previous = "import";
    for export in &exports {
        let compact = !export.contains('\n') && keyword(export) == keyword(previous);
        if !out.is_empty() && !(compact && !previous.contains('\n')) {
            out.push('\n');
        }
        writeln!(out, "{export}").expect("a string");
        previous = export;
    }
    out
}

fn keyword(item: &str) -> &str {
    let item = item.strip_prefix("pub ").unwrap_or(item);
    item.split([' ', '<']).next().unwrap_or(item)
}

fn page(modules: &manifest::Modules) -> String {
    let mut out = format!("{HEAD}{REGENERATE}\n```\n");
    for (logical, (source, class)) in modules {
        let class = match class {
            Class::Public => "Public",
            Class::Advanced => "Advanced",
            Class::Internal => continue,
        };
        let path = format!("std/{logical}");
        writeln!(
            out,
            "\n## `{path}`\n\n{class}, [source](../../lib/lang/{source})\n\n```milkybar\n{}```",
            exports(&path, module::std_file)
        )
        .expect("a string");
    }
    out
}

fn sections(page: &str) -> HashSet<&str> {
    page.split("\n## ").map(str::trim_end).collect()
}

#[test]
fn the_signature_page_is_up_to_date() {
    let text = fs::read_to_string(library().join(manifest::FILE)).expect("manifest");
    let modules = manifest::modules(&text, &library()).expect("valid manifest");
    let generated = page(&modules);
    let path = repository().join(PAGE);
    if std::env::var_os("MILKYBAR_BLESS").is_some_and(|v| v != "0") {
        fs::write(&path, &generated).expect("write the page");
    }
    let written = fs::read_to_string(&path).unwrap_or_default();
    let changed: BTreeSet<&str> = sections(&generated)
        .symmetric_difference(&sections(&written))
        .map(|section| section.lines().next().unwrap_or_default())
        .collect();
    assert!(
        written == generated,
        "{PAGE} is out of date at {changed:?}; regenerate it with `{REGENERATE}`"
    );
}

#[test]
fn a_signature_is_printed_as_its_module_writes_it() {
    let source = "// A shop.
import \"std/algebra.mb\" as algebra;
import \"std/sha256.mb\" as sha;

pub const LIMIT: u64 = HALF * 2;
const HALF: u64 = 4;
pub field F = 17u256 encoding little_endian;

field T = 23u256;

pub struct Price {
    // In cents.
    cents: secret u64, // not euros
}
pub opaque struct Bag<T, const N: usize> where N >= 1 {
    items: [T; N]
}
pub trait Shop {
    type Money: algebra::Additive;
    const SIZE: usize;
    fn open(key: secret [u8; 32]) -> Self;
}
trait Closed {}

impl<T: algebra::Additive, const N: usize> Bag<T, N> {
    pub fn total(bag: Self) -> T {
        return algebra::sum(bag.items);
    }
    fn first(bag: Self) -> T {
        return bag.items[0];
    }
}
impl<T, const N: usize> Closed for Bag<T, N> {}
impl<T: algebra::Equal, const N: usize> algebra::Equal for Bag<T, N> {
    fn equal(a: Self, b: Self) -> bool {
        return a.items == b.items;
    }
}
impl Shop for Price {
    type Money = u64;
    const SIZE: usize = 1 + 7;
    fn open(key: secret [u8; 32]) -> Self {
        return Price { cents: key[0] as u64 };
    }
}

pub fn seal(
    key: secret bytes, // fresh
    x: u64
) -> secret [u8; 32] {
    if x == 0 { return sha::sha256_msg(key); }
    return helper(key);
}
fn helper(key: secret bytes) -> [u8; 32] {
    return sha::sha256_msg(key);
}
pub fn double(x: u64) -> u64 { return 2 * x; }

test \"nothing\" { assert(true); }
";
    let expected = "import \"std/algebra.mb\" as algebra;

pub const LIMIT: u64;

pub field F = 17u256 encoding little_endian;

pub struct Price {
    cents: secret u64,
}

pub opaque struct Bag<T, const N: usize> where N >= 1;

pub trait Shop {
    type Money: algebra::Additive;
    const SIZE: usize;
    fn open(key: secret [u8; 32]) -> Self;
}

impl<T: algebra::Additive, const N: usize> Bag<T, N> {
    pub fn total(bag: Self) -> T;
}

impl<T: algebra::Equal, const N: usize> algebra::Equal for Bag<T, N>;

impl Shop for Price {
    type Money = u64;
    const SIZE: usize = 1 + 7;
}

pub fn seal(
    key: secret bytes,
    x: u64
) -> secret [u8; 32];

pub fn double(x: u64) -> u64;
";
    let read = |path: &str| match path {
        "shop.mb" => Some(source.to_string()),
        _ => module::std_file(path),
    };
    assert_eq!(exports("shop.mb", read), expected);
}
