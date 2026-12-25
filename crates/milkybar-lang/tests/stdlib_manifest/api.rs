use std::collections::{BTreeSet, HashSet};
use std::fmt::Write;
use std::fs;

use milkybar_lang::preview::{self, Symbol, SymbolKind};
use milkybar_lang::{Span, module};
use milkybar_source::scan::{Token, TokenKind, scan};

use super::entries::{self, Items, Kind};
use super::manifest::{self, Class};
use super::{library, repository};

const PAGE: &str = "docs/single-language/14d-library-api.md";
const ENTRIES: &str = "api";
const REGENERATE: &str =
    "MILKYBAR_BLESS=1 cargo test --locked -p milkybar-lang --test stdlib_manifest";
const HEAD: &str = "# 14d · Library API

[Plan](README.md) / [Library reference](14b-library-reference.md) / [Library policy](14b-library-reference.md#library-policy)

Search this page for a name, such as `Rational::div`, to find its declaration, its errors and an example. The [library reference](14b-library-reference.md) helps you choose a module and says what to watch out for.

Each public module has three parts:

1. The declarations, as the source has them.
2. Tables with an entry for every item.
3. An example, which is a complete program. A test is named after the items that it shows.

Advanced modules have the declarations only, and internal ones are left out. Their [class](14b-library-reference.md#before-you-depend-on-a-module) says why.

## How to read an entry

- **Names.** `Residue::add` is `add` of the type `Residue`, whether it comes from a trait or not. `Codec::encode` is the function that a trait asks for. In `std/algebra.mb`, `UInt`, `Int` and `field` stand for every unsigned integer, signed integer and named field.
- **Declarations.** `;` stands for the body of a function, the fields of an opaque type, the value of a constant and the functions of a trait implementation. `secret` is a [label](SPEC.md#secrecy-labels). An `import` is listed if a signature uses its name.
- **Errors.** What you get for any other input than the result describes. A plain \"None\", as opposed to the value `None`, means that the function neither returns an error nor traps. No function returns a zero or an empty value in place of an error. You can't catch a trap or a failed assertion.
- **Secrets.** A secret in a listed parameter makes the result secret, unless the entry says that it is public. All listed ones may be secret at once. In any other parameter a secret is an error at the call (L0402, or L0406 where it compares `bytes`). A `match` on a secret `Option` or `Result` is a branch and needs a release too.
- **Elements.** A container or a generic function, such as a law of `std/testing/laws.mb`, uses the operations of the type that you give it. It traps where one of them traps. A secret needs operations without a trap or a branch, `encode` included if the function encodes. Named fields, `Residue` and `Binary` add, multiply and compare that way. Checked integers are different: `+`, `-`, `*` and all functions that use them trap on overflow, and refuse a secret because of that check. `a - b` adds the negation of b, so it also traps if an element of b is the smallest value of its type.

## Where the text comes from

A test makes this page, so don't edit it. The declarations are the source's. The entries and the example of a public module are in [`lib/lang/api/`](../../lib/lang/api), and the test fails for an item that has no entry or no example. Other tests run the examples [on both engines](../../crates/milkybar-cli/tests/tutorials.rs \"every_example_of_the_library_api_passes_on_both_engines\") and compare the last column with the checker, for the [mathematics](../../crates/milkybar-proto/tests/mathematics.rs \"the_library_page_says_which_parameters_accept_a_secret\") and for [the rest](../../crates/milkybar-proto/tests/library_page.rs \"the_library_page_says_which_parameters_accept_a_secret\"). After a change to a `pub` item, an entry or the [manifest](../../lib/lang/manifest.txt), run:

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

    fn items(&self, item: &Symbol) -> Items {
        let tokens = self.tokens(item.extent);
        if item.kind == SymbolKind::Impl {
            let (of_a_trait, ty) = implemented(before_body(tokens));
            return members(tokens, of_a_trait)
                .map(|(name, kind)| (format!("{ty}::{name}"), kind))
                .collect();
        }
        let kind = match item.kind {
            SymbolKind::Function => Kind::Function,
            _ => Kind::Other,
        };
        let parts: Vec<(&str, Kind)> = match tokens[1].text {
            "trait" => members(tokens, true)
                .map(|(name, kind)| match kind {
                    Kind::Function => (name, Kind::TraitFunction),
                    _ => (name, kind),
                })
                .collect(),
            "struct" | "enum" => (parts(tokens).into_iter())
                .map(|name| (name, Kind::Other))
                .collect(),
            _ => Vec::new(),
        };
        let part = |(part, kind)| (format!("{}::{part}", item.name), kind);
        (parts.into_iter().map(part))
            .chain([(item.name.clone(), kind)])
            .collect()
    }
}

fn implemented<'a>(header: &[Token<'a>]) -> (bool, &'a str) {
    let mut depth = 0;
    let mut outside = header[1..].iter().filter(|t| {
        let was_inside = depth > 0;
        depth += match t.kind {
            TokenKind::Lt => 1,
            TokenKind::Gt => -1,
            TokenKind::Shr => -2,
            _ => 0,
        };
        !was_inside && depth == 0
    });
    let first = outside.next().expect("a type").text;
    match outside.find(|t| t.text == "for") {
        Some(_) => (true, outside.next().expect("a type").text),
        None => (false, first),
    }
}

pub fn implemented_type<'a>(implementation: &[Token<'a>]) -> &'a str {
    implemented(before_body(implementation)).1
}

fn outermost<'t, 'a>(tokens: &'t [Token<'a>]) -> impl Iterator<Item = &'t [Token<'a>]> {
    let body = &tokens[before_body(tokens).len()..];
    let mut depth = 0;
    body.windows(3).filter(move |next| {
        match next[0].kind {
            TokenKind::LBrace | TokenKind::LParen | TokenKind::LBracket => depth += 1,
            TokenKind::RBrace | TokenKind::RParen | TokenKind::RBracket => depth -= 1,
            _ => {}
        }
        depth == 1
    })
}

fn members<'a>(tokens: &[Token<'a>], of_a_trait: bool) -> impl Iterator<Item = (&'a str, Kind)> {
    outermost(tokens).filter_map(move |next| {
        let kind = match next[1].text {
            "fn" if of_a_trait || next[0].text == "pub" => Kind::Function,
            "const" | "type" => Kind::Other,
            _ => return None,
        };
        let starts = matches!(
            next[0].kind,
            TokenKind::LBrace | TokenKind::RBrace | TokenKind::Semicolon
        );
        (starts || next[0].text == "pub").then_some((next[2].text, kind))
    })
}

fn parts<'a>(tokens: &[Token<'a>]) -> Vec<&'a str> {
    let is_a_struct = tokens[1].text == "struct";
    outermost(tokens)
        .filter(|next| matches!(next[0].kind, TokenKind::LBrace | TokenKind::Comma))
        .filter(|next| matches!(next[1].kind, TokenKind::Ident(_)))
        .filter(|next| !is_a_struct || next[2].kind == TokenKind::Colon)
        .map(|next| next[1].text)
        .collect()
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

fn exports(path: &str, read: impl Fn(&str) -> Option<String>) -> (String, Items) {
    let loaded = preview::check(path, &read);
    if let Err(errors) = &loaded.checked {
        panic!("{path}: {errors:?}");
    }
    let text = read(path).expect("a module");
    let root = (loaded.modules.iter().find(|m| m.path == path)).expect("the checked module");
    let source = Source::new(&text, &root.items);

    let (exports, items): (Vec<String>, Vec<Items>) = (root.items.iter())
        .filter_map(|item| Some((source.export(item)?, source.items(item))))
        .unzip();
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
    (out, items.into_iter().flatten().collect())
}

fn keyword(item: &str) -> &str {
    let item = item.strip_prefix("pub ").unwrap_or(item);
    item.split([' ', '<']).next().unwrap_or(item)
}

fn page(modules: &manifest::Modules) -> (String, Vec<String>) {
    let mut out = format!("{HEAD}{REGENERATE}\n```\n");
    let mut problems = Vec::new();
    for (logical, (source, class)) in modules {
        let name = match class {
            Class::Public => "Public",
            Class::Advanced => "Advanced",
            Class::Internal => continue,
        };
        let path = format!("std/{logical}");
        let (signatures, items) = exports(&path, module::std_file);
        write!(
            out,
            "\n## `{path}`\n\n{name}, [source](../../lib/lang/{source})\n\n```milkybar\n{signatures}```\n"
        )
        .expect("a string");
        if *class != Class::Public {
            continue;
        }
        let file = format!("{}.md", logical.trim_end_matches(".mb"));
        let entries = fs::read_to_string(library().join(ENTRIES).join(&file)).unwrap_or_default();
        let found = entries::problems(&path, &entries, &items, module::std_file);
        problems.extend((found.iter()).map(|why| format!("lib/lang/{ENTRIES}/{file}: {why}")));
        write!(out, "\n{entries}").expect("a string");
    }
    (out, problems)
}

fn sections(page: &str) -> HashSet<&str> {
    page.split("\n## ").map(str::trim_end).collect()
}

#[test]
fn the_api_page_is_up_to_date() {
    let text = fs::read_to_string(library().join(manifest::FILE)).expect("manifest");
    let modules = manifest::modules(&text, &library()).expect("valid manifest");
    let (generated, problems) = page(&modules);
    assert!(problems.is_empty(), "{}", problems.join("\n"));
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
    let (signatures, items) = exports("shop.mb", read);
    assert_eq!(signatures, expected);
    let functions: Vec<&str> = (items.iter())
        .filter(|(_, kind)| **kind == Kind::Function)
        .map(|(name, _)| name.as_str())
        .collect();
    assert_eq!(
        functions,
        ["Bag::equal", "Bag::total", "Price::open", "double", "seal"]
    );
    let others: Vec<&str> = (items.iter())
        .filter(|(_, kind)| **kind != Kind::Function)
        .map(|(name, _)| name.as_str())
        .collect();
    assert_eq!(
        others,
        [
            "Bag",
            "F",
            "LIMIT",
            "Price",
            "Price::Money",
            "Price::SIZE",
            "Price::cents",
            "Shop",
            "Shop::Money",
            "Shop::SIZE",
            "Shop::open",
        ]
    );
}

#[test]
fn every_public_module_has_a_file_of_entries_and_no_other_module_does() {
    let text = fs::read_to_string(library().join(manifest::FILE)).expect("manifest");
    let modules = manifest::modules(&text, &library()).expect("valid manifest");
    let expected: BTreeSet<String> = (modules.iter())
        .filter(|(_, (_, class))| *class == Class::Public)
        .map(|(logical, _)| logical.replace(".mb", ".md"))
        .collect();
    let root = library().join(ENTRIES);
    let found: BTreeSet<String> = (super::docs::files(&format!("lib/lang/{ENTRIES}"), "md").iter())
        .map(|path| {
            path.strip_prefix(&root)
                .unwrap_or(path)
                .display()
                .to_string()
        })
        .collect();
    assert_eq!(found, expected);
}

const SHOP: &str = "import \"std/algebra.mb\" as algebra;
pub enum Refusal { Empty, Full }
pub struct Bag { held: u8 }
impl Bag {
    pub fn total(bag: Self) -> u8 { return bag.held; }
    fn hidden(bag: Self) -> u8 { return bag.held; }
}
impl algebra::Additive for Bag {
    fn zero() -> Self { return Bag { held: 0 }; }
    fn add(a: Self, b: Self) -> Self { return Bag { held: a.held + b.held }; }
}
";

const ENTRIES_OF_THE_SHOP: &str = "| Item | Meaning |
|---|---|
| `Refusal`, `Refusal::Empty`, `Refusal::Full` | Why not |
| `Bag`, `Bag::held` | A bag |

| Function | Result | Errors | Accepts a secret as |
|---|---|---|---|
| `Bag::total(bag)` | What it holds | None | `bag` |
| `Bag::zero()` | An empty bag | None | — |
| `Bag::add(a, b)`, `a + b` of small bags | Both | Traps | — |

```milkybar
import \"shop.mb\" as shop;

test \"Refusal, Refusal::Empty, Refusal::Full\" {
    assert shop::Refusal::Empty != shop::Refusal::Full;
}

test \"Bag, Bag::held, Bag::total, Bag::zero, Bag::add\" {
    let one = shop::Bag { held: 1 };
    assert shop::Bag::total(one + shop::Bag::zero()) == 1;
}
```
";

fn problems(entries: &str) -> Vec<String> {
    let read = |path: &str| match path {
        "shop.mb" => Some(SHOP.to_string()),
        _ => module::std_file(path),
    };
    let (_, items) = exports("shop.mb", read);
    entries::problems("shop.mb", entries, &items, read)
}

#[test]
fn a_missing_wrong_or_unshown_entry_is_named() {
    let entries = ENTRIES_OF_THE_SHOP;
    assert_eq!(problems(entries), [""; 0]);
    for (old, new, expected) in [
        (
            "| `Bag::total(bag)` | What it holds | None | `bag` |\n",
            "",
            "`Bag::total` has no description",
        ),
        (
            ", `Refusal::Full` |",
            " |",
            "`Refusal::Full` has no description",
        ),
        (
            "`Bag::held` | A bag |",
            "`Bag::held`, `Bag::hidden` | A bag |",
            "`Bag::hidden` is not an item",
        ),
        (
            "| `Bag::total(bag)` | What it holds | None | `bag` |\n",
            "| `Bag::total(bag)` | What it holds | None | `bag` |\n| `Bag::total(bag)` | It | None | — |\n",
            "`Bag::total(bag)` has two rows",
        ),
        (
            "| What it holds | None |",
            "| What it holds |",
            "`| `Bag::total(bag)` | What it holds | `bag` |` has not 4 filled cells",
        ),
        (
            "| What it holds |",
            "|  |",
            "`| `Bag::total(bag)` |  | None | `bag` |` has not 4 filled cells",
        ),
        (
            "Bag::total, Bag::zero",
            "Bag::zero",
            "`Bag::total` has no example",
        ),
        (
            "Bag::held, Bag::total",
            "Bag::held, Bag::hidden, Bag::total",
            "the example `Bag, Bag::held, Bag::hidden, Bag::total, Bag::zero, Bag::add` does not use `Bag::hidden`",
        ),
        (
            "shop::Refusal::Empty != shop::Refusal::Full",
            "shop::Refusal::Empty == shop::Refusal::Empty",
            "the example `Refusal, Refusal::Empty, Refusal::Full` does not use `Refusal::Full`",
        ),
        (
            "one + shop::Bag::zero()",
            "shop::Bag { held: 0 + 1 }",
            "the example `Bag, Bag::held, Bag::total, Bag::zero, Bag::add` does not use `Bag::zero`",
        ),
        (
            "one + shop::Bag::zero()",
            "shop::Bag::zero()",
            "the example `Bag, Bag::held, Bag::total, Bag::zero, Bag::add` does not use `Bag::add`",
        ),
        (
            "test \"Bag, Bag::held, Bag::total, Bag::zero, Bag::add\" {
    let one = shop::Bag { held: 1 };
    assert shop::Bag::total(one + shop::Bag::zero()) == 1;",
            "fn unused(one: shop::Bag) -> u8 {
    return shop::Bag::total(one + shop::Bag::zero());
}

test \"Bag, Bag::held, Bag::total, Bag::zero, Bag::add\" {
    let one = shop::Bag { held: 1 };
    assert one.held == 1;",
            "the example `Bag, Bag::held, Bag::total, Bag::zero, Bag::add` does not use `Bag::total`",
        ),
        (
            "| Item | Meaning |",
            "| Item | Text |",
            "`| Item | Text |` is not the head of a table",
        ),
        ("```milkybar\n", "", "one program has to follow the tables"),
    ] {
        assert!(entries.contains(old), "{old}");
        assert_eq!(problems(&entries.replacen(old, new, 1)), [expected]);
    }
    for (old, new) in [
        ("== 1;", "== true;"),
        (
            "    assert shop::Refusal::Empty != shop::Refusal::Full;\n",
            "",
        ),
    ] {
        assert!(entries.contains(old), "{old}");
        let found = problems(&entries.replace(old, new));
        assert!(found[0].starts_with("the example is wrong: "), "{found:?}");
    }
    let of_a_fraction = |test: &str| {
        let (_, items) = exports("std/rational.mb", module::std_file);
        let file = library().join(ENTRIES).join("rational.md");
        let entries = fs::read_to_string(file).expect("the entries");
        let (before, rest) = (entries.split_once("test \"Rational::neg\" {\n")).expect("a test");
        let (_, after) = rest.split_once("}\n").expect("the end of the test");
        let entries = format!("{before}test \"Rational::neg\" {{\n    {test}\n}}\n{after}");
        entries::problems("std/rational.mb", &entries, &items, module::std_file)
    };
    assert_eq!(
        of_a_fraction("assert part(-1, 2) == part(-1, 2);"),
        ["the example `Rational::neg` does not use `Rational::neg`"]
    );
    let other = "```milkybar\ntest \"Bag\" {\n    assert true;\n}\n```\n";
    let (tables, _) = entries.split_once("```milkybar").expect("a program");
    assert_eq!(
        problems(&format!("{tables}{other}")),
        ["the example does not import `shop.mb`"]
    );
    let moved = "| `Bag::total(bag)` | What it holds | None | `bag` |\n";
    let described = entries.replace(moved, "").replace(
        "| A bag |\n",
        "| A bag |\n| `Bag::total(bag)` | What it holds |\n",
    );
    assert_eq!(
        problems(&described),
        ["`Bag::total` has no row that names its errors"]
    );
}
