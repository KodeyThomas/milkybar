use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::ops::Range;
use std::path::{Path, PathBuf};

use milkybar_lang::Span;
use milkybar_lang::module::std_file;
use milkybar_lang::preview::{
    self, Loaded, NameKind, ParsedFile, ResolvedNames, Symbol, TokenRole,
};
use milkybar_source::scan::{Token, TokenKind, scan};

const GIVEN: &str = "
    Self Option Some None Result Ok Err Vec Checked Bytes Int UInt nat usize bool bytes result
    u8 u16 u32 u64 u128 u256 i8 i16 i32 i64 i128 i256
    CapacityError Full len push get set pop empty content inv try_inv pow table select ct_eq ct_select
    checked_add checked_sub checked_mul checked_neg saturating_sub bit_len word_bits target_isa to_u256
    to_be_bytes to_le_bytes from_u256 from_be_bytes from_le_bytes
    reduce reduce_wide reduce_be_bytes reduce_le_bytes ok v value new
    Ristretto255 Secp256k1 ristretto255 sec1_compressed little_endian big_endian sha256
    hmac_sha256 hkdf_sha256 chacha20_poly1305 dhkem_x25519_hkdf_sha256 ml_kem_768
    ed25519 bip340 ecdsa_secp256k1
    Key Nonce Coins Sk Pk G2 sign verify enc dec encaps decaps key pk extract expand mac
    hash hash_scalar random reveal declassify assert now interleave
    let mut for true false import secret public nonce receive";

fn repository() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn sources_in(directory: &str, found: &mut Vec<String>) {
    for entry in fs::read_dir(repository().join(directory)).unwrap() {
        let entry = entry.unwrap();
        let path = format!("{directory}/{}", entry.file_name().to_str().unwrap());
        if entry.file_type().unwrap().is_dir() {
            sources_in(&path, found);
        } else if path.ends_with(".mb") {
            found.push(path);
        }
    }
}

fn roots() -> Vec<String> {
    let mut roots = Vec::new();
    for directory in ["examples", "lib/lang"] {
        sources_in(directory, &mut roots);
    }
    assert!(roots.len() > 200);
    roots
}

fn read(path: &str) -> Option<String> {
    let text = |path: &str| fs::read_to_string(repository().join(path)).ok();
    let Some(module) = path.strip_prefix("lib/lang/unified/") else {
        return text(path);
    };
    let text = text(path).or_else(|| text(&format!("lib/lang/{module}")))?;
    let text = text.replace("import \"algebra.mb\"", "import \"std/algebra.mb\"");
    Some(text.replace("import \"../algebra.mb\"", "import \"std/algebra.mb\""))
}

fn load(root: &str, changed: &HashMap<String, String>) -> Loaded {
    preview::check(root, |path| {
        let changed = changed.get(path).cloned();
        changed.or_else(|| std_file(path)).or_else(|| read(path))
    })
}

/// The values that the templates of a module know from a peer, whose role belongs to the caller.
fn known_values(text: &str) -> Vec<Range<usize>> {
    let tokens = scan(text).unwrap();
    let values = tokens.windows(4).filter_map(|tokens| match tokens {
        [knows, _, dot, value] if knows.kind == TokenKind::Ident("knows".into()) => {
            (dot.kind == TokenKind::Dot).then_some(value.span.start..value.span.end)
        }
        _ => None,
    });
    values.collect()
}

fn renamed(loaded: &Loaded, names: &ResolvedNames) -> HashMap<String, String> {
    let is_embedded = |mut offset: usize| {
        while let Some((_, declared)) = names.uses.get(&offset) {
            offset = *declared;
        }
        loaded.sources.file(offset).1.starts_with("std/")
    };
    let library = loaded.sources.files();
    let library = library.filter(|(_, path, _)| path.starts_with("std/"));
    let known_there = library.flat_map(|(_, _, text)| {
        let values = known_values(text).into_iter();
        values.map(|value| &text[value])
    });
    let known_there: BTreeSet<_> = known_there.collect();
    let text_at = |span: Span| {
        let (base, _, text) = loaded.sources.file(span.start);
        &text[span.start - base..span.end - base]
    };
    let declared = names.declarations.values().map(|d| d.span);
    let used = names.uses.values().map(|(span, _)| *span);
    let ends: BTreeSet<_> = (declared.chain(used))
        .filter(|span| !is_embedded(span.start) && !known_there.contains(text_at(*span)))
        .map(|span| span.end)
        .collect();
    let files = loaded.sources.files();
    let files = files.filter(|(_, path, _)| !path.starts_with("std/"));
    let files = files.map(|(base, path, text)| {
        let mut out = String::new();
        let mut from = 0;
        for &end in ends.range(base..=base + text.len()) {
            out += &text[from..end - base];
            out += "_new";
            from = end - base;
        }
        (path.to_string(), out + &text[from..])
    });
    files.collect()
}

fn errors(loaded: &Loaded) -> Vec<(&'static str, String)> {
    let errors = loaded.checked.as_ref().err();
    let place = |offset: usize| {
        let (base, path, text) = loaded.sources.file(offset);
        let line = text[..offset - base].matches('\n').count() + 1;
        format!("{path}:{line}")
    };
    let errors = errors.into_iter().flatten();
    errors.map(|e| (e.code, place(e.span.start))).collect()
}

#[test]
fn a_new_name_for_every_declaration_and_use_changes_no_result() {
    for root in roots() {
        let loaded = load(&root, &HashMap::new());
        let again = load(&root, &renamed(&loaded, &loaded.names()));
        let first = again
            .checked
            .as_ref()
            .err()
            .map(|errors| &errors[0].message);
        assert_eq!(errors(&again), errors(&loaded), "{root}: {first:?}");
    }
}

fn unnamed<'s>(symbols: &'s [Symbol], names: &ResolvedNames, found: &mut Vec<&'s Symbol>) {
    for symbol in symbols {
        if !names.declarations.contains_key(&symbol.span.start) {
            found.push(symbol);
        }
        unnamed(&symbol.children, names, found);
    }
}

#[test]
fn every_name_in_a_checked_root_is_declared_used_or_given_by_the_language() {
    let given: BTreeSet<_> = GIVEN.split_whitespace().collect();
    let mut unknown = BTreeSet::new();
    let mut names_seen = 0;
    for root in roots() {
        let loaded = load(&root, &HashMap::new());
        if loaded.checked.is_err() {
            continue;
        }
        let names = loaded.names();
        let mut items = Vec::new();
        for module in &loaded.modules {
            unnamed(&module.items, &names, &mut items);
        }
        let properties: BTreeSet<_> = items.iter().map(|item| item.span.start).collect();
        let files = loaded.sources.files();
        for (base, path, text) in files.filter(|(_, path, _)| !path.starts_with("std/")) {
            let roles = preview::token_roles(text).unwrap();
            let of_peers: BTreeSet<_> =
                if loaded.checked.as_ref().is_ok_and(|c| c.protocol.is_none()) {
                    known_values(text).iter().map(|value| value.start).collect()
                } else {
                    BTreeSet::new()
                };
            for (token, role) in scan(text).unwrap().iter().zip(roles) {
                let at = base + token.span.start;
                let TokenKind::Ident(name) = &token.kind else {
                    continue;
                };
                if let Some((_, declared)) = names.uses.get(&at)
                    && !loaded.sources.file(*declared).1.starts_with("std/")
                {
                    assert!(names.declarations.contains_key(declared), "{name}");
                }
                if role == TokenRole::Word
                    || properties.contains(&at)
                    || of_peers.contains(&token.span.start)
                {
                    continue;
                }
                names_seen += 1;
                let is_known = names.declarations.contains_key(&at) || names.uses.contains_key(&at);
                if !is_known && !given.contains(&**name) {
                    let line = text[..token.span.start].matches('\n').count() + 1;
                    unknown.insert(format!("{name} {path}:{line}"));
                }
            }
        }
    }
    assert!(names_seen > 10_000);
    assert!(unknown.is_empty(), "{} {unknown:#?}", unknown.len());
}

const LIBRARY: &str = "pub const LIMIT: u8 = 2;
pub struct Pair { left: u8, right: u8 }
pub enum Shape { Empty, Full(u8) }
pub trait Doubled { type Out; const TIMES: usize; fn doubled(a: Self) -> Self::Out; }
pub fn first(p: Pair) -> u8 { return p.left; }
";

const PROGRAM: &str = "import \"lib.mb\" as lib;
type Alias = lib::Pair; struct Own { half: u8 }
impl lib::Doubled for Own {
    type Out = u16;
    const TIMES: usize = 2;
    fn doubled(a: Self) -> u16 { return (a.half as u16) * 2; }
}
fn sum<const N: usize>(items: [u8; N]) -> u8 {
    let mut total = 0u8;
    for i in 0..N { total = total ^ items[i]; }
    return total;
}
fn size(s: lib::Shape) -> u8 {
    return match s { lib::Shape::Empty => 0, lib::Shape::Full(n) => n };
}
fn main() -> u8 {
    let p = Alias { left: lib::LIMIT, right: 1 };
    let q = Own::doubled(Own { half: 3 });
    return sum([lib::first(p), size(lib::Shape::Full(3))]);
}
";

const PROTOCOL: &str = "protocol Example {
    group G = Ristretto255 encoding ristretto255 hash sha256;
    role Alice {
        knows Bob.B;
        secret a = random(Scalar);
    }
    role Bob {
        secret b = random(Scalar);
        public B = b * G;
    }
    step exchange {
        Alice { let A = a * G; }
        Alice -> Bob: A;
    }
    step derive {
        Bob { let k = b * A; }
        Alice { let k = a * B; }
    }
    verify { assert Alice.k == Bob.k; }
    threat { sessions Alice = 1, Bob = 1; network active; corrupt Bob after step exchange; }
    goal secrecy Alice.k;
}
";

fn program(text: &str) -> Loaded {
    preview::check("root.mb", |path| match path {
        "root.mb" => Some(text.to_string()),
        "lib.mb" => Some(LIBRARY.to_string()),
        _ => std_file(path),
    })
}

fn resolved(text: &str) -> Vec<(String, String)> {
    let loaded = program(text);
    let place = |offset: usize| {
        let (base, path, text) = loaded.sources.file(offset);
        let line = text[..offset - base].matches('\n').count() + 1;
        let name = text[offset - base..].split(|c: char| !(c.is_alphanumeric() || c == '_'));
        format!("{path}:{line} {}", name.into_iter().next().unwrap())
    };
    let names = loaded.names();
    let uses = names.uses.iter();
    uses.map(|(at, (_, declared))| (place(*at), place(*declared)))
        .collect()
}

#[test]
fn each_kind_of_name_leads_to_its_declaration() {
    let loaded = program(PROGRAM);
    assert!(loaded.checked.is_ok(), "{:?}", loaded.checked.err());
    let found = resolved(PROGRAM);
    for (used, declared) in [
        ("root.mb:2 lib", "root.mb:1 lib"),
        ("root.mb:2 Pair", "lib.mb:2 Pair"),
        ("root.mb:3 Doubled", "lib.mb:4 Doubled"),
        ("root.mb:3 Own", "root.mb:2 Own"),
        ("root.mb:4 Out", "lib.mb:4 Out"),
        ("root.mb:5 TIMES", "lib.mb:4 TIMES"),
        ("root.mb:6 doubled", "lib.mb:4 doubled"),
        ("root.mb:6 half", "root.mb:2 half"),
        ("root.mb:8 N", "root.mb:8 N"),
        ("root.mb:10 N", "root.mb:8 N"),
        ("root.mb:10 total", "root.mb:9 total"),
        ("root.mb:10 items", "root.mb:8 items"),
        ("root.mb:10 i", "root.mb:10 i"),
        ("root.mb:14 Shape", "lib.mb:3 Shape"),
        ("root.mb:14 Empty", "lib.mb:3 Empty"),
        ("root.mb:14 n", "root.mb:14 n"),
        ("root.mb:17 Alias", "root.mb:2 Alias"),
        ("root.mb:17 left", "lib.mb:2 left"),
        ("root.mb:17 LIMIT", "lib.mb:1 LIMIT"),
        ("root.mb:18 doubled", "root.mb:6 doubled"),
        ("root.mb:18 half", "root.mb:2 half"),
        ("root.mb:19 sum", "root.mb:8 sum"),
        ("root.mb:19 first", "lib.mb:5 first"),
        ("root.mb:19 Full", "lib.mb:3 Full"),
    ] {
        let pair = (used.to_string(), declared.to_string());
        assert!(found.contains(&pair), "{used} in {found:#?}");
    }
}

#[test]
fn a_message_and_an_import_lead_to_the_value_of_the_role_that_made_it() {
    let found = resolved(PROTOCOL);
    for (used, declared) in [
        ("root.mb:4 Bob", "root.mb:7 Bob"),
        ("root.mb:4 B", "root.mb:9 B"),
        ("root.mb:9 b", "root.mb:8 b"),
        ("root.mb:9 G", "root.mb:2 G"),
        ("root.mb:12 a", "root.mb:5 a"),
        ("root.mb:13 Alice", "root.mb:3 Alice"),
        ("root.mb:13 A", "root.mb:12 A"),
        ("root.mb:16 A", "root.mb:12 A"),
        ("root.mb:17 B", "root.mb:9 B"),
        ("root.mb:19 Alice", "root.mb:3 Alice"),
        ("root.mb:19 k", "root.mb:16 k"),
        ("root.mb:20 exchange", "root.mb:11 exchange"),
        ("root.mb:21 k", "root.mb:17 k"),
    ] {
        let pair = (used.to_string(), declared.to_string());
        assert!(found.contains(&pair), "{used} in {found:#?}");
    }
}

#[test]
fn an_error_hides_only_the_names_that_do_not_resolve() {
    let wrong = "return first + lib::missing; }\nfn other(a: u8) -> u8 { return a + none; }\n";
    let found = resolved(&format!(
        "import \"lib.mb\" as lib;\nfn f(first: u8) -> u8 {{ {wrong}"
    ));
    let line = |used: &str, declared: &str| (used.to_string(), declared.to_string());
    assert_eq!(
        found,
        [
            line("root.mb:2 first", "root.mb:2 first"),
            line("root.mb:2 lib", "root.mb:1 lib"),
            line("root.mb:3 a", "root.mb:3 a"),
            line("lib.mb:5 Pair", "lib.mb:2 Pair"),
            line("lib.mb:5 p", "lib.mb:5 p"),
        ]
    );
}

#[test]
fn a_module_that_does_not_parse_has_no_names() {
    assert_eq!(resolved("fn f(a: u8) -> u8 { return a; } fn"), []);
}

#[test]
fn every_declaration_can_be_shown_and_no_local_shows_its_value() {
    for root in roots() {
        let loaded = load(&root, &HashMap::new());
        let names = loaded.names();
        let mut files: HashMap<usize, Option<ParsedFile>> = HashMap::new();
        for (start, declaration) in &names.declarations {
            let (base, _, text) = loaded.sources.file(*start);
            let file = files.entry(base);
            let file = file.or_insert_with(|| ParsedFile::at(&loaded.sources, *start));
            let name = &text[start - base..declaration.span.end - base];
            let shown = file
                .as_ref()
                .and_then(|file| file.declaration(&names, *start));
            let shown = shown.unwrap_or_else(|| panic!("{root}: {name}"));
            assert!(shown.contains(name), "{root}: {name} in {shown}");
            if declaration.kind == NameKind::Local {
                assert!(!shown.contains('='), "{root}: {shown}");
            }
        }
    }
}

const SHOWN: &str = "import \"lib.mb\" as lib;
const WIDTH: usize = 4 * 8;
const MASK: u8 = 31;
pub struct Key { bits: secret [u8; WIDTH], tag: Option<u8> }
fn least<T: lib::Doubled<Out = u8>, const N: usize>(key: Key, items: [T; N]) -> u8
    requires N > 0
{
    let first = lib::Pair { left: MASK, right: 1 };
    let mut total = 0u8;
    for i in 0..N { total = total ^ T::doubled(items[i]); }
    return match key.tag { Option::Some(tag) => tag, Option::None => total ^ first.left };
}
protocol Hidden {
    group G = Ristretto255 encoding ristretto255 hash sha256;
    role Alice { secret a = random(Scalar); public A = a * G; }
    role Bob { }
    step send { Alice { let wide: u64 = 7; } Alice -> Bob: A; }
}
role Member<const N: usize>(index me, peer group[N], peer leader) {
    state secret mine: u8 = 0u8;
    on receive(note: u8) from group[*] as j { set mine = note; }
}
";

#[test]
fn a_declaration_is_shown_as_it_is_written() {
    let loaded = program(SHOWN);
    assert!(loaded.checked.is_ok(), "{:?}", loaded.checked.err());
    let names = loaded.names();
    let file = ParsedFile::at(&loaded.sources, 0).unwrap();
    let shown = names.declarations.keys();
    let shown: Vec<_> = shown
        .take_while(|start| **start < SHOWN.len())
        .map(|start| file.declaration(&names, *start).unwrap())
        .collect();
    let function = "fn least<T: lib::Doubled<Out = u8>, const N: usize>\
        (key: Key, items: [T; N]) -> u8\n    requires N > 0";
    assert_eq!(
        shown,
        [
            "import \"lib.mb\" as lib",
            "const WIDTH: usize = 4 * 8\n// = 32",
            "const MASK: u8 = 31",
            "pub struct Key { bits: secret [u8; WIDTH], tag: Option<u8> }",
            "bits: secret [u8; WIDTH]",
            "tag: Option<u8>",
            function,
            "T: lib::Doubled<Out = u8>",
            "const N: usize",
            "key: Key",
            "items: [T; N]",
            "let first: lib::Pair",
            "let mut total: u8",
            "i: u64",
            "tag: u8",
            "protocol Hidden",
            "group G = Ristretto255 encoding ristretto255 hash sha256",
            "role Alice",
            "secret a: Scalar",
            "public A: Point",
            "role Bob",
            "step send",
            "let wide: u64",
            "role Member<const N: usize>(index me, peer group[N], peer leader)",
            "const N: usize",
            "me: u64",
            "peer group[N]",
            "peer leader",
            "state secret mine: u8",
            "note: u8",
            "j: u64",
        ]
    );
}

fn offered(loaded: &Loaded, names: &ResolvedNames, at: usize) -> BTreeMap<String, usize> {
    let file = ParsedFile::at(&loaded.sources, at).unwrap();
    let offered = file.offered(names, &loaded.modules, at);
    let offered = offered.iter().map(|o| (o.name.to_string(), o.start));
    offered.collect()
}

fn is_left_out(tokens: &[Token], at: usize, kind: Option<NameKind>, after_import: bool) -> bool {
    let goes_back = |token: &&Token| matches!(token.kind, TokenKind::Ident(_) | TokenKind::Comma);
    let listed = tokens[..at].iter().rev().skip_while(goes_back);
    let mut before = listed.take(2).map(|token| &token.kind);
    let in_agreement = before.next() == Some(&TokenKind::LBrace)
        && before.next() == Some(&TokenKind::Ident("on".into()));
    match &tokens[at - 1].kind {
        TokenKind::ColonColon => !after_import,
        TokenKind::Dot => kind != Some(NameKind::Field),
        before => match kind {
            Some(NameKind::Field) => tokens[at + 1].kind == TokenKind::Colon,
            Some(NameKind::Member) => matches!(before, TokenKind::Lt | TokenKind::Comma),
            _ => in_agreement,
        },
    }
}

#[test]
fn every_name_is_offered_where_it_is_used() {
    let mut seen = 0;
    for root in roots() {
        let loaded = load(&root, &HashMap::new());
        let names = loaded.names();
        let files = loaded.sources.files();
        for (base, path, text) in files.filter(|(_, path, _)| !path.starts_with("std/")) {
            let Some(file) = ParsedFile::at(&loaded.sources, base) else {
                continue;
            };
            let kind = |at| names.declarations.get(&at).map(|d| d.kind);
            let tokens = scan(text).unwrap();
            for (at, token) in tokens.iter().enumerate() {
                let start = base + token.span.start;
                let Some((span, declared)) = names.uses.get(&start) else {
                    continue;
                };
                let line = text[..token.span.start].matches('\n').count() + 1;
                let used = format!(
                    "{} in {path}:{line}",
                    &text[token.span.start..token.span.end]
                );
                let offered = file.offered(&names, &loaded.modules, span.end);
                let head = at.checked_sub(2).map(|head| base + tokens[head].span.start);
                let head = head.and_then(|head| names.uses.get(&head));
                let after_import = head.is_some_and(|(_, of)| kind(*of) == Some(NameKind::Import));
                let (file_start, declared_in, of) = loaded.sources.file(*declared);
                let is_peer = of[..declared - file_start].ends_with("peer ")
                    && tokens[at + 1].kind == TokenKind::Assign;
                if kind(start).is_some()
                    || is_peer
                    || is_left_out(&tokens, at, kind(*declared), after_import)
                {
                    assert_eq!(offered, [], "{used}");
                    continue;
                }
                let is_given = declared_in.starts_with("std/");
                seen += 1;
                let is_offered = offered.iter().any(|offered| offered.start == *declared);
                assert!(is_offered || is_given, "{used}: {offered:?}");
            }
        }
    }
    assert!(seen > 80_000, "{seen}");
}

#[test]
fn an_offered_name_resolves_to_its_declaration() {
    let mut wrong = Vec::new();
    for text in [PROGRAM, PROTOCOL, SHOWN] {
        let loaded = program(text);
        let names = loaded.names();
        for token in scan(text).unwrap() {
            let (start, end) = (token.span.start, token.span.end);
            if !matches!(token.kind, TokenKind::Ident(_)) {
                continue;
            }
            for (name, declared) in offered(&loaded, &names, start) {
                let mut forms = ["", "()", "::x", ".x", ".x()", " {}"].into_iter();
                let resolves = forms.any(|rest| {
                    let changed = format!("{}{name}{rest}{}", &text[..start], &text[end..]);
                    let moved = if declared > start {
                        declared + changed.len() - text.len()
                    } else {
                        declared
                    };
                    let names = program(&changed).names();
                    names.uses.get(&start).is_some_and(|(_, at)| *at == moved)
                });
                if !resolves {
                    let line = text[..start].matches('\n').count() + 1;
                    wrong.push(format!("{name} for {} in line {line}", &text[start..end]));
                }
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}
