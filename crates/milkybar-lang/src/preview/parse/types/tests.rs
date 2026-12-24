mod kept;

use std::fs;
use std::ops::RangeInclusive;
use std::path::Path;

use milkybar_source::scan;

use super::*;

fn scanned(source: &str) -> Parser<'_> {
    let tokens = scan::scan(source).unwrap_or_else(|errors| panic!("{source}: {errors:?}"));
    Parser::new(source, 0, tokens)
}

const WORDS: [&str; 20] = [
    "T", "u8", "secret", "Checked", "UInt", "as", "1", "<", ">", ">>", ">=", "[", "]", "(", ")",
    ";", ",", "::", "+", "-",
];

const MORE_WORDS: [&str; 24] = [
    "public",
    "bool",
    "Int",
    "len",
    "declassify",
    "true",
    "3u8",
    "0xff",
    "0xffu8",
    "1u9",
    "99999999999999999999999",
    "\"reason\"",
    "b\"x\"",
    "=",
    "==",
    "&&",
    "*",
    "<<",
    "~",
    "!",
    ".",
    "..",
    "{",
    "}",
];

fn sequences(len: u32) -> impl Iterator<Item = String> {
    (0..WORDS.len().pow(len)).map(move |mut n| {
        let mut words = Vec::new();
        for _ in 0..len {
            words.push(WORDS[n % WORDS.len()]);
            n /= WORDS.len();
        }
        words.join(" ")
    })
}

fn sources(dir: &Path, found: &mut Vec<String>) {
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            sources(&path, found);
        } else if path.extension().is_some_and(|extension| extension == "mb") {
            found.push(fs::read_to_string(&path).unwrap());
        }
    }
}

#[test]
fn a_type_in_the_corpus_reads_the_same_without_what_follows_it() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let (mut types, mut splits) = (0, 0);
    let mut found = Vec::new();
    for dir in ["crates", "examples", "lib"] {
        sources(&root.join(dir), &mut found);
    }
    for source in &found {
        let mut parser = scanned(source);
        for in_protocol in [false, true] {
            parser.in_protocol = in_protocol;
            for start in 0..parser.tokens.len() {
                let Ok(read) = parser.type_prefix(start) else {
                    continue;
                };
                let from = read.span.start;
                let end = if read.splits {
                    parser.tokens[read.next].span.start + 1
                } else {
                    read.span.end
                };
                let text = &source[from..end];
                let mut alone = scanned(text);
                alone.in_protocol = in_protocol;
                let prefix = alone.type_prefix(0);
                let prefix = prefix.unwrap_or_else(|error| panic!("{text}: {error:?}"));
                let [whole, expected] =
                    [(&prefix.ty, 0), (&read.ty, from)].map(|(ty, from)| kept::show_type(ty, from));
                assert_eq!(whole, expected, "{text}");
                let extent = (prefix.span, prefix.next, prefix.splits);
                let all = Span::new(0, text.len());
                assert_eq!(extent, (all, alone.tokens.len() - 1, false), "{text}");
                types += 1;
                splits += usize::from(read.splits);
            }
        }
    }
    assert!(types > 0 && splits > 0);
}

/// What surrounds each short sequence of words.
const AROUND: [(&str, &str); 6] = [
    ("[u8; ", "]"),
    ("[u8; T as ", "]"),
    ("[u8; f::<", ">(1)]"),
    ("T<", ">"),
    ("UInt<", ">>"),
    ("Checked<", ">="),
];

const EDITED: [&str; 8] = [
    "secret [Checked<Map<K, [u8; N * 2 + 1]>>; len(T) as u64]",
    "Table<secret u8, [u16; 4], (N + 1) * word_bits(M), a::b::T<u8>, ()>",
    "UInt<word_bits(M) * 2>> 1",
    "Checked<Sum<S.Sk, 0x10u8, 5 % 3 -% 1>>= 1",
    "[[u8; f::<T<u8>>(1, -2, ~3,)[0]]; [[1, 2], [3; 4]][0][1]]",
    "[u8; a < b | c ^ d & e << 1 >> 2 +% 3 *% 4 / 5 >= 6 > 7]",
    "[u8; g::h(()) as Checked<Int<8>> as T<u8> - [][x.y]]",
    "[u8; declassify(x, \"r\")]",
];

/// `source` cut before each token, and with that token left out, replaced or after another word.
fn edits(source: &str) -> Vec<Vec<String>> {
    let tokens = scan::scan(source).unwrap();
    let words: Vec<_> = (tokens[..tokens.len() - 1].iter())
        .map(|token| token.text)
        .collect();
    let edited = |at: usize| {
        let (before, rest) = (words[..at].join(" "), &words[at..]);
        let mut texts = vec![before.clone(), format!("{before} {}", rest[1..].join(" "))];
        for word in WORDS.into_iter().chain(MORE_WORDS).chain([rest[0]]) {
            texts.push(format!("{before} {word} {}", rest[1..].join(" ")));
            texts.push(format!("{before} {word} {}", rest.join(" ")));
        }
        texts
    };
    (0..words.len()).map(edited).collect()
}

/// The levels of one repetition, what is before the repetitions, what each one opens, the middle,
/// what each one closes and what is after them.
type Nest = (
    usize,
    &'static str,
    &'static str,
    &'static str,
    &'static str,
    &'static str,
);

const NESTS: [Nest; 19] = [
    (1, "", "Checked<", "u8", ">", ""),
    (1, "", "T<", "u8", ">", ""),
    (1, "", "secret ", "u8", "", ""),
    (1, "", "[", "u8", "; 1]", ""),
    (1, "[u8; ", "(", "1", ")", "]"),
    (1, "[u8; ", "- ", "1", "", "]"),
    (1, "[u8; ", "", "1", " + 1", "]"),
    (1, "[u8; ", "", "1", " as u8", "]"),
    (1, "[u8; ", "", "x", "[0]", "]"),
    (1, "[u8; ", "f(", "1", ")", " + 1]"),
    (1, "[u8; ", "len(", "1", ")", " + 1]"),
    (1, "[u8; ", "[", "1", "]", " + 1]"),
    (1, "[u8; ", "[", "1", "; 1]", " + 1]"),
    (1, "[u8; ", "[1; ", "2 + 1", "]", " + 1]"),
    (1, "[u8; 1 as ", "Checked<", "u8", ">", "]"),
    (1, "[u8; 1 as ", "secret ", "u8", "", "]"),
    (1, "[u8; 1 as ", "T<", "u8", ">", "]"),
    (2, "", "[u8; f::<", "T", ">(1)]", ""),
    (2, "[u8; ", "1 as [u8; ", "1 + 1", "]", "]"),
];

fn counts((levels, ..): Nest) -> RangeInclusive<usize> {
    let limit = MAX_DEPTH / levels;
    limit - 6..=limit + 4
}

fn nested((_, before, open, core, close, after): Nest, count: usize) -> String {
    let (open, close) = (open.repeat(count), close.repeat(count));
    format!("{before}{open}{core}{close}{after}")
}

/// Runs `test` on the 2 MiB that the thread of a test usually has. A debug build needs more at the
/// limit of nesting, and gets the 8 MiB that the main thread of a command has.
fn on_test_stack(test: fn()) {
    let mebibytes = if cfg!(debug_assertions) { 8 } else { 2 };
    let thread = std::thread::Builder::new().stack_size(mebibytes << 20);
    thread.spawn(test).unwrap().join().expect("the test passes");
}

#[test]
fn nesting_has_a_limit_in_every_part_of_a_type() {
    on_test_stack(|| {
        for nest in NESTS {
            let read = |count: usize| scanned(&nested(nest, count)).type_prefix(0);
            let (shallow, deep) = counts(nest).into_inner();
            assert!(read(shallow).is_ok(), "{nest:?}: {:?}", read(shallow));
            assert_eq!(read(deep).unwrap_err().code, codes::TOO_DEEP, "{nest:?}");
        }
    });
}

#[test]
fn a_type_takes_one_angle_of_a_wider_token() {
    for (source, next, end, splits) in [
        ("T<u8> = x", 4, 5, false),
        ("T<u8>= x", 3, 4, true),
        ("T<u8>> x", 3, 4, true),
        ("T<T<u8>> = x", 6, 8, false),
        ("T<T<u8>>= x", 6, 8, false),
        ("T<T<u8> >= x", 6, 7, true),
        ("Checked<UInt<8>>, x", 6, 16, false),
        ("[u8; f::<T<u8>>(1)] x", 14, 19, false),
        ("u8 >> x", 1, 2, false),
    ] {
        let read = scanned(source).type_prefix(0).unwrap();
        let found = (read.next, read.span, read.splits);
        assert_eq!(found, (next, Span::new(0, end), splits), "{source}");
    }
}

#[test]
fn a_malformed_type_has_one_error_at_its_place() {
    for (source, code, message, start, end) in [
        ("= 1", "L0101", "expected a type", 0, 1),
        ("(u8)", "L0101", "expected `)` in unit type `()`", 0, 1),
        ("[u8; N", "L0101", "expected `]`", 6, 6),
        ("[u8; N as]", "L0101", "expected a type", 9, 10),
        (
            "[u8; 1 +]",
            "L0101",
            "expected an expression, found `]`",
            8,
            9,
        ),
        ("T<u8;", "L0101", "expected `>`", 4, 5),
        (
            "T<u8 u8>",
            "L0101",
            "expected `>`, found identifier `u8`",
            5,
            7,
        ),
        ("T::1", "L0101", "expected a name after `::`", 3, 4),
        (
            "T<N as u64>",
            "L0101",
            "this is not allowed in a constant expression",
            2,
            10,
        ),
        (
            "UInt<[u8; 1]>",
            "L0204",
            "the width of `UInt` is a constant, found a type",
            5,
            12,
        ),
        (
            "UInt<1, 2>",
            "L0207",
            "`UInt` expects 1 constant argument(s), found 2",
            4,
            10,
        ),
        (
            "[u8; declassify(x)]",
            "L0410",
            "`declassify` needs a non-empty string-literal reason",
            17,
            18,
        ),
    ] {
        let error = scanned(source).type_prefix(0).unwrap_err();
        let found = (error.code, error.message.as_str(), error.span);
        assert_eq!(found, (code, message, Span::new(start, end)), "{source}");
    }
}

#[test]
fn a_comparison_after_a_cast_to_a_named_type_is_still_a_syntax_error() {
    let source = "fn f(x: u64, y: u64) -> bool { return x as Count < y; }";
    let errors = super::super::parse(source, 0).err().unwrap();
    let end = source.find("; }").unwrap();
    let found = (
        errors[0].code,
        errors[0].message.as_str(),
        errors[0].span.start,
    );
    assert_eq!(found, ("L0101", "expected `>`", end));
}
