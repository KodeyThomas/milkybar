use std::fmt::Write;

use sha2::{Digest, Sha256};

use super::*;

/// What a parser reads as the type at a token.
type Read = fn(&Parser<'_>, usize) -> Result<TypePrefix, Diagnostic>;

fn at(span: Span, from: usize) -> String {
    format!("{}..{}", span.start - from, span.end - from)
}

/// Every part of a type, with the places of its values from the offset `from`.
pub(super) fn show_type(ty: &Type, from: usize) -> String {
    match ty {
        Type::U(bits) => bits.to_string(),
        Type::I(bits) => IntType::signed(*bits).to_string(),
        Type::Sized { signed, bits } => {
            let name = if *signed { "Int" } else { "UInt" };
            format!("{name}<{}>", show_length(bits, from))
        }
        Type::Bool => "bool".to_string(),
        Type::Bytes => "bytes".to_string(),
        Type::Unit => "()".to_string(),
        Type::Array(elem, count) => {
            format!("[{}; {}]", show_type(elem, from), show_length(count, from))
        }
        Type::Named(name) => format!("named {name}"),
        Type::Instance(name, args) => format!("instance {name}<{}>", show_args(args, from)),
        Type::Checked(inner) => format!("Checked<{}>", show_type(inner, from)),
        Type::Qualified(label, inner) => format!("{label} ({})", show_type(inner, from)),
    }
}

fn show_args(args: &[TypeArg], from: usize) -> String {
    let args = args.iter().map(|arg| match arg {
        TypeArg::Type(ty, span) => format!("type {} @{}", show_type(ty, from), at(*span, from)),
        TypeArg::Const(value) => show_expr(value, from),
    });
    args.collect::<Vec<_>>().join(", ")
}

fn show_length(length: &Length, from: usize) -> String {
    match length {
        Length::Literal(n) => format!("literal {n}"),
        Length::Expr(value) => show_expr(value, from),
    }
}

fn show_exprs(values: &[Expr], from: usize) -> String {
    let values = values.iter().map(|value| show_expr(value, from));
    values.collect::<Vec<_>>().join(", ")
}

fn show_expr(value: &Expr, from: usize) -> String {
    let show = |value: &Expr| show_expr(value, from);
    let shown = match value {
        Expr::Int { value, ty, .. } => {
            ty.map_or_else(|| value.to_string(), |ty| format!("{value}{ty}"))
        }
        Expr::Unit { .. } => "()".to_string(),
        Expr::Local { name, .. } => name.clone(),
        Expr::Unary { op, operand, .. } => format!("{op:?} ({})", show(operand)),
        Expr::Binary { op, lhs, rhs, .. } => {
            format!("{op:?} ({}) ({})", show(lhs), show(rhs))
        }
        Expr::Call {
            name,
            type_args,
            args,
            ..
        } => format!(
            "{name}::<{}>({})",
            show_args(type_args, from),
            show_exprs(args, from)
        ),
        Expr::Index { base, index, .. } => format!("({})[{}]", show(base), show(index)),
        Expr::Len { target, .. } => format!("len({})", show(target)),
        Expr::Cast { value, ty, .. } => format!("({}) as {}", show(value), show_type(ty, from)),
        Expr::ArrayLit { elements, .. } => format!("[{}]", show_exprs(elements, from)),
        Expr::ArrayRepeat { element, count, .. } => {
            format!("[{}; {}]", show(element), show_length(count, from))
        }
        other => panic!("a type holds {other:?}"),
    };
    format!("{shown} @{}", at(value.span(), from))
}

/// The type or the error at the start of `text`, outside and inside a protocol. If the type ends
/// inside a token, also what is there and at the rest of that token after it is split.
fn readings(text: &str, read: Read) -> Vec<Result<TypePrefix, Diagnostic>> {
    let mut found = Vec::new();
    for in_protocol in [false, true] {
        let mut parser = scanned(text);
        parser.in_protocol = in_protocol;
        let first = read(&parser, 0);
        let split = match &first {
            Ok(prefix) if prefix.splits => Some(prefix.next),
            _ => None,
        };
        found.push(first);
        if let Some(next) = split {
            parser.split_angle(next);
            found.push(read(&parser, 0));
            found.push(read(&parser, next));
        }
    }
    found
}

/// The texts of a group and what `read` finds in them, as counts and SHA-256 digests. The wording
/// of the errors has its own digest.
fn summary(name: &str, texts: &[String], read: Read) -> String {
    let (mut types, mut errors) = (0, 0);
    let (mut found, mut wording) = (String::new(), String::new());
    for text in texts {
        let _ = writeln!(found, "{text}");
        for reading in readings(text, read) {
            let _ = match reading {
                Ok(prefix) => {
                    types += 1;
                    let ty = show_type(&prefix.ty, 0);
                    let (span, next) = (at(prefix.span, 0), prefix.next);
                    writeln!(found, "{ty} @{span}, next {next}, {}", prefix.splits)
                }
                Err(error) => {
                    errors += 1;
                    let _ = writeln!(wording, "{} / {:?}", error.message, error.help);
                    writeln!(found, "{} @{}", error.code, at(error.span, 0))
                }
            };
        }
    }
    let [texts_digest, found, wording] = [texts.join("\n"), found, wording]
        .map(|text| format!("{:x}", Sha256::digest(text.as_bytes())));
    format!(
        "{name}: {} texts {texts_digest}, {types} types and {errors} errors {found}, wording {wording}",
        texts.len()
    )
}

/// The texts that never change, in groups small enough to find a difference.
fn fixed() -> Vec<(String, Vec<String>)> {
    let mut groups = Vec::new();
    for len in 1..=4 {
        for (k, first) in WORDS.into_iter().enumerate() {
            let texts = sequences(len).skip(k).step_by(WORDS.len());
            groups.push((format!("{len} words from {first}"), texts.collect()));
        }
    }
    for (open, close) in AROUND {
        for len in 0..=3 {
            let texts = sequences(len).map(|words| format!("{open}{words}{close}"));
            groups.push((format!("{len} words in {open}{close}"), texts.collect()));
        }
    }
    for (k, source) in EDITED.into_iter().enumerate() {
        groups.push((format!("edit {k}"), vec![source.to_string()]));
        for (at, texts) in edits(source).into_iter().enumerate() {
            groups.push((format!("edit {k} at {at}"), texts));
        }
    }
    for (k, nest) in NESTS.into_iter().enumerate() {
        let texts = counts(nest).map(|count| nested(nest, count));
        groups.push((format!("nest {k}"), texts.collect()));
    }
    groups
}

/// Writes a summary of each group, and of the corpus of this commit, from the legacy parser alone.
#[test]
fn write_what_the_legacy_parser_reads() {
    let records = std::env::var("RECORDS").expect("RECORDS");
    let records = Path::new(&records);
    let mut text = String::new();
    for (name, texts) in fixed() {
        text += &summary(&name, &texts, legacy_prefix);
        text.push('\n');
    }
    fs::write(records.join("types.txt"), text).unwrap();

    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let mut corpus = String::new();
    for dir in ["crates", "examples", "lib"] {
        let mut found = Vec::new();
        sources(&root.join(dir), &mut found);
        found.sort();
        let (mut types, mut splits, mut errors) = (0, 0, 0);
        let (mut files, mut read) = (Sha256::new(), Sha256::new());
        for source in &found {
            files.update(Sha256::digest(source.as_bytes()));
            let mut parser = scanned(source);
            for in_protocol in [false, true] {
                parser.in_protocol = in_protocol;
                for start in 0..parser.tokens.len() {
                    let shown = match legacy_prefix(&parser, start) {
                        Ok(prefix) => {
                            types += 1;
                            splits += usize::from(prefix.splits);
                            let ty = show_type(&prefix.ty, 0);
                            let (span, next) = (at(prefix.span, 0), prefix.next);
                            format!("{ty} @{span}, next {next}, {}\n", prefix.splits)
                        }
                        Err(error) => {
                            errors += 1;
                            format!("{} @{}\n", error.code, at(error.span, 0))
                        }
                    };
                    read.update(shown.as_bytes());
                }
            }
        }
        let _ = writeln!(
            corpus,
            "{dir}: {} files {:x}, {types} types, {splits} of them end inside a token, and {errors} errors {:x}",
            found.len(),
            files.finalize(),
            read.finalize()
        );
    }
    fs::write(records.join("corpus.txt"), corpus).unwrap();
}

#[test]
fn every_fixed_text_reads_as_the_legacy_parser_reads_it() {
    for (name, texts) in fixed() {
        for text in &texts {
            compare_first(text);
        }
        let unified = summary(&name, &texts, |parser, start| parser.type_prefix(start));
        assert_eq!(unified, summary(&name, &texts, legacy_prefix));
    }
}
