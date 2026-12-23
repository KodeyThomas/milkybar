use crate::ast::{Type, TypeArg};
use crate::span::{Diagnostic, Span};
use crate::{codes, stdlib};

pub const SOURCE: &str = "<source>";

pub fn std_file(path: &str) -> Option<String> {
    path.strip_prefix("std/")
        .and_then(stdlib::file)
        .map(String::from)
}

pub fn check_entry(entry: &str) -> Result<(), Diagnostic> {
    match entry.rsplit_once("::") {
        None => Ok(()),
        Some((module, name)) => Err(Diagnostic::error(
            codes::IMPORTED_ENTRY,
            format!("entry `{entry}` is a function of the imported module `{module}`"),
            Span::new(0, 0),
        )
        .with_help(format!(
            "wrap it in a function of the root module that calls `{name}`"
        ))),
    }
}

pub fn canonical(importer: &str, path: &str) -> Result<String, &'static str> {
    if path.is_empty() {
        return Err("the path is empty");
    }
    if path.starts_with('/') || path.contains('\\') || path.contains(':') {
        return Err("an absolute path builds differently on every machine");
    }
    if !path.ends_with(".mb") {
        return Err("a module path ends in `.mb`");
    }
    if let Some(rest) = path.strip_prefix("std/") {
        return normalise(rest)
            .filter(|p| !p.starts_with("../"))
            .map(|p| format!("std/{p}"))
            .ok_or("the path leaves the standard library");
    }
    let dir = importer.rsplit_once('/').map_or("", |(dir, _)| dir);
    let joined = normalise(&format!("{dir}/{path}")).ok_or("the path is not a file")?;
    if importer.starts_with("std/") {
        return match joined.starts_with("std/") {
            true => Ok(joined),
            false => Err("the path leaves the standard library"),
        };
    }
    let absolute = importer.starts_with('/');
    Ok(match joined.starts_with("std/") {
        true => format!("./{joined}"),
        false if absolute => format!("/{joined}"),
        false => joined,
    })
}

pub fn relative(root: &str, path: &str) -> String {
    if path.starts_with("std/") {
        return path.to_string();
    }
    let dir = root.rsplit_once('/').map_or("", |(dir, _)| dir);
    let dir = normalise(dir).unwrap_or_default();
    let mut from = dir.split('/').filter(|s| !s.is_empty()).peekable();
    let path = normalise(path).unwrap_or_default();
    let mut to = path.split('/').peekable();
    while from.peek().is_some_and(|s| to.peek() == Some(s)) {
        from.next();
        to.next();
    }
    let joined = from.map(|_| "..").chain(to).collect::<Vec<_>>().join("/");
    if joined.starts_with("std/") {
        format!("./{joined}")
    } else {
        joined
    }
}

pub fn normalise(path: &str) -> Option<String> {
    let mut out: Vec<&str> = Vec::new();
    for seg in path.split('/') {
        match seg {
            "" | "." => {}
            ".." if out.last().is_some_and(|s| *s != "..") => {
                out.pop();
            }
            _ => out.push(seg),
        }
    }
    (!out.is_empty()).then(|| out.join("/"))
}

/// Collects the names of the types that `ty` is made of. `takes_type` tells whether an item takes
/// a type as its argument at a position, where a name alone could also be a constant.
pub(crate) fn names_in<'a>(
    ty: &'a Type,
    takes_type: &dyn Fn(&str, usize) -> bool,
    names: &mut Vec<&'a str>,
) {
    match ty {
        Type::Array(t, _) | Type::Checked(t) | Type::Qualified(_, t) => {
            names_in(t, takes_type, names);
        }
        Type::Named(name) => names.push(name),
        Type::Instance(name, args) => {
            names.push(name);
            for (i, arg) in args.iter().enumerate() {
                match arg {
                    TypeArg::Type(ty, _) => names_in(ty, takes_type, names),
                    TypeArg::Const(_) if takes_type(name, i) => names.extend(arg.name()),
                    TypeArg::Const(_) => {}
                }
            }
        }
        Type::U(_) | Type::I(_) | Type::Sized { .. } | Type::Bool | Type::Bytes | Type::Unit => {}
    }
}
