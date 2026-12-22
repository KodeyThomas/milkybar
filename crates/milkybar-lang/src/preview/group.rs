use std::sync::LazyLock;

use crate::ast::Expr;
use crate::module::{compile_root, std_file};
use crate::span::{Diagnostic, Span};
use crate::value::Value;
use crate::{InterpOptions, U256, call_function, codes, ir};
pub const MODULE: &str = "std/groups/ristretto255.mb";

pub(super) const DIRECTORY: &str = "std/groups/";

const CURVE: &str = "std/ed25519.mb";
const DERIVED: &str = "generator::";
const RISTRETTO255: &str = "Ristretto255";
const HASH: &str = "sha256";
const CATALOG: [(&str, &str); 2] = [
    (RISTRETTO255, "ristretto255"),
    ("Secp256k1", "sec1_compressed"),
];

static LIBRARY: LazyLock<ir::Program> = LazyLock::new(|| {
    let loaded = compile_root(MODULE, std_file);
    loaded.program.expect("the embedded module checks")
});

pub type Name = (String, Span);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupLine {
    pub generator: Option<Name>,
    pub curve: Name,
    pub clauses: Option<(Name, Name)>,
    pub span: Span,
}
pub fn item(name: &str) -> String {
    format!("{MODULE}::{name}")
}
pub fn member(name: &str) -> Option<&str> {
    name.strip_prefix(MODULE)?.strip_prefix("::")
}

pub fn without_module(text: &str) -> String {
    text.replace(&item(""), "")
}

pub(super) fn name_as_written(error: &mut Diagnostic) {
    let notes = error.notes.iter_mut().map(|(note, _)| note);
    for text in [&mut error.message]
        .into_iter()
        .chain(&mut error.help)
        .chain(notes)
    {
        *text = without_module(text);
    }
}

pub fn is_generator(constant: &str) -> bool {
    member(constant) == Some("GENERATOR") || constant.starts_with(DERIVED)
}
pub fn generator_scalar(e: &ir::Expr) -> Option<&ir::Expr> {
    match e {
        ir::Expr::Call { name, args, .. } if member(name) == Some("scale") => match &args[..] {
            [k, ir::Expr::Const { name, .. }] if is_generator(name) => Some(k),
            _ => None,
        },
        _ => None,
    }
}

pub(super) fn constant(index: usize, name: &str) -> String {
    if index == 0 {
        item("GENERATOR")
    } else {
        format!("{DERIVED}{name}")
    }
}
pub(super) fn check(lines: &[GroupLine]) -> Result<(), Diagnostic> {
    let mut first = None;
    let mut unnamed = false;
    for line in lines {
        let curve = resolve(line)?;
        let first = *first.get_or_insert(curve);
        if curve != first {
            return Err(Diagnostic::error(
                codes::GROUP_CONFLICT,
                format!("this declaration names the group `{curve}`, an earlier one `{first}`"),
                line.span,
            )
            .with_help("every `group` line must name the same group, encoding and hash"));
        }
        if line.generator.is_none() && std::mem::replace(&mut unnamed, true) {
            return Err(Diagnostic::error(
                codes::DUPLICATE,
                "duplicate `group` line without a generator name",
                line.span,
            ));
        }
    }
    match lines.iter().find(|line| line.curve.0 != RISTRETTO255) {
        Some(line) => Err(Diagnostic::error(
            codes::UNSUPPORTED,
            format!(
                "group `{}` is not supported in the Preview subset",
                line.curve.0
            ),
            line.curve.1,
        )),
        None => Ok(()),
    }
}

fn resolve(line: &GroupLine) -> Result<&'static str, Diagnostic> {
    let invalid = |message: String, at| Diagnostic::error(codes::GROUP_DECL, message, at);
    let (name, at) = &line.curve;
    let Some((curve, encoding)) = CATALOG.into_iter().find(|(curve, _)| curve == name) else {
        return Err(invalid(format!("unknown group `{name}`"), *at)
            .with_help("the catalog has: Ristretto255, Secp256k1"));
    };
    let Some(((written, encoding_at), (hash, hash_at))) = &line.clauses else {
        if curve == RISTRETTO255 {
            return Ok(curve);
        }
        let message = format!("group `{name}` needs an explicit encoding and hash");
        return Err(invalid(message, *at).with_help(format!(
            "write `group G = {curve} encoding {encoding} hash {HASH};`"
        )));
    };
    if written != encoding {
        let message = if CATALOG.iter().any(|(_, known)| known == written) {
            format!("encoding `{written}` is not an encoding of group `{name}`")
        } else {
            format!("unknown encoding `{written}`")
        };
        return Err(invalid(message, *encoding_at));
    }
    if hash != HASH {
        return Err(invalid(format!("unknown hash function `{hash}`"), *hash_at));
    }
    Ok(curve)
}
pub(super) fn derived(index: usize, name: &str, span: Span) -> Expr {
    let args = vec![
        Value::Int(U256::from_u64(index as u64)),
        Value::Bytes(name.as_bytes().to_vec()),
    ];
    let point = call_function(&LIBRARY, "derive", args, &InterpOptions::default());
    let Ok(Value::Struct(point)) = point else {
        panic!("the derivation of a generator is total")
    };
    let [Value::Struct(coordinates)] = &point[..] else {
        unreachable!("a point holds its coordinates")
    };
    let fields = (["x", "y", "z", "t"].iter().zip(coordinates)).map(|(field, value)| {
        let Value::Int(value) = value else {
            unreachable!("a coordinate is an integer")
        };
        let value = Expr::Int {
            value: (*value).into(),
            ty: None,
            span,
        };
        ((*field).to_string(), value)
    });
    let at = Expr::StructLit {
        name: format!("{CURVE}::EPoint"),
        fields: fields.collect(),
        span,
    };
    Expr::StructLit {
        name: item("Point"),
        fields: vec![("at".into(), at)],
        span,
    }
}
