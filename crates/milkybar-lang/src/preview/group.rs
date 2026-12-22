use std::sync::LazyLock;

use crate::ast::Expr;
use crate::ir::ByteOrder;
use crate::module::{compile_root, std_file};
use crate::span::{Diagnostic, Span};
use crate::types::Type;
use crate::value::Value;
use crate::{InterpOptions, U256, call_function, codes, ir};

pub(super) const DIRECTORY: &str = "std/groups/";

const DERIVED: &str = "generator::";
pub(super) const HASH: &str = "sha256";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Curve {
    Ristretto255,
    Secp256k1,
}

impl Curve {
    pub(crate) const ALL: [Self; 2] = [Self::Ristretto255, Self::Secp256k1];

    pub fn named(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|curve| curve.name() == name)
    }

    pub fn of(lines: &[GroupLine]) -> Option<Self> {
        lines.first().and_then(|line| Self::named(&line.curve.0))
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Ristretto255 => "Ristretto255",
            Self::Secp256k1 => "Secp256k1",
        }
    }

    fn encoding(self) -> &'static str {
        match self {
            Self::Ristretto255 => "ristretto255",
            Self::Secp256k1 => "sec1_compressed",
        }
    }

    pub(super) fn module(self) -> &'static str {
        match self {
            Self::Ristretto255 => "std/groups/ristretto255.mb",
            Self::Secp256k1 => "std/groups/secp256k1.mb",
        }
    }

    pub fn item(self, name: &str) -> String {
        format!("{}::{name}", self.module())
    }

    pub fn scalar_order(self) -> ByteOrder {
        match self {
            Self::Ristretto255 => ByteOrder::Little,
            Self::Secp256k1 => ByteOrder::Big,
        }
    }

    pub fn scalar_draw_len(self) -> usize {
        match self {
            Self::Ristretto255 => 64,
            Self::Secp256k1 => 48,
        }
    }

    /// The encoding of a point from the bytes in which a role holds it, or none for an identity
    /// that has no encoding.
    pub fn encode_stored(self, stored: &[u8]) -> Option<Vec<u8>> {
        let library = self.library();
        let options = InterpOptions {
            fuel: u64::MAX,
            ..InterpOptions::default()
        };
        let call = |name, arg| {
            call_function(library, name, vec![arg], &options)
                .unwrap_or_else(|e| panic!("`{name}` is total on a stored point: {e:?}"))
        };
        let byte = |&b: &u8| Value::Int(U256::from_u64(u64::from(b)));
        let point = call("load", Value::Array(stored.iter().map(byte).collect()));
        let encodable = library.function("encodable").is_none()
            || call("encodable", point.clone()) == Value::Bool(true);
        let Value::Array(encoded) = encodable.then(|| call("encode", point))? else {
            unreachable!("an encoding is an array of bytes")
        };
        let byte = |value: &Value| match value {
            Value::Int(byte) => byte.as_u64() as u8,
            _ => unreachable!("an encoding is an array of bytes"),
        };
        Some(encoded.iter().map(byte).collect())
    }

    fn library(self) -> &'static ir::Program {
        static LIBRARIES: [LazyLock<ir::Program>; 2] = [
            LazyLock::new(|| Curve::Ristretto255.compile()),
            LazyLock::new(|| Curve::Secp256k1.compile()),
        ];
        &LIBRARIES[self as usize]
    }

    fn compile(self) -> ir::Program {
        let loaded = compile_root(self.module(), std_file);
        loaded.program.expect("the embedded module checks")
    }
}

pub type Name = (String, Span);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupLine {
    pub generator: Option<Name>,
    pub curve: Name,
    pub clauses: Option<(Name, Name)>,
    pub span: Span,
}

pub fn split_item(name: &str) -> Option<(Curve, &str)> {
    Curve::ALL.into_iter().find_map(|curve| {
        let member = name.strip_prefix(curve.module())?.strip_prefix("::")?;
        Some((curve, member))
    })
}

pub fn member(name: &str) -> Option<&str> {
    split_item(name).map(|(_, member)| member)
}

pub fn without_module(text: &str) -> String {
    let text = text.replace(&format!("{}::", super::counter::MODULE), "");
    let modules = Curve::ALL.map(|curve| curve.item(""));
    if modules.iter().all(|module| text.contains(module)) {
        return text;
    }
    (modules.iter()).fold(text, |text, module| text.replace(module, ""))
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

pub fn is_derived_in_root(constant: &str, name: &str) -> bool {
    constant.strip_prefix(DERIVED) == Some(name)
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

pub(super) fn constant(curve: Curve, index: usize, name: &str) -> String {
    if index == 0 {
        curve.item("GENERATOR")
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
                format!(
                    "this declaration names the group `{}`, an earlier one `{}`",
                    curve.name(),
                    first.name()
                ),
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
    Ok(())
}

fn resolve(line: &GroupLine) -> Result<Curve, Diagnostic> {
    let invalid = |message: String, at| Diagnostic::error(codes::GROUP_DECL, message, at);
    let (name, at) = &line.curve;
    let Some(curve) = Curve::named(name) else {
        return Err(invalid(format!("unknown group `{name}`"), *at)
            .with_help("the catalog has: Ristretto255, Secp256k1"));
    };
    let encoding = curve.encoding();
    let Some(((written, encoding_at), (hash, hash_at))) = &line.clauses else {
        if curve == Curve::Ristretto255 {
            return Ok(curve);
        }
        let message = format!("group `{name}` needs an explicit encoding and hash");
        return Err(invalid(message, *at).with_help(format!(
            "write `group G = {name} encoding {encoding} hash {HASH};`"
        )));
    };
    if written != encoding {
        let message = if Curve::ALL.iter().any(|known| known.encoding() == written) {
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

pub(super) fn derived(curve: Curve, index: usize, name: &str, span: Span) -> Expr {
    let library = curve.library();
    let args = vec![
        Value::Int(U256::from_u64(index as u64)),
        Value::Bytes(name.as_bytes().to_vec()),
    ];
    let point = call_function(library, "derive", args, &InterpOptions::default());
    let point = point.unwrap_or_else(|_| panic!("the derivation of a generator is total"));
    let ty = &library
        .function("derive")
        .expect("every group derives generators")
        .ret;
    literal(curve, library, &point, ty, span)
}

fn literal(curve: Curve, library: &ir::Program, value: &Value, ty: &Type, span: Span) -> Expr {
    match (value, ty) {
        (Value::Struct(values), Type::Struct(id)) => {
            let def = &library.structs[*id];
            let fields = def.fields.iter().zip(values).map(|((name, ty), value)| {
                let value = literal(curve, library, value, ty, span);
                (name.clone(), value)
            });
            Expr::StructLit {
                name: if def.name.contains("::") {
                    def.name.clone()
                } else {
                    curve.item(&def.name)
                },
                fields: fields.collect(),
                span,
            }
        }
        (Value::Int(value), _) => Expr::Int {
            value: (*value).into(),
            ty: None,
            span,
        },
        (Value::Bool(value), _) => Expr::Bool {
            value: *value,
            span,
        },
        _ => unreachable!("a point holds its coordinates"),
    }
}
