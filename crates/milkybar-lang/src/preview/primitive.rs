mod expand;

pub use expand::failing_operation;

use super::group::Name;
use super::protocol::Protocol;
use super::{Loader, Scope, unsupported};
use crate::ast::{self, Length};
use crate::span::{Diagnostic, Span};
use crate::types::{Bits, StructDef};
use crate::{CONTENT, TEXT, codes};

/// What an `aead` adds to the bytes of a value: the sort byte and the tag.
pub const SEALED_WITH: u64 = 17;

const WIRE: &str = "std/mb_wire.mb";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrimitiveKind {
    Mac,
    Kdf,
    Aead,
    Sig,
    Kem,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Operation {
    Mac,
    Extract,
    Expand,
    Enc,
    Dec,
    Pk,
    Sign,
    Verify,
    Encaps,
    Key,
    Decaps,
}

impl PrimitiveKind {
    const ALL: [Self; 5] = [Self::Mac, Self::Kdf, Self::Aead, Self::Sig, Self::Kem];

    pub fn from_keyword(word: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|kind| kind.keyword() == word)
    }

    pub fn keyword(self) -> &'static str {
        match self {
            Self::Mac => "mac",
            Self::Kdf => "kdf",
            Self::Aead => "aead",
            Self::Sig => "sig",
            Self::Kem => "kem",
        }
    }

    pub fn schemes(self) -> &'static [&'static str] {
        match self {
            Self::Mac => &["hmac_sha256"],
            Self::Kdf => &["hkdf_sha256"],
            Self::Aead => &["chacha20_poly1305"],
            Self::Sig => &["ed25519", "bip340", "ecdsa_secp256k1"],
            Self::Kem => &[
                "dhkem_x25519_hkdf_sha256",
                "ml_kem_512",
                "ml_kem_768",
                "ml_kem_1024",
            ],
        }
    }

    /// The library module that implements `scheme`, or none if the VM cannot run it.
    pub fn module(self, scheme: &str) -> Option<String> {
        match (self, scheme) {
            (_, "ecdsa_secp256k1" | "ml_kem_512" | "ml_kem_768" | "ml_kem_1024") => None,
            (Self::Sig, _) => Some(format!("std/mbs_{scheme}.mb")),
            _ => Some(format!("std/{scheme}.mb")),
        }
    }

    /// The types of one width, with that width in bytes. The first one identifies a declaration.
    pub(crate) fn types(self) -> &'static [(&'static str, u64)] {
        match self {
            Self::Mac => &[("Key", 32), ("Tag", 32)],
            Self::Kdf => &[("Prk", 32)],
            Self::Aead => &[("Key", 32), ("Nonce", 12)],
            Self::Sig => &[("Sk", 32), ("Pk", 32), ("Sig", 64)],
            Self::Kem => &[
                ("Sk", 32),
                ("Pk", 32),
                ("Coins", 32),
                ("Ct", 32),
                ("Key", 32),
            ],
        }
    }

    /// The width of an `E.Ct` is that of its plaintext, so `types` does not list it.
    pub fn has_type(self, name: &str) -> bool {
        self.types().iter().any(|(known, _)| *known == name) || (self == Self::Aead && name == "Ct")
    }

    fn operations(self) -> &'static [Operation] {
        use Operation::{Dec, Decaps, Enc, Encaps, Expand, Extract, Key, Mac, Pk, Sign, Verify};
        match self {
            Self::Mac => &[Mac],
            Self::Kdf => &[Extract, Expand],
            Self::Aead => &[Enc, Dec],
            Self::Sig => &[Pk, Sign, Verify],
            Self::Kem => &[Pk, Encaps, Key, Decaps],
        }
    }

    fn operation(self, name: &str) -> Option<Operation> {
        let mut operations = self.operations().iter();
        operations.find(|op| op.name() == name).copied()
    }
}

impl Operation {
    pub fn name(self) -> &'static str {
        match self {
            Self::Mac => "mac",
            Self::Extract => "extract",
            Self::Expand => "expand",
            Self::Enc => "enc",
            Self::Dec => "dec",
            Self::Pk => "pk",
            Self::Sign => "sign",
            Self::Verify => "verify",
            Self::Encaps => "encaps",
            Self::Key => "key",
            Self::Decaps => "decaps",
        }
    }

    /// Whether the result is public whatever the operands are.
    pub fn is_public(self) -> bool {
        matches!(self, Self::Pk | Self::Encaps | Self::Verify)
    }

    /// Whether the library labels the result `secret` whatever the operands are.
    pub fn has_labelled_result(self) -> bool {
        !self.is_public() && self != Self::Sign
    }

    /// Whether a call is the complete initializer of a binding.
    fn is_initializer(self) -> bool {
        matches!(self, Self::Expand | Self::Dec | Self::Key | Self::Decaps)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrimitiveLine {
    pub kind: PrimitiveKind,
    pub name: Name,
    pub scheme: Name,
    pub span: Span,
}

impl PrimitiveLine {
    pub fn module(&self) -> Option<String> {
        self.kind.module(&self.scheme.0)
    }

    pub fn unavailable(&self) -> Option<Diagnostic> {
        if self.module().is_some() {
            return None;
        }
        let (scheme, at) = &self.scheme;
        let message = format!("`{scheme}` has no implementation for the VM");
        Some(
            Diagnostic::error(codes::NOT_COMPILABLE, message, *at)
                .with_help("`check` covers this protocol, which cannot be built or run"),
        )
    }
}

/// An operation of a declared primitive in the typed program.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Primitive {
    pub kind: PrimitiveKind,
    pub operation: Operation,
    /// The first type of the declaration.
    pub declaration: usize,
}

impl Primitive {
    /// The declaration in the typed program.
    pub fn declared<N>(self, structs: &[StructDef<N>]) -> &str {
        let declared = structs[self.declaration].declared();
        declared.expect("a declaration has types").0
    }

    pub fn written_name<N>(self, structs: &[StructDef<N>]) -> String {
        format!("{}.{}", self.declared(structs), self.operation.name())
    }

    /// The name that the checker resolves to this operation.
    pub fn linked_name<N>(self, structs: &[StructDef<N>]) -> String {
        let Self {
            kind, operation, ..
        } = self;
        linked_name(kind, self.declared(structs), operation)
    }
}

fn linked_name(kind: PrimitiveKind, declaration: &str, operation: Operation) -> String {
    format!("${}:{declaration}.{}", kind.keyword(), operation.name())
}

pub(crate) struct Linked<'n> {
    pub kind: PrimitiveKind,
    pub declaration: &'n str,
    pub operation: Operation,
}

impl Linked<'_> {
    pub fn item(&self, ty: &str) -> String {
        format!("{}.{ty}", self.declaration)
    }
}

pub(crate) fn linked(name: &str) -> Option<Linked<'_>> {
    let (kind, call) = name.strip_prefix('$')?.split_once(':')?;
    let kind = PrimitiveKind::from_keyword(kind)?;
    let (declaration, operation) = call.rsplit_once('.')?;
    Some(Linked {
        kind,
        declaration,
        operation: kind.operation(operation)?,
    })
}

/// The string literal that the parser read as `e`, an operand of a declared primitive.
pub(crate) fn text(e: &ast::Expr) -> Option<&[u8]> {
    match e {
        ast::Expr::Call { name, args, .. } if name == TEXT => match &args[..] {
            [ast::Expr::Bytes { value, .. }] => Some(value),
            _ => None,
        },
        _ => None,
    }
}

pub fn text_operand(value: Vec<u8>, span: Span) -> ast::Expr {
    ast::Expr::Call {
        name: TEXT.to_string(),
        type_args: Vec::new(),
        args: vec![ast::Expr::Bytes { value, span }],
        span,
    }
}

fn check(lines: &[PrimitiveLine]) -> Vec<Diagnostic> {
    let refused = lines.iter().filter_map(|line| {
        let (kind, (scheme, at)) = (line.kind, &line.scheme);
        if kind.schemes().contains(&scheme.as_str()) {
            return None;
        }
        let message = format!("`{scheme}` is not a scheme for `{}`", kind.keyword());
        let known = kind.schemes().join("`, `");
        let error = Diagnostic::error(codes::UNKNOWN_SCHEME, message, *at);
        Some(error.with_help(format!("a scheme for it is `{known}`")))
    });
    refused.collect()
}

impl<R: FnMut(&str) -> super::ModuleText> Loader<R> {
    /// Checks the lines and loads the library modules that their operations call.
    pub(super) fn load_primitives(&mut self, lines: &[PrimitiveLine]) {
        let refused = check(lines);
        let is_known = refused.is_empty();
        self.errors.extend(refused);
        for line in lines.iter().filter(|_| is_known) {
            let Some(module) = line.module() else {
                continue;
            };
            self.load(module, line.span);
            match line.kind {
                PrimitiveKind::Kem => {}
                PrimitiveKind::Aead => {
                    self.load(expand::SEALED.to_string(), line.span);
                }
                _ => {
                    self.load(WIRE.to_string(), line.span);
                }
            }
        }
    }

    /// Declares the types of the primitives, whose names it returns.
    pub(super) fn declared_primitives(
        &mut self,
        protocol: &Protocol<ast::Stmt, ast::Type, ast::Expr>,
        scope: &Scope,
    ) -> Vec<(Name, PrimitiveKind)> {
        let mut declared: Vec<(Name, PrimitiveKind)> = Vec::new();
        let is_helper = |name: &str| {
            let mut functions = scope.names.functions.keys();
            functions.any(|f| f.rsplit_once('.').is_some_and(|(_, helper)| helper == name))
        };
        for line in &protocol.primitives {
            let (name, at) = &line.name;
            let is_taken = declared.iter().any(|((other, _), _)| other == name)
                || scope.hash.as_ref().is_some_and(|(hash, _)| hash == name)
                || is_helper(name);
            if !self.claim_declared(name, *at, "a primitive", is_taken, protocol, scope) {
                continue;
            }
            for (ty, width) in line.kind.types() {
                let bytes =
                    ast::Type::Array(Box::new(ast::Type::U(Bits::B8)), Length::from(*width));
                self.program.structs.push(ast::StructDef {
                    public: false,
                    opaque: false,
                    distinct: false,
                    variants: Vec::new(),
                    name: self.ir_name(scope.path, &format!("{name}.{ty}")),
                    generics: ast::Generics::default(),
                    fields: vec![(CONTENT.to_string(), bytes, *at)],
                    span: *at,
                });
            }
            declared.push((line.name.clone(), line.kind));
        }
        declared
    }

    /// Links `name` as a type of a declared primitive, if it is written as one.
    pub(super) fn link_declared_type(
        &mut self,
        name: &mut String,
        at: Span,
        written: Option<Span>,
        scope: &Scope,
    ) -> bool {
        let Some((declared, ty)) = name.split_once('.') else {
            return false;
        };
        if let Some(written) = written {
            self.uses_primitive(declared, written, scope);
        }
        let refused = match scope.primitive(declared) {
            None if scope.names.types.contains_key(name) => return false,
            None => format!("unknown type `{name}`"),
            Some(kind) if kind.has_type(ty) => {
                *name = self.ir_name(scope.path, name);
                return true;
            }
            Some(kind) => {
                let kind = kind.keyword();
                format!("`{declared}` is a `{kind}` declaration, which has no type `{ty}`")
            }
        };
        let error = Diagnostic::error(codes::PRIMITIVE_TYPE, refused, at);
        self.errors.push(error);
        true
    }

    /// Links `name` as an operation of a declared primitive, if it is written as one.
    pub(super) fn link_primitive(
        &mut self,
        name: &mut String,
        args: &[ast::Expr],
        scope: &Scope,
        at: Span,
    ) -> bool {
        let call = name.split_once('.');
        let Some((declared, written, kind)) = call
            .and_then(|(declared, written)| Some((declared, written, scope.primitive(declared)?)))
        else {
            let text = args.iter().find(|arg| text(arg).is_some());
            self.unsupported
                .extend(text.map(|text| unsupported("a string value", text.span())));
            return false;
        };
        self.uses_primitive(declared, at, scope);
        let Some(operation) = kind.operation(written) else {
            let keyword = kind.keyword();
            let message = format!(
                "`{declared}` is a `{keyword}` declaration, which has no operation `{written}`"
            );
            let known = kind.operations().iter().map(|op| op.name());
            let known = known.collect::<Vec<_>>().join("`, `");
            let error = Diagnostic::error(codes::PRIMITIVE_CALL, message, at);
            self.errors
                .push(error.with_help(format!("its operations are `{known}`")));
            return true;
        };
        if scope.global {
            let what = format!("`{name}` in a check over all roles");
            self.unsupported.push(unsupported(&what, at));
        } else if operation.is_initializer() && scope.initializer != Some(at) {
            let message = format!("`{name}` must be the complete initializer of a binding");
            let error = Diagnostic::error(codes::PRIMITIVE_PLACEMENT, message, at);
            (self.errors).push(error.with_help("bind its result first, then compute with it"));
        }
        let declaration = self.ir_name(scope.path, declared);
        *name = linked_name(kind, &declaration, operation);
        true
    }
}
