use std::collections::{BTreeMap, HashMap, HashSet};
use std::ops::Range;
use std::sync::Arc;

use super::group::{self, Curve, HASH, Name};
use super::primitive::PrimitiveLine;
use super::protocol::Protocol;
use super::{Loader, Scope, Site, counter, is_reserved};
use crate::ast;
use crate::contract::each_in_block;
use crate::ir::{
    BinOp, Block, Bound, Builtin, Contract, Expr, FieldDef, FuncDef, Labels, Program, Stmt,
    StructDef, Type, expr_type,
};
use crate::span::{Diagnostic, Span};
use crate::visit::{visit_block, visit_expr, visit_stmt};
use crate::{CONTENT, codes};

pub(super) const NAMES: [&str; 2] = ["hash", "hash_scalar"];

pub(super) const RESERVED: [&str; 3] = [NAMES[0], NAMES[1], counter::BYTES];

pub(super) const WITHOUT_GROUP: &str = "std/groups/none.mb";

const FRAMED_BYTES: &str = "std/mb_wire.mb::mb_item_bytes";
const ENCODED: &str = "$encoded_";
const IDENTITY: &str = "the identity is k = 0 mod N, which every protocol rejects";
pub(super) const FRAME_LEN: usize = 5;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HashLine {
    pub name: Name,
    pub scheme: Name,
    pub span: Span,
}

pub(super) fn check(lines: &[HashLine]) -> Vec<Diagnostic> {
    let schemes = lines.iter().map(|line| &line.scheme);
    let mut errors: Vec<_> = schemes
        .filter(|(scheme, _)| scheme != HASH)
        .map(|(scheme, at)| {
            let message = format!("`{scheme}` is not a scheme for `hash`");
            Diagnostic::error(codes::UNKNOWN_SCHEME, message, *at)
                .with_help(format!("the only scheme is `{HASH}`"))
        })
        .collect();
    if let Some(extra) = lines.get(1) {
        let message = "a protocol has one `hash` line";
        errors.push(Diagnostic::error(codes::ONE_HASH, message, extra.span));
    }
    errors
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Suite {
    curve: Option<Curve>,
    declared: bool,
}

impl Suite {
    pub fn of<S, T, I>(protocol: &Protocol<S, T, I>) -> Self {
        Self {
            curve: Curve::of(&protocol.groups),
            declared: !(protocol.hashes.is_empty() && protocol.primitives.is_empty()),
        }
    }

    pub fn domain(self) -> Option<Curve> {
        let default = (!self.declared).then_some(Curve::Ristretto255);
        self.curve.or(default)
    }

    pub(super) fn function(self, name: &str) -> Arc<str> {
        match self.curve {
            Some(curve) => curve.item(name).into(),
            None if self.declared => format!("{WITHOUT_GROUP}::{name}").into(),
            None => format!("{WITHOUT_GROUP}::default_{name}").into(),
        }
    }
}

pub(super) fn call(name: Arc<str>, args: Vec<Expr>, ret: Type, span: Span) -> Expr {
    Expr::Call {
        name,
        args,
        ret,
        span,
    }
}

pub(super) fn wrapped(value: Expr, ty: &Type, structs: &[StructDef], span: Span) -> Expr {
    let &Type::Struct(id) = ty else {
        unreachable!("only a struct holds bytes")
    };
    Expr::StructLit {
        name: structs[id].name.clone(),
        id,
        fields: vec![(0, CONTENT.to_string(), value)],
        span,
    }
}

/// The bytes of a `Bytes<N>` or a declared type as `bytes`.
pub(super) fn buffer(value: Expr) -> Expr {
    let span = value.span();
    Expr::Builtin {
        builtin: Builtin::Reinterpret,
        args: vec![value],
        ty: Type::Bytes,
        span,
    }
}

pub(super) fn joined(items: impl IntoIterator<Item = Expr>, span: Span) -> Expr {
    let joined = items.into_iter().reduce(|lhs, rhs| Expr::Binary {
        op: BinOp::Add,
        lhs: Box::new(lhs),
        rhs: Box::new(rhs),
        ty: Type::Bytes,
        bound: Bound::UNKNOWN,
        span,
    });
    joined.expect("a hash or a message has an operand")
}

fn curve_of(ty: &Type, fields: &[FieldDef], structs: &[StructDef]) -> Option<Curve> {
    let name = match ty {
        Type::Field(id) => &fields[*id].name,
        Type::Struct(id) => &structs[*id].name,
        _ => return None,
    };
    group::split_item(name).map(|(curve, _)| curve)
}

pub(super) struct Expansion<'a> {
    pub(super) suite: Suite,
    pub(super) primitives: &'a [PrimitiveLine],
    fields: &'a [FieldDef],
    pub(super) structs: &'a [StructDef],
    pub(super) returns: HashMap<String, Type>,
    encoded: BTreeMap<usize, FuncDef>,
    pub(super) made: Vec<FuncDef>,
    incremented: BTreeMap<(usize, usize), Span>,
    longest_hashed: usize,
    pub(super) longest_message: usize,
}

impl Expansion<'_> {
    fn expand(&mut self, e: &mut Expr) {
        if let Expr::Call { name, span, .. } = e
            && **name == *counter::NEXT
        {
            *name = counter::sited(*span);
            self.incremented.insert((span.start, span.end), *span);
            return;
        }
        let Expr::Builtin {
            builtin: builtin @ (Builtin::Hash | Builtin::Primitive(_)),
            args,
            ty,
            span,
        } = e
        else {
            return;
        };
        let curves = args
            .iter()
            .filter_map(|arg| curve_of(&expr_type(arg), self.fields, self.structs));
        if curves
            .into_iter()
            .any(|curve| Some(curve) != self.suite.curve)
        {
            return;
        }
        let (args, ty, span) = (std::mem::take(args), ty.clone(), *span);
        *e = match *builtin {
            Builtin::Primitive(primitive) => self.primitive(primitive, args, ty, span),
            _ => self.digest(args, ty, span),
        };
    }

    fn digest(&mut self, args: Vec<Expr>, ty: Type, span: Span) -> Expr {
        let mut args = args.into_iter();
        let tag = args.next().expect("a hash has a tag");
        let mut len = FRAME_LEN;
        if let Expr::Bytes { value, .. } = &tag {
            len += value.len();
        }
        let items: Vec<_> = args
            .map(|operand| {
                let (item, item_len) = self.item(operand);
                len += item_len;
                item
            })
            .collect();
        let payload = joined(items, span);
        self.longest_hashed = self.longest_hashed.max(len);
        if let Type::Struct(id) = ty {
            let name = self.suite.function("digest");
            let content = self.structs[id].fields[0].1.clone();
            let content = call(name, vec![tag, payload], content, span);
            wrapped(content, &ty, self.structs, span)
        } else {
            let name = self.suite.function("digest_scalar");
            call(name, vec![tag, payload], ty, span)
        }
    }

    /// The item of `operand` (Y3) and its length.
    pub(super) fn item(&mut self, operand: Expr) -> (Expr, usize) {
        let (ty, span) = (expr_type(&operand), operand.span());
        let framed = |name, operand| call(name, vec![operand], Type::Bytes, span);
        if let Some(width) = ty.fixed_bytes(self.structs) {
            let item = framed(FRAMED_BYTES.into(), buffer(operand));
            return (item, FRAME_LEN + *width as usize);
        }
        if matches!(ty, Type::Struct(id) if self.structs[id].name == counter::TYPE) {
            let item = framed(counter::ITEM.into(), operand);
            return (item, FRAME_LEN + 8);
        }
        match (&ty, self.suite.curve) {
            (Type::Struct(_), Some(Curve::Secp256k1)) => {
                let name = self.encoded(ty, span);
                (framed(name, operand), FRAME_LEN + 33)
            }
            (Type::Struct(_), _) => {
                let name = self.suite.function("point_item");
                (framed(name, operand), FRAME_LEN + 32)
            }
            _ => {
                let name = self.suite.function("scalar_item");
                (framed(name, operand), FRAME_LEN + 32)
            }
        }
    }

    fn encoded(&mut self, point: Type, span: Span) -> Arc<str> {
        let name = format!("{ENCODED}{}", span.start);
        let suite = self.suite;
        self.encoded.entry(span.start).or_insert_with(|| {
            let read = Expr::Local {
                name: "p".into(),
                ty: point.clone(),
                span,
            };
            let encodable = call(
                suite.function("encodable"),
                vec![read.clone()],
                Type::Bool,
                span,
            );
            let checked = Stmt::Assert {
                cond: Expr::Declassify {
                    value: Box::new(encodable),
                    reason: IDENTITY.into(),
                    span,
                },
                blame: None,
                span,
            };
            let item = Stmt::Return {
                value: Some(call(
                    suite.function("point_item"),
                    vec![read],
                    Type::Bytes,
                    span,
                )),
                span,
            };
            FuncDef {
                name: name.clone(),
                args_at: None,
                params: vec![("p".into(), point)],
                ret: Type::Bytes,
                labels: Labels::default(),
                contract: Contract::default(),
                body: Block {
                    stmts: vec![checked, item],
                    span,
                },
                span,
            }
        });
        name.into()
    }
}

pub struct Expanded {
    pub program: Program,
    /// The longest input of a hash without the domain, or 0 if nothing is hashed.
    pub longest_hashed: usize,
    /// The longest input of a hash inside a declared primitive.
    pub longest_message: usize,
}

/// Replaces every hash and every operation of a declared primitive with calls to the library.
pub fn expand<S, T>(mut program: Program, protocol: &Protocol<S, T>) -> Expanded {
    let returns = program.funcs.iter();
    let mut expansion = Expansion {
        suite: Suite::of(protocol),
        primitives: &protocol.primitives,
        fields: &program.fields,
        structs: &program.structs,
        returns: (returns.filter(|_| !protocol.primitives.is_empty()))
            .map(|f| (f.name.clone(), f.ret.clone()))
            .collect(),
        encoded: BTreeMap::new(),
        made: Vec::new(),
        incremented: BTreeMap::new(),
        longest_hashed: 0,
        longest_message: 0,
    };
    for function in &mut program.funcs {
        each_in_block(&mut function.body, &mut |e| expansion.expand(e));
    }
    let Expansion {
        encoded,
        made,
        incremented,
        longest_hashed,
        longest_message,
        ..
    } = expansion;
    let increments = incremented.into_values();
    let increments: Vec<_> = increments
        .map(|at| counter::increment(&program, at))
        .collect();
    let made = encoded.into_values().chain(made).chain(increments);
    program.funcs.extend(made);
    Expanded {
        program,
        longest_hashed,
        longest_message,
    }
}

pub fn encodes_operand(name: &str) -> bool {
    name.starts_with(ENCODED)
}

struct Calls(Vec<(Option<Arc<str>>, Span)>);

impl Calls {
    fn among(visit: impl FnOnce(&mut dyn FnMut(&Expr))) -> Self {
        let mut calls = Vec::new();
        visit(&mut |e| match e {
            Expr::Builtin {
                builtin: Builtin::Hash,
                span,
                ..
            } => calls.push((None, *span)),
            Expr::Call { name, span, .. } => calls.push((Some(name.clone()), *span)),
            _ => {}
        });
        Self(calls)
    }

    fn of(block: &Block) -> Self {
        Self::among(|mut note| visit_block(block, &mut note))
    }

    fn reaching<'c>(&'c self, hashing: &'c HashSet<String>) -> impl Iterator<Item = Span> + 'c {
        (self.0.iter())
            .filter(|(name, _)| (name.as_ref()).is_none_or(|name| hashing.contains(&**name)))
            .map(|(_, at)| *at)
    }
}

pub fn hashing_functions(program: &Program) -> HashSet<String> {
    let calls = program.funcs.iter().map(|f| (&f.name, Calls::of(&f.body)));
    let mut calls: Vec<_> = calls.collect();
    let mut hashing = HashSet::new();
    loop {
        let known = hashing.len();
        calls.retain(|(name, calls)| {
            let hashes = calls.reaching(&hashing).next().is_some();
            if hashes {
                hashing.insert((*name).clone());
            }
            !hashes
        });
        if hashing.len() == known {
            return hashing;
        }
    }
}

#[derive(Default)]
struct Reached {
    functions: Vec<Arc<str>>,
    /// What takes a value of another group, with that value and the code for it.
    foreign: Option<(&'static str, &'static str, Span)>,
}

impl Reached {
    fn note(&mut self, e: &Expr, program: &Program, suite: Suite) {
        match e {
            Expr::Call { name, .. } if !self.functions.contains(name) => {
                self.functions.push(name.clone());
            }
            Expr::Builtin {
                builtin: builtin @ (Builtin::Hash | Builtin::Primitive(_)),
                args,
                ..
            } if self.foreign.is_none() => {
                let code = match builtin {
                    Builtin::Hash => codes::HASH_ARGS,
                    _ => codes::PRIMITIVE_OPERAND,
                };
                let foreign = args.iter().find(|arg| {
                    curve_of(&expr_type(arg), &program.fields, &program.structs)
                        .is_some_and(|curve| Some(curve) != suite.curve)
                });
                self.foreign = foreign.map(|arg| (builtin.name(), code, arg.span()));
            }
            _ => {}
        }
    }
}

pub fn refuse_operand_of_another_group<'a>(
    program: &Program,
    suite: Suite,
    computations: impl IntoIterator<Item = &'a Stmt>,
) -> Result<(), Diagnostic> {
    let mut reached = Reached::default();
    for stmt in computations {
        visit_stmt(stmt, &mut |e| reached.note(e, program, suite));
    }
    let mut next = 0;
    while let Some(name) = reached.functions.get(next) {
        if let Some(function) = program.function(name) {
            visit_block(&function.body, &mut |e| reached.note(e, program, suite));
        }
        next += 1;
    }
    reached.foreign.map_or(Ok(()), |(does, code, at)| {
        let message = format!(
            "a protocol cannot {does} a value of a group that its `group` line does not name"
        );
        Err(Diagnostic::error(code, message, at))
    })
}

pub(super) fn refuse_without_suite(program: &Program, properties: Range<usize>) -> Vec<Diagnostic> {
    let hashing = hashing_functions(program);
    let contracts = program.funcs.iter().map(|f| {
        let clauses = f.contract.requires.iter().chain(&f.contract.ensures);
        let calls = Calls::among(|mut note| {
            for clause in clauses {
                visit_expr(&clause.cond, &mut note);
            }
        });
        ("contract", calls)
    });
    let properties = program.funcs[properties].iter();
    let properties = properties.map(|f| ("property", Calls::of(&f.body)));
    let tests = program.tests.iter().map(|t| ("test", Calls::of(&t.body)));
    let mut seen = HashSet::new();
    let mut errors = Vec::new();
    for (what, calls) in contracts.chain(properties).chain(tests) {
        for at in calls.reaching(&hashing).filter(|at| seen.insert(*at)) {
            let message =
                format!("a {what} cannot reach `hash`, which has the suite of a protocol");
            errors.push(
                Diagnostic::error(codes::EFFECT, message, at)
                    .with_help("call it from a role or a `verify` block"),
            );
        }
    }
    errors
}

pub(crate) fn linked(name: &str) -> Option<Option<Curve>> {
    if name == crate::HASH {
        return Some(None);
    }
    let (curve, member) = group::split_item(name)?;
    (member == crate::HASH_SCALAR).then_some(Some(curve))
}

impl<R: FnMut(&str) -> super::ModuleText> Loader<R> {
    pub(super) fn refuse_hash_functions(&mut self, funcs: &[ast::FuncDef]) {
        let reserved = funcs.iter().filter(|f| RESERVED.contains(&&*f.name));
        self.errors.extend(reserved.map(|f| {
            let message = format!("`{}` is reserved in a module with a protocol", f.name);
            Diagnostic::error(codes::BUILTIN_REDEFINED, message, f.span)
        }));
    }

    pub(super) fn declared_hash(
        &mut self,
        protocol: &Protocol<ast::Stmt, ast::Type, ast::Expr>,
        scope: &Scope,
    ) -> Option<Name> {
        let (name, at) = &protocol.hashes.first()?.name;
        self.claim_declared(name, *at, "a hash", false, protocol, scope);
        Some((name.clone(), *at))
    }

    /// Refuses `name` for a declaration of a protocol if it already means something there.
    pub(super) fn claim_declared(
        &mut self,
        name: &str,
        at: Span,
        what: &str,
        is_taken: bool,
        protocol: &Protocol<ast::Stmt, ast::Type, ast::Expr>,
        scope: &Scope,
    ) -> bool {
        let error = if is_reserved(name) {
            let message = format!("`{name}` is a built-in and cannot name {what}");
            Diagnostic::error(codes::BUILTIN_REDEFINED, message, at)
        } else if is_taken
            || scope.declares(name)
            || scope.generator(name).is_some()
            || protocol.declares(name)
        {
            let message = format!("`{name}` is already defined");
            Diagnostic::error(codes::DUPLICATE, message, at)
        } else {
            return true;
        };
        self.errors.push(error);
        false
    }

    pub(super) fn link_hash(
        &mut self,
        name: &mut String,
        args: &[ast::Expr],
        scope: &Scope,
        at: Span,
    ) -> bool {
        let start = name.rfind('.').map_or(0, |dot| dot + 1);
        let (declared, written) = name.split_at(start);
        let tagged = written.strip_prefix('$');
        let function = tagged.unwrap_or(written);
        let Some(&function) = NAMES.iter().find(|known| **known == function) else {
            return false;
        };
        let declared = declared.strip_suffix('.');
        if declared.is_none() && scope.names.functions.contains_key(function) {
            if let (Some(_), Some(tag)) = (tagged, args.first()) {
                let message = "a string value is not supported in the Preview subset";
                (self.errors).push(Diagnostic::error(codes::UNSUPPORTED, message, tag.span()));
            }
            *name = function.to_string();
            return false;
        }
        if let Some(declared) = declared {
            let hash = scope.hash.as_ref().filter(|(known, _)| known == declared);
            let Some((_, line)) = hash.filter(|_| scope.local(declared).is_none()) else {
                *name = format!("{declared}.{function}");
                return false;
            };
            self.uses_name(Site::name(at), scope, Some(Site::name(*line)));
        }
        let is_scalar = function == NAMES[1];
        let curve = scope.curve();
        let error = |code, message, at| Diagnostic::error(code, message, at);
        let refused = match (declared, args.first()) {
            (Some(declared), _) if is_scalar => {
                let message = format!("the hash `{declared}` has no function `{function}`");
                let error = error(codes::UNKNOWN_NAME, message, at);
                Some(error.with_help(format!("call `{function}(..)`")))
            }
            _ if is_scalar && scope.roles.is_empty() => {
                let message = format!("only a protocol can call `{function}`");
                let help = "call it in a role and pass the scalar on, or use `hash`";
                Some(error(codes::EFFECT, message, at).with_help(help))
            }
            _ if is_scalar && curve.is_none() => {
                let message = format!("`{function}` needs a `group` line, which defines `Scalar`");
                let help = "start the protocol with `group G = Ristretto255;`";
                Some(error(codes::NO_GROUP_VALUE, message, at).with_help(help))
            }
            (_, first) if tagged.is_none() => {
                let message =
                    format!("the first argument of `{function}` is its tag, a string literal");
                let at = first.map_or(at, ast::Expr::span);
                let help = format!("write `{function}(\"tag\", ..)`");
                Some(error(codes::HASH_ARGS, message, at).with_help(help))
            }
            _ if args.len() < 2 => {
                let message = format!("`{function}` needs a value to hash after its tag");
                Some(error(codes::HASH_ARGS, message, at))
            }
            _ => None,
        };
        self.errors.extend(refused);
        *name = match curve.filter(|_| is_scalar) {
            Some(curve) => curve.item(crate::HASH_SCALAR),
            None => crate::HASH.to_string(),
        };
        true
    }
}
