use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use super::Checker;
use super::operator::{NOWHERE, block, local, number, returned, when};
use super::traits::CODEC;
use super::variant::MAX_PARTS;
use crate::ast::{BinOp, UnOp};
use crate::codes;
use crate::constant::{NormalForm, Size};
use crate::ir;
use crate::span::{Diagnostic, Span};
use crate::types::{Bits, Type};

const SIZE: &str = "SIZE";
pub(super) const ENCODED: &str = "encoded";
pub(super) const DECODED: &str = "decoded";

const VALUE: &str = "value";
const WIRE: &str = "wire";
const PART: &str = "part";
const OK: &str = "ok";
const V: &str = "v";
const AT: &str = "i";
const BYTE: &str = "k";

type Function<N> = (Vec<(String, Type<N>)>, Type<N>, Vec<ir::Stmt<N>>);

/// The parts of a type that are encoded one after another.
enum Parts<N> {
    Elements(Type<N>, N),
    Fields(Vec<(String, Type<N>)>),
}

/// One part of a value and the first of its bytes.
struct Part<N> {
    ty: Type<N>,
    len: u64,
    start: ir::Expr<N>,
    read: ir::Expr<N>,
    place: ir::Place<N>,
}

fn word<N>() -> Type<N> {
    Type::U(Bits::B64)
}

fn arithmetic<N>(op: BinOp, lhs: ir::Expr<N>, rhs: ir::Expr<N>) -> ir::Expr<N> {
    ir::Expr::Binary {
        op,
        lhs: Box::new(lhs),
        rhs: Box::new(rhs),
        ty: word(),
        bound: ir::Bound::UNKNOWN,
        span: NOWHERE,
    }
}

fn field<N>(base: ir::Expr<N>, at: usize, name: &str, ty: Type<N>) -> ir::Expr<N> {
    ir::Expr::Field {
        base: Box::new(base),
        field: at,
        field_name: name.to_string(),
        ty,
        span: NOWHERE,
    }
}

fn index<N>(base: ir::Expr<N>, index: ir::Expr<N>, ty: Type<N>) -> ir::Expr<N> {
    ir::Expr::Index {
        base: Box::new(base),
        index: Box::new(index),
        ty,
        span: NOWHERE,
    }
}

fn place<N>(name: &str) -> ir::Place<N> {
    ir::Place::Local {
        name: name.to_string(),
    }
}

fn declared<N>(name: &str, mutable: bool, ty: Type<N>, value: ir::Expr<N>) -> ir::Stmt<N> {
    ir::Stmt::Let {
        name: name.to_string(),
        mutable,
        ty,
        label: None,
        value,
        span: NOWHERE,
    }
}

fn assigned<N>(place: ir::Place<N>, value: ir::Expr<N>) -> ir::Stmt<N> {
    ir::Stmt::Assign {
        place,
        value,
        span: NOWHERE,
    }
}

fn each<N>(var: &str, count: u64, stmts: Vec<ir::Stmt<N>>) -> ir::Stmt<N> {
    ir::Stmt::For {
        var: var.to_string(),
        ty: word(),
        start: number(0, word()),
        end: number(count, word()),
        body: block(stmts),
        span: NOWHERE,
    }
}

/// Copies `len` bytes of the array `from` to the array `to`, each from its first byte on.
fn copied<N: Size>(
    (to, to_start): (&str, Option<&ir::Expr<N>>),
    (from, from_start): (&ir::Expr<N>, Option<&ir::Expr<N>>),
    len: u64,
) -> ir::Stmt<N> {
    let at = |start: Option<&ir::Expr<N>>| {
        let byte = local(BYTE, word());
        match start {
            Some(start) => arithmetic(BinOp::Add, start.clone(), byte),
            None => byte,
        }
    };
    let to = ir::Place::Index {
        base: Box::new(place(to)),
        index: at(to_start),
    };
    let byte = index(from.clone(), at(from_start), Type::U(Bits::B8));
    each(BYTE, len, vec![assigned(to, byte)])
}

impl<N: Size> Checker<'_, N> {
    fn parts(&self, ty: &Type<N>) -> Option<Parts<N>> {
        match ty {
            Type::Array(elem, count) => Some(Parts::Elements((**elem).clone(), count.clone())),
            Type::Struct(id) => {
                let def = &self.structs[*id];
                let is_whole = self.is_opaque(*id)
                    || def.is_checked()
                    || def.is_enum()
                    || def.vector().is_some()
                    || def.fixed_bytes().is_some();
                (!is_whole).then(|| Parts::Fields(def.fields.clone()))
            }
            _ => None,
        }
    }

    /// Whether `ty` is made of parts that all have an encoding of one length.
    pub(super) fn has_parts_with_codec(&mut self, ty: &Type<N>, codec: usize) -> bool {
        let mut seen = HashSet::new();
        let mut open = Vec::new();
        let mut parts = self.parts(ty);
        loop {
            match parts {
                Some(Parts::Elements(elem, _)) => open.push(elem),
                Some(Parts::Fields(fields)) => {
                    open.extend(fields.into_iter().rev().map(|(_, ty)| ty));
                }
                None => return false,
            }
            parts = loop {
                let Some(ty) = open.pop() else {
                    return true;
                };
                if matches!(ty, Type::Struct(id) if !seen.insert(id)) {
                    continue;
                }
                if !self.has_own_codec(&ty, codec) {
                    break self.parts(&ty);
                }
                let found = |this: &mut Self| this.implementation(&ty, codec, NOWHERE);
                if self.quietly(found).is_none() {
                    return false;
                }
            };
        }
    }

    /// Whether the encoding of `ty` is not that of its parts, if it has one.
    fn has_own_codec(&mut self, ty: &Type<N>, codec: usize) -> bool {
        matches!(ty, Type::Param(_)) || self.fitting(ty, codec).is_some()
    }

    pub(super) fn encoded_size(
        &mut self,
        ty: &Type<N>,
        codec: usize,
        span: Span,
    ) -> Option<NormalForm> {
        enum Next<N> {
            Type(Type<N>),
            /// The end of the element of an array of this length.
            Elements(N),
            /// The end of the fields of a structure.
            Fields(usize),
        }
        let mut known: HashMap<usize, NormalForm> = HashMap::new();
        let mut sum = NormalForm::default();
        let mut around = Vec::new();
        let mut open = vec![Next::Type(ty.clone())];
        while let Some(next) = open.pop() {
            let size = match next {
                Next::Elements(count) => {
                    let elem = std::mem::replace(&mut sum, around.pop()?);
                    self.within_limits(count.form().multiply(&elem), span)?
                }
                Next::Fields(id) => {
                    let fields = std::mem::replace(&mut sum, around.pop()?);
                    known.insert(id, fields.clone());
                    fields
                }
                Next::Type(Type::Struct(id)) if known.contains_key(&id) => known[&id].clone(),
                Next::Type(ty) if self.has_own_codec(&ty, codec) => {
                    self.associated_constant(&ty, codec, SIZE, span)?
                }
                Next::Type(ty) => {
                    let parts = self.parts(&ty)?;
                    around.push(std::mem::take(&mut sum));
                    match (parts, ty) {
                        (Parts::Fields(fields), Type::Struct(id)) => {
                            open.push(Next::Fields(id));
                            open.extend(fields.into_iter().rev().map(|(_, ty)| Next::Type(ty)));
                        }
                        (Parts::Elements(elem, count), _) => {
                            open.extend([Next::Elements(count), Next::Type(elem)]);
                        }
                        (Parts::Fields(_), _) => unreachable!("only a structure has fields"),
                    }
                    continue;
                }
            };
            sum = self.within_limits(sum.add(size), span)?;
        }
        Some(sum)
    }

    fn size_of(&mut self, ty: &Type<N>, codec: usize, span: Span) -> Option<u64> {
        let size = self.associated_constant(ty, codec, SIZE, span)?.number()?;
        self.size(&size, "encoded length", span)
    }

    fn zeroed(&mut self, ty: &Type<N>, span: Span) -> Option<ir::Expr<N>> {
        let zero = self.zero(ty, NOWHERE, &mut { MAX_PARTS });
        if zero.is_none() {
            let message = format!(
                "`{}` has more than {MAX_PARTS} parts, the most a value can have here",
                self.type_str(ty)
            );
            self.errors
                .push(Diagnostic::error(codes::LIMIT, message, span));
        }
        zero
    }

    /// The statements that handle each part of `ty`, whose value is `whole` or goes there.
    fn for_each_part(
        &mut self,
        (ty, whole): (&Type<N>, &str),
        codec: usize,
        span: Span,
        mut handle: impl FnMut(&mut Self, Part<N>) -> Option<Vec<ir::Stmt<N>>>,
    ) -> Option<Vec<ir::Stmt<N>>> {
        let value = local(whole, ty.clone());
        match self.parts(ty)? {
            Parts::Elements(elem, count) => {
                let len = self.size_of(&elem, codec, span)?;
                let at = local(AT, word());
                let part = Part {
                    len,
                    start: arithmetic(BinOp::Mul, at.clone(), number(len, word())),
                    read: index(value, at.clone(), elem.clone()),
                    place: ir::Place::Index {
                        base: Box::new(place(whole)),
                        index: at,
                    },
                    ty: elem,
                };
                let stmts = handle(self, part)?;
                Some(vec![each(AT, count.known()?, stmts)])
            }
            Parts::Fields(fields) => {
                let mut stmts = Vec::with_capacity(fields.len());
                let mut start = 0;
                for (at, (name, ty)) in fields.into_iter().enumerate() {
                    let len = self.size_of(&ty, codec, span)?;
                    let part = Part {
                        len,
                        start: number(start, word()),
                        read: field(value.clone(), at, &name, ty.clone()),
                        place: ir::Place::Field {
                            base: Box::new(place(whole)),
                            field: at,
                            field_name: name,
                        },
                        ty,
                    };
                    stmts.push(ir::Stmt::Block(block(handle(self, part)?)));
                    start += len;
                }
                Some(stmts)
            }
        }
    }

    fn option_value(
        &mut self,
        ty: &Type<N>,
        value: Option<ir::Expr<N>>,
        span: Span,
    ) -> Option<ir::Expr<N>> {
        let Type::Struct(id) = self.option_of(ty.clone(), span)? else {
            return None;
        };
        let name = if value.is_some() { "Some" } else { "None" };
        let variant = self.structs[id]
            .variants
            .iter()
            .position(|v| v.name == name)?;
        self.variant_value(id, variant, value.into_iter().collect(), NOWHERE)
    }

    /// Calls `callee` on a part, returns `None` if it fails and gives the value otherwise.
    fn checked_part(
        &mut self,
        (codec, callee): (usize, &str),
        ty: &Type<N>,
        args: Vec<ir::Expr<N>>,
        failure: ir::Expr<N>,
        (span, edges): (Span, &mut Vec<Arc<str>>),
    ) -> Option<(Vec<ir::Stmt<N>>, ir::Expr<N>)> {
        let mut call = self.supplied_call((codec, callee), ty.clone(), args, span, edges)?;
        if let ir::Expr::Call { span, .. } = &mut call {
            *span = NOWHERE;
        }
        let result = ir::expr_type(&call);
        let Type::Struct(id) = result else {
            return None;
        };
        let held = self.structs[id].fields[1].1.clone();
        let part = local(PART, result.clone());
        let fails = ir::Expr::Unary {
            op: UnOp::Not,
            operand: Box::new(field(part.clone(), 0, OK, Type::Bool)),
            ty: Type::Bool,
            span: NOWHERE,
        };
        let stmts = vec![
            declared(PART, false, result, call),
            when(fails, vec![returned(failure)]),
        ];
        Some((stmts, field(part, 1, V, held)))
    }

    pub(super) fn encoded_parts(
        &mut self,
        ty: &Type<N>,
        codec: usize,
        span: Span,
        edges: &mut Vec<Arc<str>>,
    ) -> Option<Function<N>> {
        let wire = Type::bytes(self.size_of(ty, codec, span)?);
        let zeros = self.zeroed(&wire, span)?;
        let none = self.option_value(&wire, None, span)?;
        let ret = ir::expr_type(&none);
        let mut body = vec![declared(WIRE, true, wire.clone(), zeros)];
        body.extend(self.for_each_part((ty, VALUE), codec, span, |this, part| {
            let args = vec![part.read];
            let callee = (codec, ENCODED);
            let (mut stmts, bytes) =
                this.checked_part(callee, &part.ty, args, none.clone(), (span, edges))?;
            stmts.push(copied((WIRE, Some(&part.start)), (&bytes, None), part.len));
            Some(stmts)
        })?);
        let whole = local(WIRE, wire.clone());
        body.push(returned(self.option_value(&wire, Some(whole), span)?));
        Some((vec![(VALUE.to_string(), ty.clone())], ret, body))
    }

    pub(super) fn decoded_parts(
        &mut self,
        ty: &Type<N>,
        codec: usize,
        span: Span,
        edges: &mut Vec<Arc<str>>,
    ) -> Option<Function<N>> {
        const RAW: &str = "raw";
        let wire = Type::bytes(self.size_of(ty, codec, span)?);
        let zero = self.zeroed(ty, span)?;
        let none = self.option_value(ty, None, span)?;
        let ret = ir::expr_type(&none);
        let bytes = local(WIRE, wire.clone());
        let mut body = vec![declared(VALUE, true, ty.clone(), zero)];
        body.extend(self.for_each_part((ty, VALUE), codec, span, |this, part| {
            let raw = Type::bytes(part.len);
            let zeros = this.zeroed(&raw, span)?;
            let args = vec![local(RAW, raw.clone()), this.zeroed(&part.ty, span)?];
            let callee = (codec, DECODED);
            let (checked, value) =
                this.checked_part(callee, &part.ty, args, none.clone(), (span, edges))?;
            let mut stmts = vec![
                declared(RAW, true, raw, zeros),
                copied((RAW, None), (&bytes, Some(&part.start)), part.len),
            ];
            stmts.extend(checked);
            stmts.push(assigned(part.place, value));
            Some(stmts)
        })?);
        let whole = local(VALUE, ty.clone());
        body.push(returned(self.option_value(ty, Some(whole), span)?));
        Some((vec![(WIRE.to_string(), wire)], ret, body))
    }

    /// Refuses a message that holds an opaque type whose module gives no encoding.
    pub(super) fn check_encodings(&mut self, ty: &Type<N>, span: Span) {
        let codec = self.interface(CODEC);
        let mut seen = HashSet::new();
        let mut open = vec![ty.clone()];
        while let Some(ty) = open.pop() {
            match &ty {
                Type::Array(elem, _) => open.push((**elem).clone()),
                Type::Struct(id) if !seen.insert(*id) => {}
                Type::Struct(id) if self.is_opaque(*id) => {
                    let errors = self.errors.len();
                    let size = codec.and_then(|codec| {
                        self.quietly(|this| this.implementation(&ty, codec, span))?;
                        self.size_of(&ty, codec, span)
                    });
                    if let Some(size) = size {
                        self.encodings.insert(*id, size);
                    } else if self.errors.len() == errors {
                        self.no_encoding(&ty, span);
                    }
                }
                Type::Struct(id) => {
                    let fields = self.structs[*id].fields.iter();
                    open.extend(fields.map(|(_, ty)| ty.clone()));
                }
                _ => {}
            }
        }
    }

    fn no_encoding(&mut self, ty: &Type<N>, span: Span) {
        let shown = self.type_str(ty);
        let message = format!("the opaque `{shown}` has no encoding, so no message can hold it");
        let error = Diagnostic::error(codes::MISSING_IMPL, message, span);
        self.errors.push(error.with_help(format!(
            "implement `{CODEC}` of `std/algebra.mb` in the module of `{shown}`"
        )));
    }
}
