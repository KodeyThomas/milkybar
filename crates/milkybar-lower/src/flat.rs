use std::borrow::Cow;

use milkybar_lang::MAX_DEPTH;
use milkybar_lang::ir::{Block, Builtin, Contract, Expr, FieldFn, FuncDef, Labels, Program, Stmt};
use milkybar_lang::nested::{Nested, fold};
use milkybar_lang::span::Span;
use milkybar_lang::types::{StructDef, Type};
use milkybar_lang::value::Value;

use crate::abi::is_entry_scalar;
use crate::layout::fixed_byte_array_len;

type Params = [(String, Type)];

fn is_entry_type(ty: &Type) -> bool {
    is_entry_scalar(ty) || matches!(ty, Type::Wide(_)) || fixed_byte_array_len(ty).is_some()
}

fn is_flat(params: &Params) -> bool {
    params.iter().all(|(_, ty)| is_entry_type(ty))
}

/// `func` with each field element, structure and array among its parameters that `is_taken`
/// accepts taken apart into parameters that an entry can have, or none if there is nothing to
/// take apart.
pub fn flat_entry(
    func: &FuncDef,
    program: &Program,
    is_taken: impl Fn(&(String, Type)) -> bool,
) -> Option<FuncDef> {
    let is_kept = |param: &(String, Type)| is_entry_type(&param.1) || !is_taken(param);
    if func.params.iter().all(is_kept) {
        return None;
    }
    let mut flat = Flat {
        program,
        span: func.span,
        params: Vec::with_capacity(func.params.len()),
    };
    let mut stmts = Vec::new();
    for param @ (name, ty) in &func.params {
        if is_kept(param) {
            flat.params.push((name.clone(), ty.clone()));
            continue;
        }
        let value = flat.rebuild(name, ty, &mut stmts);
        stmts.push(bound(name.clone(), ty, value, func.span));
    }
    stmts.push(Stmt::Block(func.body.clone()));
    Some(FuncDef {
        name: func.name.clone(),
        args_at: func.args_at,
        params: flat.params,
        ret: func.ret.clone(),
        labels: Labels::default(),
        contract: Contract::default(),
        body: Block {
            stmts,
            span: func.body.span,
        },
        span: func.span,
    })
}

fn bound(name: String, ty: &Type, value: Expr, span: Span) -> Stmt {
    Stmt::Let {
        name,
        mutable: false,
        ty: ty.clone(),
        label: None,
        value,
        span,
    }
}

struct Flat<'a> {
    program: &'a Program,
    span: Span,
    params: Vec<(String, Type)>,
}

impl Flat<'_> {
    fn part(&mut self, name: &str, ty: Type) -> Expr {
        let name = format!("{name}.{}", self.params.len());
        self.params.push((name.clone(), ty.clone()));
        Expr::Local {
            name,
            ty,
            span: self.span,
        }
    }

    /// Expressions are visited with a call for each level, which a type can have too many of. A value
    /// with as many as a source can write is bound in `stmts`.
    fn rebuild(&mut self, name: &str, ty: &Type, stmts: &mut Vec<Stmt>) -> Expr {
        let (program, span) = (self.program, self.span);
        let (value, _) = fold(
            ty,
            |ty| match ty {
                Type::Field(id) => {
                    let value = Expr::Builtin {
                        builtin: Builtin::Field(*id, FieldFn::Reduce),
                        args: vec![self.part(name, program.fields[*id].value_type())],
                        ty: ty.clone(),
                        span,
                    };
                    Nested::Leaf((value, 2))
                }
                Type::Array(elem, len) if !is_entry_type(ty) => {
                    Nested::Node(ty, (0..*len).map(|_| &**elem).collect())
                }
                Type::Struct(id) => {
                    let fields = program.structs[*id].fields.iter();
                    Nested::Node(ty, fields.map(|(_, ty)| ty).collect())
                }
                _ => Nested::Leaf((self.part(name, ty.clone()), 1)),
            },
            |ty, parts| {
                let levels = 1 + parts.iter().map(|(_, levels)| *levels).max().unwrap_or(0);
                let parts = parts.into_iter().map(|(part, _)| part);
                let value = match ty {
                    Type::Struct(id) => {
                        let def = &program.structs[*id];
                        let fields = def.fields.iter().zip(parts).enumerate();
                        Expr::StructLit {
                            name: def.name.clone(),
                            id: *id,
                            fields: fields
                                .map(|(at, ((field, _), part))| (at, field.clone(), part))
                                .collect(),
                            span,
                        }
                    }
                    Type::Array(elem, len) => Expr::ArrayLit {
                        elements: parts.collect(),
                        elem_ty: (**elem).clone(),
                        len: *len,
                        span,
                    },
                    _ => unreachable!("only a structure and an array have parts"),
                };
                if levels < MAX_DEPTH {
                    return (value, levels);
                }
                let name = format!("{name}.part{}", stmts.len());
                stmts.push(bound(name.clone(), ty, value, span));
                let ty = ty.clone();
                (Expr::Local { name, ty, span }, 1)
            },
        );
        value
    }
}

/// The arguments of `flat_entry(func, ..)` that stand for `args`, the arguments of `func`, if it
/// takes every parameter.
pub fn flat_args<'a>(
    params: &Params,
    structs: &[StructDef],
    args: &'a [Value],
) -> Cow<'a, [Value]> {
    if is_flat(params) {
        return Cow::Borrowed(args);
    }
    let mut flat = Vec::with_capacity(args.len());
    for ((_, ty), value) in params.iter().zip(args) {
        flatten(ty, value, structs, &mut flat);
    }
    Cow::Owned(flat)
}

fn flatten(ty: &Type, value: &Value, structs: &[StructDef], flat: &mut Vec<Value>) {
    let mut open = vec![(ty, value)];
    while let Some((ty, value)) = open.pop() {
        match (ty, value) {
            (Type::Array(elem, _), Value::Array(items)) if !is_entry_type(ty) => {
                open.extend(items.iter().rev().map(|item| (&**elem, item)));
            }
            (Type::Struct(id), Value::Struct(fields)) => {
                let parts = structs[*id].fields.iter().zip(fields.iter()).rev();
                open.extend(parts.map(|((_, ty), field)| (ty, field)));
            }
            _ => flat.push(value.clone()),
        }
    }
}
