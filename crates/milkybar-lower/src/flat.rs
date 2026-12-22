use std::borrow::Cow;

use milkybar_lang::ir::{Block, Builtin, Contract, Expr, FieldFn, FuncDef, Labels, Program, Stmt};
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
        stmts.push(Stmt::Let {
            name: name.clone(),
            mutable: false,
            ty: ty.clone(),
            label: None,
            value: flat.rebuild(name, ty),
            span: func.span,
        });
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

    fn rebuild(&mut self, name: &str, ty: &Type) -> Expr {
        let span = self.span;
        match ty {
            Type::Field(id) => Expr::Builtin {
                builtin: Builtin::Field(*id, FieldFn::Reduce),
                args: vec![self.part(name, self.program.fields[*id].value_type())],
                ty: ty.clone(),
                span,
            },
            Type::Array(elem, len) if !is_entry_type(ty) => Expr::ArrayLit {
                elements: (0..*len).map(|_| self.rebuild(name, elem)).collect(),
                elem_ty: (**elem).clone(),
                len: *len,
                span,
            },
            Type::Struct(id) => {
                let def = &self.program.structs[*id];
                let fields = (def.fields.iter().enumerate())
                    .map(|(at, (field, ty))| (at, field.clone(), self.rebuild(name, ty)))
                    .collect();
                Expr::StructLit {
                    name: def.name.clone(),
                    id: *id,
                    fields,
                    span,
                }
            }
            _ => self.part(name, ty.clone()),
        }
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
    match (ty, value) {
        (Type::Array(elem, _), Value::Array(items)) if !is_entry_type(ty) => {
            for item in items {
                flatten(elem, item, structs, flat);
            }
        }
        (Type::Struct(id), Value::Struct(fields)) => {
            for ((_, ty), field) in structs[*id].fields.iter().zip(fields) {
                flatten(ty, field, structs, flat);
            }
        }
        _ => flat.push(value.clone()),
    }
}
