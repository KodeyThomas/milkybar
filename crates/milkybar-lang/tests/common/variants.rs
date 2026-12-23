mod frontends;

use frontends::compile;
use std::ops::Range;

use milkybar_lang::ir::{Arm, Block, Expr, Place, Program, Stmt, StructDef, Type, Variant};
use milkybar_lang::{bounds, ir};

/// The name of each variant and the fields of its payload.
pub type Variants<'a> = &'a [(&'a str, Range<usize>)];

/// Compiles `source` and turns each structure named in `enums` into an enum with those variants.
///
/// A call `match_201_NAME(subject, a, b, c)` becomes a `match` whose arms are for the variants
/// 2, 0 and 1. An arm binds the payload of its variant under the names the source gives the fields.
pub fn program(source: &str, enums: &[(&str, Variants)]) -> Program {
    let mut program = compile(source).unwrap_or_else(|errors| panic!("{errors:?}"));
    for (name, variants) in enums {
        let def = program.structs.iter_mut().find(|s| s.name == *name);
        def.expect("the structure").variants = (variants.iter())
            .map(|(name, fields)| Variant {
                name: (*name).to_string(),
                fields: fields.clone(),
            })
            .collect();
    }
    let structs = program.structs.clone();
    let functions = (program.funcs.iter_mut()).map(|f| (&f.params[..], &mut f.body));
    let tests = (program.tests.iter_mut()).map(|t| (&[][..], &mut t.body));
    for (params, body) in functions.chain(tests) {
        block(body, &structs);
        bounds::annotate(&program.consts, params, body);
    }
    for def in program.structs.iter_mut().filter(|def| def.is_enum()) {
        def.fields[0].0 = "<variant>".to_string();
        for variant in &def.variants {
            for (at, field) in def.fields[variant.fields.clone()].iter_mut().enumerate() {
                field.0 = format!("{}.{at}", variant.name);
            }
        }
    }
    program
}

fn block(block: &mut Block, structs: &[StructDef]) {
    for stmt in &mut block.stmts {
        statement(stmt, structs);
    }
}

fn statement(stmt: &mut Stmt, structs: &[StructDef]) {
    match stmt {
        Stmt::Let { value: e, .. } | Stmt::Call(e) | Stmt::Assert { cond: e, .. } => {
            expr(e, structs);
        }
        Stmt::Assign {
            place: at, value, ..
        } => {
            place(at, structs);
            expr(value, structs);
        }
        Stmt::Block(body) => block(body, structs),
        Stmt::If {
            cond, then, els, ..
        } => {
            expr(cond, structs);
            block(then, structs);
            if let Some(els) = els {
                statement(els, structs);
            }
        }
        Stmt::For {
            start, end, body, ..
        } => {
            expr(start, structs);
            expr(end, structs);
            block(body, structs);
        }
        Stmt::Return { value, .. } => {
            if let Some(value) = value {
                expr(value, structs);
            }
        }
    }
}

fn place(at: &mut Place, structs: &[StructDef]) {
    match at {
        Place::Local { .. } => {}
        Place::Index { base, index } => {
            place(base, structs);
            expr(index, structs);
        }
        Place::Field { base, .. } => place(base, structs),
    }
}

fn expr(e: &mut Expr, structs: &[StructDef]) {
    match e {
        Expr::Int { .. }
        | Expr::Wide { .. }
        | Expr::Bool { .. }
        | Expr::Bytes { .. }
        | Expr::Unit { .. }
        | Expr::Local { .. }
        | Expr::Const { .. } => {}
        Expr::Unary { operand: a, .. }
        | Expr::Field { base: a, .. }
        | Expr::Len { target: a, .. }
        | Expr::Cast { value: a, .. }
        | Expr::Declassify { value: a, .. }
        | Expr::ArrayRepeat { element: a, .. } => expr(a, structs),
        Expr::Binary { lhs: a, rhs: b, .. }
        | Expr::Index {
            base: a, index: b, ..
        } => {
            expr(a, structs);
            expr(b, structs);
        }
        Expr::Slice { target, lo, hi, .. } => {
            for part in [target, lo, hi] {
                expr(part, structs);
            }
        }
        Expr::Call { args: parts, .. }
        | Expr::Builtin { args: parts, .. }
        | Expr::ArrayLit {
            elements: parts, ..
        } => {
            for part in parts {
                expr(part, structs);
            }
        }
        Expr::StructLit { fields, .. } => {
            for (_, _, value) in fields {
                expr(value, structs);
            }
        }
        Expr::Match { .. } => unreachable!("the source has no `match`"),
    }
    let Expr::Call {
        name,
        args,
        ret,
        span,
    } = e
    else {
        return;
    };
    let Some(order) = (name.strip_prefix("match_")).and_then(|rest| rest.split('_').next()) else {
        return;
    };
    let mut args = std::mem::take(args).into_iter();
    let subject = Box::new(args.next().expect("a subject"));
    let Type::Struct(id) = ir::expr_type(&subject) else {
        panic!("the subject of `{name}` is no enum");
    };
    let def = &structs[id];
    let arms = (order.bytes().zip(args))
        .map(|(digit, value)| {
            let variant = usize::from(digit - b'0');
            Arm {
                variant,
                bindings: def.fields[def.variants[variant].fields.clone()].to_vec(),
                span: value.span(),
                value,
            }
        })
        .collect();
    *e = Expr::Match {
        subject,
        arms,
        ty: ret.clone(),
        span: *span,
    };
}
