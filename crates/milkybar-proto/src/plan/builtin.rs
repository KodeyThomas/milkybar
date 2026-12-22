use milkybar_lang::ir::{self, Builtin, Expr, FieldFn, expr_type};
use milkybar_lang::{Bits, TARGET_ISA, Type};

fn returns(program: &ir::Program, ty: &Type, output: &Type, fallible: bool) -> bool {
    match ty {
        Type::Struct(id) if fallible => (program.structs.get(*id)).is_some_and(|def| {
            def.is_checked() && def.fields.last().is_some_and(|(_, v)| v == output)
        }),
        _ => !fallible && ty == output,
    }
}

fn is_option(program: &ir::Program, ty: &Type, some: &Type) -> bool {
    let Type::Struct(id) = ty else { return false };
    (program.structs.get(*id)).is_some_and(|def| {
        def.variants
            .iter()
            .map(|v| v.name.as_str())
            .eq(["None", "Some"])
            && def.fields.len() == 2
            && def.fields[1].1 == *some
    })
}

pub(super) fn is_typed(program: &ir::Program, builtin: Builtin, args: &[Expr], ty: &Type) -> bool {
    let types: Vec<_> = args.iter().map(expr_type).collect();
    match (builtin, types.as_slice()) {
        (Builtin::Select, [Type::Bool, a, b]) => {
            a == b && a == ty && (a.is_unsigned() || matches!(a, Type::Bool | Type::Field(_)))
        }
        (Builtin::Int(function), [a, b]) => {
            a == b && a.is_unsigned() && returns(program, ty, a, !function.saturating)
        }
        (Builtin::Join, [a, b]) => {
            let width = |ty: &Type| ty.fixed_bytes(&program.structs).copied();
            (width(a).zip(width(b))).is_some_and(|(a, b)| width(ty) == Some(a + b))
        }
        (Builtin::Slice, [target, _, _]) => {
            let width = |ty: &Type| ty.fixed_bytes(&program.structs).copied();
            let [_, Expr::Int { value: lo, .. }, Expr::Int { value: hi, .. }] = args else {
                return false;
            };
            let (Some(lo), Some(hi)) = (lo.to_u64(), hi.to_u64()) else {
                return false;
            };
            width(target).is_some_and(|n| lo < hi && hi <= n) && width(ty) == Some(hi - lo)
        }
        (Builtin::Field(id, function), types) => (program.fields.get(id)).is_some_and(|field| {
            let output = function.output(id, field);
            let params = function.params(id, field);
            let is_param = |(ty, param): (&Type, &Type)| {
                ty == param || function.takes_any_width() && param.is_int() && ty.is_unsigned()
            };
            let returns = if function == FieldFn::New {
                is_option(program, ty, &output)
            } else {
                returns(program, ty, &output, function.is_fallible())
            };
            returns
                && !(function.needs_word() && field.is_wide())
                && types.len() == params.len()
                && types.iter().zip(&params).all(is_param)
        }),
        _ => false,
    }
}

pub(super) fn is_target_isa(name: &str, args: &[Expr], ret: &Type) -> bool {
    name == TARGET_ISA && args.is_empty() && *ret == Type::U(Bits::B16)
}
