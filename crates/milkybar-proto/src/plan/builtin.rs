use milkybar_lang::field::byte_len;
use milkybar_lang::ir::{self, Builtin, Expr, expr_type};
use milkybar_lang::{Bits, TARGET_ISA, Type};

fn returns(program: &ir::Program, ty: &Type, output: &Type, fallible: bool) -> bool {
    match ty {
        Type::Struct(id) if fallible => (program.structs.get(*id)).is_some_and(|def| {
            def.is_checked() && def.fields.last().is_some_and(|(_, v)| v == output)
        }),
        _ => !fallible && ty == output,
    }
}

pub(super) fn is_typed(program: &ir::Program, builtin: Builtin, args: &[Expr], ty: &Type) -> bool {
    let types: Vec<_> = args.iter().map(expr_type).collect();
    match (builtin, types.as_slice()) {
        (Builtin::Select, [Type::Bool, a, b]) => {
            a == b && a == ty && matches!(a, Type::U(_) | Type::Bool | Type::Field(_))
        }
        (Builtin::Int(function), [a, b]) => {
            a == b && a.is_unsigned() && returns(program, ty, a, !function.saturating)
        }
        (Builtin::Field(id, function), types) => (program.fields.get(id)).is_some_and(|field| {
            let len = byte_len(field.modulus);
            let output = function.output(id, len);
            returns(program, ty, &output, function.is_fallible())
                && types == function.params(id, len)
        }),
        _ => false,
    }
}

pub(super) fn is_target_isa(name: &str, args: &[Expr], ret: &Type) -> bool {
    name == TARGET_ISA && args.is_empty() && *ret == Type::U(Bits::B16)
}
