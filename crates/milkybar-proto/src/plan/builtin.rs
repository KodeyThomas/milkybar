use milkybar_lang::ir::{self, Builtin, Expr, FieldFn, expr_type};
use milkybar_lang::preview::{Operation, Primitive, SEALED_WITH, counter, group};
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

/// Whether Y3 encodes a value of type `ty`.
fn is_encoded(program: &ir::Program, ty: &Type) -> bool {
    match ty {
        Type::Field(id) => (program.fields.get(*id))
            .is_some_and(|field| group::member(&field.name) == Some("Scalar")),
        Type::Struct(id) => (program.structs.get(*id)).is_some_and(|def| {
            def.fixed_bytes().is_some() || group::member(&def.name) == Some("Point")
        }),
        _ => false,
    }
}

fn is_hash(program: &ir::Program, args: &[Expr], ty: &Type) -> bool {
    let is_counter = |ty: &Type| {
        matches!(ty, Type::Struct(id) if (program.structs.get(*id))
            .is_some_and(|def| def.name == counter::TYPE))
    };
    let is_hashed = |operand: &Expr| {
        let ty = expr_type(operand);
        is_encoded(program, &ty) || is_counter(&ty)
    };
    let [Expr::Bytes { value: tag, .. }, operands @ ..] = args else {
        return false;
    };
    let is_digest = match ty {
        Type::Struct(id) => (program.structs.get(*id))
            .is_some_and(|def| def.fixed_bytes() == Some(&32) && def.declared().is_none()),
        _ => is_encoded(program, ty),
    };
    !tag.is_empty() && !operands.is_empty() && operands.iter().all(is_hashed) && is_digest
}

fn is_operation(program: &ir::Program, primitive: Primitive, args: &[Expr], ty: &Type) -> bool {
    let declared = |ty: &Type| match ty {
        Type::Struct(id) => program.structs.get(*id)?.declared(),
        _ => None,
    };
    let Some((name, _)) = declared(&Type::Struct(primitive.declaration)) else {
        return false;
    };
    let is = |ty: &Type, item| declared(ty) == Some((name, item));
    let operand = |e: &Expr, item| is(&expr_type(e), item);
    let are_items = |items: &[Expr]| {
        let is_item =
            |e: &Expr| matches!(e, Expr::Bytes { .. }) || is_encoded(program, &expr_type(e));
        !items.is_empty() && items.iter().all(is_item)
    };
    let width = |ty: &Type| ty.fixed_bytes(&program.structs).copied();
    let sealed = |ty: &Type| {
        let point_len = || match ty {
            Type::Struct(id) => group::split_item(&program.structs[*id].name),
            _ => None,
        };
        let len = match (width(ty), point_len()) {
            (Some(len), _) => len,
            (None, Some((curve, _))) => curve.point_len(),
            (None, None) => 32,
        };
        is_encoded(program, ty).then_some(len + SEALED_WITH)
    };
    let ciphertext = |ty: &Type| {
        let (by, item) = declared(ty)?;
        width(ty).filter(|_| by == name && item.starts_with("Ct<"))
    };
    match (primitive.operation, args) {
        (Operation::Pk, [sk]) => operand(sk, "Sk") && is(ty, "Pk"),
        (Operation::Sign, [sk, items @ ..]) => {
            operand(sk, "Sk") && are_items(items) && is(ty, "Sig")
        }
        (Operation::Verify, [pk, items @ .., sig]) => {
            operand(pk, "Pk") && are_items(items) && operand(sig, "Sig") && *ty == Type::Bool
        }
        (Operation::Encaps, [pk, coins]) => {
            operand(pk, "Pk") && operand(coins, "Coins") && is(ty, "Ct")
        }
        (Operation::Key, [pk, coins]) => {
            operand(pk, "Pk") && operand(coins, "Coins") && is(ty, "Key")
        }
        (Operation::Decaps, [sk, ct]) => operand(sk, "Sk") && operand(ct, "Ct") && is(ty, "Key"),
        (Operation::Mac, [key, items @ ..]) => {
            operand(key, "Key") && are_items(items) && is(ty, "Tag")
        }
        (Operation::Extract, [salt, items @ ..]) => {
            are_items(std::slice::from_ref(salt)) && are_items(items) && is(ty, "Prk")
        }
        (Operation::Expand, [prk, info]) => {
            operand(prk, "Prk") && are_items(std::slice::from_ref(info)) && width(ty).is_some()
        }
        (Operation::Enc, [key, nonce, data, value]) => {
            operand(key, "Key")
                && operand(nonce, "Nonce")
                && are_items(std::slice::from_ref(data))
                && ciphertext(ty).is_some_and(|len| sealed(&expr_type(value)) == Some(len))
        }
        (Operation::Dec, [key, nonce, data, value]) => {
            operand(key, "Key")
                && operand(nonce, "Nonce")
                && are_items(std::slice::from_ref(data))
                && ciphertext(&expr_type(value)).is_some_and(|len| sealed(ty) == Some(len))
        }
        _ => false,
    }
}

pub(super) fn is_typed(program: &ir::Program, builtin: Builtin, args: &[Expr], ty: &Type) -> bool {
    match builtin {
        Builtin::Hash => return is_hash(program, args, ty),
        Builtin::Primitive(primitive) => return is_operation(program, primitive, args, ty),
        _ => {}
    }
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
