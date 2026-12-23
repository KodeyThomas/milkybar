use std::collections::HashSet;
use std::sync::OnceLock;

use milkybar_core::ast::GroupDecl;
use milkybar_core::codes::NOT_COMPILABLE;
use milkybar_core::span::{Diagnostic, Span};
use milkybar_lang::value::Value;
use milkybar_lang::{InterpOptions, U256, call_function, ir};

use crate::schemes::compile_wrapper;
use crate::{Backend, Curve, Generator, RISTRETTO255};

type Res<T> = Result<T, Diagnostic>;

fn source(b: &Backend) -> String {
    format!(
        "{}fn mbp_base() -> {point} {{ return {}; }}\nfn mbp_curve() -> [u256; 4] {{ return {}; }}\nfn mbp_affine(p: {point}) -> [u256; 2] {{ return {}; }}\nfn mbp_encode(p: {point}) -> [u8; {}] {{ return g::mbg_encode(p); }}\nfn mbp_generator(index: u64, curve: bytes, name: bytes) -> {point} {{ return g::mbg_generator(index, curve, name); }}\n",
        b.imports(false),
        b.base,
        b.curve,
        b.affine,
        b.point_len,
        point = b.point,
    )
}

fn reference(b: &'static Backend) -> Result<&'static ir::Program, String> {
    static PROGRAMS: [OnceLock<Result<ir::Program, String>>; 2] =
        [OnceLock::new(), OnceLock::new()];
    let slot = usize::from(b.adapter != RISTRETTO255.adapter);
    PROGRAMS[slot]
        .get_or_init(|| compile_wrapper(b.shape, &source(b)))
        .as_ref()
        .map_err(Clone::clone)
}

fn call(b: &'static Backend, name: &str, args: Vec<Value>) -> Option<Value> {
    let opts = InterpOptions {
        fuel: u64::MAX / 2,
        ..Default::default()
    };
    call_function(reference(b).ok()?, name, args, &opts).ok()
}

fn words<const N: usize>(v: Option<Value>) -> Option<[U256; N]> {
    let Some(Value::Array(items)) = v else {
        return None;
    };
    let ints: Vec<U256> = items
        .into_iter()
        .map(|i| match i {
            Value::Int(x) => Some(x),
            _ => None,
        })
        .collect::<Option<_>>()?;
    ints.try_into().ok()
}

pub(super) fn declared_curve(b: &'static Backend, groups: &[GroupDecl]) -> Res<Curve> {
    curve(b, groups, &points(b, groups)?)
}

/// The constants of the group and of its generators, whose values are `points`.
pub(crate) fn curve(b: &'static Backend, groups: &[GroupDecl], points: &[Value]) -> Res<Curve> {
    let span = groups.first().map_or(Span::new(0, 0), |g| g.span);
    let [order, p, a, d] = words(call(b, "mbp_curve", vec![])).ok_or_else(|| {
        let message = "could not evaluate the group's constants";
        Diagnostic::error(NOT_COMPILABLE, message, span)
    })?;
    let generators = groups
        .iter()
        .zip(points)
        .enumerate()
        .map(|(index, (g, point))| {
            let failed = || unevaluated(g);
            let affine = words(call(b, "mbp_affine", vec![point.clone()])).ok_or_else(failed)?;
            let encoding = match call(b, "mbp_encode", vec![point.clone()]) {
                Some(Value::Array(bytes)) => bytes
                    .into_iter()
                    .map(|v| match v {
                        Value::Int(x) => x.to_u64().and_then(|n| u8::try_from(n).ok()),
                        _ => None,
                    })
                    .collect::<Option<_>>(),
                Some(Value::Bytes(bytes)) => Some(bytes),
                _ => None,
            }
            .ok_or_else(failed)?;
            Ok(Generator {
                name: g.generator.name.clone(),
                index,
                affine,
                encoding,
            })
        })
        .collect::<Res<_>>()?;
    Ok(Curve {
        order,
        shape: b.shape,
        descriptor: [p, a, d],
        generators,
    })
}

/// The value of each generator, which is a structure of the curve library.
pub(crate) fn points(b: &'static Backend, groups: &[GroupDecl]) -> Res<Vec<Value>> {
    let curve = b.profile.group.spec().name;
    let mut names = HashSet::new();
    let mut points = Vec::with_capacity(groups.len());
    for (i, g) in groups.iter().enumerate() {
        if !names.insert(g.generator.name.as_str()) {
            let message = format!("duplicate generator `{}`", g.generator.name);
            return Err(Diagnostic::error(NOT_COMPILABLE, message, g.generator.span));
        }
        let point = match i {
            0 => call(b, "mbp_base", vec![]),
            _ => call(
                b,
                "mbp_generator",
                vec![
                    Value::Int(U256::from_u64(i as u64)),
                    Value::Bytes(curve.as_bytes().to_vec()),
                    Value::Bytes(g.generator.name.as_bytes().to_vec()),
                ],
            ),
        };
        let point = point.filter(|point| matches!(point, Value::Struct(_)));
        points.push(point.ok_or_else(|| unevaluated(g))?);
    }
    Ok(points)
}

fn unevaluated(group: &GroupDecl) -> Diagnostic {
    let message = "could not evaluate this generator";
    Diagnostic::error(NOT_COMPILABLE, message, group.span)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::SECP256K1;
    use crate::schemes::tests::read_by_both;

    #[test]
    fn both_frontends_give_the_same_values_and_failures_for_each_curve() {
        let options = InterpOptions {
            fuel: u64::MAX / 2,
            ..Default::default()
        };
        for b in [&RISTRETTO255, &SECP256K1] {
            let [legacy, unified] = read_by_both(b.shape, &source(b));
            let both = |name: &str, args: &[Value]| {
                let call = |program: &ir::Program| {
                    call_function(program, name, args.to_vec(), &options).ok()
                };
                let value = call(&unified);
                assert_eq!(call(&legacy), value, "{}: {name}", b.shape);
                value
            };
            assert!(words::<4>(both("mbp_curve", &[])).is_some());
            let base = both("mbp_base", &[]).unwrap();
            let curve = Value::Bytes(b.profile.group.spec().name.as_bytes().to_vec());
            let derived = [
                Value::Int(U256::from_u64(1)),
                curve,
                Value::Bytes(b"H".into()),
            ];
            let derived = both("mbp_generator", &derived).unwrap();
            assert_ne!(base, derived);
            for point in [base, derived] {
                assert!(matches!(point, Value::Struct(_)));
                let point = [point];
                assert!(words::<2>(both("mbp_affine", &point)).is_some());
                assert!(both("mbp_encode", &point).is_some());
            }
            if !b.encodes_identity {
                let zero = || Value::Int(U256::from_u64(0));
                let identity = Value::Struct(vec![zero(), zero(), Value::Bool(true)]);
                assert_eq!(both("mbp_encode", &[identity]), None);
            }
        }
    }
}
