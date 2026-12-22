use std::collections::BTreeSet;
use std::fmt::Write;

use milkybar_lang::field;
use milkybar_lang::integer::Integer;
use milkybar_lang::ir::{self, BinOp, Builtin, Expr, FieldFn, Modulus, Place, Stmt, UnOp};
use milkybar_lang::span::Span;
use milkybar_lang::types::Type;
use milkybar_lang::u256::U256;
use milkybar_lang::wide::MAX_INTEGER_BITS;

use crate::layout::Layout;

const PREFIX: &str = "std/runtime/";
const ROOT: &str = "std/runtime/link.mb";
const WORD: &str = include_str!("runtime/word.mb");
const UINT: &str = include_str!("runtime/uint.mb");
const FIELD: &str = include_str!("runtime/field.mb");

/// The product of two words shifted right by one word, which has an instruction of its own.
pub(crate) const MUL_HI: &str = "std/runtime/word.mb::mul_hi";

pub(crate) fn is_runtime(name: &str) -> bool {
    name.starts_with(PREFIX)
}

pub(crate) fn uint_function(words: u64, function: &str) -> String {
    format!("{PREFIX}uint{words}.mb::{function}")
}

pub(crate) fn field_function(id: usize, function: &str) -> String {
    format!("{PREFIX}field{id}.mb::{function}")
}

/// The function that computes an operator on wide integers, unless its code needs no call.
pub(crate) fn operator(op: BinOp, signed: bool, checked: bool) -> Option<&'static str> {
    Some(match (op, signed && checked) {
        (BinOp::Add, true) => "iadd",
        (BinOp::Sub, true) => "isub",
        (BinOp::Mul, true) => "imul",
        (BinOp::Add | BinOp::WrapAdd, _) => "add",
        (BinOp::Sub | BinOp::WrapSub, _) => "sub",
        (BinOp::Mul, false) if checked => "mul",
        (BinOp::Mul | BinOp::WrapMul, _) => "mul_low",
        (BinOp::Div | BinOp::Rem, _) if signed => "idiv",
        (BinOp::Div | BinOp::Rem, _) => "div",
        (BinOp::Shl, _) => "shl",
        (BinOp::Shr, _) => "shr",
        (BinOp::Lt | BinOp::Le | BinOp::Gt | BinOp::Ge, _) => less(signed),
        _ => return None,
    })
}

pub(crate) fn less(signed: bool) -> &'static str {
    if signed { "iless" } else { "less" }
}

/// The functions that the code of `e` calls, apart from the code of its operands.
pub(crate) fn callees(program: &ir::Program, e: &Expr) -> Vec<String> {
    let layout = Layout::of(program);
    let wide_field = |ty: &Type| match ty {
        Type::Field(id) if layout.wide_words(ty).is_some() => Some(*id),
        _ => None,
    };
    let of_field = |id: usize, names: &[&str]| {
        (names.iter())
            .map(|name| field_function(id, name))
            .collect()
    };
    let (ty, name) = match e {
        Expr::Unary {
            op: UnOp::Neg, ty, ..
        } => {
            if let Some(id) = wide_field(ty) {
                return of_field(id, &["neg"]);
            }
            (ty.clone(), Some("neg"))
        }
        Expr::Binary { op, lhs, bound, .. } => {
            let ty = ir::expr_type(lhs);
            if let Some(id) = wide_field(&ty) {
                return match op {
                    BinOp::Add => of_field(id, &["add"]),
                    BinOp::Sub => of_field(id, &["sub"]),
                    BinOp::Mul => of_field(id, &["mul"]),
                    BinOp::Div => of_field(id, &["inverse", "mul"]),
                    _ => Vec::new(),
                };
            }
            let name = operator(*op, ty.is_signed(), !bound.fits);
            (ty, name)
        }
        Expr::Builtin {
            builtin: Builtin::Int(f),
            args,
            ..
        } => (ir::expr_type(&args[0]), operator(f.op, false, true)),
        Expr::Builtin {
            builtin: Builtin::Field(id, f),
            ..
        } if program.fields[*id].is_wide() => {
            return match f {
                FieldFn::Inv | FieldFn::TryInv => of_field(*id, &["inverse"]),
                FieldFn::Sqrt => of_field(*id, &["root"]),
                FieldFn::Pow => of_field(*id, &["pow_word"]),
                FieldFn::Reduce | FieldFn::ReduceLeBytes | FieldFn::ReduceBeBytes => {
                    of_field(*id, &["shift_in"])
                }
                FieldFn::FromLeBytes | FieldFn::FromBeBytes => of_field(*id, &["canonical"]),
                _ => Vec::new(),
            };
        }
        _ => return Vec::new(),
    };
    match (ty, name) {
        (Type::Wide(int), Some(name)) => vec![uint_function(int.words(), name)],
        _ => Vec::new(),
    }
}

/// `program` with the functions that operate on its wide types, or none if it has no such type.
pub(crate) fn link(program: &ir::Program) -> Option<ir::Program> {
    let mut widths = BTreeSet::new();
    let bodies = program.funcs.iter().map(|f| &f.body);
    for body in bodies.chain(program.tests.iter().map(|t| &t.body)) {
        visit_block(body, &mut |e| {
            if let Type::Wide(int) = ir::expr_type(e) {
                widths.insert(int.words());
            }
        });
    }
    let fields: Vec<_> = (program.fields.iter().enumerate())
        .filter_map(|(id, field)| match &field.modulus {
            Modulus::Wide { m, z } => Some((id, field.words(), m, z)),
            Modulus::Word(_) => None,
        })
        .collect();
    if widths.is_empty() && fields.is_empty() {
        return None;
    }
    let runtime = compiled(&widths, &fields);
    let mut linked = program.clone();
    linked.consts.extend(runtime.consts);
    linked.funcs.extend(runtime.funcs.into_iter().map(|mut f| {
        f.span = Span::new(0, 0);
        f
    }));
    Some(linked)
}

/// The functions for integers of each number of words and for each field `(id, words, m, z)`.
fn compiled(widths: &BTreeSet<u64>, fields: &[(usize, u64, &Integer, &Integer)]) -> ir::Program {
    let mut modules = vec![(format!("{PREFIX}word.mb"), WORD.to_string())];
    for words in widths {
        let header = format!("const W: u64 = {words};\n");
        modules.push((
            format!("{PREFIX}uint{words}.mb"),
            with_header(UINT, &header),
        ));
    }
    for (id, words, m, z) in fields {
        let header = field_header(*words, m, z);
        modules.push((format!("{PREFIX}field{id}.mb"), with_header(FIELD, &header)));
    }
    let mut root = String::new();
    for (k, (path, _)) in modules.iter().enumerate() {
        let _ = writeln!(root, "import \"{path}\" as m{k};");
    }
    modules.push((ROOT.to_string(), root));
    milkybar_lang::compile_within(ROOT, MAX_INTEGER_BITS, |path| {
        let module = modules.iter().find(|(name, _)| name == path);
        module.map(|(_, text)| text.clone())
    })
    .program
    .unwrap_or_else(|errors| panic!("the runtime does not compile: {errors:?}"))
}

/// A module with constants after its one import.
fn with_header(module: &str, header: &str) -> String {
    let (import, items) = module.split_once('\n').expect("a module has an import");
    format!("{import}\n{header}{items}")
}

fn field_header(words: u64, m: &Integer, z: &Integer) -> String {
    let one = Integer::from(1);
    let montgomery = |x: &Integer| {
        let radix = Integer::power_of_two(256 * words);
        field::reduce(&(&radix * x), m)
    };
    let less_one = m - &one;
    let (odd, twos) = field::odd_part(&less_one);
    let radix = montgomery(&one);
    let mut header = format!(
        "const W: u64 = {words};\nconst BITS: u64 = {};\nconst TWOS: u64 = {twos};\nconst N0: u256 = {}u256;\n",
        m.bit_len(),
        negated_inverse(m).to_hex()
    );
    let half_odd = (&odd - &one).div_rem(&2.into()).map(|(half, _)| half);
    for (name, value) in [
        ("M", m),
        ("ONE", &radix),
        ("R2", &montgomery(&radix)),
        ("SHIFT", &montgomery(&Integer::power_of_two(256))),
        ("ROOT", &montgomery(&field::pow(z, &odd, m))),
        ("MINUS_TWO", &(&less_one - &one)),
        ("HALF_ODD", &half_odd.expect("two is not zero")),
    ] {
        let words: Vec<_> = (word_slots(value, words).iter())
            .map(|word| format!("{}u256", word.to_hex()))
            .collect();
        let _ = writeln!(header, "const {name}: [u256; W] = [{}];", words.join(", "));
    }
    header
}

/// The words of `value`, least significant first, in two's complement.
pub(crate) fn word_slots(value: &Integer, words: u64) -> Vec<U256> {
    (value.to_limbs(4 * words as usize).as_chunks().0.iter())
        .map(|&limbs| U256 { limbs })
        .collect()
}

/// `-1 / m` modulo 2^256, by doubling the number of correct bits of an inverse.
fn negated_inverse(m: &Integer) -> U256 {
    let m = word_slots(m, 1)[0];
    let mut inverse = m;
    for _ in 0..7 {
        let error = U256::from_u64(2).wrapping_sub(m.wrapping_mul(inverse));
        inverse = inverse.wrapping_mul(error);
    }
    inverse.wrapping_neg()
}

fn visit_block(block: &ir::Block, visit: &mut impl FnMut(&Expr)) {
    for stmt in &block.stmts {
        visit_stmt(stmt, visit);
    }
}

fn visit_stmt(stmt: &Stmt, visit: &mut impl FnMut(&Expr)) {
    match stmt {
        Stmt::Let { value, .. } | Stmt::Call(value) | Stmt::Assert { cond: value, .. } => {
            visit_expr(value, visit);
        }
        Stmt::Assign { place, value, .. } => {
            visit_place(place, visit);
            visit_expr(value, visit);
        }
        Stmt::Block(block) => visit_block(block, visit),
        Stmt::If {
            cond, then, els, ..
        } => {
            visit_expr(cond, visit);
            visit_block(then, visit);
            if let Some(els) = els {
                visit_stmt(els, visit);
            }
        }
        Stmt::For {
            start, end, body, ..
        } => {
            visit_expr(start, visit);
            visit_expr(end, visit);
            visit_block(body, visit);
        }
        Stmt::Return { value, .. } => {
            if let Some(value) = value {
                visit_expr(value, visit);
            }
        }
    }
}

fn visit_place(place: &Place, visit: &mut impl FnMut(&Expr)) {
    match place {
        Place::Local { .. } => {}
        Place::Index { base, index } => {
            visit_place(base, visit);
            visit_expr(index, visit);
        }
        Place::Field { base, .. } => visit_place(base, visit),
    }
}

fn visit_expr(e: &Expr, visit: &mut impl FnMut(&Expr)) {
    visit(e);
    for child in children(e) {
        visit_expr(child, visit);
    }
}

pub(crate) fn children(expr: &Expr) -> Vec<&Expr> {
    match expr {
        Expr::Int { .. }
        | Expr::Wide { .. }
        | Expr::Bool { .. }
        | Expr::Unit { .. }
        | Expr::Local { .. }
        | Expr::Bytes { .. }
        | Expr::Const { .. } => Vec::new(),
        Expr::Unary { operand: e, .. }
        | Expr::Field { base: e, .. }
        | Expr::Len { target: e, .. }
        | Expr::Cast { value: e, .. }
        | Expr::Declassify { value: e, .. }
        | Expr::ArrayRepeat { element: e, .. } => vec![e],
        Expr::Binary { lhs, rhs, .. } => vec![lhs, rhs],
        Expr::Index { base, index, .. } => vec![base, index],
        Expr::Slice { target, lo, hi, .. } => vec![target, lo, hi],
        Expr::Call { args, .. } | Expr::Builtin { args, .. } => args.iter().collect(),
        Expr::ArrayLit { elements, .. } => elements.iter().collect(),
        Expr::StructLit { fields, .. } => fields.iter().map(|(_, _, e)| e).collect(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use milkybar_lang::{Label, compile, secrecy};

    #[test]
    fn the_runtime_keeps_its_secret_operands_secret() {
        let m = &Integer::power_of_two(521) - &1.into();
        let program = compiled(&BTreeSet::from([2, 3, 16]), &[(0, 3, &m, &3.into())]);
        let found = secrecy::check(&program);
        assert!(found.is_empty(), "{found:?}");

        let public = |f: &&ir::FuncDef| !f.labels.params.contains(&Some(Label::Secret));
        let mut public: Vec<_> = (program.funcs.iter().filter(public))
            .filter_map(|f| f.name.strip_prefix("std/runtime/uint2.mb::"))
            .collect();
        public.sort_unstable();
        let expected = [
            "div",
            "idiv",
            "iless",
            "imul",
            "is_negative",
            "less",
            "negated_if",
            "next",
        ];
        assert_eq!(public, expected);
        let field = program.funcs.iter().filter(|f| f.name.contains("field0"));
        for f in field {
            assert_eq!(f.labels.params[0], Some(Label::Secret), "{}", f.name);
        }
    }

    #[test]
    fn a_program_without_wide_types_links_nothing() {
        for (source, links) in [
            (
                "field F = 17; fn f(x: i256, y: F) -> u256 { return F::value(y); }",
                false,
            ),
            ("fn f(x: UInt<256>) -> UInt<256> { return x * x; }", false),
            ("fn f(x: u8) -> bool { return (x as UInt<512>) > 3; }", true),
        ] {
            assert_eq!(link(&compile(source).unwrap()).is_some(), links, "{source}");
        }
    }
}
