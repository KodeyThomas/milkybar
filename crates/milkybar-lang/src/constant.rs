use std::collections::BTreeMap;
use std::fmt;
use std::rc::Rc;

use crate::ast::{BinOp, Expr, Predicate, TypeArg};
use crate::codes;
use crate::integer::Integer;
use crate::span::{Diagnostic, Span};
use crate::wide::MAX_INTEGER_BITS;

pub const MAX_TERMS: usize = 1024;

/// The most bits that the coefficients of a normal form have in total.
pub const MAX_FORM_BITS: u64 = 4 * MAX_INTEGER_BITS;

const BIT_LEN: &str = "bit_len";
const WORD_BITS: &str = "word_bits";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Failure {
    NegativeOperand(&'static str, Integer),
    ZeroDivisor,
    TooManyTerms,
    TooManyBits,
}

/// A failure and the expression that caused it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fault {
    pub failure: Failure,
    pub span: Span,
}

impl Fault {
    pub fn diagnostic(&self) -> Diagnostic {
        let code = match self.failure {
            Failure::NegativeOperand(..) => codes::OUT_OF_RANGE,
            Failure::ZeroDivisor => codes::NOT_CONSTANT,
            Failure::TooManyTerms | Failure::TooManyBits => codes::LIMIT,
        };
        Diagnostic::error(code, self.failure.to_string(), self.span)
    }
}

impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NegativeOperand(op, value) => {
                write!(
                    f,
                    "`{op}` of the negative number {value} in a constant expression"
                )
            }
            Self::ZeroDivisor => f.write_str("division by zero in a constant expression"),
            Self::TooManyTerms => {
                write!(
                    f,
                    "a constant expression expands to more than {MAX_TERMS} terms"
                )
            }
            Self::TooManyBits => {
                write!(
                    f,
                    "the numbers in a constant expression need more than {MAX_FORM_BITS} bits"
                )
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum Symbol {
    Parameter(Rc<str>),
    Quotient(Rc<(NormalForm, NormalForm)>),
    Remainder(Rc<(NormalForm, NormalForm)>),
    BitLen(Rc<NormalForm>),
}

/// A constant expression as a polynomial with integer coefficients, in which a parameter and an
/// application of `/`, `%` or `bit_len` are indivisible. Two expressions are equal exactly when
/// their normal forms are.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Default)]
pub struct NormalForm {
    terms: BTreeMap<Vec<Symbol>, Integer>,
}

impl<T: Into<Integer>> From<T> for NormalForm {
    fn from(n: T) -> Self {
        let mut form = Self::default();
        form.collect(Vec::new(), n.into());
        form
    }
}

impl NormalForm {
    pub fn parameter(name: &str) -> Self {
        Self::symbol(Symbol::Parameter(name.into()))
    }

    fn symbol(symbol: Symbol) -> Self {
        Self {
            terms: BTreeMap::from([(vec![symbol], 1.into())]),
        }
    }

    /// The name of a form that is one parameter alone.
    pub fn as_parameter(&self) -> Option<&str> {
        match self.terms.first_key_value() {
            Some((symbols, n)) if self.terms.len() == 1 && *n == 1.into() => match &symbols[..] {
                [Symbol::Parameter(name)] => Some(name),
                _ => None,
            },
            _ => None,
        }
    }

    /// The value of a form without parameters.
    pub fn number(&self) -> Option<Integer> {
        match self.terms.len() {
            0 => Some(Integer::ZERO),
            1 => self.terms.get(&[][..]).cloned(),
            _ => None,
        }
    }

    fn collect(&mut self, symbols: Vec<Symbol>, coefficient: Integer) {
        use std::collections::btree_map::Entry;
        match self.terms.entry(symbols) {
            Entry::Vacant(entry) if !coefficient.is_zero() => {
                entry.insert(coefficient);
            }
            Entry::Vacant(_) => {}
            Entry::Occupied(mut entry) => {
                let sum = entry.get() + &coefficient;
                if sum.is_zero() {
                    entry.remove();
                } else {
                    entry.insert(sum);
                }
            }
        }
    }

    fn limited(self) -> Result<Self, Failure> {
        if self.terms.len() > MAX_TERMS {
            return Err(Failure::TooManyTerms);
        }
        if self.terms.values().map(Integer::bit_len).sum::<u64>() > MAX_FORM_BITS {
            return Err(Failure::TooManyBits);
        }
        Ok(self)
    }

    pub(crate) fn add(mut self, other: Self) -> Result<Self, Failure> {
        for (symbols, coefficient) in other.terms {
            self.collect(symbols, coefficient);
        }
        self.limited()
    }

    pub(crate) fn negate(self) -> Self {
        Self {
            terms: (self.terms.into_iter())
                .map(|(symbols, coefficient)| (symbols, -coefficient))
                .collect(),
        }
    }

    pub(crate) fn multiply(&self, other: &Self) -> Result<Self, Failure> {
        let mut out = Self::default();
        for (a, x) in &self.terms {
            for (b, y) in &other.terms {
                let mut symbols = [a.as_slice(), b].concat();
                symbols.sort_unstable();
                out.collect(symbols, x * y);
            }
        }
        out.limited()
    }

    fn operand(&self, op: &'static str) -> Result<Option<Integer>, Failure> {
        match self.number() {
            Some(n) if n.is_negative() => Err(Failure::NegativeOperand(op, n)),
            n => Ok(n),
        }
    }

    fn divide(self, divisor: Self, op: BinOp) -> Result<Self, Failure> {
        let name = if op == BinOp::Div { "/" } else { "%" };
        let (n, d) = (self.operand(name)?, divisor.operand(name)?);
        if d.as_ref().is_some_and(Integer::is_zero) {
            return Err(Failure::ZeroDivisor);
        }
        if let Some((quotient, remainder)) = n.zip(d).and_then(|(n, d)| n.div_rem(&d)) {
            return Ok(if op == BinOp::Div {
                quotient
            } else {
                remainder
            }
            .into());
        }
        let operands = Rc::new((self, divisor));
        Ok(Self::symbol(if op == BinOp::Div {
            Symbol::Quotient(operands)
        } else {
            Symbol::Remainder(operands)
        }))
    }

    fn bit_len(self) -> Result<Self, Failure> {
        Ok(match self.operand(BIT_LEN)? {
            Some(n) => n.bit_len().into(),
            None => Self::symbol(Symbol::BitLen(self.into())),
        })
    }

    fn word_bits(self) -> Result<Self, Failure> {
        let bits = self.add((-Integer::from(1)).into())?.bit_len()?;
        let words = bits.add(255.into())?.divide(256.into(), BinOp::Div)?;
        words.multiply(&256.into())
    }

    fn is_atom(&self) -> bool {
        match self.number() {
            Some(n) => !n.is_negative(),
            None => {
                self.terms.len() == 1
                    && (self.terms.iter()).all(|(symbols, coefficient)| {
                        matches!(symbols[..], [Symbol::Parameter(_) | Symbol::BitLen(_)])
                            && *coefficient == 1.into()
                    })
            }
        }
    }
}

/// The length of an array: a number, or an expression while its parameters are unknown.
pub trait Size: Clone + Ord + fmt::Display + From<u64> {
    /// Whether a parameter stands for itself instead of its argument.
    const SYMBOLIC: bool;

    /// The length that `form` gives, or none if it is not a number that fits.
    fn from_form(form: NormalForm) -> Option<Self>;

    fn form(&self) -> NormalForm;

    fn known(&self) -> Option<u64>;
}

impl Size for u64 {
    const SYMBOLIC: bool = false;

    fn from_form(form: NormalForm) -> Option<Self> {
        form.known()
    }

    fn form(&self) -> NormalForm {
        (*self).into()
    }

    fn known(&self) -> Option<u64> {
        Some(*self)
    }
}

impl Size for NormalForm {
    const SYMBOLIC: bool = true;

    fn from_form(form: Self) -> Option<Self> {
        (form.number().is_none() || form.known().is_some()).then_some(form)
    }

    fn form(&self) -> NormalForm {
        self.clone()
    }

    fn known(&self) -> Option<u64> {
        self.number()?.to_u64()
    }
}

struct Operand<'a>(&'a NormalForm);

impl fmt::Display for Operand<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.0.is_atom() {
            write!(f, "{}", self.0)
        } else {
            write!(f, "({})", self.0)
        }
    }
}

impl fmt::Display for Symbol {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Parameter(name) => f.write_str(name),
            Self::Quotient(operands) => {
                write!(f, "{} / {}", Operand(&operands.0), Operand(&operands.1))
            }
            Self::Remainder(operands) => {
                write!(f, "{} % {}", Operand(&operands.0), Operand(&operands.1))
            }
            Self::BitLen(operand) => write!(f, "{BIT_LEN}({operand})"),
        }
    }
}

impl fmt::Display for NormalForm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.terms.is_empty() {
            return f.write_str("0");
        }
        let one = Integer::from(1);
        for (i, (symbols, coefficient)) in self.terms.iter().rev().enumerate() {
            let negative = coefficient.is_negative();
            f.write_str(match (i, negative) {
                (0, true) => "-",
                (0, false) => "",
                (_, true) => " - ",
                (_, false) => " + ",
            })?;
            let magnitude = if negative {
                -coefficient.clone()
            } else {
                coefficient.clone()
            };
            let scaled = symbols.is_empty() || magnitude != one;
            if scaled {
                write!(f, "{magnitude}")?;
            }
            for (j, symbol) in symbols.iter().enumerate() {
                if j > 0 || scaled {
                    f.write_str(" * ")?;
                }
                let product = scaled || symbols.len() > 1;
                if product && matches!(symbol, Symbol::Quotient(_) | Symbol::Remainder(_)) {
                    write!(f, "({symbol})")?;
                } else {
                    write!(f, "{symbol}")?;
                }
            }
        }
        Ok(())
    }
}

pub(crate) fn is_operator(op: BinOp) -> bool {
    matches!(
        op,
        BinOp::Add | BinOp::Sub | BinOp::Mul | BinOp::Div | BinOp::Rem
    )
}

pub(crate) fn is_size_function(name: &str, type_args: &[TypeArg], args: &[Expr]) -> bool {
    type_args.is_empty() && args.len() == 1 && [BIT_LEN, WORD_BITS].contains(&name)
}

pub(crate) fn check_grammar(e: &Expr) -> Result<(), Diagnostic> {
    match e {
        Expr::Binary { op, lhs, rhs, .. } if is_operator(*op) => {
            check_grammar(lhs)?;
            check_grammar(rhs)
        }
        Expr::Call {
            name,
            type_args,
            args,
            ..
        } if is_size_function(name, type_args, args) => check_grammar(&args[0]),
        Expr::Int { .. } | Expr::Local { .. } => Ok(()),
        _ => Err(Diagnostic::error(
            codes::SYNTAX,
            "this is not allowed in a constant expression",
            e.span(),
        )
        .with_help(
            "use integers, constants, `+ - * / %`, `bit_len(..)`, `word_bits(..)` and parentheses",
        )),
    }
}

pub(crate) fn predicate(e: Expr) -> Result<Predicate, Diagnostic> {
    let span = e.span();
    match e {
        Expr::Binary { op, lhs, rhs, .. } if op.is_comparison() => {
            check_grammar(&lhs)?;
            check_grammar(&rhs)?;
            Ok(Predicate {
                op,
                lhs: *lhs,
                rhs: *rhs,
                span,
            })
        }
        _ => Err(Diagnostic::error(
            codes::SYNTAX,
            "a `where` predicate compares two constant expressions",
            span,
        )
        .with_help("separate two predicates with a comma")),
    }
}

pub(crate) fn uses_size_function(e: &Expr) -> bool {
    match e {
        Expr::Binary { op, lhs, rhs, .. } if is_operator(*op) => {
            uses_size_function(lhs) || uses_size_function(rhs)
        }
        Expr::Call {
            name,
            type_args,
            args,
            ..
        } => is_size_function(name, type_args, args),
        _ => false,
    }
}

/// Evaluates `e` exactly. `leaf` gives the value of everything that is not an operator or a size
/// function; it returns `Err(None)` for an error it has reported itself.
pub fn normalize(
    e: &Expr,
    leaf: &mut dyn FnMut(&Expr) -> Result<NormalForm, Option<Fault>>,
) -> Result<NormalForm, Option<Fault>> {
    let result = match e {
        Expr::Binary { op, lhs, rhs, .. } if is_operator(*op) => {
            let (a, b) = (normalize(lhs, leaf)?, normalize(rhs, leaf)?);
            match op {
                BinOp::Add => a.add(b),
                BinOp::Sub => a.add(b.negate()),
                BinOp::Mul => a.multiply(&b),
                _ => a.divide(b, *op),
            }
        }
        Expr::Call {
            name,
            type_args,
            args,
            ..
        } if is_size_function(name, type_args, args) => {
            let operand = normalize(&args[0], leaf)?;
            if name == BIT_LEN {
                operand.bit_len()
            } else {
                operand.word_bits()
            }
        }
        _ => return leaf(e),
    };
    result.map_err(|failure| {
        Some(Fault {
            failure,
            span: e.span(),
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ast::Stmt;
    use crate::{lexer, parser};

    fn expression(src: &str) -> Expr {
        let src = format!("fn f() -> u64 {{ return {src}; }}");
        let mut program = parser::parse(&lexer::lex(&src).unwrap()).unwrap();
        let body = program.funcs.remove(0).body;
        match body.stmts.into_iter().next() {
            Some(Stmt::Return { value: Some(e), .. }) => e,
            other => panic!("{other:?}"),
        }
    }

    fn with(src: &str, values: &[(&str, u64)]) -> Result<NormalForm, Failure> {
        normalize(&expression(src), &mut |e| {
            Ok(match e {
                Expr::Int { value, .. } => value.clone().into(),
                Expr::Local { name, .. } => (values.iter())
                    .find(|(n, _)| n == name)
                    .map_or_else(|| NormalForm::parameter(name), |(_, v)| (*v).into()),
                other => panic!("{other:?}"),
            })
        })
        .map_err(|fault| fault.unwrap().failure)
    }

    fn form(src: &str) -> NormalForm {
        with(src, &[]).unwrap()
    }

    #[test]
    fn equality_follows_the_table_of_m12() {
        for (a, b, equal) in [
            ("N + M - 1", "M - 1 + N", true),
            ("2 * N", "N + N", true),
            ("N - M + M", "N", true),
            ("2 * N / 2", "N", false),
            ("(7 + N) / 8", "(N + 7) / 8", true),
            ("(N + M) * (N - M)", "N * N - M * M", true),
            ("bit_len(N + 1)", "bit_len(1 + N)", true),
            ("bit_len(N)", "bit_len(M)", false),
            ("word_bits(N)", "256 * ((bit_len(N - 1) + 255) / 256)", true),
            ("(N + 7) % 8", "(N + 7) / 8", false),
            ("N / M", "M / N", false),
            ("N * (M / N)", "M", false),
            ("16 / 5", "3", true),
        ] {
            assert_eq!(form(a) == form(b), equal, "{a} and {b}");
        }
    }

    #[test]
    fn evaluation_is_exact_between_the_operators() {
        let max = 18446744073709551615;
        for (src, n, expected) in [
            ("N - 5 + 5", 4, "4"),
            ("N - 5", 4, "-1"),
            ("N * N * N / N / N", max, "18446744073709551615"),
            ("N + 1", max, "18446744073709551616"),
            ("bit_len(N)", 0, "0"),
            ("bit_len(N)", 255, "8"),
            ("bit_len(N)", 256, "9"),
            ("bit_len(N * N)", max, "128"),
            ("word_bits(N)", 1, "0"),
            ("word_bits(N)", 2, "256"),
            ("word_bits(N * N * N * N)", max, "256"),
            ("word_bits(N * N * N * N + N * N * N * N)", max, "512"),
            ("(N + 7) / 8", 9, "2"),
            ("N % 8", 9, "1"),
        ] {
            assert_eq!(
                with(src, &[("N", n)]).unwrap().to_string(),
                expected,
                "{src}"
            );
        }
    }

    #[test]
    fn a_failure_survives_simplification() {
        for src in ["0 * (8 / N)", "8 / N - 8 / N", "8 % N * 0"] {
            assert!(form(src).number().is_some(), "{src}");
            assert_eq!(with(src, &[("N", 0)]), Err(Failure::ZeroDivisor), "{src}");
        }
        for (src, op) in [
            ("(N - 1) / 2", "/"),
            ("2 % (N - 1)", "%"),
            ("bit_len(N - 1)", "bit_len"),
            ("word_bits(N)", "bit_len"),
        ] {
            assert_eq!(
                with(src, &[("N", 0)]),
                Err(Failure::NegativeOperand(op, -Integer::from(1))),
                "{src}"
            );
        }
        assert_eq!(with("M / (N - N)", &[]), Err(Failure::ZeroDivisor));
    }

    #[test]
    fn a_form_has_at_most_1024_terms() {
        let sum = |n: usize| {
            (0..n)
                .map(|i| format!("A{i}"))
                .collect::<Vec<_>>()
                .join(" + ")
        };
        let product = |n| format!("({}) * ({})", sum(32), sum(n).replace('A', "B"));
        assert_eq!(form(&product(32)).terms.len(), MAX_TERMS);
        assert_eq!(with(&product(33), &[]), Err(Failure::TooManyTerms));
        assert_eq!(
            with(&format!("{} + N", product(32)), &[]),
            Err(Failure::TooManyTerms)
        );
    }

    #[test]
    fn a_form_has_a_limited_size() {
        let widest = &Integer::power_of_two(MAX_INTEGER_BITS) - &1.into();
        let power = |n: usize| vec![widest.to_string(); n].join(" * ");
        assert_eq!(form(&power(4)).number().unwrap().bit_len(), MAX_FORM_BITS);
        for src in [
            power(5),
            format!("{} / {widest} / {widest}", power(5)),
            format!("{} * (N + M + 1)", power(2)),
        ] {
            assert_eq!(with(&src, &[]), Err(Failure::TooManyBits));
        }
    }

    #[test]
    fn a_form_prints_as_an_expression_with_the_same_form() {
        for (src, shown) in [
            ("M - 1 + N", "N + M - 1"),
            ("N - N", "0"),
            ("0 - N", "-N"),
            ("N * 3 * M - 2 * N * N", "-2 * N * N + 3 * M * N"),
            ("4 * ((N + 7) / 8)", "4 * ((N + 7) / 8)"),
            ("(7 + N) / 8 % M", "((N + 7) / 8) % M"),
            ("bit_len(M * N - 1)", "bit_len(M * N - 1)"),
        ] {
            assert_eq!(form(src).to_string(), shown);
            if !shown.starts_with('-') {
                assert_eq!(form(shown), form(src), "{src}");
            }
        }
    }
}
