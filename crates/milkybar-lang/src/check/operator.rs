use std::collections::HashMap;
use std::sync::Arc;

use super::generic::{Argument, NamedInstance, bindings};
use super::traits::{CODEC, Callee, EQUAL};
use super::{Checker, ExprFlow, Scope, Signature};
use crate::ast::{BinOp, Expr, UnOp};
use crate::codes;
use crate::constant::Size;
use crate::ir::{self, Builtin};
use crate::span::{Diagnostic, Span};
use crate::types::{Bits, Type};
use crate::u256::U256;

const ADDITIVE: &str = "Additive";
const ADDITIVE_GROUP: &str = "AdditiveGroup";
const SEMIRING: &str = "Semiring";
const FIELD: &str = "Field";
const MODULE: &str = "Module";
const SCALAR: &str = "Scalar";

pub(super) const DIVIDE: &str = "divide";
pub(super) const SCALE_LEFT: &str = "scale_left";

pub(super) const NOWHERE: Span = Span { start: 0, end: 0 };

const LHS: &str = "a";
const RHS: &str = "b";
const SAME: &str = "same";
const INDEX: &str = "i";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Operation {
    Add,
    Sub,
    Mul,
    Div,
    Neg,
    Scale { scalar_first: bool },
}

pub(crate) type Operations = HashMap<Span, Operation>;

pub(super) enum Choice<N> {
    BuiltIn(Option<Type<N>>, Option<Type<N>>),
    Interface(Operation, Type<N>),
    Refused(Option<Type<N>>, Option<Type<N>>),
}

/// What a function that the language supplies for a type does with its parts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Purpose {
    Equal,
    Encode,
    Decode,
}

pub(super) struct Supplied {
    name: Arc<str>,
    /// Its place in `Traits::supplied`, if it reaches any declared function.
    reached: Option<usize>,
    full: Vec<String>,
}

impl Purpose {
    pub const ALL: [Self; 3] = [Self::Equal, Self::Encode, Self::Decode];

    pub fn of_codec(item: &str) -> Option<Self> {
        [Self::Encode, Self::Decode]
            .into_iter()
            .find(|purpose| purpose.item() == item)
    }

    fn interface(self) -> &'static str {
        match self {
            Self::Equal => EQUAL,
            Self::Encode | Self::Decode => CODEC,
        }
    }

    fn item(self) -> &'static str {
        match self {
            Self::Equal => "equal",
            Self::Encode => "encode",
            Self::Decode => "decode",
        }
    }

    /// The item of an instance, which no source can declare.
    pub fn instance_item(self) -> &'static str {
        match self {
            Self::Equal => "==",
            Self::Encode => "<encode>",
            Self::Decode => "<decode>",
        }
    }
}

impl Operation {
    fn of(op: BinOp) -> Option<Self> {
        Some(match op {
            BinOp::Add => Self::Add,
            BinOp::Sub => Self::Sub,
            BinOp::Mul => Self::Mul,
            BinOp::Div => Self::Div,
            _ => return None,
        })
    }

    fn interface(self) -> &'static str {
        match self {
            Self::Add => ADDITIVE,
            Self::Sub | Self::Neg => ADDITIVE_GROUP,
            Self::Mul => SEMIRING,
            Self::Div => FIELD,
            Self::Scale { .. } => MODULE,
        }
    }

    fn symbol(self) -> &'static str {
        match self {
            Self::Add => "+",
            Self::Sub | Self::Neg => "-",
            Self::Mul | Self::Scale { .. } => "*",
            Self::Div => "/",
        }
    }
}

pub(super) fn boolean<N>(value: bool) -> ir::Expr<N> {
    ir::Expr::Bool {
        value,
        span: NOWHERE,
    }
}

pub(super) fn number<N>(value: u64, ty: Type<N>) -> ir::Expr<N> {
    ir::Expr::Int {
        value: U256::from_u64(value),
        ty,
        span: NOWHERE,
    }
}

pub(super) fn local<N>(name: &str, ty: Type<N>) -> ir::Expr<N> {
    ir::Expr::Local {
        name: name.to_string(),
        ty,
        span: NOWHERE,
    }
}

pub(super) fn compared<N>(
    op: BinOp,
    lhs: ir::Expr<N>,
    rhs: ir::Expr<N>,
    span: Span,
) -> ir::Expr<N> {
    ir::Expr::Binary {
        op,
        lhs: Box::new(lhs),
        rhs: Box::new(rhs),
        ty: Type::Bool,
        bound: ir::Bound::UNKNOWN,
        span,
    }
}

pub(super) fn returned<N>(value: ir::Expr<N>) -> ir::Stmt<N> {
    ir::Stmt::Return {
        value: Some(value),
        span: NOWHERE,
    }
}

pub(super) fn block<N>(stmts: Vec<ir::Stmt<N>>) -> ir::Block<N> {
    ir::Block {
        stmts,
        span: NOWHERE,
    }
}

pub(super) fn when<N>(cond: ir::Expr<N>, stmts: Vec<ir::Stmt<N>>) -> ir::Stmt<N> {
    ir::Stmt::If {
        cond,
        then: block(stmts),
        els: None,
        span: NOWHERE,
    }
}

fn narrowed<N>(equal: ir::Expr<N>) -> ir::Stmt<N> {
    ir::Stmt::Assign {
        place: ir::Place::Local {
            name: SAME.to_string(),
        },
        value: ir::Expr::Builtin {
            builtin: Builtin::Select,
            args: vec![equal, local(SAME, Type::Bool), boolean(false)],
            ty: Type::Bool,
            span: NOWHERE,
        },
        span: NOWHERE,
    }
}

impl<'a, N: Size> Checker<'a, N> {
    pub(super) fn interface(&self, name: &str) -> Option<usize> {
        (0..self.ast.traits.len()).find(|&id| self.is_library_trait(id, name))
    }

    pub(super) fn has_interfaces(&self) -> bool {
        self.interface(ADDITIVE).is_some()
    }

    fn is_declared(&self, ty: &Type<N>) -> bool {
        matches!(ty, Type::Param(_) | Type::Struct(_))
            && !self.is_point(ty)
            && ty.fixed_bytes(&self.structs).is_none()
    }

    fn scalar(&mut self, ty: &Type<N>, span: Span) -> Option<Type<N>> {
        let module = self.interface(MODULE)?;
        if !self.is_candidate(ty, module) {
            return None;
        }
        self.quietly(|this| this.project(ty, module, SCALAR, span))
    }

    pub(super) fn choose(
        &mut self,
        op: BinOp,
        (lhs, left): (&Expr, Option<Type<N>>),
        (rhs, right): (&Expr, Option<Type<N>>),
        expected: Option<&Type<N>>,
        scope: &Scope<N>,
        span: Span,
    ) -> Choice<N> {
        let Some(operation) = Operation::of(op) else {
            return Choice::BuiltIn(left, right);
        };
        if let Some(&known) = self.operations.get(&span) {
            let ty = match known {
                Operation::Scale { scalar_first: true } => right,
                Operation::Scale { .. } => left,
                _ => left.or(right),
            };
            return match ty.or_else(|| expected.cloned()) {
                Some(ty) => Choice::Interface(known, ty),
                None => Choice::BuiltIn(None, None),
            };
        }
        let is_declared = |ty: &Option<Type<N>>| ty.as_ref().is_some_and(|ty| self.is_declared(ty));
        let (left, right) = match (is_declared(&left), is_declared(&right)) {
            (false, false) => {
                let expected = expected.filter(|ty| self.is_declared(ty)).cloned();
                match (left, right, expected) {
                    (None, None, Some(ty)) if self.is_unsuffixed(rhs, scope) => (Some(ty), None),
                    (None, None, Some(ty)) => (None, Some(ty)),
                    (left, right, _) => return Choice::BuiltIn(left, right),
                }
            }
            (true, _) if operation != Operation::Mul => (left, None),
            (_, true) if operation != Operation::Mul => (None, right),
            _ => (left, right),
        };
        match (left, right) {
            (Some(ty), None) | (None, Some(ty)) if operation != Operation::Mul => {
                Choice::Interface(operation, ty)
            }
            (left, right) => self.product((lhs, left), (rhs, right), scope, span),
        }
    }

    fn product(
        &mut self,
        (lhs, left): (&Expr, Option<Type<N>>),
        (rhs, right): (&Expr, Option<Type<N>>),
        scope: &Scope<N>,
        span: Span,
    ) -> Choice<N> {
        let (ty, scalar_first) = match (left, right) {
            (Some(left), Some(right)) if left == right => {
                return Choice::Interface(Operation::Mul, left);
            }
            (Some(left), Some(right)) => {
                let by_left = self.scalar(&right, span).as_ref() == Some(&left);
                let by_right = self.scalar(&left, span).as_ref() == Some(&right);
                return match (by_left, by_right) {
                    (true, false) => {
                        Choice::Interface(Operation::Scale { scalar_first: true }, right)
                    }
                    (false, true) => Choice::Interface(
                        Operation::Scale {
                            scalar_first: false,
                        },
                        left,
                    ),
                    _ => Choice::Refused(Some(left), Some(right)),
                };
            }
            (None, Some(ty)) => (ty, true),
            (Some(ty), None) => (ty, false),
            (None, None) => return Choice::BuiltIn(None, None),
        };
        let other = if scalar_first { lhs } else { rhs };
        if !self.has_no_suffix(other, scope) {
            return Choice::Interface(Operation::Mul, ty);
        }
        let scalar = self.scalar(&ty, span);
        if self.is_unsuffixed(other, scope) && scalar.is_some_and(|ty| super::is_numeric(&ty)) {
            Choice::Interface(Operation::Scale { scalar_first }, ty)
        } else if scalar_first {
            Choice::Refused(None, Some(ty))
        } else {
            Choice::Refused(Some(ty), None)
        }
    }

    pub(super) fn declared_operator(
        &mut self,
        op: BinOp,
        (lhs, rhs): (&Expr, &Expr),
        span: Span,
        expected: Option<&Type<N>>,
        flow: ExprFlow<'_, N>,
    ) -> Option<Option<ir::Expr<N>>> {
        if Operation::of(op).is_none() || !self.has_interfaces() {
            return None;
        }
        let left = (lhs, self.known_type(lhs, flow.scope));
        let right = (rhs, self.known_type(rhs, flow.scope));
        match self.choose(op, left, right, expected, flow.scope, span) {
            Choice::BuiltIn(..) => None,
            Choice::Interface(operation, ty) => {
                Some(self.operator_call(operation, ty, (lhs, rhs), span, flow))
            }
            Choice::Refused(left, right) => {
                self.refuse_product(left, right, span);
                Some(None)
            }
        }
    }

    fn refuse_product(&mut self, left: Option<Type<N>>, right: Option<Type<N>>, span: Span) {
        let shown = |ty: &Option<Type<N>>| match ty {
            Some(ty) => format!("`{}`", self.type_str(ty)),
            None => "an integer literal".to_string(),
        };
        let message = format!(
            "`*` is not defined on {} and {}",
            shown(&left),
            shown(&right)
        );
        let is_mutual = match (&left, &right) {
            (Some(left), Some(right)) => self.scalar(left, span).as_ref() == Some(right),
            _ => false,
        };
        let error = Diagnostic::error(codes::TYPE_MISMATCH, message, span);
        let named: Vec<_> = left.iter().chain(&right).collect();
        let error = self.with_declarations(error, &named);
        self.errors.push(error.with_help(if is_mutual {
            "each could be the scalar of the other, so call `Type::scale(k, x)`".to_string()
        } else {
            format!(
                "a product takes two values of one type, or a value and its `{MODULE}::{SCALAR}`"
            )
        }));
    }

    fn operator_interface(
        &mut self,
        operation: Operation,
        ty: &Type<N>,
        span: Span,
    ) -> Option<usize> {
        let name = operation.interface();
        let of = self.interface(name)?;
        if self.is_candidate(ty, of) {
            return Some(of);
        }
        let shown = self.type_str(ty);
        let message = format!(
            "`{}` is not defined on `{shown}`, which does not implement `{name}`",
            operation.symbol()
        );
        self.errors
            .push(Diagnostic::error(codes::TYPE_MISMATCH, message, span));
        None
    }

    fn record(&mut self, operation: Operation, span: Span) {
        if !N::SYMBOLIC {
            self.operator_calls.insert(span);
        } else if !self.definition.params.is_empty() {
            self.operations.insert(span, operation);
        }
    }

    fn operator_call(
        &mut self,
        operation: Operation,
        ty: Type<N>,
        (lhs, rhs): (&Expr, &Expr),
        span: Span,
        flow: ExprFlow<'_, N>,
    ) -> Option<ir::Expr<N>> {
        let ExprFlow { scope, edges } = flow;
        let of = self.operator_interface(operation, &ty, span)?;
        let (left, right) = match operation {
            Operation::Scale { scalar_first } => {
                let scalar = self.project(&ty, of, SCALAR, span)?;
                if scalar_first {
                    (scalar, ty.clone())
                } else {
                    (ty.clone(), scalar)
                }
            }
            _ => (ty.clone(), ty.clone()),
        };
        let l = self.check_expr(lhs, Some(left.clone()), scope, edges)?;
        let r = self.check_expr(rhs, Some(right.clone()), scope, edges)?;
        if ir::expr_type(&l) != left || ir::expr_type(&r) != right {
            return None;
        }
        self.record(operation, span);
        match operation {
            Operation::Add => self.interface_call((of, "add"), ty, vec![l, r], span, edges),
            Operation::Sub => {
                let additive = self.interface(ADDITIVE)?;
                let r = self.interface_call((of, "neg"), ty.clone(), vec![r], span, edges)?;
                self.interface_call((additive, "add"), ty, vec![l, r], span, edges)
            }
            Operation::Mul => self.interface_call((of, "mul"), ty, vec![l, r], span, edges),
            Operation::Neg => unreachable!("`-` with one operand is `declared_negation`"),
            Operation::Scale { scalar_first: true } => {
                self.interface_call((of, "scale"), ty, vec![l, r], span, edges)
            }
            Operation::Scale { .. } => {
                self.supplied_call((of, SCALE_LEFT), ty, vec![l, r], span, edges)
            }
            Operation::Div => self.supplied_call((of, DIVIDE), ty, vec![l, r], span, edges),
        }
    }

    pub(super) fn negates_declared(&self, operand: &ir::Expr<N>, span: Span) -> bool {
        self.has_interfaces()
            && (self.operations.contains_key(&span) || self.is_declared(&ir::expr_type(operand)))
    }

    pub(super) fn declared_negation(
        &mut self,
        operand: ir::Expr<N>,
        span: Span,
        edges: &mut Vec<Arc<str>>,
    ) -> Option<ir::Expr<N>> {
        let ty = ir::expr_type(&operand);
        let of = self.operator_interface(Operation::Neg, &ty, span)?;
        self.record(Operation::Neg, span);
        self.interface_call((of, "neg"), ty, vec![operand], span, edges)
    }

    pub(super) fn supplied_call(
        &mut self,
        (of, item): (usize, &str),
        ty: Type<N>,
        args: Vec<ir::Expr<N>>,
        span: Span,
        edges: &mut Vec<Arc<str>>,
    ) -> Option<ir::Expr<N>> {
        let module = self.trait_def(of).name.rsplit_once("::");
        let name = module.map_or_else(
            || item.to_string(),
            |(module, _)| format!("{module}::{item}"),
        );
        let &f = self.generic_fns.get(name.as_str())?;
        let bound = bindings(&f.generics, std::iter::once(Argument::Type(ty)));
        let (callee, signature) = self.function_instance(f, bound, span)?;
        if !N::SYMBOLIC {
            self.traits.push_full(span, name.clone());
            self.traits.reached.push((span, Callee::Declared(name)));
        }
        edges.push(callee.clone());
        Some(ir::Expr::Call {
            name: callee,
            args,
            ret: signature.ret,
            span,
        })
    }

    pub(super) fn equality_operator(
        &mut self,
        op: BinOp,
        ty: &Type<N>,
        (lhs, rhs): (ir::Expr<N>, ir::Expr<N>),
        span: Span,
        edges: &mut Vec<Arc<str>>,
    ) -> Option<ir::Expr<N>> {
        if self.is_equatable(ty) {
            return Some(compared(op, lhs, rhs, span));
        }
        let equal = self.equality(ty, lhs, rhs, span, edges)?;
        if !N::SYMBOLIC {
            self.operator_calls.insert(span);
        }
        Some(if op == BinOp::Eq {
            equal
        } else {
            ir::Expr::Unary {
                op: UnOp::Not,
                operand: Box::new(equal),
                ty: Type::Bool,
                span,
            }
        })
    }

    pub(super) fn equality(
        &mut self,
        ty: &Type<N>,
        lhs: ir::Expr<N>,
        rhs: ir::Expr<N>,
        span: Span,
        edges: &mut Vec<Arc<str>>,
    ) -> Option<ir::Expr<N>> {
        if self.is_equatable(ty) {
            return Some(compared(BinOp::Eq, lhs, rhs, span));
        }
        let is_whole = match ty {
            Type::Param(_) => true,
            Type::Struct(id) => self.is_opaque(*id),
            _ => false,
        };
        if is_whole {
            let equal = self.interface(EQUAL)?;
            return self.interface_call((equal, "equal"), ty.clone(), vec![lhs, rhs], span, edges);
        }
        if N::SYMBOLIC {
            return Some(compared(BinOp::Eq, lhs, rhs, span));
        }
        let name = self.supplied_function(ty, Purpose::Equal, span)?;
        edges.push(name.clone());
        Some(ir::Expr::Call {
            name,
            args: vec![lhs, rhs],
            ret: Type::Bool,
            span,
        })
    }

    /// The function that the language supplies for the parts of `ty`.
    pub(super) fn supplied_function(
        &mut self,
        ty: &Type<N>,
        purpose: Purpose,
        span: Span,
    ) -> Option<Arc<str>> {
        let key = (ty.clone(), purpose);
        if !self.supplied.contains_key(&key) {
            let is_part = !self.supplying.is_empty();
            self.supplying.push(key.clone());
            if is_part {
                return None;
            }
            // Types can nest more levels than the stack holds calls. A function whose parts need
            // another one is given up, and made again after that one.
            let first = self.traits.reached.len();
            let first_full = self.traits.full_len();
            while let Some((ty, purpose)) = self.supplying.last().cloned() {
                let waiting = self.supplying.len();
                if self.supply(&ty, purpose, span).is_some() {
                    self.supplying.pop();
                } else if self.supplying.len() == waiting {
                    self.supplying.clear();
                }
                self.traits.reached.truncate(first);
                if let Some(full) = &mut self.traits.full {
                    full.truncate(first_full);
                }
            }
        }
        let known = self.supplied.get(&key)?;
        let callee = known.reached.map(|id| (span, Callee::Supplied(id)));
        self.traits.reached.extend(callee);
        let (name, full) = (known.name.clone(), known.full.clone());
        for reached in full {
            self.traits.push_full(span, reached);
        }
        Some(name)
    }

    fn supply(&mut self, ty: &Type<N>, purpose: Purpose, span: Span) -> Option<()> {
        let of = self.interface(purpose.interface())?;
        let name: Arc<str> = format!(
            "<{} as {}>::{}",
            self.type_str(ty),
            self.trait_def(of).name,
            purpose.item()
        )
        .into();
        let first = self.traits.reached.len();
        let first_full = self.traits.full_len();
        let mut edges = Vec::new();
        let (params, ret, body) = match purpose {
            Purpose::Equal => {
                let params = [LHS, RHS].map(|p| (p.to_string(), ty.clone())).into();
                (
                    params,
                    Type::Bool,
                    self.compared_parts(ty, span, &mut edges)?,
                )
            }
            Purpose::Encode => self.encoded_parts(ty, of, span, &mut edges)?,
            Purpose::Decode => self.decoded_parts(ty, of, span, &mut edges)?,
        };
        let full: Vec<String> = self.traits.full.as_ref().map_or(Vec::new(), |full| {
            full[first_full..]
                .iter()
                .map(|(_, name)| name.clone())
                .collect()
        });
        let callees = self.traits.reached.drain(first..);
        let callees: Vec<_> = callees.map(|(_, callee)| callee).collect();
        let reached = (!callees.is_empty()).then(|| {
            self.traits.supplied.push(callees);
            self.traits.supplied.len() - 1
        });
        self.call_edges.insert(name.clone(), edges);
        self.fn_spans.insert(name.clone(), span);
        let signature = Signature {
            params: params.iter().map(|(_, ty)| ty.clone()).collect(),
            ret: ret.clone(),
        };
        self.fn_sigs.insert(name.clone(), signature);
        self.supplied_functions.push(ir::FuncDef {
            name: name.to_string(),
            args_at: None,
            params,
            ret,
            labels: ir::Labels::default(),
            contract: ir::Contract::default(),
            body: block(body),
            span: NOWHERE,
        });
        self.supplied.insert(
            (ty.clone(), purpose),
            Supplied {
                name,
                reached,
                full,
            },
        );
        Some(())
    }

    fn part_equality(
        &mut self,
        ty: &Type<N>,
        parts: [ir::Expr<N>; 2],
        site: Span,
        edges: &mut Vec<Arc<str>>,
    ) -> Option<ir::Expr<N>> {
        let [lhs, rhs] = parts;
        let mut equal = self.equality(ty, lhs, rhs, site, edges)?;
        if let ir::Expr::Call { span, .. } | ir::Expr::Binary { span, .. } = &mut equal {
            *span = NOWHERE;
        }
        Some(equal)
    }

    fn compared_parts(
        &mut self,
        ty: &Type<N>,
        site: Span,
        edges: &mut Vec<Arc<str>>,
    ) -> Option<Vec<ir::Stmt<N>>> {
        let whole = |name| local(name, ty.clone());
        let mut stmts = Vec::new();
        let same = ir::Stmt::Let {
            name: SAME.to_string(),
            mutable: true,
            ty: Type::Bool,
            label: None,
            value: boolean(true),
            span: NOWHERE,
        };
        if let Type::Array(elem, len) = ty {
            let word = Type::U(Bits::B64);
            let end = number(len.known()?, word.clone());
            let elements =
                self.compared_elements([LHS, RHS].map(whole), elem, word, end, site, edges)?;
            stmts.extend([same, elements]);
        } else if let Type::Struct(id) = ty {
            let def = self.structs[*id].clone();
            let field = |name, at: usize| ir::Expr::Field {
                base: Box::new(whole(name)),
                field: at,
                field_name: def.fields[at].0.clone(),
                ty: def.fields[at].1.clone(),
                span: NOWHERE,
            };
            let pair = |at| [LHS, RHS].map(|name| field(name, at));
            if def.is_enum() || def.vector().is_some() {
                let [a, b] = pair(0);
                let differs = compared(BinOp::Ne, a, b, NOWHERE);
                stmts.push(when(differs, vec![returned(boolean(false))]));
            }
            stmts.push(same);
            if let Some((elem, _)) = def.vector() {
                let word = def.fields[0].1.clone();
                let end = field(LHS, 0);
                stmts.push(self.compared_elements(pair(1), elem, word, end, site, edges)?);
            } else if def.is_enum() {
                for (at, variant) in def.variants.iter().enumerate() {
                    let mut payload = Vec::with_capacity(variant.fields.len());
                    for part in variant.fields.clone() {
                        let ty = &def.fields[part].1;
                        payload.push(narrowed(self.part_equality(ty, pair(part), site, edges)?));
                    }
                    if !payload.is_empty() {
                        let tag = number(at as u64, def.fields[0].1.clone());
                        stmts.push(when(
                            compared(BinOp::Eq, field(LHS, 0), tag, NOWHERE),
                            payload,
                        ));
                    }
                }
            } else {
                for (at, (_, ty)) in def.fields.iter().enumerate() {
                    stmts.push(narrowed(self.part_equality(ty, pair(at), site, edges)?));
                }
            }
        }
        stmts.push(returned(local(SAME, Type::Bool)));
        Some(stmts)
    }

    fn compared_elements(
        &mut self,
        arrays: [ir::Expr<N>; 2],
        elem: &Type<N>,
        word: Type<N>,
        end: ir::Expr<N>,
        site: Span,
        edges: &mut Vec<Arc<str>>,
    ) -> Option<ir::Stmt<N>> {
        let pair = arrays.map(|array| ir::Expr::Index {
            base: Box::new(array),
            index: Box::new(local(INDEX, word.clone())),
            ty: elem.clone(),
            span: NOWHERE,
        });
        let equal = self.part_equality(elem, pair, site, edges)?;
        Some(ir::Stmt::For {
            var: INDEX.to_string(),
            start: number(0, word.clone()),
            ty: word,
            end,
            body: block(vec![narrowed(equal)]),
            span: NOWHERE,
        })
    }

    pub(super) fn named_supplies(&self) -> impl Iterator<Item = NamedInstance<N>> {
        (self.supplied.iter()).map(|((ty, purpose), supplied)| NamedInstance {
            name: supplied.name.clone(),
            item: purpose.instance_item().to_string(),
            args: vec![Argument::Type(ty.clone())],
        })
    }
}
