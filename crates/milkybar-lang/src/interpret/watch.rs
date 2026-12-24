use crate::ir::{self, BinOp, UnOp};
use crate::preview::group;
use crate::span::Span;
use crate::types::Type;
use crate::value::Value;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PartKind {
    And,
    Or,
    Not,
    Compare(BinOp),
    /// A call of the function with this name.
    Call(String),
    /// Any other expression that gives a `bool`.
    Value,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PartResult {
    NotRun,
    /// The run ended inside this part.
    Stopped,
    Is(bool),
}

/// An operand of a comparison or an argument of a call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Side {
    pub span: Span,
    pub ty: Type,
    /// None if the run did not evaluate it to the end.
    pub value: Option<Value>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Part {
    pub kind: PartKind,
    pub span: Span,
    pub result: PartResult,
    /// The parts of this one, by their index.
    pub of: Vec<usize>,
    pub sides: Vec<Side>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Evaluation {
    /// How often the assertion was evaluated before.
    pub round: usize,
    /// The whole condition first, and each part before those in it.
    pub parts: Vec<Part>,
}

/// What an assertion evaluated.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Evaluated {
    pub assertion: Span,
    pub times: usize,
    /// In their order. The last one is here even if others were left out.
    pub evaluations: Vec<Evaluation>,
}

pub(super) trait Watch<'p> {
    const ON: bool;

    fn begin(&mut self, program: &ir::Program, cond: &'p ir::Expr, assertion: Span, depth: u32);
    fn wants(&self, e: &ir::Expr, depth: u32) -> bool;
    fn start(&mut self, e: &ir::Expr) -> usize;
    fn done(&mut self, at: usize, value: &Value);
    fn end(&mut self);
}

pub(super) struct Unwatched;

impl<'p> Watch<'p> for Unwatched {
    const ON: bool = false;

    fn begin(&mut self, _: &ir::Program, _: &'p ir::Expr, _: Span, _: u32) {}

    fn wants(&self, _: &ir::Expr, _: u32) -> bool {
        false
    }

    fn start(&mut self, _: &ir::Expr) -> usize {
        0
    }

    fn done(&mut self, _: usize, _: &Value) {}

    fn end(&mut self) {}
}

#[derive(Clone, Copy)]
enum Slot {
    Part(usize),
    Side(usize, usize),
}

/// Watches the assertions at some spans in the function that a run starts with.
pub(super) struct Watching<'p, 'a> {
    assertions: &'a [Span],
    /// The most evaluations of an assertion to keep, at least one.
    limit: usize,
    current: Option<Span>,
    parts: Vec<Part>,
    open: Vec<(&'p ir::Expr, Slot, bool)>,
    pub evaluated: Vec<Evaluated>,
}

pub(super) const ENTRY_DEPTH: u32 = 1;

impl<'p, 'a> Watching<'p, 'a> {
    pub fn new(assertions: &'a [Span], limit: usize) -> Self {
        Self {
            assertions,
            limit: limit.max(1),
            current: None,
            parts: Vec::new(),
            open: Vec::new(),
            evaluated: Vec::new(),
        }
    }

    fn add(&mut self, program: &ir::Program, e: &'p ir::Expr) -> usize {
        let at = self.parts.len();
        let inner = released(e);
        let (kind, parts, sides) = split(program, inner);
        self.open.push((e, Slot::Part(at), true));
        for (n, side) in sides.iter().enumerate() {
            self.open.push((*side, Slot::Side(at, n), true));
        }
        let side = |e: &ir::Expr| Side {
            span: e.span(),
            ty: ir::expr_type(e),
            value: None,
        };
        self.parts.push(Part {
            kind,
            span: inner.span(),
            result: PartResult::NotRun,
            of: Vec::new(),
            sides: sides.into_iter().map(side).collect(),
        });
        for part in parts {
            let part = self.add(program, part);
            self.parts[at].of.push(part);
        }
        at
    }
}

fn released(mut e: &ir::Expr) -> &ir::Expr {
    while let ir::Expr::Declassify { value, .. } = e {
        e = value;
    }
    e
}

type Split<'p> = (PartKind, Vec<&'p ir::Expr>, Vec<&'p ir::Expr>);

fn split<'p>(program: &ir::Program, e: &'p ir::Expr) -> Split<'p> {
    match e {
        ir::Expr::Binary {
            op: op @ (BinOp::And | BinOp::Or),
            lhs,
            rhs,
            ..
        } => {
            let kind = if *op == BinOp::And {
                PartKind::And
            } else {
                PartKind::Or
            };
            (kind, vec![lhs, rhs], Vec::new())
        }
        ir::Expr::Binary { op, lhs, rhs, .. } if op.is_comparison() => {
            (PartKind::Compare(*op), Vec::new(), vec![lhs, rhs])
        }
        ir::Expr::Unary {
            op: UnOp::Not,
            operand,
            span,
            ..
        } => match equality(program, operand) {
            Some(sides) if operand.span() == *span => {
                (PartKind::Compare(BinOp::Ne), Vec::new(), sides)
            }
            _ => (PartKind::Not, vec![operand], Vec::new()),
        },
        ir::Expr::Call { name, args, .. } => equality(program, e).map_or_else(
            || {
                let args = args.iter().collect();
                (PartKind::Call(name.to_string()), Vec::new(), args)
            },
            |sides| (PartKind::Compare(BinOp::Eq), Vec::new(), sides),
        ),
        ir::Expr::Builtin { builtin, args, .. } => {
            let kind = PartKind::Call(builtin.name().to_string());
            (kind, Vec::new(), args.iter().collect())
        }
        _ => (PartKind::Value, Vec::new(), Vec::new()),
    }
}

/// The operands of an `==` that the checker made a call.
fn equality<'p>(program: &ir::Program, e: &'p ir::Expr) -> Option<Vec<&'p ir::Expr>> {
    let ir::Expr::Call {
        name, args, span, ..
    } = e
    else {
        return None;
    };
    let is_equality = group::member(name) == Some("equal") || program.operator_calls.contains(span);
    (is_equality && args.len() == 2).then(|| args.iter().collect())
}

impl<'p> Watch<'p> for Watching<'p, '_> {
    const ON: bool = true;

    fn begin(&mut self, program: &ir::Program, cond: &'p ir::Expr, assertion: Span, depth: u32) {
        if depth == ENTRY_DEPTH && self.assertions.contains(&assertion) {
            self.current = Some(assertion);
            self.add(program, cond);
        }
    }

    fn wants(&self, e: &ir::Expr, depth: u32) -> bool {
        let is_open = |(open, _, waits): &(&ir::Expr, Slot, bool)| *waits && std::ptr::eq(*open, e);
        depth == ENTRY_DEPTH && self.open.iter().any(is_open)
    }

    fn start(&mut self, e: &ir::Expr) -> usize {
        let mut open = self.open.iter();
        let at = (open.position(|(open, ..)| std::ptr::eq(*open, e))).expect("`wants` found it");
        self.open[at].2 = false;
        if let Slot::Part(part) = self.open[at].1 {
            self.parts[part].result = PartResult::Stopped;
        }
        at
    }

    fn done(&mut self, at: usize, value: &Value) {
        match (self.open[at].1, value) {
            (Slot::Part(part), Value::Bool(holds)) => {
                self.parts[part].result = PartResult::Is(*holds);
            }
            (Slot::Part(_), _) => {}
            (Slot::Side(part, side), value) => {
                self.parts[part].sides[side].value = Some(value.clone());
            }
        }
    }

    fn end(&mut self) {
        let Some(assertion) = self.current.take() else {
            return;
        };
        self.open.clear();
        let parts = std::mem::take(&mut self.parts);
        let known = self.evaluated.iter().position(|e| e.assertion == assertion);
        let known = known.unwrap_or_else(|| {
            self.evaluated.push(Evaluated {
                assertion,
                times: 0,
                evaluations: Vec::new(),
            });
            self.evaluated.len() - 1
        });
        let evaluated = &mut self.evaluated[known];
        if evaluated.evaluations.len() == self.limit {
            evaluated.evaluations.pop();
        }
        evaluated.evaluations.push(Evaluation {
            round: evaluated.times,
            parts,
        });
        evaluated.times += 1;
    }
}

/// The operands of the comparisons in a condition and the arguments of its calls.
pub fn condition_sides<'p>(program: &ir::Program, cond: &'p ir::Expr) -> Vec<&'p ir::Expr> {
    let (_, parts, mut sides) = split(program, released(cond));
    for part in parts {
        sides.extend(condition_sides(program, part));
    }
    sides
}
