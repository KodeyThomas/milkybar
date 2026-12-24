use std::num::NonZero;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread::{self, ScopedJoinHandle};

use milkybar_lang::ast::{Block, Contract, FuncDef, Generics, Stmt};
use milkybar_lang::pretty::binop_str;
use milkybar_lang::value::Value;
use milkybar_lang::{
    Evaluated, Evaluation, Part, PartKind, PartResult, SourceMap, Span, call_function,
    call_function_watched, condition_sides, ir,
};

use super::repr::Target;
use super::{At, NOGROUP, Repr, UNLIMITED, bytes};
use crate::debug::Failure;
use crate::drive::{byte_arrays, halted};
use crate::events::Halt;
use crate::plan::{Program, Types, source_type};

const ENCODER: &str = "$shown";
const VALUE: &str = "value";
const OUT: &str = "out";
const UNENCODED: &str = "a value without an encoding";

/// The most evaluations of an assertion to keep for a call of an entry.
pub const MAX_ROUNDS: usize = 64;

/// The bytes that a message would have for a value, or what it is if it has none.
pub type Shown = Result<Vec<u8>, &'static str>;

/// An operand of a comparison or an argument of a call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Side {
    pub span: Span,
    /// As the source names it.
    pub ty: String,
    /// Whether it may depend on a secret.
    pub secret: bool,
    /// None if the program did not evaluate it to the end.
    pub value: Option<Shown>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Judged {
    pub kind: PartKind,
    /// A comparison as it is written, or the function that a call names.
    pub operator: Option<String>,
    pub span: Span,
    pub result: PartResult,
    /// The parts of this one, by their index.
    pub of: Vec<usize>,
    pub sides: Vec<Side>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Round {
    pub round: usize,
    /// The whole condition first, and each part before those in it.
    pub parts: Vec<Judged>,
}

/// What an assertion compared in a call of an entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Compared {
    /// By its index in `Plan::assertions`.
    pub assertion: usize,
    pub total: usize,
    /// In their order. The last one is here even if others were left out.
    pub evaluations: Vec<Round>,
}

/// A call of an entry that the VM ran, with the assertions that it came to by their index.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ended<'a> {
    pub symbol: &'a str,
    pub args: &'a [Vec<u8>],
    pub outcome: &'a Result<Vec<u8>, (Failure, Span)>,
    pub reached: &'a [usize],
}

/// The stack of the main thread of a command.
const STACK: usize = 8 << 20;

/// Runs entries on the interpreter to tell what their assertions compared. The VM keeps the
/// authority: a call on which the two do not agree tells nothing.
pub struct Comparisons<'a> {
    sources: &'a SourceMap,
    code: ir::Program,
    encoders: ir::Program,
    types: Vec<(ir::Type, String, Option<Repr>)>,
    assertions: Vec<Span>,
    public: &'a [Span],
}

impl Program {
    /// `code` is the program that was lowered: `Direct::program` or `Program::replay_code`. None if
    /// the protocol has handlers or if there is no protocol.
    pub fn comparisons(&self, code: ir::Program) -> Result<Option<Comparisons<'_>>, String> {
        let Some(plan) = &self.plan else {
            return Ok(None);
        };
        let assertions: Vec<_> = plan.assertions().iter().map(|a| a.span).collect();
        let types = Types::new(self.checked.protocol.as_ref(), &code);
        let mut found: Vec<(ir::Type, String, Option<Repr>)> = Vec::new();
        for function in &code.funcs {
            conditions(&function.body.stmts, &assertions, &mut |cond| {
                for side in condition_sides(&code, cond) {
                    let ty = ir::expr_type(side);
                    if found.iter().any(|(known, ..)| *known == ty) {
                        continue;
                    }
                    let repr = Repr::of(&ty, types.program, types.curve).ok();
                    let name = source_type(&code, &ty);
                    found.push((ty, name, repr));
                }
            });
        }
        let encoders = (found.iter().enumerate())
            .filter_map(|(id, (_, _, repr))| Some(encoder(id, repr.as_ref()?)))
            .collect();
        let encoders = (self.checked.with_items(Vec::new(), encoders))
            .map_err(|errors| errors[0].message.clone())?;
        Ok(Some(Comparisons {
            sources: &self.sources,
            encoders,
            types: found,
            assertions,
            public: &plan.flow.public_sides,
            code,
        }))
    }
}

fn conditions<'p>(stmts: &'p [ir::Stmt], at: &[Span], found: &mut impl FnMut(&'p ir::Expr)) {
    for stmt in stmts {
        match stmt {
            ir::Stmt::Assert { cond, span, .. } if at.contains(span) => found(cond),
            ir::Stmt::Block(block) => conditions(&block.stmts, at, found),
            ir::Stmt::For { body, .. } => conditions(&body.stmts, at, found),
            ir::Stmt::If { then, els, .. } => {
                conditions(&then.stmts, at, found);
                if let Some(els) = els {
                    conditions(std::slice::from_ref(&**els), at, found);
                }
            }
            _ => {}
        }
    }
}

fn encoder_name(id: usize) -> String {
    format!("{ENCODER}::{id}")
}

/// A function from a value to its bytes in a buffer of a message.
fn encoder(id: usize, repr: &Repr) -> FuncDef {
    let at = At(Span::new(0, 0));
    let sent = bytes(NOGROUP.wire_len(repr.sent()));
    let mut stmts = vec![at.declare(OUT, at.zeros(NOGROUP.wire_len(repr.sent())))];
    let to = Target::Wire {
        path: &[OUT],
        reason: None,
    };
    repr.encode(at, at.path(&[VALUE]), to, &0.into(), &mut stmts);
    stmts.push(Stmt::Return {
        value: Some(at.path(&[OUT])),
        span: at.0,
    });
    FuncDef {
        public: false,
        name: encoder_name(id),
        owner: None,
        generics: Generics::default(),
        params: vec![at.param(VALUE, repr.ty())],
        ret: sent,
        contract: Contract::default(),
        body: Block { stmts, span: at.0 },
        span: at.0,
    }
}

impl Comparisons<'_> {
    /// As `of` for each of `calls`, on all cores. Equal calls run once, since this takes much longer
    /// than the VM.
    pub fn all(&self, calls: &[Ended]) -> Vec<Option<Vec<Compared>>> {
        let mut distinct = Vec::new();
        let mut places = Vec::with_capacity(calls.len());
        for call in calls {
            let known = distinct.iter().position(|known| known == call);
            places.push(known.unwrap_or(distinct.len()));
            if known.is_none() {
                distinct.push(*call);
            }
        }
        let next = AtomicUsize::new(0);
        let work = || {
            let mut found = Vec::new();
            while let Some(call) = distinct.get(next.fetch_add(1, Ordering::Relaxed)) {
                let args: Vec<&[u8]> = call.args.iter().map(Vec::as_slice).collect();
                let compared = self.of(call.symbol, &args, call.outcome, call.reached);
                found.push((*call, compared));
            }
            found
        };
        let cores = thread::available_parallelism().map_or(1, NonZero::get);
        let found: Vec<_> = thread::scope(|scope| {
            let workers: Vec<_> = (0..cores.min(distinct.len()))
                .map(|_| {
                    let builder = thread::Builder::new().stack_size(STACK);
                    builder.spawn_scoped(scope, work).expect("a thread starts")
                })
                .collect();
            let found = workers.into_iter().map(ScopedJoinHandle::join);
            found
                .flat_map(|found| found.expect("no call panics"))
                .collect()
        });
        let compared = |place: usize| {
            let own = found.iter().find(|(call, _)| *call == distinct[place]);
            own.and_then(|(_, compared)| compared.clone())
        };
        places.into_iter().map(compared).collect()
    }

    /// What the assertions compared in a call that the VM ran with this `outcome` and that came to
    /// the `reached` ones, or none if the interpreter does not come to the same.
    pub fn of(
        &self,
        symbol: &str,
        args: &[&[u8]],
        outcome: &Result<Vec<u8>, (Failure, Span)>,
        reached: &[usize],
    ) -> Option<Vec<Compared>> {
        if reached.is_empty() {
            return Some(Vec::new());
        }
        let (result, evaluated) = call_function_watched(
            &self.code,
            symbol,
            byte_arrays(args),
            &UNLIMITED,
            &self.assertions,
            MAX_ROUNDS,
        );
        let agrees = match (halted(&self.code, symbol, result), outcome) {
            (Ok(own), Ok(out)) => own == *out,
            (Err(Halt::Rejected(own)), Err((Failure::Rejected, at)))
            | (Err(Halt::Trapped(own)), Err((Failure::Trapped, at))) => own == *at,
            _ => false,
        };
        let index = |e: &Evaluated| self.assertions.iter().position(|at| *at == e.assertion);
        let ran: Vec<_> = evaluated.iter().filter_map(index).collect();
        if !agrees || ran != reached {
            return None;
        }
        let compared = ran.into_iter().zip(evaluated);
        let compared = compared.map(|(assertion, evaluated)| Compared {
            assertion,
            total: evaluated.times,
            evaluations: evaluated
                .evaluations
                .into_iter()
                .map(|e| self.round(e))
                .collect(),
        });
        Some(compared.collect())
    }

    fn round(&self, evaluation: Evaluation) -> Round {
        Round {
            round: evaluation.round,
            parts: evaluation
                .parts
                .into_iter()
                .map(|p| self.judged(p))
                .collect(),
        }
    }

    fn judged(&self, part: Part) -> Judged {
        let operator = match &part.kind {
            PartKind::Compare(op) => Some(binop_str(*op).to_string()),
            PartKind::Call(name) => Some(self.called(part.span, name)),
            PartKind::And | PartKind::Or | PartKind::Not | PartKind::Value => None,
        };
        let sides = part.sides.into_iter().map(|side| {
            let known = self.types.iter().position(|(ty, ..)| *ty == side.ty);
            let id = known.expect("`comparisons` found the types of all sides");
            Side {
                span: side.span,
                ty: self.types[id].1.clone(),
                secret: !self.public.contains(&side.span),
                value: side.value.map(|value| self.shown(id, value)),
            }
        });
        Judged {
            operator,
            span: part.span,
            result: part.result,
            of: part.of,
            sides: sides.collect(),
            kind: part.kind,
        }
    }

    /// The function of a call as it is written.
    fn called(&self, span: Span, name: &str) -> String {
        let (base, _, text) = self.sources.file(span.start);
        let written = text.get(span.start - base..span.end.saturating_sub(base));
        let written = written.and_then(|text| Some(text.split_once('(')?.0.trim()));
        written
            .filter(|text| !text.is_empty())
            .unwrap_or(name)
            .to_string()
    }

    fn shown(&self, id: usize, value: Value) -> Shown {
        if let Value::Bytes(bytes) = value {
            return Ok(bytes);
        }
        let repr = self.types[id].2.as_ref().ok_or(UNENCODED)?;
        let name = encoder_name(id);
        let wire = call_function(&self.encoders, &name, vec![value], &UNLIMITED);
        match halted(&self.encoders, &name, wire) {
            Ok(wire) => repr.encoding().pack(&wire).ok_or(UNENCODED),
            Err(Halt::Rejected(_)) if matches!(repr, Repr::Point(_)) => Err("the identity point"),
            Err(_) => Err(UNENCODED),
        }
    }
}
