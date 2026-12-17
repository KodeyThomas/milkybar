//! Honest-verifier zero-knowledge (HVZK) checking for 3-move sigma protocols (v1).
//!
//! This module implements a deliberately narrow, default-deny checker for the
//! interactive Schnorr-style shape used by `examples/schnorr.mb`:
//!
//! * exactly two roles (the goal owner prover and a distinct verifier), one
//!   Ristretto255 group, no `threat` block, and exactly one `verify` block
//!   scoped to the verifier with one linear group assertion;
//! * a prover role containing only a direct `secret w = random(Scalar)` and a
//!   `public X = w * G` (either multiplication order), with the verifier
//!   knowing only `P.X`;
//! * exactly three steps: a prover commit block (`nonce k = random(Scalar); let
//!   R = k * G;`) and send `P -> V: R`; a verifier challenge block (`let c =
//!   random(Scalar);`) and send `V -> P: c`; a prover response block with a
//!   single binding `let s = a * k + b * c * w` (nonzero scalar coefficients
//!   `a`, `b`, up to commutativity) and send `P -> V: s`; and
//! * a verifier assertion that is linear in `s * G`, `R`, `c * X` (plus
//!   optionally cancelling constant `G`/`X` terms) and solvable for `R`.
//!
//! The checker also proves symbolically that the normalized response and
//! verify equation are consistent with `R = k * G` and `X = w * G` for all
//! prover nonces/challenges/witnesses (so the linear solve of the verify
//! equation for `R` is the right simulator). It builds that simulator
//! symbolically, rewrites it into a protocol AST, runs it through
//! `crate::runtime::run`, and checks that simulated transcripts have the same
//! wire structure/verify asserts as honest transcripts and satisfy the verify
//! equation on concrete values. Honest and simulated runs are repeated for
//! statistical consistency, nonce-reuse, and response/witness correlation
//! checks.
//!
//! # Default-deny and limits
//!
//! Anything outside the exact v1 textbook shape is rejected without guessing:
//! derived/constant/verifier-chosen witnesses, unexpected binding kinds,
//! extra role items, `knows` imports, `threat` blocks, extra roles, extra
//! messages, extra/global/prover `verify` blocks, malformed step blocks, and
//! non-linear verification all return [`ZkVerdict::NotApplicable`] or
//! [`ZkVerdict::NotSimulatable`], never a pass. Fixed/reused nonces that mask
//! the witness, direct witness sends, and observable (sent, `knows`, or
//! qualified) unmasked witness-derived scalar bindings are rejected as
//! [`ZkVerdict::NotSimulatable`]; private unsent bindings outside the shape
//! default-deny as [`ZkVerdict::NotApplicable`].
//!
//! [`ZkVerdict::Simulatable`] means only that a simulator was constructed and
//! executed to produce accepting transcripts with the same wire structure and
//! verify assertions as honest executions under the tested shape, and that the
//! finite consistency, correlation, and nonce-reuse checks passed. It is
//! **not** a proof of computational indistinguishability, simulation
//! soundness, extractability/soundness, zero knowledge against malicious or
//! aborting verifiers, or security of non-interactive/Fiat-Shamir transforms.
//! The statistical checks are finite sanity checks, not cryptographic
//! reductions.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use curve25519_dalek::constants::RISTRETTO_BASEPOINT_POINT;
use curve25519_dalek::ristretto::RistrettoPoint;
use curve25519_dalek::scalar::Scalar;
use curve25519_dalek::traits::Identity;
use rand_core::{CryptoRng, RngCore};

use crate::ast::*;
use crate::runtime::{RunOptions, RunReport, Value, run};
use crate::span::Span;

/// Number of honest and simulated trials used for the statistical checks.
const TRIALS: usize = 128;

/// Bitwise correlation threshold above which the honest response is considered
/// correlated with the witness. With 128 independent trials this is far outside
/// finite-sample noise while still catching direct linear leaks.
const CORRELATION_THRESHOLD: f64 = 0.65;

/// The result of checking one `goal zero_knowledge Owner.var;` declaration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ZkVerdict {
    /// The protocol matched the exact v1 textbook 3-move sigma shape, the
    /// symbolic solve of the verify equation was proved consistent with the
    /// normalized response, simulated executions produced accepting
    /// transcripts with the same wire structure and verify assertions as
    /// honest transcripts, and the finite statistical / nonce-reuse checks
    /// passed.
    ///
    /// `simulator` is a human-readable description of the solved simulator
    /// (including the equation solved for the commitment); `trials` is the
    /// number of honest executions and, separately, simulated executions that
    /// were run. This does **not** prove computational indistinguishability,
    /// simulation soundness, extractability, malicious-verifier zero
    /// knowledge, or Fiat-Shamir security.
    Simulatable { simulator: String, trials: usize },
    /// The protocol matched the v1 textbook shape closely enough to prove a
    /// concrete honesty/leak failure: a fixed or reused nonce masking the
    /// witness, a direct witness send, or an observable witness-derived scalar
    /// binding outside a masked response. This is never a pass.
    NotSimulatable { reason: String },
    /// The protocol or goal is outside the exact v1 textbook shape (for
    /// example Fiat-Shamir, extra messages/bindings/knows/threat/verify
    /// blocks, derived or constant witnesses, non-linear verification, or
    /// malformed steps), so no claim is made. This is never a pass.
    NotApplicable { reason: String },
}

impl ZkVerdict {
    /// Returns true only for [`ZkVerdict::Simulatable`].
    pub fn is_simulatable(&self) -> bool {
        matches!(self, ZkVerdict::Simulatable { .. })
    }
}

/// Check whether the protocol's `zero_knowledge` goal for `goal` is
/// honest-verifier simulatable in the restricted v1 sigma-protocol sense.
///
/// `goal` should normally be a `GoalDecl` whose kind is
/// `GoalKind::ZeroKnowledge { owner, var }`; any other goal kind returns
/// [`ZkVerdict::NotApplicable`]. The function uses `rng` for all honest and
/// simulated executions and never panics on malformed/unsupported protocols.
///
/// See the module documentation for exactly what a `Simulatable` verdict does
/// and does not prove and for the default-deny shape rules.
pub fn check_zero_knowledge<R: RngCore + CryptoRng>(
    proto: &Protocol,
    goal: &GoalDecl,
    rng: &mut R,
) -> ZkVerdict {
    match check_inner(proto, goal, rng) {
        Ok(verdict) => verdict,
        Err(stop) => stop.into_verdict(),
    }
}

#[derive(Debug)]
enum Stop {
    NotApplicable(String),
    NotSimulatable(String),
}

impl Stop {
    fn app(reason: impl Into<String>) -> Self {
        Stop::NotApplicable(reason.into())
    }

    fn sim(reason: impl Into<String>) -> Self {
        Stop::NotSimulatable(reason.into())
    }

    fn into_verdict(self) -> ZkVerdict {
        match self {
            Stop::NotApplicable(reason) => ZkVerdict::NotApplicable { reason },
            Stop::NotSimulatable(reason) => ZkVerdict::NotSimulatable { reason },
        }
    }
}

type CheckResult = Result<ZkVerdict, Stop>;

// ---------------------------------------------------------------------------
// AST records and small expression helpers
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct BindRec {
    role: String,
    name: String,
    kind: BindingKind,
    ty: Option<String>,
    value: Expr,
    role_level: bool,
}

#[derive(Clone)]
struct SendRec {
    from: String,
    to: String,
    var: String,
}

fn collect_bindings_and_sends(
    proto: &Protocol,
    prover: &str,
    verifier: &str,
) -> Result<(Vec<BindRec>, Vec<SendRec>), Stop> {
    let mut binds = Vec::new();
    let mut sends = Vec::new();

    for role in &proto.roles {
        for item in &role.items {
            if let RoleItem::Binding(b) = item {
                binds.push(BindRec {
                    role: role.name.name.clone(),
                    name: b.name.name.clone(),
                    kind: b.kind,
                    ty: b.ty.as_ref().map(|t| t.name.clone()),
                    value: b.value.clone(),
                    role_level: true,
                });
            }
        }
    }

    for step in &proto.steps {
        for item in &step.items {
            match item {
                StepItem::RoleBlock(rb) => {
                    if rb.role.name != prover && rb.role.name != verifier {
                        return Err(Stop::app(format!(
                            "step references role `{}` which is not one of the two declared roles",
                            rb.role.name
                        )));
                    }
                    for stmt in &rb.stmts {
                        if let LocalStmt::Binding(b) = stmt {
                            binds.push(BindRec {
                                role: rb.role.name.clone(),
                                name: b.name.name.clone(),
                                kind: b.kind,
                                ty: b.ty.as_ref().map(|t| t.name.clone()),
                                value: b.value.clone(),
                                role_level: false,
                            });
                        }
                    }
                }
                StepItem::Send(s) => {
                    if s.from.name != prover && s.from.name != verifier {
                        return Err(Stop::app(format!(
                            "send references role `{}` which is not one of the two declared roles",
                            s.from.name
                        )));
                    }
                    if s.to.name != prover && s.to.name != verifier {
                        return Err(Stop::app(format!(
                            "send target role `{}` is not one of the two declared roles",
                            s.to.name
                        )));
                    }
                    for var in &s.vars {
                        sends.push(SendRec {
                            from: s.from.name.clone(),
                            to: s.to.name.clone(),
                            var: var.name.clone(),
                        });
                    }
                }
            }
        }
    }

    let mut seen = BTreeSet::new();
    for b in &binds {
        if !seen.insert((b.role.clone(), b.name.clone())) {
            return Err(Stop::app(format!(
                "variable `{}` is bound more than once in role `{}`",
                b.name, b.role
            )));
        }
    }

    Ok((binds, sends))
}

fn is_random_scalar(expr: &Expr) -> bool {
    matches!(
        &expr.kind,
        ExprKind::Call { callee, args }
            if callee.name == "random"
                && args.len() == 1
                && matches!(&args[0].kind, ExprKind::Ident(t) if t == "Scalar")
    )
}

fn expr_scaled_point(expr: &Expr, generator: &str) -> Option<String> {
    let ExprKind::Binary {
        op: BinaryOp::Mul,
        left,
        right,
    } = &expr.kind
    else {
        return None;
    };
    match (&left.kind, &right.kind) {
        (ExprKind::Ident(k), ExprKind::Ident(g)) if g == generator => Some(k.clone()),
        (ExprKind::Ident(g), ExprKind::Ident(k)) if g == generator => Some(k.clone()),
        _ => None,
    }
}

fn collect_idents(expr: &Expr, out: &mut BTreeSet<String>) {
    match &expr.kind {
        ExprKind::Ident(n) => {
            out.insert(n.clone());
        }
        ExprKind::Qualified { .. } | ExprKind::Int(_) | ExprKind::String(_) | ExprKind::Bool(_) => {
        }
        ExprKind::Unary { expr, .. } => collect_idents(expr, out),
        ExprKind::Binary { left, right, .. } => {
            collect_idents(left, out);
            collect_idents(right, out);
        }
        ExprKind::Call { args, .. } => {
            for a in args {
                collect_idents(a, out);
            }
        }
    }
}

fn ty_is(ty: &Option<Ident>, expected: &str) -> bool {
    ty.as_ref().is_none_or(|t| t.name == expected)
}

fn ensure_distinct(names: &[&str]) -> Result<(), Stop> {
    let mut seen = BTreeSet::new();
    for n in names {
        if !seen.insert(*n) {
            return Err(Stop::app(format!(
                "sigma-shape role/variable/generator name `{n}` collides with another name; v1 requires distinct names"
            )));
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Linear forms for the response and the verify equation
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum Basis {
    /// Commitment point variable `R`.
    R,
    /// `s * G` (linear in the response scalar times the generator).
    Sg,
    /// `c * X` (linear in the challenge scalar times the public statement).
    Cx,
    /// Constant multiple of the generator `G`.
    G,
    /// Constant multiple of the public statement `X`.
    X,
}

#[derive(Clone, Debug, Default)]
struct PointLin {
    terms: HashMap<Basis, Scalar>,
}

impl PointLin {
    fn add_term(&mut self, basis: Basis, coef: Scalar) {
        if coef == Scalar::ZERO {
            return;
        }
        let entry = self.terms.entry(basis).or_insert(Scalar::ZERO);
        *entry += coef;
        if *entry == Scalar::ZERO {
            self.terms.remove(&basis);
        }
    }

    fn add(&self, other: &PointLin) -> PointLin {
        let mut out = self.clone();
        for (b, c) in &other.terms {
            out.add_term(*b, *c);
        }
        out
    }

    fn sub(&self, other: &PointLin) -> PointLin {
        let mut out = self.clone();
        for (b, c) in &other.terms {
            out.add_term(*b, -*c);
        }
        out
    }

    fn neg(&self) -> PointLin {
        PointLin {
            terms: self.terms.iter().map(|(b, c)| (*b, -*c)).collect(),
        }
    }

    fn get(&self, basis: Basis) -> Scalar {
        self.terms.get(&basis).copied().unwrap_or(Scalar::ZERO)
    }
}

#[derive(Clone, Debug, Default)]
struct ScalarLin {
    constant: Scalar,
    response: Scalar,
    challenge: Scalar,
}

impl ScalarLin {
    fn is_constant(&self) -> bool {
        self.response == Scalar::ZERO && self.challenge == Scalar::ZERO
    }

    fn add(&self, other: &ScalarLin) -> ScalarLin {
        ScalarLin {
            constant: self.constant + other.constant,
            response: self.response + other.response,
            challenge: self.challenge + other.challenge,
        }
    }

    fn sub(&self, other: &ScalarLin) -> ScalarLin {
        ScalarLin {
            constant: self.constant - other.constant,
            response: self.response - other.response,
            challenge: self.challenge - other.challenge,
        }
    }

    fn neg(&self) -> ScalarLin {
        ScalarLin {
            constant: -self.constant,
            response: -self.response,
            challenge: -self.challenge,
        }
    }

    fn scale(&self, factor: Scalar) -> ScalarLin {
        ScalarLin {
            constant: self.constant * factor,
            response: self.response * factor,
            challenge: self.challenge * factor,
        }
    }
}

struct VerifyNames<'a> {
    r: &'a str,
    c: &'a str,
    s: &'a str,
    x: &'a str,
    g: &'a str,
}

fn parse_scalar_lin(expr: &Expr, names: &VerifyNames<'_>) -> Option<ScalarLin> {
    match &expr.kind {
        ExprKind::Ident(n) if n == names.s => Some(ScalarLin {
            response: Scalar::ONE,
            ..Default::default()
        }),
        ExprKind::Ident(n) if n == names.c => Some(ScalarLin {
            challenge: Scalar::ONE,
            ..Default::default()
        }),
        ExprKind::Int(v) => Some(ScalarLin {
            constant: Scalar::from(*v),
            ..Default::default()
        }),
        ExprKind::Unary {
            op: UnaryOp::Neg,
            expr,
        } => Some(parse_scalar_lin(expr, names)?.neg()),
        ExprKind::Binary {
            op: BinaryOp::Add,
            left,
            right,
        } => Some(parse_scalar_lin(left, names)?.add(&parse_scalar_lin(right, names)?)),
        ExprKind::Binary {
            op: BinaryOp::Sub,
            left,
            right,
        } => Some(parse_scalar_lin(left, names)?.sub(&parse_scalar_lin(right, names)?)),
        ExprKind::Binary {
            op: BinaryOp::Mul,
            left,
            right,
        } => {
            let l = parse_scalar_lin(left, names)?;
            let r = parse_scalar_lin(right, names)?;
            if l.is_constant() {
                Some(r.scale(l.constant))
            } else if r.is_constant() {
                Some(l.scale(r.constant))
            } else {
                None
            }
        }
        _ => None,
    }
}

fn product_scalar_point(scalar: &ScalarLin, point: &PointLin) -> Option<PointLin> {
    let mut out = PointLin::default();
    for (basis, pcoef) in &point.terms {
        if scalar.constant != Scalar::ZERO {
            out.add_term(*basis, scalar.constant * pcoef);
        }
        if scalar.response != Scalar::ZERO {
            if *basis != Basis::G {
                return None;
            }
            out.add_term(Basis::Sg, scalar.response * pcoef);
        }
        if scalar.challenge != Scalar::ZERO {
            if *basis != Basis::X {
                return None;
            }
            out.add_term(Basis::Cx, scalar.challenge * pcoef);
        }
    }
    Some(out)
}

fn parse_point_lin(expr: &Expr, names: &VerifyNames<'_>) -> Option<PointLin> {
    match &expr.kind {
        ExprKind::Ident(n) => {
            let basis = if n == names.g {
                Basis::G
            } else if n == names.x {
                Basis::X
            } else if n == names.r {
                Basis::R
            } else {
                return None;
            };
            let mut out = PointLin::default();
            out.add_term(basis, Scalar::ONE);
            Some(out)
        }
        ExprKind::Unary {
            op: UnaryOp::Neg,
            expr,
        } => Some(parse_point_lin(expr, names)?.neg()),
        ExprKind::Binary {
            op: BinaryOp::Add,
            left,
            right,
        } => Some(parse_point_lin(left, names)?.add(&parse_point_lin(right, names)?)),
        ExprKind::Binary {
            op: BinaryOp::Sub,
            left,
            right,
        } => Some(parse_point_lin(left, names)?.sub(&parse_point_lin(right, names)?)),
        ExprKind::Binary {
            op: BinaryOp::Mul,
            left,
            right,
        } => {
            if let (Some(sc), Some(pt)) =
                (parse_scalar_lin(left, names), parse_point_lin(right, names))
            {
                return product_scalar_point(&sc, &pt);
            }
            if let (Some(pt), Some(sc)) =
                (parse_point_lin(left, names), parse_scalar_lin(right, names))
            {
                return product_scalar_point(&sc, &pt);
            }
            None
        }
        _ => None,
    }
}

fn parse_assert_equation(assert: &AssertStmt, names: &VerifyNames<'_>) -> Option<PointLin> {
    let ExprKind::Binary {
        op: BinaryOp::Eq,
        left,
        right,
    } = &assert.expr.kind
    else {
        return None;
    };
    let lhs = parse_point_lin(left, names)?;
    let rhs = parse_point_lin(right, names)?;
    Some(lhs.sub(&rhs))
}

// ---------------------------------------------------------------------------
// Scalar polynomial for normalized responses and leak classification
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct ScalarPoly {
    terms: BTreeMap<Vec<String>, Scalar>,
}

impl ScalarPoly {
    fn add_term(&mut self, mono: Vec<String>, coef: Scalar) {
        if coef == Scalar::ZERO {
            return;
        }
        let entry = self.terms.entry(mono.clone()).or_insert(Scalar::ZERO);
        *entry += coef;
        if *entry == Scalar::ZERO {
            self.terms.remove(&mono);
        }
    }

    fn add(&self, other: &ScalarPoly) -> ScalarPoly {
        let mut out = self.clone();
        for (m, c) in &other.terms {
            out.add_term(m.clone(), *c);
        }
        out
    }

    fn sub(&self, other: &ScalarPoly) -> ScalarPoly {
        let mut out = self.clone();
        for (m, c) in &other.terms {
            out.add_term(m.clone(), -*c);
        }
        out
    }

    fn neg(&self) -> ScalarPoly {
        ScalarPoly {
            terms: self.terms.iter().map(|(m, c)| (m.clone(), -*c)).collect(),
        }
    }

    fn mul(&self, other: &ScalarPoly) -> Option<ScalarPoly> {
        if self.terms.len().saturating_mul(other.terms.len()) > 64 {
            return None;
        }
        let mut out = ScalarPoly::default();
        for (m1, c1) in &self.terms {
            for (m2, c2) in &other.terms {
                if m1.len() + m2.len() > 8 {
                    return None;
                }
                let mut mono = m1.clone();
                mono.extend(m2.iter().cloned());
                mono.sort();
                out.add_term(mono, *c1 * *c2);
                if out.terms.len() > 64 {
                    return None;
                }
            }
        }
        Some(out)
    }
}

fn parse_scalar_poly(expr: &Expr) -> Option<ScalarPoly> {
    match &expr.kind {
        ExprKind::Ident(n) => {
            let mut out = ScalarPoly::default();
            out.add_term(vec![n.clone()], Scalar::ONE);
            Some(out)
        }
        ExprKind::Int(v) => {
            let mut out = ScalarPoly::default();
            out.add_term(Vec::new(), Scalar::from(*v));
            Some(out)
        }
        ExprKind::Unary {
            op: UnaryOp::Neg,
            expr,
        } => Some(parse_scalar_poly(expr)?.neg()),
        ExprKind::Binary {
            op: BinaryOp::Add,
            left,
            right,
        } => Some(parse_scalar_poly(left)?.add(&parse_scalar_poly(right)?)),
        ExprKind::Binary {
            op: BinaryOp::Sub,
            left,
            right,
        } => Some(parse_scalar_poly(left)?.sub(&parse_scalar_poly(right)?)),
        ExprKind::Binary {
            op: BinaryOp::Mul,
            left,
            right,
        } => Some(parse_scalar_poly(left)?.mul(&parse_scalar_poly(right)?)?),
        _ => None,
    }
}

fn response_coeffs(expr: &Expr, k: &str, c: &str, witness: &str) -> Option<(Scalar, Scalar)> {
    let poly = parse_scalar_poly(expr)?;
    if poly.terms.len() != 2 {
        return None;
    }
    let a = *poly.terms.get(&vec![k.to_string()])?;
    if a == Scalar::ZERO {
        return None;
    }
    let mut cw = vec![c.to_string(), witness.to_string()];
    cw.sort();
    let b = *poly.terms.get(&cw)?;
    if b == Scalar::ZERO {
        return None;
    }
    Some((a, b))
}

// ---------------------------------------------------------------------------
// Targeted nonce/witness leak classification before default-deny shape checks
// ---------------------------------------------------------------------------

fn collect_qualified_names(expr: &Expr, role: &str, out: &mut BTreeSet<String>) {
    match &expr.kind {
        ExprKind::Qualified { role: owner, var } if owner.name == role => {
            out.insert(var.name.clone());
        }
        ExprKind::Unary { expr, .. } => collect_qualified_names(expr, role, out),
        ExprKind::Binary { left, right, .. } => {
            collect_qualified_names(left, role, out);
            collect_qualified_names(right, role, out);
        }
        ExprKind::Call { args, .. } => {
            for arg in args {
                collect_qualified_names(arg, role, out);
            }
        }
        _ => {}
    }
}

fn expr_contains_random(expr: &Expr) -> bool {
    match &expr.kind {
        ExprKind::Call { callee, args } => {
            callee.name == "random" || args.iter().any(expr_contains_random)
        }
        ExprKind::Unary { expr, .. } => expr_contains_random(expr),
        ExprKind::Binary { left, right, .. } => {
            expr_contains_random(left) || expr_contains_random(right)
        }
        _ => false,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum StaticTy {
    Scalar,
    Point,
    Bytes,
    Bool,
    Unknown,
}

fn type_from_name(name: &str) -> StaticTy {
    match name {
        "Scalar" => StaticTy::Scalar,
        "Point" => StaticTy::Point,
        "Bytes" => StaticTy::Bytes,
        "Bool" => StaticTy::Bool,
        _ => StaticTy::Unknown,
    }
}

fn infer_expr_ty(
    expr: &Expr,
    role: &str,
    envs: &BTreeMap<String, BTreeMap<String, StaticTy>>,
    generator: &str,
) -> StaticTy {
    let local_ty = |name: &str| -> StaticTy {
        if name == generator {
            StaticTy::Point
        } else {
            envs.get(role)
                .and_then(|m| m.get(name))
                .copied()
                .unwrap_or(StaticTy::Unknown)
        }
    };
    match &expr.kind {
        ExprKind::Ident(name) => local_ty(name),
        ExprKind::Qualified { role, var } => envs
            .get(&role.name)
            .and_then(|m| m.get(&var.name))
            .copied()
            .unwrap_or(StaticTy::Unknown),
        ExprKind::Int(_) => StaticTy::Scalar,
        ExprKind::String(_) => StaticTy::Bytes,
        ExprKind::Bool(_) => StaticTy::Bool,
        ExprKind::Unary { expr, .. } => match infer_expr_ty(expr, role, envs, generator) {
            StaticTy::Scalar => StaticTy::Scalar,
            StaticTy::Point => StaticTy::Point,
            _ => StaticTy::Unknown,
        },
        ExprKind::Binary {
            op: BinaryOp::Add | BinaryOp::Sub,
            left,
            right,
        } => {
            let l = infer_expr_ty(left, role, envs, generator);
            let r = infer_expr_ty(right, role, envs, generator);
            match (l, r) {
                (StaticTy::Scalar, StaticTy::Scalar) => StaticTy::Scalar,
                (StaticTy::Point, StaticTy::Point) => StaticTy::Point,
                _ => StaticTy::Unknown,
            }
        }
        ExprKind::Binary {
            op: BinaryOp::Mul,
            left,
            right,
        } => {
            let l = infer_expr_ty(left, role, envs, generator);
            let r = infer_expr_ty(right, role, envs, generator);
            match (l, r) {
                (StaticTy::Scalar, StaticTy::Point) | (StaticTy::Point, StaticTy::Scalar) => {
                    StaticTy::Point
                }
                (StaticTy::Scalar, StaticTy::Scalar) => StaticTy::Scalar,
                _ => StaticTy::Unknown,
            }
        }
        ExprKind::Binary {
            op: BinaryOp::Eq | BinaryOp::Neq,
            ..
        } => StaticTy::Bool,
        ExprKind::Call { callee, args } => match callee.name.as_str() {
            "random" => match args.first().map(|a| &a.kind) {
                Some(ExprKind::Ident(t)) => type_from_name(t),
                _ => StaticTy::Unknown,
            },
            "hash_scalar" | "inv" => StaticTy::Scalar,
            "hash" => StaticTy::Bytes,
            _ => StaticTy::Unknown,
        },
    }
}

fn build_role_types(
    proto: &Protocol,
    binds: &[BindRec],
    generator: &str,
) -> BTreeMap<String, BTreeMap<String, StaticTy>> {
    let mut envs: BTreeMap<String, BTreeMap<String, StaticTy>> = BTreeMap::new();
    for role in &proto.roles {
        let mut map = BTreeMap::new();
        for item in &role.items {
            match item {
                RoleItem::Binding(b) => {
                    let ty =
                        b.ty.as_ref()
                            .map(|t| type_from_name(&t.name))
                            .unwrap_or(StaticTy::Unknown);
                    map.insert(b.name.name.clone(), ty);
                }
                RoleItem::Knows(k) => {
                    map.entry(k.var.name.clone()).or_insert(StaticTy::Unknown);
                }
            }
        }
        envs.insert(role.name.name.clone(), map);
    }

    for _ in 0..64 {
        let mut changed = false;
        let snapshot = envs.clone();
        for role in &proto.roles {
            let rname = role.name.name.clone();
            for item in &role.items {
                if let RoleItem::Knows(k) = item {
                    if let Some(t) = snapshot
                        .get(&k.owner.name)
                        .and_then(|m| m.get(&k.var.name))
                        .copied()
                    {
                        if t != StaticTy::Unknown {
                            let entry = envs
                                .get_mut(&rname)
                                .unwrap()
                                .entry(k.var.name.clone())
                                .or_insert(StaticTy::Unknown);
                            if *entry == StaticTy::Unknown {
                                *entry = t;
                                changed = true;
                            }
                        }
                    }
                }
            }
        }
        for b in binds {
            let declared =
                b.ty.as_deref()
                    .map(type_from_name)
                    .unwrap_or(StaticTy::Unknown);
            let ty = if declared != StaticTy::Unknown {
                declared
            } else {
                infer_expr_ty(&b.value, &b.role, &snapshot, generator)
            };
            if ty != StaticTy::Unknown {
                let entry = envs
                    .get_mut(&b.role)
                    .unwrap()
                    .entry(b.name.clone())
                    .or_insert(StaticTy::Unknown);
                if *entry == StaticTy::Unknown {
                    *entry = ty;
                    changed = true;
                }
            }
        }
        for step in &proto.steps {
            for item in &step.items {
                if let StepItem::Send(send) = item {
                    for var in &send.vars {
                        if let Some(t) = snapshot
                            .get(&send.from.name)
                            .and_then(|m| m.get(&var.name))
                            .copied()
                        {
                            if t != StaticTy::Unknown
                                && let Some(dest) = envs.get_mut(&send.to.name)
                            {
                                let entry =
                                    dest.entry(var.name.clone()).or_insert(StaticTy::Unknown);
                                if *entry == StaticTy::Unknown {
                                    *entry = t;
                                    changed = true;
                                }
                            }
                        }
                    }
                }
            }
        }
        if !changed {
            break;
        }
    }
    envs
}

fn collect_observable_prover_names(
    proto: &Protocol,
    sends: &[SendRec],
    prover: &str,
) -> BTreeSet<String> {
    let mut observable: BTreeSet<String> = sends
        .iter()
        .filter(|s| s.from == prover)
        .map(|s| s.var.clone())
        .collect();
    for role in &proto.roles {
        if role.name.name == prover {
            continue;
        }
        for item in &role.items {
            match item {
                RoleItem::Knows(k) if k.owner.name == prover => {
                    observable.insert(k.var.name.clone());
                }
                RoleItem::Binding(b) => {
                    collect_qualified_names(&b.value, prover, &mut observable);
                }
                _ => {}
            }
        }
    }
    for step in &proto.steps {
        for item in &step.items {
            if let StepItem::RoleBlock(rb) = item {
                if rb.role.name == prover {
                    continue;
                }
                for stmt in &rb.stmts {
                    match stmt {
                        LocalStmt::Binding(b) => {
                            collect_qualified_names(&b.value, prover, &mut observable);
                        }
                        LocalStmt::Assert(a) => {
                            collect_qualified_names(&a.expr, prover, &mut observable);
                        }
                    }
                }
            }
        }
    }
    for decl in &proto.verifies {
        if decl.role.as_ref().is_some_and(|r| r.name != prover) {
            for assert in &decl.asserts {
                collect_qualified_names(&assert.expr, prover, &mut observable);
            }
        }
    }
    observable
}

fn build_fresh_bindings(
    p_bindings: &BTreeMap<String, BindRec>,
    observable: &BTreeSet<String>,
    types: &BTreeMap<String, BTreeMap<String, StaticTy>>,
    prover: &str,
    witness: &str,
    x_var: &str,
) -> BTreeSet<String> {
    let mut fresh = BTreeSet::new();
    for (name, b) in p_bindings {
        if name == witness || name == x_var || observable.contains(name) {
            continue;
        }
        let ty = types
            .get(prover)
            .and_then(|m| m.get(name))
            .copied()
            .unwrap_or(StaticTy::Unknown);
        if matches!(ty, StaticTy::Point | StaticTy::Unknown) {
            continue;
        }
        if expr_contains_random(&b.value) {
            fresh.insert(name.clone());
        }
    }
    loop {
        let mut changed = false;
        for (name, b) in p_bindings {
            if name == witness || name == x_var || observable.contains(name) || fresh.contains(name)
            {
                continue;
            }
            let ty = types
                .get(prover)
                .and_then(|m| m.get(name))
                .copied()
                .unwrap_or(StaticTy::Unknown);
            if matches!(ty, StaticTy::Point | StaticTy::Unknown) {
                continue;
            }
            let mut ids = BTreeSet::new();
            collect_idents(&b.value, &mut ids);
            if ids.iter().any(|id| fresh.contains(id)) {
                fresh.insert(name.clone());
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }
    fresh
}

fn collect_free_verifier_scalars(
    proto: &Protocol,
    binds: &[BindRec],
    sends: &[SendRec],
    types: &BTreeMap<String, BTreeMap<String, StaticTy>>,
    prover: &str,
) -> (BTreeMap<String, String>, BTreeSet<(String, String)>) {
    let mut direct = BTreeSet::new();
    for b in binds {
        if b.role == prover {
            continue;
        }
        let ty = types
            .get(&b.role)
            .and_then(|m| m.get(&b.name))
            .copied()
            .unwrap_or(StaticTy::Unknown);
        if ty == StaticTy::Scalar && is_random_scalar(&b.value) {
            direct.insert((b.role.clone(), b.name.clone()));
        }
    }

    let mut unqualified = BTreeMap::new();
    let mut qualified = BTreeSet::new();
    for s in sends {
        if s.to != prover || s.from == prover {
            continue;
        }
        let key = (s.from.clone(), s.var.clone());
        if direct.contains(&key) {
            let canonical = format!("{}.{}", s.from, s.var);
            unqualified.entry(s.var.clone()).or_insert(canonical);
            qualified.insert(key);
        }
    }
    if let Some(p_role) = proto.roles.iter().find(|r| r.name.name == prover) {
        for item in &p_role.items {
            if let RoleItem::Knows(k) = item
                && k.owner.name != prover
            {
                let key = (k.owner.name.clone(), k.var.name.clone());
                if direct.contains(&key) {
                    let canonical = format!("{}.{}", k.owner.name, k.var.name);
                    unqualified.entry(k.var.name.clone()).or_insert(canonical);
                    qualified.insert(key);
                }
            }
        }
    }
    (unqualified, qualified)
}

struct AliasNormalizer<'a> {
    prover: &'a str,
    witness: &'a str,
    p_bindings: &'a BTreeMap<String, BindRec>,
    observable: &'a BTreeSet<String>,
    fresh_bindings: &'a BTreeSet<String>,
    types: &'a BTreeMap<String, BTreeMap<String, StaticTy>>,
    free_unqualified: BTreeMap<String, String>,
    free_qualified: BTreeSet<(String, String)>,
    memo: BTreeMap<String, Option<ScalarPoly>>,
    resolving: BTreeSet<String>,
    fresh_hidden: BTreeSet<String>,
    opaque_hidden: BTreeSet<String>,
    nonfresh_nonce_vars: BTreeSet<String>,
    rand_counter: usize,
}

impl<'a> AliasNormalizer<'a> {
    fn new(
        prover: &'a str,
        witness: &'a str,
        p_bindings: &'a BTreeMap<String, BindRec>,
        observable: &'a BTreeSet<String>,
        fresh_bindings: &'a BTreeSet<String>,
        types: &'a BTreeMap<String, BTreeMap<String, StaticTy>>,
        free_unqualified: BTreeMap<String, String>,
        free_qualified: BTreeSet<(String, String)>,
    ) -> Self {
        Self {
            prover,
            witness,
            p_bindings,
            observable,
            fresh_bindings,
            types,
            free_unqualified,
            free_qualified,
            memo: BTreeMap::new(),
            resolving: BTreeSet::new(),
            fresh_hidden: BTreeSet::new(),
            opaque_hidden: BTreeSet::new(),
            nonfresh_nonce_vars: BTreeSet::new(),
            rand_counter: 0,
        }
    }

    fn var_poly(name: &str) -> ScalarPoly {
        let mut p = ScalarPoly::default();
        p.add_term(vec![name.to_string()], Scalar::ONE);
        p
    }

    fn binding_is_scalar(&self, role: &str, name: &str) -> bool {
        self.types.get(role).and_then(|m| m.get(name)).copied() == Some(StaticTy::Scalar)
    }

    fn normalize_ident(&mut self, name: &str) -> Option<ScalarPoly> {
        if name == self.witness {
            return Some(Self::var_poly(name));
        }
        if self.p_bindings.contains_key(name) {
            if !self.binding_is_scalar(self.prover, name) {
                return None;
            }
            if self.observable.contains(name) {
                let b = self.p_bindings.get(name)?;
                return is_random_scalar(&b.value).then(|| Self::var_poly(name));
            }
            return self.normalize_hidden_binding(name);
        }
        let ty = self
            .types
            .get(self.prover)
            .and_then(|m| m.get(name))
            .copied();
        if ty == Some(StaticTy::Scalar)
            && let Some(symbol) = self.free_unqualified.get(name)
        {
            Some(Self::var_poly(symbol))
        } else {
            None
        }
    }

    fn normalize_hidden_binding(&mut self, name: &str) -> Option<ScalarPoly> {
        if let Some(memo) = self.memo.get(name) {
            return memo.clone();
        }
        if self.resolving.contains(name) {
            return None;
        }
        let Some(b) = self.p_bindings.get(name).cloned() else {
            return None;
        };
        if !self.binding_is_scalar(self.prover, name) {
            self.memo.insert(name.to_string(), None);
            return None;
        }
        if !self.observable.contains(name) && self.fresh_bindings.contains(name) {
            self.fresh_hidden.insert(name.to_string());
            let poly = Self::var_poly(name);
            self.memo.insert(name.to_string(), Some(poly.clone()));
            return Some(poly);
        }
        self.resolving.insert(name.to_string());
        let normalized = self.normalize_expr(&b.value);
        self.resolving.remove(name);
        let poly = match normalized {
            Some(poly) => poly,
            None => {
                self.opaque_hidden.insert(name.to_string());
                if b.kind == BindingKind::Nonce {
                    self.nonfresh_nonce_vars.insert(name.to_string());
                }
                Self::var_poly(name)
            }
        };
        self.memo.insert(name.to_string(), Some(poly.clone()));
        Some(poly)
    }

    fn normalize_expr(&mut self, expr: &Expr) -> Option<ScalarPoly> {
        match &expr.kind {
            ExprKind::Ident(name) => self.normalize_ident(name),
            ExprKind::Qualified { role, var } => {
                if role.name == self.prover {
                    self.normalize_ident(&var.name)
                } else {
                    let ty = self
                        .types
                        .get(&role.name)
                        .and_then(|m| m.get(&var.name))
                        .copied();
                    if ty == Some(StaticTy::Scalar)
                        && self
                            .free_qualified
                            .contains(&(role.name.clone(), var.name.clone()))
                    {
                        let qualified = format!("{}.{}", role.name, var.name);
                        Some(Self::var_poly(&qualified))
                    } else {
                        None
                    }
                }
            }
            ExprKind::Int(v) => {
                let mut poly = ScalarPoly::default();
                poly.add_term(Vec::new(), Scalar::from(*v));
                Some(poly)
            }
            ExprKind::Unary {
                op: UnaryOp::Neg,
                expr,
            } => Some(self.normalize_expr(expr)?.neg()),
            ExprKind::Binary {
                op: BinaryOp::Add,
                left,
                right,
            } => {
                let l = self.normalize_expr(left)?;
                let r = self.normalize_expr(right)?;
                let out = l.add(&r);
                (out.terms.len() <= 64).then_some(out)
            }
            ExprKind::Binary {
                op: BinaryOp::Sub,
                left,
                right,
            } => {
                let l = self.normalize_expr(left)?;
                let r = self.normalize_expr(right)?;
                let out = l.sub(&r);
                (out.terms.len() <= 64).then_some(out)
            }
            ExprKind::Binary {
                op: BinaryOp::Mul,
                left,
                right,
            } => {
                let l = self.normalize_expr(left)?;
                let r = self.normalize_expr(right)?;
                l.mul(&r)
            }
            ExprKind::Call { callee, args } if callee.name == "random" => {
                let is_scalar = matches!(
                    args.first().map(|a| &a.kind),
                    Some(ExprKind::Ident(t)) if t == "Scalar"
                );
                if !is_scalar {
                    return None;
                }
                self.rand_counter += 1;
                let token = format!("$rand{}", self.rand_counter);
                self.fresh_hidden.insert(token.clone());
                Some(Self::var_poly(&token))
            }
            ExprKind::String(_)
            | ExprKind::Bool(_)
            | ExprKind::Binary {
                op: BinaryOp::Eq | BinaryOp::Neq,
                ..
            }
            | ExprKind::Call { .. } => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum UnknownVar {
    Witness,
    Hidden(String),
}

fn split_linear_row(
    poly: &ScalarPoly,
    witness: &str,
    fresh_hidden: &BTreeSet<String>,
    opaque_hidden: &BTreeSet<String>,
) -> Option<BTreeMap<UnknownVar, ScalarPoly>> {
    let mut row: BTreeMap<UnknownVar, ScalarPoly> = BTreeMap::new();
    for (mono, coef) in &poly.terms {
        let mut unknown: Option<UnknownVar> = None;
        let mut reduced = Vec::with_capacity(mono.len());
        for id in mono {
            let var = if id == witness {
                Some(UnknownVar::Witness)
            } else if fresh_hidden.contains(id) || opaque_hidden.contains(id) {
                Some(UnknownVar::Hidden(id.clone()))
            } else {
                None
            };
            if let Some(v) = var {
                if unknown.is_some() {
                    return None;
                }
                unknown = Some(v);
            } else {
                reduced.push(id.clone());
            }
        }
        if let Some(var) = unknown {
            reduced.sort();
            row.entry(var).or_default().add_term(reduced, *coef);
        }
    }
    Some(row)
}

fn matrix_from_rows(
    rows: &[BTreeMap<UnknownVar, ScalarPoly>],
    cols: &[UnknownVar],
) -> Vec<Vec<ScalarPoly>> {
    rows.iter()
        .map(|row| {
            cols.iter()
                .map(|c| row.get(c).cloned().unwrap_or_default())
                .collect()
        })
        .collect()
}

fn poly_det(matrix: &[Vec<ScalarPoly>]) -> Option<ScalarPoly> {
    let n = matrix.len();
    if n == 0 {
        let mut one = ScalarPoly::default();
        one.add_term(Vec::new(), Scalar::ONE);
        return Some(one);
    }
    if n == 1 {
        return Some(matrix[0][0].clone());
    }
    let mut sum = ScalarPoly::default();
    for j in 0..n {
        if matrix[0][j].terms.is_empty() {
            continue;
        }
        let mut minor = Vec::with_capacity(n - 1);
        for row in matrix.iter().skip(1) {
            let mut sub = Vec::with_capacity(n - 1);
            for c in 0..n {
                if c != j {
                    sub.push(row[c].clone());
                }
            }
            minor.push(sub);
        }
        let subdet = poly_det(&minor)?;
        let term = matrix[0][j].mul(&subdet)?;
        if term.terms.len() > 128 {
            return None;
        }
        if j % 2 == 0 {
            sum = sum.add(&term);
        } else {
            sum = sum.sub(&term);
        }
        if sum.terms.len() > 128 {
            return None;
        }
    }
    Some(sum)
}

fn combinations(n: usize, k: usize) -> Vec<Vec<usize>> {
    fn rec(start: usize, n: usize, k: usize, cur: &mut Vec<usize>, out: &mut Vec<Vec<usize>>) {
        if cur.len() == k {
            out.push(cur.clone());
            return;
        }
        let need = k - cur.len();
        for i in start..=n.saturating_sub(need) {
            cur.push(i);
            rec(i + 1, n, k, cur, out);
            cur.pop();
        }
    }
    let mut out = Vec::new();
    let mut cur = Vec::new();
    rec(0, n, k, &mut cur, &mut out);
    out
}

fn poly_matrix_rank(matrix: &[Vec<ScalarPoly>]) -> Option<usize> {
    let rows = matrix.len();
    if rows == 0 {
        return Some(0);
    }
    let cols = matrix[0].len();
    if cols == 0 {
        return Some(0);
    }
    let max_k = rows.min(cols);
    if rows > 5 || cols > 5 || max_k > 4 {
        return None;
    }
    for k in (1..=max_k).rev() {
        let row_sets = combinations(rows, k);
        let col_sets = combinations(cols, k);
        for rs in &row_sets {
            for cs in &col_sets {
                let sub: Vec<Vec<ScalarPoly>> = rs
                    .iter()
                    .map(|&r| cs.iter().map(|&c| matrix[r][c].clone()).collect())
                    .collect();
                let det = poly_det(&sub)?;
                if !det.terms.is_empty() {
                    return Some(k);
                }
            }
        }
    }
    Some(0)
}

fn row_has_nontrivial_coeff(row: &BTreeMap<UnknownVar, ScalarPoly>, var: &UnknownVar) -> bool {
    row.get(var).is_some_and(|p| !p.terms.is_empty())
}

fn row_hidden_vars(row: &BTreeMap<UnknownVar, ScalarPoly>) -> BTreeSet<String> {
    row.keys()
        .filter_map(|k| match k {
            UnknownVar::Hidden(name) => Some(name.clone()),
            UnknownVar::Witness => None,
        })
        .collect()
}

fn scan_proven_leaks(
    proto: &Protocol,
    binds: &[BindRec],
    sends: &[SendRec],
    prover: &str,
    witness: &str,
    x_var: &str,
    generator: &str,
) -> Result<(), Stop> {
    if sends.iter().any(|s| s.from == prover && s.var == witness) {
        return Err(Stop::sim(format!(
            "protocol sends the witness `{witness}` on the wire"
        )));
    }

    let types = build_role_types(proto, binds, generator);
    let observable = collect_observable_prover_names(proto, sends, prover);
    let p_bindings: BTreeMap<String, BindRec> = binds
        .iter()
        .filter(|b| b.role == prover)
        .map(|b| (b.name.clone(), b.clone()))
        .collect();
    let fresh_bindings =
        build_fresh_bindings(&p_bindings, &observable, &types, prover, witness, x_var);
    let (free_unqualified, free_qualified) =
        collect_free_verifier_scalars(proto, binds, sends, &types, prover);
    let mut normalizer = AliasNormalizer::new(
        prover,
        witness,
        &p_bindings,
        &observable,
        &fresh_bindings,
        &types,
        free_unqualified,
        free_qualified,
    );

    let binding_names: Vec<String> = p_bindings.keys().cloned().collect();
    for name in &binding_names {
        if name == witness || name == x_var || observable.contains(name) {
            continue;
        }
        if normalizer.binding_is_scalar(prover, name) {
            let _ = normalizer.normalize_hidden_binding(name);
        }
    }

    let mut raw_rows = Vec::new();
    for name in &binding_names {
        let b = p_bindings.get(name).unwrap();
        if name == witness || name == x_var || !observable.contains(name) {
            continue;
        }
        if b.kind == BindingKind::Public {
            continue;
        }
        if !normalizer.binding_is_scalar(prover, name) {
            continue;
        }
        if let Some(poly) = normalizer.normalize_expr(&b.value) {
            raw_rows.push(poly);
        }
    }

    let rows: Vec<BTreeMap<UnknownVar, ScalarPoly>> = raw_rows
        .iter()
        .filter_map(|poly| {
            split_linear_row(
                poly,
                witness,
                &normalizer.fresh_hidden,
                &normalizer.opaque_hidden,
            )
        })
        .filter(|row| !row.is_empty())
        .collect();

    let mut hidden_names: BTreeSet<String> = BTreeSet::new();
    let mut has_witness = false;
    for row in &rows {
        for key in row.keys() {
            match key {
                UnknownVar::Witness => has_witness = true,
                UnknownVar::Hidden(name) => {
                    hidden_names.insert(name.clone());
                }
            }
        }
    }

    if has_witness {
        let hidden_cols: Vec<UnknownVar> = hidden_names
            .iter()
            .cloned()
            .map(UnknownVar::Hidden)
            .collect();
        let mut all_cols = hidden_cols.clone();
        all_cols.push(UnknownVar::Witness);
        let a_mat = matrix_from_rows(&rows, &hidden_cols);
        let m_mat = matrix_from_rows(&rows, &all_cols);
        if let (Some(rank_a), Some(rank_m)) = (poly_matrix_rank(&a_mat), poly_matrix_rank(&m_mat)) {
            if rank_m > rank_a {
                return Err(Stop::sim(format!(
                    "observable prover scalar equations linearly expose witness `{witness}` (nonce reuse/disclosure)"
                )));
            }
        }
    }

    for b in p_bindings.values() {
        if b.kind != BindingKind::Nonce
            || !b.role_level
            || observable.contains(&b.name)
            || b.name == witness
            || b.name == x_var
        {
            continue;
        }
        let Some(Some(poly)) = normalizer.memo.get(&b.name) else {
            continue;
        };
        let single_fresh = if poly.terms.len() == 1 {
            poly.terms.iter().next().and_then(|(mono, coef)| {
                if *coef == Scalar::ONE
                    && mono.len() == 1
                    && normalizer.fresh_hidden.contains(&mono[0])
                {
                    Some(mono[0].clone())
                } else {
                    None
                }
            })
        } else {
            None
        };
        let Some(var) = single_fresh else {
            continue;
        };
        for row in &rows {
            if row_has_nontrivial_coeff(row, &UnknownVar::Witness) {
                let hidden = row_hidden_vars(row);
                if hidden.len() == 1 && hidden.contains(&var) {
                    return Err(Stop::sim(format!(
                        "nonce `{}` is generated at role level while masking witness `{witness}`, so it is reused across runs",
                        b.name
                    )));
                }
            }
        }
    }

    for nonce_var in &normalizer.nonfresh_nonce_vars {
        for row in &rows {
            if row_has_nontrivial_coeff(row, &UnknownVar::Witness) {
                let hidden = row_hidden_vars(row);
                if hidden.len() == 1 && hidden.contains(nonce_var) {
                    return Err(Stop::sim(format!(
                        "nonce `{nonce_var}` is not fresh randomness and masks witness `{witness}`"
                    )));
                }
            }
        }
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// Exact textbook shape recognition
// ---------------------------------------------------------------------------

struct TextbookShape {
    prover: String,
    verifier: String,
    witness: String,
    x_var: String,
    generator: String,
    k_var: String,
    r_var: String,
    c_var: String,
    s_var: String,
    a_coef: Scalar,
    b_coef: Scalar,
    eq: PointLin,
    step_names: [String; 3],
}

fn parse_textbook_shape(
    proto: &Protocol,
    p_role: &RoleDecl,
    v_role: &RoleDecl,
    prover: &str,
    verifier: &str,
    witness: &str,
    x_var: &str,
    generator: &str,
) -> Result<TextbookShape, Stop> {
    if p_role.items.len() != 2 {
        return Err(Stop::app(
            "prover role must contain exactly the textbook witness secret and public statement bindings",
        ));
    }
    match (&p_role.items[0], &p_role.items[1]) {
        (RoleItem::Binding(w), RoleItem::Binding(x)) => {
            let witness_ok = w.name.name == witness
                && w.kind == BindingKind::Secret
                && is_random_scalar(&w.value)
                && ty_is(&w.ty, "Scalar");
            let statement_ok = x.name.name == x_var
                && x.kind == BindingKind::Public
                && expr_scaled_point(&x.value, generator).as_deref() == Some(witness)
                && ty_is(&x.ty, "Point");
            if !witness_ok || !statement_ok {
                return Err(Stop::app(
                    "prover role must be exactly `secret w = random(Scalar); public X = w * G;`",
                ));
            }
        }
        _ => {
            return Err(Stop::app(
                "prover role must be exactly `secret w = random(Scalar); public X = w * G;`",
            ));
        }
    }

    if v_role.items.len() != 1 {
        return Err(Stop::app(
            "verifier role must contain only `knows Prover.X` in the v1 textbook shape",
        ));
    }
    let knows_ok = matches!(
        &v_role.items[0],
        RoleItem::Knows(k) if k.owner.name == prover && k.var.name == x_var
    );
    if !knows_ok {
        return Err(Stop::app(
            "verifier role must contain only `knows Prover.X` in the v1 textbook shape",
        ));
    }

    if proto.steps.len() != 3 {
        return Err(Stop::app(format!(
            "expected exactly 3 steps for a 3-move sigma shape (commit, challenge, respond); found {}",
            proto.steps.len()
        )));
    }

    // --- Step 1: commit ----------------------------------------------------
    let s0 = &proto.steps[0];
    if s0.items.len() != 2 {
        return Err(Stop::app(
            "commit step must contain exactly a prover role block and one commitment send",
        ));
    }
    let (rb0, send0) = match (&s0.items[0], &s0.items[1]) {
        (StepItem::RoleBlock(rb), StepItem::Send(s)) => (rb, s),
        _ => {
            return Err(Stop::app(
                "commit step must contain a prover role block followed by one send",
            ));
        }
    };
    if rb0.role.name != prover
        || send0.from.name != prover
        || send0.to.name != verifier
        || send0.is_reveal
        || send0.vars.len() != 1
    {
        return Err(Stop::app(
            "commit step must be a plain prover-to-verifier send of one commitment variable",
        ));
    }
    if rb0.stmts.len() != 2 {
        return Err(Stop::app(
            "commit step prover role block must contain exactly the nonce and commitment bindings",
        ));
    }
    let (bk, br) = match (&rb0.stmts[0], &rb0.stmts[1]) {
        (LocalStmt::Binding(a), LocalStmt::Binding(b)) => (a, b),
        _ => {
            return Err(Stop::app(
                "commit step prover role block must contain exactly two bindings",
            ));
        }
    };
    let k_var = bk.name.name.clone();
    let r_var = br.name.name.clone();
    if br.kind != BindingKind::Let
        || !ty_is(&br.ty, "Point")
        || expr_scaled_point(&br.value, generator).as_deref() != Some(k_var.as_str())
        || send0.vars[0].name != r_var
    {
        return Err(Stop::app(
            "commit step must bind `let R = k * G` and send R to the verifier",
        ));
    }
    if !ty_is(&bk.ty, "Scalar") {
        return Err(Stop::app("commit nonce must have Scalar type"));
    }
    let mut nonce_fixed_reason: Option<String> = None;
    match bk.kind {
        BindingKind::Nonce => {
            if is_random_scalar(&bk.value) {
                // Fresh randomness in the exact textbook form.
            } else if expr_contains_random(&bk.value) {
                return Err(Stop::app(format!(
                    "commit nonce `{k_var}` must be exactly `random(Scalar)`; derived randomness is outside the v1 textbook shape"
                )));
            } else {
                nonce_fixed_reason = Some(format!(
                    "nonce `{k_var}` is not fresh randomness (`random(Scalar)`); fixed/reused nonces leak the witness"
                ));
            }
        }
        BindingKind::Let => {
            if is_random_scalar(&bk.value) {
                return Err(Stop::app(
                    "prover commit nonce must be declared `nonce`, not `let`, in the v1 textbook shape",
                ));
            }
            if expr_contains_random(&bk.value) {
                return Err(Stop::app(format!(
                    "commit nonce `{k_var}` must be exactly `random(Scalar)`; derived randomness is outside the v1 textbook shape"
                )));
            }
            nonce_fixed_reason = Some(format!(
                "nonce `{k_var}` is not fresh randomness (`random(Scalar)`); a fixed nonce leaks the witness"
            ));
        }
        BindingKind::Public | BindingKind::Secret => {
            return Err(Stop::app(format!(
                "prover commit nonce `{k_var}` has a binding kind outside the textbook sigma shape"
            )));
        }
    }
    ensure_distinct(&[prover, verifier, generator, witness, x_var, &k_var, &r_var])?;

    // --- Step 2: challenge -------------------------------------------------
    let s1 = &proto.steps[1];
    if s1.items.len() != 2 {
        return Err(Stop::app(
            "challenge step must contain exactly a verifier role block and one challenge send",
        ));
    }
    let (rb1, send1) = match (&s1.items[0], &s1.items[1]) {
        (StepItem::RoleBlock(rb), StepItem::Send(s)) => (rb, s),
        _ => {
            return Err(Stop::app(
                "challenge step must contain a verifier role block followed by one send",
            ));
        }
    };
    if rb1.role.name != verifier
        || send1.from.name != verifier
        || send1.to.name != prover
        || send1.is_reveal
        || send1.vars.len() != 1
        || rb1.stmts.len() != 1
    {
        return Err(Stop::app(
            "challenge step must be a plain verifier-to-prover send of one fresh challenge",
        ));
    }
    let LocalStmt::Binding(bc) = &rb1.stmts[0] else {
        return Err(Stop::app(
            "challenge step verifier role block must contain one binding",
        ));
    };
    let c_var = bc.name.name.clone();
    if bc.kind != BindingKind::Let
        || !ty_is(&bc.ty, "Scalar")
        || !is_random_scalar(&bc.value)
        || send1.vars[0].name != c_var
    {
        return Err(Stop::app(
            "verifier challenge must be `let c = random(Scalar)` followed by sending c",
        ));
    }
    ensure_distinct(&[
        prover, verifier, generator, witness, x_var, &k_var, &r_var, &c_var,
    ])?;

    // --- Step 3: response --------------------------------------------------
    let s2 = &proto.steps[2];
    if s2.items.len() != 2 {
        return Err(Stop::app(
            "respond step must contain exactly a prover role block and one response send",
        ));
    }
    let (rb2, send2) = match (&s2.items[0], &s2.items[1]) {
        (StepItem::RoleBlock(rb), StepItem::Send(s)) => (rb, s),
        _ => {
            return Err(Stop::app(
                "respond step must contain a prover role block followed by one send",
            ));
        }
    };
    if rb2.role.name != prover
        || send2.from.name != prover
        || send2.to.name != verifier
        || send2.is_reveal
        || send2.vars.len() != 1
        || rb2.stmts.len() != 1
    {
        return Err(Stop::app(
            "respond step must be a plain prover-to-verifier send of one response",
        ));
    }
    let LocalStmt::Binding(bs) = &rb2.stmts[0] else {
        return Err(Stop::app(
            "respond step prover role block must contain one binding",
        ));
    };
    let s_var = bs.name.name.clone();
    if bs.kind != BindingKind::Let || !ty_is(&bs.ty, "Scalar") || send2.vars[0].name != s_var {
        return Err(Stop::app(
            "response must be `let s = a * k + b * c * w` and be sent to the verifier",
        ));
    }
    let Some((a_coef, b_coef)) = response_coeffs(&bs.value, &k_var, &c_var, witness) else {
        return Err(Stop::app(format!(
            "prover response `{s_var}` is not of the normalized sigma form `a * {k_var} + b * {c_var} * {witness}`"
        )));
    };
    ensure_distinct(&[
        prover, verifier, generator, witness, x_var, &k_var, &r_var, &c_var, &s_var,
    ])?;

    // --- Verify block: exactly one verifier-scoped linear assertion --------
    if proto.verifies.len() != 1 {
        return Err(Stop::app(format!(
            "expected exactly one verify block for verifier `{verifier}`; found {} (extra, global, or prover verify blocks are outside the v1 textbook shape)",
            proto.verifies.len()
        )));
    }
    let decl = &proto.verifies[0];
    let right_role = matches!(&decl.role, Some(r) if r.name == verifier);
    if !right_role {
        return Err(Stop::app(
            "verify block must be scoped to the verifier role in the v1 textbook shape",
        ));
    }
    if decl.asserts.len() != 1 {
        return Err(Stop::app(format!(
            "verifier verify block must contain exactly one assertion; found {}",
            decl.asserts.len()
        )));
    }
    let names = VerifyNames {
        r: &r_var,
        c: &c_var,
        s: &s_var,
        x: x_var,
        g: generator,
    };
    let Some(eq) = parse_assert_equation(&decl.asserts[0], &names) else {
        return Err(Stop::app(
            "verify assertion is not a linear group equation in s, R, c, X",
        ));
    };
    if eq.get(Basis::R) == Scalar::ZERO
        || eq.get(Basis::Sg) == Scalar::ZERO
        || eq.get(Basis::Cx) == Scalar::ZERO
    {
        return Err(Stop::app(
            "verify equation must linearly bind the response, commitment, challenge and statement",
        ));
    }
    // Prove the verify equation is identically satisfied by the honest
    // relations R = k*G, X = w*G, s = a*k + b*c*w.
    let k_coef = eq.get(Basis::R) + eq.get(Basis::Sg) * a_coef;
    let cw_coef = eq.get(Basis::Sg) * b_coef + eq.get(Basis::Cx);
    let w_coef = eq.get(Basis::X);
    let g_coef = eq.get(Basis::G);
    if k_coef != Scalar::ZERO
        || cw_coef != Scalar::ZERO
        || w_coef != Scalar::ZERO
        || g_coef != Scalar::ZERO
    {
        return Err(Stop::app(
            "verify equation is not identically satisfied by the honest sigma relations R = k * G, s = a * k + b * c * w, X = w * G",
        ));
    }
    if let Some(reason) = nonce_fixed_reason {
        return Err(Stop::sim(reason));
    }

    Ok(TextbookShape {
        prover: prover.to_string(),
        verifier: verifier.to_string(),
        witness: witness.to_string(),
        x_var: x_var.to_string(),
        generator: generator.to_string(),
        k_var,
        r_var,
        c_var,
        s_var,
        a_coef,
        b_coef,
        eq,
        step_names: [
            proto.steps[0].name.name.clone(),
            proto.steps[1].name.name.clone(),
            proto.steps[2].name.name.clone(),
        ],
    })
}

// ---------------------------------------------------------------------------
// Simulator construction
// ---------------------------------------------------------------------------

fn mk_ident(name: &str, span: Span) -> Expr {
    Expr {
        kind: ExprKind::Ident(name.to_string()),
        span,
    }
}

fn mk_int(value: u64, span: Span) -> Expr {
    Expr {
        kind: ExprKind::Int(value),
        span,
    }
}

fn mk_random_scalar(span: Span) -> Expr {
    Expr {
        kind: ExprKind::Call {
            callee: Ident {
                name: "random".to_string(),
                span,
            },
            args: vec![Expr {
                kind: ExprKind::Ident("Scalar".to_string()),
                span,
            }],
        },
        span,
    }
}

fn mk_mul(left: Expr, right: Expr, span: Span) -> Expr {
    Expr {
        kind: ExprKind::Binary {
            op: BinaryOp::Mul,
            left: Box::new(left),
            right: Box::new(right),
        },
        span,
    }
}

fn mk_add(left: Expr, right: Expr, span: Span) -> Expr {
    Expr {
        kind: ExprKind::Binary {
            op: BinaryOp::Add,
            left: Box::new(left),
            right: Box::new(right),
        },
        span,
    }
}

fn mk_neg(expr: Expr, span: Span) -> Expr {
    Expr {
        kind: ExprKind::Unary {
            op: UnaryOp::Neg,
            expr: Box::new(expr),
        },
        span,
    }
}

/// Builds an expression evaluating to a scalar constant `s` using only
/// `Int` literals and scalar arithmetic. This handles arbitrary field
/// coefficients produced when solving a generalized linear verify equation.
fn scalar_const_expr(s: Scalar, span: Span) -> Expr {
    let bytes = s.as_bytes();
    let mut limbs = [0u64; 8];
    for (i, limb) in limbs.iter_mut().enumerate() {
        *limb = u32::from_le_bytes([
            bytes[4 * i],
            bytes[4 * i + 1],
            bytes[4 * i + 2],
            bytes[4 * i + 3],
        ]) as u64;
    }
    if limbs[1..].iter().all(|&x| x == 0) {
        return mk_int(limbs[0], span);
    }
    let base = 1u64 << 32;
    let mut acc = mk_int(0, span);
    for i in (0..8).rev() {
        acc = mk_mul(acc, mk_int(base, span), span);
        if limbs[i] != 0 {
            acc = mk_add(acc, mk_int(limbs[i], span), span);
        }
    }
    acc
}

fn scalar_times_point(base: Expr, coef: Scalar, span: Span) -> Option<Expr> {
    if coef == Scalar::ZERO {
        None
    } else if coef == Scalar::ONE {
        Some(base)
    } else if coef == -Scalar::ONE {
        Some(mk_neg(base, span))
    } else {
        Some(mk_mul(scalar_const_expr(coef, span), base, span))
    }
}

fn scalar_to_u64(s: Scalar) -> Option<u64> {
    let bytes = s.as_bytes();
    if bytes[8..].iter().all(|&b| b == 0) {
        let mut arr = [0u8; 8];
        arr.copy_from_slice(&bytes[..8]);
        Some(u64::from_le_bytes(arr))
    } else {
        None
    }
}

fn hex_bytes(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn scalar_coef_string(coef: Scalar) -> String {
    if let Some(v) = scalar_to_u64(coef) {
        v.to_string()
    } else {
        format!("Scalar(0x{})", hex_bytes(coef.as_bytes()))
    }
}

fn format_linear_combo(terms: &[(Scalar, String)]) -> String {
    let mut out = String::new();
    for (coef, basis) in terms {
        if *coef == Scalar::ZERO {
            continue;
        }
        let is_first = out.is_empty();
        let (negative, magnitude) = if *coef == Scalar::ONE {
            (false, Scalar::ONE)
        } else if *coef == -Scalar::ONE {
            (true, Scalar::ONE)
        } else if scalar_to_u64(*coef).is_some() {
            (false, *coef)
        } else if scalar_to_u64(-*coef).is_some() {
            (true, -*coef)
        } else {
            (false, *coef)
        };
        let term = if magnitude == Scalar::ONE {
            basis.clone()
        } else {
            format!("{} * ({basis})", scalar_coef_string(magnitude))
        };
        if is_first {
            if negative {
                out.push('-');
                out.push_str(&term);
            } else {
                out.push_str(&term);
            }
        } else if negative {
            out.push_str(" - ");
            out.push_str(&term);
        } else {
            out.push_str(" + ");
            out.push_str(&term);
        }
    }
    if out.is_empty() {
        "0 * G".to_string()
    } else {
        out
    }
}

fn build_solved_expr(shape: &TextbookShape, span: Span) -> (Expr, String) {
    let eq = &shape.eq;
    let coeff_r = eq.get(Basis::R);
    if coeff_r == Scalar::ZERO {
        return (
            mk_mul(mk_int(0, span), mk_ident(&shape.generator, span), span),
            "0 * G".to_string(),
        );
    }
    let inv = coeff_r.invert();
    let m_sg = -eq.get(Basis::Sg) * inv;
    let m_cx = -eq.get(Basis::Cx) * inv;
    let m_g = -eq.get(Basis::G) * inv;
    let m_x = -eq.get(Basis::X) * inv;

    let s_times_g = mk_mul(
        mk_ident(&shape.s_var, span),
        mk_ident(&shape.generator, span),
        span,
    );
    let c_times_x = mk_mul(
        mk_ident(&shape.c_var, span),
        mk_ident(&shape.x_var, span),
        span,
    );
    let mut terms = Vec::new();
    if let Some(e) = scalar_times_point(s_times_g, m_sg, span) {
        terms.push(e);
    }
    if let Some(e) = scalar_times_point(c_times_x, m_cx, span) {
        terms.push(e);
    }
    if let Some(e) = scalar_times_point(mk_ident(&shape.generator, span), m_g, span) {
        terms.push(e);
    }
    if let Some(e) = scalar_times_point(mk_ident(&shape.x_var, span), m_x, span) {
        terms.push(e);
    }
    let expr = if terms.is_empty() {
        mk_mul(mk_int(0, span), mk_ident(&shape.generator, span), span)
    } else {
        let mut iter = terms.into_iter();
        let mut acc = iter.next().unwrap_or_else(|| mk_int(0, span));
        for t in iter {
            acc = mk_add(acc, t, span);
        }
        acc
    };

    let described = format_linear_combo(&[
        (m_sg, format!("{} * {}", shape.s_var, shape.generator)),
        (m_cx, format!("{} * {}", shape.c_var, shape.x_var)),
        (m_g, shape.generator.clone()),
        (m_x, shape.x_var.clone()),
    ]);
    (expr, described)
}

fn build_simulator_protocol(
    shape: &TextbookShape,
    solved: &Expr,
    proto: &Protocol,
    span: Span,
) -> Protocol {
    let prover_role = RoleDecl {
        name: Ident {
            name: shape.prover.clone(),
            span,
        },
        items: vec![
            RoleItem::Binding(BindingStmt {
                kind: BindingKind::Public,
                name: Ident {
                    name: shape.x_var.clone(),
                    span,
                },
                ty: None,
                value: mk_mul(
                    mk_random_scalar(span),
                    mk_ident(&shape.generator, span),
                    span,
                ),
                span,
            }),
            RoleItem::Binding(BindingStmt {
                kind: BindingKind::Nonce,
                name: Ident {
                    name: shape.s_var.clone(),
                    span,
                },
                ty: None,
                value: mk_random_scalar(span),
                span,
            }),
            RoleItem::Binding(BindingStmt {
                kind: BindingKind::Let,
                name: Ident {
                    name: shape.c_var.clone(),
                    span,
                },
                ty: None,
                value: mk_random_scalar(span),
                span,
            }),
            RoleItem::Binding(BindingStmt {
                kind: BindingKind::Let,
                name: Ident {
                    name: shape.r_var.clone(),
                    span,
                },
                ty: None,
                value: solved.clone(),
                span,
            }),
        ],
        span,
    };
    let verifier_role = RoleDecl {
        name: Ident {
            name: shape.verifier.clone(),
            span,
        },
        items: vec![
            RoleItem::Knows(KnowsStmt {
                owner: Ident {
                    name: shape.prover.clone(),
                    span,
                },
                var: Ident {
                    name: shape.x_var.clone(),
                    span,
                },
                span,
            }),
            RoleItem::Knows(KnowsStmt {
                owner: Ident {
                    name: shape.prover.clone(),
                    span,
                },
                var: Ident {
                    name: shape.c_var.clone(),
                    span,
                },
                span,
            }),
        ],
        span,
    };

    let sends = [
        SendStmt {
            is_reveal: false,
            from: Ident {
                name: shape.prover.clone(),
                span,
            },
            to: Ident {
                name: shape.verifier.clone(),
                span,
            },
            vars: vec![Ident {
                name: shape.r_var.clone(),
                span,
            }],
            span,
        },
        SendStmt {
            is_reveal: false,
            from: Ident {
                name: shape.verifier.clone(),
                span,
            },
            to: Ident {
                name: shape.prover.clone(),
                span,
            },
            vars: vec![Ident {
                name: shape.c_var.clone(),
                span,
            }],
            span,
        },
        SendStmt {
            is_reveal: false,
            from: Ident {
                name: shape.prover.clone(),
                span,
            },
            to: Ident {
                name: shape.verifier.clone(),
                span,
            },
            vars: vec![Ident {
                name: shape.s_var.clone(),
                span,
            }],
            span,
        },
    ];
    let steps: Vec<StepDecl> = proto
        .steps
        .iter()
        .zip(sends)
        .map(|(orig, send)| StepDecl {
            name: orig.name.clone(),
            items: vec![StepItem::Send(send)],
            span: orig.span,
        })
        .collect();

    Protocol {
        name: proto.name.clone(),
        groups: proto.groups.clone(),
        fns: Vec::new(),
        roles: vec![prover_role, verifier_role],
        steps,
        verifies: proto.verifies.clone(),
        threat: None,
        goals: Vec::new(),
        span: proto.span,
    }
}

// ---------------------------------------------------------------------------
// Concrete evaluation and statistical trials
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
struct Sample {
    r_bytes: [u8; 32],
    c: Scalar,
    s: Scalar,
    witness: Option<Scalar>,
    source: &'static str,
}

#[derive(Debug)]
struct ReuseFinding {
    reason: String,
    extracted: Option<Scalar>,
}

fn detect_reuse(samples: &[Sample], response_b: Scalar) -> Option<ReuseFinding> {
    if response_b == Scalar::ZERO {
        return None;
    }
    let mut seen: HashMap<[u8; 32], usize> = HashMap::new();
    for (i, sample) in samples.iter().enumerate() {
        if let Some(&prev_i) = seen.get(&sample.r_bytes) {
            let prev = &samples[prev_i];
            let mut reason = format!(
                "commitment R reused across {} and {} transcript(s)",
                prev.source, sample.source
            );
            let mut extracted = None;
            if prev.c != sample.c {
                reason.push_str(" with different challenges");
                let dc = prev.c - sample.c;
                let candidate = (prev.s - sample.s) * dc.invert() * response_b.invert();
                extracted = Some(candidate);
                if prev.witness == Some(candidate) || sample.witness == Some(candidate) {
                    reason.push_str("; witness recovered from the two responses");
                }
            } else {
                reason.push_str(" with the same challenge");
            }
            return Some(ReuseFinding { reason, extracted });
        }
        seen.insert(sample.r_bytes, i);
    }
    None
}

fn eval_point_eq(
    eq: &PointLin,
    r: RistrettoPoint,
    c: Scalar,
    s: Scalar,
    x: RistrettoPoint,
    generator: RistrettoPoint,
) -> bool {
    let mut sum = RistrettoPoint::identity();
    let coeff_r = eq.get(Basis::R);
    if coeff_r != Scalar::ZERO {
        sum = sum + coeff_r * r;
    }
    let coeff_sg = eq.get(Basis::Sg);
    if coeff_sg != Scalar::ZERO {
        sum = sum + (coeff_sg * s) * generator;
    }
    let coeff_cx = eq.get(Basis::Cx);
    if coeff_cx != Scalar::ZERO {
        sum = sum + (coeff_cx * c) * x;
    }
    let coeff_g = eq.get(Basis::G);
    if coeff_g != Scalar::ZERO {
        sum = sum + coeff_g * generator;
    }
    let coeff_x = eq.get(Basis::X);
    if coeff_x != Scalar::ZERO {
        sum = sum + coeff_x * x;
    }
    sum == RistrettoPoint::identity()
}

fn wire_signature(report: &RunReport) -> Vec<(String, String, String, String, bool, String)> {
    report
        .wire
        .iter()
        .map(|m| {
            (
                m.step.clone(),
                m.from.clone(),
                m.to.clone(),
                m.var.clone(),
                m.revealed,
                m.sent.type_name().to_string(),
            )
        })
        .collect()
}

fn check_signature(report: &RunReport) -> Vec<(String, bool)> {
    report
        .checks
        .iter()
        .map(|c| (c.scope.clone(), c.passed))
        .collect()
}

fn env_value(report: &RunReport, role: &str, var: &str) -> Result<Value, String> {
    report
        .roles
        .get(role)
        .and_then(|env| env.get(var))
        .cloned()
        .ok_or_else(|| format!("role `{role}` has no value `{var}` in the run report"))
}

fn wire_scalar(report: &RunReport, var: &str) -> Result<Scalar, String> {
    match report.wire.iter().find(|m| m.var == var) {
        Some(m) => match &m.sent {
            Value::Scalar(s) => Ok(*s),
            other => Err(format!(
                "wire variable `{var}` has type {}, expected Scalar",
                other.type_name()
            )),
        },
        None => Err(format!("wire variable `{var}` was not sent")),
    }
}

fn wire_point(report: &RunReport, var: &str) -> Result<RistrettoPoint, String> {
    match report.wire.iter().find(|m| m.var == var) {
        Some(m) => match &m.sent {
            Value::Point(p) => Ok(*p),
            other => Err(format!(
                "wire variable `{var}` has type {}, expected Point",
                other.type_name()
            )),
        },
        None => Err(format!("wire variable `{var}` was not sent")),
    }
}

fn value_scalar(value: &Value, what: &str) -> Result<Scalar, String> {
    match value {
        Value::Scalar(s) => Ok(*s),
        other => Err(format!(
            "{what} has type {}, expected Scalar",
            other.type_name()
        )),
    }
}

fn value_point(value: &Value, what: &str) -> Result<RistrettoPoint, String> {
    match value {
        Value::Point(p) => Ok(*p),
        other => Err(format!(
            "{what} has type {}, expected Point",
            other.type_name()
        )),
    }
}

fn check_expected_wire_structure(report: &RunReport, shape: &TextbookShape) -> Result<(), String> {
    if report.wire.len() != 3 {
        return Err(format!(
            "honest execution produced {} wire messages, expected 3 core sigma messages",
            report.wire.len()
        ));
    }
    let expected = [
        (
            shape.step_names[0].as_str(),
            shape.prover.as_str(),
            shape.verifier.as_str(),
            shape.r_var.as_str(),
        ),
        (
            shape.step_names[1].as_str(),
            shape.verifier.as_str(),
            shape.prover.as_str(),
            shape.c_var.as_str(),
        ),
        (
            shape.step_names[2].as_str(),
            shape.prover.as_str(),
            shape.verifier.as_str(),
            shape.s_var.as_str(),
        ),
    ];
    for (msg, (step, from, to, var)) in report.wire.iter().zip(expected) {
        if msg.step != step || msg.from != from || msg.to != to || msg.var != var || msg.revealed {
            return Err(format!(
                "honest wire message `{}` does not match the recognized sigma transcript shape",
                msg.var
            ));
        }
        if msg.delivered.as_ref() != Some(&msg.sent) {
            return Err(format!(
                "honest wire message `{}` was altered or dropped",
                msg.var
            ));
        }
    }
    Ok(())
}

fn extract_honest_sample(report: &RunReport, shape: &TextbookShape) -> Result<Sample, String> {
    if !report.all_passed() {
        return Err("honest execution failed one or more verification asserts".to_string());
    }
    check_expected_wire_structure(report, shape)?;
    let w = value_scalar(
        &env_value(report, &shape.prover, &shape.witness)?,
        "honest witness",
    )?;
    let k = value_scalar(
        &env_value(report, &shape.prover, &shape.k_var)?,
        "honest nonce",
    )?;
    let x = value_point(
        &env_value(report, &shape.prover, &shape.x_var)?,
        "honest statement X",
    )?;
    let r = wire_point(report, &shape.r_var)?;
    let c = wire_scalar(report, &shape.c_var)?;
    let s = wire_scalar(report, &shape.s_var)?;
    let gen_point = RISTRETTO_BASEPOINT_POINT;

    if x != w * gen_point {
        return Err(format!(
            "honest statement `{}` is not `{} * {}`",
            shape.x_var, shape.witness, shape.generator
        ));
    }
    if r != k * gen_point {
        return Err(format!(
            "honest commitment `{}` is not `{} * {}`",
            shape.r_var, shape.k_var, shape.generator
        ));
    }
    if s != shape.a_coef * k + shape.b_coef * c * w {
        return Err(format!(
            "honest response `{}` is not `{} * {} + {} * {} * {}`",
            shape.s_var,
            scalar_coef_string(shape.a_coef),
            shape.k_var,
            scalar_coef_string(shape.b_coef),
            shape.c_var,
            shape.witness
        ));
    }
    if !eval_point_eq(&shape.eq, r, c, s, x, gen_point) {
        return Err(
            "honest transcript does not satisfy the verify equation on concrete values".to_string(),
        );
    }
    Ok(Sample {
        r_bytes: r.compress().to_bytes(),
        c,
        s,
        witness: Some(w),
        source: "honest",
    })
}

fn extract_sim_sample(report: &RunReport, shape: &TextbookShape) -> Result<Sample, String> {
    if !report.all_passed() {
        return Err("simulated execution failed one or more verification asserts".to_string());
    }
    let x = value_point(
        &env_value(report, &shape.verifier, &shape.x_var)?,
        "simulated statement X",
    )?;
    let r = wire_point(report, &shape.r_var)?;
    let c = wire_scalar(report, &shape.c_var)?;
    let s = wire_scalar(report, &shape.s_var)?;
    if !eval_point_eq(&shape.eq, r, c, s, x, RISTRETTO_BASEPOINT_POINT) {
        return Err(
            "simulated transcript does not satisfy the verify equation on concrete values"
                .to_string(),
        );
    }
    Ok(Sample {
        r_bytes: r.compress().to_bytes(),
        c,
        s,
        witness: None,
        source: "simulator",
    })
}

/// Finite-sample sanity check that no bit of the honest response is strongly
/// correlated with the corresponding witness bit. All 256 bits are checked
/// (zero-variance bits skipped). This is a heuristic leak detector, not a
/// proof of independence or indistinguishability.
fn check_correlation(samples: &[Sample], witness: &str, response: &str) -> Result<(), Stop> {
    let n = samples.len() as f64;
    if n < 2.0 {
        return Ok(());
    }
    for bit in 0..256usize {
        let byte = bit / 8;
        let mask = 1u8 << (bit % 8);
        let mut xs = Vec::with_capacity(samples.len());
        let mut ys = Vec::with_capacity(samples.len());
        for sample in samples {
            let w = sample.witness.ok_or_else(|| {
                Stop::app("internal error: honest sample missing witness for correlation check")
            })?;
            let wb = w.as_bytes();
            let sb = sample.s.as_bytes();
            xs.push(if wb[byte] & mask != 0 { 1.0 } else { 0.0 });
            ys.push(if sb[byte] & mask != 0 { 1.0 } else { 0.0 });
        }
        let mean_x: f64 = xs.iter().sum::<f64>() / n;
        let mean_y: f64 = ys.iter().sum::<f64>() / n;
        let var_x: f64 = xs.iter().map(|v| (v - mean_x) * (v - mean_x)).sum();
        let var_y: f64 = ys.iter().map(|v| (v - mean_y) * (v - mean_y)).sum();
        if var_x <= 0.0 || var_y <= 0.0 {
            continue;
        }
        let mut cov = 0.0;
        for (x, y) in xs.iter().zip(ys.iter()) {
            cov += (x - mean_x) * (y - mean_y);
        }
        let corr = cov / (var_x * var_y).sqrt();
        if corr.abs() > CORRELATION_THRESHOLD {
            return Err(Stop::app(format!(
                "honest response `{response}` is correlated with witness `{witness}` at bit {bit} (|r| = {:.3} > {})",
                corr.abs(),
                CORRELATION_THRESHOLD
            )));
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Main validation and checking
// ---------------------------------------------------------------------------

fn check_inner<R: RngCore + CryptoRng>(
    proto: &Protocol,
    goal: &GoalDecl,
    rng: &mut R,
) -> CheckResult {
    let (owner, witness) = match &goal.kind {
        GoalKind::ZeroKnowledge { owner, var } => (owner, var.name.clone()),
        _ => {
            return Err(Stop::app(
                "goal is not a `zero_knowledge Owner.var` declaration",
            ));
        }
    };

    if proto.roles.len() != 2 {
        return Err(Stop::app(format!(
            "v1 zero-knowledge checking supports exactly two roles (prover and verifier); found {}",
            proto.roles.len()
        )));
    }
    let Some(p_role) = proto.roles.iter().find(|r| r.name.name == owner.name) else {
        return Err(Stop::app(format!(
            "goal owner role `{}` does not exist",
            owner.name
        )));
    };
    let prover = p_role.name.name.clone();
    let Some(v_role) = proto.roles.iter().find(|r| r.name.name != prover) else {
        return Err(Stop::app(
            "v1 zero-knowledge checking requires two distinct role names (prover and verifier)",
        ));
    };
    let verifier = v_role.name.name.clone();

    if proto.groups.len() != 1 {
        return Err(Stop::app(format!(
            "v1 zero-knowledge checking requires exactly one group declaration; found {}",
            proto.groups.len()
        )));
    }
    if proto.groups[0].curve.name != "Ristretto255" {
        return Err(Stop::app(format!(
            "unsupported group `{}`; v1 recognizes Ristretto255 only",
            proto.groups[0].curve.name
        )));
    }
    let generator = proto.groups[0].generator.name.clone();

    if proto.threat.is_some() {
        return Err(Stop::app(
            "protocol declares a threat block; v1 zero-knowledge checking only accepts the textbook shape with no threat model",
        ));
    }

    let (binds, sends) = collect_bindings_and_sends(proto, &prover, &verifier)?;

    let mut witness_candidates = Vec::new();
    for item in &p_role.items {
        if let RoleItem::Binding(b) = item {
            if b.name.name == witness {
                witness_candidates.push(b);
            }
        }
    }
    let w_bind = match witness_candidates.as_slice() {
        [b] => *b,
        _ => {
            return Err(Stop::app(format!(
                "witness `{witness}` must be a role-level binding in prover role `{prover}`"
            )));
        }
    };
    if w_bind.kind != BindingKind::Secret
        || !is_random_scalar(&w_bind.value)
        || !ty_is(&w_bind.ty, "Scalar")
    {
        return Err(Stop::app(format!(
            "witness `{witness}` must be a direct role-level `secret {witness} = random(Scalar)`; derived, constant, or verifier-chosen witnesses are outside the v1 textbook shape"
        )));
    }

    let mut x_candidates = Vec::new();
    for item in &p_role.items {
        if let RoleItem::Binding(b) = item {
            if b.kind == BindingKind::Public
                && expr_scaled_point(&b.value, &generator).as_deref() == Some(witness.as_str())
                && ty_is(&b.ty, "Point")
            {
                x_candidates.push(b);
            }
        }
    }
    let x_bind = match x_candidates.as_slice() {
        [b] => *b,
        _ => {
            return Err(Stop::app(format!(
                "prover role `{prover}` must contain exactly one public statement `X = {witness} * {generator}`"
            )));
        }
    };
    let x_var = x_bind.name.name.clone();
    ensure_distinct(&[&prover, &verifier, &generator, &witness, &x_var])?;

    let knows_x = v_role.items.iter().any(|it| {
        matches!(
            it,
            RoleItem::Knows(k) if k.owner.name == prover && k.var.name == x_var
        )
    });
    if !knows_x {
        return Err(Stop::app(format!(
            "verifier role `{verifier}` does not have `knows {prover}.{x_var}` for the public statement"
        )));
    }

    if proto.steps.len() != 3 {
        return Err(Stop::app(format!(
            "expected exactly 3 steps for a 3-move sigma shape (commit, challenge, respond); found {}",
            proto.steps.len()
        )));
    }

    scan_proven_leaks(proto, &binds, &sends, &prover, &witness, &x_var, &generator)?;

    let shape = parse_textbook_shape(
        proto, p_role, v_role, &prover, &verifier, &witness, &x_var, &generator,
    )?;

    // --- Construct the symbolic simulator and run it ------------------------
    let span = goal.span.merge(proto.span);
    let (solved_expr, solved_description) = build_solved_expr(&shape, span);
    let simulator = format!(
        "choose {} and {} uniformly at random from Scalar; set {} = {}; output transcript ({}, {}, {})",
        shape.c_var,
        shape.s_var,
        shape.r_var,
        solved_description,
        shape.r_var,
        shape.c_var,
        shape.s_var
    );
    let sim_proto = build_simulator_protocol(&shape, &solved_expr, proto, span);

    let mut honest_samples: Vec<Sample> = Vec::with_capacity(TRIALS);
    let mut sim_samples: Vec<Sample> = Vec::with_capacity(TRIALS);
    let mut honest_wire_sig: Option<Vec<(String, String, String, String, bool, String)>> = None;
    let mut honest_check_sig: Option<Vec<(String, bool)>> = None;

    for _ in 0..TRIALS {
        let honest = run(proto, &RunOptions::default(), rng)
            .map_err(|d| Stop::app(format!("honest execution failed at runtime: {}", d.message)))?;
        let sample = extract_honest_sample(&honest, &shape).map_err(Stop::app)?;
        let w_sig = wire_signature(&honest);
        let c_sig = check_signature(&honest);
        if let Some(expected) = &honest_wire_sig {
            if *expected != w_sig {
                return Err(Stop::app(
                    "honest transcript wire structure changed between runs",
                ));
            }
            if honest_check_sig.as_ref() != Some(&c_sig) {
                return Err(Stop::app(
                    "honest verify check results changed between runs",
                ));
            }
        } else {
            if c_sig.is_empty() || c_sig.iter().any(|(_, passed)| !passed) {
                return Err(Stop::app(
                    "honest execution has no passing verification asserts",
                ));
            }
            honest_wire_sig = Some(w_sig);
            honest_check_sig = Some(c_sig);
        }
        honest_samples.push(sample);

        let simulated = run(&sim_proto, &RunOptions::default(), rng).map_err(|d| {
            Stop::app(format!(
                "simulator execution failed at runtime: {}",
                d.message
            ))
        })?;
        let sim_sample = extract_sim_sample(&simulated, &shape).map_err(Stop::app)?;
        let sim_wire_sig = wire_signature(&simulated);
        let sim_check_sig = check_signature(&simulated);
        if let Some(expected) = &honest_wire_sig {
            if *expected != sim_wire_sig {
                return Err(Stop::app(format!(
                    "simulated transcript wire structure differs from honest transcripts: honest {:?}, simulated {:?}",
                    expected, sim_wire_sig
                )));
            }
        }
        if let Some(expected) = &honest_check_sig {
            if *expected != sim_check_sig {
                return Err(Stop::app(format!(
                    "simulated transcript verify asserts differ from honest asserts: honest {:?}, simulated {:?}",
                    expected, sim_check_sig
                )));
            }
        }
        sim_samples.push(sim_sample);
    }

    // --- Nonce reuse detection, including a self-check of the detector ------
    let base = honest_samples
        .first()
        .cloned()
        .ok_or_else(|| Stop::app("internal error: no honest trials ran"))?;
    let base_w = base
        .witness
        .ok_or_else(|| Stop::app("internal error: honest sample has no witness"))?;
    let mut probe = base.clone();
    probe.c = probe.c + Scalar::ONE;
    probe.s = probe.s + shape.b_coef * base_w;
    probe.source = "synthetic-reuse-probe";
    let probe_samples = [base.clone(), probe];
    match detect_reuse(&probe_samples, shape.b_coef) {
        Some(finding) if finding.extracted == Some(base_w) => {}
        _ => {
            return Err(Stop::app(
                "nonce-reuse detector self-check failed to recover the witness from a reused commitment",
            ));
        }
    }

    if let Some(f) = detect_reuse(&honest_samples, shape.b_coef) {
        return Err(Stop::sim(format!(
            "nonce reuse detected in honest runs: {}",
            f.reason
        )));
    }
    if let Some(f) = detect_reuse(&sim_samples, shape.b_coef) {
        return Err(Stop::sim(format!(
            "nonce reuse detected in simulated runs: {}",
            f.reason
        )));
    }
    let mut combined = honest_samples.clone();
    combined.extend(sim_samples.iter().cloned());
    if let Some(f) = detect_reuse(&combined, shape.b_coef) {
        return Err(Stop::sim(format!(
            "nonce reuse detected across honest and simulated transcripts: {}",
            f.reason
        )));
    }

    // --- Statistical correlation sanity check -------------------------------
    check_correlation(&honest_samples, &witness, &shape.s_var)?;

    Ok(ZkVerdict::Simulatable {
        simulator,
        trials: TRIALS,
    })
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parser::parse_str;
    use rand_core::OsRng;

    fn parse_proto(src: &str) -> Protocol {
        parse_str(src).expect("protocol should parse")
    }

    fn goal_of(proto: &Protocol) -> &GoalDecl {
        proto
            .goals
            .iter()
            .find(|g| matches!(g.kind, GoalKind::ZeroKnowledge { .. }))
            .expect("protocol should have a zero_knowledge goal")
    }

    fn example_with_zk(name: &str, owner: &str, var: &str) -> Protocol {
        let path = format!(
            "{}/../../examples/goals/{name}.mb",
            env!("CARGO_MANIFEST_DIR")
        );
        let src = std::fs::read_to_string(path).expect("example should exist");
        let mut proto = parse_str(&src).expect("example should parse");
        let span = proto.span;
        proto.goals.push(GoalDecl {
            kind: GoalKind::ZeroKnowledge {
                owner: Ident {
                    name: owner.to_string(),
                    span,
                },
                var: Ident {
                    name: var.to_string(),
                    span,
                },
            },
            span,
        });
        proto
    }

    fn check(proto: &Protocol) -> ZkVerdict {
        check_zero_knowledge(proto, goal_of(proto), &mut OsRng)
    }

    const SCHNORR_BASE: &str = r#"
        protocol TestSchnorr {
            group G = Ristretto255;
            role Prover { secret x = random(Scalar); public X = x * G; }
            role Verifier { knows Prover.X; }
            step commit { Prover { nonce k = random(Scalar); let R = k * G; } Prover -> Verifier: R; }
            step challenge { Verifier { let c = random(Scalar); } Verifier -> Prover: c; }
            step respond { Prover { let s = k + c * x; } Prover -> Verifier: s; }
            verify Verifier { assert s * G == R + c * X; }
            goal zero_knowledge Prover.x;
        }
    "#;

    #[test]
    fn schnorr_is_simulatable() {
        let path = format!("{}/../../examples/schnorr.mb", env!("CARGO_MANIFEST_DIR"));
        let src = std::fs::read_to_string(path).expect("example should exist");
        let mut proto = parse_str(&src).expect("example should parse");
        let span = proto.span;
        proto.goals.push(GoalDecl {
            kind: GoalKind::ZeroKnowledge {
                owner: Ident {
                    name: "Prover".to_string(),
                    span,
                },
                var: Ident {
                    name: "x".to_string(),
                    span,
                },
            },
            span,
        });
        match check(&proto) {
            ZkVerdict::Simulatable { simulator, trials } => {
                assert_eq!(trials, TRIALS);
                assert!(simulator.contains("choose c and s"), "{simulator}");
                assert!(simulator.contains("set R = s * G - c * X"), "{simulator}");
            }
            other => panic!("expected Simulatable, got {other:?}"),
        }
    }

    #[test]
    fn renamed_sigma_variables_are_simulatable() {
        let src = r#"
            protocol RenamedSigma {
                group H = Ristretto255;
                role P {
                    secret w = random(Scalar);
                    public Pub = w * H;
                }
                role V { knows P.Pub; }
                step one {
                    P {
                        nonce nn = random(Scalar);
                        let Com = nn * H;
                    }
                    P -> V: Com;
                }
                step two {
                    V { let chal = random(Scalar); }
                    V -> P: chal;
                }
                step three {
                    P { let resp = chal * w + nn; }
                    P -> V: resp;
                }
                verify V { assert resp * H == Com + chal * Pub; }
                goal zero_knowledge P.w;
            }
        "#;
        let proto = parse_proto(src);
        match check(&proto) {
            ZkVerdict::Simulatable { simulator, .. } => {
                assert!(
                    simulator.contains("Com = resp * H - chal * Pub"),
                    "{simulator}"
                );
            }
            other => panic!("expected Simulatable, got {other:?}"),
        }
    }

    #[test]
    fn scaled_verify_equation_is_solved_symbolically() {
        let src = r#"
            protocol ScaledVerify {
                group G = Ristretto255;
                role Prover {
                    secret x = random(Scalar);
                    public X = x * G;
                }
                role Verifier { knows Prover.X; }
                step commit {
                    Prover {
                        nonce k = random(Scalar);
                        let R = k * G;
                    }
                    Prover -> Verifier: R;
                }
                step challenge {
                    Verifier { let c = random(Scalar); }
                    Verifier -> Prover: c;
                }
                step respond {
                    Prover { let s = k + c * x; }
                    Prover -> Verifier: s;
                }
                verify Verifier { assert 2 * R + 2 * c * X == 2 * s * G; }
                goal zero_knowledge Prover.x;
            }
        "#;
        let proto = parse_proto(src);
        match check(&proto) {
            ZkVerdict::Simulatable { simulator, .. } => {
                assert!(simulator.contains("R = s * G - c * X"), "{simulator}");
            }
            other => panic!("expected Simulatable, got {other:?}"),
        }
    }

    #[test]
    fn scaled_challenge_schnorr_is_simulatable() {
        let src = r#"
            protocol ScaledChallengeSchnorr {
                group G = Ristretto255;
                role Prover { secret x = random(Scalar); public X = x * G; }
                role Verifier { knows Prover.X; }
                step commit { Prover { nonce k = random(Scalar); let R = k * G; } Prover -> Verifier: R; }
                step challenge { Verifier { let c = random(Scalar); } Verifier -> Prover: c; }
                step respond { Prover { let s = k + 2 * c * x; } Prover -> Verifier: s; }
                verify Verifier { assert s * G == R + 2 * c * X; }
                goal zero_knowledge Prover.x;
            }
        "#;
        let proto = parse_proto(src);
        match check(&proto) {
            ZkVerdict::Simulatable { simulator, .. } => {
                assert!(
                    simulator.contains("set R = s * G - 2 * (c * X)"),
                    "{simulator}"
                );
            }
            other => panic!("expected Simulatable, got {other:?}"),
        }
    }

    #[test]
    fn subtracted_challenge_schnorr_is_simulatable() {
        let src = r#"
            protocol SubtractedChallengeSchnorr {
                group G = Ristretto255;
                role Prover { secret x = random(Scalar); public X = x * G; }
                role Verifier { knows Prover.X; }
                step commit { Prover { nonce k = random(Scalar); let R = k * G; } Prover -> Verifier: R; }
                step challenge { Verifier { let c = random(Scalar); } Verifier -> Prover: c; }
                step respond { Prover { let s = k - c * x; } Prover -> Verifier: s; }
                verify Verifier { assert s * G + c * X == R; }
                goal zero_knowledge Prover.x;
            }
        "#;
        let proto = parse_proto(src);
        match check(&proto) {
            ZkVerdict::Simulatable { simulator, .. } => {
                assert!(simulator.contains("set R = s * G + c * X"), "{simulator}");
            }
            other => panic!("expected Simulatable, got {other:?}"),
        }
    }

    #[test]
    fn commuted_renamed_schnorr_is_simulatable() {
        let src = r#"
            protocol CommutedSchnorr {
                group B = Ristretto255;
                role Prover { secret sk = random(Scalar); public PK = B * sk; }
                role Verifier { knows Prover.PK; }
                step commit { Prover { nonce r = random(Scalar); let T = B * r; } Prover -> Verifier: T; }
                step challenge { Verifier { let e = random(Scalar); } Verifier -> Prover: e; }
                step respond { Prover { let z = sk * e + r; } Prover -> Verifier: z; }
                verify Verifier { assert B * z == PK * e + T; }
                goal zero_knowledge Prover.sk;
            }
        "#;
        let proto = parse_proto(src);
        match check(&proto) {
            ZkVerdict::Simulatable { simulator, .. } => {
                assert!(simulator.contains("T = z * B - e * PK"), "{simulator}");
            }
            other => panic!("expected Simulatable, got {other:?}"),
        }
    }

    #[test]
    fn doubled_commitment_response_is_simulatable() {
        let src = r#"
            protocol DoubledResponse {
                group G = Ristretto255;
                role Prover { secret x = random(Scalar); public X = x * G; }
                role Verifier { knows Prover.X; }
                step commit { Prover { nonce k = random(Scalar); let R = k * G; } Prover -> Verifier: R; }
                step challenge { Verifier { let c = random(Scalar); } Verifier -> Prover: c; }
                step respond { Prover { let s = 2 * k + c * x; } Prover -> Verifier: s; }
                verify Verifier { assert s * G == 2 * R + c * X; }
                goal zero_knowledge Prover.x;
            }
        "#;
        let proto = parse_proto(src);
        assert!(matches!(check(&proto), ZkVerdict::Simulatable { .. }));
    }

    #[test]
    fn fiat_shamir_is_not_applicable() {
        let proto = example_with_zk("schnorr_fiat_shamir", "Prover", "x");
        match check(&proto) {
            ZkVerdict::NotApplicable { reason } => {
                assert!(
                    reason.contains("challenge") || reason.contains("commitment"),
                    "{reason}"
                );
            }
            other => panic!("expected NotApplicable, got {other:?}"),
        }
    }

    #[test]
    fn no_challenge_is_not_applicable() {
        let proto = example_with_zk("unsound_no_challenge", "Prover", "x");
        match check(&proto) {
            ZkVerdict::NotApplicable { reason } => {
                assert!(reason.contains("challenge"), "{reason}");
            }
            other => panic!("expected NotApplicable, got {other:?}"),
        }
    }

    #[test]
    fn commit_reveal_and_dh_are_not_applicable() {
        let commit = example_with_zk("commit_reveal", "Alice", "choice");
        assert!(matches!(check(&commit), ZkVerdict::NotApplicable { .. }));
        let dh = example_with_zk("diffie_hellman", "Alice", "a");
        assert!(matches!(check(&dh), ZkVerdict::NotApplicable { .. }));
    }

    #[test]
    fn sending_the_witness_is_not_simulatable() {
        let src = r#"
            protocol LeaksWitness {
                group G = Ristretto255;
                role Prover { secret x = random(Scalar); public X = x * G; }
                role Verifier { knows Prover.X; }
                step commit { Prover { nonce k = random(Scalar); let R = k * G; } Prover -> Verifier: R; }
                step challenge { Verifier { let c = random(Scalar); } Verifier -> Prover: c; }
                step respond {
                    Prover { let s = k + c * x; }
                    Prover -> Verifier: s;
                    Prover -> Verifier: x;
                }
                verify Verifier { assert s * G == R + c * X; }
                goal zero_knowledge Prover.x;
            }
        "#;
        let proto = parse_proto(src);
        match check(&proto) {
            ZkVerdict::NotSimulatable { reason } => {
                assert!(reason.contains("witness"), "{reason}");
            }
            other => panic!("expected NotSimulatable, got {other:?}"),
        }
    }

    #[test]
    fn response_that_is_the_witness_is_not_simulatable() {
        let src = r#"
            protocol LeaksInResponse {
                group G = Ristretto255;
                role Prover { secret x = random(Scalar); public X = x * G; }
                role Verifier { knows Prover.X; }
                step commit { Prover { nonce k = random(Scalar); let R = k * G; } Prover -> Verifier: R; }
                step challenge { Verifier { let c = random(Scalar); } Verifier -> Prover: c; }
                step respond { Prover { let s = x; } Prover -> Verifier: s; }
                verify Verifier { assert s * G == R + c * X; }
                goal zero_knowledge Prover.x;
            }
        "#;
        let proto = parse_proto(src);
        match check(&proto) {
            ZkVerdict::NotSimulatable { reason } => {
                assert!(
                    reason.contains("witness") || reason.contains("masked"),
                    "{reason}"
                );
            }
            other => panic!("expected NotSimulatable, got {other:?}"),
        }
    }

    #[test]
    fn fixed_nonce_is_not_simulatable() {
        let src = r#"
            protocol FixedNonce {
                group G = Ristretto255;
                role Prover { secret x = random(Scalar); public X = x * G; }
                role Verifier { knows Prover.X; }
                step commit { Prover { let k = 7; let R = k * G; } Prover -> Verifier: R; }
                step challenge { Verifier { let c = random(Scalar); } Verifier -> Prover: c; }
                step respond { Prover { let s = k + c * x; } Prover -> Verifier: s; }
                verify Verifier { assert s * G == R + c * X; }
                goal zero_knowledge Prover.x;
            }
        "#;
        let proto = parse_proto(src);
        match check(&proto) {
            ZkVerdict::NotSimulatable { reason } => {
                assert!(
                    reason.contains("nonce") || reason.contains("fresh"),
                    "{reason}"
                );
            }
            other => panic!("expected NotSimulatable, got {other:?}"),
        }
    }

    #[test]
    fn role_level_nonce_is_not_simulatable() {
        let src = r#"
            protocol RoleLevelNonce {
                group G = Ristretto255;
                role Prover {
                    secret x = random(Scalar);
                    public X = x * G;
                    nonce k = random(Scalar);
                }
                role Verifier { knows Prover.X; }
                step commit { Prover { let R = k * G; } Prover -> Verifier: R; }
                step challenge { Verifier { let c = random(Scalar); } Verifier -> Prover: c; }
                step respond { Prover { let s = k + c * x; } Prover -> Verifier: s; }
                verify Verifier { assert s * G == R + c * X; }
                goal zero_knowledge Prover.x;
            }
        "#;
        let proto = parse_proto(src);
        match check(&proto) {
            ZkVerdict::NotSimulatable { reason } => {
                assert!(
                    reason.contains("nonce") || reason.contains("role level"),
                    "{reason}"
                );
            }
            other => panic!("expected NotSimulatable, got {other:?}"),
        }
    }

    #[test]
    fn reused_nonce_mask_is_not_simulatable() {
        let src = r#"
            protocol ReusedNonceMask {
                group G = Ristretto255;
                role Prover { secret x = random(Scalar); public X = x * G; }
                role Verifier { knows Prover.X; }
                step commit { Prover { nonce k = random(Scalar); let R = k * G; } Prover -> Verifier: R; }
                step challenge { Verifier { let c = random(Scalar); } Verifier -> Prover: c; }
                step respond {
                    Prover {
                        let s = k + c * x;
                        let leak = k + x;
                    }
                    Prover -> Verifier: s, leak;
                }
                verify Verifier { assert s * G == R + c * X; }
                goal zero_knowledge Prover.x;
            }
        "#;
        let proto = parse_proto(src);
        match check(&proto) {
            ZkVerdict::NotSimulatable { reason } => {
                assert!(
                    reason.contains("nonce") || reason.contains("witness"),
                    "{reason}"
                );
            }
            other => panic!("expected NotSimulatable, got {other:?}"),
        }
    }

    #[test]
    fn reused_nonce_across_two_responses_is_not_simulatable() {
        let src = r#"
            protocol ReusedNonceTwoResponses {
                group G = Ristretto255;
                role Prover { secret x = random(Scalar); public X = x * G; }
                role Verifier { knows Prover.X; }
                step commit { Prover { nonce k = random(Scalar); let R = k * G; } Prover -> Verifier: R; }
                step challenge {
                    Verifier { let c1 = random(Scalar); let c2 = random(Scalar); }
                    Verifier -> Prover: c1, c2;
                }
                step respond {
                    Prover { let s1 = k + c1 * x; let s2 = k + c2 * x; }
                    Prover -> Verifier: s1, s2;
                }
                verify Verifier {
                    assert s1 * G == R + c1 * X;
                    assert s2 * G == R + c2 * X;
                }
                goal zero_knowledge Prover.x;
            }
        "#;
        let proto = parse_proto(src);
        match check(&proto) {
            ZkVerdict::NotSimulatable { reason } => {
                assert!(
                    reason.contains("nonce") || reason.contains("reused"),
                    "{reason}"
                );
            }
            other => panic!("expected NotSimulatable, got {other:?}"),
        }
    }

    #[test]
    fn knows_witness_dependent_binding_is_not_simulatable() {
        let src = r#"
            protocol KnowsLeak {
                group G = Ristretto255;
                role Prover { secret x = random(Scalar); public X = x * G; let y = x + 1; }
                role Verifier { knows Prover.X; knows Prover.y; }
                step commit { Prover { nonce k = random(Scalar); let R = k * G; } Prover -> Verifier: R; }
                step challenge { Verifier { let c = random(Scalar); } Verifier -> Prover: c; }
                step respond { Prover { let s = k + c * x; } Prover -> Verifier: s; }
                verify Verifier { assert s * G == R + c * X; }
                goal zero_knowledge Prover.x;
            }
        "#;
        let proto = parse_proto(src);
        match check(&proto) {
            ZkVerdict::NotSimulatable { reason } => {
                assert!(
                    reason.contains("witness") || reason.contains("knows"),
                    "{reason}"
                );
            }
            other => panic!("expected NotSimulatable, got {other:?}"),
        }
    }

    // --- Reviewer (agy) adversarial protocols -------------------------------

    #[test]
    fn derived_witness_knows_leak_is_rejected() {
        let src = r#"
            protocol DerivedWitnessKnowsLeak {
                group G = Ristretto255;
                role Prover {
                    public a = random(Scalar);
                    secret x = a;
                    public X = x * G;
                }
                role Verifier { knows Prover.X; knows Prover.a; }
                step commit { Prover { nonce k = random(Scalar); let R = k * G; } Prover -> Verifier: R; }
                step challenge { Verifier { let c = random(Scalar); } Verifier -> Prover: c; }
                step respond { Prover { let s = k + c * x; } Prover -> Verifier: s; }
                verify Verifier { assert s * G == R + c * X; }
                goal zero_knowledge Prover.x;
            }
        "#;
        let proto = parse_proto(src);
        assert!(matches!(check(&proto), ZkVerdict::NotApplicable { .. }));
    }

    #[test]
    fn verifier_chosen_witness_is_rejected() {
        let src = r#"
            protocol VerifierChosenWitness {
                group G = Ristretto255;
                role Prover {
                    knows Verifier.a;
                    secret x = a;
                    public X = x * G;
                }
                role Verifier {
                    public a = random(Scalar);
                    knows Prover.X;
                }
                step commit { Prover { nonce k = random(Scalar); let R = k * G; } Prover -> Verifier: R; }
                step challenge { Verifier { let c = random(Scalar); } Verifier -> Prover: c; }
                step respond { Prover { let s = k + c * x; } Prover -> Verifier: s; }
                verify Verifier { assert s * G == R + c * X; }
                goal zero_knowledge Prover.x;
            }
        "#;
        let proto = parse_proto(src);
        assert!(matches!(check(&proto), ZkVerdict::NotApplicable { .. }));
    }

    #[test]
    fn constant_witness_is_rejected() {
        let src = r#"
            protocol ConstantWitness {
                group G = Ristretto255;
                role Prover { secret x = 42; public X = x * G; }
                role Verifier { knows Prover.X; }
                step commit { Prover { nonce k = random(Scalar); let R = k * G; } Prover -> Verifier: R; }
                step challenge { Verifier { let c = random(Scalar); } Verifier -> Prover: c; }
                step respond { Prover { let s = k + c * x; } Prover -> Verifier: s; }
                verify Verifier { assert s * G == R + c * X; }
                goal zero_knowledge Prover.x;
            }
        "#;
        let proto = parse_proto(src);
        assert!(matches!(check(&proto), ZkVerdict::NotApplicable { .. }));
    }

    #[test]
    fn public_binding_leaks_are_default_denied() {
        let src = r#"
            protocol PublicBindingLeaksWitness {
                group G = Ristretto255;
                role Prover {
                    secret x = random(Scalar);
                    public X = x * G;
                    public leak = x;
                }
                role Verifier { knows Prover.X; }
                step commit { Prover { nonce k = random(Scalar); let R = k * G; } Prover -> Verifier: R; }
                step challenge { Verifier { let c = random(Scalar); } Verifier -> Prover: c; }
                step respond { Prover { let s = k + c * x; } Prover -> Verifier: s; }
                verify Verifier { assert s * G == R + c * X; }
                goal zero_knowledge Prover.x;
            }
        "#;
        let proto = parse_proto(src);
        assert!(matches!(check(&proto), ZkVerdict::NotApplicable { .. }));
    }

    #[test]
    fn public_nonce_in_step_is_default_denied() {
        let src = r#"
            protocol PublicNonceInStep {
                group G = Ristretto255;
                role Prover { secret x = random(Scalar); public X = x * G; }
                role Verifier { knows Prover.X; }
                step commit {
                    Prover { public k = random(Scalar); let R = k * G; }
                    Prover -> Verifier: R;
                }
                step challenge { Verifier { let c = random(Scalar); } Verifier -> Prover: c; }
                step respond { Prover { let s = k + c * x; } Prover -> Verifier: s; }
                verify Verifier { assert s * G == R + c * X; }
                goal zero_knowledge Prover.x;
            }
        "#;
        let proto = parse_proto(src);
        assert!(matches!(check(&proto), ZkVerdict::NotApplicable { .. }));
    }

    #[test]
    fn threat_blocks_are_default_denied() {
        let leak_witness = r#"
            protocol ThreatLeaksWitness {
                group G = Ristretto255;
                role Prover { secret x = random(Scalar); public X = x * G; }
                role Verifier { knows Prover.X; }
                step commit { Prover { nonce k = random(Scalar); let R = k * G; } Prover -> Verifier: R; }
                step challenge { Verifier { let c = random(Scalar); } Verifier -> Prover: c; }
                step respond { Prover { let s = k + c * x; } Prover -> Verifier: s; }
                verify Verifier { assert s * G == R + c * X; }
                threat { leak Prover.x; }
                goal zero_knowledge Prover.x;
            }
        "#;
        assert!(matches!(
            check(&parse_proto(leak_witness)),
            ZkVerdict::NotApplicable { .. }
        ));

        let leak_nonce = leak_witness.replace("leak Prover.x;", "leak Prover.k;");
        assert!(matches!(
            check(&parse_proto(&leak_nonce)),
            ZkVerdict::NotApplicable { .. }
        ));

        let corrupt = leak_witness.replace("leak Prover.x;", "corrupt Prover;");
        assert!(matches!(
            check(&parse_proto(&corrupt)),
            ZkVerdict::NotApplicable { .. }
        ));
    }

    #[test]
    fn undeclared_role_in_step_does_not_panic() {
        let src = r#"
            protocol UndeclaredRoleInStep {
                group G = Ristretto255;
                role Prover { secret x = random(Scalar); public X = x * G; }
                role Verifier { knows Prover.X; }
                step commit {
                    Prover { nonce k = random(Scalar); let R = k * G; }
                    Ghost { let z = 1; }
                    Prover -> Verifier: R;
                }
                step challenge { Verifier { let c = random(Scalar); } Verifier -> Prover: c; }
                step respond { Prover { let s = k + c * x; } Prover -> Verifier: s; }
                verify Verifier { assert s * G == R + c * X; }
                goal zero_knowledge Prover.x;
            }
        "#;
        let proto = parse_proto(src);
        assert!(matches!(check(&proto), ZkVerdict::NotApplicable { .. }));
    }

    #[test]
    fn undeclared_send_target_does_not_panic() {
        let src = SCHNORR_BASE.replace("Prover -> Verifier: R;", "Prover -> Ghost: R;");
        let proto = parse_proto(&src);
        assert!(matches!(check(&proto), ZkVerdict::NotApplicable { .. }));
    }

    #[test]
    fn verifier_shadowing_and_extra_verify_are_default_denied() {
        let shadows = r#"
            protocol VerifierShadowsTranscript {
                group G = Ristretto255;
                role Prover { secret x = random(Scalar); public X = x * G; }
                role Verifier { knows Prover.X; }
                step commit { Prover { nonce k = random(Scalar); let R = k * G; } Prover -> Verifier: R; }
                step challenge { Verifier { let c = random(Scalar); } Verifier -> Prover: c; }
                step respond {
                    Prover { let s = k + c * x; }
                    Prover -> Verifier: s;
                    Verifier { let X = 0 * G; let R = 0 * G; let s = 0; }
                }
                verify Verifier { assert s * G == R + c * X; }
                goal zero_knowledge Prover.x;
            }
        "#;
        assert!(matches!(
            check(&parse_proto(shadows)),
            ZkVerdict::NotApplicable { .. }
        ));

        let global = SCHNORR_BASE.replace(
            "verify Verifier { assert s * G == R + c * X; }",
            "verify Verifier { assert s * G == R + c * X; }\n verify { assert 1 == 1; }",
        );
        assert!(matches!(
            check(&parse_proto(&global)),
            ZkVerdict::NotApplicable { .. }
        ));

        let prover_self = SCHNORR_BASE.replace(
            "verify Verifier { assert s * G == R + c * X; }",
            "verify Verifier { assert s * G == R + c * X; }\n verify Prover { assert k * G == R; }",
        );
        assert!(matches!(
            check(&parse_proto(&prover_self)),
            ZkVerdict::NotApplicable { .. }
        ));
    }

    #[test]
    fn parallel_two_schnorr_and_unrelated_verifier_binding_are_not_applicable() {
        let parallel = r#"
            protocol ParallelTwoSchnorr {
                group G = Ristretto255;
                role Prover { secret x = random(Scalar); public X = x * G; }
                role Verifier { knows Prover.X; }
                step commit {
                    Prover {
                        nonce k1 = random(Scalar);
                        nonce k2 = random(Scalar);
                        let R1 = k1 * G;
                        let R2 = k2 * G;
                    }
                    Prover -> Verifier: R1, R2;
                }
                step challenge { Verifier { let c = random(Scalar); } Verifier -> Prover: c; }
                step respond {
                    Prover {
                        let s1 = k1 + c * x;
                        let s2 = k2 + c * x;
                    }
                    Prover -> Verifier: s1, s2;
                }
                verify Verifier {
                    assert s1 * G == R1 + c * X;
                    assert s2 * G == R2 + c * X;
                }
                goal zero_knowledge Prover.x;
            }
        "#;
        assert!(matches!(
            check(&parse_proto(parallel)),
            ZkVerdict::NotApplicable { .. }
        ));

        let unrelated = SCHNORR_BASE.replace(
            "role Verifier { knows Prover.X; }",
            "role Verifier { knows Prover.X; let k = 1; let z = k + 1; }",
        );
        assert!(matches!(
            check(&parse_proto(&unrelated)),
            ZkVerdict::NotApplicable { .. }
        ));
    }

    #[test]
    fn nonlinear_verify_and_verify_without_r_are_not_applicable() {
        let nonlinear =
            SCHNORR_BASE.replace("assert s * G == R + c * X;", "assert s * X == R + c * X;");
        assert!(matches!(
            check(&parse_proto(&nonlinear)),
            ZkVerdict::NotApplicable { .. }
        ));

        let no_r = SCHNORR_BASE.replace(
            "assert s * G == R + c * X;",
            "assert s * G - c * X == s * G - c * X;",
        );
        assert!(matches!(
            check(&parse_proto(&no_r)),
            ZkVerdict::NotApplicable { .. }
        ));
    }

    #[test]
    fn three_roles_and_derived_witness_wire_leak_are_not_applicable() {
        let three_roles = r#"
            protocol ThreeRoles {
                group G = Ristretto255;
                role Prover { secret x = random(Scalar); public X = x * G; }
                role Verifier { knows Prover.X; }
                role Observer {}
                step commit { Prover { nonce k = random(Scalar); let R = k * G; } Prover -> Verifier: R; }
                step challenge { Verifier { let c = random(Scalar); } Verifier -> Prover: c; }
                step respond { Prover { let s = k + c * x; } Prover -> Verifier: s; }
                verify Verifier { assert s * G == R + c * X; }
                goal zero_knowledge Prover.x;
            }
        "#;
        assert!(matches!(
            check(&parse_proto(three_roles)),
            ZkVerdict::NotApplicable { .. }
        ));

        let derived = r#"
            protocol DerivedWitnessWireLeak {
                group G = Ristretto255;
                role Prover {
                    secret a = random(Scalar);
                    secret x = a + 1;
                    public X = x * G;
                }
                role Verifier { knows Prover.X; }
                step commit { Prover { nonce k = random(Scalar); let R = k * G; } Prover -> Verifier: R; }
                step challenge { Verifier { let c = random(Scalar); } Verifier -> Prover: c; }
                step respond { Prover { let s = k + c * x; } Prover -> Verifier: s, a; }
                verify Verifier { assert s * G == R + c * X; }
                goal zero_knowledge Prover.x;
            }
        "#;
        assert!(matches!(
            check(&parse_proto(derived)),
            ZkVerdict::NotApplicable { .. }
        ));
    }

    #[test]
    fn hash_of_witness_sent_is_default_denied() {
        let src = r#"
            protocol HashOfWitnessSent {
                group G = Ristretto255;
                role Prover { secret x = random(Scalar); public X = x * G; }
                role Verifier { knows Prover.X; }
                step commit {
                    Prover {
                        nonce k = random(Scalar);
                        let R = k * G;
                        let h = hash("leak", x);
                    }
                    Prover -> Verifier: R, h;
                }
                step challenge { Verifier { let c = random(Scalar); } Verifier -> Prover: c; }
                step respond { Prover { let s = k + c * x; } Prover -> Verifier: s; }
                verify Verifier { assert s * G == R + c * X; }
                goal zero_knowledge Prover.x;
            }
        "#;
        assert!(matches!(
            check(&parse_proto(src)),
            ZkVerdict::NotApplicable { .. }
        ));
    }

    #[test]
    fn duplicate_role_names_do_not_panic() {
        let src = r#"
            protocol DuplicateRoles {
                group G = Ristretto255;
                role P {
                    secret w = random(Scalar);
                    public Pub = w * G;
                }
                role P {}
                goal zero_knowledge P.w;
            }
        "#;
        let proto = parse_proto(src);
        assert!(matches!(check(&proto), ZkVerdict::NotApplicable { .. }));
    }

    #[test]
    fn nonce_reuse_detector_extracts_witness_for_general_scaling() {
        for b in [Scalar::ONE, Scalar::from(2u64), -Scalar::ONE] {
            let w = Scalar::from(12345u64);
            let k = Scalar::from(67890u64);
            let c1 = Scalar::from(3u64);
            let c2 = Scalar::from(9u64);
            let r_bytes = (k * RISTRETTO_BASEPOINT_POINT).compress().to_bytes();
            let s1 = k + b * c1 * w;
            let s2 = k + b * c2 * w;
            let a = Sample {
                r_bytes,
                c: c1,
                s: s1,
                witness: Some(w),
                source: "a",
            };
            let bb = Sample {
                r_bytes,
                c: c2,
                s: s2,
                witness: Some(w),
                source: "b",
            };
            let finding = detect_reuse(&[a, bb], b).expect("reused commitment should be detected");
            assert_eq!(finding.extracted, Some(w));

            let distinct = Sample {
                r_bytes: (Scalar::from(11u64) * RISTRETTO_BASEPOINT_POINT)
                    .compress()
                    .to_bytes(),
                c: c2,
                s: s2,
                witness: Some(w),
                source: "c",
            };
            let fresh_a = Sample {
                r_bytes,
                c: c1,
                s: s1,
                witness: Some(w),
                source: "a",
            };
            assert!(detect_reuse(&[fresh_a, distinct], b).is_none());
        }
    }

    // --- Round-2 agy blocking-repro regression tests ------------------------

    #[test]
    fn private_unsent_witness_derived_binding_is_not_applicable() {
        let src = r#"
            protocol PrivateUnusedSecretDerived {
                group G = Ristretto255;
                role Prover {
                    secret x = random(Scalar);
                    public X = x * G;
                    secret neg_x = -x;
                }
                role Verifier { knows Prover.X; }
                step commit { Prover { nonce k = random(Scalar); let R = k * G; } Prover -> Verifier: R; }
                step challenge { Verifier { let c = random(Scalar); } Verifier -> Prover: c; }
                step respond { Prover { let s = k + c * x; } Prover -> Verifier: s; }
                verify Verifier { assert s * G == R + c * X; }
                goal zero_knowledge Prover.x;
            }
        "#;
        let proto = parse_proto(src);
        assert!(matches!(check(&proto), ZkVerdict::NotApplicable { .. }));
    }

    #[test]
    fn intermediate_variable_schnorr_is_not_applicable() {
        let src = r#"
            protocol IntermediateVarSchnorr {
                group G = Ristretto255;
                role Prover { secret x = random(Scalar); public X = x * G; }
                role Verifier { knows Prover.X; }
                step commit { Prover { nonce k = random(Scalar); let R = k * G; } Prover -> Verifier: R; }
                step challenge { Verifier { let c = random(Scalar); } Verifier -> Prover: c; }
                step respond { Prover { let t = c * x; let s = k + t; } Prover -> Verifier: s; }
                verify Verifier { assert s * G == R + c * X; }
                goal zero_knowledge Prover.x;
            }
        "#;
        let proto = parse_proto(src);
        assert!(matches!(check(&proto), ZkVerdict::NotApplicable { .. }));
    }

    #[test]
    fn shifted_challenge_schnorr_is_not_applicable() {
        let src = r#"
            protocol ShiftedChallengeSchnorr {
                group G = Ristretto255;
                role Prover { secret x = random(Scalar); public X = x * G; }
                role Verifier { knows Prover.X; }
                step commit { Prover { nonce k = random(Scalar); let R = k * G; } Prover -> Verifier: R; }
                step challenge { Verifier { let c = random(Scalar); } Verifier -> Prover: c; }
                step respond { Prover { let s = k + (c + 1) * x; } Prover -> Verifier: s; }
                verify Verifier { assert s * G == R + (c + 1) * X; }
                goal zero_knowledge Prover.x;
            }
        "#;
        let proto = parse_proto(src);
        assert!(matches!(check(&proto), ZkVerdict::NotApplicable { .. }));
    }

    #[test]
    fn shifted_response_schnorr_is_not_applicable() {
        let src = r#"
            protocol ShiftedResponseSchnorr {
                group G = Ristretto255;
                role Prover { secret x = random(Scalar); public X = x * G; }
                role Verifier { knows Prover.X; }
                step commit { Prover { nonce k = random(Scalar); let R = k * G; } Prover -> Verifier: R; }
                step challenge { Verifier { let c = random(Scalar); } Verifier -> Prover: c; }
                step respond { Prover { let s = k + c * x + 1; } Prover -> Verifier: s; }
                verify Verifier { assert s * G == R + c * X + G; }
                goal zero_knowledge Prover.x;
            }
        "#;
        let proto = parse_proto(src);
        assert!(matches!(check(&proto), ZkVerdict::NotApplicable { .. }));
    }

    #[test]
    fn scaled_commitment_schnorr_is_not_applicable() {
        let src = r#"
            protocol ScaledCommitValidHVZK {
                group G = Ristretto255;
                role Prover { secret x = random(Scalar); public X = x * G; }
                role Verifier { knows Prover.X; }
                step commit { Prover { nonce k = random(Scalar); let R = (2 * k) * G; } Prover -> Verifier: R; }
                step challenge { Verifier { let c = random(Scalar); } Verifier -> Prover: c; }
                step respond { Prover { let s = 2 * k + c * x; } Prover -> Verifier: s; }
                verify Verifier { assert s * G == R + c * X; }
                goal zero_knowledge Prover.x;
            }
        "#;
        let proto = parse_proto(src);
        assert!(matches!(check(&proto), ZkVerdict::NotApplicable { .. }));
    }

    #[test]
    fn two_nonce_masked_schnorr_is_not_applicable() {
        let src = r#"
            protocol TwoNonceMaskedSchnorr {
                group G = Ristretto255;
                role Prover { secret x = random(Scalar); public X = x * G; }
                role Verifier { knows Prover.X; }
                step commit {
                    Prover {
                        nonce k1 = random(Scalar);
                        nonce k2 = random(Scalar);
                        let R = (k1 + k2) * G;
                    }
                    Prover -> Verifier: R;
                }
                step challenge { Verifier { let c = random(Scalar); } Verifier -> Prover: c; }
                step respond { Prover { let s = k1 + k2 + c * x; } Prover -> Verifier: s; }
                verify Verifier { assert s * G == R + c * X; }
                goal zero_knowledge Prover.x;
            }
        "#;
        let proto = parse_proto(src);
        assert!(matches!(check(&proto), ZkVerdict::NotApplicable { .. }));
    }

    #[test]
    fn bytes_nonce_hash_auxiliary_is_not_applicable() {
        let src = r#"
            protocol BytesNonceAuxHash {
                group G = Ristretto255;
                role Prover { secret x = random(Scalar); public X = x * G; }
                role Verifier { knows Prover.X; }
                step commit {
                    Prover {
                        nonce k = random(Scalar);
                        let R = k * G;
                        nonce r = random(Bytes);
                        let tag = hash("sid", r);
                    }
                    Prover -> Verifier: R, tag;
                }
                step challenge { Verifier { let c = random(Scalar); } Verifier -> Prover: c; }
                step respond { Prover { let s = k + c * x; } Prover -> Verifier: s; }
                verify Verifier { assert s * G == R + c * X; }
                goal zero_knowledge Prover.x;
            }
        "#;
        let proto = parse_proto(src);
        assert!(matches!(check(&proto), ZkVerdict::NotApplicable { .. }));
    }

    #[test]
    fn session_salt_nonce_is_not_applicable() {
        let src = r#"
            protocol SessionSaltNonce {
                group G = Ristretto255;
                role Prover {
                    secret x = random(Scalar);
                    public X = x * G;
                    nonce salt = random(Scalar);
                }
                role Verifier { knows Prover.X; }
                step commit {
                    Prover { nonce k = random(Scalar); let R = k * G; }
                    Prover -> Verifier: salt, R;
                }
                step challenge { Verifier { let c = random(Scalar); } Verifier -> Prover: c; }
                step respond { Prover { let s = k + c * x; } Prover -> Verifier: s; }
                verify Verifier { assert s * G == R + c * X; }
                goal zero_knowledge Prover.x;
            }
        "#;
        let proto = parse_proto(src);
        assert!(matches!(check(&proto), ZkVerdict::NotApplicable { .. }));
    }

    #[test]
    fn witness_and_challenge_independent_responses_are_not_applicable() {
        let zero_b = r#"
            protocol ZeroBCoeffWitnessIndependent {
                group G = Ristretto255;
                role Prover { secret x = random(Scalar); public X = x * G; }
                role Verifier { knows Prover.X; }
                step commit { Prover { nonce k = random(Scalar); let R = k * G; } Prover -> Verifier: R; }
                step challenge { Verifier { let c = random(Scalar); } Verifier -> Prover: c; }
                step respond { Prover { let s = k + 0 * c * x; } Prover -> Verifier: s; }
                verify Verifier { assert s * G == R; }
                goal zero_knowledge Prover.x;
            }
        "#;
        assert!(matches!(
            check(&parse_proto(zero_b)),
            ZkVerdict::NotApplicable { .. }
        ));

        let challenge_independent = r#"
            protocol ChallengeIndependentResponse {
                group G = Ristretto255;
                role Prover { secret x = random(Scalar); public X = x * G; }
                role Verifier { knows Prover.X; }
                step commit { Prover { nonce k = random(Scalar); let R = k * G; } Prover -> Verifier: R; }
                step challenge { Verifier { let c = random(Scalar); } Verifier -> Prover: c; }
                step respond { Prover { let s = k + x; } Prover -> Verifier: s; }
                verify Verifier { assert s * G == R + X; }
                goal zero_knowledge Prover.x;
            }
        "#;
        assert!(matches!(
            check(&parse_proto(challenge_independent)),
            ZkVerdict::NotApplicable { .. }
        ));
    }

    #[test]
    fn fixed_dummy_without_witness_use_is_not_applicable() {
        let src = r#"
            protocol FixedDummyNoWitnessUse {
                group G = Ristretto255;
                role Prover { secret x = random(Scalar); public X = x * G; }
                role Verifier { knows Prover.X; }
                step commit { Prover { let k = 7; let R = k * G; } Prover -> Verifier: R; }
                step challenge { Verifier { let c = random(Scalar); } Verifier -> Prover: c; }
                step respond { Prover { let s = 0; } Prover -> Verifier: s; }
                verify Verifier { assert R == 7 * G; }
                goal zero_knowledge Prover.x;
            }
        "#;
        let proto = parse_proto(src);
        assert!(matches!(check(&proto), ZkVerdict::NotApplicable { .. }));
    }

    #[test]
    fn zero_or_cancelling_commitment_coefficients_are_not_simulatable() {
        let zero_a = r#"
            protocol ZeroACoeffLeak {
                group G = Ristretto255;
                role Prover { secret x = random(Scalar); public X = x * G; }
                role Verifier { knows Prover.X; }
                step commit { Prover { nonce k = random(Scalar); let R = k * G; } Prover -> Verifier: R; }
                step challenge { Verifier { let c = random(Scalar); } Verifier -> Prover: c; }
                step respond { Prover { let s = 0 * k + c * x; } Prover -> Verifier: s; }
                verify Verifier { assert s * G == c * X; }
                goal zero_knowledge Prover.x;
            }
        "#;
        assert!(matches!(
            check(&parse_proto(zero_a)),
            ZkVerdict::NotSimulatable { .. }
        ));

        let cancelling = r#"
            protocol CancellingACoeffLeak {
                group G = Ristretto255;
                role Prover { secret x = random(Scalar); public X = x * G; }
                role Verifier { knows Prover.X; }
                step commit { Prover { nonce k = random(Scalar); let R = k * G; } Prover -> Verifier: R; }
                step challenge { Verifier { let c = random(Scalar); } Verifier -> Prover: c; }
                step respond { Prover { let s = (2 * k - 2 * k) + c * x; } Prover -> Verifier: s; }
                verify Verifier { assert s * G == c * X; }
                goal zero_knowledge Prover.x;
            }
        "#;
        assert!(matches!(
            check(&parse_proto(cancelling)),
            ZkVerdict::NotSimulatable { .. }
        ));
    }

    #[test]
    fn cancelling_gx_verify_terms_are_simulatable() {
        let src = SCHNORR_BASE.replace(
            "assert s * G == R + c * X;",
            "assert (s + 1) * G + X == R + (c + 1) * X + G;",
        );
        let proto = parse_proto(&src);
        assert!(matches!(check(&proto), ZkVerdict::Simulatable { .. }));
    }

    #[test]
    fn verifier_first_typed_roles_are_simulatable() {
        let src = r#"
            protocol VerifierFirstTypedSchnorr {
                group G = Ristretto255;
                role Verifier { knows Prover.X; }
                role Prover {
                    secret x: Scalar = random(Scalar);
                    public X: Point = x * G;
                }
                step commit { Prover { nonce k: Scalar = random(Scalar); let R: Point = k * G; } Prover -> Verifier: R; }
                step challenge { Verifier { let c: Scalar = random(Scalar); } Verifier -> Prover: c; }
                step respond { Prover { let s: Scalar = k + c * x; } Prover -> Verifier: s; }
                verify Verifier { assert s * G == R + c * X; }
                goal zero_knowledge Prover.x;
            }
        "#;
        let proto = parse_proto(src);
        match check(&proto) {
            ZkVerdict::Simulatable { .. } => {}
            other => panic!("expected Simulatable, got {other:?}"),
        }
    }

    #[test]
    fn out_of_shape_fresh_mask_and_opaque_nonce_aux_are_not_applicable() {
        let let_nonce =
            SCHNORR_BASE.replace("nonce k = random(Scalar);", "let k = random(Scalar);");
        assert!(matches!(
            check(&parse_proto(&let_nonce)),
            ZkVerdict::NotApplicable { .. }
        ));

        let opaque_aux = r#"
            protocol OpaqueNonceAux {
                group G = Ristretto255;
                role Prover { secret x = random(Scalar); public X = x * G; }
                role Verifier { knows Prover.X; }
                step commit {
                    Prover {
                        nonce k = random(Scalar);
                        let R = k * G;
                        let h = hash("aux", k);
                    }
                    Prover -> Verifier: R, h;
                }
                step challenge { Verifier { let c = random(Scalar); } Verifier -> Prover: c; }
                step respond { Prover { let s = k + c * x; } Prover -> Verifier: s; }
                verify Verifier { assert s * G == R + c * X; }
                goal zero_knowledge Prover.x;
            }
        "#;
        assert!(matches!(
            check(&parse_proto(opaque_aux)),
            ZkVerdict::NotApplicable { .. }
        ));
    }

    #[test]
    fn observable_random_mask_does_not_exempt_witness_leak() {
        let src = r#"
            protocol ObservableMaskLeak {
                group G = Ristretto255;
                role Prover {
                    secret x = random(Scalar);
                    public X = x * G;
                    public a = random(Scalar);
                }
                role Verifier { knows Prover.X; knows Prover.a; }
                step commit { Prover { nonce k = random(Scalar); let R = k * G; } Prover -> Verifier: R; }
                step challenge { Verifier { let c = random(Scalar); } Verifier -> Prover: c; }
                step respond { Prover { let s = a * x; } Prover -> Verifier: s; }
                verify Verifier { assert s * G == a * X; }
                goal zero_knowledge Prover.x;
            }
        "#;
        let proto = parse_proto(src);
        match check(&proto) {
            ZkVerdict::NotSimulatable { reason } => {
                assert!(
                    reason.contains("witness") || reason.contains("mask"),
                    "{reason}"
                );
            }
            other => panic!("expected NotSimulatable, got {other:?}"),
        }
    }

    #[test]
    fn sent_nonce_disclosure_is_not_simulatable() {
        let src = r#"
            protocol SentNonceDisclosure {
                group G = Ristretto255;
                role Prover { secret x = random(Scalar); public X = x * G; }
                role Verifier { knows Prover.X; }
                step commit {
                    Prover {
                        nonce k = random(Scalar);
                        let t = k + 5;
                    }
                    Prover -> Verifier: t;
                }
                step challenge { Verifier { let c = random(Scalar); } Verifier -> Prover: c; }
                step respond { Prover { let s = k + c * x; } Prover -> Verifier: s; }
                verify Verifier { assert s * G == (t - 5) * G + c * X; }
                goal zero_knowledge Prover.x;
            }
        "#;
        let proto = parse_proto(src);
        match check(&proto) {
            ZkVerdict::NotSimulatable { reason } => {
                assert!(
                    reason.contains("nonce") || reason.contains("discloses"),
                    "{reason}"
                );
            }
            other => panic!("expected NotSimulatable, got {other:?}"),
        }
    }

    #[test]
    fn hidden_fresh_aux_masking_nonce_is_not_applicable() {
        let src = r#"
            protocol HiddenAuxMask {
                group G = Ristretto255;
                role Prover { secret x = random(Scalar); public X = x * G; }
                role Verifier { knows Prover.X; }
                step commit {
                    Prover {
                        nonce k = random(Scalar);
                        nonce r = random(Scalar);
                        let R = k * G;
                        let aux = k + r;
                    }
                    Prover -> Verifier: R, aux;
                }
                step challenge { Verifier { let c = random(Scalar); } Verifier -> Prover: c; }
                step respond { Prover { let s = k + c * x; } Prover -> Verifier: s; }
                verify Verifier { assert s * G == R + c * X; }
                goal zero_knowledge Prover.x;
            }
        "#;
        let proto = parse_proto(src);
        assert!(matches!(check(&proto), ZkVerdict::NotApplicable { .. }));
    }

    #[test]
    fn round5_shared_mask_disclosure_is_not_simulatable() {
        let src = r#"
            protocol SharedMaskLeak {
                group G = Ristretto255;
                role Prover { secret x = random(Scalar); public X = x * G; }
                role Verifier { knows Prover.X; }
                step commit {
                    Prover {
                        nonce k = random(Scalar);
                        nonce r = random(Scalar);
                        let R = k * G;
                        let aux = k + r;
                    }
                    Prover -> Verifier: R, aux;
                }
                step challenge { Verifier { let c = random(Scalar); } Verifier -> Prover: c; }
                step respond { Prover { let s = k + r + c * x; } Prover -> Verifier: s; }
                verify Verifier { assert s * G == aux * G + c * X; }
                goal zero_knowledge Prover.x;
            }
        "#;
        let proto = parse_proto(src);
        match check(&proto) {
            ZkVerdict::NotSimulatable { reason } => {
                assert!(
                    reason.contains("nonce") || reason.contains("discloses"),
                    "{reason}"
                );
            }
            other => panic!("expected NotSimulatable, got {other:?}"),
        }
    }

    // --- agy Round-3 blocking repro regression tests ------------------------

    #[test]
    fn round3_point_auxiliary_and_scaled_commitments_are_not_applicable() {
        let src = r#"
            protocol AuxNonceThreePoints {
                group G = Ristretto255;
                role Prover { secret x = random(Scalar); public X = x * G; }
                role Verifier { knows Prover.X; }
                step commit {
                    Prover {
                        nonce k = random(Scalar);
                        let R = k * G;
                        nonce r = random(Scalar);
                        let A = r * G;
                        let B = (2 * r) * G;
                        let D = (3 * r) * G;
                    }
                    Prover -> Verifier: R, A, B, D;
                }
                step challenge { Verifier { let c = random(Scalar); } Verifier -> Prover: c; }
                step respond { Prover { let s = k + c * x; } Prover -> Verifier: s; }
                verify Verifier { assert s * G == R + c * X; }
                goal zero_knowledge Prover.x;
            }
        "#;
        assert!(matches!(
            check(&parse_proto(src)),
            ZkVerdict::NotApplicable { .. }
        ));

        let scaled = r#"
            protocol RedundantScaledCommitment {
                group G = Ristretto255;
                role Prover { secret x = random(Scalar); public X = x * G; }
                role Verifier { knows Prover.X; }
                step commit {
                    Prover {
                        nonce k = random(Scalar);
                        let R1 = k * G;
                        let R2 = (2 * k) * G;
                    }
                    Prover -> Verifier: R1, R2;
                }
                step challenge { Verifier { let c = random(Scalar); } Verifier -> Prover: c; }
                step respond { Prover { let s = k + c * x; } Prover -> Verifier: s; }
                verify Verifier { assert s * G == R1 + c * X; }
                goal zero_knowledge Prover.x;
            }
        "#;
        assert!(matches!(
            check(&parse_proto(scaled)),
            ZkVerdict::NotApplicable { .. }
        ));
    }

    #[test]
    fn round3_point_sum_and_additive_nonce_variants_are_not_applicable() {
        let point_sum = r#"
            protocol PointSumRx {
                group G = Ristretto255;
                role Prover { secret x = random(Scalar); public X = x * G; }
                role Verifier { knows Prover.X; }
                step commit {
                    Prover {
                        nonce k = random(Scalar);
                        let R = k * G;
                        let T = k * G + x * G;
                    }
                    Prover -> Verifier: R, T;
                }
                step challenge { Verifier { let c = random(Scalar); } Verifier -> Prover: c; }
                step respond { Prover { let s = k + c * x; } Prover -> Verifier: s; }
                verify Verifier {
                    assert s * G == R + c * X;
                    assert T == R + X;
                }
                goal zero_knowledge Prover.x;
            }
        "#;
        assert!(matches!(
            check(&parse_proto(point_sum)),
            ZkVerdict::NotApplicable { .. }
        ));

        let additive = r#"
            protocol AdditiveIndependentNonces {
                group G = Ristretto255;
                role Prover { secret x = random(Scalar); public X = x * G; }
                role Verifier { knows Prover.X; }
                step commit {
                    Prover {
                        nonce k = random(Scalar);
                        nonce k2 = random(Scalar);
                        let R1 = k * G;
                        let R2 = (k + k2) * G;
                    }
                    Prover -> Verifier: R1, R2;
                }
                step challenge { Verifier { let c = random(Scalar); } Verifier -> Prover: c; }
                step respond {
                    Prover {
                        let s1 = k + c * x;
                        let s2 = k + k2 + c * x;
                    }
                    Prover -> Verifier: s1, s2;
                }
                verify Verifier {
                    assert s1 * G == R1 + c * X;
                    assert s2 * G == R2 + c * X;
                }
                goal zero_knowledge Prover.x;
            }
        "#;
        assert!(matches!(
            check(&parse_proto(additive)),
            ZkVerdict::NotApplicable { .. }
        ));

        let duplicate = r#"
            protocol ScaledDuplicateResponse {
                group G = Ristretto255;
                role Prover { secret x = random(Scalar); public X = x * G; }
                role Verifier { knows Prover.X; }
                step commit { Prover { nonce k = random(Scalar); let R = k * G; } Prover -> Verifier: R; }
                step challenge { Verifier { let c = random(Scalar); } Verifier -> Prover: c; }
                step respond {
                    Prover {
                        let s1 = k + c * x;
                        let s2 = 2 * k + 2 * c * x;
                    }
                    Prover -> Verifier: s1, s2;
                }
                verify Verifier {
                    assert s1 * G == R + c * X;
                    assert s2 * G == 2 * R + 2 * c * X;
                }
                goal zero_knowledge Prover.x;
            }
        "#;
        assert!(matches!(
            check(&parse_proto(duplicate)),
            ZkVerdict::NotApplicable { .. }
        ));
    }

    #[test]
    fn round3_salt_and_offset_nonces_with_fresh_k_are_not_applicable() {
        let salt = r#"
            protocol SaltAddedToMaskedResponse {
                group G = Ristretto255;
                role Prover { secret x = random(Scalar); public X = x * G; }
                role Verifier { knows Prover.X; }
                step commit {
                    Prover {
                        nonce k = random(Scalar);
                        let R = k * G;
                        nonce salt = random(Scalar);
                    }
                    Prover -> Verifier: salt, R;
                }
                step challenge { Verifier { let c = random(Scalar); } Verifier -> Prover: c; }
                step respond { Prover { let s = k + salt + c * x; } Prover -> Verifier: s; }
                verify Verifier { assert s * G == R + salt * G + c * X; }
                goal zero_knowledge Prover.x;
            }
        "#;
        assert!(matches!(
            check(&parse_proto(salt)),
            ZkVerdict::NotApplicable { .. }
        ));

        let role_offset = r#"
            protocol RoleLevelOffsetWithFreshK {
                group G = Ristretto255;
                role Prover {
                    secret x = random(Scalar);
                    public X = x * G;
                    nonce off = random(Scalar);
                }
                role Verifier { knows Prover.X; }
                step commit { Prover { nonce k = random(Scalar); let R = k * G; } Prover -> Verifier: R; }
                step challenge { Verifier { let c = random(Scalar); } Verifier -> Prover: c; }
                step respond { Prover { let s = k + off + c * x; } Prover -> Verifier: s; }
                verify Verifier { assert s * G == R + c * X; }
                goal zero_knowledge Prover.x;
            }
        "#;
        assert!(matches!(
            check(&parse_proto(role_offset)),
            ZkVerdict::NotApplicable { .. }
        ));

        let fixed_offset = r#"
            protocol FixedOffsetWithFreshK {
                group G = Ristretto255;
                role Prover {
                    secret x = random(Scalar);
                    public X = x * G;
                    nonce off = 7;
                }
                role Verifier { knows Prover.X; }
                step commit { Prover { nonce k = random(Scalar); let R = k * G; } Prover -> Verifier: R; }
                step challenge { Verifier { let c = random(Scalar); } Verifier -> Prover: c; }
                step respond { Prover { let s = k + off + c * x; } Prover -> Verifier: s; }
                verify Verifier { assert s * G == R + c * X; }
                goal zero_knowledge Prover.x;
            }
        "#;
        assert!(matches!(
            check(&parse_proto(fixed_offset)),
            ZkVerdict::NotApplicable { .. }
        ));
    }

    #[test]
    fn round3_global_verify_invariants_are_not_observable() {
        let neg_x = r#"
            protocol GlobalVerifySpecInvariant {
                group G = Ristretto255;
                role Prover {
                    secret x = random(Scalar);
                    public X = x * G;
                    secret neg_x = -x;
                }
                role Verifier { knows Prover.X; }
                step commit { Prover { nonce k = random(Scalar); let R = k * G; } Prover -> Verifier: R; }
                step challenge { Verifier { let c = random(Scalar); } Verifier -> Prover: c; }
                step respond { Prover { let s = k + c * x; } Prover -> Verifier: s; }
                verify Verifier { assert s * G == R + c * X; }
                verify { assert Prover.neg_x + Prover.x == 0; }
                goal zero_knowledge Prover.x;
            }
        "#;
        assert!(matches!(
            check(&parse_proto(neg_x)),
            ZkVerdict::NotApplicable { .. }
        ));

        let intermediate = r#"
            protocol GlobalVerifyIntermediateVar {
                group G = Ristretto255;
                role Prover { secret x = random(Scalar); public X = x * G; }
                role Verifier { knows Prover.X; }
                step commit { Prover { nonce k = random(Scalar); let R = k * G; } Prover -> Verifier: R; }
                step challenge { Verifier { let c = random(Scalar); } Verifier -> Prover: c; }
                step respond {
                    Prover {
                        let t = c * x;
                        let s = k + t;
                    }
                    Prover -> Verifier: s;
                }
                verify Verifier { assert s * G == R + c * X; }
                verify { assert Prover.t == Verifier.c * Prover.x; }
                goal zero_knowledge Prover.x;
            }
        "#;
        assert!(matches!(
            check(&parse_proto(intermediate)),
            ZkVerdict::NotApplicable { .. }
        ));
    }

    #[test]
    fn round3_aliased_and_hashed_fresh_masks_are_not_applicable() {
        let scaled_alias = r#"
            protocol AliasedScaledNonceShifted {
                group G = Ristretto255;
                role Prover { secret x = random(Scalar); public X = x * G; }
                role Verifier { knows Prover.X; }
                step commit {
                    Prover {
                        nonce k = random(Scalar);
                        let m = 2 * k;
                        let R = m * G;
                    }
                    Prover -> Verifier: R;
                }
                step challenge { Verifier { let c = random(Scalar); } Verifier -> Prover: c; }
                step respond { Prover { let s = m + (c + 1) * x; } Prover -> Verifier: s; }
                verify Verifier { assert s * G == R + (c + 1) * X; }
                goal zero_knowledge Prover.x;
            }
        "#;
        assert!(matches!(
            check(&parse_proto(scaled_alias)),
            ZkVerdict::NotApplicable { .. }
        ));

        let sum_alias = r#"
            protocol SumNoncesAliasShifted {
                group G = Ristretto255;
                role Prover { secret x = random(Scalar); public X = x * G; }
                role Verifier { knows Prover.X; }
                step commit {
                    Prover {
                        nonce k1 = random(Scalar);
                        nonce k2 = random(Scalar);
                        let k = k1 + k2;
                        let R = k * G;
                    }
                    Prover -> Verifier: R;
                }
                step challenge { Verifier { let c = random(Scalar); } Verifier -> Prover: c; }
                step respond { Prover { let s = k + c * x + 1; } Prover -> Verifier: s; }
                verify Verifier { assert s * G == R + c * X + G; }
                goal zero_knowledge Prover.x;
            }
        "#;
        assert!(matches!(
            check(&parse_proto(sum_alias)),
            ZkVerdict::NotApplicable { .. }
        ));

        let hashed = r#"
            protocol HashedBytesNonceShifted {
                group G = Ristretto255;
                role Prover { secret x = random(Scalar); public X = x * G; }
                role Verifier { knows Prover.X; }
                step commit {
                    Prover {
                        nonce r = random(Bytes);
                        let k = hash_scalar("k", r);
                        let R = k * G;
                    }
                    Prover -> Verifier: R;
                }
                step challenge { Verifier { let c = random(Scalar); } Verifier -> Prover: c; }
                step respond { Prover { let s = k + c * x + 1; } Prover -> Verifier: s; }
                verify Verifier { assert s * G == R + c * X + G; }
                goal zero_knowledge Prover.x;
            }
        "#;
        assert!(matches!(
            check(&parse_proto(hashed)),
            ZkVerdict::NotApplicable { .. }
        ));

        let otp = r#"
            protocol AliasedNonceOneTimePad {
                group G = Ristretto255;
                role Prover { secret x = random(Scalar); public X = x * G; }
                role Verifier { knows Prover.X; }
                step commit {
                    Prover {
                        nonce k = random(Scalar);
                        let m = k;
                        let R = m * G;
                    }
                    Prover -> Verifier: R;
                }
                step challenge { Verifier { let c = random(Scalar); } Verifier -> Prover: c; }
                step respond { Prover { let s = m + x; } Prover -> Verifier: s; }
                verify Verifier { assert s * G == R + X; }
                goal zero_knowledge Prover.x;
            }
        "#;
        assert!(matches!(
            check(&parse_proto(otp)),
            ZkVerdict::NotApplicable { .. }
        ));

        let shifted = r#"
            protocol AliasedNonceShiftedChallenge {
                group G = Ristretto255;
                role Prover { secret x = random(Scalar); public X = x * G; }
                role Verifier { knows Prover.X; }
                step commit {
                    Prover {
                        nonce k = random(Scalar);
                        let m = k;
                        let R = m * G;
                    }
                    Prover -> Verifier: R;
                }
                step challenge { Verifier { let c = random(Scalar); } Verifier -> Prover: c; }
                step respond { Prover { let s = m + (c + 1) * x; } Prover -> Verifier: s; }
                verify Verifier { assert s * G == R + (c + 1) * X; }
                goal zero_knowledge Prover.x;
            }
        "#;
        assert!(matches!(
            check(&parse_proto(shifted)),
            ZkVerdict::NotApplicable { .. }
        ));
    }

    #[test]
    fn round3_concrete_nonce_and_witness_leaks_stay_not_simulatable() {
        let deterministic = r#"
            protocol DeterministicNonceFromX {
                group G = Ristretto255;
                role Prover { secret x = random(Scalar); public X = x * G; }
                role Verifier { knows Prover.X; }
                step commit {
                    Prover {
                        nonce k = hash_scalar("k", x);
                        let R = k * G;
                    }
                    Prover -> Verifier: R;
                }
                step challenge { Verifier { let c = random(Scalar); } Verifier -> Prover: c; }
                step respond { Prover { let s = k + c * x; } Prover -> Verifier: s; }
                verify Verifier { assert s * G == R + c * X; }
                goal zero_knowledge Prover.x;
            }
        "#;
        assert!(matches!(
            check(&parse_proto(deterministic)),
            ZkVerdict::NotSimulatable { .. }
        ));

        let nonce_is_witness = r#"
            protocol NonceEqualsWitness {
                group G = Ristretto255;
                role Prover { secret x = random(Scalar); public X = x * G; }
                role Verifier { knows Prover.X; }
                step commit { Prover { nonce k = x; let R = k * G; } Prover -> Verifier: R; }
                step challenge { Verifier { let c = random(Scalar); } Verifier -> Prover: c; }
                step respond { Prover { let s = k + c * x; } Prover -> Verifier: s; }
                verify Verifier { assert s * G == R + c * X; }
                goal zero_knowledge Prover.x;
            }
        "#;
        assert!(matches!(
            check(&parse_proto(nonce_is_witness)),
            ZkVerdict::NotSimulatable { .. }
        ));

        let compound = r#"
            protocol CompoundRandomNonce {
                group G = Ristretto255;
                role Prover { secret x = random(Scalar); public X = x * G; }
                role Verifier { knows Prover.X; }
                step commit { Prover { nonce k = 2 * random(Scalar); let R = k * G; } Prover -> Verifier: R; }
                step challenge { Verifier { let c = random(Scalar); } Verifier -> Prover: c; }
                step respond { Prover { let s = k + c * x; } Prover -> Verifier: s; }
                verify Verifier { assert s * G == R + c * X; }
                goal zero_knowledge Prover.x;
            }
        "#;
        assert!(matches!(
            check(&parse_proto(compound)),
            ZkVerdict::NotApplicable { .. }
        ));

        let linear_leak = r#"
            protocol LinearWitnessLeakNoNonce {
                group G = Ristretto255;
                role Prover { secret x = random(Scalar); public X = x * G; }
                role Verifier { knows Prover.X; }
                step commit { Prover { nonce k = random(Scalar); let R = k * G; } Prover -> Verifier: R; }
                step challenge { Verifier { let c = random(Scalar); } Verifier -> Prover: c; }
                step respond { Prover { let s = 3 * x + 5; } Prover -> Verifier: s; }
                verify Verifier { assert s * G == 3 * X + 5 * G; }
                goal zero_knowledge Prover.x;
            }
        "#;
        assert!(matches!(
            check(&parse_proto(linear_leak)),
            ZkVerdict::NotSimulatable { .. }
        ));
    }

    #[test]
    fn round6_multiplied_nonce_reuse_leak_is_not_simulatable() {
        let src = r#"
            protocol MultipliedNonceReuseLeak {
                group G = Ristretto255;
                role Prover { secret x = random(Scalar); public X = x * G; }
                role Verifier { knows Prover.X; }
                step commit { Prover { nonce k = random(Scalar); let R = k * G; } Prover -> Verifier: R; }
                step challenge { Verifier { let c = random(Scalar); } Verifier -> Prover: c; }
                step respond {
                    Prover {
                        let s1 = k + c * x;
                        let s2 = c * k + 3 * x;
                    }
                    Prover -> Verifier: s1, s2;
                }
                verify Verifier {
                    assert s1 * G == R + c * X;
                    assert s2 * G == c * R + 3 * X;
                }
                goal zero_knowledge Prover.x;
            }
        "#;
        let proto = parse_proto(src);
        match check(&proto) {
            ZkVerdict::NotSimulatable { reason } => {
                assert!(
                    reason.contains("nonce") || reason.contains("independent"),
                    "{reason}"
                );
            }
            other => panic!("expected NotSimulatable, got {other:?}"),
        }
    }

    // --- agy Round-4 blocking repro regression tests ------------------------

    #[test]
    fn round4_aliased_and_imported_points_are_not_applicable() {
        let aliased_generator = r#"
            protocol AliasedGeneratorSchnorr {
                group G = Ristretto255;
                role Prover { secret x = random(Scalar); public X = x * G; }
                role Verifier { knows Prover.X; }
                step commit {
                    Prover {
                        let G2 = G;
                        nonce k = random(Scalar);
                        let R = k * G2;
                    }
                    Prover -> Verifier: R;
                }
                step challenge { Verifier { let c = random(Scalar); } Verifier -> Prover: c; }
                step respond { Prover { let s = k + c * x; } Prover -> Verifier: s; }
                verify Verifier { assert s * G == R + c * X; }
                goal zero_knowledge Prover.x;
            }
        "#;
        assert!(matches!(
            check(&parse_proto(aliased_generator)),
            ZkVerdict::NotApplicable { .. }
        ));

        let aliased_witness_point = r#"
            protocol AliasedGenPublicWitnessDirect {
                group G = Ristretto255;
                role Prover { secret x = random(Scalar); public X = x * G; }
                role Verifier { knows Prover.X; }
                step commit {
                    Prover {
                        let G2 = G;
                        let Y = x * G2;
                        nonce k = random(Scalar);
                        let R = k * G;
                    }
                    Prover -> Verifier: Y, R;
                }
                step challenge { Verifier { let c = random(Scalar); } Verifier -> Prover: c; }
                step respond { Prover { let s = k + c * x; } Prover -> Verifier: s; }
                verify Verifier {
                    assert s * G == R + c * X;
                    assert Y == X;
                }
                goal zero_knowledge Prover.x;
            }
        "#;
        assert!(matches!(
            check(&parse_proto(aliased_witness_point)),
            ZkVerdict::NotApplicable { .. }
        ));

        let point_sum = r#"
            protocol AliasedCommitmentPointSum {
                group G = Ristretto255;
                role Prover { secret x = random(Scalar); public X = x * G; }
                role Verifier { knows Prover.X; }
                step commit {
                    Prover {
                        let G2 = G;
                        nonce k = random(Scalar);
                        let T = k * G2 + x * G2;
                        let R = k * G;
                    }
                    Prover -> Verifier: T, R;
                }
                step challenge { Verifier { let c = random(Scalar); } Verifier -> Prover: c; }
                step respond { Prover { let s = k + c * x; } Prover -> Verifier: s; }
                verify Verifier { assert s * G == R + c * X; }
                goal zero_knowledge Prover.x;
            }
        "#;
        assert!(matches!(
            check(&parse_proto(point_sum)),
            ZkVerdict::NotApplicable { .. }
        ));

        let scaled_witness_point = r#"
            protocol ScaledGenPublicWitnessPoint {
                group G = Ristretto255;
                role Prover { secret x = random(Scalar); public X = x * G; }
                role Verifier { knows Prover.X; }
                step commit {
                    Prover {
                        let H = 2 * G;
                        let Y = x * H;
                        nonce k = random(Scalar);
                        let R = k * G;
                    }
                    Prover -> Verifier: Y, R;
                }
                step challenge { Verifier { let c = random(Scalar); } Verifier -> Prover: c; }
                step respond { Prover { let s = k + c * x; } Prover -> Verifier: s; }
                verify Verifier { assert s * G == R + c * X; }
                goal zero_knowledge Prover.x;
            }
        "#;
        assert!(matches!(
            check(&parse_proto(scaled_witness_point)),
            ZkVerdict::NotApplicable { .. }
        ));

        let scaled_gen = r#"
            protocol ScaledGenCommitmentPoint {
                group G = Ristretto255;
                role Prover { secret x = random(Scalar); public X = x * G; }
                role Verifier { knows Prover.X; }
                step commit {
                    Prover {
                        let H = 2 * G;
                        nonce k = random(Scalar);
                        let R = k * G;
                        let R2 = k * H;
                    }
                    Prover -> Verifier: R, R2;
                }
                step challenge { Verifier { let c = random(Scalar); } Verifier -> Prover: c; }
                step respond { Prover { let s = k + c * x; } Prover -> Verifier: s; }
                verify Verifier { assert s * G == R + c * X; }
                goal zero_knowledge Prover.x;
            }
        "#;
        assert!(matches!(
            check(&parse_proto(scaled_gen)),
            ZkVerdict::NotApplicable { .. }
        ));

        let imported_gen = r#"
            protocol VerifierKnownGenPointR2 {
                group G = Ristretto255;
                role Prover { knows Verifier.H; secret x = random(Scalar); public X = x * G; }
                role Verifier { knows Prover.X; public H = G; }
                step commit {
                    Prover {
                        nonce k = random(Scalar);
                        let R = k * G;
                        let R2 = k * H;
                    }
                    Prover -> Verifier: R, R2;
                }
                step challenge { Verifier { let c = random(Scalar); } Verifier -> Prover: c; }
                step respond { Prover { let s = k + c * x; } Prover -> Verifier: s; }
                verify Verifier { assert s * G == R + c * X; }
                goal zero_knowledge Prover.x;
            }
        "#;
        assert!(matches!(
            check(&parse_proto(imported_gen)),
            ZkVerdict::NotApplicable { .. }
        ));

        let imported_gen_y = r#"
            protocol VerifierKnownGenPointY {
                group G = Ristretto255;
                role Prover { knows Verifier.H; secret x = random(Scalar); public X = x * G; }
                role Verifier { knows Prover.X; public H = G; }
                step commit {
                    Prover {
                        let Y = x * H;
                        nonce k = random(Scalar);
                        let R = k * G;
                    }
                    Prover -> Verifier: Y, R;
                }
                step challenge { Verifier { let c = random(Scalar); } Verifier -> Prover: c; }
                step respond { Prover { let s = k + c * x; } Prover -> Verifier: s; }
                verify Verifier { assert s * G == R + c * X; }
                goal zero_knowledge Prover.x;
            }
        "#;
        assert!(matches!(
            check(&parse_proto(imported_gen_y)),
            ZkVerdict::NotApplicable { .. }
        ));

        let imported_direct = r#"
            protocol VerifierKnownGenDirectG {
                group G = Ristretto255;
                role Prover { knows Verifier.H; secret x = random(Scalar); public X = x * G; }
                role Verifier { knows Prover.X; public H = G; }
                step commit { Prover { nonce k = random(Scalar); let R = k * H; } Prover -> Verifier: R; }
                step challenge { Verifier { let c = random(Scalar); } Verifier -> Prover: c; }
                step respond { Prover { let s = k + c * x; } Prover -> Verifier: s; }
                verify Verifier { assert s * G == R + c * X; }
                goal zero_knowledge Prover.x;
            }
        "#;
        assert!(matches!(
            check(&parse_proto(imported_direct)),
            ZkVerdict::NotApplicable { .. }
        ));

        let double_gen = r#"
            protocol DoubleGenViaAddCommit {
                group G = Ristretto255;
                role Prover { secret x = random(Scalar); public X = x * G; }
                role Verifier { knows Prover.X; }
                step commit {
                    Prover {
                        let H = G + G;
                        nonce k = random(Scalar);
                        let R = k * G;
                        let R2 = k * H;
                    }
                    Prover -> Verifier: R, R2;
                }
                step challenge { Verifier { let c = random(Scalar); } Verifier -> Prover: c; }
                step respond { Prover { let s = k + c * x; } Prover -> Verifier: s; }
                verify Verifier { assert s * G == R + c * X; }
                goal zero_knowledge Prover.x;
            }
        "#;
        assert!(matches!(
            check(&parse_proto(double_gen)),
            ZkVerdict::NotApplicable { .. }
        ));

        let plus_gen = r#"
            protocol AliasedGeneratorPlusG {
                group G = Ristretto255;
                role Prover { secret x = random(Scalar); public X = x * G; }
                role Verifier { knows Prover.X; }
                step commit {
                    Prover {
                        let G2 = G;
                        let A = x * G2 + G2;
                        nonce k = random(Scalar);
                        let R = k * G;
                    }
                    Prover -> Verifier: A, R;
                }
                step challenge { Verifier { let c = random(Scalar); } Verifier -> Prover: c; }
                step respond { Prover { let s = k + c * x; } Prover -> Verifier: s; }
                verify Verifier { assert s * G == R + c * X; }
                goal zero_knowledge Prover.x;
            }
        "#;
        assert!(matches!(
            check(&parse_proto(plus_gen)),
            ZkVerdict::NotApplicable { .. }
        ));
    }

    #[test]
    fn round4_linear_combo_and_salt_nonces_are_not_applicable() {
        let salt_offset = r#"
            protocol SaltOffsetSentLinearly {
                group G = Ristretto255;
                role Prover { secret x = random(Scalar); public X = x * G; }
                role Verifier { knows Prover.X; }
                step commit {
                    Prover {
                        nonce k = random(Scalar);
                        let R = k * G;
                        nonce salt = random(Scalar);
                        let salt_out = salt + 1;
                    }
                    Prover -> Verifier: salt_out, R;
                }
                step challenge { Verifier { let c = random(Scalar); } Verifier -> Prover: c; }
                step respond { Prover { let s = k + salt + c * x; } Prover -> Verifier: s; }
                verify Verifier { assert s * G == R + (salt_out - 1) * G + c * X; }
                goal zero_knowledge Prover.x;
            }
        "#;
        assert!(matches!(
            check(&parse_proto(salt_offset)),
            ZkVerdict::NotApplicable { .. }
        ));

        let independent = r#"
            protocol IndependentLinearCombos {
                group G = Ristretto255;
                role Prover { secret x = random(Scalar); public X = x * G; }
                role Verifier { knows Prover.X; }
                step commit {
                    Prover {
                        nonce k = random(Scalar);
                        nonce r = random(Scalar);
                        let R = (k + 2 * r) * G;
                        let aux = k + r;
                    }
                    Prover -> Verifier: R, aux;
                }
                step challenge { Verifier { let c = random(Scalar); } Verifier -> Prover: c; }
                step respond { Prover { let s = k + 2 * r + c * x; } Prover -> Verifier: s; }
                verify Verifier { assert s * G == R + c * X; }
                goal zero_knowledge Prover.x;
            }
        "#;
        assert!(matches!(
            check(&parse_proto(independent)),
            ZkVerdict::NotApplicable { .. }
        ));

        let third_nonce = r#"
            protocol AuxMaskedByThirdFreshNonce {
                group G = Ristretto255;
                role Prover { secret x = random(Scalar); public X = x * G; }
                role Verifier { knows Prover.X; }
                step commit {
                    Prover {
                        nonce k = random(Scalar);
                        nonce r = random(Scalar);
                        nonce m = random(Scalar);
                        let R = (k + r) * G;
                        let aux = k + r + m;
                    }
                    Prover -> Verifier: R, aux;
                }
                step challenge { Verifier { let c = random(Scalar); } Verifier -> Prover: c; }
                step respond { Prover { let s = k + r + c * x; } Prover -> Verifier: s; }
                verify Verifier { assert s * G == R + c * X; }
                goal zero_knowledge Prover.x;
            }
        "#;
        assert!(matches!(
            check(&parse_proto(third_nonce)),
            ZkVerdict::NotApplicable { .. }
        ));

        let two_fresh = r#"
            protocol TwoFreshNoncesSaltPublicSent {
                group G = Ristretto255;
                role Prover { secret x = random(Scalar); public X = x * G; }
                role Verifier { knows Prover.X; }
                step commit {
                    Prover {
                        nonce k = random(Scalar);
                        nonce salt = random(Scalar);
                        let R = k * G;
                        let t = salt + 0;
                    }
                    Prover -> Verifier: t, R;
                }
                step challenge { Verifier { let c = random(Scalar); } Verifier -> Prover: c; }
                step respond { Prover { let s = k + salt + c * x; } Prover -> Verifier: s; }
                verify Verifier { assert s * G == R + (t - 0) * G + c * X; }
                goal zero_knowledge Prover.x;
            }
        "#;
        assert!(matches!(
            check(&parse_proto(two_fresh)),
            ZkVerdict::NotApplicable { .. }
        ));
    }

    #[test]
    fn round4_aliased_duplicate_responses_are_not_applicable() {
        let aliased_challenge = r#"
            protocol AliasedChallengeDuplicateResp {
                group G = Ristretto255;
                role Prover { secret x = random(Scalar); public X = x * G; }
                role Verifier { knows Prover.X; }
                step commit { Prover { nonce k = random(Scalar); let R = k * G; } Prover -> Verifier: R; }
                step challenge { Verifier { let c = random(Scalar); } Verifier -> Prover: c; }
                step respond {
                    Prover {
                        let c2 = c;
                        let s1 = k + c * x;
                        let s2 = k + c2 * x;
                    }
                    Prover -> Verifier: s1, s2;
                }
                verify Verifier {
                    assert s1 * G == R + c * X;
                    assert s2 == s1;
                }
                goal zero_knowledge Prover.x;
            }
        "#;
        assert!(matches!(
            check(&parse_proto(aliased_challenge)),
            ZkVerdict::NotApplicable { .. }
        ));

        let aliased_intermediate = r#"
            protocol AliasedDuplicateResponse {
                group G = Ristretto255;
                role Prover { secret x = random(Scalar); public X = x * G; }
                role Verifier { knows Prover.X; }
                step commit { Prover { nonce k = random(Scalar); let R = k * G; } Prover -> Verifier: R; }
                step challenge { Verifier { let c = random(Scalar); } Verifier -> Prover: c; }
                step respond {
                    Prover {
                        let t = c * x;
                        let s1 = k + c * x;
                        let s2 = k + t;
                    }
                    Prover -> Verifier: s1, s2;
                }
                verify Verifier {
                    assert s1 * G == R + c * X;
                    assert s2 == s1;
                }
                goal zero_knowledge Prover.x;
            }
        "#;
        assert!(matches!(
            check(&parse_proto(aliased_intermediate)),
            ZkVerdict::NotApplicable { .. }
        ));
    }

    #[test]
    fn opus_verifier_derived_scalars_are_not_applicable() {
        let b1 = r#"
            protocol VerifierAliasChallenge {
                group G = Ristretto255;
                role Prover { secret x = random(Scalar); public X = x * G; }
                role Verifier { knows Prover.X; }
                step commit { Prover { nonce k = random(Scalar); let R = k * G; } Prover -> Verifier: R; }
                step challenge { Verifier { let c = random(Scalar); let d = c; } Verifier -> Prover: c, d; }
                step respond { Prover { let s = k + c * x; let s2 = k + d * x; } Prover -> Verifier: s, s2; }
                verify Verifier { assert s * G == R + c * X; }
                goal zero_knowledge Prover.x;
            }
        "#;
        assert!(matches!(
            check(&parse_proto(b1)),
            ZkVerdict::NotApplicable { .. }
        ));

        let b2 = r#"
            protocol VerifierConstantChallenge {
                group G = Ristretto255;
                role Prover { secret x = random(Scalar); public X = x * G; }
                role Verifier { knows Prover.X; }
                step commit { Prover { nonce k = random(Scalar); let R = k * G; } Prover -> Verifier: R; }
                step challenge { Verifier { let c = random(Scalar); let d = 1; } Verifier -> Prover: c, d; }
                step respond { Prover { let s = k + c * x; let s2 = k + c * d * x; } Prover -> Verifier: s, s2; }
                verify Verifier { assert s * G == R + c * X; }
                goal zero_knowledge Prover.x;
            }
        "#;
        assert!(matches!(
            check(&parse_proto(b2)),
            ZkVerdict::NotApplicable { .. }
        ));

        let b3 = r#"
            protocol VerifierZeroCoeffReveal {
                group G = Ristretto255;
                role Prover { secret x = random(Scalar); public X = x * G; }
                role Verifier { knows Prover.X; }
                step commit { Prover { nonce k = random(Scalar); let R = k * G; } Prover -> Verifier: R; }
                step challenge { Verifier { let c = random(Scalar); let z = c - c; } Verifier -> Prover: c, z; }
                step respond { Prover { let s = k + c * x; let t = z * x; } Prover -> Verifier: s; reveal Prover -> Verifier: t; }
                verify Verifier { assert s * G == R + c * X; }
                goal zero_knowledge Prover.x;
            }
        "#;
        assert!(matches!(
            check(&parse_proto(b3)),
            ZkVerdict::NotApplicable { .. }
        ));

        let b4 = r#"
            protocol VerifierKnownAliasCancel {
                group G = Ristretto255;
                role Prover { secret x = random(Scalar); public X = x * G; }
                role Verifier { knows Prover.X; }
                step commit { Prover { nonce k = random(Scalar); let R = k * G; } Prover -> Verifier: R; }
                step challenge { Verifier { let c = random(Scalar); let d = c; } Verifier -> Prover: c, d; }
                step respond { Prover { let s = k + c * x; let t = c * x - d * x; } Prover -> Verifier: s; reveal Prover -> Verifier: t; }
                verify Verifier { assert s * G == R + c * X; }
                goal zero_knowledge Prover.x;
            }
        "#;
        assert!(matches!(
            check(&parse_proto(b4)),
            ZkVerdict::NotApplicable { .. }
        ));

        let b5 = r#"
            protocol VerifierOneReveal {
                group G = Ristretto255;
                role Prover { secret x = random(Scalar); public X = x * G; }
                role Verifier { knows Prover.X; }
                step commit { Prover { nonce k = random(Scalar); let R = k * G; } Prover -> Verifier: R; }
                step challenge { Verifier { let c = random(Scalar); let d = 1; } Verifier -> Prover: c, d; }
                step respond { Prover { let s = k + c * x; let t = (d - 1) * x; } Prover -> Verifier: s; reveal Prover -> Verifier: t; }
                verify Verifier { assert s * G == R + c * X; }
                goal zero_knowledge Prover.x;
            }
        "#;
        assert!(matches!(
            check(&parse_proto(b5)),
            ZkVerdict::NotApplicable { .. }
        ));
    }

    #[test]
    fn opus_derived_random_nonces_are_not_applicable() {
        let a2 = r#"
            protocol NonceTwoRandom {
                group G = Ristretto255;
                role Prover { secret x = random(Scalar); public X = x * G; }
                role Verifier { knows Prover.X; }
                step commit { Prover { nonce k = 2 * random(Scalar); let R = k * G; } Prover -> Verifier: R; }
                step challenge { Verifier { let c = random(Scalar); } Verifier -> Prover: c; }
                step respond { Prover { let s = k + c * x; } Prover -> Verifier: s; }
                verify Verifier { assert s * G == R + c * X; }
                goal zero_knowledge Prover.x;
            }
        "#;
        assert!(matches!(
            check(&parse_proto(a2)),
            ZkVerdict::NotApplicable { .. }
        ));

        let a3 = r#"
            protocol NonceRandomPlusOne {
                group G = Ristretto255;
                role Prover { secret x = random(Scalar); public X = x * G; }
                role Verifier { knows Prover.X; }
                step commit { Prover { nonce k = random(Scalar) + 1; let R = k * G; } Prover -> Verifier: R; }
                step challenge { Verifier { let c = random(Scalar); } Verifier -> Prover: c; }
                step respond { Prover { let s = k + c * x; } Prover -> Verifier: s; }
                verify Verifier { assert s * G == R + c * X; }
                goal zero_knowledge Prover.x;
            }
        "#;
        assert!(matches!(
            check(&parse_proto(a3)),
            ZkVerdict::NotApplicable { .. }
        ));

        let a4 = r#"
            protocol LetRandomPlusZero {
                group G = Ristretto255;
                role Prover { secret x = random(Scalar); public X = x * G; }
                role Verifier { knows Prover.X; }
                step commit { Prover { let k = random(Scalar) + 0; let R = k * G; } Prover -> Verifier: R; }
                step challenge { Verifier { let c = random(Scalar); } Verifier -> Prover: c; }
                step respond { Prover { let s = k + c * x; } Prover -> Verifier: s; }
                verify Verifier { assert s * G == R + c * X; }
                goal zero_knowledge Prover.x;
            }
        "#;
        assert!(matches!(
            check(&parse_proto(a4)),
            ZkVerdict::NotApplicable { .. }
        ));

        let a5 = r#"
            protocol NonceInvRandom {
                group G = Ristretto255;
                role Prover { secret x = random(Scalar); public X = x * G; }
                role Verifier { knows Prover.X; }
                step commit { Prover { nonce k = inv(random(Scalar)); let R = k * G; } Prover -> Verifier: R; }
                step challenge { Verifier { let c = random(Scalar); } Verifier -> Prover: c; }
                step respond { Prover { let s = k + c * x; } Prover -> Verifier: s; }
                verify Verifier { assert s * G == R + c * X; }
                goal zero_knowledge Prover.x;
            }
        "#;
        assert!(matches!(
            check(&parse_proto(a5)),
            ZkVerdict::NotApplicable { .. }
        ));
    }

    #[test]
    fn opus_prover_derived_scalars_are_not_applicable() {
        let f1 = r#"
            protocol ProverZeroSent {
                group G = Ristretto255;
                role Prover { secret x = random(Scalar); public X = x * G; }
                role Verifier { knows Prover.X; }
                step commit { Prover { nonce k = random(Scalar); let R = k * G; } Prover -> Verifier: R; }
                step challenge { Verifier { let c = random(Scalar); } Verifier -> Prover: c; }
                step respond {
                    Prover {
                        let s = k + c * x;
                        let z = c - c;
                        let t = z * x;
                    }
                    Prover -> Verifier: s, z;
                    reveal Prover -> Verifier: t;
                }
                verify Verifier { assert s * G == R + c * X; }
                goal zero_knowledge Prover.x;
            }
        "#;
        assert!(matches!(
            check(&parse_proto(f1)),
            ZkVerdict::NotApplicable { .. }
        ));

        let f2 = r#"
            protocol ProverAliasSent {
                group G = Ristretto255;
                role Prover { secret x = random(Scalar); public X = x * G; }
                role Verifier { knows Prover.X; }
                step commit { Prover { nonce k = random(Scalar); let R = k * G; } Prover -> Verifier: R; }
                step challenge { Verifier { let c = random(Scalar); } Verifier -> Prover: c; }
                step respond {
                    Prover {
                        let s = k + c * x;
                        let d = c;
                        let t = c * x - d * x;
                    }
                    Prover -> Verifier: s, d;
                    reveal Prover -> Verifier: t;
                }
                verify Verifier { assert s * G == R + c * X; }
                goal zero_knowledge Prover.x;
            }
        "#;
        assert!(matches!(
            check(&parse_proto(f2)),
            ZkVerdict::NotApplicable { .. }
        ));

        let f3 = r#"
            protocol ProverConstantSent {
                group G = Ristretto255;
                role Prover { secret x = random(Scalar); public X = x * G; }
                role Verifier { knows Prover.X; }
                step commit { Prover { nonce k = random(Scalar); let R = k * G; } Prover -> Verifier: R; }
                step challenge { Verifier { let c = random(Scalar); } Verifier -> Prover: c; }
                step respond {
                    Prover {
                        let s = k + c * x;
                        let d = 1;
                        let t = (d - 1) * x;
                    }
                    Prover -> Verifier: s, d;
                    reveal Prover -> Verifier: t;
                }
                verify Verifier { assert s * G == R + c * X; }
                goal zero_knowledge Prover.x;
            }
        "#;
        assert!(matches!(
            check(&parse_proto(f3)),
            ZkVerdict::NotApplicable { .. }
        ));

        let f4 = r#"
            protocol ProverAliasDuplicateResponse {
                group G = Ristretto255;
                role Prover { secret x = random(Scalar); public X = x * G; }
                role Verifier { knows Prover.X; }
                step commit { Prover { nonce k = random(Scalar); let R = k * G; } Prover -> Verifier: R; }
                step challenge { Verifier { let c = random(Scalar); } Verifier -> Prover: c; }
                step respond {
                    Prover {
                        let s = k + c * x;
                        let d = c;
                        let s2 = k + d * x;
                    }
                    Prover -> Verifier: s, s2, d;
                }
                verify Verifier {
                    assert s * G == R + c * X;
                    assert s2 * G == R + d * X;
                }
                goal zero_knowledge Prover.x;
            }
        "#;
        assert!(matches!(
            check(&parse_proto(f4)),
            ZkVerdict::NotApplicable { .. }
        ));
    }

    #[test]
    fn opus_advisories_demote_to_not_applicable() {
        let inconsistent = SCHNORR_BASE.replace(
            "assert s * G == R + c * X;",
            "assert s * G == R + 2 * c * X;",
        );
        assert!(matches!(
            check(&parse_proto(&inconsistent)),
            ZkVerdict::NotApplicable { .. }
        ));

        let witness_to_ghost =
            SCHNORR_BASE.replace("Prover -> Verifier: R;", "Prover -> Ghost: x;");
        assert!(matches!(
            check(&parse_proto(&witness_to_ghost)),
            ZkVerdict::NotApplicable { .. }
        ));
    }
}
