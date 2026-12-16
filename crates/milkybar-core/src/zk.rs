//! Honest-verifier zero-knowledge (HVZK) checking for 3-move sigma protocols (v1).
//!
//! This module implements a deliberately narrow checker for the interactive
//! Schnorr-style shape used by `examples/goals/schnorr.mb`:
//!
//! * a prover role holds a secret witness `w` and a public statement `X = w * G`;
//! * the prover sends a commitment `R = k * G` for a fresh nonce `k`;
//! * the verifier sends a fresh random scalar challenge `c`;
//! * the prover sends the response `s = k + c * w`; and
//! * the verifier's `verify` block asserts a linear group equation in
//!   `s * G`, `R`, `c * X` that can be solved for `R`.
//!
//! The checker builds the standard symbolically-solved simulator (choose `c`
//! and `s` uniformly at random, solve the verification equation for `R`),
//! rewrites it into a protocol AST, runs it through `crate::runtime::run`, and
//! checks that the resulting transcripts have the same wire structure as
//! honest transcripts and satisfy the same verification asserts. It also runs
//! both protocols many times and checks concrete algebraic consistency, a
//! bitwise correlation sanity check between the honest response and witness,
//! and that reuse of a commitment/nonce across transcripts (including across
//! the honest and simulated sets) is detected.
//!
//! # What each verdict means — and what it does not prove
//!
//! [`ZkVerdict::Simulatable`] means only that:
//!
//! 1. the protocol matched the restricted v1 sigma shape above;
//! 2. the simulator constructed by solving the linear verify equation ran for
//!    `trials` simulated executions, every simulated transcript satisfied the
//!    protocol's verify asserts, and its wire structure and value types matched
//!    honest transcripts; and
//! 3. `trials` honest executions succeeded with all checks passing, the
//!    concrete relations `R = k * G`, `s = k + c * w`, and the verify equations
//!    held, no nonce/commitment reuse was observed in or across the trial sets,
//!    and a finite-sample bit-correlation check between `s` and `w` found no
//!    strong correlation.
//!
//! This is **not** a proof of computational indistinguishability, simulation
//! soundness, extractability/soundness, zero knowledge against malicious or
//! aborting verifiers, or security of non-interactive/Fiat-Shamir transforms.
//! The statistical checks are finite sanity checks, not cryptographic
//! reductions, and the shape analysis is syntactic and intentionally
//! conservative: anything outside the v1 shape returns
//! [`ZkVerdict::NotApplicable`] or [`ZkVerdict::NotSimulatable`], never a pass.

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
const CORRELATION_THRESHOLD: f64 = 0.6;

/// The result of checking one `goal zero_knowledge Owner.var;` declaration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ZkVerdict {
    /// The protocol matched the v1 3-move sigma shape, the standard simulator
    /// was constructed symbolically, simulated executions produced accepting
    /// transcripts with the same wire structure as honest transcripts, and the
    /// finite statistical / nonce-reuse checks passed.
    ///
    /// `simulator` is a human-readable description of the solved simulator
    /// (including the equation solved for the commitment); `trials` is the
    /// number of honest executions and, separately, simulated executions that
    /// were run. This does **not** prove computational indistinguishability.
    Simulatable { simulator: String, trials: usize },
    /// The protocol was recognized as a sigma-like attempt, but a concrete
    /// honesty or leakage property failed: for example a fixed/reused nonce, a
    /// sent witness or witness-dependent leak, hidden witness dependence in
    /// the response, a failing honest/simulated verify assert, or detected
    /// commitment/nonce reuse. This is never a pass.
    NotSimulatable { reason: String },
    /// The protocol or goal is outside the restricted v1 shape that this
    /// checker models (for example Fiat-Shamir, non-linear verification, a
    /// missing challenge, or more than two roles), so no claim is made. This
    /// is never a pass.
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
/// and does not prove.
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
// AST event collection
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct BindInfo {
    role: String,
    name: String,
    stmt: BindingStmt,
    order: usize,
    in_step: bool,
    #[allow(dead_code)]
    step_idx: Option<usize>,
}

#[derive(Debug, Clone)]
struct WireInfo {
    order: usize,
    step_idx: usize,
    step_name: String,
    var: String,
    from: String,
    to: String,
    reveal: bool,
    stmt: SendStmt,
    var_ident: Ident,
}

fn collect_events(proto: &Protocol) -> Result<(Vec<BindInfo>, Vec<WireInfo>), Stop> {
    let mut binds = Vec::new();
    let mut wires = Vec::new();
    let mut order = 0usize;

    for role in &proto.roles {
        for item in &role.items {
            if let RoleItem::Binding(b) = item {
                binds.push(BindInfo {
                    role: role.name.name.clone(),
                    name: b.name.name.clone(),
                    stmt: b.clone(),
                    order,
                    in_step: false,
                    step_idx: None,
                });
                order += 1;
            }
        }
    }

    for (step_idx, step) in proto.steps.iter().enumerate() {
        for item in &step.items {
            match item {
                StepItem::RoleBlock(rb) => {
                    for stmt in &rb.stmts {
                        match stmt {
                            LocalStmt::Binding(b) => {
                                binds.push(BindInfo {
                                    role: rb.role.name.clone(),
                                    name: b.name.name.clone(),
                                    stmt: b.clone(),
                                    order,
                                    in_step: true,
                                    step_idx: Some(step_idx),
                                });
                                order += 1;
                            }
                            LocalStmt::Assert(_) => {
                                return Err(Stop::app(
                                    "step-level assertions are outside the v1 3-move sigma shape",
                                ));
                            }
                        }
                    }
                }
                StepItem::Send(s) => {
                    for var in &s.vars {
                        wires.push(WireInfo {
                            order,
                            step_idx,
                            step_name: step.name.name.clone(),
                            var: var.name.clone(),
                            from: s.from.name.clone(),
                            to: s.to.name.clone(),
                            reveal: s.is_reveal,
                            stmt: s.clone(),
                            var_ident: var.clone(),
                        });
                    }
                    order += 1;
                }
            }
        }
    }

    let mut seen = BTreeSet::new();
    for b in &binds {
        if !seen.insert((b.role.clone(), b.name.clone())) {
            return Err(Stop::app(format!(
                "variable `{}` is bound more than once in role `{}`; the v1 sigma shape requires unique bindings",
                b.name, b.role
            )));
        }
    }

    Ok((binds, wires))
}

fn lookup_binding<'a>(binds: &'a [BindInfo], role: &str, name: &str) -> Option<&'a BindInfo> {
    binds.iter().find(|b| b.role == role && b.name == name)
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

fn expr_mentions_ident(expr: &Expr, name: &str) -> bool {
    match &expr.kind {
        ExprKind::Ident(n) => n == name,
        ExprKind::Qualified { .. } | ExprKind::Int(_) | ExprKind::String(_) | ExprKind::Bool(_) => {
            false
        }
        ExprKind::Unary { expr, .. } => expr_mentions_ident(expr, name),
        ExprKind::Binary { left, right, .. } => {
            expr_mentions_ident(left, name) || expr_mentions_ident(right, name)
        }
        ExprKind::Call { args, .. } => args.iter().any(|a| expr_mentions_ident(a, name)),
    }
}

fn expr_mentions_qualified(expr: &Expr, role: &str, var: &str) -> bool {
    match &expr.kind {
        ExprKind::Qualified { role: r, var: v } => r.name == role && v.name == var,
        ExprKind::Ident(_) | ExprKind::Int(_) | ExprKind::String(_) | ExprKind::Bool(_) => false,
        ExprKind::Unary { expr, .. } => expr_mentions_qualified(expr, role, var),
        ExprKind::Binary { left, right, .. } => {
            expr_mentions_qualified(left, role, var) || expr_mentions_qualified(right, role, var)
        }
        ExprKind::Call { args, .. } => args.iter().any(|a| expr_mentions_qualified(a, role, var)),
    }
}

fn count_var_occurrences(expr: &Expr, name: &str) -> usize {
    match &expr.kind {
        ExprKind::Ident(n) => usize::from(n == name),
        ExprKind::Qualified { var, .. } => usize::from(var.name == name),
        ExprKind::Int(_) | ExprKind::String(_) | ExprKind::Bool(_) => 0,
        ExprKind::Unary { expr, .. } => count_var_occurrences(expr, name),
        ExprKind::Binary { left, right, .. } => {
            count_var_occurrences(left, name) + count_var_occurrences(right, name)
        }
        ExprKind::Call { args, .. } => args.iter().map(|a| count_var_occurrences(a, name)).sum(),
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

/// Computes which bindings in the prover role depend on the witness. The
/// public statement `X = w * G` is treated as public and therefore excluded
/// from the secret-taint set.
fn compute_secret_deps(
    binds: &[BindInfo],
    prover: &str,
    witness: &str,
    public_stmt: &str,
) -> BTreeSet<String> {
    let mut deps = BTreeSet::new();
    deps.insert(witness.to_string());
    let prover_binds: Vec<&BindInfo> = binds.iter().filter(|b| b.role == prover).collect();

    loop {
        let mut changed = false;
        for b in &prover_binds {
            if b.name == witness || b.name == public_stmt || deps.contains(&b.name) {
                continue;
            }
            let mut ids = BTreeSet::new();
            collect_idents(&b.stmt.value, &mut ids);
            let mut uses_secret = ids.iter().any(|id| deps.contains(id));
            if !uses_secret && expr_mentions_qualified(&b.stmt.value, prover, witness) {
                uses_secret = true;
            }
            if !uses_secret {
                for dep in &deps {
                    if expr_mentions_qualified(&b.stmt.value, prover, dep) {
                        uses_secret = true;
                        break;
                    }
                }
            }
            if uses_secret {
                deps.insert(b.name.clone());
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }
    deps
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

fn parse_verifies(
    proto: &Protocol,
    verifier: &str,
    names: &VerifyNames<'_>,
) -> Result<(Vec<PointLin>, usize), String> {
    let asserts: Vec<&AssertStmt> = proto
        .verifies
        .iter()
        .filter(|v| v.role.as_ref().is_some_and(|r| r.name == verifier))
        .flat_map(|v| v.asserts.iter())
        .collect();
    if asserts.is_empty() {
        return Err(format!("verifier `{verifier}` has no verify assertions"));
    }
    let mut eqs = Vec::new();
    let mut primary = None;
    for a in asserts {
        let eq = parse_assert_equation(a, names).ok_or_else(|| {
            "verify assertion is not a linear group equation in s, R, c, X".to_string()
        })?;
        if primary.is_none()
            && eq.get(Basis::R) != Scalar::ZERO
            && eq.get(Basis::Sg) != Scalar::ZERO
            && eq.get(Basis::Cx) != Scalar::ZERO
        {
            primary = Some(eqs.len());
        }
        eqs.push(eq);
    }
    let Some(idx) = primary else {
        return Err(
            "verify equation does not linearly bind the response, commitment, challenge and statement"
                .to_string(),
        );
    };
    Ok((eqs, idx))
}

// Scalar polynomial used only to recognize the exact response shape
// `s = k + c * w` up to commutativity and harmless constant-zero terms.

#[derive(Clone, Debug, Default)]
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
        let mut out = ScalarPoly::default();
        for (m1, c1) in &self.terms {
            for (m2, c2) in &other.terms {
                let mono = if m1.is_empty() {
                    m2.clone()
                } else if m2.is_empty() {
                    m1.clone()
                } else if m1.len() == 1 && m2.len() == 1 {
                    let mut v = vec![m1[0].clone(), m2[0].clone()];
                    v.sort();
                    v
                } else {
                    return None;
                };
                out.add_term(mono, *c1 * *c2);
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

fn is_exact_response(expr: &Expr, k: &str, c: &str, witness: &str) -> bool {
    let Some(poly) = parse_scalar_poly(expr) else {
        return false;
    };
    if poly.terms.len() != 2 {
        return false;
    }
    let k_mono = vec![k.to_string()];
    let mut cw_mono = vec![c.to_string(), witness.to_string()];
    cw_mono.sort();
    poly.terms.get(&k_mono) == Some(&Scalar::ONE) && poly.terms.get(&cw_mono) == Some(&Scalar::ONE)
}

// ---------------------------------------------------------------------------
// Shape recognition
// ---------------------------------------------------------------------------

struct Core {
    prover: String,
    verifier: String,
    witness: String,
    x_var: String,
    generator: String,
    k_var: String,
    k_bind: BindInfo,
    r_var: String,
    r_wire: WireInfo,
    r_idx: usize,
    c_var: String,
    c_bind: BindInfo,
    c_wire: WireInfo,
    c_idx: usize,
    s_var: String,
    s_bind: BindInfo,
    s_wire: WireInfo,
    s_idx: usize,
    verify_eqs: Vec<PointLin>,
    primary_eq: usize,
}

#[allow(clippy::too_many_arguments)]
fn early_leak_reason(
    binds: &[BindInfo],
    wires: &[WireInfo],
    prover: &str,
    witness: &str,
    public_stmt: &str,
    k_var: &str,
    k_bind: &BindInfo,
    r_var: &str,
    c_var: &str,
    s_var: &str,
    s_bind: &BindInfo,
) -> Option<String> {
    if k_var == witness {
        return Some(format!(
            "commitment uses the witness `{witness}` directly instead of a fresh nonce"
        ));
    }
    let secret_deps = compute_secret_deps(binds, prover, witness, public_stmt);
    if !k_bind.in_step {
        return Some(format!(
            "nonce `{k_var}` is not generated inside a per-run prover step; a fixed or reused nonce leaks the witness"
        ));
    }
    if !is_random_scalar(&k_bind.stmt.value) {
        return Some(format!(
            "nonce `{k_var}` is not fresh randomness (`random(Scalar)`); a fixed or reused nonce leaks the witness"
        ));
    }
    let exact_response = is_exact_response(&s_bind.stmt.value, k_var, c_var, witness);
    if !exact_response && secret_deps.contains(s_var) {
        return Some(format!(
            "response `{s_var}` depends on witness `{witness}` outside the sigma form `{k_var} + {c_var} * {witness}`"
        ));
    }
    for b in binds {
        if b.role != prover || b.name == k_var {
            continue;
        }
        let count = count_var_occurrences(&b.stmt.value, k_var);
        if count == 0 {
            continue;
        }
        let allowed_commit = b.name == r_var && count == 1;
        let allowed_response = b.name == s_var && count == 1 && exact_response;
        if !allowed_commit && !allowed_response {
            return Some(format!(
                "nonce `{k_var}` is reused in binding `{}` outside the commitment and response",
                b.name
            ));
        }
    }
    for w in wires {
        if w.from != prover {
            continue;
        }
        if w.var == witness {
            return Some(format!(
                "protocol sends the witness `{witness}` on the wire"
            ));
        }
        if w.var == k_var {
            return Some(format!("protocol sends prover nonce `{k_var}` on the wire"));
        }
        if w.var == r_var || w.var == s_var {
            continue;
        }
        if let Some(b) = lookup_binding(binds, prover, &w.var) {
            if b.order < w.order {
                if secret_deps.contains(&b.name) {
                    return Some(format!(
                        "protocol sends witness-dependent value `{}` outside the sigma response",
                        w.var
                    ));
                }
                if expr_mentions_ident(&b.stmt.value, k_var) {
                    return Some(format!(
                        "protocol sends nonce-dependent value `{}`; reusing nonce `{k_var}` leaks the witness",
                        w.var
                    ));
                }
            }
        }
    }
    None
}

fn recognize(proto: &Protocol, goal: &GoalDecl) -> Result<Core, Stop> {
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
    let Some(prover_role) = proto.roles.iter().find(|r| r.name.name == owner.name) else {
        return Err(Stop::app(format!(
            "goal owner role `{}` does not exist",
            owner.name
        )));
    };
    let prover = prover_role.name.name.clone();
    let verifier_role = proto
        .roles
        .iter()
        .find(|r| r.name.name != prover)
        .ok_or_else(|| {
            Stop::app(
                "v1 zero-knowledge checking requires two distinct role names (prover and verifier)",
            )
        })?;
    let verifier = verifier_role.name.name.clone();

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

    let (binds, wires) = collect_events(proto)?;

    let Some(w_bind) = lookup_binding(&binds, &prover, &witness) else {
        return Err(Stop::app(format!(
            "goal variable `{witness}` is not bound in prover role `{prover}`"
        )));
    };
    if w_bind.in_step {
        return Err(Stop::app(format!(
            "witness `{witness}` must be a role-level binding in `{prover}`"
        )));
    }
    if w_bind.stmt.kind != BindingKind::Secret {
        return Err(Stop::app(format!(
            "goal variable `{witness}` must be a `secret` binding in `{prover}`"
        )));
    }

    let mut x_candidates = Vec::new();
    for item in &prover_role.items {
        if let RoleItem::Binding(b) = item {
            if b.kind == BindingKind::Public
                && expr_scaled_point(&b.value, &generator).as_deref() == Some(witness.as_str())
            {
                x_candidates.push(b.name.name.clone());
            }
        }
    }
    let x_var = match x_candidates.len() {
        0 => {
            return Err(Stop::app(format!(
                "prover role `{prover}` has no role-level public statement `X = {witness} * {generator}`"
            )));
        }
        1 => x_candidates.remove(0),
        _ => {
            return Err(Stop::app(format!(
                "prover role `{prover}` has multiple public statements derived from the witness"
            )));
        }
    };
    if x_var == witness || x_var == generator {
        return Err(Stop::app(
            "witness, statement and generator names must be distinct",
        ));
    }

    let knows_x = verifier_role.items.iter().any(|it| {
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

    let mut saw_commit = false;
    let mut saw_challenge = false;
    let mut saw_response = false;
    let mut verify_reason: Option<String> = None;

    for (r_idx, rw) in wires.iter().enumerate() {
        if rw.from != prover || rw.to != verifier || rw.reveal {
            continue;
        }
        let Some(r_bind) = lookup_binding(&binds, &prover, &rw.var) else {
            continue;
        };
        if r_bind.order >= rw.order {
            continue;
        }
        let Some(k_var) = expr_scaled_point(&r_bind.stmt.value, &generator) else {
            continue;
        };
        let Some(k_bind) = lookup_binding(&binds, &prover, &k_var) else {
            continue;
        };
        if k_bind.order >= r_bind.order {
            continue;
        }
        saw_commit = true;

        for (c_idx, cw) in wires.iter().enumerate() {
            if cw.order <= rw.order || cw.from != verifier || cw.to != prover || cw.reveal {
                continue;
            }
            let Some(c_bind) = lookup_binding(&binds, &verifier, &cw.var) else {
                continue;
            };
            if c_bind.order > cw.order || !is_random_scalar(&c_bind.stmt.value) {
                continue;
            }
            saw_challenge = true;

            for (s_idx, sw) in wires.iter().enumerate() {
                if sw.order <= cw.order || sw.from != prover || sw.to != verifier || sw.reveal {
                    continue;
                }
                let Some(s_bind) = lookup_binding(&binds, &prover, &sw.var) else {
                    continue;
                };
                if s_bind.order <= cw.order || s_bind.order >= sw.order {
                    continue;
                }
                saw_response = true;

                let names = VerifyNames {
                    r: &rw.var,
                    c: &cw.var,
                    s: &sw.var,
                    x: &x_var,
                    g: &generator,
                };
                match parse_verifies(proto, &verifier, &names) {
                    Ok((verify_eqs, primary_eq)) => {
                        if k_var == witness {
                            return Err(Stop::sim(format!(
                                "commitment `{}` uses the witness `{witness}` directly instead of a fresh nonce",
                                rw.var
                            )));
                        }
                        let mut all_names = vec![
                            witness.clone(),
                            x_var.clone(),
                            generator.clone(),
                            k_var.clone(),
                            rw.var.clone(),
                            cw.var.clone(),
                            sw.var.clone(),
                        ];
                        all_names.sort();
                        let before = all_names.len();
                        all_names.dedup();
                        if all_names.len() != before {
                            return Err(Stop::app(
                                "sigma-shape variable names (witness, X, G, k, R, c, s) must be distinct",
                            ));
                        }
                        return Ok(Core {
                            prover: prover.clone(),
                            verifier: verifier.clone(),
                            witness: witness.clone(),
                            x_var: x_var.clone(),
                            generator: generator.clone(),
                            k_var,
                            k_bind: k_bind.clone(),
                            r_var: rw.var.clone(),
                            r_wire: rw.clone(),
                            r_idx,
                            c_var: cw.var.clone(),
                            c_bind: c_bind.clone(),
                            c_wire: cw.clone(),
                            c_idx,
                            s_var: sw.var.clone(),
                            s_bind: s_bind.clone(),
                            s_wire: sw.clone(),
                            s_idx,
                            verify_eqs,
                            primary_eq,
                        });
                    }
                    Err(reason) => {
                        if let Some(leak) = early_leak_reason(
                            &binds, &wires, &prover, &witness, &x_var, &k_var, k_bind, &rw.var,
                            &cw.var, &sw.var, s_bind,
                        ) {
                            return Err(Stop::sim(leak));
                        }
                        if verify_reason.is_none() {
                            verify_reason = Some(reason);
                        }
                    }
                }
            }
        }
    }

    let reason = if !saw_commit {
        format!("no prover commitment `R = k * {generator}` sent from `{prover}` to `{verifier}`")
    } else if !saw_challenge {
        format!(
            "no fresh random verifier challenge sent from `{verifier}` to `{prover}` after the commitment"
        )
    } else if !saw_response {
        format!("no prover response sent from `{prover}` to `{verifier}` after the challenge")
    } else {
        verify_reason.unwrap_or_else(|| "verify equation is not in linear sigma form".to_string())
    };
    Err(Stop::app(reason))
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
/// `Int` literals and scalar arithmetic. This is needed for arbitrary field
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

fn build_solved_expr(core: &Core, span: Span) -> (Expr, String) {
    let eq = &core.verify_eqs[core.primary_eq];
    let coeff_r = eq.get(Basis::R);
    debug_assert!(coeff_r != Scalar::ZERO);
    let inv = coeff_r.invert();
    let m_sg = -eq.get(Basis::Sg) * inv;
    let m_cx = -eq.get(Basis::Cx) * inv;
    let m_g = -eq.get(Basis::G) * inv;
    let m_x = -eq.get(Basis::X) * inv;

    let s_times_g = mk_mul(
        mk_ident(&core.s_var, span),
        mk_ident(&core.generator, span),
        span,
    );
    let c_times_x = mk_mul(
        mk_ident(&core.c_var, span),
        mk_ident(&core.x_var, span),
        span,
    );
    let mut terms = Vec::new();
    if let Some(e) = scalar_times_point(s_times_g, m_sg, span) {
        terms.push(e);
    }
    if let Some(e) = scalar_times_point(c_times_x, m_cx, span) {
        terms.push(e);
    }
    if let Some(e) = scalar_times_point(mk_ident(&core.generator, span), m_g, span) {
        terms.push(e);
    }
    if let Some(e) = scalar_times_point(mk_ident(&core.x_var, span), m_x, span) {
        terms.push(e);
    }
    let expr = if terms.is_empty() {
        mk_mul(mk_int(0, span), mk_ident(&core.generator, span), span)
    } else {
        let mut iter = terms.into_iter();
        let mut acc = iter.next().expect("non-empty terms");
        for t in iter {
            acc = mk_add(acc, t, span);
        }
        acc
    };

    let described = format_linear_combo(&[
        (m_sg, format!("{} * {}", core.s_var, core.generator)),
        (m_cx, format!("{} * {}", core.c_var, core.x_var)),
        (m_g, core.generator.clone()),
        (m_x, core.x_var.clone()),
    ]);
    (expr, described)
}

fn build_simulator_protocol(core: &Core, solved: &Expr, proto: &Protocol, span: Span) -> Protocol {
    let prover_role = RoleDecl {
        name: Ident {
            name: core.prover.clone(),
            span,
        },
        items: vec![
            RoleItem::Binding(BindingStmt {
                kind: BindingKind::Public,
                name: Ident {
                    name: core.x_var.clone(),
                    span,
                },
                ty: None,
                value: mk_mul(
                    mk_random_scalar(span),
                    mk_ident(&core.generator, span),
                    span,
                ),
                span,
            }),
            RoleItem::Binding(BindingStmt {
                kind: BindingKind::Nonce,
                name: Ident {
                    name: core.s_var.clone(),
                    span,
                },
                ty: None,
                value: mk_random_scalar(span),
                span,
            }),
            RoleItem::Binding(BindingStmt {
                kind: BindingKind::Let,
                name: Ident {
                    name: core.c_var.clone(),
                    span,
                },
                ty: None,
                value: mk_random_scalar(span),
                span,
            }),
            RoleItem::Binding(BindingStmt {
                kind: BindingKind::Let,
                name: Ident {
                    name: core.r_var.clone(),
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
            name: core.verifier.clone(),
            span,
        },
        items: vec![
            RoleItem::Knows(KnowsStmt {
                owner: Ident {
                    name: core.prover.clone(),
                    span,
                },
                var: Ident {
                    name: core.x_var.clone(),
                    span,
                },
                span,
            }),
            RoleItem::Knows(KnowsStmt {
                owner: Ident {
                    name: core.prover.clone(),
                    span,
                },
                var: Ident {
                    name: core.c_var.clone(),
                    span,
                },
                span,
            }),
        ],
        span,
    };

    let mut steps: Vec<StepDecl> = Vec::new();
    let mut last_step_idx: Option<usize> = None;
    for w in [&core.r_wire, &core.c_wire, &core.s_wire] {
        let send = SendStmt {
            is_reveal: false,
            from: Ident {
                name: w.from.clone(),
                span: w.stmt.span,
            },
            to: Ident {
                name: w.to.clone(),
                span: w.stmt.span,
            },
            vars: vec![w.var_ident.clone()],
            span: w.stmt.span,
        };
        if last_step_idx == Some(w.step_idx) {
            steps
                .last_mut()
                .expect("step exists for repeated step index")
                .items
                .push(StepItem::Send(send));
        } else {
            steps.push(StepDecl {
                name: Ident {
                    name: w.step_name.clone(),
                    span: proto.steps[w.step_idx].span,
                },
                items: vec![StepItem::Send(send)],
                span: proto.steps[w.step_idx].span,
            });
            last_step_idx = Some(w.step_idx);
        }
    }

    Protocol {
        name: proto.name.clone(),
        groups: proto.groups.clone(),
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
    #[allow(dead_code)]
    extracted: Option<Scalar>,
}

fn detect_reuse(samples: &[Sample]) -> Option<ReuseFinding> {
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
                let candidate = (prev.s - sample.s) * dc.invert();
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

fn check_expected_wire_structure(report: &RunReport, core: &Core) -> Result<(), String> {
    if report.wire.len() != 3 {
        return Err(format!(
            "honest execution produced {} wire messages, expected 3 core sigma messages",
            report.wire.len()
        ));
    }
    let expected = [&core.r_wire, &core.c_wire, &core.s_wire];
    for (msg, exp) in report.wire.iter().zip(expected) {
        if msg.step != exp.step_name
            || msg.from != exp.from
            || msg.to != exp.to
            || msg.var != exp.var
            || msg.revealed
        {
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

fn extract_honest_sample(report: &RunReport, core: &Core) -> Result<Sample, String> {
    if !report.all_passed() {
        return Err("honest execution failed one or more verification asserts".to_string());
    }
    check_expected_wire_structure(report, core)?;
    let w = value_scalar(
        &env_value(report, &core.prover, &core.witness)?,
        "honest witness",
    )?;
    let k = value_scalar(
        &env_value(report, &core.prover, &core.k_var)?,
        "honest nonce",
    )?;
    let x = value_point(
        &env_value(report, &core.prover, &core.x_var)?,
        "honest statement X",
    )?;
    let r = wire_point(report, &core.r_var)?;
    let c = wire_scalar(report, &core.c_var)?;
    let s = wire_scalar(report, &core.s_var)?;
    let gen_point = RISTRETTO_BASEPOINT_POINT;

    if x != w * gen_point {
        return Err(format!(
            "honest statement `{}` is not `{} * {}`",
            core.x_var, core.witness, core.generator
        ));
    }
    if r != k * gen_point {
        return Err(format!(
            "honest commitment `{}` is not `{} * {}`",
            core.r_var, core.k_var, core.generator
        ));
    }
    if s != k + c * w {
        return Err(format!(
            "honest response `{}` is not `{} + {} * {}`",
            core.s_var, core.k_var, core.c_var, core.witness
        ));
    }
    for (i, eq) in core.verify_eqs.iter().enumerate() {
        if !eval_point_eq(eq, r, c, s, x, gen_point) {
            return Err(format!(
                "honest transcript does not satisfy verify equation {} on concrete values",
                i + 1
            ));
        }
    }
    Ok(Sample {
        r_bytes: r.compress().to_bytes(),
        c,
        s,
        witness: Some(w),
        source: "honest",
    })
}

fn extract_sim_sample(report: &RunReport, core: &Core) -> Result<Sample, String> {
    if !report.all_passed() {
        return Err("simulated execution failed one or more verification asserts".to_string());
    }
    let x = value_point(
        &env_value(report, &core.verifier, &core.x_var)?,
        "simulated statement X",
    )?;
    let r = wire_point(report, &core.r_var)?;
    let c = wire_scalar(report, &core.c_var)?;
    let s = wire_scalar(report, &core.s_var)?;
    let gen_point = RISTRETTO_BASEPOINT_POINT;
    for (i, eq) in core.verify_eqs.iter().enumerate() {
        if !eval_point_eq(eq, r, c, s, x, gen_point) {
            return Err(format!(
                "simulated transcript does not satisfy verify equation {} on concrete values",
                i + 1
            ));
        }
    }
    Ok(Sample {
        r_bytes: r.compress().to_bytes(),
        c,
        s,
        witness: None,
        source: "simulator",
    })
}

/// Finite-sample sanity check that the low 32 bits of the honest response are
/// not strongly correlated with the corresponding bits of the witness. This is
/// a heuristic leak detector, not a proof of independence or indistinguishability.
fn check_correlation(samples: &[Sample], witness: &str, response: &str) -> Result<(), Stop> {
    let n = samples.len() as f64;
    if n < 2.0 {
        return Ok(());
    }
    for bit in 0..32usize {
        let byte = bit / 8;
        let mask = 1u8 << (bit % 8);
        let mut xs = Vec::with_capacity(samples.len());
        let mut ys = Vec::with_capacity(samples.len());
        for sample in samples {
            let w = sample.witness.ok_or_else(|| {
                Stop::sim("internal error: honest sample missing witness for correlation check")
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
            return Err(Stop::sim(format!(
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
    let core = recognize(proto, goal)?;
    let (binds, wires) = collect_events(proto)?;
    let span = goal.span.merge(proto.span);
    let secret_deps = compute_secret_deps(&binds, &core.prover, &core.witness, &core.x_var);
    let hidden_secret_deps: BTreeSet<String> = secret_deps
        .iter()
        .filter(|d| *d != &core.s_var)
        .cloned()
        .collect();

    // --- Leak checks for pre-shared witness/nonce knowledge -----------------
    for role in &proto.roles {
        for item in &role.items {
            if let RoleItem::Knows(k) = item {
                if k.owner.name == core.prover {
                    if k.var.name == core.witness {
                        return Err(Stop::sim(format!(
                            "role `{}` is given the witness `{}` via `knows`",
                            role.name.name, core.witness
                        )));
                    }
                    if k.var.name == core.k_var {
                        return Err(Stop::sim(format!(
                            "role `{}` is given prover nonce `{}` via `knows`",
                            role.name.name, core.k_var
                        )));
                    }
                    if secret_deps.contains(&k.var.name) {
                        return Err(Stop::sim(format!(
                            "role `{}` is given witness-dependent value `{}.{}` via `knows`",
                            role.name.name, core.prover, k.var.name
                        )));
                    }
                }
            }
        }
    }
    for b in &binds {
        let references_secret = hidden_secret_deps
            .iter()
            .any(|dep| expr_mentions_qualified(&b.stmt.value, &core.prover, dep));
        if b.role != core.prover
            && (references_secret
                || expr_mentions_qualified(&b.stmt.value, &core.prover, &core.k_var))
        {
            return Err(Stop::sim(format!(
                "role `{}` binding `{}` directly references prover witness or nonce",
                b.role, b.name
            )));
        }
    }

    // --- Nonce freshness and reuse ------------------------------------------
    if !core.k_bind.in_step {
        return Err(Stop::sim(format!(
            "nonce `{}` is not generated inside a per-run prover step; a fixed or reused nonce leaks the witness",
            core.k_var
        )));
    }
    if !is_random_scalar(&core.k_bind.stmt.value) {
        return Err(Stop::sim(format!(
            "nonce `{}` is not fresh randomness (`random(Scalar)`); a fixed or reused nonce leaks the witness",
            core.k_var
        )));
    }
    for b in &binds {
        if b.role != core.prover {
            continue;
        }
        if b.name == core.k_var {
            continue;
        }
        let count = count_var_occurrences(&b.stmt.value, &core.k_var);
        if count == 0 {
            continue;
        }
        let allowed_commit = b.name == core.r_var && count == 1;
        let allowed_response = b.name == core.s_var && count == 1;
        if !allowed_commit && !allowed_response {
            return Err(Stop::sim(format!(
                "nonce `{}` is reused in binding `{}` outside the commitment and response",
                core.k_var, b.name
            )));
        }
    }
    for b in &binds {
        if b.role != core.prover
            && (count_var_occurrences(&b.stmt.value, &core.k_var) > 0
                || expr_mentions_qualified(&b.stmt.value, &core.prover, &core.k_var))
        {
            return Err(Stop::sim(format!(
                "role `{}` binding `{}` references prover nonce `{}`",
                b.role, b.name, core.k_var
            )));
        }
    }

    // --- Challenge freshness ------------------------------------------------
    if !core.c_bind.in_step {
        return Err(Stop::sim(format!(
            "verifier challenge `{}` is not generated inside a per-run verifier step; challenge reuse breaks the honest-verifier model",
            core.c_var
        )));
    }
    if !is_random_scalar(&core.c_bind.stmt.value) {
        return Err(Stop::sim(format!(
            "verifier challenge `{}` is not fresh randomness (`random(Scalar)`)",
            core.c_var
        )));
    }

    // --- Response shape and witness taint -----------------------------------
    if !is_exact_response(
        &core.s_bind.stmt.value,
        &core.k_var,
        &core.c_var,
        &core.witness,
    ) {
        if secret_deps.contains(&core.s_var) {
            return Err(Stop::sim(format!(
                "response `{}` depends on witness `{}` outside the sigma form `{} + {} * {}`",
                core.s_var, core.witness, core.k_var, core.c_var, core.witness
            )));
        }
        return Err(Stop::app(format!(
            "prover response `{}` is not of the sigma form `{} + {} * {}`",
            core.s_var, core.k_var, core.c_var, core.witness
        )));
    }

    // --- Extra wire messages: look for leaks before rejecting shape ---------
    let mut extra_msgs: Vec<&WireInfo> = Vec::new();
    let mut core_reveal = false;
    for (idx, w) in wires.iter().enumerate() {
        if idx == core.r_idx || idx == core.c_idx || idx == core.s_idx {
            if w.reveal {
                core_reveal = true;
            }
            continue;
        }
        if w.from == core.prover && w.var == core.witness {
            return Err(Stop::sim(format!(
                "protocol sends the witness `{}` on the wire",
                core.witness
            )));
        }
        if w.from == core.prover && w.var == core.k_var {
            return Err(Stop::sim(format!(
                "protocol sends prover nonce `{}` on the wire",
                core.k_var
            )));
        }
        if w.from == core.prover {
            if let Some(b) = lookup_binding(&binds, &core.prover, &w.var) {
                if b.order < w.order {
                    if secret_deps.contains(&b.name) {
                        return Err(Stop::sim(format!(
                            "protocol sends witness-dependent value `{}` outside the sigma response",
                            w.var
                        )));
                    }
                    if expr_mentions_ident(&b.stmt.value, &core.k_var) {
                        return Err(Stop::sim(format!(
                            "protocol sends nonce-dependent value `{}`; reusing nonce `{}` leaks the witness",
                            w.var, core.k_var
                        )));
                    }
                }
            }
        } else if let Some(b) = lookup_binding(&binds, &w.from, &w.var) {
            let references_secret = hidden_secret_deps
                .iter()
                .any(|dep| expr_mentions_qualified(&b.stmt.value, &core.prover, dep));
            if references_secret
                || expr_mentions_qualified(&b.stmt.value, &core.prover, &core.k_var)
            {
                return Err(Stop::sim(format!(
                    "protocol sends value `{}` derived from prover witness or nonce",
                    w.var
                )));
            }
        }
        extra_msgs.push(w);
    }
    if core_reveal {
        return Err(Stop::app(
            "sigma transcript messages must be ordinary sends, not `reveal`",
        ));
    }
    if let Some(w) = extra_msgs.first() {
        let action = if w.reveal {
            format!("reveals `{}`", w.var)
        } else {
            format!("sends extra message `{}`", w.var)
        };
        return Err(Stop::app(format!(
            "protocol {action} outside the 3-move sigma shape"
        )));
    }

    // --- Construct the symbolic simulator and run it ------------------------
    let (solved_expr, solved_description) = build_solved_expr(&core, span);
    let simulator = format!(
        "choose {} and {} uniformly at random from Scalar; set {} = {}; output transcript ({}, {}, {})",
        core.c_var, core.s_var, core.r_var, solved_description, core.r_var, core.c_var, core.s_var
    );
    let sim_proto = build_simulator_protocol(&core, &solved_expr, proto, span);

    let mut honest_samples: Vec<Sample> = Vec::with_capacity(TRIALS);
    let mut sim_samples: Vec<Sample> = Vec::with_capacity(TRIALS);
    let mut honest_wire_sig = None;
    let mut honest_check_sig = None;

    for _ in 0..TRIALS {
        let honest = run(proto, &RunOptions::default(), rng)
            .map_err(|d| Stop::sim(format!("honest execution failed at runtime: {}", d.message)))?;
        let sample = extract_honest_sample(&honest, &core).map_err(Stop::sim)?;
        let w_sig = wire_signature(&honest);
        let c_sig = check_signature(&honest);
        if let Some(expected) = &honest_wire_sig {
            if *expected != w_sig {
                return Err(Stop::sim(
                    "honest transcript wire structure changed between runs",
                ));
            }
        } else {
            if c_sig.is_empty() || c_sig.iter().any(|(_, passed)| !passed) {
                return Err(Stop::sim(
                    "honest execution has no passing verification asserts",
                ));
            }
            honest_wire_sig = Some(w_sig);
            honest_check_sig = Some(c_sig);
        }
        honest_samples.push(sample);

        let simulated = run(&sim_proto, &RunOptions::default(), rng).map_err(|d| {
            Stop::sim(format!(
                "simulator execution failed at runtime: {}",
                d.message
            ))
        })?;
        let sim_sample = extract_sim_sample(&simulated, &core).map_err(Stop::sim)?;
        let sim_wire_sig = wire_signature(&simulated);
        let sim_check_sig = check_signature(&simulated);
        if let Some(expected) = &honest_wire_sig {
            if *expected != sim_wire_sig {
                return Err(Stop::sim(format!(
                    "simulated transcript wire structure differs from honest transcripts: honest {:?}, simulated {:?}",
                    expected, sim_wire_sig
                )));
            }
        }
        if let Some(expected) = &honest_check_sig {
            if *expected != sim_check_sig {
                return Err(Stop::sim(format!(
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
        .ok_or_else(|| Stop::sim("internal error: no honest trials ran"))?;
    let base_w = base
        .witness
        .ok_or_else(|| Stop::sim("internal error: honest sample has no witness"))?;
    let mut probe = base.clone();
    probe.c = probe.c + Scalar::ONE;
    probe.s = probe.s + base_w;
    probe.source = "synthetic-reuse-probe";
    let probe_samples = [base.clone(), probe];
    match detect_reuse(&probe_samples) {
        Some(finding) if finding.extracted == Some(base_w) => {}
        _ => {
            return Err(Stop::sim(
                "nonce-reuse detector self-check failed to recover the witness from a reused commitment",
            ));
        }
    }

    if let Some(f) = detect_reuse(&honest_samples) {
        return Err(Stop::sim(format!(
            "nonce reuse detected in honest runs: {}",
            f.reason
        )));
    }
    if let Some(f) = detect_reuse(&sim_samples) {
        return Err(Stop::sim(format!(
            "nonce reuse detected in simulated runs: {}",
            f.reason
        )));
    }
    let mut combined = honest_samples.clone();
    combined.extend(sim_samples.iter().cloned());
    if let Some(f) = detect_reuse(&combined) {
        return Err(Stop::sim(format!(
            "nonce reuse detected across honest and simulated transcripts: {}",
            f.reason
        )));
    }

    // --- Statistical correlation sanity check -------------------------------
    check_correlation(&honest_samples, &core.witness, &core.s_var)?;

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

    #[test]
    fn schnorr_is_simulatable() {
        let proto = example_with_zk("schnorr", "Prover", "x");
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
                    Prover { let s = x; }
                    Prover -> Verifier: s;
                }
                verify Verifier { assert s * G == R + c * X; }
                goal zero_knowledge Prover.x;
            }
        "#;
        let proto = parse_proto(src);
        match check(&proto) {
            ZkVerdict::NotSimulatable { reason } => {
                assert!(
                    reason.contains("witness") || reason.contains("depends"),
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
                role Prover {
                    secret x = random(Scalar);
                    public X = x * G;
                }
                role Verifier { knows Prover.X; }
                step commit {
                    Prover {
                        let k = 7;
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
    fn reused_nonce_mask_is_not_simulatable() {
        let src = r#"
            protocol ReusedNonceMask {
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
                    Verifier {
                        let c1 = random(Scalar);
                        let c2 = random(Scalar);
                    }
                    Verifier -> Prover: c1, c2;
                }
                step respond {
                    Prover {
                        let s1 = k + c1 * x;
                        let s2 = k + c2 * x;
                    }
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
                role Prover {
                    secret x = random(Scalar);
                    public X = x * G;
                    let y = x + 1;
                }
                role Verifier {
                    knows Prover.X;
                    knows Prover.y;
                }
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
    fn nonlinear_verify_is_not_applicable() {
        let src = r#"
            protocol NonlinearVerify {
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
                verify Verifier { assert s * X == R + c * X; }
                goal zero_knowledge Prover.x;
            }
        "#;
        let proto = parse_proto(src);
        assert!(matches!(check(&proto), ZkVerdict::NotApplicable { .. }));
    }

    #[test]
    fn nonce_reuse_detector_extracts_witness() {
        let w = Scalar::from(12345u64);
        let k = Scalar::from(67890u64);
        let c1 = Scalar::from(3u64);
        let c2 = Scalar::from(9u64);
        let r_bytes = (k * RISTRETTO_BASEPOINT_POINT).compress().to_bytes();
        let s1 = k + c1 * w;
        let s2 = k + c2 * w;
        let a = Sample {
            r_bytes,
            c: c1,
            s: s1,
            witness: Some(w),
            source: "a",
        };
        let b = Sample {
            r_bytes,
            c: c2,
            s: s2,
            witness: Some(w),
            source: "b",
        };
        let finding = detect_reuse(&[a, b]).expect("reused commitment should be detected");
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
        assert!(detect_reuse(&[fresh_a, distinct]).is_none());
    }
}
