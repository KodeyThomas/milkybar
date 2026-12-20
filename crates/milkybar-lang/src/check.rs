//! Name resolution, type checking, constant folding and lowering to IR. Recursion is rejected and
//! non-`()` functions must return on all paths.

use std::collections::{HashMap, HashSet};

use crate::ast::{self, BinOp, UnOp};
use crate::codes;
use crate::field;
use crate::ir::{self, Builtin, ConstValue, FieldFn, IntFn};
use crate::pretty::binop_str;
use crate::span::{Diagnostic, Span};
use crate::types::{Bits, Label, Type};
use crate::u256::U256;

/// Compile-time budget for folded constant storage (2 MiB); folding has no runtime memory cap.
pub const MAX_CONST_WORDS: u64 = 1 << 16;

pub fn check(ast: &ast::Program) -> Result<ir::Program, Vec<Diagnostic>> {
    // Fields and constants in source order: a modulus sees only earlier constants.
    let mut consts = ast
        .consts
        .iter()
        .map(|c| c.span.start)
        .enumerate()
        .peekable();
    let slots: Vec<usize> = ast
        .fields
        .iter()
        .map(|f| {
            while consts.next_if(|&(_, c)| c < f.span.start).is_some() {}
            consts.peek().map_or(ast.consts.len(), |&(k, _)| k)
        })
        .collect();
    check_ordered(ast, &slots)
}

/// [`check`], with field `i` checked after the first `slots[i]` constants. `slots` is
/// non-decreasing; the loader gives each field its place in its own module.
pub(crate) fn check_ordered(
    ast: &ast::Program,
    slots: &[usize],
) -> Result<ir::Program, Vec<Diagnostic>> {
    if !ast.imports.is_empty() {
        return Err(ast.imports.iter().map(unresolved_import).collect());
    }
    Checker::new(ast).run(slots)
}

fn unresolved_import(i: &ast::Import) -> Diagnostic {
    Diagnostic::error(
        codes::IMPORT_NOT_FOUND,
        format!("import not found: \"{}\"", i.path),
        i.span,
    )
    .with_help("a program with imports is loaded by `compile_root`")
}

/// Storage footprint of a folded constant in 32-byte words.
fn const_words(v: &ConstValue) -> u64 {
    match v {
        ConstValue::Int(..) | ConstValue::Field(..) | ConstValue::Bool(_) | ConstValue::Unit => 1,
        ConstValue::Bytes(b) => 1 + b.len().div_ceil(32) as u64,
        ConstValue::Array(items) => 1 + items.iter().map(const_words).sum::<u64>(),
        ConstValue::Struct(items) => 1 + items.iter().map(const_words).sum::<u64>(),
    }
}

/// The integer type a folded constant denotes, if it is an integer.
fn const_int_type(v: &ConstValue) -> Option<Type> {
    match v {
        ConstValue::Int(_, bits) => Some(Type::U(*bits)),
        ConstValue::Field(_, id) => Some(Type::Field(*id)),
        _ => None,
    }
}

/// A binding visible to the checker: its resolved type and mutability.
#[derive(Debug, Clone)]
struct LocalInfo {
    ty: Type,
    mutable: bool,
}

#[derive(Debug, Clone, Default)]
struct Scope {
    frames: Vec<HashMap<String, LocalInfo>>,
    /// Names whose `let` failed with an error: a use of one reports nothing more.
    failed: HashSet<String>,
}

impl Scope {
    fn push(&mut self) {
        self.frames.push(HashMap::new());
    }

    fn pop(&mut self) {
        self.frames.pop();
    }

    fn declare(&mut self, name: &str, info: LocalInfo) -> bool {
        if let Some(top) = self.frames.last_mut() {
            if top.contains_key(name) {
                return false;
            }
            top.insert(name.to_string(), info);
            true
        } else {
            self.push();
            let ok = self.declare(name, info);
            debug_assert!(ok);
            ok
        }
    }

    fn lookup(&self, name: &str) -> Option<&LocalInfo> {
        self.frames.iter().rev().find_map(|f| f.get(name))
    }
}

/// Borrowed checker context for expression checking: the visible scope and the
/// call-graph edges collected while walking the body.
struct ExprFlow<'s> {
    scope: &'s Scope,
    edges: &'s mut Vec<String>,
}

struct Checker<'a> {
    ast: &'a ast::Program,
    errors: Vec<Diagnostic>,
    warnings: Vec<Diagnostic>,

    structs: Vec<ir::StructDef>,
    struct_ids: HashMap<String, usize>,
    /// The `Checked<T>` structs made so far, by `T`.
    checked: Vec<(Type, usize)>,

    fields: Vec<ir::FieldDef>,
    field_ids: HashMap<String, usize>,
    /// Whether each field's declaration has been checked and is valid.
    field_ok: Vec<bool>,

    consts: Vec<ir::ConstDef>,
    const_ids: HashMap<String, usize>,

    fn_sigs: HashMap<String, (Vec<Type>, Type)>,
    fn_labels: HashMap<String, ir::Labels>,
    fn_spans: HashMap<String, Span>,
    fn_bodies: HashMap<String, (Vec<ast::Param>, ast::Type, &'a ast::Block)>,

    /// Names claimed at top level (one namespace across structs/consts/fns).
    top_names: HashSet<String>,

    /// call graph edges for the recursion check.
    call_edges: HashMap<String, Vec<String>>,

    /// Remaining folded-constant budget in 32-byte words.
    const_budget_words: u64,
}

impl<'a> Checker<'a> {
    fn new(ast: &'a ast::Program) -> Self {
        Self {
            ast,
            errors: Vec::new(),
            warnings: Vec::new(),
            structs: Vec::new(),
            struct_ids: HashMap::new(),
            checked: Vec::new(),
            fields: Vec::new(),
            field_ids: HashMap::new(),
            field_ok: Vec::new(),
            consts: Vec::new(),
            const_ids: HashMap::new(),
            fn_sigs: HashMap::new(),
            fn_labels: HashMap::new(),
            fn_spans: HashMap::new(),
            fn_bodies: HashMap::new(),
            top_names: HashSet::new(),
            call_edges: HashMap::new(),
            const_budget_words: MAX_CONST_WORDS,
        }
    }

    fn run(mut self, slots: &[usize]) -> Result<ir::Program, Vec<Diagnostic>> {
        self.declare_items();
        self.check_struct_cycles();
        self.eval_consts(slots);
        let funcs = self.check_functions();
        self.check_recursion();
        let tests = self.check_tests();

        if self.errors.is_empty() {
            Ok(ir::Program {
                fields: self.fields,
                structs: self.structs,
                consts: self.consts,
                funcs,
                tests,
                warnings: self.warnings,
            })
        } else {
            Err(self.errors)
        }
    }

    fn declare_items(&mut self) {
        // Field names first: struct fields, constants and signatures may use them. The moduli
        // are checked with the constants, in source order.
        for f in &self.ast.fields {
            if self.claim_top(&f.name, f.span) {
                self.field_ids.insert(f.name.clone(), self.fields.len());
                self.fields.push(ir::FieldDef {
                    name: f.name.clone(),
                    modulus: U256::ZERO,
                    z: U256::ZERO,
                    n0: 0,
                    r: U256::ZERO,
                    r2: U256::ZERO,
                });
                self.field_ok.push(false);
            }
        }
        // Register struct names first. Rejected duplicates get no IR slot, so map AST to IR explicitly.
        let mut struct_slot: Vec<Option<usize>> = Vec::with_capacity(self.ast.structs.len());
        for s in &self.ast.structs {
            if !self.claim_top(&s.name, s.span) {
                struct_slot.push(None);
                continue;
            }
            let id = self.structs.len();
            self.struct_ids.insert(s.name.clone(), id);
            self.structs.push(ir::StructDef {
                name: s.name.clone(),
                fields: Vec::new(),
                labels: Vec::new(),
            });
            struct_slot.push(Some(id));
        }
        for (s, slot) in self.ast.structs.iter().zip(&struct_slot) {
            let Some(id) = *slot else { continue };
            let mut fields = Vec::new();
            let mut labels = Vec::new();
            let mut seen: HashSet<&str> = HashSet::new();
            for (fname, fty, fspan) in &s.fields {
                if !seen.insert(fname.as_str()) {
                    self.errors.push(Diagnostic::error(
                        codes::DUPLICATE,
                        format!("duplicate field `{fname}` in struct `{}`", s.name),
                        *fspan,
                    ));
                    continue;
                }
                if let Some((t, label)) = self.resolve_declared(fty, *fspan) {
                    fields.push((fname.clone(), t));
                    labels.push(label);
                }
            }
            self.structs[id].fields = fields;
            self.structs[id].labels = labels;
        }

        // Consts fold in declaration order, so a const sees only earlier consts.
        for c in &self.ast.consts {
            if !self.claim_top(&c.name, c.span) {
                continue;
            }
            let id = self.consts.len();
            self.const_ids.insert(c.name.clone(), id);
        }

        for f in &self.ast.funcs {
            if !self.claim_top(&f.name, f.span) {
                continue;
            }
            let mut params = Vec::new();
            let mut labels = ir::Labels::default();
            for p in &f.params {
                if let Some((t, label)) = self.resolve_declared(&p.ty, p.span) {
                    params.push(t);
                    labels.params.push(label);
                }
            }
            let (ret, ret_label) = self
                .resolve_declared(&f.ret, f.span)
                .unwrap_or((Type::Unit, None));
            labels.ret = ret_label;
            self.fn_labels.insert(f.name.clone(), labels);
            self.fn_sigs
                .insert(f.name.clone(), (params.clone(), ret.clone()));
            self.fn_spans.insert(f.name.clone(), f.span);
            self.fn_bodies
                .insert(f.name.clone(), (f.params.clone(), f.ret.clone(), &f.body));
        }
    }

    fn claim_top(&mut self, name: &str, span: Span) -> bool {
        if Builtin::reserved(name) {
            self.errors.push(Diagnostic::error(
                codes::BUILTIN_REDEFINED,
                format!("`{name}` is a built-in and cannot be redefined"),
                span,
            ));
            false
        } else if self.top_names.contains(name) {
            self.errors.push(Diagnostic::error(
                codes::DUPLICATE,
                format!("duplicate definition of `{name}`"),
                span,
            ));
            false
        } else {
            self.top_names.insert(name.to_string());
            true
        }
    }

    fn check_struct_cycles(&mut self) {
        // Reject by-value struct containment cycles (infinite size).
        let n = self.structs.len();
        let mut edges: Vec<Vec<usize>> = vec![Vec::new(); n];
        for (i, s) in self.structs.iter().enumerate() {
            for (_, t) in &s.fields {
                let mut stack = vec![t.clone()];
                while let Some(ty) = stack.pop() {
                    match ty {
                        Type::Struct(j) => edges[i].push(j),
                        Type::Array(elem, _) => stack.push(*elem),
                        _ => {}
                    }
                }
            }
        }
        let mut color = vec![0u8; n]; // 0 unvisited, 1 visiting, 2 done
        let mut has_cycle = false;
        fn dfs(v: usize, edges: &[Vec<usize>], color: &mut [u8]) -> bool {
            color[v] = 1;
            for &u in &edges[v] {
                if color[u] == 1 {
                    return true;
                }
                if color[u] == 0 && dfs(u, edges, color) {
                    return true;
                }
            }
            color[v] = 2;
            false
        }
        for v in 0..n {
            if color[v] == 0 && dfs(v, &edges, &mut color) {
                has_cycle = true;
            }
        }
        if has_cycle {
            let names: Vec<String> = self.structs.iter().map(|s| s.name.clone()).collect();
            self.errors.push(Diagnostic::error(
                codes::RECURSION,
                format!(
                    "recursive struct type (a struct cannot contain itself by value): {}",
                    names.join(", ")
                ),
                self.ast
                    .structs
                    .first()
                    .map(|s| s.span)
                    .unwrap_or(Span::new(0, 0)),
            ));
        }
    }

    fn resolve_type(&mut self, t: &ast::Type, span: Span) -> Option<Type> {
        match t {
            ast::Type::U(b) => Some(Type::U(*b)),
            ast::Type::Bool => Some(Type::Bool),
            ast::Type::Bytes => Some(Type::Bytes),
            ast::Type::Unit => Some(Type::Unit),
            ast::Type::Array(elem, n) => {
                let e = self.resolve_type(elem, span)?;
                Some(Type::Array(Box::new(e), *n))
            }
            ast::Type::Checked(inner) => {
                let inner = self.resolve_type(inner, span)?;
                Some(self.checked_type(inner))
            }
            ast::Type::Named(name) => match self.struct_ids.get(name) {
                Some(&id) => Some(Type::Struct(id)),
                None if self.field_ids.contains_key(name) => {
                    Some(Type::Field(self.field_ids[name]))
                }
                None => {
                    self.errors.push(Diagnostic::error(
                        codes::UNKNOWN_NAME,
                        format!("unknown type `{name}`"),
                        span,
                    ));
                    None
                }
            },
            ast::Type::Qualified(label, inner) => {
                self.qualifier_error(format!("`{label}` is not allowed here"), span);
                self.resolve_type(inner, span)
            }
        }
    }

    /// Resolve the type of a `let`, parameter, result or field, with its qualifier. A type carries
    /// at most one: an array has one label for all its elements, so `[secret u8; 32]` is
    /// `secret [u8; 32]`.
    fn resolve_declared(&mut self, t: &ast::Type, span: Span) -> Option<(Type, Option<Label>)> {
        let mut label = None;
        let bare = self.unqualified(t, span, &mut label);
        Some((self.resolve_type(&bare, span)?, label))
    }

    fn unqualified(&mut self, t: &ast::Type, span: Span, label: &mut Option<Label>) -> ast::Type {
        match t {
            ast::Type::Qualified(l, inner) => {
                if let Some(first) = label.replace(*l) {
                    self.qualifier_error(
                        format!("`{l}` on a type that is already `{first}`"),
                        span,
                    );
                } else if **inner == ast::Type::Unit {
                    self.qualifier_error(format!("`()` cannot be `{l}`"), span);
                }
                self.unqualified(inner, span, label)
            }
            ast::Type::Array(elem, n) => {
                ast::Type::Array(Box::new(self.unqualified(elem, span, label)), *n)
            }
            other => other.clone(),
        }
    }

    fn qualifier_error(&mut self, message: String, span: Span) {
        self.errors.push(
            Diagnostic::error(codes::QUALIFIER, message, span)
                .with_help("qualify a `let`, parameter, result or field type once, as `secret T` or `public T`"),
        );
    }

    /// The built-in struct `Checked<T> { ok: bool, v: T }`, made once per `T`.
    fn checked_type(&mut self, inner: Type) -> Type {
        if let Some((_, id)) = self.checked.iter().find(|(t, _)| *t == inner) {
            return Type::Struct(*id);
        }
        let id = self.structs.len();
        self.structs.push(ir::StructDef {
            name: format!("Checked<{}>", self.type_str(&inner)),
            fields: vec![("ok".into(), Type::Bool), ("v".into(), inner.clone())],
            labels: vec![None, None],
        });
        self.checked.push((inner, id));
        Type::Struct(id)
    }

    fn type_str(&self, t: &Type) -> String {
        match t {
            Type::Struct(id) => self.structs[*id].name.clone(),
            Type::Field(id) => self.fields[*id].name.clone(),
            Type::Array(elem, n) => format!("[{}; {n}]", self.type_str(elem)),
            other => other.to_string(),
        }
    }

    fn type_mismatch(&mut self, expected: &Type, actual: &Type, span: Span) {
        if expected.is_field() || actual.is_field() {
            return self.field_mismatch(expected, actual, span);
        }
        self.errors.push(Diagnostic::error(
            codes::TYPE_MISMATCH,
            format!(
                "type mismatch: expected `{}`, found `{}`",
                self.type_str(expected),
                self.type_str(actual)
            ),
            span,
        ));
    }

    /// L0423: a field mixed with an integer or another field; nothing converts implicitly.
    fn field_mismatch(&mut self, expected: &Type, actual: &Type, span: Span) {
        let (e, a) = (self.type_str(expected), self.type_str(actual));
        let help = match (expected, actual) {
            (Type::Field(_), Type::Field(_)) => {
                "two field types never mix, even with the same modulus".to_string()
            }
            (Type::Field(_), _) => format!(
                "write an unsuffixed literal (a `{e}` literal), or convert with `{e}::reduce(..)` or `{e}::from_u256(..)`"
            ),
            _ => "convert a field value with `to_u256(..)`".to_string(),
        };
        self.errors.push(
            Diagnostic::error(
                codes::FIELD_MISMATCH,
                format!("mismatched types: `{e}` and `{a}`"),
                span,
            )
            .with_help(help),
        );
    }

    /// L0424: an operator or conversion that fields do not have.
    fn field_operator(&mut self, what: &str, span: Span) {
        self.errors.push(
            Diagnostic::error(codes::FIELD_OPERATOR, format!("{what} is not defined on field types"), span)
                .with_help(
                    "fields have `+ - * /`, unary `-`, `==` and `!=`; for integer operations convert with `to_u256(..)`, and back with `F::reduce(..)` or `F::from_u256(..)`",
                ),
        );
    }

    /// L0425 unless `v` is below the modulus of field `id`. An invalid field reports nothing more.
    fn field_literal(&mut self, v: U256, id: usize, span: Span) -> Option<()> {
        if !self.field_ok[id] {
            return None;
        }
        let f = &self.fields[id];
        if v < f.modulus {
            return Some(());
        }
        let name = f.name.clone();
        self.errors.push(
            Diagnostic::error(
                codes::FIELD_LITERAL,
                format!(
                    "literal {} is not below the modulus of `{name}`",
                    v.to_hex()
                ),
                span,
            )
            .with_note(
                format!("field values are canonical; `{name}::reduce(..)` reduces explicitly"),
                None,
            ),
        );
        None
    }

    /// Check a `field` declaration (§4.1) and fill in its definition.
    fn declare_field(&mut self, id: usize, decl: &ast::FieldDecl) {
        let name = &decl.name;
        let errors = self.errors.len();
        let fail = |this: &mut Self, msg: String, note: Option<String>| {
            let d = Diagnostic::error(codes::FIELD_DECL, msg, decl.span);
            this.errors.push(match note {
                Some(n) => d.with_note(n, None),
                None => d,
            });
        };
        let Some(m) = self.const_u256(&decl.modulus) else {
            self.errors.truncate(errors);
            let msg = format!("the modulus of `{name}` must be a constant integer expression");
            return fail(self, msg, None);
        };
        if m < U256::from_u64(3) || m.limbs[0] & 1 == 0 {
            let msg = format!("the modulus of `{name}` must be odd and at least 3");
            return fail(self, msg, Some(format!("it is {}", m.to_hex())));
        }
        // `Err(None)`: composite, or a certificate entry already reported.
        let proof = match &decl.cert {
            Some(cert) => self
                .certificate(cert)
                .and_then(|c| field::check_certificate(m, &c).map_err(Some)),
            None if m.fits_u64() => match field::is_prime_u64(m.as_u64()) {
                true => Ok(()),
                false => Err(None),
            },
            None if field::standard_prime(m).is_some() => Ok(()),
            None => Err(Some(
                "it is above 2^64, not a built-in standard prime, and has no certificate (`by { q^e: a, ... }`)".to_string(),
            )),
        };
        if let Err(reason) = proof {
            if self.errors.len() > errors {
                return;
            }
            let note = match (field::composite_witness(m), reason) {
                (Some(w), _) => {
                    format!("it is composite: {} is a Miller-Rabin witness", w.to_hex())
                }
                (None, Some(r)) => r,
                (None, None) => "it is composite".to_string(),
            };
            let msg = format!("the modulus of `{name}` is not proven prime");
            return fail(self, msg, Some(note));
        }
        let Some(z) = field::least_non_residue(m) else {
            let msg = format!("the modulus of `{name}` has no quadratic non-residue below 2^16");
            return fail(self, msg, None);
        };
        let (r, r2) = field::mont_r(m);
        self.fields[id] = ir::FieldDef {
            name: name.clone(),
            modulus: m,
            z,
            n0: field::mont_n0(m),
            r,
            r2,
        };
        self.field_ok[id] = true;
    }

    /// The value of a constant integer expression, at any width.
    fn const_u256(&mut self, e: &ast::Expr) -> Option<U256> {
        match self.eval_const(e, Some(&Type::U(Bits::B256)))? {
            ConstValue::Int(v, _) => Some(v),
            _ => None,
        }
    }

    /// Fold a certificate's constants. A bad entry is reported, and `Err(None)` returned.
    fn certificate(
        &mut self,
        cert: &[ast::CertFactor],
    ) -> Result<Vec<field::Factor>, Option<String>> {
        let mut out = Vec::with_capacity(cert.len());
        for f in cert {
            let errors = self.errors.len();
            let (Some(q), Some(a)) = (self.const_u256(&f.prime), self.const_u256(&f.witness))
            else {
                self.errors.truncate(errors);
                self.errors.push(Diagnostic::error(
                    codes::FIELD_DECL,
                    "a certificate entry must be constant integers",
                    f.span,
                ));
                return Err(None);
            };
            let cert = match &f.cert {
                Some(c) => Some(self.certificate(c)?),
                None => None,
            };
            out.push(field::Factor {
                q,
                e: f.exp,
                a,
                cert,
            });
        }
        Ok(out)
    }

    /// The built-in a call names, if any.
    fn builtin(&self, name: &str) -> Option<Resolved> {
        if name == Builtin::Select.name() {
            return Some(Resolved::Select);
        }
        if let Some(f) = FieldFn::FREE.into_iter().find(|f| f.name() == name) {
            return Some(Resolved::Free(f));
        }
        if let Some(f) = IntFn::ALL.into_iter().find(|f| f.name() == name) {
            return Some(Resolved::Int(f));
        }
        let (ty, member) = name.rsplit_once("::")?;
        let &id = self.field_ids.get(ty)?;
        let f = FieldFn::ASSOCIATED
            .into_iter()
            .find(|f| f.name() == member)
            .ok_or_else(|| member.to_string());
        Some(Resolved::Associated(id, f))
    }

    /// Two operands of one type. An unsuffixed literal takes the other operand's type, and with two
    /// of them the pair takes the type `expected` gives literals.
    fn check_pair(
        &mut self,
        a: &ast::Expr,
        b: &ast::Expr,
        expected: &Option<Type>,
        scope: &Scope,
        edges: &mut Vec<String>,
    ) -> Option<(ir::Expr, ir::Expr)> {
        if is_untyped_int_literal(a) && !is_untyped_int_literal(b) {
            let y = self.check_expr(b, None, scope, edges)?;
            let x = self.check_expr(a, Some(ir::expr_type(&y)), scope, edges)?;
            return Some((x, y));
        }
        let x = self.check_expr(a, literal_width(a, expected), scope, edges)?;
        let y = self.check_expr(b, Some(ir::expr_type(&x)), scope, edges)?;
        Some((x, y))
    }

    fn check_builtin(
        &mut self,
        b: Resolved,
        args: &[ast::Expr],
        span: Span,
        expected: Option<Type>,
        flow: ExprFlow<'_>,
    ) -> Option<ir::Expr> {
        let (scope, edges) = (flow.scope, flow.edges);
        let arity = |this: &mut Self, name: &str, n: usize| {
            if args.len() == n {
                return Some(());
            }
            this.errors.push(Diagnostic::error(
                codes::ARITY,
                format!("`{name}` expects {n} argument(s), found {}", args.len()),
                span,
            ));
            None
        };
        let u256 = Type::U(Bits::B256);
        let (builtin, args, ty) = match b {
            Resolved::Select => {
                arity(self, "select", 3)?;
                let c = self.check_expr(&args[0], Some(Type::Bool), scope, edges)?;
                let (x, y) = self.check_pair(&args[1], &args[2], &expected, scope, edges)?;
                let ty = ir::expr_type(&x);
                if !matches!(ty, Type::U(_) | Type::Bool | Type::Field(_)) {
                    self.errors.push(Diagnostic::error(
                        codes::TYPE_MISMATCH,
                        format!(
                            "`select` chooses between one-word values (integers, `bool` or fields), found `{}`",
                            self.type_str(&ty)
                        ),
                        span,
                    ));
                    return None;
                }
                (Builtin::Select, vec![c, x, y], ty)
            }
            Resolved::Int(f) => {
                arity(self, f.name(), 2)?;
                let expected = expected.filter(|_| f.saturating);
                let (x, y) = self.check_pair(&args[0], &args[1], &expected, scope, edges)?;
                let ty = ir::expr_type(&x);
                if !ty.is_int() {
                    self.errors.push(Diagnostic::error(
                        codes::TYPE_MISMATCH,
                        format!(
                            "`{}` takes unsigned integers, found `{}`",
                            f.name(),
                            self.type_str(&ty)
                        ),
                        span,
                    ));
                    return None;
                }
                if ir::expr_type(&y) != ty {
                    // `check_expr` has reported the mismatch against `x`'s type.
                    return None;
                }
                let ty = if f.saturating {
                    ty
                } else {
                    self.checked_type(ty)
                };
                (Builtin::Int(f), vec![x, y], ty)
            }
            Resolved::Free(f) => {
                arity(self, f.name(), if f == FieldFn::Pow { 2 } else { 1 })?;
                let x = self.check_expr(&args[0], None, scope, edges)?;
                let Type::Field(id) = ir::expr_type(&x) else {
                    let found = self.type_str(&ir::expr_type(&x));
                    self.errors.push(Diagnostic::error(
                        codes::TYPE_MISMATCH,
                        format!("`{}` takes a field value, found `{found}`", f.name()),
                        x.span(),
                    ));
                    return None;
                };
                let mut checked = vec![x];
                if f == FieldFn::Pow {
                    checked.push(self.check_expr(&args[1], Some(u256.clone()), scope, edges)?);
                }
                let bytes = Type::Array(
                    Box::new(Type::U(Bits::B8)),
                    field::byte_len(self.fields[id].modulus),
                );
                let ty = match f {
                    FieldFn::TryInv | FieldFn::Sqrt => self.checked_type(Type::Field(id)),
                    FieldFn::ToU256 => u256,
                    FieldFn::ToLeBytes | FieldFn::ToBeBytes => bytes,
                    _ => Type::Field(id),
                };
                (Builtin::Field(id, f), checked, ty)
            }
            Resolved::Associated(id, Err(member)) => {
                self.errors.push(Diagnostic::error(
                    codes::UNKNOWN_NAME,
                    format!("no built-in `{member}` on field `{}`", self.fields[id].name),
                    span,
                ));
                return None;
            }
            Resolved::Associated(id, Ok(f)) => {
                let k = field::byte_len(self.fields[id].modulus);
                let bytes = |n| Type::Array(Box::new(Type::U(Bits::B8)), n);
                let params = match f {
                    FieldFn::ReduceWide => vec![u256.clone(), u256],
                    FieldFn::FromLeBytes | FieldFn::FromBeBytes => vec![bytes(k)],
                    FieldFn::ReduceLeBytes | FieldFn::ReduceBeBytes => vec![bytes(2 * k)],
                    _ => vec![u256],
                };
                let name = format!("{}::{}", self.fields[id].name, f.name());
                arity(self, &name, params.len())?;
                let mut checked = Vec::with_capacity(args.len());
                for (a, p) in args.iter().zip(params) {
                    checked.push(self.check_expr(a, Some(p), scope, edges)?);
                }
                let ty = match f {
                    FieldFn::FromU256 | FieldFn::FromLeBytes | FieldFn::FromBeBytes => {
                        self.checked_type(Type::Field(id))
                    }
                    _ => Type::Field(id),
                };
                (Builtin::Field(id, f), checked, ty)
            }
        };
        Some(ir::Expr::Builtin {
            builtin,
            args,
            ty,
            span,
        })
    }

    /// Fold the constants in order, checking field `i` after the first `slots[i]` of them: a
    /// modulus sees only earlier constants.
    fn eval_consts(&mut self, slots: &[usize]) {
        let mut fields = self.ast.fields.iter().zip(slots).peekable();
        for (k, c) in self.ast.consts.iter().enumerate() {
            while let Some((f, _)) = fields.next_if(|&(_, &s)| s <= k) {
                self.check_field_decl(f);
            }
            let Some(ty) = self.resolve_type(&c.ty, c.span) else {
                continue;
            };
            if let Some(v) = self.eval_const(&c.value, Some(&ty))
                && let Some(v) = self.validate_const(v, &ty, &c.name, c.span)
            {
                self.consts.push(ir::ConstDef {
                    name: c.name.clone(),
                    ty,
                    value: v,
                    span: c.span,
                });
            }
        }
        for (f, _) in fields {
            self.check_field_decl(f);
        }
    }

    fn check_field_decl(&mut self, f: &ast::FieldDecl) {
        if let Some(&id) = self.field_ids.get(&f.name)
            && self.fields[id].modulus.is_zero()
        {
            self.declare_field(id, f);
        }
    }

    /// Validate a folded constant against its declared type, including integer widths.
    fn validate_const(
        &mut self,
        v: ConstValue,
        ty: &Type,
        name: &str,
        span: Span,
    ) -> Option<ConstValue> {
        match (&v, ty) {
            (ConstValue::Int(x, bits), Type::U(b)) => {
                // Constants do not widen implicitly.
                if bits != b {
                    self.type_mismatch(ty, &Type::U(*bits), span);
                    return None;
                }
                let max = U256::mask(b.width());
                if *x > max {
                    self.errors.push(Diagnostic::error(
                        codes::OUT_OF_RANGE,
                        format!(
                            "constant `{name}` value {} does not fit `{}`",
                            x.to_hex(),
                            self.type_str(ty)
                        ),
                        span,
                    ));
                    return None;
                }
                Some(v)
            }
            (ConstValue::Field(_, a), Type::Field(b)) if a == b => Some(v),
            (ConstValue::Field(_, a), _) => {
                self.type_mismatch(ty, &Type::Field(*a), span);
                None
            }
            (ConstValue::Int(_, bits), Type::Field(_)) => {
                self.type_mismatch(ty, &Type::U(*bits), span);
                None
            }
            (ConstValue::Bool(_), Type::Bool)
            | (ConstValue::Bytes(_), Type::Bytes)
            | (ConstValue::Unit, Type::Unit) => Some(v),
            (ConstValue::Array(items), Type::Array(elem, n)) => {
                if items.len() as u64 != *n {
                    self.const_mismatch(name, ty, span);
                    return None;
                }
                let mut out = Vec::with_capacity(items.len());
                for item in items.iter() {
                    out.push(self.validate_const(item.clone(), elem, name, span)?);
                }
                Some(ConstValue::Array(out))
            }
            (ConstValue::Struct(items), Type::Struct(id)) => {
                if items.len() != self.structs[*id].fields.len() {
                    self.const_mismatch(name, ty, span);
                    return None;
                }
                let field_types: Vec<Type> = self.structs[*id]
                    .fields
                    .iter()
                    .map(|(_, t)| t.clone())
                    .collect();
                let mut out = Vec::with_capacity(items.len());
                for (item, fty) in items.iter().zip(&field_types) {
                    out.push(self.validate_const(item.clone(), fty, name, span)?);
                }
                Some(ConstValue::Struct(out))
            }
            _ => {
                self.const_mismatch(name, ty, span);
                None
            }
        }
    }

    fn const_mismatch(&mut self, name: &str, ty: &Type, span: Span) {
        self.errors.push(Diagnostic::error(
            codes::TYPE_MISMATCH,
            format!(
                "constant `{name}` does not match its declared type `{}`",
                self.type_str(ty)
            ),
            span,
        ));
    }

    /// Fold a constant expression, width-typed exactly as the interpreter. `expected` is the type the
    /// context demands, so unsuffixed literals and compound operands get the right width.
    fn eval_const(&mut self, e: &ast::Expr, expected: Option<&Type>) -> Option<ConstValue> {
        match e {
            ast::Expr::Int {
                value,
                ty: None,
                span,
            } if matches!(expected, Some(Type::Field(_))) => {
                let Some(&Type::Field(id)) = expected else {
                    return None;
                };
                self.field_literal(*value, id, *span)?;
                self.charge_const_size(1, *span)?;
                Some(ConstValue::Field(*value, id))
            }
            ast::Expr::Int { value, ty, span } => {
                let width = match ty {
                    Some(t) => self.resolve_type(t, *span)?,
                    None => expected
                        .cloned()
                        .filter(|t| t.is_int())
                        .unwrap_or(Type::U(Bits::B64)),
                };
                let Some(bits) = width.int_bits().and_then(Bits::from_width) else {
                    self.errors.push(Diagnostic::error(
                        codes::TYPE_MISMATCH,
                        "integer literal used where an integer type is required",
                        *span,
                    ));
                    return None;
                };
                if *value > U256::mask(bits.width()) {
                    self.errors.push(Diagnostic::error(
                        codes::OUT_OF_RANGE,
                        format!(
                            "integer literal {} does not fit `{}`",
                            value.to_hex(),
                            self.type_str(&width)
                        ),
                        *span,
                    ));
                    return None;
                }
                self.charge_const_size(1, *span)?;
                Some(ConstValue::Int(*value, bits))
            }
            ast::Expr::Bool { value, span } => {
                self.charge_const_size(1, *span)?;
                Some(ConstValue::Bool(*value))
            }
            ast::Expr::Bytes { value, span } => {
                let words = 1 + value.len().div_ceil(32) as u64;
                self.charge_const_size(words, *span)?;
                Some(ConstValue::Bytes(value.clone()))
            }
            ast::Expr::Unit { span } => {
                self.charge_const_size(1, *span)?;
                Some(ConstValue::Unit)
            }
            ast::Expr::Local { name, span } => {
                let Some(value) = self
                    .consts
                    .iter()
                    .find(|c| &c.name == name)
                    .map(|c| c.value.clone())
                else {
                    self.errors.push(Diagnostic::error(codes::NOT_CONSTANT,
                        format!(
                            "`{name}` is not a constant in scope here (constants may only reference constants declared earlier)"
                        ),
                        *span,
                    ));
                    return None;
                };
                // A reference is another copy, charged like a literal.
                self.charge_const_size(const_words(&value), *span)?;
                Some(value)
            }
            ast::Expr::Unary { op, operand, span } => {
                let v = self.eval_const(operand, expected)?;
                self.eval_const_unary(*op, v, *span)
            }
            ast::Expr::Binary { op, lhs, rhs, span } => {
                // Type operands as the runtime checker does so folding never disagrees on width.
                let (l, r) = match op {
                    // A shift amount is independent of the shifted value.
                    BinOp::Shl | BinOp::Shr => {
                        let l = self.eval_const(lhs, expected.filter(|t| is_numeric(t)))?;
                        let r = self.eval_const(rhs, None)?;
                        (l, r)
                    }
                    // Comparisons learn the width from a typed side.
                    BinOp::Eq | BinOp::Ne | BinOp::Lt | BinOp::Le | BinOp::Gt | BinOp::Ge => {
                        if is_untyped_int_literal(lhs) {
                            let r = self.eval_const(rhs, None)?;
                            let l = self.eval_const(lhs, const_int_type(&r).as_ref())?;
                            (l, r)
                        } else {
                            let l = self.eval_const(lhs, None)?;
                            let r = self.eval_const(rhs, const_int_type(&l).as_ref())?;
                            (l, r)
                        }
                    }
                    BinOp::And | BinOp::Or => {
                        let l = self.eval_const(lhs, Some(&Type::Bool))?;
                        let r = self.eval_const(rhs, Some(&Type::Bool))?;
                        (l, r)
                    }
                    _ => {
                        if is_untyped_int_literal(lhs) && !is_untyped_int_literal(rhs) {
                            let r = self.eval_const(rhs, None)?;
                            let l = self.eval_const(lhs, const_int_type(&r).as_ref())?;
                            (l, r)
                        } else {
                            let l = self.eval_const(lhs, expected.filter(|t| is_numeric(t)))?;
                            let r = self.eval_const(rhs, const_int_type(&l).as_ref())?;
                            (l, r)
                        }
                    }
                };
                self.eval_const_binary(*op, l, r, *span)
            }
            ast::Expr::Cast { value, ty, span } => {
                let v = self.eval_const(value, None)?;
                let t = self.resolve_type(ty, *span)?;
                match (v, t.int_bits().and_then(Bits::from_width)) {
                    (ConstValue::Int(x, from), Some(bits)) => {
                        if x > U256::mask(bits.width()) {
                            self.errors.push(
                                Diagnostic::error(codes::CONST_CAST_OVERFLOW, format!(
                                        "`{x} as {}` does not fit: a constant narrowing `as` must not truncate",
                                        bits.name()
                                    ),
                                    *span,)
                                .with_help(format!(
                                    "to keep the low bits, mask first: `(x & {}{}) as {}`",
                                    U256::mask(bits.width()).to_hex(),
                                    from.name(),
                                    bits.name()
                                )),
                            );
                            return None;
                        }
                        self.charge_const_size(1, *span)?;
                        Some(ConstValue::Int(x, bits))
                    }
                    (ConstValue::Bool(b), Some(bits)) => {
                        self.charge_const_size(1, *span)?;
                        Some(ConstValue::Int(U256::from_u64(b.into()), bits))
                    }
                    _ => {
                        self.errors.push(Diagnostic::error(
                            codes::NOT_CONSTANT,
                            "cast in a constant must be from an integer or a `bool` to an integer type",
                            *span,
                        ));
                        None
                    }
                }
            }
            ast::Expr::StructLit { name, fields, span } => {
                let id = *self.struct_ids.get(name)?;
                let sdef = self.structs[id].clone();
                let mut ordered: Vec<Option<ConstValue>> = vec![None; sdef.fields.len()];
                let mut seen = HashSet::new();
                for (fname, fexpr) in fields {
                    let Some(idx) = sdef.fields.iter().position(|(n, _)| n == fname) else {
                        self.errors.push(Diagnostic::error(
                            codes::UNKNOWN_NAME,
                            format!("unknown field `{fname}` in struct `{name}`"),
                            *span,
                        ));
                        return None;
                    };
                    if !seen.insert(idx) {
                        self.errors.push(Diagnostic::error(
                            codes::DUPLICATE,
                            format!("field `{fname}` specified more than once"),
                            *span,
                        ));
                        return None;
                    }
                    let field_ty = sdef.fields[idx].1.clone();
                    if let Some(v) = self.eval_const(fexpr, Some(&field_ty)) {
                        ordered[idx] = Some(v);
                    }
                }
                if ordered.iter().any(|o| o.is_none()) {
                    self.errors.push(Diagnostic::error(
                        codes::MISSING_FIELDS,
                        format!("struct literal `{name}` is missing fields"),
                        *span,
                    ));
                    return None;
                }
                let items: Vec<ConstValue> = ordered.into_iter().map(|o| o.unwrap()).collect();
                self.charge_const_size(1, *span)?;
                Some(ConstValue::Struct(items))
            }
            ast::Expr::ArrayLit { elements, span } => {
                let elem_expected = match expected {
                    Some(Type::Array(elem, _)) => Some((**elem).clone()),
                    _ => None,
                };
                self.charge_const_size(1, *span)?;
                let mut items = Vec::with_capacity(elements.len());
                for el in elements {
                    // Charge per element so references to a large constant stop at the budget.
                    items.push(self.eval_const(el, elem_expected.as_ref())?);
                }
                Some(ConstValue::Array(items))
            }
            ast::Expr::ArrayRepeat {
                element,
                count,
                span,
            } => {
                let elem_expected = match expected {
                    Some(Type::Array(elem, _)) => Some((**elem).clone()),
                    _ => None,
                };
                let v = self.eval_const(element, elem_expected.as_ref())?;
                // Checked: an overflowing footprint is rejected, never wrapped.
                let words = const_words(&v)
                    .checked_mul(*count)
                    .and_then(|w| w.checked_add(1));
                let Some(words) = words else {
                    self.errors.push(Diagnostic::error(codes::NOT_CONSTANT,
                        "constant is too large to fold (element count overflows the compile-time budget)",
                        *span,
                    ));
                    return None;
                };
                self.charge_const_size(words, *span)?;
                // The charge above bounds `count` well below `usize::MAX`.
                Some(ConstValue::Array(vec![v; *count as usize]))
            }
            ast::Expr::Index { base, index, span } => {
                let i = self.eval_const(index, None)?;
                let ConstValue::Int(ix, _) = &i else {
                    self.errors.push(Diagnostic::error(
                        codes::NOT_CONSTANT,
                        "constant index requires an integer index into a constant array",
                        *span,
                    ));
                    return None;
                };
                let Some(ix) = ix.to_u64() else {
                    self.errors.push(Diagnostic::error(
                        codes::NOT_CONSTANT,
                        "constant index does not fit u64",
                        *span,
                    ));
                    return None;
                };
                // Projection from a bare constant reference charges only the retained element.
                let mut projected = None;
                let mut table_len = None;
                if let ast::Expr::Local { name, .. } = base.as_ref()
                    && let Some(def) = self.consts.iter().find(|c| &c.name == name)
                    && let ConstValue::Array(items) = &def.value
                {
                    table_len = Some(items.len() as u64);
                    // Convert before indexing so a `u64` index is never truncated in bounds.
                    projected = usize::try_from(ix)
                        .ok()
                        .and_then(|index| items.get(index))
                        .cloned();
                }
                if let Some(v) = projected {
                    self.charge_const_size(const_words(&v), *span)?;
                    return Some(v);
                }
                if let Some(len) = table_len {
                    self.errors.push(Diagnostic::error(
                        codes::NOT_CONSTANT,
                        format!("constant index {ix} out of bounds (length {len})"),
                        *span,
                    ));
                    return None;
                }
                let b = self.eval_const(base, None)?;
                let ConstValue::Array(items) = &b else {
                    self.errors.push(Diagnostic::error(
                        codes::NOT_CONSTANT,
                        "constant index requires an integer index into a constant array",
                        *span,
                    ));
                    return None;
                };
                match usize::try_from(ix).ok().and_then(|index| items.get(index)) {
                    Some(v) => {
                        self.charge_const_size(const_words(v), *span)?;
                        Some(v.clone())
                    }
                    None => {
                        self.errors.push(Diagnostic::error(
                            codes::NOT_CONSTANT,
                            format!("constant index {ix} out of bounds (length {})", items.len()),
                            *span,
                        ));
                        None
                    }
                }
            }
            ast::Expr::Len { target, span } => {
                // `len` needs the shape, not a copy of the value.
                if let Some(n) = self.const_ref_len(target) {
                    self.charge_const_size(1, *span)?;
                    return Some(ConstValue::Int(U256::from_u64(n), Bits::B64));
                }
                let t = self.eval_const(target, None)?;
                match t {
                    ConstValue::Array(items) => Some(ConstValue::Int(
                        U256::from_u64(items.len() as u64),
                        Bits::B64,
                    )),
                    ConstValue::Bytes(b) => {
                        Some(ConstValue::Int(U256::from_u64(b.len() as u64), Bits::B64))
                    }
                    _ => {
                        self.errors.push(Diagnostic::error(
                            codes::NOT_CONSTANT,
                            "`len` requires bytes or an array in a constant",
                            *span,
                        ));
                        None
                    }
                }
            }
            ast::Expr::Slice {
                target,
                lo,
                hi,
                span,
            } => {
                let t = self.eval_const(target, None)?;
                let l = self.eval_const(lo, None)?;
                let h = self.eval_const(hi, None)?;
                let (ConstValue::Int(l, _), ConstValue::Int(h, _), ConstValue::Bytes(b)) =
                    (&l, &h, &t)
                else {
                    self.errors.push(Diagnostic::error(
                        codes::NOT_CONSTANT,
                        "constant slice requires integer bounds into constant bytes",
                        *span,
                    ));
                    return None;
                };
                let (Some(l), Some(h)) = (l.to_u64(), h.to_u64()) else {
                    return None;
                };
                if l > h || h > b.len() as u64 {
                    self.errors.push(Diagnostic::error(
                        codes::NOT_CONSTANT,
                        "constant slice out of bounds",
                        *span,
                    ));
                    return None;
                }
                let out = ConstValue::Bytes(b[l as usize..h as usize].to_vec());
                self.charge_const_size(const_words(&out), *span)?;
                Some(out)
            }
            ast::Expr::Field { span, .. } => {
                self.errors.push(Diagnostic::error(
                    codes::NOT_CONSTANT,
                    "field access is not allowed in a constant",
                    *span,
                ));
                None
            }
            ast::Expr::Call { name, span, .. } => {
                self.errors.push(Diagnostic::error(
                    codes::NOT_CONSTANT,
                    format!("function call `{name}()` is not allowed in a constant"),
                    *span,
                ));
                None
            }
            ast::Expr::Declassify { span, .. } => {
                self.errors.push(Diagnostic::error(
                    codes::NOT_CONSTANT,
                    "`declassify` is not allowed in a constant (constants are public)",
                    *span,
                ));
                None
            }
        }
    }

    /// The length of a bare constant reference, without copying it.
    fn const_ref_len(&self, e: &ast::Expr) -> Option<u64> {
        match e {
            ast::Expr::Local { name, .. } => {
                self.consts
                    .iter()
                    .find(|c| &c.name == name)
                    .and_then(|c| match (&c.value, &c.ty) {
                        (ConstValue::Array(items), _) => Some(items.len() as u64),
                        (ConstValue::Bytes(b), _) => Some(b.len() as u64),
                        _ => None,
                    })
            }
            _ => None,
        }
    }

    /// Charge folded constant storage against the compile-time budget.
    fn charge_const_size(&mut self, words: u64, span: Span) -> Option<()> {
        if words > self.const_budget_words {
            self.errors.push(Diagnostic::error(codes::NOT_CONSTANT,
                format!(
                    "constant is too large to fold (needs {words} word{}, {} remain of the {} word compile-time budget)",
                    if words == 1 { "" } else { "s" },
                    self.const_budget_words,
                    MAX_CONST_WORDS
                ),
                span,
            ));
            return None;
        }
        self.const_budget_words -= words;
        Some(())
    }

    fn eval_const_unary(&mut self, op: UnOp, v: ConstValue, span: Span) -> Option<ConstValue> {
        match (op, v) {
            (UnOp::Not, ConstValue::Bool(b)) => Some(ConstValue::Bool(!b)),
            (UnOp::Neg, ConstValue::Field(x, id)) => Some(ConstValue::Field(
                field::neg(x, self.fields[id].modulus),
                id,
            )),
            (UnOp::BitNot, ConstValue::Int(x, bits)) => {
                // `~` masks to the operand width.
                Some(ConstValue::Int(x.complement().truncate(bits.width()), bits))
            }
            _ => {
                self.errors.push(Diagnostic::error(
                    codes::NOT_CONSTANT,
                    "invalid unary operator for constant operand type",
                    span,
                ));
                None
            }
        }
    }

    fn eval_const_binary(
        &mut self,
        op: BinOp,
        l: ConstValue,
        r: ConstValue,
        span: Span,
    ) -> Option<ConstValue> {
        use ConstValue::*;
        // Every operator except a shift needs equal operand widths.
        if !matches!(op, BinOp::Shl | BinOp::Shr)
            && let (Int(_, lw), Int(_, rw)) = (&l, &r)
            && lw != rw
        {
            self.errors.push(Diagnostic::error(
                codes::TYPE_MISMATCH,
                format!(
                    "type mismatch: expected `{}`, found `{}`",
                    lw.name(),
                    rw.name()
                ),
                span,
            ));
            return None;
        }
        match (&l, &r) {
            (Field(_, a), Field(_, b)) if a != b => {
                self.type_mismatch(&Type::Field(*a), &Type::Field(*b), span);
                return None;
            }
            (Field(_, a), Int(_, w)) | (Int(_, w), Field(_, a)) => {
                self.type_mismatch(&Type::Field(*a), &Type::U(*w), span);
                return None;
            }
            (Field(a, id), Field(b, _)) => {
                let m = self.fields[*id].modulus;
                let v = match op {
                    BinOp::Add => field::add(*a, *b, m),
                    BinOp::Sub => field::sub(*a, *b, m),
                    BinOp::Mul => field::mul(*a, *b, m),
                    BinOp::Div => {
                        let Some(i) = field::inv(*b, m) else {
                            self.errors.push(Diagnostic::error(
                                codes::NOT_CONSTANT,
                                "division by zero in a constant expression",
                                span,
                            ));
                            return None;
                        };
                        field::mul(*a, i, m)
                    }
                    BinOp::Eq | BinOp::Ne => return op.compare(a, b).map(Bool),
                    _ => {
                        self.field_operator(&format!("`{}`", binop_str(op)), span);
                        return None;
                    }
                };
                return Some(Field(v, *id));
            }
            _ => {}
        }
        if let (BinOp::Add, Bytes(a), Bytes(b)) = (op, &l, &r) {
            let c = [a.as_slice(), b.as_slice()].concat();
            self.charge_const_size(1 + c.len().div_ceil(32) as u64, span)?;
            return Some(Bytes(c));
        }
        // A constant expression rejects what would trap or be rejected at run time.
        let invalid = match (op, &l, &r) {
            (BinOp::Shl | BinOp::Shr, Int(_, w), Int(b, _)) if b.shift_amount() >= w.width() => {
                Some(format!(
                    "shift amount {b} is not below the width of `{}`",
                    w.name()
                ))
            }
            (BinOp::Div | BinOp::Rem, Int(..), Int(b, _)) if b.is_zero() => {
                Some("division by zero in a constant expression".to_string())
            }
            _ => None,
        };
        if let Some(message) = invalid {
            self.errors
                .push(Diagnostic::error(codes::NOT_CONSTANT, message, span));
            return None;
        }
        if let (Int(a, w), Int(b, _)) = (&l, &r)
            && op.overflows(*a, *b, w.width())
        {
            self.errors.push(
                Diagnostic::error(
                    codes::CONST_OVERFLOW,
                    format!(
                        "`{a} {} {b}` overflows `{}` in a constant expression",
                        binop_str(op),
                        w.name()
                    ),
                    span,
                )
                .with_help(format!(
                    "if wrapping is intended, write `{}%`",
                    binop_str(op)
                )),
            );
            return None;
        }
        // Operations wrap at the left operand width, as in the interpreter.
        let folded = match (op, l, r) {
            (op, Int(a, w), Int(b, _)) => op
                .wrapping(a, b)
                .map(|x| Int(x.truncate(w.width()), w))
                .or_else(|| op.compare(&a, &b).map(Bool)),
            (BinOp::And, Bool(a), Bool(b)) => Some(Bool(a && b)),
            (BinOp::Or, Bool(a), Bool(b)) => Some(Bool(a || b)),
            (BinOp::Eq | BinOp::Ne, Bool(a), Bool(b)) => op.compare(&a, &b).map(Bool),
            (BinOp::Eq | BinOp::Ne, Bytes(a), Bytes(b)) => op.compare(&a, &b).map(Bool),
            _ => None,
        };
        if folded.is_none() {
            self.errors.push(Diagnostic::error(
                codes::NOT_CONSTANT,
                "unsupported or mismatched operator in constant expression",
                span,
            ));
        }
        folded
    }

    /// Sets the bounds of `body` (WS16 §2.3) and warns on each wrapping operator they prove.
    fn annotate_bounds(&mut self, params: &[(String, Type)], body: &mut ir::Block) {
        for span in crate::bounds::annotate(&self.consts, params, body) {
            self.warnings.push(
                Diagnostic::warning(
                    codes::NEEDLESS_WRAP,
                    "this wrapping operator can never wrap",
                    span,
                )
                .with_help("the bounds prove the result fits; use the checked operator"),
            );
        }
    }

    fn check_functions(&mut self) -> Vec<ir::FuncDef> {
        let mut out = Vec::new();
        for f in &self.ast.funcs {
            let Some((param_types, ret)) = self.fn_sigs.get(&f.name).cloned() else {
                continue;
            };
            let mut scope = Scope::default();
            scope.push();
            for (p, t) in f.params.iter().zip(&param_types) {
                if !scope.declare(
                    &p.name,
                    LocalInfo {
                        ty: t.clone(),
                        mutable: false,
                    },
                ) {
                    self.errors.push(Diagnostic::error(
                        codes::DUPLICATE,
                        format!("duplicate parameter name `{}`", p.name),
                        p.span,
                    ));
                }
            }
            let mut edges = Vec::new();
            let errors = self.errors.len();
            let mut body = self.check_block(&f.body, &ret, &mut scope, &mut edges);
            self.drop_repeated_unknown_names(errors);
            // A statement with an error is dropped from `body`, so only judge an error-free body.
            if !ret.is_unit() && errors == self.errors.len() && !block_returns(&body) {
                self.errors.push(Diagnostic::error(
                    codes::MISSING_RETURN,
                    format!(
                        "function `{}` must return a value of type `{}` on all paths",
                        f.name,
                        self.type_str(&ret)
                    ),
                    f.span,
                ));
            }
            self.call_edges.insert(f.name.clone(), edges);
            let params: Vec<_> = f
                .params
                .iter()
                .zip(&param_types)
                .map(|(p, t)| (p.name.clone(), t.clone()))
                .collect();
            self.annotate_bounds(&params, &mut body);
            out.push(ir::FuncDef {
                labels: self.fn_labels.remove(&f.name).unwrap_or_default(),
                name: f.name.clone(),
                params,
                ret,
                body,
                span: f.span,
            });
        }
        out
    }

    /// Keeps the first report of each unknown name since `errors[from]`: later
    /// uses of the name in one body are the same mistake, not new ones.
    fn drop_repeated_unknown_names(&mut self, from: usize) {
        let mut seen = HashSet::new();
        let mut i = 0;
        self.errors.retain(|d| {
            i += 1;
            i <= from || d.code != codes::UNKNOWN_NAME || seen.insert(d.message.clone())
        });
    }

    fn check_tests(&mut self) -> Vec<ir::TestDef> {
        let mut out = Vec::new();
        for t in &self.ast.tests {
            let mut scope = Scope::default();
            scope.push();
            let mut edges = Vec::new();
            let errors = self.errors.len();
            let mut body = self.check_block(&t.body, &Type::Unit, &mut scope, &mut edges);
            self.drop_repeated_unknown_names(errors);
            self.annotate_bounds(&[], &mut body);
            out.push(ir::TestDef {
                name: t.name.clone(),
                body,
                span: t.span,
            });
        }
        out
    }

    fn check_block(
        &mut self,
        block: &ast::Block,
        ret_ty: &Type,
        scope: &mut Scope,
        edges: &mut Vec<String>,
    ) -> ir::Block {
        scope.push();
        let mut stmts = Vec::new();
        for s in &block.stmts {
            if let Some(stmt) = self.check_stmt(s, ret_ty, scope, edges) {
                stmts.push(stmt);
            }
        }
        scope.pop();
        ir::Block {
            stmts,
            span: block.span,
        }
    }

    fn check_stmt(
        &mut self,
        stmt: &ast::Stmt,
        ret_ty: &Type,
        scope: &mut Scope,
        edges: &mut Vec<String>,
    ) -> Option<ir::Stmt> {
        match stmt {
            ast::Stmt::Let {
                name,
                mutable,
                ty,
                value,
                span,
            } => {
                // A failed `let` silences later uses only once some error is
                // reported, so the program is still rejected.
                let (declared, label) = match ty {
                    Some(t) => match self.resolve_declared(t, *span) {
                        Some((t, label)) => (Some(t), label),
                        None => {
                            if !self.errors.is_empty() {
                                scope.failed.insert(name.clone());
                            }
                            return None;
                        }
                    },
                    None => (None, None),
                };
                let Some(value) = self.check_expr(value, declared.clone(), scope, edges) else {
                    // Keep a typed name bound so later uses do not repeat the error.
                    match declared {
                        Some(ty) => {
                            let mutable = *mutable;
                            scope.declare(name, LocalInfo { ty, mutable });
                        }
                        None if !self.errors.is_empty() => {
                            scope.failed.insert(name.clone());
                        }
                        None => {}
                    }
                    return None;
                };
                let vty = ir::expr_type(&value);
                let final_ty = declared.unwrap_or(vty);
                if !scope.declare(
                    name,
                    LocalInfo {
                        ty: final_ty.clone(),
                        mutable: *mutable,
                    },
                ) {
                    self.errors.push(Diagnostic::error(
                        codes::DUPLICATE,
                        format!("`{name}` is already defined in this scope"),
                        *span,
                    ));
                }
                Some(ir::Stmt::Let {
                    name: name.clone(),
                    mutable: *mutable,
                    ty: final_ty,
                    label,
                    value,
                    span: *span,
                })
            }
            ast::Stmt::Assign { place, value, span } => {
                let (place, pty) = self.check_place(place, scope, edges)?;
                let value = self.check_expr(value, Some(pty.clone()), scope, edges)?;
                Some(ir::Stmt::Assign {
                    place,
                    value,
                    span: *span,
                })
            }
            ast::Stmt::Expr(e) => {
                let checked = self.check_expr(e, None, scope, edges)?;
                if matches!(checked, ir::Expr::Call { .. }) {
                    Some(ir::Stmt::Call(checked))
                } else {
                    self.errors.push(Diagnostic::error(
                        codes::NO_EFFECT,
                        "expression has no effect; only a function call is a valid statement",
                        e.span(),
                    ));
                    None
                }
            }
            ast::Stmt::Block(b) => {
                let body = self.check_block(b, ret_ty, scope, edges);
                Some(ir::Stmt::Block(body))
            }
            ast::Stmt::If {
                cond,
                then,
                els,
                span,
            } => {
                let cond = self.check_expr(cond, Some(Type::Bool), scope, edges)?;
                let then = self.check_block(then, ret_ty, scope, edges);
                let els = match els {
                    Some(e) => Some(Box::new(self.check_stmt(e, ret_ty, scope, edges)?)),
                    None => None,
                };
                Some(ir::Stmt::If {
                    cond,
                    then,
                    els,
                    span: *span,
                })
            }
            ast::Stmt::For {
                var,
                start,
                end,
                body,
                span,
            } => {
                // Learn the width from whichever bound is concrete.
                let (start, end) = if is_untyped_int_literal(start) && !is_untyped_int_literal(end)
                {
                    let end = self.check_expr(end, None, scope, edges)?;
                    let et = ir::expr_type(&end);
                    if !et.is_int() {
                        self.errors.push(Diagnostic::error(
                            codes::TYPE_MISMATCH,
                            "loop bounds must be unsigned integers",
                            end.span(),
                        ));
                        return None;
                    }
                    let start = self.check_expr(start, Some(et), scope, edges)?;
                    (start, end)
                } else {
                    let start = self.check_expr(start, None, scope, edges)?;
                    let st = ir::expr_type(&start);
                    if !st.is_int() {
                        self.errors.push(Diagnostic::error(
                            codes::TYPE_MISMATCH,
                            "loop bounds must be unsigned integers",
                            start.span(),
                        ));
                        return None;
                    }
                    let end = self.check_expr(end, Some(st.clone()), scope, edges)?;
                    (start, end)
                };
                let st = ir::expr_type(&start);
                scope.push();
                scope.declare(
                    var,
                    LocalInfo {
                        ty: st.clone(),
                        mutable: false,
                    },
                );
                let body = self.check_block(body, ret_ty, scope, edges);
                scope.pop();
                Some(ir::Stmt::For {
                    var: var.clone(),
                    ty: st,
                    start,
                    end,
                    body,
                    span: *span,
                })
            }
            ast::Stmt::Return { value, span } => {
                let value = match value {
                    Some(v) => Some(self.check_expr(v, Some(ret_ty.clone()), scope, edges)?),
                    None => {
                        if !ret_ty.is_unit() {
                            self.errors.push(Diagnostic::error(
                                codes::MISSING_RETURN,
                                format!(
                                    "`return;` in a function returning `{}`",
                                    self.type_str(ret_ty)
                                ),
                                *span,
                            ));
                        }
                        None
                    }
                };
                Some(ir::Stmt::Return { value, span: *span })
            }
            ast::Stmt::Assert { cond, span } => {
                let cond = self.check_expr(cond, Some(Type::Bool), scope, edges)?;
                Some(ir::Stmt::Assert { cond, span: *span })
            }
        }
    }

    /// Check an assignment target, returning the resolved place and its type.
    fn check_place(
        &mut self,
        place: &ast::Place,
        scope: &Scope,
        edges: &mut Vec<String>,
    ) -> Option<(ir::Place, Type)> {
        match place {
            ast::Place::Local { name, span } => {
                let Some(info) = scope.lookup(name) else {
                    if !scope.failed.contains(name) {
                        self.errors.push(Diagnostic::error(
                            codes::UNKNOWN_NAME,
                            format!("unknown variable `{name}`"),
                            *span,
                        ));
                    }
                    return None;
                };
                if !info.mutable {
                    self.errors.push(Diagnostic::error(
                        codes::IMMUTABLE,
                        format!(
                            "cannot assign to immutable variable `{name}` (declare it `let mut`)"
                        ),
                        *span,
                    ));
                    return None;
                }
                Some((ir::Place::Local { name: name.clone() }, info.ty.clone()))
            }
            ast::Place::Index { base, index, span } => {
                let (base, bty) = self.check_place(base, scope, edges)?;
                let elem = match &bty {
                    Type::Array(elem, _) => (**elem).clone(),
                    Type::Bytes => Type::U(Bits::B8),
                    _ => {
                        self.errors.push(Diagnostic::error(
                            codes::TYPE_MISMATCH,
                            format!("cannot index into `{}`", self.type_str(&bty)),
                            *span,
                        ));
                        return None;
                    }
                };
                let index = self.check_expr(index, None, scope, edges)?;
                if !ir::expr_type(&index).is_int() {
                    self.errors.push(Diagnostic::error(
                        codes::TYPE_MISMATCH,
                        "index must be an unsigned integer",
                        index.span(),
                    ));
                    return None;
                }
                self.check_const_index(&index, &bty);
                Some((
                    ir::Place::Index {
                        base: Box::new(base),
                        index,
                    },
                    elem,
                ))
            }
            ast::Place::Field { base, field, span } => {
                let (base, bty) = self.check_place(base, scope, edges)?;
                let Type::Struct(id) = &bty else {
                    self.errors.push(Diagnostic::error(
                        codes::TYPE_MISMATCH,
                        format!("cannot access field on `{}`", self.type_str(&bty)),
                        *span,
                    ));
                    return None;
                };
                let sdef = &self.structs[*id];
                let Some(idx) = sdef.field(field) else {
                    self.errors.push(Diagnostic::error(
                        codes::UNKNOWN_NAME,
                        format!("no field `{field}` on struct `{}`", sdef.name),
                        *span,
                    ));
                    return None;
                };
                Some((
                    ir::Place::Field {
                        base: Box::new(base),
                        field: idx,
                        field_name: field.clone(),
                    },
                    sdef.fields[idx].1.clone(),
                ))
            }
        }
    }

    fn check_expr(
        &mut self,
        e: &ast::Expr,
        expected: Option<Type>,
        scope: &Scope,
        edges: &mut Vec<String>,
    ) -> Option<ir::Expr> {
        let node = match e {
            ast::Expr::Int { value, ty, span } => {
                self.check_int(*value, ty.as_ref(), expected.clone(), *span)?
            }
            ast::Expr::Bool { value, span } => ir::Expr::Bool {
                value: *value,
                span: *span,
            },
            ast::Expr::Bytes { value, span } => ir::Expr::Bytes {
                value: value.clone(),
                span: *span,
            },
            ast::Expr::Unit { span } => ir::Expr::Unit { span: *span },
            ast::Expr::Local { name, span } => {
                if let Some(info) = scope.lookup(name) {
                    ir::Expr::Local {
                        name: name.clone(),
                        ty: info.ty.clone(),
                        span: *span,
                    }
                } else if self.const_ids.contains_key(name) {
                    let ty = self
                        .consts
                        .iter()
                        .find(|c| &c.name == name)
                        .map(|c| c.ty.clone())
                        .unwrap_or(Type::Unit);
                    ir::Expr::Const {
                        name: name.clone(),
                        ty,
                        span: *span,
                    }
                } else {
                    if !scope.failed.contains(name) {
                        self.errors.push(Diagnostic::error(
                            codes::UNKNOWN_NAME,
                            format!("unknown variable or constant `{name}`"),
                            *span,
                        ));
                    }
                    return None;
                }
            }
            ast::Expr::Unary { op, operand, span } => {
                let operand = self.check_expr(operand, expected.clone(), scope, edges)?;
                let oty = ir::expr_type(&operand);
                let ty = match (op, &oty) {
                    (UnOp::Not, Type::Bool) => Type::Bool,
                    (UnOp::Not, _) => {
                        self.errors.push(Diagnostic::error(
                            codes::TYPE_MISMATCH,
                            "`!` requires a `bool` operand",
                            *span,
                        ));
                        Type::Bool
                    }
                    (UnOp::BitNot, Type::U(_)) => oty.clone(),
                    (UnOp::Neg, Type::Field(_)) => oty.clone(),
                    (UnOp::BitNot, Type::Field(_)) => {
                        self.field_operator("`~`", *span);
                        return None;
                    }
                    (UnOp::Neg, _) => {
                        self.errors.push(
                            Diagnostic::error(
                                codes::TYPE_MISMATCH,
                                "unary `-` requires a field operand",
                                *span,
                            )
                            .with_help("for wrapping integer negation write `0 -% x`"),
                        );
                        return None;
                    }
                    (UnOp::BitNot, _) => {
                        self.errors.push(Diagnostic::error(
                            codes::TYPE_MISMATCH,
                            "`~` requires an integer operand",
                            *span,
                        ));
                        Type::U(Bits::B64)
                    }
                };
                ir::Expr::Unary {
                    op: *op,
                    operand: Box::new(operand),
                    ty,
                    span: *span,
                }
            }
            ast::Expr::Declassify {
                value,
                reason,
                span,
            } => {
                // The inner expression checks against `expected`, so no second mismatch is reported.
                return self.check_expr(value, expected, scope, edges).map(|value| {
                    ir::Expr::Declassify {
                        value: Box::new(value),
                        reason: reason.clone(),
                        span: *span,
                    }
                });
            }
            ast::Expr::Binary { op, lhs, rhs, span } => {
                let flow = ExprFlow { scope, edges };
                self.check_binary(*op, lhs, rhs, *span, expected.clone(), flow)?
            }
            ast::Expr::Call { name, args, span } if name == crate::TARGET_ISA => {
                if !args.is_empty() {
                    self.errors.push(Diagnostic::error(
                        codes::ARITY,
                        format!("`{name}` takes no arguments"),
                        *span,
                    ));
                    return None;
                }
                ir::Expr::Call {
                    name: name.clone(),
                    args: Vec::new(),
                    ret: Type::U(Bits::B16),
                    span: *span,
                }
            }
            ast::Expr::Call { name, args, span } if self.builtin(name).is_some() => {
                let b = self.builtin(name)?;
                let flow = ExprFlow { scope, edges };
                self.check_builtin(b, args, *span, expected.clone(), flow)?
            }
            ast::Expr::Call { name, args, span } => {
                let Some((params, ret)) = self.fn_sigs.get(name).cloned() else {
                    self.errors.push(Diagnostic::error(
                        codes::UNKNOWN_NAME,
                        format!("unknown function `{name}`"),
                        *span,
                    ));
                    return None;
                };
                if args.len() != params.len() {
                    self.errors.push(Diagnostic::error(
                        codes::ARITY,
                        format!(
                            "`{name}` expects {} argument(s), found {}",
                            params.len(),
                            args.len()
                        ),
                        *span,
                    ));
                    return None;
                }
                let mut checked = Vec::with_capacity(args.len());
                for (a, p) in args.iter().zip(&params) {
                    checked.push(self.check_expr(a, Some(p.clone()), scope, edges)?);
                }
                edges.push(name.clone());
                ir::Expr::Call {
                    name: name.clone(),
                    args: checked,
                    ret,
                    span: *span,
                }
            }
            ast::Expr::Field { base, field, span } => {
                let base = self.check_expr(base, None, scope, edges)?;
                let bty = ir::expr_type(&base);
                let Type::Struct(id) = &bty else {
                    self.errors.push(Diagnostic::error(
                        codes::TYPE_MISMATCH,
                        format!("cannot access field on `{}`", self.type_str(&bty)),
                        *span,
                    ));
                    return None;
                };
                let sdef = &self.structs[*id];
                let Some(idx) = sdef.field(field) else {
                    self.errors.push(Diagnostic::error(
                        codes::UNKNOWN_NAME,
                        format!("no field `{field}` on struct `{}`", sdef.name),
                        *span,
                    ));
                    return None;
                };
                ir::Expr::Field {
                    base: Box::new(base),
                    field: idx,
                    field_name: field.clone(),
                    ty: sdef.fields[idx].1.clone(),
                    span: *span,
                }
            }
            ast::Expr::Index { base, index, span } => {
                let base = self.check_expr(base, None, scope, edges)?;
                let bty = ir::expr_type(&base);
                let index = self.check_expr(index, None, scope, edges)?;
                if !ir::expr_type(&index).is_int() {
                    self.errors.push(Diagnostic::error(
                        codes::TYPE_MISMATCH,
                        "index must be an unsigned integer",
                        index.span(),
                    ));
                    return None;
                }
                self.check_const_index(&index, &bty);
                let ty = match &bty {
                    Type::Array(elem, _) => (**elem).clone(),
                    Type::Bytes => Type::U(Bits::B8),
                    _ => {
                        self.errors.push(Diagnostic::error(
                            codes::TYPE_MISMATCH,
                            format!("cannot index into `{}`", self.type_str(&bty)),
                            *span,
                        ));
                        return None;
                    }
                };
                ir::Expr::Index {
                    base: Box::new(base),
                    index: Box::new(index),
                    ty,
                    span: *span,
                }
            }
            ast::Expr::Len { target, span } => {
                let target = self.check_expr(target, None, scope, edges)?;
                let tty = ir::expr_type(&target);
                match &tty {
                    Type::Bytes | Type::Array(_, _) => {}
                    _ => {
                        self.errors.push(Diagnostic::error(
                            codes::TYPE_MISMATCH,
                            format!(
                                "`len` requires bytes or an array, found `{}`",
                                self.type_str(&tty)
                            ),
                            *span,
                        ));
                    }
                }
                ir::Expr::Len {
                    target: Box::new(target),
                    span: *span,
                }
            }
            ast::Expr::Cast { value, ty, span } => {
                let value = self.check_expr(value, None, scope, edges)?;
                let vty = ir::expr_type(&value);
                if vty.is_field()
                    || matches!(ty, ast::Type::Named(n) if self.field_ids.contains_key(n))
                {
                    self.field_operator("`as`", *span);
                    return None;
                }
                // WS14 decision 12: a `bool` casts to 0 or 1.
                if !vty.is_int() && vty != Type::Bool {
                    self.errors.push(Diagnostic::error(
                        codes::TYPE_MISMATCH,
                        "`as` can only cast an unsigned integer or a `bool`",
                        *span,
                    ));
                    return None;
                }
                let t = self.resolve_type(ty, *span)?;
                if !t.is_int() {
                    self.errors.push(Diagnostic::error(
                        codes::TYPE_MISMATCH,
                        "cast target must be an unsigned integer type",
                        *span,
                    ));
                    return None;
                }
                ir::Expr::Cast {
                    value: Box::new(value),
                    ty: t,
                    bound: ir::Bound::UNKNOWN,
                    span: *span,
                }
            }
            ast::Expr::StructLit { name, fields, span } => {
                let Some(&id) = self.struct_ids.get(name) else {
                    self.errors.push(Diagnostic::error(
                        codes::UNKNOWN_NAME,
                        format!("unknown struct `{name}`"),
                        *span,
                    ));
                    return None;
                };
                let sdef = self.structs[id].clone();
                let mut seen = HashSet::new();
                for (fname, _) in fields {
                    let Some(idx) = sdef.field(fname) else {
                        self.errors.push(Diagnostic::error(
                            codes::UNKNOWN_NAME,
                            format!("no field `{fname}` on struct `{name}`"),
                            *span,
                        ));
                        return None;
                    };
                    if !seen.insert(idx) {
                        self.errors.push(Diagnostic::error(
                            codes::DUPLICATE,
                            format!("field `{fname}` specified more than once"),
                            *span,
                        ));
                        return None;
                    }
                }
                let missing: Vec<&str> = sdef
                    .fields
                    .iter()
                    .enumerate()
                    .filter(|(i, _)| !seen.contains(i))
                    .map(|(_, (n, _))| n.as_str())
                    .collect();
                if !missing.is_empty() {
                    self.errors.push(Diagnostic::error(
                        codes::MISSING_FIELDS,
                        format!(
                            "struct literal `{name}` is missing field(s): {}",
                            missing.join(", ")
                        ),
                        *span,
                    ));
                    return None;
                }
                // Lower in source order; the slot only decides where the value lands.
                let mut lowered = Vec::with_capacity(fields.len());
                for (fname, fexpr) in fields {
                    let idx = sdef.field(fname)?;
                    let fty = sdef.fields[idx].1.clone();
                    let v = self.check_expr(fexpr, Some(fty), scope, edges)?;
                    lowered.push((idx, fname.clone(), v));
                }
                ir::Expr::StructLit {
                    name: name.clone(),
                    id,
                    fields: lowered,
                    span: *span,
                }
            }
            ast::Expr::ArrayLit { elements, span } => match &expected {
                Some(Type::Array(elem, n)) => {
                    if elements.len() as u64 != *n {
                        self.errors.push(Diagnostic::error(
                            codes::TYPE_MISMATCH,
                            format!(
                                "array literal has {} element(s), expected {}",
                                elements.len(),
                                n
                            ),
                            *span,
                        ));
                    }
                    let mut checked = Vec::with_capacity(elements.len());
                    for el in elements {
                        checked.push(self.check_expr(el, Some((**elem).clone()), scope, edges)?);
                    }
                    ir::Expr::ArrayLit {
                        elements: checked,
                        elem_ty: (**elem).clone(),
                        len: *n,
                        span: *span,
                    }
                }
                _ => {
                    if elements.is_empty() {
                        self.errors.push(Diagnostic::error(codes::CANNOT_INFER,
                                "cannot infer the element type of an empty array literal (add a type annotation)",
                                *span,
                            ));
                        return None;
                    }
                    let first = self.check_expr(&elements[0], None, scope, edges)?;
                    let et = ir::expr_type(&first);
                    let mut checked = vec![first];
                    for el in &elements[1..] {
                        checked.push(self.check_expr(el, Some(et.clone()), scope, edges)?);
                    }
                    let len = elements.len() as u64;
                    ir::Expr::ArrayLit {
                        elements: checked,
                        elem_ty: et,
                        len,
                        span: *span,
                    }
                }
            },
            ast::Expr::ArrayRepeat {
                element,
                count,
                span,
            } => {
                let elem_ty = match &expected {
                    Some(Type::Array(elem, n)) => {
                        if *n != *count {
                            self.errors.push(Diagnostic::error(
                                codes::TYPE_MISMATCH,
                                format!("array repeat has count {count}, expected {n}"),
                                *span,
                            ));
                        }
                        (**elem).clone()
                    }
                    _ => {
                        let e = self.check_expr(element, None, scope, edges)?;
                        ir::expr_type(&e)
                    }
                };
                let element = self.check_expr(element, Some(elem_ty.clone()), scope, edges)?;
                ir::Expr::ArrayRepeat {
                    element: Box::new(element),
                    count: *count,
                    elem_ty,
                    span: *span,
                }
            }
            ast::Expr::Slice {
                target,
                lo,
                hi,
                span,
            } => {
                let target = self.check_expr(target, None, scope, edges)?;
                let tty = ir::expr_type(&target);
                if tty != Type::Bytes {
                    self.errors.push(Diagnostic::error(
                        codes::TYPE_MISMATCH,
                        format!("slicing requires `bytes`, found `{}`", self.type_str(&tty)),
                        *span,
                    ));
                }
                let lo = self.check_expr(lo, None, scope, edges)?;
                let hi = self.check_expr(hi, None, scope, edges)?;
                for b in [&lo, &hi] {
                    if !ir::expr_type(b).is_int() {
                        self.errors.push(Diagnostic::error(
                            codes::TYPE_MISMATCH,
                            "slice bounds must be unsigned integers",
                            b.span(),
                        ));
                    }
                }
                ir::Expr::Slice {
                    target: Box::new(target),
                    lo: Box::new(lo),
                    hi: Box::new(hi),
                    span: *span,
                }
            }
        };

        if let Some(exp) = expected {
            let actual = ir::expr_type(&node);
            if actual != exp {
                self.type_mismatch(&exp, &actual, e.span());
            }
        }
        Some(node)
    }

    fn check_int(
        &mut self,
        value: U256,
        suffix_ty: Option<&ast::Type>,
        expected: Option<Type>,
        span: Span,
    ) -> Option<ir::Expr> {
        if let (None, Some(Type::Field(id))) = (suffix_ty, &expected) {
            self.field_literal(value, *id, span)?;
            return Some(ir::Expr::Int {
                value,
                ty: Type::Field(*id),
                span,
            });
        }
        let ty = if let Some(s) = suffix_ty {
            self.resolve_type(s, span)?
        } else {
            match &expected {
                Some(t) if t.is_int() => t.clone(),
                _ => Type::U(Bits::B64),
            }
        };
        let Some(bits) = ty.int_bits() else {
            self.errors.push(Diagnostic::error(
                codes::TYPE_MISMATCH,
                "integer literal used where an integer type is required",
                span,
            ));
            return None;
        };
        let max = U256::mask(bits);
        if value > max {
            self.errors.push(
                Diagnostic::error(
                    codes::OUT_OF_RANGE,
                    format!(
                        "integer literal {} does not fit `{}`",
                        value.to_hex(),
                        self.type_str(&ty)
                    ),
                    span,
                )
                .with_help("use a wider type or an explicit width suffix such as `u256`"),
            );
            return None;
        }
        Some(ir::Expr::Int { value, ty, span })
    }

    /// A constant index must lie inside a fixed-size array.
    fn check_const_index(&mut self, index: &ir::Expr, base: &Type) {
        if let Type::Array(_, n) = base
            && let Some(i) = ir::const_int(&self.consts, index)
            && i >= U256::from_u64(*n)
        {
            self.errors.push(Diagnostic::error(
                codes::OUT_OF_RANGE,
                format!("index {i} is out of bounds for `{}`", self.type_str(base)),
                index.span(),
            ));
        }
    }

    /// A constant shift amount must be below the shifted operand's width.
    fn check_const_shift(&mut self, amount: &ir::Expr, ty: &Type) {
        if let Some(width) = ty.int_bits()
            && let Some(k) = ir::const_int(&self.consts, amount)
            && k.shift_amount() >= width
        {
            self.errors.push(Diagnostic::error(
                codes::OUT_OF_RANGE,
                format!(
                    "shift amount {k} is not below the width of `{}`",
                    self.type_str(ty)
                ),
                amount.span(),
            ));
        }
    }

    fn check_binary(
        &mut self,
        op: BinOp,
        lhs: &ast::Expr,
        rhs: &ast::Expr,
        span: Span,
        expected: Option<Type>,
        flow: ExprFlow<'_>,
    ) -> Option<ir::Expr> {
        let scope = flow.scope;
        let edges = flow.edges;
        match op {
            BinOp::Add
            | BinOp::Sub
            | BinOp::Mul
            | BinOp::WrapAdd
            | BinOp::WrapSub
            | BinOp::WrapMul
            | BinOp::Div
            | BinOp::Rem
            | BinOp::BitAnd
            | BinOp::BitOr
            | BinOp::BitXor => {
                // `+` doubles as bytes concatenation.
                if op == BinOp::Add
                    && let Some(Type::Bytes) = &expected
                {
                    let l = self.check_expr(lhs, Some(Type::Bytes), scope, edges)?;
                    let r = self.check_expr(rhs, Some(Type::Bytes), scope, edges)?;
                    return Some(ir::Expr::Binary {
                        op,
                        lhs: Box::new(l),
                        rhs: Box::new(r),
                        ty: Type::Bytes,
                        bound: ir::Bound::UNKNOWN,
                        span,
                    });
                }
                // An untyped left literal takes the width of the right operand.
                if is_untyped_int_literal(lhs) && !is_untyped_int_literal(rhs) {
                    let r = self.check_expr(rhs, None, scope, edges)?;
                    let rt = ir::expr_type(&r);
                    if op == BinOp::Add && rt == Type::Bytes {
                        let l = self.check_expr(lhs, Some(Type::Bytes), scope, edges)?;
                        return Some(ir::Expr::Binary {
                            op,
                            lhs: Box::new(l),
                            rhs: Box::new(r),
                            ty: Type::Bytes,
                            bound: ir::Bound::UNKNOWN,
                            span,
                        });
                    }
                    if rt.is_field() && !is_field_op(op) {
                        self.field_operator(&format!("`{}`", binop_str(op)), span);
                        return None;
                    }
                    if !is_numeric(&rt) {
                        self.errors.push(Diagnostic::error(
                            codes::TYPE_MISMATCH,
                            "arithmetic and bitwise operators require unsigned integer operands",
                            span,
                        ));
                        return None;
                    }
                    let l = self.check_expr(lhs, Some(rt.clone()), scope, edges)?;
                    return Some(ir::Expr::Binary {
                        op,
                        lhs: Box::new(l),
                        rhs: Box::new(r),
                        ty: rt,
                        bound: ir::Bound::UNKNOWN,
                        span,
                    });
                }
                let l = self.check_expr(lhs, literal_width(lhs, &expected), scope, edges)?;
                let lt = ir::expr_type(&l);
                if op == BinOp::Add && lt == Type::Bytes {
                    let r = self.check_expr(rhs, Some(Type::Bytes), scope, edges)?;
                    return Some(ir::Expr::Binary {
                        op,
                        lhs: Box::new(l),
                        rhs: Box::new(r),
                        ty: Type::Bytes,
                        bound: ir::Bound::UNKNOWN,
                        span,
                    });
                }
                if lt.is_field() && !is_field_op(op) {
                    self.field_operator(&format!("`{}`", binop_str(op)), span);
                    return None;
                }
                if !is_numeric(&lt) {
                    self.errors.push(Diagnostic::error(
                        codes::TYPE_MISMATCH,
                        "arithmetic and bitwise operators require unsigned integer operands",
                        span,
                    ));
                    return None;
                }
                let r =
                    self.check_expr(rhs, literal_width(rhs, &Some(lt.clone())), scope, edges)?;
                let rt = ir::expr_type(&r);
                if rt.is_field() && !is_field_op(op) {
                    self.field_operator(&format!("`{}`", binop_str(op)), span);
                    return None;
                }
                if rt != lt && (lt.is_field() || rt.is_field()) {
                    self.field_mismatch(&lt, &rt, span);
                    return None;
                }
                if rt != lt {
                    self.errors.push(
                        Diagnostic::error(
                            codes::TYPE_MISMATCH,
                            format!(
                                "type mismatch: `{}` operands are `{}` and `{}`",
                                binop_str(op),
                                self.type_str(&lt),
                                self.type_str(&rt)
                            ),
                            span,
                        )
                        .with_help("convert one operand with `as`"),
                    );
                    return None;
                }
                Some(ir::Expr::Binary {
                    op,
                    lhs: Box::new(l),
                    rhs: Box::new(r),
                    ty: lt,
                    bound: ir::Bound::UNKNOWN,
                    span,
                })
            }
            BinOp::Shl | BinOp::Shr => {
                let l = self.check_expr(lhs, literal_width(lhs, &expected), scope, edges)?;
                let lt = ir::expr_type(&l);
                if lt.is_field() {
                    self.field_operator(&format!("`{}`", binop_str(op)), span);
                    return None;
                }
                if !lt.is_int() {
                    self.errors.push(Diagnostic::error(
                        codes::TYPE_MISMATCH,
                        "shift left operand must be an integer",
                        span,
                    ));
                    return None;
                }
                let r = self.check_expr(rhs, None, scope, edges)?;
                if !ir::expr_type(&r).is_int() {
                    self.errors.push(Diagnostic::error(
                        codes::TYPE_MISMATCH,
                        "shift amount must be an integer",
                        span,
                    ));
                    return None;
                }
                self.check_const_shift(&r, &lt);
                Some(ir::Expr::Binary {
                    op,
                    lhs: Box::new(l),
                    rhs: Box::new(r),
                    ty: lt,
                    bound: ir::Bound::UNKNOWN,
                    span,
                })
            }
            BinOp::And | BinOp::Or => {
                let l = self.check_expr(lhs, Some(Type::Bool), scope, edges)?;
                let r = self.check_expr(rhs, Some(Type::Bool), scope, edges)?;
                Some(ir::Expr::Binary {
                    op,
                    lhs: Box::new(l),
                    rhs: Box::new(r),
                    ty: Type::Bool,
                    bound: ir::Bound::UNKNOWN,
                    span,
                })
            }
            BinOp::Eq | BinOp::Ne => {
                if is_untyped_int_literal(lhs) {
                    let r = self.check_expr(rhs, None, scope, edges)?;
                    let rt = ir::expr_type(&r);
                    if !rt.is_equatable() {
                        self.errors.push(Diagnostic::error(
                            codes::TYPE_MISMATCH,
                            format!("`{}` does not support equality", self.type_str(&rt)),
                            span,
                        ));
                        return None;
                    }
                    let l = self.check_expr(lhs, Some(rt), scope, edges)?;
                    Some(ir::Expr::Binary {
                        op,
                        lhs: Box::new(l),
                        rhs: Box::new(r),
                        ty: Type::Bool,
                        bound: ir::Bound::UNKNOWN,
                        span,
                    })
                } else {
                    let l = self.check_expr(lhs, None, scope, edges)?;
                    let lt = ir::expr_type(&l);
                    if !lt.is_equatable() {
                        self.errors.push(Diagnostic::error(
                            codes::TYPE_MISMATCH,
                            format!("`{}` does not support equality", self.type_str(&lt)),
                            span,
                        ));
                        return None;
                    }
                    let r = self.check_expr(rhs, Some(lt), scope, edges)?;
                    Some(ir::Expr::Binary {
                        op,
                        lhs: Box::new(l),
                        rhs: Box::new(r),
                        ty: Type::Bool,
                        bound: ir::Bound::UNKNOWN,
                        span,
                    })
                }
            }
            BinOp::Lt | BinOp::Le | BinOp::Gt | BinOp::Ge => {
                if is_untyped_int_literal(lhs) {
                    let r = self.check_expr(rhs, None, scope, edges)?;
                    let rt = ir::expr_type(&r);
                    if rt.is_field() {
                        self.field_operator(&format!("`{}`", binop_str(op)), span);
                        return None;
                    }
                    if !rt.is_int() {
                        self.errors.push(Diagnostic::error(
                            codes::TYPE_MISMATCH,
                            "comparison requires integer operands",
                            span,
                        ));
                        return None;
                    }
                    let l = self.check_expr(lhs, Some(rt), scope, edges)?;
                    Some(ir::Expr::Binary {
                        op,
                        lhs: Box::new(l),
                        rhs: Box::new(r),
                        ty: Type::Bool,
                        bound: ir::Bound::UNKNOWN,
                        span,
                    })
                } else {
                    let l = self.check_expr(lhs, None, scope, edges)?;
                    let lt = ir::expr_type(&l);
                    if lt.is_field() {
                        self.field_operator(&format!("`{}`", binop_str(op)), span);
                        return None;
                    }
                    if !lt.is_int() {
                        self.errors.push(Diagnostic::error(
                            codes::TYPE_MISMATCH,
                            "comparison requires integer operands",
                            span,
                        ));
                        return None;
                    }
                    let r = self.check_expr(rhs, Some(lt), scope, edges)?;
                    Some(ir::Expr::Binary {
                        op,
                        lhs: Box::new(l),
                        rhs: Box::new(r),
                        ty: Type::Bool,
                        bound: ir::Bound::UNKNOWN,
                        span,
                    })
                }
            }
        }
    }

    fn check_recursion(&mut self) {
        // Recursion is not in the subset: reject call-graph cycles.
        let names: Vec<String> = self.call_edges.keys().cloned().collect();
        let mut visiting = HashSet::new();
        let mut done = HashSet::new();
        for name in names {
            if self.dfs_call(&name, &mut visiting, &mut done) {
                break;
            }
        }
    }

    fn dfs_call(
        &mut self,
        name: &str,
        visiting: &mut HashSet<String>,
        done: &mut HashSet<String>,
    ) -> bool {
        if done.contains(name) {
            return false;
        }
        if visiting.contains(name) {
            self.errors.push(Diagnostic::error(codes::RECURSION,
                format!("recursion is not supported in this subset (function `{name}` is part of a recursive call cycle)"),
                self.fn_spans.get(name).copied().unwrap_or(Span::new(0, 0)),
            ).with_help("rewrite the recursion as a bounded `for` loop"));
            return true;
        }
        visiting.insert(name.to_string());
        for callee in self.call_edges.get(name).cloned().unwrap_or_default() {
            if self.dfs_call(&callee, visiting, done) {
                return true;
            }
        }
        visiting.remove(name);
        done.insert(name.to_string());
        false
    }
}

fn is_untyped_int_literal(e: &ast::Expr) -> bool {
    matches!(e, ast::Expr::Int { ty: None, .. })
}

/// The width an operand of unsuffixed literals takes from the context. Any other operand keeps its
/// own type, so a width mismatch is reported once, where the operands meet, and not again at
/// each leaf.
fn literal_width(e: &ast::Expr, expected: &Option<Type>) -> Option<Type> {
    fn literals_only(e: &ast::Expr) -> bool {
        match e {
            ast::Expr::Int { ty, .. } => ty.is_none(),
            ast::Expr::Unary { operand, .. } => literals_only(operand),
            ast::Expr::Binary { lhs, rhs, .. } => literals_only(lhs) && literals_only(rhs),
            _ => false,
        }
    }
    expected
        .clone()
        .filter(|t| is_numeric(t) && literals_only(e))
}

/// Integers and fields: the types an unsuffixed literal can take.
fn is_numeric(t: &Type) -> bool {
    t.is_int() || t.is_field()
}

/// The binary operators defined on fields.
fn is_field_op(op: BinOp) -> bool {
    matches!(op, BinOp::Add | BinOp::Sub | BinOp::Mul | BinOp::Div)
}

fn block_returns(b: &ir::Block) -> bool {
    b.stmts.iter().any(stmt_returns)
}

fn stmt_returns(s: &ir::Stmt) -> bool {
    match s {
        ir::Stmt::Return { .. } => true,
        ir::Stmt::If { then, els, .. } => {
            block_returns(then) && els.as_deref().map(stmt_returns).unwrap_or(false)
        }
        ir::Stmt::Block(b) => block_returns(b),
        _ => false,
    }
}

/// A call to a built-in: `select`, a free field built-in, or `F::name` (with the name when `F`
/// has no such built-in).
enum Resolved {
    Select,
    Int(IntFn),
    Free(FieldFn),
    Associated(usize, Result<FieldFn, String>),
}
