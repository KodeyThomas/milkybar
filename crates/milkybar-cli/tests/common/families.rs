use std::collections::BTreeSet;

use milkybar_core::ast as proto;
use milkybar_lang::ast as lang;

use crate::common::{discover, repo_root};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Family {
    Types,
    Statements,
    Buffers,
    Labels,
    Builtins,
    Setup,
    Group,
    Secrecy,
    Goals,
    Scan,
    Bytes,
    Hash,
    Shapes,
    Helpers,
    Secp256k1,
    Symmetric,
    Asymmetric,
    State,
    Timed,
}

pub use Family::{
    Asymmetric, Buffers, Builtins, Bytes, Goals, Group, Hash, Helpers, Labels, Scan, Secp256k1,
    Secrecy, Setup, Shapes, State, Statements, Symmetric, Timed, Types,
};

pub type Needs = BTreeSet<Family>;

pub struct Root {
    pub path: String,
    pub accepted: bool,
    pub needs: Needs,
}

fn protocol_type(name: &str, needs: &mut Needs) {
    match name {
        "Scalar" | "Point" => needs.insert(Group),
        "Counter" => needs.insert(State),
        _ if name.starts_with("Bytes") => needs.insert(Bytes),
        _ => false,
    };
}

fn protocol_expr(e: &proto::Expr, in_role: bool, needs: &mut Needs) {
    use proto::{BinaryOp, ExprKind};
    match &e.kind {
        ExprKind::Qualified { .. } if in_role => {
            needs.insert(Shapes);
        }
        ExprKind::Bytes(_) => {
            needs.insert(Bytes);
        }
        ExprKind::Slice { expr, .. } => {
            needs.insert(Bytes);
            protocol_expr(expr, in_role, needs);
        }
        ExprKind::Unary { expr, .. } => protocol_expr(expr, in_role, needs),
        ExprKind::Binary { op, left, right } => {
            if *op == BinaryOp::Concat {
                needs.insert(Bytes);
            }
            protocol_expr(left, in_role, needs);
            protocol_expr(right, in_role, needs);
        }
        ExprKind::Call { callee, args } => {
            match callee.name.as_str() {
                "random" => {
                    needs.extend([Setup, Secrecy]);
                    if let Some(ExprKind::Ident(ty)) = args.first().map(|a| &a.kind) {
                        protocol_type(ty, needs);
                    }
                }
                "hash" => needs.extend([Bytes, Hash]),
                "hash_scalar" => needs.extend([Bytes, Hash, Group]),
                "inv" => needs.extend([Group]),
                "be_bytes" => needs.extend([Bytes, State]),
                name if name.ends_with(".hash") => needs.extend([Bytes, Hash]),
                _ => {}
            }
            for arg in args {
                protocol_expr(arg, in_role, needs);
            }
        }
        _ => {}
    }
}

fn binding(b: &proto::BindingStmt, needs: &mut Needs) {
    if b.kind != proto::BindingKind::Let {
        needs.extend([Setup, Secrecy]);
    }
    if b.state {
        needs.insert(State);
    }
    if let Some(ty) = &b.ty {
        protocol_type(&ty.name, needs);
    }
    protocol_expr(&b.value, true, needs);
}

pub fn protocol_needs(p: &proto::Protocol) -> Needs {
    use proto::{GoalKind, LocalStmt, PrimKind, RoleItem, StepItem};
    let mut needs = Needs::new();
    let curves = p.groups.iter().map(|g| &g.curve);
    for curve in curves.chain(p.group_spec.iter().map(|g| &g.curve)) {
        needs.insert(Group);
        if curve.name == "Secp256k1" {
            needs.insert(Secp256k1);
        }
    }
    if !p.hashes.is_empty() {
        needs.extend([Bytes, Hash]);
    }
    for prim in &p.prims {
        needs.insert(match prim.kind {
            PrimKind::Mac | PrimKind::Kdf | PrimKind::Aead => Symmetric,
            PrimKind::Sig | PrimKind::Kem => Asymmetric,
        });
    }
    if !p.psks.is_empty() {
        needs.insert(Symmetric);
    }
    for f in &p.fns {
        needs.insert(Helpers);
        protocol_type(&f.ret_ty.name, &mut needs);
        for param in &f.params {
            protocol_type(&param.ty.name, &mut needs);
        }
        for value in f.lets.iter().map(|l| &l.value).chain([&f.body]) {
            protocol_expr(value, true, &mut needs);
        }
    }
    for item in p.roles.iter().flat_map(|r| &r.items) {
        needs.insert(Setup);
        if let RoleItem::Binding(b) = item {
            binding(b, &mut needs);
        }
    }
    if p.steps.is_empty() {
        needs.insert(Shapes);
    }
    for item in p.steps.iter().flat_map(|s| &s.items) {
        match item {
            StepItem::Send(send) => {
                if send.is_reveal {
                    needs.insert(Secrecy);
                }
            }
            StepItem::RoleBlock(block) => {
                if block.stmts.is_empty() {
                    needs.insert(Shapes);
                }
                for stmt in &block.stmts {
                    match stmt {
                        LocalStmt::Binding(b) => binding(b, &mut needs),
                        LocalStmt::Assert(a) => protocol_expr(&a.expr, true, &mut needs),
                        LocalStmt::Set(s) => {
                            needs.insert(State);
                            protocol_expr(&s.value, true, &mut needs);
                        }
                    }
                }
            }
        }
    }
    for verify in &p.verifies {
        if verify.role.is_none() || verify.asserts.is_empty() {
            needs.insert(Shapes);
        }
        for a in &verify.asserts {
            protocol_expr(&a.expr, verify.role.is_some(), &mut needs);
        }
    }
    if p.threat.is_some() || !p.goals.is_empty() {
        needs.extend([Goals, Scan]);
    }
    for goal in &p.goals {
        match &goal.kind {
            GoalKind::Secrecy { forward, timed, .. } if *forward || timed.is_some() => {
                needs.insert(Timed);
            }
            GoalKind::Never { expr } => protocol_expr(expr, false, &mut needs),
            _ => {}
        }
    }
    if let Some(threat) = &p.threat
        && (!threat.corrupt_after.is_empty() || threat.leaks.iter().any(|l| l.after_step.is_some()))
    {
        needs.insert(Timed);
    }
    if needs.contains(&Hash) && !p.has_ws20_decls() {
        needs.insert(Group);
    }
    needs
}

fn module_type(ty: &lang::Type, needs: &mut Needs) {
    use lang::Type;
    match ty {
        Type::Bytes => {
            needs.insert(Buffers);
        }
        Type::Qualified(_, inner) => {
            needs.insert(Labels);
            module_type(inner, needs);
        }
        Type::Checked(inner) => module_type(inner, needs),
        Type::Array(inner, _) => {
            needs.insert(Types);
            module_type(inner, needs);
        }
        Type::Unit => {
            needs.insert(Statements);
        }
        Type::U(_) | Type::I(_) | Type::Sized { .. } | Type::Named(_) | Type::Instance(..) => {
            needs.insert(Types);
        }
        Type::Bool => {}
    }
}

struct Module<'a> {
    functions: BTreeSet<&'a str>,
    needs: Needs,
}

impl Module<'_> {
    fn block(&mut self, block: &lang::Block) {
        for stmt in &block.stmts {
            self.stmt(stmt);
        }
    }

    fn stmt(&mut self, stmt: &lang::Stmt) {
        use lang::Stmt;
        match stmt {
            Stmt::Let {
                mutable, ty, value, ..
            } => {
                if *mutable {
                    self.needs.insert(Statements);
                }
                if let Some(ty) = ty {
                    module_type(ty, &mut self.needs);
                }
                self.expr(value);
            }
            Stmt::Return {
                value: Some(value), ..
            }
            | Stmt::Assert { cond: value, .. } => self.expr(value),
            Stmt::Assign { place, value, .. } => {
                self.needs.insert(Statements);
                self.place(place);
                self.expr(value);
            }
            Stmt::Expr(value) => {
                self.needs.insert(Statements);
                self.expr(value);
            }
            Stmt::Block(block) => {
                self.needs.insert(Statements);
                self.block(block);
            }
            Stmt::If {
                cond, then, els, ..
            } => {
                self.needs.insert(Statements);
                self.expr(cond);
                self.block(then);
                if let Some(els) = els {
                    self.stmt(els);
                }
            }
            Stmt::For {
                start, end, body, ..
            } => {
                self.needs.insert(Statements);
                self.expr(start);
                self.expr(end);
                self.block(body);
            }
            Stmt::Return { value: None, .. } => {
                self.needs.insert(Statements);
            }
        }
    }

    fn place(&mut self, place: &lang::Place) {
        match place {
            lang::Place::Local { .. } => {}
            lang::Place::Index { base, index, .. } => {
                self.place(base);
                self.expr(index);
            }
            lang::Place::Field { base, .. } => self.place(base),
        }
    }

    fn expr(&mut self, e: &lang::Expr) {
        use lang::Expr;
        match e {
            Expr::Int { .. } => {
                self.needs.insert(Types);
            }
            Expr::Bytes { .. } => {
                self.needs.insert(Buffers);
            }
            Expr::Unary { operand, .. } => self.expr(operand),
            Expr::Binary { lhs, rhs, .. } => {
                self.expr(lhs);
                self.expr(rhs);
            }
            Expr::Call { name, args, .. } => {
                if !name.contains("::") && !self.functions.contains(name.as_str()) {
                    self.needs.insert(Builtins);
                }
                for arg in args {
                    self.expr(arg);
                }
            }
            Expr::Field { base, .. } => self.expr(base),
            Expr::Index { base, index, .. } => {
                self.expr(base);
                self.expr(index);
            }
            Expr::Len { target, .. } => {
                self.needs.insert(Buffers);
                self.expr(target);
            }
            Expr::Cast { value, ty, .. } => {
                module_type(ty, &mut self.needs);
                self.expr(value);
            }
            Expr::StructLit { fields, .. } => {
                for (_, value) in fields {
                    self.expr(value);
                }
            }
            Expr::ArrayLit { elements, .. } => {
                for element in elements {
                    self.expr(element);
                }
            }
            Expr::ArrayRepeat { element, .. } => self.expr(element),
            Expr::Slice { target, lo, hi, .. } => {
                self.needs.insert(Buffers);
                self.expr(target);
                self.expr(lo);
                self.expr(hi);
            }
            Expr::Declassify { value, .. } => {
                self.needs.insert(Labels);
                self.expr(value);
            }
            Expr::Variant { args, .. } => {
                self.needs.insert(Types);
                for arg in args.iter().flatten() {
                    self.expr(arg);
                }
            }
            Expr::Match { subject, arms, .. } => {
                self.needs.insert(Types);
                self.expr(subject);
                for arm in arms {
                    self.expr(&arm.value);
                }
            }
            Expr::Bool { .. } | Expr::Unit { .. } | Expr::Local { .. } => {}
        }
    }
}

fn module_needs(program: &lang::Program) -> Needs {
    let mut module = Module {
        functions: program.funcs.iter().map(|f| f.name.as_str()).collect(),
        needs: Needs::new(),
    };
    if !program.fields.is_empty() || !program.structs.is_empty() {
        module.needs.insert(Types);
    }
    for (_, ty, _) in program.structs.iter().flat_map(|s| &s.fields) {
        module_type(ty, &mut module.needs);
    }
    for c in &program.consts {
        module.needs.insert(Statements);
        module_type(&c.ty, &mut module.needs);
        module.expr(&c.value);
    }
    for f in &program.funcs {
        for param in &f.params {
            module_type(&param.ty, &mut module.needs);
        }
        module_type(&f.ret, &mut module.needs);
        module.block(&f.body);
    }
    for t in &program.tests {
        module.block(&t.body);
    }
    module.needs
}

fn protocol(path: String, source: &str) -> Root {
    let tokens = milkybar_core::lexer::lex(source);
    let parsed = tokens.and_then(|t| milkybar_core::parser::parse_raw(&t).map_err(|d| vec![d]));
    let parsed = parsed.unwrap_or_else(|d| panic!("{path}: {}", d[0].message));
    let accepted = milkybar_core::parser::parse_str(source).is_ok_and(|p| {
        let diagnostics = milkybar_core::analyzer::analyze(&p);
        let error = milkybar_core::span::Severity::Error;
        diagnostics.iter().all(|d| d.severity != error)
    });
    Root {
        needs: protocol_needs(&parsed),
        accepted,
        path,
    }
}

fn module(path: String, source: &str) -> Root {
    let tokens = milkybar_lang::lexer::lex(source);
    let parsed = tokens.and_then(|t| milkybar_lang::parser::parse(&t));
    let parsed = parsed.unwrap_or_else(|d| panic!("{path}: {}", d[0].message));
    Root {
        needs: module_needs(&parsed),
        accepted: true,
        path,
    }
}

fn converted(path: &str) -> bool {
    let source = |p: &str| match p.strip_prefix("std/") {
        Some(_) => milkybar_lang::module::std_file(p),
        None => std::fs::read_to_string(repo_root().join(p)).ok(),
    };
    let loaded = milkybar_lang::preview::check(path, source);
    match &loaded.checked {
        Ok(_) => milkybar_proto::plan::compile(path, source).is_ok_and(|p| p.direct().is_ok()),
        Err(diagnostics) => diagnostics.iter().all(|d| {
            loaded.stage(d) != milkybar_source::Stage::Parse
                && d.code != milkybar_lang::codes::UNSUPPORTED
        }),
    }
}

pub fn legacy_roots() -> (Vec<Root>, Vec<Root>) {
    let mut protocols = Vec::new();
    let mut modules: Vec<Root> = (milkybar_lang::stdlib::FILES.iter())
        .filter(|(name, _)| !converted(&format!("std/{name}")))
        .map(|(name, source)| module(format!("lib/lang/{name}"), source))
        .collect();
    for path in discover(&repo_root()) {
        if converted(&path) {
            continue;
        }
        let source = std::fs::read_to_string(repo_root().join(&path)).expect("example");
        if path.starts_with("examples/lang/") {
            modules.push(module(path, &source));
        } else {
            protocols.push(protocol(path, &source));
        }
    }
    (protocols, modules)
}
