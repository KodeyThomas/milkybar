use std::collections::HashMap;

use milkybar_core::ast::{GroupDecl, Ident};
use milkybar_lang::ast::{Block, Contract, FuncDef, Generics, Stmt};
use milkybar_lang::preview::counter::is_increment;
use milkybar_lang::preview::{Curve, encodes_operand, failing_operation, is_misplaced_draw};
use milkybar_lang::secrecy::Unreleased;
use milkybar_lang::visit::expr_children;
use milkybar_lang::{Diagnostic, Span, ir};
use milkybar_lower::{EntryShape, LowerError, Lowerer, Manifest};
use milkybar_vm::Profile;

use super::curve::declared_curve;
use super::{At, Direct, Repr, bytes};
use crate::artifact::Artifacts;
use crate::plan::algebra::Algebra;
use crate::plan::engine::{self, at, engine_name, step_name};
use crate::plan::{Arranged, Plan, Program, Sequence, Types, flow};
use crate::{AssertSite, Backend, Channel, EntryKind, Generated, Primitive, Ty};

const ENCODER: &str = "$point_wire";

fn ident((name, span): &(String, Span)) -> Ident {
    Ident {
        name: name.clone(),
        span: at(*span),
    }
}

impl Direct<'_> {
    /// The same record that the generator writes, without a generated text.
    pub(crate) fn record(&self, artifacts: &Artifacts) -> Result<Generated, String> {
        let groups: Vec<_> = (self.groups.iter())
            .filter_map(|line| {
                Some(GroupDecl {
                    generator: ident(line.generator.as_ref()?),
                    curve: ident(&line.curve),
                    clauses: None,
                    span: at(line.span),
                })
            })
            .collect();
        let mut asserts = Vec::new();
        for entry in artifacts.all().flat_map(|set| &set.entries) {
            asserts.extend(self.asserts(entry)?);
        }
        Ok(Generated {
            protocol: self.protocol.clone(),
            roles: self.roles.clone(),
            messages: self.messages.clone(),
            draws: self.draws.clone(),
            schedule: self.schedule.clone(),
            global_verify: self.global_verify.clone(),
            asserts,
            imports: String::new(),
            libraries: String::new(),
            source: String::new(),
            source_map: Vec::new(),
            bytes_capacity: self.bytes_capacity,
            backend: self.backend,
            curve: declared_curve(self.backend, &groups).map_err(|d| d.message)?,
            threat: self.recorded.threat.clone(),
            goals: self.recorded.goals.clone(),
            primitives: (self.primitives.iter())
                .filter_map(|line| {
                    Some(Primitive {
                        name: line.name.0.clone(),
                        kind: line.kind.keyword(),
                        scheme: line.scheme.0.clone(),
                        module: line.module()?,
                    })
                })
                .collect(),
            psks: self.psks.clone(),
        })
    }
}

/// The functions whose assertions a statement of `entry` evaluates, in that order.
fn rejecting<'a>(stmt: &'a ir::Stmt, entry: &'a str, found: &mut Vec<&'a str>) {
    match stmt {
        ir::Stmt::Let { value, .. }
        | ir::Stmt::Assign { value, .. }
        | ir::Stmt::Call(value)
        | ir::Stmt::Return {
            value: Some(value), ..
        } => checking(value, found),
        ir::Stmt::Assert { cond, .. } => {
            checking(cond, found);
            found.push(entry);
        }
        ir::Stmt::Block(block) | ir::Stmt::For { body: block, .. } => {
            for stmt in &block.stmts {
                rejecting(stmt, entry, found);
            }
        }
        ir::Stmt::If {
            cond, then, els, ..
        } => {
            checking(cond, found);
            for stmt in then.stmts.iter().chain(els.as_deref()) {
                rejecting(stmt, entry, found);
            }
        }
        ir::Stmt::Return { value: None, .. } => {}
    }
}

fn checking<'a>(e: &'a ir::Expr, found: &mut Vec<&'a str>) {
    for operand in expr_children(e) {
        checking(operand, found);
    }
    if let ir::Expr::Call { name, .. } = e
        && (encodes_operand(name) || failing_operation(name).is_some() || is_increment(name))
    {
        found.push(name);
    }
}

impl Direct<'_> {
    fn asserts(&self, entry: &Manifest) -> Result<Vec<AssertSite>, String> {
        let symbol = &entry.symbol;
        let function = self.program.function(symbol).ok_or("an entry is missing")?;
        let mut rejecting_functions = Vec::new();
        for stmt in &function.body.stmts {
            rejecting(stmt, symbol, &mut rejecting_functions);
        }
        let mut used = HashMap::new();
        let sites = rejecting_functions.into_iter().map(|function| {
            let nth = used.entry(function).or_insert(0);
            let mut tags = (entry.rejection_tags.iter()).filter(|tag| tag.function == function);
            let tag = tags.nth(*nth).ok_or("an assertion has no tag")?;
            // Every call of another function rejects with the one tag of its assertion.
            *nth += usize::from(function == symbol);
            let site = self.site(symbol, tag.span);
            Ok(AssertSite {
                entry: symbol.clone(),
                function: function.to_string(),
                tag: tag.tag,
                line: 0,
                span: at(site.span),
                kind: site.kind,
                secret: self.secret_checks.contains(&tag.span),
            })
        });
        let sites = sites.collect::<Result<Vec<_>, String>>()?;
        let of_the_entry = |function: &str| function == symbol;
        let tags = (entry.rejection_tags.iter()).filter(|tag| of_the_entry(&tag.function));
        let own = sites.iter().filter(|site| of_the_entry(&site.function));
        if own.count() == tags.count() {
            Ok(sites)
        } else {
            Err("a tag has no assertion".into())
        }
    }
}

impl Program {
    /// The lowered roles and their record under the names of `Plan::engine_input`, on which an
    /// attack that the engine finds can be replayed. They may leak, unlike those of
    /// [`Self::direct`], so they are not for deployment.
    pub fn for_replay(&self, profile: &Profile) -> Result<(Generated, Artifacts), String> {
        self.replayed(|plan, direct| self.lower_for_replay(plan, direct, profile))
    }

    /// The program that [`Self::for_replay`] lowers.
    pub fn replay_code(&self) -> Result<ir::Program, String> {
        self.replayed(|_, direct| Ok(direct.program().clone()))
    }

    fn replayed<T>(
        &self,
        read: impl FnOnce(&Plan, &Direct) -> Result<T, String>,
    ) -> Result<T, String> {
        let expanded = self.expanded().map_err(|error| error.message)?;
        let plan = expanded.as_ref().or(self.plan.as_ref());
        let plan = plan.ok_or("the program has no protocol")?;
        let direct = Direct::new(plan, &self.checked, &self.sources)
            .map_err(|errors| errors[0].message.clone())?;
        read(plan, &direct)
    }

    fn lower_for_replay(
        &self,
        plan: &Plan,
        direct: &Direct,
        profile: &Profile,
    ) -> Result<(Generated, Artifacts), String> {
        let failed = |errors: Vec<LowerError>| errors[0].kind.to_string();
        let mut artifacts = direct.lower(profile).map_err(failed)?;
        let holds_point =
            (direct.roles.iter().flat_map(|role| &role.state)).any(|v| v.ty == Ty::Point);
        if let Some(curve) = Curve::of(&direct.groups).filter(|_| holds_point) {
            let program = (self.checked())
                .with_items(Vec::new(), vec![encoder(curve, direct.backend)])
                .map_err(|errors| errors[0].message.clone())?;
            let profile = Profile::default_profile();
            let encoder = Lowerer::new(&program)
                .entries(&[(ENCODER, EntryShape::new())], &profile)
                .map_err(failed)?;
            artifacts = artifacts.with_point_wire(encoder, profile);
        }
        let mut record = direct.record(&artifacts)?;
        for draw in &mut record.draws {
            if is_misplaced_draw(&draw.var) {
                let binding = binding_around(&plan.sequence, draw.span.start);
                draw.var = binding.ok_or("a draw is part of no binding")?.to_string();
            }
        }
        rename(&mut record);
        Ok((record, artifacts))
    }

    /// The plan in which the roles also hold each binding that only `Plan::engine_input` has, such
    /// as the parts of an inlined call, or none if there are none.
    fn expanded(&self) -> Result<Option<Plan>, Diagnostic> {
        let plan = (self.plan.as_ref()).filter(|plan| plan.unrepresented.is_empty());
        let Some((plan, protocol)) = plan.zip(self.checked.protocol.as_ref()) else {
            return Ok(None);
        };
        let program = &self.checked.program;
        let (algebra, declared) = (Algebra::new(&self.checked), Unreleased::new(program));
        let assignments = &plan.flow.assignments;
        let expanded = engine::expanded(protocol, program, &algebra, &declared, assignments)?;
        let Some(expanded) = expanded else {
            return Ok(None);
        };
        let types = Types::new(Some(protocol), program);
        let Arranged {
            sequence,
            global,
            reprs,
            origins,
        } = Plan::arrange(&expanded, types)?;
        let flow = flow::track(
            program,
            types.curve,
            &algebra,
            &declared,
            &sequence,
            global.as_ref(),
            &origins,
        )?;
        Ok(Some(Plan {
            types: reprs.iter().map(Repr::storage).collect(),
            sequence,
            global,
            reprs,
            flow,
            engine_input: plan.engine_input.clone(),
            unrepresented: Vec::new(),
            leaks: Vec::new(),
            warnings: Vec::new(),
        }))
    }
}

/// The first binding whose computation contains `offset`. The parts of a call come before it.
fn binding_around(sequence: &Sequence<ir::Stmt>, offset: usize) -> Option<&str> {
    (sequence.computations.iter()).find_map(|stmt| match stmt {
        ir::Stmt::Let { name, span, .. } if (span.start..span.end).contains(&offset) => {
            Some(name.as_str())
        }
        _ => None,
    })
}

/// Encodes a point that a role holds in its state.
fn encoder(curve: Curve, backend: &Backend) -> FuncDef {
    let at = At(Span::new(0, 0));
    let point = at.call(curve.item("load"), at.path(&["state"]));
    let value = Some(at.call(curve.item("encode"), point));
    FuncDef {
        public: false,
        name: ENCODER.into(),
        owner: None,
        generics: Generics::default(),
        params: vec![at.param("state", bytes(backend.state_len(Ty::Point)))],
        ret: bytes(backend.wire_len(Ty::Point)),
        contract: Contract::default(),
        body: Block {
            stmts: vec![Stmt::Return { value, span: at.0 }],
            span: at.0,
        },
        span: at.0,
    }
}

fn rename(record: &mut Generated) {
    let roles: Vec<_> = record.roles.iter().map(|role| role.name.clone()).collect();
    let step = |name: &mut String| *name = step_name(name, &roles);
    let value = |name: &mut String| *name = engine_name(name);
    for role in &mut record.roles {
        value(&mut role.name);
        role.state.iter_mut().for_each(|v| value(&mut v.name));
        for entry in &mut role.entries {
            if let EntryKind::Step { step: name, .. } = &mut entry.kind {
                step(name);
            }
        }
    }
    for message in &mut record.messages {
        value(&mut message.from);
        value(&mut message.to);
        value(&mut message.var);
        if let Channel::Wire { step: name, .. } = &mut message.channel {
            step(name);
        }
    }
    for draw in &mut record.draws {
        value(&mut draw.role);
        value(&mut draw.var);
        draw.step.iter_mut().for_each(step);
    }
    for generator in &mut record.curve.generators {
        value(&mut generator.name);
    }
}
