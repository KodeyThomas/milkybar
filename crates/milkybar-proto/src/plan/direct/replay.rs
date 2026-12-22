use milkybar_core::ast::{GroupDecl, Ident};
use milkybar_lang::ast::{Block, Contract, FuncDef, Generics, Stmt};
use milkybar_lang::preview::{Action, Curve, Declaration, Local, SetupItem, is_misplaced_draw};
use milkybar_lang::{Span, ir};
use milkybar_lower::{EntryShape, LowerError, Lowerer};
use milkybar_vm::Profile;

use super::{At, Direct, bytes};
use crate::artifact::Artifacts;
use crate::generate::declared_curve;
use crate::plan::Program;
use crate::plan::engine::{at, engine_name, step_name};
use crate::{AssertSite, Backend, Channel, EntryKind, Generated, Ty};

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
        let asserts = (artifacts.all().flat_map(|set| &set.entries))
            .flat_map(|entry| {
                let own = entry.rejection_tags.iter();
                own.filter(|tag| tag.function == entry.symbol).map(|tag| {
                    let site = self.site(&entry.symbol, tag.span);
                    AssertSite {
                        entry: entry.symbol.clone(),
                        line: 0,
                        span: at(site.span),
                        kind: site.kind,
                        secret: self.secret_checks.contains(&tag.span),
                    }
                })
            })
            .collect();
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
            primitives: Vec::new(),
            psks: Vec::new(),
        })
    }
}

impl Program {
    /// The lowered roles and their record under the names of `Plan::engine_input`, on which an
    /// attack that the engine finds can be replayed. They may leak, unlike those of
    /// [`Self::direct`], so they are not for deployment.
    pub fn for_replay(&self, profile: &Profile) -> Result<(Generated, Artifacts), String> {
        let direct = (self.role_code()).map_err(|errors| errors[0].message.clone())?;
        let direct = direct.ok_or("the program has no protocol")?;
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
                let binding = self.binding_around(draw.span.start);
                draw.var = binding.ok_or("a draw is part of no binding")?.to_string();
            }
        }
        rename(&mut record);
        Ok((record, artifacts))
    }

    fn binding_around(&self, offset: usize) -> Option<&str> {
        let protocol = self.checked().protocol.as_ref()?;
        let setup = (protocol.setup.iter().flatten()).filter_map(|(_, item)| match item {
            SetupItem::Declare(declaration) => Some(declaration),
            SetupItem::Import { .. } => None,
        });
        let actions = protocol.steps.iter().flat_map(|step| &step.actions);
        let steps = actions
            .filter_map(|action| match action {
                Action::Block(block) => Some(&block.body),
                Action::Send(_) => None,
            })
            .flatten()
            .filter_map(|local| match local {
                Local::Declare(declaration) => Some(declaration),
                Local::Compute(_) => None,
            });
        setup
            .chain(steps)
            .find_map(|declaration| match declaration {
                Declaration::Value {
                    stmt: ir::Stmt::Let { name, span, .. },
                    ..
                } if (span.start..span.end).contains(&offset) => Some(name.as_str()),
                _ => None,
            })
    }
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
