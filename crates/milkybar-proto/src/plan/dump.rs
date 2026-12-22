use std::fmt::{self, Write};

use milkybar_lang::ir::{self, Block, ByteOrder, Stmt, StructDef, Variant};
use milkybar_lang::module::relative;
use milkybar_lang::preview::{BindingKind, Caller, Declaration, Protocol, SetupItem, Trigger};
use milkybar_lang::{
    Label, Span, Type, events, pretty_const, pretty_expr, pretty_labelled_type, pretty_place,
    pretty_type,
};

use super::{Action, Drawn, Lifetime, Plan, Program};
use crate::Origin;

impl fmt::Display for Program {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let program = &self.checked.program;
        for field in &program.fields {
            let order = match field.encoding {
                ByteOrder::Big => "big",
                ByteOrder::Little => "little",
            };
            let modulus = field.modulus().to_hex();
            writeln!(f, "field {} = {modulus}, {order}-endian", field.name)?;
        }
        for def in &program.structs {
            let (item, inside) = if def.is_enum() {
                ("enum", variants(program, def))
            } else {
                ("struct", named(program, &def.fields, &def.labels))
            };
            writeln!(f, "{item} {} {{ {inside} }}", def.name)?;
        }
        for constant in &program.consts {
            writeln!(
                f,
                "{} at {}",
                pretty_const(program, constant),
                self.locate(constant.span)
            )?;
        }
        for (id, function) in self.checked.functions.iter().enumerate() {
            let public = if function.public { "pub " } else { "" };
            let at = self.locate(function.span);
            if function.generic {
                writeln!(f, "function {id} {public}{}<..> at {at}", function.ir_name)?;
            }
            let declared = |typed: &&ir::FuncDef| typed.declared_name() == function.ir_name;
            for typed in program.funcs.iter().filter(declared) {
                writeln!(
                    f,
                    "function {id} {public}{}({}) -> {} at {at}",
                    typed.name,
                    named(program, &typed.params, &typed.labels.params),
                    pretty_labelled_type(program, &typed.ret, typed.labels.ret),
                )?;
                let ir::Contract { requires, ensures } = &typed.contract;
                for (word, clauses) in [("requires", requires), ("ensures", ensures)] {
                    for clause in clauses {
                        let cond = pretty_expr(program, &clause.cond);
                        writeln!(f, "  {word} {cond} at {}", self.locate(clause.span))?;
                    }
                }
                self.block(f, &typed.body, 1)?;
            }
            for call in self.checked.calls.iter().filter(|c| c.target.0 == id) {
                let (kind, name) = match &call.caller {
                    Caller::Function(name) => ("function", name),
                    Caller::Test(name) => ("test", name),
                    Caller::Property(name) => ("property", name),
                    Caller::Protocol(name) => ("protocol", name),
                };
                writeln!(
                    f,
                    "  called by {kind} {name:?} at {}",
                    self.locate(call.span)
                )?;
            }
            if let Some(site) = function.rejects {
                writeln!(f, "  may reject at {}", self.locate(site))?;
            }
        }
        for test in &self.checked.program.tests {
            writeln!(f, "test {:?} at {}", test.name, self.locate(test.span))?;
            self.block(f, &test.body, 1)?;
        }
        for property in &self.checked.properties {
            let at = self.locate(property.span);
            writeln!(
                f,
                "property {}({}) at {at}",
                property.name,
                named(program, &property.params, &property.labels.params)
            )?;
            self.block(f, &property.body, 1)?;
        }
        match (&self.checked.protocol, &self.plan) {
            (Some(protocol), Some(plan)) => self.protocol(f, protocol, plan),
            (Some(protocol), None) => self.event_protocol(f, protocol),
            (None, _) => Ok(()),
        }
    }
}

fn named(program: &ir::Program, typed: &[(String, Type)], labels: &[Option<Label>]) -> String {
    let labels = labels.iter().copied().chain(std::iter::repeat(None));
    let typed: Vec<_> = (typed.iter().zip(labels))
        .map(|((name, ty), label)| {
            let ty = pretty_labelled_type(program, ty, label);
            format!("{name}: {ty}")
        })
        .collect();
    typed.join(", ")
}

fn variants(program: &ir::Program, def: &StructDef) -> String {
    let payload = |variant: &Variant| {
        let types: Vec<_> = (variant.fields.clone())
            .map(|field| {
                let label = def.labels.get(field).copied().flatten();
                pretty_labelled_type(program, &def.fields[field].1, label)
            })
            .collect();
        types.join(", ")
    };
    let variants: Vec<_> = (def.variants.iter())
        .map(|variant| {
            if variant.fields.is_empty() {
                variant.name.clone()
            } else {
                format!("{}({})", variant.name, payload(variant))
            }
        })
        .collect();
    variants.join(", ")
}

impl Program {
    fn locate(&self, span: Span) -> String {
        let (start, path, text) = self.sources.file(span.start);
        let root = self.sources.paths().next().unwrap_or_default();
        let (line, column) = Span::new(span.start - start, span.end - start).line_col(text);
        format!("{}:{line}:{column}", relative(root, path))
    }

    fn block(&self, f: &mut fmt::Formatter<'_>, block: &Block, depth: usize) -> fmt::Result {
        (block.stmts.iter()).try_for_each(|s| self.statement(f, s, depth))
    }

    fn statement(&self, f: &mut fmt::Formatter<'_>, stmt: &Stmt, depth: usize) -> fmt::Result {
        let program = &self.checked.program;
        let expr = |e| pretty_expr(program, e);
        let text = match stmt {
            Stmt::Let {
                name,
                mutable,
                ty,
                label,
                value,
                ..
            } => format!(
                "let {}{name}: {} = {}",
                if *mutable { "mut " } else { "" },
                pretty_labelled_type(program, ty, *label),
                expr(value)
            ),
            Stmt::Assign { place, value, .. } => {
                format!("{} = {}", pretty_place(program, place), expr(value))
            }
            Stmt::Call(call) => match events::sent(stmt).zip(self.checked.protocol.as_ref()) {
                Some((sent, protocol)) => {
                    let to = sent.members.map(expr).of(&protocol.roles[sent.role].name);
                    format!("send {} to {to}", expr(sent.value))
                }
                None => expr(call),
            },
            Stmt::Block(_) => "block".into(),
            Stmt::If { cond, .. } => format!("if {}", expr(cond)),
            Stmt::For {
                var,
                ty,
                start,
                end,
                ..
            } => format!(
                "for {var}: {} in {}..{}",
                pretty_type(program, ty),
                expr(start),
                expr(end)
            ),
            Stmt::Assert { cond, .. } => format!("assert {}", expr(cond)),
            Stmt::Return { value: None, .. } => "return".into(),
            Stmt::Return {
                value: Some(value), ..
            } => format!("return {}", expr(value)),
        };
        let pad = "  ".repeat(depth);
        writeln!(f, "{pad}{text} at {}", self.locate(stmt.span()))?;
        match stmt {
            Stmt::Block(body) | Stmt::For { body, .. } => self.block(f, body, depth + 1),
            Stmt::If { then, els, .. } => {
                self.block(f, then, depth + 1)?;
                let Some(els) = els else {
                    return Ok(());
                };
                writeln!(f, "{pad}else")?;
                match &**els {
                    Stmt::Block(body) => self.block(f, body, depth + 1),
                    els => self.statement(f, els, depth + 1),
                }
            }
            Stmt::Let { .. }
            | Stmt::Assign { .. }
            | Stmt::Call(_)
            | Stmt::Assert { .. }
            | Stmt::Return { .. } => Ok(()),
        }
    }

    fn header(&self, f: &mut fmt::Formatter<'_>, protocol: &Protocol) -> fmt::Result {
        let at = self.locate(protocol.span);
        writeln!(f, "protocol {} at {at}", protocol.name)?;
        for line in &protocol.groups {
            let name = line
                .generator
                .as_ref()
                .map(|(name, _)| format!("{name} = "));
            let (name, curve) = (name.unwrap_or_default(), &line.curve.0);
            writeln!(f, "group {name}{curve} at {}", self.locate(line.span))?;
        }
        for (id, role) in protocol.roles.iter().enumerate() {
            write!(f, "role {id} {}", role.name)?;
            if let Some(size) = role.size {
                write!(f, "[{size}]")?;
            }
            if let Some(index) = &role.index {
                write!(f, ", index {index}")?;
            }
            writeln!(f, " at {}", self.locate(role.span))?;
        }
        Ok(())
    }

    fn event_protocol(&self, f: &mut fmt::Formatter<'_>, protocol: &Protocol) -> fmt::Result {
        self.header(f, protocol)?;
        let program = &self.checked.program;
        let name = |id: usize| &protocol.roles[id].name;
        for (role, item) in protocol.setup.iter().flatten() {
            if let SetupItem::Copy {
                owner,
                members,
                value: (value, _),
                name: bound,
                ty,
                extent,
                ..
            } = item
            {
                writeln!(
                    f,
                    "binding {}.{bound}: {} from {}.{value}, setup, knows, at {}",
                    name(*role),
                    pretty_type(program, ty),
                    members.of(name(owner.id)),
                    self.locate(*extent)
                )?;
            }
            let SetupItem::Declare(declaration) = item else {
                continue;
            };
            let (kind, persistent, bound, ty, span, value) = match declaration {
                Declaration::Value {
                    kind,
                    persistent,
                    stmt:
                        Stmt::Let {
                            name,
                            ty,
                            value,
                            span,
                            ..
                        },
                    ..
                } => (
                    kind,
                    persistent,
                    name,
                    ty,
                    span,
                    pretty_expr(program, value),
                ),
                Declaration::Draw {
                    kind,
                    persistent,
                    name,
                    ty,
                    span,
                    ..
                } => (kind, persistent, name, ty, span, "random".into()),
                Declaration::Value { .. } => continue,
            };
            let lifetime = if *persistent { "persistent" } else { "setup" };
            let label = match kind {
                BindingKind::Let => "",
                BindingKind::Secret => ", secret",
                BindingKind::Nonce => ", nonce",
                BindingKind::Public => ", public",
            };
            let (ty, at) = (pretty_type(program, ty), self.locate(*span));
            writeln!(
                f,
                "binding {}.{bound}: {ty} = {value}, {lifetime}{label}, at {at}",
                name(*role)
            )?;
        }
        for handler in &protocol.handlers {
            write!(f, "handler {} on ", name(handler.role))?;
            match &handler.trigger {
                Trigger::Timeout => write!(f, "timeout")?,
                Trigger::Receive {
                    name: payload,
                    ty,
                    from,
                    members,
                    sender,
                    ..
                } => {
                    let ty = pretty_type(program, ty);
                    let from = members.of(name(from.id));
                    write!(f, "receive {payload}: {ty} from {from}")?;
                    if let Some((sender, _)) = sender {
                        write!(f, " as {sender}")?;
                    }
                }
            }
            writeln!(f, " at {}", self.locate(handler.span))?;
            handler
                .body
                .iter()
                .try_for_each(|stmt| self.statement(f, stmt, 1))?;
        }
        for verify in &protocol.verifies {
            let role = verify.role.map_or("every role", |role| name(role.id));
            writeln!(f, "verify {role} at {}", self.locate(verify.extent))?;
            verify
                .asserts
                .iter()
                .try_for_each(|stmt| self.statement(f, stmt, 1))?;
        }
        Ok(())
    }

    fn protocol(
        &self,
        f: &mut fmt::Formatter<'_>,
        protocol: &Protocol,
        plan: &Plan,
    ) -> fmt::Result {
        let s = &plan.sequence;
        self.header(f, protocol)?;
        for (id, (binding, repr)) in s.bindings.iter().zip(&plan.reprs).enumerate() {
            let lifetime = match binding.lifetime {
                Lifetime::Setup => "setup",
                Lifetime::Session => "session",
                Lifetime::Persistent => "persistent",
            };
            let label = match plan.flow.labels[id].origin {
                Origin::Let | Origin::Received => "",
                Origin::Secret => ", secret",
                Origin::Nonce => ", nonce",
                Origin::Public => ", public",
                Origin::Knows => ", knows",
                Origin::Psk => ", psk",
            };
            writeln!(
                f,
                "binding {id} {}.{}: {}, {lifetime}{label}, at {}",
                s.roles[binding.role],
                binding.name,
                repr.name(),
                self.locate(binding.span)
            )?;
        }
        for (id, drawn) in s.draws.iter().enumerate() {
            let len = plan.drawn_repr(drawn).draw_len().unwrap_or_default();
            let bytes = format!("{len} byte{}", plural(len));
            match drawn {
                Drawn::Binding(binding) => writeln!(f, "draw {id} -> binding {binding}: {bytes}")?,
                Drawn::Local { name, repr, span } => {
                    let (ty, at) = (repr.name(), self.locate(*span));
                    writeln!(f, "draw {id} -> local {name}: {ty}, {bytes}, at {at}")?;
                }
            }
        }
        for (id, message) in s.messages.iter().enumerate() {
            let route = match &message.step {
                Some(step) => format!("step {step}"),
                None => "knows".into(),
            };
            let encoding = plan.reprs[message.source].encoding();
            let (low, high) = encoding.wire_len().into_inner();
            let fewest = if low == high {
                String::new()
            } else {
                format!("{low} to ")
            };
            writeln!(
                f,
                "message {id} binding {} -> binding {}: {encoding}, {fewest}{high} byte{}, {route}, at {}",
                message.source,
                message.target,
                plural(high),
                self.locate(message.span)
            )?;
        }
        for (id, t) in s.transitions.iter().enumerate() {
            write!(f, "transition {id} {}", s.symbol(t))?;
            if let Some(after) = t.after {
                write!(f, " after {after}")?;
            }
            writeln!(f, " at {}", self.locate(t.span))?;
            ids(f, "receives", &t.receives)?;
            ids(f, "draws", &t.draws)?;
            if let Some(most) = t.on_demand {
                writeln!(f, "  on demand, at most {most} bytes")?;
            }
            ids(f, "reads", &t.reads)?;
            ids(f, "writes", &t.writes)?;
            for action in &t.body {
                match *action {
                    Action::Draw(id) => writeln!(f, "  draw {id}")?,
                    Action::Compute(id) => self.statement(f, &s.computations[id], 1)?,
                    Action::Send(id) => writeln!(f, "  send {id}")?,
                }
            }
        }
        if let Some(global) = &plan.global {
            writeln!(f, "verify every role")?;
            ids(f, "reads", &global.reads)?;
            for stmt in &global.asserts {
                self.statement(f, stmt, 1)?;
            }
        }
        Ok(())
    }
}

fn plural(len: usize) -> &'static str {
    if len == 1 { "" } else { "s" }
}

fn ids(f: &mut fmt::Formatter<'_>, what: &str, ids: &[usize]) -> fmt::Result {
    if ids.is_empty() {
        return Ok(());
    }
    write!(f, "  {what}")?;
    for id in ids {
        write!(f, " {id}")?;
    }
    f.write_char('\n')
}
