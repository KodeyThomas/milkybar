pub(crate) mod curve;
mod event;
pub(crate) mod recorded;
mod replay;
mod repr;
mod size;
mod stmt;

use std::collections::HashSet;
use std::fmt;

use milkybar_lang::ast::{
    Arm, BinOp, Block, Contract, Expr, FuncDef, Generics, Param, Place, Stmt, StructDef, Type, UnOp,
};
use milkybar_lang::integer::Integer;
use milkybar_lang::ir::{Builtin, FieldFn};
use milkybar_lang::preview::{
    Checked, Curve, DECODED, GroupLine, Operation, PrimitiveLine, Suite, encodes_operand, expand,
    failing_operation, group, text_operand,
};
use milkybar_lang::value::Value;
use milkybar_lang::wide::WideInt;
use milkybar_lang::{
    Bits, Diagnostic, HASH, HASH_SCALAR, IntType, InterpOptions, Label, Severity, SourceMap, Span,
    U256, call_function, codes, contract, ir, secrecy,
};
use milkybar_lower::{EntryShape, LowerError, LoweredSet, Lowerer, ceil_words};
use milkybar_vm::Profile;
use milkybar_vm::verifier::ISA_VERSION;

use super::{Action, Drawn, Global, Lifetime, Plan, Transition, Types, engine, invalid};
use crate::artifact::Artifacts;
use crate::drive::{Draws, Network, Schedule, Session, SessionNetwork, Stop, interpret};
use crate::encoding::{Defect, Encoding};
use crate::{
    AssertKind, Backend, Call, Channel, DRAW_LEN, Draw, Entry, EntryKind, GlobalVerify, Message,
    NOGROUP, Origin, Psk, Role, Slot, Ty, Var, slots_len,
};

pub use event::Events;
use recorded::Recorded;
pub use repr::Repr;
use repr::{Offset, Source, Target};
pub use size::Oversized;
use stmt::Lowering;

pub(crate) const CHECKED: &str = "the outcome of a protocol check is public";
const PRODUCT: &str = "the product of a generator with a scalar is public";
const INVERSE: &str = "`inv` shows only whether its operand is zero";
const OPERATION: &str = "this operation of a declared primitive releases its result";
const VERIFIED: &str = "the time to check a signature depends on what was signed";
const PARAMS: [&str; 3] = ["state", "msgs", "rand"];
const ROLE_STATE: &str = "state_";
const GIVEN: &str = "given";
const GIVEN_LEN: usize = 8;
const SUPPLIED: &str = "supplied";
const TAKEN: &str = "taken";

const UNLIMITED: InterpOptions = InterpOptions {
    fuel: u64::MAX,
    mem_bytes: u64::MAX,
    call_depth: 256,
    isa: ISA_VERSION,
};

/// The name of a value in the state structure of a role.
pub(crate) fn field(name: &str) -> String {
    match name.strip_prefix('$') {
        Some(rest) => format!("h_{rest}"),
        None => format!("v_{name}"),
    }
}

#[derive(Debug)]
pub struct Direct<'p> {
    pub protocol: String,
    pub roles: Vec<Role>,
    pub messages: Vec<Message>,
    pub schedule: Vec<Call>,
    pub global_verify: Option<GlobalVerify>,
    pub draws: Vec<Draw>,
    pub(crate) groups: Vec<GroupLine>,
    pub(crate) primitives: Vec<PrimitiveLine>,
    pub(crate) psks: Vec<Psk>,
    pub(crate) backend: &'static Backend,
    pub(crate) state: Vec<Vec<Repr>>,
    bound: Vec<Vec<Span>>,
    pub(crate) wire: Vec<Repr>,
    variants: Vec<Option<Encoding>>,
    pub(crate) drawn: Vec<Repr>,
    pub(crate) secret_checks: Vec<Span>,
    pub(crate) recorded: Recorded,
    pub(crate) bytes_capacity: u64,
    encoded_points: Vec<Span>,
    decryptions: Vec<Span>,
    program: ir::Program,
    receives: Vec<Span>,
    draw_spans: Vec<Span>,
    nested: Vec<bool>,
    sources: &'p SourceMap,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Site {
    pub span: Span,
    pub kind: AssertKind,
}

/// Why a receiver rejects a delivery before it computes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Malformed {
    pub from: String,
    pub to: String,
    pub binding: String,
    /// The type of the message.
    pub ty: String,
    /// The first malformed component, from the binding on, as in `receipt.paid`.
    pub component: String,
    pub defect: Defect,
}

impl fmt::Display for Malformed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self {
            from,
            to,
            binding,
            ty,
            component,
            defect,
        } = self;
        write!(
            f,
            "`{to}` rejects `{binding}: {ty}` from `{from}`: `{component}` is malformed: {defect}"
        )
    }
}

impl<'p> Direct<'p> {
    pub(super) fn new(
        plan: &Plan,
        checked: &Checked,
        sources: &'p SourceMap,
    ) -> Result<Self, Vec<Diagnostic>> {
        let protocol = checked.protocol.as_ref();
        let groups = protocol.map_or_else(Vec::new, |p| p.groups.clone());
        let primitives = protocol.map_or_else(Vec::new, |p| p.primitives.clone());
        let psks = (protocol.iter().flat_map(|p| &p.psks))
            .map(|psk| Psk {
                name: psk.name.0.clone(),
                ty: Ty::BYTES,
                roles: (psk.holders.iter())
                    .map(|holder| plan.sequence.roles[holder.id].clone())
                    .collect(),
            })
            .collect();
        let backend = Backend::of_curve(Curve::of(&groups));
        let layout = Layout::new(plan, backend);
        let types = Types::new(checked.protocol.as_ref(), &checked.program);
        let Executable {
            program,
            bytes_capacity,
        } = layout
            .items(plan, types)
            .map_err(|error| vec![error])?
            .check(checked)?;
        let wire: Vec<_> = (plan.sequence.messages.iter())
            .map(|m| plan.reprs[m.source].clone())
            .collect();
        Ok(Self {
            protocol: checked
                .protocol
                .as_ref()
                .map_or_else(String::new, |p| p.name.clone()),
            roles: layout.roles,
            messages: layout.messages,
            schedule: layout.schedule,
            global_verify: layout.global_verify,
            draws: layout.draws,
            groups,
            primitives,
            psks,
            backend,
            state: layout.state,
            bound: layout.bound,
            drawn: (plan.sequence.draws.iter())
                .map(|drawn| plan.drawn_repr(drawn).underlying().clone())
                .collect(),
            secret_checks: plan.flow.secret_checks.clone(),
            recorded: Recorded::new(plan, checked),
            bytes_capacity,
            encoded_points: (program.funcs.iter())
                .filter(|f| encodes_operand(&f.name))
                .map(|f| f.span)
                .collect(),
            decryptions: (program.funcs.iter())
                .filter(|f| failing_operation(&f.name).is_some())
                .map(|f| f.span)
                .collect(),
            variants: (wire.iter().map(Repr::encoding))
                .map(|encoding| encoding.varies().then_some(encoding))
                .collect(),
            wire,
            program,
            receives: plan.sequence.messages.iter().map(|m| m.span).collect(),
            nested: (plan.sequence.draws.iter())
                .map(|drawn| drawn.binding().is_none())
                .collect(),
            draw_spans: (plan.sequence.draws.iter())
                .map(|drawn| match drawn {
                    Drawn::Binding(binding) => plan.sequence.bindings[*binding].span,
                    Drawn::Local { span, .. } => *span,
                })
                .collect(),
            sources,
        })
    }

    /// The same protocol with the contracts of the functions that its entries call evaluated.
    pub fn with_contracts(self) -> Self {
        Self {
            program: contract::enforce(self.program),
            ..self
        }
    }

    pub(super) fn leaks(&self) -> Vec<Diagnostic> {
        leaks(&self.program)
    }

    pub fn program(&self) -> &ir::Program {
        &self.program
    }

    pub fn sources(&self) -> &SourceMap {
        self.sources
    }

    pub fn unrecorded(&self) -> &[Diagnostic] {
        &self.recorded.refused
    }

    pub fn session(&self) -> Schedule<'_> {
        Schedule {
            roles: &self.roles,
            messages: &self.messages,
            calls: &self.schedule,
            global_verify: self.global_verify.as_ref(),
            backend: self.backend,
            variants: &self.variants,
        }
    }

    pub fn lower(&self, profile: &Profile) -> Result<Artifacts, Vec<LowerError>> {
        let lowerer = Lowerer::new(&self.program);
        let lower = |symbols: &mut dyn Iterator<Item = &str>| {
            let entries: Vec<_> = symbols.map(|symbol| (symbol, EntryShape::new())).collect();
            (!entries.is_empty())
                .then(|| lowerer.entries(&entries, profile))
                .transpose()
        };
        let roles: Vec<Option<LoweredSet>> = (self.roles.iter())
            .map(|role| lower(&mut role.entries.iter().map(|e| e.symbol.as_str())))
            .collect::<Result<_, _>>()?;
        let global = lower(&mut self.global_verify.iter().map(|v| v.symbol.as_str()))?;
        Ok(Artifacts::direct(self.sources.clone(), roles, global))
    }

    /// Runs a session of a protocol that draws nothing.
    pub fn run(
        &self,
        exec: impl FnMut(&str, &[&[u8]]) -> Result<Vec<u8>, Stop<Span>>,
        network: &mut Network,
    ) -> Result<Session<Site>, String> {
        let no_source =
            &mut |draw| -> Result<[u8; 0], _> { Err(format!("draw {draw} has no random source")) };
        self.run_with(exec, no_source, network)
    }

    /// Runs a session. `draws` gives each draw all of its slots, `slots_len` of its `Draw::len`
    /// bytes, and the run ends if it gives any other number.
    pub fn run_with<B: AsRef<[u8]>>(
        &self,
        exec: impl FnMut(&str, &[&[u8]]) -> Result<Vec<u8>, Stop<Span>>,
        draws: &mut Draws<B>,
        network: &mut Network,
    ) -> Result<Session<Site>, String> {
        let mut deliver = |_, message, sent: &[u8]| network(message, sent);
        let mut ran = self.run_sessions(1, exec, draws, &mut deliver)?;
        Ok(ran.pop().unwrap_or_default())
    }

    /// Runs several sessions after one setup, as `run_with` runs one.
    pub fn run_sessions<B: AsRef<[u8]>>(
        &self,
        sessions: usize,
        mut exec: impl FnMut(&str, &[&[u8]]) -> Result<Vec<u8>, Stop<Span>>,
        draws: &mut Draws<B>,
        network: &mut SessionNetwork,
    ) -> Result<Vec<Session<Site>>, String> {
        let mut call = |symbol: &str, args: &[&[u8]]| {
            exec(symbol, args).map_err(|stop| stop.map(|span| self.site(symbol, span)))
        };
        let malformed = |message| {
            Stop::Reject(Site {
                span: self.receives[message],
                kind: AssertKind::Decode(message),
            })
        };
        let mut slots = |draw: usize| {
            let slots = draws(draw)?;
            let (found, len) = (slots.as_ref().len(), slots_len(self.draws[draw].len));
            if found == len {
                Ok(slots)
            } else {
                Err(format!("draw {draw} takes {len} bytes, not {found}"))
            }
        };
        let wanted = |site: &Site| match site.kind {
            AssertKind::Draw(draw) => Some(draw),
            _ => None,
        };
        self.session().run_sessions(
            sessions, &mut call, &malformed, &wanted, &mut slots, network,
        )
    }

    /// What makes the receiver of `message` reject these bytes, or none if they are a value of
    /// its type.
    pub fn malformed(&self, message: usize, delivered: &[u8]) -> Option<Malformed> {
        let repr = &self.wire[message];
        let decodes = |ty: &str, bytes: &[u8]| self.decodes(ty, bytes);
        let (path, defect) = repr.encoding().defect(delivered, &decodes)?;
        let Message { from, to, var, .. } = &self.messages[message];
        Some(Malformed {
            from: from.clone(),
            to: to.clone(),
            binding: var.clone(),
            ty: group::without_module(&repr.source_name()),
            component: format!("{var}{path}"),
            defect,
        })
    }

    /// Whether the module of the opaque `ty` reads a value from these bytes and writes them back.
    fn decodes(&self, ty: &str, bytes: &[u8]) -> bool {
        let read = format!("{DECODED}<{ty}>");
        let byte = |&byte: &u8| Value::Int(U256::from_u64(byte.into()));
        let args = vec![Value::Array(bytes.iter().map(byte).collect()), Value::Unit];
        let result = call_function(&self.program, &read, args, &UNLIMITED);
        matches!(result, Ok(Value::Struct(fields)) if fields[0] == Value::Bool(true))
    }

    pub fn message_encoding(&self, message: usize) -> Encoding {
        self.wire[message].encoding()
    }

    /// The name of each binding of a role with its value in `state`, in the bytes that a message
    /// would have, or what the value is if it has none.
    pub fn bindings(
        &self,
        role: usize,
        state: &[u8],
    ) -> Vec<(&str, Result<Vec<u8>, &'static str>)> {
        const UNENCODED: &str = "a value without an encoding";
        let (role, reprs) = (&self.roles[role], &self.state[role]);
        (role.state.iter().zip(reprs))
            .map(|(var, repr)| {
                let raw = &state[var.offset..][..self.backend.state_len(var.ty)];
                let bytes = match repr {
                    Repr::Point(curve) => curve.encode_stored(raw).ok_or("the identity point"),
                    _ if repr.holds_codec() => {
                        let name = conversion_name(role, var);
                        let converted = interpret(&self.program, &UNLIMITED, &name, &[raw]).ok();
                        (converted.and_then(|wire| repr.encoding().pack(&wire))).ok_or(UNENCODED)
                    }
                    _ => repr.encoding().pack(raw).ok_or(UNENCODED),
                };
                (var.name.as_str(), bytes)
            })
            .collect()
    }

    pub fn message_span(&self, message: usize) -> Span {
        self.receives[message]
    }

    pub fn draw_sites(&self) -> impl Iterator<Item = (Span, usize)> {
        self.draw_spans.iter().copied().zip(0..)
    }

    pub fn site(&self, symbol: &str, span: Span) -> Site {
        let at = |spans: &[Span]| spans.iter().position(|&at| at == span);
        let sends = |message| {
            (self.roles.iter().flat_map(|role| &role.entries))
                .filter(|entry| entry.symbol == symbol)
                .any(|entry| entry.outbox.iter().any(|slot| slot.message == message))
        };
        let kind = match (at(&self.receives), at(&self.draw_spans)) {
            (Some(message), _) if sends(message) => AssertKind::Encode(Some(message)),
            (Some(message), _) => AssertKind::Decode(message),
            (None, Some(draw)) => AssertKind::Draw(draw),
            (None, None) if self.encoded_points.contains(&span) => AssertKind::Encode(None),
            (None, None) if self.decryptions.contains(&span) => AssertKind::Decrypt,
            (None, None) => AssertKind::Protocol,
        };
        Site { span, kind }
    }
}

struct Layout {
    roles: Vec<Role>,
    state: Vec<Vec<Repr>>,
    bound: Vec<Vec<Span>>,
    messages: Vec<Message>,
    schedule: Vec<Call>,
    global_verify: Option<GlobalVerify>,
    draws: Vec<Draw>,
}

impl Layout {
    fn new(plan: &Plan, backend: &Backend) -> Self {
        let s = &plan.sequence;
        let mut roles: Vec<Role> = (s.roles.iter())
            .map(|name| Role {
                name: name.clone(),
                state: Vec::new(),
                state_len: 0,
                labels: Vec::new(),
                entries: Vec::new(),
            })
            .collect();
        let mut state = vec![Vec::new(); roles.len()];
        let mut bound = vec![Vec::new(); roles.len()];
        for (binding, repr) in s.bindings.iter().zip(&plan.reprs) {
            state[binding.role].push(repr.clone());
            bound[binding.role].push(binding.span);
        }
        let stored = s.bindings.iter().zip(&plan.types).zip(&plan.flow.labels);
        for ((binding, &ty), &label) in stored {
            let role = &mut roles[binding.role];
            role.state.push(Var {
                name: binding.name.clone(),
                ty,
                offset: role.state_len,
                persistent: binding.lifetime == Lifetime::Persistent,
            });
            role.state_len += backend.state_len(ty);
            role.labels.push(label);
        }
        let wire: Vec<_> = plan.reprs.iter().map(Repr::sent).collect();
        let mut wires = 0..;
        let messages = (s.messages.iter())
            .map(|m| {
                let source = &s.bindings[m.source];
                let channel = match &m.step {
                    Some(step) => Channel::Wire {
                        step: step.clone(),
                        reveal: m.reveal,
                        wire: wires.next().unwrap_or_default(),
                    },
                    None => Channel::Known,
                };
                Message {
                    from: s.roles[source.role].clone(),
                    to: s.roles[s.bindings[m.target].role].clone(),
                    var: source.name.clone(),
                    ty: wire[m.source],
                    channel,
                }
            })
            .collect();
        let slots = |ids: &mut dyn Iterator<Item = usize>| {
            let mut len = 0;
            let slots = ids
                .map(|message| {
                    let offset = len;
                    len += backend.wire_len(wire[s.messages[message].source]);
                    Slot { message, offset }
                })
                .collect();
            (slots, len)
        };
        let mut schedule = Vec::with_capacity(s.transitions.len());
        for t in &s.transitions {
            let (inbox, inbox_len) = slots(&mut t.receives.iter().copied());
            let (outbox, outbox_len) =
                slots(&mut t.body.iter().filter_map(|action| match action {
                    Action::Send(id) => Some(*id),
                    Action::Draw(_) | Action::Compute(_) => None,
                }));
            let role = &mut roles[t.role];
            schedule.push(Call {
                role: t.role,
                entry: role.entries.len(),
            });
            role.entries.push(Entry {
                symbol: s.symbol(t),
                kind: t.kind.clone(),
                takes_state: t.after.is_some() && role.state_len > 0,
                inbox,
                inbox_len,
                outbox,
                outbox_len,
                draws: t.draws.clone(),
                on_demand: t.on_demand,
            });
        }
        let draws = (s.draws.iter().enumerate())
            .filter_map(|(id, drawn)| {
                let entry = s.transitions.iter().find(|t| t.draws.contains(&id))?;
                let step = match &entry.kind {
                    EntryKind::Step { step, .. } => Some(step.clone()),
                    EntryKind::Setup(_) | EntryKind::Verify => None,
                };
                let var = match drawn {
                    Drawn::Binding(binding) => &s.bindings[*binding].name,
                    Drawn::Local { name, .. } => name,
                };
                let repr = plan.drawn_repr(drawn);
                Some(Draw {
                    role: s.roles[entry.role].clone(),
                    var: var.clone(),
                    step,
                    ty: repr.storage(),
                    len: repr.draw_len().unwrap_or(DRAW_LEN),
                    span: engine::at(match drawn {
                        Drawn::Binding(binding) => s.bindings[*binding].span,
                        Drawn::Local { span, .. } => *span,
                    }),
                })
            })
            .collect();
        let global_verify = plan.global.as_ref().map(|global| GlobalVerify {
            symbol: "verify_global".into(),
            roles: global.roles(s),
        });
        Self {
            roles,
            state,
            bound,
            messages,
            schedule,
            global_verify,
            draws,
        }
    }

    fn items(&self, plan: &Plan, types: Types) -> Result<Items, Diagnostic> {
        let mut items = Items::default();
        for (id, (role, reprs)) in self.roles.iter().zip(&self.state).enumerate() {
            let transitions = || plan.sequence.transitions.iter().filter(|t| t.role == id);
            let Some(first) = transitions().next() else {
                continue;
            };
            if !role.state.is_empty() {
                items.structs.push(StructDef {
                    public: false,
                    opaque: false,
                    distinct: false,
                    variants: Vec::new(),
                    name: state_name(role),
                    generics: Generics::default(),
                    fields: (role.state.iter().zip(reprs).zip(&role.labels))
                        .map(|((v, repr), label)| {
                            let ty = if label.secret {
                                Type::Qualified(Label::Secret, Box::new(repr.ty()))
                            } else {
                                repr.ty()
                            };
                            (field(&v.name), ty, first.span)
                        })
                        .collect(),
                    span: first.span,
                });
            }
            let held = role.state.iter().zip(reprs);
            for (var, repr) in held.filter(|(_, repr)| repr.holds_codec()) {
                let name = conversion_name(role, var);
                items.funcs.push(conversion(name, repr, first.span));
            }
            for (transition, entry) in transitions().zip(&role.entries) {
                EntryItem {
                    plan,
                    types,
                    draws: &self.draws,
                    role,
                    reprs,
                    transition,
                    entry,
                }
                .build(&mut items)?;
            }
        }
        if let Some((global, verify)) = plan.global.as_ref().zip(self.global_verify.as_ref()) {
            items
                .funcs
                .push(self.global_entry(plan, types, global, verify)?);
        }
        Ok(items)
    }

    fn global_entry(
        &self,
        plan: &Plan,
        types: Types,
        global: &Global<ir::Stmt>,
        verify: &GlobalVerify,
    ) -> Result<FuncDef, Diagnostic> {
        let bindings = &plan.sequence.bindings;
        let at = At(global
            .asserts
            .first()
            .map_or(Span::new(0, 0), ir::Stmt::span));
        let mut params = Vec::with_capacity(verify.roles.len());
        let mut stmts = Vec::new();
        for &id in &verify.roles {
            let (role, reprs) = (&self.roles[id], &self.state[id]);
            let array = format!("{ROLE_STATE}{}", role.name);
            params.push(at.param(&array, labeled(Label::Secret, role.state_len)));
            let held = held_state(Some(&role.name));
            stmts.push(at.declare(&held, unset(at, role, reprs)));
            let read: Vec<_> = (global.reads.iter().copied())
                .filter(|&binding| bindings[binding].role == id)
                .collect();
            let fields = fields(plan, role, reprs, &read, false);
            load(at, &array, &held, fields, &mut stmts);
        }
        let lowering = Lowering {
            types,
            flow: &plan.flow,
            outbox: None,
        };
        for stmt in &global.asserts {
            stmts.push(lowering.computation(stmt, &[])?);
        }
        Ok(FuncDef {
            public: false,
            name: verify.symbol.clone(),
            owner: None,
            generics: Generics::default(),
            params,
            ret: Type::Unit,
            contract: Contract::default(),
            body: Block { stmts, span: at.0 },
            span: at.0,
        })
    }
}

#[derive(Default)]
struct Items {
    structs: Vec<StructDef>,
    funcs: Vec<FuncDef>,
}

fn leaks(program: &ir::Program) -> Vec<Diagnostic> {
    let mut leaks = secrecy::check(program);
    leaks.retain(|d| d.severity == Severity::Error);
    leaks
}

#[derive(Debug)]
struct Executable {
    program: ir::Program,
    bytes_capacity: u64,
}

impl Items {
    fn check(self, checked: &Checked) -> Result<Executable, Vec<Diagnostic>> {
        let primitives = checked.protocol.iter().flat_map(|p| &p.primitives);
        let unavailable: Vec<_> = primitives.filter_map(PrimitiveLine::unavailable).collect();
        if !unavailable.is_empty() {
            return Err(unavailable);
        }
        let consts = &checked.program.consts;
        let taken = |name: &str, span| {
            Err(vec![Diagnostic::error(
                codes::UNSUPPORTED,
                format!(
                    "no direct lowering: the name `{name}` is needed for an entry but is \
                     already defined; rename the role, the step or that item"
                ),
                span,
            )])
        };
        let params: HashSet<&str> = (self.funcs.iter().flat_map(|f| &f.params))
            .map(|p| p.name.as_str())
            .chain(PARAMS)
            .collect();
        if !self.funcs.is_empty()
            && let Some(c) = consts.iter().find(|c| params.contains(c.name.as_str()))
        {
            return taken(&c.name, c.span);
        }
        let mut names: HashSet<&str> = (checked.program.funcs.iter().map(|f| &f.name))
            .chain(checked.program.structs.iter().map(|s| &s.name))
            .chain(checked.program.fields.iter().map(|f| &f.name))
            .chain(consts.iter().map(|c| &c.name))
            .map(String::as_str)
            .chain(checked.generic_items())
            .collect();
        let items = (self.structs.iter().map(|s| (&s.name, s.span)))
            .chain(self.funcs.iter().map(|f| (&f.name, f.span)));
        for (name, span) in items {
            if !names.insert(name) {
                return taken(name, span);
            }
        }
        let mut program = checked.with_items(self.structs, self.funcs)?;
        let mut longest_input = 0;
        if let Some(protocol) = &checked.protocol {
            let expanded = expand(program, protocol);
            program = expanded.program;
            longest_input = expanded.longest_message;
            if expanded.longest_hashed > 0 {
                let domain = Backend::of_curve(Suite::of(protocol).domain()).domain_len();
                longest_input = longest_input.max(domain + expanded.longest_hashed);
            }
        }
        Ok(Executable {
            program,
            bytes_capacity: ceil_words(longest_input as u64).max(1),
        })
    }
}

fn conversion_name(role: &Role, var: &Var) -> String {
    format!("message::{}::{}", role.name, var.name)
}

/// A function from the bytes of a value in a state to those in a buffer of a message.
fn conversion(name: String, repr: &Repr, span: Span) -> FuncDef {
    const STATE: &str = "state";
    let at = At(span);
    let (stored, sent) = (repr.storage(), repr.sent());
    let len = |ty| NOGROUP.wire_len(ty);
    let mut stmts = vec![
        at.declare("v", repr.zero(at)),
        at.declare("out", at.zeros(len(sent))),
    ];
    let from = Source::State {
        array: STATE,
        reason: None,
    };
    let to = Target::Wire {
        path: &["out"],
        reason: None,
    };
    repr.decode(at, from, &0.into(), at.place(&["v"]), &mut stmts);
    repr.encode(at, at.path(&["v"]), to, &0.into(), &mut stmts);
    stmts.push(Stmt::Return {
        value: Some(at.path(&["out"])),
        span,
    });
    FuncDef {
        public: false,
        name,
        owner: None,
        generics: Generics::default(),
        params: vec![at.param(STATE, bytes(len(stored)))],
        ret: bytes(len(sent)),
        contract: Contract::default(),
        body: Block { stmts, span },
        span,
    }
}

fn state_name(role: &Role) -> String {
    format!("{}_State", role.name)
}

fn held_state(role: Option<&str>) -> String {
    role.map_or_else(|| "st".into(), |role| format!("st_{role}"))
}

fn unset(at: At, role: &Role, reprs: &[Repr]) -> Expr {
    Expr::StructLit {
        name: state_name(role),
        fields: (role.state.iter().zip(reprs))
            .map(|(v, repr)| (field(&v.name), repr.zero(at)))
            .collect(),
        span: at.0,
    }
}

fn fields<'f>(
    plan: &'f Plan,
    role: &'f Role,
    reprs: &'f [Repr],
    touched: &'f [usize],
    all: bool,
) -> impl Iterator<Item = (&'f Var, &'f Repr, &'f crate::Label)> {
    let bindings = &plan.sequence.bindings;
    (role.state.iter().zip(reprs).zip(&role.labels))
        .map(|((v, repr), label)| (v, repr, label))
        .filter(move |(v, ..)| all || touched.iter().any(|&id| bindings[id].name == v.name))
}

fn load<'f>(
    at: At,
    array: &str,
    held: &str,
    fields: impl Iterator<Item = (&'f Var, &'f Repr, &'f crate::Label)>,
    stmts: &mut Vec<Stmt>,
) {
    for (v, repr, label) in fields {
        let reason = label_reason(label.origin);
        let reason = (!label.secret).then_some(reason.as_str());
        let to = at.place(&[held, &field(&v.name)]);
        repr.decode(
            at,
            Source::State { array, reason },
            &v.offset.into(),
            to,
            stmts,
        );
    }
}

fn label_reason(origin: Origin) -> String {
    format!("label:{}", origin.name())
}

fn take(at: At, repr: &Repr, reason: Option<&str>, to: Place, stmts: &mut Vec<Stmt>) {
    let len = slots_len(repr.draw_len().unwrap_or(DRAW_LEN));
    let taken = at.binary(BinOp::Add, at.path(&[TAKEN]), at.int(len, Bits::B64));
    stmts.push(Stmt::Assert {
        cond: at.binary(BinOp::Le, taken.clone(), at.path(&[SUPPLIED])),
        span: at.0,
    });
    repr.decode(at, Source::Draw { reason }, &Offset::at(TAKEN), to, stmts);
    stmts.push(at.set(at.place(&[TAKEN]), taken));
}

struct EntryItem<'a> {
    plan: &'a Plan,
    types: Types<'a>,
    draws: &'a [Draw],
    role: &'a Role,
    reprs: &'a [Repr],
    transition: &'a Transition,
    entry: &'a Entry,
}

impl EntryItem<'_> {
    fn build(&self, items: &mut Items) -> Result<(), Diagnostic> {
        let entry = self.entry;
        let at = At(self.transition.span);
        let len = self.role.state_len;
        let returns = entry.kind != EntryKind::Verify && len > 0;
        let initial = || {
            if entry.takes_state {
                at.path(&["state"])
            } else {
                at.zeros(len)
            }
        };
        let secret = |len| labeled(Label::Secret, len);
        let mut params = Vec::new();
        if entry.takes_state {
            params.push(at.param("state", secret(len)));
        }
        if entry.inbox_len > 0 {
            params.push(at.param("msgs", bytes(entry.inbox_len)));
        }
        if !entry.draws.is_empty() {
            let len = entry.draws.iter().map(|&id| self.slots_len(id));
            let len = entry.on_demand.unwrap_or_else(|| len.sum());
            params.push(at.param("rand", secret(len)));
        }
        if entry.on_demand.is_some() {
            params.push(at.param(GIVEN, bytes(GIVEN_LEN)));
        }
        let mut stmts = self.load(at);
        let out_name = format!("{}_Out", entry.symbol);
        let (ret, state): (_, &[&str]) = if !returns {
            (Type::Unit, &[])
        } else if entry.outbox_len == 0 {
            stmts.push(at.declare("out", initial()));
            (secret(len), &["out"])
        } else {
            let outbox = labeled(Label::Public, entry.outbox_len);
            items.structs.push(StructDef {
                public: false,
                opaque: false,
                distinct: false,
                variants: Vec::new(),
                name: out_name.clone(),
                generics: Generics::default(),
                fields: vec![
                    ("state".into(), secret(len), at.0),
                    ("outbox".into(), outbox, at.0),
                ],
                span: at.0,
            });
            let value = Expr::StructLit {
                name: out_name.clone(),
                fields: vec![
                    ("state".into(), initial()),
                    ("outbox".into(), at.zeros(entry.outbox_len)),
                ],
                span: at.0,
            };
            stmts.push(at.declare("out", value));
            (Type::Named(out_name), &["out", "state"])
        };
        self.receive(&mut stmts);
        if entry.on_demand.is_some() {
            let given = Source::State {
                array: GIVEN,
                reason: None,
            };
            stmts.push(at.declare(TAKEN, at.int(0, Bits::B64)));
            stmts.push(at.declare(SUPPLIED, at.int(0, Bits::B64)));
            let to = at.place(&[SUPPLIED]);
            Repr::Uint(Bits::B64).decode(at, given, &0.into(), to, &mut stmts);
        } else {
            self.draw(&mut stmts);
        }
        self.body(&mut stmts)?;
        if returns {
            let written = &self.transition.writes;
            for (v, repr, _) in self.fields(written, !entry.takes_state) {
                let (value, to) = (at.var(&v.name), Target::State(state));
                repr.encode(at, value, to, &v.offset.into(), &mut stmts);
            }
            stmts.push(Stmt::Return {
                value: Some(at.path(&["out"])),
                span: at.0,
            });
        }
        items.funcs.push(FuncDef {
            public: false,
            name: entry.symbol.clone(),
            owner: None,
            generics: Generics::default(),
            params,
            ret,
            contract: Contract::default(),
            body: Block { stmts, span: at.0 },
            span: at.0,
        });
        Ok(())
    }

    fn fields<'f>(
        &'f self,
        touched: &'f [usize],
        all: bool,
    ) -> impl Iterator<Item = (&'f Var, &'f Repr, &'f crate::Label)> {
        fields(self.plan, self.role, self.reprs, touched, all)
    }

    fn load(&self, at: At) -> Vec<Stmt> {
        if self.role.state.is_empty() {
            return Vec::new();
        }
        let held = held_state(None);
        let mut stmts = vec![at.declare(&held, unset(at, self.role, self.reprs))];
        if self.entry.takes_state {
            let read = self.fields(&self.transition.reads, false);
            load(at, "state", &held, read, &mut stmts);
        }
        stmts
    }

    fn receive(&self, stmts: &mut Vec<Stmt>) {
        let s = &self.plan.sequence;
        for slot in &self.entry.inbox {
            let message = &s.messages[slot.message];
            let at = At(message.span);
            let repr = &self.plan.reprs[message.target];
            if *repr == Repr::Bool {
                let raw = format!("r{}", slot.message);
                stmts.push(at.declare(&raw, at.zeros(1)));
                let i = at.path(&["i"]);
                let from = at.binary(BinOp::Add, at.int(slot.offset, Bits::B64), i.clone());
                let copy = at.set(at.element(&[&raw], i), at.index("msgs", from));
                stmts.push(at.each("i", 1, vec![copy]));
            }
            let to = at.var_place(&s.bindings[message.target].name);
            repr.decode(at, Source::Message, &slot.offset.into(), to, stmts);
        }
    }

    fn slots_len(&self, draw: usize) -> usize {
        slots_len(self.draws[draw].len)
    }

    fn bound_draw(&self, id: usize) -> Option<(At, &Repr, Option<String>, Place)> {
        let binding = self.plan.sequence.draws[id].binding()?;
        let (label, drawn) = (
            &self.plan.flow.labels[binding],
            &self.plan.sequence.bindings[binding],
        );
        let at = At(drawn.span);
        let reason = (!label.secret).then(|| label_reason(label.origin));
        let to = at.var_place(&drawn.name);
        Some((at, &self.plan.reprs[binding], reason, to))
    }

    fn draw(&self, stmts: &mut Vec<Stmt>) {
        let mut start = 0;
        for &id in &self.entry.draws {
            if let Some((at, repr, reason, to)) = self.bound_draw(id) {
                let reason = reason.as_deref();
                repr.decode(at, Source::Draw { reason }, &start.into(), to, stmts);
            }
            start += self.slots_len(id);
        }
    }

    fn body(&self, stmts: &mut Vec<Stmt>) -> Result<(), Diagnostic> {
        let s = &self.plan.sequence;
        let mut outbox = self.entry.outbox.iter();
        for action in &self.transition.body {
            match action {
                Action::Draw(id) => {
                    if self.entry.on_demand.is_some()
                        && let Some((at, repr, reason, to)) = self.bound_draw(*id)
                    {
                        take(at, repr, reason.as_deref(), to, stmts);
                    }
                }
                Action::Compute(id) => {
                    let lowering = Lowering {
                        types: self.types,
                        flow: &self.plan.flow,
                        outbox: None,
                    };
                    stmts.push(lowering.computation(&s.computations[*id], &[])?);
                }
                Action::Send(id) => {
                    let message = &s.messages[*id];
                    let Some(slot) = outbox.next() else {
                        return invalid("a send has no slot", message.span);
                    };
                    let at = At(message.span);
                    let value = at.var(&s.bindings[message.source].name);
                    let repr = &self.plan.reprs[message.source];
                    let offset = Offset::from(slot.offset);
                    let secret = self.plan.flow.labels[message.source].secret
                        || repr.declares_secret(self.types.program);
                    let to = Target::Wire {
                        path: &["out", "outbox"],
                        reason: secret.then_some(if message.reveal {
                            "reveal"
                        } else if message.step.is_none() {
                            "setup shares a `psk`"
                        } else {
                            "protocol send"
                        }),
                    };
                    repr.encode(at, value, to, &offset, stmts);
                }
            }
        }
        Ok(())
    }
}

fn on_state(e: &ir::Expr, lowering: &Lowering, locals: &[&str]) -> Result<Expr, Diagnostic> {
    let program = lowering.types.program;
    let on_state = |e| on_state(e, lowering, locals);
    let released = lowering.flow.released.contains(&e.span());
    Ok(match e {
        ir::Expr::Call {
            name, args, span, ..
        } if released => {
            let product = Expr::Call {
                name: name.to_string(),
                type_args: Vec::new(),
                args: args.iter().map(on_state).collect::<Result<_, _>>()?,
                span: *span,
            };
            At(*span).declassify(product, PRODUCT)
        }
        ir::Expr::Builtin {
            builtin: builtin @ Builtin::Field(id, FieldFn::Inv),
            args,
            span,
            ..
        } if released => {
            let Some((curve, _)) = group::split_item(&program.fields[*id].name) else {
                return invalid("only the inverse of a `Scalar` is released", *span);
            };
            let at = At(*span);
            let operand = at.declassify(on_state(&args[0])?, INVERSE);
            at.call(
                curve.item("conceal"),
                at.call(builtin.name().into(), operand),
            )
        }
        ir::Expr::Int {
            value,
            ty: ir::Type::Field(id),
            span,
        } if group::member(&program.fields[*id].name).is_some() => At(*span).call(
            format!("{}::reduce", program.fields[*id].name),
            literal((*value).into(), Some(IntType::unsigned(Bits::B256)), *span),
        ),
        ir::Expr::Int { value, ty, span } => {
            let int = ty.int();
            let value = int.map_or_else(|| (*value).into(), |int| int.value(*value));
            literal(value, int, *span)
        }
        ir::Expr::Wide { value, span, .. } => literal(value.clone(), None, *span),
        ir::Expr::Builtin {
            builtin: Builtin::Field(id, function),
            args,
            span,
            ..
        } => Expr::Call {
            name: if function.is_associated() {
                format!("{}::{}", program.fields[*id].name, function.name())
            } else {
                function.name().into()
            },
            type_args: Vec::new(),
            args: args.iter().map(on_state).collect::<Result<_, _>>()?,
            span: *span,
        },
        ir::Expr::Builtin {
            builtin: builtin @ (Builtin::Select | Builtin::Int(_) | Builtin::Join),
            args,
            span,
            ..
        } => Expr::Call {
            name: builtin.name().into(),
            type_args: Vec::new(),
            args: args.iter().map(on_state).collect::<Result<_, _>>()?,
            span: *span,
        },
        ir::Expr::Builtin {
            builtin: Builtin::Hash,
            args,
            ty,
            span,
        } => {
            let scalar = match ty {
                ir::Type::Field(id) => group::split_item(&program.fields[*id].name),
                _ => None,
            };
            Expr::Call {
                name: scalar.map_or_else(|| HASH.into(), |(curve, _)| curve.item(HASH_SCALAR)),
                type_args: Vec::new(),
                args: args.iter().map(on_state).collect::<Result<_, _>>()?,
                span: *span,
            }
        }
        ir::Expr::Builtin {
            builtin: Builtin::Primitive(primitive),
            args,
            span,
            ..
        } => {
            let verifies = primitive.operation == Operation::Verify;
            let verified = |e: &ir::Expr| verifies && lowering.flow.verified.contains(&e.span());
            let operand = |e| match e {
                &ir::Expr::Bytes { ref value, span } => Ok(text_operand(value.clone(), span)),
                e if verified(e) => Ok(At(e.span()).declassify(on_state(e)?, VERIFIED)),
                e => on_state(e),
            };
            let result = Expr::Call {
                name: primitive.linked_name(&program.structs),
                type_args: Vec::new(),
                args: args.iter().map(operand).collect::<Result<_, _>>()?,
                span: *span,
            };
            if released {
                At(*span).declassify(result, OPERATION)
            } else {
                result
            }
        }
        ir::Expr::Builtin {
            builtin: Builtin::Slice,
            args,
            span,
            ..
        } => {
            let [target, lo, hi] = &args[..] else {
                return invalid("a slice has two bounds", *span);
            };
            Expr::Slice {
                target: Box::new(on_state(target)?),
                lo: Box::new(on_state(lo)?),
                hi: Box::new(on_state(hi)?),
                span: *span,
            }
        }
        ir::Expr::Cast {
            value,
            ty: ir::Type::Wide(int),
            span,
            ..
        } => At(*span).cast(on_state(value)?, sized(*int)),
        ir::Expr::Cast {
            value,
            ty: ir::Type::U(bits),
            span,
            ..
        } => At(*span).cast(on_state(value)?, IntType::unsigned(*bits)),
        ir::Expr::Cast {
            value,
            ty: ir::Type::I(bits),
            span,
            ..
        } => At(*span).cast(on_state(value)?, IntType::signed(*bits)),
        ir::Expr::Bytes { value, span } => Expr::Bytes {
            value: value.clone(),
            span: *span,
        },
        ir::Expr::Bool { value, span } => Expr::Bool {
            value: *value,
            span: *span,
        },
        ir::Expr::Local { name, span, .. } if locals.contains(&name.as_str()) => Expr::Local {
            name: nested(name),
            span: *span,
        },
        ir::Expr::Local { name, span, .. } => At(*span).var(name),
        ir::Expr::Const { name, span, .. } => Expr::Local {
            name: name.clone(),
            span: *span,
        },
        ir::Expr::Unary {
            op, operand, span, ..
        } => Expr::Unary {
            op: *op,
            operand: Box::new(on_state(operand)?),
            span: *span,
        },
        ir::Expr::Binary {
            op, lhs, rhs, span, ..
        } => At(*span).binary(*op, on_state(lhs)?, on_state(rhs)?),
        ir::Expr::Call {
            name, args, span, ..
        } => Expr::Call {
            name: name.to_string(),
            type_args: Vec::new(),
            args: (args.iter()).map(on_state).collect::<Result<_, _>>()?,
            span: *span,
        },
        ir::Expr::Field {
            base,
            field_name,
            span,
            ..
        } => Expr::Field {
            base: Box::new(on_state(base)?),
            field: field_name.clone(),
            span: *span,
        },
        ir::Expr::Index {
            base, index, span, ..
        } => Expr::Index {
            base: Box::new(on_state(base)?),
            index: Box::new(on_state(index)?),
            span: *span,
        },
        ir::Expr::Slice {
            target,
            lo,
            hi,
            span,
        } => Expr::Slice {
            target: Box::new(on_state(target)?),
            lo: Box::new(on_state(lo)?),
            hi: Box::new(on_state(hi)?),
            span: *span,
        },
        ir::Expr::Len { target, span } => Expr::Len {
            target: Box::new(on_state(target)?),
            span: *span,
        },
        ir::Expr::ArrayLit { elements, span, .. } => Expr::ArrayLit {
            elements: (elements.iter()).map(on_state).collect::<Result<_, _>>()?,
            span: *span,
        },
        ir::Expr::ArrayRepeat {
            element,
            count,
            span,
            ..
        } => Expr::ArrayRepeat {
            element: Box::new(on_state(element)?),
            count: (*count).into(),
            span: *span,
        },
        ir::Expr::StructLit {
            name, fields, span, ..
        } => Expr::StructLit {
            name: name.clone(),
            fields: (fields.iter())
                .map(|(_, field, value)| Ok((field.clone(), on_state(value)?)))
                .collect::<Result<_, _>>()?,
            span: *span,
        },
        ir::Expr::Match {
            subject,
            arms,
            span,
            ..
        } => {
            let ir::Type::Struct(id) = ir::expr_type(subject) else {
                return invalid("a `match` is over no `enum`", *span);
            };
            let def = &program.structs[id];
            Expr::Match {
                subject: Box::new(on_state(subject)?),
                arms: (arms.iter())
                    .map(|arm| self::arm(def, arm, lowering, locals))
                    .collect::<Result<_, _>>()?,
                span: *span,
            }
        }
        ir::Expr::Declassify {
            value,
            reason,
            span,
        } => At(*span).declassify(on_state(value)?, reason),
        other => return invalid("this expression has no lowering", other.span()),
    })
}

fn sized(int: WideInt) -> Type {
    Type::Sized {
        signed: int.signed,
        bits: int.bits.into(),
    }
}

fn arm(
    def: &ir::StructDef,
    arm: &ir::Arm,
    lowering: &Lowering,
    locals: &[&str],
) -> Result<Arm, Diagnostic> {
    let names = arm.bindings.iter().map(|(name, _)| name.as_str());
    let visible: Vec<_> = locals.iter().copied().chain(names.clone()).collect();
    let bindings: Vec<_> = names.map(|name| (nested(name), arm.span)).collect();
    Ok(Arm {
        ty: def.name.clone(),
        variant: def.variants[arm.variant].name.clone(),
        bindings: (!bindings.is_empty()).then_some(bindings),
        value: on_state(&arm.value, lowering, &visible)?,
        span: arm.span,
    })
}

fn literal(value: Integer, int: Option<IntType>, span: Span) -> Expr {
    let negative = value.is_negative();
    let magnitude = Expr::Int {
        value: if negative { -value } else { value },
        ty: int,
        span,
    };
    if !negative {
        return magnitude;
    }
    Expr::Unary {
        op: UnOp::Neg,
        operand: Box::new(magnitude),
        span,
    }
}

fn bytes(len: usize) -> Type {
    Type::Array(Box::new(Type::U(Bits::B8)), (len as u64).into())
}

fn labeled(label: Label, len: usize) -> Type {
    Type::Qualified(label, Box::new(bytes(len)))
}

fn generated(name: &str) -> String {
    if PARAMS.contains(&name) || name.starts_with(ROLE_STATE) {
        name.into()
    } else {
        format!("entry::{name}")
    }
}

fn nested(name: &str) -> String {
    format!("local::{name}")
}

#[derive(Clone, Copy)]
struct At(Span);

impl At {
    fn param(self, name: &str, ty: Type) -> Param {
        Param {
            name: generated(name),
            ty,
            span: self.0,
        }
    }

    fn int(self, value: usize, bits: Bits) -> Expr {
        Expr::Int {
            value: (value as u64).into(),
            ty: Some(IntType::unsigned(bits)),
            span: self.0,
        }
    }

    fn zeros(self, len: usize) -> Expr {
        Expr::ArrayRepeat {
            element: Box::new(self.int(0, Bits::B8)),
            count: (len as u64).into(),
            span: self.0,
        }
    }

    fn path(self, names: &[&str]) -> Expr {
        let local = Expr::Local {
            name: generated(names[0]),
            span: self.0,
        };
        names[1..].iter().fold(local, |base, &field| Expr::Field {
            base: Box::new(base),
            field: field.into(),
            span: self.0,
        })
    }

    fn var(self, name: &str) -> Expr {
        let (role, name) = match name.split_once('.') {
            Some((role, name)) => (Some(role), name),
            None => (None, name),
        };
        self.path(&[&held_state(role), &field(name)])
    }

    fn index(self, array: &str, index: Expr) -> Expr {
        Expr::Index {
            base: Box::new(self.path(&[array])),
            index: Box::new(index),
            span: self.0,
        }
    }

    fn binary(self, op: BinOp, lhs: Expr, rhs: Expr) -> Expr {
        Expr::Binary {
            op,
            lhs: Box::new(lhs),
            rhs: Box::new(rhs),
            span: self.0,
        }
    }

    fn declassify(self, value: Expr, reason: &str) -> Expr {
        Expr::Declassify {
            value: Box::new(value),
            reason: reason.to_string(),
            span: self.0,
        }
    }

    fn cast(self, value: Expr, to: impl Into<Type>) -> Expr {
        Expr::Cast {
            value: Box::new(value),
            ty: to.into(),
            span: self.0,
        }
    }

    fn call(self, name: String, arg: Expr) -> Expr {
        Expr::Call {
            name,
            type_args: Vec::new(),
            args: vec![arg],
            span: self.0,
        }
    }

    fn block(self, stmts: Vec<Stmt>) -> Stmt {
        Stmt::Block(Block {
            stmts,
            span: self.0,
        })
    }

    fn each(self, index: &str, len: usize, stmts: Vec<Stmt>) -> Stmt {
        Stmt::For {
            var: generated(index),
            start: self.int(0, Bits::B64),
            end: self.int(len, Bits::B64),
            body: Block {
                stmts,
                span: self.0,
            },
            span: self.0,
        }
    }

    fn each_below(self, index: &str, len: usize, count: Option<Expr>, stmts: Vec<Stmt>) -> Stmt {
        let Some(count) = count else {
            return self.each(index, len, stmts);
        };
        let count = self.cast(count, IntType::unsigned(Bits::B64));
        let is_used = self.binary(BinOp::Lt, self.path(&[index]), count);
        self.each(index, len, vec![self.when(is_used, stmts)])
    }

    fn when_variant(self, index: Expr, variant: usize, stmts: Vec<Stmt>) -> Stmt {
        let is_held = self.binary(BinOp::Eq, index, self.int(variant, Bits::B32));
        self.when(is_held, stmts)
    }

    fn when(self, cond: Expr, stmts: Vec<Stmt>) -> Stmt {
        Stmt::If {
            cond,
            then: Block {
                stmts,
                span: self.0,
            },
            els: None,
            span: self.0,
        }
    }

    fn place(self, names: &[&str]) -> Place {
        let local = Place::Local {
            name: generated(names[0]),
            span: self.0,
        };
        names[1..].iter().fold(local, |base, &field| Place::Field {
            base: Box::new(base),
            field: field.into(),
            span: self.0,
        })
    }

    fn var_place(self, name: &str) -> Place {
        self.place(&["st", &field(name)])
    }

    fn element(self, names: &[&str], index: Expr) -> Place {
        Place::Index {
            base: Box::new(self.place(names)),
            index,
            span: self.0,
        }
    }

    fn declare(self, name: &str, value: Expr) -> Stmt {
        Stmt::Let {
            name: generated(name),
            mutable: true,
            ty: None,
            value,
            span: self.0,
        }
    }

    fn set(self, place: Place, value: Expr) -> Stmt {
        Stmt::Assign {
            set: false,
            place,
            value,
            span: self.0,
        }
    }
}

#[cfg(test)]
mod tests {
    use milkybar_lang::InterpOptions;
    use milkybar_lang::ir::Variant;

    use super::*;
    use crate::artifact::Vm;
    use crate::drive::interpret;
    use crate::plan::{Flow, compile};

    const PING: &str = "protocol Ping { role A {} role B {} step s {
        A { let x = true; } A -> B: x; B { let y = !x; } B -> A: y; A { let z = x != y; }
        A -> B: z; } verify B { assert z; } }";

    fn entry<'i>(items: &'i mut Items, symbol: &str) -> &'i mut Vec<Stmt> {
        let entry = items.funcs.iter_mut().find(|f| f.name == symbol);
        &mut entry.unwrap().body.stmts
    }

    fn load(source: &str) -> crate::plan::Program {
        compile("p.mb", |path| match path {
            "p.mb" => Some(source.into()),
            _ => milkybar_lang::module::std_file(path),
        })
        .unwrap_or_else(|rejected| panic!("{source}: {:?}", rejected.diagnostics))
    }

    fn settle(
        items: Items,
        program: &crate::plan::Program,
    ) -> Result<ir::Program, Vec<Diagnostic>> {
        let Executable { program, .. } = items.check(program.checked())?;
        let leaks = leaks(&program);
        if leaks.is_empty() {
            Ok(program)
        } else {
            Err(leaks)
        }
    }

    fn checked(
        program: &crate::plan::Program,
        labelled: &Plan,
        lowered: &Plan,
    ) -> Result<ir::Program, Vec<&'static str>> {
        checked_with(program, &program.checked().program, labelled, lowered)
    }

    fn checked_with(
        program: &crate::plan::Program,
        typed: &ir::Program,
        labelled: &Plan,
        lowered: &Plan,
    ) -> Result<ir::Program, Vec<&'static str>> {
        let protocol = program.checked().protocol.as_ref().unwrap();
        let backend = Backend::of_curve(Curve::of(&protocol.groups));
        let items =
            Layout::new(labelled, backend).items(lowered, Types::new(Some(protocol), typed));
        settle(items.unwrap(), program).map_err(|errors| errors.iter().map(|e| e.code).collect())
    }

    fn reasons(program: &ir::Program) -> HashSet<String> {
        (secrecy::audit(program).declassified.into_iter())
            .map(|site| site.reason)
            .filter(|reason| ["reveal", "protocol send"].contains(&&**reason))
            .collect()
    }

    const TYPES: &str = "field F = 17u256;
        field W = 116861031711507117942968879996637373555345612423250313509121155759695164604417
            by { 2^240: 5, 3^2: 5, 7349: 2 };
        type Id = distinct u32;
        struct Key { bytes: secret [u8; 2], tag: secret i16, id: u8 }
        struct Pair { left: Key, right: bool }";

    #[test]
    fn a_secret_is_released_at_each_leaf_it_sends() {
        let plain = [
            "true",
            "7u8",
            "7u64",
            "-7i8",
            "-7i64",
            "F::from_u256(7u256).v",
            "random(W)",
            "random(UInt<512>)",
            "random(Int<512>)",
            "Id(7)",
            "[7u8; 3]",
            "[[-7i32; 2]; 3]",
            "Key { bytes: [1; 2], tag: -1, id: 3 }",
            "[Pair { left: Key { bytes: [1; 2], tag: -1, id: 3 }, right: true }; 2]",
        ];
        let grouped = ["random(Scalar)", "3 * G"];
        let cases = (plain.iter().map(|value| ("", value))).chain(
            grouped
                .iter()
                .map(|value| ("group G = Ristretto255;", value)),
        );
        for (group, value) in cases {
            let source = format!(
                "{TYPES} protocol P {{ {group} role A {{ secret v = {value}; }} role B {{}}
                    step s {{ reveal A -> B: v; }} }}"
            );
            let program = load(&source);
            let mut plan = program.plan().unwrap().clone();
            assert!(plan.flow.labels[0].secret && !plan.flow.labels[1].secret);
            let sent = checked(&program, &plan, &plan);
            let sent = sent.unwrap_or_else(|codes| panic!("{value}: {codes:?}"));
            assert_eq!(reasons(&sent), HashSet::from(["reveal".into()]));

            let labelled = plan.clone();
            plan.flow.labels[0].secret = false;
            let mut typed = program.checked().program.clone();
            for def in &mut typed.structs {
                def.labels.fill(None);
            }
            let codes = checked_with(&program, &typed, &labelled, &plan).expect_err(value);
            assert!(
                codes.contains(&codes::SECRET_TO_PUBLIC),
                "{value}: {codes:?}"
            );
        }
    }

    #[test]
    fn a_masked_secret_is_released_without_reveal() {
        let program = load(
            "protocol P { group G = Ristretto255; role B {}
                role A { secret x = random(Scalar); nonce k = random(Scalar); }
                step s { A { let v = k + x; } A -> B: v; } }",
        );
        let plan = program.plan().unwrap();
        assert!(plan.flow.labels[plan.sequence.messages[0].source].secret);
        assert!(plan.warnings.is_empty(), "{:?}", plan.warnings);
        let lowered = checked(&program, plan, plan).unwrap();
        assert_eq!(reasons(&lowered), HashSet::from(["protocol send".into()]));
    }

    #[test]
    fn an_import_and_a_public_send_need_no_release() {
        let program = load(
            "fn one(x: u8) -> u8 { return 1; } protocol P {
                role A { secret x = 7u8; public y = one(x); } role B { knows A.y; }
                step s { B { let z = y; } B -> A: z; } }",
        );
        let plan = program.plan().unwrap();
        let secret: Vec<_> = plan.flow.labels.iter().map(|label| label.secret).collect();
        assert_eq!(secret, [true, false, false, false, false]);
        let lowered = checked(&program, plan, plan).unwrap();
        assert!(reasons(&lowered).is_empty());
    }

    #[test]
    fn a_received_value_with_a_declared_secret_is_sent_on() {
        let key = "Key { bytes: [1; 2], tag: -1, id: 3 }";
        let cases = [
            (key.to_string(), true),
            (format!("Pair {{ left: {key}, right: true }}"), true),
            (format!("[Pair {{ left: {key}, right: true }}; 2]"), true),
            (format!("Sealed({key})"), true),
            ("Plain { id: 3, on: true }".into(), false),
            ("[Id(7); 2]".into(), false),
        ];
        for (value, declared) in cases {
            let source = format!(
                "{TYPES} type Sealed = distinct Key; struct Plain {{ id: u8, on: bool }}
                    protocol P {{ role A {{ secret v = {value}; }} role B {{}} role C {{}}
                    step s {{ reveal A -> B: v; B {{ let w = v; }} B -> C: v; B -> A: w; }} }}"
            );
            let program = load(&source);
            let plan = program.plan().unwrap();
            for message in &plan.sequence.messages[1..] {
                assert!(!plan.flow.labels[message.source].secret, "{value}");
            }
            let sent = checked(&program, plan, plan);
            let sent = sent.unwrap_or_else(|codes| panic!("{value}: {codes:?}"));
            let expected: &[_] = if declared {
                &["reveal", "protocol send"]
            } else {
                &["reveal"]
            };
            let expected = expected.iter().map(ToString::to_string).collect();
            assert_eq!(reasons(&sent), expected, "{value}");
        }
    }

    #[test]
    fn a_product_with_a_generator_is_public_and_inv_needs_a_draw() {
        let drawn = "secret x = random(Scalar);";
        let known = "secret x: Scalar = 5;";
        let cases: [(_, _, &[_]); 14] = [
            (known, "let S = x * G; A -> B: S;", &[]),
            (known, "assert x * G == 5 * G;", &[]),
            (drawn, "let S = (x + 1) * G; A -> B: S;", &[]),
            (drawn, "let y = inv(x);", &[]),
            (drawn, "let y = inv(-x);", &[]),
            (drawn, "let z = x; let y = inv(inv(z));", &[]),
            (drawn, "assert inv(x) * x == 1;", &[]),
            (drawn, "if true { let z = -x; assert inv(z) != x; }", &[]),
            (drawn, "let y = inv(x + 1);", &[codes::SECRET_FIELD_ZERO]),
            (
                drawn,
                "let S = inv(x + 1) * G;",
                &[codes::SECRET_FIELD_ZERO],
            ),
            (
                drawn,
                "assert inv(x + 1) != x;",
                &[codes::SECRET_FIELD_ZERO],
            ),
            (
                drawn,
                "assert inv(x + 1) * G != G;",
                &[codes::SECRET_FIELD_ZERO],
            ),
            (
                drawn,
                "if true { let mut z = x; let y = inv(z); }",
                &[codes::SECRET_FIELD_ZERO],
            ),
            (known, "let y = inv(x);", &[codes::SECRET_FIELD_ZERO]),
        ];
        for (setup, body, expected) in cases {
            let (body, send) = match body.strip_suffix("A -> B: S;") {
                Some(body) => (body, "A -> B: S;"),
                None => (body, ""),
            };
            let source = format!(
                "protocol P {{ group G = Ristretto255; role A {{ {setup} }} role B {{}}
                    step s {{ A {{ {body} }} {send} }} }}"
            );
            let program = load(&source);
            let plan = program.plan().unwrap();
            let codes = checked(&program, plan, plan).err().unwrap_or_default();
            assert_eq!(codes, expected, "{source}");
        }
    }

    #[test]
    fn malformed_entries_fail_the_checker() {
        let program = compile("ping.mb", |_| Some(PING.into())).unwrap();
        let plan = program.plan().unwrap();
        let items = || {
            Layout::new(plan, &NOGROUP)
                .items(plan, Types::new(None, &program.checked().program))
                .unwrap()
        };
        assert!(settle(items(), &program).is_ok());

        const AT: At = At(Span { start: 0, end: 0 });
        type Break = fn(&mut Items);
        let cases: [(&str, Break); 7] = [
            (codes::OUT_OF_RANGE, |items| {
                let value = AT.cast(AT.var("x"), IntType::unsigned(Bits::B8));
                entry(items, "A_step_s_0").insert(
                    2,
                    AT.set(AT.element(&["out", "outbox"], AT.int(1, Bits::B64)), value),
                );
            }),
            (codes::TYPE_MISMATCH, |items| {
                let value = AT.int(1, Bits::B8);
                entry(items, "B_step_s_0").insert(1, AT.set(AT.var_place("y"), value));
            }),
            (codes::UNKNOWN_NAME, |items| {
                entry(items, "A_step_s_0").remove(0);
            }),
            (codes::MISSING_RETURN, |items| {
                entry(items, "B_step_s_0").pop();
            }),
            (codes::RECURSION, |items| {
                let call = Expr::Call {
                    name: "A_step_s_0".into(),
                    type_args: Vec::new(),
                    args: Vec::new(),
                    span: AT.0,
                };
                entry(items, "A_step_s_0").insert(0, AT.declare("again", call));
            }),
            (codes::SECRET_ASSERT, |items| {
                let byte = AT.index("state", AT.int(0, Bits::B64));
                entry(items, "B_verify").push(Stmt::Assert {
                    cond: AT.binary(BinOp::Eq, byte, AT.int(1, Bits::B8)),
                    span: AT.0,
                });
            }),
            (codes::SECRET_TO_PUBLIC, |items| {
                let raw = AT.index("state", AT.int(0, Bits::B64));
                let at = entry(items, "A_step_s_1").len() - 1;
                entry(items, "A_step_s_1").insert(
                    at,
                    AT.set(AT.element(&["out", "outbox"], AT.int(0, Bits::B64)), raw),
                );
            }),
        ];
        for (code, corrupt) in cases {
            let mut broken = items();
            corrupt(&mut broken);
            let errors = settle(broken, &program).expect_err(code);
            assert!(errors.iter().any(|e| e.code == code), "{code}: {errors:?}");
        }
    }
    fn declared(name: &str, variants: Vec<Variant>, fields: Vec<(String, Repr)>) -> Repr {
        Repr::Struct {
            codec: None,
            is_vector: false,
            name: name.into(),
            distinct: false,
            variants,
            fields,
        }
    }

    fn decision() -> Repr {
        let variant = |name: &str, fields| Variant {
            name: name.into(),
            fields,
        };
        declared(
            "Decision",
            vec![
                variant("Accepted", 1..3),
                variant("Declined", 3..3),
                variant("Later", 3..4),
            ],
            vec![
                ("<variant>".into(), Repr::Uint(Bits::B32)),
                ("Accepted.0".into(), Repr::Int(Bits::B16)),
                ("Accepted.1".into(), Repr::Bool),
                ("Later.0".into(), Repr::Uint(Bits::B8)),
            ],
        )
    }

    fn order() -> Repr {
        let fields = vec![
            ("number".into(), Repr::Uint(Bits::B8)),
            ("all".into(), Repr::Array(Box::new(decision()), 2)),
        ];
        declared("Order", Vec::new(), fields)
    }

    fn copying(from: Source, repr: &Repr) -> FuncDef {
        const AT: At = At(Span { start: 0, end: 0 });
        let len = NOGROUP.wire_len(repr.storage());
        let array = match from {
            Source::Message => "msgs",
            _ => "state",
        };
        let mut stmts = vec![
            AT.declare("v", repr.zero(AT)),
            AT.declare("out", AT.zeros(len)),
        ];
        repr.decode(AT, from, &0.into(), AT.place(&["v"]), &mut stmts);
        repr.encode(
            AT,
            AT.path(&["v"]),
            Target::State(&["out"]),
            &0.into(),
            &mut stmts,
        );
        stmts.push(Stmt::Return {
            value: Some(AT.path(&["out"])),
            span: AT.0,
        });
        FuncDef {
            public: false,
            name: "copy".into(),
            owner: None,
            generics: Generics::default(),
            params: vec![AT.param(array, bytes(len))],
            ret: bytes(len),
            contract: Contract::default(),
            body: Block { stmts, span: AT.0 },
            span: AT.0,
        }
    }

    #[test]
    fn an_enum_is_checked_in_a_delivery_and_copied_from_a_state() {
        let source = compile("ping.mb", |_| Some(PING.into())).unwrap();
        let structs = || {
            [decision(), order()].map(|repr| {
                let Repr::Struct {
                    name,
                    distinct,
                    variants,
                    fields,
                    ..
                } = repr
                else {
                    unreachable!()
                };
                let span = Span::new(0, 0);
                StructDef {
                    public: false,
                    opaque: false,
                    distinct,
                    variants,
                    name,
                    generics: Generics::default(),
                    fields: (fields.into_iter())
                        .map(|(name, field)| (name, field.ty(), span))
                        .collect(),
                    span,
                }
            })
        };
        let run = |from, buffer: &[u8]| {
            let items = Items {
                structs: structs().into(),
                funcs: vec![copying(from, &order())],
            };
            let program = settle(items, &source).unwrap();
            let options = InterpOptions::default();
            let interpreted = interpret(&program, &options, "copy", &[buffer]);
            let profile = Profile::default_profile();
            let set = Lowerer::new(&program)
                .entries(&[("copy", EntryShape::new())], &profile)
                .unwrap();
            let artifacts = Artifacts::direct(source.sources().clone(), vec![Some(set)], None);
            let compiled = Vm::new(&artifacts, profile).execute("copy", &[buffer]);
            assert_eq!(compiled, interpreted, "{buffer:?}");
            interpreted
        };
        let state = Source::State {
            array: "state",
            reason: None,
        };
        let valid = [7, 0, 0, 0, 0, 255, 254, 1, 0, 0, 0, 0, 2, 0, 0, 0, 9];
        for from in [Source::Message, state] {
            assert_eq!(run(from, &valid), Ok(valid.to_vec()));
        }
        for (at, byte) in [(4, 3), (1, 1), (12, 255), (7, 2), (15, 2)] {
            let mut buffer = valid;
            buffer[at] = byte;
            let rejected = Err(Stop::Reject(Span::new(0, 0)));
            assert_eq!(run(Source::Message, &buffer), rejected, "{at}");
        }
        let encoding = order().encoding();
        assert_eq!(
            encoding.to_string(),
            "{number: u8, all: [enum(Accepted: (i16-be, bool-u8), Declined, Later: u8); 2]}"
        );
        let wire = [7, 0, 0, 0, 0, 255, 254, 1, 0, 0, 0, 2, 9];
        assert_eq!(encoding.pack(&valid).as_deref(), Some(&wire[..]));
        assert_eq!(NOGROUP.wire_len(order().storage()), valid.len());
        assert_eq!(encoding.storage(), order().storage());
    }
    #[test]
    fn a_match_becomes_a_match_over_nested_locals() {
        let source = "struct Choice { index: u32, some: u8 } protocol P { role A {} }";
        let program = compile("choice.mb", |_| Some(source.into())).unwrap();
        let mut program = program.checked().program.clone();
        program.structs[0].variants = vec![
            Variant {
                name: "Some".into(),
                fields: 1..2,
            },
            Variant {
                name: "None".into(),
                fields: 2..2,
            },
        ];
        let at = |start| Span::new(start, start + 1);
        let read = |name: &str, start| ir::Expr::Local {
            name: name.into(),
            ty: ir::Type::U(Bits::B8),
            span: at(start),
        };
        let arm = |variant, names: &[&str], value| ir::Arm {
            variant,
            bindings: (names.iter())
                .map(|&name| (name.into(), ir::Type::U(Bits::B8)))
                .collect(),
            value,
            span: at(variant),
        };
        let matched = |arms| ir::Expr::Match {
            subject: Box::new(ir::Expr::Local {
                name: "x".into(),
                ty: ir::Type::Struct(0),
                span: at(7),
            }),
            arms,
            ty: ir::Type::U(Bits::B8),
            span: at(8),
        };
        let inner = matched(vec![
            arm(1, &[], read("x", 5)),
            arm(0, &["y"], read("y", 6)),
        ]);
        let outer = matched(vec![arm(0, &["x"], inner), arm(1, &[], read("x", 4))]);

        let local = |name: &str, start| Expr::Local {
            name: nested(name),
            span: at(start),
        };
        let arm = |variant: usize, names: &[&str], value| Arm {
            ty: "Choice".into(),
            variant: ["Some", "None"][variant].into(),
            bindings: (!names.is_empty())
                .then(|| (names.iter().map(|name| (nested(name), at(variant)))).collect()),
            value,
            span: at(variant),
        };
        let matched = |subject, arms| Expr::Match {
            subject: Box::new(subject),
            arms,
            span: at(8),
        };
        let inner = matched(
            local("x", 7),
            vec![arm(1, &[], local("x", 5)), arm(0, &["y"], local("y", 6))],
        );
        let expected = matched(
            At(at(7)).var("x"),
            vec![arm(0, &["x"], inner), arm(1, &[], At(at(4)).var("x"))],
        );
        let lowering = Lowering {
            types: Types {
                program: &program,
                curve: None,
            },
            flow: &Flow::default(),
            outbox: None,
        };
        assert_eq!(on_state(&outer, &lowering, &[]).unwrap(), expected);
    }
}
