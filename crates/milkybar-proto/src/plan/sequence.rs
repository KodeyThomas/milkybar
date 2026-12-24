use std::collections::BTreeSet;

use milkybar_lang::Span;

use super::Repr;
use crate::EntryKind;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lifetime {
    Setup,
    Session,
    Persistent,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Binding {
    pub role: usize,
    pub name: String,
    pub lifetime: Lifetime,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message {
    pub source: usize,
    pub target: usize,
    pub step: Option<String>,
    pub reveal: bool,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Drawn {
    Binding(usize),
    Local {
        name: String,
        repr: Repr,
        span: Span,
    },
}

impl Drawn {
    pub fn binding(&self) -> Option<usize> {
        match self {
            Self::Binding(binding) => Some(*binding),
            Self::Local { .. } => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    Draw(usize),
    Compute(usize),
    Send(usize),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Transition {
    pub role: usize,
    pub kind: EntryKind,
    pub span: Span,
    pub after: Option<usize>,
    pub receives: Vec<usize>,
    pub draws: Vec<usize>,
    pub on_demand: Option<usize>,
    pub body: Vec<Action>,
    pub reads: Vec<usize>,
    pub writes: Vec<usize>,
}

/// The span of the code that loads and saves the state of a role. It is empty, and so differs from
/// that of the first statement, with which it shares its line.
pub(crate) fn edge(first: Span) -> Span {
    Span::new(first.start, first.start)
}

#[derive(Debug, Clone)]
pub struct Sequence<C> {
    pub roles: Vec<String>,
    pub bindings: Vec<Binding>,
    pub messages: Vec<Message>,
    pub draws: Vec<Drawn>,
    pub computations: Vec<C>,
    pub transitions: Vec<Transition>,
}

/// The check of a protocol as a whole, which reads the final values of several roles.
#[derive(Debug, Clone)]
pub struct Global<C> {
    pub reads: Vec<usize>,
    pub asserts: Vec<C>,
}

impl<C> Default for Global<C> {
    fn default() -> Self {
        Self {
            reads: Vec::new(),
            asserts: Vec::new(),
        }
    }
}

impl<C> Global<C> {
    pub(super) fn read(&mut self, binding: usize) {
        if !self.reads.contains(&binding) {
            self.reads.push(binding);
        }
    }

    /// The roles whose values it reads, in declaration order.
    pub fn roles<D>(&self, sequence: &Sequence<D>) -> Vec<usize> {
        let roles = self.reads.iter().map(|&id| sequence.bindings[id].role);
        roles.collect::<BTreeSet<_>>().into_iter().collect()
    }
}

impl<C> Sequence<C> {
    /// The binding a name reads for one role, or as `Role.name` where there is no single role.
    pub(super) fn resolve(&self, reader: Option<usize>, name: &str) -> Option<usize> {
        if let Some(role) = reader {
            return self.binding(role, name);
        }
        let (role, name) = name.split_once('.')?;
        self.binding(self.roles.iter().position(|r| r == role)?, name)
    }

    pub fn binding(&self, role: usize, name: &str) -> Option<usize> {
        self.bindings
            .iter()
            .position(|b| b.role == role && b.name == name)
    }

    pub fn symbol(&self, transition: &Transition) -> String {
        transition.kind.symbol(&self.roles[transition.role])
    }
}

#[derive(Clone, Copy)]
pub(super) enum Phase<'a> {
    Setup,
    Step(&'a str),
    Verify,
}

pub(super) struct Builder<'a, C> {
    pub(super) sequence: Sequence<C>,
    order: Vec<usize>,
    clock: usize,
    phase: Phase<'a>,
    current: Vec<Option<usize>>,
}

impl<'a, C> Builder<'a, C> {
    pub(super) fn new(roles: Vec<String>) -> Self {
        Self {
            order: Vec::new(),
            clock: 0,
            phase: Phase::Setup,
            current: vec![None; roles.len()],
            sequence: Sequence {
                roles,
                bindings: Vec::new(),
                messages: Vec::new(),
                draws: Vec::new(),
                computations: Vec::new(),
                transitions: Vec::new(),
            },
        }
    }

    pub(super) fn begin(&mut self, phase: Phase<'a>) {
        self.phase = phase;
        self.current.fill(None);
    }

    pub(super) fn lifetime(&self) -> Lifetime {
        match self.phase {
            Phase::Setup => Lifetime::Setup,
            Phase::Step(_) | Phase::Verify => Lifetime::Session,
        }
    }

    pub(super) fn entry(&mut self, role: usize, span: Span) -> usize {
        if let Some(entry) = self.current[role] {
            return entry;
        }
        let kinds = (self.sequence.transitions.iter())
            .filter(|t| t.role == role)
            .map(|t| &t.kind);
        let kind = match self.phase {
            Phase::Setup => EntryKind::Setup(kinds.count()),
            Phase::Step(name) => EntryKind::Step {
                step: name.to_string(),
                index: kinds
                    .filter(|k| matches!(k, EntryKind::Step { step, .. } if step == name))
                    .count(),
            },
            Phase::Verify => EntryKind::Verify,
        };
        self.sequence.transitions.push(Transition {
            role,
            kind,
            span,
            after: None,
            receives: Vec::new(),
            draws: Vec::new(),
            on_demand: None,
            body: Vec::new(),
            reads: Vec::new(),
            writes: Vec::new(),
        });
        self.order.push(self.clock);
        self.clock += 1;
        *self.current[role].insert(self.order.len() - 1)
    }

    pub(super) fn read(&mut self, entry: usize, binding: usize) {
        let t = &mut self.sequence.transitions[entry];
        if !t.writes.contains(&binding) && !t.reads.contains(&binding) {
            t.reads.push(binding);
        }
    }

    pub(super) fn write(&mut self, entry: usize, binding: usize) {
        let writes = &mut self.sequence.transitions[entry].writes;
        if !writes.contains(&binding) {
            writes.push(binding);
        }
    }

    pub(super) fn bind(
        &mut self,
        entry: usize,
        name: &str,
        lifetime: Lifetime,
        span: Span,
    ) -> usize {
        let role = self.sequence.transitions[entry].role;
        let binding = self.sequence.binding(role, name).unwrap_or_else(|| {
            self.sequence.bindings.push(Binding {
                role,
                name: name.to_string(),
                lifetime,
                span,
            });
            self.sequence.bindings.len() - 1
        });
        self.write(entry, binding);
        binding
    }

    pub(super) fn draw(&mut self, entry: usize, binding: usize) {
        let id = self.sequence.draws.len();
        self.sequence.transitions[entry].body.push(Action::Draw(id));
        self.drawn(entry, Drawn::Binding(binding));
    }

    pub(super) fn drawn(&mut self, entry: usize, drawn: Drawn) {
        self.sequence.transitions[entry]
            .draws
            .push(self.sequence.draws.len());
        self.sequence.draws.push(drawn);
    }

    pub(super) fn compute(&mut self, entry: usize, computation: C) {
        self.sequence.transitions[entry]
            .body
            .push(Action::Compute(self.sequence.computations.len()));
        self.sequence.computations.push(computation);
    }

    pub(super) fn send(&mut self, source: usize, to: usize, reveal: bool, span: Span) {
        let Binding { role, name, .. } = self.sequence.bindings[source].clone();
        let sender = self.entry(role, span);
        self.read(sender, source);
        let receiver = self.receive_entry(to, span);
        let target = self.bind(receiver, &name, Lifetime::Session, span);
        let step = match self.phase {
            Phase::Step(name) => Some(name.to_string()),
            Phase::Setup | Phase::Verify => None,
        };
        let message = Message {
            source,
            target,
            step,
            reveal,
            span,
        };
        self.deliver(message, sender, receiver);
    }

    pub(super) fn import(&mut self, source: usize, to: usize, span: Span) -> bool {
        let sender = (self.sequence.transitions.iter()).position(|t| t.writes.contains(&source));
        let Some(sender) = sender else {
            return false;
        };
        let name = self.sequence.bindings[source].name.clone();
        let receiver = self.entry(to, span);
        let target = self.bind(receiver, &name, Lifetime::Setup, span);
        let message = Message {
            source,
            target,
            step: None,
            reveal: false,
            span,
        };
        self.deliver(message, sender, receiver);
        true
    }

    /// Draws a value for its first holder and gives it to the others, each in a new entry.
    pub(super) fn share(
        &mut self,
        name: &str,
        span: Span,
        mut holders: impl Iterator<Item = (usize, Span)>,
    ) -> bool {
        self.begin(Phase::Setup);
        let Some((first, _)) = holders.next() else {
            return false;
        };
        let entry = self.entry(first, span);
        let source = self.bind(entry, name, Lifetime::Setup, span);
        self.draw(entry, source);
        for (holder, at) in holders {
            self.import(source, holder, at);
        }
        true
    }

    fn deliver(&mut self, message: Message, sender: usize, receiver: usize) {
        let id = self.sequence.messages.len();
        self.sequence.messages.push(message);
        self.sequence.transitions[sender]
            .body
            .push(Action::Send(id));
        self.sequence.transitions[receiver].receives.push(id);
    }

    fn receive_entry(&mut self, role: usize, span: Span) -> usize {
        if let Some(open) = self.current[role]
            && !self.sequence.transitions[open].body.is_empty()
        {
            self.current[role] = None;
        }
        let entry = self.entry(role, span);
        self.order[entry] = self.clock;
        self.clock += 1;
        entry
    }

    pub(super) fn finish(self) -> Sequence<C> {
        let Self {
            mut sequence,
            order,
            ..
        } = self;
        let mut ordered: Vec<_> = order.into_iter().zip(sequence.transitions).collect();
        ordered.sort_unstable_by_key(|(order, _)| *order);
        let mut last = vec![None; sequence.roles.len()];
        sequence.transitions = ordered
            .into_iter()
            .enumerate()
            .map(|(id, (_, mut transition))| {
                transition.after = last[transition.role].replace(id);
                transition
            })
            .collect();
        sequence
    }
}
