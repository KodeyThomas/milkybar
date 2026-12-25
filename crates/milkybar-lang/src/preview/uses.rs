use std::cell::OnceCell;
use std::collections::{BTreeMap, HashMap};

use milkybar_source::scan::{Token, TokenKind, scan};

use super::{
    Action, Claim, Group, HeldValue, Loader, Local, Lookup, Name, ParsedModule, Protocol, RoleRef,
    Scope, SetupItem, Symbol, SymbolKind, Template, Trigger, parse,
};
use crate::ast::{Expr, Generics, Param, ParamKind, Stmt, Type};
use crate::span::{SourceMap, Span};

/// Which word of a construct is a name. The parser keeps the place of the construct, and the word
/// is looked up in the text when something asks for it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
enum Word {
    /// One of the names of the path that starts the construct, after any parentheses.
    Path(u32),
    /// One of the names of that path, counted from its end.
    PathEnd(u32),
    Last,
    /// What a statement binds, which is the first name before `:`, `=` or `in`.
    Bound,
    /// What an import is called.
    Alias,
    /// The name of a field in a literal of a structure.
    Label(u32),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub(crate) struct Site {
    start: u32,
    end: u32,
    word: Word,
}

impl Site {
    fn new(construct: Span, word: Word) -> Self {
        let offset = |at: usize| u32::try_from(at).unwrap_or(u32::MAX);
        Self {
            start: offset(construct.start),
            end: offset(construct.end),
            word,
        }
    }

    pub fn name(at: Span) -> Self {
        Self::path(at, 0)
    }

    pub fn path(construct: Span, name: u32) -> Self {
        Self::new(construct, Word::Path(name))
    }

    pub fn path_end(construct: Span, after: u32) -> Self {
        Self::new(construct, Word::PathEnd(after))
    }

    pub fn last(construct: Span) -> Self {
        Self::new(construct, Word::Last)
    }

    pub fn bound(stmt: Span) -> Self {
        Self::new(stmt, Word::Bound)
    }

    pub fn alias(import: Span) -> Self {
        Self::new(import, Word::Alias)
    }

    pub fn label(literal: Span, field: usize) -> Self {
        Self::new(literal, Word::Label(field as u32))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NameKind {
    Function,
    Type,
    Constant,
    Trait,
    /// A type, a constant or a function of a trait or an `impl`.
    Member,
    Field,
    Variant,
    TypeParameter,
    Parameter,
    Local,
    Import,
    Protocol,
    Role,
    Step,
    /// What a line of a protocol declares: a generator, a hash, a primitive or a shared key.
    Line,
}

/// A name that is in scope, with its declaration if a source writes it.
#[derive(Debug, Clone)]
pub(super) struct Binding {
    pub name: String,
    pub site: Option<Site>,
    /// Where it can first be read.
    from: usize,
}

impl Binding {
    pub fn unwritten(name: &str) -> Self {
        Self {
            name: name.to_string(),
            site: None,
            from: 0,
        }
    }

    pub fn new(name: &str, site: Site, from: usize) -> Self {
        Self {
            name: name.to_string(),
            site: Some(site),
            from,
        }
    }

    pub fn named(name: &str, at: Span) -> Self {
        Self::new(name, Site::name(at), at.end)
    }
}

/// The type parameters, or else the constant ones.
pub(super) fn parameters(generics: &Generics, types: bool) -> Vec<Binding> {
    let params = generics.params.iter();
    let params = params.filter(|p| (p.kind == ParamKind::Type) == types);
    params.map(|p| Binding::named(&p.name, p.span)).collect()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Wanted {
    Step,
    Role,
    Template,
    Trait,
    Type,
    Local,
    Call,
    Value,
    Constant,
}

type Source = Protocol<Stmt, Type, Expr>;
type Item = SetupItem<Stmt, Type, Expr>;

/// The names of one role, and where the role itself is declared.
#[derive(Debug, Clone)]
pub(super) struct Party {
    pub span: Span,
    pub values: HashMap<String, Site>,
}

/// What the linker and the checker resolve, in the order in which they do.
#[derive(Debug, Default)]
pub(crate) struct Table {
    uses: Vec<(Site, Site)>,
    declared: Vec<(Site, NameKind, Span)>,
    visible: Vec<(Site, Span)>,
    code: Vec<Span>,
    wanted: Vec<(Site, Wanted, Box<str>)>,
    selected: Vec<(Site, Span, Box<str>)>,
    /// The type of each local that the checker declares, with the name of the local.
    types: Vec<(Site, String, String)>,
    values: Vec<(Site, String)>,
}

impl Table {
    pub fn uses(&mut self, at: Site, declaration: Site) {
        self.uses.push((at, declaration));
    }

    pub fn declare(&mut self, site: Site, kind: NameKind, extent: Span) {
        self.declared.push((site, kind, extent));
    }

    pub fn typed(&mut self, local: Site, name: &str, ty: String) {
        self.types.push((local, name.to_string(), ty));
    }

    pub fn valued(&mut self, constant: Site, value: String) {
        self.values.push((constant, value));
    }

    pub fn select(&mut self, at: Site, field: &str, structure: Span) {
        self.selected.push((at, structure, field.into()));
    }

    pub(super) fn show_helpers(&mut self, helpers: &[(Span, Span)]) {
        let helpers = helpers.iter();
        (self.visible).extend(helpers.map(|(name, code)| (Site::name(*name), *code)));
    }

    /// The names that a module declares outside the bodies of its functions and roles. No file has
    /// the text of an `embedded` module, which keeps only what others can name.
    pub(super) fn declare_items(
        &mut self,
        module: &ParsedModule,
        parsed: &parse::Module,
        embedded: bool,
    ) {
        self.declare_symbols(&module.items);
        let mut name = |at: Span, kind| self.declare(Site::name(at), kind, at);
        for def in parsed.structs.iter().filter(|s| s.variants.is_empty()) {
            for (_, _, at) in &def.fields {
                name(*at, NameKind::Field);
            }
        }
        for (_, at) in parsed.variants.iter().flat_map(|(_, variants)| variants) {
            name(*at, NameKind::Variant);
        }
        for def in &parsed.traits {
            let types = def.types.iter().map(|item| item.span);
            for at in types.chain(def.consts.iter().map(|item| item.span)) {
                name(at, NameKind::Member);
            }
        }
        if embedded {
            return;
        }
        for param in parsed
            .traits
            .iter()
            .flat_map(|t| &t.funcs)
            .flat_map(|f| &f.params)
        {
            name(param.span, NameKind::Parameter);
        }
        for parse::Impl { def, .. } in &parsed.impls {
            let types = def.types.iter().map(|item| item.span);
            for at in types.chain(def.consts.iter().map(|item| item.span)) {
                name(at, NameKind::Member);
            }
        }
        for peer in parsed.templates.iter().flat_map(|t| &t.peers) {
            name(peer.span, NameKind::Role);
        }
        for import in &parsed.imports {
            self.declare(Site::alias(import.span), NameKind::Import, import.span);
        }
        let items = parsed.templates.iter().flat_map(|t| &t.items);
        if let Some(protocol) = &parsed.protocol {
            self.declare_lines(protocol);
            let setup = protocol.setup.iter().flatten().map(|(_, item)| item);
            self.declare_values(items.chain(setup));
        } else {
            self.declare_values(items);
        }
    }

    fn declare_symbols(&mut self, symbols: &[Symbol]) {
        for symbol in symbols {
            if let Some(kind) = symbol.kind.name() {
                self.declare(Site::name(symbol.span), kind, symbol.extent);
            }
            self.declare_symbols(&symbol.children);
        }
    }

    fn declare_lines(&mut self, protocol: &Source) {
        let generators = protocol.groups.iter();
        let generators =
            generators.filter_map(|line| Some((line.generator.as_ref()?.1, line.span)));
        let hashes = protocol.hashes.iter().map(|line| (line.name.1, line.span));
        let primitives = protocol.primitives.iter();
        let primitives = primitives.map(|line| (line.name.1, line.span));
        let psks = protocol.psks.iter().map(|psk| (psk.name.1, psk.extent));
        for (at, extent) in generators.chain(hashes).chain(primitives).chain(psks) {
            self.declare(Site::name(at), NameKind::Line, extent);
        }
    }

    fn declare_values<'i>(&mut self, items: impl Iterator<Item = &'i Item>) {
        for item in items.filter(|item| !matches!(item, SetupItem::Import { .. })) {
            if let Some((_, at)) = item.named() {
                self.declare(Site::name(at), NameKind::Local, item.extent());
            }
        }
    }

    pub(super) fn show(&mut self, bindings: &[Binding], extent: Span) {
        let visible = bindings.iter().filter_map(|binding| {
            let start = binding.from.max(extent.start);
            Some((binding.site?, Span::new(start, extent.end.max(start))))
        });
        self.visible.extend(visible);
    }
}

impl SymbolKind {
    pub(super) fn name(self) -> Option<NameKind> {
        match self {
            Self::Function => Some(NameKind::Function),
            Self::Type => Some(NameKind::Type),
            Self::Constant => Some(NameKind::Constant),
            Self::Trait => Some(NameKind::Trait),
            Self::Protocol => Some(NameKind::Protocol),
            Self::Role => Some(NameKind::Role),
            Self::Step => Some(NameKind::Step),
            Self::Impl | Self::Test | Self::Property => None,
        }
    }
}

impl Scope<'_> {
    pub(super) fn local(&self, name: &str) -> Option<&Binding> {
        self.locals.iter().rev().find(|local| local.name == name)
    }

    /// The type parameter that `path` is or starts with, which the linker leaves to the checker.
    pub(super) fn type_param(&self, path: &str) -> Option<&Binding> {
        let first = path.split("::").next().unwrap_or(path);
        self.type_params.iter().find(|param| param.name == first)
    }

    fn import(&self, alias: &str) -> Option<Site> {
        let (_, at, _) = self.imports.iter().rfind(|(name, ..)| name == alias)?;
        Some(Site::alias(*at))
    }
}

/// What the statement `let name = value` binds. A helper of a role starts with a copy of each
/// field that it changes, which keeps the declaration of the field.
pub(super) fn let_binding(name: &str, value: &Expr, stmt: Span, scope: &Scope) -> Binding {
    let field = match value {
        Expr::Local { name: from, .. } if from.strip_suffix('@') == Some(name) => scope.local(from),
        _ => None,
    };
    match field {
        Some(field) => Binding {
            name: name.to_string(),
            ..field.clone()
        },
        None => Binding::new(name, Site::bound(stmt), stmt.end),
    }
}

impl<R: FnMut(&str) -> super::ModuleText> Loader<R> {
    pub(super) fn wants(&mut self, name: &str, at: Span, scope: &Scope, wanted: Wanted) {
        if !scope.embedded {
            let first = name.split(['.', ':']).next().unwrap_or(name);
            self.names
                .wanted
                .push((Site::name(at), wanted, first.into()));
        }
    }

    /// Records that the path `name` in the construct `at` names `item`.
    pub(super) fn uses_item(&mut self, name: &str, at: Span, scope: &Scope, item: Span) {
        let import = name.split_once("::").and_then(|(a, _)| scope.import(a));
        let word = u32::from(import.is_some());
        self.uses_name(Site::path(at, word), scope, Some(Site::name(item)));
    }

    /// Records the import that the path `name` in the construct `at` starts with, whether the rest
    /// of the path resolves or not.
    pub(super) fn uses_import(&mut self, name: &str, at: Span, scope: &Scope) {
        let import = name.split_once("::").and_then(|(a, _)| scope.import(a));
        self.uses_name(Site::path(at, 0), scope, import);
    }

    pub(super) fn uses_name(&mut self, at: Site, scope: &Scope, declaration: Option<Site>) {
        if let Some(declaration) = declaration.filter(|_| !scope.embedded) {
            self.names.uses(at, declaration);
        }
    }

    /// Makes `binding` a name of `scope`.
    pub(super) fn bind(
        &mut self,
        scope: &mut Scope,
        binding: Binding,
        kind: NameKind,
        extent: Span,
    ) {
        if let Some(site) = binding.site.filter(|_| !scope.embedded) {
            self.names.declare(site, kind, extent);
        }
        scope.locals.push(binding);
    }

    pub(super) fn bind_generics(&mut self, generics: &Generics, scope: &mut Scope) {
        scope.locals = parameters(generics, false);
        scope.type_params = parameters(generics, true);
        for param in generics.params.iter().filter(|_| !scope.embedded) {
            let kind = match param.kind {
                ParamKind::Type => NameKind::TypeParameter,
                ParamKind::Const(_) => NameKind::Parameter,
            };
            self.names.declare(Site::name(param.span), kind, param.span);
        }
    }

    pub(super) fn bind_params(&mut self, params: &[Param], scope: &mut Scope) {
        for param in params {
            let binding = Binding::named(&param.name, param.span);
            self.bind(scope, binding, NameKind::Parameter, param.span);
        }
    }

    /// Gives what a declaration of a role just bound the place of its name.
    pub(super) fn name_binding(&mut self, scope: &mut Scope, at: Span, extent: Span) {
        if let Some(bound) = scope.locals.last_mut() {
            bound.site = Some(Site::name(at));
            if !scope.embedded {
                (self.names).declare(Site::name(at), NameKind::Local, extent);
            }
        }
    }

    pub(super) fn uses_variant(&mut self, ty: &str, variant: &str, at: Span, scope: &Scope) {
        let Lookup::Found(id) = self.lookup(ty, scope, |names| &names.types) else {
            return;
        };
        let target = self.expanded(id).filter(|target| target.exact);
        let mut variants = (target.and_then(|target| self.variants.get(&target.id)))
            .into_iter()
            .flatten();
        let declared = variants.find(|(name, _)| name == variant);
        let declared = declared.map(|(_, at)| Site::name(*at));
        let names = ty.matches("::").count() as u32 + 1;
        self.uses_name(Site::path(at, names), scope, declared);
    }

    pub(super) fn uses_primitive(&mut self, name: &str, at: Span, scope: &Scope) {
        let line = scope
            .primitives
            .iter()
            .find(|((known, _), _)| known == name);
        let line = line.map(|((_, line), _)| Site::name(*line));
        self.uses_name(Site::name(at), scope, line);
    }

    /// Records the two names of `Role.value`.
    pub(super) fn uses_role_value(&mut self, role: &Expr, value: &str, at: Span, scope: &Scope) {
        let Expr::Local { name, span } = role else {
            return;
        };
        let party = scope.roles.iter().position(|role| role == name);
        if let Some(party) = party.and_then(|id| scope.parties.get(id)) {
            self.wants(name, *span, scope, Wanted::Value);
            self.uses_name(Site::name(*span), scope, Some(Site::name(party.span)));
            self.uses_name(Site::last(at), scope, party.values.get(value).copied());
        }
    }

    /// The names that each role has when the protocol ends. A message has one declaration, which
    /// is that of the value at the role that sends it first.
    pub(super) fn parties(&self, protocol: &Source, scope: &Scope) -> Vec<Party> {
        let parties = protocol.roles.iter().map(|role| Party {
            span: role.span,
            values: HashMap::new(),
        });
        let mut parties: Vec<_> = parties.collect();
        if scope.embedded {
            return parties;
        }
        for psk in &protocol.psks {
            for holder in &psk.holders {
                let (name, at) = &psk.name;
                (parties[holder.id].values).insert(name.clone(), Site::name(*at));
            }
        }
        for instance in &protocol.instances {
            if let Lookup::Found(id) =
                self.lookup(&instance.template, scope, |names| &names.templates)
            {
                let bindings = self.templates[id].bindings().into_iter();
                let values = bindings.filter_map(|binding| Some((binding.name, binding.site?)));
                parties[instance.role].values.extend(values);
            }
        }
        let share = |parties: &mut [Party], from: usize, to: usize, name: &str| {
            if let Some(&site) = parties[from].values.get(name) {
                parties[to].values.insert(name.to_string(), site);
            }
        };
        let mut imports = Vec::new();
        for (role, item) in protocol.setup.iter().flatten() {
            if let SetupItem::Import { owner, name, .. } = item {
                imports.push((owner.id, *role, name));
            } else if let Some((name, at)) = item.named() {
                (parties[*role].values).insert(name.to_string(), Site::name(at));
            }
        }
        for _ in &protocol.roles {
            for &(from, to, name) in &imports {
                share(&mut parties, from, to, name);
            }
        }
        for action in protocol.steps.iter().flat_map(|step| &step.actions) {
            match action {
                Action::Block(block) => {
                    for local in &block.body {
                        if let Local::Declare(declaration) = local
                            && let Some(name) = declaration.name()
                        {
                            let site = Site::name(declaration.name_span());
                            parties[block.role.id].values.insert(name.clone(), site);
                        }
                    }
                }
                Action::Send(send) => share(&mut parties, send.from.id, send.to.id, &send.name),
            }
        }
        parties
    }

    fn uses_role(&mut self, role: RoleRef, scope: &Scope) {
        if let Some(name) = scope.roles.get(role.id) {
            self.wants(name, role.span, scope, Wanted::Role);
        }
        let declared = scope.parties.get(role.id);
        let declared = declared.map(|party| Site::name(party.span));
        self.uses_name(Site::name(role.span), scope, declared);
    }

    /// Records a value of a role, where the code names it outside an expression.
    fn uses_value(&mut self, role: usize, name: &str, at: Span, scope: &Scope) {
        let declared = scope.parties[role].values.get(name).copied();
        self.uses_name(Site::name(at), scope, declared);
    }

    fn uses_item_of_role(&mut self, item: &Item, scope: &Scope) {
        match item {
            SetupItem::Declare(_) => {}
            SetupItem::Import {
                owner, name, span, ..
            } => {
                self.uses_role(*owner, scope);
                self.uses_value(owner.id, name, *span, scope);
            }
            SetupItem::Copy { owner, value, .. } => {
                self.uses_role(*owner, scope);
                self.uses_value(owner.id, &value.0, value.1, scope);
            }
        }
    }

    pub(super) fn uses_of_template(&mut self, template: &Template, scope: &mut Scope) {
        let peers = template.peers.iter().map(|peer| Party {
            span: peer.span,
            values: HashMap::new(),
        });
        scope.parties = peers.collect();
        for item in &template.items {
            self.uses_item_of_role(item, scope);
        }
        for handler in &template.handlers {
            if let Trigger::Receive { from, .. } = &handler.trigger {
                self.uses_role(*from, scope);
            }
        }
    }

    /// Records the names of roles, steps and values that no expression holds.
    pub(super) fn uses_of_protocol(&mut self, protocol: &Source, scope: &Scope) {
        if scope.embedded {
            return;
        }
        for holder in protocol.psks.iter().flat_map(|psk| &psk.holders) {
            self.uses_role(*holder, scope);
        }
        for (_, item) in protocol.setup.iter().flatten() {
            self.uses_item_of_role(item, scope);
        }
        for instance in &protocol.instances {
            let template = self.lookup(&instance.template, scope, |names| &names.templates);
            for binding in &instance.bindings {
                self.uses_role(binding.to, scope);
                if let Lookup::Found(id) = template {
                    let peers = &self.templates[id].peers;
                    let peer = peers.iter().find(|peer| peer.name == binding.peer);
                    let declared = peer.map(|peer| Site::name(peer.span));
                    self.uses_name(Site::name(binding.span), scope, declared);
                }
            }
        }
        for action in protocol.steps.iter().flat_map(|step| &step.actions) {
            match action {
                Action::Block(block) => self.uses_role(block.role, scope),
                Action::Send(send) => {
                    self.uses_role(send.from, scope);
                    self.uses_role(send.to, scope);
                    self.uses_value(send.from.id, &send.name, send.span, scope);
                }
            }
        }
        for handler in &protocol.handlers {
            if let Trigger::Receive { from, .. } = &handler.trigger {
                self.uses_role(*from, scope);
            }
        }
        for role in protocol.verifies.iter().filter_map(|verify| verify.role) {
            self.uses_role(role, scope);
        }
        self.uses_of_analysis(protocol, scope);
    }

    /// Records the names in the `threat` block and the goals.
    fn uses_of_analysis(&mut self, protocol: &Source, scope: &Scope) {
        let mut roles: Vec<&Name> = Vec::new();
        let mut held: Vec<&HeldValue> = Vec::new();
        let mut steps: Vec<&Name> = Vec::new();
        if let Some(threat) = &protocol.threat {
            roles.extend(threat.sessions.iter().map(|(role, _)| role));
            roles.extend(threat.corrupt.iter().flat_map(|corrupt| &corrupt.roles));
            held.extend(threat.leaks.iter().map(|leak| &leak.value));
            steps.extend(threat.corrupt.iter().filter_map(|c| c.after_step.as_ref()));
            steps.extend(threat.leaks.iter().filter_map(|l| l.after_step.as_ref()));
        }
        let role_id = |name: &str| protocol.roles.iter().position(|role| role.name == name);
        for goal in &protocol.goals {
            match &goal.claim {
                Claim::Secrecy { value, compromise } => {
                    held.push(value);
                    steps.extend(compromise.as_ref().and_then(|c| c.after_step()));
                }
                Claim::Agreement {
                    verifier,
                    peer,
                    values,
                    ..
                } => {
                    roles.extend([verifier, peer]);
                    for name in values {
                        let parties = [verifier, peer].into_iter();
                        let mut parties = parties.filter_map(|role| role_id(&role.text));
                        let site = parties
                            .find_map(|id| scope.parties[id].values.get(&name.text).copied());
                        self.uses_name(Site::name(name.span), scope, site);
                    }
                }
                Claim::Soundness { verifier, value } => {
                    roles.push(verifier);
                    held.push(value);
                }
                Claim::ZeroKnowledge(value) => held.push(value),
                Claim::Never(_) => {}
            }
        }
        for HeldValue { role, value } in held {
            roles.push(role);
            if let Some(id) = role_id(&role.text) {
                self.uses_value(id, &value.text, value.span, scope);
            }
        }
        for role in roles {
            if let Some(id) = role_id(&role.text) {
                self.uses_role(
                    RoleRef {
                        id,
                        span: role.span,
                    },
                    scope,
                );
            }
        }
        for step in steps {
            self.wants(&step.text, step.span, scope, Wanted::Step);
            let declared = protocol.steps.iter().find(|known| known.name == step.text);
            let declared = declared.map(|known| Site::name(known.span));
            self.uses_name(Site::name(step.span), scope, declared);
        }
    }

    /// Records that the names of `scope` from `first` on can be read in `extent`.
    pub(super) fn show(&mut self, scope: &Scope, first: usize, extent: Span) {
        if !scope.embedded {
            self.names.show(&scope.locals[first..], extent);
        }
    }

    pub(super) fn show_code(&mut self, scope: &Scope, extent: Span) {
        if !scope.embedded {
            self.show_lines(scope, extent);
            self.names.show(&scope.locals, extent);
            self.names.code.push(extent);
        }
    }

    pub(super) fn show_lines(&mut self, scope: &Scope, extent: Span) {
        if scope.embedded {
            return;
        }
        let generators = match &scope.group {
            Some(Group::Declared { generators, .. }) => Some(generators.values()),
            Some(Group::Failed) | None => None,
        };
        let generators = generators.into_iter().flatten().map(|(_, at)| *at);
        let hash = scope.hash.iter().map(|(_, at)| *at);
        let primitives = scope.primitives.iter().map(|((_, at), _)| *at);
        let roles = scope.parties.iter().filter(|_| scope.global);
        let roles = roles.map(|party| party.span);
        let lines = generators.chain(hash).chain(primitives).chain(roles);
        let lines = lines.map(|at| (Site::name(at), extent));
        self.names.visible.extend(lines);
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Declaration {
    /// Where the name is written.
    pub span: Span,
    pub kind: NameKind,
    /// The construct that declares it.
    pub extent: Span,
}

/// Every name that a program resolves, by its place in the text.
#[derive(Debug, Default)]
pub struct ResolvedNames {
    /// By the start of the name.
    pub declarations: BTreeMap<usize, Declaration>,
    /// Each use with the start of its declaration, in the order of the text.
    pub uses: BTreeMap<usize, (Span, usize)>,
    pub(super) visible: Vec<(Span, Span)>,
    pub(super) code: Vec<Span>,
    pub(super) wanted: BTreeMap<usize, Wanted>,
    pub(super) selected: BTreeMap<usize, usize>,
    /// The type of each local, or `None` if it has another each time the code is checked.
    pub(super) types: BTreeMap<usize, Option<String>>,
    pub(super) values: BTreeMap<usize, String>,
}

struct Texts<'s> {
    sources: &'s SourceMap,
    tokens: HashMap<usize, OnceCell<Vec<Token<'s>>>>,
}

impl<'s> Texts<'s> {
    fn new(sources: &'s SourceMap) -> Self {
        let tokens = sources.files().map(|(base, ..)| (base, OnceCell::new()));
        Self {
            sources,
            tokens: tokens.collect(),
        }
    }

    /// The tokens of the file at `offset`, and where the file starts.
    fn at(&self, offset: usize) -> (&[Token<'s>], usize) {
        let (base, _, text) = self.sources.file(offset);
        let tokens = self.tokens[&base].get_or_init(|| scan(text).unwrap_or_default());
        (tokens, base)
    }

    fn find(&self, site: Site) -> Option<(&str, Span)> {
        let (tokens, base) = self.at(site.start as usize);
        let start = (site.start as usize).checked_sub(base)?;
        let end = (site.end as usize).checked_sub(base)?;
        let first = tokens.partition_point(|token| token.span.start < start);
        let token = match site.word {
            Word::Path(name) => path(tokens, first).nth(name as usize)?,
            Word::PathEnd(after) => {
                let names = path(tokens, first).count();
                path(tokens, first).nth(names.checked_sub(after as usize + 1)?)?
            }
            Word::Last => {
                let inside = tokens[first..].iter().take_while(|t| t.span.end <= end);
                inside.filter(|token| word(token).is_some()).last()?
            }
            Word::Bound => {
                let inside = tokens[first..].iter().take_while(|t| t.span.end <= end);
                let binds = |next: &Token| {
                    matches!(next.kind, TokenKind::Colon | TokenKind::Assign)
                        || word(next) == Some("in")
                };
                let mut pairs = inside.clone().zip(inside.skip(1));
                pairs
                    .find(|(token, next)| word(token).is_some() && binds(next))?
                    .0
            }
            Word::Alias => {
                let mut rest = tokens[first..].iter();
                rest.find(|token| word(token) == Some("as"))?;
                rest.next()?
            }
            Word::Label(field) => {
                let names = path(tokens, first).count();
                let open = after_parentheses(tokens, first) + (2 * names).checked_sub(1)?;
                labels(tokens, open).nth(field as usize)?
            }
        };
        let name = word(token)?;
        let span = Span::new(base + token.span.start, base + token.span.end);
        Some((name, span))
    }
}

pub(super) fn word<'t>(token: &'t Token<'_>) -> Option<&'t str> {
    match &token.kind {
        TokenKind::Ident(name) => Some(name),
        _ => None,
    }
}

fn after_parentheses(tokens: &[Token<'_>], first: usize) -> usize {
    let rest = tokens[first..].iter();
    first + rest.take_while(|t| t.kind == TokenKind::LParen).count()
}

/// The names of the path at `first`, whose parts `::` or a dot join.
fn path<'t, 's>(
    tokens: &'t [Token<'s>],
    first: usize,
) -> impl Iterator<Item = &'t Token<'s>> + use<'t, 's> {
    let first = after_parentheses(tokens, first);
    let names = (first..tokens.len()).step_by(2).take_while(move |&at| {
        let is_joined =
            at == first || matches!(tokens[at - 1].kind, TokenKind::ColonColon | TokenKind::Dot);
        is_joined && word(&tokens[at]).is_some()
    });
    names.map(|at| &tokens[at])
}

/// The names of the fields in the literal of a structure whose brace is at `open`.
fn labels<'t, 's>(
    tokens: &'t [Token<'s>],
    open: usize,
) -> impl Iterator<Item = &'t Token<'s>> + use<'t, 's> {
    let mut depth = 0usize;
    let inside = (open..tokens.len()).map_while(move |at| {
        match tokens[at].kind {
            TokenKind::LBrace | TokenKind::LParen | TokenKind::LBracket => depth += 1,
            TokenKind::RBrace | TokenKind::RParen | TokenKind::RBracket => depth -= 1,
            _ => {}
        }
        (depth > 0).then_some((at, depth))
    });
    let is_label = move |&(at, depth): &(usize, usize)| {
        depth == 1
            && matches!(tokens[at].kind, TokenKind::LBrace | TokenKind::Comma)
            && tokens
                .get(at + 2)
                .is_some_and(|t| t.kind == TokenKind::Colon)
    };
    inside.filter(is_label).map(|(at, _)| &tokens[at + 1])
}

impl Table {
    /// Finds each recorded name in the text. A use that the language adds, as a helper of a role
    /// has for the fields that it reads, is written nowhere and is left out.
    pub fn resolved(&self, sources: &SourceMap) -> ResolvedNames {
        let texts = Texts::new(sources);
        let mut names = ResolvedNames {
            code: self.code.clone(),
            ..ResolvedNames::default()
        };
        for &(site, kind, extent) in &self.declared {
            if let Some((_, span)) = texts.find(site) {
                let declaration = Declaration { span, kind, extent };
                names.declarations.entry(span.start).or_insert(declaration);
            }
        }
        let is_written = |at: Site| !sources.file(at.start as usize).1.starts_with("std/");
        for &(at, declaration) in self.uses.iter().filter(|(at, _)| is_written(*at)) {
            if let (Some((used, span)), Some((declared, target))) =
                (texts.find(at), texts.find(declaration))
                && used == declared
                && span != target
            {
                names.uses.insert(span.start, (span, target.start));
            }
        }
        for &(site, extent) in &self.visible {
            if let Some((_, span)) = texts.find(site) {
                names.visible.push((span, extent));
            }
        }
        for (at, structure, field) in &self.selected {
            if is_written(*at)
                && let Some((found, span)) = texts.find(*at)
                && *found == **field
            {
                names.selected.insert(span.start, structure.start);
            }
        }
        for (at, wanted, name) in &self.wanted {
            if let Some((found, span)) = texts.find(*at)
                && *found == **name
            {
                let known = names.wanted.entry(span.start).or_insert(*wanted);
                *known = (*known).max(*wanted);
            }
        }
        for (local, name, ty) in &self.types {
            if let Some((_, span)) = texts.find(*local).filter(|(found, _)| found == name) {
                let known = names.types.entry(span.start);
                known
                    .and_modify(|known| {
                        if known.as_ref() != Some(ty) {
                            *known = None;
                        }
                    })
                    .or_insert_with(|| Some(ty.clone()));
            }
        }
        for (constant, value) in &self.values {
            if let Some((_, span)) = texts.find(*constant) {
                names.values.insert(span.start, value.clone());
            }
        }
        names
    }
}
