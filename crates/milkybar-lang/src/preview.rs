pub mod counter;
mod declared;
mod element;
pub(crate) mod family;
mod goal;
pub mod group;
mod hash;
pub mod helper;
mod layout;
mod library;
mod lint;
mod offered;
mod outline;
mod parse;
mod primitive;
mod protocol;
mod psk;
mod role;
mod setup;
mod traits;
mod uses;

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::rc::Rc;

use milkybar_source::{SourceId, Stage};

use crate::ast::{
    AliasDef, Block, CertFactor, Clause, ConstDef, ConstKind, Expr, FieldDecl, FuncDef, Generics,
    ImplDef, Import, Length, ModuleScope, ParamKind, Place, Program, Stmt, StructDef, TraitDef,
    Type, TypeArg, TypeName,
};
use crate::int::IntType;
use crate::ir::{BinOp, Builtin, FieldFn, UnOp};
use crate::module::{canonical, names_in, relative};
use crate::span::{Diagnostic, SourceMap, Span};
use crate::types::Bits;
use crate::visit::visit_block;
use crate::wide::DEFAULT_INTEGER_BITS;
use crate::{RESULT, USIZE, check as checker, codes, constant, draws, events, ir};

pub use declared::ParsedFile;
pub use element::Element;
pub(crate) use family::Template;
pub use family::{Instance, MAX_ROLE_INSTANCES};
pub use goal::{
    Claim, Compromise, Corrupt, Goal, HeldValue, Leak, MAX_SESSIONS, Name, Network, Threat,
};
pub use group::{Curve, GroupLine};
pub(crate) use hash::linked as linked_hash;
pub use hash::{
    HashLine, Suite, encodes_operand, expand, hashing_functions, refuse_operand_of_another_group,
};
pub use layout::{Unformatted, format};
pub use offered::Offered;
pub use outline::{ParsedModule, Symbol, SymbolKind};
pub(crate) use primitive::{Linked, linked as linked_primitive, text};
pub use primitive::{
    Operation, Primitive, PrimitiveKind, PrimitiveLine, SEALED_WITH, failing_operation,
    text_operand,
};
pub use protocol::{
    Action, Block as RoleBlock, Handler, Local, Members, Protocol, Role, RoleRef, Send, SetupPass,
    Step, Trigger, Verify,
};
pub use psk::Psk;
pub use role::TokenRole;
pub use setup::{BindingKind, Declaration, FIELD_DRAW_EXCESS, SetupItem, draw_len};
pub use traits::{DECODED, ENCODED};
use uses::Wanted;
use uses::{Binding, Party, let_binding};
pub use uses::{Declaration as NameDeclaration, NameKind, ResolvedNames};
pub(crate) use uses::{Site, Table};

const LEGACY_TYPES: [&str; 3] = ["Scalar", "Point", "Bytes"];
const TIME: &str = "now";
const GROUP_TYPES: [&str; 2] = ["Scalar", "Point"];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FunctionId(pub usize);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Function {
    pub id: FunctionId,
    pub module: String,
    pub name: String,
    /// The name in the typed program, which an instance extends with its arguments.
    pub ir_name: String,
    pub public: bool,
    /// Whether it has type or constant parameters, so that only its instances can run.
    pub generic: bool,
    pub span: Span,
    pub rejects: Option<Span>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Caller {
    Function(String),
    Test(String),
    Property(String),
    Protocol(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CallEdge {
    pub caller: Caller,
    pub target: FunctionId,
    pub span: Span,
}

#[derive(Debug)]
pub struct Checked {
    pub functions: Vec<Function>,
    pub calls: Vec<CallEdge>,
    pub protocol: Option<Protocol>,
    pub program: ir::Program,
    pub properties: Vec<ir::FuncDef>,
    imported_tests: Vec<ir::TestDef>,
    imported_properties: Vec<ir::FuncDef>,
    fields: Vec<FieldDecl>,
    aliases: Vec<AliasDef>,
    structs: Vec<StructDef>,
    consts: Vec<ConstDef>,
    funcs: Vec<FuncDef>,
    traits: Vec<TraitDef>,
    impls: Vec<ImplDef>,
    scopes: Vec<ModuleScope>,
    instances: Vec<checker::NamedInstance>,
    operations: checker::Operations,
    max_integer_bits: u64,
}

impl Checked {
    /// The declaration of `function`, a function of the typed program.
    pub fn declaration(&self, function: &ir::FuncDef) -> Option<&Function> {
        let name = function.declared_name();
        self.functions.iter().find(|f| f.ir_name == name)
    }

    /// Whether the language supplies `function`: an instance of a library function or a comparison
    /// of parts, which no module declares, or a function that only an operator calls.
    pub fn is_supplied(&self, function: &ir::FuncDef) -> bool {
        if let Some(declared) = self.declaration(function) {
            return declared.module == traits::ALGEBRA;
        }
        let name = function.declared_name();
        let item = name.strip_prefix("std::").unwrap_or(name);
        library::Function::ALL.iter().any(|f| f.name() == item) || name.starts_with('<')
    }

    /// The interface of `std/algebra.mb` and its item that each function implements, by the name of
    /// its declaration.
    pub fn interfaces(&self) -> HashMap<&str, (&str, &str)> {
        let implemented = self.funcs.iter().filter_map(|f| {
            let (interface, _) = self.impls[f.owner?].of.as_ref()?;
            let interface = interface
                .strip_prefix(traits::ALGEBRA)?
                .strip_prefix("::")?;
            let (_, item) = f.name.rsplit_once("::")?;
            Some((f.name.as_str(), (interface, item)))
        });
        implemented.collect()
    }

    /// The names of the generic items, which the typed program has only as instances.
    pub fn generic_items(&self) -> impl Iterator<Item = &str> {
        let structs = self.structs.iter().map(|s| (&s.name, &s.generics));
        let funcs = self.funcs.iter().map(|f| (&f.name, &f.generics));
        (structs.chain(funcs))
            .filter(|(_, generics)| !generics.is_empty())
            .map(|(name, _)| name.as_str())
    }

    /// The program with each root property as a further function of its inputs.
    pub fn with_properties(&self) -> Cow<'_, ir::Program> {
        let mut program = Cow::Borrowed(&self.program);
        if !self.properties.is_empty() {
            (program.to_mut().funcs).extend_from_slice(&self.properties);
        }
        program
    }

    /// The program with the tests and properties of every module, for checks that run nothing.
    pub fn audited(&self) -> Cow<'_, ir::Program> {
        let mut program = self.with_properties();
        if !self.imported_properties.is_empty() || !self.imported_tests.is_empty() {
            let all = program.to_mut();
            all.funcs.extend_from_slice(&self.imported_properties);
            all.tests.extend_from_slice(&self.imported_tests);
        }
        program
    }

    /// The releases in the tests and properties of imported modules. Nothing in the root can run
    /// or call them.
    pub fn imported_releases(&self) -> HashSet<Span> {
        let tests = self.imported_tests.iter().map(|test| &test.body);
        let properties = (self.imported_properties.iter()).map(|property| &property.body);
        let mut releases = HashSet::new();
        for body in tests.chain(properties) {
            visit_block(body, &mut |e| {
                if let ir::Expr::Declassify { span, .. } = e {
                    releases.insert(*span);
                }
            });
        }
        releases
    }

    /// Type-checks `structs` and `funcs` as if the module declared them after its own items.
    pub fn with_items(
        &self,
        structs: Vec<StructDef>,
        funcs: Vec<FuncDef>,
    ) -> Result<ir::Program, Vec<Diagnostic>> {
        let program = Program {
            fields: self.fields.clone(),
            aliases: self.aliases.clone(),
            structs: self.structs.iter().cloned().chain(structs).collect(),
            consts: self.consts.clone(),
            funcs: self.funcs.iter().cloned().chain(funcs).collect(),
            tests: Vec::new(),
            traits: self.traits.clone(),
            impls: self.impls.clone(),
            scopes: self.scopes.clone(),
        };
        let mut program = checker::check_again(
            &program,
            &self.program,
            &self.instances,
            self.operations.clone(),
            self.max_integer_bits,
        )?;
        program.operator_calls.extend(&self.program.operator_calls);
        Ok(program)
    }
}

#[derive(Debug)]
pub struct Loaded {
    pub sources: SourceMap,
    pub checked: Result<Checked, Vec<Diagnostic>>,
    /// The program, if `checked` only fails because `random` is part of a larger expression. Each
    /// such draw is a `let` of its own that [`is_misplaced_draw`] recognises by its name. In a step
    /// it stands before the item that contains it, and elsewhere before every other item.
    pub with_misplaced_draws: Option<Checked>,
    /// How many tests the root declares, or none if it does not parse.
    pub root_tests: usize,
    /// How many properties the root declares, or none if it does not parse.
    pub root_properties: usize,
    /// The modules that parsed, in the order they were reached.
    pub modules: Vec<ParsedModule>,
    /// The calls that no `CallEdge` holds: those in constants and in role templates, and in the
    /// tests, the properties and the protocol of an imported module.
    pub other_calls: Vec<(FunctionId, Span)>,
    /// The functions and calls of a program that is not `checked`, if its names resolved.
    resolved: Option<(Vec<Function>, Vec<CallEdge>)>,
    unparsed: HashSet<SourceId>,
    names: Table,
}

impl Loaded {
    /// What each name of the files means, for every name that resolved. Errors elsewhere hide none
    /// of them, and a module that does not parse has none.
    pub fn names(&self) -> ResolvedNames {
        self.names.resolved(&self.sources)
    }

    /// The functions and the calls to them, or none if a module did not parse or an import, an
    /// item or a call did not resolve. A type error does not hide them.
    pub fn resolved(&self) -> Option<(&[Function], &[CallEdge])> {
        if let Some(checked) = self
            .checked
            .as_ref()
            .ok()
            .or(self.with_misplaced_draws.as_ref())
        {
            return Some((&checked.functions, &checked.calls));
        }
        (self.resolved.as_ref()).map(|(functions, calls)| (&functions[..], &calls[..]))
    }

    pub fn stage(&self, diagnostic: &Diagnostic) -> Stage {
        let file = self.sources.file_id(diagnostic.span.start);
        if file.is_some_and(|file| self.unparsed.contains(&file)) {
            return Stage::Parse;
        }
        stage_after_parsing(diagnostic.code)
    }
}

pub fn stage_after_parsing(code: &str) -> Stage {
    match code {
        codes::DUPLICATE
        | codes::BUILTIN_REDEFINED
        | codes::UNKNOWN_NAME
        | codes::RECURSION
        | codes::IMPORT_NOT_FOUND
        | codes::UNREADABLE_FILE
        | codes::IMPORT_CYCLE
        | codes::IMPORT_PATH
        | codes::PRIVATE_ITEM
        | codes::PRIVATE_IN_PUBLIC
        | codes::UNUSED_IMPORT
        | codes::UNUSED_ITEM
        | codes::DUPLICATE_MODULE
        | codes::GROUP_CONFLICT
        | codes::GROUP_DECL
        | codes::UNKNOWN_SCHEME
        | codes::ONE_HASH
        | codes::PRIMITIVE_TYPE
        | codes::PSK_DECL
        | codes::UNKNOWN_HOLDER
        | codes::SESSION_COUNTS
        | codes::GOAL_UNCHECKABLE
        | codes::SECRECY_OF_PUBLIC => Stage::Resolve,
        codes::EFFECT | codes::BAD_STATE | codes::BAD_SET => Stage::Effects,
        codes::QUALIFIER | codes::DECLASSIFY_REASON => Stage::Type,
        code if codes::is_secrecy(code) => Stage::Secrecy,
        _ => Stage::Type,
    }
}

#[derive(Clone, Copy)]
enum Op {
    Assert(Span),
    Call(FunctionId),
    /// A call at this place that the checker resolves by a type.
    Member(Span),
}

#[derive(Default)]
struct Names {
    functions: HashMap<String, FunctionId>,
    types: HashMap<String, usize>,
    consts: HashMap<String, usize>,
    traits: HashMap<String, usize>,
    templates: HashMap<String, usize>,
    /// The private items that a warning can report.
    private: HashMap<String, usize>,
    /// Whether this module or one that it imports has a trait or an implementation.
    has_members: bool,
}

enum Group {
    Declared {
        curve: Curve,
        module: usize,
        generators: HashMap<String, (String, Span)>,
    },
    Failed,
}

struct Scope<'a> {
    path: &'a str,
    names: &'a Names,
    aliases: &'a HashMap<String, Option<usize>>,
    imports: &'a [(String, Span, bool)],
    embedded: bool,
    group: Option<Group>,
    hash: Option<group::Name>,
    primitives: Vec<(group::Name, PrimitiveKind)>,
    /// Where the initializer of the binding being linked is.
    initializer: Option<Span>,
    /// The module of `Counter`, if that name means its type here.
    counter: Option<usize>,
    locals: Vec<Binding>,
    type_params: Vec<Binding>,
    /// Why the clause being linked cannot name `result`, if it cannot.
    no_result: Option<&'static str>,
    roles: Vec<String>,
    parties: Vec<Party>,
    global: bool,
    in_handler: bool,
}

impl Scope<'_> {
    fn leave(&mut self) {
        self.locals.clear();
        self.type_params.clear();
    }

    fn role_value(&self, base: &Expr, value: &str) -> Option<String> {
        let Expr::Local { name, .. } = base else {
            return None;
        };
        let hidden = || self.local(name).is_some() || self.names.consts.contains_key(name);
        (self.roles.contains(name) && (self.global || !hidden())).then(|| format!("{name}.{value}"))
    }

    fn group_types(&self, name: &str) -> Option<&Group> {
        self.group.as_ref().filter(|_| GROUP_TYPES.contains(&name))
    }

    fn declares(&self, name: &str) -> bool {
        self.names.functions.contains_key(name)
            || self.names.types.contains_key(name)
            || self.names.consts.contains_key(name)
            || self.aliases.contains_key(name)
    }

    fn primitive(&self, name: &str) -> Option<PrimitiveKind> {
        let declared = self.primitives.iter().find(|((known, _), _)| known == name);
        let is_hidden = self.local(name).is_some();
        declared.map(|(_, kind)| *kind).filter(|_| !is_hidden)
    }

    fn curve(&self) -> Option<Curve> {
        match self.group.as_ref()? {
            Group::Declared { curve, .. } => Some(*curve),
            Group::Failed => None,
        }
    }

    fn generator(&self, name: &str) -> Option<&(String, Span)> {
        match self.group.as_ref()? {
            Group::Declared { generators, .. } => generators.get(name),
            Group::Failed => None,
        }
    }
}

enum Lookup<T> {
    Found(T),
    FailedImport,
    Unknown,
}

#[derive(Clone, Copy)]
struct Target {
    id: usize,
    exact: bool,
}

#[derive(Clone, Copy)]
enum ItemKind {
    Constant,
    Field,
    Struct,
    Enum,
    Vector,
    Distinct,
    Trait,
    Alias(Option<Target>),
}

struct Item {
    name: String,
    ir_name: String,
    public: bool,
    kind: ItemKind,
    span: Span,
}

const MISPLACED_DRAW: &str = "random@";

pub fn is_misplaced_draw(name: &str) -> bool {
    name.starts_with(MISPLACED_DRAW)
}

struct MisplacedDraw {
    name: String,
    ty: Type,
    ty_span: Span,
    span: Span,
    /// Where K1 reports it, if that is not the initializer around it.
    site: Option<Span>,
}

struct Loader<R> {
    root: String,
    max_integer_bits: u64,
    resolve: R,
    sources: SourceMap,
    modules: Vec<Names>,
    types: Vec<Item>,
    consts: Vec<Item>,
    traits: Vec<Item>,
    /// The variants of each enum.
    variants: HashMap<usize, Vec<group::Name>>,
    /// The calls that the checker resolves by a type.
    members: Vec<(Option<Caller>, Span)>,
    functions: Vec<Function>,
    library_used: [bool; library::ITEMS.len()],
    library_calls: [(String, bool); library::Function::ALL.len()],
    generics: HashMap<String, Rc<[ParamKind]>>,
    mentions: HashMap<usize, Vec<usize>>,
    ops: Vec<Vec<Op>>,
    calls: Vec<CallEdge>,
    other_calls: Vec<(FunctionId, Span)>,
    program: Program,
    properties: Vec<FuncDef>,
    templates: Vec<Template>,
    protocols: Vec<Protocol<Stmt, Type, Expr>>,
    root_tests: usize,
    root_properties: usize,
    root_protocol: bool,
    parsed: Vec<ParsedModule>,
    done: HashMap<String, Option<usize>>,
    stack: Vec<String>,
    unparsed: HashSet<SourceId>,
    errors: Vec<Diagnostic>,
    unsupported: Vec<Diagnostic>,
    draws: Vec<MisplacedDraw>,
    hoisted: Vec<(usize, Declaration<Stmt, Type>)>,
    misplaced: Vec<Diagnostic>,
    hashes: bool,
    lints: lint::Lints,
    names: Table,
}

/// The role of every token of one module, whose imports are not read. The scanner numbers the
/// tokens, and the end of the file is the last one.
pub fn token_roles(source: &str) -> Result<Vec<TokenRole>, Vec<Diagnostic>> {
    parse::parse(source, 0).map(|module| module.roles)
}

/// The imports of one module in source order. None of them is read.
pub fn imports(source: &str) -> Result<Vec<Import>, Vec<Diagnostic>> {
    parse::parse(source, 0).map(|module| module.imports)
}

#[cfg(test)]
pub(crate) fn functions(source: &str) -> Result<Vec<FuncDef>, Vec<Diagnostic>> {
    parse::parse(source, 0).map(|module| module.funcs)
}

/// What there is at the path of a module.
pub enum ModuleText {
    Found(String),
    Missing,
    /// A file that cannot be read, and why.
    Unreadable(String),
}

impl From<Option<String>> for ModuleText {
    fn from(text: Option<String>) -> Self {
        text.map_or(Self::Missing, Self::Found)
    }
}

pub fn check(root: &str, mut source: impl FnMut(&str) -> Option<String>) -> Loaded {
    check_within(root, DEFAULT_INTEGER_BITS, |path| source(path).into())
}

/// Checks a module under a profile that allows integers of `max_integer_bits`.
pub fn check_within(
    root: &str,
    max_integer_bits: u64,
    source: impl FnMut(&str) -> ModuleText,
) -> Loaded {
    let mut loader = Loader {
        root: root.to_string(),
        max_integer_bits,
        resolve: source,
        sources: SourceMap::default(),
        modules: Vec::new(),
        types: library::ITEMS.map(library_type).into(),
        consts: Vec::new(),
        traits: Vec::new(),
        variants: library::ITEMS
            .iter()
            .map(|item| item.variant_names())
            .enumerate()
            .collect(),
        members: Vec::new(),
        functions: Vec::new(),
        library_used: [false; library::ITEMS.len()],
        library_calls: library::Function::ALL.map(|f| (f.name().to_string(), false)),
        generics: HashMap::new(),
        mentions: HashMap::new(),
        ops: Vec::new(),
        calls: Vec::new(),
        other_calls: Vec::new(),
        program: Program {
            fields: Vec::new(),
            aliases: Vec::new(),
            structs: Vec::new(),
            consts: Vec::new(),
            funcs: Vec::new(),
            tests: Vec::new(),
            traits: Vec::new(),
            impls: Vec::new(),
            scopes: Vec::new(),
        },
        properties: Vec::new(),
        templates: Vec::new(),
        protocols: Vec::new(),
        root_tests: 0,
        root_properties: 0,
        root_protocol: false,
        parsed: Vec::new(),
        done: HashMap::new(),
        stack: Vec::new(),
        unparsed: HashSet::new(),
        errors: Vec::new(),
        unsupported: Vec::new(),
        draws: Vec::new(),
        hoisted: Vec::new(),
        misplaced: Vec::new(),
        hashes: false,
        lints: lint::Lints::default(),
        names: Table::default(),
    };
    loader.load(root.to_string(), Span::new(0, 0));
    loader.finish()
}

impl<R: FnMut(&str) -> ModuleText> Loader<R> {
    fn load(&mut self, path: String, at: Span) -> Option<usize> {
        if let Some(&loaded) = self.done.get(&path) {
            return loaded;
        }
        if self.stack.contains(&path) {
            self.errors.push(Diagnostic::error(
                codes::IMPORT_CYCLE,
                format!("import cycle through `{path}`"),
                at,
            ));
            return None;
        }
        let (code, message) = match (self.resolve)(&path) {
            ModuleText::Found(text) => return self.load_text(path, &text, at),
            ModuleText::Missing => (
                codes::IMPORT_NOT_FOUND,
                format!("import not found: `{path}`"),
            ),
            ModuleText::Unreadable(why) => (codes::UNREADABLE_FILE, why),
        };
        self.errors.push(Diagnostic::error(code, message, at));
        None
    }

    fn load_text(&mut self, path: String, text: &str, at: Span) -> Option<usize> {
        self.lints.load(&self.sources, &path, text, at);
        let base = self.sources.add(&path, text);
        let mut parsed = match parse::parse(text, base) {
            Ok(parsed) => parsed,
            Err(errors) => {
                self.errors.extend(errors);
                self.unparsed.extend(self.sources.file_id(base));
                self.done.insert(path, None);
                return None;
            }
        };
        if self.stack.is_empty() {
            self.name_library(&parsed);
        }
        let embedded = path.starts_with("std/");
        let module = ParsedModule::new(&path, &parsed);
        self.names.declare_items(&module, &parsed, embedded);
        self.parsed.push(module);
        self.unsupported.append(&mut parsed.unsupported);
        self.errors.append(&mut parsed.misnamed);
        let is_function = |name: &str| parsed.funcs.iter().any(|f| f.name == name);
        let expanded = helper::expand(
            std::mem::take(&mut parsed.helpers),
            parsed.protocol.as_mut(),
            &mut parsed.templates,
            is_function,
        );
        self.errors.extend(expanded.errors);
        if !embedded {
            self.names.show_helpers(expanded.shared);
        }
        parsed.funcs.extend(expanded.funcs);
        parsed.structs.extend(expanded.structs);
        self.hashes |= parsed.hashes;
        self.stack.push(path.clone());
        let mut aliases = HashMap::new();
        let mut imports = Vec::new();
        for import in std::mem::take(&mut parsed.imports) {
            let module = match canonical(&path, &import.path) {
                Ok(target)
                    if [counter::MODULE, hash::WITHOUT_GROUP].contains(&target.as_str())
                        && !path.starts_with("std/") =>
                {
                    let message =
                        format!("an import of `{target}` is not supported in the Preview subset");
                    let help = if target == counter::MODULE {
                        "a protocol uses the type `Counter` without an import"
                    } else {
                        "a protocol calls `hash` without an import"
                    };
                    self.errors.push(
                        Diagnostic::error(codes::UNSUPPORTED, message, import.span).with_help(help),
                    );
                    None
                }
                Ok(target) => self.load(target, import.span),
                Err(reason) => {
                    self.errors
                        .push(Diagnostic::error(codes::IMPORT_PATH, reason, import.span));
                    None
                }
            };
            // A module with members changes what its importer means without being named.
            let has_members = module.is_some_and(|module| self.modules[module].has_members);
            imports.push((import.alias.clone(), import.span, !has_members));
            aliases.insert(import.alias, module);
        }
        let mut parsed_protocol = parsed.protocol;
        let group_module = match &parsed_protocol {
            Some(Protocol { groups, .. }) => match group::check(groups) {
                Ok(()) => Curve::of(groups).and_then(|curve| {
                    let module = self.load(curve.module().to_string(), groups[0].span)?;
                    Some((curve, module))
                }),
                Err(error) => {
                    self.errors.push(error);
                    None
                }
            },
            None => None,
        };
        let counter_module = (parsed_protocol.iter().map(|protocol| protocol.span))
            .chain(parsed.templates.iter().map(|template| template.span))
            .find(|_| parsed.counters)
            .and_then(|at| self.load(counter::MODULE.to_string(), at));
        if let Some(protocol) = &parsed_protocol {
            self.errors.extend(hash::check(&protocol.hashes));
            self.load_primitives(&protocol.primitives);
            self.refuse_hash_functions(&parsed.funcs);
            if protocol.groups.is_empty() && self.hashes && self.stack.len() == 1 {
                self.load(hash::WITHOUT_GROUP.to_string(), protocol.span);
            }
        }
        self.stack.pop();
        let is_root = self.stack.is_empty();

        let mut names = Names::default();
        for (id, template) in (self.templates.len()..).zip(&parsed.templates) {
            names.templates.insert(template.name.clone(), id);
        }
        let library = library::ITEMS.iter().enumerate();
        (names.types).extend(library.map(|(id, item)| (item.name.to_string(), id)));
        let fields = parsed.fields.iter();
        let fields = fields.map(|f| (&f.name, f.public, ItemKind::Field, f.span));
        let structs = parsed.structs.iter().map(|s| {
            let kind = if s.distinct {
                ItemKind::Distinct
            } else if !s.variants.is_empty() {
                ItemKind::Enum
            } else {
                ItemKind::Struct
            };
            (&s.name, s.public, kind, s.span)
        });
        let named = parsed.aliases.iter();
        let named = named.map(|a| (&a.name, a.public, ItemKind::Alias(None), a.span));
        let first_struct = self.types.len() + parsed.fields.len();
        for (at, s) in parsed.structs.iter().enumerate() {
            if !s.variants.is_empty() {
                let named = parsed.variants.iter().find(|(name, _)| *name == s.span);
                let variants = named.map_or_else(Vec::new, |(_, variants)| variants.clone());
                self.variants.insert(first_struct + at, variants);
            }
        }
        for (name, public, kind, span) in fields.chain(structs).chain(named) {
            names.types.insert(name.clone(), self.types.len());
            self.types.push(Item {
                name: name.clone(),
                ir_name: self.ir_name(&path, name),
                public,
                kind,
                span,
            });
        }
        for c in &parsed.consts {
            names.consts.insert(c.name.clone(), self.consts.len());
            self.consts.push(Item {
                name: c.name.clone(),
                ir_name: self.ir_name(&path, &c.name),
                public: c.public,
                kind: ItemKind::Constant,
                span: c.span,
            });
        }
        names.has_members = !parsed.traits.is_empty()
            || !parsed.impls.is_empty()
            || (aliases.values().flatten()).any(|&module| self.modules[module].has_members);
        let curve = group_module.map(|(curve, _)| curve);
        self.declare_traits(&path, (base, curve), &parsed.traits, &mut names, &aliases);
        for f in &parsed.funcs {
            let id = FunctionId(self.functions.len());
            names.functions.insert(f.name.clone(), id);
            self.functions.push(Function {
                id,
                module: path.clone(),
                name: f.name.clone(),
                ir_name: self.ir_name(&path, &f.name),
                public: f.public,
                generic: !f.generics.is_empty(),
                span: f.span,
                rejects: None,
            });
        }
        if !is_root && (self.root.starts_with("std/") || !path.starts_with("std/")) {
            let private = (self.lints).declare(&parsed.structs, &parsed.consts, &parsed.funcs);
            names.private.extend(private);
            if path == traits::ALGEBRA {
                for name in checker::IMPLICIT_CALLS {
                    if let Some(&item) = names.private.get(name) {
                        self.lints.keep(item);
                    }
                }
            }
        }
        let structs = parsed.structs.iter().map(|s| (&s.name, &s.generics));
        let funcs = parsed.funcs.iter().map(|f| (&f.name, &f.generics));
        for (name, generics) in structs.chain(funcs).filter(|(_, g)| !g.is_empty()) {
            let kinds = generics.params.iter().map(|p| p.kind).collect();
            self.generics.insert(self.ir_name(&path, name), kinds);
        }

        let scope = &mut Scope {
            path: &path,
            names: &names,
            aliases: &aliases,
            imports: &imports,
            embedded,
            group: None,
            hash: None,
            primitives: Vec::new(),
            initializer: None,
            counter: None,
            locals: Vec::new(),
            type_params: Vec::new(),
            no_result: None,
            roles: Vec::new(),
            parties: Vec::new(),
            global: false,
            in_handler: false,
        };
        if let Some(protocol) = &parsed_protocol {
            if !protocol.groups.is_empty() {
                scope.group = Some(match group_module {
                    Some(found) => self.group(found, protocol, scope),
                    None => Group::Failed,
                });
            }
            scope.hash = self.declared_hash(protocol, scope);
        }
        for alias in &parsed.aliases {
            let id = names.types[&alias.name];
            self.types[id].kind = ItemKind::Alias(self.alias_target(&alias.ty, scope));
            let mut mentioned = Vec::new();
            names_in(&alias.ty, &|_, _| true, &mut mentioned);
            let mentioned = mentioned.into_iter().filter_map(|name| {
                match self.lookup(name, scope, |n| &n.types) {
                    Lookup::Found(id) => Some(id),
                    Lookup::FailedImport | Lookup::Unknown => None,
                }
            });
            let mentioned = mentioned.collect();
            self.mentions.insert(id, mentioned);
        }
        for mut alias in parsed.aliases {
            let exported = alias.public && !is_root;
            self.link_type(&mut alias.ty, alias.ty_span, scope, exported);
            alias.name = self.ir_name(&path, &alias.name);
            self.program.aliases.push(alias);
        }
        for mut field in parsed.fields {
            self.link_expr(&mut field.modulus, scope, None, &mut Vec::new());
            self.link_certificate(&mut field.cert, scope);
            field.name = self.ir_name(&path, &field.name);
            self.program.fields.push(field);
        }
        self.lints.linked(None);
        let counter = counter_module.filter(|_| !scope.declares(counter::NAME));
        for mut s in parsed.structs {
            scope.counter = counter.filter(|_| helper::is_linked(&s.name));
            self.link_generics(&mut s.generics, scope, s.public && !is_root);
            for (_, ty, at) in &mut s.fields {
                self.link_type(ty, *at, scope, s.public && !is_root);
            }
            scope.leave();
            self.lints.linked(names.private.get(&s.name));
            s.name = self.ir_name(&path, &s.name);
            self.program.structs.push(s);
        }
        for mut c in parsed.consts {
            if c.ty.is_named(USIZE) && !scope.names.types.contains_key(USIZE) {
                self.link_constant(&mut c.value, scope);
            } else {
                self.link_type(&mut c.ty, c.span, scope, c.public && !is_root);
                self.link_expr(&mut c.value, scope, None, &mut Vec::new());
            }
            self.lints.linked(names.private.get(&c.name));
            c.name = self.ir_name(&path, &c.name);
            self.program.consts.push(c);
        }
        for mut f in parsed.funcs {
            let exported = f.public && !is_root;
            scope.counter = counter.filter(|_| helper::is_linked(&f.name));
            self.link_generics(&mut f.generics, scope, exported);
            self.link_function(&mut f, scope, exported);
            self.lints.linked(names.private.get(&f.name));
            f.name = self.ir_name(&path, &f.name);
            self.program.funcs.push(f);
        }
        for def in parsed.traits {
            self.link_trait(def, scope, is_root);
        }
        for imp in parsed.impls {
            self.link_impl(imp, scope, is_root);
        }
        if is_root {
            self.root_tests = parsed.tests.len();
            self.root_properties = parsed.properties.len();
        }
        for mut property in parsed.properties {
            let caller = is_root.then(|| Caller::Property(property.name.clone()));
            for p in &mut property.params {
                self.link_type(&mut p.ty, p.span, scope, false);
            }
            self.bind_params(&property.params, scope);
            let code = match property.body.stmts.first() {
                Some(Stmt::If { cond, .. }) if property.ret == Type::Bool => {
                    Span::new(cond.span().start, property.body.span.end)
                }
                _ => property.body.span,
            };
            self.show_code(scope, code);
            self.link_block(&mut property.body, scope, caller.as_ref(), &mut Vec::new());
            scope.locals.clear();
            property.name = self.ir_name(&path, &property.name);
            self.properties.push(property);
        }
        for mut test in parsed.tests {
            let caller = is_root.then(|| Caller::Test(test.name.clone()));
            self.show_code(scope, test.body.span);
            self.link_block(&mut test.body, scope, caller.as_ref(), &mut Vec::new());
            self.program.tests.push(test);
        }
        scope.counter = counter;
        for template in parsed.templates {
            self.link_template(template, scope);
        }
        parsed_protocol = parsed_protocol.filter(|p| p.groups.is_empty() || group_module.is_some());
        if let Some(mut protocol) = parsed_protocol {
            scope.primitives = self.declared_primitives(&protocol, scope);
            let caller = is_root.then(|| Caller::Protocol(protocol.name.clone()));
            scope.roles = protocol.roles.iter().map(|r| r.name.clone()).collect();
            scope.parties = self.parties(&protocol, scope);
            self.uses_of_protocol(&protocol, scope);
            let mut bindings = vec![Vec::new(); protocol.roles.len()];
            let mut code = vec![Vec::new(); protocol.roles.len()];
            let mut sent = code.clone();
            for psk in &mut protocol.psks {
                let (name, at) = &psk.name;
                self.keep_generator(name, *at, scope);
                self.show_lines(scope, psk.extent);
                self.link_type(&mut psk.ty, psk.ty_span, scope, false);
                for holder in &psk.holders {
                    bindings[holder.id].push(Binding::named(name, *at));
                }
            }
            for (role, item) in protocol.setup.iter_mut().flatten() {
                std::mem::swap(&mut scope.locals, &mut bindings[*role]);
                code[*role].push(item.extent());
                self.link_role_item(item, *role, scope, caller.as_ref());
                std::mem::swap(&mut scope.locals, &mut bindings[*role]);
            }
            for instance in &mut protocol.instances {
                let template = self.link_instance(instance, scope);
                bindings[instance.role] = template.map_or_else(Vec::new, Template::bindings);
            }
            let mut hoisted = std::mem::take(&mut self.hoisted);
            for action in protocol.steps.iter_mut().flat_map(|s| &mut s.actions) {
                match action {
                    Action::Block(block) => {
                        let role = block.role.id;
                        std::mem::swap(&mut scope.locals, &mut bindings[role]);
                        for mut local in std::mem::take(&mut block.body) {
                            match &mut local {
                                Local::Declare(declaration) => {
                                    self.link_declaration(
                                        declaration,
                                        role,
                                        scope,
                                        caller.as_ref(),
                                    );
                                }
                                Local::Compute(stmt) => {
                                    self.link_computation(stmt, role, scope, caller.as_ref());
                                }
                            }
                            let draws = self.hoisted.drain(..);
                            (block.body).extend(draws.map(|(_, draw)| Local::Declare(draw)));
                            block.body.push(local);
                        }
                        code[role].push(block.extent);
                        std::mem::swap(&mut scope.locals, &mut bindings[role]);
                    }
                    Action::Send(send) => {
                        if scope.generator(&send.name).is_some() {
                            self.errors.push(
                                Diagnostic::error(
                                    codes::EFFECT,
                                    format!("the generator `{}` cannot be sent", send.name),
                                    send.span,
                                )
                                .with_help("every role knows the generators of the protocol"),
                            );
                        }
                        self.wants(&send.name, send.span, scope, Wanted::Local);
                        sent[send.from.id].push(send.span);
                        let received = &scope.parties[send.to.id].values;
                        bindings[send.to.id].push(match received.get(&send.name) {
                            Some(&site) => Binding::new(&send.name, site, send.span.end),
                            None => Binding::unwritten(&send.name),
                        });
                    }
                }
            }
            for handler in &mut protocol.handlers {
                scope.locals.clone_from(&bindings[handler.role]);
                code[handler.role].push(handler.extent);
                self.link_handler(handler, scope, caller.as_ref());
            }
            for verify in &protocol.verifies {
                if let Some(role) = verify.role {
                    code[role.id].push(verify.extent);
                }
            }
            for ((bindings, code), sent) in bindings.iter().zip(code).zip(&sent) {
                self.show_role(scope, bindings, code, sent);
            }
            for verify in &mut protocol.verifies {
                scope.global = verify.role.is_none();
                if let Some(role) = verify.role {
                    scope.locals.clone_from(&bindings[role.id]);
                } else {
                    scope.locals.clear();
                    self.show_code(scope, verify.extent);
                }
                let role = verify.role.map_or(0, |role| role.id);
                for stmt in &mut verify.asserts {
                    self.link_computation(stmt, role, scope, caller.as_ref());
                }
            }
            scope.global = true;
            scope.locals.clear();
            for goal in &mut protocol.goals {
                if let Claim::Never(stmt) = &mut goal.claim {
                    self.show_code(scope, stmt.span());
                    self.link_computation(stmt, 0, scope, caller.as_ref());
                }
            }
            hoisted.append(&mut self.hoisted);
            let hoisted = hoisted.into_iter();
            (protocol.setup).insert(
                0,
                (hoisted.map(|(role, draw)| (role, SetupItem::Declare(draw)))).collect(),
            );
            self.root_protocol = is_root;
            self.protocols.push(protocol);
        }

        self.lints.end_module(&imports);
        let id = self.modules.len();
        names.types.retain(|_, id| *id >= library::ITEMS.len());
        self.modules.push(names);
        self.done.insert(path, Some(id));
        Some(id)
    }

    fn group(
        &mut self,
        (curve, module): (Curve, usize),
        protocol: &Protocol<Stmt, Type, Expr>,
        scope: &Scope,
    ) -> Group {
        for name in GROUP_TYPES.into_iter().filter(|name| scope.declares(name)) {
            self.errors.push(
                Diagnostic::error(
                    codes::DUPLICATE,
                    format!("`{name}` is already defined in this module"),
                    protocol.groups[0].span,
                )
                .with_help(format!(
                    "a `group` line gives the protocol the type `{name}`"
                )),
            );
        }
        let mut generators = HashMap::new();
        let named = protocol.groups.iter().filter_map(|g| g.generator.as_ref());
        for (index, (name, at)) in named.enumerate() {
            if is_reserved(name) {
                self.errors.push(Diagnostic::error(
                    codes::BUILTIN_REDEFINED,
                    format!("`{name}` is a built-in and cannot name a generator"),
                    *at,
                ));
                continue;
            }
            let constant = group::constant(curve, index, &self.ir_name(scope.path, name));
            let used = scope.declares(name)
                || protocol.declares(name)
                || (generators.insert(name.clone(), (constant.clone(), *at))).is_some();
            if used {
                self.errors.push(Diagnostic::error(
                    codes::DUPLICATE,
                    format!("`{name}` is already defined"),
                    *at,
                ));
            } else if index > 0 {
                self.program.consts.push(ConstDef {
                    public: false,
                    name: constant,
                    ty: Type::Named(curve.item("Point").into()),
                    value: group::derived(curve, index, name, *at),
                    span: *at,
                });
            }
        }
        Group::Declared {
            curve,
            module,
            generators,
        }
    }

    fn keep_generator(&mut self, name: &str, at: Span, scope: &Scope) {
        let taken = if scope.generator(name).is_some() {
            "a generator"
        } else if scope.hash.as_ref().is_some_and(|(known, _)| known == name) {
            "the hash"
        } else if scope.primitives.iter().any(|((known, _), _)| known == name) {
            "a primitive"
        } else {
            return;
        };
        let message = format!("`{name}` is {taken} of the protocol");
        (self.errors).push(Diagnostic::error(codes::DUPLICATE, message, at));
    }

    fn link_generics(&mut self, generics: &mut Generics, scope: &mut Scope, exported: bool) {
        self.bind_generics(generics, scope);
        for param in &mut generics.params {
            self.link_bounds(&mut param.bounds, scope, exported);
        }
        for predicate in &mut generics.predicates {
            self.link_constant(&mut predicate.lhs, scope);
            self.link_constant(&mut predicate.rhs, scope);
        }
    }

    /// Links a function whose parameters are in `scope`, which this leaves.
    fn link_function(&mut self, f: &mut FuncDef, scope: &mut Scope, exported: bool) {
        let caller = Caller::Function(f.name.clone());
        for p in &mut f.params {
            self.link_type(&mut p.ty, p.span, scope, exported);
        }
        self.link_type(&mut f.ret, f.span, scope, exported);
        let mut ops = Vec::new();
        self.bind_params(&f.params, scope);
        let clauses = f.contract.requires.iter().chain(&f.contract.ensures);
        let starts = clauses.map(|clause| clause.span.start);
        let start = starts.min().unwrap_or(f.body.span.start);
        self.show_code(scope, Span::new(start, f.body.span.end));
        self.link_contract(f, scope, &caller);
        self.link_block(&mut f.body, scope, Some(&caller), &mut ops);
        scope.leave();
        self.ops.push(ops);
    }

    fn link_contract(&mut self, f: &mut FuncDef, scope: &mut Scope, caller: &Caller) {
        scope.no_result = Some("only an `ensures` clause can name `result`");
        self.link_clauses(&mut f.contract.requires, scope, caller);
        scope.no_result = None;
        if f.contract.ensures.is_empty() {
            return;
        }
        let constants = f.generics.params.iter().map(|p| (&p.name, p.span));
        let mut params = constants.chain(f.params.iter().map(|p| (&p.name, p.span)));
        if let Some((_, at)) = params.find(|(name, _)| *name == RESULT) {
            let message = "a parameter `result` hides the result that `ensures` names";
            (self.errors).push(Diagnostic::error(codes::DUPLICATE, message, at));
        }
        if f.ret == Type::Unit {
            scope.no_result = Some("a function that returns nothing has no `result`");
        }
        scope.locals.push(Binding::unwritten(RESULT));
        self.link_clauses(&mut f.contract.ensures, scope, caller);
        scope.locals.pop();
        scope.no_result = None;
    }

    fn link_clauses(&mut self, clauses: &mut [Clause], scope: &mut Scope, caller: &Caller) {
        for clause in clauses {
            self.link_expr(&mut clause.cond, scope, Some(caller), &mut Vec::new());
        }
    }

    fn link_certificate(&mut self, cert: &mut Option<Vec<CertFactor>>, scope: &mut Scope) {
        for factor in cert.iter_mut().flatten() {
            self.link_expr(&mut factor.prime, scope, None, &mut Vec::new());
            self.link_expr(&mut factor.witness, scope, None, &mut Vec::new());
            self.link_certificate(&mut factor.cert, scope);
        }
    }

    fn link_declaration(
        &mut self,
        declaration: &mut Declaration<Stmt, Type>,
        role: usize,
        scope: &mut Scope,
        caller: Option<&Caller>,
    ) {
        match declaration {
            Declaration::Value {
                kind,
                stmt,
                name_span,
                ..
            } => {
                let mut site = None;
                if let Stmt::Let {
                    name, value, span, ..
                } = stmt
                {
                    self.keep_generator(name, *name_span, scope);
                    site = Some(if *kind == BindingKind::Nonce {
                        *span
                    } else {
                        value.span()
                    });
                }
                self.link(stmt, scope, caller, &mut Vec::new());
                self.name_binding(scope, *name_span, stmt.span());
                self.refuse_draws(role, site);
            }
            Declaration::Draw {
                name,
                name_span,
                annotation,
                ty,
                ty_span,
                span,
                ..
            } => {
                self.keep_generator(name, *name_span, scope);
                if let Some((declared, _)) = annotation {
                    self.link_type(declared, *span, scope, false);
                }
                self.link_type(ty, *ty_span, scope, false);
                self.refuse_draws(role, None);
                let binding = Binding::new(name, Site::name(*name_span), span.end);
                self.bind(scope, binding, NameKind::Local, *span);
            }
        }
    }

    fn link_computation(
        &mut self,
        stmt: &mut Stmt,
        role: usize,
        scope: &mut Scope,
        caller: Option<&Caller>,
    ) {
        self.link(stmt, scope, caller, &mut Vec::new());
        self.refuse_draws(role, None);
    }

    fn refuse_draws(&mut self, role: usize, site: Option<Span>) {
        for draw in self.draws.drain(..) {
            let Some(at) = draw.site.or(site) else {
                self.errors.push(cannot_draw(draw.span));
                continue;
            };
            if self.misplaced.iter().all(|d| d.span != at) {
                let error = Diagnostic::error(
                    codes::RANDOM_PLACEMENT,
                    "`random(T)` must be the complete initializer of a binding",
                    at,
                );
                (self.misplaced).push(error.with_help("bind the draw first, then compute with it"));
            }
            let declaration = Declaration::Draw {
                kind: BindingKind::Let,
                persistent: false,
                name: draw.name,
                name_span: draw.span,
                annotation: None,
                ty: draw.ty,
                ty_span: draw.ty_span,
                span: draw.span,
            };
            self.hoisted.push((role, declaration));
        }
    }

    fn link_block(
        &mut self,
        block: &mut Block,
        scope: &mut Scope,
        caller: Option<&Caller>,
        ops: &mut Vec<Op>,
    ) {
        let outer = scope.locals.len();
        for stmt in &mut block.stmts {
            let first = self.draws.len();
            self.link(stmt, scope, caller, ops);
            if let Stmt::Let { value, .. } = stmt {
                for draw in &mut self.draws[first..] {
                    draw.site.get_or_insert(value.span());
                }
            }
        }
        self.show(scope, outer, block.span);
        scope.locals.truncate(outer);
    }

    fn link(
        &mut self,
        stmt: &mut Stmt,
        scope: &mut Scope,
        caller: Option<&Caller>,
        ops: &mut Vec<Op>,
    ) {
        match stmt {
            Stmt::Let {
                name,
                ty,
                value,
                span,
                ..
            } => {
                if let Some(ty) = ty {
                    self.link_type(ty, *span, scope, false);
                }
                if let Some((ty, at)) = draws::written_type(value) {
                    self.link_type(ty, at, scope, false);
                } else {
                    scope.initializer = Some(value.span());
                    self.link_expr(value, scope, caller, ops);
                    scope.initializer = None;
                }
                let binding = let_binding(name, value, *span, scope);
                self.bind(scope, binding, NameKind::Local, *span);
            }
            Stmt::Assign {
                set, place, value, ..
            } => {
                let first = self.draws.len();
                self.link_place(place, scope, caller, ops);
                self.link_expr(value, scope, caller, ops);
                for draw in self.draws[first..].iter_mut().filter(|_| *set) {
                    draw.site.get_or_insert(draw.span);
                }
            }
            Stmt::Expr(Expr::Call { name, args, .. }) if events::is_send(name) => {
                self.link_expr(&mut args[0], scope, caller, ops);
                self.link_role(&mut args[1], scope);
                if let Some(index) = args.get_mut(2) {
                    self.link_expr(index, scope, caller, ops);
                }
            }
            Stmt::Expr(value) => {
                if let Expr::Call { name, span, .. } = value
                    && name == crate::TARGET_ISA
                {
                    self.errors.push(Diagnostic::error(
                        codes::NO_EFFECT,
                        "a call to a built-in has no effect as a statement",
                        *span,
                    ));
                }
                self.link_expr(value, scope, caller, ops);
            }
            Stmt::Block(block) => self.link_block(block, scope, caller, ops),
            Stmt::If {
                cond, then, els, ..
            } => {
                self.link_expr(cond, scope, caller, ops);
                self.link_block(then, scope, caller, ops);
                if let Some(els) = els {
                    self.link(els, scope, caller, ops);
                }
            }
            Stmt::For {
                var,
                start,
                end,
                body,
                span,
            } => {
                self.link_expr(start, scope, caller, ops);
                self.link_expr(end, scope, caller, ops);
                let outer = scope.locals.len();
                let binding = Binding::new(var, Site::bound(*span), body.span.start);
                self.bind(scope, binding, NameKind::Local, *span);
                self.show(scope, outer, body.span);
                self.link_block(body, scope, caller, ops);
                scope.locals.truncate(outer);
            }
            Stmt::Return { value, .. } => {
                if let Some(value) = value {
                    self.link_expr(value, scope, caller, ops);
                }
            }
            Stmt::Assert { cond, span } => {
                let first = self.draws.len();
                self.link_expr(cond, scope, caller, ops);
                for draw in &mut self.draws[first..] {
                    draw.site.get_or_insert(cond.span());
                }
                ops.push(Op::Assert(*span));
            }
        }
    }

    /// Replaces the name of a role by its index.
    fn link_role(&mut self, role: &mut Expr, scope: &Scope) {
        let Expr::Local { name, span } = role else {
            return;
        };
        let Some(id) = scope.roles.iter().position(|role| role == name) else {
            let message = format!("unknown role `{name}`");
            (self.errors).push(Diagnostic::error(codes::UNKNOWN_NAME, message, *span));
            return;
        };
        self.wants(name, *span, scope, Wanted::Role);
        let declared = scope.parties.get(id).map(|party| Site::name(party.span));
        self.uses_name(Site::name(*span), scope, declared);
        *role = Expr::Int {
            value: (id as u64).into(),
            ty: Some(IntType::unsigned(Bits::B64)),
            span: *span,
        };
    }

    fn link_operator(
        &mut self,
        span: Span,
        scope: &Scope,
        caller: Option<&Caller>,
        ops: &mut Vec<Op>,
    ) {
        if scope.names.has_members {
            ops.push(Op::Member(span));
            self.members.push((caller.cloned(), span));
        }
    }

    fn link_place(
        &mut self,
        place: &mut Place,
        scope: &mut Scope,
        caller: Option<&Caller>,
        ops: &mut Vec<Op>,
    ) {
        match place {
            Place::Local { name, span } => {
                self.wants(name, *span, scope, Wanted::Local);
                let declared = scope.local(name).and_then(|local| local.site);
                self.uses_name(Site::name(*span), scope, declared);
            }
            Place::Index { base, index, .. } => {
                self.link_place(base, scope, caller, ops);
                self.link_expr(index, scope, caller, ops);
            }
            Place::Field { base, .. } => self.link_place(base, scope, caller, ops),
        }
    }

    fn link_expr(
        &mut self,
        expr: &mut Expr,
        scope: &mut Scope,
        caller: Option<&Caller>,
        ops: &mut Vec<Op>,
    ) {
        if let Expr::Local { name, span } | Expr::Call { name, span, .. } = &*expr
            && let Some((ty, variant)) = self.variant(name, *span, scope)
        {
            let span = *span;
            let args = match expr {
                Expr::Call {
                    type_args, args, ..
                } => {
                    if !type_args.is_empty() {
                        let item = format!("`{variant}`");
                        (self.errors).push(checker::no_arguments(&item, type_args, span));
                    }
                    Some(std::mem::take(args))
                }
                _ => None,
            };
            *expr = Expr::Variant {
                ty,
                variant,
                args,
                span,
            };
        }
        match expr {
            Expr::Call { name, .. } if name == crate::TEXT => {}
            Expr::Cast { value, ty, span } => {
                self.link_expr(value, scope, caller, ops);
                self.link_type(ty, *span, scope, false);
            }
            Expr::Int { .. } | Expr::Bool { .. } | Expr::Bytes { .. } | Expr::Unit { .. } => {}
            Expr::Local { name, span } => self.link_value(name, *span, scope),
            Expr::Field { base, field, span } => {
                if let Some(name) = scope.role_value(base, field) {
                    self.uses_role_value(base, field, *span, scope);
                    *expr = Expr::Local { name, span: *span };
                } else {
                    self.link_expr(base, scope, caller, ops);
                    if scope.path == library::LINEAR && field == library::UNUSED {
                        *field = crate::ITEMS.to_string();
                    }
                }
            }
            Expr::Declassify { value, .. } => self.link_expr(value, scope, caller, ops),
            Expr::Unary { op, operand, span } => {
                self.link_expr(operand, scope, caller, ops);
                if *op == UnOp::Neg {
                    self.link_operator(*span, scope, caller, ops);
                }
            }
            Expr::Binary { op, lhs, rhs, span } => {
                self.link_expr(lhs, scope, caller, ops);
                self.link_expr(rhs, scope, caller, ops);
                if matches!(
                    op,
                    BinOp::Add | BinOp::Sub | BinOp::Mul | BinOp::Div | BinOp::Eq | BinOp::Ne
                ) {
                    self.link_operator(*span, scope, caller, ops);
                }
            }
            Expr::ArrayRepeat { element, count, .. } => {
                self.link_expr(element, scope, caller, ops);
                self.link_length(count, scope);
            }
            Expr::Slice { target, lo, hi, .. } => {
                for part in [target, lo, hi] {
                    self.link_expr(part, scope, caller, ops);
                }
            }
            Expr::Len { target, .. } => self.link_expr(target, scope, caller, ops),
            Expr::Variant { args, .. } => {
                for arg in args.iter_mut().flatten() {
                    self.link_expr(arg, scope, caller, ops);
                }
            }
            Expr::Match { subject, arms, .. } => {
                self.link_expr(subject, scope, caller, ops);
                for arm in arms {
                    self.uses_variant(&arm.ty, &arm.variant, arm.span, scope);
                    self.link_name(&mut arm.ty, arm.span, Some(arm.span), scope);
                    let outer = scope.locals.len();
                    for (name, at) in arm.bindings.iter().flatten() {
                        self.bind(scope, Binding::named(name, *at), NameKind::Local, arm.span);
                    }
                    self.show(scope, outer, arm.value.span());
                    self.link_expr(&mut arm.value, scope, caller, ops);
                    scope.locals.truncate(outer);
                }
            }
            Expr::Index { base, index, .. } => {
                self.link_expr(base, scope, caller, ops);
                self.link_expr(index, scope, caller, ops);
            }
            Expr::ArrayLit { elements, .. } => {
                for element in elements {
                    self.link_expr(element, scope, caller, ops);
                }
            }
            Expr::StructLit { name, fields, span } => {
                for (_, value) in fields {
                    self.link_expr(value, scope, caller, ops);
                }
                if self.is_distinct(name, scope) {
                    let error = Diagnostic::error(
                        codes::UNKNOWN_NAME,
                        format!("`{name}` is a distinct type, not a struct"),
                        *span,
                    );
                    (self.errors).push(error.with_help(format!("construct it as `{name}(..)`")));
                } else if matches!(self.kind(name, scope), Some(ItemKind::Enum)) {
                    let error = Diagnostic::error(
                        codes::UNKNOWN_NAME,
                        format!("`{name}` is an enum, not a struct"),
                        *span,
                    );
                    let help = format!("construct it from a variant, as in `{name}::Variant(..)`");
                    self.errors.push(error.with_help(help));
                } else if matches!(self.kind(name, scope), Some(ItemKind::Vector)) {
                    let error = Diagnostic::error(
                        codes::UNKNOWN_NAME,
                        format!("`{name}` is a bounded collection, not a struct"),
                        *span,
                    );
                    let help = format!("start from `{name}::empty()` and add values with `push`");
                    self.errors.push(error.with_help(help));
                }
                self.link_name(name, *span, Some(*span), scope);
            }
            Expr::Call {
                name,
                type_args,
                args,
                span,
            } if self.is_distinct(name, scope) => {
                self.wants(name, *span, scope, Wanted::Call);
                for arg in &mut *args {
                    self.link_expr(arg, scope, caller, ops);
                }
                if !type_args.is_empty() {
                    let item = format!("type `{name}`");
                    (self.errors).push(checker::no_arguments(&item, type_args, *span));
                }
                if args.len() != 1 {
                    self.errors.push(Diagnostic::error(
                        codes::ARITY,
                        format!("`{name}` expects 1 argument(s), found {}", args.len()),
                        *span,
                    ));
                }
                self.link_name(name, *span, Some(*span), scope);
                *expr = Expr::StructLit {
                    name: std::mem::take(name),
                    fields: (args.drain(..))
                        .map(|value| (crate::VALUE.to_string(), value))
                        .collect(),
                    span: *span,
                };
            }
            Expr::Call {
                name,
                type_args,
                args,
                span,
            } if name == crate::LEN && type_args.is_empty() && args.len() == 1 => {
                let mut target = args.remove(0);
                self.link_expr(&mut target, scope, caller, ops);
                *expr = Expr::Len {
                    target: Box::new(target),
                    span: *span,
                };
            }
            Expr::Call {
                name,
                type_args,
                args,
                span,
            } if name == TIME
                && scope.in_handler
                && type_args.is_empty()
                && args.is_empty()
                && !scope.names.functions.contains_key(name) =>
            {
                *expr = Expr::Local {
                    name: events::NOW.to_string(),
                    span: *span,
                };
            }
            Expr::Call {
                name,
                type_args,
                args,
                span,
            } => {
                self.wants(name, *span, scope, Wanted::Call);
                self.uses_import(name, *span, scope);
                let library = self.library_function(name, scope);
                let item = match self.lookup(name, scope, |n| &n.functions) {
                    Lookup::Found(id) => self.functions[id.0].ir_name.clone(),
                    _ => library.clone().unwrap_or_else(|| name.clone()),
                };
                self.link_type_args(&item, type_args, scope, false);
                let is_builtin = self.link_hash(name, args, scope, *span)
                    || self.link_primitive(name, args, scope, *span);
                if name == crate::LEN && type_args.is_empty() {
                    self.errors.push(Diagnostic::error(
                        codes::ARITY,
                        format!("`{name}` expects 1 argument(s), found {}", args.len()),
                        *span,
                    ));
                }
                let first = self.draws.len();
                for arg in &mut *args {
                    self.link_expr(arg, scope, caller, ops);
                }
                if is_builtin || self.link_be_bytes(name, scope, *span) || Builtin::is_item(name) {
                    return;
                }
                if scope.path == traits::ALGEBRA
                    && let Some(converted) = traits::converted_bytes(name, args, *span)
                {
                    *expr = converted;
                    return;
                }
                if let Some(param) = scope.type_param(name) {
                    self.uses_name(Site::name(*span), scope, param.site);
                }
                if (scope.type_param(name).is_some() && name.contains("::"))
                    || self.link_member(name, scope, *span, Some(*span))
                {
                    if name.ends_with("::new") {
                        self.library_used[library::OPTION] = true;
                    }
                    for draw in &mut self.draws[first..] {
                        draw.site = Some(draw.span);
                    }
                    ops.push(Op::Member(*span));
                    self.members.push((caller.cloned(), *span));
                    return;
                }
                if scope.type_param(name).is_some() || self.link_field_function(name, scope, *span)
                {
                    return;
                }
                if let Some(library) = library {
                    *name = library;
                    return;
                }
                if let [
                    Expr::Cast {
                        value,
                        ty,
                        span: ty_span,
                    },
                ] = &mut args[..]
                    && matches!(**value, Expr::Unit { .. })
                {
                    let name = format!("{MISPLACED_DRAW}{}", span.start);
                    let used = if scope.global {
                        format!("{}.{name}", scope.roles[0])
                    } else {
                        name.clone()
                    };
                    self.draws.push(MisplacedDraw {
                        name,
                        ty: std::mem::replace(ty, Type::Unit),
                        ty_span: *ty_span,
                        span: *span,
                        site: None,
                    });
                    *expr = Expr::Local {
                        name: used,
                        span: *span,
                    };
                    return;
                }
                let Some(target) = self.target(name, scope, *span) else {
                    return;
                };
                for draw in &mut self.draws[first..] {
                    draw.site = Some(draw.span);
                }
                ops.push(Op::Call(target));
                if let Some(caller) = caller {
                    self.calls.push(CallEdge {
                        caller: caller.clone(),
                        target,
                        span: *span,
                    });
                } else {
                    self.other_calls.push((target, *span));
                }
                let Function {
                    module, name: item, ..
                } = &self.functions[target.0];
                *name = self.ir_name(module, item);
            }
        }
    }

    fn library_function(&mut self, name: &str, scope: &Scope) -> Option<String> {
        let at = (library::Function::ALL.iter()).position(|f| f.name() == name)?;
        if scope.names.functions.contains_key(name) {
            return None;
        }
        for &item in library::Function::ALL[at].uses() {
            self.library_used[item] = true;
        }
        let (ir_name, used) = &mut self.library_calls[at];
        *used = true;
        Some(ir_name.clone())
    }

    /// Splits a name that starts with an enum or `Vec` into the linked type and what follows it.
    fn variant(&mut self, name: &str, at: Span, scope: &Scope) -> Option<(String, String)> {
        let (ty, variant) = name.rsplit_once("::")?;
        if scope.aliases.contains_key(ty) {
            return None;
        }
        match self.kind(ty, scope)? {
            ItemKind::Enum if !scope.names.has_members || self.has_variant(ty, variant, scope) => {}
            ItemKind::Vector if variant == checker::EMPTY => {}
            ItemKind::Vector if !scope.names.has_members => {
                let error = Diagnostic::error(
                    codes::UNKNOWN_NAME,
                    format!("`{ty}` has no function `{variant}`"),
                    at,
                );
                let help = format!("`{ty}::empty()` makes one, and `push` and `get` take one");
                self.errors.push(error.with_help(help));
            }
            _ => return None,
        }
        self.uses_variant(ty, variant, at, scope);
        let mut ty = ty.to_string();
        self.link_name(&mut ty, at, Some(at), scope);
        Some((ty, variant.to_string()))
    }

    fn link_length(&mut self, length: &mut Length, scope: &mut Scope) {
        if let Length::Expr(e) = length {
            self.link_constant(e, scope);
        }
    }

    fn link_constant(&mut self, e: &mut Expr, scope: &mut Scope) {
        match e {
            Expr::Binary { op, lhs, rhs, .. } if constant::is_operator(*op) => {
                self.link_constant(lhs, scope);
                self.link_constant(rhs, scope);
            }
            Expr::Call {
                name,
                type_args,
                args,
                ..
            } if constant::is_size_function(name, type_args, args) => {
                self.link_constant(&mut args[0], scope);
            }
            _ => {
                if let Expr::Local { name, span } = e {
                    self.wants(name, *span, scope, Wanted::Constant);
                }
                self.link_expr(e, scope, None, &mut Vec::new());
            }
        }
    }

    fn link_type_args(
        &mut self,
        item: &str,
        args: &mut [TypeArg],
        scope: &mut Scope,
        exported: bool,
    ) {
        let kinds = self.generics.get(item).cloned();
        for (i, arg) in args.iter_mut().enumerate() {
            let is_type = match kinds.as_ref().and_then(|kinds| kinds.get(i)) {
                Some(kind) => *kind == ParamKind::Type,
                None => arg.name().is_some_and(|name| self.names_type(name, scope)),
            };
            if is_type {
                arg.make_type();
            }
            match arg {
                TypeArg::Type(ty, at) => self.link_type(ty, *at, scope, exported),
                TypeArg::Const(e) => self.link_constant(e, scope),
            }
        }
    }

    fn names_type(&self, name: &str, scope: &Scope) -> bool {
        scope.type_params.iter().any(|param| param.name == name)
            || scope.local(name).is_none()
                && !scope.names.consts.contains_key(name)
                && (Type::scalar(name).is_some()
                    || matches!(self.lookup(name, scope, |n| &n.types), Lookup::Found(_)))
    }

    fn link_value(&mut self, name: &mut String, at: Span, scope: &Scope) {
        if name == RESULT
            && let Some(reason) = scope.no_result
        {
            (self.errors).push(Diagnostic::error(codes::UNKNOWN_NAME, reason, at));
            return;
        }
        self.wants(name, at, scope, Wanted::Value);
        if let Some(local) = scope.local(name).or_else(|| scope.type_param(name)) {
            self.uses_name(Site::name(at), scope, local.site);
            return;
        }
        if let Some((generator, declared)) = scope.generator(name) {
            self.uses_name(Site::name(at), scope, Some(Site::name(*declared)));
            name.clone_from(generator);
            return;
        }
        self.uses_import(name, at, scope);
        if !name.contains("::") && !scope.names.consts.contains_key(name) {
            *name = self.ir_name(scope.path, name);
            return;
        }
        if matches!(self.lookup(name, scope, |n| &n.consts), Lookup::Unknown)
            && self.link_member(name, scope, at, Some(at))
        {
            return;
        }
        let Some(id) = self.find(name, scope, |n| &n.consts, "unresolved constant", at) else {
            return;
        };
        self.link_item(name, id, |l| &l.consts, at, Some(at), scope);
    }

    fn link_item(
        &mut self,
        name: &mut String,
        id: usize,
        items: impl Fn(&Self) -> &[Item],
        at: Span,
        written: Option<Span>,
        scope: &Scope,
    ) {
        if let Some(written) = written {
            let declared = items(self)[id].span;
            self.uses_item(name, written, scope, declared);
        }
        let item = &items(self)[id];
        if name.contains("::") && !item.public {
            let error = private(&item.name, item.span, at);
            self.errors.push(error);
        } else {
            name.clone_from(&item.ir_name);
        }
    }

    fn link_field_function(&mut self, name: &mut String, scope: &Scope, at: Span) -> bool {
        let Some((ty, function)) = name.rsplit_once("::") else {
            return false;
        };
        let Lookup::Found(id) = self.lookup(ty, scope, |n| &n.types) else {
            return false;
        };
        let Some(field) = self.declaration(id) else {
            return false;
        };
        if !matches!(field.kind, ItemKind::Field) {
            return false;
        }
        let is_optional = function == FieldFn::New.name();
        let linked = format!("{}::{function}", field.ir_name);
        let declared = self.types[id].span;
        self.uses_item(ty, at, scope, declared);
        let named = &self.types[id];
        if ty.contains("::") && !named.public {
            self.errors.push(private(&named.name, named.span, at));
        } else {
            *name = linked;
            self.library_used[library::OPTION] |= is_optional;
        }
        true
    }

    fn alias_target(&self, mut ty: &Type, scope: &Scope) -> Option<Target> {
        let mut exact = true;
        while let Type::Array(inner, _) | Type::Checked(inner) | Type::Qualified(_, inner) = ty {
            ty = inner;
            exact = false;
        }
        let name = match ty {
            Type::Named(name) | Type::Instance(name, _) => name,
            _ => return None,
        };
        match self.lookup(name, scope, |n| &n.types) {
            Lookup::Found(id) => Some(Target { id, exact }),
            Lookup::FailedImport | Lookup::Unknown => None,
        }
    }

    fn expanded(&self, id: usize) -> Option<Target> {
        let mut found = Target { id, exact: true };
        for _ in 0..=self.types.len() {
            let ItemKind::Alias(target) = self.types[found.id].kind else {
                return Some(found);
            };
            let Target { id, exact } = target?;
            found = Target {
                id,
                exact: found.exact && exact,
            };
        }
        None
    }

    fn declaration(&self, id: usize) -> Option<&Item> {
        let target = self.expanded(id).filter(|target| target.exact)?;
        Some(&self.types[target.id])
    }

    /// The first private declaration that the type `id` is made of, after expanding aliases.
    fn exposed(&self, id: usize, seen: &mut Vec<usize>) -> Option<usize> {
        if seen.contains(&id) {
            return None;
        }
        seen.push(id);
        match self.mentions.get(&id) {
            Some(mentioned) => mentioned.iter().find_map(|&id| self.exposed(id, seen)),
            None => (!self.types[id].public).then_some(id),
        }
    }

    fn kind(&self, name: &str, scope: &Scope) -> Option<ItemKind> {
        if scope.type_param(name).is_some() {
            return None;
        }
        let Lookup::Found(id) = self.lookup(name, scope, |n| &n.types) else {
            return None;
        };
        self.declaration(id).map(|item| item.kind)
    }

    fn is_distinct(&self, name: &str, scope: &Scope) -> bool {
        matches!(self.kind(name, scope), Some(ItemKind::Distinct))
    }

    fn lookup<T: Copy>(
        &self,
        name: &str,
        scope: &Scope,
        items: impl Fn(&Names) -> &HashMap<String, T>,
    ) -> Lookup<T> {
        let (names, member) = match name.split_once("::") {
            Some((alias, member)) => match scope.aliases.get(alias) {
                Some(Some(module)) => {
                    self.lints.name_alias(alias);
                    (&self.modules[*module], member)
                }
                Some(None) => return Lookup::FailedImport,
                None => return Lookup::Unknown,
            },
            None => match (scope.counter, scope.group_types(name)) {
                (Some(module), _) if name == counter::NAME => (&self.modules[module], name),
                (_, Some(Group::Declared { module, .. })) => (&self.modules[*module], name),
                (_, Some(Group::Failed)) => return Lookup::FailedImport,
                (_, None) => (scope.names, name),
            },
        };
        let Some(&found) = items(names).get(member) else {
            return Lookup::Unknown;
        };
        if let Some(&item) = names.private.get(member) {
            self.lints.name_item(item);
        }
        Lookup::Found(found)
    }

    fn find<T: Copy>(
        &mut self,
        name: &str,
        scope: &Scope,
        items: impl Fn(&Names) -> &HashMap<String, T>,
        unknown: &str,
        at: Span,
    ) -> Option<T> {
        match self.lookup(name, scope, items) {
            Lookup::Found(item) => return Some(item),
            Lookup::FailedImport => {}
            Lookup::Unknown => self.errors.push(Diagnostic::error(
                codes::UNKNOWN_NAME,
                format!("{unknown} `{name}`"),
                at,
            )),
        }
        None
    }

    fn target(&mut self, name: &str, scope: &Scope, at: Span) -> Option<FunctionId> {
        if name == "random" && !scope.names.functions.contains_key(name) {
            self.errors.push(cannot_draw(at));
            return None;
        }
        if name == TIME && !scope.roles.is_empty() && !scope.names.functions.contains_key(name) {
            let error = if scope.in_handler {
                Diagnostic::error(codes::ARITY, "`now` takes no arguments", at)
            } else {
                Diagnostic::error(codes::EFFECT, "`now` cannot read a time here", at)
                    .with_help("only a handler runs at a time; pass the time on as an argument")
            };
            self.errors.push(error);
            return None;
        }
        let id = self.find(name, scope, |n| &n.functions, "unresolved function", at)?;
        let declared = self.functions[id.0].span;
        self.uses_item(name, at, scope, declared);
        let function = &self.functions[id.0];
        if name.contains("::") && !function.public {
            self.errors.push(private(&function.name, function.span, at));
            return None;
        }
        Some(id)
    }

    fn link_name(&mut self, name: &mut String, at: Span, written: Option<Span>, scope: &Scope) {
        if let Some(written) = written {
            self.wants(name, written, scope, Wanted::Type);
        }
        if self.link_declared_type(name, at, written, scope) {
            return;
        }
        if let Some(param) = scope.type_param(name) {
            if let Some(written) = written {
                self.uses_name(Site::name(written), scope, param.site);
            }
            return;
        }
        if let Some(written) = written {
            self.uses_import(name, written, scope);
        }
        if name == crate::BYTES && !scope.names.types.contains_key(name) {
            let error = Diagnostic::error(
                codes::UNKNOWN_NAME,
                format!("`{name}` is not a type without its width"),
                at,
            );
            let help = format!("write the number of bytes, as in `{name}<32>`");
            self.errors.push(error.with_help(help));
            return;
        }
        if GROUP_TYPES.contains(&name.as_str())
            && !scope.names.types.contains_key(name)
            && scope.group.is_none()
        {
            let error = Diagnostic::error(
                codes::UNSUPPORTED,
                format!("type `{name}` is not supported in the Preview subset"),
                at,
            );
            self.errors.push(error.with_help(if scope.roles.is_empty() {
                "a `group` line of a protocol in this module defines `Scalar` and `Point`; elsewhere \
                 `import \"std/groups/ristretto255.mb\" as g;` and write `g::Scalar`"
            } else {
                "start the protocol with `group G = Ristretto255;`, which defines `Scalar` and `Point`"
            }));
            return;
        }
        if matches!(self.lookup(name, scope, |n| &n.types), Lookup::Unknown)
            && self.link_member(name, scope, at, written)
        {
            return;
        }
        let Some(id) = self.find(name, scope, |n| &n.types, "unknown type", at) else {
            return;
        };
        if let Some(used) = self.library_used.get_mut(id) {
            *used = true;
        }
        self.link_item(name, id, |l| &l.types, at, written, scope);
    }

    fn link_type(&mut self, ty: &mut Type, at: Span, scope: &mut Scope, exported: bool) {
        if exported
            && let Type::Named(name) | Type::Instance(name, _) = ty
            && scope.type_params.iter().all(|param| param.name != **name)
            && let Some(&id) = scope.names.types.get(name.as_str())
            && let Some(id) = self.exposed(id, &mut Vec::new())
        {
            let name = &self.types[id].name;
            let error = Diagnostic::error(
                codes::PRIVATE_IN_PUBLIC,
                format!("private type `{name}` in a `pub` signature"),
                at,
            );
            (self.errors).push(error.with_help(format!("mark `{name}` `pub`")));
        }
        match ty {
            Type::Named(name) => self.link_type_name(name, at, scope),
            Type::Instance(name, args) => {
                if name == crate::BYTES
                    && !scope.names.types.contains_key(name.as_str())
                    && scope.type_param(name).is_none()
                {
                    *name = crate::STD_BYTES.into();
                } else {
                    self.link_type_name(name, at, scope);
                }
                self.link_type_args(name, args, scope, exported);
            }
            Type::Array(elem, length) => {
                self.link_type(elem, at, scope, exported);
                self.link_length(length, scope);
            }
            Type::Sized { bits, .. } => self.link_length(bits, scope),
            Type::Checked(inner) | Type::Qualified(_, inner) => {
                self.link_type(inner, at, scope, exported);
            }
            Type::U(_) | Type::I(_) | Type::Bool | Type::Bytes | Type::Unit => {}
        }
    }

    fn link_type_name(&mut self, name: &mut TypeName, at: Span, scope: &Scope) {
        let written = name.start().map(|start| Span::new(start, start + 1));
        self.link_name(name, at, written, scope);
    }

    fn ir_name(&self, module: &str, name: &str) -> String {
        if module == self.root {
            name.to_string()
        } else {
            format!("{}::{name}", relative(&self.root, module))
        }
    }

    /// Names the library items in the typed program, apart from what the root declares.
    fn name_library(&mut self, root: &parse::Module) {
        let taken = |name: &str| {
            root.fields.iter().any(|f| f.name == name)
                || root.structs.iter().any(|s| s.name == name)
                || root.aliases.iter().any(|a| a.name == name)
                || root.consts.iter().any(|c| c.name == name)
                || root.funcs.iter().any(|f| f.name == name)
        };
        for (item, named) in library::ITEMS.into_iter().zip(&mut self.types) {
            if taken(item.name) {
                named.ir_name = format!("std::{}", item.name);
            }
            (self.generics).insert(named.ir_name.clone(), item.kinds().collect());
        }
        let width = [ParamKind::Const(ConstKind::Usize)];
        (self.generics).insert(crate::STD_BYTES.to_string(), width.into());
        for (function, (ir_name, _)) in
            (library::Function::ALL.into_iter()).zip(&mut self.library_calls)
        {
            if taken(function.name()) {
                *ir_name = format!("std::{}", function.name());
            }
            (self.generics).insert(ir_name.clone(), function.kinds().collect());
        }
    }

    fn finish(mut self) -> Loaded {
        let library = library::ITEMS.into_iter().zip(&self.types);
        for ((item, named), _) in library.zip(self.library_used).filter(|(_, used)| *used) {
            let declaration = item.declaration(named.ir_name.clone());
            self.program.structs.push(declaration);
        }
        let calls = library::Function::ALL
            .into_iter()
            .zip(std::mem::take(&mut self.library_calls));
        for (function, (ir_name, _)) in calls.filter(|(_, (_, used))| *used) {
            let declaration = function.declaration(ir_name, |id| &self.types[id].ir_name);
            self.program.funcs.push(declaration);
        }
        let mut errors = std::mem::take(&mut self.errors);
        let properties = {
            let declared = self.functions.iter().filter(|f| !f.generic).count();
            declared..declared + self.properties.len()
        };
        let names_resolved = self.unparsed.is_empty()
            && (errors.iter()).all(|e| stage_after_parsing(e.code) != Stage::Resolve);
        let mut typed = None;
        let mut resolved = None;
        let functions = self.program.funcs.len();
        let unresolved_members = !self.members.is_empty();
        self.program.funcs.append(&mut self.properties);
        if errors.is_empty() {
            match checker::check_mixed(
                &self.program,
                &self.templates,
                &self.protocols,
                self.max_integer_bits,
                &mut self.names,
            ) {
                Ok(checked) => {
                    if self.hashes {
                        errors = hash::refuse_without_suite(&checked.program, properties.clone());
                    }
                    typed = Some(checked);
                }
                Err(found) => errors = found,
            }
        }
        for error in &mut errors {
            group::name_as_written(error);
            if error.code == codes::UNKNOWN_NAME {
                let module = self.sources.file(error.span.start).1;
                let linked = format!("`{}::", relative(&self.root, module));
                error.message = error.message.replace(&linked, "`");
            }
            if matches!(
                error.code,
                codes::TYPE_MISMATCH | codes::FIELD_MISMATCH | codes::ARITY
            ) && let Some(call) = self
                .calls
                .iter()
                .filter(|c| c.span.start <= error.span.start && error.span.end <= c.span.end)
                .min_by_key(|c| c.span.end - c.span.start)
            {
                let function = &self.functions[call.target.0];
                error.notes.push((
                    format!("`{}` is defined here", function.name),
                    Some(function.span),
                ));
            }
        }
        errors.splice(0..0, std::mem::take(&mut self.unsupported));
        let misplaced = std::mem::take(&mut self.misplaced);
        let mut checked = match typed {
            Some(checker::Mixed {
                mut program,
                mut protocols,
                instances,
                members,
                operations,
            }) if errors.is_empty() => {
                let members = self.resolved_members(&members);
                let lints = std::mem::take(&mut self.lints).warnings(&self.sources);
                program.warnings.splice(0..0, lints);
                if !self.root.starts_with("std/") {
                    let sources = &self.sources;
                    (program.warnings)
                        .retain(|w| !sources.file(w.span.start).1.starts_with("std/"));
                }
                let imported = program.tests.len() - self.root_tests;
                let imported_tests = program.tests.drain(..imported).collect();
                let instantiated = program.funcs.split_off(properties.end);
                let mut properties = program.funcs.split_off(properties.start);
                program.funcs.extend(instantiated);
                let imported = properties.len() - self.root_properties;
                let imported_properties = properties.drain(..imported).collect();
                self.program.funcs.truncate(functions);
                let mut summaries = vec![None; self.functions.len()];
                for function in &mut self.functions {
                    function.rejects =
                        first_rejection(function.id, &self.ops, &members, &mut summaries);
                }
                Ok(Checked {
                    functions: self.functions,
                    calls: self.calls,
                    protocol: protocols.pop().filter(|_| self.root_protocol),
                    program,
                    properties,
                    imported_tests,
                    imported_properties,
                    fields: self.program.fields,
                    aliases: self.program.aliases,
                    structs: self.program.structs,
                    consts: self.program.consts,
                    funcs: self.program.funcs,
                    traits: self.program.traits,
                    impls: self.program.impls,
                    scopes: self.program.scopes,
                    instances,
                    operations,
                    max_integer_bits: self.max_integer_bits,
                })
            }
            _ => {
                resolved =
                    (names_resolved && !unresolved_members).then_some((self.functions, self.calls));
                Err(errors)
            }
        };
        let mut with_misplaced_draws = None;
        if !misplaced.is_empty() && checked.is_ok() {
            with_misplaced_draws = std::mem::replace(&mut checked, Err(misplaced)).ok();
        }
        Loaded {
            sources: self.sources,
            checked,
            with_misplaced_draws,
            root_tests: self.root_tests,
            root_properties: self.root_properties,
            modules: self.parsed,
            other_calls: self.other_calls,
            resolved,
            unparsed: self.unparsed,
            names: self.names,
        }
    }
}

fn is_reserved(name: &str) -> bool {
    LEGACY_TYPES.contains(&name) || name == "random" || Builtin::is_item(name)
}

fn unsupported(what: &str, at: Span) -> Diagnostic {
    Diagnostic::error(
        codes::UNSUPPORTED,
        format!("{what} is not supported in the Preview subset"),
        at,
    )
}

fn cannot_draw(at: Span) -> Diagnostic {
    Diagnostic::error(codes::EFFECT, "`random` cannot draw here", at).with_help(
        "a draw is the complete initializer of a `let` in a step, or of a binding in a role",
    )
}

fn library_type(item: library::Item) -> Item {
    Item {
        name: item.name.to_string(),
        ir_name: item.name.to_string(),
        public: true,
        kind: if item.is_vector() {
            ItemKind::Vector
        } else {
            ItemKind::Enum
        },
        span: Span::new(0, 0),
    }
}

fn private(name: &str, defined: Span, at: Span) -> Diagnostic {
    Diagnostic::error(codes::PRIVATE_ITEM, format!("`{name}` is private"), at)
        .with_note("defined here", Some(defined))
}

/// The first assertion that `id` can reach, in the order of the source.
fn first_rejection(
    id: FunctionId,
    ops: &[Vec<Op>],
    members: &HashMap<Span, Vec<FunctionId>>,
    known: &mut [Option<Option<Span>>],
) -> Option<Span> {
    let mut seen = HashSet::new();
    let found = rejects(id, ops, members, known, &mut seen);
    if found.is_none() {
        for id in seen {
            known[id.0] = Some(None);
        }
    }
    found
}

/// Follows the calls of `id` but for the functions `seen`. The instances of a generic function may
/// call each other in a circle of declarations, so only an assertion is final here.
fn rejects(
    id: FunctionId,
    ops: &[Vec<Op>],
    members: &HashMap<Span, Vec<FunctionId>>,
    known: &mut [Option<Option<Span>>],
    seen: &mut HashSet<FunctionId>,
) -> Option<Span> {
    if let Some(summary) = known[id.0] {
        return summary;
    }
    if !seen.insert(id) {
        return None;
    }
    let found = ops[id.0].iter().find_map(|op| match *op {
        Op::Assert(span) => Some(span),
        Op::Call(target) => rejects(target, ops, members, known, seen),
        Op::Member(at) => (members.get(&at).into_iter().flatten())
            .find_map(|&target| rejects(target, ops, members, known, seen)),
    });
    if found.is_some() {
        known[id.0] = Some(found);
    }
    found
}
