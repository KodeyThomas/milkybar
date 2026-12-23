mod bytes;
mod codec;
mod coherence;
mod counter;
mod event;
mod family;
mod generic;
mod goal;
mod group;
mod hash;
mod length;
mod operator;
mod primitive;
mod psk;
mod sealed;
mod setup;
mod shape;
mod traits;
mod variant;
mod wide;

use std::cmp::Ordering;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::rc::Rc;
use std::sync::Arc;

use crate::ast::{self, BinOp, UnOp};
use crate::codes;
use crate::constant::{NormalForm, Size};
use crate::draws;
use crate::field;
use crate::int::IntType;
use crate::integer::Integer;
use crate::ir::{self, Builtin, ConstValue, FieldFn, IntFn, Modulus};
use crate::pretty::binop_str;
use crate::preview::group::member;
use crate::preview::{
    Action, Claim, Curve, Local, Protocol, Role, RoleBlock, Send, SetupItem, Step, Template,
    Verify, linked_hash, linked_primitive,
};
use crate::secrecy::Audit;
use crate::span::{Diagnostic, Severity, Span};
use crate::types::{Bits, Label, Type, WordModulus};
use crate::u256::U256;
use crate::value::bytes_words;
use crate::wide::{DEFAULT_INTEGER_BITS, Wide, WideInt};

use family::{Origin, Party};
use generic::{Argument, Binding, Instance, StructInstance};
pub(crate) use generic::{NamedInstance, no_arguments};
use length::Item;
pub(crate) use operator::Operations;
use operator::{Choice, Purpose, Supplied};
use traits::{Definition, This, Traits};
pub(crate) use variant::EMPTY;

/// The private functions of `std/algebra.mb` that operators and derived encodings call.
pub(crate) const IMPLICIT_CALLS: [&str; 4] = [
    codec::ENCODED,
    codec::DECODED,
    operator::DIVIDE,
    operator::SCALE_LEFT,
];

pub const MAX_CONST_WORDS: u64 = 1 << 16;

const SHIFT_AMOUNT: &str = "shift amount must be an unsigned integer";

pub fn check(ast: &ast::Program) -> Result<ir::Program, Vec<Diagnostic>> {
    if !ast.imports.is_empty() {
        return Err(ast.imports.iter().map(unresolved_import).collect());
    }
    let (ast, slots) = crate::module::link(ast.clone())?;
    check_ordered(&ast, &slots, DEFAULT_INTEGER_BITS)
}

pub(crate) fn check_mixed(
    ast: &ast::Program,
    templates: &[Template],
    protocols: &[Written],
    max_integer_bits: u64,
) -> Result<Mixed, Vec<Diagnostic>> {
    check_program(ast, None, templates, protocols, max_integer_bits)
}

pub(crate) fn check_again(
    ast: &ast::Program,
    known_instances: &[NamedInstance],
    operations: Operations,
    proven_fields: &[ir::FieldDef],
    max_integer_bits: u64,
) -> Result<ir::Program, Vec<Diagnostic>> {
    let mut checker = Checker::<u64>::new(ast, None, max_integer_bits);
    checker.known_instances = known_instances;
    checker.operations = operations;
    checker.proven_fields = proven_fields;
    checker.trusted = true;
    checker.run(&[]).map(|checked| checked.program)
}

fn check_program(
    ast: &ast::Program,
    field_slots: Option<&[usize]>,
    templates: &[Template],
    protocols: &[Written],
    max_integer_bits: u64,
) -> Result<Mixed, Vec<Diagnostic>> {
    let is_generic = ast.funcs.iter().any(|f| !f.generics.is_empty())
        || ast.structs.iter().any(|s| !s.generics.is_empty())
        || !ast.traits.is_empty()
        || !ast.impls.is_empty()
        || !templates.is_empty();
    if !is_generic {
        return Checker::<u64>::new(ast, field_slots, max_integer_bits).run(protocols);
    }
    let Mixed {
        program: definitions,
        operations,
        ..
    } = {
        let mut checker = Checker::<NormalForm>::new(ast, field_slots, max_integer_bits);
        checker.templates = templates;
        checker.run(protocols)?
    };
    let generic: HashSet<&str> = (ast.funcs.iter().filter(|f| !f.generics.is_empty()))
        .map(|f| f.name.as_str())
        .collect();
    let mut audit = crate::secrecy::audit_only(&definitions, |f| {
        f.is_some_and(|f| generic.contains(f.name.as_str()))
    });
    let is_leak = |d: &Diagnostic| d.severity == Severity::Error;
    if audit.diagnostics.iter().any(is_leak) {
        audit.diagnostics.retain(is_leak);
        return Err(audit.diagnostics);
    }
    let mut checker = Checker::<u64>::new(ast, field_slots, max_integer_bits);
    checker.templates = templates;
    checker.proven_fields = &definitions.fields;
    checker.operations = operations;
    let mut checked = checker.run(protocols)?;
    checked.program.warnings = definitions.warnings;
    checked.program.generic = audit;
    Ok(checked)
}

pub(crate) fn check_ordered(
    ast: &ast::Program,
    slots: &[usize],
    max_integer_bits: u64,
) -> Result<ir::Program, Vec<Diagnostic>> {
    check_program(ast, Some(slots), &[], &[], max_integer_bits).map(|checked| checked.program)
}

fn unresolved_import(i: &ast::Import) -> Diagnostic {
    Diagnostic::error(
        codes::IMPORT_NOT_FOUND,
        format!("import not found: \"{}\"", i.path),
        i.span,
    )
    .with_help("a program with imports is loaded by `compile_root`")
}

fn const_words(v: &ConstValue) -> u64 {
    match v {
        ConstValue::Int(..) | ConstValue::Field(..) | ConstValue::Bool(_) | ConstValue::Unit => 1,
        ConstValue::Wide(wide, _) | ConstValue::WideField(wide, _) => wide.words,
        ConstValue::Bytes(b) => bytes_words(b.len()),
        ConstValue::Array(items) => 1 + items.iter().map(const_words).sum::<u64>(),
        ConstValue::Struct(_, items) => 1 + items.iter().map(const_words).sum::<u64>(),
    }
}

fn const_operand_type<N: From<u64>>(v: &ConstValue) -> Option<Type<N>> {
    match v {
        ConstValue::Bytes(_) => Some(Type::Bytes),
        ConstValue::Int(..) | ConstValue::Wide(..) => const_integer(v).map(|(_, ty)| ty),
        ConstValue::Field(_, id) | ConstValue::WideField(_, id) => Some(Type::Field(*id)),
        _ => None,
    }
}

pub(crate) fn const_integer<N: From<u64>>(v: &ConstValue) -> Option<(Integer, Type<N>)> {
    match v {
        ConstValue::Int(x, int) => Some((int.value(*x), (*int).into())),
        ConstValue::Wide(wide, int) => {
            let (signed, bits) = (int.signed, int.bits.into());
            Some((wide.value.clone(), Type::Wide(WideInt { signed, bits })))
        }
        _ => None,
    }
}

fn known_width<N: Size>(int: &WideInt<N>) -> Option<WideInt> {
    let bits = int.bits.known()?;
    Some(WideInt {
        signed: int.signed,
        bits,
    })
}

fn literal<N: Size>(ty: &Type<N>, value: &Integer, span: Span) -> Option<ir::Expr<N>> {
    if let Type::Wide(int) = ty {
        let fits = match known_width(int) {
            Some(int) => int.contains(value),
            None => int.signed || !value.is_negative(),
        };
        return fits.then(|| ir::Expr::Wide {
            value: value.clone(),
            ty: ty.clone(),
            span,
        });
    }
    Some(ir::Expr::Int {
        value: ty.int()?.word(value)?,
        ty: ty.clone(),
        span,
    })
}

fn const_literal<N: Size>(ty: &Type<N>, value: Integer) -> Option<ConstValue> {
    if let Type::Wide(int) = ty {
        let int = known_width(int)?;
        let words = int.words();
        return (int.contains(&value)).then_some(ConstValue::Wide(Wide { value, words }, int));
    }
    let int = ty.int()?;
    Some(ConstValue::Int(int.word(&value)?, int))
}

type Written = Protocol<ast::Stmt, ast::Type, ast::Expr>;
type Typed<N> = Protocol<ir::Stmt<N>, Type<N>>;
type TypedItem<N> = SetupItem<ir::Stmt<N>, Type<N>>;

pub(crate) struct Mixed<N = u64> {
    pub program: ir::Program<N>,
    pub protocols: Vec<Typed<N>>,
    pub instances: Vec<NamedInstance>,
    /// The function that each call through a type or a trait reaches, by the name of its
    /// declaration.
    pub members: Vec<(Span, String)>,
    pub operations: Operations,
}

#[derive(Debug, Clone)]
struct Signature<N> {
    params: Vec<Type<N>>,
    ret: Type<N>,
}

#[derive(Debug, Clone)]
struct LocalInfo<N> {
    ty: Type<N>,
    mutable: bool,
    span: Span,
}

#[derive(Debug, Clone)]
struct Scope<N> {
    frames: Vec<HashMap<String, LocalInfo<N>>>,
    /// The persistent fields in the outermost frame, which only a `set` changes.
    persistent: HashSet<String>,
    failed: HashSet<String>,
    /// The imports that no role has made yet.
    imported: HashSet<String>,
    global: bool,
}

impl<N> Scope<N> {
    fn new() -> Self {
        Self {
            frames: vec![HashMap::new()],
            persistent: HashSet::new(),
            failed: HashSet::new(),
            imported: HashSet::new(),
            global: false,
        }
    }

    fn of_all_roles(roles: &[Role], scopes: &[Self]) -> Self
    where
        N: Clone,
    {
        let mut all = Self {
            global: true,
            ..Self::new()
        };
        for (role, scope) in roles.iter().zip(scopes) {
            let qualified = |name: &String| format!("{}.{name}", role.name);
            for (name, info) in scope.frames.iter().flatten() {
                all.declare(&qualified(name), info.clone());
            }
            all.failed.extend(scope.failed.iter().map(qualified));
        }
        all
    }

    fn unbound(&self, name: &str, span: Span) -> Diagnostic {
        if self.imported.contains(name) {
            let message = format!("a declaration of a role cannot read the import `{name}`");
            return Diagnostic::error(codes::EFFECT, message, span).with_help(
                "every role runs its declarations before an import is made; read it in a handler",
            );
        }
        let imported = name.contains("::");
        if let Some((role, value)) = name.split_once('.').filter(|_| !imported) {
            return if self.global {
                Diagnostic::error(
                    codes::UNKNOWN_NAME,
                    format!("role `{role}` has no value `{value}`"),
                    span,
                )
            } else {
                Diagnostic::error(
                    codes::EFFECT,
                    format!("`{name}` cannot read the value of a role here"),
                    span,
                )
                .with_help("only a `verify { .. }` block without a role reads `Role.name`")
            };
        }
        let error = Diagnostic::error(
            codes::UNKNOWN_NAME,
            format!("unknown variable or constant `{name}`"),
            span,
        );
        if self.global {
            error.with_help(
                "a `verify` block without a role reads the value of a role as `Role.name`",
            )
        } else {
            error
        }
    }

    fn push(&mut self) {
        self.frames.push(HashMap::new());
    }

    fn pop(&mut self) {
        self.frames.pop();
    }

    fn declare(&mut self, name: &str, info: LocalInfo<N>) -> bool {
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

    fn lookup(&self, name: &str) -> Option<&LocalInfo<N>> {
        self.frames.iter().rev().find_map(|f| f.get(name))
    }

    fn is_persistent(&self, name: &str) -> bool {
        self.persistent.contains(name)
            && self.frames.iter().rposition(|f| f.contains_key(name)) == Some(0)
    }
}

struct ExprFlow<'s, N> {
    scope: &'s Scope<N>,
    edges: &'s mut Vec<Arc<str>>,
}

struct Checker<'a, N> {
    ast: &'a ast::Program,
    field_slots: Option<&'a [usize]>,
    errors: Vec<Diagnostic>,
    warnings: Vec<Diagnostic>,

    structs: Vec<ir::StructDef<N>>,
    struct_ids: HashMap<String, usize>,
    /// Where the type of the binding being checked is written.
    annotation: Option<Span>,
    struct_decls: Vec<&'a ast::StructDef>,
    checked: Vec<(Type<N>, usize)>,
    fixed_bytes: Vec<(N, usize)>,
    has_type_cycle: bool,

    aliases: HashMap<&'a str, usize>,
    alias_types: Vec<Option<Type<N>>>,

    generic_structs: HashMap<&'a str, usize>,
    generic_fns: HashMap<&'a str, &'a ast::FuncDef>,
    bound: Vec<Binding<'a, N>>,
    this: Option<This<N>>,
    definition: Definition<'a>,
    /// What `Self` is written for while the operands of a call are matched.
    pattern: Option<&'a ast::Type>,
    traits: Traits<'a, N>,
    operations: Operations,
    operator_calls: HashSet<Span>,
    supplied: BTreeMap<(Type<N>, Purpose), Supplied>,
    supplied_functions: Vec<ir::FuncDef<N>>,
    encodings: BTreeMap<usize, u64>,
    /// Whether the source of these items was checked before.
    trusted: bool,
    /// By declaration, arguments and the definition whose bounds they depend on.
    instance_ids: BTreeMap<(usize, Vec<Argument<N>>, usize), usize>,
    struct_instances: HashMap<usize, StructInstance<N>>,
    function_ids: BTreeMap<(&'a str, Vec<Argument<N>>), Arc<str>>,
    instance_names: HashSet<String>,
    counted_from: usize,
    instances: Vec<Instance<'a, N>>,
    instance: Option<usize>,
    nesting: usize,
    known_instances: &'a [NamedInstance],
    proven_fields: &'a [ir::FieldDef],
    templates: &'a [Template],
    /// What the names of roles stand for in the body that is checked.
    parties: Rc<[Party]>,

    fields: Vec<ir::FieldDef>,
    field_ids: HashMap<String, usize>,
    field_ok: Vec<bool>,

    consts: Vec<ir::ConstDef<N>>,
    const_ids: HashMap<String, usize>,
    visible_consts: usize,

    settled: HashSet<Item>,
    unsettled: bool,

    fn_sigs: HashMap<String, Signature<N>>,
    fn_labels: HashMap<String, ir::Labels>,
    fn_spans: HashMap<String, Span>,

    top_names: HashSet<String>,

    call_edges: HashMap<String, Vec<Arc<str>>>,

    const_budget_words: u64,
    max_integer_bits: u64,

    /// Those of the catalog that this program loads.
    groups: Vec<group::Group>,
    /// That of the `group` line, while the roles of the protocol are checked.
    group: Option<group::Group>,
    counter: Option<usize>,
}

impl<'a, N: Size> Checker<'a, N> {
    fn new(ast: &'a ast::Program, field_slots: Option<&'a [usize]>, max_integer_bits: u64) -> Self {
        Self {
            ast,
            field_slots,
            max_integer_bits,
            errors: Vec::new(),
            warnings: Vec::new(),
            structs: Vec::new(),
            struct_ids: HashMap::new(),
            annotation: None,
            struct_decls: Vec::new(),
            checked: Vec::new(),
            fixed_bytes: Vec::new(),
            has_type_cycle: false,
            aliases: HashMap::new(),
            alias_types: vec![None; ast.aliases.len()],
            generic_structs: HashMap::new(),
            generic_fns: HashMap::new(),
            bound: Vec::new(),
            this: None,
            definition: Definition::default(),
            pattern: None,
            traits: Traits::default(),
            operations: Operations::new(),
            operator_calls: HashSet::new(),
            supplied: BTreeMap::new(),
            encodings: BTreeMap::new(),
            supplied_functions: Vec::new(),
            trusted: false,
            instance_ids: BTreeMap::new(),
            struct_instances: HashMap::new(),
            function_ids: BTreeMap::new(),
            instance_names: HashSet::new(),
            counted_from: 0,
            instances: Vec::new(),
            instance: None,
            nesting: 0,
            known_instances: &[],
            proven_fields: &[],
            templates: &[],
            parties: Rc::default(),
            fields: Vec::new(),
            field_ids: HashMap::new(),
            field_ok: Vec::new(),
            consts: Vec::new(),
            const_ids: HashMap::new(),
            visible_consts: usize::MAX,
            settled: HashSet::new(),
            unsettled: false,
            fn_sigs: HashMap::new(),
            fn_labels: HashMap::new(),
            fn_spans: HashMap::new(),
            top_names: HashSet::new(),
            call_edges: HashMap::new(),
            const_budget_words: MAX_CONST_WORDS,
            groups: Vec::new(),
            group: None,
            counter: None,
        }
    }

    fn run(mut self, protocols: &[Written]) -> Result<Mixed<N>, Vec<Diagnostic>> {
        self.declare_items();
        self.find_groups();
        if self.unsettled {
            return Err(self.errors);
        }
        self.check_struct_cycles();
        self.find_counter();
        match self.field_slots {
            Some(slots) => self.eval_consts(slots),
            None => self.eval_consts_by_need(),
        }
        let ids = &self.const_ids;
        self.consts.sort_by_key(|c| ids.get(&c.name).copied());
        if self.unsettled {
            return Err(self.errors);
        }
        let mut funcs = self.check_functions();
        self.check_recursion();
        let tests = self.check_tests();
        let errors = self.errors.len();
        self.check_templates();
        let protocols = if self.errors.len() == errors {
            (protocols.iter())
                .filter_map(|p| self.check_protocol(p))
                .collect()
        } else {
            Vec::new()
        };
        if self.errors.is_empty() {
            funcs.extend(self.check_instances());
            funcs.append(&mut self.supplied_functions);
            if self.has_members() && self.errors.is_empty() {
                self.check_recursion();
            }
            if N::SYMBOLIC {
                funcs.extend(self.abstract_functions());
            }
        }

        if self.errors.is_empty() {
            assert!(
                self.field_ok.iter().all(|ok| *ok),
                "a field without a modulus is an error"
            );
            let instances = self.named_instances();
            let program = ir::Program {
                fields: self.fields,
                structs: self.structs,
                consts: self.consts,
                funcs,
                tests,
                warnings: self.warnings,
                generic: Audit::default(),
                operator_calls: self.operator_calls,
                encodings: self.encodings,
            };
            Ok(Mixed {
                program,
                protocols,
                instances,
                members: self.traits.reached,
                operations: self.operations,
            })
        } else {
            Err(self.errors)
        }
    }

    fn declare_items(&mut self) {
        for f in &self.ast.fields {
            if self.claim_top(&f.name, f.span) {
                self.field_ids.insert(f.name.clone(), self.fields.len());
                self.fields.push(ir::FieldDef {
                    name: f.name.clone(),
                    modulus: Modulus::Word(WordModulus::default()),
                    encoding: f.encoding,
                });
                self.field_ok.push(false);
            }
        }
        for (decl, s) in self.ast.structs.iter().enumerate() {
            if !self.claim_top(&s.name, s.span) {
                continue;
            }
            if !s.generics.is_empty() {
                if s.name == crate::CHECKED {
                    self.errors.push(Diagnostic::error(
                        codes::BUILTIN_REDEFINED,
                        format!("`{}` is a built-in and cannot be redefined", s.name),
                        s.span,
                    ));
                }
                self.generic_structs.insert(&s.name, decl);
                continue;
            }
            let id = self.structs.len();
            self.struct_ids.insert(s.name.clone(), id);
            self.structs.push(ir::StructDef {
                name: s.name.clone(),
                distinct: s.distinct,
                opaque: s.opaque,
                variants: s.variants.clone(),
                fields: Vec::new(),
                labels: Vec::new(),
            });
            self.struct_decls.push(s);
        }
        for (k, alias) in self.ast.aliases.iter().enumerate() {
            if self.claim_top(&alias.name, alias.span) {
                self.aliases.insert(&alias.name, k);
            }
        }
        for (k, c) in self.ast.consts.iter().enumerate() {
            self.const_ids.entry(c.name.clone()).or_insert(k);
        }
        self.list_traits();
        if N::SYMBOLIC && self.has_members() {
            self.check_trait_items();
            if !self.errors.is_empty() {
                self.unsettled = true;
                return;
            }
        }
        self.settle_lengths();
        if self.unsettled {
            return;
        }
        for id in 0..self.struct_decls.len() {
            self.settle(Item::Struct(id));
        }

        for (k, c) in self.ast.consts.iter().enumerate() {
            if !self.claim_top(&c.name, c.span) && self.const_ids.get(&c.name) == Some(&k) {
                self.const_ids.remove(&c.name);
            }
        }

        if N::SYMBOLIC && self.has_members() {
            self.check_impls();
            if !self.errors.is_empty() {
                self.unsettled = true;
                return;
            }
        }

        for f in &self.ast.funcs {
            let is_template = f.owner.is_some_and(|at| self.ast.impls[at].all_fields);
            if N::SYMBOLIC && is_template {
                continue;
            }
            if !self.claim_top(&f.name, f.span) || self.parameter_length(f) {
                continue;
            }
            self.fn_spans.insert(f.name.clone(), f.span);
            if !f.generics.is_empty() {
                self.generic_fns.insert(&f.name, f);
                if !N::SYMBOLIC {
                    continue;
                }
            }
            self.define(&f.generics, f.owner, f.span, |this| {
                let (signature, labels) = this.resolve_signature(f);
                this.fn_labels.insert(f.name.clone(), labels);
                this.fn_sigs.insert(f.name.clone(), signature);
            });
        }
    }

    fn resolve_signature(&mut self, f: &ast::FuncDef) -> (Signature<N>, ir::Labels) {
        self.resolve_types(&f.params, &f.ret, f.span)
    }

    fn resolve_types(
        &mut self,
        declared: &[ast::Param],
        ret: &ast::Type,
        span: Span,
    ) -> (Signature<N>, ir::Labels) {
        let mut params = Vec::new();
        let mut labels = ir::Labels::default();
        for p in declared {
            if let Some((t, label)) = self.resolve_declared(&p.ty, p.span) {
                params.push(t);
                labels.params.push(label);
            }
        }
        let (ret, ret_label) = self
            .resolve_declared(ret, span)
            .unwrap_or((Type::Unit, None));
        labels.ret = ret_label;
        (Signature { params, ret }, labels)
    }

    fn resolve_struct(&mut self, id: usize) {
        let s = self.struct_decls[id];
        self.check_predicates(&s.generics);
        self.structs[id] = self.struct_fields(s);
    }

    fn struct_fields(&mut self, s: &ast::StructDef) -> ir::StructDef<N> {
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
            let resolved = if s.variants.is_empty() {
                self.resolve_declared(fty, *fspan)
            } else {
                self.resolve_type(fty, *fspan).map(|t| (t, None))
            };
            if let Some((t, label)) = resolved {
                fields.push((fname.clone(), t));
                labels.push(label);
            }
        }
        ir::StructDef {
            name: s.name.clone(),
            distinct: s.distinct,
            opaque: s.opaque,
            variants: s.variants.clone(),
            fields,
            labels,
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
        let mut color = vec![0u8; n];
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
        self.has_type_cycle = has_cycle;
        if has_cycle {
            let names: Vec<String> = self.structs.iter().map(|s| s.name.clone()).collect();
            self.errors.push(Diagnostic::error(
                codes::RECURSION,
                format!(
                    "recursive struct type (a struct cannot contain itself by value): {}",
                    names.join(", ")
                ),
                self.ast.structs.first().map_or(Span::new(0, 0), |s| s.span),
            ));
        }
    }

    fn is_type(&self, name: &str) -> bool {
        self.struct_ids.contains_key(name)
            || self.generic_structs.contains_key(name)
            || self.field_ids.contains_key(name)
            || self.aliases.contains_key(name)
    }

    fn alias(&self, name: &str) -> Option<Option<&Type<N>>> {
        (self.aliases.get(name)).map(|&k| self.alias_types[k].as_ref())
    }

    fn resolve_type(&mut self, t: &ast::Type, span: Span) -> Option<Type<N>> {
        if let ast::Type::Named(name) | ast::Type::Instance(name, _) = t
            && self.is_type_param(name)
        {
            return self.param_type(t, span);
        }
        if let ast::Type::Named(name) = t
            && let Some(ty) = self.alias(name)
        {
            return ty.cloned();
        }
        if let ast::Type::Named(name) = t
            && self.is_member(name)
        {
            let ty = self.member_type(name, span);
            return self.or_unresolved(name, span, ty);
        }
        match t {
            ast::Type::U(b) => Some(Type::U(*b)),
            ast::Type::I(b) => Some(Type::I(*b)),
            ast::Type::Sized { signed, bits } => self.sized_integer(*signed, bits, span),
            ast::Type::Bool => Some(Type::Bool),
            ast::Type::Bytes => Some(Type::Bytes),
            ast::Type::Unit => Some(Type::Unit),
            ast::Type::Array(elem, n) => {
                let e = self.resolve_element(elem, span)?;
                Some(Type::Array(Box::new(e), self.length(n)?))
            }
            ast::Type::Checked(inner) => {
                let inner = self.resolve_type(inner, span)?;
                Some(self.checked_type(inner))
            }
            ast::Type::Instance(name, args) if name == crate::STD_BYTES => {
                self.written_bytes(args, span)
            }
            ast::Type::Instance(name, args) => self.struct_type(name, args, span),
            ast::Type::Named(name) => match self.named_struct(name, span) {
                Some(id) => Some(Type::Struct(id)),
                None if self.field_ids.contains_key(name) => {
                    Some(Type::Field(self.field_ids[name]))
                }
                None if self.generic_structs.contains_key(name.as_str()) => {
                    self.struct_type(name, &[], span)
                }
                None if self.ciphertext_of(t).is_some() => {
                    let message =
                        format!("only a ciphertext of `enc` has the type `{name}` and a width");
                    let error = Diagnostic::error(codes::PRIMITIVE_TYPE, message, span);
                    self.errors.push(error);
                    None
                }
                None => {
                    let error = Diagnostic::error(
                        codes::UNKNOWN_NAME,
                        format!("unknown type `{name}`"),
                        span,
                    );
                    self.errors.push(match name.rsplit("::").next() {
                        Some(crate::USIZE) => error.with_help("`usize` is only the type of a `const`; a size has type `u64` in an expression"),
                        Some(crate::UINT | crate::INT) => {
                            error.with_help(format!("give its width, as in `{name}<512>`"))
                        }
                        _ => error,
                    });
                    None
                }
            },
            ast::Type::Qualified(label, inner) => {
                self.qualifier_error(format!("`{label}` is not allowed here"), span);
                self.resolve_type(inner, span)
            }
        }
    }

    fn resolve_declared(&mut self, t: &ast::Type, span: Span) -> Option<(Type<N>, Option<Label>)> {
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
                ast::Type::Array(Box::new(self.unqualified(elem, span, label)), n.clone())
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

    fn checked_type(&mut self, inner: Type<N>) -> Type<N> {
        if let Some((_, id)) = self.checked.iter().find(|(t, _)| *t == inner) {
            return Type::Struct(*id);
        }
        let id = self.structs.len();
        self.structs.push(ir::StructDef {
            name: format!("Checked<{}>", self.type_str(&inner)),
            distinct: false,
            opaque: false,
            variants: Vec::new(),
            fields: vec![("ok".into(), Type::Bool), ("v".into(), inner.clone())],
            labels: vec![None, None],
        });
        self.checked.push((inner, id));
        Type::Struct(id)
    }

    fn type_str(&self, t: &Type<N>) -> String {
        match t {
            Type::Struct(id) => self.structs[*id].name.clone(),
            Type::Field(id) => self.fields[*id].name.clone(),
            Type::Array(elem, n) => format!("[{}; {n}]", self.type_str(elem)),
            other => other.to_string(),
        }
    }

    fn type_mismatch(&mut self, expected: &Type<N>, actual: &Type<N>, span: Span) {
        let has_point = self.is_catalog_point(expected) || self.is_catalog_point(actual);
        let has_distinct = [expected, actual]
            .into_iter()
            .any(|ty| matches!(ty, Type::Struct(id) if self.structs[*id].distinct));
        if !has_distinct && !has_point && (expected.is_field() || actual.is_field()) {
            return self.field_mismatch(expected, actual, span);
        }
        let mut error = Diagnostic::error(
            codes::TYPE_MISMATCH,
            format!(
                "type mismatch: expected `{}`, found `{}`",
                self.type_str(expected),
                self.type_str(actual)
            ),
            span,
        );
        if has_distinct {
            error = error.with_help(
                "`T(x)` constructs a value of a distinct type `T`, and `x.value` reads what is inside",
            );
        }
        self.errors
            .push(self.with_declarations(error, &[expected, actual]));
    }

    /// `error` with the declaration of every type of `named`, or of a part of one, that has one.
    fn with_declarations(&self, mut error: Diagnostic, named: &[&Type<N>]) -> Diagnostic {
        if !self.is_mixed() {
            return error;
        }
        let mut found = Vec::new();
        for ty in named {
            self.list_declarations(ty, &mut found);
        }
        for (name, span) in found {
            error = error.with_note(format!("`{name}` is declared here"), Some(span));
        }
        error
    }

    fn list_declarations(&self, ty: &Type<N>, found: &mut Vec<(&'a str, Span)>) {
        let declared = match ty {
            Type::Array(elem, _) => return self.list_declarations(elem, found),
            Type::Field(id) => {
                let name = &self.fields[*id].name;
                let decl = self.ast.fields.iter().find(|f| f.name == *name);
                decl.map(|f| (f.name.as_str(), f.span))
            }
            Type::Struct(id) => {
                let decl = self.struct_declaration(*id);
                decl.map(|s| (s.name.as_str(), s.span))
            }
            _ => None,
        };
        let is_built_in =
            |(name, span): (&str, Span)| span.start == span.end || member(name).is_some();
        if let Some(declared) = declared
            && !is_built_in(declared)
            && !found.contains(&declared)
        {
            found.push(declared);
        }
        if let Type::Struct(id) = ty {
            for ty in self.type_arguments(*id) {
                self.list_declarations(ty, found);
            }
        }
    }

    fn field_mismatch(&mut self, expected: &Type<N>, actual: &Type<N>, span: Span) {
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
        let error = Diagnostic::error(
            codes::FIELD_MISMATCH,
            format!("mismatched types: `{e}` and `{a}`"),
            span,
        );
        self.errors
            .push(self.with_declarations(error.with_help(help), &[expected, actual]));
    }

    fn field_operator(&mut self, what: &str, span: Span) {
        self.errors.push(
            Diagnostic::error(codes::FIELD_OPERATOR, format!("{what} is not defined on field types"), span)
                .with_help(
                    "fields have `+ - * /`, unary `-`, `==` and `!=`; for integer operations convert with `to_u256(..)`, and back with `F::reduce(..)` or `F::from_u256(..)`",
                ),
        );
    }

    fn signed_operator(&mut self, operator: &str, ty: &Type<N>, span: Span) {
        self.errors.push(
            Diagnostic::error(
                codes::TYPE_MISMATCH,
                format!("`{operator}` is not defined on the signed type `{ty}`"),
                span,
            )
            .with_help(
                "signed integers have `+ - * / %`, `+% -% *%`, unary `-` and comparisons; shifts and bit operators take unsigned integers",
            ),
        );
    }

    fn check_operand(&mut self, op: BinOp, ty: &Type<N>, span: Span) -> Option<()> {
        if ty.is_field() && !is_field_op(op) {
            self.field_operator(&format!("`{}`", binop_str(op)), span);
            return None;
        }
        if ty.is_signed() && op.needs_unsigned() {
            self.signed_operator(binop_str(op), ty, span);
            return None;
        }
        if !is_numeric(ty) {
            self.errors.push(Diagnostic::error(
                codes::TYPE_MISMATCH,
                "arithmetic and bitwise operators require integer operands",
                span,
            ));
            return None;
        }
        Some(())
    }

    fn literal_out_of_range(&mut self, ty: &Type<N>, value: &Integer, span: Span) {
        let shown = if value.is_negative() {
            value.to_string()
        } else {
            value.to_hex()
        };
        let help = match ty {
            Type::Wide(_) => "use a wider type".to_string(),
            _ => format!(
                "use a wider type or an explicit width suffix such as `{}`",
                if ty.is_signed() { "i256" } else { "u256" }
            ),
        };
        let message = format!("integer literal {shown} does not fit `{ty}`");
        self.errors
            .push(Diagnostic::error(codes::OUT_OF_RANGE, message, span).with_help(help));
    }

    fn int_literal(&mut self, ty: &Type<N>, value: &Integer, span: Span) -> Option<ir::Expr<N>> {
        let literal = literal(ty, value, span);
        if literal.is_none() {
            self.literal_out_of_range(ty, value, span);
        }
        literal
    }

    fn const_int_literal(
        &mut self,
        ty: &Type<N>,
        value: &Integer,
        span: Span,
    ) -> Option<ConstValue> {
        let Some(literal) = const_literal(ty, value.clone()) else {
            self.literal_out_of_range(ty, value, span);
            return None;
        };
        self.charge_const_size(const_words(&literal), span)?;
        Some(literal)
    }

    fn field_literal(&mut self, v: &Integer, id: usize, span: Span) -> Option<ConstValue> {
        if !self.field_ok[id] {
            return None;
        }
        let f = &self.fields[id];
        match &f.modulus {
            Modulus::Word(word) => {
                if let Some(v) = v.to_u256().filter(|v| *v < word.m) {
                    return Some(ConstValue::Field(v, id));
                }
            }
            Modulus::Wide { m, .. } if v < m => {
                let (value, words) = (v.clone(), f.words());
                return Some(ConstValue::WideField(Wide { value, words }, id));
            }
            Modulus::Wide { .. } => {}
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

    fn field_constant(&mut self, e: &ast::Expr, what: &str) -> Option<Integer> {
        let errors = self.errors.len();
        let value = self.exact_integer(e, what);
        if self.errors[errors..].iter().all(|d| d.code != codes::LIMIT) {
            self.errors.truncate(errors);
        }
        value
    }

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
        let Some(m) = self.field_constant(&decl.modulus, "field modulus") else {
            if self.errors.len() > errors {
                return;
            }
            let msg = format!("the modulus of `{name}` must be a constant integer expression");
            return fail(self, msg, None);
        };
        if m < Integer::from(3) || !m.bit(0) {
            let msg = format!("the modulus of `{name}` must be odd and at least 3");
            return fail(self, msg, Some(format!("it is {}", m.to_hex())));
        }
        let what = format!("the modulus of `{name}`");
        if (self.within_integer_limit(&what, m.bit_len(), decl.modulus.span())).is_none() {
            return;
        }
        let proof = match (&decl.cert, m.to_u64()) {
            (Some(cert), _) => self
                .certificate(cert)
                .and_then(|c| field::check_certificate(&m, &c).map_err(Some)),
            (None, Some(m)) if field::is_prime_u64(m) => Ok(()),
            (None, Some(_)) => Err(None),
            (None, None) if field::standard_prime(&m).is_some() => Ok(()),
            (None, None) => Err(Some(
                "it is above 2^64, not a built-in standard prime, and has no certificate (`by { q^e: a, ... }`)".to_string(),
            )),
        };
        if let Err(reason) = proof {
            if self.errors.len() > errors {
                return;
            }
            let note = match (field::composite_witness(&m), reason) {
                (Some(w), _) => {
                    format!("it is composite: {} is a Miller-Rabin witness", w.to_hex())
                }
                (None, Some(r)) => r,
                (None, None) => "it is composite".to_string(),
            };
            let msg = format!("the modulus of `{name}` is not proven prime");
            return fail(self, msg, Some(note));
        }
        let Some(z) = field::least_non_residue(&m) else {
            let msg = format!("the modulus of `{name}` has no quadratic non-residue below 2^16");
            return fail(self, msg, None);
        };
        self.fields[id].modulus = if let Some((m, z)) = m.to_u256().zip(z.to_u256()) {
            let n0 = field::mont_n0(m);
            let (r, r2) = field::mont_r(m);
            Modulus::Word(WordModulus { m, z, n0, r, r2 })
        } else {
            Modulus::Wide { m, z }
        };
        self.field_ok[id] = true;
    }

    fn certificate(
        &mut self,
        cert: &[ast::CertFactor],
    ) -> Result<Vec<field::Factor>, Option<String>> {
        let mut out = Vec::with_capacity(cert.len());
        for f in cert {
            const WHAT: &str = "certificate entry";
            let errors = self.errors.len();
            let entry = (
                self.field_constant(&f.prime, WHAT),
                self.field_constant(&f.witness, WHAT),
            );
            let (Some(q), Some(a)) = entry else {
                if self.errors.len() == errors {
                    self.errors.push(Diagnostic::error(
                        codes::FIELD_DECL,
                        "a certificate entry must be constant integers",
                        f.span,
                    ));
                }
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

    fn builtin(&self, name: &str) -> Option<Resolved> {
        if name == Builtin::Select.name() {
            return Some(Resolved::Select);
        }
        if name == crate::REINTERPRET {
            return Some(Resolved::Reinterpret);
        }
        if name == crate::JOIN {
            return Some(Resolved::Join);
        }
        if name == crate::BE_BYTES {
            return Some(Resolved::BeBytes);
        }
        if let Some(curve) = linked_hash(name) {
            return Some(Resolved::Hash(curve));
        }
        if linked_primitive(name).is_some() {
            return Some(Resolved::Primitive(name.into()));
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
            .filter(|&f| f != FieldFn::New || self.library_option().is_some())
            .ok_or_else(|| member.to_string());
        Some(Resolved::Associated(id, f))
    }

    fn check_pair(
        &mut self,
        a: &ast::Expr,
        b: &ast::Expr,
        expected: &Option<Type<N>>,
        scope: &Scope<N>,
        edges: &mut Vec<Arc<str>>,
    ) -> Option<(ir::Expr<N>, ir::Expr<N>)> {
        if self.is_unsuffixed(a, scope) && !self.is_unsuffixed(b, scope) {
            let y = self.check_expr(b, None, scope, edges)?;
            let x = self.check_expr(a, Some(ir::expr_type(&y)), scope, edges)?;
            return Some((x, y));
        }
        let x = self.check_expr(
            a,
            self.unsuffixed_type(a, expected.as_ref(), scope),
            scope,
            edges,
        )?;
        let y = self.check_expr(b, Some(ir::expr_type(&x)), scope, edges)?;
        Some((x, y))
    }

    fn word_field(&mut self, id: usize, f: FieldFn, span: Span) -> Option<()> {
        let field = &self.fields[id];
        if !(field.is_wide() && f.needs_word()) {
            return Some(());
        }
        let message = format!(
            "`{}` needs a modulus of at most 256 bits, and that of `{}` has {}",
            f.name(),
            field.name,
            field.modulus().bit_len()
        );
        let help = format!(
            "use `{0}::value(..)`, `{0}::reduce(..)` or the byte functions",
            field.name
        );
        self.errors
            .push(Diagnostic::error(codes::FIELD_OPERATOR, message, span).with_help(help));
        None
    }

    fn unsigned_argument(
        &mut self,
        a: &ast::Expr,
        scope: &Scope<N>,
        edges: &mut Vec<Arc<str>>,
    ) -> Option<ir::Expr<N>> {
        let u256 = Type::U(Bits::B256);
        let expected = self.unsuffixed_type(a, Some(&u256), scope);
        let argument = self.check_expr(a, expected, scope, edges)?;
        let ty = ir::expr_type(&argument);
        if !ty.is_unsigned() {
            self.type_mismatch(&u256, &ty, a.span());
            return None;
        }
        Some(argument)
    }

    fn reinterpreted(&self, ty: &Type<N>, expected: Option<Type<N>>) -> Option<Type<N>> {
        let word = Type::U(Bits::B256);
        match ty {
            Type::Wide(int) => {
                let words = known_width(int)?.words();
                Some(Type::Array(Box::new(word), words.into()))
            }
            Type::Array(elem, _) if **elem == word => expected
                .filter(|to| matches!(to, Type::Wide(_)))
                .filter(|to| self.reinterpreted(to, None).as_ref() == Some(ty)),
            _ => Some(ty.int()?.reinterpreted().into()),
        }
    }

    fn field_result(&mut self, id: usize, f: FieldFn, span: Span) -> Option<Type<N>> {
        let output = f.output(id, &self.fields[id]);
        if f == FieldFn::New {
            self.option_of(output, span)
        } else if f.is_fallible() {
            Some(self.checked_type(output))
        } else {
            Some(output)
        }
    }

    fn check_builtin(
        &mut self,
        b: Resolved,
        args: &[ast::Expr],
        span: Span,
        expected: Option<Type<N>>,
        flow: ExprFlow<'_, N>,
    ) -> Option<ir::Expr<N>> {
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
        let (builtin, args, ty) = match b {
            Resolved::Select => {
                arity(self, "select", 3)?;
                let c = self.check_expr(&args[0], Some(Type::Bool), scope, edges)?;
                let (x, y) = self.check_pair(&args[1], &args[2], &expected, scope, edges)?;
                let ty = ir::expr_type(&x);
                if !ty.is_unsigned() && !matches!(ty, Type::Bool | Type::Field(_)) {
                    self.errors.push(Diagnostic::error(
                        codes::TYPE_MISMATCH,
                        format!(
                            "`select` chooses between unsigned integers, `bool` values or field values, found `{}`",
                            self.type_str(&ty)
                        ),
                        span,
                    ));
                    return None;
                }
                (Builtin::Select, vec![c, x, y], ty)
            }
            Resolved::Reinterpret => {
                arity(self, crate::REINTERPRET, 1)?;
                let x = self.check_expr(&args[0], None, scope, edges)?;
                let from = ir::expr_type(&x);
                let Some(ty) = self.reinterpreted(&from, expected) else {
                    let found = self.type_str(&from);
                    self.errors.push(Diagnostic::error(
                        codes::TYPE_MISMATCH,
                        format!("`{}` takes an integer, found `{found}`", crate::REINTERPRET),
                        x.span(),
                    ));
                    return None;
                };
                (Builtin::Reinterpret, vec![x], ty)
            }
            Resolved::Join => {
                let (joined, ty) = self.check_join(args, span, ExprFlow { scope, edges })?;
                (Builtin::Join, joined, ty)
            }
            Resolved::BeBytes => {
                return self.check_be_bytes(args, span, ExprFlow { scope, edges });
            }
            Resolved::Hash(curve) => {
                let hashed = self.check_hash(args, ExprFlow { scope, edges })?;
                (Builtin::Hash, hashed, self.digest_type(curve, span)?)
            }
            Resolved::Primitive(name) => {
                let call = linked_primitive(&name)?;
                self.check_primitive(&call, args, (span, expected), ExprFlow { scope, edges })?
            }
            Resolved::Int(f) => {
                arity(self, f.name(), 2)?;
                let expected = expected.filter(|_| f.saturating);
                let (x, y) = self.check_pair(&args[0], &args[1], &expected, scope, edges)?;
                let ty = ir::expr_type(&x);
                if !ty.is_unsigned() {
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
                let scalar = self.module_scalar(span);
                let wanted = self.unsuffixed_type(&args[0], scalar.as_ref(), scope);
                let x = self.check_expr(&args[0], wanted, scope, edges)?;
                if f == FieldFn::Inv {
                    self.refuse_zero_inverse(&x)?;
                }
                let Type::Field(id) = ir::expr_type(&x) else {
                    let found = self.type_str(&ir::expr_type(&x));
                    self.errors.push(Diagnostic::error(
                        codes::TYPE_MISMATCH,
                        format!("`{}` takes a field value, found `{found}`", f.name()),
                        x.span(),
                    ));
                    return None;
                };
                self.word_field(id, f, span)?;
                let mut checked = vec![x];
                if f == FieldFn::Pow {
                    checked.push(self.unsigned_argument(&args[1], scope, edges)?);
                }
                let ty = self.field_result(id, f, span)?;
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
                let params = f.params(id, &self.fields[id]);
                let name = format!("{}::{}", self.fields[id].name, f.name());
                arity(self, &name, params.len())?;
                self.word_field(id, f, span)?;
                let mut checked = Vec::with_capacity(args.len());
                for (a, p) in args.iter().zip(params) {
                    checked.push(if f.takes_any_width() {
                        self.unsigned_argument(a, scope, edges)?
                    } else {
                        self.check_expr(a, Some(p), scope, edges)?
                    });
                }
                let ty = self.field_result(id, f, span)?;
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

    fn eval_consts(&mut self, slots: &[usize]) {
        let mut fields = slots.iter().enumerate().peekable();
        for k in 0..self.ast.consts.len() {
            while let Some((f, _)) = fields.next_if(|&(_, &slot)| slot <= k) {
                self.settle(Item::Field(f));
            }
            self.settle(Item::Const(k));
        }
        for (f, _) in fields {
            self.settle(Item::Field(f));
        }
    }

    fn eval_const_decl(&mut self, c: &ast::ConstDef) {
        if c.ty.is_named(crate::USIZE) && !self.is_type(crate::USIZE) {
            if let Some(n) = self.exact_size(&c.value, "`usize` constant") {
                self.consts.push(ir::ConstDef {
                    name: c.name.clone(),
                    ty: Type::U(Bits::B64),
                    value: size_value(n),
                    span: c.span,
                });
            }
            return;
        }
        let trusted = self.trusted;
        self.trusted |= crate::preview::group::is_line(&c.name);
        let value = (self.resolve_type(&c.ty, c.span)).and_then(|ty| {
            let value = self.eval_const(&c.value, Some(&ty))?;
            let value = self.validate_const(value, &ty, &c.name, c.span)?;
            Some((ty, value))
        });
        self.trusted = trusted;
        if let Some((ty, v)) = value {
            self.consts.push(ir::ConstDef {
                name: c.name.clone(),
                ty,
                value: v,
                span: c.span,
            });
        }
    }

    fn check_field_decl(&mut self, f: &ast::FieldDecl) {
        if let Some(&id) = self.field_ids.get(&f.name)
            && !self.field_ok[id]
        {
            if let Some(proven) = self.proven_fields.iter().find(|p| p.name == f.name) {
                self.fields[id] = proven.clone();
                self.field_ok[id] = true;
            } else {
                self.declare_field(id, f);
            }
        }
    }

    fn validate_const(
        &mut self,
        v: ConstValue,
        ty: &Type<N>,
        name: &str,
        span: Span,
    ) -> Option<ConstValue> {
        match (&v, ty) {
            (ConstValue::Int(x, int), Type::U(_) | Type::I(_)) => {
                if Type::from(*int) != *ty {
                    self.type_mismatch(ty, &(*int).into(), span);
                    return None;
                }
                if !int.contains(*x) {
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
            (ConstValue::Field(_, a) | ConstValue::WideField(_, a), Type::Field(b)) if a == b => {
                Some(v)
            }
            (ConstValue::Field(_, a) | ConstValue::WideField(_, a), _) => {
                self.type_mismatch(ty, &Type::Field(*a), span);
                None
            }
            (ConstValue::Int(..) | ConstValue::Wide(..), _) if ty.is_int() || ty.is_field() => {
                let actual = const_operand_type(&v)?;
                if actual != *ty {
                    self.type_mismatch(ty, &actual, span);
                    return None;
                }
                Some(v)
            }
            (ConstValue::Bool(_), Type::Bool)
            | (ConstValue::Bytes(_), Type::Bytes)
            | (ConstValue::Unit, Type::Unit) => Some(v),
            (ConstValue::Array(items), Type::Array(elem, n)) => {
                if n.known() != Some(items.len() as u64) {
                    self.const_mismatch(name, ty, span);
                    return None;
                }
                let mut out = Vec::with_capacity(items.len());
                for item in items {
                    out.push(self.validate_const(item.clone(), elem, name, span)?);
                }
                Some(ConstValue::Array(out))
            }
            (ConstValue::Struct(actual, items), Type::Struct(id)) => {
                if actual != id {
                    self.type_mismatch(ty, &Type::Struct(*actual), span);
                    return None;
                }
                let field_types: Vec<Type<N>> = self.structs[*id]
                    .fields
                    .iter()
                    .map(|(_, t)| t.clone())
                    .collect();
                let mut out = Vec::with_capacity(items.len());
                for (item, fty) in items.iter().zip(&field_types) {
                    out.push(self.validate_const(item.clone(), fty, name, span)?);
                }
                Some(ConstValue::Struct(*id, out))
            }
            _ => {
                self.const_mismatch(name, ty, span);
                None
            }
        }
    }

    fn const_mismatch(&mut self, name: &str, ty: &Type<N>, span: Span) {
        let error = Diagnostic::error(
            codes::TYPE_MISMATCH,
            format!(
                "constant `{name}` does not match its declared type `{}`",
                self.type_str(ty)
            ),
            span,
        );
        self.errors.push(self.with_declarations(error, &[ty]));
    }

    fn eval_const(&mut self, e: &ast::Expr, expected: Option<&Type<N>>) -> Option<ConstValue> {
        if let Some((value, ty)) = negated_literal(e, expected) {
            return self.const_int_literal(&ty, &value, e.span());
        }
        match e {
            ast::Expr::Int {
                value,
                ty: None,
                span,
            } if matches!(expected, Some(Type::Field(_))) => {
                let Some(&Type::Field(id)) = expected else {
                    return None;
                };
                let literal = self.field_literal(value, id, *span)?;
                self.charge_const_size(const_words(&literal), *span)?;
                Some(literal)
            }
            ast::Expr::Int { value, ty, span } => {
                self.const_int_literal(&literal_type(*ty, expected), value, *span)
            }
            ast::Expr::Bool { value, span } => {
                self.charge_const_size(1, *span)?;
                Some(ConstValue::Bool(*value))
            }
            ast::Expr::Bytes { value, span } => self.eval_const_bytes(value, expected, *span),
            ast::Expr::Unit { span } => {
                self.charge_const_size(1, *span)?;
                Some(ConstValue::Unit)
            }
            ast::Expr::Local { name, span } => {
                if self.binding(name).is_some() {
                    self.errors.push(
                        Diagnostic::error(
                            codes::NOT_CONSTANT,
                            format!("the constant parameter `{name}` cannot be used here"),
                            *span,
                        )
                        .with_help(
                            "combine it with `+ - * / %`, `bit_len(..)` and `word_bits(..)` only",
                        ),
                    );
                    return None;
                }
                if self.is_member(name) {
                    return self.eval_member(name, expected, *span);
                }
                let Some(value) = self.constant(name).map(|c| c.value.clone()) else {
                    if self.field_slots.is_none() && self.const_ids.contains_key(name) {
                        return None;
                    }
                    self.errors.push(Diagnostic::error(codes::NOT_CONSTANT,
                        format!(
                            "`{name}` is not a constant in scope here (constants may only reference constants declared earlier)"
                        ),
                        *span,
                    ));
                    return None;
                };
                self.charge_const_size(const_words(&value), *span)?;
                Some(value)
            }
            ast::Expr::Unary { op, operand, span } => {
                let v = self.eval_const(operand, expected)?;
                self.eval_const_unary(*op, v, *span)
            }
            ast::Expr::Binary { op, lhs, rhs, span } => {
                let (l, r) = match op {
                    BinOp::Shl | BinOp::Shr => {
                        let l = self.eval_const(lhs, expected.filter(|t| is_numeric(t)))?;
                        let r = self.eval_const(rhs, None)?;
                        (l, r)
                    }
                    BinOp::Add if self.joins_literal(lhs, rhs) => {
                        let l = self.eval_const(lhs, Some(&Type::Bytes))?;
                        let r = self.eval_const(rhs, Some(&Type::Bytes))?;
                        (l, r)
                    }
                    BinOp::Eq | BinOp::Ne | BinOp::Lt | BinOp::Le | BinOp::Gt | BinOp::Ge => {
                        let scope = Scope::new();
                        if self.follows_other_operand(lhs, rhs)
                            || matches!(op, BinOp::Eq | BinOp::Ne)
                                && !self.has_own_type(lhs, &scope)
                                && self.has_own_type(rhs, &scope)
                        {
                            let r = self.eval_const(rhs, None)?;
                            let l = self.eval_const(lhs, const_operand_type(&r).as_ref())?;
                            (l, r)
                        } else {
                            let l = self.eval_const(lhs, None)?;
                            let r = self.eval_const(rhs, const_operand_type(&l).as_ref())?;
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
                            let l = self.eval_const(lhs, const_operand_type(&r).as_ref())?;
                            (l, r)
                        } else {
                            let l = self.eval_const(lhs, expected.filter(|t| is_numeric(t)))?;
                            let r = self.eval_const(rhs, const_operand_type(&l).as_ref())?;
                            (l, r)
                        }
                    }
                };
                self.eval_const_binary(*op, l, r, *span)
            }
            ast::Expr::Cast { value, ty, span } => {
                let v = self.eval_const(value, None)?;
                let to = self.resolve_type(ty, *span)?;
                let from: Option<(_, Type<N>)> = match v {
                    ConstValue::Bool(b) => Some((Integer::from(u64::from(b)), Type::Bool)),
                    _ => const_integer(&v),
                };
                let Some((value, from)) = from.filter(|_| to.is_int()) else {
                    self.errors.push(Diagnostic::error(
                        codes::NOT_CONSTANT,
                        "cast in a constant must be from an integer or a `bool` to an integer type",
                        *span,
                    ));
                    return None;
                };
                let shown = value.to_string();
                let Some(cast) = const_literal(&to, value) else {
                    let help = if from.is_signed() || to.is_signed() {
                        format!("`{to}` is from {}", wide::range(&to))
                    } else {
                        let mask = to.int().map_or_else(String::new, |to| to.max().to_hex());
                        let suffix = from.int().map_or("", IntType::name);
                        format!("to keep the low bits, mask first: `(x & {mask}{suffix}) as {to}`")
                    };
                    let message = format!(
                        "`{shown} as {to}` does not fit: a constant narrowing `as` must not truncate"
                    );
                    let error = Diagnostic::error(codes::CONST_CAST_OVERFLOW, message, *span);
                    self.errors.push(error.with_help(help));
                    return None;
                };
                self.charge_const_size(const_words(&cast), *span)?;
                Some(cast)
            }
            ast::Expr::StructLit { name, fields, span } => {
                let id = if let Some(&decl) = self.generic_structs.get(name.as_str()) {
                    self.struct_literal(decl, fields, expected, &Scope::new(), *span)?
                } else {
                    self.named_struct(name, *span)?
                };
                self.refuse_opaque(&Type::Struct(id), "construct it from its fields", *span)?;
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
                if ordered.iter().any(std::option::Option::is_none) {
                    self.errors.push(Diagnostic::error(
                        codes::MISSING_FIELDS,
                        format!("struct literal `{name}` is missing fields"),
                        *span,
                    ));
                    return None;
                }
                let items: Vec<ConstValue> = ordered.into_iter().map(|o| o.unwrap()).collect();
                self.charge_const_size(1, *span)?;
                Some(ConstValue::Struct(id, items))
            }
            ast::Expr::ArrayLit { elements, span } => {
                let elem_expected = match expected {
                    Some(Type::Array(elem, _)) => Some((**elem).clone()),
                    _ => None,
                };
                self.charge_const_size(1, *span)?;
                let mut items = Vec::with_capacity(elements.len());
                for el in elements {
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
                let count = self.length(count)?.known()?;
                let v = self.eval_const(element, elem_expected.as_ref())?;
                let words = const_words(&v)
                    .checked_mul(count)
                    .and_then(|w| w.checked_add(1));
                let Some(words) = words else {
                    self.errors.push(Diagnostic::error(codes::NOT_CONSTANT,
                        "constant is too large to fold (element count overflows the compile-time budget)",
                        *span,
                    ));
                    return None;
                };
                self.charge_const_size(words, *span)?;
                Some(ConstValue::Array(vec![v; count as usize]))
            }
            ast::Expr::Index { base, index, span } => {
                let i = self.eval_const(index, None)?;
                let Some(ix) = unsigned_value(&i) else {
                    self.errors.push(Diagnostic::error(
                        codes::NOT_CONSTANT,
                        "constant index requires an unsigned integer index into a constant array",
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
                let mut projected = None;
                let mut table_len = None;
                if let ast::Expr::Local { name, .. } = base.as_ref()
                    && let Some(def) = self.constant(name)
                    && let ConstValue::Array(items) = &def.value
                {
                    table_len = Some(items.len() as u64);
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
                if let Some(v) = usize::try_from(ix).ok().and_then(|index| items.get(index)) {
                    self.charge_const_size(const_words(v), *span)?;
                    Some(v.clone())
                } else {
                    self.errors.push(Diagnostic::error(
                        codes::NOT_CONSTANT,
                        format!("constant index {ix} out of bounds (length {})", items.len()),
                        *span,
                    ));
                    None
                }
            }
            ast::Expr::Len { target, span } => {
                if let Some(n) = self.const_ref_len(target) {
                    self.charge_const_size(1, *span)?;
                    return Some(size_value(n));
                }
                let t = self.eval_const(target, None)?;
                match t {
                    ConstValue::Array(items) => Some(size_value(items.len() as u64)),
                    ConstValue::Bytes(b) => Some(size_value(b.len() as u64)),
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
                if let Some(slice) = self.eval_const_slice(&t, lo, hi, *span) {
                    return slice;
                }
                let l = self.eval_const(lo, None)?;
                let h = self.eval_const(hi, None)?;
                let (Some(l), Some(h), ConstValue::Bytes(b)) =
                    (unsigned_value(&l), unsigned_value(&h), &t)
                else {
                    self.errors.push(Diagnostic::error(
                        codes::NOT_CONSTANT,
                        "constant slice requires unsigned integer bounds into constant bytes",
                        *span,
                    ));
                    return None;
                };
                let part = (l.to_u64().zip(h.to_u64()))
                    .filter(|&(l, h)| l <= h && h <= b.len() as u64)
                    .map(|(l, h)| &b[l as usize..h as usize]);
                let Some(part) = part else {
                    self.errors.push(Diagnostic::error(
                        codes::NOT_CONSTANT,
                        "constant slice out of bounds",
                        *span,
                    ));
                    return None;
                };
                let out = ConstValue::Bytes(part.to_vec());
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
            ast::Expr::Call {
                name, args, span, ..
            } if name == crate::JOIN => self.eval_const_join(args, *span),
            ast::Expr::Call { name, span, .. } => {
                let name = linked_hash(name).map_or(&**name, |_| "hash");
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
            ast::Expr::Variant { .. } => self.eval_const_variant(e, expected),
            ast::Expr::Match { span, .. } => {
                self.errors.push(Diagnostic::error(
                    codes::NOT_CONSTANT,
                    "`match` is not allowed in a constant",
                    *span,
                ));
                None
            }
        }
    }

    fn eval_member(
        &mut self,
        name: &str,
        expected: Option<&Type<N>>,
        span: Span,
    ) -> Option<ConstValue> {
        let value = self.member_constant(name, span)?;
        match self.exact_operand(name, value, expected, span)? {
            ir::Expr::Int { value, ty, .. } => {
                self.const_int_literal(&ty, &ty.int()?.value(value), span)
            }
            ir::Expr::Wide { value, ty, .. } => self.const_int_literal(&ty, &value, span),
            _ => None,
        }
    }

    fn const_ref_len(&self, e: &ast::Expr) -> Option<u64> {
        match e {
            ast::Expr::Local { name, .. } => {
                self.constant(name).and_then(|c| match (&c.value, &c.ty) {
                    (ConstValue::Array(items), _) => Some(items.len() as u64),
                    (ConstValue::Bytes(b), _) => Some(b.len() as u64),
                    _ => None,
                })
            }
            _ => None,
        }
    }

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
            (UnOp::Neg, ConstValue::Field(x, id)) => {
                let Modulus::Word(word) = &self.fields[id].modulus else {
                    return None;
                };
                Some(ConstValue::Field(field::neg(x, word.m), id))
            }
            (UnOp::Neg, ConstValue::WideField(x, id)) => self.wide_field_negated(x, id),
            (UnOp::Neg, ConstValue::Wide(x, int)) if int.signed => {
                self.wide_arithmetic(BinOp::Sub, &Integer::ZERO, &x.value, int, span)
            }
            (UnOp::BitNot, ConstValue::Wide(x, int)) if !int.signed => {
                Some(self.wide_const_not(&x.value, int))
            }
            (UnOp::BitNot, v @ ConstValue::Wide(..)) => {
                let ty = const_operand_type(&v)?;
                self.signed_operator("~", &ty, span);
                None
            }
            (UnOp::BitNot, ConstValue::Int(x, int)) if !int.signed => {
                Some(ConstValue::Int(int.wrap(x.complement()), int))
            }
            (UnOp::BitNot, ConstValue::Int(_, int)) => {
                self.signed_operator("~", &int.into(), span);
                None
            }
            (UnOp::Neg, ConstValue::Int(x, int)) if int.signed => {
                self.const_arithmetic(BinOp::Sub, U256::ZERO, x, int, span)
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

    fn const_arithmetic(
        &mut self,
        op: BinOp,
        a: U256,
        b: U256,
        int: IntType,
        span: Span,
    ) -> Option<ConstValue> {
        let (word, overflows) = int.overflowing(op, a, b)?;
        if !overflows {
            return Some(ConstValue::Int(word, int));
        }
        let operands = (&int.value(a), &int.value(b));
        self.const_overflow(op, operands, &int.into(), span);
        None
    }

    fn eval_const_binary(
        &mut self,
        op: BinOp,
        l: ConstValue,
        r: ConstValue,
        span: Span,
    ) -> Option<ConstValue> {
        use ConstValue::*;
        if matches!(l, Wide(..) | WideField(..)) || matches!(r, Wide(..) | WideField(..)) {
            return self.wide_const_binary(op, l, r, span);
        }
        if !matches!(op, BinOp::Shl | BinOp::Shr)
            && let (Int(_, lw), Int(_, rw)) = (&l, &r)
            && lw != rw
        {
            self.type_mismatch(&(*lw).into(), &(*rw).into(), span);
            return None;
        }
        match (&l, &r) {
            (Field(_, a), Field(_, b)) if a != b => {
                self.type_mismatch(&Type::Field(*a), &Type::Field(*b), span);
                return None;
            }
            (Field(_, a), Int(_, w)) | (Int(_, w), Field(_, a)) => {
                self.type_mismatch(&Type::Field(*a), &(*w).into(), span);
                return None;
            }
            (Field(a, id), Field(b, _)) => {
                let Modulus::Word(WordModulus { m, .. }) = self.fields[*id].modulus else {
                    return None;
                };
                let v = match op {
                    BinOp::Add => field::add(*a, *b, m),
                    BinOp::Sub => field::sub(*a, *b, m),
                    BinOp::Mul => field::mul(*a, *b, m),
                    BinOp::Div => {
                        let Some(i) = field::inv(b, &m) else {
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
            self.charge_const_size(bytes_words(c.len()), span)?;
            return Some(Bytes(c));
        }
        if let Int(_, int) = &l
            && int.signed
            && op.needs_unsigned()
        {
            self.signed_operator(binop_str(op), &(*int).into(), span);
            return None;
        }
        let invalid = match (op, &l, &r) {
            (BinOp::Shl | BinOp::Shr, Int(..), Int(_, amount)) if amount.signed => {
                Some(SHIFT_AMOUNT.to_string())
            }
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
        if let (Int(a, int), Int(b, _)) = (&l, &r)
            && !matches!(op, BinOp::And | BinOp::Or)
        {
            return match op.compare(&int.compare(*a, *b), &Ordering::Equal) {
                Some(holds) => Some(Bool(holds)),
                None => self.const_arithmetic(op, *a, *b, *int, span),
            };
        }
        let folded = match (op, l, r) {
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

    fn annotate_bounds(&mut self, params: &[(String, Type<N>)], body: &mut ir::Block<N>) {
        let wraps = crate::bounds::annotate(&self.consts, params, body);
        self.warn_needless_wraps(wraps);
    }

    fn warn_needless_wraps(&mut self, wraps: Vec<Span>) {
        for span in wraps {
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

    fn check_functions(&mut self) -> Vec<ir::FuncDef<N>> {
        let mut out = Vec::new();
        for f in &self.ast.funcs {
            if let Some(signature) = self.fn_sigs.get(&f.name).cloned() {
                self.enter(&f.generics, f.owner, f.span);
                out.push(self.check_function(f, f.name.clone(), signature));
            }
        }
        self.leave();
        out
    }

    fn check_function(
        &mut self,
        f: &ast::FuncDef,
        name: String,
        signature: Signature<N>,
    ) -> ir::FuncDef<N> {
        let Signature {
            params: param_types,
            ret,
        } = signature;
        let mut scope = Scope::new();
        for (p, t) in f.params.iter().zip(&param_types) {
            let info = LocalInfo {
                ty: t.clone(),
                mutable: false,
                span: p.span,
            };
            if f.generics.position(&p.name).is_some() || !scope.declare(&p.name, info) {
                self.duplicate_parameter(&p.name, p.span);
            }
        }
        let mut edges = Vec::new();
        let errors = self.errors.len();
        let result = LocalInfo {
            ty: ret.clone(),
            mutable: false,
            span: f.span,
        };
        let mut contract = self.check_contract(&f.contract, result, &mut scope, &mut edges);
        let mut body = self.check_block(&f.body, &ret, &mut scope, &mut edges);
        self.drop_repeated_unknown_names(errors);
        let is_complete = errors == self.errors.len() && !self.has_type_cycle;
        if !ret.is_unit() && is_complete && !block_returns(&body) {
            self.errors.push(Diagnostic::error(
                codes::MISSING_RETURN,
                format!(
                    "function `{name}` must return a value of type `{}` on all paths",
                    self.type_str(&ret)
                ),
                f.span,
            ));
        }
        self.call_edges.insert(name.clone(), edges);
        let params: Vec<_> = f
            .params
            .iter()
            .zip(param_types)
            .map(|(p, t)| (p.name.clone(), t))
            .collect();
        if !contract.is_empty() {
            let wraps = crate::bounds::annotate_contract(&self.consts, &params, &mut contract);
            self.warn_needless_wraps(wraps);
        }
        self.annotate_bounds(&params, &mut body);
        ir::FuncDef {
            labels: self.fn_labels.remove(&name).unwrap_or_default(),
            args_at: (name.len() > f.name.len()).then_some(f.name.len()),
            name,
            params,
            ret,
            contract,
            body,
            span: f.span,
        }
    }

    fn check_contract(
        &mut self,
        contract: &ast::Contract,
        result: LocalInfo<N>,
        scope: &mut Scope<N>,
        edges: &mut Vec<Arc<str>>,
    ) -> ir::Contract<N> {
        let requires = self.check_clauses(&contract.requires, scope, edges);
        scope.push();
        scope.declare(crate::RESULT, result);
        let ensures = self.check_clauses(&contract.ensures, scope, edges);
        scope.pop();
        ir::Contract { requires, ensures }
    }

    fn check_clauses(
        &mut self,
        clauses: &[ast::Clause],
        scope: &Scope<N>,
        edges: &mut Vec<Arc<str>>,
    ) -> Vec<ir::Clause<N>> {
        (clauses.iter())
            .filter_map(|clause| {
                let cond = self.check_expr(&clause.cond, Some(Type::Bool), scope, edges)?;
                let span = clause.span;
                Some(ir::Clause { cond, span })
            })
            .collect()
    }

    fn drop_repeated_unknown_names(&mut self, from: usize) {
        let mut seen = HashSet::new();
        let mut i = 0;
        self.errors.retain(|d| {
            i += 1;
            i <= from || d.code != codes::UNKNOWN_NAME || seen.insert(d.message.clone())
        });
    }

    fn check_tests(&mut self) -> Vec<ir::TestDef<N>> {
        let mut out = Vec::new();
        for t in &self.ast.tests {
            let mut scope = Scope::new();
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

    /// The typed protocol, or none if its roles do not compose.
    fn check_protocol(&mut self, protocol: &Written) -> Option<Typed<N>> {
        self.enter_group(&protocol.groups);
        let mut scopes: Vec<Scope<N>> = protocol.roles.iter().map(|_| Scope::new()).collect();
        let mut edges = Vec::new();
        let origins = if protocol.event_driven {
            self.compose(protocol)?
        } else {
            Vec::new()
        };
        let psks = self.check_psks(&protocol.psks, &mut scopes);
        let setup = if protocol.event_driven {
            vec![self.check_event_setup(protocol, &origins, &mut scopes, &mut edges)]
        } else {
            self.check_setup(protocol, &mut scopes, &mut edges)
        };
        let steps = (protocol.steps.iter())
            .map(|step| {
                let actions = (step.actions.iter())
                    .filter_map(|action| self.check_action(action, &mut scopes, &mut edges))
                    .collect();
                self.check_healing_after(protocol, step, &scopes);
                Step {
                    name: step.name.clone(),
                    span: step.span,
                    extent: step.extent,
                    actions,
                }
            })
            .collect();
        let handlers = self.check_handlers(protocol, &origins, &scopes, &mut edges);
        for (origin, scope) in origins.iter().zip(&mut scopes) {
            Self::forget_index(origin, scope);
        }
        let reads_every_role = protocol.verifies.iter().any(|v| v.role.is_none())
            || (protocol.goals.iter()).any(|goal| matches!(goal.claim, Claim::Never(_)));
        let mut all_roles = if reads_every_role {
            Scope::of_all_roles(&protocol.roles, &scopes)
        } else {
            Scope::new()
        };
        let verifies = (protocol.verifies.iter())
            .map(|verify| {
                let scope = match verify.role {
                    Some(role) => &mut scopes[role.id],
                    None => &mut all_roles,
                };
                Verify {
                    role: verify.role,
                    extent: verify.extent,
                    asserts: (verify.asserts.iter())
                        .filter_map(|stmt| self.check_stmt(stmt, &Type::Unit, scope, &mut edges))
                        .collect(),
                }
            })
            .collect();
        if let Some(threat) = &protocol.threat {
            self.check_threat(protocol, threat, &scopes);
        }
        let goals = (protocol.goals.iter())
            .filter_map(|goal| self.check_goal(protocol, goal, &scopes, &mut all_roles))
            .collect();
        Some(Protocol {
            name: protocol.name.clone(),
            span: protocol.span,
            groups: protocol.groups.clone(),
            hashes: protocol.hashes.clone(),
            primitives: protocol.primitives.clone(),
            psks,
            roles: (protocol.roles.iter().enumerate())
                .map(|(id, role)| Role {
                    size: origins.get(id).and_then(Origin::size),
                    index: (origins.get(id).and_then(Origin::index)).map(str::to_string),
                    ..role.clone()
                })
                .collect(),
            instances: Vec::new(),
            setup,
            steps,
            event_driven: protocol.event_driven,
            handlers,
            verifies,
            threat: protocol.threat.clone(),
            goals,
            extent: protocol.extent,
        })
    }

    fn check_action(
        &mut self,
        action: &Action<ast::Stmt, ast::Type>,
        scopes: &mut [Scope<N>],
        edges: &mut Vec<Arc<str>>,
    ) -> Option<Action<ir::Stmt<N>, Type<N>>> {
        match action {
            Action::Block(block) => {
                let scope = &mut scopes[block.role.id];
                let body = (block.body.iter())
                    .filter_map(|local| match local {
                        Local::Declare(declaration) => self
                            .check_declaration(declaration, scope, edges)
                            .map(Local::Declare),
                        Local::Compute(stmt) => {
                            let stmt = self.check_stmt(stmt, &Type::Unit, scope, edges)?;
                            self.check_draw_bounds(&stmt);
                            Some(Local::Compute(stmt))
                        }
                    })
                    .collect();
                Some(Action::Block(RoleBlock {
                    role: block.role,
                    body,
                    extent: block.extent,
                }))
            }
            Action::Send(send) => {
                let Send {
                    from,
                    to,
                    name,
                    span,
                    ..
                } = send;
                let Some(ty) = scopes[from.id].lookup(name).map(|info| info.ty.clone()) else {
                    if !scopes[from.id].failed.contains(name) {
                        self.errors.push(Diagnostic::error(
                            codes::UNKNOWN_NAME,
                            format!("unknown variable `{name}`"),
                            *span,
                        ));
                    }
                    scopes[to.id].failed.insert(name.clone());
                    return None;
                };
                if ty.has_bytes(&self.structs) {
                    self.unbounded(&ty, "sent", *span);
                }
                self.check_encodings(&ty, *span);
                let info = LocalInfo {
                    ty,
                    mutable: false,
                    span: *span,
                };
                if !scopes[to.id].declare(name, info) {
                    self.errors.push(Diagnostic::error(
                        codes::DUPLICATE,
                        format!("`{name}` is already defined in this scope"),
                        *span,
                    ));
                }
                Some(Action::Send(send.clone()))
            }
        }
    }

    fn check_block(
        &mut self,
        block: &ast::Block,
        ret_ty: &Type<N>,
        scope: &mut Scope<N>,
        edges: &mut Vec<Arc<str>>,
    ) -> ir::Block<N> {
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
        ret_ty: &Type<N>,
        scope: &mut Scope<N>,
        edges: &mut Vec<Arc<str>>,
    ) -> Option<ir::Stmt<N>> {
        match stmt {
            ast::Stmt::Let {
                name,
                mutable,
                ty,
                value,
                span,
            } => {
                let sealed_by = ty.as_ref().and_then(|ty| self.ciphertext_of(ty));
                let (declared, label) = match ty.as_ref().filter(|_| sealed_by.is_none()) {
                    Some(t) => {
                        if let Some((t, label)) = self
                            .constant_lengths(length::names_in_type(t), scope)
                            .and_then(|()| self.resolve_declared(t, *span))
                        {
                            (Some(t), label)
                        } else {
                            if !self.errors.is_empty() {
                                scope.failed.insert(name.clone());
                            }
                            return None;
                        }
                    }
                    None => (None, None),
                };
                let Some(value) = self.check_expr(value, declared.clone(), scope, edges) else {
                    match declared {
                        Some(ty) => {
                            let info = LocalInfo {
                                ty,
                                mutable: *mutable,
                                span: *span,
                            };
                            scope.declare(name, info);
                        }
                        None if !self.errors.is_empty() => {
                            scope.failed.insert(name.clone());
                        }
                        None => {}
                    }
                    return None;
                };
                if let Some(declaration) = sealed_by
                    && self.check_ciphertext(declaration, &value).is_none()
                {
                    scope.failed.insert(name.clone());
                    return None;
                }
                let vty = ir::expr_type(&value);
                let final_ty = declared.unwrap_or(vty);
                if !scope.declare(
                    name,
                    LocalInfo {
                        ty: final_ty.clone(),
                        mutable: *mutable,
                        span: *span,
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
            ast::Stmt::Assign {
                set,
                place,
                value,
                span,
            } => {
                self.check_update(*set, place, scope)?;
                let (place, pty) = self.check_place(place, scope, edges)?;
                let value = self.check_expr(value, Some(pty), scope, edges)?;
                Some(ir::Stmt::Assign {
                    place,
                    value,
                    span: *span,
                })
            }
            ast::Stmt::Expr(e) => {
                if let Some(stmt) = self.check_event_statement(e, scope, edges) {
                    return stmt;
                }
                let checked = self.check_expr(e, None, scope, edges)?;
                if matches!(
                    (e, &checked),
                    (ast::Expr::Call { .. }, ir::Expr::Call { .. })
                ) {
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
                let (start, end) =
                    if self.is_unsuffixed(start, scope) && !self.is_unsuffixed(end, scope) {
                        let end = self.check_expr(end, None, scope, edges)?;
                        let et = ir::expr_type(&end);
                        if !et.is_int() {
                            self.errors.push(Diagnostic::error(
                                codes::TYPE_MISMATCH,
                                "loop bounds must be integers",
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
                                "loop bounds must be integers",
                                start.span(),
                            ));
                            return None;
                        }
                        let end = self.check_expr(end, Some(st), scope, edges)?;
                        (start, end)
                    };
                let st = ir::expr_type(&start);
                scope.push();
                scope.declare(
                    var,
                    LocalInfo {
                        ty: st.clone(),
                        mutable: false,
                        span: *span,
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
                let value = if let Some(v) = value {
                    Some(self.check_expr(v, Some(ret_ty.clone()), scope, edges)?)
                } else {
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
                };
                Some(ir::Stmt::Return { value, span: *span })
            }
            ast::Stmt::Assert { cond, span } => {
                let cond = self.check_expr(cond, Some(Type::Bool), scope, edges)?;
                Some(ir::Stmt::Assert {
                    cond,
                    blame: None,
                    span: *span,
                })
            }
        }
    }

    fn check_place(
        &mut self,
        place: &ast::Place,
        scope: &Scope<N>,
        edges: &mut Vec<Arc<str>>,
    ) -> Option<(ir::Place<N>, Type<N>)> {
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
                if !(info.mutable || scope.is_persistent(name)) {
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
                let elem = match self.element(&bty) {
                    Some(elem) => elem,
                    None => {
                        self.errors.push(Diagnostic::error(
                            codes::TYPE_MISMATCH,
                            format!("cannot index into `{}`", self.type_str(&bty)),
                            *span,
                        ));
                        return None;
                    }
                };
                let index = self.check_expr(index, None, scope, edges)?;
                if !ir::expr_type(&index).is_unsigned() {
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
                self.refuse_opaque(&bty, "use its fields", *span)?;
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
        expected: Option<Type<N>>,
        scope: &Scope<N>,
        edges: &mut Vec<Arc<str>>,
    ) -> Option<ir::Expr<N>> {
        let negated = negated_literal(e, expected.as_ref());
        let node = match e {
            ast::Expr::Int {
                value,
                ty: None,
                span,
            } if expected.as_ref().is_some_and(|ty| self.is_counter(ty)) => {
                self.counter_literal(value, *span)?
            }
            ast::Expr::Unary { span, .. } if negated.is_some() => {
                let (value, ty) = negated?;
                self.int_literal(&ty, &value, *span)?
            }
            ast::Expr::Int { value, ty, span } => {
                self.check_int(value, *ty, expected.as_ref(), *span)?
            }
            ast::Expr::Bool { value, span } => ir::Expr::Bool {
                value: *value,
                span: *span,
            },
            ast::Expr::Bytes { value, span } => {
                self.check_bytes(value, expected.as_ref(), *span)?
            }
            ast::Expr::Unit { span } => ir::Expr::Unit { span: *span },
            ast::Expr::Local { name, span } => {
                if let Some(info) = scope.lookup(name) {
                    ir::Expr::Local {
                        name: name.clone(),
                        ty: info.ty.clone(),
                        span: *span,
                    }
                } else if self.binding(name).is_some() {
                    self.parameter(name, expected.as_ref(), *span)?
                } else if self.is_member(name) {
                    let value = self.member_constant(name, *span);
                    let value = self.or_unresolved(name, *span, value)?;
                    self.exact_operand(name, value, expected.as_ref(), *span)?
                } else if self.const_ids.contains_key(name) {
                    let ty = self
                        .consts
                        .iter()
                        .find(|c| &c.name == name)
                        .map_or(Type::Unit, |c| c.ty.clone());
                    ir::Expr::Const {
                        name: name.clone(),
                        ty,
                        span: *span,
                    }
                } else {
                    if !scope.failed.contains(name) {
                        self.errors.push(scope.unbound(name, *span));
                    }
                    return None;
                }
            }
            ast::Expr::Unary {
                op: UnOp::Neg,
                operand,
                span,
            } if self.point_group(operand, scope).is_some() => {
                self.negated_point(operand, *span, ExprFlow { scope, edges })?
            }
            ast::Expr::Unary { op, operand, span } => {
                let operand = self.check_expr(operand, expected.clone(), scope, edges)?;
                if *op == UnOp::Neg && self.negates_declared(&operand, *span) {
                    return self.declared_negation(operand, *span, edges);
                }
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
                    (UnOp::BitNot, ty) if ty.is_unsigned() => oty.clone(),
                    (UnOp::Neg, ty) if ty.is_signed() || ty.is_field() => oty.clone(),
                    (UnOp::BitNot, ty) if ty.is_signed() => {
                        self.signed_operator("~", &oty, *span);
                        return None;
                    }
                    (UnOp::BitNot, Type::Field(_)) => {
                        self.field_operator("`~`", *span);
                        return None;
                    }
                    (UnOp::Neg, _) => {
                        self.errors.push(
                            Diagnostic::error(
                                codes::TYPE_MISMATCH,
                                "unary `-` requires a signed integer or a field operand",
                                *span,
                            )
                            .with_help("for a negative literal write a suffix such as `-1i64`; for wrapping integer negation write `0 -% x`"),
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
            ast::Expr::Call {
                name,
                type_args,
                args,
                span,
            } if self.is_member(name) => {
                let flow = ExprFlow { scope, edges };
                let call =
                    self.member_call((name, type_args, args), *span, expected.as_ref(), flow);
                self.or_unresolved(name, *span, call)?
            }
            ast::Expr::Call { name, span, .. } if self.is_type_param(name) => {
                self.refuse_type_param(name, "a function", *span);
                return None;
            }
            ast::Expr::Call {
                name,
                type_args,
                span,
                ..
            } if !type_args.is_empty() && !self.generic_fns.contains_key(name.as_str()) => {
                let error = no_arguments(&format!("`{name}`"), type_args, *span);
                self.errors.push(error);
                return None;
            }
            ast::Expr::Call {
                name, args, span, ..
            } if name == draws::RANDOM => {
                let [ast::Expr::Cast { ty, span: at, .. }] = &args[..] else {
                    return None;
                };
                let (ret, _) = self.resolve_declared(ty, *at)?;
                self.check_drawn(&ret, *at);
                ir::Expr::Call {
                    name: name.as_str().into(),
                    args: Vec::new(),
                    ret,
                    span: *span,
                }
            }
            ast::Expr::Call {
                name, args, span, ..
            } if name == crate::TARGET_ISA => {
                if !args.is_empty() {
                    self.errors.push(Diagnostic::error(
                        codes::ARITY,
                        format!("`{name}` takes no arguments"),
                        *span,
                    ));
                    return None;
                }
                ir::Expr::Call {
                    name: name.as_str().into(),
                    args: Vec::new(),
                    ret: Type::U(Bits::B16),
                    span: *span,
                }
            }
            ast::Expr::Call {
                name, args, span, ..
            } if self.builtin(name).is_some() => {
                let b = self.builtin(name)?;
                let flow = ExprFlow { scope, edges };
                self.check_builtin(b, args, *span, expected.clone(), flow)?
            }
            ast::Expr::Call {
                name,
                type_args,
                args,
                span,
            } => {
                let generic = self.generic_fns.get(name.as_str()).copied();
                let (name, signature) = if let Some(f) = generic {
                    self.call_generic(f, type_args, args, expected.as_ref(), scope, *span)?
                } else {
                    let Some(signature) = self.named_function(name, *span) else {
                        self.errors.push(Diagnostic::error(
                            codes::UNKNOWN_NAME,
                            format!("unknown function `{name}`"),
                            *span,
                        ));
                        return None;
                    };
                    self.check_arity(name, signature.params.len(), args.len(), *span)?;
                    (name.as_str().into(), signature)
                };
                let flow = ExprFlow { scope, edges };
                self.finish_call((name, generic), signature, args, *span, flow)?
            }
            ast::Expr::Field { base, field, span } => {
                let base = self.check_expr(base, None, scope, edges)?;
                let bty = ir::expr_type(&base);
                self.refuse_coordinates(&bty, *span)?;
                let Type::Struct(id) = &bty else {
                    self.errors.push(Diagnostic::error(
                        codes::TYPE_MISMATCH,
                        format!("cannot access field on `{}`", self.type_str(&bty)),
                        *span,
                    ));
                    return None;
                };
                self.refuse_opaque(&bty, "use its fields", *span)?;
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
                if !ir::expr_type(&index).is_unsigned() {
                    self.errors.push(Diagnostic::error(
                        codes::TYPE_MISMATCH,
                        "index must be an unsigned integer",
                        index.span(),
                    ));
                    return None;
                }
                self.check_const_index(&index, &bty);
                let ty = match self.element(&bty) {
                    Some(elem) => elem,
                    None => {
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
                    || matches!(ty, ast::Type::Named(n)
                        if self.field_ids.contains_key(n) && !self.is_type_param(n))
                {
                    self.field_operator("`as`", *span);
                    return None;
                }
                if !vty.is_int() && vty != Type::Bool {
                    self.errors.push(Diagnostic::error(
                        codes::TYPE_MISMATCH,
                        "`as` can only cast an integer or a `bool`",
                        *span,
                    ));
                    return None;
                }
                self.constant_lengths(length::names_in_type(ty), scope)?;
                let t = self.resolve_type(ty, *span)?;
                if !t.is_int() {
                    self.errors.push(Diagnostic::error(
                        codes::TYPE_MISMATCH,
                        "cast target must be an integer type",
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
            ast::Expr::StructLit { name, span, .. } if self.is_type_param(name) => {
                self.refuse_type_param(name, "a structure", *span);
                return None;
            }
            ast::Expr::StructLit { name, fields, span } => {
                let id = if let Some(&decl) = self.generic_structs.get(name.as_str()) {
                    let operands = fields.iter().map(|(_, e)| e);
                    self.or_operand_error(operands, scope, |this| {
                        this.struct_literal(decl, fields, expected.as_ref(), scope, *span)
                    })?
                } else if name == crate::STD_BYTES {
                    self.bytes_of_content(fields, scope, *span)?
                } else if let Some(id) = self.named_struct(name, *span) {
                    id
                } else {
                    self.errors.push(Diagnostic::error(
                        codes::UNKNOWN_NAME,
                        format!("unknown struct `{name}`"),
                        *span,
                    ));
                    return None;
                };
                self.refuse_coordinates(&Type::Struct(id), *span)?;
                self.refuse_opaque(&Type::Struct(id), "construct it from its fields", *span)?;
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
                let mut lowered = Vec::with_capacity(fields.len());
                for (fname, fexpr) in fields {
                    let idx = sdef.field(fname)?;
                    let fty = sdef.fields[idx].1.clone();
                    let v = self.check_expr(fexpr, Some(fty), scope, edges)?;
                    lowered.push((idx, fname.clone(), v));
                }
                ir::Expr::StructLit {
                    name: sdef.name,
                    id,
                    fields: lowered,
                    span: *span,
                }
            }
            ast::Expr::ArrayLit { elements, span } => {
                if let Some(Type::Array(elem, n)) = &expected {
                    if n.known() != Some(elements.len() as u64) {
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
                        len: n.clone(),
                        span: *span,
                    }
                } else {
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
                    let len = (elements.len() as u64).into();
                    ir::Expr::ArrayLit {
                        elements: checked,
                        elem_ty: et,
                        len,
                        span: *span,
                    }
                }
            }
            ast::Expr::ArrayRepeat {
                element,
                count,
                span,
            } => {
                self.constant_lengths(length::names_in(count), scope)?;
                let count = self.length(count)?;
                let elem_ty = if let Some(Type::Array(elem, n)) = &expected {
                    if *n != count {
                        self.errors.push(Diagnostic::error(
                            codes::TYPE_MISMATCH,
                            format!("array repeat has count {count}, expected {n}"),
                            *span,
                        ));
                    }
                    (**elem).clone()
                } else {
                    let e = self.check_expr(element, None, scope, edges)?;
                    ir::expr_type(&e)
                };
                let element = self.check_expr(element, Some(elem_ty.clone()), scope, edges)?;
                ir::Expr::ArrayRepeat {
                    element: Box::new(element),
                    count,
                    elem_ty,
                    span: *span,
                }
            }
            ast::Expr::Variant { .. } => self.check_variant(e, expected.as_ref(), scope, edges)?,
            ast::Expr::Match {
                subject,
                arms,
                span,
            } => self.check_match(subject, arms, expected.as_ref(), scope, edges, *span)?,
            ast::Expr::Slice {
                target,
                lo,
                hi,
                span,
            } => {
                let target = self.check_expr(target, None, scope, edges)?;
                let tty = ir::expr_type(&target);
                if self.is_fixed_bytes(&tty) {
                    self.check_fixed_slice(target, [lo, hi], scope, *span)?
                } else {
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
                        if !ir::expr_type(b).is_unsigned() {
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

    fn finish_call(
        &mut self,
        (name, generic): (Arc<str>, Option<&'a ast::FuncDef>),
        signature: Signature<N>,
        args: &[ast::Expr],
        span: Span,
        flow: ExprFlow<'_, N>,
    ) -> Option<ir::Expr<N>> {
        let mut checked = Vec::with_capacity(args.len());
        for (a, p) in args.iter().zip(signature.params) {
            let errors = self.errors.len();
            let value = self.check_expr(a, Some(p), flow.scope, flow.edges);
            if self.errors.len() > errors
                && let Some(f) = generic
            {
                self.relate_inference(f, args, &checked, flow.scope);
            }
            checked.push(value?);
        }
        flow.edges.push(name.clone());
        Some(ir::Expr::Call {
            name,
            args: checked,
            ret: signature.ret,
            span,
        })
    }

    fn check_arity(&mut self, name: &str, wanted: usize, found: usize, span: Span) -> Option<()> {
        if wanted == found {
            return Some(());
        }
        self.errors.push(Diagnostic::error(
            codes::ARITY,
            format!("`{name}` expects {wanted} argument(s), found {found}"),
            span,
        ));
        None
    }

    fn is_unsuffixed(&self, e: &ast::Expr, scope: &Scope<N>) -> bool {
        is_untyped_int_literal(e) || self.is_nat(e, scope)
    }

    fn unsuffixed_type(
        &self,
        e: &ast::Expr,
        expected: Option<&Type<N>>,
        scope: &Scope<N>,
    ) -> Option<Type<N>> {
        expected
            .filter(|t| is_numeric(t) && self.has_no_suffix(e, scope))
            .cloned()
    }

    fn has_no_suffix(&self, e: &ast::Expr, scope: &Scope<N>) -> bool {
        match e {
            ast::Expr::Int { ty, .. } => ty.is_none(),
            ast::Expr::Unary { operand, .. } => self.has_no_suffix(operand, scope),
            ast::Expr::Binary {
                op: BinOp::Shl | BinOp::Shr,
                lhs,
                ..
            } => self.has_no_suffix(lhs, scope),
            ast::Expr::Binary { lhs, rhs, .. } => {
                self.has_no_suffix(lhs, scope) && self.has_no_suffix(rhs, scope)
            }
            _ => self.is_nat(e, scope),
        }
    }

    fn is_mixed(&self) -> bool {
        self.field_slots.is_none()
    }

    fn is_byte_literal(&self, e: &ast::Expr) -> bool {
        self.is_mixed() && matches!(e, ast::Expr::Bytes { .. })
    }

    fn joins_literal(&self, lhs: &ast::Expr, rhs: &ast::Expr) -> bool {
        self.is_byte_literal(lhs) || self.is_byte_literal(rhs)
    }

    fn follows_other_operand(&self, lhs: &ast::Expr, rhs: &ast::Expr) -> bool {
        is_untyped_int_literal(lhs) || self.is_byte_literal(lhs) && !self.is_byte_literal(rhs)
    }

    fn check_int(
        &mut self,
        value: &Integer,
        suffix: Option<IntType>,
        expected: Option<&Type<N>>,
        span: Span,
    ) -> Option<ir::Expr<N>> {
        if let (None, Some(Type::Field(id))) = (suffix, expected) {
            let ty = Type::Field(*id);
            return Some(match self.field_literal(value, *id, span)? {
                ConstValue::Field(value, _) => ir::Expr::Int { value, ty, span },
                _ => ir::Expr::Wide {
                    value: value.clone(),
                    ty,
                    span,
                },
            });
        }
        self.int_literal(&literal_type(suffix, expected), value, span)
    }

    fn known_integer(&self, e: &ir::Expr<N>) -> Option<Integer> {
        match e {
            ir::Expr::Int { value, .. } => Some((*value).into()),
            ir::Expr::Const { name, .. } => {
                let constant = self.consts.iter().find(|c| c.name == *name)?;
                const_integer::<N>(&constant.value).map(|(value, _)| value)
            }
            _ => None,
        }
    }

    fn element(&self, ty: &Type<N>) -> Option<Type<N>> {
        match ty {
            Type::Array(elem, _) => Some((**elem).clone()),
            Type::Bytes => Some(Type::U(Bits::B8)),
            Type::Struct(id) => self.structs[*id].vector().map(|(elem, _)| elem.clone()),
            _ => None,
        }
    }

    fn capacity<'t>(&'t self, ty: &'t Type<N>) -> Option<&'t N> {
        match ty {
            Type::Array(_, len) => Some(len),
            Type::Struct(id) => self.structs[*id].vector().map(|(_, capacity)| capacity),
            _ => None,
        }
    }

    fn check_const_index(&mut self, index: &ir::Expr<N>, base: &Type<N>) {
        if self.instance.is_none()
            && let Some(n) = self.capacity(base).and_then(Size::known)
            && let Some(i) = self.known_integer(index)
            && i >= Integer::from(n)
        {
            self.errors.push(Diagnostic::error(
                codes::OUT_OF_RANGE,
                format!("index {i} is out of bounds for `{}`", self.type_str(base)),
                index.span(),
            ));
        }
    }

    fn check_const_shift(&mut self, amount: &ir::Expr<N>, ty: &Type<N>) {
        let width = match ty {
            Type::Wide(int) => int.bits.known(),
            _ => ty.int().map(|int| u64::from(int.width())),
        };
        if self.instance.is_none()
            && let Some(width) = width
            && let Some(k) = self.known_integer(amount)
            && k.to_u64().is_none_or(|k| k >= width)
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
        expected: Option<Type<N>>,
        flow: ExprFlow<'_, N>,
    ) -> Option<ir::Expr<N>> {
        let group =
            (self.point_group(lhs, flow.scope)).or_else(|| self.point_group(rhs, flow.scope));
        if let Some(group) = group {
            return self.point_operator(group, op, lhs, rhs, span, flow);
        }
        if self.denotes_counter(lhs, flow.scope) || self.denotes_counter(rhs, flow.scope) {
            return self.counter_operator(op, (lhs, rhs), span, flow);
        }
        let scope = flow.scope;
        let edges = flow.edges;
        let declared = ExprFlow {
            scope,
            edges: &mut *edges,
        };
        if let Some(call) =
            self.declared_operator(op, (lhs, rhs), span, expected.as_ref(), declared)
        {
            return call;
        }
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
                if op == BinOp::Add
                    && (expected == Some(Type::Bytes) || self.joins_literal(lhs, rhs))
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
                if self.is_unsuffixed(lhs, scope) && !self.is_unsuffixed(rhs, scope) {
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
                    self.check_operand(op, &rt, span)?;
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
                let l = self.check_expr(
                    lhs,
                    self.unsuffixed_type(lhs, expected.as_ref(), scope),
                    scope,
                    edges,
                )?;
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
                self.check_operand(op, &lt, span)?;
                let r = self.check_expr(
                    rhs,
                    self.unsuffixed_type(rhs, Some(&lt), scope),
                    scope,
                    edges,
                )?;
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
                    let error = Diagnostic::error(
                        codes::TYPE_MISMATCH,
                        format!(
                            "type mismatch: `{}` operands are `{}` and `{}`",
                            binop_str(op),
                            self.type_str(&lt),
                            self.type_str(&rt)
                        ),
                        span,
                    )
                    .with_help("convert one operand with `as`");
                    self.errors.push(self.with_declarations(error, &[&lt, &rt]));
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
                let l = self.check_expr(
                    lhs,
                    self.unsuffixed_type(lhs, expected.as_ref(), scope),
                    scope,
                    edges,
                )?;
                let lt = ir::expr_type(&l);
                if lt.is_field() {
                    self.field_operator(&format!("`{}`", binop_str(op)), span);
                    return None;
                }
                if lt.is_signed() {
                    self.signed_operator(binop_str(op), &lt, span);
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
                if !ir::expr_type(&r).is_unsigned() {
                    self.errors
                        .push(Diagnostic::error(codes::TYPE_MISMATCH, SHIFT_AMOUNT, span));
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
                if self.is_nat(lhs, scope)
                    || self.follows_other_operand(lhs, rhs)
                    || !self.has_own_type(lhs, scope) && self.has_own_type(rhs, scope)
                {
                    let r = self.check_expr(rhs, None, scope, edges)?;
                    let ty = ir::expr_type(&r);
                    self.require_equality(&ty, span)?;
                    let l = self.check_expr(lhs, Some(ty.clone()), scope, edges)?;
                    self.equality_operator(op, &ty, (l, r), span, edges)
                } else {
                    let l = self.check_expr(lhs, None, scope, edges)?;
                    let ty = ir::expr_type(&l);
                    self.require_equality(&ty, span)?;
                    let r = self.check_expr(rhs, Some(ty.clone()), scope, edges)?;
                    self.equality_operator(op, &ty, (l, r), span, edges)
                }
            }
            BinOp::Lt | BinOp::Le | BinOp::Gt | BinOp::Ge => {
                if self.is_unsuffixed(lhs, scope) {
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
        let mut names: Vec<String> = self.call_edges.keys().cloned().collect();
        names.sort_unstable();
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
    match e {
        ast::Expr::Unary {
            op: UnOp::Neg,
            operand,
            ..
        } => matches!(**operand, ast::Expr::Int { ty: None, .. }),
        _ => matches!(e, ast::Expr::Int { ty: None, .. }),
    }
}

fn literal_type<N: Size>(suffix: Option<IntType>, expected: Option<&Type<N>>) -> Type<N> {
    match suffix {
        Some(int) => int.into(),
        None => (expected.filter(|ty| ty.is_int()).cloned()).unwrap_or(Type::U(Bits::B64)),
    }
}

fn negated_literal<N: Size>(
    e: &ast::Expr,
    expected: Option<&Type<N>>,
) -> Option<(Integer, Type<N>)> {
    let ast::Expr::Unary {
        op: UnOp::Neg,
        operand,
        ..
    } = e
    else {
        return None;
    };
    let ast::Expr::Int { value, ty, .. } = &**operand else {
        return None;
    };
    let ty = literal_type(*ty, expected);
    ty.is_signed().then(|| (-value.clone(), ty))
}

fn unsigned_value(v: &ConstValue) -> Option<Integer> {
    let (value, ty) = const_integer::<u64>(v)?;
    ty.is_unsigned().then_some(value)
}

fn size_value(n: u64) -> ConstValue {
    ConstValue::Int(U256::from_u64(n), IntType::unsigned(Bits::B64))
}

fn is_numeric<N>(t: &Type<N>) -> bool {
    t.is_int() || t.is_field()
}

fn is_field_op(op: BinOp) -> bool {
    matches!(op, BinOp::Add | BinOp::Sub | BinOp::Mul | BinOp::Div)
}

pub(crate) fn block_returns<N>(b: &ir::Block<N>) -> bool {
    b.stmts.iter().any(stmt_returns)
}

fn stmt_returns<N>(s: &ir::Stmt<N>) -> bool {
    match s {
        ir::Stmt::Return { .. } => true,
        ir::Stmt::If { then, els, .. } => {
            block_returns(then) && els.as_deref().is_some_and(stmt_returns)
        }
        ir::Stmt::Block(b) => block_returns(b),
        _ => false,
    }
}

enum Resolved {
    Select,
    Reinterpret,
    Join,
    BeBytes,
    Hash(Option<Curve>),
    /// An operation of a declared primitive, by its linked name.
    Primitive(String),
    Int(IntFn),
    Free(FieldFn),
    Associated(usize, Result<FieldFn, String>),
}
