//! The module loader and resolver (README, "Modules (WS17 design)", §3 and §4). [`compile_root`]
//! loads a root file and its imports, resolves every name and path, and flattens the modules into
//! one AST for the checker. Root items keep their names; an imported item is named
//! `<canonical path>::<item>`. Modules are flattened in depth-first post-order over their imports,
//! the root last, so a library that imports its dependencies in bundle order keeps its IR order.

use std::collections::HashMap;

use crate::ast::{Block, Expr, Place, Program, Stmt, Type};
use crate::span::{Diagnostic, SourceMap, Span};
use crate::{DECLASSIFY, TARGET_ISA, codes, ir, lexer, parser, stdlib};

/// The root path [`crate::compile`] gives its source.
pub const SOURCE: &str = "<source>";

/// A program checked from a root file, with the files it was loaded from.
#[derive(Debug)]
pub struct Loaded {
    pub sources: SourceMap,
    pub program: Result<ir::Program, Vec<Diagnostic>>,
    pub warnings: Vec<Diagnostic>,
}

/// Load `root` and every module it imports, resolve them, and check the result as one program.
/// `resolve` maps a canonical path to its text: a `std/` path names a `lib/lang` file, and any
/// other path is relative to the root's directory.
pub fn compile_root(root: &str, resolve: impl FnMut(&str) -> Option<String>) -> Loaded {
    let mut loader = Loader {
        resolve,
        sources: SourceMap::default(),
        modules: Vec::new(),
        done: HashMap::new(),
        stack: Vec::new(),
        texts: HashMap::new(),
        errors: Vec::new(),
        warnings: Vec::new(),
    };
    loader.load(root.to_string(), Span::new(0, 0));
    let program = if loader.errors.is_empty() {
        flatten(&loader.modules).and_then(|ast| crate::check(&ast))
    } else {
        Err(loader.errors)
    };
    Loaded {
        sources: loader.sources,
        program,
        warnings: loader.warnings,
    }
}

/// The embedded text of a `std/` path.
pub fn std_file(path: &str) -> Option<String> {
    path.strip_prefix("std/")
        .and_then(stdlib::file)
        .map(String::from)
}

/// An error unless `entry` names a root function: an imported function cannot be an entry (§3).
pub fn check_entry(entry: &str) -> Result<(), Diagnostic> {
    match entry.rsplit_once("::") {
        None => Ok(()),
        Some((module, name)) => Err(Diagnostic::error(
            format!("entry `{entry}` is a function of the imported module `{module}`"),
            Span::new(0, 0),
        )
        .with_code(codes::IMPORTED_ENTRY)
        .with_help(format!(
            "wrap it in a function of the root module that calls `{name}`"
        ))),
    }
}

/// The canonical path of `path` imported from `importer` (§3).
pub fn canonical(importer: &str, path: &str) -> Result<String, &'static str> {
    if path.is_empty() {
        return Err("the path is empty");
    }
    if path.starts_with('/') || path.contains('\\') || path.contains(':') {
        return Err("an absolute path builds differently on every machine");
    }
    if !path.ends_with(".mb") {
        return Err("a module path ends in `.mb`");
    }
    if let Some(rest) = path.strip_prefix("std/") {
        return normalise(rest)
            .filter(|p| !p.starts_with("../"))
            .map(|p| format!("std/{p}"))
            .ok_or("the path leaves the standard library");
    }
    let dir = importer.rsplit_once('/').map_or("", |(dir, _)| dir);
    let joined = normalise(&format!("{dir}/{path}")).ok_or("the path is not a file")?;
    if importer.starts_with("std/") {
        return match joined.starts_with("std/") {
            true => Ok(joined),
            false => Err("the path leaves the standard library"),
        };
    }
    let absolute = importer.starts_with('/');
    Ok(match joined.starts_with("std/") {
        true => format!("./{joined}"),
        false if absolute => format!("/{joined}"),
        false => joined,
    })
}

/// `path` without `.` and empty segments, each `a/..` removed; `None` if nothing is left.
fn normalise(path: &str) -> Option<String> {
    let mut out: Vec<&str> = Vec::new();
    for seg in path.split('/') {
        match seg {
            "" | "." => {}
            ".." if out.last().is_some_and(|s| *s != "..") => {
                out.pop();
            }
            _ => out.push(seg),
        }
    }
    (!out.is_empty()).then(|| out.join("/"))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Struct,
    Field,
    Const,
    Fn,
}

struct Module {
    path: String,
    ast: Program,
    /// Each item's kind and whether it is `pub`.
    items: HashMap<String, (Kind, bool)>,
    aliases: HashMap<String, usize>,
}

struct Loader<R> {
    resolve: R,
    sources: SourceMap,
    /// Loaded modules in post-order.
    modules: Vec<Module>,
    done: HashMap<String, usize>,
    /// The paths being loaded, outermost first.
    stack: Vec<String>,
    /// Each loaded text, and the first path it was loaded from.
    texts: HashMap<String, String>,
    errors: Vec<Diagnostic>,
    warnings: Vec<Diagnostic>,
}

impl<R: FnMut(&str) -> Option<String>> Loader<R> {
    /// Load `path`, imported at `at`, and its imports; its module index, unless it failed.
    fn load(&mut self, path: String, at: Span) -> Option<usize> {
        if let Some(&i) = self.done.get(&path) {
            return Some(i);
        }
        if let Some(k) = self.stack.iter().position(|p| *p == path) {
            let chain: Vec<&str> = self.stack[k..].iter().map(String::as_str).collect();
            self.errors.push(
                Diagnostic::error("import cycle", at)
                    .with_code(codes::IMPORT_CYCLE)
                    .with_note(format!("{} -> {path}", chain.join(" -> ")), None)
                    .with_help("move the shared items into a module that both import"),
            );
            return None;
        }
        let Some(text) = (self.resolve)(&path) else {
            self.errors.push(
                Diagnostic::error(format!("import not found: \"{path}\""), at)
                    .with_code(codes::IMPORT_NOT_FOUND)
                    .with_help(
                        "`std/` names lib/lang; any other path is relative to the importing file",
                    ),
            );
            return None;
        };
        if let Some(first) = self.texts.get(&text) {
            self.warnings.push(
                Diagnostic::warning(
                    format!("`{path}` has the same text as `{first}`, loaded as another module"),
                    at,
                )
                .with_code(codes::DUPLICATE_MODULE)
                .with_help("their items are distinct; import the file through one path"),
            );
        } else {
            self.texts.insert(text.clone(), path.clone());
        }
        let base = self.sources.add(&path, &text);
        let ast = match parse(&text, base) {
            Ok(ast) => ast,
            Err(mut e) => {
                self.errors.append(&mut e);
                return None;
            }
        };

        let mut items = HashMap::new();
        let defs = ast
            .structs
            .iter()
            .map(|s| (&s.name, Kind::Struct, s.public))
            // Fields have no `pub` yet.
            .chain(ast.fields.iter().map(|f| (&f.name, Kind::Field, false)))
            .chain(ast.consts.iter().map(|c| (&c.name, Kind::Const, c.public)))
            .chain(ast.funcs.iter().map(|f| (&f.name, Kind::Fn, f.public)));
        for (name, kind, public) in defs {
            items.entry(name.clone()).or_insert((kind, public));
        }
        let first_item = ast
            .structs
            .iter()
            .map(|s| s.span.start)
            .chain(ast.fields.iter().map(|f| f.span.start))
            .chain(ast.consts.iter().map(|c| c.span.start))
            .chain(ast.funcs.iter().map(|f| f.span.start))
            .chain(ast.tests.iter().map(|t| t.span.start))
            .min()
            .unwrap_or(usize::MAX);

        self.stack.push(path.clone());
        let mut aliases = HashMap::new();
        for imp in &ast.imports {
            if imp.span.start > first_item {
                self.errors.push(
                    Diagnostic::error("`import` after an item", imp.span)
                        .with_code(codes::IMPORT_ALIAS)
                        .with_help("move every import before the first item"),
                );
            }
            if items.contains_key(&imp.alias) || aliases.contains_key(&imp.alias) {
                self.errors.push(
                    Diagnostic::error(format!("`{}` is already defined", imp.alias), imp.span)
                        .with_code(codes::IMPORT_ALIAS),
                );
            }
            match canonical(&path, &imp.path) {
                Ok(target) => {
                    if let Some(t) = self.load(target, imp.span) {
                        aliases.entry(imp.alias.clone()).or_insert(t);
                    }
                }
                Err(why) => self.errors.push(
                    Diagnostic::error(format!("invalid import path \"{}\"", imp.path), imp.span)
                        .with_code(codes::IMPORT_PATH)
                        .with_note(why, None),
                ),
            }
        }
        self.stack.pop();

        let i = self.modules.len();
        self.done.insert(path.clone(), i);
        self.modules.push(Module {
            path,
            ast,
            items,
            aliases,
        });
        Some(i)
    }
}

/// Lex and parse `text`, which starts at offset `base`.
fn parse(text: &str, base: usize) -> Result<Program, Vec<Diagnostic>> {
    let shift = |s: Span| Span::new(s.start + base, s.end + base);
    let mut tokens = lexer::lex(text).map_err(|mut ds| {
        for d in &mut ds {
            d.span = shift(d.span);
            d.notes.iter_mut().for_each(|(_, at)| *at = at.map(shift));
        }
        ds
    })?;
    tokens.iter_mut().for_each(|t| t.span = shift(t.span));
    parser::parse(&tokens)
}

/// One program from `modules`, in post-order, every name resolved to its IR name; only the
/// root's tests are kept.
fn flatten(modules: &[Module]) -> Result<Program, Vec<Diagnostic>> {
    let mut out = Program {
        fields: Vec::new(),
        imports: Vec::new(),
        structs: Vec::new(),
        consts: Vec::new(),
        funcs: Vec::new(),
        tests: Vec::new(),
    };
    let mut errors = Vec::new();
    let root = modules.len() - 1;
    for m in 0..modules.len() {
        let mut r = Resolver {
            modules,
            m,
            root,
            locals: Vec::new(),
            errors: &mut errors,
        };
        let ast = &modules[m].ast;
        if m != root {
            r.private_in_public();
        }
        for f in &ast.fields {
            let mut f = f.clone();
            f.name = r.ir_name(m, &f.name);
            r.expr(&mut f.modulus);
            out.fields.push(f);
        }
        for s in &ast.structs {
            let mut s = s.clone();
            s.name = r.ir_name(m, &s.name);
            for (_, ty, span) in &mut s.fields {
                r.ty(ty, *span);
            }
            out.structs.push(s);
        }
        for c in &ast.consts {
            let mut c = c.clone();
            c.name = r.ir_name(m, &c.name);
            r.ty(&mut c.ty, c.span);
            r.expr(&mut c.value);
            out.consts.push(c);
        }
        for f in &ast.funcs {
            let mut f = f.clone();
            f.name = r.ir_name(m, &f.name);
            for p in &mut f.params {
                r.ty(&mut p.ty, p.span);
            }
            r.ty(&mut f.ret, f.span);
            r.locals = f.params.iter().map(|p| p.name.clone()).collect();
            r.block(&mut f.body);
            out.funcs.push(f);
        }
        if m == root {
            for t in &ast.tests {
                let mut t = t.clone();
                r.locals.clear();
                r.block(&mut t.body);
                out.tests.push(t);
            }
        }
    }
    match errors.is_empty() {
        true => Ok(out),
        false => Err(errors),
    }
}

struct Resolver<'a> {
    modules: &'a [Module],
    /// The module being resolved.
    m: usize,
    root: usize,
    /// The locals in scope, innermost last.
    locals: Vec<String>,
    errors: &'a mut Vec<Diagnostic>,
}

impl Resolver<'_> {
    /// The IR name of item `name` of module `m`.
    fn ir_name(&self, m: usize, name: &str) -> String {
        // Built-ins keep their name in every module: `check` resolves them before any item.
        let builtin = [TARGET_ISA, DECLASSIFY].contains(&name)
            || crate::ir::IntFn::ALL.iter().any(|f| f.name() == name);
        match m == self.root || builtin {
            true => name.to_string(),
            false => format!("{}::{name}", self.modules[m].path),
        }
    }

    /// The IR name of `name`, an item or a path `alias::item`, used at `span`.
    fn resolve(&mut self, name: &str, span: Span) -> String {
        let module = &self.modules[self.m];
        let Some((alias, item)) = name.split_once("::") else {
            return self.ir_name(self.m, name);
        };
        // `F::member` calls a built-in of this module's field type `F`.
        if let Some((Kind::Field, _)) = module.items.get(alias) {
            return format!("{}::{item}", self.ir_name(self.m, alias));
        }
        let error = |msg: String| Diagnostic::error(msg, span).with_code(codes::UNRESOLVED_PATH);
        let Some(&t) = module.aliases.get(alias) else {
            self.errors.push(error(format!(
                "`{alias}` is not an import alias of `{}`",
                module.path
            )));
            return name.to_string();
        };
        let target = &self.modules[t];
        match target.items.get(item) {
            _ if item.contains("::") => self.errors.push(
                error(format!("unresolved path `{name}`"))
                    .with_help("a path is `ALIAS::ITEM`".to_string()),
            ),
            None => {
                let mut d = error(format!("no item `{item}` in `{}`", target.path));
                if let Some(near) = nearest(item, target.items.keys()) {
                    d = d.with_help(format!("did you mean `{alias}::{near}`?"));
                }
                self.errors.push(d);
            }
            Some((_, false)) => self.errors.push(
                Diagnostic::error(format!("`{item}` is private"), span)
                    .with_code(codes::PRIVATE_ITEM)
                    .with_note(format!("private in `{}`", target.path), None)
                    .with_help(format!("mark `{item}` `pub` in {}", target.path)),
            ),
            Some((_, true)) => return self.ir_name(t, item),
        }
        name.to_string()
    }

    /// L0446 for each `pub` item of this module whose signature names one of its private structs.
    fn private_in_public(&mut self) {
        let module = &self.modules[self.m];
        let ast = &module.ast;
        let sigs = ast
            .structs
            .iter()
            .filter(|s| s.public)
            .flat_map(|s| s.fields.iter().map(|(_, ty, span)| (ty, *span)))
            .chain(
                ast.consts
                    .iter()
                    .filter(|c| c.public)
                    .map(|c| (&c.ty, c.span)),
            )
            .chain(ast.funcs.iter().filter(|f| f.public).flat_map(|f| {
                f.params
                    .iter()
                    .map(|p| (&p.ty, p.span))
                    .chain([(&f.ret, f.span)])
            }));
        for (ty, span) in sigs {
            if let Some(name) =
                named(ty).filter(|n| module.items.get(*n) == Some(&(Kind::Struct, false)))
            {
                self.errors.push(
                    Diagnostic::error(format!("private type `{name}` in a `pub` signature"), span)
                        .with_code(codes::PRIVATE_IN_PUBLIC)
                        .with_help(format!("mark `{name}` `pub`")),
                );
            }
        }
    }

    fn ty(&mut self, ty: &mut Type, span: Span) {
        match ty {
            Type::Named(name) => *name = self.resolve(name, span),
            Type::Array(t, _) | Type::Checked(t) | Type::Qualified(_, t) => self.ty(t, span),
            Type::U(_) | Type::Bool | Type::Bytes | Type::Unit => {}
        }
    }

    fn block(&mut self, b: &mut Block) {
        let mark = self.locals.len();
        b.stmts.iter_mut().for_each(|s| self.stmt(s));
        self.locals.truncate(mark);
    }

    fn stmt(&mut self, s: &mut Stmt) {
        match s {
            Stmt::Let {
                name,
                ty,
                value,
                span,
                ..
            } => {
                self.expr(value);
                if let Some(ty) = ty {
                    self.ty(ty, *span);
                }
                self.locals.push(name.clone());
            }
            Stmt::Assign { place, value, .. } => {
                self.place(place);
                self.expr(value);
            }
            Stmt::Expr(e) | Stmt::Assert { cond: e, .. } => self.expr(e),
            Stmt::Return { value, .. } => value.iter_mut().for_each(|e| self.expr(e)),
            Stmt::Block(b) => self.block(b),
            Stmt::If {
                cond, then, els, ..
            } => {
                self.expr(cond);
                self.block(then);
                if let Some(els) = els {
                    self.stmt(els);
                }
            }
            Stmt::For {
                var,
                start,
                end,
                body,
                ..
            } => {
                self.expr(start);
                self.expr(end);
                self.locals.push(var.clone());
                self.block(body);
                self.locals.pop();
            }
        }
    }

    fn place(&mut self, p: &mut Place) {
        match p {
            Place::Local { .. } => {}
            Place::Index { base, index, .. } => {
                self.place(base);
                self.expr(index);
            }
            Place::Field { base, .. } => self.place(base),
        }
    }

    fn expr(&mut self, e: &mut Expr) {
        match e {
            Expr::Int { ty, span, .. } => {
                if let Some(ty) = ty {
                    self.ty(ty, *span);
                }
            }
            Expr::Bool { .. } | Expr::Bytes { .. } | Expr::Unit { .. } => {}
            Expr::Local { name, span } => {
                if !self.locals.contains(name) {
                    *name = self.resolve(name, *span);
                }
            }
            Expr::Call { name, args, span } => {
                *name = self.resolve(name, *span);
                args.iter_mut().for_each(|a| self.expr(a));
            }
            Expr::StructLit { name, fields, span } => {
                *name = self.resolve(name, *span);
                fields.iter_mut().for_each(|(_, f)| self.expr(f));
            }
            Expr::Cast { value, ty, span } => {
                self.expr(value);
                self.ty(ty, *span);
            }
            Expr::ArrayLit { elements, .. } => elements.iter_mut().for_each(|a| self.expr(a)),
            Expr::Unary { operand: a, .. }
            | Expr::Field { base: a, .. }
            | Expr::Len { target: a, .. }
            | Expr::ArrayRepeat { element: a, .. }
            | Expr::Declassify { value: a, .. } => self.expr(a),
            Expr::Binary { lhs: a, rhs: b, .. }
            | Expr::Index {
                base: a, index: b, ..
            } => {
                self.expr(a);
                self.expr(b);
            }
            Expr::Slice { target, lo, hi, .. } => {
                self.expr(target);
                self.expr(lo);
                self.expr(hi);
            }
        }
    }
}

/// The unqualified struct name `ty` mentions, if any.
fn named(mut ty: &Type) -> Option<&str> {
    while let Type::Array(t, _) | Type::Qualified(_, t) = ty {
        ty = t;
    }
    match ty {
        Type::Named(n) if !n.contains("::") => Some(n),
        _ => None,
    }
}

/// The name in `names` nearest `name`, within an edit distance of 2.
fn nearest<'a>(name: &str, names: impl Iterator<Item = &'a String>) -> Option<&'a str> {
    let distance = |a: &str, b: &str| {
        let b: Vec<char> = b.chars().collect();
        let mut row: Vec<usize> = (0..=b.len()).collect();
        for (i, ca) in a.chars().enumerate() {
            let mut prev = row[0];
            row[0] = i + 1;
            for (j, cb) in b.iter().enumerate() {
                let next = (prev + usize::from(ca != *cb))
                    .min(row[j] + 1)
                    .min(row[j + 1] + 1);
                prev = row[j + 1];
                row[j + 1] = next;
            }
        }
        row[b.len()]
    };
    names
        .map(|n| (distance(name, n), n))
        .filter(|(d, _)| *d <= 2)
        .min()
        .map(|(_, n)| n.as_str())
}
