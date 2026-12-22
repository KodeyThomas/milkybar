use std::collections::{HashMap, HashSet};

use crate::ast::{
    Block, Expr, GenericParam, Generics, Length, ParamKind, Place, Program, Stmt, Type, TypeArg,
    starts_with_param,
};
use crate::span::{Diagnostic, SourceMap, Span};
use crate::wide::DEFAULT_INTEGER_BITS;
use crate::{USIZE, codes, constant, ir, lexer, parser, stdlib};

pub const SOURCE: &str = "<source>";

#[derive(Debug)]
pub struct Loaded {
    pub sources: SourceMap,
    pub program: Result<ir::Program, Vec<Diagnostic>>,
    pub warnings: Vec<Diagnostic>,
}

pub fn compile_root(root: &str, resolve: impl FnMut(&str) -> Option<String>) -> Loaded {
    compile_bundle(&[], root, resolve)
}

/// Compiles a module under a profile that allows integers of `max_integer_bits`.
pub fn compile_within(
    root: &str,
    max_integer_bits: u64,
    resolve: impl FnMut(&str) -> Option<String>,
) -> Loaded {
    compile_line(&[], root, max_integer_bits, resolve)
}

pub fn compile_bundle(
    line: &[&str],
    root: &str,
    resolve: impl FnMut(&str) -> Option<String>,
) -> Loaded {
    compile_line(line, root, DEFAULT_INTEGER_BITS, resolve)
}

fn compile_line(
    line: &[&str],
    root: &str,
    max_integer_bits: u64,
    resolve: impl FnMut(&str) -> Option<String>,
) -> Loaded {
    let mut loader = Loader {
        resolve,
        sources: SourceMap::default(),
        modules: Vec::new(),
        done: HashMap::new(),
        stack: vec![root.to_string()],
        texts: HashMap::new(),
        errors: Vec::new(),
        warnings: Vec::new(),
    };
    let at = Span::new(0, 0);
    if let Some(text) = loader.fetch(root, at) {
        let base = loader.sources.add(root, &text);
        let mut members: Vec<usize> = Vec::new();
        for path in line {
            if let Some(i) = loader.load(path.to_string(), at)
                && !members.contains(&i)
            {
                members.push(i);
            }
        }
        loader.stack.clear();
        if let Some(i) = loader.module(root.to_string(), &text, base) {
            members.push(i);
        }
        for &i in &members {
            if loader.modules[i].ast.imports.is_empty() {
                loader.modules[i].legacy = members.iter().copied().filter(|&j| j != i).collect();
            }
        }
    }
    let program = if loader.errors.is_empty() {
        flatten(&loader.modules)
            .and_then(|(ast, slots, warnings)| {
                loader.warnings.extend(warnings);
                crate::check::check_ordered(&ast, &slots, max_integer_bits)
            })
            .map_err(|ds| loader.unmangle(ds))
    } else {
        Err(loader.errors)
    };
    Loaded {
        sources: loader.sources,
        program,
        warnings: loader.warnings,
    }
}

pub fn std_file(path: &str) -> Option<String> {
    path.strip_prefix("std/")
        .and_then(stdlib::file)
        .map(String::from)
}

pub fn check_entry(entry: &str) -> Result<(), Diagnostic> {
    match entry.rsplit_once("::") {
        None => Ok(()),
        Some((module, name)) => Err(Diagnostic::error(
            codes::IMPORTED_ENTRY,
            format!("entry `{entry}` is a function of the imported module `{module}`"),
            Span::new(0, 0),
        )
        .with_help(format!(
            "wrap it in a function of the root module that calls `{name}`"
        ))),
    }
}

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

pub fn relative(root: &str, path: &str) -> String {
    if path.starts_with("std/") {
        return path.to_string();
    }
    let dir = root.rsplit_once('/').map_or("", |(dir, _)| dir);
    let dir = normalise(dir).unwrap_or_default();
    let mut from = dir.split('/').filter(|s| !s.is_empty()).peekable();
    let path = normalise(path).unwrap_or_default();
    let mut to = path.split('/').peekable();
    while from.peek().is_some_and(|s| to.peek() == Some(s)) {
        from.next();
        to.next();
    }
    let joined = from.map(|_| "..").chain(to).collect::<Vec<_>>().join("/");
    if joined.starts_with("std/") {
        format!("./{joined}")
    } else {
        joined
    }
}

pub fn normalise(path: &str) -> Option<String> {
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
    items: HashMap<String, (Kind, bool)>,
    aliases: HashMap<String, usize>,
    legacy: Vec<usize>,
}

fn items_of(ast: &Program) -> HashMap<String, (Kind, bool)> {
    let mut items = HashMap::new();
    let defs = ast
        .structs
        .iter()
        .map(|s| (&s.name, Kind::Struct, s.public))
        .chain(ast.fields.iter().map(|f| (&f.name, Kind::Field, f.public)))
        .chain(ast.consts.iter().map(|c| (&c.name, Kind::Const, c.public)))
        .chain(ast.funcs.iter().map(|f| (&f.name, Kind::Fn, f.public)));
    for (name, kind, public) in defs {
        items.entry(name.clone()).or_insert((kind, public));
    }
    items
}

/// Resolves the names of a program without imports, and where its fields are among its constants.
pub(crate) fn link(ast: Program) -> Result<(Program, Vec<usize>), Vec<Diagnostic>> {
    let module = Module {
        path: SOURCE.to_string(),
        items: items_of(&ast),
        ast,
        aliases: HashMap::new(),
        legacy: Vec::new(),
    };
    flatten(&[module]).map(|(ast, slots, _)| (ast, slots))
}

struct Loader<R> {
    resolve: R,
    sources: SourceMap,
    modules: Vec<Module>,
    done: HashMap<String, usize>,
    stack: Vec<String>,
    texts: HashMap<String, String>,
    errors: Vec<Diagnostic>,
    warnings: Vec<Diagnostic>,
}

impl<R: FnMut(&str) -> Option<String>> Loader<R> {
    fn load(&mut self, path: String, at: Span) -> Option<usize> {
        if let Some(&i) = self.done.get(&path) {
            return Some(i);
        }
        if let Some(k) = self.stack.iter().position(|p| *p == path) {
            let chain: Vec<&str> = self.stack[k..].iter().map(String::as_str).collect();
            self.errors.push(
                Diagnostic::error(codes::IMPORT_CYCLE, "import cycle", at)
                    .with_note(format!("{} -> {path}", chain.join(" -> ")), None)
                    .with_help("move the shared items into a module that both import"),
            );
            return None;
        }
        let text = self.fetch(&path, at)?;
        let base = self.sources.add(&path, &text);
        self.module(path, &text, base)
    }

    fn fetch(&mut self, path: &str, at: Span) -> Option<String> {
        let Some(text) = (self.resolve)(path) else {
            self.errors.push(
                Diagnostic::error(
                    codes::IMPORT_NOT_FOUND,
                    format!("import not found: \"{path}\""),
                    at,
                )
                .with_help(
                    "`std/` names lib/lang; any other path is relative to the importing file",
                ),
            );
            return None;
        };
        if let Some(first) = self.texts.get(&text) {
            self.warnings.push(
                Diagnostic::warning(
                    codes::DUPLICATE_MODULE,
                    format!("`{path}` has the same text as `{first}`, loaded as another module"),
                    at,
                )
                .with_help("their items are distinct; import the file through one path"),
            );
        } else {
            self.texts.insert(text.clone(), path.to_string());
        }
        Some(text)
    }

    fn module(&mut self, path: String, text: &str, base: usize) -> Option<usize> {
        let ast = match parse(text, base) {
            Ok(ast) => ast,
            Err(mut e) => {
                self.errors.append(&mut e);
                return None;
            }
        };

        let items = items_of(&ast);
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
                    Diagnostic::error(codes::IMPORT_ALIAS, "`import` after an item", imp.span)
                        .with_help("move every import before the first item"),
                );
            }
            if items.contains_key(&imp.alias) || aliases.contains_key(&imp.alias) {
                self.errors.push(Diagnostic::error(
                    codes::IMPORT_ALIAS,
                    format!("`{}` is already defined", imp.alias),
                    imp.span,
                ));
            }
            match canonical(&path, &imp.path) {
                Ok(target) => {
                    if let Some(t) = self.load(target, imp.span) {
                        aliases.entry(imp.alias.clone()).or_insert(t);
                    }
                }
                Err(why) => self.errors.push(
                    Diagnostic::error(
                        codes::IMPORT_PATH,
                        format!("invalid import path \"{}\"", imp.path),
                        imp.span,
                    )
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
            legacy: Vec::new(),
        });
        Some(i)
    }

    fn unmangle(&self, mut ds: Vec<Diagnostic>) -> Vec<Diagnostic> {
        for d in &mut ds {
            let Some(&m) = self.done.get(self.sources.file(d.span.start).1) else {
                continue;
            };
            let module = &self.modules[m];
            let mut shown: HashMap<&str, String> = HashMap::new();
            for (alias, &t) in &module.aliases {
                let prefix = format!("{alias}::");
                let path = self.modules[t].path.as_str();
                if shown.get(path).is_none_or(|p| prefix < *p) {
                    shown.insert(path, prefix);
                }
            }
            for &j in module.legacy.iter().chain([&m]) {
                shown.insert(&self.modules[j].path, String::new());
            }
            let fix = |text: &mut String| *text = unmangle(text, &shown);
            fix(&mut d.message);
            d.help.iter_mut().for_each(fix);
            d.notes.iter_mut().for_each(|(note, _)| fix(note));
        }
        ds
    }
}

fn unmangle(text: &str, shown: &HashMap<&str, String>) -> String {
    let path_char = |c: char| c.is_ascii_alphanumeric() || "_-./".contains(c);
    let mut out = String::new();
    let mut rest = text;
    while let Some(i) = rest.find(".mb::") {
        let end = i + ".mb".len();
        let start = rest[..end]
            .char_indices()
            .rev()
            .find(|(_, c)| !path_char(*c))
            .map_or(0, |(k, c)| k + c.len_utf8());
        out.push_str(&rest[..start]);
        match shown.get(&rest[start..end]) {
            Some(prefix) => out.push_str(prefix),
            None => out.push_str(&rest[start..end + 2]),
        }
        rest = &rest[end + 2..];
    }
    out.push_str(rest);
    out
}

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

type Item = (usize, String);

#[allow(clippy::type_complexity)]
fn flatten(modules: &[Module]) -> Result<(Program, Vec<usize>, Vec<Diagnostic>), Vec<Diagnostic>> {
    let mut out = Program {
        fields: Vec::new(),
        imports: Vec::new(),
        aliases: Vec::new(),
        structs: Vec::new(),
        consts: Vec::new(),
        funcs: Vec::new(),
        tests: Vec::new(),
        traits: Vec::new(),
        impls: Vec::new(),
        scopes: Vec::new(),
    };
    let mut slots = Vec::new();
    let mut errors = Vec::new();
    let mut warnings = Vec::new();
    let mut uses: HashMap<Item, Vec<Item>> = HashMap::new();
    let mut seeds: Vec<Item> = Vec::new();
    let root = modules.len() - 1;
    let generics = modules.iter().enumerate().flat_map(|(m, module)| {
        let structs = module.ast.structs.iter().map(|s| (&s.name, &s.generics));
        let funcs = module.ast.funcs.iter().map(|f| (&f.name, &f.generics));
        (structs.chain(funcs))
            .map(move |(name, g)| (ir_name(modules, root, m, name), &g.params[..]))
    });
    let generics: HashMap<_, _> = generics.filter(|(_, params)| !params.is_empty()).collect();
    for m in 0..modules.len() {
        let mut r = Resolver {
            modules,
            generics: &generics,
            m,
            root,
            locals: Vec::new(),
            type_params: Vec::new(),
            errors: Vec::new(),
            uses: Vec::new(),
            aliases: HashSet::new(),
        };
        let ast = &modules[m].ast;
        if m != root {
            r.private_in_public();
        }
        for f in &ast.fields {
            let earlier = ast.consts.iter().filter(|c| c.span.start < f.span.start);
            slots.push(out.consts.len() + earlier.count());
            let mut f = f.clone();
            f.name = r.ir_name(m, &f.name);
            r.expr(&mut f.modulus);
            out.fields.push(f);
        }
        for s in &ast.structs {
            let mut s = s.clone();
            let name = s.name.clone();
            s.name = r.ir_name(m, &s.name);
            r.generics(&mut s.generics);
            for (_, ty, span) in &mut s.fields {
                r.ty(ty, *span);
            }
            r.leave();
            out.structs.push(s);
            uses.insert((m, name), r.take_uses());
        }
        for c in &ast.consts {
            let mut c = c.clone();
            let name = c.name.clone();
            c.name = r.ir_name(m, &c.name);
            if c.ty.is_named(USIZE) && !modules[m].items.contains_key(USIZE) {
                r.constant(&mut c.value);
            } else {
                r.ty(&mut c.ty, c.span);
                r.expr(&mut c.value);
            }
            out.consts.push(c);
            uses.insert((m, name), r.take_uses());
        }
        for f in &ast.funcs {
            let mut f = f.clone();
            let name = f.name.clone();
            f.name = r.ir_name(m, &f.name);
            r.generics(&mut f.generics);
            for p in &mut f.params {
                r.ty(&mut p.ty, p.span);
            }
            r.ty(&mut f.ret, f.span);
            r.locals.extend(f.params.iter().map(|p| p.name.clone()));
            r.block(&mut f.body);
            r.leave();
            out.funcs.push(f);
            uses.insert((m, name), r.take_uses());
        }
        for t in &ast.tests {
            let mut t = t.clone();
            let mark = r.errors.len();
            r.block(&mut t.body);
            match m == root {
                true => out.tests.push(t),
                false => r.errors.truncate(mark),
            }
            seeds.append(&mut r.uses);
        }
        warnings.extend(
            ast.imports
                .iter()
                .filter(|i| !r.aliases.contains(&i.alias))
                .map(|i| {
                    Diagnostic::warning(
                        codes::UNUSED_IMPORT,
                        format!("unused import `{}`", i.alias),
                        i.span,
                    )
                    .with_help("remove the import")
                }),
        );
        errors.append(&mut r.errors);
    }
    if !errors.is_empty() {
        return Err(errors);
    }
    warnings.extend(unused_items(modules, uses, seeds));
    Ok((out, slots, warnings))
}

fn unused_items(
    modules: &[Module],
    uses: HashMap<Item, Vec<Item>>,
    mut todo: Vec<Item>,
) -> Vec<Diagnostic> {
    let root = modules.len() - 1;
    let exempt = |m: usize| {
        m == root || !modules[m].legacy.is_empty() || modules.iter().any(|x| x.legacy.contains(&m))
    };
    todo.extend(
        uses.keys()
            .filter(|(m, name)| {
                let (_, public) = modules[*m].items[name];
                public || *m == root || ir::Builtin::reserved(name)
            })
            .cloned(),
    );
    let mut reached = HashSet::new();
    while let Some(item) = todo.pop() {
        if let Some(next) = uses.get(&item)
            && reached.insert(item)
        {
            todo.extend(next.iter().cloned());
        }
    }
    let mut out = Vec::new();
    for (m, module) in modules.iter().enumerate().filter(|(m, _)| !exempt(*m)) {
        let ast = &module.ast;
        let mut dead: Vec<(Span, &str, &str)> = ast
            .structs
            .iter()
            .map(|s| (s.span, "struct", s.name.as_str()))
            .chain(
                ast.consts
                    .iter()
                    .map(|c| (c.span, "constant", c.name.as_str())),
            )
            .chain(
                ast.funcs
                    .iter()
                    .map(|f| (f.span, "function", f.name.as_str())),
            )
            .filter(|(_, _, name)| !reached.contains(&(m, name.to_string())))
            .collect();
        dead.sort_by_key(|(span, ..)| span.start);
        out.extend(dead.into_iter().map(|(span, kind, name)| {
            Diagnostic::warning(
                codes::UNUSED_ITEM,
                format!("{kind} `{name}` is never used"),
                span,
            )
            .with_help(format!(
                "mark it `pub`, use it, or remove it from `{}`",
                module.path
            ))
        }));
    }
    out
}

fn ir_name(modules: &[Module], root: usize, m: usize, name: &str) -> String {
    match m == root || ir::Builtin::reserved(name) {
        true => name.to_string(),
        false => format!("{}::{name}", modules[m].path),
    }
}

struct Resolver<'a> {
    modules: &'a [Module],
    generics: &'a HashMap<String, &'a [GenericParam]>,
    m: usize,
    root: usize,
    locals: Vec<String>,
    type_params: Vec<String>,
    errors: Vec<Diagnostic>,
    uses: Vec<Item>,
    aliases: HashSet<String>,
}

impl Resolver<'_> {
    fn take_uses(&mut self) -> Vec<Item> {
        std::mem::take(&mut self.uses)
    }

    fn ir_name(&self, m: usize, name: &str) -> String {
        ir_name(self.modules, self.root, m, name)
    }

    fn leave(&mut self) {
        self.locals.clear();
        self.type_params.clear();
    }

    fn resolve(&mut self, name: &str, span: Span) -> String {
        if starts_with_param(&self.type_params, name) {
            return name.to_string();
        }
        let module = &self.modules[self.m];
        let Some((alias, item)) = name.split_once("::") else {
            return self.unqualified(name, span);
        };
        if let Some((Kind::Field, _)) = module.items.get(alias) {
            return format!("{}::{item}", self.ir_name(self.m, alias));
        }
        let error = |msg: String| Diagnostic::error(codes::UNRESOLVED_PATH, msg, span);
        let Some(&t) = module.aliases.get(alias) else {
            self.errors.push(error(format!(
                "`{alias}` is not an import alias of `{}`",
                module.path
            )));
            return name.to_string();
        };
        self.aliases.insert(alias.to_string());
        let target = &self.modules[t];
        let (item, member) = match item.split_once("::") {
            Some((item, member)) => (item, Some(member)),
            None => (item, None),
        };
        let kind = target.items.get(item);
        match kind {
            Some((k, _)) if member.is_some_and(|m| *k != Kind::Field || m.contains("::")) => {
                self.errors
                    .push(error(format!("unresolved path `{name}`")).with_help(
                        "a path is `ALIAS::ITEM` or `ALIAS::FIELD::MEMBER`".to_string(),
                    ));
            }
            None => {
                let mut d = error(format!("no item `{item}` in `{}`", target.path));
                if let Some(near) = nearest(item, target.items.keys()) {
                    d = d.with_help(format!("did you mean `{alias}::{near}`?"));
                }
                self.errors.push(d);
            }
            Some((_, false)) => self.errors.push(
                Diagnostic::error(codes::PRIVATE_ITEM, format!("`{item}` is private"), span)
                    .with_note(format!("private in `{}`", target.path), None)
                    .with_help(format!("mark `{item}` `pub` in {}", target.path)),
            ),
            Some((_, true)) => {
                self.uses.push((t, item.to_string()));
                let ir = self.ir_name(t, item);
                return member.map_or(ir.clone(), |m| format!("{ir}::{m}"));
            }
        }
        name.to_string()
    }

    fn unqualified(&mut self, name: &str, span: Span) -> String {
        let module = &self.modules[self.m];
        if module.items.contains_key(name) {
            self.uses.push((self.m, name.to_string()));
            return self.ir_name(self.m, name);
        }
        let mut from = module
            .legacy
            .iter()
            .copied()
            .filter(|&j| self.modules[j].items.contains_key(name));
        match (from.next(), from.next()) {
            (Some(j), None) => {
                self.uses.push((j, name.to_string()));
                self.ir_name(j, name)
            }
            (Some(a), Some(b)) => {
                let (a, b) = (&self.modules[a].path, &self.modules[b].path);
                self.errors.push(
                    Diagnostic::error(
                        codes::LEGACY_AMBIGUOUS,
                        format!("`{name}` is defined in `{a}` and in `{b}`"),
                        span,
                    )
                    .with_help(format!(
                        "rename one, or import the module you mean and write `ALIAS::{name}`"
                    )),
                );
                name.to_string()
            }
            (None, _) => self.ir_name(self.m, name),
        }
    }

    fn private_in_public(&mut self) {
        let module = &self.modules[self.m];
        let ast = &module.ast;
        let sigs = ast
            .structs
            .iter()
            .filter(|s| s.public)
            .flat_map(|s| (s.fields.iter()).map(|(_, ty, span)| (Some(&s.generics), ty, *span)))
            .chain(
                ast.consts
                    .iter()
                    .filter(|c| c.public)
                    .map(|c| (None, &c.ty, c.span)),
            )
            .chain(ast.funcs.iter().filter(|f| f.public).flat_map(|f| {
                f.params
                    .iter()
                    .map(|p| (&p.ty, p.span))
                    .chain([(&f.ret, f.span)])
                    .map(|(ty, span)| (Some(&f.generics), ty, span))
            }));
        for (generics, ty, span) in sigs {
            let mut names = Vec::new();
            names_in(ty, &|item, i| self.takes_type(item, i), &mut names);
            names.retain(|n| {
                generics.is_none_or(|g| !g.has_type(n))
                    && matches!(
                        module.items.get(*n),
                        Some((Kind::Struct | Kind::Field, false))
                    )
            });
            names.dedup();
            for name in names {
                self.errors.push(
                    Diagnostic::error(
                        codes::PRIVATE_IN_PUBLIC,
                        format!("private type `{name}` in a `pub` signature"),
                        span,
                    )
                    .with_help(format!("mark `{name}` `pub`")),
                );
            }
        }
    }

    fn takes_type(&self, item: &str, i: usize) -> bool {
        let module = &self.modules[self.m];
        let ir_name = match item.split_once("::") {
            None => self.ir_name(self.m, item),
            Some((alias, item)) => match module.aliases.get(alias) {
                Some(&target) => self.ir_name(target, item),
                None => return false,
            },
        };
        let param = (self.generics.get(&ir_name)).and_then(|params| params.get(i));
        param.is_some_and(|p| p.kind == ParamKind::Type)
    }

    fn generics(&mut self, generics: &mut Generics) {
        self.locals = generics.names(false);
        self.type_params = generics.names(true);
        for predicate in &mut generics.predicates {
            self.constant(&mut predicate.lhs);
            self.constant(&mut predicate.rhs);
        }
    }

    fn ty(&mut self, ty: &mut Type, span: Span) {
        match ty {
            Type::Named(name) => *name = self.resolve(name, span),
            Type::Instance(name, args) => {
                *name = self.resolve(name, span);
                self.type_args(name, args);
            }
            Type::Array(t, n) => {
                self.ty(t, span);
                self.length(n);
            }
            Type::Sized { bits, .. } => self.length(bits),
            Type::Checked(t) | Type::Qualified(_, t) => self.ty(t, span),
            Type::U(_) | Type::I(_) | Type::Bool | Type::Bytes | Type::Unit => {}
        }
    }

    fn type_args(&mut self, item: &str, args: &mut [TypeArg]) {
        let params = self.generics.get(item).copied().unwrap_or_default();
        for (i, arg) in args.iter_mut().enumerate() {
            let is_type = match params.get(i) {
                Some(param) => param.kind == ParamKind::Type,
                None => arg.name().is_some_and(|name| self.names_type(name)),
            };
            if is_type {
                arg.make_type();
            }
            match arg {
                TypeArg::Type(ty, at) => self.ty(ty, *at),
                TypeArg::Const(e) => self.constant(e),
            }
        }
    }

    fn names_type(&self, name: &str) -> bool {
        let items = &self.modules[self.m].items;
        self.type_params.iter().any(|t| t == name)
            || !self.locals.iter().any(|l| l == name)
                && match items.get(name) {
                    Some((kind, _)) => matches!(kind, Kind::Struct | Kind::Field),
                    None => Type::scalar(name).is_some(),
                }
    }

    fn length(&mut self, n: &mut Length) {
        if let Length::Expr(e) = n {
            self.constant(e);
        }
    }

    fn constant(&mut self, e: &mut Expr) {
        match e {
            Expr::Binary { op, lhs, rhs, .. } if constant::is_operator(*op) => {
                self.constant(lhs);
                self.constant(rhs);
            }
            Expr::Call {
                name,
                type_args,
                args,
                ..
            } if constant::is_size_function(name, type_args, args) => {
                args.iter_mut().for_each(|a| self.constant(a));
            }
            _ => self.expr(e),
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
            Expr::Int { .. } | Expr::Bool { .. } | Expr::Bytes { .. } | Expr::Unit { .. } => {}
            Expr::Local { name, span } => {
                if !self.locals.contains(name) {
                    *name = self.resolve(name, *span);
                }
            }
            Expr::Call {
                name,
                type_args,
                args,
                span,
            } => {
                *name = self.resolve(name, *span);
                self.type_args(name, type_args);
                args.iter_mut().for_each(|a| self.expr(a));
            }
            Expr::StructLit { name, fields, span } => {
                *name = self.resolve(name, *span);
                fields.iter_mut().for_each(|(_, f)| self.expr(f));
            }
            Expr::Variant { args, .. } => {
                for arg in args.iter_mut().flatten() {
                    self.expr(arg);
                }
            }
            Expr::Match { subject, arms, .. } => {
                self.expr(subject);
                for arm in arms {
                    self.expr(&mut arm.value);
                }
            }
            Expr::Cast { value, ty, span } => {
                self.expr(value);
                self.ty(ty, *span);
            }
            Expr::ArrayLit { elements, .. } => elements.iter_mut().for_each(|a| self.expr(a)),
            Expr::Unary { operand: a, .. }
            | Expr::Field { base: a, .. }
            | Expr::Len { target: a, .. }
            | Expr::Declassify { value: a, .. } => self.expr(a),
            Expr::ArrayRepeat { element, count, .. } => {
                self.expr(element);
                self.length(count);
            }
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

/// Collects the names of the types that `ty` is made of. `takes_type` tells whether an item takes
/// a type as its argument at a position, where a name alone could also be a constant.
pub(crate) fn names_in<'a>(
    ty: &'a Type,
    takes_type: &dyn Fn(&str, usize) -> bool,
    names: &mut Vec<&'a str>,
) {
    match ty {
        Type::Array(t, _) | Type::Checked(t) | Type::Qualified(_, t) => {
            names_in(t, takes_type, names);
        }
        Type::Named(name) => names.push(name),
        Type::Instance(name, args) => {
            names.push(name);
            for (i, arg) in args.iter().enumerate() {
                match arg {
                    TypeArg::Type(ty, _) => names_in(ty, takes_type, names),
                    TypeArg::Const(_) if takes_type(name, i) => names.extend(arg.name()),
                    TypeArg::Const(_) => {}
                }
            }
        }
        Type::U(_) | Type::I(_) | Type::Sized { .. } | Type::Bool | Type::Bytes | Type::Unit => {}
    }
}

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
