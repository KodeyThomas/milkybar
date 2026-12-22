mod parse;

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};

use milkybar_source::{SourceId, Stage};

use crate::ast::{Expr, FuncDef, Program, Stmt, StructDef};
use crate::module::{canonical, relative};
use crate::span::{Diagnostic, SourceMap, Span};
use crate::{check as checker, codes, ir};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FunctionId(pub usize);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Function {
    pub id: FunctionId,
    pub module: String,
    pub name: String,
    pub public: bool,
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

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Role {
    pub name: String,
    pub span: Span,
}

#[derive(Debug, Clone)]
pub enum Action<S> {
    Local {
        role: usize,
        stmt: S,
    },
    Send {
        from: usize,
        to: usize,
        name: String,
        span: Span,
    },
}

#[derive(Debug, Clone)]
pub struct Step<S> {
    pub name: String,
    pub actions: Vec<Action<S>>,
}

#[derive(Debug, Clone)]
pub struct Verify<S> {
    pub role: usize,
    pub asserts: Vec<S>,
}

#[derive(Debug, Clone)]
pub struct Protocol<S = ir::Stmt> {
    pub name: String,
    pub span: Span,
    pub roles: Vec<Role>,
    pub steps: Vec<Step<S>>,
    pub verifies: Vec<Verify<S>>,
}

#[derive(Debug)]
pub struct Checked {
    pub functions: Vec<Function>,
    pub calls: Vec<CallEdge>,
    pub protocol: Option<Protocol>,
    pub program: ir::Program,
    pub properties: Vec<ir::FuncDef>,
    declared: Vec<FuncDef>,
}

impl Checked {
    /// The program with each root property as a further function of its inputs.
    pub fn with_properties(&self) -> Cow<'_, ir::Program> {
        let mut program = Cow::Borrowed(&self.program);
        if !self.properties.is_empty() {
            (program.to_mut().funcs).extend_from_slice(&self.properties);
        }
        program
    }

    /// Type-checks `structs` and `funcs` as if the module declared them after its own functions.
    pub fn with_items(
        &self,
        structs: Vec<StructDef>,
        funcs: Vec<FuncDef>,
    ) -> Result<ir::Program, Vec<Diagnostic>> {
        checker::check(&Program {
            fields: Vec::new(),
            imports: Vec::new(),
            structs,
            consts: Vec::new(),
            funcs: self.declared.iter().cloned().chain(funcs).collect(),
            tests: Vec::new(),
        })
    }
}

#[derive(Debug)]
pub struct Loaded {
    pub sources: SourceMap,
    pub checked: Result<Checked, Vec<Diagnostic>>,
    /// How many tests the root declares, or none if it does not parse.
    pub root_tests: usize,
    /// How many properties the root declares, or none if it does not parse.
    pub root_properties: usize,
    unparsed: HashSet<SourceId>,
}

impl Loaded {
    pub fn stage(&self, diagnostic: &Diagnostic) -> Stage {
        let file = self.sources.file_id(diagnostic.span.start);
        if file.is_some_and(|file| self.unparsed.contains(&file)) {
            return Stage::Parse;
        }
        match diagnostic.code {
            codes::DUPLICATE
            | codes::UNKNOWN_NAME
            | codes::RECURSION
            | codes::IMPORT_NOT_FOUND
            | codes::IMPORT_CYCLE
            | codes::IMPORT_PATH
            | codes::PRIVATE_ITEM => Stage::Resolve,
            codes::EFFECT => Stage::Effects,
            _ => Stage::Type,
        }
    }
}

#[derive(Clone, Copy)]
enum Op {
    Assert(Span),
    Call(FunctionId),
}

struct Loader<R> {
    root: String,
    resolve: R,
    sources: SourceMap,
    modules: Vec<HashMap<String, FunctionId>>,
    functions: Vec<Function>,
    ops: Vec<Vec<Op>>,
    calls: Vec<CallEdge>,
    program: Program,
    properties: Vec<FuncDef>,
    protocols: Vec<Protocol<Stmt>>,
    root_tests: usize,
    root_properties: usize,
    root_protocol: bool,
    done: HashMap<String, Option<usize>>,
    stack: Vec<String>,
    unparsed: HashSet<SourceId>,
    errors: Vec<Diagnostic>,
    unsupported: Vec<Diagnostic>,
}

pub fn check(root: &str, source: impl FnMut(&str) -> Option<String>) -> Loaded {
    let mut loader = Loader {
        root: root.to_string(),
        resolve: source,
        sources: SourceMap::default(),
        modules: Vec::new(),
        functions: Vec::new(),
        ops: Vec::new(),
        calls: Vec::new(),
        program: Program {
            fields: Vec::new(),
            imports: Vec::new(),
            structs: Vec::new(),
            consts: Vec::new(),
            funcs: Vec::new(),
            tests: Vec::new(),
        },
        properties: Vec::new(),
        protocols: Vec::new(),
        root_tests: 0,
        root_properties: 0,
        root_protocol: false,
        done: HashMap::new(),
        stack: Vec::new(),
        unparsed: HashSet::new(),
        errors: Vec::new(),
        unsupported: Vec::new(),
    };
    loader.load(root.to_string(), Span::new(0, 0));
    loader.finish()
}

impl<R: FnMut(&str) -> Option<String>> Loader<R> {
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
        let Some(text) = (self.resolve)(&path) else {
            self.errors.push(Diagnostic::error(
                codes::IMPORT_NOT_FOUND,
                format!("import not found: `{path}`"),
                at,
            ));
            return None;
        };
        let base = self.sources.add(&path, &text);
        let parsed = match parse::parse(&text, base) {
            Ok(parsed) => parsed,
            Err(errors) => {
                self.errors.extend(errors);
                self.unparsed.extend(self.sources.file_id(base));
                self.done.insert(path, None);
                return None;
            }
        };
        self.unsupported.extend(parsed.unsupported);
        self.stack.push(path.clone());
        let mut aliases = HashMap::new();
        for import in parsed.imports {
            let module = match canonical(&path, &import.path) {
                Ok(target) => self.load(target, import.span),
                Err(reason) => {
                    self.errors
                        .push(Diagnostic::error(codes::IMPORT_PATH, reason, import.span));
                    None
                }
            };
            aliases.insert(import.alias, module);
        }
        self.stack.pop();
        let is_root = self.stack.is_empty();

        let mut functions = HashMap::new();
        for f in &parsed.funcs {
            let id = FunctionId(self.functions.len());
            functions.insert(f.name.clone(), id);
            self.functions.push(Function {
                id,
                module: path.clone(),
                name: f.name.clone(),
                public: f.public,
                span: f.span,
                rejects: None,
            });
        }

        for mut f in parsed.funcs {
            let caller = Caller::Function(f.name.clone());
            let mut ops = Vec::new();
            for stmt in &mut f.body.stmts {
                self.link(stmt, &functions, &aliases, Some(&caller), &mut ops);
            }
            self.ops.push(ops);
            f.name = self.ir_name(&path, &f.name);
            self.program.funcs.push(f);
        }
        if is_root {
            self.root_tests = parsed.tests.len();
            self.root_properties = parsed.properties.len();
        }
        for mut property in parsed.properties {
            let caller = is_root.then(|| Caller::Property(property.name.clone()));
            for stmt in &mut property.body.stmts {
                self.link(stmt, &functions, &aliases, caller.as_ref(), &mut Vec::new());
            }
            property.name = self.ir_name(&path, &property.name);
            self.properties.push(property);
        }
        for mut test in parsed.tests {
            let caller = is_root.then(|| Caller::Test(test.name.clone()));
            for stmt in &mut test.body.stmts {
                self.link(stmt, &functions, &aliases, caller.as_ref(), &mut Vec::new());
            }
            self.program.tests.push(test);
        }
        if let Some(mut protocol) = parsed.protocol {
            let caller = is_root.then(|| Caller::Protocol(protocol.name.clone()));
            let steps = protocol.steps.iter_mut().flat_map(|s| &mut s.actions);
            let local = steps.filter_map(|action| match action {
                Action::Local { stmt, .. } => Some(stmt),
                Action::Send { .. } => None,
            });
            for stmt in local.chain(protocol.verifies.iter_mut().flat_map(|v| &mut v.asserts)) {
                self.link(stmt, &functions, &aliases, caller.as_ref(), &mut Vec::new());
            }
            self.root_protocol = is_root;
            self.protocols.push(protocol);
        }

        let id = self.modules.len();
        self.modules.push(functions);
        self.done.insert(path, Some(id));
        Some(id)
    }

    fn link(
        &mut self,
        stmt: &mut Stmt,
        local: &HashMap<String, FunctionId>,
        aliases: &HashMap<String, Option<usize>>,
        caller: Option<&Caller>,
        ops: &mut Vec<Op>,
    ) {
        match stmt {
            Stmt::Let { value, .. }
            | Stmt::Return {
                value: Some(value), ..
            } => self.link_expr(value, local, aliases, caller, ops),
            Stmt::Assert { cond, span } => {
                self.link_expr(cond, local, aliases, caller, ops);
                ops.push(Op::Assert(*span));
            }
            _ => {}
        }
    }

    fn link_expr(
        &mut self,
        expr: &mut Expr,
        local: &HashMap<String, FunctionId>,
        aliases: &HashMap<String, Option<usize>>,
        caller: Option<&Caller>,
        ops: &mut Vec<Op>,
    ) {
        match expr {
            Expr::Unary { operand: e, .. } | Expr::Cast { value: e, .. } => {
                self.link_expr(e, local, aliases, caller, ops);
            }
            Expr::Binary { lhs, rhs, .. } => {
                self.link_expr(lhs, local, aliases, caller, ops);
                self.link_expr(rhs, local, aliases, caller, ops);
            }
            Expr::Call { name, args, span } => {
                for arg in args {
                    self.link_expr(arg, local, aliases, caller, ops);
                }
                let Some(target) = self.target(name, local, aliases, *span) else {
                    return;
                };
                ops.push(Op::Call(target));
                if let Some(caller) = caller {
                    self.calls.push(CallEdge {
                        caller: caller.clone(),
                        target,
                        span: *span,
                    });
                }
                let Function {
                    module, name: item, ..
                } = &self.functions[target.0];
                *name = self.ir_name(module, item);
            }
            _ => {}
        }
    }

    fn target(
        &mut self,
        name: &str,
        local: &HashMap<String, FunctionId>,
        aliases: &HashMap<String, Option<usize>>,
        at: Span,
    ) -> Option<FunctionId> {
        let found = match name.split_once("::") {
            Some((alias, member)) => match aliases.get(alias) {
                Some(&module) => self.modules[module?].get(member).copied(),
                None => None,
            },
            None => local.get(name).copied(),
        };
        let Some(id) = found else {
            self.errors.push(Diagnostic::error(
                codes::UNKNOWN_NAME,
                format!("unresolved function `{name}`"),
                at,
            ));
            return None;
        };
        let function = &self.functions[id.0];
        if name.contains("::") && !function.public {
            self.errors.push(
                Diagnostic::error(
                    codes::PRIVATE_ITEM,
                    format!("`{}` is private", function.name),
                    at,
                )
                .with_note("defined here", Some(function.span)),
            );
            return None;
        }
        Some(id)
    }

    fn ir_name(&self, module: &str, name: &str) -> String {
        if module == self.root {
            name.to_string()
        } else {
            format!("{}::{name}", relative(&self.root, module))
        }
    }

    fn finish(mut self) -> Loaded {
        let mut errors = self.errors;
        let mut typed = None;
        let functions = self.program.funcs.len();
        self.program.funcs.append(&mut self.properties);
        if errors.is_empty() {
            match checker::check_mixed(&self.program, &self.protocols) {
                Ok(checked) => typed = Some(checked),
                Err(found) => errors = found,
            }
        }
        for error in &mut errors {
            if matches!(error.code, codes::TYPE_MISMATCH | codes::ARITY)
                && let Some(call) = self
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
        errors.splice(0..0, self.unsupported);
        let checked = match typed {
            Some((mut program, mut protocols)) if errors.is_empty() => {
                program.tests.drain(..program.tests.len() - self.root_tests);
                let mut properties = program.funcs.split_off(functions);
                properties.drain(..properties.len() - self.root_properties);
                self.program.funcs.truncate(functions);
                let mut summaries = vec![None; self.functions.len()];
                for function in &mut self.functions {
                    function.rejects = rejects(function.id, &self.ops, &mut summaries);
                }
                Ok(Checked {
                    functions: self.functions,
                    calls: self.calls,
                    protocol: protocols.pop().filter(|_| self.root_protocol),
                    program,
                    properties,
                    declared: self.program.funcs,
                })
            }
            _ => Err(errors),
        };
        Loaded {
            sources: self.sources,
            checked,
            root_tests: self.root_tests,
            root_properties: self.root_properties,
            unparsed: self.unparsed,
        }
    }
}

fn rejects(id: FunctionId, ops: &[Vec<Op>], known: &mut [Option<Option<Span>>]) -> Option<Span> {
    if let Some(summary) = known[id.0] {
        return summary;
    }
    let summary = ops[id.0].iter().find_map(|op| match *op {
        Op::Assert(span) => Some(span),
        Op::Call(target) => rejects(target, ops, known),
    });
    known[id.0] = Some(summary);
    summary
}
