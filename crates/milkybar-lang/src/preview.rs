mod parse;

use std::collections::HashMap;

use crate::ast::{Expr, Program, Stmt};
use crate::module::{canonical, relative};
use crate::span::{Diagnostic, SourceMap, Span};
use crate::{check as checker, codes, ir};

pub(crate) use parse::{Action, Protocol};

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
    pub root_protocol: Option<String>,
    pub program: ir::Program,
}

#[derive(Debug)]
pub struct Loaded {
    pub sources: SourceMap,
    pub checked: Result<Checked, Vec<Diagnostic>>,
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
    protocols: Vec<Protocol>,
    root_tests: usize,
    root_protocol: Option<String>,
    done: HashMap<String, usize>,
    stack: Vec<String>,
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
        protocols: Vec::new(),
        root_tests: 0,
        root_protocol: None,
        done: HashMap::new(),
        stack: Vec::new(),
        errors: Vec::new(),
        unsupported: Vec::new(),
    };
    loader.load(root.to_string(), Span::new(0, 0));
    loader.finish()
}

impl<R: FnMut(&str) -> Option<String>> Loader<R> {
    fn load(&mut self, path: String, at: Span) -> Option<usize> {
        if let Some(&id) = self.done.get(&path) {
            return Some(id);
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
                return None;
            }
        };
        self.unsupported.extend(parsed.unsupported);
        self.stack.push(path.clone());
        let mut aliases = HashMap::new();
        for import in parsed.imports {
            match canonical(&path, &import.path) {
                Ok(target) => {
                    if let Some(id) = self.load(target, import.span) {
                        aliases.insert(import.alias, id);
                    }
                }
                Err(reason) => {
                    self.errors
                        .push(Diagnostic::error(codes::IMPORT_PATH, reason, import.span))
                }
            }
        }
        self.stack.pop();
        let is_root = self.stack.is_empty();

        let first = self.functions.len();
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

        for (mut f, id) in parsed.funcs.into_iter().zip(first..) {
            let caller = Caller::Function(f.name.clone());
            let mut ops = Vec::new();
            for stmt in &mut f.body.stmts {
                self.link(stmt, &functions, &aliases, Some(&caller), &mut ops);
            }
            self.ops.push(ops);
            f.name = self.ir_name(id);
            self.program.funcs.push(f);
        }
        if is_root {
            self.root_tests = parsed.tests.len();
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
            for action in &mut protocol.actions {
                if let Action::Local { stmt, .. } = action {
                    self.link(stmt, &functions, &aliases, caller.as_ref(), &mut Vec::new());
                }
            }
            if is_root {
                self.root_protocol = Some(protocol.name.clone());
            }
            self.protocols.push(protocol);
        }

        let id = self.modules.len();
        self.modules.push(functions);
        self.done.insert(path, id);
        Some(id)
    }

    fn link(
        &mut self,
        stmt: &mut Stmt,
        local: &HashMap<String, FunctionId>,
        aliases: &HashMap<String, usize>,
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
        aliases: &HashMap<String, usize>,
        caller: Option<&Caller>,
        ops: &mut Vec<Op>,
    ) {
        match expr {
            Expr::Unary { operand, .. } => self.link_expr(operand, local, aliases, caller, ops),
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
                *name = self.ir_name(target.0);
            }
            _ => {}
        }
    }

    fn target(
        &mut self,
        name: &str,
        local: &HashMap<String, FunctionId>,
        aliases: &HashMap<String, usize>,
        at: Span,
    ) -> Option<FunctionId> {
        let found = match name.split_once("::") {
            Some((alias, member)) => aliases
                .get(alias)
                .and_then(|&module| self.modules[module].get(member).copied()),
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

    fn ir_name(&self, id: usize) -> String {
        let Function { module, name, .. } = &self.functions[id];
        if *module == self.root {
            name.clone()
        } else {
            format!("{}::{name}", relative(&self.root, module))
        }
    }

    fn finish(mut self) -> Loaded {
        let mut errors = self.errors;
        let mut program = None;
        if errors.is_empty() {
            match checker::check_mixed(&self.program, &self.protocols) {
                Ok(checked) => program = Some(checked),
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
        let checked = match program {
            Some(mut program) if errors.is_empty() => {
                program.tests.drain(..program.tests.len() - self.root_tests);
                let mut summaries = vec![None; self.functions.len()];
                for function in &mut self.functions {
                    function.rejects = rejects(function.id, &self.ops, &mut summaries);
                }
                Ok(Checked {
                    functions: self.functions,
                    calls: self.calls,
                    root_protocol: self.root_protocol,
                    program,
                })
            }
            _ => Err(errors),
        };
        Loaded {
            sources: self.sources,
            checked,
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
