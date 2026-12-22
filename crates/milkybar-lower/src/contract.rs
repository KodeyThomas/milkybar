use std::collections::{HashMap, HashSet};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicUsize, Ordering};

use milkybar_lang::ir;
use milkybar_vm::Isa;

use crate::PRIMS;

const SOURCES: [&str; 4] = [
    include_str!("../../../lib/lang/prims.mb"),
    include_str!("../../../lib/lang/sha256.mb"),
    include_str!("../../../lib/lang/sha512.mb"),
    include_str!("../../../lib/lang/keccak.mb"),
];

const _: () = assert!(PRIMS.len() <= 32);

pub(crate) static SCANS: AtomicUsize = AtomicUsize::new(0);

#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct Precompiles(u32);

impl Precompiles {
    pub(crate) fn of(program: &ir::Program) -> Self {
        SCANS.fetch_add(1, Ordering::Relaxed);
        let mut items = Items::new(program);
        let bits = PRIMS
            .iter()
            .zip(canonical())
            .enumerate()
            .filter(|(_, ((name, ..), canon))| {
                let mut defs = program
                    .funcs
                    .iter()
                    .filter(|f| item_name(&f.name) == *name)
                    .peekable();
                canon.is_some()
                    && defs.peek().is_some()
                    && defs.all(|f| items.closure(&f.name) == **canon)
            })
            .fold(0, |bits, (i, _)| bits | 1 << i);
        Self(bits)
    }

    pub(crate) fn op(self, name: &str) -> Option<(u8, u8)> {
        PRIMS
            .iter()
            .enumerate()
            .find(|(i, (prim, ..))| *prim == item_name(name) && self.0 >> i & 1 == 1)
            .map(|(_, &(_, op, mode))| (op, mode))
    }
}

fn item_name(name: &str) -> &str {
    name.rsplit("::").next().unwrap_or(name)
}

fn canonical() -> &'static [Option<String>] {
    static CANONICAL: OnceLock<Vec<Option<String>>> = OnceLock::new();
    CANONICAL.get_or_init(|| {
        let programs: Vec<_> = SOURCES
            .iter()
            .filter_map(|source| milkybar_lang::compile(source).ok())
            .map(|p| crate::fold::resolve(&p, Isa::V2).unwrap_or(p))
            .collect();
        let mut items: Vec<_> = programs.iter().map(Items::new).collect();
        PRIMS
            .iter()
            .map(|(name, ..)| items.iter_mut().find_map(|items| items.closure(name)))
            .collect()
    })
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
enum Item {
    Fn(String),
    Const(String),
    Struct(String),
}

struct Items<'a> {
    program: &'a ir::Program,
    rendered: HashMap<Item, (String, Vec<Item>)>,
}

impl<'a> Items<'a> {
    fn new(program: &'a ir::Program) -> Self {
        Self {
            program,
            rendered: HashMap::new(),
        }
    }

    fn closure(&mut self, root: &str) -> Option<String> {
        self.program.function(root)?;
        let mut seen = HashSet::new();
        let mut queue = vec![Item::Fn(root.to_owned())];
        let mut out = String::new();
        while let Some(item) = queue.pop() {
            if !seen.insert(item.clone()) {
                continue;
            }
            let (text, refs) = self.render(item);
            out.push_str(text);
            out.push('\n');
            queue.extend(refs.iter().rev().cloned());
        }
        Some(out)
    }

    fn render(&mut self, item: Item) -> &(String, Vec<Item>) {
        let program = self.program;
        self.rendered.entry(item).or_insert_with_key(|item| {
            let text = match item {
                Item::Fn(name) => program.function(name).map(|f| format!("{:?}", erase(f))),
                Item::Const(name) => program
                    .consts
                    .iter()
                    .find(|c| c.name == *name)
                    .map(|c| format!("{c:?}")),
                Item::Struct(name) => program
                    .structs
                    .iter()
                    .find(|s| s.name == *name)
                    .map(|s| format!("{:?}", (item_name(&s.name), &s.fields))),
            };
            text.map_or_else(
                || (format!("{item:?}"), Vec::new()),
                |t| normalise(program, &t),
            )
        })
    }
}

fn erase(f: &ir::FuncDef) -> ir::FuncDef {
    let mut f = f.clone();
    f.labels = ir::Labels::default();
    f.contract = ir::Contract::default();
    erase_block(&mut f.body);
    f
}

fn erase_block(block: &mut ir::Block) {
    block.stmts.iter_mut().for_each(erase_stmt);
}

fn erase_stmt(stmt: &mut ir::Stmt) {
    use ir::Stmt;
    match stmt {
        Stmt::Let { label, value, .. } => {
            *label = None;
            erase_expr(value);
        }
        Stmt::Assign { place, value, .. } => {
            erase_place(place);
            erase_expr(value);
        }
        Stmt::Call(e) | Stmt::Assert { cond: e, .. } => erase_expr(e),
        Stmt::Block(b) => erase_block(b),
        Stmt::If {
            cond, then, els, ..
        } => {
            erase_expr(cond);
            erase_block(then);
            if let Some(els) = els {
                erase_stmt(els);
            }
        }
        Stmt::For {
            start, end, body, ..
        } => {
            erase_expr(start);
            erase_expr(end);
            erase_block(body);
        }
        Stmt::Return { value, .. } => value.iter_mut().for_each(erase_expr),
    }
}

fn erase_place(place: &mut ir::Place) {
    match place {
        ir::Place::Local { .. } => {}
        ir::Place::Index { base, index } => {
            erase_place(base);
            erase_expr(index);
        }
        ir::Place::Field { base, .. } => erase_place(base),
    }
}

fn erase_expr(e: &mut ir::Expr) {
    use ir::Expr;
    while let Expr::Declassify { value, .. } = e {
        let unit = Expr::Unit { span: value.span() };
        *e = std::mem::replace(&mut **value, unit);
    }
    match e {
        Expr::Int { .. }
        | Expr::Wide { .. }
        | Expr::Bool { .. }
        | Expr::Bytes { .. }
        | Expr::Unit { .. }
        | Expr::Local { .. }
        | Expr::Const { .. }
        | Expr::Declassify { .. } => {}
        Expr::Cast {
            value: a, bound, ..
        } => {
            *bound = ir::Bound::UNKNOWN;
            erase_expr(a);
        }
        Expr::Unary { operand: a, .. }
        | Expr::Field { base: a, .. }
        | Expr::Len { target: a, .. }
        | Expr::ArrayRepeat { element: a, .. } => erase_expr(a),
        Expr::Binary {
            lhs: a,
            rhs: b,
            bound,
            ..
        } => {
            *bound = ir::Bound::UNKNOWN;
            erase_expr(a);
            erase_expr(b);
        }
        Expr::Index {
            base: a, index: b, ..
        } => {
            erase_expr(a);
            erase_expr(b);
        }
        Expr::Call { args, .. }
        | Expr::Builtin { args, .. }
        | Expr::ArrayLit { elements: args, .. } => {
            args.iter_mut().for_each(erase_expr);
        }
        Expr::StructLit { fields, .. } => fields.iter_mut().for_each(|(.., e)| erase_expr(e)),
        Expr::Match { subject, arms, .. } => {
            erase_expr(subject);
            arms.iter_mut().for_each(|arm| erase_expr(&mut arm.value));
        }
        Expr::Slice { target, lo, hi, .. } => {
            [target, lo, hi].into_iter().for_each(|e| erase_expr(e));
        }
    }
}

fn normalise(program: &ir::Program, text: &str) -> (String, Vec<Item>) {
    let mut out = String::with_capacity(text.len());
    let mut refs = Vec::new();
    let mut rest = text;
    while let Some(c) = rest.chars().next() {
        if let Some(tail) = rest.strip_prefix("Span { start: ") {
            out.push('_');
            rest = tail.split_once('}').map_or("", |(_, tail)| tail);
            continue;
        }
        let id = ["Struct(", ", id: "].into_iter().find_map(|prefix| {
            let tail = rest.strip_prefix(prefix)?;
            let digits = tail.find(|c: char| !c.is_ascii_digit())?;
            let s = program.structs.get(tail[..digits].parse::<usize>().ok()?)?;
            Some((prefix, &s.name, &tail[digits..]))
        });
        if let Some((prefix, name, tail)) = id {
            out.push_str(prefix);
            out.push_str(item_name(name));
            refs.push(Item::Struct(name.clone()));
            rest = tail;
            continue;
        }
        for (prefix, item) in [
            ("Call { name: \"", Item::Fn as fn(String) -> Item),
            ("Const { name: \"", Item::Const),
        ] {
            if let Some((name, _)) = rest.strip_prefix(prefix).and_then(|t| t.split_once('"')) {
                refs.push(item(name.to_owned()));
            }
        }
        if let Some((name, tail)) = rest
            .strip_prefix("name: \"")
            .and_then(|t| t.split_once('"'))
        {
            out.push_str("name: \"");
            out.push_str(item_name(name));
            out.push('"');
            rest = tail;
            continue;
        }
        out.push(c);
        rest = &rest[c.len_utf8()..];
    }
    (out, refs)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_prim_has_a_contract_definition() {
        let missing: Vec<_> = PRIMS
            .iter()
            .zip(canonical())
            .filter(|(_, canon)| canon.is_none())
            .map(|((name, ..), _)| name)
            .collect();
        assert!(missing.is_empty(), "{missing:?}");
    }
}
