//! Which `prim_*` calls lower to a precompile (milkybar-lang README, WS17
//! decision 14). Only the `lib/lang` contract definitions may: a call lowers
//! to `XOP` on `vm-isa-2` only when the program's `prim_*`, with every
//! function, struct and constant it reaches, is the one in the contract file,
//! up to spans, struct numbering and secrecy qualifiers. Anything else, such as a user's own
//! `prim_fadd`, is an ordinary function whose body runs.
//!
//! Where an item came from is not checked: a `prim_*` is matched by its item
//! name, the last segment of its IR name, so an imported `std/prims.mb::prim_fadd`
//! is `prim_fadd`, and module prefixes are dropped from the renderings. Matching
//! what an item is is sound: the precompile replaces exactly the body it was
//! checked against (`tests/prims.rs`, both ISAs). If several modules define a
//! prim, every one must match.

use std::collections::{HashMap, HashSet};
use std::sync::OnceLock;

use milkybar_lang::ir;
use milkybar_vm::Isa;

use crate::PRIMS;

/// The `lib/lang` files that define the `prim_*` contracts.
const SOURCES: [&str; 4] = [
    include_str!("../../../lib/lang/prims.mb"),
    include_str!("../../../lib/lang/sha256.mb"),
    include_str!("../../../lib/lang/sha512.mb"),
    include_str!("../../../lib/lang/keccak.mb"),
];

const _: () = assert!(PRIMS.len() <= 32);

/// The entries of [`PRIMS`] a program's calls lower to, one bit each.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct Precompiles(u32);

impl Precompiles {
    /// The prims of `program` (already resolved for `isa`) that are the
    /// contract definitions; none below `vm-isa-2`.
    pub(crate) fn of(program: &ir::Program, isa: Isa) -> Self {
        if isa != Isa::V2 {
            return Self::default();
        }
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

    /// The precompile `(op, mode)` a call to `name` lowers to, if any.
    pub(crate) fn op(self, name: &str) -> Option<(u8, u8)> {
        PRIMS
            .iter()
            .enumerate()
            .find(|(i, (prim, ..))| *prim == item_name(name) && self.0 >> i & 1 == 1)
            .map(|(_, &(_, op, mode))| (op, mode))
    }
}

/// The item name of an IR name: its last `::` segment.
fn item_name(name: &str) -> &str {
    name.rsplit("::").next().unwrap_or(name)
}

/// Per entry of [`PRIMS`], the closure of its contract definition.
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

/// A program's items, each rendered once with the items it names.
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

    /// Function `root` and everything it reaches, rendered in a traversal
    /// order fixed by the renderings themselves; `None` if `root` is not
    /// defined.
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

    /// `item`'s derived `Debug`, the IR's complete structure, with its secrecy
    /// qualifiers erased, spans dropped and struct ids replaced by names. A
    /// name the program does not define (a builtin such as `target_isa`)
    /// renders as itself.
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

/// `f` without its secrecy qualifiers, `declassify` wrappers and bit-length
/// bounds: lowering ignores the first two, and the bounds derive from the rest.
fn erase(f: &ir::FuncDef) -> ir::FuncDef {
    let mut f = f.clone();
    f.labels = ir::Labels::default();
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
        Expr::Slice { target, lo, hi, .. } => {
            [target, lo, hi].into_iter().for_each(|e| erase_expr(e));
        }
    }
}

/// `text` with every `Span { .. }` replaced by `_` and every struct id by
/// the struct's name, and the items it names in order of appearance.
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
