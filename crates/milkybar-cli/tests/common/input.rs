use std::collections::HashSet;

use milkybar_core::ast::{
    BindingStmt, Expr, ExprKind, GoalKind, GroupClauses, GroupDecl, GroupSpecDecl, Ident,
    LocalStmt, Protocol, RoleItem, SendStmt, StepItem, UnaryOp,
};
use milkybar_core::span::Span;

use crate::trees;

const NOWHERE: Span = Span { start: 0, end: 0 };
const GROUP_NAMES: [&str; 5] = ["Scalar", "Point", "hash", "hash_scalar", "inv"];

fn ident(name: &str) -> Ident {
    Ident {
        name: name.into(),
        span: NOWHERE,
    }
}

/// Whether the value has no type but the one that is written beside it.
fn is_bare(e: &Expr) -> bool {
    match &e.kind {
        ExprKind::Int(_) => true,
        ExprKind::Unary {
            op: UnaryOp::Neg,
            expr,
        } => is_bare(expr),
        ExprKind::Binary { op, left, right } => {
            let compares = op.is_order() || matches!(op.symbol(), "==" | "!=");
            !compares && is_bare(left) && is_bare(right)
        }
        _ => false,
    }
}

fn with_type(binding: &mut BindingStmt) {
    if binding.ty.is_none() && is_bare(&binding.value) {
        binding.ty = Some(ident("Scalar"));
    }
}

/// The words of a saved tree without its positions. Two trees with the same words are the same
/// apart from their positions.
fn words(tree: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut chars = tree.chars().peekable();
    while let Some(first) = chars.next() {
        let mut word = String::from(first);
        match first {
            ' ' | '\n' => continue,
            '[' | ']' | '+' => {}
            '"' => {
                while let Some(c) = chars.next() {
                    word.push(c);
                    match c {
                        '\\' => word.extend(chars.next()),
                        '"' => break,
                        _ => {}
                    }
                }
            }
            _ => {
                while let Some(c) = chars.next_if(|c| ![' ', '\n', ']'].contains(c)) {
                    word.push(c);
                }
            }
        }
        let is_span = word.contains(':') && !word.starts_with('"');
        if !is_span {
            words.push(word);
        }
    }
    words
}

/// Each name in `words`, in which a string value follows the word `String`.
fn names(words: &[String]) -> HashSet<&str> {
    let kinds = std::iter::once("").chain(words.iter().map(String::as_str));
    (kinds.zip(words))
        .filter(|(kind, word)| *kind != "String" && word.starts_with('"'))
        .map(|(_, word)| word.trim_matches('"'))
        .collect()
}

/// The `group` line that a legacy protocol leaves out, if it needs one.
fn with_group(protocol: &mut Protocol) {
    let is_declared = !protocol.groups.is_empty() || protocol.group_spec.is_some();
    if is_declared || protocol.has_ws20_decls() {
        return;
    }
    let text = trees::write(protocol);
    let words = words(&text);
    let used = names(&words);
    if !GROUP_NAMES.iter().any(|name| used.contains(name)) {
        return;
    }
    let curve = ident("Ristretto255");
    if used.contains("G") {
        let clauses = GroupClauses {
            encoding: ident("ristretto255"),
            hash: ident("sha256"),
        };
        protocol.group_spec = Some(GroupSpecDecl {
            curve,
            clauses,
            span: NOWHERE,
        });
    } else {
        protocol.groups.push(GroupDecl {
            generator: ident("G"),
            curve,
            clauses: None,
            span: NOWHERE,
        });
    }
}

/// The kinds and names of the declarations before the roles, in their order.
fn declarations(protocol: &Protocol) -> Vec<String> {
    let groups = protocol
        .groups
        .iter()
        .map(|g| (g.span, "group", &g.generator));
    let spec = protocol
        .group_spec
        .iter()
        .map(|s| (s.span, "group", &s.curve));
    let hashes = protocol.hashes.iter().map(|h| (h.span, "hash", &h.name));
    let prims = (protocol.prims.iter()).map(|p| (p.span, p.kind.keyword(), &p.name));
    let psks = protocol.psks.iter().map(|p| (p.span, "psk", &p.name));
    let mut all: Vec<_> = (groups.chain(spec).chain(hashes).chain(prims).chain(psks))
        .map(|(span, kind, name)| (span.start, format!("{kind} {}", name.name)))
        .collect();
    all.sort_by_key(|(start, _)| *start);
    all.into_iter().map(|(_, text)| text).collect()
}

/// What the engine reads of a protocol, in the form that both frontends give: one value for each
/// send, the type of a binding of literals and the default `group` line.
fn read_by_engine(protocol: &Protocol) -> Vec<String> {
    let mut protocol = protocol.clone();
    for role in &mut protocol.roles {
        for item in &mut role.items {
            if let RoleItem::Binding(binding) = item {
                with_type(binding);
            }
        }
    }
    for step in &mut protocol.steps {
        for item in &mut step.items {
            if let StepItem::RoleBlock(block) = item {
                for stmt in &mut block.stmts {
                    if let LocalStmt::Binding(binding) = stmt {
                        with_type(binding);
                    }
                }
            }
        }
        let items = std::mem::take(&mut step.items);
        step.items = (items.into_iter())
            .flat_map(|item| match item {
                StepItem::Send(send) => (send.vars.iter())
                    .map(|var| {
                        StepItem::Send(SendStmt {
                            vars: vec![var.clone()],
                            ..send.clone()
                        })
                    })
                    .collect(),
                block @ StepItem::RoleBlock(_) => vec![block],
            })
            .collect();
    }
    if let Some(threat) = &mut protocol.threat
        && threat.passive
        && threat.network.is_none()
    {
        threat.network = Some(ident("passive"));
    }
    for goal in &mut protocol.goals {
        if let GoalKind::Secrecy { forward, timed, .. } = &mut goal.kind {
            *forward &= timed.is_none();
        }
    }
    with_group(&mut protocol);
    let mut found = declarations(&protocol);
    let mut after_string = false;
    for word in words(&trees::write(&protocol)) {
        let is_value = after_string;
        after_string = word == "String";
        found.push(match word.as_str() {
            "\"Bool\"" if !is_value => "\"bool\"".into(),
            "\"Bytes<32>\"" if !is_value => "\"Bytes\"".into(),
            _ => word,
        });
    }
    found
}

/// The words of the engine input at the first place where it differs from the legacy tree.
pub fn same_engine_input(legacy: &Protocol, input: &Protocol) -> Result<(), String> {
    let (before, after) = (read_by_engine(legacy), read_by_engine(input));
    if before == after {
        return Ok(());
    }
    let at = (before.iter().zip(&after))
        .take_while(|(b, a)| b == a)
        .count();
    let near = |words: &[String]| {
        let end = (at + 8).min(words.len());
        words[at.saturating_sub(12)..end].join(" ")
    };
    Err(format!(
        "the engine input was `{}` and is `{}`",
        near(&before),
        near(&after)
    ))
}
