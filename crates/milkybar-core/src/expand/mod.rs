//! Hygienic call-by-value `fn` macro validation and expansion; afterwards `proto.fns` is empty.

use std::collections::{HashMap, HashSet};

use crate::analyzer::RESERVED_NAMES;
use crate::ast::*;
use crate::span::Diagnostic;

mod check;
mod expander;
#[cfg(test)]
mod tests;

use check::{check_acyclic, check_fn_body, check_no_fn_shadowing_in_protocol};
use expander::Expander;

pub const MAX_EXPAND_DEPTH: usize = 32;

/// Cap on AST nodes and hoisted bindings emitted across a whole protocol.
pub const MAX_EXPAND_NODES: usize = 8192;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FnTy {
    Scalar,
    Point,
    Bytes,
    Bool,
}

impl FnTy {
    fn from_name(name: &str) -> Option<Self> {
        match name {
            "Scalar" => Some(FnTy::Scalar),
            "Point" => Some(FnTy::Point),
            "Bytes" => Some(FnTy::Bytes),
            "Bool" => Some(FnTy::Bool),
            _ => None,
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            FnTy::Scalar => "Scalar",
            FnTy::Point => "Point",
            FnTy::Bytes => "Bytes",
            FnTy::Bool => "Bool",
        }
    }
}

struct FnSig {
    params: Vec<FnTy>,
    ret: FnTy,
}

pub fn expand(mut proto: Protocol) -> Result<Protocol, Vec<Diagnostic>> {
    if proto.fns.is_empty() {
        return Ok(proto);
    }

    let mut diags = Vec::new();

    let generators: HashSet<String> = proto
        .groups
        .iter()
        .map(|g| g.generator.name.clone())
        .filter(|name| !RESERVED_NAMES.contains(&name.as_str()))
        .collect();
    let role_names: HashSet<String> = proto.roles.iter().map(|r| r.name.name.clone()).collect();
    let step_names: HashSet<String> = proto.steps.iter().map(|s| s.name.name.clone()).collect();

    let mut fn_map: HashMap<String, usize> = HashMap::new();
    let mut fn_sigs: Vec<Option<FnSig>> = Vec::with_capacity(proto.fns.len());

    for (idx, f) in proto.fns.iter().enumerate() {
        let name = f.name.name.as_str();
        let mut header_ok = true;

        if RESERVED_NAMES.contains(&name) {
            diags.push(Diagnostic::error(
                format!("`fn` name `{name}` is reserved"),
                f.name.span,
            ));
            header_ok = false;
        } else if fn_map.contains_key(name) {
            diags.push(Diagnostic::error(
                format!("duplicate `fn` declaration `{name}`"),
                f.name.span,
            ));
            header_ok = false;
        } else if generators.contains(name) {
            diags.push(Diagnostic::error(
                format!("`fn` name `{name}` collides with a group generator"),
                f.name.span,
            ));
            header_ok = false;
        } else if role_names.contains(name) {
            diags.push(Diagnostic::error(
                format!("`fn` name `{name}` collides with a role name"),
                f.name.span,
            ));
            header_ok = false;
        } else if step_names.contains(name) {
            diags.push(Diagnostic::error(
                format!("`fn` name `{name}` collides with a step name"),
                f.name.span,
            ));
            header_ok = false;
        } else {
            fn_map.insert(name.to_string(), idx);
        }

        let ret_ty = match FnTy::from_name(&f.ret_ty.name) {
            Some(t) => Some(t),
            None => {
                diags.push(Diagnostic::error(
                    format!(
                        "invalid `fn` return type `{}` (expected `Scalar`, `Point`, `Bytes`, or `Bool`)",
                        f.ret_ty.name
                    ),
                    f.ret_ty.span,
                ));
                header_ok = false;
                None
            }
        };

        let mut seen_params = HashSet::new();
        let mut param_tys = Vec::with_capacity(f.params.len());
        for p in &f.params {
            let pname = p.name.name.as_str();
            if RESERVED_NAMES.contains(&pname) {
                diags.push(Diagnostic::error(
                    format!("`fn` parameter name `{pname}` is reserved"),
                    p.name.span,
                ));
                header_ok = false;
            } else if generators.contains(pname) {
                diags.push(Diagnostic::error(
                    format!("`fn` parameter `{pname}` shadows a group generator"),
                    p.name.span,
                ));
                header_ok = false;
            } else if !seen_params.insert(pname.to_string()) {
                diags.push(Diagnostic::error(
                    format!("duplicate parameter `{pname}` in `fn {}`", f.name.name),
                    p.name.span,
                ));
                header_ok = false;
            }

            match FnTy::from_name(&p.ty.name) {
                Some(t) => param_tys.push(t),
                None => {
                    diags.push(Diagnostic::error(
                        format!(
                            "invalid parameter type `{}` (expected `Scalar`, `Point`, `Bytes`, or `Bool`)",
                            p.ty.name
                        ),
                        p.ty.span,
                    ));
                    header_ok = false;
                }
            }
        }

        if header_ok {
            fn_sigs.push(Some(FnSig {
                params: param_tys,
                ret: ret_ty.unwrap(),
            }));
        } else {
            fn_sigs.push(None);
        }
    }

    for f in &proto.fns {
        let mut local_names: HashSet<String> = HashSet::new();
        for p in &f.params {
            if fn_map.contains_key(&p.name.name) {
                diags.push(Diagnostic::error(
                    format!(
                        "`fn` parameter `{}` shadows `fn {}`",
                        p.name.name, p.name.name
                    ),
                    p.name.span,
                ));
            }
            local_names.insert(p.name.name.clone());
        }
        for l in &f.lets {
            let lname = l.name.name.as_str();
            if RESERVED_NAMES.contains(&lname) {
                diags.push(Diagnostic::error(
                    format!("local binding name `{lname}` is reserved"),
                    l.name.span,
                ));
            } else if generators.contains(lname) {
                diags.push(Diagnostic::error(
                    format!("local binding `{lname}` shadows a group generator"),
                    l.name.span,
                ));
            } else if fn_map.contains_key(lname) {
                diags.push(Diagnostic::error(
                    format!("local binding `{lname}` shadows `fn {lname}`"),
                    l.name.span,
                ));
            } else if !local_names.insert(lname.to_string()) {
                diags.push(Diagnostic::error(
                    format!(
                        "local binding `{lname}` shadows an earlier parameter or local in `fn {}`",
                        f.name.name
                    ),
                    l.name.span,
                ));
            }
        }
    }

    check_no_fn_shadowing_in_protocol(&proto, &fn_map, &mut diags);

    if !diags.is_empty() {
        return Err(diags);
    }

    check_acyclic(&proto.fns, &fn_map, &mut diags);
    if !diags.is_empty() {
        return Err(diags);
    }

    // Every fn body is checked, called or not.
    let sigs: Vec<FnSig> = fn_sigs.into_iter().map(|s| s.unwrap()).collect();
    for (idx, f) in proto.fns.iter().enumerate() {
        check_fn_body(f, &sigs[idx], &generators, &fn_map, &sigs, &mut diags);
    }
    if !diags.is_empty() {
        return Err(diags);
    }

    let fns = std::mem::take(&mut proto.fns);
    let mut expander = Expander {
        fns,
        fn_map,
        next_id: 0,
        nodes_emitted: 0,
        diags: Vec::new(),
    };

    expander.expand_protocol(&mut proto);

    if !expander.diags.is_empty() {
        return Err(expander.diags);
    }

    Ok(proto)
}
