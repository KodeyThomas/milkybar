//! Bidirectional type checker and local-slot resolver for the toy language.
//!
//! Restrictions (documented in README):
//! - function call graph must be acyclic (no recursion);
//! - array indexing base must be a variable;
//! - `/` and `%` exist for u8/u32/u64 only (u256 has no division);
//! - all operators on mixed widths require explicit casts;
//! - integer literals take their type from context, defaulting to u64.

use std::collections::HashMap;

use super::ast::*;

pub fn check(prog: &UProgram) -> Result<TProgram, String> {
    let mut sigs: Vec<(Vec<Ty>, Ty)> = Vec::new();
    let mut by_name: Vec<(String, usize)> = Vec::new();
    for (i, f) in prog.funcs.iter().enumerate() {
        if by_name.iter().any(|(n, _)| n == &f.name) {
            return Err(format!("duplicate function `{}`", f.name));
        }
        if f.name == "rotl" || f.name == "rotr" {
            return Err(format!("function name `{}` is reserved for the rotate builtin", f.name));
        }
        let mut params = Vec::new();
        for (pn, pt) in &f.params {
            if params.ty_names().contains(&pn.as_str()) {
                return Err(format!("duplicate parameter `{pn}` in `{}`", f.name));
            }
            params.push((pn.clone(), Ty::from_uty(pt)?));
        }
        let ret = Ty::from_uty(&f.ret)?;
        sigs.push((params.iter().map(|(_, t)| t.clone()).collect(), ret));
        by_name.push((f.name.clone(), i));
    }

    let mut tfuncs = Vec::new();
    let mut edges: Vec<(usize, usize)> = Vec::new();
    for (fi, f) in prog.funcs.iter().enumerate() {
        let mut ck = Checker {
            sigs: &sigs,
            by_name: &by_name,
            fi,
            slots: Vec::new(),
            scopes: Vec::new(),
            edges: &mut edges,
        };
        let mut param_slots = Vec::new();
        for (pn, pt) in &f.params {
            let ty = Ty::from_uty(pt)?;
            let slot = ck.fresh_slot(ty);
            param_slots.push((pn.clone(), slot));
        }
        // One scope for parameters, plus one for the function body block.
        let mut pscope = HashMap::new();
        for (pn, slot) in &param_slots {
            pscope.insert(pn.clone(), *slot);
        }
        ck.scopes.push(pscope);
        let body = ck.check_block(&f.body)?;
        let slots = ck.slots.clone();
        tfuncs.push(TFunc {
            name: f.name.clone(),
            params: param_slots.iter().map(|(_, s)| *s).collect(),
            ret: sigs[fi].1.clone(),
            slots,
            body,
        });
    }

    detect_cycles(&tfuncs, &edges)?;
    Ok(TProgram { funcs: tfuncs, by_name })
}

trait ParamNames {
    fn ty_names(&self) -> Vec<&str>;
}
impl ParamNames for Vec<(String, Ty)> {
    fn ty_names(&self) -> Vec<&str> {
        self.iter().map(|(n, _)| n.as_str()).collect()
    }
}

fn detect_cycles(funcs: &[TFunc], edges: &[(usize, usize)]) -> Result<(), String> {
    let n = funcs.len();
    let mut adj = vec![Vec::new(); n];
    for (a, b) in edges {
        adj[*a].push(*b);
    }
    // 0 unvisited, 1 on stack, 2 done
    fn dfs(v: usize, adj: &[Vec<usize>], state: &mut [u8], funcs: &[TFunc]) -> Result<(), String> {
        state[v] = 1;
        for &w in &adj[v] {
            if state[w] == 1 {
                return Err(format!(
                    "recursive call cycle involving `{}` and `{}` (forbidden: functions must be non-recursive)",
                    funcs[v].name, funcs[w].name
                ));
            }
            if state[w] == 0 {
                dfs(w, adj, state, funcs)?;
            }
        }
        state[v] = 2;
        Ok(())
    }
    let mut state = vec![0u8; n];
    for v in 0..n {
        if state[v] == 0 {
            dfs(v, &adj, &mut state, funcs)?;
        }
    }
    Ok(())
}

struct Checker<'a> {
    sigs: &'a [(Vec<Ty>, Ty)],
    by_name: &'a [(String, usize)],
    fi: usize,
    slots: Vec<Ty>,
    scopes: Vec<HashMap<String, usize>>,
    edges: &'a mut Vec<(usize, usize)>,
}

impl<'a> Checker<'a> {
    fn fresh_slot(&mut self, ty: Ty) -> usize {
        let id = self.slots.len();
        self.slots.push(ty);
        id
    }

    fn bind(&mut self, name: &str, slot: usize) {
        self.scopes.last_mut().unwrap().insert(name.to_string(), slot);
    }

    fn lookup(&self, name: &str) -> Result<(usize, Ty), String> {
        for sc in self.scopes.iter().rev() {
            if let Some(slot) = sc.get(name) {
                return Ok((*slot, self.slots[*slot].clone()));
            }
        }
        Err(format!("undefined variable `{name}`"))
    }

    fn check_block(&mut self, stmts: &[UStmt]) -> Result<TBlock, String> {
        self.scopes.push(HashMap::new());
        let mut out = Vec::new();
        for s in stmts {
            out.push(self.check_stmt(s)?);
        }
        self.scopes.pop();
        Ok(TBlock { stmts: out })
    }

    fn check_stmt(&mut self, s: &UStmt) -> Result<TStmt, String> {
        match s {
            UStmt::Let { name, ty, init } => {
                let ann = match ty {
                    Some(t) => Some(Ty::from_uty(t)?),
                    None => None,
                };
                let init_t = self.check_expr(init, ann.as_ref())?;
                let slot_ty = if let Some(a) = ann {
                    if init_t.ty != a {
                        return Err(format!(
                            "let `{name}`: annotated type {} but initializer has type {}",
                            a.name(),
                            init_t.ty.name()
                        ));
                    }
                    a
                } else {
                    init_t.ty.clone()
                };
                let slot = self.fresh_slot(slot_ty);
                self.bind(name, slot);
                Ok(TStmt::Let { slot, init: init_t })
            }
            UStmt::Assign { target, value } => match target {
                ULval::Var(name) => {
                    let (slot, ty) = self.lookup(name)?;
                    let v = self.check_expr(value, Some(&ty))?;
                    if v.ty != ty {
                        return Err(format!(
                            "assignment to `{name}`: expected {}, got {}",
                            ty.name(),
                            v.ty.name()
                        ));
                    }
                    Ok(TStmt::Assign { slot, value: v })
                }
                ULval::Index(name, idx) => {
                    let (slot, ty) = self.lookup(name)?;
                    let Ty::Arr(elem, len) = ty else {
                        return Err(format!("`{name}` is not an array"));
                    };
                    let idx_t = self.check_expr(idx, None)?;
                    if !idx_t.ty.is_numeric() {
                        return Err("array index must be an integer".into());
                    }
                    let elem_ty = ty_of_scalar(elem);
                    let v = self.check_expr(value, Some(&elem_ty))?;
                    if v.ty != elem_ty {
                        return Err(format!(
                            "array element assignment: expected {}, got {} (array length {len})",
                            elem_ty.name(),
                            v.ty.name()
                        ));
                    }
                    Ok(TStmt::AssignIndex { slot, idx: idx_t, value: v })
                }
            },
            UStmt::Return(e) => {
                let ret = self.sigs[self.fi].1.clone();
                let t = self.check_expr(e, Some(&ret))?;
                if t.ty != ret {
                    return Err(format!("return: expected {}, got {}", ret.name(), t.ty.name()));
                }
                Ok(TStmt::Return(t))
            }
            UStmt::ExprStmt(e) => {
                let t = self.check_expr(e, None)?;
                Ok(TStmt::ExprStmt(t))
            }
            UStmt::If { cond, then, els } => {
                let c = self.check_expr(cond, Some(&Ty::Bool))?;
                if c.ty != Ty::Bool {
                    return Err("if condition must be bool".into());
                }
                let then_b = self.check_block(then)?;
                let els_b = match els {
                    Some(b) => Some(self.check_block(b)?),
                    None => None,
                };
                Ok(TStmt::If { cond: c, then: then_b, els: els_b })
            }
            UStmt::While { cond, body } => {
                let c = self.check_expr(cond, Some(&Ty::Bool))?;
                if c.ty != Ty::Bool {
                    return Err("while condition must be bool".into());
                }
                let b = self.check_block(body)?;
                Ok(TStmt::While { cond: c, body: b })
            }
            UStmt::For { var, start, end, body } => {
                let s = self.check_expr(start, Some(&Ty::U64))?;
                let e = self.check_expr(end, Some(&Ty::U64))?;
                if s.ty != Ty::U64 || e.ty != Ty::U64 {
                    return Err("for loop bounds must be u64".into());
                }
                self.scopes.push(HashMap::new());
                let slot = self.fresh_slot(Ty::U64);
                self.bind(var, slot);
                let b = self.check_block(body)?;
                self.scopes.pop();
                Ok(TStmt::For { slot, start: s, end: e, body: b })
            }
        }
    }

    fn check_expr(&mut self, e: &UExpr, expected: Option<&Ty>) -> Result<TExpr, String> {
        match e {
            UExpr::Int(v) => {
                let ty = match expected {
                    Some(Ty::U8) => {
                        if !v.fits_u8() {
                            return Err(format!("literal {v:?} does not fit u8"));
                        }
                        Ty::U8
                    }
                    Some(Ty::U32) => {
                        if !v.fits_u32() {
                            return Err(format!("literal {v:?} does not fit u32"));
                        }
                        Ty::U32
                    }
                    Some(Ty::U64) => {
                        if !v.fits_u64() {
                            return Err(format!("literal {v:?} does not fit u64"));
                        }
                        Ty::U64
                    }
                    Some(Ty::U256) => Ty::U256,
                    Some(other) => {
                        return Err(format!("integer literal cannot have type {}", other.name()));
                    }
                    None => {
                        if v.fits_u64() {
                            Ty::U64
                        } else {
                            Ty::U256
                        }
                    }
                };
                Ok(TExpr { ty, kind: TExprKind::Int(*v) })
            }
            UExpr::Bool(b) => {
                if let Some(t) = expected {
                    if *t != Ty::Bool {
                        return Err(format!("bool literal cannot have type {}", t.name()));
                    }
                }
                Ok(TExpr { ty: Ty::Bool, kind: TExprKind::Bool(*b) })
            }
            UExpr::Var(name) => {
                let (slot, ty) = self.lookup(name)?;
                Ok(TExpr { ty, kind: TExprKind::Var(slot) })
            }
            UExpr::Unary(op, inner) => match op {
                UUnOp::NotLog => {
                    let t = self.check_expr(inner, Some(&Ty::Bool))?;
                    if t.ty != Ty::Bool {
                        return Err("`!` expects bool".into());
                    }
                    Ok(TExpr { ty: Ty::Bool, kind: TExprKind::Unary(TUnOp::NotLog, Box::new(t)) })
                }
                UUnOp::BitNot => {
                    let exp = expected.filter(|t| t.is_numeric());
                    let t = self.check_expr(inner, exp)?;
                    let Some(_) = t.ty.scalar() else {
                        return Err("`~` expects an integer".into());
                    };
                    let ty = t.ty.clone();
                    Ok(TExpr { ty, kind: TExprKind::Unary(TUnOp::BitNot, Box::new(t)) })
                }
            },
            UExpr::Binary(op, l, r) => self.check_binary(*op, l, r, expected),
            UExpr::Cast(inner, target) => {
                let tty = Ty::from_uty(target)?;
                let Some(_) = tty.scalar() else {
                    return Err(format!("cast target must be an integer type, got {}", tty.name()));
                };
                let t = self.check_expr(inner, None)?;
                if t.ty.scalar().is_none() {
                    return Err(format!("cannot cast {} to {}", t.ty.name(), tty.name()));
                }
                Ok(TExpr { ty: tty, kind: TExprKind::Cast(Box::new(t)) })
            }
            UExpr::Index(base, idx) => {
                let UExpr::Var(name) = base.as_ref() else {
                    return Err("array index base must be a variable".into());
                };
                let (slot, ty) = self.lookup(name)?;
                let Ty::Arr(elem, _len) = ty else {
                    return Err(format!("`{name}` is not an array"));
                };
                let it = self.check_expr(idx, None)?;
                if !it.ty.is_numeric() {
                    return Err("array index must be an integer".into());
                }
                let rty = ty_of_scalar(elem);
                Ok(TExpr { ty: rty, kind: TExprKind::Index { slot, idx: Box::new(it) } })
            }
            UExpr::ArrayRepeat(elem, n) => {
                if *n == 0 || *n > 4096 {
                    return Err(format!("array length {n} out of range 1..=4096"));
                }
                match expected {
                    Some(Ty::Arr(sc, len)) => {
                        if *len != *n {
                            return Err(format!("array literal has length {n}, expected {len}"));
                        }
                        let ety = ty_of_scalar(*sc);
                        let t = self.check_expr(elem, Some(&ety))?;
                        if t.ty != ety {
                            return Err(format!("array element: expected {}, got {}", ety.name(), t.ty.name()));
                        }
                        Ok(TExpr { ty: Ty::Arr(*sc, *n), kind: TExprKind::ArrayRepeat(Box::new(t), *n) })
                    }
                    Some(other) => Err(format!("array literal cannot have type {}", other.name())),
                    None => {
                        let t = self.check_expr(elem, None)?;
                        let Some(sc) = t.ty.scalar() else {
                            return Err("array element must be an integer".into());
                        };
                        Ok(TExpr { ty: Ty::Arr(sc, *n), kind: TExprKind::ArrayRepeat(Box::new(t), *n) })
                    }
                }
            }
            UExpr::ArrayList(elems) => {
                if elems.is_empty() {
                    return Err("empty array literal".into());
                }
                if elems.len() > 4096 {
                    return Err("array literal too long".into());
                }
                match expected {
                    Some(Ty::Arr(sc, len)) => {
                        if *len != elems.len() {
                            return Err(format!("array literal has length {}, expected {len}", elems.len()));
                        }
                        let ety = ty_of_scalar(*sc);
                        let mut out = Vec::new();
                        for el in elems {
                            let t = self.check_expr(el, Some(&ety))?;
                            if t.ty != ety {
                                return Err(format!("array element: expected {}, got {}", ety.name(), t.ty.name()));
                            }
                            out.push(t);
                        }
                        Ok(TExpr { ty: Ty::Arr(*sc, elems.len()), kind: TExprKind::ArrayList(out) })
                    }
                    Some(other) => Err(format!("array literal cannot have type {}", other.name())),
                    None => {
                        let first = self.check_expr(&elems[0], None)?;
                        let Some(sc) = first.ty.scalar() else {
                            return Err("array element must be an integer".into());
                        };
                        let ety = ty_of_scalar(sc);
                        let mut out = vec![first];
                        for el in &elems[1..] {
                            let t = self.check_expr(el, Some(&ety))?;
                            if t.ty != ety {
                                return Err(format!("array elements differ in type: expected {}, got {}", ety.name(), t.ty.name()));
                            }
                            out.push(t);
                        }
                        Ok(TExpr { ty: Ty::Arr(sc, elems.len()), kind: TExprKind::ArrayList(out) })
                    }
                }
            }
            UExpr::Call(name, args) => {
                if name == "rotl" || name == "rotr" {
                    if args.len() != 2 {
                        return Err(format!("`{name}` expects 2 arguments"));
                    }
                    let (l, r) = self.check_same_numeric_args(&args[0], &args[1], expected)?;
                    let ty = l.ty.clone();
                    let kind = if name == "rotl" {
                        TExprKind::Rotl(Box::new(l), Box::new(r))
                    } else {
                        TExprKind::Rotr(Box::new(l), Box::new(r))
                    };
                    return Ok(TExpr { ty, kind });
                }
                let Some((_, fid)) = self.by_name.iter().find(|(n, _)| n == name) else {
                    return Err(format!("undefined function `{name}`"));
                };
                let fid = *fid;
                let (params, ret) = self.sigs[fid].clone();
                if params.len() != args.len() {
                    return Err(format!(
                        "function `{name}` expects {} arguments, got {}",
                        params.len(),
                        args.len()
                    ));
                }
                let mut targs = Vec::new();
                for (a, pty) in args.iter().zip(params.iter()) {
                    let t = self.check_expr(a, Some(pty))?;
                    if &t.ty != pty {
                        return Err(format!(
                            "argument to `{name}`: expected {}, got {}",
                            pty.name(),
                            t.ty.name()
                        ));
                    }
                    targs.push(t);
                }
                self.edges.push((self.fi, fid));
                Ok(TExpr { ty: ret, kind: TExprKind::Call(fid, targs) })
            }
        }
    }

    fn check_same_numeric_args(
        &mut self,
        a: &UExpr,
        b: &UExpr,
        expected: Option<&Ty>,
    ) -> Result<(TExpr, TExpr), String> {
        let (l, r) = if matches!(a, UExpr::Int(_)) {
            match expected {
                Some(t) if t.is_numeric() => {
                    let l = self.check_expr(a, Some(t))?;
                    let r = self.check_expr(b, Some(t))?;
                    (l, r)
                }
                _ => {
                    let r = self.check_expr(b, None)?;
                    if r.ty.scalar().is_none() {
                        return Err("operands must be integers".into());
                    }
                    let rty = r.ty.clone();
                    let l = self.check_expr(a, Some(&rty))?;
                    (l, r)
                }
            }
        } else {
            let l = self.check_expr(a, None)?;
            if l.ty.scalar().is_none() {
                return Err("operands must be integers".into());
            }
            let r = self.check_expr(b, Some(&l.ty))?;
            (l, r)
        };
        if l.ty != r.ty {
            return Err(format!("operand types differ: {} vs {}", l.ty.name(), r.ty.name()));
        }
        if l.ty.scalar().is_none() {
            return Err("operands must be integers".into());
        }
        Ok((l, r))
    }

    fn check_binary(
        &mut self,
        op: UBinOp,
        l: &UExpr,
        r: &UExpr,
        expected: Option<&Ty>,
    ) -> Result<TExpr, String> {
        match op {
            UBinOp::And | UBinOp::Or => {
                let lt = self.check_expr(l, Some(&Ty::Bool))?;
                let rt = self.check_expr(r, Some(&Ty::Bool))?;
                if lt.ty != Ty::Bool || rt.ty != Ty::Bool {
                    return Err("`&&`/`||` expect bool operands".into());
                }
                let top = if op == UBinOp::And { TBinOp::And } else { TBinOp::Or };
                return Ok(TExpr {
                    ty: Ty::Bool,
                    kind: TExprKind::Binary(top, Box::new(lt), Box::new(rt)),
                });
            }
            UBinOp::Eq | UBinOp::Ne => {
                let (lt, rt) = if matches!(l, UExpr::Int(_)) && !matches!(r, UExpr::Int(_)) {
                    let rt = self.check_expr(r, None)?;
                    let lt = self.check_expr(l, Some(&rt.ty))?;
                    (lt, rt)
                } else {
                    let lt = self.check_expr(l, None)?;
                    let rt = self.check_expr(r, Some(&lt.ty))?;
                    (lt, rt)
                };
                if lt.ty != rt.ty {
                    return Err(format!("comparison types differ: {} vs {}", lt.ty.name(), rt.ty.name()));
                }
                if lt.ty.scalar().is_none() && lt.ty != Ty::Bool {
                    return Err("only integers and bools can be compared".into());
                }
                let top = if op == UBinOp::Eq { TBinOp::Eq } else { TBinOp::Ne };
                return Ok(TExpr { ty: Ty::Bool, kind: TExprKind::Binary(top, Box::new(lt), Box::new(rt)) });
            }
            UBinOp::Lt | UBinOp::Le | UBinOp::Gt | UBinOp::Ge => {
                let (lt, rt) = if matches!(l, UExpr::Int(_)) && !matches!(r, UExpr::Int(_)) {
                    let rt = self.check_expr(r, None)?;
                    if rt.ty.scalar().is_none() {
                        return Err("ordering comparisons require integers".into());
                    }
                    let lt = self.check_expr(l, Some(&rt.ty))?;
                    (lt, rt)
                } else {
                    let lt = self.check_expr(l, None)?;
                    if lt.ty.scalar().is_none() {
                        return Err("ordering comparisons require integers".into());
                    }
                    let rt = self.check_expr(r, Some(&lt.ty))?;
                    (lt, rt)
                };
                if lt.ty != rt.ty || lt.ty.scalar().is_none() {
                    return Err(format!("comparison types differ: {} vs {}", lt.ty.name(), rt.ty.name()));
                }
                let top = match op {
                    UBinOp::Lt => TBinOp::Lt,
                    UBinOp::Le => TBinOp::Le,
                    UBinOp::Gt => TBinOp::Gt,
                    UBinOp::Ge => TBinOp::Ge,
                    _ => unreachable!(),
                };
                return Ok(TExpr { ty: Ty::Bool, kind: TExprKind::Binary(top, Box::new(lt), Box::new(rt)) });
            }
            _ => {}
        }

        // Arithmetic, bitwise, shifts: both operands must have the same numeric type.
        let (lt, rt) = if matches!(l, UExpr::Int(_)) {
            match expected {
                Some(t) if t.is_numeric() => {
                    let lt = self.check_expr(l, Some(t))?;
                    let rt = self.check_expr(r, Some(t))?;
                    (lt, rt)
                }
                _ => {
                    let rt = self.check_expr(r, None)?;
                    if rt.ty.scalar().is_none() {
                        return Err("operator requires integer operands".into());
                    }
                    let rty = rt.ty.clone();
                    let lt = self.check_expr(l, Some(&rty))?;
                    (lt, rt)
                }
            }
        } else {
            let lt = self.check_expr(l, None)?;
            if lt.ty.scalar().is_none() {
                return Err("operator requires integer operands".into());
            }
            let rt = self.check_expr(r, Some(&lt.ty))?;
            (lt, rt)
        };
        if lt.ty != rt.ty || lt.ty.scalar().is_none() {
            return Err(format!("operand types differ: {} vs {}", lt.ty.name(), rt.ty.name()));
        }
        let ty = lt.ty.clone();
        if matches!(op, UBinOp::Div | UBinOp::Rem) && ty == Ty::U256 {
            return Err("division/remainder is not defined for u256".into());
        }
        let top = match op {
            UBinOp::Add => TBinOp::Add,
            UBinOp::Sub => TBinOp::Sub,
            UBinOp::Mul => TBinOp::Mul,
            UBinOp::Div => TBinOp::Div,
            UBinOp::Rem => TBinOp::Rem,
            UBinOp::BitAnd => TBinOp::BitAnd,
            UBinOp::BitOr => TBinOp::BitOr,
            UBinOp::BitXor => TBinOp::BitXor,
            UBinOp::Shl => TBinOp::Shl,
            UBinOp::Shr => TBinOp::Shr,
            _ => unreachable!(),
        };
        Ok(TExpr { ty, kind: TExprKind::Binary(top, Box::new(lt), Box::new(rt)) })
    }
}

pub fn ty_of_scalar(s: Scalar) -> Ty {
    match s {
        Scalar::U8 => Ty::U8,
        Scalar::U32 => Ty::U32,
        Scalar::U64 => Ty::U64,
        Scalar::U256 => Ty::U256,
    }
}

pub fn scalar_of_ty(t: &Ty) -> Option<Scalar> {
    t.scalar()
}
