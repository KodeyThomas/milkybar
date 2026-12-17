//! S3 — transpile the typed toy-language AST to Rust source, compile it with
//! rustc as a standalone cdylib crate, and load it with dlopen.
//!
//! Generated user functions live inside modules marked `#[forbid(unsafe_code)]`.
//! The only unsafe code is in the tiny generated C-ABI shim, which copies
//! fixed-size arrays across the boundary and wraps calls in `catch_unwind` to
//! map toy traps to status codes. Each generated crate contains an unchecked
//! `core_code` module and a fuel-checked `core_checked` module (loop back-edges
//! and function entries charge 1 fuel each).

use std::ffi::{c_char, c_int, c_void, CString};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use crate::lang::ast::*;
use crate::lang::u256::U256;
use crate::lang::Trap;
use crate::native;

#[cfg(target_os = "macos")]
const DYLIB_EXT: &str = "dylib";
#[cfg(not(target_os = "macos"))]
const DYLIB_EXT: &str = "so";

const EXPORTABLE: &[&str] = &[
    "w1_perm",
    "w1_sha3_64",
    "w2_modmul_chain",
    "w2_scalarmult",
    "w3_chain",
    "sha3_256",
    "sha3_256_32",
    "diff_entry",
];

const U256_SRC: &str = include_str!("lang/u256.rs");

fn rust_ty(t: &Ty) -> String {
    match t {
        Ty::U8 => "u8".into(),
        Ty::U32 => "u32".into(),
        Ty::U64 => "u64".into(),
        Ty::U256 => "U256".into(),
        Ty::Bool => "bool".into(),
        Ty::Arr(s, n) => format!("[{}; {n}]", rust_scalar(*s)),
    }
}

fn rust_scalar(s: Scalar) -> &'static str {
    match s {
        Scalar::U8 => "u8",
        Scalar::U32 => "u32",
        Scalar::U64 => "u64",
        Scalar::U256 => "U256",
    }
}

fn zero_expr(t: &Ty) -> String {
    match t {
        Ty::U8 | Ty::U32 | Ty::U64 => "0".into(),
        Ty::U256 => "U256::ZERO".into(),
        Ty::Bool => "false".into(),
        Ty::Arr(s, n) => match s {
            Scalar::U256 => format!("[U256::ZERO; {n}]"),
            _ => format!("[0{}; {n}]", rust_scalar(*s)),
        },
    }
}

fn literal_expr(v: U256, ty: &Ty) -> String {
    match ty {
        Ty::U8 => format!("({}u8)", v.low_u64()),
        Ty::U32 => format!("({}u32)", v.low_u64()),
        Ty::U64 => format!("({}u64)", v.low_u64()),
        Ty::U256 => format!(
            "U256::from_limbs([{}u64, {}u64, {}u64, {}u64])",
            v.0[0], v.0[1], v.0[2], v.0[3]
        ),
        Ty::Bool | Ty::Arr(_, _) => unreachable!(),
    }
}

fn cast_expr(inner: String, from: &Ty, to: &Ty) -> String {
    match (from, to) {
        (Ty::U256, Ty::U256) => inner,
        (Ty::U256, Ty::U8) => format!("((({inner}).low_u64()) as u8)"),
        (Ty::U256, Ty::U32) => format!("((({inner}).low_u64()) as u32)"),
        (Ty::U256, Ty::U64) => format!("(({inner}).low_u64())"),
        (_, Ty::U256) => format!("U256::from_u64((({inner}) as u64))"),
        (_, Ty::U8) => format!("(({inner}) as u8)"),
        (_, Ty::U32) => format!("(({inner}) as u32)"),
        (_, Ty::U64) => format!("(({inner}) as u64)"),
        _ => panic!("bad cast"),
    }
}

fn idx_code(e: &TExpr, code: String) -> String {
    if e.ty == Ty::U256 {
        format!("idx_u256({code})")
    } else {
        format!("idx_u64(({code}) as u64)")
    }
}

pub fn full_generated_source(prog: &TProgram) -> String {
    let mut g = Gen { prog, out: String::new(), tmp: 0 };
    g.emit_lib();
    g.out
}

struct Gen<'a> {
    prog: &'a TProgram,
    out: String,
    tmp: usize,
}

impl<'a> Gen<'a> {
    fn line(&mut self, s: &str) {
        self.out.push_str(s);
        self.out.push('\n');
    }

    fn expr(&mut self, e: &TExpr, f: &TFunc, checked: bool) -> String {
        match &e.kind {
            TExprKind::Int(v) => literal_expr(*v, &e.ty),
            TExprKind::Bool(b) => if *b { "true".into() } else { "false".into() },
            TExprKind::Var(slot) => format!("s{slot}"),
            TExprKind::Unary(op, inner) => {
                let c = self.expr(inner, f, checked);
                match op {
                    TUnOp::NotLog => format!("(!({c}))"),
                    TUnOp::BitNot => {
                        if inner.ty == Ty::U256 {
                            format!("(({c}).bitnot())")
                        } else {
                            format!("(!({c}))")
                        }
                    }
                }
            }
            TExprKind::Binary(op, l, r) => {
                let lc = self.expr(l, f, checked);
                let rc = self.expr(r, f, checked);
                let oty = if matches!(op, TBinOp::Lt | TBinOp::Le | TBinOp::Gt | TBinOp::Ge) {
                    &l.ty
                } else {
                    &e.ty
                };
                let is_u256 = *oty == Ty::U256;
                match op {
                    TBinOp::And => format!("(({lc}) && ({rc}))"),
                    TBinOp::Or => format!("(({lc}) || ({rc}))"),
                    TBinOp::Add => format!("(({lc}).wrapping_add({rc}))"),
                    TBinOp::Sub => format!("(({lc}).wrapping_sub({rc}))"),
                    TBinOp::Mul => format!("(({lc}).wrapping_mul({rc}))"),
                    TBinOp::Div => format!("tdiv({lc}, {rc})"),
                    TBinOp::Rem => format!("trem({lc}, {rc})"),
                    TBinOp::BitAnd => {
                        if is_u256 {
                            format!("(({lc}).bitand({rc}))")
                        } else {
                            format!("(({lc}) & ({rc}))")
                        }
                    }
                    TBinOp::BitOr => {
                        if is_u256 {
                            format!("(({lc}).bitor({rc}))")
                        } else {
                            format!("(({lc}) | ({rc}))")
                        }
                    }
                    TBinOp::BitXor => {
                        if is_u256 {
                            format!("(({lc}).bitxor({rc}))")
                        } else {
                            format!("(({lc}) ^ ({rc}))")
                        }
                    }
                    TBinOp::Shl => {
                        if is_u256 {
                            format!("(({lc}).wrapping_shl({rc}))")
                        } else {
                            format!("(({lc}).wrapping_shl(({rc}) as u32))")
                        }
                    }
                    TBinOp::Shr => {
                        if is_u256 {
                            format!("(({lc}).wrapping_shr({rc}))")
                        } else {
                            format!("(({lc}).wrapping_shr(({rc}) as u32))")
                        }
                    }
                    TBinOp::Eq => format!("(({lc}) == ({rc}))"),
                    TBinOp::Ne => format!("(({lc}) != ({rc}))"),
                    TBinOp::Lt => format!("(({lc}) < ({rc}))"),
                    TBinOp::Le => format!("(({lc}) <= ({rc}))"),
                    TBinOp::Gt => format!("(({lc}) > ({rc}))"),
                    TBinOp::Ge => format!("(({lc}) >= ({rc}))"),
                }
            }
            TExprKind::Cast(inner) => {
                let c = self.expr(inner, f, checked);
                cast_expr(c, &inner.ty, &e.ty)
            }
            TExprKind::Call(fid, args) => {
                let name = &self.prog.funcs[*fid].name;
                let mut parts: Vec<String> = args.iter().map(|a| self.expr(a, f, checked)).collect();
                if checked {
                    parts.push("__fuel".into());
                }
                format!("toy_{name}({})", parts.join(", "))
            }
            TExprKind::Rotl(l, r) | TExprKind::Rotr(l, r) => {
                let left = matches!(e.kind, TExprKind::Rotl(_, _));
                let lc = self.expr(l, f, checked);
                let rc = self.expr(r, f, checked);
                if e.ty == Ty::U256 {
                    let m = if left { "rotl" } else { "rotr" };
                    format!("(({lc}).{m}({rc}))")
                } else {
                    let bits = e.ty.scalar().unwrap().bits();
                    let m = if left { "rotate_left" } else { "rotate_right" };
                    format!("(({lc}).{m}((({rc}) & {}) as u32))", bits - 1)
                }
            }
            TExprKind::Index { slot, idx } => {
                let ic = self.expr(idx, f, checked);
                let ix = idx_code(idx, ic);
                format!("tget(&s{slot}, {ix})")
            }
            TExprKind::ArrayRepeat(el, n) => {
                let ec = self.expr(el, f, checked);
                format!("[{ec}; {n}]")
            }
            TExprKind::ArrayList(els) => {
                let parts: Vec<String> = els.iter().map(|el| self.expr(el, f, checked)).collect();
                format!("[{}]", parts.join(", "))
            }
        }
    }

    fn block(&mut self, b: &TBlock, f: &TFunc, indent: usize, checked: bool) -> String {
        let mut s = String::new();
        for st in &b.stmts {
            s.push_str(&self.stmt(st, f, indent, checked));
        }
        s
    }

    fn stmt(&mut self, st: &TStmt, f: &TFunc, indent: usize, checked: bool) -> String {
        let pad = "    ".repeat(indent);
        match st {
            TStmt::Let { slot, init } => {
                let c = self.expr(init, f, checked);
                format!("{pad}s{slot} = {c};\n")
            }
            TStmt::Assign { slot, value } => {
                let c = self.expr(value, f, checked);
                format!("{pad}s{slot} = {c};\n")
            }
            TStmt::AssignIndex { slot, idx, value } => {
                let ic = self.expr(idx, f, checked);
                let ix = idx_code(idx, ic);
                let vc = self.expr(value, f, checked);
                format!("{pad}{{ let __ti = {ix}; let __tv = {vc}; tset(&mut s{slot}, __ti, __tv); }}\n")
            }
            TStmt::Return(e) => {
                let c = self.expr(e, f, checked);
                format!("{pad}return {c};\n")
            }
            TStmt::ExprStmt(e) => {
                let c = self.expr(e, f, checked);
                format!("{pad}let _ = {c};\n")
            }
            TStmt::If { cond, then, els } => {
                let c = self.expr(cond, f, checked);
                let mut s = format!("{pad}if {c} {{\n");
                s.push_str(&self.block(then, f, indent + 1, checked));
                if let Some(eb) = els {
                    s.push_str(&format!("{pad}}} else {{\n"));
                    s.push_str(&self.block(eb, f, indent + 1, checked));
                    s.push_str(&format!("{pad}}}\n"));
                } else {
                    s.push_str(&format!("{pad}}}\n"));
                }
                s
            }
            TStmt::While { cond, body } => {
                let c = self.expr(cond, f, checked);
                let tick = if checked { format!("{}    tick(__fuel, 1);\n", pad) } else { String::new() };
                let mut s = format!("{pad}while {c} {{\n{tick}");
                s.push_str(&self.block(body, f, indent + 1, checked));
                s.push_str(&format!("{pad}}}\n"));
                s
            }
            TStmt::For { slot, start, end, body } => {
                let sc = self.expr(start, f, checked);
                let ec = self.expr(end, f, checked);
                let t = self.tmp;
                self.tmp += 1;
                let tick = if checked { format!("{}    tick(__fuel, 1);\n", pad) } else { String::new() };
                let mut s = format!(
                    "{pad}{{\n{pad}    let __end{t} = {ec};\n{pad}    s{slot} = {sc};\n{pad}    while s{slot} < __end{t} {{\n{tick}"
                );
                s.push_str(&self.block(body, f, indent + 2, checked));
                s.push_str(&format!("{pad}        s{slot} = s{slot}.wrapping_add(1);\n{pad}    }}\n{pad}}}\n"));
                s
            }
        }
    }

    fn emit_func(&mut self, fid: usize, checked: bool) {
        let f = &self.prog.funcs[fid];
        let mut sig: Vec<String> = f
            .params
            .iter()
            .enumerate()
            .map(|(i, slot)| format!("p{i}: {}", rust_ty(&f.slots[*slot])))
            .collect();
        if checked {
            sig.push("__fuel: &mut u64".into());
        }
        self.line("#[inline(never)]");
        self.line(&format!("pub fn toy_{}({}) -> {} {{", f.name, sig.join(", "), rust_ty(&f.ret)));
        if checked {
            self.line("    tick(__fuel, 1);");
        }
        for (i, slot) in f.params.iter().enumerate() {
            self.line(&format!("    let mut s{slot}: {} = p{i};", rust_ty(&f.slots[*slot])));
        }
        for (slot, ty) in f.slots.iter().enumerate() {
            if !f.params.contains(&slot) {
                self.line(&format!("    let mut s{slot}: {} = {};", rust_ty(ty), zero_expr(ty)));
            }
        }
        let body = self.block(&f.body, f, 1, checked);
        self.out.push_str(&body);
        self.line("}");
    }

    fn emit_ffi_wrappers(&mut self, fid: usize) {
        let f = &self.prog.funcs[fid];
        if !EXPORTABLE.contains(&f.name.as_str()) {
            return;
        }
        for checked in [false, true] {
            let mut rust_params: Vec<String> = Vec::new();
            let mut args: Vec<String> = Vec::new();
            let mut pre: Vec<String> = Vec::new();
            let mut pidx = 0usize;
            let mut supported = true;
            for slot in &f.params {
                let ty = &f.slots[*slot];
                match ty {
                    Ty::U8 | Ty::U32 | Ty::U64 => {
                        rust_params.push(format!("a{pidx}: u64"));
                        let cast = match ty {
                            Ty::U8 => "u8",
                            Ty::U32 => "u32",
                            _ => "u64",
                        };
                        args.push(format!("(a{pidx} as {cast})"));
                    }
                    Ty::Arr(s, n) => {
                        if *s == Scalar::U256 {
                            supported = false;
                            break;
                        }
                        let elem = rust_scalar(*s);
                        rust_params.push(format!("p{pidx}: *const {elem}"));
                        let tmp = format!("v{pidx}");
                        pre.push(format!("    let mut {tmp}: [{elem}; {n}] = [0; {n}];"));
                        pre.push(format!(
                            "    unsafe {{ std::ptr::copy_nonoverlapping(p{pidx}, {tmp}.as_mut_ptr(), {n}); }}"
                        ));
                        args.push(tmp);
                    }
                    Ty::Bool | Ty::U256 => {
                        supported = false;
                        break;
                    }
                }
                pidx += 1;
            }
            if !supported {
                continue;
            }
            if checked {
                rust_params.push("fuel: u64".into());
                pre.push("    let mut __f: u64 = fuel;".into());
                args.push("&mut __f".into());
            }
            let ret_is_array = matches!(f.ret, Ty::Arr(_, _));
            let ret_ptr_ty = match &f.ret {
                Ty::U8 | Ty::U32 | Ty::U64 => "*mut u64".to_string(),
                Ty::Arr(s, _) => {
                    if *s == Scalar::U256 {
                        continue;
                    }
                    format!("*mut {}", rust_scalar(*s))
                }
                Ty::Bool | Ty::U256 => continue,
            };
            rust_params.push(format!("__out: {ret_ptr_ty}"));
            let (sym, core_mod) = if checked {
                (format!("{}_fuel", f.name), "core_checked")
            } else {
                (f.name.clone(), "core_code")
            };
            let mut body = String::new();
            body.push_str(&format!(
                "    #[no_mangle]\n    pub extern \"C\" fn {sym}({}) -> i32 {{\n",
                rust_params.join(", ")
            ));
            for l in &pre {
                body.push_str("    ");
                body.push_str(l.trim_start());
                body.push('\n');
            }
            body.push_str("        let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {\n");
            body.push_str(&format!(
                "            let r = crate::{core_mod}::toy_{}({});\n",
                f.name,
                args.join(", ")
            ));
            if ret_is_array {
                let (s, n) = match &f.ret {
                    Ty::Arr(s, n) => (*s, *n),
                    _ => unreachable!(),
                };
                let elem = rust_scalar(s);
                body.push_str(&format!("            let r: [{elem}; {n}] = r;\n"));
                body.push_str(&format!(
                    "            unsafe {{ std::ptr::copy_nonoverlapping(r.as_ptr(), __out, {n}); }}\n"
                ));
            } else {
                body.push_str("            unsafe { *__out = r as u64; }\n");
            }
            body.push_str("            0i32\n        }));\n");
            body.push_str("        match res { Ok(c) => c, Err(e) => trap_status(&*e) }\n    }\n");
            self.out.push_str(&body);
        }
    }

    fn emit_lib(&mut self) {
        self.line("#![allow(warnings)]");
        self.line("#[path = \"u256.rs\"]");
        self.line("pub mod u256;");
        self.line("pub use u256::U256;");
        self.line("#[inline]");
        self.line("pub fn idx_u64(x: u64) -> usize {");
        self.line("    match usize::try_from(x) { Ok(v) => v, Err(_) => panic!(\"TOY_TRAP_OOB\") }");
        self.line("}");
        self.line("#[inline]");
        self.line("pub fn idx_u256(x: U256) -> usize {");
        self.line("    if x.0[1] != 0 || x.0[2] != 0 || x.0[3] != 0 { panic!(\"TOY_TRAP_OOB\"); }");
        self.line("    idx_u64(x.0[0])");
        self.line("}");
        self.line("#[inline]");
        self.line("pub fn tget<T: Copy, const N: usize>(a: &[T; N], i: usize) -> T {");
        self.line("    if i >= N { panic!(\"TOY_TRAP_OOB\"); }");
        self.line("    a[i]");
        self.line("}");
        self.line("#[inline]");
        self.line("pub fn tset<T: Copy, const N: usize>(a: &mut [T; N], i: usize, v: T) {");
        self.line("    if i >= N { panic!(\"TOY_TRAP_OOB\"); }");
        self.line("    a[i] = v;");
        self.line("}");
        self.line("#[inline]");
        self.line(
            "pub fn tdiv<T: Copy + PartialEq + Default + std::ops::Div<Output = T>>(a: T, b: T) -> T {",
        );
        self.line("    if b == T::default() { panic!(\"TOY_TRAP_DIV0\"); }");
        self.line("    a / b");
        self.line("}");
        self.line("#[inline]");
        self.line(
            "pub fn trem<T: Copy + PartialEq + Default + std::ops::Rem<Output = T>>(a: T, b: T) -> T {",
        );
        self.line("    if b == T::default() { panic!(\"TOY_TRAP_DIV0\"); }");
        self.line("    a % b");
        self.line("}");
        self.line("pub fn trap_status(e: &(dyn std::any::Any + Send)) -> i32 {");
        self.line("    let msg = if let Some(s) = e.downcast_ref::<&str>() { *s } else if let Some(s) = e.downcast_ref::<String>() { s.as_str() } else { \"\" };");
        self.line("    if msg.contains(\"TOY_TRAP_FUEL\") { 2 } else { 1 }");
        self.line("}");

        self.line("#[forbid(unsafe_code)]");
        self.line("pub mod core_code {");
        self.line("    use crate::u256::U256;");
        self.line("    use crate::{idx_u64, idx_u256, tget, tset, tdiv, trem};");
        for fid in 0..self.prog.funcs.len() {
            if fid < self.prog.funcs.len() {
                self.emit_func(fid, false);
            }
        }
        self.line("}");

        self.line("#[forbid(unsafe_code)]");
        self.line("pub mod core_checked {");
        self.line("    use crate::u256::U256;");
        self.line("    use crate::{idx_u64, idx_u256, tget, tset, tdiv, trem};");
        self.line("    #[inline]");
        self.line("    fn tick(fuel: &mut u64, n: u64) {");
        self.line("        if *fuel < n { panic!(\"TOY_TRAP_FUEL\"); }");
        self.line("        *fuel -= n;");
        self.line("    }");
        for fid in 0..self.prog.funcs.len() {
            self.emit_func(fid, true);
        }
        self.line("}");

        self.line("pub mod ffi {");
        self.line("    use crate::trap_status;");
        for fid in 0..self.prog.funcs.len() {
            self.emit_ffi_wrappers(fid);
        }
        self.line("}");
    }
}

// The functions in `emit_func` write to `self.out` at crate root indentation;
// they are called while inside the module braces above, which is fine because
// we never close/reopen between the header lines and the function text.

// ---------------------------------------------------------------------------
// dlopen FFI
// ---------------------------------------------------------------------------

extern "C" {
    fn dlopen(filename: *const c_char, flag: c_int) -> *mut c_void;
    fn dlsym(handle: *mut c_void, symbol: *const c_char) -> *mut c_void;
    fn dlclose(handle: *mut c_void) -> c_int;
    fn dlerror() -> *const c_char;
}

const RTLD_NOW: c_int = 2;

pub struct S3Lib {
    handle: *mut c_void,
    pub path: PathBuf,
}

impl Drop for S3Lib {
    fn drop(&mut self) {
        if !self.handle.is_null() {
            unsafe {
                dlclose(self.handle);
            }
        }
    }
}

impl S3Lib {
    pub fn load(path: &Path) -> Result<S3Lib, String> {
        let cpath = CString::new(path.to_string_lossy().as_bytes()).map_err(|e| e.to_string())?;
        let handle = unsafe { dlopen(cpath.as_ptr(), RTLD_NOW) };
        if handle.is_null() {
            let err = unsafe {
                let p = dlerror();
                if p.is_null() {
                    "dlopen failed".to_string()
                } else {
                    std::ffi::CStr::from_ptr(p).to_string_lossy().into_owned()
                }
            };
            return Err(err);
        }
        Ok(S3Lib { handle, path: path.to_path_buf() })
    }

    fn sym(&self, name: &str) -> Result<*mut c_void, Trap> {
        let cname = CString::new(name).map_err(|_| Trap::InvalidBytecode("bad symbol".into()))?;
        let p = unsafe { dlsym(self.handle, cname.as_ptr()) };
        if p.is_null() {
            Err(Trap::InvalidBytecode(format!("missing symbol {name}")))
        } else {
            Ok(p)
        }
    }

    pub fn call_w1_perm(&self, a: [u64; 25], n: u64) -> Result<[u64; 25], Trap> {
        let sym = self.sym("w1_perm")?;
        let f: extern "C" fn(*const u64, u64, *mut u64) -> i32 = unsafe { std::mem::transmute(sym) };
        let mut out = [0u64; 25];
        let rc = f(a.as_ptr(), n, out.as_mut_ptr());
        if rc == 0 { Ok(out) } else { Err(map_status(rc)) }
    }

    pub fn call_w1_perm_fuel(&self, a: [u64; 25], n: u64, fuel: u64) -> Result<[u64; 25], Trap> {
        let sym = self.sym("w1_perm_fuel")?;
        let f: extern "C" fn(*const u64, u64, u64, *mut u64) -> i32 = unsafe { std::mem::transmute(sym) };
        let mut out = [0u64; 25];
        let rc = f(a.as_ptr(), n, fuel, out.as_mut_ptr());
        if rc == 0 { Ok(out) } else { Err(map_status(rc)) }
    }

    pub fn call_w1_sha3_64(&self, m: [u8; 136], n: u64) -> Result<[u8; 32], Trap> {
        let sym = self.sym("w1_sha3_64")?;
        let f: extern "C" fn(*const u8, u64, *mut u8) -> i32 = unsafe { std::mem::transmute(sym) };
        let mut out = [0u8; 32];
        let rc = f(m.as_ptr(), n, out.as_mut_ptr());
        if rc == 0 { Ok(out) } else { Err(map_status(rc)) }
    }

    pub fn call_w1_sha3_64_fuel(&self, m: [u8; 136], n: u64, fuel: u64) -> Result<[u8; 32], Trap> {
        let sym = self.sym("w1_sha3_64_fuel")?;
        let f: extern "C" fn(*const u8, u64, u64, *mut u8) -> i32 = unsafe { std::mem::transmute(sym) };
        let mut out = [0u8; 32];
        let rc = f(m.as_ptr(), n, fuel, out.as_mut_ptr());
        if rc == 0 { Ok(out) } else { Err(map_status(rc)) }
    }

    pub fn call_w2_modmul_chain(&self, a: [u32; 8], b: [u32; 8], n: u64) -> Result<[u32; 8], Trap> {
        let sym = self.sym("w2_modmul_chain")?;
        let f: extern "C" fn(*const u32, *const u32, u64, *mut u32) -> i32 = unsafe { std::mem::transmute(sym) };
        let mut out = [0u32; 8];
        let rc = f(a.as_ptr(), b.as_ptr(), n, out.as_mut_ptr());
        if rc == 0 { Ok(out) } else { Err(map_status(rc)) }
    }

    pub fn call_w2_modmul_chain_fuel(&self, a: [u32; 8], b: [u32; 8], n: u64, fuel: u64) -> Result<[u32; 8], Trap> {
        let sym = self.sym("w2_modmul_chain_fuel")?;
        let f: extern "C" fn(*const u32, *const u32, u64, u64, *mut u32) -> i32 = unsafe { std::mem::transmute(sym) };
        let mut out = [0u32; 8];
        let rc = f(a.as_ptr(), b.as_ptr(), n, fuel, out.as_mut_ptr());
        if rc == 0 { Ok(out) } else { Err(map_status(rc)) }
    }

    pub fn call_w2_scalarmult(&self, k: [u32; 8], gx: [u32; 8], gy: [u32; 8]) -> Result<[u32; 16], Trap> {
        let sym = self.sym("w2_scalarmult")?;
        let f: extern "C" fn(*const u32, *const u32, *const u32, *mut u32) -> i32 = unsafe { std::mem::transmute(sym) };
        let mut out = [0u32; 16];
        let rc = f(k.as_ptr(), gx.as_ptr(), gy.as_ptr(), out.as_mut_ptr());
        if rc == 0 { Ok(out) } else { Err(map_status(rc)) }
    }

    pub fn call_w2_scalarmult_fuel(&self, k: [u32; 8], gx: [u32; 8], gy: [u32; 8], fuel: u64) -> Result<[u32; 16], Trap> {
        let sym = self.sym("w2_scalarmult_fuel")?;
        let f: extern "C" fn(*const u32, *const u32, *const u32, u64, *mut u32) -> i32 = unsafe { std::mem::transmute(sym) };
        let mut out = [0u32; 16];
        let rc = f(k.as_ptr(), gx.as_ptr(), gy.as_ptr(), fuel, out.as_mut_ptr());
        if rc == 0 { Ok(out) } else { Err(map_status(rc)) }
    }

    pub fn call_w3_chain(&self, seed: [u8; 32], n: u64) -> Result<[u8; 32], Trap> {
        let sym = self.sym("w3_chain")?;
        let f: extern "C" fn(*const u8, u64, *mut u8) -> i32 = unsafe { std::mem::transmute(sym) };
        let mut out = [0u8; 32];
        let rc = f(seed.as_ptr(), n, out.as_mut_ptr());
        if rc == 0 { Ok(out) } else { Err(map_status(rc)) }
    }

    pub fn call_w3_chain_fuel(&self, seed: [u8; 32], n: u64, fuel: u64) -> Result<[u8; 32], Trap> {
        let sym = self.sym("w3_chain_fuel")?;
        let f: extern "C" fn(*const u8, u64, u64, *mut u8) -> i32 = unsafe { std::mem::transmute(sym) };
        let mut out = [0u8; 32];
        let rc = f(seed.as_ptr(), n, fuel, out.as_mut_ptr());
        if rc == 0 { Ok(out) } else { Err(map_status(rc)) }
    }

    pub fn call_sha3_256(&self, m: [u8; 136], len: u64) -> Result<[u8; 32], Trap> {
        let sym = self.sym("sha3_256")?;
        let f: extern "C" fn(*const u8, u64, *mut u8) -> i32 = unsafe { std::mem::transmute(sym) };
        let mut out = [0u8; 32];
        let rc = f(m.as_ptr(), len, out.as_mut_ptr());
        if rc == 0 { Ok(out) } else { Err(map_status(rc)) }
    }

    pub fn call_sha3_256_fuel(&self, m: [u8; 136], len: u64, fuel: u64) -> Result<[u8; 32], Trap> {
        let sym = self.sym("sha3_256_fuel")?;
        let f: extern "C" fn(*const u8, u64, u64, *mut u8) -> i32 = unsafe { std::mem::transmute(sym) };
        let mut out = [0u8; 32];
        let rc = f(m.as_ptr(), len, fuel, out.as_mut_ptr());
        if rc == 0 { Ok(out) } else { Err(map_status(rc)) }
    }

    pub fn call_sha3_256_32(&self, m: [u8; 32]) -> Result<[u8; 32], Trap> {
        let sym = self.sym("sha3_256_32")?;
        let f: extern "C" fn(*const u8, *mut u8) -> i32 = unsafe { std::mem::transmute(sym) };
        let mut out = [0u8; 32];
        let rc = f(m.as_ptr(), out.as_mut_ptr());
        if rc == 0 { Ok(out) } else { Err(map_status(rc)) }
    }

    pub fn call_sha3_256_32_fuel(&self, m: [u8; 32], fuel: u64) -> Result<[u8; 32], Trap> {
        let sym = self.sym("sha3_256_32_fuel")?;
        let f: extern "C" fn(*const u8, u64, *mut u8) -> i32 = unsafe { std::mem::transmute(sym) };
        let mut out = [0u8; 32];
        let rc = f(m.as_ptr(), fuel, out.as_mut_ptr());
        if rc == 0 { Ok(out) } else { Err(map_status(rc)) }
    }

    pub fn call_diff_entry(&self, seed: u64) -> Result<[u64; 8], Trap> {
        let sym = self.sym("diff_entry")?;
        let f: extern "C" fn(u64, *mut u64) -> i32 = unsafe { std::mem::transmute(sym) };
        let mut out = [0u64; 8];
        let rc = f(seed, out.as_mut_ptr());
        if rc == 0 { Ok(out) } else { Err(map_status(rc)) }
    }
}

fn map_status(rc: i32) -> Trap {
    match rc {
        2 => Trap::OutOfFuel,
        _ => Trap::TrapOpcode,
    }
}

// ---------------------------------------------------------------------------
// Compilation + content-addressed cache
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
pub struct CompileInfo {
    pub key: String,
    pub source_bytes: usize,
    pub source_lines: usize,
    pub compile_time: Duration,
    pub cache_hit: bool,
    pub dylib_path: PathBuf,
    pub dylib_size: u64,
    pub rustc_opt_level: u8,
}

pub fn s3_cache_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("target").join("s3cache")
}

pub fn source_hash(src: &str) -> String {
    let mut data = Vec::new();
    data.extend_from_slice(b"milk-s3-v1\0");
    data.extend_from_slice(src.as_bytes());
    data.extend_from_slice(U256_SRC.as_bytes());
    let h = native::w1::sha3_256_stream(&data);
    h.iter().map(|b| format!("{b:02x}")).collect()
}

fn excerpt_lines(src: &str, lines: Vec<usize>) -> String {
    let all: Vec<&str> = src.lines().collect();
    let mut picked: Vec<usize> = lines.into_iter().take(8).collect();
    if picked.is_empty() {
        picked = (1..=all.len().min(40)).collect();
    }
    picked
        .iter()
        .map(|n| format!("{:4}: {}", n, all.get(n.saturating_sub(1)).unwrap_or(&"")))
        .collect::<Vec<_>>()
        .join("\n")
}

fn parse_line_hint(line: &str) -> Option<usize> {
    let idx = line.find("lib.rs:")?;
    let rest = &line[idx + 7..];
    let end = rest.find(|c: char| !c.is_ascii_digit()).unwrap_or(rest.len());
    rest[..end].parse().ok()
}

fn write_and_compile(
    full_src: &str,
    dir: &Path,
    out_path: &Path,
    crate_name: &str,
    opt_level: u8,
) -> Result<Duration, String> {
    std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    let lib_rs = dir.join("lib.rs");
    let u256_rs = dir.join("u256.rs");
    std::fs::write(&lib_rs, full_src).map_err(|e| e.to_string())?;
    std::fs::write(&u256_rs, U256_SRC).map_err(|e| e.to_string())?;
    let t0 = Instant::now();
    let out = Command::new("rustc")
        .arg("--edition")
        .arg("2021")
        .arg("--crate-type")
        .arg("cdylib")
        .arg("--crate-name")
        .arg(crate_name)
        .arg("-C")
        .arg(format!("opt-level={opt_level}"))
        .arg("-C")
        .arg("debuginfo=0")
        .arg(&lib_rs)
        .arg("-o")
        .arg(out_path)
        .output()
        .map_err(|e| format!("failed to run rustc: {e}"))?;
    let compile_time = t0.elapsed();
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        return Err(format!(
            "rustc failed ({:?}):\n{}\n--- source excerpt ---\n{}",
            out.status,
            stderr,
            excerpt_lines(full_src, stderr.lines().filter_map(parse_line_hint).collect())
        ));
    }
    Ok(compile_time)
}

pub fn compile_cached(prog: &TProgram, opt_level: u8) -> Result<(S3Lib, CompileInfo), String> {
    let cache = s3_cache_dir();
    std::fs::create_dir_all(&cache).map_err(|e| e.to_string())?;
    let full_src = full_generated_source(prog);
    let key = source_hash(&full_src);
    let k16 = &key[..16];
    let crate_name = format!("gen_{k16}");
    let path = cache.join(format!("lib{crate_name}.{DYLIB_EXT}"));
    if path.exists() {
        let size = std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
        let lib = S3Lib::load(&path)?;
        return Ok((
            lib,
            CompileInfo {
                key,
                source_bytes: full_src.len(),
                source_lines: full_src.lines().count(),
                compile_time: Duration::from_nanos(0),
                cache_hit: true,
                dylib_path: path,
                dylib_size: size,
                rustc_opt_level: opt_level,
            },
        ));
    }
    let dir = cache.join(format!("src_{k16}"));
    let compile_time = write_and_compile(&full_src, &dir, &path, &crate_name, opt_level)?;
    let size = std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
    let lib = S3Lib::load(&path)?;
    Ok((
        lib,
        CompileInfo {
            key,
            source_bytes: full_src.len(),
            source_lines: full_src.lines().count(),
            compile_time,
            cache_hit: false,
            dylib_path: path,
            dylib_size: size,
            rustc_opt_level: opt_level,
        },
    ))
}

/// Cold compile into a fresh directory (for compile-time measurements).
pub fn compile_cold(prog: &TProgram, opt_level: u8) -> Result<(S3Lib, CompileInfo), String> {
    let base = s3_cache_dir().join("cold");
    std::fs::create_dir_all(&base).map_err(|e| e.to_string())?;
    let full_src = full_generated_source(prog);
    let key = source_hash(&full_src);
    let k16 = &key[..16];
    let dir = base.join(format!("{}_{}", k16, opt_level));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let crate_name = format!("gen_{k16}");
    let dylib_path = dir.join(format!("lib{crate_name}.{DYLIB_EXT}"));
    let compile_time = write_and_compile(&full_src, &dir, &dylib_path, &crate_name, opt_level)?;
    let size = std::fs::metadata(&dylib_path).map(|m| m.len()).unwrap_or(0);
    let lib = S3Lib::load(&dylib_path)?;
    Ok((
        lib,
        CompileInfo {
            key,
            source_bytes: full_src.len(),
            source_lines: full_src.lines().count(),
            compile_time,
            cache_hit: false,
            dylib_path,
            dylib_size: size,
            rustc_opt_level: opt_level,
        },
    ))
}
