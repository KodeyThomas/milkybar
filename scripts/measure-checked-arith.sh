#!/usr/bin/env bash
# Measurements for the WS16 design (crates/milkybar-lang/README.md, "Arithmetic (WS16 design)").
# Throwaway; not run in CI. History: written against the tree of WS16, when vm-isa-1 existed;
# its patch no longer applies and its isa 1 runs need the removed vm-isa-1 (vm-isa-2 rework M6).
# Applies the embedded patch to a detached worktree of HEAD:
#   - the interpreter records, per `+ - *` and narrowing `as` site, how often it ran and overflowed;
#   - MB_CHECKS=1 makes the lowering emit the success path of an overflow check at every site
#     except those listed in MB_WRAP_SITES (the trap jump falls through, so results are unchanged
#     and the gas is exactly that of a check that does not fire);
#   - MB_ELIDE=1 skips checks that a bit-length bound analysis proves cannot fire.
# It then runs every check-lower-libs.sh test block at both ISAs in three configurations
# (unchecked, checked, checked with elision) and prints the census, the gas per file and the
# --gas-report lines; then the gas of single operations, and of the honest protocol sessions
# before and after scalar arithmetic moves to the field precompiles at isa 2.
# Usage: scripts/measure-checked-arith.sh
set -euo pipefail
export LC_ALL=C

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
work=$(mktemp -d)
tree=$work/tree
# shellcheck disable=SC2329 # invoked by the trap
cleanup() {
    git -C "$root" worktree remove --force "$tree" 2>/dev/null || true
    rm -rf "$work"
}
trap cleanup EXIT
git -C "$root" worktree add --quiet --detach "$tree" HEAD
git -C "$tree" apply <<'PATCH'
diff --git a/crates/milkybar-cli/src/lower.rs b/crates/milkybar-cli/src/lower.rs
index 90159d71..b7f7d185 100644
--- a/crates/milkybar-cli/src/lower.rs
+++ b/crates/milkybar-cli/src/lower.rs
@@ -509,11 +509,15 @@ pub fn lower_main(args: &[String]) {
 
     let source = crate::read_source(&parsed.path);
     let program = compile_source(&parsed.path, &source);
+    milkybar_lang::census::load(&source);
 
     match parsed.action.as_str() {
         "compile" => lower_compile(&parsed, &source, &program, &profile),
         "run" => lower_run(&parsed, &source, &program, &profile),
-        "run-tests" => lower_run_tests(&parsed, &source, &program, &profile),
+        "run-tests" => {
+            lower_run_tests(&parsed, &source, &program, &profile);
+            milkybar_lang::census::dump(&source);
+        }
         "ct" => {
             let entry = parsed.entry.as_deref().expect("validated entry");
             let lowered = run_lower(&program, &source, entry, &parsed, &profile);
diff --git a/crates/milkybar-lang/src/census.rs b/crates/milkybar-lang/src/census.rs
new file mode 100644
index 00000000..f3baca85
--- /dev/null
+++ b/crates/milkybar-lang/src/census.rs
@@ -0,0 +1,261 @@
+//! Throwaway WS16 measurement: which `+ - *` and narrowing `as` sites overflow, and which
+//! the lowering should check. Keys are `trimmed line \x1f column \x1f length \x1f kind`.
+
+use std::collections::{BTreeMap, HashSet};
+use std::io::Write;
+use std::sync::Mutex;
+
+use crate::ast::BinOp;
+use crate::span::Span;
+use crate::u256::U256;
+
+type Sites = BTreeMap<(usize, usize, &'static str), (u64, u64)>;
+static SITES: Mutex<Sites> = Mutex::new(BTreeMap::new());
+static CHECKS: Mutex<Option<(String, HashSet<String>)>> = Mutex::new(None);
+
+pub fn kind(op: BinOp) -> Option<&'static str> {
+    match op {
+        BinOp::Add => Some("add"),
+        BinOp::Sub => Some("sub"),
+        BinOp::Mul => Some("mul"),
+        _ => None,
+    }
+}
+
+/// Whether `op` on `a`, `b` at `bits` overflows.
+pub fn overflows(op: BinOp, a: U256, b: U256, bits: u32) -> bool {
+    let r = op.wrapping(a, b).unwrap();
+    if bits < 256 {
+        return r > U256::mask(bits);
+    }
+    match op {
+        BinOp::Add => r < a,
+        BinOp::Sub => a < b,
+        _ => !a.is_zero() && r.div_rem(a).0 != b,
+    }
+}
+
+pub fn note(span: Span, kind: &'static str, overflow: bool) {
+    let mut sites = SITES.lock().unwrap();
+    let e = sites.entry((span.start, span.end, kind)).or_default();
+    e.0 += 1;
+    e.1 += overflow as u64;
+}
+
+fn key(source: &str, span: Span, kind: &str) -> String {
+    let line_start = source[..span.start].rfind('\n').map_or(0, |p| p + 1);
+    let line_end = source[span.start..]
+        .find('\n')
+        .map_or(source.len(), |p| span.start + p);
+    let line = &source[line_start..line_end];
+    let indent = line.len() - line.trim_start().len();
+    let col = span.start - line_start - indent;
+    format!(
+        "{}\x1f{col}\x1f{}\x1f{kind}",
+        line.trim(),
+        span.end - span.start
+    )
+}
+
+/// `MB_CHECKS=1` turns lowering checks on, except at the keys listed in `MB_WRAP_SITES`.
+pub fn load(source: &str) {
+    if std::env::var("MB_CHECKS").as_deref() != Ok("1") {
+        return;
+    }
+    let wrap = std::env::var("MB_WRAP_SITES")
+        .ok()
+        .and_then(|p| std::fs::read_to_string(p).ok())
+        .map(|s| s.lines().map(str::to_string).collect())
+        .unwrap_or_default();
+    *CHECKS.lock().unwrap() = Some((source.to_string(), wrap));
+}
+
+/// Log a lowering decision to `MB_COUNT`.
+pub fn log(span: Span, kind: &str, what: &str) {
+    let Ok(path) = std::env::var("MB_COUNT") else {
+        return;
+    };
+    let guard = CHECKS.lock().unwrap();
+    let Some((source, _)) = guard.as_ref() else {
+        return;
+    };
+    let mut f = std::fs::OpenOptions::new()
+        .create(true)
+        .append(true)
+        .open(path)
+        .unwrap();
+    writeln!(f, "{what}\t{}", key(source, span, kind)).unwrap();
+}
+
+/// Whether the lowering checks this site.
+pub fn checked(span: Span, kind: &str) -> bool {
+    if std::env::var("MB_KINDS").is_ok_and(|k| !k.split(',').any(|x| x == kind)) {
+        return false;
+    }
+    CHECKS
+        .lock()
+        .unwrap()
+        .as_ref()
+        .is_some_and(|(source, wrap)| !wrap.contains(&key(source, span, kind)))
+}
+
+/// Append `executed overflowed key` per site to `MB_CENSUS`.
+pub fn dump(source: &str) {
+    let Ok(path) = std::env::var("MB_CENSUS") else {
+        return;
+    };
+    let mut f = std::fs::OpenOptions::new()
+        .create(true)
+        .append(true)
+        .open(path)
+        .unwrap();
+    for ((start, end, kind), (n, o)) in SITES.lock().unwrap().iter() {
+        let k = key(source, Span::new(*start, *end), kind);
+        writeln!(f, "{n}\t{o}\t{k}").unwrap();
+    }
+}
+
+// ---- bit-bound elision (MB_ELIDE=1) -------------------------------------------------------
+
+use crate::ir::{Block, ConstValue, Expr, FuncDef, Place, Program, Stmt};
+use std::collections::HashMap;
+
+thread_local! {
+    static ENV: std::cell::RefCell<HashMap<String, u32>> = Default::default();
+}
+
+fn width(e: &Expr) -> u32 {
+    crate::ir::expr_type(e).int_bits().unwrap_or(256)
+}
+
+fn const_bits(p: &Program, name: &str) -> Option<u32> {
+    match &p.const_by_name(name)?.value {
+        ConstValue::Int(v, _) => Some(v.bit_len()),
+        _ => None,
+    }
+}
+
+/// An upper bound on the bit length of `e`'s value.
+pub fn bits(p: &Program, env: &HashMap<String, u32>, e: &Expr) -> u32 {
+    let w = width(e);
+    let k = |e: &Expr| match e {
+        Expr::Int { value, .. } => value.to_u64().map(|v| v as u32),
+        Expr::Const { name, .. } => match &p.const_by_name(name)?.value {
+            ConstValue::Int(v, _) => v.to_u64().map(|v| v as u32),
+            _ => None,
+        },
+        _ => None,
+    };
+    let b = |e| bits(p, env, e);
+    let r = match e {
+        Expr::Int { value, .. } => value.bit_len(),
+        Expr::Const { name, .. } => const_bits(p, name).unwrap_or(w),
+        Expr::Local { name, .. } => env.get(name).copied().unwrap_or(w),
+        Expr::Len { .. } => 64,
+        Expr::Cast { value, .. } => b(value),
+        Expr::Binary { op, lhs, rhs, .. } => match op {
+            BinOp::BitAnd => b(lhs).min(b(rhs)),
+            BinOp::BitOr | BinOp::BitXor => b(lhs).max(b(rhs)),
+            BinOp::Shr => k(rhs).map_or(w, |s| b(lhs).saturating_sub(s)),
+            BinOp::Shl => k(rhs).map_or(w, |s| b(lhs).saturating_add(s)),
+            BinOp::Add => b(lhs).max(b(rhs)) + 1,
+            BinOp::Mul => b(lhs) + b(rhs),
+            BinOp::Div => b(lhs),
+            BinOp::Rem => b(lhs).min(b(rhs)),
+            _ => w,
+        },
+        _ => w,
+    };
+    r.min(w)
+}
+
+fn join(env: &mut HashMap<String, u32>, name: &str, v: u32, changed: &mut bool) {
+    let e = env.entry(name.to_string()).or_insert(0);
+    if v > *e {
+        *e = v;
+        *changed = true;
+    }
+}
+
+fn walk(p: &Program, env: &mut HashMap<String, u32>, blk: &Block, changed: &mut bool) {
+    for s in &blk.stmts {
+        match s {
+            Stmt::Let { name, value, .. } => {
+                let v = bits(p, env, value);
+                join(env, name, v, changed);
+            }
+            Stmt::Assign {
+                place: Place::Local { name },
+                value,
+                ..
+            } => {
+                let v = bits(p, env, value);
+                join(env, name, v, changed);
+            }
+            Stmt::Block(b) => walk(p, env, b, changed),
+            Stmt::If { then, els, .. } => {
+                walk(p, env, then, changed);
+                let mut e = els.as_deref();
+                while let Some(s) = e {
+                    match s {
+                        Stmt::Block(b) => {
+                            walk(p, env, b, changed);
+                            e = None;
+                        }
+                        Stmt::If { then, els, .. } => {
+                            walk(p, env, then, changed);
+                            e = els.as_deref();
+                        }
+                        _ => e = None,
+                    }
+                }
+            }
+            Stmt::For { var, end, body, .. } => {
+                let v = bits(p, env, end);
+                join(env, var, v, changed);
+                walk(p, env, body, changed);
+            }
+            _ => {}
+        }
+    }
+}
+
+/// Measurement: compute local bounds for `f` (params are full width).
+pub fn set_function(p: &Program, f: &FuncDef) {
+    let mut env: HashMap<String, u32> = f
+        .params
+        .iter()
+        .map(|(n, t)| (n.clone(), t.int_bits().unwrap_or(256)))
+        .collect();
+    loop {
+        let mut changed = false;
+        walk(p, &mut env, &f.body, &mut changed);
+        if !changed {
+            break;
+        }
+    }
+    ENV.with(|e| *e.borrow_mut() = env);
+}
+
+pub fn clear_function() {
+    ENV.with(|e| e.borrow_mut().clear());
+}
+
+/// Whether the bounds prove the op cannot overflow (`MB_ELIDE=1` only).
+pub fn elided(p: &Program, op: BinOp, lhs: &Expr, rhs: &Expr, w: u32) -> bool {
+    std::env::var("MB_ELIDE").as_deref() == Ok("1")
+        && ENV.with(|env| {
+            let env = env.borrow();
+            let (a, b) = (bits(p, &env, lhs), bits(p, &env, rhs));
+            match op {
+                BinOp::Add => a.max(b) < w,
+                BinOp::Mul => a + b <= w,
+                _ => false,
+            }
+        })
+}
+
+pub fn cast_elided(p: &Program, value: &Expr, to: u32) -> bool {
+    std::env::var("MB_ELIDE").as_deref() == Ok("1")
+        && ENV.with(|env| bits(p, &env.borrow(), value) <= to)
+}
diff --git a/crates/milkybar-lang/src/interpret.rs b/crates/milkybar-lang/src/interpret.rs
index c560e264..da9c44d4 100644
--- a/crates/milkybar-lang/src/interpret.rs
+++ b/crates/milkybar-lang/src/interpret.rs
@@ -616,6 +616,11 @@ impl<'p> Machine<'p> {
                 if matches!(op, BinOp::Div | BinOp::Rem) && r == Value::Int(U256::ZERO) {
                     return Err(Control::Trap(TrapKind::DivisionByZero, e.span()));
                 }
+                if let (Some(k), Value::Int(a), Value::Int(b)) = (crate::census::kind(*op), &l, &r)
+                {
+                    let bits = ty.int_bits().unwrap_or(256);
+                    crate::census::note(e.span(), k, crate::census::overflows(*op, *a, *b, bits));
+                }
                 self.eval_binary(*op, l, r, ty)
             }
             ir::Expr::Call {
@@ -673,6 +678,9 @@ impl<'p> Machine<'p> {
                     return Err(Control::Trap(TrapKind::IndexOutOfBounds, e.span()));
                 };
                 let bits = ty.int_bits().unwrap_or(256);
+                if ir::expr_type(value).int_bits().unwrap_or(256) > bits {
+                    crate::census::note(e.span(), "cast", x > U256::mask(bits));
+                }
                 Ok(Value::Int(x.truncate(bits)))
             }
             ir::Expr::StructLit { fields, span, .. } => {
diff --git a/crates/milkybar-lang/src/lib.rs b/crates/milkybar-lang/src/lib.rs
index a6081d97..84736f7e 100644
--- a/crates/milkybar-lang/src/lib.rs
+++ b/crates/milkybar-lang/src/lib.rs
@@ -3,6 +3,7 @@
 
 pub mod ast;
 pub mod audit;
+pub mod census;
 pub mod check;
 pub mod codes;
 pub mod interpret;
diff --git a/crates/milkybar-lower/src/emit.rs b/crates/milkybar-lower/src/emit.rs
index c2f86a83..21cf79cf 100644
--- a/crates/milkybar-lower/src/emit.rs
+++ b/crates/milkybar-lower/src/emit.rs
@@ -599,6 +599,7 @@ fn lower_function(
     emitter.ret = sig.ret;
     emitter.isa = ctx.isa;
     emitter.prims = ctx.prims;
+    milkybar_lang::census::set_function(ctx.program, func);
     emitter.function_prologue(&sig.params, func.span)?;
     emitter.record(func.span);
     let flow = emitter.lower_block(&func.body)?;
@@ -641,6 +642,7 @@ fn lower_entry_function(
     emitter.ret = RetConv::entry_ret(&plan.result);
     emitter.isa = ctx.isa;
     emitter.prims = ctx.prims;
+    milkybar_lang::census::set_function(ctx.program, func);
     emitter.entry_prologue(&plan.params, func.span)?;
     emitter.record(func.span);
     let flow = emitter.lower_block(&func.body)?;
@@ -1378,6 +1380,34 @@ impl<'a> FuncEmitter<'a> {
                         kind: LowerErrorKind::Internal("non-integer cast target in the IR"),
                     });
                 }
+                let (from, to) = (
+                    ir::expr_type(value).int_bits().unwrap_or(256),
+                    ty.int_bits().unwrap_or(256),
+                );
+                if from > to {
+                    let (c, e) = (
+                        milkybar_lang::census::checked(*span, "cast"),
+                        milkybar_lang::census::cast_elided(self.program(), value, to),
+                    );
+                    milkybar_lang::census::log(
+                        *span,
+                        "cast",
+                        if !c {
+                            "wrap"
+                        } else if e {
+                            "elided"
+                        } else {
+                            "checked"
+                        },
+                    );
+                }
+                if from > to
+                    && milkybar_lang::census::checked(*span, "cast")
+                    && !milkybar_lang::census::cast_elided(self.program(), value, to)
+                {
+                    self.check_high(to);
+                    return Ok(());
+                }
                 self.mask(ty);
                 Ok(())
             }
@@ -1624,6 +1654,30 @@ impl<'a> FuncEmitter<'a> {
                 {
                     self.trap_if_zero(span);
                 }
+                if let (Some(k), Type::U(bits)) = (milkybar_lang::census::kind(op), ty) {
+                    let (c, e) = (
+                        milkybar_lang::census::checked(span, k),
+                        milkybar_lang::census::elided(self.program(), op, lhs, rhs, bits.width()),
+                    );
+                    milkybar_lang::census::log(
+                        span,
+                        k,
+                        if !c {
+                            "wrap"
+                        } else if e {
+                            "elided"
+                        } else {
+                            "checked"
+                        },
+                    );
+                }
+                if let (Some(k), Type::U(bits)) = (milkybar_lang::census::kind(op), ty)
+                    && milkybar_lang::census::checked(span, k)
+                    && !milkybar_lang::census::elided(self.program(), op, lhs, rhs, bits.width())
+                {
+                    self.checked_op(op, bits.width());
+                    return Ok(());
+                }
                 match op {
                     BinOp::Add | BinOp::WrapAdd => self.op(opcode::ADD),
                     BinOp::Sub | BinOp::WrapSub => {
@@ -2471,6 +2525,72 @@ impl<'a> FuncEmitter<'a> {
         self.label(&ok);
     }
 
+    /// Measurement only: the overflow check's success path, with the trap jump falling through.
+    fn check_jump(&mut self) {
+        let ok = self.fresh();
+        self.jumpi(&ok);
+        self.label(&ok);
+    }
+
+    /// Check that the top word fits `width` bits, keeping it.
+    fn check_high(&mut self, width: u32) {
+        self.op(opcode::DUP1);
+        self.push_u64(width.into());
+        self.op(opcode::SHR);
+        self.check_jump();
+    }
+
+    /// `[a, b]` to `[a op b]` with the overflow check of WS16.
+    fn checked_op(&mut self, op: BinOp, width: u32) {
+        match (op, width) {
+            (BinOp::Add, 256) => {
+                for o in [DUP2, opcode::ADD, opcode::SWAP1, DUP2, opcode::LT] {
+                    self.op(o);
+                }
+                self.check_jump();
+            }
+            (BinOp::Sub, 256) => {
+                for o in [DUP2, DUP2, opcode::GT] {
+                    self.op(o);
+                }
+                self.check_jump();
+                self.op(opcode::SWAP1);
+                self.op(opcode::SUB);
+            }
+            (BinOp::Mul, 256) => {
+                // overflow iff a * b mod (2^256 - 1) differs from the low word mod (2^256 - 1)
+                for o in [DUP2, DUP2, opcode::MUL] {
+                    self.op(o);
+                }
+                self.push_u256(VmU256::MAX);
+                self.push_u64(0);
+                self.op(DUP3);
+                self.op(opcode::ADDMOD);
+                self.push_u256(VmU256::MAX);
+                self.op(opcode::DUP1 + 3);
+                self.op(opcode::DUP1 + 5);
+                self.op(opcode::MULMOD);
+                self.op(opcode::EQ);
+                self.op(opcode::ISZERO);
+                self.check_jump();
+                self.op(SWAP2);
+                self.op(opcode::POP);
+                self.op(opcode::POP);
+            }
+            _ => {
+                if op == BinOp::Sub {
+                    self.op(opcode::SWAP1);
+                }
+                self.op(match op {
+                    BinOp::Add => opcode::ADD,
+                    BinOp::Sub => opcode::SUB,
+                    _ => opcode::MUL,
+                });
+                self.check_high(width);
+            }
+        }
+    }
+
     /// Check `index < len` for a read. The stack holds `[base, index]` and
     /// keeps both on the success path; out of bounds jumps to a sticky
     /// `TRAP` recorded against `span`.
PATCH
(cd "$tree" && CARGO_TARGET_DIR="$root/target/measure-ws16" cargo build --release --quiet -p milkybar-cli)
bin=$root/target/measure-ws16/release/milkybar

# check-lower-libs.sh, also printing each test's compiled gas.
# shellcheck disable=SC2016 # the sed program inserts shell text
sed 's/echo "ok $label: $(grep .^differential:. <<<"$out")"/&; grep "^ok: " <<<"$out" | sed "s|^|$label :: |"/' \
    "$tree/scripts/check-lower-libs.sh" >"$tree/scripts/measure-lower-libs.sh"
libs() { bash "$tree/scripts/measure-lower-libs.sh" --gas-report --isa "$1" "$bin" >"$work/$2$1.txt"; }

for isa in 1 2; do MB_CENSUS=$work/census.tsv libs "$isa" base; done
python3 - "$work" <<'PY'
import collections, sys
work = sys.argv[1]
agg = collections.defaultdict(lambda: [0, 0])
for line in open(f"{work}/census.tsv"):
    n, o, k = line.rstrip("\n").split("\t", 2)
    agg[k][0] += int(n)
    agg[k][1] += int(o)
sites, wrapping = collections.Counter(), collections.Counter()
for k, (n, o) in agg.items():
    kind = k.split("\x1f")[3]
    sites[kind] += 1
    wrapping[kind] += o > 0
print("executed sites by kind:", dict(sites))
print("sites that overflowed at least once:", dict(wrapping))
with open(f"{work}/wrap.txt", "w") as w:
    w.writelines(k + "\n" for k, (n, o) in agg.items() if o)
PY
for isa in 1 2; do
    MB_CHECKS=1 MB_WRAP_SITES=$work/wrap.txt libs "$isa" chk
    MB_CHECKS=1 MB_ELIDE=1 MB_WRAP_SITES=$work/wrap.txt MB_COUNT=$work/count.tsv libs "$isa" elide
done
python3 - "$work" <<'PY'
import collections, re, sys
work = sys.argv[1]
decision = {}
for line in open(f"{work}/count.tsv"):
    what, k = line.rstrip("\n").split("\t", 1)
    rank = ["wrap", "elided", "checked"]
    if rank.index(what) >= rank.index(decision.get(k, "wrap")):
        decision[k] = what
print("lowered sites:", dict(collections.Counter(decision.values())))
def load(path):
    out = {}
    for line in open(path):
        m = re.match(r"(.*?) :: ok: (.*) \(class .*compiled gas (\d+)\)", line)
        if m:
            out[(m.group(1).split(" (")[0], m.group(2))] = int(m.group(3))
    return out
rows = collections.defaultdict(lambda: [0] * 6)
for isa in (1, 2):
    for j, name in enumerate(("base", "chk", "elide")):
        for (group, _), gas in load(f"{work}/{name}{isa}.txt").items():
            rows[group][3 * (isa - 1) + j] += gas
rows["total"] = [sum(r[i] for r in list(rows.values())) for i in range(6)]
pct = lambda a, b: f"{100 * (b - a) / a:+.1f}%"
print("| file or bundle | isa 1 gas | checked | elided | isa 2 gas | checked | elided |")
print("|---|---|---|---|---|---|---|")
for group, r in rows.items():
    print(f"| {group} | {r[0]} | {pct(r[0], r[1])} | {pct(r[0], r[2])} | {r[3]} | {pct(r[3], r[4])} | {pct(r[3], r[5])} |")
PY
for run in base chk elide; do
    for isa in 1 2; do echo "$run isa $isa: $(grep '^gas ' "$work/$run$isa.txt" | tr '\n' ' ')"; done
done

# Gas of one operation, with and without its check: today's library helpers against the
# field precompiles. Entry overhead is the `nop` row.
strip_tests() { awk '/^test "/ { skip = 1 } !skip { print } skip && /^}$/ { skip = 0 }' "$1"; }
{
    strip_tests "$tree/lib/lang/prims.mb"
    # ed25519.mb imports prims.mb (WS17 M7(b)): pasted after it, without the import or `prims::`.
    strip_tests "$tree/lib/lang/ed25519.mb" | sed -E -e '/^import /d' -e 's/(^|[^A-Za-z0-9_])prims::/\1/g'
    cat <<'MB'
fn nop(a: u256, b: u256) -> u256 { return a ^ b; }
fn fe_add_(a: u256, b: u256) -> u256 { return fe_add(a, b); }
fn fe_mul_(a: u256, b: u256) -> u256 { return fe_mul(a, b); }
fn fe_inv_(a: u256, b: u256) -> u256 { return fe_inv(a); }
fn addmod_l(a: u256, b: u256) -> u256 { return addmod(a, b, L); }
fn submod_l(a: u256, b: u256) -> u256 { return submod(a, b, L); }
fn mulmod_l(a: u256, b: u256) -> u256 { return mulmod(a, b, L); }
fn inv_l(a: u256, b: u256) -> u256 { return powmod(a, L - 2u256, L); }
fn mont_p(a: u256, b: u256) -> u256 { return mont_mul(a, b, P, P_N0); }
fn x_fadd(a: u256, b: u256) -> u256 { return prim_fadd(L, a, b).v; }
fn x_fsub(a: u256, b: u256) -> u256 { return prim_fsub(L, a, b).v; }
fn x_fmul(a: u256, b: u256) -> u256 { return prim_fmul(L, a, b).v; }
fn x_finv(a: u256, b: u256) -> u256 { return prim_finv(L, a).v; }
fn add_inline(a: u256, b: u256) -> u256 {
    let gap = L - b;
    let d = a - gap;
    return d + (L & (0u256 - (((~a & gap) | (~(a ^ gap) & d)) >> 255u64)));
}
fn add_u256(a: u256, b: u256) -> u256 { return a + b; }
fn sub_u256(a: u256, b: u256) -> u256 { return a - b; }
fn mul_u256(a: u256, b: u256) -> u256 { return a * b; }
MB
} >"$work/micro.mb"
echo "| entry | isa 1 | isa 1 checked | isa 2 | isa 2 checked |"
echo "|---|---:|---:|---:|---:|"
for f in nop fe_add_ fe_mul_ fe_inv_ addmod_l submod_l mulmod_l inv_l mont_p x_fadd x_fsub x_fmul x_finv add_inline add_u256 sub_u256 mul_u256; do
    row="| $f"
    for isa in 1 2; do
        for checks in 0 1; do
            gas=$(MB_CHECKS=$checks "$bin" lower run "$work/micro.mb" --entry "$f" --profile researcher \
                --gas 100000000000 --isa "$isa" --arg 0x1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcd \
                --arg 0x0fedcba9876543210fedcba9876543210fedcba9876543210fedcba98765432 | awk '/^gas_used:/ { print $2 }')
            row="$row | $gas"
        done
    done
    echo "$row |"
done

# Honest protocol sessions at isa 2, before and after scalar addmod/submod/mulmod call the
# field precompiles (the scalar half of M9, also symvm M6).
"$tree/scripts/measure-vm-coverage.sh" 8 2 >"$work/cov-before.tsv"
for lib in ed25519 secp256k1; do
    for op in addmod:fadd submod:fsub mulmod:fmul; do
        sed -i.bak "s/^fn ${op%:*}(a: u256, b: u256, m: u256) -> u256 {\$/&\\
    if target_isa() == 2u16 { return prim_${op#*:}(m, a, b).v; }/" "$tree/lib/lang/$lib.mb"
    done
done
"$tree/scripts/measure-vm-coverage.sh" 8 2 >"$work/cov-after.tsv"
python3 - "$work" <<'PY'
import csv, sys
work = sys.argv[1]
def load(name):
    rows = csv.DictReader(open(f"{work}/{name}"), delimiter="\t")
    return {r["file"]: (int(r["gas"]), r["runtime"], r["vm"], r["replays"]) for r in rows if r.get("gas")}
a, b = load("cov-before.tsv"), load("cov-after.tsv")
ga, gb = sum(v[0] for v in a.values()), sum(v[0] for v in b.values())
same = sum(a[k][1:] == b[k][1:] for k in a)
print(f"honest-session gas over {len(a)} protocols: {ga} -> {gb} ({100 * (gb - ga) / ga:+.2f}%); runtime/vm/replay status unchanged in {same}")
PY
