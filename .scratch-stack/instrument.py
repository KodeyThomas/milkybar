"""Logs every visit of the three recursive functions with the state then. In the split tree it also adds swaps to switch on."""
import os, sys
tree, kind = sys.argv[1], sys.argv[2]
LANG, PROTO = "crates/milkybar-lang/src/", "crates/milkybar-proto/src/plan/"
def edit(path, *pairs):
    path = os.path.join(tree, path); text = open(path).read()
    for old, new in pairs:
        assert text.count(old) == 1, (path, text.count(old), old)
        text = text.replace(old, new)
    open(path, "w").write(text)

with open(os.path.join(tree, LANG + "lib.rs"), "a") as f: f.write("""
/// Logs a visit.
pub fn traced(args: std::fmt::Arguments<'_>) {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    if *ON.get_or_init(|| std::env::var_os("TRACE").is_some()) { eprintln!("@{args}"); }
}
/// Whether the order called `name` is swapped.
pub fn swapped(name: &str) -> bool {
    static ON: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    ON.get_or_init(|| std::env::var("SWAP").unwrap_or_default()) == name
}
""")
CHECK = """        crate::traced(format_args!("check {:?} {:?} {} {:?}", std::mem::discriminant(e), e.span(), expected.as_ref().map_or_else(String::new, |t| self.type_str(t)),
            [self.errors.len(), self.warnings.len(), edges.len(), self.structs.len(), self.checked.len(), self.fixed_bytes.len(), self.operator_calls.len(), self.supplied.len(),
             self.supplied_functions.len(), self.supplying.len(), self.encodings.len(), self.instance_ids.len(), self.struct_instances.len(), self.function_ids.len(), self.instance_names.len(),
             self.instances.len(), self.settled.len(), self.fn_sigs.len(), self.fn_labels.len(), self.fn_spans.len(), self.call_edges.len(), self.fields.len(), self.consts.len(), self.nesting]));
"""
HEAD = """fn check_expr(
        &mut self,
        e: &ast::Expr,
        expected: Option<Type<N>>,
        scope: &Scope<N>,
        edges: &mut Vec<Arc<str>>,
    ) -> Option<ir::Expr<N>> {
"""
ENGINE = """        milkybar_lang::traced(format_args!("engine {:?} {:?} {:?}", std::mem::discriminant(e), e.span(),
            [scope.depth, self.nodes, self.names, self.evaluations, self.before.len(), self.calls.len(), self.unrepresented.len(), self.variables.len(), self.generators.len(),
             self.stand_ins.iter().map(|s| s.len()).sum::<usize>(), self.expansion.as_ref().map_or(0, |x| x.calls())]));
"""
EHEAD = "fn expr(&mut self, e: &Expr, scope: Scope<'_, 'a>) -> Result<Term<'a>, Diagnostic> {\n"
DIRECT = """        milkybar_lang::traced(format_args!("direct {:?} {:?} {}", std::mem::discriminant(e), e.span(), LOCALS.len()));
"""
if kind == "old":
    edit(LANG + "check.rs", (HEAD, HEAD + CHECK))
    edit(PROTO + "engine.rs", (EHEAD, EHEAD + ENGINE))
    h = "fn on_state(e: &ir::Expr, lowering: &Lowering, locals: &[&str]) -> Result<Expr, Diagnostic> {\n"
    edit(PROTO + "direct.rs", (h, h + DIRECT.replace("LOCALS", "locals")))
    sys.exit()

def early(name, crate, first, bind, value):
    """Reads `value`, which is bound to `bind`, before `first` if the swap is on."""
    return (f"        let early = if {crate}::swapped(\"{name}\") {{ Some({value}) }} else {{ None }};\n" + first,
            f"let {bind} = match early {{ Some(early) => early, None => {value} }};\n")
def swap(path, name, crate, first, between, bind, value):
    a, b = early(name, crate, first, bind, value)
    edit(path, (first + between + f"        let {bind} = {value};\n", a + between + "        " + b))

C, E, D = LANG + "check/expr.rs", PROTO + "engine/expr.rs", PROTO + "direct/expr.rs"
swap(C, "check-operands", "crate", "        let l = self.check_expr(lhs, Some(ty.clone()), flow.scope, flow.edges)?;\n", "", "r", "self.check_expr(rhs, Some(ty.clone()), flow.scope, flow.edges)?")
swap(C, "check-slice", "crate", "        let lo = self.check_expr(lo, None, flow.scope, flow.edges)?;\n", "", "hi", "self.check_expr(hi, None, flow.scope, flow.edges)?")
swap(C, "check-index", "crate", "        let base = self.check_expr(base, None, flow.scope, flow.edges)?;\n", "        let bty = ir::expr_type(&base);\n", "index", "self.check_expr(index, None, flow.scope, flow.edges)?")
swap(C, "check-shift", "crate", "        self.check_shifted(op, &lt, span)?;\n", "", "r", "self.check_expr(rhs, None, flow.scope, flow.edges)?")
cond = "        let c = self.check_expr(&args[0], Some(Type::Bool), flow.scope, flow.edges)?;\n"
pair = "self.check_pair(&args[1], &args[2], expected, FLOW)?"
edit(C, (cond + "        let (x, y) = " + pair.replace("FLOW", "flow") + ";\n",
         "        let early = if crate::swapped(\"check-select\") { Some(" + pair.replace("FLOW", "ExprFlow { scope: flow.scope, edges: &mut *flow.edges }") + ") } else { None };\n" + cond
         + "        let (x, y) = match early { Some(early) => early, None => " + pair.replace("FLOW", "flow") + " };\n"),
     ("        for (fname, fexpr) in fields {\n", "        let mut order: Vec<_> = fields.iter().collect();\n        if crate::swapped(\"check-struct\") { order.reverse(); }\n        for (fname, fexpr) in order {\n"),
     ("        Some(ir::Expr::StructLit {\n", "        if crate::swapped(\"check-struct\") { lowered.reverse(); }\n        Some(ir::Expr::StructLit {\n"),
     ("        for el in elements {\n", "        let mut order: Vec<_> = elements.iter().collect();\n        if crate::swapped(\"check-array\") { order.reverse(); }\n        for el in order {\n"),
     ("        Some(ir::Expr::ArrayLit {\n            elements: checked,\n            elem_ty: elem.clone(),\n", "        if crate::swapped(\"check-array\") { checked.reverse(); }\n        Some(ir::Expr::ArrayLit {\n            elements: checked,\n            elem_ty: elem.clone(),\n"),
     ("        for (a, p) in args.iter().zip(params) {\n", "        let mut order: Vec<_> = args.iter().zip(params).collect();\n        if crate::swapped(\"check-associated\") { order.reverse(); }\n        for (a, p) in order {\n"),
     ("            });\n        }\n        let ty = self.field_result(id, f, span)?;\n", "            });\n        }\n        if crate::swapped(\"check-associated\") { checked.reverse(); }\n        let ty = self.field_result(id, f, span)?;\n"),
     (HEAD, HEAD + CHECK))

L = "milkybar_lang"
edit(E, ("        let (l, r) = (self.expr(lhs, scope)?, self.expr(rhs, scope)?);\n",
         "        let early = if milkybar_lang::swapped(\"engine-operands\") { Some(self.expr(rhs, scope)?) } else { None };\n        let l = self.expr(lhs, scope)?;\n        let r = match early { Some(early) => early, None => self.expr(rhs, scope)? };\n"),
     ("        for operand in hashed {\n            args.push(self.expr(operand, scope)?.expr);\n        }\n",
         "        let mut order: Vec<_> = hashed.iter().collect();\n        if milkybar_lang::swapped(\"engine-hash\") { order.reverse(); }\n        let mut rest = Vec::new();\n        for operand in order {\n            rest.push(self.expr(operand, scope)?.expr);\n        }\n        if milkybar_lang::swapped(\"engine-hash\") { rest.reverse(); }\n        args.extend(rest);\n"),
     ("        for arg in args {\n", "        let mut order: Vec<_> = args.iter().collect();\n        if milkybar_lang::swapped(\"engine-primitive\") { order.reverse(); }\n        for arg in order {\n"),
     ("        Ok(Some(Term {\n            expr: call(name, operands, span),\n", "        if milkybar_lang::swapped(\"engine-primitive\") { operands.reverse(); }\n        Ok(Some(Term {\n            expr: call(name, operands, span),\n"),
     ("        self.report(self.construct(e), e.span());\n        let mut parts = Vec::new();\n", "        if !milkybar_lang::swapped(\"engine-report\") { self.report(self.construct(e), e.span()); }\n        let mut parts = Vec::new();\n"),
     ("        let hashing = match e {\n", "        if milkybar_lang::swapped(\"engine-report\") { self.report(self.construct(e), e.span()); }\n        let hashing = match e {\n"),
     (EHEAD, EHEAD + ENGINE))
swap(E, "engine-scaled", L, "        let l = self.value(left, scope)?.expr;\n", "", "r", "self.value(right, scope)?.expr")

def lazily(name, value): return f"        let early = if {L}::swapped(\"{name}\") {{ Some({value}) }} else {{ None }};\n"
def late(value): return f"match early {{ Some(early) => early, None => {value} }}"
arms = "(arms.iter())\n                .map(|arm| self.arm(def, arm))\n                .collect::<Result<_, _>>()?"
edit(D, ("        Ok(Expr::Binary {\n            op,\n            lhs: self.boxed(lhs)?,\n            rhs: self.boxed(rhs)?,\n",
         "        let (lhs, rhs) = if milkybar_lang::swapped(\"direct-place\") { (rhs, lhs) } else { (lhs, rhs) };\n" + lazily("direct-operands", "self.boxed(rhs)?") + "        Ok(Expr::Binary {\n            op,\n            lhs: self.boxed(lhs)?,\n            rhs: " + late("self.boxed(rhs)?") + ",\n"),
     ("        Ok(Expr::Index {\n            base: self.boxed(base)?,\n            index: self.boxed(index)?,\n", lazily("direct-index", "self.boxed(index)?") + "        Ok(Expr::Index {\n            base: self.boxed(base)?,\n            index: " + late("self.boxed(index)?") + ",\n"),
     ("        Ok(Expr::Slice {\n            target: self.boxed(target)?,\n            lo: self.boxed(lo)?,\n            hi: self.boxed(hi)?,\n", lazily("direct-slice", "self.boxed(hi)?") + "        Ok(Expr::Slice {\n            target: self.boxed(target)?,\n            lo: self.boxed(lo)?,\n            hi: " + late("self.boxed(hi)?") + ",\n"),
     ("        values.iter().map(|value| self.expr(value)).collect()\n", "        if milkybar_lang::swapped(\"direct-arguments\") {\n            let mut all = values.iter().rev().map(|value| self.expr(value)).collect::<Result<Vec<_>, _>>()?;\n            all.reverse();\n            return Ok(all);\n        }\n        values.iter().map(|value| self.expr(value)).collect()\n"),
     ("        Ok(Expr::Match {\n            subject: self.boxed(subject)?,\n            arms: " + arms + ",\n", lazily("direct-match", arms) + "        Ok(Expr::Match {\n            subject: self.boxed(subject)?,\n            arms: " + late(arms) + ",\n"),
     ("    fn expr(self, e: &ir::Expr) -> Result<Expr, Diagnostic> {\n", "    fn expr(self, e: &ir::Expr) -> Result<Expr, Diagnostic> {\n" + DIRECT.replace("LOCALS", "self.locals")))
