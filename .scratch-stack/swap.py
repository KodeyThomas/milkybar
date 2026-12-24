"""Swaps the order in which each form reads its parts, one fault for each form."""
E, T = "crates/milkybar-lang/src/preview/parse/expr.rs", "crates/milkybar-lang/src/preview/parse/types.rs"
SWAPS = [
    (E, "            lhs: self.boxed(left)?,\n            rhs: self.boxed(right)?,", "            rhs: self.boxed(right)?,\n            lhs: self.boxed(left)?,"),
    (E, "            base: self.boxed(base)?,\n            index: self.boxed(index)?,", "            index: self.boxed(index)?,\n            base: self.boxed(base)?,"),
    (E, "            lo: self.boxed(lo)?,\n            hi: self.boxed(hi)?,", "            hi: self.boxed(hi)?,\n            lo: self.boxed(lo)?,"),
    (E, "        let element = self.boxed(element)?;\n        let count = self.expression(count)?;", "        let count = self.expression(count)?;\n        let element = self.boxed(element)?;"),
    (E, "        let value = self.boxed(value)?;\n        let (ty, _) = self.type_at(word + 1)?;", "        let (ty, _) = self.type_at(word + 1)?;\n        let value = self.boxed(value)?;"),
    (E, "            args: vec![self.expression(left)?, self.expression(right)?],", "            args: { let r = self.expression(right)?; vec![self.expression(left)?, r] },"),
]
for path, old, new in SWAPS:
    text = open(path).read()
    assert text.count(old) == 1, (old, text.count(old))
    open(path, "w").write(text.replace(old, new))
