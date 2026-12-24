"""Plants one fault in a split function."""
import sys
FAULTS = {
    "check": ("crates/milkybar-lang/src/check/expr.rs", "let is_right_first = self.is_unsuffixed(lhs, scope);", "let is_right_first = self.is_unsuffixed(rhs, scope);"),
    "engine": ("crates/milkybar-proto/src/plan/engine/expr.rs", "BinOp::Sub => (BinaryOp::Sub, Ty::Scalar),", "BinOp::Sub => (BinaryOp::Add, Ty::Scalar),"),
    "direct": ("crates/milkybar-proto/src/plan/direct/expr.rs", "            lhs: self.boxed(lhs)?,\n            rhs: self.boxed(rhs)?,", "            lhs: self.boxed(rhs)?,\n            rhs: self.boxed(lhs)?,"),
}
path, old, new = FAULTS[sys.argv[1]]
text = open(path).read()
assert text.count(old) == 1, (path, text.count(old))
open(path, "w").write(text.replace(old, new))
