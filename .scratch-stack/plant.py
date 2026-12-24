"""Plants one fault in a split function."""
import sys
FAULTS = {
    "scanner": ("crates/milkybar-source/src/scan.rs", "let rhs = self.parse_binary(level + 1)?;", "let rhs = self.parse_binary(level)?;"),
    "expression": ("crates/milkybar-lang/src/preview/parse/expr.rs", "            lhs: self.boxed(left)?,\n            rhs: self.boxed(right)?,", "            lhs: self.boxed(right)?,\n            rhs: self.boxed(left)?,"),
    "order": ("crates/milkybar-lang/src/preview/parse/expr.rs", "            lhs: self.boxed(left)?,\n            rhs: self.boxed(right)?,", "            rhs: self.boxed(right)?,\n            lhs: self.boxed(left)?,"),
    "types": ("crates/milkybar-lang/src/preview/parse/types.rs", "let (rhs, rhs_height) = self.binary(level + 1)?;", "let (rhs, rhs_height) = self.binary(level)?;"),
}
path, old, new = FAULTS[sys.argv[1]]
text = open(path).read()
assert text.count(old) == 1, (path, text.count(old))
open(path, "w").write(text.replace(old, new))
