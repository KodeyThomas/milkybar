"""One copy of the module loader in place of one per closure, to measure only."""
import pathlib, re, sys
root = pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else ".") / "crates/milkybar-lang/src"
for f in [root / "preview.rs", *(root / "preview").rglob("*.rs")]:
    t = f.read_text(); n = re.sub(r"impl<R: FnMut\(&str\) -> (super::)?ModuleText> Loader<R>", "impl Loader<'_>", t)
    if f.name == "preview.rs" and f.parent == root:
        n = n.replace("struct Loader<R> {", "struct Loader<'a> {").replace("    resolve: R,\n", "    resolve: &'a mut dyn FnMut(&str) -> ModuleText,\n")
        n = n.replace("    source: impl FnMut(&str) -> ModuleText,\n) -> Loaded {", "    mut source: impl FnMut(&str) -> ModuleText,\n) -> Loaded {\n    check_dyn(root, max_integer_bits, &mut source)\n}\n\nfn check_dyn(\n    root: &str,\n    max_integer_bits: u64,\n    source: &mut dyn FnMut(&str) -> ModuleText,\n) -> Loaded {", 1)
    if n != t: f.write_text(n); print("patched", f)
