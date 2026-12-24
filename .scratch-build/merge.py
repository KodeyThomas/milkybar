"""One test binary per crate, to measure only: writes tests/all.rs and turns autotests off."""
import pathlib, re, sys
root = pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else ".")
for crate in sorted((root / "crates").iterdir()):
    files = sorted((crate / "tests").glob("*.rs"))
    if len(files) < 2: continue
    toml = crate / "Cargo.toml"; text = toml.read_text()
    assert "[[test]]" not in text, crate
    text = text.replace("[package]\n", "[package]\nautotests = false\n", 1)
    toml.write_text(text.rstrip() + '\n\n[[test]]\nname = "all"\npath = "tests/all.rs"\n')
    for f in files:
        t = f.read_text()
        if "crate::" in t: f.write_text(re.sub(r"(?<![\w$])crate::", f"crate::{f.stem}_::", t))
    for f in (crate / "tests").rglob("*.rs"):
        if f in files or f.name == "all.rs": continue
        t = f.read_text()
        if "crate::" in t: f.write_text(re.sub(r"(?<![\w$])crate::", "super::", t))
    (crate / "tests" / "all.rs").write_text("".join(f'#[path = "{f.name}"]\nmod {f.stem}_;\n' for f in files))
