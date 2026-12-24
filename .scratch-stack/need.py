"""The smallest stack with which each of the two tests passes, in KiB."""
import glob, os, subprocess, sys
path = "crates/milkybar-lang/src/preview/parse/types/tests.rs"
text = open(path).read(); old = "    let mebibytes = if cfg!(debug_assertions) { 8 } else { 2 };\n    let thread = std::thread::Builder::new().stack_size(mebibytes << 20);\n"
assert text.count(old) == 1
open(path, "w").write(text.replace(old, '    let kib: usize = std::env::var("KIB").unwrap().parse().unwrap();\n    let thread = std::thread::Builder::new().stack_size(kib << 10);\n'))
for profile in ([], ["--release"]):
    out = subprocess.run(["cargo", "test", *profile, "--locked", "-p", "milkybar-lang", "--lib", "--no-run"], capture_output=True, text=True, check=True).stderr
    binary = os.path.abspath(out.split("(")[-1].split(")")[0])
    for test in ("preview::parse::types::tests::nesting_has_a_limit_in_every_part_of_a_type", "preview::parse::types::tests::kept::every_fixed_text_reads_as_kept_from_the_legacy_parser"):
        passes = lambda kib: subprocess.run([binary, "--exact", test], capture_output=True, env=dict(os.environ, KIB=str(kib)), cwd="crates/milkybar-lang").returncode == 0
        low, high = 64, 16384
        assert passes(high), test
        while high - low > 16:
            mid = (low + high) // 2
            if passes(mid): high = mid
            else: low = mid
        print("NEED", "release" if profile else "debug", test.split("::")[-1], high, "KiB", flush=True)
subprocess.run(["git", "checkout", path], check=True)
