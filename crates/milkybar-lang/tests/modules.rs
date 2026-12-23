#[path = "common/frontends.rs"]
mod frontends;
#[path = "common/marks.rs"]
mod marks;

use frontends::compile;
use marks::{assert_places, unmarked};
use milkybar_lang::module::{canonical, check_entry, relative};
use milkybar_lang::preview::{self, Loaded};
use milkybar_lang::{codes, compile_bundle, module, pretty_program, stdlib};

fn load(files: &[(&str, &str)]) -> Loaded {
    frontends::check(files[0].0, |p| {
        files
            .iter()
            .find(|(n, _)| *n == p)
            .map(|(_, t)| t.to_string())
    })
}

/// The errors of `files`, which mark their places and are in the order in which they load.
fn errors(files: &[(&str, &str)]) -> String {
    let texts: Vec<_> = files.iter().map(|(_, text)| unmarked(text)).collect();
    let paths = files.iter().map(|(path, _)| *path);
    let plain: Vec<_> = paths.zip(texts.iter().map(String::as_str)).collect();
    let loaded = load(&plain);
    let Err(ds) = &loaded.checked else {
        panic!("expected an error for {files:?}");
    };
    let marked: Vec<_> = files.iter().map(|(_, text)| *text).collect();
    assert_places(&marked.join("\n"), ds);
    ds.iter().map(|d| loaded.sources.render(d)).collect()
}

fn expect(code: &str, files: &[(&str, &str)], message: &str) {
    let err = errors(files);
    assert!(err.contains(&format!("error[{code}]")), "{code}: {err}");
    assert!(err.contains(message), "{code}: {err}");
}

#[test]
fn pub_changes_nothing_in_a_root() {
    let items = [
        "struct P { x: u8 }",
        "const K: u8 = 1;",
        "table T: [u8; 1] = [2];",
        "fn f(p: P) -> u8 { return p.x + K + T[0]; }",
    ];
    let print = |prefix: &str| {
        let src: Vec<_> = items.iter().map(|i| format!("{prefix}{i}")).collect();
        pretty_program(&compile(&src.join("\n")).expect("checks"))
    };
    assert_eq!(print("pub "), print("    "));
}

const A: &str = "pub struct P { x: u8 }\npub const K: u8 = 3;\n\
                 pub fn make(x: u8) -> P { return P { x: x }; }\nfn hidden() -> u8 { return 1; }";

#[test]
fn a_diamond_shares_one_module() {
    let files = [
        (
            "main.mb",
            "import \"lib/b.mb\" as b;\nimport \"lib/c.mb\" as c;\n\
             fn f() -> u8 { return c::take(b::make()); }\n\
             test \"t\" { assert(f() == 7u8); }",
        ),
        (
            "lib/b.mb",
            "import \"a.mb\" as a;\npub fn make() -> a::P { return a::make(a::K + 1); }",
        ),
        (
            "lib/c.mb",
            "import \"../lib/a.mb\" as a;\npub fn take(p: a::P) -> u8 { return p.x + a::K; }\n\
             test \"not run\" { assert(false); }",
        ),
        ("lib/a.mb", A),
    ];
    let loaded = load(&files);
    let program = loaded.checked.expect("checks").program;
    let names = |it: Vec<&str>| it.join(" ");
    assert_eq!(
        names(program.structs.iter().map(|s| s.name.as_str()).collect()),
        "lib/a.mb::P"
    );
    assert_eq!(
        names(program.funcs.iter().map(|f| f.name.as_str()).collect()),
        "lib/a.mb::make lib/a.mb::hidden lib/b.mb::make lib/c.mb::take f"
    );
    assert_eq!(program.tests.len(), 1, "only the root's tests");
    let run = milkybar_lang::run_tests(&program, &Default::default());
    assert!(
        run.iter()
            .all(|t| matches!(t.outcome, milkybar_lang::interpret::Outcome::Ok { .. })),
        "{run:?}"
    );
    let warnings: Vec<_> = program
        .warnings
        .iter()
        .map(|w| w.message.as_str())
        .collect();
    assert_eq!(warnings, ["function `hidden` is never used"]);
    assert_eq!(
        loaded.sources.paths().collect::<Vec<_>>(),
        ["main.mb", "lib/b.mb", "lib/a.mb", "lib/c.mb"]
    );
}

#[test]
fn locals_shadow_items_and_aliases() {
    let files = [
        "import \"a.mb\" as a;\nconst K: u8 = 9;\n\
         fn f(a: u8) -> u8 { let K = a; return K + a::K; }\n\
         test \"t\" { assert(f(1u8) == 4u8); }",
        A,
    ];
    let program = load(&[("m.mb", files[0]), ("a.mb", files[1])])
        .checked
        .expect("checks")
        .program;
    let run = milkybar_lang::run_tests(&program, &Default::default());
    assert!(
        matches!(run[0].outcome, milkybar_lang::interpret::Outcome::Ok { .. }),
        "{run:?}"
    );
}

#[test]
fn spans_are_global_and_render_per_file() {
    let root = "import \"a.mb\" as a;\nfn f() -> u8 { return a::g(); }";
    let a = "pub fn g() -> u8 { return «nope»; }";
    let err = errors(&[("m.mb", root), ("a.mb", a)]);
    assert!(err.contains("--> a.mb:1:27"), "{err}");
    let loaded = load(&[("m.mb", "fn f() -> u8 { return nope; }")]);
    let span = loaded.checked.unwrap_err()[0].span;
    assert_eq!(span.start, 22, "the root starts at offset 0");
}

#[test]
fn diagnostics_name_an_item_by_the_path_of_another_module() {
    let root = "import \"lib/math.mb\" as m;\nfn f() -> u8 { return m::g(); }";
    let math = "pub fn g() -> u8 { return «y»; }";
    let err = errors(&[("m.mb", root), ("lib/math.mb", math)]);
    assert!(err.contains("unknown variable or constant `y`"), "{err}");
    assert!(!err.contains("lib/math.mb::"), "{err}");
    let root = "import \"a.mb\" as a;\nfn f() -> u8 { let p = a::make(1u8); return «p.y»; }";
    let err = errors(&[("m.mb", root), ("a.mb", A)]);
    assert!(err.contains("no field `y` on struct `a.mb::P`"), "{err}");
}

fn bundle(line: &[&str], root: &str, files: &[(&str, &str)]) -> milkybar_lang::Loaded {
    compile_bundle(line, root, |p| {
        files
            .iter()
            .find(|(n, _)| *n == p)
            .map(|(_, t)| t.to_string())
    })
}

#[test]
fn a_legacy_line_means_its_concatenation() {
    let files = [
        (
            "root.mb",
            "fn f() -> u8 { return g() + K; }\ntest \"root\" { assert(f() == 9u8); }",
        ),
        (
            "a.mb",
            "const K: u8 = 4;\ntest \"dropped\" { assert(false); }",
        ),
        ("b.mb", "fn g() -> u8 { return h() + K; }"),
        ("c.mb", "fn h() -> u8 { return 1u8; }"),
    ];
    let program = bundle(&["a.mb", "b.mb", "c.mb"], "root.mb", &files)
        .program
        .expect("checks");
    let names: Vec<&str> = program.funcs.iter().map(|f| f.name.as_str()).collect();
    assert_eq!(names, ["b.mb::g", "c.mb::h", "f"]);
    let run = milkybar_lang::run_tests(&program, &Default::default());
    assert_eq!(run.len(), 1, "only the root's tests");
    assert!(
        matches!(run[0].outcome, milkybar_lang::interpret::Outcome::Ok { .. }),
        "{run:?}"
    );
}

#[test]
fn a_file_that_imports_sees_only_its_imports() {
    let files = [
        ("root.mb", "fn f() -> u8 { return g(); }"),
        ("a.mb", "pub fn h() -> u8 { return 1u8; }"),
        (
            "b.mb",
            "import \"a.mb\" as a;\npub fn g() -> u8 { return h(); }",
        ),
    ];
    let loaded = bundle(&["a.mb", "b.mb"], "root.mb", &files);
    let err: String = loaded
        .program
        .unwrap_err()
        .iter()
        .map(|d| loaded.sources.render(d))
        .collect();
    assert!(err.contains("unknown function `h`"), "{err}");
    assert!(err.contains("--> b.mb:2:"), "{err}");
}

#[test]
fn an_imported_module_sees_only_its_own_imports() {
    let root = "import \"a.mb\" as a;\nimport \"b.mb\" as b;\n\
                fn f() -> u8 { return a::h() + b::g(); }";
    let a = "pub fn h() -> u8 { return 1u8; }";
    for (call, message) in [
        ("h()", "unresolved function `h`"),
        ("a::h()", "unresolved function `a::h`"),
        ("f()", "unresolved function `f`"),
    ] {
        let b = format!("import \"a.mb\" as c;\npub fn g() -> u8 {{ return c::h() + «{call}»; }}");
        let err = errors(&[("m.mb", root), ("a.mb", a), ("b.mb", &b)]);
        assert!(err.contains(message), "{err}");
        assert!(err.contains("--> b.mb:2:"), "{err}");
    }
}

#[test]
fn l0448_a_legacy_name_from_two_files() {
    let files = [
        ("root.mb", "fn f() -> u8 { return g(); }"),
        ("a.mb", "fn g() -> u8 { return 1u8; }"),
        ("b.mb", "fn g() -> u8 { return 2u8; }"),
    ];
    let loaded = bundle(&["a.mb", "b.mb"], "root.mb", &files);
    let err: String = loaded
        .program
        .unwrap_err()
        .iter()
        .map(|d| loaded.sources.render(d))
        .collect();
    assert!(err.contains("error[L0448]"), "{err}");
    assert!(
        err.contains("`g` is defined in `a.mb` and in `b.mb`"),
        "{err}"
    );
    let files = [
        ("root.mb", "fn g() -> u8 { return 3u8; }"),
        files[1],
        files[2],
    ];
    assert!(bundle(&["a.mb", "b.mb"], "root.mb", &files).program.is_ok());
}

#[test]
fn l0440_import_not_found() {
    expect(
        "L0440",
        &[("m.mb", "«import» \"missing.mb\" as x;")],
        "import not found: `missing.mb`",
    );
    for (src, code) in [
        (
            "«import» \"a.mb\" as a;\nfn f() -> u8 { return 1; }",
            "L0440",
        ),
        ("«import» \"std/nope.mb\" as a;", "L0440"),
        (
            "import \"std/prims.mb\" as p;\nfn f() -> u256 { return «p::PK256»; }",
            "L0445",
        ),
    ] {
        let err = compile(&unmarked(src)).unwrap_err();
        assert_places(src, &err);
        assert_eq!(err[0].code, code, "{src}");
    }
}

#[test]
fn l0441_import_cycle() {
    expect(
        "L0441",
        &[
            ("a.mb", "import \"b.mb\" as b;"),
            ("b.mb", "import \"c.mb\" as c;"),
            ("c.mb", "«import» \"a.mb\" as a;"),
        ],
        "import cycle through `a.mb`\n  --> c.mb:1:1",
    );
    expect(
        "L0441",
        &[("a.mb", "«import» \"a.mb\" as a;")],
        "import cycle through `a.mb`\n  --> a.mb:1:1",
    );
}

#[test]
fn l0442_invalid_import_path() {
    let absolute = "an absolute path builds differently on every machine";
    for (path, reason) in [
        ("", "the path is empty"),
        ("/abs/a.mb", absolute),
        ("a.txt", "a module path ends in `.mb`"),
        ("std/../a.mb", "the path leaves the standard library"),
        ("C:a.mb", absolute),
    ] {
        let root = format!("«import» \"{path}\" as x;");
        expect("L0442", &[("m.mb", &root)], reason);
    }
    expect(
        "L0442",
        &[("std/x.mb", "«import» \"../y.mb\" as y;")],
        "leaves the standard library",
    );
}

#[test]
fn canonical_paths() {
    let ok = |from, path| canonical(from, path).unwrap();
    assert_eq!(ok("m.mb", "std/ed25519.mb"), "std/ed25519.mb");
    assert_eq!(ok("std/ristretto255.mb", "ed25519.mb"), "std/ed25519.mb");
    assert_eq!(ok("m.mb", "./std/x.mb"), "./std/x.mb");
    assert_eq!(ok("./std/x.mb", "y.mb"), "./std/y.mb");
    assert_eq!(ok("src/m.mb", "../a/./b.mb"), "a/b.mb");
    assert_eq!(ok("m.mb", "../a.mb"), "../a.mb");
    assert_eq!(ok("/r/m.mb", "a.mb"), "/r/a.mb");
}

#[test]
fn relative_paths_do_not_depend_on_the_checkout() {
    for root in ["m.mb", "./m.mb", "src/m.mb", "/r/src/m.mb", "x/../src/m.mb"] {
        let at = |path| relative(root, &canonical(root, path).unwrap());
        assert_eq!(at("a.mb"), "a.mb", "{root}");
        assert_eq!(at("lib/a.mb"), "lib/a.mb", "{root}");
        assert_eq!(at("../lib/a.mb"), "../lib/a.mb", "{root}");
        assert_eq!(at("./std/a.mb"), "./std/a.mb", "{root}");
        assert_eq!(at("std/sha256.mb"), "std/sha256.mb", "{root}");
    }
}

#[test]
fn l0443_alias_clash_or_late_import() {
    expect(
        codes::DUPLICATE,
        &[
            (
                "m.mb",
                "import \"a.mb\" as f;\nfn «f»() -> u8 { return 1; }",
            ),
            ("a.mb", A),
        ],
        "duplicate item `f`",
    );
    expect(
        "L0443",
        &[
            ("m.mb", "import \"a.mb\" as a;\nimport \"a.mb\" as «a»;"),
            ("a.mb", A),
        ],
        "`a` is already defined",
    );
    expect(
        codes::SYNTAX,
        &[
            (
                "m.mb",
                "fn f() -> u8 { return 1; }\n«import» \"a.mb\" as a;",
            ),
            ("a.mb", A),
        ],
        "`import` after an item",
    );
}

#[test]
fn an_unresolved_path_is_an_unknown_name() {
    let root = |body: &str| format!("import \"a.mb\" as a;\nfn f() -> u8 {{ {body} }}");
    for (body, message) in [
        ("return «a::mak(1)».x;", "unresolved function `a::mak`"),
        ("return «b::K»;", "unresolved constant `b::K`"),
        ("return «a::P::K»;", "unresolved constant `a::P::K`"),
    ] {
        expect(
            codes::UNKNOWN_NAME,
            &[("m.mb", &root(body)), ("a.mb", A)],
            message,
        );
    }
}

#[test]
fn l0445_private_item() {
    let root = "import \"a.mb\" as a;\nfn f() -> u8 { return «a::hidden()»; }";
    expect(
        "L0445",
        &[("m.mb", root), ("a.mb", A)],
        "`hidden` is private",
    );
}

#[test]
fn l0446_private_type_in_a_pub_signature() {
    let a = "struct S { x: u8 }\npub fn «get»() -> S { return S { x: 1 }; }";
    let root = "import \"a.mb\" as a;";
    expect(
        "L0446",
        &[("m.mb", root), ("a.mb", a)],
        "private type `S` in a `pub` signature",
    );
    assert!(load(&[("a.mb", &unmarked(a))]).checked.is_ok());
}

#[test]
fn l0447_pub_on_a_test_local_or_import() {
    for (src, code) in [
        ("«pub» test \"t\" {}", "L0447"),
        ("«pub» import \"a.mb\" as a;", "L0447"),
        (
            "fn f() -> u8 { «pub» let x = 1u8; return x; }",
            codes::SYNTAX,
        ),
    ] {
        let err = compile(&unmarked(src)).unwrap_err();
        assert_places(src, &err);
        assert_eq!((err.len(), err[0].code), (1, code), "{src}: {err:?}");
    }
}

#[test]
fn l0449_imported_entry() {
    assert!(check_entry("f").is_ok());
    let err = check_entry("std/ed25519.mb::fe_mul").unwrap_err();
    assert_eq!(err.code, "L0449");
}

#[test]
fn l0452_one_file_through_two_paths() {
    let files = [
        (
            "m.mb",
            "import \"a.mb\" as a;\nimport \"copy/a.mb\" as b;\n\
             fn f() -> u8 { return a::K + b::K; }",
        ),
        ("a.mb", A),
        ("copy/a.mb", A),
    ];
    let loaded = load(&files);
    let warnings = loaded.checked.expect("checks").program.warnings;
    let w = loaded.sources.render(&warnings[0]);
    assert!(w.starts_with("warning[L0452]"), "{w}");
    assert!(w.contains("`copy/a.mb` has the same text as `a.mb`"), "{w}");
}

#[test]
fn field_types_are_per_module() {
    let loaded = load(&[
        (
            "main.mb",
            "import \"m.mb\" as m;\nfield F = 7;\n\
             fn main() -> u64 { let b: F = F::from_u256(3).v * F::from_u256(3).v; \
             assert(b == F::from_u256(2).v); return m::three(); }",
        ),
        (
            "m.mb",
            "field F = 13;\npub fn three() -> u64 { let y: F = F::from_u256(5).v * F::from_u256(5).v; \
             assert(y == F::from_u256(12).v); return 3; }",
        ),
    ]);
    if let Err(ds) = &loaded.checked {
        panic!(
            "{}",
            ds.iter()
                .map(|d| loaded.sources.render(d))
                .collect::<String>()
        );
    }
}

#[test]
fn l0450_unused_import() {
    let files = [
        (
            "m.mb",
            "import \"a.mb\" as a;\nimport \"b.mb\" as b;\nimport \"c.mb\" as c;\n\
             import \"d.mb\" as d;\nfn f(p: c::P) -> u8 { return a::K + p.x; }\n\
             test \"t\" { assert(d::g() == 1u8); }",
        ),
        ("a.mb", "pub const K: u8 = 1;"),
        ("b.mb", "pub const K: u8 = 2;"),
        ("c.mb", "pub struct P { x: u8 }"),
        (
            "d.mb",
            "import \"a.mb\" as a;\npub fn g() -> u8 { return 1; }\n\
             test \"t\" { assert(a::K == 1u8); }",
        ),
    ];
    assert_eq!(lints(&files), ["L0450 m.mb:2:1 unused import `b`"]);
    let loaded = load(&files);
    let warnings = loaded.checked.expect("checks").program.warnings;
    let w = loaded.sources.render(&warnings[0]);
    assert!(w.starts_with("warning[L0450]"), "{w}");
    assert!(w.contains("import \"b.mb\" as b;"), "{w}");
}

#[test]
fn l0451_private_item_never_used() {
    let files = [
        (
            "m.mb",
            "import \"a.mb\" as a;\nfn f() -> u8 { return a::g(); }\nfn dead() -> u8 { return 0; }",
        ),
        (
            "a.mb",
            "struct Unused { x: u8 }\nstruct Field { x: u8 }\nconst DEAD: u8 = 1;\n\
             const K: u8 = 2;\nfn helper() -> u8 { let v = Field { x: K }; return v.x; }\n\
             pub fn g() -> u8 { return helper(); }\nfn chain0() -> u8 { return chain1(); }\n\
             fn chain1() -> u8 { return DEAD; }\nfn tested() -> u8 { return 3; }\n\
             test \"t\" { assert(tested() == 3u8); }",
        ),
    ];
    assert_eq!(
        lints(&files),
        [
            "L0451 a.mb:1:8 struct `Unused` is never used",
            "L0451 a.mb:3:7 constant `DEAD` is never used",
            "L0451 a.mb:7:4 function `chain0` is never used",
            "L0451 a.mb:8:4 function `chain1` is never used",
        ]
    );
    let loaded = load(&files);
    let warnings = loaded.checked.expect("checks").program.warnings;
    let w = loaded.sources.render(&warnings[0]);
    assert!(w.starts_with("warning[L0451]"), "{w}");
    assert!(w.contains("--> a.mb:1:8"), "{w}");
}

/// The code, the place and the message of each warning.
fn lints(files: &[(&str, &str)]) -> Vec<String> {
    let loaded = preview::check(files[0].0, |path| {
        let file = files.iter().find(|(name, _)| *name == path);
        file.map(|(_, text)| text.to_string())
            .or_else(|| module::std_file(path))
    });
    let checked = loaded
        .checked
        .unwrap_or_else(|e| panic!("{files:?}: {e:?}"));
    let warnings = checked.program.warnings.iter();
    warnings
        .map(|w| format!("{} {} {}", w.code, loaded.sources.locate(w.span), w.message))
        .collect()
}

#[test]
fn unified_warnings_name_their_place() {
    let main = "import \"a.mb\" as a;\nimport \"b.mb\" as b;\nimport \"copy/a.mb\" as c;\n\
                fn f() -> u8 { return a::g() + c::g(); }\nfn root() -> u8 { return 0; }";
    let a = "const DEAD: u8 = 1;\npub fn g() -> u8 { return 2; }";
    let files = [
        ("m.mb", main),
        ("a.mb", a),
        ("b.mb", "pub const K: u8 = 1;"),
        ("copy/a.mb", a),
    ];
    assert_eq!(
        lints(&files),
        [
            "L0452 m.mb:3:1 `copy/a.mb` has the same text as `a.mb`, loaded as another module",
            "L0450 m.mb:2:1 unused import `b`",
            "L0451 a.mb:1:7 constant `DEAD` is never used",
            "L0451 copy/a.mb:1:7 constant `DEAD` is never used",
        ]
    );
}

#[test]
fn a_use_in_any_unified_item_keeps_a_private_item() {
    let uses = [
        "field F = K;",
        "type A = [u8; K];",
        "enum E { None, Some([u8; K]) } pub fn e() -> bool { return E::None == E::None; }",
        "type D = distinct [u8; K]; pub fn d(x: [u8; 13]) -> bool { let y = D(x); return true; }",
        "pub fn f() -> u64 requires K > 0 { return 1; }",
        "pub fn f() -> u64 ensures result < K { return 1; }",
        "pub fn f<const N: usize>(x: [u8; N]) -> u64 where N < K { return 1; }",
        "property p(x: u8) { assert (x as u64) < 256 || K == 0; }",
        "trait T { fn t(x: Self) -> u64; } impl T for u8 { fn t(x: Self) -> u64 { return K; } }",
    ];
    for used in uses {
        let module = format!("const K: u64 = 13;\n{used}");
        let main = "import \"a.mb\" as a;\ntest \"t\" { assert(true); }";
        let found = lints(&[("m.mb", main), ("a.mb", &module)]);
        let unused_item = found.iter().find(|w| w.starts_with("L0451"));
        assert_eq!(unused_item, None, "{used}");
    }
}

#[test]
fn each_kind_of_unused_unified_type_is_named() {
    let module = "enum Choice { No, Yes }\ntype Id = distinct u64;\nstruct Pair { id: Id }";
    let main = "import \"a.mb\" as a;\nfn f() -> u8 { return 1; }";
    assert_eq!(
        lints(&[("m.mb", main), ("a.mb", module)]),
        [
            "L0450 m.mb:1:1 unused import `a`",
            "L0451 a.mb:1:6 enum `Choice` is never used",
            "L0451 a.mb:2:6 type `Id` is never used",
            "L0451 a.mb:3:8 struct `Pair` is never used",
        ]
    );
}

#[test]
fn an_import_that_brings_an_implementation_is_not_unused() {
    let main = "import \"a.mb\" as a;\nimport \"b.mb\" as b;\n\
                fn f() -> u64 { return b::P::size(b::P { x: 3 }); }\ntest \"t\" { assert(f() == 3); }";
    let shape = "import \"b.mb\" as b;\npub trait Size { fn size(p: Self) -> u64; }\n\
                 impl Size for b::P { fn size(p: Self) -> u64 { return p.x; } }";
    let pair = "pub struct P { x: u64 }";
    let files = [("m.mb", main), ("a.mb", shape), ("b.mb", pair)];
    assert_eq!(lints(&files), [""; 0]);
    let without = main.replace("import \"a.mb\" as a;\n", "");
    let loaded = preview::check("m.mb", |path| match path {
        "m.mb" => Some(without.clone()),
        _ => files.iter().find(|f| f.0 == path).map(|f| f.1.to_string()),
    });
    assert!(loaded.checked.is_err(), "the import has an effect");
}

#[test]
fn only_the_functions_that_operators_call_are_kept_in_the_algebra_module() {
    let unused = |files: &[(&str, &str)]| -> Vec<String> {
        let found = lints(files).into_iter();
        found
            .map(|w| {
                let mut parts = w.splitn(3, ' ');
                let (code, place) = (parts.next().unwrap(), parts.next().unwrap());
                let file = place.split(':').next().unwrap();
                format!("{code} {file} {}", parts.next().unwrap())
            })
            .collect()
    };
    let algebra = module::std_file("std/algebra.mb").unwrap();
    let encoding = module::std_file("std/encoding.mb").unwrap();
    let helpers = "\nfn idle() -> u8 { return spare(); }\nfn spare() -> u8 { return 1; }\n";
    let extended = format!("{algebra}{helpers}");
    assert_eq!(
        unused(&[
            ("std/encoding.mb", &encoding),
            ("std/algebra.mb", &extended)
        ]),
        [
            "L0451 std/algebra.mb function `idle` is never used",
            "L0451 std/algebra.mb function `spare` is never used",
        ]
    );

    let main = "import \"./std/algebra.mb\" as a;\nfn f() -> u8 { return a::g(); }";
    let own = "fn divide() -> u8 { return 1; }\nfn encoded() -> u8 { return 2; }\n\
               pub fn g() -> u8 { return 3; }";
    assert_eq!(
        unused(&[("m.mb", main), ("./std/algebra.mb", own)]),
        [
            "L0451 ./std/algebra.mb function `divide` is never used",
            "L0451 ./std/algebra.mb function `encoded` is never used",
        ]
    );
}

#[test]
fn a_library_module_has_no_unused_item() {
    let main = "import \"std/secp256k1.mb\" as s;\nfn f() -> u256 { return s::G.x; }";
    assert_eq!(lints(&[("m.mb", main)]), [""; 0]);
    let mut found = Vec::new();
    for (name, _) in stdlib::FILES {
        let root = format!("std/{name}");
        let checked = preview::check(&root, module::std_file).checked;
        let checked = checked.unwrap_or_else(|e| panic!("{root}: {e:?}"));
        let warnings = checked.program.warnings.into_iter();
        let warnings = warnings.filter(|w| ["L0450", "L0451", "L0452"].contains(&w.code));
        found.extend(warnings.map(|w| format!("{root}: {}", w.message)));
    }
    assert_eq!(found, [""; 0]);
}

#[test]
fn l0451_not_in_a_transitional_bundle() {
    let files = [
        ("m.mb", "fn f() -> u8 { return g(); }"),
        (
            "a.mb",
            "fn g() -> u8 { return 1; }\nfn unused() -> u8 { return 2; }",
        ),
    ];
    let loaded = compile_bundle(&["a.mb"], "m.mb", |p| {
        files
            .iter()
            .find(|(n, _)| *n == p)
            .map(|(_, t)| t.to_string())
    });
    assert!(loaded.program.is_ok());
    assert!(loaded.warnings.is_empty(), "{:?}", loaded.warnings);
}

fn passes(files: &[(&str, &str)]) {
    let loaded = load(files);
    let checked = loaded.checked.unwrap_or_else(|ds| {
        let rendered: String = ds.iter().map(|d| loaded.sources.render(d)).collect();
        panic!("{rendered}")
    });
    let program = checked.program;
    let run = milkybar_lang::run_tests(&program, &Default::default());
    assert!(
        run.iter()
            .all(|t| matches!(t.outcome, milkybar_lang::interpret::Outcome::Ok { .. })),
        "{run:?}"
    );
}

#[test]
fn a_path_names_another_modules_field_type() {
    let f = "pub field F = 13;\nfield G = 7;\npub const K: u8 = 1;";
    passes(&[
        (
            "main.mb",
            "import \"f.mb\" as f;\n\
             fn r(x: u256) -> f::F { return f::F::reduce(x); }\n\
             test \"t\" { let c: Checked<f::F> = f::F::from_u256(7u256); \
             assert(c.ok); assert(r(20u256) == c.v); }",
        ),
        ("f.mb", f),
    ]);
    let root = |body: &str| format!("import \"f.mb\" as f;\nfn g() -> u256 {{ {body} }}");
    expect(
        "L0445",
        &[
            ("m.mb", &root("return to_u256(«f::G::reduce(9u256)»);")),
            ("f.mb", f),
        ],
        "`G` is private",
    );
    for path in ["f::K::reduce", "f::F::reduce::x"] {
        let body = format!("return to_u256(«{path}(9u256)»);");
        expect(
            codes::UNKNOWN_NAME,
            &[("m.mb", &root(&body)), ("f.mb", f)],
            &format!("unresolved function `{path}`"),
        );
    }
    let f = "field G = 7;\npub fn «get»() -> Checked<G> { return G::from_u256(1u256); }";
    expect(
        "L0446",
        &[("m.mb", "import \"f.mb\" as f;"), ("f.mb", f)],
        "private type `G` in a `pub` signature",
    );
}

#[test]
fn a_modulus_sees_imported_constants_in_module_order() {
    let m = "import \"c.mb\" as c;\nconst R: u256 = 20u256;\nfield F = c::Q;\n\
             pub fn seven() -> u64 { assert(F::reduce(R) == F::from_u256(7u256).v); return 7; }";
    let c = ("c.mb", "pub const Q: u256 = 13u256;");
    let main = "import \"m.mb\" as m;\ntest \"t\" { assert(m::seven() == 7u64); }";
    passes(&[("main.mb", main), ("m.mb", m), c]);
    let m = m.replace("field", "pub field");
    let main = "import \"m.mb\" as m;\nconst X: m::F = 9;\n\
                test \"t\" { assert(m::seven() == 7u64); assert(to_u256(X) == 9u256); }";
    passes(&[("main.mb", main), ("m.mb", &m), c]);
    let later = "field F = Q;\nconst Q: u256 = 13u256;";
    let err = milkybar_lang::compile(later).unwrap_err();
    assert_eq!(err[0].code, "L0426", "{err:?}");
    let unified = preview::check("m.mb", |_| Some(later.to_string())).checked;
    assert_eq!(unified.expect(later).program.fields.len(), 1);
    assert!(compile("const Q: u256 = 13u256;\nfield F = Q;\nconst X: F = 9;").is_ok());
}

#[test]
fn builtins_keep_their_names_in_an_imported_module() {
    let loaded = load(&[
        (
            "main.mb",
            "import \"m.mb\" as m;\nfn main() -> u256 { return m::half(4); }",
        ),
        (
            "m.mb",
            "field F = 13;\npub fn half(a: u256) -> u256 { let x = F::from_u256(a); \
             let r = try_inv(x.v + x.v); return select(r.ok, to_u256(r.v * x.v), 0u256); }",
        ),
    ]);
    let checked = loaded.checked.unwrap_or_else(|ds| {
        panic!(
            "{}",
            ds.iter()
                .map(|d| loaded.sources.render(d))
                .collect::<String>()
        )
    });
    let printed = pretty_program(&checked.program);
    assert!(
        printed.contains("select(") && printed.contains("try_inv("),
        "{printed}"
    );
    assert!(!printed.contains("m.mb::select"), "{printed}");
}
