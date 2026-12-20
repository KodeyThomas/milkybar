//! Modules (WS17 M2 syntax, M3 loader and resolution, M5 transitional bundles, M6 dead-code
//! warnings): one fixture per code, the diamond, IR names and order, spans in the global offset space, and names in
//! diagnostics as the module wrote them.

use milkybar_lang::module::{canonical, check_entry};
use milkybar_lang::{Loaded, compile, compile_bundle, compile_root, pretty_program};

/// Load `files[0]` as the root, resolving every path among `files`.
fn load(files: &[(&str, &str)]) -> Loaded {
    compile_root(files[0].0, |p| {
        files
            .iter()
            .find(|(n, _)| *n == p)
            .map(|(_, t)| t.to_string())
    })
}

/// The rendered errors of `files`, which must fail.
fn errors(files: &[(&str, &str)]) -> String {
    let loaded = load(files);
    match &loaded.program {
        Ok(_) => panic!("expected an error for {files:?}"),
        Err(ds) => ds.iter().map(|d| loaded.sources.render(d)).collect(),
    }
}

fn expect(code: &str, files: &[(&str, &str)], message: &str) {
    let err = errors(files);
    assert!(err.contains(&format!("error[{code}]")), "{code}: {err}");
    assert!(err.contains(message), "{code}: {err}");
}

#[test]
fn pub_changes_nothing_in_a_root() {
    // `pub ` and four spaces are the same width, so the spans agree too.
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
    let program = loaded.program.expect("checks");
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
    let warnings: Vec<_> = loaded.warnings.iter().map(|w| w.message.as_str()).collect();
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
        .program
        .expect("checks");
    let run = milkybar_lang::run_tests(&program, &Default::default());
    assert!(
        matches!(run[0].outcome, milkybar_lang::interpret::Outcome::Ok { .. }),
        "{run:?}"
    );
}

#[test]
fn spans_are_global_and_render_per_file() {
    let root = "import \"a.mb\" as a;\nfn f() -> u8 { return a::g(); }";
    let a = "pub fn g() -> u8 { return nope; }";
    let err = errors(&[("m.mb", root), ("a.mb", a)]);
    assert!(err.contains("--> a.mb:1:27"), "{err}");
    let loaded = load(&[("m.mb", "fn f() -> u8 { return nope; }")]);
    let span = loaded.program.unwrap_err()[0].span;
    assert_eq!(span.start, 22, "the root starts at offset 0");
}

#[test]
fn diagnostics_name_items_as_the_module_wrote_them() {
    // An unknown name in an imported module is shown as written, not as its IR name.
    let root = "import \"lib/math.mb\" as m;\nfn f() -> u8 { return m::g(); }";
    let math = "pub fn g() -> u8 { return y; }";
    let err = errors(&[("m.mb", root), ("lib/math.mb", math)]);
    assert!(err.contains("unknown variable or constant `y`"), "{err}");
    assert!(!err.contains("lib/math.mb::"), "{err}");
    // An imported item is shown through the alias that names it.
    let root = "import \"a.mb\" as a;\nfn f() -> u8 { let p = a::make(1u8); return p.y; }";
    let err = errors(&[("m.mb", root), ("a.mb", A)]);
    assert!(err.contains("`a::P`"), "{err}");
    assert!(!err.contains("a.mb::"), "{err}");
}

/// Load `root` after the transitional bundle `line`, resolving every path among `files`.
fn bundle(line: &[&str], root: &str, files: &[(&str, &str)]) -> Loaded {
    compile_bundle(line, root, |p| {
        files
            .iter()
            .find(|(n, _)| *n == p)
            .map(|(_, t)| t.to_string())
    })
}

#[test]
fn a_legacy_line_means_its_concatenation() {
    // `b.mb` calls `c.mb`, after it in the line, as the protocol adapters call `mb_protocol.mb`.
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
    // Its own item shadows the line's, and a name nobody uses is no error.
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
        &[("m.mb", "import \"missing.mb\" as x;")],
        "import not found: \"missing.mb\"",
    );
    // `compile` resolves `std/` only.
    let err = compile("import \"a.mb\" as a;\nfn f() -> u8 { return 1; }").unwrap_err();
    assert_eq!(err[0].code, Some("L0440"));
    let err = compile("import \"std/nope.mb\" as a;").unwrap_err();
    assert_eq!(err[0].code, Some("L0440"));
    // A `std/` file loads; its items are private until they are marked `pub` (M7).
    let err = compile("import \"std/prims.mb\" as p;\nfn f() -> u256 { return p::PK256; }");
    assert_eq!(err.unwrap_err()[0].code, Some("L0445"));
}

#[test]
fn l0441_import_cycle() {
    expect(
        "L0441",
        &[
            ("a.mb", "import \"b.mb\" as b;"),
            ("b.mb", "import \"c.mb\" as c;"),
            ("c.mb", "import \"a.mb\" as a;"),
        ],
        "note: a.mb -> b.mb -> c.mb -> a.mb",
    );
    expect(
        "L0441",
        &[("a.mb", "import \"a.mb\" as a;")],
        "a.mb -> a.mb",
    );
}

#[test]
fn l0442_invalid_import_path() {
    for path in ["", "/abs/a.mb", "a.txt", "std/../a.mb", "C:a.mb"] {
        let root = format!("import \"{path}\" as x;");
        expect("L0442", &[("m.mb", &root)], "invalid import path");
    }
    expect(
        "L0442",
        &[("std/x.mb", "import \"../y.mb\" as y;")],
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
fn l0443_alias_clash_or_late_import() {
    expect(
        "L0443",
        &[
            ("m.mb", "import \"a.mb\" as f;\nfn f() -> u8 { return 1; }"),
            ("a.mb", A),
        ],
        "`f` is already defined",
    );
    expect(
        "L0443",
        &[
            ("m.mb", "import \"a.mb\" as a;\nimport \"a.mb\" as a;"),
            ("a.mb", A),
        ],
        "`a` is already defined",
    );
    expect(
        "L0443",
        &[
            ("m.mb", "fn f() -> u8 { return 1; }\nimport \"a.mb\" as a;"),
            ("a.mb", A),
        ],
        "`import` after an item",
    );
}

#[test]
fn l0444_unresolved_path() {
    let root = |body: &str| format!("import \"a.mb\" as a;\nfn f() -> u8 {{ {body} }}");
    for (body, message) in [
        ("return a::mak(1).x;", "no item `mak` in `a.mb`"),
        ("return a::mak(1).x;", "did you mean `a::make`?"),
        ("return b::K;", "`b` is not an import alias of `m.mb`"),
        ("return a::P::K;", "unresolved path `a::P::K`"),
    ] {
        expect("L0444", &[("m.mb", &root(body)), ("a.mb", A)], message);
    }
}

#[test]
fn l0445_private_item() {
    let root = "import \"a.mb\" as a;\nfn f() -> u8 { return a::hidden(); }";
    expect(
        "L0445",
        &[("m.mb", root), ("a.mb", A)],
        "`hidden` is private",
    );
}

#[test]
fn l0446_private_type_in_a_pub_signature() {
    let a = "struct S { x: u8 }\npub fn get() -> S { return S { x: 1 }; }";
    let root = "import \"a.mb\" as a;";
    expect(
        "L0446",
        &[("m.mb", root), ("a.mb", a)],
        "private type `S` in a `pub` signature",
    );
    // A root is imported by nothing, so `pub` changes nothing there.
    assert!(load(&[("a.mb", a)]).program.is_ok());
}

#[test]
fn l0447_pub_on_a_test_local_or_import() {
    for src in [
        "pub test \"t\" {}",
        "pub import \"a.mb\" as a;",
        "fn f() -> u8 { pub let x = 1u8; return x; }",
    ] {
        let err = compile(src).unwrap_err();
        assert!(
            err.iter().any(|d| d.code == Some("L0447")),
            "{src}: {err:?}"
        );
    }
}

#[test]
fn l0449_imported_entry() {
    assert!(check_entry("f").is_ok());
    let err = check_entry("std/ed25519.mb::fe_mul").unwrap_err();
    assert_eq!(err.code, Some("L0449"));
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
    assert!(loaded.program.is_ok());
    let w = loaded.sources.render(&loaded.warnings[0]);
    assert!(w.starts_with("warning[L0452]"), "{w}");
    assert!(w.contains("`copy/a.mb` has the same text as `a.mb`"), "{w}");
}

#[test]
fn field_types_are_per_module() {
    // Both modules declare `F`; each `F::from_u256` names its own module's field.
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
    if let Err(ds) = &loaded.program {
        panic!(
            "{}",
            ds.iter()
                .map(|d| loaded.sources.render(d))
                .collect::<String>()
        );
    }
}

/// The code and message of each warning of `files`, which must check.
fn warnings(files: &[(&str, &str)]) -> Vec<String> {
    let loaded = load(files);
    assert!(loaded.program.is_ok(), "{:?}", loaded.program);
    loaded
        .warnings
        .iter()
        .map(|w| format!("{}: {}", w.code.unwrap(), w.message))
        .collect()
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
        // An imported module's tests use its imports.
        (
            "d.mb",
            "import \"a.mb\" as a;\npub fn g() -> u8 { return 1; }\n\
             test \"t\" { assert(a::K == 1u8); }",
        ),
    ];
    assert_eq!(warnings(&files), ["L0450: unused import `b`"]);
    let loaded = load(&files);
    let w = loaded.sources.render(&loaded.warnings[0]);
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
    // Root items never warn; a private item that only dead code reaches does.
    assert_eq!(
        warnings(&files),
        [
            "L0451: struct `Unused` is never used",
            "L0451: constant `DEAD` is never used",
            "L0451: function `chain0` is never used",
            "L0451: function `chain1` is never used",
        ]
    );
    let loaded = load(&files);
    let w = loaded.sources.render(&loaded.warnings[0]);
    assert!(w.starts_with("warning[L0451]"), "{w}");
    assert!(w.contains("--> a.mb:1:1"), "{w}");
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

/// Load `files`, which must check, and run the root's tests, which must pass.
fn passes(files: &[(&str, &str)]) {
    let loaded = load(files);
    let program = loaded.program.unwrap_or_else(|ds| {
        let rendered: String = ds.iter().map(|d| loaded.sources.render(d)).collect();
        panic!("{rendered}")
    });
    let run = milkybar_lang::run_tests(&program, &Default::default());
    assert!(
        run.iter()
            .all(|t| matches!(t.outcome, milkybar_lang::interpret::Outcome::Ok { .. })),
        "{run:?}"
    );
}

#[test]
fn a_path_names_another_modules_field_type() {
    // `alias::F` is a type and `alias::F::member` a built-in of it, when `F` is `pub`.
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
            ("m.mb", &root("return to_u256(f::G::reduce(9u256));")),
            ("f.mb", f),
        ],
        "`G` is private",
    );
    for path in ["f::K::reduce", "f::F::reduce::x"] {
        let body = format!("return to_u256({path}(9u256));");
        expect(
            "L0444",
            &[("m.mb", &root(&body)), ("f.mb", f)],
            &format!("unresolved path `{path}`"),
        );
    }
    let f = "field G = 7;\npub fn get() -> Checked<G> { return G::from_u256(1u256); }";
    expect(
        "L0446",
        &[("m.mb", "import \"f.mb\" as f;"), ("f.mb", f)],
        "private type `G` in a `pub` signature",
    );
}

#[test]
fn a_modulus_sees_imported_constants_in_module_order() {
    // `m.mb` is loaded at higher offsets than `main.mb` and lower ones than `c.mb`, but checked
    // after `c.mb` and before `main.mb`: `F`'s modulus needs `c::Q`.
    let m = "import \"c.mb\" as c;\nconst R: u256 = 20u256;\nfield F = c::Q;\n\
             pub fn seven() -> u64 { assert(F::reduce(R) == F::from_u256(7u256).v); return 7; }";
    let c = ("c.mb", "pub const Q: u256 = 13u256;");
    let main = "import \"m.mb\" as m;\ntest \"t\" { assert(m::seven() == 7u64); }";
    passes(&[("main.mb", main), ("m.mb", m), c]);
    // And `main.mb`'s `X` needs `m::F`.
    let m = m.replace("field", "pub field");
    let main = "import \"m.mb\" as m;\nconst X: m::F = 9;\n\
                test \"t\" { assert(m::seven() == 7u64); assert(to_u256(X) == 9u256); }";
    passes(&[("main.mb", main), ("m.mb", &m), c]);
    // A single file keeps source order: a modulus sees only earlier constants.
    let err = compile("field F = Q;\nconst Q: u256 = 13u256;").unwrap_err();
    assert_eq!(err[0].code, Some("L0426"), "{err:?}");
    assert!(compile("const Q: u256 = 13u256;\nfield F = Q;\nconst X: F = 9;").is_ok());
}

#[test]
fn builtins_keep_their_names_in_an_imported_module() {
    // `select` and the free field built-ins are not items of the module that calls them.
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
    let program = loaded.program.unwrap_or_else(|ds| {
        panic!(
            "{}",
            ds.iter()
                .map(|d| loaded.sources.render(d))
                .collect::<String>()
        )
    });
    let printed = pretty_program(&program);
    assert!(
        printed.contains("select(") && printed.contains("try_inv("),
        "{printed}"
    );
    assert!(!printed.contains("m.mb::select"), "{printed}");
}
