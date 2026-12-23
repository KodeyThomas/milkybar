use milkybar_lang::preview::{Loaded, check};
use milkybar_lang::property::Sampler;
use milkybar_lang::{Diagnostic, InterpOptions, Outcome, codes, ir, module, run_tests};
use milkybar_source::Stage;

const DIFFIE_HELLMAN: &str = "protocol DiffieHellman {
    group G = Ristretto255;

    role Alice { secret a = random(Scalar); }
    role Bob { secret b = random(Scalar); }

    step exchange {
        Alice { let A = a * G; }
        Bob { let B = b * G; }
        Alice -> Bob: A;
        Bob -> Alice: B;
    }

    step derive {
        Alice { let left = a * B; }
        Bob { let right = b * A; }
    }

    verify { assert Alice.left == Bob.right; }
}
";
const LINE: &str = "group G = Ristretto255;";
const TYPES: &str = "group Ristretto255 encoding ristretto255 hash sha256;";
const SECP256K1: &str = "group G = Secp256k1 encoding sec1_compressed hash sha256;";
const SECP256K1_H: &str = "group H = Secp256k1 encoding sec1_compressed hash sha256;";
const SECP256K1_TYPES: &str = "group Secp256k1 encoding sec1_compressed hash sha256;";

fn load(source: &str) -> Loaded {
    check("main.mb", |path| match path {
        "main.mb" => Some(source.to_string()),
        "lib.mb" => Some("pub fn on() -> bool { return true; }".into()),
        "peer.mb" => Some(protocol(
            &format!("{LINE} group H = Ristretto255;"),
            "role Alice { let X = 2 * H; }",
        )),
        _ => module::std_file(path),
    })
}

fn errors(source: &str) -> Vec<(Stage, Diagnostic)> {
    let loaded = load(source);
    match &loaded.checked {
        Ok(checked) => {
            assert_eq!(checked.program.warnings, [], "{source}");
            Vec::new()
        }
        Err(errors) => (errors.iter())
            .map(|d| (loaded.stage(d), d.clone()))
            .collect(),
    }
}

fn found(source: &str) -> Vec<(Stage, &'static str, &str)> {
    (errors(source).iter())
        .map(|(stage, d)| (*stage, d.code, &source[d.span.start..d.span.end]))
        .collect()
}

fn protocol(lines: &str, body: &str) -> String {
    format!("protocol P {{ {lines} {body} }}")
}

fn alice(body: &str) -> String {
    let body = format!(
        "role Alice {{ let x: Scalar = 2; let X = x * G; let Y: Point = 3 * G; {body} }} role Bob {{}}"
    );
    protocol(LINE, &body)
}

fn constant(lines: &str, name: &str) -> ir::ConstValue {
    let checked = load(&protocol(lines, "role Alice {}")).checked.unwrap();
    let consts = checked.program.consts;
    let found = (consts.into_iter()).find(|c| c.name.ends_with(&format!("::{name}")));
    found
        .unwrap_or_else(|| panic!("{lines}: no `{name}`"))
        .value
}

#[test]
fn every_form_of_the_group_line_is_accepted() {
    let clauses = "group G = Ristretto255 encoding ristretto255 hash sha256;";
    let h = "group H = Ristretto255;";
    let uses_g = "role Alice { secret a = random(Scalar); let A: Point = a * G; }";
    let uses_h = "role Alice { let k: Scalar = 2; let A: Point = k * G + H; }";
    for (lines, body) in [
        (LINE.to_string(), uses_g),
        (clauses.to_string(), uses_g),
        (
            TYPES.to_string(),
            "role Alice { secret a = random(Scalar); }",
        ),
        (format!("{TYPES} {LINE}"), uses_g),
        (format!("{LINE} {TYPES}"), uses_g),
        (format!("{LINE} {h}"), uses_h),
        (format!("{clauses} {TYPES} {h}"), uses_h),
        (SECP256K1.to_string(), uses_g),
        (
            SECP256K1_TYPES.to_string(),
            "role Alice { secret a = random(Scalar); }",
        ),
        (
            format!("{SECP256K1} {SECP256K1_TYPES} {SECP256K1_H}"),
            uses_h,
        ),
        (
            "group group = Ristretto255;".into(),
            "role Alice { let curve: Scalar = 2; let encoding = curve * group; }",
        ),
    ] {
        assert_eq!(found(&protocol(&lines, body)), [], "{lines}");
    }
}

#[test]
fn a_further_generator_depends_on_its_name_and_its_place_among_the_named_lines() {
    let h = "group H = Ristretto255;";
    let k = "group K = Ristretto255;";
    let second = constant(&format!("{LINE} {h}"), "H");
    assert_eq!(constant(&format!("{TYPES} {LINE} {h}"), "H"), second);
    assert_eq!(constant(&format!("{LINE} {TYPES} {h} {k}"), "H"), second);
    let secp256k1 = constant(&format!("{SECP256K1} {SECP256K1_H}"), "H");
    let unnamed_first = format!("{SECP256K1_TYPES} {SECP256K1} {SECP256K1_H}");
    assert_eq!(constant(&unnamed_first, "H"), secp256k1);
    let others = [
        secp256k1,
        constant(SECP256K1, "GENERATOR"),
        constant(&format!("{LINE} {k}"), "K"),
        constant(&format!("{LINE} {k} {h}"), "H"),
        constant(LINE, "GENERATOR"),
    ];
    for (n, other) in others.iter().enumerate() {
        assert_ne!(*other, second, "{n}");
        assert!(!others[..n].contains(other), "{n}");
    }
}

#[test]
fn an_imported_protocol_has_generators_of_its_own() {
    let body = "role Alice { let X = 2 * H; }";
    let lines = format!("{LINE} group K = Ristretto255; group H = Ristretto255;");
    for lines in [lines, format!("{SECP256K1} {SECP256K1_H}")] {
        let source = format!("import \"peer.mb\" as peer; {}", protocol(&lines, body));
        let checked = load(&source).checked;
        let checked = checked.unwrap_or_else(|errors| panic!("{source}: {errors:?}"));
        let [unused] = &checked.program.warnings[..] else {
            panic!("{source}: {:?}", checked.program.warnings)
        };
        assert_eq!(unused.code, codes::UNUSED_IMPORT);
        assert_eq!(unused.message, "unused import `peer`");
        assert_eq!(unused.span.start, 0);
    }
}

#[test]
fn a_wrong_group_line_is_refused_at_the_wrong_part() {
    let cases = [
        ("group G = Curve25519;", codes::GROUP_DECL, "Curve25519"),
        (
            "group Curve25519 encoding ristretto255 hash sha256;",
            codes::GROUP_DECL,
            "Curve25519",
        ),
        (
            "group G = Ristretto255 encoding sec1_compressed hash sha256;",
            codes::GROUP_DECL,
            "sec1_compressed",
        ),
        (
            "group G = Ristretto255 encoding raw hash sha256;",
            codes::GROUP_DECL,
            "raw",
        ),
        (
            "group G = Ristretto255 encoding ristretto255 hash sha512;",
            codes::GROUP_DECL,
            "sha512",
        ),
        ("group S = Secp256k1;", codes::GROUP_DECL, "Secp256k1"),
        (
            "group S = Secp256k1 encoding ristretto255 hash sha256;",
            codes::GROUP_DECL,
            "ristretto255",
        ),
        (
            "group G = Ristretto255; group H = Ristretto255 encoding raw hash sha256;",
            codes::GROUP_DECL,
            "raw",
        ),
    ];
    for (lines, code, at) in cases {
        let source = protocol(lines, "role Alice {}");
        assert_eq!(found(&source), [(Stage::Resolve, code, at)], "{lines}");
    }
    for (lines, code, at) in [
        (
            format!("{LINE} {SECP256K1_H}"),
            codes::GROUP_CONFLICT,
            SECP256K1_H,
        ),
        (format!("{SECP256K1_H} {LINE}"), codes::GROUP_CONFLICT, LINE),
        (
            format!("{SECP256K1_TYPES} {SECP256K1} {SECP256K1_TYPES}"),
            codes::DUPLICATE,
            SECP256K1_TYPES,
        ),
        (format!("{TYPES} {LINE} {TYPES}"), codes::DUPLICATE, TYPES),
    ] {
        let source = protocol(&lines, "role Alice {}");
        assert_eq!(found(&source), [(Stage::Resolve, code, at)], "{lines}");
        assert_eq!(errors(&source)[0].1.span.start, source.rfind(at).unwrap());
    }
}

#[test]
fn a_group_line_has_one_shape_and_comes_first() {
    for (source, at) in [
        (protocol("group Ristretto255;", "role Alice {}"), ";"),
        (
            protocol(
                "group G = Ristretto255 encoding ristretto255;",
                "role Alice {}",
            ),
            ";",
        ),
        (
            protocol("group G = Ristretto255 hash sha256;", "role Alice {}"),
            "hash",
        ),
        (protocol("group G = Ristretto255", "role Alice {}"), "role"),
        (protocol("role Alice {}", LINE), "group"),
    ] {
        let expected = [(Stage::Parse, codes::SYNTAX, at)];
        assert_eq!(found(&source), expected, "{source}");
    }
}

#[test]
fn a_generator_name_is_used_once_in_the_protocol() {
    let resolve = |source: &str, code, at: &str, start: usize| {
        assert_eq!(found(source), [(Stage::Resolve, code, at)], "{source}");
        assert_eq!(errors(source)[0].1.span.start, start, "{source}");
    };
    let role = "role Alice {} role Bob {}";
    for (before, lines, body) in [
        ("const G: u8 = 1;", LINE, role),
        ("struct G { x: u8 }", LINE, role),
        ("fn G() -> bool { return true; }", LINE, role),
        ("import \"lib.mb\" as G;", LINE, role),
        (
            "",
            "group H = Ristretto255; group G = Ristretto255;",
            "role G {}",
        ),
        ("", LINE, "role Alice {} step G { Alice { let x = 1u8; } }"),
        ("", "group G = Ristretto255; group G = Ristretto255;", role),
    ] {
        let source = format!("{before} {}", protocol(lines, body));
        let start = source.rfind("G = Ristretto255").unwrap();
        resolve(&source, codes::DUPLICATE, "G", start);
    }
    for name in ["Scalar", "Point", "Bytes", "random", "inv", "len"] {
        let source = protocol(&format!("group {name} = Ristretto255;"), role);
        let start = source.find(name).unwrap();
        resolve(&source, codes::BUILTIN_REDEFINED, name, start);
    }
    for item in [
        "struct NAME { x: u8 }",
        "const NAME: u8 = 1;",
        "import \"lib.mb\" as NAME;",
    ] {
        for name in ["Scalar", "Point"] {
            let source = format!("{} {}", item.replace("NAME", name), protocol(LINE, role));
            let start = source.find(LINE).unwrap();
            resolve(&source, codes::DUPLICATE, LINE, start);
        }
    }
}

#[test]
fn a_role_never_rebinds_a_generator_and_a_nested_block_may() {
    let step = |body: &str| {
        let body = format!("role Alice {{ let x = 1u8; }} step s {{ Alice {{ {body} }} }}");
        protocol(LINE, &body)
    };
    let duplicate = (Stage::Resolve, codes::DUPLICATE, "G");
    for source in [
        alice("let G = 1u8;"),
        alice("secret G = random(Scalar);"),
        step("let G = x;"),
        step("nonce G = random(Scalar);"),
    ] {
        assert_eq!(found(&source), [duplicate], "{source}");
    }
    let imported = protocol(
        LINE,
        "role Alice { public G = 1u8; } role Bob { knows Alice.G; }",
    );
    assert_eq!(found(&imported), [duplicate, duplicate]);

    for body in [
        "let y = x; { let G = x; let z: u8 = G + 1u8; }",
        "for G in 0..2u64 { let z: u64 = G; } let after: Point = 2 * G;",
        "if x == 1u8 { let G = x; assert G == 1u8; } let after: Point = 2 * G;",
    ] {
        assert_eq!(found(&step(body)), [], "{body}");
    }
    let hidden = step("let y = x; { let G = x; let z = 2 * G + G; let P: Point = G; }");
    assert_eq!(found(&hidden), [(Stage::Type, codes::TYPE_MISMATCH, "G")]);
}

#[test]
fn a_generator_is_known_to_every_role_and_never_sent() {
    let body = "role Alice {} role Bob {} step s { Alice { let x = 1u8; } Alice -> Bob: G; }";
    let source = protocol(LINE, body);
    assert_eq!(found(&source), [(Stage::Effects, codes::EFFECT, "G")]);

    let body = "role Alice { let x: Scalar = 1; let X = x * G; } role Bob {}
        verify Bob { assert G == 1 * G; } verify { assert Alice.X == G; }";
    assert_eq!(found(&protocol(LINE, body)), []);

    let unnamed = protocol(TYPES, "role Alice { let X = 2 * G; }");
    let unknown = [(Stage::Resolve, codes::UNKNOWN_NAME, "G")];
    assert_eq!(found(&unnamed), unknown);
    let nowhere = "fn f() -> bool { return G == G; } protocol P { role Alice {} }";
    assert_eq!(found(nowhere), unknown);
}

#[test]
fn the_group_types_need_a_group_line_or_an_import() {
    for name in ["Scalar", "Point"] {
        for (item, help) in [
            (
                format!("protocol P {{ role Alice {{ let x: {name} = 1; }} }}"),
                LINE,
            ),
            (format!("fn f(k: {name}) {{}}"), "std/groups/"),
            (format!("struct S {{ k: {name} }}"), "std/groups/"),
        ] {
            let errors = errors(&item);
            let [(_, error)] = &errors[..] else {
                panic!("{item}: {errors:?}")
            };
            assert_eq!(error.code, codes::UNSUPPORTED, "{item}");
            assert!(error.message.contains(&format!("`{name}`")), "{error:?}");
            assert!(error.help.as_ref().unwrap().contains(help), "{error:?}");
        }
    }
}

#[test]
fn m21_an_import_and_a_group_line_name_the_same_types() {
    let imported = |file: &str, body: &str| {
        let head = format!("import \"std/groups/{file}.mb\" as g;");
        format!(
            "{head} fn f(p: g::Point) -> g::Point {{ return p; }} {}",
            alice(body)
        )
    };
    for body in [
        "",
        "let Z = f(X); let k: g::Scalar = x; let same = Z == X;",
        "let Z: g::Point = g::Point::generator(); let same = Z == G;",
        "let Z = Point::generator(); let k = Scalar::value(x);",
    ] {
        assert_eq!(found(&imported("ristretto255", body)), [], "{body}");
    }
    let other = imported("secp256k1", "let Z = f(X);");
    assert_eq!(found(&other), [(Stage::Type, codes::TYPE_MISMATCH, "X")]);
    for private in ["g::GENERATOR", "g::load([0; 128])", "g::decode([0; 32]).v"] {
        let source = imported("ristretto255", &format!("let Z = {private};"));
        let errors = errors(&source);
        assert_eq!(
            errors[0].1.code,
            codes::PRIVATE_ITEM,
            "{private}: {errors:?}"
        );
    }
}

const HELPERS: &str = "
type Key = Point;
struct Proof { commitment: Point, response: Scalar }
const TWO: Scalar = 2;
fn pk(s: Scalar) -> Key { return s * G; }
fn base() -> Point { return G; }
fn half() -> Scalar { return inv(2); }
fn answer(k: Scalar, c: Scalar, x: Scalar) -> Scalar { let cx = c * x; return k + cx; }
fn accepts(p: Proof, c: Scalar, X: Point) -> bool {
    let left = pk(p.response);
    return left == p.commitment + c * X && -p.commitment != X;
}
fn choose(first: bool, a: Point, b: Point) -> Point {
    if first { return a; }
    return b + 0 * base();
}
fn shadowed(G: Scalar) -> Scalar { return G + 1; }
test \"m21 a module function computes with the group of its protocol\" {
    let proof = Proof { commitment: pk(5), response: answer(5, 7, 3) };
    assert accepts(proof, 7, pk(3));
    assert !accepts(proof, 8, pk(3));
    assert 2 * base() == pk(TWO) && pk(half()) * 2 == G;
    assert choose(true, G, pk(2)) != choose(false, G, pk(2));
    assert shadowed(1) == TWO;
}
";

#[test]
fn n3_m21_a_group_line_names_its_types_and_generators_in_its_module() {
    let source = format!("{HELPERS}{}", alice("let Z: Point = pk(x) + base();"));
    for source in [source.replace(LINE, SECP256K1), source] {
        assert_eq!(found(&source), [], "{source}");
        let program = load(&source).checked.unwrap().program;
        let options = InterpOptions {
            fuel: u64::MAX / 2,
            mem_bytes: 1 << 32,
            ..InterpOptions::default()
        };
        for test in run_tests(&program, &options) {
            assert!(matches!(test.outcome, Outcome::Ok { .. }), "{test:?}");
        }
    }
    let unnamed = format!(
        "fn twice(X: Point) -> Point {{ return 2 * X; }} {}",
        protocol(TYPES, "role Alice {}")
    );
    assert_eq!(found(&unnamed), []);
}

#[test]
fn an_error_in_a_function_over_a_group_has_the_site_of_a_role() {
    for (body, stage, code, at) in [
        ("return X * X;", Stage::Type, codes::TYPE_MISMATCH, "X * X"),
        ("return X + 1;", Stage::Type, codes::TYPE_MISMATCH, "1"),
        ("return x;", Stage::Type, codes::TYPE_MISMATCH, "x"),
        ("return f(X, x);", Stage::Type, codes::TYPE_MISMATCH, "X"),
        ("return f(x);", Stage::Type, codes::ARITY, "f(x)"),
        ("return inv(0) * X;", Stage::Type, codes::INV_ZERO, "0"),
        ("return y * X;", Stage::Resolve, codes::UNKNOWN_NAME, "y"),
        (
            "let y = X.at; return X;",
            Stage::Resolve,
            codes::PRIVATE_ITEM,
            "X.at",
        ),
        (
            "let y = random(Scalar); return X;",
            Stage::Effects,
            codes::EFFECT,
            "random(Scalar)",
        ),
    ] {
        let source = format!(
            "fn f(x: Scalar, X: Point) -> Point {{ {body} }} {}",
            protocol(LINE, "role Alice { let y = 1u8; }")
        );
        assert_eq!(found(&source)[0], (stage, code, at), "{body}");
    }
    let circular = format!(
        "fn f(x: Scalar) -> Scalar {{ return g(x + 1); }} fn g(x: Scalar) -> Scalar {{ return f(x); }} {}",
        protocol(LINE, "role Alice {}")
    );
    assert_eq!(found(&circular)[0].1, codes::RECURSION);
    let wrong_line = format!(
        "fn f(x: Scalar) -> Point {{ return x * G; }} {}",
        protocol("group G = Ristretto256;", "role Alice {}")
    );
    let expected = (Stage::Resolve, codes::GROUP_DECL, "Ristretto256");
    assert_eq!(found(&wrong_line), [expected]);
}

const IMPORTED: &str = "import \"std/groups/ristretto255.mb\" as g;
pub fn mask(k: g::Scalar, x: g::Scalar) -> g::Scalar { return k + 2 * x; }
pub fn shift(X: g::Point, k: g::Scalar) -> g::Point { return X - k * X; }
";

fn with_helpers(library: &str, root: &str) -> Vec<(Stage, Diagnostic)> {
    let loaded = check("main.mb", |path| match path {
        "main.mb" => Some(format!("import \"helpers.mb\" as h; {root}")),
        "helpers.mb" => Some(library.to_string()),
        _ => module::std_file(path),
    });
    let errors = loaded.checked.as_ref().err().into_iter().flatten();
    errors.map(|d| (loaded.stage(d), d.clone())).collect()
}

#[test]
fn m21_a_module_without_a_protocol_imports_the_group_types() {
    let root = alice("let y = h::mask(x, 1); let Z: Point = h::shift(X, y) + G;");
    assert!(with_helpers(IMPORTED, &root).is_empty());

    for member in ["GENERATOR", "scale(k, X)", "encode(X)"] {
        let library =
            format!("{IMPORTED} fn f(X: g::Point, k: g::Scalar) {{ let y = g::{member}; }}");
        let errors = with_helpers(&library, &root);
        assert_eq!(
            errors[0].1.code,
            codes::PRIVATE_ITEM,
            "{member}: {errors:?}"
        );
    }
    for (body, code) in [
        ("return X.at;", codes::PRIVATE_ITEM),
        ("return g::Point { at: X };", codes::PRIVATE_ITEM),
    ] {
        let library = format!("{IMPORTED} fn f(X: g::Point) -> g::Point {{ {body} }}");
        let errors = with_helpers(&library, &root);
        assert_eq!(errors[0].1.code, code, "{body}: {errors:?}");
    }
}

#[test]
fn m21_the_types_of_two_curves_never_mix() {
    let root = alice("let y = h::mask(x, 1);");
    let errors = with_helpers(&IMPORTED.replace("ristretto255", "secp256k1"), &root);
    let [(_, error), ..] = &errors[..] else {
        panic!("accepted")
    };
    assert_eq!(error.code, codes::FIELD_MISMATCH);
    for curve in ["ristretto255", "secp256k1"] {
        assert!(error.message.contains(curve), "{error:?}");
    }
}

#[test]
fn a_property_never_samples_the_coordinates_of_a_point() {
    let source = format!(
        "struct Pair {{ a: Point, b: u8 }}
        property scalars(x: Scalar) {{ assert x * G == G * x; }}
        property points(X: Point) {{ assert X == X; }}
        property pairs(p: Pair) {{ assert p.a == p.a; }} {}",
        protocol(LINE, "role Alice {}")
    );
    let checked = load(&source).checked.unwrap();
    let refused =
        (checked.properties.iter()).map(|p| Sampler::new(&checked.program, &p.params).is_err());
    assert_eq!(refused.collect::<Vec<_>>(), [false, true, true]);
}

#[test]
fn operators_on_points_and_scalars_have_one_type() {
    for (ty, values) in [
        (
            "Point",
            &[
                "G",
                "X + Y",
                "X - Y",
                "-X",
                "x * X",
                "X * x",
                "2 * X",
                "X * 2",
                "-2 * G",
                "(1 + 2) * G",
                "(x + 1) * G",
                "inv(2) * G",
                "X * inv(x)",
                "-(X + Y) * x",
                "2 * (X + G)",
                "X - 2 * Y + G",
                "[X, Y][0] * 2 - [G; 2][1]",
            ][..],
        ),
        (
            "bool",
            &[
                "X == Y",
                "X != Y",
                "G == X",
                "X + Y == 5 * G",
                "x == 2",
                "X == Y && x != 0",
            ],
        ),
        (
            "Scalar",
            &[
                "5",
                "-1",
                "x + 1",
                "1 + x",
                "x * x - 3",
                "x / 2",
                "inv(x)",
                "inv(2)",
                "inv(-1)",
            ],
        ),
    ] {
        for value in values {
            let source = alice(&format!("let r: {ty} = {value};"));
            assert_eq!(found(&source), [], "{value}");
            assert_eq!(found(&source.replace(LINE, SECP256K1)), [], "{value}");
        }
    }
    for ty in ["Point", "Scalar", "bool"] {
        for (value, other) in [("X + Y", "Point"), ("x + x", "Scalar"), ("X == Y", "bool")] {
            let errors = errors(&alice(&format!("let r: {ty} = {value};")));
            assert_eq!(errors.is_empty(), ty == other, "{value}: {errors:?}");
        }
    }
    let role = "let r = random(Scalar); let R: Point = r * G;";
    assert_eq!(found(&alice(role)), []);
}

#[test]
fn an_operator_without_a_meaning_on_a_point_is_refused_at_its_site() {
    for (value, at) in [
        ("X * Y", "X * Y"),
        ("X * G", "X * G"),
        ("X < Y", "X < Y"),
        ("X >= Y", "X >= Y"),
        ("X / x", "X / x"),
        ("5 / X", "5 / X"),
        ("X % x", "X % x"),
        ("X & Y", "X & Y"),
        ("X ^ Y", "X ^ Y"),
        ("X << 1", "X << 1"),
        ("X +% Y", "X +% Y"),
        ("X && Y", "X && Y"),
        ("X + x", "x"),
        ("x + X", "x"),
        ("X - 1", "1"),
        ("X == x", "x"),
        ("x == X", "x"),
        ("X != 0", "0"),
        ("X == true", "true"),
        ("[X] == [Y]", "[X] == [Y]"),
        ("[X] != [Y]", "[X] != [Y]"),
        ("[[X]] == [[Y]]", "[[X]] == [[Y]]"),
        ("!X", "!X"),
        ("inv(X)", "X"),
        ("inv(2u8)", "2u8"),
    ] {
        let source = alice(&format!("let r = {value};"));
        let expected = [(Stage::Type, codes::TYPE_MISMATCH, at)];
        assert_eq!(found(&source), expected, "{value}");
        let twin = source.replace(LINE, SECP256K1);
        assert_eq!(found(&twin), expected, "{value}");
    }
    for (value, code, at) in [
        ("X * 2u8", codes::FIELD_MISMATCH, "2u8"),
        ("2u64 * X", codes::FIELD_MISMATCH, "2u64"),
        ("x + 1u8", codes::FIELD_MISMATCH, "x + 1u8"),
        ("x < 2", codes::FIELD_OPERATOR, "x < 2"),
        ("random(Point)", codes::UNSUPPORTED, "Point"),
    ] {
        let errors = found(&alice(&format!("let r = {value};")))
            .iter()
            .map(|(_, code, at)| (*code, at.to_string()))
            .collect::<Vec<_>>();
        assert_eq!(errors, [(code, at.to_string())], "{value}");
    }
}

#[test]
fn a_point_shows_none_of_its_coordinates() {
    for value in [
        "X.at",
        "G.at",
        "(X + Y).x",
        "Point { at: 1 }",
        "Point { at: X }",
        "Point {}",
    ] {
        let source = alice(&format!("let r = {value};"));
        let errors = errors(&source);
        let [(Stage::Resolve, error)] = &errors[..] else {
            panic!("{value}: {errors:?}")
        };
        assert_eq!(error.code, codes::PRIVATE_ITEM, "{value}");
        let start = source.rfind(&format!("{value};")).unwrap();
        let value = start..start + value.len();
        assert!(value.contains(&error.span.start), "{error:?}");
        assert_eq!(error.span.end, value.end, "{error:?}");
    }
}

#[test]
fn the_inverse_of_a_literal_zero_is_refused() {
    for operand in ["0", "-0", "-(-0)", "(0)"] {
        let source = alice(&format!("let r = inv({operand});"));
        let expected = [(Stage::Type, codes::INV_ZERO, operand)];
        assert_eq!(found(&source), expected, "{operand}");
    }
    let nested = alice("let r = 2 * X + inv(0) * G;");
    assert_eq!(found(&nested), [(Stage::Type, codes::INV_ZERO, "0")]);

    let own = "field F = 7; protocol P { role Alice { let x: F = 3; let y = inv(x); } }";
    assert_eq!(found(own), []);
}

#[test]
fn messages_use_the_names_of_the_program() {
    for (value, words) in [
        ("X + x", ["`Point`", "`Scalar`"]),
        ("X - 1", ["`Point`", "`u64`"]),
        ("[X] == [Y]", ["`[Point; 1]`", "equality"]),
        ("X * 2u8", ["`Scalar`", "`u8`"]),
        ("inv(X)", ["`inv`", "`Point`"]),
        ("X.at", ["`Point`", "private"]),
        ("random(Point)", ["`Point`", "draw"]),
        ("Scalar::nope(1u256)", ["`nope`", "`Scalar`"]),
        ("Scalar::reduce(1i8)", ["`u256`", "`i8`"]),
        (
            "x + 115792089237316195423570985008687907852837564279074904382605163141518161494337",
            ["`Scalar`", "modulus"],
        ),
    ] {
        let source = alice(&format!("let r = {value};"));
        for source in [source.replace(LINE, SECP256K1), source] {
            let errors = errors(&source);
            let [(_, d)] = &errors[..] else {
                panic!("{value}: {errors:?}")
            };
            for word in words {
                assert!(d.message.contains(word), "{value}: {d:?}");
            }
            let notes = d.notes.iter().map(|(note, _)| note);
            for text in notes.chain(&d.help).chain([&d.message]) {
                assert!(!text.contains("std/"), "{value}: {text}");
            }
        }
    }
}

#[test]
fn c112_names_in_diffie_hellman_keep_their_sites() {
    assert_eq!(found(DIFFIE_HELLMAN), []);
    for (from, to, expected) in [
        (
            "assert Alice.left ==",
            "assert left ==",
            (Stage::Resolve, codes::UNKNOWN_NAME, "left"),
        ),
        (
            "assert Alice.left ==",
            "assert Alice.missing ==",
            (Stage::Resolve, codes::UNKNOWN_NAME, "Alice.missing"),
        ),
        (
            "let right = b * A;",
            "let right = Alice.a * A;",
            (Stage::Effects, codes::EFFECT, "Alice.a"),
        ),
        (
            "verify {",
            "verify Alice { assert Alice.left == left; } verify {",
            (Stage::Effects, codes::EFFECT, "Alice.left"),
        ),
    ] {
        let source = DIFFIE_HELLMAN.replace(from, to);
        assert_eq!(found(&source), [expected], "{to}");
        let start = source.find(to).unwrap();
        let start = start + to.find(expected.2).unwrap();
        assert_eq!(errors(&source)[0].1.span.start, start, "{to}");
    }
}

#[test]
fn group_values_are_type_arguments() {
    let source = |body: &str| {
        format!(
            "struct Nest<T> {{ inner: T }}
struct Proof<A, B> {{ commitment: A, response: B }}
fn id<T>(x: T) -> T {{ return x; }}
fn last<T, const N: usize>(xs: [T; N]) -> T {{ return xs[N - 1]; }}
fn open<A, B>(p: Proof<A, B>) -> A {{ return p.commitment; }}
{}",
            alice(body)
        )
    };
    for body in [
        "let a: Point = id(x * G); let b: Point = id(G * x); let c: Scalar = id(x * x);",
        "let a: Point = id(X + Y); let b: Point = id(-X); let c = id::<Point>(X) == X;",
        "let a: Point = last([X, Y, x * G]); let b: Scalar = last([x, 3]);",
        "let p = Proof { commitment: x * G, response: x }; let a: Point = open(p);",
        "let p: Proof<Point, Scalar> = Proof { commitment: Y, response: 1 };",
        "let n = Nest { inner: X }; let a = n.inner == X;",
        "let a = Nest { inner: x } == Nest { inner: 5 };",
        "let ps: Vec<Point, 2> = Vec::empty(); let a: Point = ps[0] + X;",
        "let xs: Vec<Scalar, 2> = Vec::empty(); let a: Point = xs[0] * G; let b = xs == xs;",
    ] {
        let source = source(body);
        assert_eq!(found(&source), [], "{source}");
    }
    for (body, code, site) in [
        (
            "let a: Scalar = id(x * G);",
            codes::TYPE_MISMATCH,
            "id(x * G)",
        ),
        (
            "let a = Nest { inner: X }.inner.x;",
            codes::PRIVATE_ITEM,
            "Nest { inner: X }.inner.x",
        ),
        (
            "let a = Nest { inner: X } == Nest { inner: Y };",
            codes::TYPE_MISMATCH,
            "Nest { inner: X } == Nest { inner: Y }",
        ),
        (
            "let a = [Nest { inner: [X] }] != [Nest { inner: [Y] }];",
            codes::TYPE_MISMATCH,
            "[Nest { inner: [X] }] != [Nest { inner: [Y] }]",
        ),
        (
            "let ps: Vec<Point, 2> = Vec::empty(); let a = ps == ps;",
            codes::TYPE_MISMATCH,
            "ps == ps",
        ),
        (
            "let a = Option::Some(X) == Option::None;",
            codes::TYPE_MISMATCH,
            "Option::Some(X) == Option::None",
        ),
    ] {
        let source = source(body);
        assert_eq!(found(&source)[0].1, code, "{source}");
        assert_eq!(found(&source)[0].2, site, "{source}");
    }
}

#[test]
fn the_suites_without_a_group_cannot_be_imported() {
    let library = "import \"std/groups/none.mb\" as g;
        pub fn f(k: g::Scalar) -> bool { return true; }";
    let errors = with_helpers(library, "test \"t\" { assert true; }");
    let codes: Vec<_> = errors.iter().map(|(_, d)| d.code).collect();
    assert_eq!(codes, [codes::UNSUPPORTED]);
}
