use milkybar_lang::ir::{Expr, Stmt};
use milkybar_lang::preview::{Caller, Checked, Loaded, check};
use milkybar_lang::property::{Domain, Sampler};
use milkybar_lang::{Diagnostic, InterpOptions, Outcome, Span, codes, module, run_tests, secrecy};

type Files<'a> = &'a [(&'a str, &'a str)];

fn load(files: Files) -> Loaded {
    check(files[0].0, |path| {
        let file = files.iter().find(|(name, _)| *name == path);
        file.map(|(_, text)| text.to_string())
            .or_else(|| module::std_file(path))
    })
}

fn accepts(source: &str) -> Checked {
    let checked = load(&[("main.mb", source)]).checked;
    checked.unwrap_or_else(|errors| panic!("{source}: {errors:?}"))
}

fn text(source: &str, span: Span) -> &str {
    &source[span.start..span.end]
}

fn rejects_files(files: Files, code: &str, site: &str, message: &str) -> Diagnostic {
    let source = files[0].1;
    let errors = load(files).checked.expect_err(source);
    let [error] = &errors[..] else {
        panic!("expected one error for {source}: {errors:?}");
    };
    assert_eq!(error.code, code, "{source}: {error:?}");
    assert_eq!(text(source, error.span), site, "{source}: {error:?}");
    assert!(error.message.contains(message), "{source}: {error:?}");
    error.clone()
}

fn rejects(source: &str, code: &str, site: &str, message: &str) -> Diagnostic {
    rejects_files(&[("main.mb", source)], code, site, message)
}

const ELEMENT: &str = "import \"std/algebra.mb\" as algebra;
field P = 23u256;
field Zq = 11u256;
opaque struct Element { value: P }
impl algebra::Equal for Element {
    fn equal(a: Self, b: Self) -> bool { return a.value == b.value; }
}
impl algebra::Additive for Element {
    fn zero() -> Self { return Element { value: 1 }; }
    fn add(a: Self, b: Self) -> Self { return Element { value: a.value * b.value }; }
}
impl algebra::AdditiveGroup for Element {
    fn neg(a: Self) -> Self { return Element { value: pow(a.value, 10u256) }; }
}
impl algebra::Module for Element {
    type Scalar = Zq;
    fn scale(k: Self::Scalar, x: Self) -> Self {
        return Element { value: pow(x.value, Zq::value(k)) };
    }
}
";

#[test]
fn c65_a_module_needs_the_group_that_its_trait_requires() {
    accepts(ELEMENT);
    let group = "impl algebra::AdditiveGroup for Element {
    fn neg(a: Self) -> Self { return Element { value: pow(a.value, 10u256) }; }
}
";
    let error = rejects(
        &ELEMENT.replace(group, ""),
        codes::MISSING_IMPL,
        "algebra::Module",
        "`Element` does not implement `std/algebra.mb::AdditiveGroup`",
    );
    assert_eq!(error.notes[0].0, "in `<Element as std/algebra.mb::Module>`");
}

const SHOW: &str = "import \"std/residue.mb\" as residue;
trait Show { fn show(x: Self) -> u64; }
impl<const M: nat> Show for residue::Residue<M> { fn show(x: Self) -> u64 { return 1; } }
";

#[test]
fn c66_two_implementations_may_not_fit_one_type() {
    accepts(SHOW);
    let twelve = "residue::Residue<12>";
    let source =
        format!("{SHOW}impl Show for {twelve} {{ fn show(x: Self) -> u64 {{ return 2; }} }}");
    let error = rejects(&source, codes::IMPL_OVERLAP, twelve, "overlap");
    let (_, other) = &error.notes[0];
    assert_eq!(text(&source, other.unwrap()), "residue::Residue<M>");
    let source = "import \"std/algebra.mb\" as algebra;
trait Show { fn show(x: Self) -> u64; }
impl<T: algebra::Ring> Show for T { fn show(x: Self) -> u64 { return 1; } }";
    let error = rejects(source, codes::IMPL_TYPE, "T", "cannot have an `impl`");
    assert_eq!(error.span.start, source.rfind("for T").unwrap() + 4);
}

const DEPTH: &str = "trait Depth { fn depth() -> u64; }
struct Leaf {}
struct Nest<T> { inner: T }
fn deeper<U: Depth>() -> u64 { return U::depth(); }
impl Depth for Leaf { fn depth() -> u64 { return 0; } }
impl<T: Depth> Depth for Nest<T> { fn depth() -> u64 { return 1 + T::depth(); } }
type Two = Nest<Nest<Leaf>>;
test \"smaller instances terminate\" { assert(Two::depth() == 2); }
";

#[test]
fn c67_growing_instances_stop_at_the_nesting_limit() {
    accepts(DEPTH);
    let growing = DEPTH.replace("1 + T::depth()", "deeper::<Nest<Nest<T>>>()");
    let message = "nested more than 64 levels deep";
    let error = rejects(&growing, codes::LIMIT, "Two::depth()", message);
    let deepest = format!("`{}Leaf{}`", "Nest<".repeat(65), ">".repeat(65));
    assert!(error.message.starts_with(&deepest), "{error:?}");
}

#[test]
fn c69_an_opaque_type_has_no_equality_of_its_own() {
    let source = "opaque struct Key { v: u64 }
fn same(a: Key, b: Key) -> bool { return a == b; }";
    let error = rejects(source, codes::TYPE_MISMATCH, "a == b", "equality");
    assert!(error.help.is_some_and(|help| help.contains("opaque")));
    for holder in ["[Key; 2]", "Pair"] {
        let source = format!(
            "opaque struct Key {{ v: u64 }}
struct Pair {{ k: Key }}
fn same(a: {holder}, b: {holder}) -> bool {{ return a == b; }}"
        );
        rejects(&source, codes::TYPE_MISMATCH, "a == b", "equality");
    }
    let source = "import \"std/algebra.mb\" as algebra;
impl algebra::Additive for u64 {
    fn zero() -> Self { return 0; }
    fn add(a: Self, b: Self) -> Self { return a; }
}";
    let message = "declares neither `std/algebra.mb::Additive` nor `u64`";
    rejects(source, codes::IMPL_OWNER, "algebra::Additive", message);
}

#[test]
fn a_part_without_equality_leaves_the_whole_without_one() {
    let head = "import \"std/algebra.mb\" as algebra;
opaque struct Key { v: u8 }
struct Held { k: Key }
fn same<T: algebra::Equal>(a: T) -> bool { return T::equal(a, a); }\n";
    for ty in ["Key", "Held"] {
        for call in [format!("{ty}::equal(x, x)"), "same(x)".to_string()] {
            let source = format!("{head}fn f(x: {ty}) -> bool {{ return {call}; }}");
            let message = format!("`{ty}` does not implement");
            rejects(&source, codes::MISSING_IMPL, &call, &message);
        }
    }
}

#[test]
fn c68_an_operator_needs_its_interface_at_the_definition() {
    let accepts_with = |product: &str| {
        format!(
            "{ELEMENT}fn accepts<T: algebra::Module + algebra::Equal>(
    g: T, key: T, nonce: T, c: T::Scalar, s: T::Scalar
) -> bool {{ return s * g == nonce + {product}; }}"
        )
    };
    accepts(&accepts_with("c * key"));
    rejects(
        &accepts_with("nonce * key"),
        codes::TYPE_MISMATCH,
        "nonce * key",
        "`*` is not defined on `T`, which does not implement `Semiring`",
    );
    for (bound, body, message) in [
        ("Semiring", "x - x", "does not implement `AdditiveGroup`"),
        ("Semiring", "-x", "does not implement `AdditiveGroup`"),
        ("Ring", "x / x", "does not implement `Field`"),
        (
            "Ring",
            "2 * x",
            "`*` is not defined on an integer literal and `T`",
        ),
        (
            "Module",
            "x * 2",
            "`*` is not defined on `T` and an integer literal",
        ),
        ("Module", "x * 2u8", "`*` is not defined on `T` and `u8`"),
    ] {
        let source = format!(
            "import \"std/algebra.mb\" as algebra;
fn f<T: algebra::{bound}>(x: T) -> T {{ return {body}; }}"
        );
        rejects(&source, codes::TYPE_MISMATCH, body, message);
    }
}

#[test]
fn an_operator_on_a_declared_type_converts_nothing() {
    let body = |body: &str| {
        format!("{ELEMENT}fn f(p: Element, q: Element, k: Zq) -> Element {{ return {body}; }}")
    };
    for accepted in [
        "p + q",
        "p - q",
        "-p",
        "k * p",
        "p * k",
        "2 * p",
        "p * -2",
        "k * k * p",
    ] {
        accepts(&body(accepted));
    }
    for refused in ["p + 1", "1 + p"] {
        rejects(
            &body(refused),
            codes::TYPE_MISMATCH,
            "1",
            "expected `Element`",
        );
    }
    for refused in ["p + k", "k - p"] {
        rejects(
            &body(refused),
            codes::FIELD_MISMATCH,
            "k",
            "`Element` and `Zq`",
        );
    }
    for refused in ["p * q", "p / q", "3u8 * p", "(1 + 2) * p"] {
        rejects(
            &body(refused),
            codes::TYPE_MISMATCH,
            refused,
            "is not defined on",
        );
    }
    for refused in ["p % q", "p +% q", "p & q", "p << 1u8"] {
        let errors = load(&[("main.mb", &body(refused))])
            .checked
            .expect_err(refused);
        assert_eq!(
            errors[0].code,
            codes::TYPE_MISMATCH,
            "{refused}: {errors:?}"
        );
    }
    let bytes = "import \"std/algebra.mb\" as algebra;
fn f(a: Bytes<2>) -> Bytes<2> { return a + a; }";
    rejects(bytes, codes::TYPE_MISMATCH, "a + a", "integer operands");
    let plain = "struct Plain { v: u8 }
fn f(a: Plain) -> Plain { return a + a; }";
    rejects(plain, codes::TYPE_MISMATCH, "a + a", "integer operands");
}

#[test]
fn a_product_of_two_types_that_scale_each_other_is_refused() {
    let ring = |name: &str, scalar: &str| {
        format!(
            "opaque struct {name} {{ v: i16 }}
impl algebra::Additive for {name} {{
    fn zero() -> Self {{ return {name} {{ v: 0 }}; }}
    fn add(a: Self, b: Self) -> Self {{ return {name} {{ v: a.v + b.v }}; }}
}}
impl algebra::AdditiveGroup for {name} {{ fn neg(a: Self) -> Self {{ return {name} {{ v: -a.v }}; }} }}
impl algebra::Semiring for {name} {{
    fn one() -> Self {{ return {name} {{ v: 1 }}; }}
    fn mul(a: Self, b: Self) -> Self {{ return {name} {{ v: a.v * b.v }}; }}
}}
impl algebra::Ring for {name} {{}}
impl algebra::Module for {name} {{
    type Scalar = {scalar};
    fn scale(k: Self::Scalar, x: Self) -> Self {{ return {name} {{ v: k.v * x.v }}; }}
}}
"
        )
    };
    let source = |body: &str| {
        format!(
            "import \"std/algebra.mb\" as algebra;\n{}{}fn f(a: A, b: B) -> A {{ return {body}; }}",
            ring("A", "B"),
            ring("B", "A")
        )
    };
    accepts(&source("a * a + A::scale(b, a)"));
    let error = rejects(
        &source("a * b"),
        codes::TYPE_MISMATCH,
        "a * b",
        "`*` is not defined on `A` and `B`",
    );
    assert!(
        error
            .help
            .is_some_and(|help| help.contains("scalar of the other"))
    );
}

#[test]
fn a_call_that_an_operator_makes_is_a_call_of_its_function() {
    let source = format!(
        "{ELEMENT}fn f(p: Element, q: Element) -> bool {{ return p + q == q; }}
fn g(p: [Element; 2]) -> bool {{ return p == p; }}
fn h(p: [Element; 2]) -> bool {{ return p != p; }}"
    );
    let checked = accepts(&source);
    let mut found: Vec<_> = (checked.calls.iter())
        .filter(|call| call.span.end <= source.len())
        .map(|call| {
            (
                text(&source, call.span),
                &*checked.functions[call.target.0].name,
            )
        })
        .collect();
    found.retain(|(site, _)| site.contains("==") || site.contains("!=") || *site == "p + q");
    found.sort_unstable();
    assert_eq!(
        found,
        [
            ("p != p", "equal"),
            ("p + q", "add"),
            ("p + q == q", "equal"),
            ("p == p", "equal")
        ]
    );
    let recursive = source.replace("a.value == b.value", "a == b");
    let errors = load(&[("main.mb", &recursive)]).checked.unwrap_err();
    assert_eq!(errors[0].code, codes::RECURSION, "{errors:?}");
}

#[test]
fn an_implementation_has_the_items_of_its_trait() {
    let shape = "import \"std/algebra.mb\" as algebra;
trait Shape { type Side: algebra::Ring; const SIDES: usize; fn side(x: Self) -> Self::Side; }
struct Square { a: i16 }
";
    let good = "type Side = i16; const SIDES: usize = 4; fn side(x: Self) -> i16 { return x.a; }";
    let source = |items: &str| format!("{shape}impl Shape for Square {{ {items} }}");
    accepts(&source(good));
    for (old, new, site, message) in [
        (
            "type Side = i16;",
            "",
            "Shape",
            "associated type `Side` of `Shape` is missing",
        ),
        (
            "const SIDES: usize = 4;",
            "",
            "Shape",
            "constant `SIDES` of `Shape` is missing",
        ),
        (
            "fn side(x: Self) -> i16 { return x.a; }",
            "",
            "Shape",
            "function `side` of `Shape`",
        ),
        ("usize = 4;", "nat = 4;", "SIDES", "another kind"),
        (
            "type Side",
            "type Top = u8; type Side",
            "Top",
            "declares no associated type `Top`",
        ),
        (
            "(x: Self) -> i16",
            "(x: Self) -> u16",
            "side",
            "has `u16` where the trait has `i16`",
        ),
        ("(x: Self)", "(x: secret Self)", "x", "has `secret Square`"),
        (
            "(x: Self)",
            "(x: Self, y: Self)",
            "side",
            "2 parameter(s) and the trait declares 1",
        ),
        (
            "side(x",
            "side<T>(x",
            "side",
            "parameters or a `where` of its own",
        ),
    ] {
        rejects(
            &source(&good.replace(old, new)),
            codes::IMPL_ITEMS,
            site,
            message,
        );
    }
    let twice = good.replace("type Side", "type Side = i8; type Side");
    rejects(&source(&twice), codes::DUPLICATE, "Side", "twice");
    let wrong = good.replace("i16", "u16").replace("return x.a", "return 1");
    let message = "`u16` does not implement `std/algebra.mb::Ring`";
    rejects(&source(&wrong), codes::MISSING_IMPL, "Side", message);
    let negative = good.replace("= 4", "= 4 - 5");
    rejects(&source(&negative), codes::OUT_OF_RANGE, "SIDES", "-1");
}

#[test]
fn an_implementation_belongs_to_the_module_of_the_type_or_the_trait() {
    let library = "pub trait Tag { fn tag() -> u64; }
pub struct Item {}
pub trait Own { fn own() -> u64; }
impl Own for Item { fn own() -> u64 { return 1; } }";
    let head = "import \"lib.mb\" as lib;\n";
    for (items, refused) in [
        (
            "struct Mine {} impl lib::Tag for Mine { fn tag() -> u64 { return 1; } }",
            None,
        ),
        (
            "trait T {} impl T for lib::Item {} impl T for u8 {} impl T for Option<u8> {}",
            None,
        ),
        (
            "impl lib::Tag for lib::Item { fn tag() -> u64 { return 1; } }",
            Some(("lib::Tag", "declares neither")),
        ),
        (
            "type Mine = lib::Item; impl lib::Tag for Mine { fn tag() -> u64 { return 1; } }",
            Some(("lib::Tag", "declares neither")),
        ),
        (
            "impl lib::Item { fn f() -> u64 { return 1; } }",
            Some(("lib::Item", "does not declare")),
        ),
        (
            "impl u64 { fn f() -> u64 { return 1; } }",
            Some(("u64", "does not declare")),
        ),
    ] {
        let source = format!("{head}{items}");
        let files = [("main.mb", source.as_str()), ("lib.mb", library)];
        match refused {
            None => assert!(load(&files).checked.is_ok(), "{items}"),
            Some((site, message)) => {
                rejects_files(&files, codes::IMPL_OWNER, site, message);
            }
        }
    }
}

#[test]
fn the_language_keeps_its_own_implementations() {
    let add = "{ fn zero() -> Self { return 0; } fn add(a: Self, b: Self) -> Self { return a; } }";
    let head = "import \"std/algebra.mb\" as algebra;\nfield F = 17u256;\n";
    let source = format!("{head}impl algebra::Additive for F {add}");
    rejects(&source, codes::IMPL_OVERLAP, "F", "overlap");
    let equal = "{ fn equal(a: Self, b: Self) -> bool { return true; } }";
    let source = format!("{head}struct P {{ x: F }} impl algebra::Equal for P {equal}");
    let message = "the language already compares `P`";
    rejects(&source, codes::IMPL_OVERLAP, "algebra::Equal", message);
    let source = format!(
        "{head}opaque struct P {{ x: F }} impl algebra::PrimeField for P {{ const MODULUS: nat = 17;
         fn value(a: Self) -> UInt<word_bits(Self::MODULUS)> {{ return 1; }} }}"
    );
    rejects(
        &source,
        codes::IMPL_OWNER,
        "algebra::PrimeField",
        "only the language",
    );
    let source = "trait T {} impl T for field {}";
    rejects(source, codes::UNKNOWN_NAME, "field", "unknown type `field`");
}

#[test]
fn the_form_of_an_implementing_type_keeps_selection_finite() {
    let head = "trait T {}\nstruct V<const N: usize> { x: [u8; N] }\nstruct W<A> { a: A }\n";
    for (item, code, site, message) in [
        (
            "impl<const N: usize> T for V<N + 1> {}",
            codes::IMPL_TYPE,
            "V<N + 1>",
            "neither",
        ),
        (
            "impl<A> T for V<3> {}",
            codes::IMPL_TYPE,
            "A",
            "does not use the parameter `A`",
        ),
        (
            "impl T for [u8; 3] {}",
            codes::IMPL_TYPE,
            "[u8; 3]",
            "cannot have",
        ),
        (
            "impl T for Checked<u8> {}",
            codes::IMPL_TYPE,
            "Checked<u8>",
            "cannot have",
        ),
        (
            "impl T for W<u8> {} impl<A> T for W<A> {}",
            codes::IMPL_OVERLAP,
            "W<A>",
            "overlap",
        ),
        (
            "impl<A> T for W<W<A>> {} impl<B> T for W<B> {}",
            codes::IMPL_OVERLAP,
            "W<B>",
            "overlap",
        ),
        (
            "impl<const N: usize> V<N> { fn a() -> u64 { return 1; } }
             impl V<3> { fn a() -> u64 { return 2; } }",
            codes::IMPL_OVERLAP,
            "a",
            "defined twice",
        ),
    ] {
        rejects(&format!("{head}{item}"), code, site, message);
    }
    accepts(
        &format!(
            "{head}impl T for V<2> {{}} impl T for V<3> {{}} impl T for W<u8> {{}}
         impl T for W<W<u8>> {{}} impl<A> T for W<V<4>> where 1 < 2 {{}}"
        )
        .replace("impl<A> T for W<V<4>>", "impl T for W<V<4>>"),
    );
}

#[test]
fn a_header_does_not_see_the_parameters_of_a_caller() {
    let source = |argument: &str, length: u64| {
        format!(
            "const N: usize = 2;
struct V<const M: usize> {{ x: [u8; M] }}
trait Size {{ fn size(x: Self) -> u64; }}
impl Size for V<N> {{ fn size(x: Self) -> u64 {{ return N; }} }}
fn f<const N: usize>(x: V<{argument}>) -> u64 {{ return Size::size(x); }}
fn g() -> u64 {{ return f::<3>(V {{ x: [0; {length}] }}); }}"
        )
    };
    let message = "`V<N>` does not implement `Size`";
    rejects(
        &source("N", 3),
        codes::MISSING_IMPL,
        "Size::size(x)",
        message,
    );
    accepts(&source("2", 2));
}

#[test]
fn a_question_that_needs_its_own_answer_is_an_error() {
    for (source, site) in [
        ("trait A: B {}\ntrait B: A {}", "A"),
        ("trait A { type X: A; }", "A"),
        (
            "trait A { type X; }\nstruct S {}\nimpl A for S { type X = Self::X; }",
            "X",
        ),
        (
            "trait A { const N: nat; }\nstruct S {}\nimpl A for S { const N: nat = Self::N; }",
            "N",
        ),
        (
            "trait D { fn d() -> u64; }
struct L {}
fn go<U: D>() -> u64 { return U::d(); }
impl D for L { fn d() -> u64 { return go::<L>(); } }",
            "d",
        ),
    ] {
        let errors = load(&[("main.mb", source)]).checked.expect_err(source);
        assert_eq!(
            (errors.len(), errors[0].code),
            (1, codes::RECURSION),
            "{errors:?}"
        );
        if site != "d" {
            assert_eq!(text(source, errors[0].span), site);
        }
    }
    let source = "trait A { type X; }\nfn f<T: A<X = U>, U>(x: T) -> u64 { return 1; }";
    rejects(
        source,
        codes::UNKNOWN_NAME,
        "X",
        "`U` is not declared before",
    );
}

#[test]
fn a_definition_uses_only_its_bounds() {
    let head = "import \"std/algebra.mb\" as algebra;\nfield F = 17u256;\nfield G = 17u256;\n";
    for (item, code, site) in [
        (
            "fn f<T>(x: T) -> T { return T::add(x, x); }",
            codes::UNKNOWN_NAME,
            "T::add(x, x)",
        ),
        (
            "fn f<T: algebra::Additive>(x: T) -> T { return T::neg(x); }",
            codes::UNKNOWN_NAME,
            "T::neg(x)",
        ),
        (
            "fn g<T: algebra::Additive>(x: T) -> T { return x; } fn f<T>(x: T) -> T { return g(x); }",
            codes::MISSING_IMPL,
            "g(x)",
        ),
        (
            "fn f<T: algebra::Module>(k: F, x: T) -> T { return T::scale(k, x); }",
            codes::FIELD_MISMATCH,
            "k",
        ),
        (
            "fn f<T: algebra::Module<Scalar = F>>(k: G, x: T) -> T { return T::scale(k, x); }",
            codes::FIELD_MISMATCH,
            "k",
        ),
        (
            "fn f<T: algebra::Additive<Scalar = F>>(x: T) -> T { return x; }",
            codes::UNKNOWN_NAME,
            "Scalar",
        ),
        (
            "fn f<T: F>(x: T) -> T { return x; }",
            codes::UNKNOWN_NAME,
            "F",
        ),
    ] {
        rejects(&format!("{head}{item}"), code, site, "");
    }
    accepts(&format!(
        "{head}fn f<T: algebra::Module<Scalar = F>>(k: F, x: T) -> T {{ return T::scale(k, x); }}
         fn g<T: algebra::Module<Scalar: algebra::PrimeField>>(x: T, k: T::Scalar) -> bool {{
             return T::Scalar::equal(T::Scalar::one(), k);
         }}"
    ));
}

#[test]
fn a_failed_bound_names_the_use_and_the_definition() {
    let source = "import \"std/algebra.mb\" as algebra;
fn zero<T: algebra::Additive>() -> T { return T::zero(); }
fn f() -> bool { return zero(); }";
    let message = "`bool` does not implement `std/algebra.mb::Additive`";
    let error = rejects(source, codes::MISSING_IMPL, "zero()", message);
    let (note, at) = &error.notes[0];
    assert_eq!(note, "in `zero<bool>`");
    assert_eq!(text(source, at.unwrap()), "algebra::Additive");
    let source = "trait Big { fn big() -> bool; }
struct W<const N: usize> {}
impl<const N: usize> Big for W<N> where N >= 2 { fn big() -> bool { return true; } }
type One = W<1>;
fn f() -> bool { return One::big(); }";
    rejects(source, codes::UNSATISFIED, "One::big()", "1 >= 2");
}

const LIBRARY: &str = "import \"std/algebra.mb\" as algebra;
pub opaque struct Key { v: u64 }
impl Key {
    pub fn new(v: u64) -> Self { return Key { v: v }; }
    fn hidden() -> u64 { return 1; }
}
pub trait Tag { fn tag(x: Self) -> u64; }
impl Tag for Key { fn tag(x: Self) -> u64 { return x.v; } }
trait Internal { fn internal() -> u64; }
impl Internal for Key { fn internal() -> u64 { return Self::hidden(); } }
fn here() -> u64 { return Key::internal(); }
";

#[test]
fn c164_a_name_finds_the_functions_that_its_module_may_use() {
    fn files(source: &str) -> [(&str, &str); 2] {
        [("main.mb", source), ("lib.mb", LIBRARY)]
    }
    let head = "import \"lib.mb\" as lib;\n";
    let known = format!(
        "{head}type K = lib::Key;
fn f(k: K) -> u64 {{ return K::tag(k) + lib::Key::tag(K::new(1)) + lib::Tag::tag(k); }}"
    );
    let checked = load(&files(&known)).checked.unwrap();
    let callers = checked.calls.iter().filter(|call| {
        let target = &checked.functions[call.target.0];
        target.name == "tag" && call.caller == Caller::Function("f".into())
    });
    assert_eq!(callers.count(), 3);
    for (call, code) in [
        ("lib::Key::internal()", codes::UNKNOWN_NAME),
        ("lib::Key::hidden()", codes::PRIVATE_ITEM),
        ("lib::Key::missing()", codes::UNKNOWN_NAME),
        ("lib::Internal::internal()", codes::PRIVATE_ITEM),
    ] {
        let source = format!("{head}fn f() -> u64 {{ return {call}; }}");
        rejects_files(&files(&source), code, call, "");
    }
    let two = "trait A { fn f() -> u64; }
trait B { fn f() -> u64; }
struct S {}
impl A for S { fn f() -> u64 { return 1; } }
impl B for S { fn f() -> u64 { return 2; } }
fn g() -> u64 { return S::f(); }";
    let error = rejects(two, codes::AMBIGUOUS_ITEM, "S::f()", "both `A` and `B`");
    assert_eq!(error.help.unwrap(), "name the trait, as in `A::f(..)`");
    let own = "impl S { fn f() -> u64 { return 3; } }";
    accepts(&format!("{two}\n{own}"));
}

#[test]
fn c164_the_signature_and_the_type_of_an_implementation_are_checked() {
    let head = "trait Seal { fn seal(x: secret Self) -> u64; }\n";
    let source = format!(
        "{head}struct S {{}} impl Seal for S {{ fn seal(x: Self) -> u64 {{ return 1; }} }}"
    );
    let message = "`seal` has `S` where the trait has `secret S`";
    rejects(&source, codes::IMPL_ITEMS, "x", message);
    let source =
        format!("{head}impl Seal for [u8; 3] {{ fn seal(x: secret Self) -> u64 {{ return 1; }} }}");
    rejects(
        &source,
        codes::IMPL_TYPE,
        "[u8; 3]",
        "cannot have an `impl`",
    );
}

#[test]
fn c165_only_its_module_sees_inside_an_opaque_type() {
    let head = "import \"lib.mb\" as lib;\n";
    for (item, site) in [
        (
            "fn f() -> lib::Key { return lib::Key { v: 1 }; }",
            "lib::Key { v: 1 }",
        ),
        (
            "const K: lib::Key = lib::Key { v: 1 };",
            "lib::Key { v: 1 }",
        ),
        ("fn f(k: lib::Key) -> u64 { return k.v; }", "k.v"),
        (
            "fn f(k: lib::Key) -> lib::Key { let mut l = k; l.v = 2; return l; }",
            "l.v",
        ),
    ] {
        let source = format!("{head}{item}");
        let files = [("main.mb", source.as_str()), ("lib.mb", LIBRARY)];
        rejects_files(&files, codes::PRIVATE_ITEM, site, "opaque `lib.mb::Key`");
    }
    for held in ["Key { v: 1 }", "[Key { v: 1 }; 2]"] {
        let source = format!(
            "opaque struct Key {{ v: u64 }}
protocol P {{ role A {{}} role B {{}} step s {{ A {{ let k = {held}; }} A -> B: k; }} }}"
        );
        rejects(&source, codes::UNSUPPORTED, "k", "opaque");
    }
    let sampled =
        accepts("opaque struct Key { v: u64 }\nproperty p(k: Key) { assert k.v == k.v; }");
    let params = &sampled.properties[0].params;
    assert!(Sampler::new(&sampled.program, params).is_err());
    assert!(Domain::new(params, &sampled.program.structs).is_err());
}

fn leaks(source: &str) -> Vec<(&'static str, String)> {
    let program = match load(&[("main.mb", source)]).checked {
        Ok(checked) => checked.program,
        Err(errors) => {
            let found = errors
                .iter()
                .map(|e| (e.code, text(source, e.span).to_string()));
            return found.collect();
        }
    };
    (secrecy::check(&program).iter())
        .map(|d| (d.code, text(source, d.span).to_string()))
        .collect()
}

#[test]
fn a_secret_keeps_its_label_through_a_trait() {
    let head = "trait Peek { fn peek(x: Self) -> u64; }
struct Plain { v: u64 }
struct Nosy { v: u64 }
struct Mute { v: u64 }
impl Peek for Plain { fn peek(x: Self) -> u64 { return x.v; } }
impl Peek for Nosy { fn peek(x: Self) -> u64 { if x.v == 1 { return 1; } return 0; } }
impl Peek for Mute { fn peek(x: Self) -> u64 { return 7; } }
fn through<T: Peek>(x: T) -> u64 { return T::peek(x); }
";
    let body = |ty: &str, call: &str| {
        format!(
            "{head}fn f(k: secret u64) -> u64 {{ let r = {call}({ty} {{ v: k }}); if r == 1 {{ return 1; }} return 0; }}"
        )
    };
    for call in ["through", "Peek::peek"] {
        let branch = [(codes::SECRET_BRANCH, "r == 1".to_string())];
        assert_eq!(leaks(&body("Plain", call)), branch, "{call}");
        let inside = (codes::SECRET_IN_CALLEE, format!("{call}(Nosy {{ v: k }})"));
        assert_eq!(leaks(&body("Nosy", call)), [inside], "{call}");
        assert_eq!(leaks(&body("Mute", call)), [], "{call}");
    }
}

#[test]
fn a_secret_keeps_its_label_through_an_operator() {
    let source = |body: &str| {
        format!(
            "import \"std/algebra.mb\" as algebra;
opaque struct Key {{ v: u64 }}
impl algebra::Equal for Key {{
    fn equal(a: Self, b: Self) -> bool {{ return a.v == b.v; }}
}}
impl algebra::Additive for Key {{
    fn zero() -> Self {{ return Key {{ v: 0 }}; }}
    fn add(a: Self, b: Self) -> Self {{ return Key {{ v: a.v ^ b.v }}; }}
}}
opaque struct Nosy {{ v: u64 }}
impl algebra::Equal for Nosy {{
    fn equal(a: Self, b: Self) -> bool {{ if a.v == b.v {{ return true; }} return false; }}
}}
fn sum<T: algebra::Additive>(a: T, b: T) -> T {{ return a + b; }}
fn f(k: secret Key, l: Key, n: secret Nosy, m: Nosy) -> u64 {{ {body} return 0; }}"
        )
    };
    let branch = |cond: &str| source(&format!("if {cond} {{ return 1; }}"));
    for cond in [
        "k == l",
        "[k, l] != [l, l]",
        "(k + l).v == 1",
        "sum(k, l).v == 1",
    ] {
        assert_eq!(
            leaks(&branch(cond)),
            [(codes::SECRET_BRANCH, cond.to_string())]
        );
        let open = branch(&cond.replace('k', "l"));
        assert_eq!(leaks(&open), [], "{cond}");
    }
    for held in ["k == l", "[k, l] == [l, k]"] {
        assert_eq!(leaks(&source(&format!("let same = {held};"))), [], "{held}");
    }
    for held in ["n == m", "[m, n] == [m, m]"] {
        let inside = (codes::SECRET_IN_CALLEE, held.to_string());
        assert_eq!(
            leaks(&source(&format!("let same = {held};"))),
            [inside],
            "{held}"
        );
    }
}

#[test]
fn a_leak_that_the_trait_allows_is_an_error_at_the_definition() {
    let source = "trait P { fn get(x: Self) -> u64; }
fn f<T: P>(x: secret T) -> u64 { if T::get(x) == 1 { return 1; } return 0; }";
    assert_eq!(
        leaks(source),
        [(codes::SECRET_BRANCH, "T::get(x) == 1".into())]
    );
    let source = "trait P { fn key() -> secret u64; }
fn f<T: P>() -> u64 { if T::key() == 1 { return 1; } return 0; }";
    assert_eq!(
        leaks(source),
        [(codes::SECRET_BRANCH, "T::key() == 1".into())]
    );
    let source = "trait P { fn log(x: public u64) -> u64; }
fn f<T: P>(k: secret u64, t: T) -> u64 { return T::log(k); }";
    assert_eq!(
        leaks(source),
        [(codes::SECRET_IN_CALLEE, "T::log(k)".into())]
    );
    let source = "trait P { fn open(x: secret Self) -> public u64; }
fn f<T: P>(x: secret T) -> u64 { if T::open(x) == 1 { return 1; } return 0; }";
    assert_eq!(leaks(source), []);
}

#[test]
fn a_public_result_of_an_implementation_is_checked_with_its_body() {
    let source = "trait P { fn open(x: secret Self) -> public u64; }
struct S { v: u64 }
impl P for S { fn open(x: secret Self) -> public u64 { return x.v; } }";
    assert_eq!(leaks(source), [(codes::SECRET_TO_PUBLIC, "x.v".into())]);
}

#[test]
fn a_rejection_is_found_through_a_trait() {
    let source = format!(
        "{DEPTH}trait Fail {{ fn fail() -> bool; }}
impl Fail for Leaf {{ fn fail() -> bool {{ assert(1u8 == 2); return true; }} }}
fn generic<T: Fail>() -> bool {{ return T::fail(); }}
fn calls() -> bool {{ return generic::<Leaf>(); }}"
    );
    let checked = accepts(&source);
    let rejects = |name: &str| {
        let function = checked.functions.iter().find(|f| f.name == name).unwrap();
        function.rejects.map(|at| text(&source, at))
    };
    assert_eq!(rejects("calls"), Some("assert(1u8 == 2)"));
    assert_eq!(rejects("generic"), Some("assert(1u8 == 2)"));
    assert_eq!(rejects("depth"), None);
    assert_eq!(rejects("deeper"), None);
    let calls = &checked.calls;
    let depths: Vec<_> = (calls.iter())
        .filter(|call| checked.functions[call.target.0].name == "depth")
        .collect();
    assert_eq!(depths.len(), 3, "{depths:?}");
    for (at, call) in calls.iter().enumerate() {
        assert!(!calls[..at].contains(call), "{call:?}");
    }
}

#[test]
fn c13_an_empty_sum_calls_zero_once() {
    let source = "import \"std/algebra.mb\" as algebra;
fn sum<T: algebra::Additive, const N: usize>(xs: [T; N]) -> T {
    let mut acc = T::zero();
    for i in 0..N { acc = T::add(acc, xs[i]); }
    return acc;
}
fn f() -> u8 { let none: [u8; 0] = []; return sum(none); }";
    let checked = accepts(source);
    let sum = checked.program.function("sum<u8, 0>").unwrap();
    let [
        Stmt::Let {
            value: Expr::Call { name, .. },
            ..
        },
        Stmt::For { body, .. },
        Stmt::Return {
            value: Some(Expr::Local { .. }),
            ..
        },
    ] = &sum.body.stmts[..]
    else {
        panic!("{sum:?}");
    };
    assert!(name.ends_with("::zero<8>"), "{name}");
    let [
        Stmt::Assign {
            value: Expr::Call { name, .. },
            ..
        },
    ] = &body.stmts[..]
    else {
        panic!("{body:?}");
    };
    assert!(name.ends_with("::add<8>"), "{name}");
}

#[test]
fn malformed_traits_and_blocks_are_one_error() {
    for (source, site) in [
        ("trait A<T> {}", "<"),
        ("trait A { fn f() -> u64 { return 1; } }", "{"),
        ("trait A { fn f<T>(x: T) -> u64; }", "<"),
        ("trait A { let x = 1; }", "let"),
        ("trait A {} struct S {} impl A for S { let x = 1; }", "let"),
        ("struct Self {}", "Self"),
        ("trait A {} fn f<T: A<>>() -> u64 { return 1; }", ">>"),
    ] {
        rejects(source, codes::SYNTAX, site, "");
    }
    let source = "struct S {} impl S { type X = u8; }";
    rejects(source, codes::IMPL_ITEMS, "X", "needs a trait");
    let source = "trait A { fn f() -> u64; fn f() -> u64; }";
    rejects(source, codes::DUPLICATE, "f", "twice");
    let source = "trait A { fn f(a: Self, a: u8) -> u64; }";
    rejects(source, codes::DUPLICATE, "a", "twice");
    let source = "enum E { A, B } impl E { fn A() -> u64 { return 1; } }";
    rejects(source, codes::DUPLICATE, "A", "has a variant `A`");
    let source = "enum E { A } impl E { fn f() -> u64 { return 1; } }
fn g() -> u64 { return E::h(); }";
    rejects(
        source,
        codes::UNKNOWN_NAME,
        "E::h()",
        "`E` has no function `h`",
    );
}

#[test]
fn a_question_is_answered_once_however_often_it_is_asked() {
    let mut source = String::from(
        "trait A {} trait B {}
struct Leaf {} impl A for Leaf {} impl B for Leaf {}
struct Nest<T> { inner: T }
impl<T: A + B> A for Nest<T> {} impl<T: A + B> B for Nest<T> {}
fn needs<T: A + B>(x: T) -> u64 { return 1; }\n",
    );
    let nested = |inner: &str| format!("{}{inner}{}", "Nest<".repeat(50), ">".repeat(50));
    let (leaf, open) = (nested("Leaf"), nested("T"));
    source += &format!("fn f(x: {leaf}) -> u64 {{ return needs(x); }}\n");
    source += &format!("fn g<T: A + B>(x: {open}) -> u64 {{ return needs(x); }}\n");
    accepts(&source);

    let mut source = String::from("import \"std/algebra.mb\" as algebra;\n");
    source += "opaque struct K { v: u8 }\nstruct S0 { a: K }\n";
    for level in 1..=50 {
        let inner = level - 1;
        source += &format!("struct S{level} {{ a: S{inner}, b: S{inner} }}\n");
    }
    source += "fn f(x: S50) -> bool { return x == x; }";
    rejects(
        &source,
        codes::TYPE_MISMATCH,
        "x == x",
        "`S50` does not support equality",
    );
}

#[test]
fn a_name_that_cannot_end_is_an_error() {
    let long = |name: &str| format!("{name}{}", "::X".repeat(10_000));
    let head = "trait A { type X; }\n";
    let path = long("T");
    let source = format!("{head}fn f<T: A>(x: {path}) -> u64 {{ return 1; }}");
    rejects(&source, codes::LIMIT, "x", "more than 64 names");
    for value in [long("T"), format!("{}()", long("T"))] {
        let source = format!("{head}fn f<T: A>() -> u64 {{ return {value}; }}");
        rejects(&source, codes::LIMIT, &value, "more than 64 names");
    }
    for source in [
        "field F = F::MODULUS + 2;",
        "const N: UInt<512> = F::MODULUS;\nfield F = N;",
        "fn f(x: UInt<word_bits(F::MODULUS)>) -> u64 { return 1; }\nfield F = N;\nconst N: u256 = F::MODULUS;",
    ] {
        let source = format!("import \"std/algebra.mb\" as algebra;\n{source}");
        assert!(load(&[("main.mb", &source)]).checked.is_err(), "{source}");
    }
    let source = "import \"std/algebra.mb\" as algebra;
trait Wire { const SIZE: usize; }
struct S {}
impl Wire for S { const SIZE: usize = N; }
const N: usize = 4;
fn f(x: UInt<word_bits(F::MODULUS)>, y: [u8; S::SIZE]) -> u64 { return len(y); }
field F = M;
const M: u256 = 17u256;
fn g() -> u64 { return f(3u256, [0; N]); }";
    accepts(source);
}

#[test]
fn a_module_with_an_implementation_keeps_the_bounded_collections() {
    let source = format!(
        "{ELEMENT}fn is_empty(xs: Vec<Element, 2>) -> bool {{
    return match get(xs, 0) {{ Option::None => true, Option::Some(_) => false }};
}}
test \"collections\" {{
    assert is_empty(Vec::empty());
}}
"
    );
    let checked = accepts(&source);
    for test in run_tests(&checked.program, &InterpOptions::default()) {
        assert!(matches!(test.outcome, Outcome::Ok { .. }), "{test:?}");
    }
}
