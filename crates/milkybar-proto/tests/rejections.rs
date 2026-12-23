mod common;
#[path = "common/legacy_trees.rs"]
mod legacy_trees;

use common::expected::Expected;
use common::replay::Frontend;
use legacy_trees::legacy_tree;
use milkybar_core::codes::{
    GENERATED_NAME_CLASH, GROUP_DECL, HASH_ARGS, NOT_ALLOWED_HERE, NOT_COMPILABLE,
};
use milkybar_lang::{Diagnostic, codes, module};
use milkybar_proto::{Generated, plan};

/// A code, the offset of the reported text and that text.
type Found<'a> = (&'a str, usize, &'a str);

fn found<'a>(src: &'a str, code: &'static str, start: usize, end: usize) -> Found<'a> {
    (code, start, src[start..end].trim_end_matches(';'))
}

/// `site` is the reported text after a `|`, and before it enough of `src` to find it.
fn expected<'a>(src: &str, code: &'static str, site: &'a str) -> Found<'a> {
    let (before, text) = site.split_once('|').unwrap();
    let whole = [before, text].concat();
    let places: Vec<_> = src.match_indices(&whole).collect();
    let [(at, _)] = places[..] else {
        panic!("`{whole}` is at {} places of {src}", places.len())
    };
    (code, at + before.len(), text)
}

/// A protocol that the generator refused, and what it reported.
struct Refusal {
    source: String,
    code: String,
    start: usize,
    end: usize,
}

fn refusal(kept: &Expected, name: &str) -> Refusal {
    let section = kept.section(name);
    let (source, report) = section.split_once('\n').unwrap();
    let (code, rest) = report.split_once(" at ").unwrap();
    let (at, rest) = rest.split_once(", `").unwrap();
    let (start, end) = at.split_once("..").unwrap();
    let (start, end) = (start.parse().unwrap(), end.parse().unwrap());
    assert!(rest.starts_with(&format!("{}`: ", &source[start..end])));
    Refusal {
        source: source.to_string(),
        code: code.to_string(),
        start,
        end,
    }
}

/// The analyzer refuses, at the same place as the generator, a protocol whose values or names have
/// no implementation.
#[test]
fn the_analyzer_rejects_what_the_generator_could_not_encode() {
    let kept = Expected::read("refusals", "refused");
    for (name, code, sites) in [
        ("bool_hash_item", HASH_ARGS, &["\"t\", |b"][..]),
        ("string_hash_item", NOT_ALLOWED_HERE, &["|\"s\""]),
        ("string_value", NOT_ALLOWED_HERE, &["|\"x\""]),
        ("string_sent", NOT_ALLOWED_HERE, &["|\"x\""]),
        (
            "string_in_an_assertion",
            NOT_ALLOWED_HERE,
            &["assert |\"x\"", "== |\"x\""],
        ),
        ("acting_role_without_state", NOT_COMPILABLE, &["role |A"]),
        (
            "generated_names_collide",
            GENERATED_NAME_CLASH,
            &["role |A_step_x"],
        ),
    ] {
        let Refusal {
            source: src,
            start,
            end,
            ..
        } = refusal(&kept, name);
        let errors: Vec<_> = (milkybar_core::analyzer::analyze(&legacy_tree(&src)).iter())
            .filter(|d| d.is_ill_formed())
            .map(|d| found(&src, d.code, d.span.start, d.span.end))
            .collect();
        let sites: Vec<_> = (sites.iter())
            .map(|site| expected(&src, code, site))
            .collect();
        assert_eq!(errors, sites, "{name}");
        assert_eq!((errors[0].1, errors[0].2), (start, &src[start..end]));
    }
}

/// What the unified frontend does with a protocol that the generator refused.
enum Now {
    /// It refuses the protocol for this one reason: a code, a place and a message.
    Refuses(&'static str, &'static str, &'static str),
    /// It refuses to lower the roles.
    RefusesToLower(&'static str),
    /// It runs the role. This difference is intended: a role needs no state to act.
    Accepts,
}

fn errors(src: &str) -> Vec<Diagnostic> {
    let checked = plan::compile("main.mb", |path| match path {
        "main.mb" => Some(src.to_string()),
        _ => module::std_file(path),
    });
    checked.map_or_else(|rejected| rejected.diagnostics, |_| Vec::new())
}

/// `tests/expected/refusals.txt` has the code, place and message of the generator for each.
#[test]
fn each_refusal_of_the_generator_has_its_counterpart() {
    use Now::{Accepts, Refuses, RefusesToLower};
    // Only a public binding can be known to another role, so these two have to declare one.
    let public_x: &[_] = &[("role B { secret x", "role B { public x")];
    let public_xy: &[_] = &[("let x = 1", "public x = 1"), ("let y = 2", "public y = 2")];
    let kept = Expected::read("refusals", "refused");
    for (name, old_code, changes, now) in [
        (
            "acting_role_without_state",
            NOT_COMPILABLE,
            &[][..],
            Accepts,
        ),
        (
            "bool_hash_item",
            NOT_COMPILABLE,
            &[],
            Refuses(
                codes::HASH_ARGS,
                "\"t\", |b",
                "a value of type `bool` cannot be hashed",
            ),
        ),
        (
            "circular_role_dependency",
            NOT_COMPILABLE,
            public_xy,
            Refuses(
                codes::RECURSION,
                "knows B.|y",
                "circular setup: `B` declares `y` only after an import that waits for this role",
            ),
        ),
        (
            "generated_names_collide",
            GENERATED_NAME_CLASH,
            &[],
            RefusesToLower("`A_step_x_step_y_0`"),
        ),
        (
            "non_literal_hash_tag",
            NOT_COMPILABLE,
            &[],
            Refuses(
                codes::HASH_ARGS,
                "hash_scalar(|x",
                "the first argument of `hash_scalar` is its tag, a string literal",
            ),
        ),
        (
            "qualified_name_in_a_role",
            NOT_COMPILABLE,
            &[],
            Refuses(
                codes::EFFECT,
                "|A.x",
                "`A.x` cannot read the value of a role here",
            ),
        ),
        (
            "random_outside_a_binding",
            NOT_COMPILABLE,
            &[],
            Refuses(
                codes::RANDOM_PLACEMENT,
                "|random(Scalar) == x",
                "`random(T)` must be the complete initializer of a binding",
            ),
        ),
        (
            "rebinding_with_another_type",
            NOT_COMPILABLE,
            &[],
            Refuses(
                codes::DUPLICATE,
                "|let v = G",
                "`v` is already defined in this scope",
            ),
        ),
        (
            "role_level_duplicate",
            NOT_COMPILABLE,
            &[],
            Refuses(
                codes::DUPLICATE,
                "|let x = 1",
                "`x` is already defined in this scope",
            ),
        ),
        (
            "role_level_random_that_blocks",
            NOT_COMPILABLE,
            public_x,
            Refuses(
                codes::UNKNOWN_NAME,
                "+ |x",
                "unknown variable or constant `x`",
            ),
        ),
        (
            "send_of_an_unbound_name",
            NOT_COMPILABLE,
            &[],
            Refuses(codes::UNKNOWN_NAME, "|z", "unknown variable `z`"),
        ),
        (
            "send_to_self",
            NOT_COMPILABLE,
            &[],
            Refuses(
                codes::DUPLICATE,
                "A -> A: |x",
                "`x` is already defined in this scope",
            ),
        ),
        (
            "string_hash_item",
            NOT_COMPILABLE,
            &[],
            Refuses(
                codes::HASH_ARGS,
                "|\"s\"",
                "`hash_scalar` cannot take a string after its tag",
            ),
        ),
        (
            "string_in_an_assertion",
            NOT_COMPILABLE,
            &[],
            Refuses(
                codes::UNSUPPORTED,
                "assert |\"x\"",
                "a string value is not supported in the Preview subset",
            ),
        ),
        (
            "string_sent",
            NOT_COMPILABLE,
            &[],
            Refuses(
                codes::UNSUPPORTED,
                "|\"x\"",
                "a string value is not supported in the Preview subset",
            ),
        ),
        (
            "string_value",
            NOT_COMPILABLE,
            &[],
            Refuses(
                codes::UNSUPPORTED,
                "|\"x\"",
                "a string value is not supported in the Preview subset",
            ),
        ),
        (
            "unbound_name_in_global_verify",
            NOT_COMPILABLE,
            &[],
            Refuses(
                codes::UNKNOWN_NAME,
                "assert |x",
                "unknown variable or constant `x`",
            ),
        ),
        (
            "unsupported_group",
            GROUP_DECL,
            &[],
            Refuses(
                codes::GROUP_DECL,
                "|Secp256k1",
                "group `Secp256k1` needs an explicit encoding and hash",
            ),
        ),
    ] {
        let old = refusal(&kept, name);
        assert_eq!(old.code, old_code, "{name}");
        let mut src = old.source;
        for (from, to) in changes {
            assert_eq!(src.matches(from).count(), 1, "{name}: {from}");
            src = src.replace(from, to);
        }
        let errors = errors(&src);
        let reported: Vec<_> = (errors.iter())
            .map(|d| {
                let at = found(&src, d.code, d.span.start, d.span.end);
                (at, d.message.as_str())
            })
            .collect();
        let (code, site, message) = match now {
            Refuses(code, site, message) => (code, site, message),
            RefusesToLower(why) => {
                assert_eq!(reported, [], "{name}");
                let error = lowered(&src).map(|_| ()).unwrap_err();
                assert!(error.contains(why), "{name}: {error}");
                continue;
            }
            Accepts => {
                assert_eq!(reported, [], "{name}");
                let g = lowered(&src).unwrap();
                assert_eq!((g.roles[0].state_len, g.asserts.len()), (0, 1), "{name}");
                continue;
            }
        };
        assert_eq!(reported, [(expected(&src, code, site), message)], "{name}");
    }
    kept.finish();
}

fn lowered(src: &str) -> Result<Generated, String> {
    let root = Frontend::Unified.read(src).unwrap();
    let (g, _) = root.lower(&milkybar_vm::Profile::default_profile())?;
    Ok(g)
}

#[test]
fn a_role_or_group_is_declared_once_and_a_receiver_is_a_role() {
    for (body, code, site) in [
        (
            "role A { } step s { A -> C: x; }",
            codes::UNKNOWN_NAME,
            "|C",
        ),
        ("role A { } role A { }", codes::DUPLICATE, "} role |A"),
        (
            "group G = Ristretto255; role A { }",
            codes::DUPLICATE,
            "; group |G",
        ),
    ] {
        let src = format!("protocol T {{ group G = Ristretto255; {body} }}");
        let errors = errors(&src);
        let reported: Vec<_> = (errors.iter())
            .map(|d| found(&src, d.code, d.span.start, d.span.end))
            .collect();
        assert_eq!(reported, [expected(&src, code, site)], "{body}");
    }
}

#[test]
fn secp256k1_profile_uses_its_backend() {
    let src = "protocol T { group G = Secp256k1 encoding sec1_compressed hash sha256;
        role A { secret x = random(Scalar); public X = x * G; } role B { knows A.X; } }";
    let g = lowered(src).unwrap();
    assert!(std::ptr::eq(g.backend, &milkybar_proto::SECP256K1));
    assert_eq!(g.roles[0].state_len, 32 + 65);
    assert_eq!(g.roles[0].entries[0].outbox_len, 33);
    let encodes = milkybar_proto::AssertKind::Encode(Some(0));
    assert!(g.asserts_of("A_setup").any(|site| site.kind == encodes));
}
