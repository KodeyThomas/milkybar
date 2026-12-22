use milkybar_lang::{Diagnostic, InterpOptions, codes};
use milkybar_proto::artifact::Vm;
use milkybar_proto::drive::interpret;
use milkybar_proto::plan::{Program, compile};
use milkybar_vm::Profile;

fn load(source: &str) -> Result<Program, Vec<Diagnostic>> {
    compile("main.mb", |path| {
        (path == "main.mb").then(|| source.to_string())
    })
    .map_err(|rejected| rejected.diagnostics)
}

fn client(body: &str) -> String {
    format!(
        "protocol P {{ role A {{}} role B {{}}
            step s {{ A {{ {body} let on = true; }} A -> B: on; }}
            verify B {{ assert on; }} }}"
    )
}

#[test]
fn a_role_computes_with_built_ins_as_a_function_does() {
    let source = "field F = 17u256;
protocol P {
    role A { secret k = 250u8; public x: F = 3; }
    role B { knows A.x; }
    step s {
        A {
            let sum = checked_add(255u8, 1).v;
            let near = saturating_add(k, 10);
            let pick = select(sum == 0, 7u8, 9);
            let size = len([sum, pick]);
            let isa = target_isa();
            let inverse = inv(x);
            let kept = select(k == 1, near, 4);
            let mut total = target_isa();
            for i in 0u16..3 {
                let next = checked_mul(i, 2).v;
                if checked_mul(i, 2).ok && len([i]) == 1 {
                    total = select(i == 1, total, saturating_add(total, next));
                }
            }
        }
        A -> B: pick;
        A -> B: size;
        A -> B: inverse;
        B { let ok = pick == 7 && size == 2 && inverse * x == 1; }
    }
    verify A { assert near == 255; assert kept == 4; assert isa == 2; assert total == 6; }
    verify B { assert ok; }
}";
    let program = load(source).unwrap_or_else(|errors| panic!("{errors:?}"));
    let direct = program.direct().unwrap().unwrap();
    let options = InterpOptions {
        isa: milkybar_vm::Isa::V2.version(),
        ..InterpOptions::default()
    };
    let deliver = &mut |_, bytes: &[u8]| Some(bytes.to_vec());
    let interpreted = direct.run(
        |symbol, args| interpret(direct.program(), &options, symbol, args),
        deliver,
    );
    let profile = Profile::default_profile();
    let artifacts = direct.lower(&profile).unwrap();
    let mut vm = Vm::new(&artifacts, profile);
    let compiled = direct.run(|symbol, args| vm.execute(symbol, args), deliver);
    assert_eq!(interpreted.as_ref().unwrap().accepted, [true, true]);
    assert_eq!(interpreted, compiled);
}

#[test]
fn a_role_keeps_no_checked_value() {
    let source = client("let sum = checked_add(255u8, 1);");
    let errors = load(&source).expect_err("no layout");
    let [error] = errors.as_slice() else {
        panic!("{errors:?}");
    };
    assert_eq!(error.code, codes::UNSUPPORTED);
    let site = &source[error.span.start..error.span.end];
    assert_eq!(site, "let sum = checked_add(255u8, 1);");
}

#[test]
fn a_built_in_result_depends_on_every_argument() {
    for value in [
        "select(k == 1, 2u8, 3)",
        "select(true, 2u8, k)",
        "checked_add(k, 1).v",
        "checked_add(k, 1).ok",
        "saturating_mul(1, k)",
        "len([k])",
    ] {
        let source = format!(
            "protocol P {{ role A {{ secret k = 5u8; }} role B {{}}
                step s {{ A {{ let v = {value}; }} A -> B: v; }} }}"
        );
        let errors = load(&source).expect_err(value);
        assert_eq!(errors.len(), 1, "{value}: {errors:?}");
        assert_eq!(errors[0].code, "M0501", "{value}: {errors:?}");
        let site = &source[errors[0].span.start..errors[0].span.end];
        assert_eq!(site, "v", "{value}: {errors:?}");
        load(&source.replace("A -> B", "reveal A -> B")).expect(value);
    }
}

#[test]
fn a_built_in_may_trap_on_a_draw_and_not_on_a_secret() {
    let source = |label: &str, value: &str| {
        format!(
            "protocol P {{ role A {{ {label} d = random(u8); }} role B {{}}
                step s {{ A {{ let on = true; let v = {value}; }} A -> B: on; }} }}"
        )
    };
    let found = |label: &str, value: &str| {
        let program = load(&source(label, value));
        let program = program.unwrap_or_else(|errors| panic!("{value}: {errors:?}"));
        let errors = program.direct().err().unwrap_or_default();
        errors.iter().map(|e| e.code).collect::<Vec<_>>()
    };
    for (value, traps) in [
        ("select(d == 1, 2u8, d)", false),
        ("checked_mul(d, 2).ok", false),
        ("saturating_sub(d, 9)", false),
        ("len([d])", false),
        ("select(true, 2u8, d * 2)", true),
        ("checked_add(d + 1, 0).ok", true),
    ] {
        assert!(found("let", value).is_empty(), "{value}");
        let expected = if traps {
            vec![codes::SECRET_CHECKED]
        } else {
            Vec::new()
        };
        assert_eq!(found("secret", value), expected, "{value}");
    }
}
