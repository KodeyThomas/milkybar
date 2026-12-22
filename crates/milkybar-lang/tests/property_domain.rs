use milkybar_lang::property::{Case, Coverage, Domain, End, describe};
use milkybar_lang::value::Value;
use milkybar_lang::{Bits, Type, U256};

fn params(types: &[Type]) -> Vec<(String, Type)> {
    let names = ["a", "b", "c"];
    (names.iter().zip(types))
        .map(|(name, ty)| (name.to_string(), ty.clone()))
        .collect()
}

fn order(types: &[Type], max_cases: u64) -> (Vec<String>, End<()>) {
    let params = params(types);
    let domain = Domain::new(&params).unwrap();
    let mut seen = Vec::new();
    let run = domain.enumerate(max_cases, |input| {
        seen.push(describe(&params, input));
        Ok(Case::Completed)
    });
    assert_eq!(
        (run.attempted, run.completed),
        (seen.len() as u64, run.attempted)
    );
    (seen, run.end)
}

#[test]
fn the_last_input_varies_fastest() {
    let (seen, end) = order(&[Type::Bool, Type::Bool], 4);
    assert_eq!(end, End::Exhaustive);
    assert_eq!(
        seen,
        [
            "a = false, b = false",
            "a = false, b = true",
            "a = true, b = false",
            "a = true, b = true",
        ]
    );
    let (seen, end) = order(&[Type::U(Bits::B8), Type::U(Bits::B8)], 65_536);
    assert_eq!(end, End::Exhaustive);
    assert_eq!(seen.len(), 65_536);
    assert_eq!(seen[255..257], ["a = 0, b = 255", "a = 1, b = 0"]);
    assert_eq!(seen[65_535], "a = 255, b = 255");
    let (seen, end) = order(&[Type::U(Bits::B256), Type::Bool], 3);
    assert_eq!(end, End::CaseLimit);
    assert_eq!(seen[2], "a = 1, b = false");
}

#[test]
fn only_the_last_completed_input_makes_a_run_exhaustive() {
    let byte = [Type::U(Bits::B8)];
    assert_eq!(order(&byte, 255).1, End::CaseLimit);
    assert_eq!(order(&byte, 256).1, End::Exhaustive);
    assert_eq!(order(&byte, 257).0.len(), 256);
    assert_eq!(order(&[], 1), (vec![String::new()], End::Exhaustive));

    let params = params(&byte);
    let domain = Domain::new(&params).unwrap();
    let last = Value::Int(U256::from_u64(255));
    let run = domain.enumerate(256, |input| {
        if input[0] == last {
            Err("late")
        } else {
            Ok(Case::Completed)
        }
    });
    let expected = Coverage {
        attempted: 256,
        excluded: 0,
        completed: 255,
        end: End::Stopped {
            input: vec![last.clone()],
            error: "late",
        },
    };
    assert_eq!(run, expected);
}

#[test]
fn excluded_inputs_use_the_case_limit_and_never_make_a_run_exhaustive() {
    let params = params(&[Type::U(Bits::B8)]);
    let domain = Domain::new(&params).unwrap();
    let run = |max_cases, admits: fn(u64) -> bool| {
        let run = domain.enumerate(max_cases, |input| {
            let Value::Int(x) = &input[0] else {
                unreachable!()
            };
            Ok::<_, ()>(if admits(x.as_u64()) {
                Case::Completed
            } else {
                Case::Excluded
            })
        });
        (run.attempted, run.excluded, run.completed, run.end)
    };
    for (max_cases, admits, expected) in [
        (
            16,
            (|x| x < 16) as fn(u64) -> bool,
            (16, 0, 16, End::CaseLimit),
        ),
        (256, |x| x < 16, (256, 240, 16, End::Exhaustive)),
        (255, |x| x == 255, (255, 255, 0, End::CaseLimit)),
        (256, |x| x == 255, (256, 255, 1, End::Exhaustive)),
        (255, |_| false, (255, 255, 0, End::CaseLimit)),
        (256, |_| false, (256, 256, 0, End::Empty)),
    ] {
        assert_eq!(run(max_cases, admits), expected);
    }
}

#[test]
fn a_domain_knows_its_size_below_two_to_the_128() {
    let size = |types: &[Type]| Domain::new(&params(types)).unwrap().size();
    let (byte, word) = (Type::U(Bits::B8), Type::U(Bits::B64));
    assert_eq!(size(&[]), Some(1));
    assert_eq!(size(&[Type::Bool, byte]), Some(512));
    assert_eq!(size(&[word.clone(), Type::U(Bits::B32)]), Some(1 << 96));
    assert_eq!(size(&[word.clone(), word]), None);
    assert_eq!(size(&[Type::U(Bits::B128)]), None);
    assert_eq!(size(&[Type::Bool, Type::U(Bits::B256)]), None);
}

#[test]
fn a_type_without_an_enumeration_is_refused() {
    for ty in [Type::Bytes, Type::Array(Box::new(Type::Bool), 2)] {
        let params = params(&[Type::Bool, ty]);
        assert_eq!(Domain::new(&params).unwrap_err(), &params[1]);
    }
}
