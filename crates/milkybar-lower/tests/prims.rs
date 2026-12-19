//! `lib/lang/prims.mb` against the `vm-isa-2` precompiles, four ways: the interpreter running
//! each reference body, the body lowered for `vm-isa-1`, the call lowered to `XOP` for
//! `vm-isa-2`, and `precompile::run` itself. Every op, on prime, composite and invalid moduli,
//! canonical and non-canonical elements, and residue and non-residue `z`, gives the same
//! status and result all four ways.

use milkybar_lang::value::Value;
use milkybar_lang::{InterpOptions, U256, call_function};
use milkybar_lower::{LoweredSet, PRIMS, lower_entries};
use milkybar_vm::precompile::{self, F_POW, F_SQR, F_SQRT};
use milkybar_vm::{Outcome, Profile, U256 as Word};

/// Each prim behind an entry that returns `v` when `ok`, and otherwise rejects at the second
/// `assert` (the first would mean a status-0 result that is not zero).
fn source() -> String {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../lib/lang/prims.mb");
    let mut source = std::fs::read_to_string(path).expect("prims.mb readable");
    source.push_str(
        "fn pf_out(r: PrimRes) -> u256 { assert(r.ok || r.v == 0u256); assert(r.ok); return r.v; }\n",
    );
    for (name, op) in PRIMS {
        let n = precompile::inputs(op, 0).expect("assigned");
        let params = ["m", "a", "b"][..n].join(": u256, ");
        let args = ["m", "a", "b"][..n].join(", ");
        source.push_str(&format!(
            "fn e_{name}({params}: u256) -> u256 {{ return pf_out({name}({args})); }}\n"
        ));
    }
    source
}

fn profile(isa: u32) -> Profile {
    Profile {
        gas_schedule_id: isa,
        ..Profile::researcher(1_000_000_000_000)
    }
}

struct Run {
    set: LoweredSet,
    profile: Profile,
    status0: Vec<u8>,
}

impl Run {
    fn new(program: &milkybar_lang::ir::Program, isa: u32) -> Run {
        let names: Vec<String> = PRIMS.iter().map(|(name, _)| format!("e_{name}")).collect();
        let entries: Vec<_> = names
            .iter()
            .map(|n| (n.as_str(), Default::default()))
            .collect();
        let profile = profile(isa);
        let set = lower_entries(program, &entries, &profile).expect("prims lower");
        let tag = set
            .rejection_tags
            .iter()
            .filter(|t| t.function == "pf_out")
            .max_by_key(|t| t.span.start)
            .expect("pf_out asserts");
        let status0 = Word::from_u64(tag.tag).to_be_bytes().to_vec();
        Run {
            set,
            profile,
            status0,
        }
    }

    /// `Some(v)` for status 1, `None` for status 0.
    fn call(&self, k: usize, words: &[[u64; 4]]) -> Option<[u64; 4]> {
        let manifest = &self.set.entries[k];
        let args: Vec<Value> = words
            .iter()
            .map(|&limbs| Value::Int(U256 { limbs }))
            .collect();
        let args = manifest.encode_args(&args).expect("scalar args");
        let outcome = self
            .set
            .artifact
            .execute(manifest.function_index, &args, &self.profile)
            .expect("runs");
        match outcome {
            Outcome::Success { output, .. } => {
                Some(Word::from_be_bytes(&output.try_into().expect("one word")).0)
            }
            Outcome::Revert { output, .. } if output == self.status0 => None,
            other => panic!("{}: {other:?}", manifest.symbol),
        }
    }
}

/// xorshift64*: reproducible operands without a dependency.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn word(&mut self) -> [u64; 4] {
        std::array::from_fn(|_| self.next())
    }

    /// Uniform enough below `m`, by reduction.
    fn below(&mut self, m: [u64; 4]) -> [u64; 4] {
        Word(self.word()).div_rem(Word(m)).1.0
    }
}

fn hex(s: &str) -> [u64; 4] {
    U256::parse(s, 16).expect("hex").limbs
}

fn small(v: u64) -> [u64; 4] {
    [v, 0, 0, 0]
}

fn run_op(op: u8, words: &[[u64; 4]]) -> Option<[u64; 4]> {
    let words: Vec<Word> = words.iter().map(|&w| Word(w)).collect();
    let (v, ok) = precompile::run(op, &words);
    ok.then_some(v.0).or_else(|| {
        assert_eq!(v.0, [0; 4], "status 0 with a non-zero result");
        None
    })
}

/// The least `z` that passes Euler's criterion, if one is small.
fn non_residue(m: [u64; 4]) -> Option<[u64; 4]> {
    let half = Word(m).wrapping_sub(Word::from_u64(1)).shift_right(1).0;
    let minus_one = Word(m).wrapping_sub(Word::from_u64(1)).0;
    (2..200)
        .map(small)
        .find(|&z| run_op(F_POW, &[z, half, m]) == Some(minus_one))
}

#[test]
fn prims_agree_with_the_precompiles_four_ways() {
    let program = milkybar_lang::compile(&source()).expect("prims compile");
    let (v1, v2) = (Run::new(&program, 1), Run::new(&program, 2));
    let interp = InterpOptions {
        fuel: u64::MAX / 2,
        ..InterpOptions::default()
    };
    let moduli = [
        small(3),
        small(13),
        small(15),
        hex("7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFED"),
        hex("1000000000000000000000000000000014DEF9DEA2F79CD65812631A5CF5D3ED"),
        hex("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F"),
        hex("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141"),
        hex("73EDA753299D7D483339D80809A1D80553BDA402FFFE5BFEFFFFFFFF00000001"),
        // Composites: 3 * 17 * ... with m - 1 = 2^96 * odd, and the largest odd word.
        hex("C0FFEE1234567890ABCDEF1234567891000000000000000000000001"),
        [u64::MAX; 4],
        // Invalid descriptors.
        small(0),
        small(1),
        small(2),
        hex("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFE"),
    ];
    let mut rng = Rng(0x5EED_0000_2026_1218);
    let mut checked = 0;
    for m in moduli {
        let valid = m[0] & 1 == 1 && m != small(1);
        let element = |rng: &mut Rng| if valid { rng.below(m) } else { rng.word() };
        let one_above = Word(m).wrapping_add(Word::from_u64(1)).0;
        let mut elements = vec![small(0), small(1), m, one_above, element(&mut rng)];
        if valid {
            elements.push(Word(m).wrapping_sub(Word::from_u64(1)).0);
        }
        let z = non_residue(m).unwrap_or(small(2));
        for (k, &(name, op)) in PRIMS.iter().enumerate() {
            let arity = precompile::inputs(op, 0).expect("assigned");
            let cases: Vec<Vec<[u64; 4]>> = match op {
                F_SQRT => {
                    let square = run_op(F_SQR, &[element(&mut rng), m]).unwrap_or(small(4));
                    [square, small(4), element(&mut rng), m]
                        .into_iter()
                        .flat_map(|a| [vec![a, z], vec![a, small(4)]])
                        .chain([vec![small(4), m]])
                        .collect()
                }
                F_POW => elements
                    .iter()
                    .flat_map(|&a| [vec![a, small(0)], vec![a, rng.word()]])
                    .collect(),
                _ if arity == 2 => elements.iter().map(|&a| vec![a]).collect(),
                _ => {
                    let last = vec![element(&mut rng), one_above];
                    elements
                        .iter()
                        .map(|&a| vec![a, element(&mut rng)])
                        .chain([last])
                        .collect()
                }
            };
            for operands in cases {
                let mut words = vec![m];
                words.extend(&operands);
                let mut descriptor_last = operands.clone();
                descriptor_last.push(m);
                let expected = run_op(op, &descriptor_last);
                let args: Vec<Value> = words
                    .iter()
                    .map(|&limbs| Value::Int(U256 { limbs }))
                    .collect();
                let reference = match call_function(&program, name, args, &interp) {
                    Ok(Value::Struct(fields)) => match fields.as_slice() {
                        [Value::Bool(true), Value::Int(v)] => Some(v.limbs),
                        [Value::Bool(false), Value::Int(v)] if v.is_zero() => None,
                        other => panic!("{name}: status 0 with a result: {other:?}"),
                    },
                    other => panic!("{name}: {other:?}"),
                };
                let what = format!("{name} {words:x?}");
                assert_eq!(reference, expected, "interpreter, {what}");
                assert_eq!(v1.call(k, &words), expected, "vm-isa-1, {what}");
                assert_eq!(v2.call(k, &words), expected, "vm-isa-2, {what}");
                checked += 1;
            }
        }
    }
    assert!(checked > 600, "{checked} cases");
}

#[test]
fn a_prim_with_another_signature_is_rejected_on_isa_2_only() {
    let source = "struct FRes { ok: bool, v: u256 }
        fn prim_fadd(m: u256, a: u256) -> FRes { return FRes { ok: true, v: a }; }
        fn entry(a: u256) -> u256 { return prim_fadd(7u256, a).v; }";
    let program = milkybar_lang::compile(source).expect("compiles");
    let entries = [("entry", Default::default())];
    assert!(lower_entries(&program, &entries, &profile(1)).is_ok());
    let errors = lower_entries(&program, &entries, &profile(2)).expect_err("rejected");
    assert!(errors[0].to_string().contains("prim_fadd"), "{}", errors[0]);
}

#[test]
fn target_isa_is_the_profile_isa_in_both_runs() {
    let source = "fn entry() -> u16 { return target_isa(); }
        test \"isa\" { assert(target_isa() == 1u16 || target_isa() == 2u16); }";
    let program = milkybar_lang::compile(source).expect("compiles");
    for isa in [1, 2] {
        let set = lower_entries(&program, &[("entry", Default::default())], &profile(isa))
            .expect("lowers");
        let outcome = set
            .artifact
            .execute(set.entries[0].function_index, &[], &profile(isa))
            .expect("runs");
        let Outcome::Success { output, .. } = outcome else {
            panic!("{outcome:?}");
        };
        assert_eq!(
            Word::from_be_bytes(&output.try_into().unwrap()),
            Word::from_u64(isa.into())
        );
        let options = InterpOptions {
            isa: isa as u16,
            ..InterpOptions::default()
        };
        let value = call_function(&program, "entry", Vec::new(), &options).expect("runs");
        assert!(matches!(value, Value::Int(v) if v.limbs == [isa.into(), 0, 0, 0]));
    }
    assert!(milkybar_lang::compile("fn target_isa() -> u16 { return 3u16; }").is_err());
}

#[test]
fn an_isa_test_is_resolved_before_lowering() {
    // `slow` is reachable only on isa 1, `prim_fmul` only on isa 2; on isa 1 the guarded
    // program lowers to the same bytes as the unguarded one.
    let body = "fn slow(a: u256) -> u256 { return (a * a) % 7u256; }
        fn entry(a: u256) -> u256 {
            GUARD
            let r = slow(a);
            return r;
        }";
    let lib = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../lib/lang/prims.mb"
    ))
    .expect("prims.mb readable");
    let guard = "if !(2u16 != target_isa()) { return prim_fmul(7u256, a, a).v; }";
    let lower = |guard: &str, isa| {
        let program = milkybar_lang::compile(&format!("{lib}{}", body.replace("GUARD", guard)))
            .expect("compiles");
        lower_entries(&program, &[("entry", Default::default())], &profile(isa)).expect("lowers")
    };
    let functions = |set: &LoweredSet| {
        set.functions
            .iter()
            .map(|f| f.name.clone())
            .collect::<Vec<_>>()
    };
    assert_eq!(lower(guard, 1).bytes, lower("", 1).bytes);
    let isa2 = lower(guard, 2);
    assert!(
        !functions(&isa2).contains(&"slow".to_owned()),
        "{:?}",
        functions(&isa2)
    );
    let outcome = isa2.artifact.execute(
        isa2.entries[0].function_index,
        &[Word::from_u64(5)],
        &profile(2),
    );
    assert!(
        matches!(outcome, Ok(Outcome::Success { output, .. }) if output == Word::from_u64(4).to_be_bytes())
    );
}
