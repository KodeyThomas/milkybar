//! `lib/lang/prims.mb` against the `vm-isa-2` precompiles, four ways: the interpreter running
//! each reference body, the body lowered for `vm-isa-1`, the call lowered to `XOP` for
//! `vm-isa-2`, and `precompile::run` itself. Every op, on prime, composite and invalid moduli,
//! canonical and non-canonical elements, and residue and non-residue `z`, gives the same
//! status and result all four ways.

use milkybar_lang::value::Value;
use milkybar_lang::{InterpOptions, U256, call_function};
use milkybar_lower::{LoweredSet, PRIMS, RejectTag, lower_entries};
use milkybar_vm::precompile::{
    self, EC_MSM, EC_MSM_VT, EC_SMUL, EC_SMUL_VT, F_POW, F_SQR, F_SQRT, FIELD_256, SHA256_BLOCK,
    SW_256,
};
use milkybar_vm::{Outcome, Profile, U256 as Word};

/// Each prim behind an entry that returns `v` when `ok`, and otherwise rejects at the second
/// `assert` (the first would mean a status-0 result that is not zero).
fn source() -> String {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../lib/lang/prims.mb");
    let mut source = std::fs::read_to_string(path).expect("prims.mb readable");
    source.push_str(
        "fn pf_out(r: PrimRes) -> u256 { assert(r.ok || r.v == 0u256); assert(r.ok); return r.v; }\n",
    );
    for (name, op) in field_prims() {
        let n = precompile::inputs(op, 0).expect("assigned");
        let params = ["m", "a", "b"][..n].join(": u256, ");
        let args = ["m", "a", "b"][..n].join(", ");
        source.push_str(&format!(
            "fn e_{name}({params}: u256) -> u256 {{ return pf_out({name}({args})); }}\n"
        ));
    }
    source
}

fn field_prims() -> impl Iterator<Item = (&'static str, u8)> {
    PRIMS
        .into_iter()
        .filter(|&(_, op, mode)| mode == FIELD_256 && op < SHA256_BLOCK)
        .map(|(name, op, _)| (name, op))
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
    /// The `assert` that `pf_out` fails for status 0.
    status0: Option<RejectTag>,
}

impl Run {
    fn new(program: &milkybar_lang::ir::Program, isa: u32) -> Run {
        let names: Vec<String> = field_prims().map(|(name, _)| format!("e_{name}")).collect();
        Run::entries(program, isa, &names)
    }

    fn entries(program: &milkybar_lang::ir::Program, isa: u32, names: &[String]) -> Run {
        let entries: Vec<_> = names
            .iter()
            .map(|n| (n.as_str(), Default::default()))
            .collect();
        let profile = profile(isa);
        let set = lower_entries(program, &entries, &profile).expect("prims lower");
        let status0 = set
            .rejection_tags
            .iter()
            .filter(|t| t.function == "pf_out")
            .max_by_key(|t| t.span.start)
            .cloned();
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
            Outcome::Revert { output, origin, .. }
                if self.status0.is_some()
                    && manifest.rejection_tag_from_output(origin, &output)
                        == self.status0.as_ref() =>
            {
                None
            }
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
        for (k, (name, op)) in field_prims().enumerate() {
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

/// A program's own `prim_*` is an ordinary function on both ISAs (WS17 decision 14): its body
/// is lowered and runs, even where its signature is not the precompile's.
#[test]
fn a_programs_own_prim_runs_its_body_on_both_isas() {
    let curve = "struct C { p: u256, a: u256, b: u256 }
        struct Sw { x: u256, y: u256, z: u256 }
        struct Res { ok: bool, p: Sw }";
    let bad = [
        (
            "prim_fadd",
            "struct FRes { ok: bool, v: u256 }
            fn prim_fadd(m: u256, a: u256) -> FRes { return FRes { ok: true, v: a }; }
            fn entry(a: u256) -> u256 { return prim_fadd(7u256, a).v; }",
        ),
        // An Edwards op on a three-coordinate point.
        (
            "prim_te_neg",
            "fn prim_te_neg(c: C, p: Sw) -> Res { return Res { ok: true, p: p }; }
            fn entry(a: u256) -> u256 {
                return prim_te_neg(C { p: 7u256, a: 1u256, b: 3u256 }, Sw { x: a, y: a, z: a }).p.x;
            }",
        ),
        // `EC_EQ` answers with its status, a `bool`.
        (
            "prim_sw_eq",
            "fn prim_sw_eq(c: C, p: Sw, q: Sw) -> Res { return Res { ok: true, p: p }; }
            fn entry(a: u256) -> u256 {
                let p = Sw { x: a, y: a, z: a };
                return prim_sw_eq(C { p: 7u256, a: 1u256, b: 3u256 }, p, p).p.x;
            }",
        ),
        // `EC_MSM`'s scalars and points must be arrays of one length.
        (
            "prim_sw_msm2",
            "fn prim_sw_msm2(c: C, ks: [u256; 2], ps: [Sw; 3]) -> Res { return Res { ok: true, p: ps[0] }; }
            fn entry(a: u256) -> u256 {
                let p = Sw { x: a, y: a, z: a };
                return prim_sw_msm2(C { p: 7u256, a: 1u256, b: 3u256 }, [a, a], [p, p, p]).p.x;
            }",
        ),
        (
            "prim_sw_msm_vt2",
            "fn prim_sw_msm_vt2(c: C, k: u256, p: Sw) -> Res { return Res { ok: true, p: p }; }
            fn entry(a: u256) -> u256 {
                return prim_sw_msm_vt2(C { p: 7u256, a: 1u256, b: 3u256 }, a, Sw { x: a, y: a, z: a }).p.x;
            }",
        ),
        // Arrays where a single operand is expected.
        (
            "prim_sw_smul",
            "fn prim_sw_smul(c: C, ks: [u256; 1], ps: [Sw; 1]) -> Res { return Res { ok: true, p: ps[0] }; }
            fn entry(a: u256) -> u256 {
                let p = Sw { x: a, y: a, z: a };
                return prim_sw_smul(C { p: 7u256, a: 1u256, b: 3u256 }, [a], [p]).p.x;
            }",
        ),
    ];
    let hash = [
        // `SHA256_BLOCK` works on 32-bit words.
        (
            "prim_sha256_block",
            "fn prim_sha256_block(h: [u64; 8], w: [u64; 16]) -> [u64; 8] { return h; }
            fn entry(a: u256) -> u256 { return prim_sha256_block([0u64; 8], [0u64; 16])[0] as u256; }",
        ),
        (
            "prim_sha512_block",
            "fn prim_sha512_block(h: [u64; 8], w: [u64; 8]) -> [u64; 8] { return h; }
            fn entry(a: u256) -> u256 { return prim_sha512_block([0u64; 8], [0u64; 8])[0] as u256; }",
        ),
        (
            "prim_keccak_f1600",
            "fn prim_keccak_f1600(a: [u64; 25]) -> [u32; 25] { return [0u32; 25]; }
            fn entry(a: u256) -> u256 { return prim_keccak_f1600([0u64; 25])[0] as u256; }",
        ),
    ];
    let own = bad.map(|(name, source)| (name, source, 5));
    for (name, source, expected) in own.into_iter().chain(hash.map(|(n, s)| (n, s, 0))) {
        let program = milkybar_lang::compile(&format!("{curve}\n{source}")).expect("compiles");
        for isa in [1, 2] {
            let (functions, output) = run_entry(&program, isa, 5);
            assert!(functions.iter().any(|f| f == name), "{name} on isa {isa}");
            assert_eq!(
                output,
                Some(Word::from_u64(expected)),
                "{name} on isa {isa}"
            );
        }
    }
}

/// The lowered function names of `entry(a)` and its output, if it succeeds.
fn run_entry(
    program: &milkybar_lang::ir::Program,
    isa: u32,
    a: u64,
) -> (Vec<String>, Option<Word>) {
    let set =
        lower_entries(program, &[("entry", Default::default())], &profile(isa)).expect("lowers");
    let outcome = set.artifact.execute(
        set.entries[0].function_index,
        &[Word::from_u64(a)],
        &profile(isa),
    );
    let output = match outcome {
        Ok(Outcome::Success { output, .. }) => {
            Some(Word::from_be_bytes(&output.try_into().unwrap()))
        }
        _ => None,
    };
    (set.functions.into_iter().map(|f| f.name).collect(), output)
}

/// Only the `prims.mb` definition, with everything it reaches, lowers to `XOP`: a changed
/// helper of `prim_fsub` makes it an ordinary function, and `prim_fmul` stays a precompile.
#[test]
fn only_the_contract_definition_is_a_precompile() {
    let lib = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../lib/lang/prims.mb"
    ))
    .expect("prims.mb readable");
    let helper =
        "fn pf_sub(a: u256, b: u256, m: u256) -> u256 {\n    return a -% b +% (m & pf_lt(a, b));";
    assert!(lib.contains(helper));
    let changed = lib.replace(helper, &format!("{helper}\n    return 1u256;"));
    let entry = "fn entry(a: u256) -> u256 {
        return prim_fsub(7u256, a, 1u256).v + prim_fmul(7u256, a, a).v;
    }";
    // 5 - 1 = 4 and 5 * 5 = 4 mod 7; the changed helper keeps its first `return`.
    for (source, ordinary) in [(lib, false), (changed, true)] {
        let program = milkybar_lang::compile(&format!("{source}\n{entry}")).expect("compiles");
        for isa in [1, 2] {
            let (functions, output) = run_entry(&program, isa, 5);
            let lowered = |name: &str| functions.iter().any(|f| f == name);
            assert_eq!(lowered("prim_fsub"), isa == 1 || ordinary, "isa {isa}");
            assert_eq!(lowered("prim_fmul"), isa == 1, "isa {isa}");
            assert_eq!(output, Some(Word::from_u64(8)), "isa {isa}");
        }
    }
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

/// Each curve prim behind `e_<name>(i, descriptor and coordinates...)`, which returns output
/// coordinate `i`, or the status as 0 or 1 for `i` = the number of output coordinates.
fn curve_source(base: &str) -> (String, Vec<(&'static str, u8, u8)>) {
    // The scalar multiplications have their own test: their references are slow.
    let prims: Vec<_> = PRIMS
        .into_iter()
        .filter(|p| p.2 != FIELD_256 && !matches!(p.1, EC_SMUL | EC_SMUL_VT | EC_MSM | EC_MSM_VT))
        .collect();
    let mut source = base.to_owned();
    for &(name, op, mode) in &prims {
        let layout = precompile::operands(op, mode).expect("assigned");
        let (point, coords) = if mode == SW_256 {
            ("PrimSw", &["x", "y", "z"][..])
        } else {
            ("PrimTe", &["x", "y", "z", "t"][..])
        };
        let points = layout.inputs.len() - 1;
        let mut params = vec!["i: u64".to_owned(), "p: u256, a: u256, b: u256".to_owned()];
        let mut args = vec!["PrimCurve { p: p, a: a, b: b }".to_owned()];
        for k in 0..points {
            let names: Vec<String> = coords.iter().map(|c| format!("{c}{k}")).collect();
            params.push(
                names
                    .iter()
                    .map(|n| format!("{n}: u256"))
                    .collect::<Vec<_>>()
                    .join(", "),
            );
            let fields: Vec<String> = coords
                .iter()
                .zip(&names)
                .map(|(c, n)| format!("{c}: {n}"))
                .collect();
            args.push(format!("{point} {{ {} }}", fields.join(", ")));
        }
        let call = format!("{name}({})", args.join(", "));
        let body = if layout.output == 0 {
            format!("let ok = {call}; if ok {{ return 1u256; }} return 0u256;")
        } else {
            let outs: Vec<String> = coords.iter().map(|c| format!("r.p.{c}")).collect();
            format!(
                "let r = {call}; let mut s = 0u256; if r.ok {{ s = 1u256; }} \
                 let v: [u256; {}] = [{}, s]; return v[i];",
                coords.len() + 1,
                outs.join(", ")
            )
        };
        source.push_str(&format!(
            "fn e_{name}({}) -> u256 {{ {body} }}\n",
            params.join(", ")
        ));
    }
    (source, prims)
}

impl Run {
    fn word(&self, k: usize, i: u64, words: &[[u64; 4]]) -> [u64; 4] {
        let manifest = &self.set.entries[k];
        let mut args = vec![Value::Int(U256::from_u64(i))];
        args.extend(words.iter().map(|&limbs| Value::Int(U256 { limbs })));
        let args = manifest.encode_args(&args).expect("scalar args");
        match self
            .set
            .artifact
            .execute(manifest.function_index, &args, &self.profile)
        {
            Ok(Outcome::Success { output, .. }) => {
                Word::from_be_bytes(&output.try_into().expect("one word")).0
            }
            other => panic!("{}: {other:?}", manifest.symbol),
        }
    }
}

fn mul(a: [u64; 4], b: [u64; 4], m: [u64; 4]) -> [u64; 4] {
    run_op(precompile::F_MUL, &[a, b, m]).expect("canonical")
}

/// Affine points of a small curve, by search: `(x, y)` with `y^2 = x^3 + ax + b`, or
/// `ax^2 + y^2 = 1 + dx^2y^2`.
fn small_points(sw: bool, p: u64, a: u64, b: u64) -> Vec<(u64, u64)> {
    let on = |x: u64, y: u64| {
        if sw {
            (y * y) % p == (x * x * x + a * x + b) % p
        } else {
            (a * x * x + y * y) % p == (1 + b * x * x % p * y % p * y) % p
        }
    };
    (0..p)
        .flat_map(|x| (0..p).map(move |y| (x, y)))
        .filter(|&(x, y)| on(x, y))
        .collect()
}

/// The shape's index into the scalar-multiplication prims, the descriptor, points as words, and
/// scalars.
type SmulCase = (usize, [[u64; 4]; 3], Vec<Vec<[u64; 4]>>, Vec<[u64; 4]>);

/// Weierstrass or not, the descriptor, and affine points on the curve.
type TestCurve = (bool, [[u64; 4]; 3], Vec<([u64; 4], [u64; 4])>);

#[test]
fn curve_prims_agree_with_the_precompiles_four_ways() {
    let base = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../lib/lang/prims.mb"
    ))
    .expect("prims.mb readable");
    let (source, prims) = curve_source(&base);
    let program = milkybar_lang::compile(&source).expect("curve prims compile");
    let names: Vec<String> = prims.iter().map(|(name, ..)| format!("e_{name}")).collect();
    let (v1, v2) = (
        Run::entries(&program, 1, &names),
        Run::entries(&program, 2, &names),
    );
    let interp = InterpOptions {
        fuel: u64::MAX / 2,
        ..InterpOptions::default()
    };
    let pk = hex("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F");
    let p25519 = hex("7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFED");
    let ed_d = hex("52036CEE2B6FFE738CC740797779E89800700A4D4141D8AB75EB4DCA135978A3");
    let minus = |m: [u64; 4], v: u64| Word(m).wrapping_sub(Word::from_u64(v)).0;
    let g = [
        hex("79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798"),
        hex("483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8"),
    ];
    let b = [
        hex("216936D3CD6E53FEC0A4E231FDD6DC5C692CC7609525A7B2C9562D608F25D51A"),
        hex("6666666666666666666666666666666666666666666666666666666666666658"),
    ];
    // Small curves reach the identity, 2-torsion and doubling cases; d = 4 is a square, so
    // the group ops refuse that descriptor; modulus 15 is composite.
    let mut curves: Vec<TestCurve> = vec![
        (true, [pk, small(0), small(7)], vec![(g[0], g[1])]),
        (false, [p25519, minus(p25519, 1), ed_d], vec![(b[0], b[1])]),
        (
            false,
            [p25519, minus(p25519, 1), small(4)],
            vec![(b[0], b[1])],
        ),
        (true, [pk, minus(pk, 3), small(0)], vec![]),
    ];
    // y^2 = x^3 - 3x + 2 = (x - 1)^2 (x + 2) is singular with b != 0; d = 14 passes
    // Euler's criterion mod 15, so the group ops accept that composite descriptor.
    let small_curves = [
        (true, 13, 2, 3),
        (true, 13, 0, 0),
        (true, 13, 10, 2),
        (true, 15, 2, 3),
        (false, 13, 1, 2),
        (false, 15, 1, 2),
        (false, 15, 1, 14),
    ];
    for (sw, p, a, d) in small_curves {
        let pts = small_points(sw, p, a, d)
            .into_iter()
            .map(|(x, y)| (small(x), small(y)));
        curves.push((sw, [small(p), small(a), small(d)], pts.collect()));
    }
    let mut rng = Rng(0x5EED_0000_2026_1219);
    let mut checked = 0;
    for (sw, desc, affine) in curves {
        let m = desc[0];
        let n = if sw { 3 } else { 4 };
        // Projective forms at random scales (3 for the second), the identity, an off-curve point, a
        // non-canonical coordinate and an all-zero point.
        let mut points: Vec<Vec<[u64; 4]>> = affine
            .iter()
            .take(6)
            .enumerate()
            .map(|(i, &(x, y))| {
                // Scale 3 is not a unit mod 15.
                let z = Word(rng.below(minus(m, 1)))
                    .wrapping_add(Word::from_u64(1))
                    .0;
                let z = if i == 1 { small(3) } else { z };
                // T = xyz keeps XY = ZT without an inverse.
                let mut p = vec![mul(x, z, m), mul(y, z, m), z];
                if !sw {
                    p.push(mul(mul(x, y, m), z, m));
                }
                p
            })
            .collect();
        points.push(if sw {
            vec![small(0), small(1), small(0)]
        } else {
            vec![small(0), small(1), small(1), small(0)]
        });
        points.push((0..n).map(|_| rng.below(m)).collect());
        points.push((0..n).map(|i| if i == 1 { m } else { small(1) }).collect());
        points.push(vec![small(0); n]);
        let descriptors = [
            desc,
            [desc[0], m, desc[2]],
            [minus(m, 0).map(|l| l & !1), desc[1], desc[2]],
        ];
        for (k, &(name, op, mode)) in prims.iter().enumerate() {
            if (mode == SW_256) != sw {
                continue;
            }
            let layout = precompile::operands(op, mode).expect("assigned");
            let arity = layout.inputs.len() - 1;
            let pairs: Vec<Vec<&Vec<[u64; 4]>>> = match arity {
                1 => points.iter().map(|p| vec![p]).collect(),
                _ => points
                    .iter()
                    .flat_map(|p| points.iter().map(move |q| vec![p, q]))
                    .collect(),
            };
            for (j, operands) in pairs.iter().enumerate() {
                // Other descriptors on a few cases only: the invalid ones fail early.
                for d in descriptors.iter().take(if j < 2 { 3 } else { 1 }) {
                    let coords: Vec<[u64; 4]> =
                        operands.iter().flat_map(|p| p.iter().copied()).collect();
                    let mut pop_order: Vec<Word> = coords.iter().map(|&w| Word(w)).collect();
                    pop_order.extend(d.iter().map(|&w| Word(w)));
                    let (out, ok) = precompile::run_op(op, mode, &pop_order);
                    let mut expected: Vec<[u64; 4]> =
                        out[..layout.output].iter().map(|w| w.0).collect();
                    expected.push(small(ok.into()));
                    let mut words = d.to_vec();
                    words.extend(&coords);
                    let what = format!("{name} {words:x?}");
                    let args: Vec<Value> = [small(0)]
                        .iter()
                        .chain(&words)
                        .map(|&limbs| Value::Int(U256 { limbs }))
                        .collect();
                    for (i, want) in expected.iter().enumerate() {
                        let mut args = args.clone();
                        args[0] = Value::Int(U256::from_u64(i as u64));
                        let reference = match call_function(&program, &names[k], args, &interp) {
                            Ok(Value::Int(v)) => v.limbs,
                            other => panic!("{what}: {other:?}"),
                        };
                        assert_eq!(reference, *want, "interpreter, word {i}, {what}");
                        assert_eq!(
                            v1.word(k, i as u64, &words),
                            *want,
                            "vm-isa-1, word {i}, {what}"
                        );
                        assert_eq!(
                            v2.word(k, i as u64, &words),
                            *want,
                            "vm-isa-2, word {i}, {what}"
                        );
                    }
                    checked += 1;
                }
            }
        }
    }
    assert!(checked > 1000, "{checked} cases");
}

/// The scalar multiplication prims four ways, one call per runner and case: the interpreter
/// calls the prim itself, and each VM runs an entry returning every output word and the
/// status as bytes. Cases: secp256k1 and edwards25519 with the identity, order-2, off-curve and
/// non-canonical points and edge scalars, and small even-order and composite curves.
#[test]
fn scalar_multiplication_prims_agree_four_ways() {
    multiplication_prims_agree_four_ways(1);
}

/// The two-term `EC_MSM*` prims the same way, each case's second term taken from the next
/// point and scalar, so terms repeat, cancel and mix invalid points.
#[test]
fn msm_prims_agree_four_ways() {
    multiplication_prims_agree_four_ways(2);
}

fn multiplication_prims_agree_four_ways(terms: usize) {
    let mut source = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../lib/lang/prims.mb"
    ))
    .expect("prims.mb readable");
    let prims = if terms == 1 {
        [
            ("prim_sw_smul", EC_SMUL, SW_256),
            ("prim_sw_smul_vt", EC_SMUL_VT, SW_256),
            ("prim_te_smul", EC_SMUL, precompile::TE_256),
            ("prim_te_smul_vt", EC_SMUL_VT, precompile::TE_256),
        ]
    } else {
        [
            ("prim_sw_msm2", EC_MSM, SW_256),
            ("prim_sw_msm_vt2", EC_MSM_VT, SW_256),
            ("prim_te_msm2", EC_MSM, precompile::TE_256),
            ("prim_te_msm_vt2", EC_MSM_VT, precompile::TE_256),
        ]
    };
    for (name, _, mode) in prims {
        let (point, coords) = if mode == SW_256 {
            ("PrimSw", &["x", "y", "z"][..])
        } else {
            ("PrimTe", &["x", "y", "z", "t"][..])
        };
        let n = coords.len();
        let ks: Vec<String> = (0..terms).map(|t| format!("k{t}")).collect();
        let params: Vec<String> = ks
            .iter()
            .map(|k| format!("{k}: u256"))
            .chain((0..terms).flat_map(|t| coords.iter().map(move |c| format!("{c}{t}: u256"))))
            .collect();
        let pts: Vec<String> = (0..terms)
            .map(|t| {
                let fields: Vec<String> = coords.iter().map(|c| format!("{c}: {c}{t}")).collect();
                format!("{point} {{ {} }}", fields.join(", "))
            })
            .collect();
        let call_args = if terms == 1 {
            format!("k0, {}", pts[0])
        } else {
            format!("[{}], [{}]", ks.join(", "), pts.join(", "))
        };
        let outs: Vec<String> = coords.iter().map(|c| format!("r.p.{c}")).collect();
        source.push_str(&format!(
            "fn e_{name}(p: u256, a: u256, b: u256, {}) -> [u8; {len}] {{
                let r = {name}(PrimCurve {{ p: p, a: a, b: b }}, {call_args});
                let mut s = 0u256;
                if r.ok {{ s = 1u256; }}
                let v: [u256; {}] = [{}, s];
                let mut out: [u8; {len}] = [0u8; {len}];
                for w in 0..{}u64 {{
                    for j in 0..32u64 {{
                        out[32u64 * w + j] = ((v[w] >> (8u64 * (31u64 - j))) & 0xFFu256) as u8;
                    }}
                }}
                return out;
            }}\n",
            params.join(", "),
            n + 1,
            outs.join(", "),
            n + 1,
            len = 32 * (n + 1),
        ));
    }
    let program = milkybar_lang::compile(&source).expect("multiplication prims compile");
    let names: Vec<String> = prims.iter().map(|(name, ..)| format!("e_{name}")).collect();
    let runs = [1, 2].map(|isa| Run::entries(&program, isa, &names));
    let interp = InterpOptions {
        fuel: u64::MAX / 2,
        ..InterpOptions::default()
    };
    let pk = hex("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F");
    let n_secp = hex("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141");
    let p25519 = hex("7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFED");
    let l = hex("1000000000000000000000000000000014DEF9DEA2F79CD65812631A5CF5D3ED");
    let minus = |m: [u64; 4], v: u64| Word(m).wrapping_sub(Word::from_u64(v)).0;
    let eight_l = Word(l).shift_left(3).0;
    let (g, b) = (
        [
            hex("79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798"),
            hex("483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8"),
        ],
        [
            hex("216936D3CD6E53FEC0A4E231FDD6DC5C692CC7609525A7B2C9562D608F25D51A"),
            hex("6666666666666666666666666666666666666666666666666666666666666658"),
        ],
    );
    let ed_d = hex("52036CEE2B6FFE738CC740797779E89800700A4D4141D8AB75EB4DCA135978A3");
    let extended = |m, (x, y): ([u64; 4], [u64; 4]), z| {
        vec![mul(x, z, m), mul(y, z, m), z, mul(mul(x, y, m), z, m)]
    };
    let max = [u64::MAX; 4];
    let mut cases: Vec<SmulCase> = vec![
        (
            0,
            [pk, small(0), small(7)],
            vec![
                vec![mul(g[0], small(5), pk), mul(g[1], small(5), pk), small(5)],
                vec![small(0), small(1), small(0)],
                vec![small(1), small(1), small(1)],
                vec![g[0], pk, small(1)],
            ],
            vec![small(0), small(3), n_secp, max],
        ),
        (
            2,
            [p25519, minus(p25519, 1), ed_d],
            vec![
                extended(p25519, (b[0], b[1]), small(9)),
                vec![small(0), minus(p25519, 1), small(1), small(0)],
                vec![small(0), small(1), small(1), small(0)],
                vec![small(1), small(1), small(1), small(1)],
            ],
            vec![small(0), small(3), eight_l, max],
        ),
    ];
    // Small curves: Weierstrass with a point of order 2 (mod 13, and composite mod 15), and
    // Edwards mod 13 and composite mod 15, each point at scale 3 (a non-unit mod 15).
    for (k, p, a, d) in [(0, 13, 2, 3), (0, 15, 2, 3), (2, 13, 1, 2), (2, 15, 1, 14)] {
        let pts = small_points(k == 0, p, a, d);
        let (m, three) = (small(p), small(3));
        let points = pts
            .iter()
            .enumerate()
            // Every point of order 2 (y = 0, or x = 0 for Edwards), where algorithm 1 fails.
            .filter(|&(i, &(x, y))| i % 6 == 0 || if k == 0 { y == 0 } else { x == 0 })
            .map(|(_, &(x, y))| {
                let (x, y) = (small(x), small(y));
                if k == 0 {
                    vec![mul(x, three, m), mul(y, three, m), three]
                } else {
                    extended(m, (x, y), three)
                }
            })
            .collect();
        cases.push((
            k,
            [m, small(a), small(d)],
            points,
            vec![small(2), small(7), max],
        ));
    }
    // The `_VT` references are the constant-time ones: one scalar shows each lowers to its op.
    let mut jobs = vec![];
    for (k, desc, points, scalars) in cases {
        for (i, point) in points.iter().enumerate() {
            for (j, &scalar) in scalars.iter().enumerate() {
                let mut job = vec![(scalar, point.clone())];
                if terms == 2 {
                    let next = (
                        scalars[(j + 1) % scalars.len()],
                        points[(i + 1) % points.len()].clone(),
                    );
                    job.push(next);
                }
                let vt = (scalar == max).then_some(k + 1);
                for kk in [Some(k), vt].into_iter().flatten() {
                    jobs.push((kk, desc, job.clone()));
                }
            }
        }
    }
    assert!(jobs.len() > 50, "{} cases", jobs.len());
    // Each case runs the 256-step reference twice: spread them over threads.
    let threads = std::thread::available_parallelism().map_or(4, |n| n.get());
    std::thread::scope(|s| {
        for chunk in jobs.chunks(jobs.len().div_ceil(threads)) {
            let (program, runs, interp) = (&program, &runs, &interp);
            s.spawn(move || {
                for (kk, desc, job) in chunk {
                    let (kk, desc) = (*kk, *desc);
                    let (_, op, mode) = prims[kk];
                    let scalars = job.iter().map(|t| t.0);
                    let points = job.iter().flat_map(|t| t.1.iter().copied());
                    let pop: Vec<Word> = scalars
                        .clone()
                        .chain(points.clone())
                        .chain(desc)
                        .map(Word)
                        .collect();
                    let (out, ok) = precompile::run_op(op, mode, &pop);
                    let mut want: Vec<u8> = out[..job[0].1.len()]
                        .iter()
                        .flat_map(|w| w.to_be_bytes())
                        .collect();
                    want.extend(Word::from_u64(ok.into()).to_be_bytes());
                    let int = |w: [u64; 4]| Value::Int(U256 { limbs: w });
                    let point =
                        |p: &Vec<[u64; 4]>| Value::Struct(p.iter().map(|&w| int(w)).collect());
                    let desc_value = Value::Struct(desc.iter().map(|&w| int(w)).collect());
                    let args = if terms == 1 {
                        vec![desc_value, int(job[0].0), point(&job[0].1)]
                    } else {
                        vec![
                            desc_value,
                            Value::Array(job.iter().map(|t| int(t.0)).collect()),
                            Value::Array(job.iter().map(|t| point(&t.1)).collect()),
                        ]
                    };
                    let what = format!("{} {desc:x?} {job:x?}", prims[kk].0);
                    let reference: Vec<u8> = match call_function(program, prims[kk].0, args, interp)
                    {
                        Ok(Value::Struct(f)) => match f.as_slice() {
                            [Value::Bool(ok), Value::Struct(p)] => p
                                .iter()
                                .map(|v| match v {
                                    Value::Int(v) => Word(v.limbs),
                                    other => panic!("{other:?}"),
                                })
                                .chain([Word::from_u64((*ok).into())])
                                .flat_map(|w| w.to_be_bytes())
                                .collect(),
                            other => panic!("{what}: {other:?}"),
                        },
                        other => panic!("{what}: {other:?}"),
                    };
                    assert_eq!(reference, want, "interpreter, {what}");
                    let words: Vec<[u64; 4]> =
                        desc.into_iter().chain(scalars).chain(points).collect();
                    for run in runs {
                        let manifest = &run.set.entries[kk];
                        let args: Vec<Value> = words.iter().map(|&w| int(w)).collect();
                        let args = manifest.encode_args(&args).expect("scalar args");
                        let out =
                            run.set
                                .artifact
                                .execute(manifest.function_index, &args, &run.profile);
                        match out {
                            Ok(Outcome::Success { output, .. }) => {
                                assert_eq!(
                                    output, want,
                                    "isa {}, {what}",
                                    run.profile.gas_schedule_id
                                )
                            }
                            other => panic!("{what}: {other:?}"),
                        }
                    }
                }
            });
        }
    });
}

/// The hash prims of `sha256.mb`, `sha512.mb` and `keccak.mb` four ways: the interpreter and
/// `vm-isa-1` running each reference body, `vm-isa-2` running `XOP`, and `precompile::run_hash`,
/// on zero, all-ones and random states and blocks.
#[test]
fn hash_prims_agree_four_ways() {
    let lib = |f: &str| {
        let path = format!("{}/../../lib/lang/{f}", env!("CARGO_MANIFEST_DIR"));
        std::fs::read_to_string(path).expect("library readable")
    };
    let mut source = ["sha256.mb", "sha512.mb", "keccak.mb"].map(lib).join("\n");
    let prims: Vec<_> = PRIMS
        .into_iter()
        .filter(|p| p.2 == 0 && p.1 >= SHA256_BLOCK)
        .collect();
    assert_eq!(prims.len(), 3);
    for &(name, op, _) in &prims {
        let layout = precompile::operands(op, 0).expect("assigned");
        let word = if op == SHA256_BLOCK { "u32" } else { "u64" };
        let mut params = vec!["i: u64".to_owned()];
        let mut args = Vec::new();
        let mut k = 0;
        for &n in layout.inputs {
            let names: Vec<String> = (k..k + n).map(|j| format!("w{j}")).collect();
            params.extend(names.iter().map(|w| format!("{w}: u256")));
            let items: Vec<String> = names.iter().map(|w| format!("{w} as {word}")).collect();
            args.push(format!("[{}]", items.join(", ")));
            k += n;
        }
        source.push_str(&format!(
            "fn e_{name}({}) -> u256 {{ let r = {name}({}); return r[i] as u256; }}\n",
            params.join(", "),
            args.join(", ")
        ));
    }
    let program = milkybar_lang::compile(&source).expect("hash libraries compile");
    let names: Vec<String> = prims.iter().map(|p| format!("e_{}", p.0)).collect();
    let (v1, v2) = (
        Run::entries(&program, 1, &names),
        Run::entries(&program, 2, &names),
    );
    let interp = InterpOptions {
        fuel: u64::MAX / 2,
        ..InterpOptions::default()
    };
    let mut rng = Rng(0x5EED);
    for (k, &(name, op, _)) in prims.iter().enumerate() {
        let layout = precompile::operands(op, 0).unwrap();
        let mask = if op == SHA256_BLOCK {
            u32::MAX as u64
        } else {
            u64::MAX
        };
        let slots: usize = layout.inputs.iter().sum();
        for case in 0..6 {
            let words: Vec<[u64; 4]> = (0..slots)
                .map(|_| match case {
                    0 => small(0),
                    1 => small(mask),
                    _ => small(rng.next() & mask),
                })
                .collect();
            let input: Vec<Word> = words.iter().map(|&w| Word(w)).collect();
            let want = precompile::run_hash(op, &input);
            for (i, want) in want
                .iter()
                .enumerate()
                .take(if case < 2 { usize::MAX } else { 3 })
            {
                let what = format!("{name} case {case} word {i}");
                let mut args = vec![Value::Int(U256::from_u64(i as u64))];
                args.extend(words.iter().map(|&limbs| Value::Int(U256 { limbs })));
                let reference = match call_function(&program, &names[k], args, &interp) {
                    Ok(Value::Int(v)) => v.limbs,
                    other => panic!("{what}: {other:?}"),
                };
                assert_eq!(reference, want.0, "interpreter, {what}");
                assert_eq!(v1.word(k, i as u64, &words), want.0, "vm-isa-1, {what}");
                assert_eq!(v2.word(k, i as u64, &words), want.0, "vm-isa-2, {what}");
            }
        }
    }
}
